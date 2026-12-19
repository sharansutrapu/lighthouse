package cluster

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}

// fakeDocker is a minimal Docker daemon: it knows a few containers and records
// every mutating call so tests can prove that a refused action never reached it.
type fakeDocker struct {
	mu         sync.Mutex
	calls      []string
	bodies     map[string]string
	queries    []string
	inspects   int
	inspectErr bool
	tty        bool
	list       string
	logs       func(path string, query string) *http.Response
	stats      string
}

var fakeContainers = map[string][2]string{
	"web":        {"web", "nginx:1.27"},
	"db":         {"db", "postgres:16"},
	"lighthouse": {"lighthouse", "lighthouse:latest"},
}

func (d *fakeDocker) handler(req *http.Request) (*http.Response, error) {
	path := strings.TrimPrefix(req.URL.Path, "/v1.41")
	d.mu.Lock()
	defer d.mu.Unlock()
	d.queries = append(d.queries, req.Method+" "+path+"?"+req.URL.RawQuery)
	if req.Method != http.MethodGet {
		d.calls = append(d.calls, req.Method+" "+path)
		if req.Body != nil {
			if body, err := io.ReadAll(req.Body); err == nil && len(body) > 0 {
				if d.bodies == nil {
					d.bodies = map[string]string{}
				}
				d.bodies[req.Method+" "+path] = string(body)
			}
		}
	}
	switch {
	case req.Method == http.MethodGet && path == "/containers/json":
		if d.list != "" {
			return jsonResponse(http.StatusOK, d.list), nil
		}
		return jsonResponse(http.StatusOK, `[{"Id":"c1","Names":["/web"],"Image":"nginx:1.27","State":"running"}]`), nil
	case req.Method == http.MethodGet && strings.HasSuffix(path, "/json") && strings.HasPrefix(path, "/containers/"):
		d.inspects++
		if d.inspectErr {
			return jsonResponse(http.StatusInternalServerError, `{"message":"daemon unavailable"}`), nil
		}
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/json")
		info, ok := fakeContainers[id]
		if !ok {
			return jsonResponse(http.StatusNotFound, `{"message":"no such container"}`), nil
		}
		return jsonResponse(http.StatusOK, fmt.Sprintf(`{"Id":"%s-full","Name":"/%s","Config":{"Image":"%s","Tty":%t},"HostConfig":{"NanoCPUs":1500000000,"Memory":268435456}}`, id, info[0], info[1], d.tty)), nil
	case strings.HasSuffix(path, "/logs") && d.logs != nil:
		return d.logs(path, req.URL.RawQuery), nil
	case strings.HasSuffix(path, "/stats") && d.stats != "":
		return jsonResponse(http.StatusOK, d.stats), nil
	case strings.HasSuffix(path, "/update"):
		return jsonResponse(http.StatusOK, `{"Warnings":["no swap"]}`), nil
	case strings.Contains(path, "/exec") || strings.Contains(path, "/images/") || strings.Contains(path, "/volumes/") || strings.Contains(path, "/networks/") || strings.Contains(path, "prune"):
		return jsonResponse(http.StatusOK, `[]`), nil
	}
	return jsonResponse(http.StatusNoContent, ``), nil
}

func (d *fakeDocker) recorded() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
}

func resetSpokeAuditState() {
	spokeAuditLog.Lock()
	spokeAuditLog.pending, spokeAuditLog.inflight, spokeAuditLog.dropped = nil, map[string]bool{}, 0
	spokeAuditLog.Unlock()
}

// spokeHarness installs a fake Docker daemon and a recording hub connection for
// the code under test, with a clean policy, audit buffer and hub session.
func spokeHarness(t *testing.T, docker *fakeDocker) *wireWSConn {
	t.Helper()
	cli, err := client.NewClientWithOpts(client.WithHTTPClient(&http.Client{Transport: &dockerMockTransport{fn: docker.handler}}), client.WithVersion("1.41"))
	require.NoError(t, err)
	originalClient, originalWS := dockerClient, spokeWs
	wire := &wireWSConn{}
	spokeWriteMu.Lock()
	dockerClient, spokeWs = cli, wire
	spokeWriteMu.Unlock()
	resetSpokeAuditState()
	clearHubCapabilities()
	t.Cleanup(func() {
		spokeWriteMu.Lock()
		dockerClient, spokeWs = originalClient, originalWS
		spokeWriteMu.Unlock()
		SetSpokePolicy(nil, nil)
		clearHubCapabilities()
		resetSpokeAuditState()
	})
	return wire
}

// policyDenying builds a spoke policy refusing the given actions, plus the
// platform-container protection every spoke applies.
func policyDenying(denied ...string) func(PolicyRequest) error {
	set := map[string]bool{}
	for _, action := range denied {
		set[action] = true
	}
	return func(req PolicyRequest) error {
		if set[req.Action] {
			return fmt.Errorf("refused by spoke policy: %s is not enabled on this node", req.Action)
		}
		if (req.Action == "stop" || req.Action == "remove") && strings.Contains(strings.ToLower(req.Name+" "+req.Image), "lighthouse") {
			return errors.New("refused by spoke policy: the LightHouse platform container cannot be stopped or removed")
		}
		return nil
	}
}

type sentMessage struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

func sentMessages(wire *wireWSConn) []sentMessage {
	var out []sentMessage
	for _, raw := range wire.sent {
		var m sentMessage
		if json.Unmarshal(raw, &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

func messagesOfType(wire *wireWSConn, kind string) []sentMessage {
	var out []sentMessage
	for _, m := range sentMessages(wire) {
		if m.Type == kind {
			out = append(out, m)
		}
	}
	return out
}

func lastCommandResult(t *testing.T, wire *wireWSConn) commandResult {
	t.Helper()
	results := messagesOfType(wire, "command_result")
	require.NotEmpty(t, results)
	var result commandResult
	require.NoError(t, json.Unmarshal(results[len(results)-1].Data, &result))
	return result
}

func TestSpokePolicy_RefusesForbiddenCommands(t *testing.T) {
	docker := &fakeDocker{}
	wire := spokeHarness(t, docker)
	SetSpokePolicy(policyDenying("stop", "remove"), nil)

	handleCommand("stop", "web")
	result := lastCommandResult(t, wire)
	assert.Equal(t, "failed", result.Status)
	assert.Contains(t, result.Error, "refused by spoke policy")
	handleCommand("delete", "web")
	assert.Contains(t, lastCommandResult(t, wire).Error, "refused by spoke policy")
	assert.Empty(t, docker.recorded(), "a refused command never reaches Docker")

	handleCommand("start", "web")
	assert.Equal(t, "success", lastCommandResult(t, wire).Status)
	handleCommand("restart", "web")
	assert.Equal(t, "success", lastCommandResult(t, wire).Status)
	assert.Equal(t, []string{"POST /containers/web/start", "POST /containers/web/restart"}, docker.recorded())

	// Both the refusals and the executions are in the spoke's audit buffer.
	spokeAuditLog.Lock()
	defer spokeAuditLog.Unlock()
	var statuses []string
	for _, event := range spokeAuditLog.pending {
		statuses = append(statuses, event.Action+":"+event.Status)
	}
	assert.Equal(t, []string{"stop:Forbidden", "remove:Forbidden", "start:Success", "restart:Success"}, statuses)
}

func TestSpokePolicy_PlatformContainerCannotBeStoppedOrRemoved(t *testing.T) {
	docker := &fakeDocker{}
	wire := spokeHarness(t, docker)
	SetSpokePolicy(policyDenying(), nil) // every toggle on; only the built-in protection applies

	handleCommand("stop", "lighthouse")
	assert.Contains(t, lastCommandResult(t, wire).Error, "platform container")
	handleCommand("delete", "lighthouse")
	assert.Contains(t, lastCommandResult(t, wire).Error, "platform container")
	handleCommand("restart", "lighthouse")
	assert.Equal(t, "success", lastCommandResult(t, wire).Status, "restarting it is allowed, as on a standalone server")
	assert.Equal(t, []string{"POST /containers/lighthouse/restart"}, docker.recorded())
}

func TestSpokePolicy_FailsClosedWhenTheContainerCannotBeVerified(t *testing.T) {
	docker := &fakeDocker{inspectErr: true}
	wire := spokeHarness(t, docker)
	SetSpokePolicy(policyDenying(), nil)

	handleCommand("stop", "web")
	assert.Contains(t, lastCommandResult(t, wire).Error, "could not verify the container")
	handleCommand("delete", "web")
	assert.Contains(t, lastCommandResult(t, wire).Error, "could not verify the container")
	handleCommand("start", "web")
	assert.Equal(t, "success", lastCommandResult(t, wire).Status, "start does not depend on the container's identity")
	assert.Equal(t, []string{"POST /containers/web/start"}, docker.recorded())
}

func TestSpokePolicy_NoPolicyKeepsLegacyBehaviour(t *testing.T) {
	docker := &fakeDocker{inspectErr: true}
	wire := spokeHarness(t, docker)
	handleCommand("stop", "web")
	assert.Equal(t, "success", lastCommandResult(t, wire).Status)
	assert.Equal(t, []string{"POST /containers/web/stop"}, docker.recorded())
}

func rpcResponseFor(t *testing.T, wire *wireWSConn, requestID string) rpcResponse {
	t.Helper()
	for _, m := range messagesOfType(wire, "response") {
		var r rpcResponse
		require.NoError(t, json.Unmarshal(m.Data, &r))
		if r.RequestID == requestID {
			return r
		}
	}
	t.Fatalf("no response for request %s", requestID)
	return rpcResponse{}
}

func TestSpokePolicy_AppliesToRPCs(t *testing.T) {
	docker := &fakeDocker{}
	wire := spokeHarness(t, docker)
	SetSpokePolicy(policyDenying("restart", "remove", "resource_remove", "resource_prune", "update", "compose_up", "compose_down"), nil)

	for id, call := range map[string]struct{ action, data string }{
		"restart": {"container_action", `{"container_id":"web","action":"restart"}`},
		"remove":  {"container_action", `{"container_id":"web","action":"remove"}`},
		"image":   {"image_remove", `{"id":"nginx"}`},
		"volume":  {"volume_remove", `{"name":"data"}`},
		"network": {"network_remove", `{"id":"net"}`},
		"iprune":  {"image_prune", `{"all_unused":true}`},
		"vprune":  {"volume_prune", `{}`},
		"nprune":  {"network_prune", `{}`},
		"update":  {"container_update", `{"container_id":"web","memory_mb":128}`},
		"compose": {"compose_up", `{"project":"shop","compose":"services: {}"}`},
		"down":    {"compose_up", `{"project":"shop","compose":"services: {}","down":true}`},
	} {
		handleRPCRequest(id, call.action, json.RawMessage(call.data))
		assert.Contains(t, rpcResponseFor(t, wire, id).Error, "refused by spoke policy", id)
	}
	assert.Empty(t, docker.recorded(), "nothing refused by policy was executed")

	handleRPCRequest("stop-ok", "container_action", json.RawMessage(`{"container_id":"web","action":"stop"}`))
	assert.Empty(t, rpcResponseFor(t, wire, "stop-ok").Error)
	assert.Equal(t, []string{"POST /containers/web/stop"}, docker.recorded())

	// Read-only requests are never subject to the toggles.
	handleRPCRequest("inspect", "container_inspect", json.RawMessage(`{"container_id":"web"}`))
	assert.Empty(t, rpcResponseFor(t, wire, "inspect").Error)
}

func TestSpokePolicy_ShellIsGated(t *testing.T) {
	docker := &fakeDocker{}
	wire := spokeHarness(t, docker)
	SetSpokePolicy(policyDenying("shell"), nil)

	handleExecSession("exec-1", "web", "/bin/sh")
	require.Len(t, messagesOfType(wire, "exec_error"), 1)
	var failure execStreamMessage
	require.NoError(t, json.Unmarshal(messagesOfType(wire, "exec_error")[0].Data, &failure))
	assert.Contains(t, failure.Error, "refused by spoke policy")
	assert.Len(t, messagesOfType(wire, "exec_end"), 1)
	assert.Empty(t, docker.recorded(), "no exec was created")

	spokeAuditLog.Lock()
	defer spokeAuditLog.Unlock()
	require.Len(t, spokeAuditLog.pending, 1)
	assert.Equal(t, "exec", spokeAuditLog.pending[0].Action)
	assert.Equal(t, "Forbidden", spokeAuditLog.pending[0].Status)
	assert.Contains(t, spokeAuditLog.pending[0].Resource, "web")
}

func TestSpokePolicy_IsReportedToTheHub(t *testing.T) {
	spokeHarness(t, &fakeDocker{})
	SetSpokePolicy(policyDenying(), func() map[string]bool { return map[string]bool{"start": true, "stop": false} })
	originalLook := composeLookPath
	t.Cleanup(func() { composeLookPath = originalLook })
	composeLookPath = func(string) (string, error) { return "/usr/bin/docker", nil }
	SpokeVersion = "7.8.9"
	t.Cleanup(func() { SpokeVersion = "" })

	announcement := spokeAnnouncement()
	assert.Equal(t, map[string]bool{"start": true, "stop": false}, announcement["policy"])
	assert.Equal(t, "7.8.9", announcement["version"])
	assert.Equal(t, protocolVersion, announcement["protocol_version"])
	caps, _ := announcement["capabilities"].([]string)
	for _, want := range []string{"list", "metrics", "logs", "inspect", "actions", "scan", "shell", "resources", "audit", "live_stats", "logs_history", "container_update", "compose_up", "stats_stream", "inventory_hash"} {
		assert.Contains(t, caps, want)
	}

	composeLookPath = func(string) (string, error) { return "", errors.New("not found") }
	caps, _ = spokeAnnouncement()["capabilities"].([]string)
	assert.NotContains(t, caps, "compose_up", "a spoke without the docker CLI does not claim compose support")
}

func eventsIn(wire *wireWSConn) []spokeAuditEvent {
	var all []spokeAuditEvent
	for _, m := range messagesOfType(wire, "audit") {
		var batch struct {
			Events []spokeAuditEvent `json:"events"`
		}
		_ = json.Unmarshal(m.Data, &batch)
		all = append(all, batch.Events...)
	}
	return all
}

func TestSpokeAudit_IsForwardedAcknowledgedAndResent(t *testing.T) {
	wire := spokeHarness(t, &fakeDocker{})

	// A hub that never said hello does not understand audit events: they are
	// kept locally and nothing is sent.
	recordSpokeAudit("restart", "Container:abc (web)", "Success", "executed")
	assert.Empty(t, messagesOfType(wire, "audit"))
	assert.Equal(t, 1, pendingSpokeAudit())

	// After hello the backlog goes out, once.
	handleHubMessage([]byte(`{"type":"hello","data":{"protocol_version":2,"capabilities":["audit"],"max_message_bytes":1048576}}`))
	require.Len(t, eventsIn(wire), 1)
	recordSpokeAudit("stop", "Container:def (db)", "Forbidden", "refused")
	events := eventsIn(wire)
	require.Len(t, events, 2, "each event is sent exactly once while unacknowledged")
	assert.Equal(t, "restart", events[0].Action)
	assert.Equal(t, "Forbidden", events[1].Status)
	assert.Equal(t, int64(1048576), hubMaxMessageBytes())

	ack, _ := json.Marshal(map[string]interface{}{"type": "audit_ack", "data": map[string]interface{}{"ids": []string{events[0].ID}}})
	handleHubMessage(ack)
	assert.Equal(t, 1, pendingSpokeAudit(), "acknowledged events are dropped")

	// A new connection resends whatever was not acknowledged.
	resetSpokeAuditInflight()
	wire.sent = nil
	flushSpokeAudit()
	resent := eventsIn(wire)
	require.Len(t, resent, 1)
	assert.Equal(t, events[1].ID, resent[0].ID)
}

func TestSpokeAudit_BufferIsBoundedAndReportsOverflow(t *testing.T) {
	wire := spokeHarness(t, &fakeDocker{})
	for i := 0; i < spokeAuditCapacity+250; i++ {
		recordSpokeAudit("restart", fmt.Sprintf("Container:%d", i), "Success", "ok")
	}
	assert.Equal(t, spokeAuditCapacity, pendingSpokeAudit())

	handleHubMessage([]byte(`{"type":"hello","data":{"capabilities":["audit"]}}`))
	events := eventsIn(wire)
	require.Len(t, events, maxAuditBatch)
	assert.Equal(t, "audit_overflow", events[0].Action, "the hub is told that events were lost")
	assert.Contains(t, events[0].Message, "250")
	assert.Equal(t, "Container:250", events[1].Resource, "the oldest events are the ones dropped")
}

func TestSpokeAudit_UnsentEventsSurviveAFailedWrite(t *testing.T) {
	wire := spokeHarness(t, &fakeDocker{})
	handleHubMessage([]byte(`{"type":"hello","data":{"capabilities":["audit"]}}`))
	spokeWriteMu.Lock()
	spokeWs = nil
	spokeWriteMu.Unlock()
	recordSpokeAudit("start", "Container:x", "Success", "ok")
	assert.Equal(t, 1, pendingSpokeAudit())
	spokeAuditLog.Lock()
	assert.Empty(t, spokeAuditLog.inflight, "an event that could not be sent is eligible to be sent again")
	spokeAuditLog.Unlock()
	spokeWriteMu.Lock()
	spokeWs = wire
	spokeWriteMu.Unlock()
	flushSpokeAudit()
	assert.Len(t, eventsIn(wire), 1)
}

func TestHubCommandResult_IsBoundedAndSanitised(t *testing.T) {
	hubWithSpoke(t, "edge-1")

	send := func(containerID string) {
		raw, _ := json.Marshal(map[string]interface{}{"type": "command_result", "data": map[string]string{"action": "start", "container_id": containerID, "status": "success"}})
		handleSpokeMessage("edge-1", raw)
	}
	send("not a valid id/../x")
	send("")
	assert.Empty(t, GlobalHub.CommandResults, "ids that cannot be real container ids are ignored")

	for i := 0; i < maxCommandResults+50; i++ {
		send(fmt.Sprintf("c%d", i))
	}
	assert.LessOrEqual(t, len(GlobalHub.CommandResults), maxCommandResults, "a spoke cannot grow hub memory without limit")
}

func TestWriteAuditEvent_GoesThroughTheAuditChainHook(t *testing.T) {
	newFleetDB(t)
	original := db.AuditWriterHook
	t.Cleanup(func() { db.AuditWriterHook = original })

	var hooked []string
	db.AuditWriterHook = func(entry *db.AuditLog) error {
		hooked = append(hooked, entry.Action)
		entry.Hash = "chained"
		return db.GormDB.Create(entry).Error
	}
	writeAuditEvent("edge-1", "hub", "SPOKE_AUTH", "Node:edge-1", "Failed", "refused", time.Now())

	assert.Equal(t, []string{"SPOKE_AUTH"}, hooked)
	rows := auditRows(t)
	require.Len(t, rows, 1)
	assert.Equal(t, "chained", rows[0].Hash, "hub-written rows must enter the tamper-evident chain, not bypass it")
}

func TestExecInputBufferedBeforeAttachIsBounded(t *testing.T) {
	cancelAllExecSessions()
	t.Cleanup(cancelAllExecSessions)

	chunk := make([]byte, 16<<10)
	for i := 0; i < 10; i++ {
		writeExecInput("pending-1", chunk)
	}
	activeExecSessions.Lock()
	assert.LessOrEqual(t, pendingExecInputBytes("pending-1"), maxPendingExecInput)
	activeExecSessions.Unlock()

	for i := 0; i < maxPendingExecSessions+20; i++ {
		writeExecInput(fmt.Sprintf("pending-id-%d", i), []byte("x"))
	}
	activeExecSessions.Lock()
	assert.LessOrEqual(t, len(activeExecSessions.pending), maxPendingExecSessions)
	activeExecSessions.Unlock()
}

func TestHandleCommand_RejectsAnInvalidContainerID(t *testing.T) {
	original := spokeWs
	t.Cleanup(func() { spokeWs = original })
	wire := &wireWSConn{}
	spokeWriteMu.Lock()
	spokeWs = wire
	spokeWriteMu.Unlock()

	handleCommand("start", "../../etc")
	require.Len(t, wire.sent, 1)
	assert.Contains(t, string(wire.sent[0]), "invalid container id")
}

func hubWithSpoke(t *testing.T, nodeID string) *mockWSConn {
	t.Helper()
	newFleetDB(t)
	freshHub(t)
	conn := &mockWSConn{}
	GlobalHub.Lock()
	GlobalHub.Spokes[nodeID] = conn
	GlobalHub.Unlock()
	return conn
}

func auditBatch(events ...spokeAuditEvent) []byte {
	raw, _ := json.Marshal(map[string]interface{}{"type": "audit", "data": map[string]interface{}{"events": events}})
	return raw
}

func TestHubAuditIntake_StoresEventsWithTheNodeAndAcknowledges(t *testing.T) {
	conn := hubWithSpoke(t, "edge-9")
	var hookSeen []string
	original := db.OnAuditLogged
	db.OnAuditLogged = func(action, resource, status, details string) { hookSeen = append(hookSeen, action+"/"+status) }
	t.Cleanup(func() { db.OnAuditLogged = original })

	when := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	handleSpokeMessage("edge-9", auditBatch(
		spokeAuditEvent{ID: "e1", Time: when, Action: "restart", Resource: "Container:abc (web)", Status: "Success", Message: "executed"},
		spokeAuditEvent{ID: "e2", Time: time.Now().Add(24 * time.Hour), Action: "compose up", Resource: "Compose:shop", Status: "refused", Message: "line1\nline2"},
		spokeAuditEvent{ID: "", Action: "restart"}, // no id: cannot be acknowledged or deduplicated, skipped
	))

	rows := auditRows(t)
	require.Len(t, rows, 2)
	assert.Equal(t, "edge-9", rows[0].NodeID)
	assert.Equal(t, "spoke:edge-9", rows[0].Username)
	assert.Equal(t, "SPOKE_RESTART", rows[0].Action)
	assert.Equal(t, "Success", rows[0].Status)
	assert.True(t, rows[0].Timestamp.Equal(when), "the spoke's own timestamp is kept")
	assert.Equal(t, "SPOKE_COMPOSE_UP", rows[1].Action)
	assert.Equal(t, "Forbidden", rows[1].Status, "a refusal is recorded as Forbidden")
	assert.NotContains(t, rows[1].Message, "\n")
	assert.WithinDuration(t, time.Now(), rows[1].Timestamp, time.Minute, "a timestamp from the future is clamped")
	assert.Equal(t, []string{"SPOKE_RESTART/Success", "SPOKE_COMPOSE_UP/Forbidden"}, hookSeen, "the alert hook sees spoke events like any other audit entry")

	require.Len(t, conn.writes, 1)
	ack := conn.writes[0].(map[string]interface{})
	assert.Equal(t, "audit_ack", ack["type"])
	assert.Equal(t, []string{"e1", "e2"}, ack["data"].(map[string]interface{})["ids"])

	// A resend of events already stored is acknowledged but not stored twice.
	handleSpokeMessage("edge-9", auditBatch(spokeAuditEvent{ID: "e1", Action: "restart", Status: "Success"}))
	assert.Len(t, auditRows(t), 2)
	assert.Len(t, conn.writes, 2)
}

func TestHubAuditIntake_HostileEvents(t *testing.T) {
	conn := hubWithSpoke(t, "edge-evil")

	long := strings.Repeat("A", 5000)
	handleSpokeMessage("edge-evil", auditBatch(spokeAuditEvent{ID: strings.Repeat("i", 500), Action: long, Resource: long, Status: long, Message: long}))
	rows := auditRows(t)
	require.Len(t, rows, 1)
	assert.LessOrEqual(t, len(rows[0].Action), len("SPOKE_")+40)
	assert.LessOrEqual(t, len(rows[0].Resource), 200)
	assert.LessOrEqual(t, len(rows[0].Message), 500)
	assert.Equal(t, "Failed", rows[0].Status, "unknown statuses are not trusted")

	// More events than one message may carry are truncated.
	many := make([]spokeAuditEvent, maxAuditBatch+40)
	for i := range many {
		many[i] = spokeAuditEvent{ID: fmt.Sprintf("many-%d", i), Action: "start", Status: "Success"}
	}
	handleSpokeMessage("edge-evil", auditBatch(many...))
	var count int64
	db.GormDB.Model(&db.AuditLog{}).Count(&count)
	assert.EqualValues(t, 1+maxAuditBatch, count)

	// A flood is capped per minute (and still acknowledged, so the spoke stops resending).
	for batch := 0; batch < 8; batch++ {
		events := make([]spokeAuditEvent, maxAuditBatch)
		for i := range events {
			events[i] = spokeAuditEvent{ID: fmt.Sprintf("flood-%d-%d", batch, i), Action: "start", Status: "Success"}
		}
		handleSpokeMessage("edge-evil", auditBatch(events...))
	}
	db.GormDB.Model(&db.AuditLog{}).Count(&count)
	assert.LessOrEqual(t, count, int64(auditEventsPerMinute))
	assert.GreaterOrEqual(t, len(conn.writes), 9)

	// Garbage is ignored.
	for _, raw := range []string{`{"type":"audit","data":"x"}`, `{"type":"audit","data":{"events":"x"}}`, `{"type":"audit","data":{"events":[]}}`, `{"type":"audit"}`} {
		assert.NotPanics(t, func() { handleSpokeMessage("edge-evil", []byte(raw)) })
	}
}

func TestHubAuditIntake_DatabaseFailureMeansNoAcknowledgement(t *testing.T) {
	conn := hubWithSpoke(t, "edge-db")
	ensureFleetSchema() // so the missing table below is not quietly recreated
	require.NoError(t, db.GormDB.Migrator().DropTable(&db.AuditLog{}))
	handleSpokeMessage("edge-db", auditBatch(spokeAuditEvent{ID: "keep-me", Action: "start", Status: "Success"}))
	assert.Empty(t, conn.writes, "an event that could not be stored is not acknowledged, so the spoke sends it again")
}
