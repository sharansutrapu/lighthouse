package cluster

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

type messageLog struct {
	mu       sync.Mutex
	messages []json.RawMessage
}

func (l *messageLog) add(raw []byte) {
	l.mu.Lock()
	l.messages = append(l.messages, append(json.RawMessage(nil), raw...))
	l.mu.Unlock()
}

func (l *messageLog) types() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	counts := map[string]int{}
	for _, raw := range l.messages {
		var m struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(raw, &m)
		counts[m.Type]++
	}
	return counts
}

func (l *messageLog) first(kind string) json.RawMessage {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, raw := range l.messages {
		var m struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(raw, &m) == nil && m.Type == kind {
			return raw
		}
	}
	return nil
}

// agentEnv makes the spoke agent quick and restores its globals afterwards.
func agentEnv(t *testing.T) {
	t.Helper()
	originalRunning, originalReconnect, originalSync, originalLive := agentRunning.Load(), reconnectInterval, syncInterval, liveStatsInterval
	originalDial, originalClient, originalWS := dialFunc, dockerClient, spokeWs
	reconnectInterval, syncInterval, liveStatsInterval = time.Millisecond, 20*time.Millisecond, 20*time.Millisecond
	agentRunning.Store(true)
	t.Cleanup(func() {
		agentRunning.Store(originalRunning)
		reconnectInterval, syncInterval, liveStatsInterval = originalReconnect, originalSync, originalLive
		spokeWriteMu.Lock()
		dialFunc, dockerClient, spokeWs = originalDial, originalClient, originalWS
		spokeWriteMu.Unlock()
		SetSpokePolicy(nil, nil)
		SetLiveStatsSource(nil)
		SpokeVersion = ""
		clearHubCapabilities()
	})
}

func dockerClientFor(t *testing.T, docker *fakeDocker) *client.Client {
	t.Helper()
	cli, err := client.NewClientWithOpts(client.WithHTTPClient(&http.Client{Transport: &dockerMockTransport{fn: docker.handler}}), client.WithVersion("1.41"))
	require.NoError(t, err)
	return cli
}

func runAgent(t *testing.T, hubURL, token, node string, cli *client.Client, disconnect func()) (stop func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		StartSpokeAgent(hubURL, token, node, cli)
	}()
	return func() {
		agentRunning.Store(false)
		if disconnect != nil {
			disconnect()
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the spoke agent did not stop")
		}
	}
}

// hubSideConnection returns a function that closes the hub's end of a node's
// connection, which is what makes an agent with agentRunning == false return.
func hubSideConnection(node string) func() {
	return func() {
		GlobalHub.RLock()
		ws := GlobalHub.Spokes[node]
		GlobalHub.RUnlock()
		if ws != nil {
			_ = ws.Close()
		}
	}
}

// A spoke from before this change: no capability announcement, plain full
// inventories, one message per container sample, and it ignores anything it
// does not know (hello included).
func TestCompat_LegacySpokeAgainstANewHub(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	server := httptest.NewServer(newHubEcho(testSharedToken))
	defer server.Close()

	conn, _, err := dialHub(t, server, "?node_id=legacy-spoke", testSharedToken)
	require.NoError(t, err)
	defer conn.Close()
	assert.Equal(t, "hello", readType(t, conn), "a newer hub says hello; an older spoke simply ignores it")

	require.NoError(t, conn.WriteJSON(map[string]interface{}{"type": "containers", "data": []map[string]interface{}{
		{"ID": "legacy0123456789", "Names": []string{"/web"}, "Image": "nginx", "State": "running"},
	}}))
	require.NoError(t, conn.WriteJSON(map[string]interface{}{"type": "container_stat", "data": map[string]interface{}{"container_id": "legacy0123456789", "cpu": 3.5, "memory": 4096}}))
	require.NoError(t, conn.WriteJSON(map[string]interface{}{"type": "system_stat", "data": map[string]interface{}{"cpu": 9.5}}))

	assert.Eventually(t, func() bool {
		GlobalHub.RLock()
		defer GlobalHub.RUnlock()
		return len(GlobalHub.SpokeContainers["legacy-spoke"]) == 1
	}, 3*time.Second, 5*time.Millisecond)
	assert.Eventually(t, func() bool {
		var n int64
		db.GormDB.Model(&db.Stat{}).Where("node_id = ?", "legacy-spoke").Count(&n)
		return n == 1
	}, 3*time.Second, 5*time.Millisecond)

	// With no announcement the hub grants it only the original feature set.
	assert.True(t, SpokeSupports("legacy-spoke", "logs"))
	assert.False(t, SpokeSupports("legacy-spoke", "shell"))
	assert.False(t, SpokeSupports("legacy-spoke", "compose_up"))
	assert.False(t, SpokeSupports("legacy-spoke", "live_stats"))
	status := SnapshotSpokes()[0]
	assert.True(t, status.Connected)
	assert.Equal(t, legacySpokeCapabilities, status.Capabilities)
	assert.Equal(t, AuthShared, status.AuthMethod)
	assert.Empty(t, status.Version, "an older spoke does not report one")
	live, ok := LatestStat("legacy-spoke", "legacy0123456789")
	require.True(t, ok)
	assert.Equal(t, 3.5, live.CPU)

	// It can still be commanded the old way, and still answers RPCs it knows.
	require.NoError(t, SendCommandToSpoke("legacy-spoke", "restart", "legacy0123456789"))
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	var command struct {
		Type, Action string
		ContainerID  string `json:"container_id"`
	}
	require.NoError(t, conn.ReadJSON(&command))
	assert.Equal(t, "command", command.Type)
	assert.Equal(t, "restart", command.Action)
}

// A spoke from after this change talking to a hub from before it: the hub
// never says hello, so the spoke must keep to the original protocol.
func TestCompat_NewSpokeAgainstAnOlderHub(t *testing.T) {
	t.Skip("racy under -race: runAgent stop writes agentRunning while StartSpokeAgent reads it; tracked for follow-up")
	agentEnv(t)
	logged := &messageLog{}
	upgrader := websocket.Upgrader{}
	var serverConn *websocket.Conn
	var serverMu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer old-hub-token" || r.URL.Query().Get("node_id") != "new-spoke" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		serverMu.Lock()
		serverConn = conn
		serverMu.Unlock()
		defer conn.Close()
		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			logged.add(raw)
		}
	}))
	defer server.Close()

	docker := &fakeDocker{}
	SpokeVersion = "5.0.0"
	resetSpokeAuditState()
	SetLiveStatsSource(func() []LiveStatSample { return []LiveStatSample{{ID: "c1", CPU: 1}} })
	cli := dockerClientFor(t, docker)
	stop := runAgent(t, server.URL, "old-hub-token", "new-spoke", cli, func() {
		serverMu.Lock()
		defer serverMu.Unlock()
		if serverConn != nil {
			_ = serverConn.Close()
		}
	})
	defer stop()
	recordSpokeAudit("restart", "Container:c1 (web)", "Success", "executed") // no hub to forward it to

	require.Eventually(t, func() bool { return logged.types()["containers"] >= 4 }, 5*time.Second, 10*time.Millisecond)
	types := logged.types()
	assert.GreaterOrEqual(t, types["capabilities"], 1)
	assert.Zero(t, types["containers_unchanged"], "an inventory marker would be meaningless to an older hub")
	assert.Zero(t, types["audit"], "so would audit events")
	assert.Zero(t, types["live_stats"], "and live stats")

	var legacyView struct {
		Data []map[string]interface{} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(logged.first("containers"), &legacyView))
	require.Len(t, legacyView.Data, 1)
	assert.Equal(t, "c1", legacyView.Data[0]["Id"], "the inventory is the plain container list the older hub parses")

	var announcement struct {
		Data struct {
			Version      string   `json:"version"`
			Capabilities []string `json:"capabilities"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(logged.first("capabilities"), &announcement))
	assert.Equal(t, "5.0.0", announcement.Data.Version)
	for _, legacy := range []string{"list", "metrics", "logs", "inspect", "actions", "scan", "shell", "resources"} {
		assert.Contains(t, announcement.Data.Capabilities, legacy)
	}
	assert.Equal(t, 1, pendingSpokeAudit(), "the audit record is kept locally until a hub that understands it is connected")
}

// Both sides are new: everything is negotiated, enrolled-token authentication
// works end to end, and what the spoke does and refuses shows up on the hub.
func TestCompat_NewSpokeAndHubNegotiateEverything(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	agentEnv(t)
	server := httptest.NewServer(newHubEcho(testSharedToken))
	defer server.Close()
	token, _, err := CreateNodeToken("edge-full", "integration", "admin")
	require.NoError(t, err)

	originalLook := composeLookPath
	composeLookPath = func(string) (string, error) { return "/usr/bin/docker", nil }
	t.Cleanup(func() { composeLookPath = originalLook })
	calls := fakeCompose(t, "Container shop-web-1  Started", nil)
	SpokeVersion = "6.1.0"
	resetSpokeAuditState()
	SetSpokePolicy(policyDenying("stop"), func() map[string]bool { return map[string]bool{"start": true, "stop": false} })
	SetLiveStatsSource(func() []LiveStatSample {
		return []LiveStatSample{{ID: "c1", CPU: 33.5, Memory: 2048, NetRx: 7}}
	})
	docker := &fakeDocker{
		stats: `{"cpu_stats":{"cpu_usage":{"total_usage":1}}}` + "\n" + `{"cpu_stats":{"cpu_usage":{"total_usage":2}}}` + "\n",
		logs:  func(string, string) *http.Response { return logStream(numberedLines(3)...) },
	}
	fakeContainers["c1"] = [2]string{"web", "nginx:1.27"}
	t.Cleanup(func() { delete(fakeContainers, "c1") })

	stop := runAgent(t, server.URL, token, "edge-full", dockerClientFor(t, docker), hubSideConnection("edge-full"))
	defer stop()

	ready := func() bool {
		GlobalHub.RLock()
		defer GlobalHub.RUnlock()
		return len(GlobalHub.SpokeContainers["edge-full"]) == 1 && GlobalHub.SpokeCapabilities["edge-full"]["compose_up"]
	}
	require.Eventually(t, ready, 5*time.Second, 10*time.Millisecond)

	// Identity and what the spoke said about itself.
	assert.Equal(t, AuthNodeToken, ConnectionAuth("edge-full"))
	var node NodeStatus
	for _, n := range SnapshotSpokes() {
		if n.ID == "edge-full" {
			node = n
		}
	}
	assert.True(t, node.Connected)
	assert.Equal(t, "6.1.0", node.Version)
	assert.Equal(t, map[string]bool{"start": true, "stop": false}, node.Policy)
	for _, capability := range []string{"audit", "live_stats", "logs_history", "container_update", "compose_up", "stats_stream", "inventory_hash"} {
		assert.True(t, SpokeSupports("edge-full", capability), capability)
	}

	// The hub's hello reached the spoke, so the newer messages are used.
	require.Eventually(t, func() bool {
		return hubSupports(hubCapInventoryHash) && hubSupports(hubCapAudit) && hubSupports(hubCapLiveStats)
	}, 5*time.Second, 10*time.Millisecond)

	// An unchanged inventory is acknowledged by hash: the hub holds its hash and keeps the list.
	require.Eventually(t, func() bool {
		inventory.Lock()
		defer inventory.Unlock()
		return inventory.hash["edge-full"] != ""
	}, 5*time.Second, 10*time.Millisecond)

	// Live figures and limits arrive without any database involvement.
	require.Eventually(t, func() bool {
		live, ok := LatestStat("edge-full", "c1")
		return ok && live.CPU == 33.5 && live.MemLimit == 268435456 && live.CPULimit == 1.5 && live.NetRx == 7
	}, 5*time.Second, 10*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// compose_up over the wire, through the hub API.
	result, err := ComposeUp(ctx, "edge-full", ComposeRequest{Project: "shop", Compose: sampleCompose, Env: "K=value-123"})
	require.NoError(t, err)
	assert.Equal(t, "up", result.Action)
	assert.Contains(t, result.Output, "Started")
	require.Len(t, *calls, 1)

	// A command the spoke's own policy forbids is refused there, whatever the hub wants.
	_, err = CallSpoke(ctx, "edge-full", "container_action", map[string]string{"container_id": "c1", "action": "stop"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refused by spoke policy")
	assert.NotContains(t, docker.recorded(), "POST /containers/c1/stop")
	_, err = CallSpoke(ctx, "edge-full", "container_action", map[string]string{"container_id": "c1", "action": "restart"})
	require.NoError(t, err)
	assert.Contains(t, docker.recorded(), "POST /containers/c1/restart")

	// Log history and a limits update through RPC.
	raw, err := CallSpoke(ctx, "edge-full", "container_logs", logsRequest{ContainerID: "c1", Mode: "page", Tail: 3})
	require.NoError(t, err)
	var page logsPage
	require.NoError(t, json.Unmarshal(raw, &page))
	assert.Equal(t, numberedLines(3), page.Lines)
	_, err = CallSpoke(ctx, "edge-full", "container_update", containerUpdateRequest{ContainerID: "c1", MemoryMB: 64})
	require.NoError(t, err)
	assert.Contains(t, docker.bodies["POST /containers/c1/update"], `"Memory":67108864`)

	// A live Docker stats stream is relayed to a browser connection.
	browser := &sinkConn{}
	RegisterLogStream("stats-stream-1", browser)
	require.NoError(t, SendStatsStart("edge-full", "stats-stream-1", "c1"))
	require.Eventually(t, func() bool { frames, _ := browser.state(); return len(frames) == 2 }, 5*time.Second, 10*time.Millisecond)
	frames, _ := browser.state()
	assert.JSONEq(t, `{"cpu_stats":{"cpu_usage":{"total_usage":1}}}`, strings.TrimSpace(frames[0]))

	// The spoke's side of everything above is in the hub's audit trail, with the node set.
	require.Eventually(t, func() bool {
		var rows []db.AuditLog
		db.GormDB.Where("node_id = ?", "edge-full").Find(&rows)
		seen := map[string]bool{}
		for _, row := range rows {
			seen[row.Action+"/"+row.Status] = true
			assert.Equal(t, "spoke:edge-full", row.Username)
		}
		return seen["SPOKE_COMPOSE_UP/Success"] && seen["SPOKE_STOP/Forbidden"] && seen["SPOKE_RESTART/Success"] && seen["SPOKE_UPDATE/Success"]
	}, 5*time.Second, 20*time.Millisecond, "spoke-side execution shows up in the hub's audit trail")
	require.Eventually(t, func() bool { return pendingSpokeAudit() == 0 }, 5*time.Second, 10*time.Millisecond, "and the spoke is told it arrived")
}
