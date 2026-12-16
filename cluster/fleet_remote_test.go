package cluster

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type composeCall struct {
	dir     string
	args    []string
	compose string
	env     string
	mode    os.FileMode
	envMode os.FileMode
}

// fakeCompose replaces the docker invocation and records what it was given.
func fakeCompose(t *testing.T, output string, failWith error) *[]composeCall {
	t.Helper()
	var calls []composeCall
	original := composeExec
	t.Cleanup(func() { composeExec = original })
	composeExec = func(_ context.Context, dir string, args []string) ([]byte, error) {
		call := composeCall{dir: dir, args: args}
		if raw, err := os.ReadFile(filepath.Join(dir, "docker-compose.yml")); err == nil {
			call.compose = string(raw)
		}
		if info, err := os.Stat(filepath.Join(dir, "docker-compose.yml")); err == nil {
			call.mode = info.Mode().Perm()
		}
		if raw, err := os.ReadFile(filepath.Join(dir, ".env")); err == nil {
			call.env = string(raw)
		}
		if info, err := os.Stat(filepath.Join(dir, ".env")); err == nil {
			call.envMode = info.Mode().Perm()
		}
		calls = append(calls, call)
		return []byte(output), failWith
	}
	return &calls
}

func composeRequest(t *testing.T, req ComposeRequest) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(req)
	require.NoError(t, err)
	return raw
}

const sampleCompose = "services:\n  web:\n    image: nginx:1.27\n"

func TestComposeUp_RunsInAPrivateDirectoryAndCleansUp(t *testing.T) {
	spokeHarness(t, &fakeDocker{})
	calls := fakeCompose(t, "Container shop-web-1  Started\nconnecting as hunter2hunter2\n", nil)

	out, err := serveComposeUp(context.Background(), composeRequest(t, ComposeRequest{Project: "shop", Compose: sampleCompose, Env: "DB_PASSWORD=hunter2hunter2\nPORT=80\n"}))
	require.NoError(t, err)
	require.Len(t, *calls, 1)
	call := (*calls)[0]

	assert.Equal(t, []string{"compose", "-p", "shop", "-f", filepath.Join(call.dir, "docker-compose.yml"), "up", "-d", "--remove-orphans"}, call.args)
	assert.Equal(t, sampleCompose, call.compose)
	assert.Equal(t, "DB_PASSWORD=hunter2hunter2\nPORT=80\n", call.env)
	assert.True(t, strings.HasPrefix(call.dir, os.TempDir()), "a private temporary directory")
	assert.NotContains(t, call.dir, "lighthouse-stacks", "never the persistent stack workspace")
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), call.mode)
		assert.Equal(t, os.FileMode(0o600), call.envMode, "the env file is readable by the owner only")
	}
	_, statErr := os.Stat(call.dir)
	assert.True(t, os.IsNotExist(statErr), "the directory, and the secrets in it, are removed afterwards")

	result := out.(ComposeResult)
	assert.Equal(t, "shop", result.Project)
	assert.Equal(t, "up", result.Action)
	assert.Contains(t, result.Output, "Started")
	assert.NotContains(t, result.Output, "hunter2hunter2", "env values are scrubbed from the output")

	spokeAuditLog.Lock()
	defer spokeAuditLog.Unlock()
	require.Len(t, spokeAuditLog.pending, 1)
	assert.Equal(t, "compose_up", spokeAuditLog.pending[0].Action)
	assert.Equal(t, "Success", spokeAuditLog.pending[0].Status)
	assert.Equal(t, "Compose:shop", spokeAuditLog.pending[0].Resource)
	assert.NotContains(t, spokeAuditLog.pending[0].Message, "hunter2")
}

func TestComposeUp_DownAndFailures(t *testing.T) {
	spokeHarness(t, &fakeDocker{})
	calls := fakeCompose(t, "network not found; password was s3cret-value", errors.New("exit status 1"))

	_, err := serveComposeUp(context.Background(), composeRequest(t, ComposeRequest{Project: "shop", Compose: sampleCompose, Env: "TOKEN=s3cret-value", Down: true}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "docker compose down failed")
	assert.NotContains(t, err.Error(), "s3cret-value", "a failing run does not leak the env file back to the hub")
	assert.Equal(t, "down", (*calls)[0].args[len((*calls)[0].args)-1])
	_, statErr := os.Stat((*calls)[0].dir)
	assert.True(t, os.IsNotExist(statErr), "cleanup also happens on failure")

	spokeAuditLog.Lock()
	defer spokeAuditLog.Unlock()
	assert.Equal(t, "compose_down", spokeAuditLog.pending[0].Action)
	assert.Equal(t, "Failed", spokeAuditLog.pending[0].Status)
}

func TestComposeUp_RejectsBadInputBeforeRunningAnything(t *testing.T) {
	spokeHarness(t, &fakeDocker{})
	calls := fakeCompose(t, "", nil)
	bad := []ComposeRequest{
		{Project: "", Compose: sampleCompose},
		{Project: "Shop", Compose: sampleCompose},
		{Project: "../etc", Compose: sampleCompose},
		{Project: "a b", Compose: sampleCompose},
		{Project: "-lead", Compose: sampleCompose},
		{Project: "x;rm -rf", Compose: sampleCompose},
		{Project: strings.Repeat("a", 64), Compose: sampleCompose},
		{Project: "shop", Compose: "   \n"},
		{Project: "shop", Compose: strings.Repeat("#", maxComposeBytes+1)},
		{Project: "shop", Compose: sampleCompose, Env: strings.Repeat("A=b\n", maxComposeEnvBytes)},
	}
	for _, req := range bad {
		_, err := serveComposeUp(context.Background(), composeRequest(t, req))
		assert.Error(t, err, "%+v", req.Project)
	}
	_, err := serveComposeUp(context.Background(), json.RawMessage(`"not an object"`))
	assert.Error(t, err)
	assert.Empty(t, *calls)

	for _, name := range []string{"shop", "shop-2", "a_b", "0shop", strings.Repeat("a", 63)} {
		_, err := serveComposeUp(context.Background(), composeRequest(t, ComposeRequest{Project: name, Compose: sampleCompose}))
		assert.NoError(t, err, name)
	}
}

func TestComposeUp_SpokePolicyApplies(t *testing.T) {
	spokeHarness(t, &fakeDocker{})
	calls := fakeCompose(t, "", nil)
	SetSpokePolicy(policyDenying("compose_up"), nil)

	_, err := serveComposeUp(context.Background(), composeRequest(t, ComposeRequest{Project: "shop", Compose: sampleCompose}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refused by spoke policy")
	assert.Empty(t, *calls)

	_, err = serveComposeUp(context.Background(), composeRequest(t, ComposeRequest{Project: "shop", Compose: sampleCompose, Down: true}))
	assert.NoError(t, err, "down is governed by its own toggle")
	assert.Len(t, *calls, 1)
}

func TestComposeUp_HubSideCapabilityAndRoundTrip(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	conn := &mockWSConn{}
	GlobalHub.Lock()
	GlobalHub.Spokes["edge-c"] = conn
	GlobalHub.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// A spoke that never announced compose_up is told so, clearly.
	_, err := ComposeUp(ctx, "edge-c", ComposeRequest{Project: "shop", Compose: sampleCompose})
	assert.ErrorIs(t, err, ErrComposeUnsupported)
	assert.Empty(t, conn.writes, "nothing is sent to a spoke that cannot do it")

	// Validation happens before the request leaves the hub.
	_, err = ComposeUp(ctx, "edge-c", ComposeRequest{Project: "BAD NAME", Compose: sampleCompose})
	assert.Error(t, err)
	assert.Empty(t, conn.writes)

	handleSpokeMessage("edge-c", []byte(`{"type":"capabilities","data":{"capabilities":["compose_up","actions"]}}`))
	var sent map[string]interface{}
	conn.onWrite = func(v interface{}) {
		sent = v.(map[string]interface{})
		response, _ := json.Marshal(RPCResponse{RequestID: sent["request_id"].(string), Data: json.RawMessage(`{"project":"shop","action":"up","output":"done"}`)})
		handleSpokeMessage("edge-c", mustEnvelope("response", response))
	}
	result, err := ComposeUp(ctx, "edge-c", ComposeRequest{Project: "shop", Compose: sampleCompose, Env: "A=b"})
	require.NoError(t, err)
	assert.Equal(t, ComposeResult{Project: "shop", Action: "up", Output: "done"}, result)
	assert.Equal(t, "compose_up", sent["action"])

	conn.onWrite = func(v interface{}) {
		response, _ := json.Marshal(RPCResponse{RequestID: v.(map[string]interface{})["request_id"].(string), Error: "docker compose up failed: boom"})
		handleSpokeMessage("edge-c", mustEnvelope("response", response))
	}
	_, err = ComposeUp(ctx, "edge-c", ComposeRequest{Project: "shop", Compose: sampleCompose})
	assert.EqualError(t, err, "docker compose up failed: boom")
}

func logStream(lines ...string) *http.Response {
	var buf bytes.Buffer
	for i, line := range lines {
		payload := []byte(line + "\n")
		stream := byte(1) // stdout; every other line comes from stderr
		if i%2 == 1 {
			stream = 2
		}
		header := []byte{stream, 0, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(header[4:], uint32(len(payload)))
		buf.Write(header)
		buf.Write(payload)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: nopCloser{&buf}}
}

type nopCloser struct{ *bytes.Buffer }

func (nopCloser) Close() error { return nil }

func numberedLines(n int) []string {
	lines := make([]string, n)
	for i := range lines {
		lines[i] = fmt.Sprintf("2026-01-01T00:00:%02d.000000000Z line %d", i%60, i)
	}
	return lines
}

func logsRequestJSON(t *testing.T, req logsRequest) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(req)
	require.NoError(t, err)
	return raw
}

func TestContainerLogsRPC_PageModeHonoursTailAndUntil(t *testing.T) {
	docker := &fakeDocker{logs: func(string, string) *http.Response { return logStream(numberedLines(4)...) }}
	spokeHarness(t, docker)

	out, err := serveContainerLogs(context.Background(), logsRequestJSON(t, logsRequest{ContainerID: "web", Tail: 4, Until: "2026-01-01T00:00:03Z"}))
	require.NoError(t, err)
	page := out.(logsPage)
	assert.Equal(t, numberedLines(4), page.Lines)
	assert.False(t, page.Truncated)

	last := docker.queries[len(docker.queries)-1]
	assert.Contains(t, last, "tail=4")
	assert.Contains(t, last, "until=1767225603", "the timestamp is passed on (Docker's client sends it as unix time)")
	assert.Contains(t, last, "timestamps=1")

	_, err = serveContainerLogs(context.Background(), logsRequestJSON(t, logsRequest{ContainerID: "web"}))
	require.NoError(t, err)
	assert.Contains(t, docker.queries[len(docker.queries)-1], "tail=100", "the default page is 100 lines")
	_, err = serveContainerLogs(context.Background(), logsRequestJSON(t, logsRequest{ContainerID: "web", Tail: 100000}))
	require.NoError(t, err)
	assert.Contains(t, docker.queries[len(docker.queries)-1], "tail=500", "a page is capped")

	for _, until := range []string{"yesterday", "2026-13-45", "1e9"} {
		_, err := serveContainerLogs(context.Background(), logsRequestJSON(t, logsRequest{ContainerID: "web", Until: until}))
		assert.Error(t, err, until)
	}
	out, err = serveContainerLogs(context.Background(), logsRequestJSON(t, logsRequest{ContainerID: "web", Until: "1767225600"}))
	require.NoError(t, err, "unix seconds are accepted like the local endpoint")
	assert.NotNil(t, out)
}

func TestContainerLogsRPC_CountAndDownload(t *testing.T) {
	var all []string
	docker := &fakeDocker{logs: func(string, string) *http.Response { return logStream(all...) }}
	spokeHarness(t, docker)

	all = numberedLines(7)
	out, err := serveContainerLogs(context.Background(), logsRequestJSON(t, logsRequest{ContainerID: "web", Mode: "count"}))
	require.NoError(t, err)
	assert.Equal(t, logsCount{Total: 7}, out.(logsCount))

	// A short log is returned whole and is not flagged.
	out, err = serveContainerLogs(context.Background(), logsRequestJSON(t, logsRequest{ContainerID: "web", Mode: "download"}))
	require.NoError(t, err)
	download := out.(logsDownload)
	assert.False(t, download.Truncated)
	assert.Equal(t, strings.Join(all, "\n")+"\n", string(download.Data))
	assert.Contains(t, docker.queries[len(docker.queries)-1], fmt.Sprintf("tail=%d", maxLogDownloadLines+1))

	// A log longer than the cap comes back as its newest lines, flagged as truncated.
	all = numberedLines(maxLogDownloadLines + 500)
	out, err = serveContainerLogs(context.Background(), logsRequestJSON(t, logsRequest{ContainerID: "web", Mode: "download", MaxBytes: 64 << 20}))
	require.NoError(t, err)
	download = out.(logsDownload)
	assert.True(t, download.Truncated, "partial data is never presented as complete")
	assert.Equal(t, maxLogDownloadLines, bytes.Count(download.Data, []byte("\n")))
	assert.True(t, bytes.HasSuffix(download.Data, []byte(all[len(all)-1]+"\n")), "the newest lines are kept")

	// The byte cap keeps whole lines too.
	all = numberedLines(200)
	out, err = serveContainerLogs(context.Background(), logsRequestJSON(t, logsRequest{ContainerID: "web", Mode: "download", MaxBytes: 1000}))
	require.NoError(t, err)
	download = out.(logsDownload)
	assert.True(t, download.Truncated)
	assert.LessOrEqual(t, len(download.Data), 1000)
	assert.True(t, bytes.HasPrefix(download.Data, []byte("2026-")), "never starts mid-line")

	// The hub's own message limit shrinks the cap (base64 grows the payload).
	setHubMaxMessageBytes(2000)
	t.Cleanup(func() { setHubMaxMessageBytes(0) })
	out, err = serveContainerLogs(context.Background(), logsRequestJSON(t, logsRequest{ContainerID: "web", Mode: "download", MaxBytes: 1 << 20}))
	require.NoError(t, err)
	assert.LessOrEqual(t, len(out.(logsDownload).Data), 1000)

	encoded, err := json.Marshal(out)
	require.NoError(t, err)
	var wire struct {
		Data string `json:"data"`
	}
	require.NoError(t, json.Unmarshal(encoded, &wire))
	assert.NotContains(t, wire.Data, " ", "bytes travel as base64, exactly")
}

func TestContainerLogsRPC_RejectsBadInput(t *testing.T) {
	docker := &fakeDocker{logs: func(string, string) *http.Response { return logStream("x") }}
	spokeHarness(t, docker)
	for _, id := range []string{"", "../etc/passwd", "web; rm -rf /", strings.Repeat("a", 129), "a b"} {
		_, err := serveContainerLogs(context.Background(), logsRequestJSON(t, logsRequest{ContainerID: id}))
		assert.Error(t, err, "%q", id)
	}
	_, err := serveContainerLogs(context.Background(), logsRequestJSON(t, logsRequest{ContainerID: "ghost"}))
	assert.EqualError(t, err, "container not found on this node")
	_, err = serveContainerLogs(context.Background(), json.RawMessage(`[1,2]`))
	assert.Error(t, err)
}

func TestContainerUpdateRPC(t *testing.T) {
	docker := &fakeDocker{}
	spokeHarness(t, docker)
	limitCache.Lock()
	limitCache.entries["web-full"] = limitEntry{cpu: 1, mem: 1, fetched: time.Now()}
	limitCache.Unlock()

	raw, _ := json.Marshal(containerUpdateRequest{ContainerID: "web", MemoryMB: 128, CPUShares: 512, NanoCPUs: 2_000_000_000, RestartPolicy: "on-failure"})
	out, err := serveContainerUpdate(context.Background(), raw)
	require.NoError(t, err)
	assert.Equal(t, []string{"no swap"}, out.(map[string]interface{})["warnings"])
	body := docker.bodies["POST /containers/web/update"]
	assert.Contains(t, body, `"Memory":134217728`)
	assert.Contains(t, body, `"CpuShares":512`)
	assert.Contains(t, body, `"NanoCpus":2000000000`)
	assert.Contains(t, body, `"on-failure"`)
	limitCache.Lock()
	assert.Empty(t, limitCache.entries, "the new limits are re-read")
	limitCache.Unlock()

	spokeAuditLog.Lock()
	assert.Equal(t, "update", spokeAuditLog.pending[len(spokeAuditLog.pending)-1].Action)
	assert.Equal(t, "Success", spokeAuditLog.pending[len(spokeAuditLog.pending)-1].Status)
	spokeAuditLog.Unlock()

	for name, req := range map[string]containerUpdateRequest{
		"negative memory":     {ContainerID: "web", MemoryMB: -1},
		"absurd memory":       {ContainerID: "web", MemoryMB: maxUpdateMemoryMB + 1},
		"absurd cpu":          {ContainerID: "web", NanoCPUs: maxUpdateNanoCPUs + 1},
		"negative shares":     {ContainerID: "web", CPUShares: -5},
		"bad restart policy":  {ContainerID: "web", RestartPolicy: "sometimes"},
		"hostile container":   {ContainerID: "../web", MemoryMB: 64},
		"empty container":     {MemoryMB: 64},
		"overflowing swap mb": {ContainerID: "web", MemorySwapMB: 1 << 60},
	} {
		raw, _ := json.Marshal(req)
		_, err := serveContainerUpdate(context.Background(), raw)
		assert.Error(t, err, name)
	}
	assert.Len(t, docker.calls, 1, "invalid requests never reach Docker")
}

func TestStatsStream_RelaysSamplesAndEnds(t *testing.T) {
	docker := &fakeDocker{stats: `{"cpu_stats":{"cpu_usage":{"total_usage":1}}}` + "\n" + `{"cpu_stats":{"cpu_usage":{"total_usage":2}}}` + "\n"}
	wire := spokeHarness(t, docker)

	handleStatsStream("stats-1", "web")
	outputs := messagesOfType(wire, "log_output")
	require.Len(t, outputs, 2)
	var first logStreamMessage
	require.NoError(t, json.Unmarshal(outputs[0].Data, &first))
	assert.Equal(t, "stats-1", first.StreamID)
	assert.True(t, strings.HasSuffix(first.Data, "\n"), "one JSON document per line, like docker stats")
	assert.JSONEq(t, `{"cpu_stats":{"cpu_usage":{"total_usage":1}}}`, strings.TrimSpace(first.Data))
	assert.Len(t, messagesOfType(wire, "log_end"), 1)
	activeLogStreams.Lock()
	assert.Empty(t, activeLogStreams.cancels, "the stream is deregistered when it ends")
	activeLogStreams.Unlock()

	handleStatsStream("", "web")
	handleStatsStream("s", "")
	assert.Len(t, messagesOfType(wire, "log_end"), 1)
}

func TestStatsStream_IsBoundedAndCancellable(t *testing.T) {
	wire := spokeHarness(t, &fakeDocker{})
	activeLogStreams.Lock()
	for i := 0; i < maxConcurrentStreams; i++ {
		activeLogStreams.cancels[fmt.Sprintf("busy-%d", i)] = func() {}
	}
	activeLogStreams.Unlock()
	t.Cleanup(func() {
		activeLogStreams.Lock()
		activeLogStreams.cancels = map[string]context.CancelFunc{}
		activeLogStreams.Unlock()
	})
	handleStatsStream("one-too-many", "web")
	require.Len(t, messagesOfType(wire, "log_error"), 1)
	assert.Contains(t, string(messagesOfType(wire, "log_error")[0].Data), "Too many")
	assert.Len(t, messagesOfType(wire, "log_end"), 1)
}

func TestLiveStatsPush_NeedsAHubThatUnderstandsItAndBoundsInspects(t *testing.T) {
	docker := &fakeDocker{}
	wire := spokeHarness(t, docker)
	clearLimitCache()
	t.Cleanup(func() { SetLiveStatsSource(nil); clearLimitCache() })

	samples := []LiveStatSample{{ID: "web", CPU: 12.5, Memory: 1000, NetRx: 5, DiskWrite: 9}}
	for i := 0; i < 40; i++ {
		samples = append(samples, LiveStatSample{ID: fmt.Sprintf("gone-%d", i), CPU: 1})
	}
	SetLiveStatsSource(func() []LiveStatSample { return samples })

	pushLiveStats(context.Background())
	assert.Empty(t, messagesOfType(wire, "live_stats"), "an older hub never sees the new message type")

	handleHubMessage([]byte(`{"type":"hello","data":{"capabilities":["live_stats"]}}`))
	pushLiveStats(context.Background())
	pushes := messagesOfType(wire, "live_stats")
	require.Len(t, pushes, 1)
	var batch struct {
		Items []liveStatItem `json:"items"`
	}
	require.NoError(t, json.Unmarshal(pushes[0].Data, &batch))
	require.Len(t, batch.Items, len(samples))
	assert.Equal(t, "web", batch.Items[0].ID)
	assert.Equal(t, 12.5, batch.Items[0].CPU)
	assert.Equal(t, 1.5, batch.Items[0].CPULimit, "limits come from inspecting the container")
	assert.EqualValues(t, 268435456, batch.Items[0].MemLimit)
	assert.EqualValues(t, 9, batch.Items[0].Write)
	assert.LessOrEqual(t, docker.inspects, maxLimitInspectsPerPush, "a push never turns into hundreds of inspects")

	before := docker.inspects
	pushLiveStats(context.Background())
	assert.LessOrEqual(t, docker.inspects-before, maxLimitInspectsPerPush)
	web := 0
	for _, q := range docker.queries {
		if strings.Contains(q, "/containers/web/json") {
			web++
		}
	}
	assert.Equal(t, 1, web, "a known container is not inspected again within the TTL")

	SetLiveStatsSource(nil)
	wire.sent = nil
	pushLiveStats(context.Background())
	assert.Empty(t, messagesOfType(wire, "live_stats"))
}

func TestRunLiveStats_StopsWithTheConnection(t *testing.T) {
	wire := spokeHarness(t, &fakeDocker{})
	original := liveStatsInterval
	liveStatsInterval = 10 * time.Millisecond
	t.Cleanup(func() { liveStatsInterval = original; SetLiveStatsSource(nil) })
	handleHubMessage([]byte(`{"type":"hello","data":{"capabilities":["live_stats"]}}`))
	SetLiveStatsSource(func() []LiveStatSample { return []LiveStatSample{{ID: "web"}} })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); runLiveStats(ctx) }()
	assert.Eventually(t, func() bool { spokeWriteMu.Lock(); defer spokeWriteMu.Unlock(); return len(wire.sent) >= 2 }, 3*time.Second, 5*time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the live stats loop must stop with its context")
	}
}
