package cluster

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

// sinkConn is a browser connection the test controls: writes can be made to
// block until released, like a TCP connection whose window is full.
type sinkConn struct {
	mu      sync.Mutex
	frames  []string
	closed  bool
	release chan struct{} // writes block until this is closed (nil: never block)
}

func (c *sinkConn) ReadMessage() (int, []byte, error) { return 0, nil, fmt.Errorf("not used") }
func (c *sinkConn) WriteJSON(interface{}) error       { return nil }
func (c *sinkConn) WriteMessage(_ int, data []byte) error {
	if c.release != nil {
		<-c.release
	}
	c.mu.Lock()
	c.frames = append(c.frames, string(data))
	c.mu.Unlock()
	return nil
}
func (c *sinkConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}
func (c *sinkConn) state() (frames []string, closed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.frames...), c.closed
}

func shortSyncWait(t *testing.T) {
	t.Helper()
	original := sinkSyncWait
	sinkSyncWait = 10 * time.Millisecond
	t.Cleanup(func() { sinkSyncWait = original })
}

func TestStreamSink_DeliversInOrder(t *testing.T) {
	conn := &sinkConn{}
	sink := newStreamSink(conn)
	for i := 0; i < 200; i++ {
		require.NoError(t, sink.WriteMessage(websocket.TextMessage, []byte(fmt.Sprintf("line %d", i))))
	}
	assert.Eventually(t, func() bool { frames, _ := conn.state(); return len(frames) == 200 }, 3*time.Second, 5*time.Millisecond)
	frames, _ := conn.state()
	for i, frame := range frames {
		require.Equal(t, fmt.Sprintf("line %d", i), frame)
	}
}

func TestStreamSink_SlowConsumerCannotStallTheSender(t *testing.T) {
	shortSyncWait(t)
	conn := &sinkConn{release: make(chan struct{})}
	defer close(conn.release)
	sink := newStreamSink(conn)

	start := time.Now()
	var sendErr error
	for i := 0; i < maxQueuedFrames+20 && sendErr == nil; i++ {
		sendErr = sink.WriteMessage(websocket.TextMessage, []byte("log line"))
	}
	assert.ErrorIs(t, sendErr, errSlowConsumer)
	assert.Less(t, time.Since(start), 2*time.Second, "the sender is never held up by a consumer that stopped reading")
	_, closed := conn.state()
	assert.True(t, closed, "a consumer that falls too far behind is cut off")
	assert.ErrorIs(t, sink.WriteMessage(websocket.TextMessage, []byte("more")), errSinkClosed)
}

func TestStreamSink_QueueIsBoundedInBytes(t *testing.T) {
	shortSyncWait(t)
	conn := &sinkConn{release: make(chan struct{})}
	defer close(conn.release)
	sink := newStreamSink(conn)
	big := make([]byte, 1500<<10)
	require.NoError(t, sink.WriteMessage(websocket.TextMessage, big)) // taken by the writer, now blocked
	require.NoError(t, sink.WriteMessage(websocket.TextMessage, big)) // queued
	assert.ErrorIs(t, sink.WriteMessage(websocket.TextMessage, big), errSlowConsumer)
	_, closed := conn.state()
	assert.True(t, closed)
}

func TestStreamSink_CloseAfterFlushDeliversPendingOutputFirst(t *testing.T) {
	shortSyncWait(t)
	conn := &sinkConn{release: make(chan struct{})}
	sink := newStreamSink(conn)
	for _, line := range []string{"one", "two", "three"} {
		require.NoError(t, sink.WriteMessage(websocket.TextMessage, []byte(line)))
	}
	sink.CloseAfterFlush()
	_, closed := conn.state()
	assert.False(t, closed, "pending output is still waiting to be written")
	assert.ErrorIs(t, sink.WriteMessage(websocket.TextMessage, []byte("late")), errSinkClosed)

	close(conn.release)
	assert.Eventually(t, func() bool { _, closed := conn.state(); return closed }, 3*time.Second, 5*time.Millisecond)
	frames, _ := conn.state()
	assert.Equal(t, []string{"one", "two", "three"}, frames)
}

func TestStreamSink_DetachLeavesTheConnectionToItsOwner(t *testing.T) {
	conn := &sinkConn{}
	sink := newStreamSink(conn)
	sink.detach()
	assert.ErrorIs(t, sink.WriteMessage(websocket.TextMessage, []byte("x")), errSinkClosed)
	assert.NoError(t, sink.Close())
	_, closed := conn.state()
	assert.False(t, closed, "once released, closing the connection is its handler's job")

	other := &sinkConn{}
	live := newStreamSink(other)
	assert.NoError(t, live.Close())
	_, closed = other.state()
	assert.True(t, closed, "a stream that is still registered is closed outright, dropping anything queued")
	assert.Same(t, WSConn(sink), wrapSink(sink), "wrapping is idempotent")
	assert.Nil(t, wrapSink(nil))
}

func TestHub_SlowBrowserStreamCannotWedgeTheSpokeLoop(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	shortSyncWait(t)
	spoke := &mockWSConn{}
	GlobalHub.Lock()
	GlobalHub.Spokes["slow-node"] = spoke
	GlobalHub.Unlock()
	browser := &sinkConn{release: make(chan struct{})}
	defer close(browser.release)
	RegisterLogStream("slow-stream", browser)
	require.NoError(t, SendLogStart("slow-node", "slow-stream", "c1"))

	start := time.Now()
	for i := 0; i < maxQueuedFrames+100; i++ {
		handleSpokeMessage("slow-node", mustEnvelope("log_output", []byte(`{"stream_id":"slow-stream","data":"chatty output"}`)))
	}
	// The same read loop keeps serving everything else the node sends.
	handleSpokeMessage("slow-node", []byte(`{"type":"containers","data":[{"ID":"still-alive"}]}`))
	assert.Less(t, time.Since(start), 3*time.Second)
	assert.Len(t, GlobalHub.SpokeContainers["slow-node"], 1)
	_, closed := browser.state()
	assert.True(t, closed)
}

func TestHub_StreamEndFlushesThenClosesAndUnregisters(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	browser := &sinkConn{}
	RegisterExecStream("exec-1", browser)
	handleSpokeMessage("n1", mustEnvelope("exec_output", []byte(`{"exec_id":"exec-1","data":"$ ls\r\n"}`)))
	handleSpokeMessage("n1", mustEnvelope("exec_end", []byte(`{"exec_id":"exec-1"}`)))
	assert.Eventually(t, func() bool { _, closed := browser.state(); return closed }, 3*time.Second, 5*time.Millisecond)
	frames, _ := browser.state()
	assert.Equal(t, []string{"$ ls\r\n"}, frames)
	GlobalHub.RLock()
	_, registered := GlobalHub.ExecStreams["exec-1"]
	GlobalHub.RUnlock()
	assert.False(t, registered)
}

func inventoryOf(ids ...string) []map[string]interface{} {
	items := make([]map[string]interface{}, 0, len(ids))
	for _, id := range ids {
		items = append(items, map[string]interface{}{"ID": id, "Names": []interface{}{"/" + id[:min(len(id), 6)]}, "Image": "img-" + id[:min(len(id), 4)], "State": "running"})
	}
	return items
}

func TestResolveSpokeContainer_ExactIDsAndUnambiguousPrefixes(t *testing.T) {
	freshHub(t)
	idA := strings.Repeat("a", 12) + strings.Repeat("1", 52)
	idA2 := strings.Repeat("a", 12) + strings.Repeat("2", 52) // same 12-char prefix on another node
	idB := strings.Repeat("b", 12) + strings.Repeat("3", 52)
	GlobalHub.Lock()
	GlobalHub.SpokeContainers["node-a"] = inventoryOf(idA, idB)
	GlobalHub.SpokeContainers["node-b"] = inventoryOf(idA2)
	GlobalHub.Unlock()

	got, err := ResolveSpokeContainer(idB)
	require.NoError(t, err)
	assert.Equal(t, "node-a", got.NodeID)
	assert.Equal(t, idB, got.ID)

	got, err = ResolveSpokeContainer(strings.Repeat("b", 12))
	require.NoError(t, err, "Docker's 12-character short id resolves when it is unique")
	assert.Equal(t, idB, got.ID)

	_, err = ResolveSpokeContainer(strings.Repeat("a", 12))
	assert.ErrorIs(t, err, ErrContainerAmbiguous, "a prefix shared by two containers resolves to neither")
	_, _, _, found := FindSpokeContainer(strings.Repeat("a", 12))
	assert.False(t, found)

	got, err = ResolveSpokeContainer(idA2)
	require.NoError(t, err, "the full id disambiguates")
	assert.Equal(t, "node-b", got.NodeID)

	for _, ref := range []string{"", "a", "aa", strings.Repeat("b", 11), strings.ToUpper(strings.Repeat("b", 12)), idB + "ff", "bbbbbbbbbbbbX", "../" + idB[:20]} {
		_, err := ResolveSpokeContainer(ref)
		assert.ErrorIs(t, err, ErrContainerNotFound, "%q must not route anywhere", ref)
	}
}

func TestResolveSpokeContainer_ShortExactIDsAndHostileInventories(t *testing.T) {
	freshHub(t)
	GlobalHub.Lock()
	GlobalHub.SpokeContainers["legacy"] = []map[string]interface{}{{"ID": "abc123", "Names": []interface{}{"/web"}, "Image": "nginx"}}
	// A hostile spoke reports one-character ids hoping to capture requests that
	// were meant for other containers.
	GlobalHub.SpokeContainers["hostile"] = []map[string]interface{}{{"ID": "a"}, {"ID": "b"}, {"ID": "abc"}}
	GlobalHub.Unlock()

	node, name, image, found := FindSpokeContainer("abc123")
	assert.True(t, found, "an exact id of any length still routes (compatibility)")
	assert.Equal(t, "legacy", node)
	assert.Equal(t, "web", name)
	assert.Equal(t, "nginx", image)

	for _, ref := range []string{"abc123def456789", "abcdef012345", "ab", "abc1"} {
		_, _, _, found := FindSpokeContainer(ref)
		assert.False(t, found, "%q must not be captured by the one-character ids", ref)
	}

	// The same exact id on two nodes is ambiguous, not "whichever is iterated first".
	GlobalHub.Lock()
	GlobalHub.SpokeContainers["dup"] = []map[string]interface{}{{"ID": "abc123"}}
	GlobalHub.Unlock()
	_, err := ResolveSpokeContainer("abc123")
	assert.ErrorIs(t, err, ErrContainerAmbiguous)

	// Resolving within one node only sees that node's containers.
	match, ok := resolveNodeContainer("dup", "abc123")
	assert.True(t, ok)
	assert.Equal(t, "dup", match.NodeID)
	_, ok = resolveNodeContainer("hostile", "abc123")
	assert.False(t, ok)
}

type alertCapture struct {
	mu     sync.Mutex
	system []string
	ctr    []string
}

func captureAlerts(t *testing.T) *alertCapture {
	t.Helper()
	c := &alertCapture{}
	originalSystem, originalContainer := triggerSystemAlert, triggerContainerAlert
	triggerSystemAlert = func(eventType, details string) {
		c.mu.Lock()
		c.system = append(c.system, eventType+": "+details)
		c.mu.Unlock()
	}
	triggerContainerAlert = func(eventType, name, details string) {
		c.mu.Lock()
		c.ctr = append(c.ctr, eventType+"|"+name+"|"+details)
		c.mu.Unlock()
	}
	t.Cleanup(func() { triggerSystemAlert, triggerContainerAlert = originalSystem, originalContainer })
	return c
}

func TestHub_ScanResultsAreBoundToTheSendingNode(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	alertsSeen := captureAlerts(t)
	idA := strings.Repeat("a", 12) + strings.Repeat("1", 52)
	GlobalHub.Lock()
	GlobalHub.SpokeContainers["node-a"] = []map[string]interface{}{
		{"ID": idA, "Names": []interface{}{"/real-name"}, "Image": "nginx:1"},
		{"ID": strings.Repeat("c", 64), "Names": []interface{}{"/other"}, "Image": "redis:7"},
	}
	GlobalHub.SpokeContainers["node-b"] = []map[string]interface{}{{"ID": strings.Repeat("d", 64), "Image": "postgres:16"}}
	GlobalHub.Unlock()

	critical := `{"Results":[{"Severity":"CRITICAL"}]}`
	scan := func(node, container, image, claimedName string) {
		raw, _ := json.Marshal(map[string]interface{}{"type": "scan_result", "data": map[string]interface{}{
			"container_id": container, "container_name": claimedName, "image": image, "result": json.RawMessage(critical),
		}})
		handleSpokeMessage(node, raw)
	}
	stored := func(image string) int64 {
		var n int64
		db.GormDB.Model(&db.ImageScanResult{}).Where("image = ?", image).Count(&n)
		return n
	}

	scan("node-a", idA[:12], "nginx:1", "spoofed-name")
	assert.EqualValues(t, 1, stored("nginx:1"), "a node's scan of its own container is stored")
	require.Len(t, alertsSeen.ctr, 1)
	assert.Contains(t, alertsSeen.ctr[0], "|real-name|", "the alert names the container the hub knows, not the one the spoke claims")

	scan("node-b", idA, "nginx:1", "x") // node-b does not report that container
	scan("node-a", strings.Repeat("e", 64), "nginx:1", "x")
	scan("node-a", idA, "evil:latest", "x") // an image node-a does not run
	scan("node-a", "a", "nginx:1", "x")
	assert.EqualValues(t, 1, stored("nginx:1"), "scan results for containers or images the node does not report are dropped")
	assert.EqualValues(t, 0, stored("evil:latest"))

	scan("node-a", idA, "redis:7", "x") // another image the same node runs
	assert.EqualValues(t, 1, stored("redis:7"))

	huge := json.RawMessage(`"` + strings.Repeat("x", maxScanResultBytes) + `"`)
	raw, _ := json.Marshal(map[string]interface{}{"type": "scan_result", "data": map[string]interface{}{"container_id": idA, "image": "nginx:1", "result": huge}})
	handleSpokeMessage("node-a", raw)
	assert.EqualValues(t, 1, stored("nginx:1"), "an oversized result is ignored")

	// Hub-side alerts about a node in maintenance are suppressed.
	registryNoteConnect("node-a", "10.0.0.1", spokeAuth{method: AuthShared})
	_, err := UpdateNode("node-a", NodePatch{Maintenance: boolPtr(true)})
	require.NoError(t, err)
	before := len(alertsSeen.ctr)
	scan("node-a", idA, "nginx:1", "x")
	assert.Len(t, alertsSeen.ctr, before)
	handleSpokeMessage("node-a", []byte(`{"type":"command_result","data":{"action":"restart","container_id":"c1","status":"failed","error":"boom"}}`))
	assert.Empty(t, alertsSeen.system, "no alert while the node is in maintenance")
	_, err = UpdateNode("node-a", NodePatch{Maintenance: boolPtr(false)})
	require.NoError(t, err)
	handleSpokeMessage("node-a", []byte(`{"type":"command_result","data":{"action":"restart","container_id":"c1","status":"failed","error":"boom"}}`))
	require.Len(t, alertsSeen.system, 1)
	assert.Contains(t, alertsSeen.system[0], "spoke_command_failed")
}

func boolPtr(b bool) *bool { return &b }
