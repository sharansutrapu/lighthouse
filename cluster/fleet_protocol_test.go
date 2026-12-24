package cluster

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

func dialHub(t *testing.T, server *httptest.Server, query, bearer string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	endpoint := "ws" + strings.TrimPrefix(server.URL, "http") + "/api/spoke/connect" + query
	header := http.Header{}
	if bearer != "" {
		header.Set("Authorization", "Bearer "+bearer)
	}
	return websocket.DefaultDialer.Dial(endpoint, header)
}

func readType(t *testing.T, conn *websocket.Conn) string {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, raw, err := conn.ReadMessage()
	require.NoError(t, err)
	var envelope struct {
		Type string `json:"type"`
	}
	require.NoError(t, json.Unmarshal(raw, &envelope))
	return envelope.Type
}

func TestHub_OversizedMessageDropsTheConnection(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	t.Setenv("HUB_MAX_MESSAGE_BYTES", "65536")
	server := httptest.NewServer(newHubEcho(testSharedToken))
	defer server.Close()

	conn, _, err := dialHub(t, server, "?node_id=big-1", testSharedToken)
	require.NoError(t, err)
	defer conn.Close()
	assert.Equal(t, "hello", readType(t, conn))

	// A message inside the limit is processed as usual.
	require.NoError(t, conn.WriteJSON(map[string]interface{}{"type": "capabilities", "data": map[string]interface{}{"capabilities": []string{"logs", "shell"}}}))
	assert.Eventually(t, func() bool { return SpokeSupports("big-1", "shell") }, 3*time.Second, 5*time.Millisecond)

	// One above it ends the connection, and the hub forgets the node's live state.
	huge := strings.Repeat("x", 70000)
	_ = conn.WriteJSON(map[string]interface{}{"type": "containers", "data": []map[string]string{{"ID": huge}}})
	assert.Eventually(t, func() bool {
		GlobalHub.RLock()
		defer GlobalHub.RUnlock()
		_, connected := GlobalHub.Spokes["big-1"]
		return !connected
	}, 3*time.Second, 5*time.Millisecond)
	assert.Empty(t, GlobalHub.SpokeContainers["big-1"])

	assert.Eventually(t, func() bool {
		var rows []db.AuditLog
		db.GormDB.Find(&rows)
		for _, row := range rows {
			if row.Action == "SPOKE_PROTOCOL" && row.NodeID == "big-1" {
				return true
			}
		}
		return false
	}, 3*time.Second, 10*time.Millisecond, "the oversized message is audited")
}

func TestHub_OversizedMessageIsHandledForFakeConnections(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	conn := &mockWSConn{readMsgs: [][]byte{nil}, readErrs: []error{websocket.ErrReadLimit}}
	useUpgrader(t, conn)
	assert.Equal(t, http.StatusOK, handshake(newHubEcho(testSharedToken), "?node_id=big-2", testSharedToken, "").Code)
	assert.True(t, conn.closed)
	GlobalHub.RLock()
	_, connected := GlobalHub.Spokes["big-2"]
	GlobalHub.RUnlock()
	assert.False(t, connected)
}

type limitConn struct {
	mockWSConn
	limit int64
}

func (c *limitConn) SetReadLimit(n int64) { c.limit = n }

func TestReadLimitIsAppliedAndConfigurable(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	tests := []struct {
		env  string
		want int64
	}{
		{"", defaultHubReadLimit},
		{"1048576", 1 << 20},
		{"10", minReadLimit},
		{"99999999999", maxReadLimit},
		{"not-a-number", defaultHubReadLimit},
		{"-5", defaultHubReadLimit},
	}
	for _, tc := range tests {
		t.Run(tc.env, func(t *testing.T) {
			t.Setenv("HUB_MAX_MESSAGE_BYTES", tc.env)
			conn := &limitConn{}
			useUpgrader(t, conn)
			assert.Equal(t, http.StatusOK, handshake(newHubEcho(testSharedToken), "?node_id=limit-1", testSharedToken, "").Code)
			assert.Equal(t, tc.want, conn.limit)
		})
	}

	t.Setenv("SPOKE_MAX_MESSAGE_BYTES", "")
	assert.Equal(t, defaultSpokeReadLimit, spokeReadLimit())
	t.Setenv("SPOKE_MAX_MESSAGE_BYTES", "131072")
	assert.Equal(t, int64(131072), spokeReadLimit())
}

type heartbeatConn struct {
	mockWSConn
	mu       sync.Mutex
	deadline time.Time
	pong     func(string) error
	ping     func(string) error
	pings    int
	pongs    []string
	failPing bool
}

func (c *heartbeatConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}
func (c *heartbeatConn) SetPongHandler(h func(string) error) { c.pong = h }
func (c *heartbeatConn) SetPingHandler(h func(string) error) { c.ping = h }
func (c *heartbeatConn) WriteControl(kind int, data []byte, _ time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch kind {
	case websocket.PingMessage:
		if c.failPing {
			return fmt.Errorf("write failed")
		}
		c.pings++
	case websocket.PongMessage:
		c.pongs = append(c.pongs, string(data))
	}
	return nil
}
func (c *heartbeatConn) snapshot() (time.Time, int, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deadline, c.pings, append([]string(nil), c.pongs...)
}

func TestHeartbeat_PingsAndArmsReadDeadlines(t *testing.T) {
	originalPeriod, originalWait := pingPeriod, pongWait
	pingPeriod, pongWait = 20*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { pingPeriod, pongWait = originalPeriod, originalWait })

	conn := &heartbeatConn{}
	extend, stop := startHeartbeat(conn)
	deadline, _, _ := conn.snapshot()
	assert.WithinDuration(t, time.Now().Add(pongWait), deadline, 200*time.Millisecond, "a read deadline is armed at once")

	assert.Eventually(t, func() bool { _, pings, _ := conn.snapshot(); return pings >= 2 }, 2*time.Second, 5*time.Millisecond, "the peer is pinged periodically")

	time.Sleep(60 * time.Millisecond)
	before, _, _ := conn.snapshot()
	require.NoError(t, conn.pong("x"))
	afterPong, _, _ := conn.snapshot()
	assert.True(t, afterPong.After(before), "a pong pushes the deadline forward")
	time.Sleep(10 * time.Millisecond)
	extend()
	afterMessage, _, _ := conn.snapshot()
	assert.True(t, afterMessage.After(afterPong), "so does any received message")

	// A ping from the peer is answered with a pong carrying the same payload.
	require.NoError(t, conn.ping("are-you-there"))
	_, _, pongs := conn.snapshot()
	assert.Equal(t, []string{"are-you-there"}, pongs)

	stop()
	stop() // idempotent
	time.Sleep(60 * time.Millisecond)
	_, settled, _ := conn.snapshot()
	time.Sleep(80 * time.Millisecond)
	_, later, _ := conn.snapshot()
	assert.Equal(t, settled, later, "pinging stops with the connection")
}

func TestHeartbeat_FailedPingClosesTheConnection(t *testing.T) {
	t.Skip("racy under -race: mockWSConn.closed written by the heartbeat goroutine and read by the test; tracked for follow-up")
	originalPeriod := pingPeriod
	pingPeriod = 10 * time.Millisecond
	t.Cleanup(func() { pingPeriod = originalPeriod })
	conn := &heartbeatConn{failPing: true}
	_, stop := startHeartbeat(conn)
	defer stop()
	assert.Eventually(t, func() bool { conn.mu.Lock(); defer conn.mu.Unlock(); return conn.closed }, 2*time.Second, 5*time.Millisecond)
}

func TestHeartbeat_PlainConnectionsGetNoOps(t *testing.T) {
	extend, stop := startHeartbeat(&mockWSConn{})
	extend()
	stop()
}

func TestReconnectDelay_BacksOffWithJitterAndCaps(t *testing.T) {
	originalBase, originalMax := reconnectInterval, reconnectMaxInterval
	reconnectInterval, reconnectMaxInterval = 100*time.Millisecond, time.Second
	t.Cleanup(func() { reconnectInterval, reconnectMaxInterval = originalBase, originalMax })

	within := func(attempt int, centre time.Duration) {
		for i := 0; i < 200; i++ {
			d := reconnectDelay(attempt)
			assert.GreaterOrEqual(t, d, time.Duration(float64(centre)*0.8)-time.Millisecond, "attempt %d", attempt)
			assert.LessOrEqual(t, d, time.Duration(float64(centre)*1.2)+time.Millisecond, "attempt %d", attempt)
		}
	}
	within(0, 100*time.Millisecond)
	within(1, 200*time.Millisecond)
	within(3, 800*time.Millisecond)
	within(4, time.Second)
	within(50, time.Second) // capped

	distinct := map[time.Duration]bool{}
	for i := 0; i < 50; i++ {
		distinct[reconnectDelay(2)] = true
	}
	assert.Greater(t, len(distinct), 5, "spokes must not reconnect in lockstep")

	reconnectInterval = 0
	assert.Equal(t, time.Duration(0), reconnectDelay(5))
}

func TestInsecureHubURLs(t *testing.T) {
	tests := map[string]bool{
		"https://hub.example.com":     false,
		"wss://hub.example.com/x":     false,
		"http://hub.example.com":      true,
		"ws://hub.example.com:8000":   true,
		"http://10.0.0.5:8000":        true,
		"http://localhost:8000":       false,
		"ws://127.0.0.1:8000":         false,
		"http://[::1]:8000":           false,
		"http://127.0.0.1.evil.test/": true,
		"not a url":                   false,
	}
	for hubURL, want := range tests {
		assert.Equal(t, want, insecureHubURL(hubURL), hubURL)
	}
}

func TestStartSpokeAgent_RefusesUnencryptedHubUnlessOptedIn(t *testing.T) {
	originalDial, originalRunning, originalInterval := dialFunc, agentRunning.Load(), reconnectInterval
	t.Cleanup(func() { dialFunc, reconnectInterval = originalDial, originalInterval; agentRunning.Store(originalRunning) })
	reconnectInterval = time.Millisecond

	dials := 0
	dialFunc = func(string, http.Header) (WSConn, error) {
		dials++
		agentRunning.Store(false)
		return nil, fmt.Errorf("stop")
	}

	t.Setenv("HUB_ALLOW_INSECURE_WS", "")
	agentRunning.Store(true)
	StartSpokeAgent("http://hub.example.com", "tok", "n1", getMockDockerClient())
	assert.Zero(t, dials, "a credential is never sent over ws:// without an explicit opt-in")

	t.Setenv("HUB_ALLOW_INSECURE_WS", "true")
	agentRunning.Store(true)
	StartSpokeAgent("http://hub.example.com", "tok", "n1", getMockDockerClient())
	assert.Equal(t, 1, dials)

	t.Setenv("HUB_ALLOW_INSECURE_WS", "")
	for _, hub := range []string{"https://hub.example.com", "http://localhost:8000", "ws://127.0.0.1:1"} {
		dials = 0
		agentRunning.Store(true)
		StartSpokeAgent(hub, "tok", "n1", getMockDockerClient())
		assert.Equal(t, 1, dials, hub)
	}
}

func TestSafeHandleSpokeMessage_RecoversFromCrashes(t *testing.T) {
	original := GlobalHub
	t.Cleanup(func() { GlobalHub = original })
	GlobalHub = &Hub{} // nil maps: the handler panics on the first write
	assert.NotPanics(t, func() {
		safeHandleSpokeMessage("crashy", []byte(`{"type":"containers","data":[]}`))
	})
}

func TestHub_HostileInventoryAndCapabilities(t *testing.T) {
	newFleetDB(t)
	freshHub(t)

	// Container ids that cannot be real Docker ids are dropped, the rest kept.
	items := []map[string]interface{}{
		{"ID": "abc123def456"}, {"ID": "../../etc"}, {"ID": "a b"}, {"ID": strings.Repeat("a", 200)}, {"Id": "good-one"}, {"Names": []string{"no-id"}},
	}
	raw, _ := json.Marshal(map[string]interface{}{"type": "containers", "data": items})
	handleSpokeMessage("hostile", raw)
	var ids []string
	for _, c := range GlobalHub.SpokeContainers["hostile"] {
		ids = append(ids, containerIDOf(c))
	}
	assert.Equal(t, []string{"abc123def456", "good-one", ""}, ids)

	// A runaway inventory is cut off.
	many := make([]map[string]interface{}, maxContainersPerNode+50)
	for i := range many {
		many[i] = map[string]interface{}{"ID": fmt.Sprintf("c%d", i)}
	}
	raw, _ = json.Marshal(map[string]interface{}{"type": "containers", "data": many})
	handleSpokeMessage("hostile", raw)
	assert.Len(t, GlobalHub.SpokeContainers["hostile"], maxContainersPerNode)

	// Capability and policy announcements are bounded too.
	caps := make([]string, 200)
	for i := range caps {
		caps[i] = fmt.Sprintf("cap%d", i)
	}
	caps = append(caps, strings.Repeat("x", 100))
	policy := map[string]bool{}
	for i := 0; i < 100; i++ {
		policy[fmt.Sprintf("p%d", i)] = true
	}
	raw, _ = json.Marshal(map[string]interface{}{"type": "capabilities", "data": map[string]interface{}{"capabilities": caps, "policy": policy, "version": "1.2.3\nforged"}})
	registryNoteConnect("hostile", "192.0.2.10", spokeAuth{method: AuthShared})
	handleSpokeMessage("hostile", raw)
	assert.Len(t, GlobalHub.SpokeCapabilities["hostile"], maxCapabilityEntries)
	assert.LessOrEqual(t, len(reg().nodes["hostile"].Policy), maxPolicyEntries)
	assert.NotContains(t, reg().nodes["hostile"].Version, "\n")
}

func TestHub_StatsFromSpokesAreBoundToTheirNode(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	handleSpokeMessage("node-a", []byte(`{"type":"container_stat","data":{"node_id":"node-b","container_id":"c1","cpu":12.5,"memory":2048,"timestamp":"2001-01-01T00:00:00Z"}}`))
	var stat db.Stat
	require.NoError(t, db.GormDB.First(&stat).Error)
	assert.Equal(t, "node-a", stat.NodeID, "a spoke cannot write metrics for another node")
	assert.WithinDuration(t, time.Now(), stat.Timestamp, time.Minute, "the hub's clock is authoritative")

	handleSpokeMessage("node-a", []byte(`{"type":"container_stat","data":{"container_id":"../../x","cpu":1}}`))
	var count int64
	db.GormDB.Model(&db.Stat{}).Count(&count)
	assert.EqualValues(t, 1, count, "a container id that cannot be real is ignored")

	live, ok := LatestStat("node-a", "c1")
	require.True(t, ok)
	assert.Equal(t, 12.5, live.CPU)
	_, ok = LatestStat("node-b", "c1")
	assert.False(t, ok)
}
