package cluster

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

func TestCov2ListSpokeContainers(t *testing.T) {
	hub := freshHub(t)
	assert.Empty(t, ListSpokeContainers())

	hub.Lock()
	hub.SpokeContainers["n1"] = []map[string]interface{}{
		{"ID": "abc", "Names": []interface{}{"/web", "/alias"}, "Image": "nginx:1", "State": "running",
			"Labels": map[string]interface{}{"env": "prod", "replicas": 3, "ok": "yes"}},
		{"Id": "def", "Names": []interface{}{}, "Image": "redis"},
		{"ID": "ghi", "Names": []interface{}{""}},
		{"ID": "jkl", "Names": []interface{}{"plain"}},
		{"Names": []interface{}{"/no-id"}, "Image": "skipped"},
		{"ID": 42, "Names": []interface{}{"/numeric-id"}},
	}
	hub.SpokeContainers["n2"] = []map[string]interface{}{{"ID": "xyz", "Names": []interface{}{"/db"}}}
	hub.Unlock()

	byKey := map[string]ContainerRef{}
	for _, ref := range ListSpokeContainers() {
		byKey[ref.NodeID+"/"+ref.ID] = ref
	}
	require.Len(t, byKey, 5, "entries without a usable id are skipped")

	web := byKey["n1/abc"]
	assert.Equal(t, ContainerRef{NodeID: "n1", ID: "abc", Name: "web", Image: "nginx:1", State: "running", Labels: map[string]string{"env": "prod", "ok": "yes"}}, web,
		"the first name loses its slash and non-string labels are dropped")
	assert.Equal(t, "def", byKey["n1/def"].Name, "a container without names is shown by id (the legacy Id key works too)")
	assert.Equal(t, "ghi", byKey["n1/ghi"].Name, "an empty name falls back to the id")
	assert.Equal(t, "plain", byKey["n1/jkl"].Name)
	assert.Equal(t, "db", byKey["n2/xyz"].Name)
	assert.NotNil(t, byKey["n1/def"].Labels, "labels are never nil")
	assert.Empty(t, byKey["n1/def"].Labels)

	assert.Equal(t, "web", trimSlash("/web"))
	assert.Equal(t, "web", trimSlash("web"))
	assert.Equal(t, "/web", trimSlash("//web"), "only one slash is removed")
	assert.Equal(t, "", trimSlash(""))
	assert.Equal(t, "", trimSlash("/"))
}

func TestCov2RecordLiveStat_FeedsTheLatestStatCache(t *testing.T) {
	freshHub(t)
	_, ok := LatestStat("n1", "c1")
	assert.False(t, ok)

	RecordLiveStat("n1", "c1", LiveStat{CPU: 12.5, Memory: 1024, MemLimit: 4096})
	got, ok := LatestStat("n1", "c1")
	require.True(t, ok)
	assert.Equal(t, 12.5, got.CPU)
	assert.EqualValues(t, 4096, got.MemLimit)
	assert.WithinDuration(t, time.Now(), got.Updated, time.Minute, "the sample is stamped on arrival")

	RecordLiveStat("n1", "c1", LiveStat{CPU: 1})
	got, _ = LatestStat("n1", "c1")
	assert.Equal(t, 1.0, got.CPU)
	assert.Zero(t, got.Memory, "a recorded sample replaces the previous one instead of merging")
	liveStats.RLock()
	assert.Equal(t, 1, liveStats.total, "replacing does not count twice")
	liveStats.RUnlock()

	_, ok = LatestStat("n2", "c1")
	assert.False(t, ok, "samples are per node")
	originalMax := maxLiveStatsPerNode
	maxLiveStatsPerNode = 1
	t.Cleanup(func() { maxLiveStatsPerNode = originalMax })
	RecordLiveStat("n1", "c2", LiveStat{CPU: 5})
	_, ok = LatestStat("n1", "c2")
	assert.False(t, ok, "the per-node bound also applies to recorded samples")
}

func TestCov2SendExecResize_GoesToTheOwningSpokeOnly(t *testing.T) {
	freshHub(t)
	assert.Error(t, SendExecResize("ghost", "e1", 80, 24), "a node that is not connected cannot be resized")

	target, other := &mockWSConn{}, &mockWSConn{}
	GlobalHub.Lock()
	GlobalHub.Spokes["n1"], GlobalHub.Spokes["n2"] = target, other
	GlobalHub.Unlock()

	require.NoError(t, SendExecResize("n1", "e1", 132, 43))
	require.Len(t, target.writes, 1)
	assert.Empty(t, other.writes)
	msg, ok := target.writes[0].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "exec_resize", msg["type"])
	assert.Equal(t, "e1", msg["exec_id"])
	assert.Equal(t, 132, msg["cols"])
	assert.Equal(t, 43, msg["rows"])
}

func TestCov2RunHubWorker_LoadsPrunesAndFlushesOnShutdown(t *testing.T) {
	handle := newFleetDB(t)
	freshHub(t)
	now := time.Now()
	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }
	for _, n := range []db.Node{
		{Name: "gone-node", Labels: "{}", LastSeenAt: ago(72 * time.Hour)},
		{Name: "fresh-node", Labels: `{"zone":"a"}`, LastSeenAt: ago(time.Hour)},
		{Name: "held-node", Labels: "{}", LastSeenAt: ago(100 * 24 * time.Hour), Maintenance: true},
		{Name: "never-seen", Labels: "{}"},
	} {
		require.NoError(t, handle.Create(&n).Error)
	}
	require.NoError(t, handle.Model(&db.Node{}).Where("name = ?", "held-node").Update("maintenance", true).Error)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); RunHubWorker(ctx, 24*time.Hour) }()

	names := func() []string {
		var out []string
		handle.Model(&db.Node{}).Order("name").Pluck("name", &out)
		return out
	}
	cov2WaitFor(t, "the stale node to be pruned", func() bool { return len(names()) == 3 })
	assert.Equal(t, []string{"fresh-node", "held-node", "never-seen"}, names(),
		"only an unflagged node that has been offline past the retention goes")
	assert.Equal(t, map[string]string{"zone": "a"}, reg().nodes["fresh-node"].Labels, "remembered nodes are loaded at start-up")

	cov2WaitFor(t, "the ingest flusher", func() bool {
		ingest.mu.Lock()
		defer ingest.mu.Unlock()
		return ingest.active
	})
	ingest.addStat(db.Stat{NodeID: "fresh-node", ContainerID: "c1", CPU: 7})
	var count int64
	handle.Model(&db.Stat{}).Count(&count)
	assert.Zero(t, count, "while the worker runs samples are batched, not written one by one")

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not stop")
	}
	handle.Model(&db.Stat{}).Count(&count)
	assert.EqualValues(t, 1, count, "whatever was buffered is written before the worker returns")
	ingest.mu.Lock()
	assert.False(t, ingest.active, "and later samples are written directly again")
	ingest.mu.Unlock()
}

func TestCov2RunHubWorker_NonPositiveRetentionUsesTheDefault(t *testing.T) {
	handle := newFleetDB(t)
	freshHub(t)
	now := time.Now()
	for name, age := range map[string]time.Duration{"old": DefaultNodeRetention + 24*time.Hour, "recent": DefaultNodeRetention - 24*time.Hour} {
		at := now.Add(-age)
		require.NoError(t, handle.Create(&db.Node{Name: name, Labels: "{}", LastSeenAt: &at}).Error)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); RunHubWorker(ctx, 0) }()
	cov2WaitFor(t, "pruning with the default retention", func() bool {
		var n int64
		handle.Model(&db.Node{}).Count(&n)
		return n == 1
	})
	cancel()
	<-done
	var left []string
	handle.Model(&db.Node{}).Pluck("name", &left)
	assert.Equal(t, []string{"recent"}, left)
}

// cov2FailingConn is a browser connection whose writes fail.
type cov2FailingConn struct {
	sinkConn
	err error
}

func (c *cov2FailingConn) WriteMessage(int, []byte) error { return c.err }

func TestCov2StreamSink_JSONFramesPassthroughAndFailures(t *testing.T) {
	shortSyncWait(t)
	conn := &sinkConn{}
	sink := newStreamSink(conn)

	require.NoError(t, sink.WriteJSON(map[string]string{"type": "log", "data": "hi"}))
	require.Eventually(t, func() bool { f, _ := conn.state(); return len(f) == 1 }, 3*time.Second, time.Millisecond)
	frames, _ := conn.state()
	assert.JSONEq(t, `{"type":"log","data":"hi"}`, frames[0])

	err := sink.WriteJSON(make(chan int))
	assert.Error(t, err, "a value that cannot be encoded is reported, not queued")
	frames, _ = conn.state()
	assert.Len(t, frames, 1)

	_, _, readErr := sink.ReadMessage()
	assert.Error(t, readErr, "reads go straight to the connection")

	failing := &cov2FailingConn{err: errors.New("broken pipe")}
	broken := newStreamSink(failing)
	_ = broken.WriteMessage(1, []byte("x"))
	require.Eventually(t, func() bool { _, closed := failing.state(); return closed }, 3*time.Second, time.Millisecond, "a failed write closes the connection")
	assert.ErrorIs(t, broken.WriteMessage(1, []byte("y")), errSinkClosed, "and the sink refuses further frames")
	assert.ErrorIs(t, broken.WriteJSON("z"), errSinkClosed)
	broken.CloseAfterFlush() // closing twice is harmless
	require.NoError(t, broken.Close())
}

func TestCov2StreamSink_CloseAfterFlushWaitsForTheQueue(t *testing.T) {
	shortSyncWait(t)
	conn := &sinkConn{release: make(chan struct{})}
	sink := newStreamSink(conn)
	require.NoError(t, sink.WriteMessage(1, []byte("last words")))
	sink.CloseAfterFlush()
	_, closed := conn.state()
	assert.False(t, closed, "the connection stays open while output is still being written")
	assert.ErrorIs(t, sink.WriteMessage(1, []byte("late")), errSinkClosed, "but no new output is accepted")

	close(conn.release)
	require.Eventually(t, func() bool { _, c := conn.state(); return c }, 3*time.Second, time.Millisecond)
	frames, _ := conn.state()
	assert.Equal(t, []string{"last words"}, frames)
}

func TestCov2CloseStream_PlainConnectionsAreClosedAndSinksFlushed(t *testing.T) {
	plain := &sinkConn{}
	closeStream(plain)
	_, closed := plain.state()
	assert.True(t, closed)
	releaseStream(plain) // not a sink: nothing to detach

	inner := &sinkConn{}
	sink := newStreamSink(inner)
	require.NoError(t, sink.WriteMessage(1, []byte("tail")))
	closeStream(sink)
	require.Eventually(t, func() bool { _, c := inner.state(); return c }, 3*time.Second, time.Millisecond)
	frames, _ := inner.state()
	assert.Equal(t, []string{"tail"}, frames)

	other := &sinkConn{}
	detached := newStreamSink(other)
	releaseStream(detached)
	assert.ErrorIs(t, detached.WriteMessage(1, []byte("x")), errSinkClosed)
	_, otherClosed := other.state()
	assert.False(t, otherClosed, "releasing a sink leaves the connection to its owner")
	assert.Nil(t, wrapSink(nil))
	assert.Same(t, detached, wrapSink(detached))
}

func TestCov2Ingest_FailuresAreLoggedAndNeverLoseOtherRows(t *testing.T) {
	handle := newFleetDB(t)
	freshHub(t)
	buf := cov2CaptureClusterLog(t)

	ingest.addStat(db.Stat{NodeID: "n1", ContainerID: "c1"})
	ingest.addSystem(db.SystemStat{NodeID: "n1", CPU: 3})
	var stats, system int64
	handle.Model(&db.Stat{}).Count(&stats)
	handle.Model(&db.SystemStat{}).Count(&system)
	assert.EqualValues(t, 1, stats)
	assert.EqualValues(t, 1, system, "an idle buffer writes through")

	require.NoError(t, handle.Migrator().DropTable(&db.Stat{}, &db.SystemStat{}))
	ingest.addStat(db.Stat{NodeID: "bad-node", ContainerID: "c1"})
	ingest.addSystem(db.SystemStat{NodeID: "bad-node"})
	assert.Contains(t, buf.String(), "Failed to save container metrics from bad-node")
	assert.Contains(t, buf.String(), "Failed to save system metrics from bad-node")

	// A buffered batch that cannot be written is reported, and flushing again is safe.
	ingest.setActive(true)
	t.Cleanup(func() { ingest.setActive(false); ingest.take() })
	ingest.addStat(db.Stat{NodeID: "n1", ContainerID: "c2"})
	ingest.addSystem(db.SystemStat{NodeID: "n1"})
	ingest.flush()
	assert.Contains(t, buf.String(), "failed to save 1 container and 1 system metric samples")
	stats2, system2, dropped := ingest.take()
	assert.Empty(t, stats2)
	assert.Empty(t, system2)
	assert.Zero(t, dropped, "a failed flush does not leave the batch behind to fail forever")

	originalMax := maxIngestBuffer
	maxIngestBuffer = 1
	t.Cleanup(func() { maxIngestBuffer = originalMax })
	ingest.addStat(db.Stat{NodeID: "n1", ContainerID: "a"})
	ingest.addStat(db.Stat{NodeID: "n1", ContainerID: "b"})
	ingest.addSystem(db.SystemStat{NodeID: "n1", CPU: 1})
	ingest.addSystem(db.SystemStat{NodeID: "n1", CPU: 2})
	ingest.flush()
	assert.Contains(t, buf.String(), "dropped 2 samples")

	cov2NoClusterDB(t)
	ingest.setActive(false)
	ingest.addStat(db.Stat{NodeID: "n1"})
	ingest.addSystem(db.SystemStat{NodeID: "n1"})
	ingest.setActive(true)
	ingest.addStat(db.Stat{NodeID: "n1"})
	ingest.flush() // nothing to write to: the batch is discarded without a crash
}

func TestCov2Reconnect_ANewConnectionSupersedesTheOldOne(t *testing.T) {
	newFleetDB(t)
	hub := freshHub(t)
	e := newHubEcho(testSharedToken)

	first, second := newCov2BlockingWS(), newCov2BlockingWS()
	var wg sync.WaitGroup
	connect := func(ws *cov2BlockingWS) {
		useUpgrader(t, ws)
		wg.Add(1)
		go func() { defer wg.Done(); handshake(e, "?node_id=edge-9", testSharedToken, "192.0.2.9:1234") }()
		cov2WaitFor(t, "the connection to register", func() bool {
			hub.RLock()
			defer hub.RUnlock()
			return hub.Spokes["edge-9"] == WSConn(ws)
		})
	}

	connect(first)
	browser := &sinkConn{}
	RegisterLogStream("logs-1", browser)
	require.NoError(t, SendLogStart("edge-9", "logs-1", "web"))
	pending := make(chan RPCResponse, 1)
	hub.Lock()
	hub.PendingRequests["req-1"] = pending
	hub.PendingRequestNodes["req-1"] = "edge-9"
	hub.Unlock()

	connect(second)

	assert.True(t, first.isClosed(), "the old connection is closed")
	select {
	case resp := <-pending:
		assert.Equal(t, "spoke reconnected", resp.Error, "a caller waiting on the old connection is told right away")
	case <-time.After(2 * time.Second):
		t.Fatal("the pending request was never answered")
	}
	require.Eventually(t, func() bool { _, closed := browser.state(); return closed }, 2*time.Second, time.Millisecond, "browser streams of the old connection are closed")
	hub.RLock()
	assert.Equal(t, WSConn(second), hub.Spokes["edge-9"], "the old connection's cleanup does not unregister the new one")
	assert.Empty(t, hub.LogStreams)
	hub.RUnlock()
	assert.False(t, second.isClosed())

	late := make(chan RPCResponse, 1)
	hub.Lock()
	hub.PendingRequests["req-2"] = late
	hub.PendingRequestNodes["req-2"] = "edge-9"
	hub.Unlock()
	_ = second.Close()
	wg.Wait()
	select {
	case resp := <-late:
		assert.Equal(t, "spoke disconnected", resp.Error)
	case <-time.After(2 * time.Second):
		t.Fatal("the pending request was not answered on disconnect")
	}
	hub.RLock()
	_, stillConnected := hub.Spokes["edge-9"]
	hub.RUnlock()
	assert.False(t, stillConnected)
	assert.Equal(t, "offline", cov2NodeStatus(t, "edge-9"))
}

func cov2NodeStatus(t *testing.T, name string) string {
	t.Helper()
	var row db.Node
	require.NoError(t, db.GormDB.Where("name = ?", name).First(&row).Error)
	return row.Status
}

// cov2BlockingWS is a spoke connection whose read blocks until it is closed.
type cov2BlockingWS struct {
	mu     sync.Mutex
	closed bool
	done   chan struct{}
}

func newCov2BlockingWS() *cov2BlockingWS { return &cov2BlockingWS{done: make(chan struct{})} }

func (w *cov2BlockingWS) ReadMessage() (int, []byte, error) {
	<-w.done
	return 0, nil, errors.New("closed")
}
func (w *cov2BlockingWS) WriteJSON(interface{}) error    { return nil }
func (w *cov2BlockingWS) WriteMessage(int, []byte) error { return nil }
func (w *cov2BlockingWS) isClosed() bool                 { w.mu.Lock(); defer w.mu.Unlock(); return w.closed }
func (w *cov2BlockingWS) String() string                 { return fmt.Sprintf("blocking-ws(%v)", w.isClosed()) }
func (w *cov2BlockingWS) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.closed {
		w.closed = true
		close(w.done)
	}
	return nil
}

type cov2ClusterLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *cov2ClusterLog) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *cov2ClusterLog) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func cov2CaptureClusterLog(t *testing.T) *cov2ClusterLog {
	t.Helper()
	buf := &cov2ClusterLog{}
	previous := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(previous) })
	return buf
}

func cov2NoClusterDB(t *testing.T) {
	t.Helper()
	previous := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = previous })
}
