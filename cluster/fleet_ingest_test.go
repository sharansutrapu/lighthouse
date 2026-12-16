package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"lighthouse/db"
)

const (
	benchNodes      = 20
	benchContainers = 500
)

func containerID(node, container int) string { return fmt.Sprintf("%064x", node*100000+container) }

// fleetStatMessages builds the container_stat messages a fleet of spokes pushes
// in one collection round.
func fleetStatMessages(nodes, containers int) (names []string, messages [][][]byte) {
	for n := 0; n < nodes; n++ {
		names = append(names, fmt.Sprintf("node-%02d", n))
		var batch [][]byte
		for c := 0; c < containers; c++ {
			batch = append(batch, []byte(fmt.Sprintf(`{"type":"container_stat","data":{"container_id":"%s","cpu":%d.5,"memory":%d,"net_rx_bytes":11,"net_tx_bytes":12,"disk_read_bytes":13,"disk_write_bytes":14}}`, containerID(n, c), c%100, 1048576+c)))
		}
		messages = append(messages, batch)
	}
	return names, messages
}

func startIngest(t testing.TB) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunStatsIngest(ctx)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		ingest.mu.Lock()
		active := ingest.active
		ingest.mu.Unlock()
		if active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the ingest flusher did not start")
		}
		time.Sleep(time.Millisecond)
	}
	return func() {
		cancel()
		<-done
	}
}

func TestIngest_FleetScaleIsBatchedAndFast(t *testing.T) {
	handle := newFleetDB(t)
	freshHub(t)
	var statements int64
	require.NoError(t, handle.Callback().Create().After("gorm:create").Register("fleet_count", func(*gorm.DB) { atomic.AddInt64(&statements, 1) }))
	stop := startIngest(t)

	names, messages := fleetStatMessages(benchNodes, benchContainers)
	start := time.Now()
	for n := range messages {
		for _, msg := range messages[n] {
			handleSpokeMessage(names[n], msg)
		}
	}
	received := time.Since(start)
	stop() // flushes what is still buffered
	total := time.Since(start)

	var rows int64
	require.NoError(t, handle.Model(&db.Stat{}).Count(&rows).Error)
	assert.EqualValues(t, benchNodes*benchContainers, rows, "no sample is lost")
	assert.Less(t, received, 5*time.Second, "10,000 spoke messages are accepted quickly")
	assert.Less(t, total, 10*time.Second, "and written")
	assert.Less(t, atomic.LoadInt64(&statements), int64(150), "rows are inserted in batches, not one statement per message (statements: %d)", statements)

	live, ok := LatestStat("node-07", containerID(7, 123))
	require.True(t, ok, "the container list is served from memory")
	assert.Equal(t, 23.5, live.CPU)
	assert.EqualValues(t, 1048576+123, live.Memory)
	t.Logf("%d messages accepted in %s, persisted in %s with %d insert statements", benchNodes*benchContainers, received, total, statements)
}

func BenchmarkIngestFleet(b *testing.B) {
	handle := newFleetDB(b)
	freshHub(b)
	stop := startIngest(b)
	defer stop()
	names, messages := fleetStatMessages(benchNodes, benchContainers)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for n := range messages {
			for _, msg := range messages[n] {
				handleSpokeMessage(names[n], msg)
			}
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(benchNodes*benchContainers), "msgs/op")
	_ = handle
}

func TestIngest_BufferIsBoundedAndDropsAreCounted(t *testing.T) {
	handle := newFleetDB(t)
	freshHub(t)
	originalMax := maxIngestBuffer
	maxIngestBuffer = 50
	t.Cleanup(func() { maxIngestBuffer = originalMax })
	ingest.setActive(true)
	t.Cleanup(func() { ingest.setActive(false); ingest.take() })

	for i := 0; i < 80; i++ {
		ingest.addStat(db.Stat{NodeID: "n", ContainerID: fmt.Sprintf("c%d", i)})
		ingest.addSystem(db.SystemStat{NodeID: "n"})
	}
	ingest.mu.Lock()
	assert.Len(t, ingest.stats, 50)
	assert.Len(t, ingest.system, 50)
	assert.Equal(t, 60, ingest.dropped)
	ingest.mu.Unlock()

	ingest.flush()
	var stats, system int64
	handle.Model(&db.Stat{}).Count(&stats)
	handle.Model(&db.SystemStat{}).Count(&system)
	assert.EqualValues(t, 50, stats)
	assert.EqualValues(t, 50, system)
}

func TestIngest_WritesImmediatelyWhenNoFlusherRuns(t *testing.T) {
	handle := newFleetDB(t)
	freshHub(t)
	handleSpokeMessage("solo", []byte(`{"type":"container_stat","data":{"container_id":"c1","cpu":1}}`))
	handleSpokeMessage("solo", []byte(`{"type":"system_stat","data":{"cpu":2}}`))
	var stats, system int64
	handle.Model(&db.Stat{}).Count(&stats)
	handle.Model(&db.SystemStat{}).Count(&system)
	assert.EqualValues(t, 1, stats)
	assert.EqualValues(t, 1, system)
}

func TestLiveStats_CacheIsBounded(t *testing.T) {
	freshHub(t)
	originalNode, originalTotal := maxLiveStatsPerNode, maxLiveStatsTotal
	maxLiveStatsPerNode, maxLiveStatsTotal = 5, 8
	t.Cleanup(func() { maxLiveStatsPerNode, maxLiveStatsTotal = originalNode, originalTotal })
	set := func(cpu float64) func(*LiveStat) { return func(s *LiveStat) { s.CPU = cpu } }

	for i := 0; i < 10; i++ {
		mergeLiveStat("n1", fmt.Sprintf("c%d", i), set(1))
	}
	for i := 0; i < 10; i++ {
		mergeLiveStat("n2", fmt.Sprintf("c%d", i), set(2))
	}
	liveStats.RLock()
	assert.Len(t, liveStats.byNode["n1"], 5, "one node cannot take more than its share")
	assert.Len(t, liveStats.byNode["n2"], 3, "nor can the fleet as a whole exceed the total")
	assert.Equal(t, 8, liveStats.total)
	liveStats.RUnlock()

	mergeLiveStat("n1", "c0", set(9)) // updating a known container still works when full
	got, ok := LatestStat("n1", "c0")
	require.True(t, ok)
	assert.Equal(t, 9.0, got.CPU)

	keepNodeStats("n1", inventoryOf("c0", "c1"))
	_, ok = LatestStat("n1", "c4")
	assert.False(t, ok, "containers that left the inventory are dropped")
	_, ok = LatestStat("n1", "c1")
	assert.True(t, ok)
	forgetNodeStats("n2")
	liveStats.RLock()
	assert.Equal(t, 2, liveStats.total, "the total follows what was dropped")
	liveStats.RUnlock()
	mergeLiveStat("n3", "x", set(3))
	_, ok = LatestStat("n3", "x")
	assert.True(t, ok, "freed room can be used again")
}

func TestLiveStats_StaleSamplesExpire(t *testing.T) {
	freshHub(t)
	original := liveStatTTL
	liveStatTTL = 30 * time.Millisecond
	t.Cleanup(func() { liveStatTTL = original })
	mergeLiveStat("n1", "c1", func(s *LiveStat) { s.CPU = 5 })
	_, ok := LatestStat("n1", "c1")
	assert.True(t, ok)
	time.Sleep(60 * time.Millisecond)
	_, ok = LatestStat("n1", "c1")
	assert.False(t, ok, "a spoke that stopped reporting does not keep showing old numbers")
}

func TestLiveStatsMessage_CarriesLimitsAndLegacyRowsKeepThem(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	handleSpokeMessage("n1", []byte(`{"type":"live_stats","data":{"items":[
		{"id":"c1","cpu":42.5,"mem":1000,"rx":1,"tx":2,"dr":3,"dw":4,"cl":1.5,"ml":268435456},
		{"id":"../evil","cpu":99},
		{"id":"","cpu":99}]}}`))
	got, ok := LatestStat("n1", "c1")
	require.True(t, ok)
	assert.Equal(t, 42.5, got.CPU)
	assert.EqualValues(t, 268435456, got.MemLimit)
	assert.Equal(t, 1.5, got.CPULimit)
	assert.EqualValues(t, 4, got.DiskWrite)
	_, ok = LatestStat("n1", "../evil")
	assert.False(t, ok)

	// The 30-second history rows an older spoke sends refresh CPU and memory
	// without wiping what the live push knew.
	handleSpokeMessage("n1", []byte(`{"type":"container_stat","data":{"container_id":"c1","cpu":7,"memory":2000}}`))
	got, _ = LatestStat("n1", "c1")
	assert.Equal(t, 7.0, got.CPU)
	assert.EqualValues(t, 2000, got.Memory)
	assert.EqualValues(t, 268435456, got.MemLimit)

	for _, raw := range []string{`{"type":"live_stats","data":"x"}`, `{"type":"live_stats","data":{"items":"x"}}`, `{"type":"live_stats"}`} {
		assert.NotPanics(t, func() { handleSpokeMessage("n1", []byte(raw)) })
	}
}

func TestLiveStats_HydrateFromRecentRows(t *testing.T) {
	handle := newFleetDB(t)
	freshHub(t)
	now := time.Now()
	require.NoError(t, handle.Create(&[]db.Stat{
		{NodeID: "n1", ContainerID: "c1", CPU: 1, Memory: 10, Timestamp: now.Add(-5 * time.Minute)},
		{NodeID: "n1", ContainerID: "c1", CPU: 2, Memory: 20, Timestamp: now.Add(-1 * time.Minute)},
		{NodeID: "n1", ContainerID: "stale", CPU: 3, Memory: 30, Timestamp: now.Add(-3 * time.Hour)},
		{NodeID: "n2", ContainerID: "c1", CPU: 4, Memory: 40, Timestamp: now.Add(-1 * time.Minute)},
	}).Error)
	hydrateLiveStats("n1")
	got, ok := LatestStat("n1", "c1")
	require.True(t, ok)
	assert.Equal(t, 2.0, got.CPU, "the newest row wins")
	_, ok = LatestStat("n1", "stale")
	assert.False(t, ok, "old rows do not pretend to be live")
	_, ok = LatestStat("n2", "c1")
	assert.False(t, ok, "only the connecting node's rows are read")
}

func resyncRequests(conn *mockWSConn) int {
	count := 0
	for _, w := range conn.writes {
		if m, ok := w.(map[string]interface{}); ok && m["type"] == "resync" {
			count++
		}
	}
	return count
}

func TestInventoryHash_UnchangedMarkerAndResync(t *testing.T) {
	conn := hubWithSpoke(t, "hash-node")
	handleSpokeMessage("hash-node", []byte(`{"type":"containers","hash":"h1","data":[{"ID":"c1"},{"ID":"c2"}]}`))
	assert.True(t, inventoryUpToDate("hash-node", "h1"))

	handleSpokeMessage("hash-node", []byte(`{"type":"containers_unchanged","data":{"hash":"h1"}}`))
	assert.Zero(t, resyncRequests(conn), "a matching marker costs nothing")
	assert.Len(t, GlobalHub.SpokeContainers["hash-node"], 2, "and keeps the inventory")

	handleSpokeMessage("hash-node", []byte(`{"type":"containers_unchanged","data":{"hash":"something-else"}}`))
	assert.Equal(t, 1, resyncRequests(conn), "a hash the hub does not hold means it missed an update: ask for the full inventory")
	handleSpokeMessage("hash-node", []byte(`{"type":"containers_unchanged","data":{"hash":"something-else"}}`))
	assert.Equal(t, 1, resyncRequests(conn), "asks are rate limited")

	inventory.Lock()
	inventory.resyncAt = map[string]time.Time{}
	inventory.Unlock()
	handleSpokeMessage("hash-node", []byte(`{"type":"containers","data":[{"ID":"c1"}]}`)) // a legacy full message carries no hash
	assert.False(t, inventoryUpToDate("hash-node", "h1"))
	handleSpokeMessage("hash-node", []byte(`{"type":"containers_unchanged","data":{"hash":"h1"}}`))
	assert.Equal(t, 2, resyncRequests(conn))
	assert.Len(t, GlobalHub.SpokeContainers["hash-node"], 1, "the legacy full message is still accepted as before")

	for _, raw := range []string{`{"type":"containers_unchanged","data":"x"}`, `{"type":"containers_unchanged"}`} {
		assert.NotPanics(t, func() { handleSpokeMessage("hash-node", []byte(raw)) })
	}
}

func drainInventoryPush() {
	select {
	case <-inventoryPush:
	default:
	}
}

func TestSpokeInventory_SendsHashesOnlyToHubsThatUnderstandThem(t *testing.T) {
	wire := spokeHarness(t, &fakeDocker{})
	resetInventoryState()
	drainInventoryPush()
	originalEvery := fullInventoryEvery
	t.Cleanup(func() { fullInventoryEvery = originalEvery })
	items := []map[string]string{{"Id": "c1", "Image": "nginx"}}

	// An older hub (no hello): every push is the legacy full message.
	pushInventory(items, false)
	pushInventory(items, false)
	full := messagesOfType(wire, "containers")
	require.Len(t, full, 2)
	assert.Empty(t, messagesOfType(wire, "containers_unchanged"))
	var legacyView struct {
		Type string                   `json:"type"`
		Data []map[string]interface{} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(wire.sent[0], &legacyView))
	assert.Equal(t, "containers", legacyView.Type)
	assert.Equal(t, "c1", legacyView.Data[0]["Id"], "the data field is the plain container list an old hub expects")
	assert.Contains(t, string(wire.sent[0]), `"hash":`)

	// After the hub announces support, an inventory identical to the last full one
	// is acknowledged with its hash instead of being resent.
	handleHubMessage([]byte(`{"type":"hello","data":{"capabilities":["inventory_hash","audit"]}}`))
	wire.sent = nil
	pushInventory(items, false)
	pushInventory(items, false)
	pushInventory(items, false)
	assert.Len(t, messagesOfType(wire, "containers_unchanged"), 3)
	assert.Empty(t, messagesOfType(wire, "containers"))
	assert.Contains(t, string(messagesOfType(wire, "containers_unchanged")[0].Data), `"hash"`)

	pushInventory(append(items, map[string]string{"Id": "c2"}), false)
	assert.Len(t, messagesOfType(wire, "containers"), 1, "a change is sent in full")
	pushInventory(append(items, map[string]string{"Id": "c2"}), true)
	assert.Len(t, messagesOfType(wire, "containers"), 2, "so is a forced resync")

	fullInventoryEvery = 5 * time.Millisecond
	time.Sleep(15 * time.Millisecond)
	pushInventory(append(items, map[string]string{"Id": "c2"}), false)
	assert.Len(t, messagesOfType(wire, "containers"), 3, "the hub is never left relying on a marker for long")

	// A new connection starts over with a full inventory.
	resetInventoryState()
	fullInventoryEvery = originalEvery
	wire.sent = nil
	pushInventory(items, false)
	assert.Len(t, messagesOfType(wire, "containers"), 1)
	assert.Empty(t, messagesOfType(wire, "containers_unchanged"))

	// The hub can ask for the full inventory at any time.
	handleHubMessage([]byte(`{"type":"resync","data":{"what":"containers"}}`))
	select {
	case <-inventoryPush:
	default:
		t.Fatal("a resync request must wake the inventory sender")
	}
}
