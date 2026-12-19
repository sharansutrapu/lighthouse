package cluster

import (
	"context"
	"log"
	"regexp"
	"sync"
	"time"

	"gorm.io/gorm"

	"lighthouse/db"
)

// LiveStat is the hub's latest view of one remote container, fed by what the
// spoke pushes. The container list reads it instead of querying the stats table
// once per container (which turned every dashboard refresh of a large fleet
// into thousands of queries).
type LiveStat struct {
	CPU       float64
	Memory    int64
	NetRx     int64
	NetTx     int64
	DiskRead  int64
	DiskWrite int64
	CPULimit  float64
	MemLimit  int64
	Updated   time.Time
}

// Bounds on what a spoke can make the hub hold in memory. Variables, not
// constants, so tests can exercise the limits without allocating millions of
// entries.
var (
	maxLiveStatsPerNode = 10000
	maxLiveStatsTotal   = 200000
	liveStatTTL         = 10 * time.Minute
)

const maxContainersPerNode = 20000

var liveStats = struct {
	sync.RWMutex
	byNode map[string]map[string]LiveStat
	total  int
}{byNode: map[string]map[string]LiveStat{}}

// mergeLiveStat applies fn to the entry for one container, creating it when
// there is room. The cache is bounded per node and overall, so a misbehaving
// spoke cannot grow hub memory without limit.
func mergeLiveStat(nodeID, id string, fn func(*LiveStat)) {
	liveStats.Lock()
	defer liveStats.Unlock()
	entries := liveStats.byNode[nodeID]
	if entries == nil {
		entries = map[string]LiveStat{}
		liveStats.byNode[nodeID] = entries
	}
	current, exists := entries[id]
	if !exists && (len(entries) >= maxLiveStatsPerNode || liveStats.total >= maxLiveStatsTotal) {
		return
	}
	fn(&current)
	current.Updated = time.Now()
	entries[id] = current
	if !exists {
		liveStats.total++
	}
}

// LatestStat returns the most recent sample the hub holds for a remote
// container. Samples older than liveStatTTL count as absent.
func LatestStat(nodeID, containerID string) (LiveStat, bool) {
	liveStats.RLock()
	defer liveStats.RUnlock()
	stat, ok := liveStats.byNode[nodeID][containerID]
	if !ok || time.Since(stat.Updated) > liveStatTTL {
		return LiveStat{}, false
	}
	return stat, true
}

// RecordLiveStat stores a sample in the hub's latest-stats cache as if the
// node's spoke had just pushed it.
func RecordLiveStat(nodeID, containerID string, stat LiveStat) {
	mergeLiveStat(nodeID, containerID, func(current *LiveStat) {
		*current = stat
	})
}

// forgetNodeStats drops everything cached for a node.
func forgetNodeStats(nodeID string) {
	liveStats.Lock()
	liveStats.total -= len(liveStats.byNode[nodeID])
	delete(liveStats.byNode, nodeID)
	liveStats.Unlock()
}

// keepNodeStats drops cached samples of containers the node no longer reports.
func keepNodeStats(nodeID string, containers []map[string]interface{}) {
	keep := make(map[string]bool, len(containers))
	for _, c := range containers {
		keep[containerIDOf(c)] = true
	}
	liveStats.Lock()
	defer liveStats.Unlock()
	entries := liveStats.byNode[nodeID]
	for id := range entries {
		if !keep[id] {
			delete(entries, id)
			liveStats.total--
		}
	}
}

func resetLiveStats() {
	liveStats.Lock()
	liveStats.byNode, liveStats.total = map[string]map[string]LiveStat{}, 0
	liveStats.Unlock()
}

// hydrateLiveStats seeds the cache from the most recent persisted samples of a
// node, so the container list is not blank for the first seconds after a hub
// restart. One query per connecting node.
func hydrateLiveStats(nodeID string) {
	if db.GormDB == nil {
		return
	}
	var rows []db.Stat
	since := time.Now().Add(-liveStatTTL)
	if err := db.GormDB.Where("node_id = ? AND timestamp > ?", nodeID, since).
		Order("timestamp DESC").Limit(maxLiveStatsPerNode).Find(&rows).Error; err != nil {
		return
	}
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		if seen[row.ContainerID] {
			continue
		}
		seen[row.ContainerID] = true
		row := row
		mergeLiveStat(nodeID, row.ContainerID, func(s *LiveStat) {
			if s.Updated.IsZero() {
				s.CPU, s.Memory = row.CPU, row.Memory
			}
		})
	}
}

var inventoryIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// sanitizeInventory bounds a spoke's container list and drops entries whose
// ids could not be real Docker ids (they end up in URLs and RPCs). Entries
// without an id are kept: nothing routes to them.
func sanitizeInventory(items []map[string]interface{}) []map[string]interface{} {
	if len(items) > maxContainersPerNode {
		items = items[:maxContainersPerNode]
	}
	clean := make([]map[string]interface{}, 0, len(items))
	for _, item := range items {
		if id := containerIDOf(item); id != "" && !inventoryIDPattern.MatchString(id) {
			continue
		}
		clean = append(clean, item)
	}
	return clean
}

// inventory tracks the last full inventory hash of each node so an unchanged
// inventory can be acknowledged with a few bytes instead of resent.
var inventory = struct {
	sync.Mutex
	hash     map[string]string
	resyncAt map[string]time.Time
}{hash: map[string]string{}, resyncAt: map[string]time.Time{}}

const resyncInterval = 10 * time.Second

func setInventoryHash(nodeID, hash string) {
	inventory.Lock()
	if hash == "" {
		delete(inventory.hash, nodeID)
	} else {
		inventory.hash[nodeID] = hash
	}
	inventory.Unlock()
}

func inventoryUpToDate(nodeID, hash string) bool {
	inventory.Lock()
	defer inventory.Unlock()
	current, ok := inventory.hash[nodeID]
	return ok && hash != "" && current == hash
}

func forgetInventory(nodeID string) {
	inventory.Lock()
	delete(inventory.hash, nodeID)
	delete(inventory.resyncAt, nodeID)
	inventory.Unlock()
}

// requestResync asks a spoke to resend its full inventory (rate limited).
func requestResync(nodeID string) {
	inventory.Lock()
	if time.Since(inventory.resyncAt[nodeID]) < resyncInterval {
		inventory.Unlock()
		return
	}
	inventory.resyncAt[nodeID] = time.Now()
	inventory.Unlock()
	_ = writeToSpoke(nodeID, map[string]interface{}{"type": "resync", "data": map[string]string{"what": "containers"}})
}

// ingestBuffer batches the metric rows spokes push. Every spoke sends one row
// per container every 30 seconds, so a fleet of hundreds of containers used to
// mean hundreds of single-row transactions per node; the buffer turns them into
// a handful of multi-row inserts. When the flusher is not running (tests,
// shutdown) rows are written immediately, so nothing is ever held back.
type ingestBuffer struct {
	mu      sync.Mutex
	stats   []db.Stat
	system  []db.SystemStat
	active  bool
	dropped int
	wake    chan struct{}
}

const ingestBatchSize = 500

var (
	maxIngestBuffer = 100000
	ingest          = &ingestBuffer{wake: make(chan struct{}, 1)}
	ingestInterval  = 2 * time.Second
)

func (b *ingestBuffer) addStat(stat db.Stat) {
	b.mu.Lock()
	if !b.active {
		b.mu.Unlock()
		if db.GormDB == nil {
			return
		}
		if err := db.GormDB.Create(&stat).Error; err != nil {
			log.Printf("[Hub] Failed to save container metrics from %s: %v", logSafe(stat.NodeID, 64), err)
		}
		return
	}
	if len(b.stats) >= maxIngestBuffer {
		b.dropped++
		b.mu.Unlock()
		return
	}
	b.stats = append(b.stats, stat)
	full := len(b.stats) >= ingestBatchSize
	b.mu.Unlock()
	if full {
		select {
		case b.wake <- struct{}{}:
		default:
		}
	}
}

func (b *ingestBuffer) addSystem(stat db.SystemStat) {
	b.mu.Lock()
	if !b.active {
		b.mu.Unlock()
		if db.GormDB == nil {
			return
		}
		if err := db.GormDB.Create(&stat).Error; err != nil {
			log.Printf("[Hub] Failed to save system metrics from %s: %v", logSafe(stat.NodeID, 64), err)
		}
		return
	}
	if len(b.system) >= maxIngestBuffer {
		b.dropped++
		b.mu.Unlock()
		return
	}
	b.system = append(b.system, stat)
	b.mu.Unlock()
}

func (b *ingestBuffer) take() ([]db.Stat, []db.SystemStat, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	stats, system, dropped := b.stats, b.system, b.dropped
	b.stats, b.system, b.dropped = nil, nil, 0
	return stats, system, dropped
}

func (b *ingestBuffer) setActive(active bool) {
	b.mu.Lock()
	b.active = active
	b.mu.Unlock()
}

// flush writes everything buffered in one transaction.
func (b *ingestBuffer) flush() {
	stats, system, dropped := b.take()
	if dropped > 0 {
		log.Printf("[Hub] metric ingest buffer was full; dropped %d samples", dropped)
	}
	if len(stats) == 0 && len(system) == 0 || db.GormDB == nil {
		return
	}
	err := db.GormDB.Transaction(func(tx *gorm.DB) error {
		if len(stats) > 0 {
			if err := tx.CreateInBatches(stats, ingestBatchSize).Error; err != nil {
				return err
			}
		}
		if len(system) > 0 {
			return tx.CreateInBatches(system, ingestBatchSize).Error
		}
		return nil
	})
	if err != nil {
		log.Printf("[Hub] failed to save %d container and %d system metric samples: %v", len(stats), len(system), err)
	}
}

// RunStatsIngest is the hub's metric flusher. It returns when ctx ends, after
// writing whatever is still buffered.
func RunStatsIngest(ctx context.Context) {
	ingest.setActive(true)
	ticker := time.NewTicker(ingestInterval)
	defer ticker.Stop()
	defer func() {
		ingest.setActive(false)
		ingest.flush()
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-ingest.wake:
		}
		ingest.flush()
	}
}
