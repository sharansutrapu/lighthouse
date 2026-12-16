package cluster

import (
	"context"
	"time"
)

// DefaultNodeRetention is how long an offline node with no operator state is
// remembered by the registry.
const DefaultNodeRetention = 90 * 24 * time.Hour

// RunHubWorker runs the hub's background duties until ctx ends: it batches
// metric inserts, keeps last-seen times current in the database and prunes
// long-gone nodes from the registry. Whatever is buffered is written before it
// returns.
func RunHubWorker(ctx context.Context, nodeRetention time.Duration) {
	if nodeRetention <= 0 {
		nodeRetention = DefaultNodeRetention
	}
	registry := reg()
	registry.load()

	ingestDone := make(chan struct{})
	go func() {
		defer close(ingestDone)
		RunStatsIngest(ctx)
	}()
	defer func() { <-ingestDone }()

	persist := time.NewTicker(lastSeenPersistGap)
	defer persist.Stop()
	prune := time.NewTicker(6 * time.Hour)
	defer prune.Stop()
	pruneRegistry(time.Now().Add(-nodeRetention))
	for {
		select {
		case <-ctx.Done():
			return
		case <-persist.C:
			persistSeen()
		case <-prune.C:
			pruneRegistry(time.Now().Add(-nodeRetention))
		}
	}
}
