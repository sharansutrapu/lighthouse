package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"lighthouse/db"
)

// inboxNow is the fixed clock the detector tests run at.
var inboxNow = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

// isolateInboxState gives a test its own copy of the state the inbox keeps in
// memory (detector status, inventory cache, trackers) and restores the globals
// it touches.
func isolateInboxState(t *testing.T) {
	t.Helper()
	prevMode, prevNode, prevExcluded := LighthouseMode, NodeID, excludedContainerNames
	prevCrash, prevUpdates, prevScans := inboxRestartTracker, imageUpdates, scanSummaries
	prevDisk, prevSpokes, prevSupports, prevChecker := inboxDiskUsage, inboxSpokeSnapshot, inboxSpokeSupports, imageUpdateChecker
	LighthouseMode, NodeID, excludedContainerNames = "standalone", "node-a", nil
	inboxRestartTracker = newRestartTracker()
	imageUpdates = &updateTracker{byRef: map[string]updateState{}}
	scanSummaries = &scanCache{byID: map[int]scanSummary{}}
	detectorStateMu.Lock()
	detectorStates = map[string]detectorState{}
	detectorStateMu.Unlock()
	sharedInventory.reset()
	t.Cleanup(func() {
		LighthouseMode, NodeID, excludedContainerNames = prevMode, prevNode, prevExcluded
		inboxRestartTracker, imageUpdates, scanSummaries = prevCrash, prevUpdates, prevScans
		inboxDiskUsage, inboxSpokeSnapshot, inboxSpokeSupports, imageUpdateChecker = prevDisk, prevSpokes, prevSupports, prevChecker
		sharedInventory.reset()
	})
}

// isolateDetectorRegistry swaps in an empty detector registry for one test.
func isolateDetectorRegistry(t *testing.T) {
	t.Helper()
	detectorsMu.Lock()
	saved := detectorList
	detectorList = nil
	detectorsMu.Unlock()
	t.Cleanup(func() {
		detectorsMu.Lock()
		detectorList = saved
		detectorsMu.Unlock()
	})
}

// testEnv is a detector environment fed by a fixed container list.
func testEnv(containers []InboxContainer, listErr error) DetectorEnv {
	return DetectorEnv{
		Now:        inboxNow,
		Stats:      map[string]LiveStat{},
		DB:         db.GormDB,
		containers: func(context.Context) ([]InboxContainer, error) { return containers, listErr },
	}
}

// testContainer builds a running, inspected container on node-a.
func testContainer(name string, mutate ...func(*InboxContainer)) InboxContainer {
	c := InboxContainer{
		ID: name + "-" + strings.Repeat("a", 60), Name: name, Image: name + ":1", ImageID: "sha256:" + strings.Repeat("1", 64),
		NodeID: "node-a", State: stateRunning, Status: "Up 3 hours", Detailed: true,
	}
	for _, m := range mutate {
		m(&c)
	}
	return c
}

func keysOf(items []AttentionInput) []string {
	keys := make([]string, 0, len(items))
	for _, it := range items {
		keys = append(keys, it.Key)
	}
	return keys
}

func itemWithKey(t *testing.T, items []AttentionInput, key string) AttentionInput {
	t.Helper()
	for _, it := range items {
		if it.Key == key {
			return it
		}
	}
	t.Fatalf("no item with key %q among %v", key, keysOf(items))
	return AttentionInput{}
}

func itemStatus(t *testing.T, key string) string {
	t.Helper()
	var item AttentionItem
	if err := db.GormDB.Where("item_key = ?", key).First(&item).Error; err != nil {
		return fmt.Sprintf("missing (%v)", err)
	}
	return item.Status
}

func loadItem(t *testing.T, key string) AttentionItem {
	t.Helper()
	var item AttentionItem
	if err := db.GormDB.Where("item_key = ?", key).First(&item).Error; err != nil {
		t.Fatalf("item %q: %v", key, err)
	}
	return item
}
