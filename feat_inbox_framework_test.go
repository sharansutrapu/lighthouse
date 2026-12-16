package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func raisingDetector(name string, keys ...string) Detector {
	return withDetectorDefaults(Detector{Name: name, Run: func(context.Context, DetectorEnv) ([]AttentionInput, error) {
		items := make([]AttentionInput, 0, len(keys))
		for _, k := range keys {
			items = append(items, AttentionInput{Key: k, Title: "title " + k, Severity: AttentionHigh})
		}
		return items, nil
	}})
}

func TestExecuteDetector_RaisesAndClosesWhatIsNoLongerReported(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	env := testEnv(nil, nil)

	require.NoError(t, executeDetector(context.Background(), raisingDetector("d1", "d1:a", "d1:b"), env))
	assert.Equal(t, AttentionOpen, itemStatus(t, "d1:a"))
	assert.Equal(t, AttentionOpen, itemStatus(t, "d1:b"))
	first := loadItem(t, "d1:a")
	assert.Equal(t, inboxSource, first.Source, "the framework stamps the detector's identity")
	assert.Equal(t, "d1", first.Kind)

	// A second detector's item must survive the first detector's clean-up.
	require.NoError(t, executeDetector(context.Background(), raisingDetector("d2", "d2:x"), env))

	require.NoError(t, executeDetector(context.Background(), raisingDetector("d1", "d1:a"), env))
	assert.Equal(t, AttentionOpen, itemStatus(t, "d1:a"))
	assert.Equal(t, 2, loadItem(t, "d1:a").Occurrences, "an item reported again is refreshed, not duplicated")
	assert.Equal(t, AttentionResolved, itemStatus(t, "d1:b"), "the cause is gone, so the item closes by itself")
	assert.Contains(t, loadItem(t, "d1:b").ResolveNote, "no longer detected")
	assert.Equal(t, AttentionOpen, itemStatus(t, "d2:x"))

	require.NoError(t, executeDetector(context.Background(), raisingDetector("d1"), env))
	assert.Equal(t, AttentionResolved, itemStatus(t, "d1:a"), "an empty result closes everything the detector owns")
	assert.Equal(t, AttentionOpen, itemStatus(t, "d2:x"))
}

func TestExecuteDetector_ReopensAResolvedItemWhenTheProblemReturns(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	env := testEnv(nil, nil)

	require.NoError(t, executeDetector(context.Background(), raisingDetector("d1", "d1:a"), env))
	require.NoError(t, executeDetector(context.Background(), raisingDetector("d1"), env))
	require.Equal(t, AttentionResolved, itemStatus(t, "d1:a"))
	require.NoError(t, executeDetector(context.Background(), raisingDetector("d1", "d1:a"), env))
	assert.Equal(t, AttentionOpen, itemStatus(t, "d1:a"))
}

func TestExecuteDetector_AFailedRunNeverClosesItems(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	env := testEnv(nil, nil)
	require.NoError(t, executeDetector(context.Background(), raisingDetector("d1", "d1:a", "d1:b"), env))

	failing := withDetectorDefaults(Detector{Name: "d1", Run: func(context.Context, DetectorEnv) ([]AttentionInput, error) {
		return nil, errors.New("docker exploded at https://user:hunter2@registry.example/v2")
	}})
	err := executeDetector(context.Background(), failing, env)
	require.Error(t, err)
	assert.Equal(t, AttentionOpen, itemStatus(t, "d1:a"))
	assert.Equal(t, AttentionOpen, itemStatus(t, "d1:b"))

	var status DetectorStatus
	registered := Detector{Name: "d1", Run: failing.Run}
	isolateDetectorRegistry(t)
	RegisterDetector(registered)
	for _, s := range detectorStatuses() {
		if s.Name == "d1" {
			status = s
		}
	}
	require.NotNil(t, status.LastRun)
	assert.Contains(t, status.LastError, "docker exploded")
	assert.NotContains(t, status.LastError, "hunter2", "credentials in an error must not reach the status list")
}

func TestExecuteDetector_PartialDataRaisesButNeverCloses(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	env := testEnv(nil, nil)
	require.NoError(t, executeDetector(context.Background(), raisingDetector("d1", "d1:old"), env))

	partial := withDetectorDefaults(Detector{Name: "d1", Run: func(context.Context, DetectorEnv) ([]AttentionInput, error) {
		return []AttentionInput{{Key: "d1:new", Title: "new"}}, errors.New("node b unreachable")
	}})
	require.Error(t, executeDetector(context.Background(), partial, env))
	assert.Equal(t, AttentionOpen, itemStatus(t, "d1:new"), "what could be seen is still raised")
	assert.Equal(t, AttentionOpen, itemStatus(t, "d1:old"), "but nothing is closed on incomplete data")
}

func TestExecuteDetector_ContainsAPanic(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	env := testEnv(nil, nil)
	require.NoError(t, executeDetector(context.Background(), raisingDetector("d1", "d1:a"), env))

	panicking := withDetectorDefaults(Detector{Name: "d1", Run: func(context.Context, DetectorEnv) ([]AttentionInput, error) {
		var m map[string]int
		m["boom"] = 1
		return nil, nil
	}})
	err := executeDetector(context.Background(), panicking, env)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "panicked")
	assert.Equal(t, AttentionOpen, itemStatus(t, "d1:a"), "a crashing detector must not close its items")
}

func TestExecuteDetector_GivesUpOnADetectorThatIgnoresItsDeadline(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	hung := withDetectorDefaults(Detector{Name: "hung", Timeout: 40 * time.Millisecond, Run: func(context.Context, DetectorEnv) ([]AttentionInput, error) {
		time.Sleep(600 * time.Millisecond) // ignores ctx on purpose
		return nil, nil
	}})
	started := time.Now()
	err := executeDetector(context.Background(), hung, testEnv(nil, nil))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "timed out")
	assert.Less(t, time.Since(started), 400*time.Millisecond)
}

func TestExecuteDetector_ShutdownIsNotRecordedAsAFailure(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	ctx, cancel := context.WithCancel(context.Background())
	blocked := withDetectorDefaults(Detector{Name: "blocked", Run: func(ctx context.Context, _ DetectorEnv) ([]AttentionInput, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	err := executeDetector(ctx, blocked, testEnv(nil, nil))
	assert.ErrorIs(t, err, context.Canceled)
	detectorStateMu.Lock()
	_, recorded := detectorStates["blocked"]
	detectorStateMu.Unlock()
	assert.False(t, recorded, "a run cut short by shutdown says nothing about the detector")
}

func TestExecuteDetector_StampsIdentityAndBoundsInput(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	d := withDetectorDefaults(Detector{Name: "mine", Source: "feature-x", Kind: "kind-x", Run: func(context.Context, DetectorEnv) ([]AttentionInput, error) {
		return []AttentionInput{{
			Key: "mine:1", Source: "spoofed", Kind: "spoofed", Title: strings.Repeat("t", 500), Detail: strings.Repeat("d", 5000),
			Severity: "catastrophic", Actions: make([]AttentionAction, 20),
		}}, nil
	}})
	require.NoError(t, executeDetector(context.Background(), d, testEnv(nil, nil)))
	item := loadItem(t, "mine:1")
	assert.Equal(t, "feature-x", item.Source)
	assert.Equal(t, "kind-x", item.Kind)
	assert.LessOrEqual(t, len([]rune(item.Title)), 200)
	assert.LessOrEqual(t, len([]rune(item.Detail)), 2000)
	assert.Equal(t, AttentionMedium, item.Severity, "an unknown severity falls back to medium")
	assert.LessOrEqual(t, len(DecodeAttentionActions(item)), 6)
}

func TestExecuteDetector_RejectsRunawayDetectors(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	keys := make([]string, maxDetectorItems+1)
	for i := range keys {
		keys[i] = fmt.Sprintf("flood:%d", i)
	}
	flood := raisingDetector("flood", keys...)
	err := executeDetector(context.Background(), flood, testEnv(nil, nil))
	require.Error(t, err)
	var n int64
	db.GormDB.Model(&AttentionItem{}).Count(&n)
	assert.Zero(t, n, "an oversized result is dropped rather than half applied")
}

func TestExecuteDetector_InvalidItemsAreAFailureNotASilentSkip(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	env := testEnv(nil, nil)
	require.NoError(t, executeDetector(context.Background(), raisingDetector("d1", "d1:a"), env))
	bad := withDetectorDefaults(Detector{Name: "d1", Run: func(context.Context, DetectorEnv) ([]AttentionInput, error) {
		return []AttentionInput{{Key: "d1:a", Title: "ok"}, {Key: "", Title: "no key"}}, nil
	}})
	require.Error(t, executeDetector(context.Background(), bad, env))
	assert.Equal(t, AttentionOpen, itemStatus(t, "d1:a"))
}

func TestRegisterDetector_Validation(t *testing.T) {
	isolateDetectorRegistry(t)
	run := func(context.Context, DetectorEnv) ([]AttentionInput, error) { return nil, nil }

	RegisterDetector(Detector{Name: "one", Run: run})
	got := registeredDetectors()
	require.Len(t, got, 1)
	assert.Equal(t, defaultDetectorInterval, got[0].Interval)
	assert.Equal(t, defaultDetectorTimeout, got[0].Timeout)
	assert.Equal(t, inboxSource, got[0].Source)
	assert.Equal(t, "one", got[0].Kind)

	assert.Panics(t, func() { RegisterDetector(Detector{Name: "one", Kind: "other", Run: run}) }, "duplicate name")
	assert.Panics(t, func() { RegisterDetector(Detector{Name: "two", Kind: "one", Run: run}) }, "two detectors may not share a source and kind")
	assert.NotPanics(t, func() { RegisterDetector(Detector{Name: "two", Kind: "one", Source: "elsewhere", Run: run}) })
	assert.Panics(t, func() { RegisterDetector(Detector{Name: "", Run: run}) })
	assert.Panics(t, func() { RegisterDetector(Detector{Name: "norun"}) })
}

func TestBuiltInDetectorsAreRegisteredWithUniqueKinds(t *testing.T) {
	want := []string{"backup", "container-health", "critical-vulnerabilities", "failed-deployments", "host-disk", "image-updates", "memory-pressure", "node-offline", "scan-freshness"}
	kinds := map[string]string{}
	for _, d := range registeredDetectors() {
		if d.Source != inboxSource {
			continue
		}
		if other, dup := kinds[d.Kind]; dup {
			t.Fatalf("detectors %s and %s share kind %s", other, d.Name, d.Kind)
		}
		kinds[d.Kind] = d.Name
	}
	var names []string
	for _, d := range registeredDetectors() {
		names = append(names, d.Name)
	}
	for _, w := range want {
		assert.Contains(t, names, w)
	}
}

func TestDetectorStatuses_ListsDetectorsThatHaveNotRunYet(t *testing.T) {
	isolateInboxState(t)
	isolateDetectorRegistry(t)
	run := func(context.Context, DetectorEnv) ([]AttentionInput, error) { return nil, nil }
	RegisterDetector(Detector{Name: "b-second", Run: run})
	RegisterDetector(Detector{Name: "a-first", Run: run})

	statuses := detectorStatuses()
	require.Len(t, statuses, 2)
	assert.Equal(t, "a-first", statuses[0].Name, "sorted by name")
	assert.Nil(t, statuses[0].LastRun)
	assert.Empty(t, statuses[0].LastError)

	recordDetectorRun("a-first", inboxNow, nil)
	recordDetectorRun("b-second", inboxNow, errors.New("token=abc123 rejected"))
	statuses = detectorStatuses()
	require.NotNil(t, statuses[0].LastRun)
	assert.True(t, statuses[0].LastRun.Equal(inboxNow))
	assert.Empty(t, statuses[0].LastError)
	assert.Contains(t, statuses[1].LastError, "rejected")
	assert.NotContains(t, statuses[1].LastError, "abc123")
}

func TestRunDetectorLoop_RunsOnItsIntervalAndStopsWithTheContext(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	var runs atomic.Int32
	d := withDetectorDefaults(Detector{Name: "tick", Interval: 15 * time.Millisecond, Run: func(context.Context, DetectorEnv) ([]AttentionInput, error) {
		runs.Add(1)
		return nil, nil
	}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runDetectorLoop(ctx, d, 0, nil)
		close(done)
	}()
	require.Eventually(t, func() bool { return runs.Load() >= 3 }, 3*time.Second, 10*time.Millisecond, "the detector must run again after each interval")
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the loop did not stop when its context was cancelled")
	}
	after := runs.Load()
	time.Sleep(60 * time.Millisecond)
	assert.Equal(t, after, runs.Load(), "no run after cancellation")
}

func TestRunDetectorLoop_DoesNotRunBeforeItsStartDelay(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	var runs atomic.Int32
	d := withDetectorDefaults(Detector{Name: "late", Interval: time.Hour, Run: func(context.Context, DetectorEnv) ([]AttentionInput, error) {
		runs.Add(1)
		return nil, nil
	}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runDetectorLoop(ctx, d, time.Hour, nil)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	assert.Zero(t, runs.Load())
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the loop did not stop while waiting for its start delay")
	}
}

func TestDetectorStartDelay_StaggersTheFirstRuns(t *testing.T) {
	assert.Equal(t, inboxStartDelay, detectorStartDelay(0))
	seen := map[time.Duration]bool{}
	var prev time.Duration
	for i := 0; i < 12; i++ {
		d := detectorStartDelay(i)
		assert.False(t, seen[d], "every detector starts at a different moment")
		assert.Greater(t, d, prev-1)
		seen[d], prev = true, d
	}
}

func TestInboxWorker_StopsWhenTheContextIsCancelled(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		inboxWorker(ctx, nil)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the inbox worker did not stop")
	}
}

func TestBuiltInDetectors_NeverClearItemsWhenDockerIsUnavailable(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	for _, d := range []struct{ kind, key string }{
		{"container_health", "broken:unhealthy:node-a:web"},
		{"memory", "risk:memory:node-a:web"},
		{"cve", "risk:cve:node-a:web"},
		{"scan_age", "stale:scan:node-a:web"},
		{"update", "stale:update:node-a:web"},
	} {
		_, err := RaiseAttention(AttentionInput{Key: d.key, Kind: d.kind, Source: inboxSource, Title: d.key, SubjectKind: "container", Subject: "web"})
		require.NoError(t, err)
	}

	// A nil client stands for "Docker is not reachable". Every detector must cope
	// with it, and none may read it as "nothing is wrong".
	for _, d := range registeredDetectors() {
		if d.Source != inboxSource {
			continue
		}
		env := newDetectorEnv(nil)
		env.Now = inboxNow
		assert.NotPanics(t, func() { _ = executeDetector(context.Background(), d, env) }, d.Name)
	}
	for _, key := range []string{"broken:unhealthy:node-a:web", "risk:memory:node-a:web", "risk:cve:node-a:web", "stale:scan:node-a:web", "stale:update:node-a:web"} {
		assert.Equal(t, AttentionOpen, itemStatus(t, key), key)
	}
	for _, s := range detectorStatuses() {
		switch s.Name {
		case "container-health", "memory-pressure", "critical-vulnerabilities", "scan-freshness", "image-updates":
			assert.NotEmpty(t, s.LastError, "%s must report that Docker is unavailable", s.Name)
		}
	}
}

func TestWakeExpiredSnoozes(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	past, future := inboxNow.Add(-time.Minute), inboxNow.Add(time.Hour)
	for _, it := range []AttentionItem{
		{Key: "expired", Status: AttentionSnoozed, SnoozedUntil: &past},
		{Key: "no-deadline", Status: AttentionSnoozed},
		{Key: "still-snoozed", Status: AttentionSnoozed, SnoozedUntil: &future},
		{Key: "open", Status: AttentionOpen},
		{Key: "resolved", Status: AttentionResolved, SnoozedUntil: &past},
	} {
		it := it
		require.NoError(t, db.GormDB.Create(&it).Error)
	}
	assert.EqualValues(t, 2, wakeExpiredSnoozes(inboxNow))
	assert.Equal(t, AttentionOpen, itemStatus(t, "expired"))
	assert.Equal(t, AttentionOpen, itemStatus(t, "no-deadline"))
	assert.Equal(t, AttentionSnoozed, itemStatus(t, "still-snoozed"))
	assert.Equal(t, AttentionResolved, itemStatus(t, "resolved"))
	assert.Nil(t, loadItem(t, "expired").SnoozedUntil)
	assert.EqualValues(t, 0, wakeExpiredSnoozes(inboxNow), "nothing left to wake")
}

func TestPruneAttentionItems_DeletesOldResolvedItemsOnly(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	old := inboxNow.Add(-31 * 24 * time.Hour)
	recent := inboxNow.Add(-29 * 24 * time.Hour)
	for _, it := range []AttentionItem{
		{Key: "old-resolved", Status: AttentionResolved, ResolvedAt: &old},
		{Key: "recent-resolved", Status: AttentionResolved, ResolvedAt: &recent},
		{Key: "ancient-open", Status: AttentionOpen, FirstSeen: old, LastSeen: old},
		{Key: "ancient-acked", Status: AttentionAcked, LastSeen: old},
		{Key: "ancient-snoozed", Status: AttentionSnoozed, LastSeen: old},
	} {
		it := it
		require.NoError(t, db.GormDB.Create(&it).Error)
	}
	deleted, err := pruneAttentionItems(inboxNow)
	require.NoError(t, err)
	assert.EqualValues(t, 1, deleted)
	var keys []string
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Order("item_key").Pluck("item_key", &keys).Error)
	assert.Equal(t, []string{"ancient-acked", "ancient-open", "ancient-snoozed", "recent-resolved"}, keys)
}

func TestPruneAttentionItems_EnforcesTheRowCap(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	prev := attentionRowCap
	attentionRowCap = 5
	t.Cleanup(func() { attentionRowCap = prev })

	at := func(days int) *time.Time { v := inboxNow.Add(-time.Duration(days) * 24 * time.Hour); return &v }
	seed := []AttentionItem{
		{Key: "resolved-1d", Status: AttentionResolved, ResolvedAt: at(1), Severity: AttentionCritical},
		{Key: "resolved-5d", Status: AttentionResolved, ResolvedAt: at(5), Severity: AttentionCritical},
		{Key: "resolved-9d", Status: AttentionResolved, ResolvedAt: at(9), Severity: AttentionCritical},
		{Key: "open-crit", Status: AttentionOpen, Severity: AttentionCritical, LastSeen: *at(0)},
		{Key: "open-low-stale", Status: AttentionOpen, Severity: AttentionLow, LastSeen: *at(20)},
		{Key: "open-low-fresh", Status: AttentionOpen, Severity: AttentionLow, LastSeen: *at(1)},
		{Key: "open-high", Status: AttentionOpen, Severity: AttentionHigh, LastSeen: *at(3)},
	}
	for _, it := range seed {
		it := it
		require.NoError(t, db.GormDB.Create(&it).Error)
	}
	deleted, err := pruneAttentionItems(inboxNow)
	require.NoError(t, err)
	assert.EqualValues(t, 2, deleted, "seven rows, cap five")
	assert.Equal(t, "missing (record not found)", itemStatus(t, "resolved-9d"), "oldest resolved items go first")
	assert.Equal(t, "missing (record not found)", itemStatus(t, "resolved-5d"))
	assert.Equal(t, AttentionResolved, itemStatus(t, "resolved-1d"))

	// Only unresolved items left over the cap: the least important and stalest go.
	require.NoError(t, db.GormDB.Where("status = ?", AttentionResolved).Delete(&AttentionItem{}).Error)
	for _, k := range []string{"extra-1", "extra-2", "extra-3"} {
		require.NoError(t, db.GormDB.Create(&AttentionItem{Key: k, Status: AttentionOpen, Severity: AttentionInfo, LastSeen: *at(2)}).Error)
	}
	deleted, err = pruneAttentionItems(inboxNow)
	require.NoError(t, err)
	assert.EqualValues(t, 2, deleted)
	assert.Equal(t, "missing (record not found)", itemStatus(t, "extra-1"))
	assert.Equal(t, "missing (record not found)", itemStatus(t, "extra-2"))
	assert.Equal(t, AttentionOpen, itemStatus(t, "extra-3"))
	for _, k := range []string{"open-crit", "open-high", "open-low-stale", "open-low-fresh"} {
		assert.Equal(t, AttentionOpen, itemStatus(t, k), k)
	}
}
