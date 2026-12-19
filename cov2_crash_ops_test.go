package main

import (
	"bytes"
	"context"
	"log"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/alerts"
	"lighthouse/db"
)

func cov2OpsCrashLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

// cov2OpsAlertManager installs a private alert engine with a short grouping
// window, so an alert reaches the history within milliseconds, and puts the
// previous engine back afterwards.
func cov2OpsAlertManager(t *testing.T) {
	t.Helper()
	prevGlobal := alerts.Global
	prevWindow := alerts.SetGroupingWindow(5 * time.Millisecond)
	mgr := alerts.NewAlertManager(nil)
	t.Cleanup(func() {
		mgr.Stop()
		alerts.SetGroupingWindow(prevWindow)
		alerts.Global = prevGlobal
	})
}

func TestCov2OpsCrashWorkerDefaultsAndMain(t *testing.T) {
	crashTestDB(t)
	cov2OpsAlertManager(t)
	w := newCrashWorker(nil)
	prevNode := NodeID
	NodeID = "node-z"
	t.Cleanup(func() { NodeID = prevNode })
	assert.Equal(t, "node-z", w.nodeID(), "the worker reads the live node id")

	// The default alert hook reaches the alert engine.
	require.NoError(t, db.GormDB.Create(&db.AlertRule{Name: "crash alerts", ContainerPattern: ".*", EventTypes: crashAlertEvent, Enabled: true}).Error)
	alerts.Global.ReloadRules()
	w.alert(crashAlertEvent, "web", "web exited with code 1")
	require.Eventually(t, func() bool {
		var n int64
		db.GormDB.Model(&db.AlertHistory{}).Where("container_name = ? AND alert_type = ? AND details LIKE ?", "web", "event", "%exited with code 1%").Count(&n)
		return n == 1
	}, 3*time.Second, 5*time.Millisecond, "the alert engine recorded the crash event")

	// The registered worker entry point stops when its context ends.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { crashWorkerMain(ctx, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("crashWorkerMain ignored cancellation")
	}
}

func TestCov2OpsCrashWorkerTimersRunMaintenanceAndPruning(t *testing.T) {
	crashTestDB(t)
	_, err := RaiseAttention(AttentionInput{Key: "crash:ghost", Kind: crashAttentionKind, Source: crashAttentionSource, Title: "ghost crashed", SubjectKind: "container", Subject: "ghost"})
	require.NoError(t, err)
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("item_key = ?", "crash:ghost").Update("last_seen", time.Now().Add(-time.Hour)).Error)

	docker := newCrashDocker(t) // knows no container: everything is "no such container"
	w, _ := newTestCrashWorker(docker.client())
	startCrashWorker(t, w, func(w *crashWorker) {
		w.maintEvery = 5 * time.Millisecond
		w.pruneEvery = 5 * time.Millisecond
	})

	require.Eventually(t, func() bool {
		var item AttentionItem
		return db.GormDB.Where("item_key = ?", "crash:ghost").First(&item).Error == nil && item.Status == AttentionResolved
	}, 5*time.Second, 5*time.Millisecond, "the maintenance timer resolves the item of a container that is gone")

	// A report older than the retention window that appears after start-up is
	// removed by the next prune tick.
	require.NoError(t, db.GormDB.Create(&CrashReport{ContainerName: "stale", NodeID: "n", CreatedAt: time.Now().AddDate(0, 0, -60)}).Error)
	require.Eventually(t, func() bool { return countReports(t, "stale") == 0 }, 5*time.Second, 5*time.Millisecond, "the prune timer applies retention")
}

func TestCov2OpsCrashDispatchStopsWhenNoSlotFrees(t *testing.T) {
	crashTestDB(t)
	w, sink := newTestCrashWorker(nil)
	for i := 0; i < cap(w.sem); i++ {
		w.sem <- struct{}{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.dispatch(ctx, []*crashDeath{exitDeath("c1", "web", time.Now(), 1)})
	w.wg.Wait()
	assert.Zero(t, reportCount(t), "a capture that never got a slot stores nothing")
	assert.Empty(t, sink.all())
}

func TestCov2OpsCrashProcessFailuresAreContained(t *testing.T) {
	crashTestDB(t)
	logs := cov2OpsCrashLog(t)
	w, sink := newTestCrashWorker(nil)
	death := exitDeath("c1", "web", time.Now(), 1)

	// The store fails: the failure is logged and nothing is announced.
	require.NoError(t, db.GormDB.Migrator().DropTable(&CrashReport{}))
	w.process(context.Background(), death)
	assert.Contains(t, logs.String(), "could not capture a report for web")
	assert.Empty(t, sink.all())
	var audits int64
	db.GormDB.Model(&db.AuditLog{}).Where("action = ?", crashAuditAction).Count(&audits)
	assert.Zero(t, audits)

	// A cancelled run stays quiet: that is a shutdown, not a failure.
	logs.Reset()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.process(ctx, death)
	assert.NotContains(t, logs.String(), "could not capture")
}

func TestCov2OpsCrashAttentionActionsAndFailures(t *testing.T) {
	crashTestDB(t)
	logs := cov2OpsCrashLog(t)
	w, _ := newTestCrashWorker(nil)
	report := func(name string) *crashCaptured {
		return &crashCaptured{Report: &CrashReport{ID: 7, ContainerID: "0123456789ab", ContainerName: name, NodeID: "n", Reason: crashReasonExit, ExitCode: 1, Image: "img"}}
	}

	// A name Docker accepts is the restart target; one with a dot is not an
	// operation target, so the id is used.
	w.raiseAttention(report("web"))
	w.raiseAttention(report("web.1"))
	actionsOf := func(name string) []AttentionAction {
		var item AttentionItem
		require.NoError(t, db.GormDB.Where("item_key = ?", "crash:"+name).First(&item).Error)
		return DecodeAttentionActions(item)
	}
	require.Len(t, actionsOf("web"), 2)
	assert.Equal(t, map[string]string{"container": "web"}, actionsOf("web")[1].Params)
	require.Len(t, actionsOf("web.1"), 2)
	assert.Equal(t, map[string]string{"container": "0123456789ab"}, actionsOf("web.1")[1].Params)

	// A container that is already gone gets no restart action.
	gone := report("gone")
	gone.Gone = true
	w.raiseAttention(gone)
	assert.Len(t, actionsOf("gone"), 1)

	// An inbox that cannot store the item is logged, not fatal.
	require.NoError(t, db.GormDB.Migrator().DropTable(&AttentionItem{}))
	w.raiseAttention(report("later"))
	assert.Contains(t, logs.String(), "could not raise an attention item for later")

	// The recovery pass tolerates the same failure.
	w.resolveRecovered(context.Background())
}

func TestCov2OpsCrashResolveRecoveredHonoursCancellation(t *testing.T) {
	crashTestDB(t)
	_, err := RaiseAttention(AttentionInput{Key: "crash:gone", Kind: crashAttentionKind, Source: crashAttentionSource, Title: "gone crashed", SubjectKind: "container", Subject: "gone"})
	require.NoError(t, err)
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("item_key = ?", "crash:gone").Update("last_seen", time.Now().Add(-time.Hour)).Error)
	w, _ := newTestCrashWorker(newCrashDocker(t).client())

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.resolveRecovered(ctx)
	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", "crash:gone").First(&item).Error)
	assert.Equal(t, AttentionOpen, item.Status, "a cancelled pass resolves nothing")

	w.resolveRecovered(context.Background())
	require.NoError(t, db.GormDB.Where("item_key = ?", "crash:gone").First(&item).Error)
	assert.Equal(t, AttentionResolved, item.Status)
}

func TestCov2OpsCrashResourceMatchingEdges(t *testing.T) {
	crashTestDB(t)
	death := exitDeath("0123456789abcdef", "web", time.Now(), 1)
	stack := db.Stack{Name: "Shop"}
	require.NoError(t, db.GormDB.Create(&stack).Error)
	other := db.Stack{Name: "other"}
	require.NoError(t, db.GormDB.Create(&other).Error)

	for _, tc := range []struct {
		resource string
		want     bool
	}{
		{"web", true},
		{"Container:web", true},
		{" container: 0123456789abcdef ", true},
		{"Container:0123456789ab", true},
		{"Container:012345", true},
		{"Container:01234", false},
		{"Container:", false},
		{"", false},
		{"Container:ZZZZZZZZ", false},
		{"other-web", false},
		{"Stack:shop", true},
		{"stack:" + strconv.Itoa(int(stack.ID)), true},
		{"stack:" + strconv.Itoa(int(other.ID)), false},
		{"stack:99999", false},
		{"stack:unknown", false},
		{"stack:", false},
	} {
		assert.Equal(t, tc.want, crashResourceTargets(tc.resource, death), tc.resource)
	}
	assert.False(t, crashIsLowerHex(""))
	assert.False(t, crashIsLowerHex("abcdeg"))
	assert.False(t, crashIsLowerHex("ABCDEF"))
	assert.True(t, crashIsLowerHex("09af"))

	noProject := &crashDeath{ID: "x", Name: "plain"}
	assert.False(t, crashStackTargets("shop", noProject), "a container outside any compose project is never matched by a stack")

	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })
	assert.False(t, crashInitiatedByLightHouse(death), "without a database nothing can be attributed to LightHouse")
}
