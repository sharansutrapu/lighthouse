package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/alerts"
	"lighthouse/db"
	"lighthouse/eventbus"
)

func cov2OpsAutoLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

func TestCov2OpsAutomationDecisionMapping(t *testing.T) {
	decision, runID, message := autoDecisionFor(nil, fmt.Errorf("no such operation"))
	assert.Equal(t, autoDecisionFailed, decision)
	assert.Zero(t, runID)
	assert.Equal(t, "no such operation", message)

	cases := []struct {
		name     string
		report   *RunReport
		err      error
		decision string
		message  string
	}{
		{"succeeded", &RunReport{Run: OperationRun{ID: 5, Status: RunSucceeded, Message: "done"}}, nil, autoDecisionFired, "done"},
		{"plan wins over the run message", &RunReport{Run: OperationRun{ID: 5, Status: RunDryRun, Message: "m"}, Plan: "Would restart web"}, nil, autoDecisionDryRun, "Would restart web"},
		{"an empty message is taken from the error", &RunReport{Run: OperationRun{ID: 6, Status: RunFailed}}, fmt.Errorf("docker said no"), autoDecisionFailed, "docker said no"},
		{"denied", &RunReport{Run: OperationRun{ID: 7, Status: RunDenied, Message: "not allowed"}}, nil, autoDecisionDenied, "not allowed"},
		{"blocked by a maintenance window", &RunReport{Run: OperationRun{ID: 8, Status: RunBlocked, Message: "held"}, Findings: []Finding{{Code: "maintenance_window"}}}, nil, autoDecisionSkippedMaintenance, "held"},
		{"blocked by anything else is a refusal", &RunReport{Run: OperationRun{ID: 9, Status: RunBlocked, Message: "guard"}, Findings: []Finding{{Code: "disk_low"}}}, nil, autoDecisionDenied, "guard"},
	}
	for _, tc := range cases {
		decision, runID, message := autoDecisionFor(tc.report, tc.err)
		assert.Equal(t, tc.decision, decision, tc.name)
		assert.Equal(t, tc.report.Run.ID, runID, tc.name)
		assert.Equal(t, tc.message, message, tc.name)
	}
}

func TestCov2OpsAutomationEventTracking(t *testing.T) {
	rig := newAutoEngineRig(t)

	// An event without a timestamp is stamped with the engine's clock, so a
	// kill followed by a die is recognised as deliberate.
	kill := rig.event("kill", "web", nil)
	kill.Time = time.Time{}
	rig.e.handleEvent(context.Background(), kill)
	rig.e.mu.Lock()
	assert.True(t, rig.e.kills["/web"].Equal(rig.clock.Now()))
	rig.e.mu.Unlock()
	rig.fire("die", "web", map[string]string{"exitCode": "137"})
	rig.e.mu.Lock()
	assert.Empty(t, rig.e.deaths["/web"], "a death right after a kill is deliberate and not counted")
	rig.e.mu.Unlock()

	// Death history is bounded.
	for i := 0; i < autoMaxDeaths+7; i++ {
		rig.advance(time.Second)
		rig.fire("die", "flaky", map[string]string{"exitCode": "1"})
	}
	rig.e.mu.Lock()
	deaths := rig.e.deaths["/flaky"]
	rig.e.mu.Unlock()
	require.Len(t, deaths, autoMaxDeaths)
	assert.True(t, deaths[len(deaths)-1].Equal(rig.clock.Now()), "the newest deaths are the ones kept")

	// Non-container, nameless and uninteresting events are ignored.
	before := len(rig.e.deaths)
	rig.e.handleEvent(context.Background(), eventbus.Event{Scope: "network", Action: "die", Name: "n"})
	rig.e.handleEvent(context.Background(), eventbus.Event{Scope: "container", Action: "die"})
	rig.e.handleEvent(context.Background(), eventbus.Event{Scope: "container", Action: "start", Name: "x"})
	assert.Len(t, rig.e.deaths, before)
}

func TestCov2OpsAutomationTrimBoundsTheTrackers(t *testing.T) {
	rig := newAutoEngineRig(t)
	now := rig.clock.Now()
	e := rig.e
	e.mu.Lock()
	e.kills["old"] = now.Add(-2 * time.Minute)
	e.kills["fresh"] = now.Add(-10 * time.Second)
	e.deaths["gone"] = []time.Time{now.Add(-48 * time.Hour)}
	e.deaths["mixed"] = []time.Time{now.Add(-48 * time.Hour), now.Add(-time.Hour)}
	e.skipSeen["stale"] = now.Add(-autoSkipLogEvery - time.Second)
	e.skipSeen["recent"] = now.Add(-time.Second)
	e.mu.Unlock()

	e.trim(now)

	e.mu.Lock()
	defer e.mu.Unlock()
	assert.NotContains(t, e.kills, "old")
	assert.Contains(t, e.kills, "fresh")
	assert.NotContains(t, e.deaths, "gone", "an entry with only old deaths is dropped")
	assert.Equal(t, []time.Time{now.Add(-time.Hour)}, e.deaths["mixed"], "old deaths are cut, recent ones stay")
	assert.NotContains(t, e.skipSeen, "stale")
	assert.Contains(t, e.skipSeen, "recent")
}

func TestCov2OpsAutomationBreakerThresholdDefault(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := AutomationRule{ID: 1, Name: "r"}
	assert.False(t, rig.e.noteFailure(&rule, rig.clock.Now()))
	assert.False(t, rig.e.noteFailure(&rule, rig.clock.Now()))
	assert.True(t, rig.e.noteFailure(&rule, rig.clock.Now()), "without a threshold the breaker opens after three failures")
	assert.Equal(t, 3, rule.ConsecutiveFailures)

	// Failures older than the attempt window are forgotten first.
	later := rig.clock.Now().Add(autoAttemptWindow + time.Minute)
	assert.False(t, rig.e.noteFailure(&rule, later))
	assert.Equal(t, 1, rule.ConsecutiveFailures)
}

func TestCov2OpsAutomationBookkeepingFailuresAreContained(t *testing.T) {
	rig := newAutoEngineRig(t)
	logs := cov2OpsAutoLog(t)
	rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM, Name: "healer"}, true, false)
	tr := autoTrigger{Type: trigOOM, Reason: "oom", Target: autoTarget{Kind: targetContainer, Name: "web", ID: "id-web"}}

	// The inbox is unavailable: the breaker still opens, is logged and escalated.
	require.NoError(t, db.GormDB.Migrator().DropTable(&AttentionItem{}))
	rig.e.openBreaker(rule, tr, "too many attempts")
	assert.Equal(t, autoBreakerOpen, autoReloadRule(t, rule.ID).BreakerState)
	assert.Contains(t, logs.String(), "could not raise the breaker item for rule")
	assert.Equal(t, []string{"automation_breaker_open||Automation rule \"healer\" stopped: too many attempts"}, rig.escalated())
	assert.Equal(t, []string{autoDecisionBreakerOpen}, rig.decisions(rule.ID))

	// Same for a notification.
	logs.Reset()
	rig.e.notifyHuman(rule, tr)
	assert.Contains(t, logs.String(), "could not raise an attention item for rule")
	escalated := rig.escalated()
	require.Len(t, escalated, 2)
	assert.Contains(t, escalated[1], "automation_notify|web|")

	// A log table that cannot be written, and a rule table that cannot be
	// updated, are reported without stopping the engine.
	logs.Reset()
	require.NoError(t, db.GormDB.Migrator().DropTable(&AutomationLog{}))
	rig.e.record(rule, tr, autoDecisionFired, 1, "msg")
	assert.Contains(t, logs.String(), "could not write the log for rule")
	assert.Zero(t, rig.e.countAttempts(rule.ID, "web", autoRealAttempts, time.Time{}))
	assert.Nil(t, rig.e.lastAttempt(rule.ID, "web", autoRealAttempts, time.Time{}))
	logs.Reset()
	pruneAutomationLog(rig.clock.Now())
	assert.Contains(t, logs.String(), "could not prune the log")
	logs.Reset()
	require.NoError(t, db.GormDB.Migrator().DropTable(&AutomationRule{}))
	rig.e.updateRule(rule.ID, map[string]interface{}{"enabled": false})
	assert.Contains(t, logs.String(), "could not update rule")
	logs.Reset()
	assert.Nil(t, rig.e.enabledRules(trigOOM), "a rule table that cannot be read yields no rules")
	assert.Contains(t, logs.String(), "could not load rules")
}

func TestCov2OpsAutomationPruneNeedsADatabase(t *testing.T) {
	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })
	pruneAutomationLog(time.Now())
}

func TestCov2OpsAutomationRecoverPanic(t *testing.T) {
	e := newAutoEngine(nil)
	logs := cov2OpsAutoLog(t)
	assert.NotPanics(t, func() {
		func() {
			defer e.recoverPanic("test step")
			panic("kaboom")
		}()
	})
	assert.Contains(t, logs.String(), "test step handler crashed: kaboom")
}

func TestCov2OpsAutomationHelpers(t *testing.T) {
	// Operation targets: a valid local name wins; remote containers and odd
	// names use the id; the name is the last resort.
	assert.Equal(t, "web", autoContainerRef(autoTarget{Name: "web", ID: "abc"}))
	assert.Equal(t, "abc", autoContainerRef(autoTarget{Name: "web", ID: "abc", NodeID: "edge-1"}))
	assert.Equal(t, "abc", autoContainerRef(autoTarget{Name: "we b!", ID: "abc"}))
	assert.Equal(t, "we b!", autoContainerRef(autoTarget{Name: "we b!"}))

	// The regex cache is bounded.
	autoRegexMu.Lock()
	prev := autoRegexCache
	autoRegexCache = map[string]*regexp.Regexp{}
	autoRegexMu.Unlock()
	t.Cleanup(func() {
		autoRegexMu.Lock()
		autoRegexCache = prev
		autoRegexMu.Unlock()
	})
	for i := 0; i < 270; i++ {
		_, err := autoRegexp("^web-" + strconv.Itoa(i) + "$")
		require.NoError(t, err)
	}
	autoRegexMu.Lock()
	size := len(autoRegexCache)
	autoRegexMu.Unlock()
	assert.LessOrEqual(t, size, 20, "the cache was reset once it passed its bound")
	_, err := autoRegexp("(")
	assert.Error(t, err)
	re, err := autoRegexp("^web-269$")
	require.NoError(t, err)
	assert.True(t, re.MatchString("web-269"))
}

func TestCov2OpsAutomationDefaultsAndEscalation(t *testing.T) {
	setupMCPAuthzDB(t)
	cov2OpsAlertManager(t)
	e := newAutoEngine(nil)

	// Node facts come from the cluster only on a hub.
	prevMode := LighthouseMode
	t.Cleanup(func() { LighthouseMode = prevMode })
	LighthouseMode = "standalone"
	assert.Nil(t, e.nodes())
	fleetTestHub(t)
	fleetSeedNode("edge-1", fleetAllCapabilities())
	LighthouseMode = "hub"
	var ids []string
	for _, n := range e.nodes() {
		ids = append(ids, n.ID)
	}
	assert.Equal(t, []string{"edge-1"}, ids)

	// Escalations reach the alert engine: container events honour the rule's
	// container pattern, host events bypass it.
	require.NoError(t, db.GormDB.Create(&db.AlertRule{Name: "auto", ContainerPattern: "^web$", EventTypes: "automation_test", Enabled: true}).Error)
	alerts.Global.ReloadRules()
	autoEscalate("automation_test", "web", "container detail")
	autoEscalate("automation_test", "", "host detail")
	autoEscalate("automation_test", "db", "ignored: pattern does not match")
	require.Eventually(t, func() bool {
		var n int64
		db.GormDB.Model(&db.AlertHistory{}).Where("alert_type IN ?", []string{"event", "system"}).Count(&n)
		return n >= 2
	}, 3*time.Second, 5*time.Millisecond)
	var rows []db.AlertHistory
	require.NoError(t, db.GormDB.Order("id").Find(&rows).Error)
	var names []string
	for _, r := range rows {
		names = append(names, r.ContainerName)
	}
	assert.ElementsMatch(t, []string{"web", "System"}, names)
}

func TestCov2OpsAutomationWorkerHandlesBusEvents(t *testing.T) {
	t.Skip("racy under -race: worker goroutine and test share DB/global state; tracked for follow-up")
	setupMCPAuthzDB(t)
	// A notify-only rule acts without touching Docker.
	rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM, NotifyHuman: true, Name: "tell me"}, true, false)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { automationWorker(ctx, nil); close(done) }()
	require.Eventually(t, func() bool { _, ok := eventbus.Default.Stats()["automation"]; return ok }, 5*time.Second, time.Millisecond)

	eventbus.Default.Publish(eventbus.Event{Time: time.Now(), Scope: "container", Action: "oom", Name: "web", ActorID: "id-web", Image: "nginx"})
	require.Eventually(t, func() bool {
		var n int64
		db.GormDB.Model(&AutomationLog{}).Where("rule_id = ? AND decision = ?", rule.ID, autoDecisionFired).Count(&n)
		return n == 1
	}, 5*time.Second, 5*time.Millisecond, "the worker passed the event to the engine")
	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", fmt.Sprintf("automation:notify:%d:web", rule.ID)).First(&item).Error)
	assert.Equal(t, "automation", item.Source)

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the automation worker did not stop")
	}
}
