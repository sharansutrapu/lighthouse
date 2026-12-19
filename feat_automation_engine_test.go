package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"lighthouse/cluster"
	"lighthouse/db"
	"lighthouse/eventbus"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type autoEngineRig struct {
	t      *testing.T
	e      *autoEngine
	runner *autoFakeRunner
	clock  *autoTestClock

	mu          sync.Mutex
	escalations []string
	containers  []autoContainer
	listErr     error
	diskTotal   int64
	diskUsed    int64
	diskErr     error
	nodes       []cluster.NodeStatus
}

func (r *autoEngineRig) wire(e *autoEngine) {
	e.now = r.clock.Now
	e.containers = func(context.Context, *client.Client) ([]autoContainer, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		return append([]autoContainer(nil), r.containers...), r.listErr
	}
	e.disk = func() (int64, int64, error) { return r.diskTotal, r.diskUsed, r.diskErr }
	e.nodes = func() []cluster.NodeStatus { return r.nodes }
	e.escalate = func(eventType, container, details string) {
		r.mu.Lock()
		r.escalations = append(r.escalations, eventType+"|"+container+"|"+details)
		r.mu.Unlock()
	}
	r.e = e
}

// newAutoEngineRig builds an engine with a fake operation runner, a fake clock
// and fake host facts, on top of the shared MCP test users.
func newAutoEngineRig(t *testing.T) *autoEngineRig {
	t.Helper()
	setupMCPAuthzDB(t)
	rig := &autoEngineRig{t: t, runner: &autoFakeRunner{}, clock: &autoTestClock{t: autoUTC(2024, 6, 1, 12, 0)}}
	e := newAutoEngine(nil)
	e.run = rig.runner.run
	rig.wire(e)
	return rig
}

// newAutoRealRig runs the real operation pipeline against a mocked Docker daemon.
func newAutoRealRig(t *testing.T) (*autoEngineRig, *opsDocker) {
	t.Helper()
	opsTestEnv(t)
	od, cli := newOpsDocker(t)
	rig := &autoEngineRig{t: t, runner: &autoFakeRunner{}, clock: &autoTestClock{t: autoUTC(2024, 6, 1, 12, 0)}}
	rig.wire(newAutoEngine(cli))
	return rig, od
}

func (r *autoEngineRig) event(action, name string, attrs map[string]string) eventbus.Event {
	a := map[string]string{"name": name, "image": "nginx:alpine"}
	for k, v := range attrs {
		a[k] = v
	}
	return eventbus.Event{Time: r.clock.Now(), Scope: "container", Action: action, ActorID: "id-" + name, Name: name, Image: "nginx:alpine", Attributes: a}
}

func (r *autoEngineRig) fire(action, name string, attrs map[string]string) {
	r.e.handleEvent(context.Background(), r.event(action, name, attrs))
}

func (r *autoEngineRig) advance(d time.Duration) { r.clock.Set(r.clock.Now().Add(d)) }

func (r *autoEngineRig) tick() { r.e.tick(context.Background()) }

func (r *autoEngineRig) logs(ruleID uint) []AutomationLog {
	var rows []AutomationLog
	require.NoError(r.t, db.GormDB.Where("rule_id = ?", ruleID).Order("id").Find(&rows).Error)
	return rows
}

func (r *autoEngineRig) decisions(ruleID uint) []string {
	var out []string
	for _, l := range r.logs(ruleID) {
		out = append(out, l.Decision)
	}
	return out
}

func (r *autoEngineRig) escalated() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.escalations...)
}

func autoReloadRule(t *testing.T, id uint) AutomationRule {
	t.Helper()
	var rule AutomationRule
	require.NoError(t, db.GormDB.First(&rule, id).Error)
	return rule
}

func autoSeedRule(t *testing.T, r AutomationRule, enabled, dryRun bool) AutomationRule {
	t.Helper()
	if r.Name == "" {
		r.Name = "heal"
	}
	if r.OwnerUserID == 0 {
		r.OwnerUserID = mcpAdmin
	}
	if r.TriggerType == "" {
		r.TriggerType = trigOOM
	}
	if r.TriggerParamsJSON == "" {
		r.TriggerParamsJSON = "{}"
	}
	if r.ScopeJSON == "" {
		r.ScopeJSON = "{}"
	}
	if r.OpID == "" && !r.NotifyHuman {
		r.OpID = "container.restart"
	}
	if r.ParamsTemplate == "" {
		r.ParamsTemplate = "{}"
		if r.OpID != "" {
			r.ParamsTemplate = `{"container":"{{container}}"}`
		}
	}
	if r.CooldownSeconds == 0 {
		r.CooldownSeconds = 300
	}
	if r.MaxAttemptsPerHour == 0 {
		r.MaxAttemptsPerHour = 3
	}
	if r.BreakerThreshold == 0 {
		r.BreakerThreshold = 3
	}
	r.BreakerState = autoBreakerClosed
	r.Enabled, r.DryRun = true, false
	require.NoError(t, db.GormDB.Create(&r).Error)
	updates := map[string]interface{}{}
	if !enabled {
		updates["enabled"] = false
	}
	if dryRun {
		updates["dry_run"] = true
	}
	if len(updates) > 0 {
		require.NoError(t, db.GormDB.Model(&AutomationRule{}).Where("id = ?", r.ID).Updates(updates).Error)
	}
	return autoReloadRule(t, r.ID)
}

func TestEngine_AnOOMRuleRunsTheOperationAsItsOwner(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM}, true, false)

	rig.fire("oom", "web", map[string]string{"lighthouse.env": "staging", "DB_PASSWORD": "hunter2"})

	require.Equal(t, 1, rig.runner.count())
	call := rig.runner.calls[0]
	assert.Equal(t, ActorAutomation, call.Actor.Kind)
	assert.Equal(t, mcpAdmin, call.Actor.UserID, "the rule acts as its owner")
	assert.Equal(t, "automation #1 heal", call.Actor.Via)
	assert.Equal(t, "container.restart", call.OpID)
	assert.Equal(t, map[string]string{"container": "web"}, call.Params)
	assert.False(t, call.Opts.DryRun)
	assert.False(t, call.Opts.Force, "automation never forces past a guard")

	logs := rig.logs(rule.ID)
	require.Len(t, logs, 1)
	assert.Equal(t, autoDecisionFired, logs[0].Decision)
	assert.EqualValues(t, 101, logs[0].RunID)
	assert.Equal(t, "web", logs[0].Subject)
	assert.Equal(t, trigOOM, logs[0].TriggerType)
	var evidence map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(logs[0].TriggerEvidenceJSON), &evidence))
	assert.Equal(t, "web", evidence["container"])
	assert.Equal(t, "killed for exceeding its memory limit", evidence["reason"])
	assert.NotContains(t, logs[0].TriggerEvidenceJSON, "hunter2", "evidence never carries environment values")
	assert.NotNil(t, autoReloadRule(t, rule.ID).LastFiredAt)
}

func TestEngine_NewRulesStartInDryRunAndChangeNothing(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM}, true, true)

	rig.fire("oom", "web", nil)
	require.Equal(t, 1, rig.runner.count())
	assert.True(t, rig.runner.calls[0].Opts.DryRun, "a dry-run rule only asks the pipeline for a plan")
	logs := rig.logs(rule.ID)
	require.Len(t, logs, 1)
	assert.Equal(t, autoDecisionDryRun, logs[0].Decision)
	assert.Contains(t, logs[0].Message, "Would run container.restart")
	assert.Nil(t, autoReloadRule(t, rule.ID).LastFiredAt)

	t.Run("dry runs obey the cooldown, so the log shows realistic firing", func(t *testing.T) {
		rig.advance(time.Minute)
		rig.fire("oom", "web", nil)
		assert.Equal(t, []string{autoDecisionDryRun, autoDecisionSkippedCooldown}, rig.decisions(rule.ID))
		rig.advance(6 * time.Minute)
		rig.fire("oom", "web", nil)
		assert.Equal(t, []string{autoDecisionDryRun, autoDecisionSkippedCooldown, autoDecisionDryRun}, rig.decisions(rule.ID))
	})

	t.Run("a dry-run rule whose owner could not act shows denied before it is ever switched on", func(t *testing.T) {
		rig, od := newAutoRealRig(t)
		rule := autoSeedRule(t, AutomationRule{OwnerUserID: mcpObserver, TriggerType: trigOOM}, true, true)
		rig.fire("oom", "web", nil)
		assert.Equal(t, []string{autoDecisionDenied}, rig.decisions(rule.ID))
		assert.Empty(t, od.recorded())
	})
}

func TestEngine_ScopeDecidesWhichEventsAreAboutARule(t *testing.T) {
	prevExcluded := excludedContainerNames
	excludedContainerNames = []string{"secret-internal"}
	t.Cleanup(func() { excludedContainerNames = prevExcluded })

	tests := []struct {
		name      string
		scope     string
		container string
		image     string
		attrs     map[string]string
		node      string
		want      int
	}{
		{"no scope covers everything", `{}`, "web", "nginx", nil, "", 1},
		{"matching regex", `{"container_regex":"^we"}`, "web", "nginx", nil, "", 1},
		{"regex that does not match", `{"container_regex":"^db"}`, "web", "nginx", nil, "", 0},
		{"environment label matches case-insensitively", `{"env":"Staging"}`, "web", "nginx", map[string]string{"lighthouse.env": "staging"}, "", 1},
		{"environment label differs", `{"env":"staging"}`, "web", "nginx", map[string]string{"lighthouse.env": "dev"}, "", 0},
		{"environment label missing", `{"env":"staging"}`, "web", "nginx", nil, "", 0},
		{"local only, local container", `{"node_id":"local"}`, "web", "nginx", nil, "", 1},
		{"local only, remote container", `{"node_id":"local"}`, "web", "nginx", nil, "edge-1", 0},
		{"one node, that node", `{"node_id":"edge-1"}`, "web", "nginx", nil, "edge-1", 1},
		{"one node, another node", `{"node_id":"edge-1"}`, "web", "nginx", nil, "edge-2", 0},
		{"a broken stored regex covers nothing", `{"container_regex":"("}`, "web", "nginx", nil, "", 0},
		{"the platform container is never automated, even by an admin", `{}`, "lighthouse", "lighthouse:latest", nil, "", 0},
		{"a container whose image is the platform", `{}`, "ui", "ghcr.io/x/lighthouse:1", nil, "", 0},
		{"EXCLUDE_CONTAINERS applies to automation", `{}`, "secret-internal", "busybox", nil, "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rig := newAutoEngineRig(t)
			rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM, ScopeJSON: tc.scope}, true, false)
			ev := rig.event("oom", tc.container, tc.attrs)
			ev.Image, ev.NodeID = tc.image, tc.node
			rig.e.handleEvent(context.Background(), ev)
			assert.Equal(t, tc.want, rig.runner.count())
			assert.Len(t, rig.logs(rule.ID), tc.want, "an event that is not about the rule leaves no trace")
		})
	}

	t.Run("a restricted owner's rule never reaches containers they cannot see", func(t *testing.T) {
		rig := newAutoEngineRig(t)
		rule := autoSeedRule(t, AutomationRule{OwnerUserID: mcpStarter, TriggerType: trigOOM, OpID: "container.start", ParamsTemplate: `{"container":"{{container}}"}`}, true, false)
		rig.fire("oom", "db", nil)
		assert.Zero(t, rig.runner.count())
		assert.Empty(t, rig.logs(rule.ID), "no 'denied' row either: the log must not reveal the hidden container")
		rig.fire("oom", "web", nil)
		assert.Equal(t, 1, rig.runner.count())
	})
}

func TestEngine_ProductionContainersNeedAnExplicitOptIn(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM}, true, false)

	for i, env := range []string{"prod", "Production", " PROD "} {
		rig.advance(10 * time.Minute)
		rig.fire("oom", "api", map[string]string{"lighthouse.env": env})
		assert.Zero(t, rig.runner.count(), "env %q (%d)", env, i)
	}
	logs := rig.logs(rule.ID)
	require.NotEmpty(t, logs)
	for _, l := range logs {
		assert.Equal(t, autoDecisionSkippedScope, l.Decision)
		assert.Contains(t, l.Message, "production")
	}

	rig.fire("oom", "web", map[string]string{"lighthouse.env": "staging"})
	assert.Equal(t, 1, rig.runner.count(), "other environments are unaffected")

	require.NoError(t, db.GormDB.Model(&AutomationRule{}).Where("id = ?", rule.ID).Update("prod_opt_in", true).Error)
	rig.fire("oom", "api", map[string]string{"lighthouse.env": "prod"})
	assert.Equal(t, 2, rig.runner.count(), "with the opt-in a production container is in scope")
}

func TestEngine_SkippedDecisionsAreLoggedOncePerWindow(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM}, true, false)
	for i := 0; i < 10; i++ {
		rig.fire("oom", "api", map[string]string{"lighthouse.env": "prod"})
		rig.advance(30 * time.Second)
	}
	assert.Len(t, rig.logs(rule.ID), 1, "ten events in five minutes are one log row, not ten")
	rig.advance(6 * time.Minute)
	rig.fire("oom", "api", map[string]string{"lighthouse.env": "prod"})
	assert.Len(t, rig.logs(rule.ID), 2)
}

func TestEngine_MaintenanceWindowsHoldAutomation(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM}, true, false)
	now := rig.clock.Now()
	autoSeedWindow(t, MaintenanceWindow{Name: "db only", ScopeKind: maintScopePattern, Pattern: "^db$", HoldAutomation: true, StartsAt: autoTimePtr(now.Add(-time.Hour)), EndsAt: autoTimePtr(now.Add(time.Hour))})
	autoSeedWindow(t, MaintenanceWindow{Name: "alerts only", ScopeKind: maintScopeAll, SuppressAlerts: true, StartsAt: autoTimePtr(now.Add(-time.Hour)), EndsAt: autoTimePtr(now.Add(time.Hour))})

	rig.fire("oom", "db", nil)
	assert.Zero(t, rig.runner.count())
	logs := rig.logs(rule.ID)
	require.Len(t, logs, 1)
	assert.Equal(t, autoDecisionSkippedMaintenance, logs[0].Decision)
	assert.Contains(t, logs[0].Message, `"db only"`)

	rig.fire("oom", "web", nil)
	assert.Equal(t, 1, rig.runner.count(), "a window for another container, or one that only mutes alerts, does not hold this rule")

	rig.advance(2 * time.Hour)
	rig.fire("oom", "db", nil)
	assert.Equal(t, 2, rig.runner.count(), "the hold ends with the window")
}

func TestEngine_CooldownSpacesOutAttempts(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM, MaxAttemptsPerHour: 10, BreakerThreshold: 10}, true, false)

	rig.fire("oom", "web", nil)
	rig.advance(60 * time.Second)
	rig.fire("oom", "web", nil)
	rig.fire("oom", "db", nil)
	assert.Equal(t, 2, rig.runner.count(), "the cooldown is per container: web is cooling down, db is not")
	rig.advance(5 * time.Minute)
	rig.fire("oom", "web", nil)
	assert.Equal(t, 3, rig.runner.count())

	assert.Equal(t, []string{autoDecisionFired, autoDecisionSkippedCooldown, autoDecisionFired, autoDecisionFired}, rig.decisions(rule.ID))
	assert.Contains(t, rig.logs(rule.ID)[1].Message, "cooling down")

	t.Run("no cooldown means every event may act", func(t *testing.T) {
		rig := newAutoEngineRig(t)
		rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM, MaxAttemptsPerHour: 10, BreakerThreshold: 10}, true, false)
		require.NoError(t, db.GormDB.Model(&AutomationRule{}).Where("id = ?", rule.ID).Update("cooldown_seconds", 0).Error)
		rig.fire("oom", "web", nil)
		rig.fire("oom", "web", nil)
		assert.Equal(t, 2, rig.runner.count())
	})
}

func TestEngine_HourlyAttemptLimitOpensTheBreakerAndEscalates(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := autoSeedRule(t, AutomationRule{Name: "heal web", TriggerType: trigOOM, CooldownSeconds: 30, MaxAttemptsPerHour: 2, BreakerThreshold: 10}, true, false)

	for i := 0; i < 3; i++ {
		rig.fire("oom", "web", nil)
		rig.advance(time.Minute)
	}
	assert.Equal(t, 2, rig.runner.count(), "the third attempt within the hour is never made")
	assert.Equal(t, []string{autoDecisionFired, autoDecisionFired, autoDecisionBreakerOpen}, rig.decisions(rule.ID))
	got := autoReloadRule(t, rule.ID)
	assert.Equal(t, autoBreakerOpen, got.BreakerState)
	assert.NotNil(t, got.BreakerOpenedAt)
	assert.Contains(t, rig.logs(rule.ID)[2].Message, "limit 2")

	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", fmt.Sprintf("automation:breaker:%d", rule.ID)).First(&item).Error)
	assert.Equal(t, AttentionHigh, item.Severity)
	assert.Equal(t, AttentionOpen, item.Status)
	assert.Equal(t, "automation", item.Source)
	assert.Contains(t, item.Title, "heal web")
	assert.Contains(t, item.Detail, "reset the circuit breaker")
	assert.Equal(t, "automation", item.SubjectKind)
	assert.Equal(t, "heal web", item.Subject)
	owned := item
	owned.Owner = "alice"
	assert.True(t, attentionVisibleTo(&UserClaims{ID: 7, Username: "alice"}, owned), "the owner sees the stopped rule without any system permission")
	assert.False(t, attentionVisibleTo(&UserClaims{ID: 8, Username: "bob"}, owned))
	assert.True(t, attentionVisibleTo(&UserClaims{ID: 9, Username: "carol", CanViewSystemHealth: true}, owned))
	assert.NotEmpty(t, rig.escalated())
	assert.Contains(t, rig.escalated()[0], "automation_breaker_open")

	t.Run("an open breaker stops the rule for every container until a person resets it", func(t *testing.T) {
		rig.advance(3 * time.Hour)
		rig.fire("oom", "web", nil)
		rig.fire("oom", "db", nil)
		assert.Equal(t, 2, rig.runner.count())
		decisions := rig.decisions(rule.ID)
		assert.Equal(t, autoDecisionBreakerOpen, decisions[len(decisions)-1])
		assert.Len(t, rig.escalated(), 1, "the person is told once, not on every blocked trigger")
	})
}

func TestEngine_ConsecutiveFailuresOpenTheBreaker(t *testing.T) {
	rig := newAutoEngineRig(t)
	rig.runner.fn = func(context.Context, autoFakeCall) (*RunReport, error) {
		return &RunReport{Run: OperationRun{ID: 9, Status: RunFailed, Message: "docker said no"}}, errors.New("docker said no")
	}
	rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM, CooldownSeconds: 30, MaxAttemptsPerHour: 20, BreakerThreshold: 2}, true, false)

	rig.fire("oom", "web", nil)
	assert.Equal(t, autoBreakerClosed, autoReloadRule(t, rule.ID).BreakerState)
	rig.advance(time.Minute)
	rig.fire("oom", "db", nil)
	got := autoReloadRule(t, rule.ID)
	assert.Equal(t, autoBreakerOpen, got.BreakerState, "two failures in a row, on different containers, stop the rule")
	assert.Equal(t, 2, got.ConsecutiveFailures)
	assert.Equal(t, []string{autoDecisionFailed, autoDecisionFailed, autoDecisionBreakerOpen}, rig.decisions(rule.ID))
	assert.Contains(t, rig.logs(rule.ID)[0].Message, "docker said no")

	rig.advance(time.Minute)
	rig.fire("oom", "web", nil)
	assert.Equal(t, 2, rig.runner.count())
}

func TestEngine_AFixThatDoesNotHoldCountsAsFailure(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM, CooldownSeconds: 30, MaxAttemptsPerHour: 20, BreakerThreshold: 3}, true, false)

	// The restart "succeeds" every time, yet the container keeps running out of memory.
	for i := 0; i < 5; i++ {
		rig.fire("oom", "web", nil)
		rig.advance(2 * time.Minute)
	}
	assert.Equal(t, 3, rig.runner.count(), "three attempts that did not help, then the rule stops")
	assert.Equal(t, []string{autoDecisionFired, autoDecisionFired, autoDecisionFired, autoDecisionBreakerOpen, autoDecisionBreakerOpen}, rig.decisions(rule.ID))
	assert.Contains(t, rig.logs(rule.ID)[3].Message, "problem came back")

	t.Run("a single success followed by a quiet hour is a fix", func(t *testing.T) {
		rig := newAutoEngineRig(t)
		rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM, CooldownSeconds: 30, MaxAttemptsPerHour: 20, BreakerThreshold: 2}, true, false)
		for i := 0; i < 6; i++ {
			rig.fire("oom", "web", nil)
			rig.advance(2 * time.Hour)
		}
		assert.Equal(t, 6, rig.runner.count())
		assert.Equal(t, autoBreakerClosed, autoReloadRule(t, rule.ID).BreakerState)
	})

	t.Run("old failures are forgotten after the attempt window", func(t *testing.T) {
		rig := newAutoEngineRig(t)
		rig.runner.fn = func(context.Context, autoFakeCall) (*RunReport, error) {
			return &RunReport{Run: OperationRun{Status: RunFailed, Message: "nope"}}, nil
		}
		rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM, CooldownSeconds: 30, MaxAttemptsPerHour: 20, BreakerThreshold: 2}, true, false)
		rig.fire("oom", "web", nil)
		rig.advance(2 * time.Hour)
		rig.fire("oom", "web", nil)
		got := autoReloadRule(t, rule.ID)
		assert.Equal(t, autoBreakerClosed, got.BreakerState, "one failure an hour ago plus one now is not two in a row")
		assert.Equal(t, 1, got.ConsecutiveFailures)
	})
}

func TestEngine_ARunTheOwnerMayNotDoIsDeniedAndCounted(t *testing.T) {
	rig, od := newAutoRealRig(t)
	rule := autoSeedRule(t, AutomationRule{OwnerUserID: mcpObserver, TriggerType: trigOOM, BreakerThreshold: 1}, true, false)

	rig.fire("oom", "web", nil)
	assert.Equal(t, []string{autoDecisionDenied, autoDecisionBreakerOpen}, rig.decisions(rule.ID))
	assert.Empty(t, od.recorded(), "an observer's rule cannot restart anything")
	assert.Equal(t, autoBreakerOpen, autoReloadRule(t, rule.ID).BreakerState, "a rule that cannot act tells a human instead of failing silently")

	var run OperationRun
	require.NoError(t, db.GormDB.Where("actor_kind = ?", "automation").Order("id desc").First(&run).Error)
	assert.Equal(t, RunDenied, run.Status)
	assert.Equal(t, "automation #1 heal", run.Via)
	assert.EqualValues(t, mcpObserver, run.ActorUserID)
	assert.Equal(t, run.ID, rig.logs(rule.ID)[0].RunID)
}

func TestEngine_ARuleDiesWithItsOwnersAccess(t *testing.T) {
	rig, od := newAutoRealRig(t)
	rule := autoSeedRule(t, AutomationRule{OwnerUserID: mcpStarter, TriggerType: trigOOM, OpID: "container.start", BreakerThreshold: 5, MaxAttemptsPerHour: 20, CooldownSeconds: 30}, true, false)

	rig.fire("oom", "web", nil)
	require.Len(t, od.recorded(), 1)
	assert.Equal(t, []string{autoDecisionFired}, rig.decisions(rule.ID))

	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("is_active", false).Error)
	rig.advance(10 * time.Minute)
	rig.fire("oom", "web", nil)
	assert.Equal(t, []string{autoDecisionFired, autoDecisionDenied}, rig.decisions(rule.ID))
	assert.Len(t, od.recorded(), 1, "the deactivated owner's rule never reaches Docker again")
	assert.Contains(t, rig.logs(rule.ID)[1].Message, "not active")
}

func TestEngine_ARestrictedOwnerRuleNeverTouchesAContainerOutsideTheirPattern(t *testing.T) {
	rig, od := newAutoRealRig(t)
	rule := autoSeedRule(t, AutomationRule{OwnerUserID: mcpStarter, TriggerType: trigOOM, OpID: "container.start"}, true, false)
	rig.fire("oom", "db", nil)
	assert.Empty(t, rig.logs(rule.ID))
	assert.Empty(t, od.recorded())
	rig.fire("oom", "web", nil)
	assert.Len(t, od.recorded(), 1)
}

func TestEngine_APanickingOperationIsContained(t *testing.T) {
	rig := newAutoEngineRig(t)
	rig.runner.fn = func(context.Context, autoFakeCall) (*RunReport, error) { panic("kaboom") }
	rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM}, true, false)
	assert.NotPanics(t, func() { rig.fire("oom", "web", nil) })
	logs := rig.logs(rule.ID)
	require.Len(t, logs, 1)
	assert.Equal(t, autoDecisionFailed, logs[0].Decision)
	assert.Contains(t, logs[0].Message, "crashed")
}

func TestEngine_RestartLoopAndDeliberateStops(t *testing.T) {
	rig := newAutoEngineRig(t)
	loop := autoSeedRule(t, AutomationRule{Name: "loop", TriggerType: trigRestartLoop, TriggerParamsJSON: `{"deaths":3,"window_minutes":10}`}, true, false)
	crash := autoSeedRule(t, AutomationRule{Name: "crash", TriggerType: trigExitNonzero, OpID: "container.start", ParamsTemplate: `{"container":"{{container}}"}`, CooldownSeconds: 30, MaxAttemptsPerHour: 20, BreakerThreshold: 20}, true, false)
	die := func() { rig.fire("die", "web", map[string]string{"exitCode": "1"}) }

	die()
	rig.advance(time.Minute)
	die()
	assert.Zero(t, len(rig.logs(loop.ID)), "two deaths are not a loop")
	rig.advance(time.Minute)
	die()
	assert.Equal(t, []string{autoDecisionFired}, rig.decisions(loop.ID))
	assert.Equal(t, 3, len(rig.logs(crash.ID)), "the exit-code rule fires for each crash (subject to its own cooldown)")
	rig.e.mu.Lock()
	assert.Empty(t, rig.e.deaths, "after acting, a new loop needs fresh deaths")
	rig.e.mu.Unlock()

	var evidence map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(rig.logs(loop.ID)[0].TriggerEvidenceJSON), &evidence))
	assert.EqualValues(t, 3, evidence["deaths"])
	assert.Equal(t, "3 deaths within 10 minutes", evidence["reason"])

	t.Run("a docker stop is not a crash and not a restart", func(t *testing.T) {
		rig := newAutoEngineRig(t)
		loop := autoSeedRule(t, AutomationRule{Name: "loop", TriggerType: trigRestartLoop, TriggerParamsJSON: `{"deaths":2,"window_minutes":10}`}, true, false)
		crash := autoSeedRule(t, AutomationRule{Name: "crash", TriggerType: trigExitNonzero}, true, false)
		for i := 0; i < 3; i++ {
			rig.fire("kill", "web", map[string]string{"signal": "15"})
			rig.advance(2 * time.Second)
			rig.fire("die", "web", map[string]string{"exitCode": "143"})
			rig.advance(time.Minute)
		}
		assert.Empty(t, rig.logs(loop.ID))
		assert.Empty(t, rig.logs(crash.ID))
		assert.Zero(t, rig.runner.count())

		rig.fire("die", "web", map[string]string{"exitCode": "1"})
		assert.Len(t, rig.logs(crash.ID), 1, "a later crash with no stop request is one")
	})

	t.Run("a clean exit is not an error", func(t *testing.T) {
		rig := newAutoEngineRig(t)
		crash := autoSeedRule(t, AutomationRule{TriggerType: trigExitNonzero}, true, false)
		rig.fire("die", "web", map[string]string{"exitCode": "0"})
		rig.fire("die", "web", nil)
		assert.Empty(t, rig.logs(crash.ID))
	})

	t.Run("other event kinds and scopes are ignored", func(t *testing.T) {
		rig := newAutoEngineRig(t)
		autoSeedRule(t, AutomationRule{TriggerType: trigOOM}, true, false)
		rig.fire("start", "web", nil)
		rig.fire("health_status: unhealthy", "web", nil)
		rig.e.handleEvent(context.Background(), eventbus.Event{Scope: "image", Action: "oom", Name: "web"})
		rig.e.handleEvent(context.Background(), eventbus.Event{Scope: "container", Action: "oom"})
		assert.Zero(t, rig.runner.count())
	})
}

func TestEngine_UnhealthyForFiresAfterTheConfiguredTime(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := autoSeedRule(t, AutomationRule{TriggerType: trigUnhealthyFor, TriggerParamsJSON: `{"minutes":3}`}, true, false)
	web := autoContainer{ID: "c-web", Name: "web", Image: "nginx", State: "running", Health: "unhealthy"}
	rig.containers = []autoContainer{web, {ID: "c-db", Name: "db", Image: "postgres", State: "running", Health: "healthy"},
		{ID: "c-old", Name: "old", Image: "x", State: "exited", Health: "unhealthy"}, {ID: "remote", Name: "far", Image: "x", NodeID: "edge-1", State: "running", Health: "unhealthy"}}

	rig.tick()
	rig.advance(2 * time.Minute)
	rig.tick()
	assert.Zero(t, rig.runner.count(), "not yet: unhealthy for two minutes")

	rig.advance(time.Minute)
	rig.tick()
	require.Equal(t, 1, rig.runner.count())
	assert.Equal(t, map[string]string{"container": "web"}, rig.runner.calls[0].Params)
	assert.Equal(t, []string{autoDecisionFired}, rig.decisions(rule.ID), "healthy, stopped and remote containers are not touched")

	rig.advance(time.Minute)
	rig.tick()
	assert.Equal(t, 1, rig.runner.count(), "the timer starts over after an action")

	t.Run("a container that recovers resets the timer", func(t *testing.T) {
		rig := newAutoEngineRig(t)
		autoSeedRule(t, AutomationRule{TriggerType: trigUnhealthyFor, TriggerParamsJSON: `{"minutes":3}`}, true, false)
		sick, well := web, web
		well.Health = "healthy"
		rig.containers = []autoContainer{sick}
		rig.tick()
		rig.advance(2 * time.Minute)
		rig.containers = []autoContainer{well}
		rig.tick()
		rig.advance(time.Minute)
		rig.containers = []autoContainer{sick}
		rig.tick()
		rig.advance(2 * time.Minute)
		rig.tick()
		assert.Zero(t, rig.runner.count(), "unhealthy again for only two minutes")
		rig.advance(time.Minute)
		rig.tick()
		assert.Equal(t, 1, rig.runner.count())
	})

	t.Run("without Docker nothing fires and nothing breaks", func(t *testing.T) {
		rig := newAutoEngineRig(t)
		autoSeedRule(t, AutomationRule{TriggerType: trigUnhealthyFor}, true, false)
		rig.listErr = errors.New("docker is unavailable")
		rig.containers = []autoContainer{web}
		assert.NotPanics(t, func() { rig.tick(); rig.advance(time.Hour); rig.tick() })
		assert.Zero(t, rig.runner.count())
	})
}

func TestEngine_TickRefreshesTheEnvironmentLabelsMaintenanceWindowsUse(t *testing.T) {
	rig := newAutoEngineRig(t)
	t.Cleanup(func() { autoRememberEnvs(nil) })
	rig.containers = []autoContainer{{ID: "c1", Name: "web", State: "running", Env: "staging"}}
	rig.tick()
	assert.Equal(t, "staging", autoEnvOf("web"))
	rig.containers = nil
	rig.tick()
	assert.Empty(t, autoEnvOf("web"))
}

func TestEngine_DiskHighRunsAHostLevelAction(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := autoSeedRule(t, AutomationRule{Name: "clean disk", TriggerType: trigDiskHigh, TriggerParamsJSON: `{"percent":85}`, OpID: "image.prune_dangling", ParamsTemplate: `{}`, CooldownSeconds: 3600}, true, false)
	const gb = int64(1) << 30

	rig.diskTotal, rig.diskUsed = 100*gb, 80*gb
	rig.tick()
	assert.Zero(t, rig.runner.count())

	rig.diskUsed = 90 * gb
	rig.tick()
	require.Equal(t, 1, rig.runner.count())
	assert.Equal(t, "image.prune_dangling", rig.runner.calls[0].OpID)
	assert.Empty(t, rig.runner.calls[0].Params)
	logs := rig.logs(rule.ID)
	require.Len(t, logs, 1)
	assert.Equal(t, "system", logs[0].Subject)
	assert.Contains(t, logs[0].TriggerEvidenceJSON, `"used_percent":"90.0"`)

	rig.advance(30 * time.Second)
	rig.tick()
	assert.Equal(t, 1, rig.runner.count(), "still full, but the cooldown holds it back")

	rig.diskErr = errors.New("statfs failed")
	rig.advance(2 * time.Hour)
	rig.tick()
	assert.Equal(t, 1, rig.runner.count(), "an unreadable disk is not a full disk")
}

func TestEngine_NodeOfflineNotifiesAHuman(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := autoSeedRule(t, AutomationRule{Name: "node watch", TriggerType: trigNodeOffline, TriggerParamsJSON: `{"minutes":2}`, NotifyHuman: true, NotifyMessage: "Check the network."}, true, false)
	now := rig.clock.Now()
	rig.nodes = []cluster.NodeStatus{
		{ID: "edge-1", Connected: false, LastSeen: now.Add(-5 * time.Minute)},
		{ID: "edge-2", Connected: true, LastSeen: now},
		{ID: "edge-3", Connected: false, LastSeen: now.Add(-30 * time.Second)},
	}
	rig.tick()

	assert.Zero(t, rig.runner.count(), "a notify-only rule runs no operation")
	logs := rig.logs(rule.ID)
	require.Len(t, logs, 1)
	assert.Equal(t, autoDecisionFired, logs[0].Decision)
	assert.Equal(t, "node:edge-1", logs[0].Subject)
	assert.Contains(t, logs[0].Message, "notified a human")

	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", fmt.Sprintf("automation:notify:%d:node:edge-1", rule.ID)).First(&item).Error)
	assert.Equal(t, AttentionHigh, item.Severity)
	assert.Equal(t, "node", item.SubjectKind)
	assert.Contains(t, item.Detail, "Check the network.")
	assert.Equal(t, "admin", item.Owner)
	require.Len(t, rig.escalated(), 1)
	assert.Contains(t, rig.escalated()[0], "automation_notify")

	t.Run("a dry run only says it would", func(t *testing.T) {
		rig := newAutoEngineRig(t)
		rule := autoSeedRule(t, AutomationRule{TriggerType: trigNodeOffline, NotifyHuman: true}, true, true)
		rig.nodes = []cluster.NodeStatus{{ID: "edge-1", LastSeen: rig.clock.Now().Add(-time.Hour)}}
		rig.tick()
		logs := rig.logs(rule.ID)
		require.Len(t, logs, 1)
		assert.Equal(t, autoDecisionDryRun, logs[0].Decision)
		var n int64
		db.GormDB.Model(&AttentionItem{}).Count(&n)
		assert.Zero(t, n, "nothing is raised until the rule goes live")
		assert.Empty(t, rig.escalated())
	})
}

func TestEngine_NotifyHumanAfterAnAction(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := autoSeedRule(t, AutomationRule{Name: "after oom", TriggerType: trigOOM, OpID: "container.restart", NotifyHuman: true, NotifyMessage: "Consider raising its memory limit."}, true, false)
	rig.fire("oom", "web", map[string]string{"lighthouse.env": "staging"})

	require.Equal(t, 1, rig.runner.count())
	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", fmt.Sprintf("automation:notify:%d:web", rule.ID)).First(&item).Error)
	assert.Equal(t, AttentionMedium, item.Severity)
	assert.Equal(t, "container", item.SubjectKind)
	assert.Equal(t, "web", item.Subject)
	assert.Equal(t, "staging", item.Environment)
	assert.Contains(t, item.Detail, "Consider raising its memory limit.")
	actions := DecodeAttentionActions(item)
	require.NotEmpty(t, actions)
	assert.Equal(t, "container.restart", actions[0].OpID)
	assert.Equal(t, map[string]string{"container": "web"}, actions[0].Params)
	assert.NotContains(t, item.EvidenceJSON, "DB_PASSWORD")
	require.Len(t, rig.escalated(), 1)
	assert.Contains(t, rig.escalated()[0], "automation_notify|web|")
}

func TestEngine_ParameterTemplates(t *testing.T) {
	rig := newAutoEngineRig(t)
	autoSeedRule(t, AutomationRule{TriggerType: trigOOM, ParamsTemplate: `{"container":"{{container}}","note":"{{ reason }} on {{node}}"}`, MaxAttemptsPerHour: 20, BreakerThreshold: 20}, true, false)

	rig.fire("oom", "web", nil)
	assert.Equal(t, map[string]string{"container": "web", "note": "killed for exceeding its memory limit on "}, rig.runner.calls[0].Params)

	t.Run("a name that is not a valid identifier is replaced by the container id", func(t *testing.T) {
		rig.advance(10 * time.Minute)
		rig.fire("oom", "my.app", nil)
		assert.Equal(t, "id-my.app", rig.runner.calls[1].Params["container"])
	})

	t.Run("remote containers are addressed by id and carry their node", func(t *testing.T) {
		rig.advance(10 * time.Minute)
		ev := rig.event("oom", "web", nil)
		ev.NodeID, ev.ActorID = "edge-1", "abc123def456"
		rig.e.handleEvent(context.Background(), ev)
		require.Equal(t, 3, rig.runner.count())
		assert.Equal(t, "abc123def456", rig.runner.calls[2].Params["container"])
		assert.Contains(t, rig.runner.calls[2].Params["note"], "edge-1")
	})

	t.Run("substituted values are not scanned again", func(t *testing.T) {
		out := autoRenderTemplate(map[string]string{"a": "{{container}}"}, map[string]string{"container": "{{node}}", "node": "x"})
		assert.Equal(t, "{{node}}", out["a"])
	})
}

func TestEngine_ADisabledOrDeletedRuleStopsAtOnce(t *testing.T) {
	rig := newAutoEngineRig(t)
	rule := autoSeedRule(t, AutomationRule{TriggerType: trigOOM, MaxAttemptsPerHour: 20, BreakerThreshold: 20, CooldownSeconds: 30}, true, false)
	rig.fire("oom", "web", nil)
	require.Equal(t, 1, rig.runner.count())

	// The rule is changed between loading it and acting on it.
	stale := autoReloadRule(t, rule.ID)
	require.NoError(t, db.GormDB.Model(&AutomationRule{}).Where("id = ?", rule.ID).Update("enabled", false).Error)
	rig.advance(time.Hour)
	assert.Equal(t, "", rig.e.process(context.Background(), stale, autoTrigger{Type: trigOOM, Target: autoTarget{Kind: targetContainer, Name: "web", ID: "c"}}))
	assert.Equal(t, 1, rig.runner.count())

	require.NoError(t, db.GormDB.Delete(&AutomationRule{}, rule.ID).Error)
	assert.Equal(t, "", rig.e.process(context.Background(), stale, autoTrigger{Type: trigOOM, Target: autoTarget{Kind: targetContainer, Name: "web", ID: "c"}}))
}

func TestPruneAutomationLog(t *testing.T) {
	setupMCPAuthzDB(t)
	now := autoUTC(2024, 6, 30, 12, 0)
	require.NoError(t, db.GormDB.Create(&AutomationLog{RuleID: 1, Time: now.Add(-31 * 24 * time.Hour), Decision: autoDecisionFired}).Error)
	require.NoError(t, db.GormDB.Create(&AutomationLog{RuleID: 1, Time: now.Add(-29 * 24 * time.Hour), Decision: autoDecisionFired}).Error)
	pruneAutomationLog(now)
	var n int64
	db.GormDB.Model(&AutomationLog{}).Count(&n)
	assert.EqualValues(t, 1, n, "rows older than 30 days go")

	rows := make([]AutomationLog, 0, automationLogMaxRows+50)
	for i := 0; i < automationLogMaxRows+50; i++ {
		rows = append(rows, AutomationLog{RuleID: 2, Time: now.Add(-time.Duration(i) * time.Minute), Decision: autoDecisionDryRun, Subject: fmt.Sprint(i)})
	}
	require.NoError(t, db.GormDB.CreateInBatches(rows, 200).Error)
	pruneAutomationLog(now)
	db.GormDB.Model(&AutomationLog{}).Count(&n)
	assert.EqualValues(t, automationLogMaxRows, n, "and so does everything beyond the newest 5000")
	var newest AutomationLog
	require.NoError(t, db.GormDB.Order("id desc").First(&newest).Error)
	assert.Equal(t, fmt.Sprint(automationLogMaxRows+49), newest.Subject, "it is the oldest rows that are dropped")
}

func TestAutomationWorker_SubscribesToEventsAndStops(t *testing.T) {
	setupMCPAuthzDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		automationWorker(ctx, nil)
		close(done)
	}()

	waitFor := func(cond func() bool, what string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal(what)
	}
	waitFor(func() bool { _, ok := eventbus.Default.Stats()["automation"]; return ok }, "the worker never subscribed to the event bus")
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the automation worker did not stop")
	}
	_, still := eventbus.Default.Stats()["automation"]
	assert.False(t, still, "the subscription is released when the worker stops")
}
