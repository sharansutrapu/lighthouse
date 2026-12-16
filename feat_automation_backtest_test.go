package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var btT0 = autoUTC(2024, 6, 1, 12, 0)

func btRule(trigger string, p autoTriggerParams, mod func(*AutomationRule)) AutomationRule {
	r := AutomationRule{
		TriggerType: trigger, TriggerParamsJSON: autoEncodeJSON(p), ScopeJSON: "{}", OpID: "container.restart",
		CooldownSeconds: 300, MaxAttemptsPerHour: 3, BreakerThreshold: 3, BreakerState: autoBreakerClosed,
	}
	if mod != nil {
		mod(&r)
	}
	return r
}

func btEv(after time.Duration, name, action string) backtestEvent {
	return backtestEvent{Time: btT0.Add(after), Name: name, Action: action}
}

func btDie(after time.Duration, name string, code int) backtestEvent {
	return backtestEvent{Time: btT0.Add(after), Name: name, Action: "die", ExitCode: code, HasExit: true}
}

func btInput(rule AutomationRule, events ...backtestEvent) backtestInput {
	return backtestInput{Rule: rule, From: btT0.Add(-time.Hour), To: btT0.Add(4 * time.Hour), Events: events, Containers: map[string]autoContainer{}}
}

func btDecisions(points []backtestPoint) []string {
	var out []string
	for _, p := range points {
		out = append(out, fmt.Sprintf("%s@%d", p.Decision, int(p.Time.Sub(btT0).Minutes())))
	}
	return out
}

func TestParseBacktestEvent(t *testing.T) {
	tests := []struct {
		name, alertType, details string
		action                   string
		code                     int
		hasCode, ok              bool
	}{
		{"die with an exit code", "event", "Docker event: die (exit code 137)", "die", 137, true, true},
		{"die without a code", "event", "Docker event: die", "die", 0, false, true},
		{"a negative code", "event", "Docker event: die (exit code -1)", "die", -1, true, true},
		{"oom", "event", "Docker event: oom", "oom", 0, false, true},
		{"unhealthy", "event", "Docker event: health_status: unhealthy", "unhealthy", 0, false, true},
		{"healthy", "event", "Docker event: health_status: healthy", "healthy", 0, false, true},
		{"a health check that is only starting", "event", "Docker event: health_status: starting", "", 0, false, false},
		{"kill", "event", "Docker event: kill", "kill", 0, false, true},
		{"the recovery alert means the container started again", "recovery", "Container started successfully after a crash/downtime.", "start", 0, false, true},
		{"exec events are not lifecycle events", "event", "Docker event: exec_start: sh -c x", "", 0, false, false},
		{"log alerts are not events", "log", "ERROR something failed", "", 0, false, false},
		{"custom alerts are not events", "event", "CRITICAL vulnerabilities found", "", 0, false, false},
		{"nonsense", "event", "", "", 0, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ev, ok := parseBacktestEvent(tc.alertType, tc.details)
			require.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.action, ev.Action)
			assert.Equal(t, tc.code, ev.ExitCode)
			assert.Equal(t, tc.hasCode, ev.HasExit)
		})
	}
}

func TestUnhealthyEpisodes(t *testing.T) {
	end := btT0.Add(10 * time.Hour)
	events := []backtestEvent{
		btEv(0, "web", "unhealthy"),
		btEv(time.Minute, "web", "unhealthy"), // still the same period
		btEv(10*time.Minute, "web", "healthy"),
		btEv(20*time.Minute, "web", "unhealthy"),
		btEv(25*time.Minute, "web", "die"), // it went away
		btEv(30*time.Minute, "web", "healthy"),
		btEv(40*time.Minute, "web", "unhealthy"),
	}
	got := unhealthyEpisodes(events, end)
	assert.Equal(t, []backtestEpisode{
		{Start: btT0, End: btT0.Add(10 * time.Minute)},
		{Start: btT0.Add(20 * time.Minute), End: btT0.Add(25 * time.Minute)},
		{Start: btT0.Add(40 * time.Minute), End: end},
	}, got)
	assert.Empty(t, unhealthyEpisodes([]backtestEvent{btEv(0, "web", "healthy")}, end))
}

func TestAliveUntil(t *testing.T) {
	every30s := func(n int) []time.Time {
		var out []time.Time
		for i := 0; i < n; i++ {
			out = append(out, btT0.Add(time.Duration(i)*30*time.Second))
		}
		return out
	}
	end := btT0.Add(20 * time.Minute)

	_, known := aliveUntil(nil, btT0, end)
	assert.False(t, known, "no metrics: nothing can be said")
	_, known = aliveUntil([]time.Time{btT0.Add(10 * time.Minute)}, btT0, end)
	assert.False(t, known, "metrics that start long after the period does")

	until, known := aliveUntil(every30s(41), btT0, end)
	assert.True(t, known)
	assert.Equal(t, end, until, "reporting right up to the end")

	until, known = aliveUntil(every30s(5), btT0, end)
	assert.True(t, known)
	assert.Equal(t, btT0.Add(2*time.Minute), until, "the container stopped reporting after two minutes")

	gap := append(every30s(5), btT0.Add(15*time.Minute))
	until, known = aliveUntil(gap, btT0, end)
	assert.True(t, known)
	assert.Equal(t, btT0.Add(2*time.Minute), until, "a silence is the end, even if samples resume later")
}

func TestBacktestDeliberate(t *testing.T) {
	die := btDie(0, "web", 137)
	tests := []struct {
		name string
		stop backtestStop
		want bool
	}{
		{"a stop that returned just after the exit", backtestStop{Time: btT0.Add(20 * time.Second), Name: "web"}, true},
		{"a stop that took a minute", backtestStop{Time: btT0.Add(80 * time.Second), Name: "web"}, true},
		{"a stop that returned long after", backtestStop{Time: btT0.Add(100 * time.Second), Name: "web"}, false},
		{"an audit row written a little before the stored alert", backtestStop{Time: btT0.Add(-30 * time.Second), Name: "web"}, true},
		{"a stop from long before", backtestStop{Time: btT0.Add(-50 * time.Second), Name: "web"}, false},
		{"a stop of another container", backtestStop{Time: btT0.Add(10 * time.Second), Name: "db"}, false},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, backtestDeliberate(die, []backtestStop{tc.stop}), tc.name)
	}
	assert.False(t, backtestDeliberate(die, nil))
}

func TestBacktestSim_AppliesTheEnginesGuardsInOrder(t *testing.T) {
	web := autoTarget{Kind: targetContainer, Name: "web"}
	min := func(n int) time.Time { return btT0.Add(time.Duration(n) * time.Minute) }

	t.Run("cooldown, attempt limit and the breaker", func(t *testing.T) {
		sim := newBacktestSim(btRule(trigOOM, autoTriggerParams{}, func(r *AutomationRule) { r.BreakerThreshold = 10 }), nil)
		decision, retry := sim.consider(web, min(0), "oom")
		assert.Equal(t, backtestWouldFire, decision)
		assert.True(t, retry.IsZero())

		decision, retry = sim.consider(web, min(1), "oom")
		assert.Equal(t, autoDecisionSkippedCooldown, decision)
		assert.Equal(t, min(5), retry, "the cooldown says when to look again")

		sim.consider(web, min(6), "oom")
		sim.consider(web, min(12), "oom")
		assert.Equal(t, 3, sim.counts[backtestWouldFire])
		decision, _ = sim.consider(web, min(18), "oom")
		assert.Equal(t, autoDecisionBreakerOpen, decision, "a fourth attempt within the hour opens the breaker")
		assert.True(t, sim.open)
		assert.Contains(t, sim.points[len(sim.points)-1].Message, "limit 3")

		pointsBefore := len(sim.points)
		decision, _ = sim.consider(autoTarget{Kind: targetContainer, Name: "db"}, min(19), "oom")
		assert.Equal(t, autoDecisionBreakerOpen, decision, "one breaker stops the rule for every container")
		assert.Len(t, sim.points, pointsBefore, "blocked triggers are counted, not listed one by one")
		assert.Equal(t, 2, sim.counts[autoDecisionBreakerOpen])
	})

	t.Run("a fix that does not hold counts against the rule", func(t *testing.T) {
		sim := newBacktestSim(btRule(trigOOM, autoTriggerParams{}, func(r *AutomationRule) { r.MaxAttemptsPerHour = 20; r.BreakerThreshold = 2 }), nil)
		sim.consider(web, min(0), "oom")
		decision, _ := sim.consider(web, min(10), "oom")
		assert.Equal(t, backtestWouldFire, decision, "the first repeat is one failure, below the threshold")
		decision, _ = sim.consider(web, min(20), "oom")
		assert.Equal(t, autoDecisionBreakerOpen, decision)
		assert.Contains(t, sim.points[len(sim.points)-1].Message, "came back")
	})

	t.Run("a quiet hour is a fix, and old failures are forgotten", func(t *testing.T) {
		sim := newBacktestSim(btRule(trigOOM, autoTriggerParams{}, func(r *AutomationRule) { r.BreakerThreshold = 2 }), nil)
		for i := 0; i < 5; i++ {
			decision, _ := sim.consider(web, min(i*120), "oom")
			assert.Equal(t, backtestWouldFire, decision)
		}
		assert.False(t, sim.open)
	})

	t.Run("a rule that only notifies has no ineffective fixes", func(t *testing.T) {
		sim := newBacktestSim(btRule(trigOOM, autoTriggerParams{}, func(r *AutomationRule) { r.OpID = ""; r.BreakerThreshold = 1; r.MaxAttemptsPerHour = 20 }), nil)
		for i := 0; i < 4; i++ {
			decision, _ := sim.consider(web, min(i*10), "oom")
			assert.Equal(t, backtestWouldFire, decision)
		}
		assert.False(t, sim.open)
	})

	t.Run("production containers are out of scope without an opt-in", func(t *testing.T) {
		prod := autoTarget{Kind: targetContainer, Name: "api", Env: "production"}
		sim := newBacktestSim(btRule(trigOOM, autoTriggerParams{}, nil), nil)
		decision, retry := sim.consider(prod, min(0), "oom")
		assert.Equal(t, autoDecisionSkippedScope, decision)
		assert.True(t, retry.IsZero())
		optIn := newBacktestSim(btRule(trigOOM, autoTriggerParams{}, func(r *AutomationRule) { r.ProdOptIn = true }), nil)
		decision, _ = optIn.consider(prod, min(0), "oom")
		assert.Equal(t, backtestWouldFire, decision)
	})

	t.Run("a maintenance window holds the rule until it ends", func(t *testing.T) {
		window := &autoActiveWindow{Window: MaintenanceWindow{Name: "deploy"}, Start: min(-10), End: min(30)}
		held := func(subject, env string, at time.Time) *autoActiveWindow {
			if subject == "web" && at.Before(window.End) {
				return window
			}
			return nil
		}
		sim := newBacktestSim(btRule(trigOOM, autoTriggerParams{}, nil), held)
		decision, retry := sim.consider(web, min(5), "oom")
		assert.Equal(t, autoDecisionSkippedMaintenance, decision)
		assert.Equal(t, window.End, retry)
		decision, _ = sim.consider(web, min(31), "oom")
		assert.Equal(t, backtestWouldFire, decision)
		assert.Equal(t, map[string]int{autoDecisionSkippedMaintenance: 1, backtestWouldFire: 1}, sim.counts)
	})
}

func TestRunBacktest_EventTriggers(t *testing.T) {
	t.Run("oom: every kill is a firing, the cooldown spaces them out per container", func(t *testing.T) {
		out := runBacktest(btInput(btRule(trigOOM, autoTriggerParams{}, nil),
			btEv(0, "web", "oom"), btEv(time.Minute, "web", "oom"), btEv(2*time.Minute, "db", "oom"), btEv(10*time.Minute, "web", "oom"), btEv(11*time.Minute, "web", "die")))
		assert.Equal(t, 4, out.Considered, "only oom events are considered")
		assert.Equal(t, 5, out.Matching)
		assert.Equal(t, []string{"would_fire@0", "skipped_cooldown@1", "would_fire@2", "would_fire@10"}, btDecisions(out.Sim.points), "the timeline is in time order across containers")
		assert.Equal(t, 3, out.Sim.counts[backtestWouldFire])
		assert.True(t, out.Sim.acted["web"] && out.Sim.acted["db"])
	})

	t.Run("exit_nonzero: errors fire; clean exits, unknown codes and deliberate stops do not", func(t *testing.T) {
		in := btInput(btRule(trigExitNonzero, autoTriggerParams{}, nil),
			btDie(0, "web", 1),
			btDie(time.Minute, "web", 0),
			btEv(2*time.Minute, "web", "die"), // no exit code stored
			btDie(10*time.Minute, "web", 137),
			btDie(20*time.Minute, "web", 2),
		)
		in.Stops = []backtestStop{{Time: btT0.Add(10*time.Minute + 10*time.Second), Name: "web"}}
		out := runBacktest(in)
		assert.Equal(t, 2, out.Considered)
		assert.Equal(t, []string{"would_fire@0", "would_fire@20"}, btDecisions(out.Sim.points))
	})

	t.Run("restart_loop: deaths inside the window, a fresh count after acting", func(t *testing.T) {
		rule := btRule(trigRestartLoop, autoTriggerParams{Deaths: 3, WindowMinutes: 10}, func(r *AutomationRule) { r.OpID = "" })
		out := runBacktest(btInput(rule,
			btDie(0, "web", 1), btDie(3*time.Minute, "web", 1), btDie(6*time.Minute, "web", 1), // the third in ten minutes
			btDie(7*time.Minute, "web", 1), btDie(8*time.Minute, "web", 1), btDie(9*time.Minute, "web", 1), // a new loop, held back by the cooldown
			btDie(20*time.Minute, "web", 1),
		))
		assert.Equal(t, 7, out.Considered)
		assert.Equal(t, []string{"would_fire@6", "skipped_cooldown@9"}, btDecisions(out.Sim.points))

		in := btInput(rule, btDie(0, "web", 1), btDie(3*time.Minute, "web", 1), btDie(6*time.Minute, "web", 1))
		in.Stops = []backtestStop{{Time: btT0.Add(3*time.Minute + 20*time.Second), Name: "web"}}
		out = runBacktest(in)
		assert.Equal(t, 2, out.Considered, "a stop someone asked for is not a death")
		assert.Empty(t, out.Sim.points)
	})

	t.Run("scope, visibility and the platform container decide what is replayed at all", func(t *testing.T) {
		events := []backtestEvent{btEv(0, "web", "oom"), btEv(time.Minute, "db", "oom"), btEv(2*time.Minute, "lighthouse", "oom"), btEv(3*time.Minute, "staging-api", "oom")}

		in := btInput(btRule(trigOOM, autoTriggerParams{}, nil), events...)
		in.Visible = func(name, _ string) bool { return name == "web" || name == "lighthouse" }
		out := runBacktest(in)
		assert.Equal(t, 1, out.Matching, "a hidden container, and the platform container, are not even counted")
		assert.Equal(t, []string{"would_fire@0"}, btDecisions(out.Sim.points))

		scoped := btInput(btRule(trigOOM, autoTriggerParams{}, func(r *AutomationRule) { r.ScopeJSON = `{"container_regex":"-api$","env":"Staging"}` }), events...)
		scoped.Containers = map[string]autoContainer{"staging-api": {Name: "staging-api", Env: "staging"}, "web": {Name: "web", Env: "staging"}}
		out = runBacktest(scoped)
		assert.Equal(t, 1, out.Matching)
		assert.Equal(t, "staging-api", out.Sim.points[0].Subject)

		prev := excludedContainerNames
		excludedContainerNames = []string{"web"}
		t.Cleanup(func() { excludedContainerNames = prev })
		out = runBacktest(btInput(btRule(trigOOM, autoTriggerParams{}, nil), events[:1]...))
		assert.Zero(t, out.Matching, "excluded containers are never automated")
	})

	t.Run("production containers use the label as it is today", func(t *testing.T) {
		in := btInput(btRule(trigOOM, autoTriggerParams{}, nil), btEv(0, "api", "oom"), btEv(time.Minute, "gone", "oom"))
		in.Containers = map[string]autoContainer{"api": {Name: "api", Env: "prod"}}
		out := runBacktest(in)
		assert.Equal(t, []string{"skipped_scope@0", "would_fire@1"}, btDecisions(out.Sim.points), "a container that no longer exists counts as non-production")
	})

	t.Run("a maintenance window holds events inside it", func(t *testing.T) {
		in := btInput(btRule(trigOOM, autoTriggerParams{}, nil), btEv(5*time.Minute, "web", "oom"), btEv(40*time.Minute, "web", "oom"))
		in.Held = func(_, _ string, at time.Time) *autoActiveWindow {
			if at.Before(btT0.Add(30 * time.Minute)) {
				return &autoActiveWindow{Window: MaintenanceWindow{Name: "deploy"}, End: btT0.Add(30 * time.Minute)}
			}
			return nil
		}
		out := runBacktest(in)
		assert.Equal(t, []string{"skipped_maintenance@5", "would_fire@40"}, btDecisions(out.Sim.points))
		assert.Contains(t, out.Sim.points[0].Message, "deploy")
	})

	t.Run("the timeline is capped, the counts are not", func(t *testing.T) {
		rule := btRule(trigOOM, autoTriggerParams{}, func(r *AutomationRule) { r.OpID = ""; r.MaxAttemptsPerHour = 60; r.CooldownSeconds = 30 })
		var events []backtestEvent
		for i := 0; i < 250; i++ {
			events = append(events, btEv(time.Duration(i)*2*time.Minute, "web", "oom"))
		}
		out := runBacktest(btInput(rule, events...))
		assert.Equal(t, 250, out.Sim.counts[backtestWouldFire])
		assert.Len(t, out.Sim.points, backtestTimelineMax)
		assert.True(t, out.Sim.truncated)
	})
}

func TestRunBacktest_UnhealthyFor(t *testing.T) {
	rule := btRule(trigUnhealthyFor, autoTriggerParams{Minutes: 3}, func(r *AutomationRule) { r.CooldownSeconds = 600 })
	web := map[string]autoContainer{"web": {Name: "web", ID: "c-web"}}

	t.Run("a period that lasts is acted on, looked at again after each action, and ends in the breaker", func(t *testing.T) {
		in := btInput(rule, btEv(0, "web", "unhealthy"))
		out := runBacktest(in)
		assert.Equal(t, 1, out.Considered)
		assert.Equal(t, []string{
			"would_fire@3", "skipped_cooldown@6", "would_fire@13", "skipped_cooldown@16", "would_fire@23", "skipped_cooldown@26", "breaker_open@33",
		}, btDecisions(out.Sim.points))
		assert.True(t, out.Sim.open)
	})

	t.Run("a period that ends before the wait is over is not acted on", func(t *testing.T) {
		out := runBacktest(btInput(rule, btEv(0, "web", "unhealthy"), btEv(2*time.Minute, "web", "healthy")))
		assert.Empty(t, out.Sim.points)
		out = runBacktest(btInput(rule, btEv(0, "web", "unhealthy"), btEv(4*time.Minute, "web", "healthy")))
		assert.Equal(t, []string{"would_fire@3"}, btDecisions(out.Sim.points))
	})

	t.Run("metrics show that the container stopped reporting", func(t *testing.T) {
		in := btInput(rule, btEv(0, "web", "unhealthy"))
		in.Containers = web
		in.Samples = func(c autoContainer, from, to time.Time) []time.Time {
			assert.Equal(t, "c-web", c.ID)
			var out []time.Time
			for at := from; !at.After(from.Add(2 * time.Minute)); at = at.Add(30 * time.Second) {
				out = append(out, at)
			}
			return out
		}
		assert.Empty(t, runBacktest(in).Sim.points, "it stopped reporting after two minutes: it never was unhealthy for three")

		in.Samples = func(autoContainer, time.Time, time.Time) []time.Time { return nil }
		assert.NotEmpty(t, runBacktest(in).Sim.points, "without metrics nothing is assumed")
	})

	t.Run("a maintenance window ends and the rule looks again", func(t *testing.T) {
		in := btInput(rule, btEv(0, "web", "unhealthy"), btEv(40*time.Minute, "web", "healthy"))
		in.Held = func(_, _ string, at time.Time) *autoActiveWindow {
			if at.Before(btT0.Add(20 * time.Minute)) {
				return &autoActiveWindow{Window: MaintenanceWindow{Name: "deploy"}, End: btT0.Add(20 * time.Minute)}
			}
			return nil
		}
		out := runBacktest(in)
		assert.Equal(t, []string{"skipped_maintenance@3", "would_fire@20", "skipped_cooldown@23", "would_fire@30", "skipped_cooldown@33", "would_fire@40"}, btDecisions(out.Sim.points))
	})
}

// ─── from the stored history ─────────────────────────────────────────────────

// autoSeedHistory writes the history the backtest reads and returns the moment
// it is relative to.
func autoSeedHistory(t *testing.T) time.Time {
	t.Helper()
	now := time.Now().UTC()
	alert := func(container, alertType, details string, ago time.Duration, rule string) {
		require.NoError(t, db.GormDB.Create(&db.AlertHistory{ContainerName: container, AlertType: alertType, Details: details, RuleName: rule, Timestamp: now.Add(-ago)}).Error)
	}
	// Two alert rules record the same death: it is one event.
	alert("web", "event", "Docker event: die (exit code 1)", 2*time.Hour, "Container Crash")
	alert("web", "event", "Docker event: die (exit code 1)", 2*time.Hour-time.Second, "Container Flapping")
	alert("web", "event", "Docker event: die (exit code 137)", 90*time.Minute, "Container Crash")
	alert("web", "event", "Docker event: die (exit code 2)", 30*time.Minute, "Container Crash")
	alert("db", "event", "Docker event: die (exit code 1)", time.Hour, "Container Crash")
	alert("web", "event", "Docker event: oom", 5*time.Hour, "OOM Killed")
	alert("db", "event", "Docker event: oom", 4*time.Hour, "OOM Killed")
	alert("web", "event", "Docker event: health_status: unhealthy", 8*time.Hour, "Container Health Check Failed")
	alert("web", "event", "Docker event: health_status: unhealthy", 3*time.Hour, "Container Health Check Failed")
	alert("web", "log", "ERROR: boom", 3*time.Hour, "Errors")
	// A person stopped web, which explains the exit with code 137.
	require.NoError(t, db.GormDB.Create(&db.AuditLog{Action: "stop", Resource: "c-web", Status: "Success", Timestamp: now.Add(-89 * time.Minute)}).Error)
	require.NoError(t, db.GormDB.Create(&db.AuditLog{Action: "stop", Resource: "c-web", Status: "Forbidden", Timestamp: now.Add(-30 * time.Minute)}).Error)
	// Metrics: web kept reporting for ten minutes of the first unhealthy period, two minutes of the second.
	sample := func(ago time.Duration) {
		require.NoError(t, db.GormDB.Create(&db.Stat{ContainerID: "c-web", Timestamp: now.Add(-ago)}).Error)
	}
	for at := 0 * time.Second; at <= 10*time.Minute; at += 30 * time.Second {
		sample(8*time.Hour - at)
	}
	for at := 0 * time.Second; at <= 2*time.Minute; at += 30 * time.Second {
		sample(3*time.Hour - at)
	}
	// A maintenance window that covers web while it died with code 2.
	require.NoError(t, db.GormDB.Create(&MaintenanceWindow{Name: "deploy", ScopeKind: maintScopePattern, Pattern: "^web$", Timezone: "UTC", HoldAutomation: true,
		StartsAt: autoTimePtr(now.Add(-35 * time.Minute)), EndsAt: autoTimePtr(now.Add(-10 * time.Minute))}).Error)
	return now
}

func autoSourceRows(res backtestResult, name string) int {
	for _, s := range res.Sources {
		if s.Name == name {
			return s.Rows
		}
	}
	return -1
}

func TestExecuteBacktest_ReplaysTheStoredHistory(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	autoSeedHistory(t)
	admin := &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true}
	starter := &UserClaims{ID: mcpStarter, Username: "starter"}
	run := func(rule AutomationRule, viewer *UserClaims) backtestResult {
		res, err := executeBacktest(context.Background(), cli, rule, viewer, 7, false)
		require.NoError(t, err)
		return res
	}

	t.Run("exit_nonzero uses the audit log to ignore the stop and the maintenance window to hold one exit", func(t *testing.T) {
		res := run(btRule(trigExitNonzero, autoTriggerParams{}, nil), admin)
		assert.True(t, res.Supported)
		assert.Equal(t, 3, res.EventsConsidered, "two rows for one death count once; the stop is left out")
		assert.Equal(t, 2, res.WouldFire)
		assert.Equal(t, 1, res.Skipped["maintenance"])
		assert.Equal(t, []string{"db", "web"}, res.Containers)
		require.Len(t, res.Timeline, 3)
		assert.Equal(t, []string{"would_fire", "would_fire", "skipped_maintenance"}, []string{res.Timeline[0].Decision, res.Timeline[1].Decision, res.Timeline[2].Decision})
		assert.Equal(t, []string{"web", "db", "web"}, []string{res.Timeline[0].Subject, res.Timeline[1].Subject, res.Timeline[2].Subject})
		total := 0
		for _, day := range res.PerDay {
			total += day.WouldFire
		}
		assert.Equal(t, 2, total, "fires are counted per day")
		assert.NotEmpty(t, res.Approximations)
		assert.Equal(t, 7, res.Days)
		assert.False(t, res.BreakerWouldOpen)
		assert.Equal(t, 8, autoSourceRows(res, "Alert history"), "every event of the containers the rule covers; log alerts are not events")
		assert.Equal(t, 1, autoSourceRows(res, "Audit log"), "only successful stops count")
	})

	t.Run("a restricted viewer replays only what they may see and never learns of the rest", func(t *testing.T) {
		res := run(btRule(trigExitNonzero, autoTriggerParams{}, nil), starter)
		assert.Equal(t, 1, res.WouldFire)
		assert.Equal(t, []string{"web"}, res.Containers)
		assert.Equal(t, 6, autoSourceRows(res, "Alert history"))
		raw, err := json.Marshal(res)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), `"db"`, "nothing about the hidden container, not even a count")
	})

	t.Run("oom", func(t *testing.T) {
		res := run(btRule(trigOOM, autoTriggerParams{}, nil), admin)
		assert.Equal(t, 2, res.WouldFire)
		assert.Equal(t, []string{"db", "web"}, res.Containers)
		assert.Equal(t, 1, run(btRule(trigOOM, autoTriggerParams{}, nil), starter).WouldFire)
	})

	t.Run("restart_loop counts the deaths, not the stop someone asked for", func(t *testing.T) {
		loop := func(deaths, window int) backtestResult {
			return run(btRule(trigRestartLoop, autoTriggerParams{Deaths: deaths, WindowMinutes: window}, func(r *AutomationRule) { r.OpID = "" }), admin)
		}
		res := loop(2, 120)
		assert.Equal(t, 3, res.EventsConsidered, "web died twice and db once; the exit that followed the stop is not a death")
		assert.Zero(t, res.WouldFire)
		assert.Equal(t, 1, res.Skipped["maintenance"], "the second death of web happened inside its maintenance window")
		res = loop(3, 180)
		assert.Zero(t, res.WouldFire+res.Skipped["maintenance"], "with the stop counted there would have been a third death")
	})

	t.Run("unhealthy_for reads the metrics to see that the container kept running", func(t *testing.T) {
		res := run(btRule(trigUnhealthyFor, autoTriggerParams{Minutes: 3}, func(r *AutomationRule) { r.CooldownSeconds = 600 }), admin)
		assert.Equal(t, 2, res.EventsConsidered, "two unhealthy periods")
		assert.Equal(t, 1, res.WouldFire, "the second period lasted two minutes according to the metrics")
		assert.Equal(t, 1, res.Skipped["cooldown"])
		assert.Positive(t, autoSourceRows(res, "Container metrics"))
	})

	t.Run("the scope narrows what is replayed", func(t *testing.T) {
		res := run(btRule(trigOOM, autoTriggerParams{}, func(r *AutomationRule) { r.ScopeJSON = `{"container_regex":"^db$"}` }), admin)
		assert.Equal(t, []string{"db"}, res.Containers)
	})

	t.Run("a saved rule shows what it really decided in the same period", func(t *testing.T) {
		rule := autoSeedRule(t, AutomationRule{Name: "exits", OwnerUserID: mcpAdmin, TriggerType: trigExitNonzero}, true, true)
		for i, row := range []AutomationLog{
			{RuleID: rule.ID, Time: time.Now().Add(-time.Hour), Decision: autoDecisionFired},
			{RuleID: rule.ID, Time: time.Now().Add(-48 * time.Hour), Decision: autoDecisionDryRun},
			{RuleID: rule.ID, Time: time.Now().Add(-10 * 24 * time.Hour), Decision: autoDecisionFired},
			{RuleID: rule.ID + 1, Time: time.Now().Add(-time.Hour), Decision: autoDecisionFailed},
		} {
			require.NoError(t, db.GormDB.Create(&row).Error, i)
		}
		res, err := executeBacktest(context.Background(), cli, rule, admin, 7, true)
		require.NoError(t, err)
		assert.Equal(t, rule.ID, res.RuleID)
		assert.Equal(t, map[string]int{autoDecisionFired: 1, autoDecisionDryRun: 1}, res.Actual, "older decisions and other rules' decisions are not counted")
	})

	t.Run("without Docker the replay still works", func(t *testing.T) {
		res, err := executeBacktest(context.Background(), nil, btRule(trigOOM, autoTriggerParams{}, nil), admin, 7, false)
		require.NoError(t, err)
		assert.Equal(t, 2, res.WouldFire)
	})
}

func TestExecuteBacktest_TriggersWithoutHistory(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	admin := &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true}
	prev := backtestDisk
	t.Cleanup(func() { backtestDisk = prev })
	diskRule := btRule(trigDiskHigh, autoTriggerParams{Percent: 85}, nil)

	backtestDisk = func() (int64, int64, error) { return 1000, 900, nil }
	res, err := executeBacktest(context.Background(), cli, diskRule, admin, 7, false)
	require.NoError(t, err)
	assert.False(t, res.Supported, "the disk usage over time is not stored")
	require.NotNil(t, res.Current)
	assert.InDelta(t, 90.0, res.Current.UsedPercent, 0.01)
	assert.Equal(t, 85, res.Current.LimitPercent)
	assert.True(t, res.Current.WouldFire)
	assert.Contains(t, strings.Join(res.Approximations, " "), "does not store")
	assert.Empty(t, res.Timeline)

	backtestDisk = func() (int64, int64, error) { return 1000, 500, nil }
	res, _ = executeBacktest(context.Background(), cli, diskRule, admin, 7, false)
	require.NotNil(t, res.Current)
	assert.False(t, res.Current.WouldFire)

	backtestDisk = func() (int64, int64, error) { return 0, 0, fmt.Errorf("no disk") }
	res, _ = executeBacktest(context.Background(), cli, diskRule, admin, 7, false)
	assert.Nil(t, res.Current, "no reading, no claim")

	res, err = executeBacktest(context.Background(), cli, btRule(trigNodeOffline, autoTriggerParams{Minutes: 2}, nil), admin, 7, false)
	require.NoError(t, err)
	assert.False(t, res.Supported)
	assert.NotEmpty(t, res.Approximations)
}

func TestBacktestREST(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	autoSeedHistory(t)
	saved := autoSeedRule(t, AutomationRule{Name: "starter exits", OwnerUserID: mcpStarter, TriggerType: trigExitNonzero, OpID: "container.start"}, true, true)
	id := fmt.Sprint(saved.ID)
	backtestSaved, backtestNew := handlePOSTRuleBacktest(cli), handlePOSTBacktest(cli)

	t.Run("a saved rule is replayed for its owner and for administrators, as its owner", func(t *testing.T) {
		for _, user := range []*UserClaims{autoStarterClaims, autoAdminClaims} {
			code, body := opsRESTCall(t, cli, backtestSaved, http.MethodPost, "/x", `{"days":3}`, user, id)
			require.Equal(t, http.StatusOK, code, string(body))
			var res backtestResult
			autoDecode(t, body, &res)
			assert.Equal(t, saved.ID, res.RuleID)
			assert.Equal(t, 3, res.Days)
			assert.Equal(t, []string{"web"}, res.Containers, "the owner cannot see db, so the rule would never act on it, whoever asks")
			assert.NotContains(t, string(body), `"db"`)
		}
	})

	t.Run("nobody else may replay it", func(t *testing.T) {
		code, _ := opsRESTCall(t, cli, backtestSaved, http.MethodPost, "/x", `{}`, autoObserverClaims, id)
		assert.Equal(t, http.StatusNotFound, code)
		code, _ = opsRESTCall(t, cli, backtestSaved, http.MethodPost, "/x", `{}`, autoAdminClaims, "abc")
		assert.Equal(t, http.StatusBadRequest, code)
		code, _ = opsRESTCall(t, cli, backtestSaved, http.MethodPost, "/x", `{}`, autoAdminClaims, "9999")
		assert.Equal(t, http.StatusNotFound, code)
	})

	t.Run("the period is bounded", func(t *testing.T) {
		for body, want := range map[string]int{``: 7, `{}`: 7, `{"days":0}`: 7, `{"days":1}`: 1, `{"days":30}`: 30} {
			code, raw := opsRESTCall(t, cli, backtestSaved, http.MethodPost, "/x", body, autoAdminClaims, id)
			require.Equal(t, http.StatusOK, code, body)
			var res backtestResult
			autoDecode(t, raw, &res)
			assert.Equal(t, want, res.Days, body)
		}
		for _, body := range []string{`{"days":-1}`, `{"days":31}`, `{"days":100000}`, `{"days":"7"}`, `{"days":`} {
			code, _ := opsRESTCall(t, cli, backtestSaved, http.MethodPost, "/x", body, autoAdminClaims, id)
			assert.Equal(t, http.StatusBadRequest, code, body)
		}
	})

	t.Run("an unsaved definition is replayed as the caller", func(t *testing.T) {
		def := `{"days":5,"trigger_type":"oom","op_id":"container.restart","cooldown_seconds":300}`
		code, body := opsRESTCall(t, cli, backtestNew, http.MethodPost, "/automation/backtest", def, autoAdminClaims, "")
		require.Equal(t, http.StatusOK, code, string(body))
		var res backtestResult
		autoDecode(t, body, &res)
		assert.Zero(t, res.RuleID)
		assert.Equal(t, 5, res.Days)
		assert.Equal(t, []string{"db", "web"}, res.Containers)
		assert.Nil(t, res.Actual, "an unsaved rule has no past")

		code, body = opsRESTCall(t, cli, backtestNew, http.MethodPost, "/automation/backtest", def, autoObserverClaims, "")
		require.Equal(t, http.StatusOK, code, string(body))
		autoDecode(t, body, &res)
		assert.Equal(t, []string{"web"}, res.Containers, "a restricted caller never sees the other containers' history")
		assert.NotContains(t, string(body), `"db"`)
	})

	t.Run("the definition is validated like a saved one", func(t *testing.T) {
		for name, body := range map[string]string{
			"unknown trigger":   `{"trigger_type":"cpu_high"}`,
			"bad parameters":    `{"trigger_type":"unhealthy_for","trigger_params":{"minutes":99999}}`,
			"bad scope":         `{"trigger_type":"oom","scope":{"container_regex":"("}}`,
			"bad cooldown":      `{"trigger_type":"oom","cooldown_seconds":1}`,
			"a node rule here":  `{"trigger_type":"node_offline"}`,
			"malformed":         `{"trigger_type":`,
			"nothing at all":    ``,
			"days out of range": `{"trigger_type":"oom","days":99}`,
		} {
			code, _ := opsRESTCall(t, cli, backtestNew, http.MethodPost, "/automation/backtest", body, autoAdminClaims, "")
			assert.Equal(t, http.StatusBadRequest, code, name)
		}
		code, _ := opsRESTCall(t, cli, backtestNew, http.MethodPost, "/automation/backtest", `{"trigger_type":"oom","op_id":"`+strings.Repeat("x", automationBodyLimit)+`"}`, autoAdminClaims, "")
		assert.Equal(t, http.StatusRequestEntityTooLarge, code)
	})

	t.Run("an over-long operation id is ignored rather than trusted", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, backtestNew, http.MethodPost, "/automation/backtest", `{"trigger_type":"oom","op_id":"`+strings.Repeat("x", 200)+`"}`, autoAdminClaims, "")
		assert.Equal(t, http.StatusOK, code, string(body))
	})

	t.Run("only a few replays run at once, the rest are asked to retry", func(t *testing.T) {
		var releases []func()
		for i := 0; i < backtestConcurrency; i++ {
			release := acquireBacktestSlot()
			require.NotNil(t, release)
			releases = append(releases, release)
		}
		assert.Nil(t, acquireBacktestSlot(), "every slot is taken")
		for name, run := range map[string]func() int{
			"saved": func() int {
				code, _ := opsRESTCall(t, cli, backtestSaved, http.MethodPost, "/x", `{}`, autoAdminClaims, id)
				return code
			},
			"unsaved": func() int {
				code, _ := opsRESTCall(t, cli, backtestNew, http.MethodPost, "/x", `{"trigger_type":"oom"}`, autoAdminClaims, "")
				return code
			},
		} {
			assert.Equal(t, http.StatusTooManyRequests, run(), name)
		}
		for _, release := range releases {
			release()
		}
		code, _ := opsRESTCall(t, cli, backtestNew, http.MethodPost, "/x", `{"trigger_type":"oom"}`, autoAdminClaims, "")
		assert.Equal(t, http.StatusOK, code, "a freed slot is usable again")
	})
}

func TestBacktest_ALongReplayIsStoppedWithItsContext(t *testing.T) {
	var events []backtestEvent
	for i := 0; i < 50; i++ {
		events = append(events, btEv(time.Duration(i)*time.Hour, "web", "oom"))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	in := btInput(btRule(trigOOM, autoTriggerParams{}, nil), events...)
	in.Ctx = ctx
	out := runBacktest(in)
	assert.True(t, out.Interrupted)
	assert.Empty(t, out.Sim.points, "nothing is replayed once the time is up")

	opsTestEnv(t)
	_, err := executeBacktest(ctx, nil, btRule(trigOOM, autoTriggerParams{}, nil), &UserClaims{ID: mcpAdmin, IsAdmin: true}, 7, false)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestExecuteBacktest_MetricsAreOnlyConsultedForAFewPeriods(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	now := time.Now().UTC()
	for i := 0; i < backtestMaxStatQueries+50; i++ {
		start := now.Add(-time.Duration(i+1) * 20 * time.Minute)
		for j, details := range []string{"Docker event: health_status: unhealthy", "Docker event: health_status: healthy"} {
			require.NoError(t, db.GormDB.Create(&db.AlertHistory{ContainerName: "web", AlertType: "event", Details: details, Timestamp: start.Add(time.Duration(j) * 10 * time.Minute)}).Error)
		}
	}
	res, err := executeBacktest(context.Background(), cli, btRule(trigUnhealthyFor, autoTriggerParams{Minutes: 3}, nil), &UserClaims{ID: mcpAdmin, IsAdmin: true}, 7, false)
	require.NoError(t, err)
	assert.Equal(t, backtestMaxStatQueries+50, res.EventsConsidered)
	assert.Contains(t, strings.Join(res.Approximations, " "), fmt.Sprintf("first %d unhealthy periods", backtestMaxStatQueries))
}
