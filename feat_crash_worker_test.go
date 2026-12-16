package main

import (
	"context"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
	"lighthouse/eventbus"
)

// startCrashWorker runs w on a private event bus with short timers and stops it
// (waiting for it to finish) when the test ends. The debounce windows are wide
// enough that a busy machine cannot split the events of one death; tests that
// need other timings pass options.
func startCrashWorker(t *testing.T, w *crashWorker, opts ...func(*crashWorker)) (*eventbus.Bus, context.CancelFunc, <-chan struct{}) {
	t.Helper()
	bus := eventbus.NewBus()
	w.flushEvery = 5 * time.Millisecond
	w.tracker.debounce = 300 * time.Millisecond
	w.tracker.oomWait = 600 * time.Millisecond
	for _, opt := range opts {
		opt(w)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.run(ctx, bus)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the crash worker did not stop")
		}
	})
	require.Eventually(t, func() bool { _, ok := bus.Stats()["crash"]; return ok }, 5*time.Second, time.Millisecond, "the worker subscribes to the bus")
	return bus, cancel, done
}

func liveEventAt(at time.Time, action, id, name string, attrs map[string]string) eventbus.Event {
	return eventbus.Event{Time: at, Scope: "container", Action: action, ActorID: id, Name: name, Image: "shop/web:1.2", Attributes: attrs}
}

func liveEvent(action, id, name string, attrs map[string]string) eventbus.Event {
	return liveEventAt(time.Now(), action, id, name, attrs)
}

func liveDieAt(at time.Time, id, name string, exit int) eventbus.Event {
	return liveEventAt(at, "die", id, name, map[string]string{"exitCode": strconv.Itoa(exit), "com.docker.compose.project": "shop"})
}

func liveDie(id, name string, exit int) eventbus.Event {
	return liveDieAt(time.Now(), id, name, exit)
}

func waitForReports(t *testing.T, n int64) {
	t.Helper()
	require.Eventually(t, func() bool {
		var c int64
		db.GormDB.Model(&CrashReport{}).Count(&c)
		return c >= n
	}, 5*time.Second, 10*time.Millisecond, "waiting for %d crash report(s)", n)
}

func reportCount(t *testing.T) int64 {
	t.Helper()
	var c int64
	require.NoError(t, db.GormDB.Model(&CrashReport{}).Count(&c).Error)
	return c
}

func workerDocker(t *testing.T, ids ...string) *crashDocker {
	docker := newCrashDocker(t)
	for _, id := range ids {
		docker.inspect[id] = crashInspectBody(id, "web", nil)
		docker.logs[id] = dockerLogFrame(1, "2026-06-10T11:59:59Z worker test output\n")
	}
	return docker
}

func TestCrashWorker_CapturesAnUnexpectedDeathEndToEnd(t *testing.T) {
	crashTestDB(t)
	docker := workerDocker(t, "c-web")
	w, alertsSink := newTestCrashWorker(docker.client())
	bus, _, _ := startCrashWorker(t, w)

	bus.Publish(liveDie("c-web", "web", 1))
	waitForReports(t, 1)
	// the alert is the last notification of a report, so everything before it is done
	require.Eventually(t, func() bool { return len(alertsSink.all()) == 1 }, 5*time.Second, 10*time.Millisecond)

	var r CrashReport
	require.NoError(t, db.GormDB.First(&r).Error)
	assert.Equal(t, "web", r.ContainerName)
	assert.Equal(t, crashReasonExit, r.Reason)
	assert.Equal(t, 1, r.ExitCode)
	assert.Contains(t, r.Logs, "worker test output")

	// audit trail
	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", crashAuditAction).First(&audit).Error)
	assert.Equal(t, uint(0), audit.UserID)
	assert.Equal(t, "system", audit.Username)
	assert.Equal(t, "Container:web", audit.Resource)
	assert.Contains(t, audit.Message, "report #"+strconv.Itoa(int(r.ID)))

	// attention inbox
	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", "crash:web").First(&item).Error)
	assert.Equal(t, AttentionHigh, item.Severity)
	assert.Equal(t, AttentionOpen, item.Status)
	assert.Equal(t, "crash", item.Kind)
	assert.Equal(t, "crash", item.Source)
	assert.Equal(t, "container", item.SubjectKind)
	assert.Equal(t, "web", item.Subject)
	assert.Contains(t, item.Title, "web")
	assert.Contains(t, item.EvidenceJSON, `"report_id":`+strconv.Itoa(int(r.ID)))
	assert.NotContains(t, item.EvidenceJSON, "worker test output", "log text stays in the report")
	assert.NotContains(t, item.Detail, "worker test output")
	actions := DecodeAttentionActions(item)
	require.Len(t, actions, 2)
	assert.Equal(t, "Open crash report", actions[0].Label)
	assert.Equal(t, "/crashes/"+strconv.Itoa(int(r.ID)), actions[0].URL)
	assert.Equal(t, "container.restart", actions[1].OpID)
	assert.Equal(t, map[string]string{"container": "web"}, actions[1].Params)

	// alert engine
	events := alertsSink.all()
	require.Len(t, events, 1)
	assert.Equal(t, crashAlertEvent, events[0][0])
	assert.Equal(t, "web", events[0][1])
	assert.Contains(t, events[0][2], "/crashes/"+strconv.Itoa(int(r.ID)))
	assert.NotContains(t, events[0][2], "worker test output")
}

func TestCrashWorker_ExpectedDeathsProduceNoReport(t *testing.T) {
	// Stored records and events share one reference time, so how long the
	// machine takes to schedule the worker cannot change the classification.
	cases := []struct {
		name   string
		setup  func(t *testing.T, now time.Time)
		events func(now time.Time) []eventbus.Event
	}{
		{
			name: "clean exit",
			events: func(now time.Time) []eventbus.Event {
				return []eventbus.Event{liveDieAt(now, "c-quiet", "quiet", 0)}
			},
		},
		{
			name: "docker stop (sigterm, die, stop)",
			events: func(now time.Time) []eventbus.Event {
				return []eventbus.Event{
					liveEventAt(now, "kill", "c-quiet", "quiet", map[string]string{"signal": "15"}),
					liveDieAt(now, "c-quiet", "quiet", 143),
					liveEventAt(now, "stop", "c-quiet", "quiet", nil),
				}
			},
		},
		{
			name: "docker kill / rm -f (sigkill)",
			events: func(now time.Time) []eventbus.Event {
				return []eventbus.Event{
					liveEventAt(now, "kill", "c-quiet", "quiet", map[string]string{"signal": "9"}),
					liveDieAt(now, "c-quiet", "quiet", 137),
					liveEventAt(now, "destroy", "c-quiet", "quiet", nil),
				}
			},
		},
		{
			name: "a stop event with an unusual stop signal",
			events: func(now time.Time) []eventbus.Event {
				return []eventbus.Event{
					liveEventAt(now, "kill", "c-quiet", "quiet", map[string]string{"signal": "2"}),
					liveDieAt(now, "c-quiet", "quiet", 130),
					liveEventAt(now, "stop", "c-quiet", "quiet", nil),
				}
			},
		},
		{
			name: "LightHouse stopped it (audit record written after the die)",
			setup: func(t *testing.T, now time.Time) {
				require.NoError(t, db.GormDB.Create(&db.AuditLog{Username: "alice", Action: "stop", Resource: "c-quiet", Status: "Success", Timestamp: now.Add(100 * time.Millisecond)}).Error)
			},
			events: func(now time.Time) []eventbus.Event { return []eventbus.Event{liveDieAt(now, "c-quiet", "quiet", 137)} },
		},
		{
			name: "LightHouse restarted it through an operation that was running at the time",
			setup: func(t *testing.T, now time.Time) {
				require.NoError(t, db.GormDB.Create(&OperationRun{OpID: "container.restart", ActorName: "alice", ActorKind: "user", Resource: "container:quiet", Status: RunSucceeded, StartedAt: now.Add(-time.Second), FinishedAt: now.Add(time.Second)}).Error)
			},
			events: func(now time.Time) []eventbus.Event { return []eventbus.Event{liveDieAt(now, "c-quiet", "quiet", 137)} },
		},
		{
			name: "a stack operation stopped the whole compose project",
			setup: func(t *testing.T, now time.Time) {
				require.NoError(t, db.GormDB.Create(&db.AuditLog{Username: "alice", Action: "DOWN", Resource: "Stack:shop", Status: "Success", Timestamp: now.Add(100 * time.Millisecond)}).Error)
			},
			events: func(now time.Time) []eventbus.Event { return []eventbus.Event{liveDieAt(now, "c-quiet", "quiet", 137)} },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			crashTestDB(t)
			docker := workerDocker(t, "c-quiet", "c-control")
			w, alertsSink := newTestCrashWorker(docker.client())
			now := time.Now()
			if tc.setup != nil {
				tc.setup(t, now)
			}
			bus, _, _ := startCrashWorker(t, w)

			for _, ev := range tc.events(now) {
				bus.Publish(ev)
			}
			// A crash of another container, published after the others, proves the
			// worker got through them: it is the only report there may be.
			bus.Publish(liveEvent("die", "c-control", "control", map[string]string{"exitCode": "1"}))
			waitForReports(t, 1)
			time.Sleep(250 * time.Millisecond)

			var reports []CrashReport
			require.NoError(t, db.GormDB.Find(&reports).Error)
			require.Len(t, reports, 1, "only the control crash is reported")
			assert.Equal(t, "control", reports[0].ContainerName)
			assert.Len(t, alertsSink.all(), 1)
		})
	}
}

func TestCrashWorker_OOMAndDieAreOneReport(t *testing.T) {
	// The widest margins of the suite: the two events of one death must land in
	// the same debounce window even when the machine stalls for a while.
	wide := func(w *crashWorker) {
		w.tracker.debounce = time.Second
		w.tracker.oomWait = 2 * time.Second
	}
	for _, order := range [][]string{{"oom", "die"}, {"die", "oom"}} {
		t.Run(order[0]+" then "+order[1], func(t *testing.T) {
			crashTestDB(t)
			docker := workerDocker(t, "c-web")
			w, alertsSink := newTestCrashWorker(docker.client())
			bus, _, _ := startCrashWorker(t, w, wide)

			for _, action := range order {
				if action == "oom" {
					bus.Publish(liveEvent("oom", "c-web", "web", nil))
				} else {
					bus.Publish(liveDie("c-web", "web", 137))
				}
			}
			waitForReports(t, 1)
			time.Sleep(300 * time.Millisecond)

			var reports []CrashReport
			require.NoError(t, db.GormDB.Find(&reports).Error)
			require.Len(t, reports, 1, "one death, one report")
			assert.True(t, reports[0].OOMKilled)
			assert.Equal(t, crashReasonOOM, reports[0].Reason)
			assert.Equal(t, 137, reports[0].ExitCode)
			assert.Len(t, alertsSink.all(), 1)
		})
	}
}

func TestCrashWorker_OOMWithoutADieIsStillReported(t *testing.T) {
	crashTestDB(t)
	docker := newCrashDocker(t)
	docker.inspect["c-web"] = crashInspectBody("c-web", "web", func(state, cfg, host map[string]interface{}) {
		state["Running"] = true
		state["Status"] = "running"
	})
	docker.logs["c-web"] = nil
	w, _ := newTestCrashWorker(docker.client())
	bus, _, _ := startCrashWorker(t, w)

	bus.Publish(liveEvent("oom", "c-web", "web", nil)) // a worker process was OOM-killed, the container lives on
	waitForReports(t, 1)

	var r CrashReport
	require.NoError(t, db.GormDB.First(&r).Error)
	assert.Equal(t, crashReasonOOM, r.Reason)
	assert.True(t, r.OOMKilled)
	assert.Equal(t, -1, r.ExitCode, "the container did not exit, so there is no exit code")
}

func TestCrashWorker_UnhealthyThenStopIsReported(t *testing.T) {
	crashTestDB(t)
	docker := workerDocker(t, "c-web")
	w, _ := newTestCrashWorker(docker.client())
	bus, _, _ := startCrashWorker(t, w)

	bus.Publish(liveEvent("health_status: unhealthy", "c-web", "web", nil))
	// an autoheal-style restart: sigterm, a clean exit, stop
	bus.Publish(liveEvent("kill", "c-web", "web", map[string]string{"signal": "15"}))
	bus.Publish(liveDie("c-web", "web", 0))
	bus.Publish(liveEvent("stop", "c-web", "web", nil))
	waitForReports(t, 1)

	var r CrashReport
	require.NoError(t, db.GormDB.First(&r).Error)
	assert.Equal(t, crashReasonUnhealthy, r.Reason)
	assert.Contains(t, r.Title, "health check")
}

func TestCrashWorker_CrashLoopMakesTheAttentionItemCritical(t *testing.T) {
	crashTestDB(t)
	docker := workerDocker(t, "c-web")
	w, alertsSink := newTestCrashWorker(docker.client())
	bus, _, _ := startCrashWorker(t, w)

	for i := 1; i <= 3; i++ {
		bus.Publish(liveDie("c-web", "web", 1))
		bus.Publish(liveEvent("start", "c-web", "web", nil)) // the restart policy brings it back
		n := i
		require.Eventually(t, func() bool { return len(alertsSink.all()) == n }, 5*time.Second, 10*time.Millisecond)
		var item AttentionItem
		require.NoError(t, db.GormDB.Where("item_key = ?", "crash:web").First(&item).Error)
		want := AttentionHigh
		if i >= 3 {
			want = AttentionCritical
		}
		assert.Equal(t, want, item.Severity, "after crash %d", i)
	}

	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", "crash:web").First(&item).Error)
	assert.Equal(t, 3, item.Occurrences, "one item, refreshed on every crash")
	assert.Contains(t, item.Title, "crash-looping")
	var n int64
	db.GormDB.Model(&AttentionItem{}).Count(&n)
	assert.EqualValues(t, 1, n)

	var last CrashReport
	require.NoError(t, db.GormDB.Order("id desc").First(&last).Error)
	assert.Equal(t, 3, last.LoopCount)
}

func TestCrashWorker_HiddenContainersAreReportedButNotRaisedInTheInbox(t *testing.T) {
	crashTestDB(t)
	prev := excludedContainerNames
	excludedContainerNames = []string{"secret-internal"}
	t.Cleanup(func() { excludedContainerNames = prev })

	docker := newCrashDocker(t)
	for _, id := range []string{"c-secret", "c-platform", "c-web"} {
		docker.inspect[id] = crashInspectBody(id, "x", nil)
		docker.logs[id] = nil
	}
	w, alertsSink := newTestCrashWorker(docker.client())
	bus, _, _ := startCrashWorker(t, w)

	bus.Publish(liveDie("c-secret", "secret-internal", 1))
	bus.Publish(eventbus.Event{Time: time.Now(), Scope: "container", Action: "die", ActorID: "c-platform", Name: "lighthouse", Image: "lighthouse:latest", Attributes: map[string]string{"exitCode": "2"}})
	bus.Publish(liveDie("c-web", "web", 1))
	waitForReports(t, 3)
	require.Eventually(t, func() bool { return len(alertsSink.all()) == 3 }, 5*time.Second, 10*time.Millisecond)

	var items []AttentionItem
	require.NoError(t, db.GormDB.Find(&items).Error)
	require.Len(t, items, 1, "only the visible container reaches the shared inbox")
	assert.Equal(t, "crash:web", items[0].Key)
	assert.Len(t, alertsSink.all(), 3, "the alert engine routes by the rule's own container pattern")
}

func TestCrashWorker_SurvivesAPanicingStep(t *testing.T) {
	crashTestDB(t)
	docker := workerDocker(t, "c-web", "c-db")
	w, _ := newTestCrashWorker(docker.client())
	var calls atomic.Int32
	w.alert = func(eventType, container, details string) {
		if calls.Add(1) == 1 {
			panic("alert delivery blew up")
		}
	}
	bus, _, done := startCrashWorker(t, w)

	bus.Publish(liveDie("c-web", "web", 1))
	waitForReports(t, 1)
	bus.Publish(liveDie("c-db", "db", 1))
	waitForReports(t, 2)

	select {
	case <-done:
		t.Fatal("a panic must not end the worker")
	default:
	}
}

func TestCrashWorker_ToleratesAMissingDockerClientAndStopsOnCancel(t *testing.T) {
	crashTestDB(t)
	w, _ := newTestCrashWorker(nil)
	_, cancel, done := startCrashWorker(t, w)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker must return when its context is cancelled")
	}
}

func TestCrashWorker_PrunesAtStart(t *testing.T) {
	crashTestDB(t)
	require.NoError(t, db.GormDB.Create(&CrashReport{ContainerName: "old", NodeID: "n", CreatedAt: time.Now().AddDate(0, 0, -40)}).Error)
	require.NoError(t, db.GormDB.Create(&CrashReport{ContainerName: "new", NodeID: "n", CreatedAt: time.Now().Add(-time.Hour)}).Error)
	w, _ := newTestCrashWorker(nil)
	startCrashWorker(t, w)

	require.Eventually(t, func() bool { return countReports(t, "old") == 0 }, 5*time.Second, 10*time.Millisecond)
	assert.EqualValues(t, 1, countReports(t, "new"))
}

func TestCrashWorker_NoDatabaseNoWork(t *testing.T) {
	prev := db.GormDB
	db.GormDB = nil
	defer func() { db.GormDB = prev }()
	w, _ := newTestCrashWorker(nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.run(context.Background(), eventbus.NewBus())
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("without a database the worker returns immediately")
	}
}

// ─── attention auto-resolve ───────────────────────────────────────────────────

func TestCrashWorker_ResolvesAttentionOfRecoveredContainers(t *testing.T) {
	crashTestDB(t)
	now := time.Now()
	raise := func(name, source string) {
		_, err := RaiseAttention(AttentionInput{Key: "crash:" + name, Kind: "crash", Source: source, Severity: AttentionHigh, Title: name + " crashed", SubjectKind: "container", Subject: name})
		require.NoError(t, err)
	}
	for _, name := range []string{"up-long", "up-short", "stopped", "restarting", "paused", "gone-old", "gone-new", "bad.name!"} {
		raise(name, "crash")
	}
	raise("other-source", "someone-else")
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("item_key = ?", "crash:gone-old").Update("last_seen", now.Add(-time.Hour)).Error)

	started := func(ago time.Duration) string { return now.Add(-ago).UTC().Format(time.RFC3339Nano) }
	docker := newCrashDocker(t)
	docker.inspect["up-long"] = crashInspectBody("up-long", "up-long", func(state, cfg, host map[string]interface{}) {
		state["Running"], state["StartedAt"] = true, started(11*time.Minute)
	})
	docker.inspect["up-short"] = crashInspectBody("up-short", "up-short", func(state, cfg, host map[string]interface{}) {
		state["Running"], state["StartedAt"] = true, started(2*time.Minute)
	})
	docker.inspect["stopped"] = crashInspectBody("stopped", "stopped", nil)
	docker.inspect["restarting"] = crashInspectBody("restarting", "restarting", func(state, cfg, host map[string]interface{}) {
		state["Running"], state["Restarting"], state["StartedAt"] = true, true, started(time.Hour)
	})
	docker.inspect["paused"] = crashInspectBody("paused", "paused", func(state, cfg, host map[string]interface{}) {
		state["Running"], state["Paused"], state["StartedAt"] = true, true, started(time.Hour)
	})

	w, _ := newTestCrashWorker(docker.client())
	w.resolveRecovered(context.Background())

	status := func(name string) AttentionItem {
		var item AttentionItem
		require.NoError(t, db.GormDB.Where("item_key = ?", "crash:"+name).First(&item).Error)
		return item
	}
	long := status("up-long")
	assert.Equal(t, AttentionResolved, long.Status)
	assert.Contains(t, long.ResolveNote, "running for more than 10 minutes")
	assert.Equal(t, AttentionOpen, status("up-short").Status, "up for only two minutes")
	assert.Equal(t, AttentionOpen, status("stopped").Status)
	assert.Equal(t, AttentionOpen, status("restarting").Status)
	assert.Equal(t, AttentionOpen, status("paused").Status)
	gone := status("gone-old")
	assert.Equal(t, AttentionResolved, gone.Status)
	assert.Contains(t, gone.ResolveNote, "no longer exists")
	assert.Equal(t, AttentionOpen, status("gone-new").Status, "a container that vanished a moment ago may be about to come back")
	assert.Equal(t, AttentionOpen, status("bad.name!").Status, "an unusable name is never sent to Docker")
	other := status("other-source")
	assert.Equal(t, AttentionOpen, other.Status, "items of other detectors are not ours to resolve")
	for _, name := range docker.inspectCalls {
		assert.NotEqual(t, "bad.name!", name)
	}

	t.Run("an unreachable daemon resolves nothing", func(t *testing.T) {
		crashTestDB(t)
		raise("up-long", "crash")
		broken := newCrashDocker(t)
		broken.failInspect = 500
		w, _ := newTestCrashWorker(broken.client())
		w.resolveRecovered(context.Background())
		assert.Equal(t, AttentionOpen, status("up-long").Status)

		wNil, _ := newTestCrashWorker(nil)
		wNil.resolveRecovered(context.Background())
		assert.Equal(t, AttentionOpen, status("up-long").Status)
	})

	t.Run("a crash after resolution reopens the item", func(t *testing.T) {
		crashTestDB(t)
		raise("web", "crash")
		_, err := ResolveAttention("crash:web", "recovered")
		require.NoError(t, err)
		raise("web", "crash")
		assert.Equal(t, AttentionOpen, status("web").Status)
	})
}

func TestCrashWorker_MaintenanceDoesNotOverlap(t *testing.T) {
	crashTestDB(t)
	_, err := RaiseAttention(AttentionInput{Key: "crash:slow", Kind: "crash", Source: "crash", Title: "slow", SubjectKind: "container", Subject: "slow"})
	require.NoError(t, err)
	docker := newCrashDocker(t)
	docker.gate = make(chan struct{})
	w, _ := newTestCrashWorker(docker.client())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.startMaintenance(ctx)
	w.startMaintenance(ctx) // the first pass is still waiting on Docker
	w.startMaintenance(ctx)
	close(docker.gate)
	w.wg.Wait()

	docker.mu.Lock()
	defer docker.mu.Unlock()
	assert.Len(t, docker.inspectCalls, 1, "overlapping passes are skipped")
}

// ─── registration ─────────────────────────────────────────────────────────────

func TestCrashFeatureIsRegistered(t *testing.T) {
	featureMu.Lock()
	found := false
	for _, w := range featureWorkers {
		if w.name == "crash" {
			found = true
		}
	}
	featureMu.Unlock()
	assert.True(t, found, "the crash worker is registered")

	e := echo.New()
	mountFeatureRoutes(e.Group("/api"), nil)
	routes := map[string]bool{}
	for _, r := range e.Routes() {
		routes[r.Method+" "+r.Path] = true
	}
	for _, want := range []string{"GET /api/crashes", "GET /api/crashes/:id", "DELETE /api/crashes/:id", "GET /api/containers/:id/crashes"} {
		assert.True(t, routes[want], "route %s", want)
	}

	s := server.NewMCPServer("test", "1")
	mountFeatureMCP(s, nil)
	assert.NotNil(t, s.GetTool("list_crash_reports"))
	assert.NotNil(t, s.GetTool("get_crash_report"))
}

func TestCrashAlertRuleIsSeededDisabled(t *testing.T) {
	crashTestDB(t)
	var rule db.AlertRule
	require.NoError(t, db.GormDB.Where("name = ?", "Crash Report Captured").First(&rule).Error)
	assert.Equal(t, crashAlertEvent, rule.EventTypes)
	assert.False(t, rule.Enabled, "operators opt in to crash alerts")
	assert.Equal(t, ".*", rule.ContainerPattern)
	assert.True(t, strings.Contains(rule.EventTypes, "crash_report"))
}
