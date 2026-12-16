package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type autoFakeCall struct {
	Actor  Actor
	OpID   string
	Params map[string]string
	Opts   RunOptions
}

// autoFakeRunner stands in for RunOperation and records every call.
type autoFakeRunner struct {
	mu    sync.Mutex
	calls []autoFakeCall
	fn    func(ctx context.Context, call autoFakeCall) (*RunReport, error)
}

func (f *autoFakeRunner) run(ctx context.Context, _ *client.Client, actor Actor, opID string, params map[string]string, opts RunOptions) (*RunReport, error) {
	call := autoFakeCall{Actor: actor, OpID: opID, Params: params, Opts: opts}
	f.mu.Lock()
	f.calls = append(f.calls, call)
	n := len(f.calls)
	f.mu.Unlock()
	if f.fn != nil {
		return f.fn(ctx, call)
	}
	status := RunSucceeded
	if opts.DryRun {
		status = RunDryRun
	}
	return &RunReport{Run: OperationRun{ID: uint(100 + n), Status: status, Message: "ok"}, Plan: "Would run " + opID}, nil
}

func (f *autoFakeRunner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type autoTestClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *autoTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *autoTestClock) Set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

type autoSchedRig struct {
	s       *autoScheduler
	runner  *autoFakeRunner
	clock   *autoTestClock
	mu      sync.Mutex
	alerted []string
}

func (r *autoSchedRig) alerts() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.alerted...)
}

func newAutoSchedRig(t *testing.T, now time.Time) *autoSchedRig {
	t.Helper()
	setupMCPAuthzDB(t)
	rig := &autoSchedRig{runner: &autoFakeRunner{}, clock: &autoTestClock{t: now}}
	rig.s = newAutoScheduler(nil)
	rig.s.now = rig.clock.Now
	rig.s.run = rig.runner.run
	rig.s.health = func(context.Context, *client.Client, string) (string, error) { return "healthy", nil }
	rig.s.notify = func(message string) {
		rig.mu.Lock()
		rig.alerted = append(rig.alerted, message)
		rig.mu.Unlock()
	}
	return rig
}

func autoSeedSchedule(t *testing.T, s Schedule, enabled bool) Schedule {
	t.Helper()
	if s.Name == "" {
		s.Name = "nightly"
	}
	if s.CronExpr == "" {
		s.CronExpr = "0 3 * * *"
	}
	if s.Timezone == "" {
		s.Timezone = "UTC"
	}
	if s.OpID == "" {
		s.OpID = "container.restart"
	}
	if s.ParamsJSON == "" {
		s.ParamsJSON = `{"container":"web"}`
	}
	if s.MissedRunPolicy == "" {
		s.MissedRunPolicy = schedMissedSkip
	}
	if s.OwnerUserID == 0 {
		s.OwnerUserID = mcpAdmin
	}
	s.Enabled = true
	require.NoError(t, db.GormDB.Create(&s).Error)
	if !enabled {
		require.NoError(t, db.GormDB.Model(&Schedule{}).Where("id = ?", s.ID).Update("enabled", false).Error)
	}
	return s
}

func autoTimePtr(t time.Time) *time.Time { return &t }

func autoLoadSchedule(t *testing.T, id uint) Schedule {
	t.Helper()
	var s Schedule
	require.NoError(t, db.GormDB.First(&s, id).Error)
	return s
}

func (r *autoSchedRig) tick(t *testing.T) {
	t.Helper()
	r.s.tick(context.Background())
	r.s.wg.Wait()
}

func TestScheduler_RunsADueScheduleOnceAsTheSchedule(t *testing.T) {
	rig := newAutoSchedRig(t, autoUTC(2024, 6, 1, 3, 0).Add(20*time.Second))
	sch := autoSeedSchedule(t, Schedule{NextRunAt: autoTimePtr(autoUTC(2024, 6, 1, 3, 0))}, true)

	rig.tick(t)
	require.Equal(t, 1, rig.runner.count())
	call := rig.runner.calls[0]
	assert.Equal(t, ActorSchedule, call.Actor.Kind)
	assert.Equal(t, mcpAdmin, call.Actor.UserID, "the schedule acts as its owner")
	assert.Equal(t, "schedule #1 nightly", call.Actor.Via)
	assert.Equal(t, "container.restart", call.OpID)
	assert.Equal(t, map[string]string{"container": "web"}, call.Params)
	assert.False(t, call.Opts.DryRun)

	got := autoLoadSchedule(t, sch.ID)
	assert.Equal(t, RunSucceeded, got.LastStatus)
	assert.EqualValues(t, 101, got.LastRunID)
	assert.True(t, got.NextRunAt.Equal(autoUTC(2024, 6, 2, 3, 0)), "next run is stored before the run: %v", got.NextRunAt)
	assert.True(t, got.LastRunAt.Equal(rig.clock.Now()))

	rig.tick(t)
	assert.Equal(t, 1, rig.runner.count(), "the same occurrence never runs twice")
}

func TestScheduler_OnlyDueEnabledSchedulesRun(t *testing.T) {
	rig := newAutoSchedRig(t, autoUTC(2024, 6, 1, 3, 0).Add(5*time.Second))
	autoSeedSchedule(t, Schedule{Name: "later", NextRunAt: autoTimePtr(autoUTC(2024, 6, 1, 4, 0))}, true)
	autoSeedSchedule(t, Schedule{Name: "off", NextRunAt: autoTimePtr(autoUTC(2024, 6, 1, 3, 0))}, false)
	rig.tick(t)
	assert.Zero(t, rig.runner.count())
}

func TestScheduler_FirstTickComputesNextRunWithoutRunning(t *testing.T) {
	rig := newAutoSchedRig(t, autoUTC(2024, 6, 1, 12, 0))
	sch := autoSeedSchedule(t, Schedule{}, true)
	rig.tick(t)
	assert.Zero(t, rig.runner.count())
	assert.True(t, autoLoadSchedule(t, sch.ID).NextRunAt.Equal(autoUTC(2024, 6, 2, 3, 0)))
}

func TestScheduler_MissedRunPolicy(t *testing.T) {
	// LightHouse was down for three hours; an every-ten-minutes job missed 18 runs.
	now := autoUTC(2024, 6, 1, 6, 0)
	due := autoUTC(2024, 6, 1, 3, 0)

	t.Run("skip", func(t *testing.T) {
		rig := newAutoSchedRig(t, now)
		sch := autoSeedSchedule(t, Schedule{CronExpr: "*/10 * * * *", NextRunAt: autoTimePtr(due), MissedRunPolicy: schedMissedSkip}, true)
		rig.tick(t)
		assert.Zero(t, rig.runner.count())
		got := autoLoadSchedule(t, sch.ID)
		assert.Equal(t, schedStatusSkipped, got.LastStatus)
		assert.Contains(t, got.LastMessage, "not running")
		assert.True(t, got.NextRunAt.Equal(autoUTC(2024, 6, 1, 6, 10)))
	})

	t.Run("run once", func(t *testing.T) {
		rig := newAutoSchedRig(t, now)
		sch := autoSeedSchedule(t, Schedule{CronExpr: "*/10 * * * *", NextRunAt: autoTimePtr(due), MissedRunPolicy: schedMissedRunOnce}, true)
		rig.tick(t)
		assert.Equal(t, 1, rig.runner.count(), "eighteen missed runs collapse into one")
		got := autoLoadSchedule(t, sch.ID)
		assert.Equal(t, RunSucceeded, got.LastStatus)
		assert.True(t, got.NextRunAt.Equal(autoUTC(2024, 6, 1, 6, 10)))
		rig.tick(t)
		assert.Equal(t, 1, rig.runner.count())
	})

	t.Run("a short delay is not a missed run", func(t *testing.T) {
		rig := newAutoSchedRig(t, due.Add(60*time.Second))
		autoSeedSchedule(t, Schedule{NextRunAt: autoTimePtr(due), MissedRunPolicy: schedMissedSkip}, true)
		rig.tick(t)
		assert.Equal(t, 1, rig.runner.count())
	})
}

func TestScheduler_NeverOverlapsTheSameSchedule(t *testing.T) {
	rig := newAutoSchedRig(t, autoUTC(2024, 6, 1, 12, 0).Add(2*time.Second))
	release := make(chan struct{})
	started := make(chan struct{}, 4)
	rig.runner.fn = func(ctx context.Context, call autoFakeCall) (*RunReport, error) {
		started <- struct{}{}
		<-release
		return &RunReport{Run: OperationRun{ID: 7, Status: RunSucceeded, Message: "finally"}}, nil
	}
	sch := autoSeedSchedule(t, Schedule{CronExpr: "* * * * *", NextRunAt: autoTimePtr(autoUTC(2024, 6, 1, 12, 0))}, true)

	rig.s.tick(context.Background())
	<-started
	require.True(t, rig.s.isRunning(sch.ID))

	rig.clock.Set(autoUTC(2024, 6, 1, 12, 1).Add(2 * time.Second))
	rig.s.tick(context.Background())
	got := autoLoadSchedule(t, sch.ID)
	assert.Equal(t, schedStatusSkipped, got.LastStatus)
	assert.Contains(t, got.LastMessage, "still in progress")
	assert.Equal(t, 1, rig.runner.count(), "the second occurrence must not start a parallel run")

	close(release)
	rig.s.wg.Wait()
	got = autoLoadSchedule(t, sch.ID)
	assert.Equal(t, RunSucceeded, got.LastStatus)
	assert.False(t, rig.s.isRunning(sch.ID))
}

func TestScheduler_RunTimeoutAndPanicsAreContained(t *testing.T) {
	rig := newAutoSchedRig(t, autoUTC(2024, 6, 1, 3, 0).Add(time.Second))
	rig.s.timeout = 50 * time.Millisecond
	rig.runner.fn = func(ctx context.Context, call autoFakeCall) (*RunReport, error) {
		switch call.Params["container"] {
		case "slow":
			<-ctx.Done()
			return nil, ctx.Err()
		case "boom":
			panic("kaboom")
		}
		return &RunReport{Run: OperationRun{ID: 5, Status: RunSucceeded, Message: "fine"}}, nil
	}
	slow := autoSeedSchedule(t, Schedule{Name: "slow", ParamsJSON: `{"container":"slow"}`, NextRunAt: autoTimePtr(autoUTC(2024, 6, 1, 3, 0))}, true)
	boom := autoSeedSchedule(t, Schedule{Name: "boom", ParamsJSON: `{"container":"boom"}`, NextRunAt: autoTimePtr(autoUTC(2024, 6, 1, 3, 0))}, true)
	fine := autoSeedSchedule(t, Schedule{Name: "fine", ParamsJSON: `{"container":"fine"}`, NextRunAt: autoTimePtr(autoUTC(2024, 6, 1, 3, 0))}, true)

	rig.tick(t)
	assert.Equal(t, RunFailed, autoLoadSchedule(t, slow.ID).LastStatus)
	assert.Contains(t, autoLoadSchedule(t, slow.ID).LastMessage, "deadline")
	assert.Equal(t, RunFailed, autoLoadSchedule(t, boom.ID).LastStatus)
	assert.Contains(t, autoLoadSchedule(t, boom.ID).LastMessage, "crashed")
	assert.Equal(t, RunSucceeded, autoLoadSchedule(t, fine.ID).LastStatus, "a failing neighbour must not stop the others")
}

func TestScheduler_SkipIfUnhealthy(t *testing.T) {
	rig := newAutoSchedRig(t, autoUTC(2024, 6, 1, 3, 0).Add(time.Second))
	health := "unhealthy"
	rig.s.health = func(_ context.Context, _ *client.Client, id string) (string, error) {
		assert.Equal(t, "web", id)
		return health, nil
	}
	sch := autoSeedSchedule(t, Schedule{SkipIfUnhealthy: true, NextRunAt: autoTimePtr(autoUTC(2024, 6, 1, 3, 0))}, true)

	rig.tick(t)
	assert.Zero(t, rig.runner.count())
	got := autoLoadSchedule(t, sch.ID)
	assert.Equal(t, schedStatusSkipped, got.LastStatus)
	assert.Contains(t, got.LastMessage, "unhealthy")

	health = "healthy"
	rig.clock.Set(autoUTC(2024, 6, 2, 3, 0).Add(time.Second))
	rig.tick(t)
	assert.Equal(t, 1, rig.runner.count())

	t.Run("running it by hand overrides the health check", func(t *testing.T) {
		health = "unhealthy"
		_, err := rig.s.runNow(autoLoadSchedule(t, sch.ID), false)
		require.NoError(t, err)
		assert.Equal(t, 2, rig.runner.count())
	})
}

func TestScheduler_NotifiesFailuresButNotMaintenanceHolds(t *testing.T) {
	tests := []struct {
		name       string
		notify     bool
		report     *RunReport
		err        error
		wantAlerts int
	}{
		{"failure", true, &RunReport{Run: OperationRun{Status: RunFailed, Message: "docker said no"}}, errors.New("x"), 1},
		{"denied", true, &RunReport{Run: OperationRun{Status: RunDenied, Message: "not permitted"}}, nil, 1},
		{"blocked by a guard", true, &RunReport{Run: OperationRun{Status: RunBlocked, Message: "policy"}, Findings: []Finding{{Code: "policy"}}}, nil, 1},
		{"blocked by a maintenance window", true, &RunReport{Run: OperationRun{Status: RunBlocked, Message: "window"}, Findings: []Finding{{Code: "maintenance_window"}}}, nil, 0},
		{"success", true, &RunReport{Run: OperationRun{Status: RunSucceeded}}, nil, 0},
		{"failure without the flag", false, &RunReport{Run: OperationRun{Status: RunFailed}}, nil, 0},
		{"no report at all", true, nil, errors.New("unknown operation"), 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rig := newAutoSchedRig(t, autoUTC(2024, 6, 1, 3, 0).Add(time.Second))
			rig.runner.fn = func(context.Context, autoFakeCall) (*RunReport, error) { return tc.report, tc.err }
			autoSeedSchedule(t, Schedule{NotifyOnFailure: tc.notify, NextRunAt: autoTimePtr(autoUTC(2024, 6, 1, 3, 0))}, true)
			rig.tick(t)
			got := rig.alerts()
			assert.Len(t, got, tc.wantAlerts)
			if tc.wantAlerts > 0 {
				assert.Contains(t, got[0], `Schedule "nightly"`)
			}
		})
	}
}

func TestScheduler_StaleOrBrokenSchedulesAreHandled(t *testing.T) {
	rig := newAutoSchedRig(t, autoUTC(2024, 6, 1, 3, 0).Add(time.Second))
	broken := autoSeedSchedule(t, Schedule{Name: "broken", CronExpr: "not a cron", NextRunAt: autoTimePtr(autoUTC(2024, 6, 1, 3, 0))}, true)
	badZone := autoSeedSchedule(t, Schedule{Name: "zone", Timezone: "Mars/Base", NextRunAt: autoTimePtr(autoUTC(2024, 6, 1, 3, 0))}, true)
	crashed := autoSeedSchedule(t, Schedule{Name: "crashed", NextRunAt: autoTimePtr(autoUTC(2024, 6, 2, 3, 0))}, true)
	require.NoError(t, db.GormDB.Model(&Schedule{}).Where("id = ?", crashed.ID).Update("last_status", schedStatusRunning).Error)

	rig.s.recoverInterrupted()
	assert.Equal(t, schedStatusInterrupted, autoLoadSchedule(t, crashed.ID).LastStatus)

	rig.tick(t)
	assert.Zero(t, rig.runner.count())
	for _, id := range []uint{broken.ID, badZone.ID} {
		got := autoLoadSchedule(t, id)
		assert.False(t, got.Enabled, "an unusable schedule is switched off instead of failing forever")
		assert.Contains(t, got.LastMessage, "disabled: invalid schedule")
	}
}

func TestScheduler_ARunDiesWithItsOwnersAccess(t *testing.T) {
	opsTestEnv(t)
	od, cli := newOpsDocker(t)
	rig := &autoSchedRig{clock: &autoTestClock{t: autoUTC(2024, 6, 1, 3, 0).Add(time.Second)}}
	rig.s = newAutoScheduler(cli)
	rig.s.now = rig.clock.Now
	rig.s.notify = func(message string) { rig.alerted = append(rig.alerted, message) }

	sch := autoSeedSchedule(t, Schedule{Name: "start web", OwnerUserID: mcpStarter, OpID: "container.start", NotifyOnFailure: true, NextRunAt: autoTimePtr(autoUTC(2024, 6, 1, 3, 0))}, true)
	rig.tick(t)
	require.Equal(t, RunSucceeded, autoLoadSchedule(t, sch.ID).LastStatus)
	require.Len(t, od.recorded(), 1)

	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "OP:container.start").Order("id desc").First(&audit).Error)
	assert.Contains(t, audit.Message, "via schedule")
	assert.Contains(t, audit.Message, "schedule #1 start web")

	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("is_active", false).Error)
	rig.clock.Set(autoUTC(2024, 6, 2, 3, 0).Add(time.Second))
	rig.tick(t)

	got := autoLoadSchedule(t, sch.ID)
	assert.Equal(t, RunDenied, got.LastStatus)
	assert.False(t, got.Enabled, "the schedule is switched off together with its owner's access")
	assert.Len(t, od.recorded(), 1, "the second run never reaches Docker")
	assert.Len(t, rig.alerted, 1)
}

func TestScheduler_APermissionRemovedFromTheOwnerStopsTheRun(t *testing.T) {
	opsTestEnv(t)
	od, cli := newOpsDocker(t)
	rig := &autoSchedRig{clock: &autoTestClock{t: autoUTC(2024, 6, 1, 3, 0).Add(time.Second)}}
	rig.s = newAutoScheduler(cli)
	rig.s.now = rig.clock.Now
	rig.s.notify = func(string) {}

	sch := autoSeedSchedule(t, Schedule{OwnerUserID: mcpStarter, OpID: "container.start", NextRunAt: autoTimePtr(autoUTC(2024, 6, 1, 3, 0))}, true)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("can_start", false).Error)
	rig.tick(t)
	assert.Equal(t, RunDenied, autoLoadSchedule(t, sch.ID).LastStatus)
	assert.True(t, autoLoadSchedule(t, sch.ID).Enabled, "the account is fine, only this permission is gone; a person decides what to do")
	assert.Empty(t, od.recorded())
}

func TestScheduler_RunNow(t *testing.T) {
	rig := newAutoSchedRig(t, autoUTC(2024, 6, 1, 12, 0))
	next := autoUTC(2024, 6, 2, 3, 0)
	sch := autoSeedSchedule(t, Schedule{NextRunAt: autoTimePtr(next)}, true)

	out, err := rig.s.runNow(sch, false)
	require.NoError(t, err)
	assert.Equal(t, RunSucceeded, out.Status)
	got := autoLoadSchedule(t, sch.ID)
	assert.Equal(t, RunSucceeded, got.LastStatus)
	assert.True(t, got.NextRunAt.Equal(next), "running by hand does not move the timetable")

	out, err = rig.s.runNow(sch, true)
	require.NoError(t, err)
	assert.True(t, rig.runner.calls[1].Opts.DryRun)
	assert.Equal(t, RunDryRun, out.Status)
	after := autoLoadSchedule(t, sch.ID)
	assert.Equal(t, got.LastRunID, after.LastRunID, "a dry run is reported to the caller but leaves the schedule's own history alone")
	assert.True(t, got.LastRunAt.Equal(*after.LastRunAt))

	require.True(t, rig.s.tryLock(sch.ID))
	_, err = rig.s.runNow(sch, false)
	assert.ErrorIs(t, err, errScheduleBusy)
	rig.s.unlock(sch.ID)
}

func TestSchedulerWorker_StopsWhenTheContextEnds(t *testing.T) {
	setupMCPAuthzDB(t)
	autoSharedSchedMu.Lock()
	autoSharedSched = nil
	autoSharedSchedMu.Unlock()
	t.Cleanup(func() {
		autoSharedSchedMu.Lock()
		autoSharedSched = nil
		autoSharedSchedMu.Unlock()
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		schedulerWorker(ctx, nil)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the scheduler worker did not stop")
	}
}

func TestPruneAutomationData(t *testing.T) {
	setupMCPAuthzDB(t)
	now := autoUTC(2024, 6, 1, 12, 0)
	old, recent := now.Add(-40*24*time.Hour), now.Add(-2*24*time.Hour)
	for _, w := range []MaintenanceWindow{
		{Name: "old one-off", ScopeKind: maintScopeAll, EndsAt: autoTimePtr(old)},
		{Name: "recent one-off", ScopeKind: maintScopeAll, EndsAt: autoTimePtr(recent)},
		{Name: "recurring", ScopeKind: maintScopeAll, Recurring: true, CronExpr: "0 2 * * *", DurationMinutes: 60},
	} {
		w := w
		require.NoError(t, db.GormDB.Create(&w).Error)
	}
	for _, r := range []OperationRun{
		{OpID: "x", ActorKind: "schedule", StartedAt: old},
		{OpID: "x", ActorKind: "automation", StartedAt: old},
		{OpID: "x", ActorKind: "user", StartedAt: old},
		{OpID: "x", ActorKind: "schedule", StartedAt: recent},
	} {
		r := r
		require.NoError(t, db.GormDB.Create(&r).Error)
	}

	pruneAutomationData(now)

	var names []string
	require.NoError(t, db.GormDB.Model(&MaintenanceWindow{}).Order("id").Pluck("name", &names).Error)
	assert.Equal(t, []string{"recent one-off", "recurring"}, names)
	var runs int64
	db.GormDB.Model(&OperationRun{}).Count(&runs)
	assert.EqualValues(t, 2, runs, "only old schedule/automation runs are pruned; people's runs are not ours to delete")
}

func TestContainerHealthStatus(t *testing.T) {
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		switch {
		case req.URL.Path == "/v1.41/containers/sick/json":
			return makeResponse(http.StatusOK, `{"Id":"x","Name":"/sick","State":{"Running":true,"Health":{"Status":"unhealthy"}}}`), nil
		case req.URL.Path == "/v1.41/containers/plain/json":
			return makeResponse(http.StatusOK, `{"Id":"y","Name":"/plain","State":{"Running":true}}`), nil
		}
		return makeResponse(http.StatusNotFound, `{"message":"no such container"}`), nil
	})
	got, err := autoContainerHealth(context.Background(), cli, "sick")
	require.NoError(t, err)
	assert.Equal(t, "unhealthy", got)
	got, err = autoContainerHealth(context.Background(), cli, "plain")
	require.NoError(t, err)
	assert.Equal(t, "none", got)
	_, err = autoContainerHealth(context.Background(), cli, "missing")
	assert.Error(t, err)
	_, err = autoContainerHealth(context.Background(), cli, "../etc")
	assert.Error(t, err)
	_, err = autoContainerHealth(context.Background(), nil, "sick")
	assert.Error(t, err)
}
