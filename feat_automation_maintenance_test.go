package main

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func autoSeedWindow(t *testing.T, w MaintenanceWindow) MaintenanceWindow {
	t.Helper()
	if w.Name == "" {
		w.Name = "window"
	}
	if w.ScopeKind == "" {
		w.ScopeKind = maintScopeAll
	}
	if w.Timezone == "" {
		w.Timezone = "UTC"
	}
	require.NoError(t, db.GormDB.Create(&w).Error)
	return w
}

func autoOneOff(start, end time.Time) MaintenanceWindow {
	return MaintenanceWindow{StartsAt: autoTimePtr(start), EndsAt: autoTimePtr(end)}
}

func TestActiveMaintenance_OneOffWindowBoundaries(t *testing.T) {
	setupMCPAuthzDB(t)
	start, end := autoUTC(2024, 6, 1, 22, 0), autoUTC(2024, 6, 2, 2, 0)
	autoSeedWindow(t, autoOneOff(start, end))

	for _, tc := range []struct {
		at   time.Time
		want bool
	}{
		{start.Add(-time.Second), false},
		{start, true},
		{autoUTC(2024, 6, 2, 1, 59), true},
		{end, false},
		{end.Add(time.Hour), false},
	} {
		w, ok := ActiveMaintenance("web", tc.at)
		assert.Equal(t, tc.want, ok, tc.at.String())
		if ok {
			assert.Equal(t, "window", w.Name)
		}
	}
}

func TestActiveMaintenance_RecurringWindowsUseTheirOwnTimeZone(t *testing.T) {
	setupMCPAuthzDB(t)
	// Saturdays 02:00-04:00 Paris time.
	autoSeedWindow(t, MaintenanceWindow{Name: "paris weekend", Recurring: true, CronExpr: "0 2 * * 6", DurationMinutes: 120, Timezone: "Europe/Paris"})

	for _, tc := range []struct {
		name string
		at   time.Time
		want bool
	}{
		// 2024-06-08 is a Saturday; Paris is on CEST (UTC+2): 00:00Z-02:00Z.
		{"summer, just before", autoUTC(2024, 6, 7, 23, 59), false},
		{"summer, start", autoUTC(2024, 6, 8, 0, 0), true},
		{"summer, last minute", autoUTC(2024, 6, 8, 1, 59), true},
		{"summer, end", autoUTC(2024, 6, 8, 2, 0), false},
		// 2024-01-06 is a Saturday; Paris is on CET (UTC+1): 01:00Z-03:00Z.
		{"winter, before", autoUTC(2024, 1, 6, 0, 59), false},
		{"winter, inside", autoUTC(2024, 1, 6, 2, 30), true},
		{"winter, after", autoUTC(2024, 1, 6, 3, 0), false},
		{"another weekday", autoUTC(2024, 6, 5, 1, 0), false},
	} {
		_, ok := ActiveMaintenance("web", tc.at)
		assert.Equal(t, tc.want, ok, tc.name)
	}
}

func TestActiveMaintenance_RecurringWindowFollowsClockChanges(t *testing.T) {
	setupMCPAuthzDB(t)
	// 02:30 does not exist on 2024-03-10 in New York; the run moves to 03:00 EDT (07:00Z).
	autoSeedWindow(t, MaintenanceWindow{Name: "nightly", Recurring: true, CronExpr: "30 2 * * *", DurationMinutes: 60, Timezone: "America/New_York"})

	_, ok := ActiveMaintenance("web", autoUTC(2024, 3, 10, 6, 45))
	assert.False(t, ok)
	w, ok := ActiveMaintenance("web", autoUTC(2024, 3, 10, 7, 30))
	require.True(t, ok)
	assert.Equal(t, "nightly", w.Name)
	_, ok = ActiveMaintenance("web", autoUTC(2024, 3, 10, 8, 0))
	assert.False(t, ok)
	_, ok = ActiveMaintenance("web", autoUTC(2024, 3, 11, 6, 45))
	assert.True(t, ok, "02:30 EDT the day after")
}

func TestActiveMaintenance_ScopePatternsAndEnvironments(t *testing.T) {
	setupMCPAuthzDB(t)
	autoRememberEnvs([]autoContainer{{Name: "web", Env: "staging"}, {Name: "billing", Env: "production"}})
	t.Cleanup(func() { autoRememberEnvs(nil) })

	now := autoUTC(2024, 6, 1, 12, 0)
	oneOff := func(w MaintenanceWindow) MaintenanceWindow {
		w.StartsAt, w.EndsAt = autoTimePtr(now.Add(-time.Hour)), autoTimePtr(now.Add(time.Hour))
		return w
	}
	autoSeedWindow(t, oneOff(MaintenanceWindow{Name: "db only", ScopeKind: maintScopePattern, Pattern: "^db"}))
	autoSeedWindow(t, oneOff(MaintenanceWindow{Name: "staging", ScopeKind: maintScopeEnv, Pattern: "Staging"}))

	for _, tc := range []struct {
		subject string
		want    string
	}{
		{"db-primary", "db only"},
		{"web", "staging"},
		{"billing", ""},
		{"mydb", ""},
		{maintenanceSystemSubject, ""},
	} {
		w, ok := ActiveMaintenance(tc.subject, now)
		assert.Equal(t, tc.want != "", ok, tc.subject)
		if ok {
			assert.Equal(t, tc.want, w.Name, tc.subject)
		}
	}

	t.Run("an everything window also covers host-level alerts", func(t *testing.T) {
		autoSeedWindow(t, oneOff(MaintenanceWindow{Name: "all hands"}))
		w, ok := ActiveMaintenance(maintenanceSystemSubject, now)
		require.True(t, ok)
		assert.Equal(t, "all hands", w.Name)
	})

	t.Run("a broken stored pattern covers nothing instead of everything", func(t *testing.T) {
		require.NoError(t, db.GormDB.Where("1 = 1").Delete(&MaintenanceWindow{}).Error)
		autoSeedWindow(t, oneOff(MaintenanceWindow{Name: "bad", ScopeKind: maintScopePattern, Pattern: "("}))
		_, ok := ActiveMaintenance("web", now)
		assert.False(t, ok)
	})
}

func TestActiveMaintenance_PicksTheWindowEndingLast(t *testing.T) {
	setupMCPAuthzDB(t)
	now := autoUTC(2024, 6, 1, 12, 0)
	autoSeedWindow(t, MaintenanceWindow{Name: "short", StartsAt: autoTimePtr(now.Add(-time.Hour)), EndsAt: autoTimePtr(now.Add(time.Hour))})
	autoSeedWindow(t, MaintenanceWindow{Name: "long", StartsAt: autoTimePtr(now.Add(-time.Hour)), EndsAt: autoTimePtr(now.Add(5 * time.Hour))})
	w, ok := ActiveMaintenance("web", now)
	require.True(t, ok)
	assert.Equal(t, "long", w.Name)
}

func TestMaintenanceHooks_AlertsAndUpdates(t *testing.T) {
	setupMCPAuthzDB(t)
	require.NotNil(t, alerts.MaintenanceCheck, "the alert manager is told about maintenance windows through this hook")
	now := time.Now()
	around := func(w MaintenanceWindow) MaintenanceWindow {
		w.StartsAt, w.EndsAt = autoTimePtr(now.Add(-time.Hour)), autoTimePtr(now.Add(time.Hour))
		return w
	}

	assert.False(t, alerts.MaintenanceCheck("web"), "no window, no suppression")
	_, held := UpdatesHeld("web")
	assert.False(t, held)

	autoSeedWindow(t, around(MaintenanceWindow{Name: "quiet db", ScopeKind: maintScopePattern, Pattern: "^db$", SuppressAlerts: true}))
	autoSeedWindow(t, around(MaintenanceWindow{Name: "banner only", ScopeKind: maintScopePattern, Pattern: "^web$"}))
	autoSeedWindow(t, around(MaintenanceWindow{Name: "no updates", ScopeKind: maintScopePattern, Pattern: "^cache$", HoldUpdates: true}))

	assert.True(t, alerts.MaintenanceCheck("db"))
	assert.False(t, alerts.MaintenanceCheck("web"), "a window that does not suppress alerts must not mute them")
	assert.False(t, alerts.MaintenanceCheck(maintenanceSystemSubject))

	w, held := UpdatesHeld("cache")
	require.True(t, held)
	assert.Equal(t, "no updates", w.Name)
	_, held = UpdatesHeld("db")
	assert.False(t, held)

	t.Run("an expired window stops suppressing", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&MaintenanceWindow{}).Where("name = ?", "quiet db").Update("ends_at", now.Add(-time.Minute)).Error)
		assert.False(t, alerts.MaintenanceCheck("db"))
	})

	t.Run("without a database the answer is no, not a crash", func(t *testing.T) {
		saved := db.GormDB
		db.GormDB = nil
		defer func() { db.GormDB = saved }()
		assert.False(t, alerts.MaintenanceCheck("db"))
	})
}

// autoLabelledDocker serves one container named web whose environment label is staging.
func autoLabelledDocker(t *testing.T) (*autoDockerCalls, func(req *http.Request) (*http.Response, error)) {
	calls := &autoDockerCalls{}
	return calls, func(req *http.Request) (*http.Response, error) {
		p := req.URL.Path
		switch {
		case req.Method == http.MethodGet && strings.HasSuffix(p, "/containers/web/json"):
			return makeResponse(http.StatusOK, `{"Id":"full-web","Name":"/web","State":{"Running":true},"Config":{"Image":"nginx:alpine","Labels":{"lighthouse.env":"staging"}}}`), nil
		case req.Method == http.MethodPost && strings.HasSuffix(p, "/restart"):
			calls.add(req.Method + " " + p)
			return makeResponse(http.StatusNoContent, ``), nil
		}
		return makeResponse(http.StatusNotFound, `{"message":"no such container"}`), nil
	}
}

type autoDockerCalls struct {
	mu    sync.Mutex
	calls []string
}

func (c *autoDockerCalls) add(s string) {
	c.mu.Lock()
	c.calls = append(c.calls, s)
	c.mu.Unlock()
}

func (c *autoDockerCalls) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.calls)
}

func TestMaintenanceOpGuard_HoldsAutomationButOnlyWarnsPeople(t *testing.T) {
	opsTestEnv(t)
	calls, handler := autoLabelledDocker(t)
	cli := mockDockerClientWithRoundTripper(t, handler)
	now := time.Now()
	autoSeedWindow(t, MaintenanceWindow{Name: "staging freeze", ScopeKind: maintScopeEnv, Pattern: "staging", HoldAutomation: true,
		StartsAt: autoTimePtr(now.Add(-time.Hour)), EndsAt: autoTimePtr(now.Add(time.Hour))})
	params := map[string]string{"container": "web"}

	t.Run("automation is blocked, and an admin may override", func(t *testing.T) {
		actor := Actor{Kind: ActorAutomation, UserID: mcpAdmin, Via: "automation #1 heal"}
		report, err := RunOperation(context.Background(), cli, actor, "container.restart", params, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunBlocked, report.Run.Status)
		require.Len(t, report.Findings, 1)
		assert.Equal(t, "maintenance_window", report.Findings[0].Code)
		assert.Equal(t, SeverityBlock, report.Findings[0].Severity)
		assert.True(t, report.Findings[0].Overridable)
		assert.Contains(t, report.Findings[0].Message, "staging freeze")
		assert.Zero(t, calls.count())

		report, err = RunOperation(context.Background(), cli, actor, "container.restart", params, RunOptions{Force: true})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, report.Run.Status, "an admin owner can override an overridable hold")
		assert.Equal(t, 1, calls.count())
	})

	t.Run("a schedule is blocked too, and a non-admin owner cannot force it", func(t *testing.T) {
		actor := Actor{Kind: ActorSchedule, UserID: mcpStarter}
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("can_restart", true).Error)
		report, err := RunOperation(context.Background(), cli, actor, "container.restart", params, RunOptions{Force: true})
		require.NoError(t, err)
		assert.Equal(t, RunBlocked, report.Run.Status)
	})

	t.Run("a person only gets a warning and the run goes ahead", func(t *testing.T) {
		before := calls.count()
		report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "container.restart", params, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, report.Run.Status)
		require.Len(t, report.Findings, 1)
		assert.Equal(t, SeverityWarn, report.Findings[0].Severity)
		assert.Equal(t, before+1, calls.count())
	})

	t.Run("an agent in a live session is treated like a person", func(t *testing.T) {
		report, err := RunOperation(context.Background(), cli, Actor{Kind: ActorMCP, UserID: mcpAdmin}, "container.restart", params, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, report.Run.Status)
		assert.Empty(t, report.Findings)
	})

	t.Run("a dry run shows the hold without changing anything", func(t *testing.T) {
		before := calls.count()
		report, err := RunOperation(context.Background(), cli, Actor{Kind: ActorAutomation, UserID: mcpAdmin}, "container.restart", params, RunOptions{DryRun: true})
		require.NoError(t, err)
		assert.Equal(t, RunBlocked, report.Run.Status)
		assert.Equal(t, before, calls.count())
	})
}

func TestMaintenanceOpGuard_OnlyWindowsThatCoverTheTarget(t *testing.T) {
	opsTestEnv(t)
	_, handler := autoLabelledDocker(t)
	cli := mockDockerClientWithRoundTripper(t, handler)
	now := time.Now()
	window := MaintenanceWindow{Name: "db freeze", ScopeKind: maintScopePattern, Pattern: "^db$", HoldAutomation: true,
		StartsAt: autoTimePtr(now.Add(-time.Hour)), EndsAt: autoTimePtr(now.Add(time.Hour))}
	autoSeedWindow(t, window)
	actor := Actor{Kind: ActorAutomation, UserID: mcpAdmin}

	report, err := RunOperation(context.Background(), cli, actor, "container.restart", map[string]string{"container": "web"}, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, RunSucceeded, report.Run.Status, "web is not covered by the db window")

	t.Run("a window that does not hold automation never blocks", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&MaintenanceWindow{}).Where("name = ?", "db freeze").Updates(map[string]interface{}{"hold_automation": false, "scope_kind": maintScopeAll}).Error)
		report, err := RunOperation(context.Background(), cli, actor, "container.restart", map[string]string{"container": "web"}, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, report.Run.Status)
	})

	t.Run("windows that cover everything need no lookup and also cover stack operations", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&MaintenanceWindow{}).Where("name = ?", "db freeze").Update("hold_automation", true).Error)
		subject, env := maintenanceSubjectFor(OpContext{Ctx: context.Background(), Params: map[string]string{"stack": "shop"}}, nil)
		assert.Equal(t, "shop", subject)
		assert.Empty(t, env)
		subject, _ = maintenanceSubjectFor(OpContext{Ctx: context.Background(), Params: map[string]string{}}, nil)
		assert.Equal(t, maintenanceSystemSubject, subject)

		require.NoError(t, db.GormDB.Create(&db.Stack{Name: "shop", ComposeContent: "services: {}"}).Error)
		report, err := RunOperation(context.Background(), cli, actor, "stack.restart", map[string]string{"stack": "shop"}, RunOptions{DryRun: true})
		require.NoError(t, err)
		assert.Equal(t, RunBlocked, report.Run.Status)
	})
}
