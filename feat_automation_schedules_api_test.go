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

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	autoAdminClaims    = &UserClaims{ID: mcpAdmin, Username: "admin"}
	autoStarterClaims  = &UserClaims{ID: mcpStarter, Username: "starter"}
	autoObserverClaims = &UserClaims{ID: mcpObserver, Username: "observer"}
)

func autoScheduleBody(overrides map[string]interface{}) string {
	body := map[string]interface{}{
		"name": "nightly restart", "cron_expr": "0 3 * * *", "timezone": "Europe/Paris",
		"op_id": "container.restart", "params": map[string]string{"container": "web"},
	}
	for k, v := range overrides {
		body[k] = v
	}
	b, _ := json.Marshal(body)
	return string(b)
}

func autoDecode(t *testing.T, raw []byte, into interface{}) {
	t.Helper()
	require.NoError(t, json.Unmarshal(raw, into), string(raw))
}

func autoErrorOf(t *testing.T, raw []byte) string {
	t.Helper()
	var e map[string]string
	require.NoError(t, json.Unmarshal(raw, &e), string(raw))
	return e["error"]
}

func TestScheduleREST_Authentication(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	s := newAutoScheduler(cli)
	for name, h := range map[string]echo.HandlerFunc{
		"list":    handleGETSchedules(s),
		"create":  handlePOSTSchedule(cli),
		"update":  handlePUTSchedule(cli),
		"delete":  handleDELETESchedule(),
		"run-now": handlePOSTScheduleRunNow(s),
		"preview": handleGETSchedulePreview(),
	} {
		code, _ := opsRESTCall(t, cli, h, http.MethodPost, "/x?cron=*+*+*+*+*", `{}`, nil, "1")
		assert.Equal(t, http.StatusUnauthorized, code, name)
	}
	// A deactivated account is refused even with a still-valid token.
	code, _ := opsRESTCall(t, cli, handleGETSchedules(s), http.MethodGet, "/schedules", "", &UserClaims{ID: mcpDeactivated, Username: "gone", IsAdmin: true}, "")
	assert.Equal(t, http.StatusForbidden, code)
}

func TestScheduleREST_CreateListAndOwnership(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	s := newAutoScheduler(cli)
	create := handlePOSTSchedule(cli)

	code, body := opsRESTCall(t, cli, create, http.MethodPost, "/schedules", autoScheduleBody(nil), autoAdminClaims, "")
	require.Equal(t, http.StatusCreated, code, string(body))
	var view scheduleView
	autoDecode(t, body, &view)
	assert.Equal(t, "nightly restart", view.Name)
	assert.EqualValues(t, mcpAdmin, view.OwnerUserID)
	assert.Equal(t, "admin", view.OwnerName)
	assert.True(t, view.Enabled)
	assert.Equal(t, "At 03:00 every day", view.Description)
	assert.Equal(t, "Restart container", view.OpTitle)
	assert.Equal(t, map[string]string{"container": "web"}, view.Params)
	require.NotNil(t, view.NextRunAt)
	assert.True(t, view.NextRunAt.After(time.Now()))
	assert.Equal(t, schedMissedSkip, view.MissedRunPolicy)

	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "SCHEDULE_CREATE").First(&audit).Error)
	assert.Equal(t, "Success", audit.Status)

	t.Run("a starter schedules what they may run", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, create, http.MethodPost, "/schedules", autoScheduleBody(map[string]interface{}{"name": "start web", "op_id": "container.start"}), autoStarterClaims, "")
		require.Equal(t, http.StatusCreated, code, string(body))
	})

	t.Run("listing is scoped to the owner, admins see everything", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, handleGETSchedules(s), http.MethodGet, "/schedules", "", autoStarterClaims, "")
		require.Equal(t, http.StatusOK, code)
		var own []scheduleView
		autoDecode(t, body, &own)
		require.Len(t, own, 1)
		assert.Equal(t, "start web", own[0].Name)

		code, body = opsRESTCall(t, cli, handleGETSchedules(s), http.MethodGet, "/schedules", "", autoAdminClaims, "")
		require.Equal(t, http.StatusOK, code)
		var all []scheduleView
		autoDecode(t, body, &all)
		assert.Len(t, all, 2)

		code, body = opsRESTCall(t, cli, handleGETSchedules(s), http.MethodGet, "/schedules", "", autoObserverClaims, "")
		require.Equal(t, http.StatusOK, code)
		assert.JSONEq(t, `[]`, string(body), "an account with no schedules gets an empty list, not null")
	})

	t.Run("a repeated request does not create a second schedule", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, create, http.MethodPost, "/schedules", autoScheduleBody(nil), autoAdminClaims, "")
		assert.Equal(t, http.StatusConflict, code)
		assert.Contains(t, autoErrorOf(t, body), "already have")
		var n int64
		db.GormDB.Model(&Schedule{}).Where("owner_user_id = ?", mcpAdmin).Count(&n)
		assert.EqualValues(t, 1, n)
	})

	t.Run("an owner is capped", func(t *testing.T) {
		for i := 0; i < automationMaxPerUser-1; i++ {
			require.NoError(t, db.GormDB.Create(&Schedule{Name: fmt.Sprintf("filler %d", i), OwnerUserID: mcpAdmin, CronExpr: "0 3 * * *", Timezone: "UTC", OpID: "container.restart", MissedRunPolicy: schedMissedSkip}).Error)
		}
		code, body := opsRESTCall(t, cli, create, http.MethodPost, "/schedules", autoScheduleBody(map[string]interface{}{"name": "one too many"}), autoAdminClaims, "")
		assert.Equal(t, http.StatusConflict, code)
		assert.Contains(t, autoErrorOf(t, body), "at most")
	})
}

func TestScheduleREST_CreateValidation(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	create := handlePOSTSchedule(cli)

	tests := []struct {
		name      string
		overrides map[string]interface{}
		want      int
		contains  string
	}{
		{"missing name", map[string]interface{}{"name": "  "}, 400, "name"},
		{"name too long", map[string]interface{}{"name": strings.Repeat("n", 101)}, 400, "name"},
		{"control characters in the name", map[string]interface{}{"name": "bad\x07name"}, 400, "name"},
		{"cron with the wrong number of fields", map[string]interface{}{"cron_expr": "* * * *"}, 400, "5 fields"},
		{"cron out of range", map[string]interface{}{"cron_expr": "61 * * * *"}, 400, "maximum"},
		{"cron carrying its own zone", map[string]interface{}{"cron_expr": "CRON_TZ=UTC 0 3 * * *"}, 400, "time zone"},
		{"cron that never fires", map[string]interface{}{"cron_expr": "0 0 30 2 *"}, 400, "never fires"},
		{"unknown time zone", map[string]interface{}{"timezone": "Mars/Olympus"}, 400, "time zone"},
		{"traversal in the time zone", map[string]interface{}{"timezone": "../../etc/passwd"}, 400, "time zone"},
		{"unknown operation", map[string]interface{}{"op_id": "container.explode"}, 400, "Unknown operation"},
		{"missing required parameter", map[string]interface{}{"params": map[string]string{}}, 400, "required"},
		{"unknown parameter", map[string]interface{}{"params": map[string]string{"container": "web", "rm_rf": "1"}}, 400, "unknown parameter"},
		{"a secret-looking parameter", map[string]interface{}{"params": map[string]string{"container": "web", "api_token": "x"}}, 400, "secret"},
		{"a parameter value that is too long", map[string]interface{}{"params": map[string]string{"container": strings.Repeat("a", 600)}}, 400, "too long"},
		{"a placeholder", map[string]interface{}{"params": map[string]string{"container": "{{container}}"}}, 400, "automation rules"},
		{"bad missed-run policy", map[string]interface{}{"missed_run_policy": "twice"}, 400, "missed_run_policy"},
		{"a container that does not exist", map[string]interface{}{"params": map[string]string{"container": "ghost"}}, 404, "not found"},
		{"an invalid container id", map[string]interface{}{"params": map[string]string{"container": "../etc"}}, 400, "Invalid container"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, body := opsRESTCall(t, cli, create, http.MethodPost, "/schedules", autoScheduleBody(tc.overrides), autoAdminClaims, "")
			require.Equal(t, tc.want, code, string(body))
			assert.Contains(t, autoErrorOf(t, body), tc.contains)
		})
	}

	t.Run("malformed and oversized bodies", func(t *testing.T) {
		code, _ := opsRESTCall(t, cli, create, http.MethodPost, "/schedules", `{"name":`, autoAdminClaims, "")
		assert.Equal(t, http.StatusBadRequest, code)
		code, _ = opsRESTCall(t, cli, create, http.MethodPost, "/schedules", ``, autoAdminClaims, "")
		assert.Equal(t, http.StatusBadRequest, code)
		code, _ = opsRESTCall(t, cli, create, http.MethodPost, "/schedules", `{"name":"`+strings.Repeat("x", automationBodyLimit)+`"}`, autoAdminClaims, "")
		assert.Equal(t, http.StatusRequestEntityTooLarge, code)
	})

	var n int64
	db.GormDB.Model(&Schedule{}).Count(&n)
	assert.Zero(t, n, "nothing invalid may be stored")
}

func TestScheduleREST_ASchedulerCanNeverBeGivenAnOperationItsOwnerCannotRun(t *testing.T) {
	opsTestEnv(t)
	od, cli := newOpsDocker(t)
	create := handlePOSTSchedule(cli)

	tests := []struct {
		name   string
		user   *UserClaims
		opID   string
		params map[string]string
		want   int
	}{
		{"an observer has no action rights", autoObserverClaims, "container.start", map[string]string{"container": "web"}, 403},
		{"a starter may not restart", autoStarterClaims, "container.restart", map[string]string{"container": "web"}, 403},
		{"a starter may not stop", autoStarterClaims, "container.stop", map[string]string{"container": "web"}, 403},
		{"a starter cannot target a container they cannot see", autoStarterClaims, "container.start", map[string]string{"container": "db"}, 403},
		{"nor the platform container", autoStarterClaims, "container.start", map[string]string{"container": "lighthouse"}, 404},
		{"a starter may not deploy stacks", autoStarterClaims, "stack.deploy", map[string]string{"stack": "s1"}, 403},
		{"an admin may restart anything", autoAdminClaims, "container.restart", map[string]string{"container": "db"}, 201},
		{"a starter may start what they see", autoStarterClaims, "container.start", map[string]string{"container": "web"}, 201},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, body := opsRESTCall(t, cli, create, http.MethodPost, "/schedules",
				autoScheduleBody(map[string]interface{}{"name": fmt.Sprintf("case %d", i), "op_id": tc.opID, "params": tc.params}), tc.user, "")
			assert.Equal(t, tc.want, code, string(body))
		})
	}
	assert.Empty(t, od.recorded(), "creating a schedule must never touch Docker")

	t.Run("the server's ALLOW_* switches apply as they do to the user", func(t *testing.T) {
		CanStart = false
		code, _ := opsRESTCall(t, cli, create, http.MethodPost, "/schedules", autoScheduleBody(map[string]interface{}{"name": "toggle", "op_id": "container.start"}), autoStarterClaims, "")
		assert.Equal(t, http.StatusForbidden, code)
	})

	var denied int64
	db.GormDB.Model(&db.AuditLog{}).Where("action = ? AND status = ?", "SCHEDULE_CREATE", "Forbidden").Count(&denied)
	assert.Greater(t, denied, int64(0), "refusals that are security relevant are audited")
}

func TestScheduleREST_UpdateAndDelete(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	create, update, remove := handlePOSTSchedule(cli), handlePUTSchedule(cli), handleDELETESchedule()

	code, body := opsRESTCall(t, cli, create, http.MethodPost, "/schedules", autoScheduleBody(map[string]interface{}{"name": "start web", "op_id": "container.start"}), autoStarterClaims, "")
	require.Equal(t, http.StatusCreated, code, string(body))
	var view scheduleView
	autoDecode(t, body, &view)
	id := fmt.Sprint(view.ID)
	edit := func(o map[string]interface{}) string {
		return autoScheduleBody(autoMergeMaps(map[string]interface{}{"name": "start web", "op_id": "container.start"}, o))
	}

	t.Run("the owner edits and can switch it off", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, update, http.MethodPut, "/schedules/"+id, edit(map[string]interface{}{"cron_expr": "*/30 * * * *", "enabled": false}), autoStarterClaims, id)
		require.Equal(t, http.StatusOK, code, string(body))
		var got scheduleView
		autoDecode(t, body, &got)
		assert.Equal(t, "*/30 * * * *", got.CronExpr)
		assert.False(t, got.Enabled)
		assert.Nil(t, got.NextRunAt, "a disabled schedule has no next run")

		code, body = opsRESTCall(t, cli, update, http.MethodPut, "/schedules/"+id, edit(map[string]interface{}{"enabled": true}), autoStarterClaims, id)
		require.Equal(t, http.StatusOK, code, string(body))
		autoDecode(t, body, &got)
		assert.True(t, got.Enabled)
		assert.NotNil(t, got.NextRunAt)
	})

	t.Run("someone else's schedule does not exist for a non-admin", func(t *testing.T) {
		other := &UserClaims{ID: mcpDeployer, Username: "deployer"}
		for _, h := range []echo.HandlerFunc{update, remove} {
			code, _ := opsRESTCall(t, cli, h, http.MethodPut, "/x", edit(nil), other, id)
			assert.Equal(t, http.StatusNotFound, code)
		}
		code, _ := opsRESTCall(t, cli, handlePOSTScheduleRunNow(newAutoScheduler(cli)), http.MethodPost, "/x", `{}`, other, id)
		assert.Equal(t, http.StatusNotFound, code)
	})

	t.Run("an admin's edit is checked against the owner's permissions", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, update, http.MethodPut, "/schedules/"+id, edit(map[string]interface{}{"op_id": "container.restart"}), autoAdminClaims, id)
		assert.Equal(t, http.StatusForbidden, code, "the starter could not run restart, so the schedule must not be turned into one: "+string(body))

		code, _ = opsRESTCall(t, cli, update, http.MethodPut, "/schedules/"+id, edit(map[string]interface{}{"name": "renamed by admin"}), autoAdminClaims, id)
		assert.Equal(t, http.StatusOK, code)
		var got Schedule
		require.NoError(t, db.GormDB.First(&got, view.ID).Error)
		assert.Equal(t, "renamed by admin", got.Name)
		assert.EqualValues(t, mcpStarter, got.OwnerUserID, "editing does not change the owner")
	})

	t.Run("an owner who lost their account cannot be edited into a running schedule", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("is_active", false).Error)
		code, _ := opsRESTCall(t, cli, update, http.MethodPut, "/schedules/"+id, edit(nil), autoAdminClaims, id)
		assert.Equal(t, http.StatusForbidden, code)
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("is_active", true).Error)
	})

	t.Run("hostile ids", func(t *testing.T) {
		for _, bad := range []string{"abc", "0", "-1", "1 OR 1=1", "1;DROP TABLE schedules"} {
			for _, h := range []echo.HandlerFunc{update, remove} {
				code, _ := opsRESTCall(t, cli, h, http.MethodPut, "/x", edit(nil), autoAdminClaims, bad)
				assert.Equal(t, http.StatusBadRequest, code, bad)
			}
		}
		code, _ := opsRESTCall(t, cli, remove, http.MethodDelete, "/x", "", autoAdminClaims, "99999")
		assert.Equal(t, http.StatusNotFound, code)
	})

	t.Run("delete", func(t *testing.T) {
		code, _ := opsRESTCall(t, cli, remove, http.MethodDelete, "/x", "", autoStarterClaims, id)
		assert.Equal(t, http.StatusNoContent, code)
		var n int64
		db.GormDB.Model(&Schedule{}).Count(&n)
		assert.Zero(t, n)
		code, _ = opsRESTCall(t, cli, remove, http.MethodDelete, "/x", "", autoStarterClaims, id)
		assert.Equal(t, http.StatusNotFound, code, "a replayed delete is a clean 404")
	})
}

func autoMergeMaps(base, over map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		out[k] = v
	}
	return out
}

func TestScheduleREST_RunNow(t *testing.T) {
	opsTestEnv(t)
	od, cli := newOpsDocker(t)
	s := newAutoScheduler(cli)
	runNow := handlePOSTScheduleRunNow(s)
	sch := Schedule{Name: "start web", OwnerUserID: mcpStarter, Enabled: true, CronExpr: "0 3 * * *", Timezone: "UTC", OpID: "container.start", ParamsJSON: `{"container":"web"}`, MissedRunPolicy: schedMissedSkip}
	next := time.Now().Add(6 * time.Hour).UTC()
	sch.NextRunAt = &next
	require.NoError(t, db.GormDB.Create(&sch).Error)
	id := fmt.Sprint(sch.ID)

	t.Run("a dry run reports the plan and changes nothing", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, runNow, http.MethodPost, "/x", `{"dry_run":true}`, autoStarterClaims, id)
		require.Equal(t, http.StatusOK, code, string(body))
		var report RunReport
		autoDecode(t, body, &report)
		assert.Equal(t, RunDryRun, report.Run.Status)
		assert.Contains(t, report.Plan, "Would start container web")
		assert.Empty(t, od.recorded())
	})

	t.Run("a real run goes through the pipeline as the schedule", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, runNow, http.MethodPost, "/x", ``, autoStarterClaims, id)
		require.Equal(t, http.StatusOK, code, string(body))
		var report RunReport
		autoDecode(t, body, &report)
		assert.Equal(t, RunSucceeded, report.Run.Status)
		assert.Equal(t, "schedule", report.Run.ActorKind)
		assert.Equal(t, fmt.Sprintf("schedule #%d start web", sch.ID), report.Run.Via)
		assert.Len(t, od.recorded(), 1)

		var got Schedule
		require.NoError(t, db.GormDB.First(&got, sch.ID).Error)
		assert.Equal(t, RunSucceeded, got.LastStatus)
		assert.True(t, got.NextRunAt.Equal(next), "the timetable is untouched")
		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "SCHEDULE_RUN_NOW").First(&audit).Error)
	})

	t.Run("an admin runs it with the owner's permissions, not their own", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("can_start", false).Error)
		code, body := opsRESTCall(t, cli, runNow, http.MethodPost, "/x", `{}`, autoAdminClaims, id)
		assert.Equal(t, http.StatusForbidden, code, string(body))
		assert.Len(t, od.recorded(), 1)
	})

	t.Run("a run that is already in progress is refused", func(t *testing.T) {
		require.True(t, s.tryLock(sch.ID))
		defer s.unlock(sch.ID)
		code, _ := opsRESTCall(t, cli, runNow, http.MethodPost, "/x", `{}`, autoAdminClaims, id)
		assert.Equal(t, http.StatusConflict, code)
	})
}

func TestScheduleREST_Preview(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	preview := handleGETSchedulePreview()

	code, body := opsRESTCall(t, cli, preview, http.MethodGet, "/schedules/preview?cron=30+2+*+*+1-5&tz=America/New_York&count=3", "", autoObserverClaims, "")
	require.Equal(t, http.StatusOK, code, string(body))
	var got struct {
		Description string   `json:"description"`
		Timezone    string   `json:"timezone"`
		Next        []string `json:"next"`
	}
	autoDecode(t, body, &got)
	assert.Equal(t, "At 02:30 on Monday through Friday", got.Description)
	assert.Equal(t, "America/New_York", got.Timezone)
	require.Len(t, got.Next, 3)
	prev := time.Time{}
	for _, raw := range got.Next {
		at, err := time.Parse(time.RFC3339, raw)
		require.NoError(t, err)
		assert.True(t, at.After(prev))
		assert.Contains(t, []int{2, 3}, at.Hour(), "02:30 in New York, or 03:00 on the day clocks jump")
		assert.NotEqual(t, time.Saturday, at.Weekday())
		assert.NotEqual(t, time.Sunday, at.Weekday())
		prev = at
	}

	for _, tc := range []struct{ name, target string }{
		{"missing expression", "/schedules/preview"},
		{"invalid expression", "/schedules/preview?cron=nope"},
		{"unknown zone", "/schedules/preview?cron=*+*+*+*+*&tz=Mars/Base"},
		{"@every", "/schedules/preview?cron=@every+5m"},
	} {
		code, body := opsRESTCall(t, cli, preview, http.MethodGet, tc.target, "", autoObserverClaims, "")
		assert.Equal(t, http.StatusBadRequest, code, tc.name)
		assert.NotEmpty(t, autoErrorOf(t, body))
	}

	code, body = opsRESTCall(t, cli, preview, http.MethodGet, "/schedules/preview?cron=*+*+*+*+*&count=500", "", autoObserverClaims, "")
	require.Equal(t, http.StatusOK, code)
	autoDecode(t, body, &got)
	assert.Len(t, got.Next, 5, "an out-of-range count falls back to the default")
}

func autoWindowBody(overrides map[string]interface{}) string {
	now := time.Now()
	body := map[string]interface{}{
		"name": "weekend patching", "scope_kind": "all", "timezone": "UTC",
		"starts_at": now.Add(time.Hour).Format(time.RFC3339), "ends_at": now.Add(3 * time.Hour).Format(time.RFC3339),
		"suppress_alerts": true, "hold_automation": true, "banner": "Patching in progress",
	}
	for k, v := range overrides {
		body[k] = v
	}
	b, _ := json.Marshal(body)
	return string(b)
}

func TestMaintenanceWindowREST_AdminOnlyCrud(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	create, update, remove, list := handlePOSTMaintenanceWindow(), handlePUTMaintenanceWindow(), handleDELETEMaintenanceWindow(), handleGETMaintenanceWindows()

	for name, h := range map[string]echo.HandlerFunc{"list": list, "create": create, "update": update, "delete": remove} {
		code, _ := opsRESTCall(t, cli, h, http.MethodPost, "/x", autoWindowBody(nil), nil, "1")
		assert.Equal(t, http.StatusUnauthorized, code, name)
		code, _ = opsRESTCall(t, cli, h, http.MethodPost, "/x", autoWindowBody(nil), autoStarterClaims, "1")
		assert.Equal(t, http.StatusForbidden, code, name+" is admin only")
	}
	var n int64
	db.GormDB.Model(&MaintenanceWindow{}).Count(&n)
	require.Zero(t, n)

	code, body := opsRESTCall(t, cli, create, http.MethodPost, "/maintenance-windows", autoWindowBody(nil), autoAdminClaims, "")
	require.Equal(t, http.StatusCreated, code, string(body))
	var view windowView
	autoDecode(t, body, &view)
	assert.Equal(t, "weekend patching", view.Name)
	assert.Equal(t, "admin", view.CreatedBy)
	assert.False(t, view.ActiveNow)
	assert.NotNil(t, view.NextStart)
	id := fmt.Sprint(view.ID)

	code, body = opsRESTCall(t, cli, list, http.MethodGet, "/maintenance-windows", "", autoAdminClaims, "")
	require.Equal(t, http.StatusOK, code)
	var all []windowView
	autoDecode(t, body, &all)
	assert.Len(t, all, 1)

	code, body = opsRESTCall(t, cli, update, http.MethodPut, "/x", autoWindowBody(map[string]interface{}{"name": "renamed", "scope_kind": "container_pattern", "pattern": "^db"}), autoAdminClaims, id)
	require.Equal(t, http.StatusOK, code, string(body))
	var got MaintenanceWindow
	require.NoError(t, db.GormDB.First(&got, view.ID).Error)
	assert.Equal(t, "renamed", got.Name)
	assert.Equal(t, "admin", got.CreatedBy)

	code, _ = opsRESTCall(t, cli, update, http.MethodPut, "/x", autoWindowBody(nil), autoAdminClaims, "424242")
	assert.Equal(t, http.StatusNotFound, code)
	code, _ = opsRESTCall(t, cli, update, http.MethodPut, "/x", autoWindowBody(nil), autoAdminClaims, "1;DROP")
	assert.Equal(t, http.StatusBadRequest, code)

	code, _ = opsRESTCall(t, cli, remove, http.MethodDelete, "/x", "", autoAdminClaims, id)
	assert.Equal(t, http.StatusNoContent, code)
	code, _ = opsRESTCall(t, cli, remove, http.MethodDelete, "/x", "", autoAdminClaims, id)
	assert.Equal(t, http.StatusNotFound, code)
	for _, action := range []string{"MAINTENANCE_CREATE", "MAINTENANCE_UPDATE", "MAINTENANCE_DELETE"} {
		var entry db.AuditLog
		assert.NoError(t, db.GormDB.Where("action = ?", action).First(&entry).Error, action)
	}
}

func TestMaintenanceWindowREST_Validation(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	create := handlePOSTMaintenanceWindow()
	now := time.Now()
	ts := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }

	tests := []struct {
		name      string
		overrides map[string]interface{}
		contains  string
	}{
		{"no name", map[string]interface{}{"name": ""}, "name"},
		{"unknown scope", map[string]interface{}{"scope_kind": "everything"}, "scope_kind"},
		{"a pattern scope without a pattern", map[string]interface{}{"scope_kind": "container_pattern", "pattern": ""}, "pattern"},
		{"a pattern that is not a regular expression", map[string]interface{}{"scope_kind": "container_pattern", "pattern": "("}, "regular expression"},
		{"a pattern that is too long", map[string]interface{}{"scope_kind": "container_pattern", "pattern": strings.Repeat("a", 201)}, "pattern"},
		{"an environment with odd characters", map[string]interface{}{"scope_kind": "label_env", "pattern": "prod; drop"}, "environment"},
		{"an unknown time zone", map[string]interface{}{"timezone": "Atlantis/Core"}, "time zone"},
		{"a banner with control characters", map[string]interface{}{"banner": "x\x00y"}, "banner"},
		{"a banner that is too long", map[string]interface{}{"banner": strings.Repeat("b", 301)}, "banner"},
		{"ends before it starts", map[string]interface{}{"starts_at": ts(3 * time.Hour), "ends_at": ts(time.Hour)}, "end after"},
		{"already over", map[string]interface{}{"starts_at": ts(-5 * time.Hour), "ends_at": ts(-time.Hour)}, "already ended"},
		{"longer than a month", map[string]interface{}{"starts_at": ts(time.Hour), "ends_at": ts(40 * 24 * time.Hour)}, "31 days"},
		{"one-off without times", map[string]interface{}{"starts_at": nil, "ends_at": nil}, "starts_at"},
		{"recurring without a duration", map[string]interface{}{"recurring": true, "cron_expr": "0 2 * * 6", "duration_minutes": 0}, "duration_minutes"},
		{"recurring for more than a week", map[string]interface{}{"recurring": true, "cron_expr": "0 2 * * 6", "duration_minutes": 10081}, "duration_minutes"},
		{"recurring with a bad expression", map[string]interface{}{"recurring": true, "cron_expr": "x y z", "duration_minutes": 60}, "cron"},
		{"recurring that never fires", map[string]interface{}{"recurring": true, "cron_expr": "0 0 30 2 *", "duration_minutes": 60}, "never fires"},
		{"overlapping occurrences", map[string]interface{}{"recurring": true, "cron_expr": "0 * * * *", "duration_minutes": 120}, "longer than the gap"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, body := opsRESTCall(t, cli, create, http.MethodPost, "/x", autoWindowBody(tc.overrides), autoAdminClaims, "")
			require.Equal(t, http.StatusBadRequest, code, string(body))
			assert.Contains(t, autoErrorOf(t, body), tc.contains)
		})
	}

	t.Run("a good recurring window and the window cap", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, create, http.MethodPost, "/x", autoWindowBody(map[string]interface{}{
			"recurring": true, "cron_expr": "0 2 * * 6", "duration_minutes": 180, "timezone": "Europe/Paris", "starts_at": nil, "ends_at": nil,
		}), autoAdminClaims, "")
		require.Equal(t, http.StatusCreated, code, string(body))
		var view windowView
		autoDecode(t, body, &view)
		assert.Equal(t, "At 02:00 on Saturday", view.Description)
		assert.NotNil(t, view.NextStart)

		for i := 0; i < maintenanceMaxWindows; i++ {
			db.GormDB.Create(&MaintenanceWindow{Name: fmt.Sprintf("filler %d", i), ScopeKind: maintScopeAll, StartsAt: autoTimePtr(now), EndsAt: autoTimePtr(now.Add(time.Hour))})
		}
		code, body = opsRESTCall(t, cli, create, http.MethodPost, "/x", autoWindowBody(nil), autoAdminClaims, "")
		assert.Equal(t, http.StatusConflict, code, string(body))
	})
}

func TestMaintenanceWindowREST_ActiveWindowsRespectVisibility(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	now := time.Now()
	around := func(w MaintenanceWindow) {
		w.StartsAt, w.EndsAt = autoTimePtr(now.Add(-time.Hour)), autoTimePtr(now.Add(time.Hour))
		w.Timezone = "UTC"
		require.NoError(t, db.GormDB.Create(&w).Error)
	}
	around(MaintenanceWindow{Name: "everything", ScopeKind: maintScopeAll, Banner: "All hands", CreatedBy: "admin"})
	around(MaintenanceWindow{Name: "web only", ScopeKind: maintScopePattern, Pattern: "^web$"})
	around(MaintenanceWindow{Name: "secret database", ScopeKind: maintScopePattern, Pattern: "^db$"})
	require.NoError(t, db.GormDB.Create(&MaintenanceWindow{Name: "tomorrow", ScopeKind: maintScopeAll, StartsAt: autoTimePtr(now.Add(24 * time.Hour)), EndsAt: autoTimePtr(now.Add(26 * time.Hour))}).Error)
	active := handleGETActiveMaintenance(cli)

	names := func(claims *UserClaims) []string {
		code, body := opsRESTCall(t, cli, active, http.MethodGet, "/maintenance-windows/active", "", claims, "")
		require.Equal(t, http.StatusOK, code, string(body))
		var views []windowView
		autoDecode(t, body, &views)
		var out []string
		for _, v := range views {
			assert.True(t, v.ActiveNow)
			if claims.ID != mcpAdmin {
				assert.Empty(t, v.Pattern, "patterns are for administrators")
				assert.Empty(t, v.CreatedBy)
			}
			out = append(out, v.Name)
		}
		return out
	}

	assert.ElementsMatch(t, []string{"everything", "web only", "secret database"}, names(autoAdminClaims))
	assert.ElementsMatch(t, []string{"everything", "web only"}, names(autoStarterClaims), "a restricted user does not learn about windows for containers they cannot see")

	code, _ := opsRESTCall(t, cli, active, http.MethodGet, "/maintenance-windows/active", "", nil, "")
	assert.Equal(t, http.StatusUnauthorized, code)

	t.Run("without Docker only windows that cover everything are shown to restricted users", func(t *testing.T) {
		code, body := opsRESTCall(t, nil, handleGETActiveMaintenance(nil), http.MethodGet, "/maintenance-windows/active", "", autoStarterClaims, "")
		require.Equal(t, http.StatusOK, code)
		var views []windowView
		autoDecode(t, body, &views)
		require.Len(t, views, 1)
		assert.Equal(t, "everything", views[0].Name)
	})
}

func TestAutomationScheduleMCPTools(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	now := time.Now()
	require.NoError(t, db.GormDB.Create(&Schedule{Name: "admin job", OwnerUserID: mcpAdmin, Enabled: true, CronExpr: "0 3 * * *", Timezone: "UTC", OpID: "container.restart", ParamsJSON: `{"container":"db"}`, MissedRunPolicy: schedMissedSkip}).Error)
	require.NoError(t, db.GormDB.Create(&Schedule{Name: "starter job", OwnerUserID: mcpStarter, Enabled: true, CronExpr: "0 4 * * *", Timezone: "UTC", OpID: "container.start", ParamsJSON: `{"container":"web"}`, MissedRunPolicy: schedMissedSkip}).Error)
	require.NoError(t, db.GormDB.Create(&MaintenanceWindow{Name: "db freeze", ScopeKind: maintScopePattern, Pattern: "^db$", Timezone: "UTC", StartsAt: autoTimePtr(now.Add(-time.Hour)), EndsAt: autoTimePtr(now.Add(time.Hour))}).Error)
	require.NoError(t, db.GormDB.Create(&MaintenanceWindow{Name: "everything", ScopeKind: maintScopeAll, Timezone: "UTC", StartsAt: autoTimePtr(now.Add(-time.Hour)), EndsAt: autoTimePtr(now.Add(time.Hour))}).Error)

	res, err := mcpListSchedulesHandler()(mcpCtx(mcpStarter), mockMCPRequestWithMap("list_schedules", nil))
	require.NoError(t, err)
	require.False(t, res.IsError, resultText(res))
	assert.Contains(t, resultText(res), "starter job")
	assert.NotContains(t, resultText(res), "admin job", "agents see what their account owns")

	res, err = mcpListSchedulesHandler()(mcpCtx(mcpAdmin), mockMCPRequestWithMap("list_schedules", nil))
	require.NoError(t, err)
	assert.Contains(t, resultText(res), "admin job")
	assert.Contains(t, resultText(res), "starter job")

	res, err = mcpListMaintenanceHandler(cli)(mcpCtx(mcpStarter), mockMCPRequestWithMap("list_maintenance_windows", nil))
	require.NoError(t, err)
	assert.Contains(t, resultText(res), "everything")
	assert.NotContains(t, resultText(res), "db freeze")

	res, err = mcpListMaintenanceHandler(cli)(mcpCtx(mcpAdmin), mockMCPRequestWithMap("list_maintenance_windows", nil))
	require.NoError(t, err)
	assert.Contains(t, resultText(res), "db freeze")

	for name, ctx := range map[string]context.Context{"no claims": context.Background(), "unknown user": mcpCtx(mcpUnknown), "deactivated user": mcpCtx(mcpDeactivated)} {
		res, err = mcpListSchedulesHandler()(ctx, mockMCPRequestWithMap("list_schedules", nil))
		require.NoError(t, err, name)
		assert.True(t, res.IsError, name)
		assert.Contains(t, resultText(res), "Unauthorized", name)
		res, err = mcpListMaintenanceHandler(cli)(ctx, mockMCPRequestWithMap("list_maintenance_windows", nil))
		require.NoError(t, err, name)
		assert.True(t, res.IsError, name)
	}
}
