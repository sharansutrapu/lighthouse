package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// opsDocker wraps the shared mocked Docker daemon and records lifecycle calls.
type opsDocker struct {
	mu    sync.Mutex
	calls []string
	inner *mcpDocker
}

func newOpsDocker(t *testing.T) (*opsDocker, *client.Client) {
	od := &opsDocker{inner: &mcpDocker{archive: makeTar(t, "hostname", "web-1\n")}}
	innerHandler := od.inner.handler(t)
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		p := req.URL.Path
		isAction := req.Method == http.MethodPost && (strings.HasSuffix(p, "/start") || strings.HasSuffix(p, "/stop") || strings.HasSuffix(p, "/restart"))
		isRemove := req.Method == http.MethodDelete && strings.Contains(p, "/containers/")
		if isAction || isRemove {
			od.mu.Lock()
			od.calls = append(od.calls, req.Method+" "+p[strings.Index(p, "/containers/"):])
			od.mu.Unlock()
			return makeResponse(http.StatusNoContent, ``), nil
		}
		return innerHandler(req)
	})
	return od, cli
}

func (od *opsDocker) recorded() []string {
	od.mu.Lock()
	defer od.mu.Unlock()
	return append([]string(nil), od.calls...)
}

func opsTestEnv(t *testing.T) {
	t.Helper()
	setMCPGlobals(t, true, true, true, true)
	prev := CanRestart
	CanRestart = true
	prevMode := LighthouseMode
	LighthouseMode = "standalone"
	t.Cleanup(func() { CanRestart = prev; LighthouseMode = prevMode })
	setupMCPAuthzDB(t)

	opsMu.RLock()
	savedGuards := append([]OpGuard(nil), opGuards...)
	opsMu.RUnlock()
	t.Cleanup(func() {
		opsMu.Lock()
		opGuards = savedGuards
		opsMu.Unlock()
	})
}

func userActor(id int) Actor { return Actor{Kind: ActorUser, UserID: id} }

func TestOperationRegistry(t *testing.T) {
	ids := map[string]bool{}
	for _, op := range ListOperations() {
		ids[op.ID] = true
		assert.NotNil(t, op.Authorize, op.ID)
		assert.NotNil(t, op.Run, op.ID)
		assert.NotEmpty(t, op.Title, op.ID)
	}
	for _, want := range []string{"container.start", "container.stop", "container.restart", "container.remove", "stack.deploy", "stack.stop", "stack.restart", "stack.down"} {
		assert.True(t, ids[want], "built-in operation %s must be registered", want)
	}
	assert.PanicsWithValue(t, "RegisterOperation: duplicate operation container.restart", func() {
		RegisterOperation(Operation{ID: "container.restart", Authorize: func(OpContext) *accessError { return nil }, Run: func(OpContext) (OpResult, error) { return OpResult{}, nil }})
	})
	assert.Panics(t, func() { RegisterOperation(Operation{ID: "incomplete"}) })

	_, err := RunOperation(context.Background(), nil, userActor(1), "does.not.exist", nil, RunOptions{})
	assert.Error(t, err)
}

func TestRunOperation_ValidatesParameters(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)

	for name, params := range map[string]map[string]string{
		"missing required": {},
		"unknown param":    {"container": "web", "rm_rf": "yes"},
		"bad bool":         {"container": "web", "force": "maybe"},
	} {
		op := "container.restart"
		if name == "bad bool" {
			op = "container.remove"
		}
		report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), op, params, RunOptions{})
		require.Error(t, err, name)
		assert.ErrorIs(t, err, ErrInvalidParams, name)
		require.NotNil(t, report, name)
		assert.Equal(t, RunFailed, report.Run.Status, name)
		assert.Equal(t, http.StatusBadRequest, statusForReport(report, err), name)
	}
}

func TestRunOperation_EnforcesPermissionsAndVisibility(t *testing.T) {
	opsTestEnv(t)

	tests := []struct {
		name      string
		actor     Actor
		op        string
		params    map[string]string
		wantRun   bool
		wantState string
		wantHTTP  int
	}{
		{"admin restarts any container", userActor(mcpAdmin), "container.restart", map[string]string{"container": "db"}, true, RunSucceeded, 200},
		{"starter may start a visible container", userActor(mcpStarter), "container.start", map[string]string{"container": "web"}, true, RunSucceeded, 200},
		{"starter may not stop", userActor(mcpStarter), "container.stop", map[string]string{"container": "web"}, false, RunDenied, 403},
		{"starter may not start outside their pattern", userActor(mcpStarter), "container.start", map[string]string{"container": "db"}, false, RunDenied, 403},
		{"nobody but an admin touches the platform container", userActor(mcpStarter), "container.start", map[string]string{"container": "lighthouse"}, false, RunDenied, 404},
		{"even an admin cannot stop the platform container", userActor(mcpAdmin), "container.stop", map[string]string{"container": "lighthouse"}, false, RunDenied, 403},
		{"admin may restart the platform container", userActor(mcpAdmin), "container.restart", map[string]string{"container": "lighthouse"}, true, RunSucceeded, 200},
		{"observer has no action rights", userActor(mcpObserver), "container.start", map[string]string{"container": "web"}, false, RunDenied, 403},
		{"deactivated account is refused", userActor(mcpDeactivated), "container.restart", map[string]string{"container": "web"}, false, RunDenied, 403},
		{"unknown account is refused", userActor(mcpUnknown), "container.restart", map[string]string{"container": "web"}, false, RunDenied, 403},
		{"hostile container id", userActor(mcpAdmin), "container.restart", map[string]string{"container": "../etc"}, false, RunDenied, 400},
		{"missing container", userActor(mcpAdmin), "container.restart", map[string]string{"container": "ghost"}, false, RunDenied, 404},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			od, cli := newOpsDocker(t)
			report, err := RunOperation(context.Background(), cli, tc.actor, tc.op, tc.params, RunOptions{})
			require.NoError(t, err)
			assert.Equal(t, tc.wantState, report.Run.Status)
			assert.Equal(t, tc.wantRun, len(od.recorded()) == 1, "docker calls: %v", od.recorded())
			if tc.wantState == RunDenied {
				assert.Equal(t, tc.wantHTTP, statusForReport(report, nil))
			}
		})
	}
}

func TestRunOperation_RespectsServerToggles(t *testing.T) {
	opsTestEnv(t)
	CanRestart = false
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("can_restart", true).Error)

	od, cli := newOpsDocker(t)
	report, err := RunOperation(context.Background(), cli, userActor(mcpStarter), "container.restart", map[string]string{"container": "web"}, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, RunDenied, report.Run.Status, "ALLOW_RESTART=false must stop non-admins")
	assert.Empty(t, od.recorded())

	report, err = RunOperation(context.Background(), cli, userActor(mcpAdmin), "container.restart", map[string]string{"container": "web"}, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, RunSucceeded, report.Run.Status, "admins bypass the toggle, as in the UI")
}

func TestRunOperation_DryRunDoesNothingAndIsNotAudited(t *testing.T) {
	opsTestEnv(t)
	od, cli := newOpsDocker(t)

	var auditBefore int64
	db.GormDB.Model(&db.AuditLog{}).Count(&auditBefore)

	report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "container.restart", map[string]string{"container": "web"}, RunOptions{DryRun: true})
	require.NoError(t, err)
	assert.Equal(t, RunDryRun, report.Run.Status)
	assert.Contains(t, report.Plan, "Would restart container web")
	assert.Empty(t, od.recorded(), "a dry run must not touch Docker")

	var auditAfter int64
	db.GormDB.Model(&db.AuditLog{}).Count(&auditAfter)
	assert.Equal(t, auditBefore, auditAfter)

	var runs []OperationRun
	require.NoError(t, db.GormDB.Where("op_id = ?", "container.restart").Find(&runs).Error)
	require.Len(t, runs, 1)
	assert.True(t, runs[0].DryRun)
}

func TestRunOperation_GuardsCanBlockAndAdminsCanOverrideOverridable(t *testing.T) {
	opsTestEnv(t)
	od, cli := newOpsDocker(t)

	RegisterOpGuard(func(oc OpContext, op Operation) []Finding {
		if op.ID != "container.restart" {
			return nil
		}
		switch oc.Params["container"] {
		case "web":
			return []Finding{{Severity: SeverityBlock, Code: "freeze", Message: "change freeze in effect"}}
		case "db":
			return []Finding{{Severity: SeverityBlock, Code: "window", Message: "outside maintenance window", Overridable: true}}
		}
		return nil
	})

	report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "container.restart", map[string]string{"container": "web"}, RunOptions{Force: true})
	require.NoError(t, err)
	assert.Equal(t, RunBlocked, report.Run.Status, "a non-overridable block cannot be forced, even by an admin")
	assert.Equal(t, http.StatusConflict, statusForReport(report, nil))
	assert.Equal(t, "change freeze in effect", report.Run.Message)

	report, err = RunOperation(context.Background(), cli, userActor(mcpAdmin), "container.restart", map[string]string{"container": "db"}, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, RunBlocked, report.Run.Status)

	report, err = RunOperation(context.Background(), cli, userActor(mcpAdmin), "container.restart", map[string]string{"container": "db"}, RunOptions{Force: true})
	require.NoError(t, err)
	assert.Equal(t, RunSucceeded, report.Run.Status, "an admin may override an overridable block")
	assert.Len(t, od.recorded(), 1)
	require.Len(t, report.Findings, 1)
	assert.Equal(t, "window", report.Findings[0].Code, "overridden findings are still recorded")
}

func TestRunOperation_RunningContainerRemovalNeedsForce(t *testing.T) {
	opsTestEnv(t)
	od, cli := newOpsDocker(t)

	report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "container.remove", map[string]string{"container": "web"}, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, RunBlocked, report.Run.Status)
	assert.Empty(t, od.recorded())

	report, err = RunOperation(context.Background(), cli, userActor(mcpAdmin), "container.remove", map[string]string{"container": "web", "force": "true"}, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, RunSucceeded, report.Run.Status)
	assert.Len(t, od.recorded(), 1)
}

func TestRunOperation_RecordsRunAndAuditsWithTheChannel(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)

	actor := Actor{Kind: ActorAutomation, UserID: mcpAdmin, Via: "rule #7 restart-on-oom"}
	report, err := RunOperation(context.Background(), cli, actor, "container.restart", map[string]string{"container": "web"}, RunOptions{})
	require.NoError(t, err)
	require.Equal(t, RunSucceeded, report.Run.Status)

	var run OperationRun
	require.NoError(t, db.GormDB.First(&run, report.Run.ID).Error)
	assert.Equal(t, "automation", run.ActorKind)
	assert.Equal(t, "admin", run.ActorName, "the username is resolved from the account")
	assert.Equal(t, "container:web", run.Resource)

	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "OP:container.restart").Order("id desc").First(&audit).Error)
	assert.Equal(t, "Success", audit.Status)
	assert.Contains(t, audit.Message, "via automation")
	assert.Contains(t, audit.Message, "rule #7")
}

func TestRunOperation_AutomationLosesAccessWithItsOwner(t *testing.T) {
	opsTestEnv(t)
	od, cli := newOpsDocker(t)
	actor := Actor{Kind: ActorAutomation, UserID: mcpStarter, Via: "rule #1"}

	report, err := RunOperation(context.Background(), cli, actor, "container.start", map[string]string{"container": "web"}, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, RunSucceeded, report.Run.Status)

	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("is_active", false).Error)
	report, err = RunOperation(context.Background(), cli, actor, "container.start", map[string]string{"container": "web"}, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, RunDenied, report.Run.Status)
	assert.Len(t, od.recorded(), 1, "the second run must not reach Docker")
}

func TestRedactParams(t *testing.T) {
	out := redactParams(Operation{}, map[string]string{"container": "web", "registry_password": "hunter2", "api_token": "t", "ssh_key": "k"})
	assert.Equal(t, "web", out["container"])
	for _, k := range []string{"registry_password", "api_token", "ssh_key"} {
		assert.Equal(t, "********", out[k])
	}
}

func TestOperationStackLifecycle_Authorization(t *testing.T) {
	opsTestEnv(t)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "s1", ComposeContent: "services: {}"}).Error)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "empty", ComposeContent: "  "}).Error)
	_, cli := newOpsDocker(t)

	for _, tc := range []struct {
		name  string
		actor Actor
		op    string
		stack string
		want  string
	}{
		{"observer cannot deploy", userActor(mcpObserver), "stack.deploy", "s1", RunDenied},
		{"deployer can dry-run deploy", userActor(mcpDeployer), "stack.deploy", "s1", RunDryRun},
		{"deployer cannot take a stack down", userActor(mcpDeployer), "stack.down", "s1", RunDenied},
		{"unknown stack", userActor(mcpAdmin), "stack.deploy", "nope", RunDenied},
		{"empty compose is blocked", userActor(mcpAdmin), "stack.deploy", "empty", RunBlocked},
		{"stack addressed by id", userActor(mcpAdmin), "stack.stop", "1", RunDryRun},
		{"stop is limited to visible stacks", userActor(mcpDeployer), "stack.stop", "s1", RunDenied},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			// Real compose runs are out of scope for unit tests, so only the
			// authorisation and preflight stages are exercised, via dry runs
			// where the request would otherwise be allowed.
			report, err := RunOperation(context.Background(), cli, tc.actor, tc.op, map[string]string{"stack": tc.stack}, RunOptions{DryRun: tc.want == RunDryRun})
			require.NoError(t, err)
			assert.Equal(t, tc.want, report.Run.Status)
		})
	}
}

// The REST deploy endpoint refuses everyone, admins included, while
// ALLOW_START is off, so the operation must not be a way around it.
func TestOperationStackDeploy_AdminsObeyTheStartToggle(t *testing.T) {
	opsTestEnv(t)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "s1", ComposeContent: "services: {}"}).Error)
	_, cli := newOpsDocker(t)
	CanStart = false

	report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "stack.deploy", map[string]string{"stack": "s1"}, RunOptions{DryRun: true})
	require.NoError(t, err)
	assert.Equal(t, RunDenied, report.Run.Status)

	op, _ := GetOperation("stack.deploy")
	assert.False(t, op.Allowed(&UserClaims{ID: mcpAdmin, IsAdmin: true}))
	stop, _ := GetOperation("stack.stop")
	CanStop = false
	assert.True(t, stop.Allowed(&UserClaims{ID: mcpAdmin, IsAdmin: true}), "admins still bypass the other toggles")
}

// ── REST ──────────────────────────────────────────────────────────────────────

func opsRESTCall(t *testing.T, cli *client.Client, handler echo.HandlerFunc, method, target, body string, claims *UserClaims, id string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	if id != "" {
		c.SetParamNames("id")
		c.SetParamValues(id)
	}
	if claims != nil {
		mockClaimsContext(c, claims)
	}
	require.NoError(t, handler(c))
	return rec.Code, rec.Body.Bytes()
}

func TestOperationsREST(t *testing.T) {
	opsTestEnv(t)
	od, cli := newOpsDocker(t)
	admin := &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true}
	starter := &UserClaims{ID: mcpStarter, Username: "starter"}

	t.Run("catalog reflects what each caller may run", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, handleGETOperations(), http.MethodGet, "/operations", "", starter, "")
		require.Equal(t, http.StatusOK, code)
		var views []opView
		require.NoError(t, json.Unmarshal(body, &views))
		can := map[string]bool{}
		for _, v := range views {
			can[v.ID] = v.CanRun
		}
		assert.True(t, can["container.start"])
		assert.False(t, can["container.stop"])
		assert.False(t, can["stack.deploy"])

		code, _ = opsRESTCall(t, cli, handleGETOperations(), http.MethodGet, "/operations", "", nil, "")
		assert.Equal(t, http.StatusUnauthorized, code)
	})

	t.Run("run statuses", func(t *testing.T) {
		run := handlePOSTOperationRun(cli)
		code, _ := opsRESTCall(t, cli, run, http.MethodPost, "/x", `{"params":{"container":"web"}}`, starter, "container.start")
		assert.Equal(t, http.StatusOK, code)
		code, _ = opsRESTCall(t, cli, run, http.MethodPost, "/x", `{"params":{"container":"web"}}`, starter, "container.stop")
		assert.Equal(t, http.StatusForbidden, code)
		code, _ = opsRESTCall(t, cli, run, http.MethodPost, "/x", `{"params":{"container":"nope"}}`, admin, "container.start")
		assert.Equal(t, http.StatusNotFound, code)
		code, _ = opsRESTCall(t, cli, run, http.MethodPost, "/x", `{"params":{}}`, admin, "container.start")
		assert.Equal(t, http.StatusBadRequest, code)
		code, _ = opsRESTCall(t, cli, run, http.MethodPost, "/x", `{}`, admin, "no.such.op")
		assert.Equal(t, http.StatusNotFound, code)
		code, _ = opsRESTCall(t, cli, run, http.MethodPost, "/x", `{}`, nil, "container.start")
		assert.Equal(t, http.StatusUnauthorized, code)
		code, body := opsRESTCall(t, cli, run, http.MethodPost, "/x", `{"params":{"container":"web"},"dry_run":true}`, admin, "container.restart")
		assert.Equal(t, http.StatusOK, code)
		assert.Contains(t, string(body), "dry_run")
		assert.Len(t, od.recorded(), 1, "only the first call was a real start")
	})

	t.Run("run history is private to non-admins", func(t *testing.T) {
		list := handleGETOperationRuns()
		decode := func(claims *UserClaims) []OperationRun {
			code, body := opsRESTCall(t, cli, list, http.MethodGet, "/operations/runs", "", claims, "")
			require.Equal(t, http.StatusOK, code)
			var runs []OperationRun
			require.NoError(t, json.Unmarshal(body, &runs))
			return runs
		}
		for _, r := range decode(starter) {
			assert.Equal(t, mcpStarter, r.ActorUserID)
		}
		assert.Greater(t, len(decode(admin)), len(decode(starter)))
	})
}

func TestOperationMCPTools(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)

	listRes, err := mcpListOperationsHandler()(mcpCtx(mcpStarter), mockMCPRequestWithMap("list_operations", nil))
	require.NoError(t, err)
	require.False(t, listRes.IsError)
	assert.Contains(t, resultText(listRes), "container.start")
	assert.NotContains(t, resultText(listRes), `"container.stop"`, "operations the account cannot run are not offered")

	run := mcpRunOperationHandler(cli)
	res, err := run(mcpCtx(mcpStarter), mockMCPRequestWithMap("run_operation", map[string]interface{}{
		"operation": "container.stop", "params": map[string]interface{}{"container": "web"},
	}))
	require.NoError(t, err)
	assert.True(t, res.IsError, "the starter's live permissions apply, not the over-privileged session snapshot")

	res, err = run(mcpCtx(mcpStarter), mockMCPRequestWithMap("run_operation", map[string]interface{}{
		"operation": "container.start", "params": map[string]interface{}{"container": "web"}, "dry_run": true,
	}))
	require.NoError(t, err)
	assert.False(t, res.IsError)
	assert.Contains(t, resultText(res), "Would start container web")

	res, err = run(context.Background(), mockMCPRequestWithMap("run_operation", map[string]interface{}{"operation": "container.start"}))
	require.NoError(t, err)
	assert.True(t, res.IsError)
	assert.Contains(t, resultText(res), "Unauthorized")
}
