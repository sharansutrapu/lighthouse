package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

// cov2McpRest runs a handler as an authenticated user. The claims carry only
// the identity: handlers must read the permissions from the database. Pass
// nil claims for an unauthenticated request.
func cov2McpRest(t *testing.T, h echo.HandlerFunc, method, target, body string, claims *UserClaims, params ...string) *httptest.ResponseRecorder {
	t.Helper()
	return cov2McpRestRaw(t, h, method, target, strings.NewReader(body), echo.MIMEApplicationJSON, claims, params...)
}

func cov2McpRestRaw(t *testing.T, h echo.HandlerFunc, method, target string, body *strings.Reader, contentType string, claims *UserClaims, params ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	req.Header.Set(echo.HeaderContentType, contentType)
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	var names, values []string
	for i := 0; i+1 < len(params); i += 2 {
		names, values = append(names, params[i]), append(values, params[i+1])
	}
	c.SetParamNames(names...)
	c.SetParamValues(values...)
	if claims != nil {
		mockClaimsContext(c, claims)
	}
	require.NoError(t, h(c))
	return rec
}

func cov2McpUser(id int) *UserClaims { return &UserClaims{ID: id, Username: "u"} }

func cov2McpErrorOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	msg, _ := out["error"].(string)
	return msg
}

// ─── POST /system/prune ──────────────────────────────────────────────────────

func TestCov2McpSystemPruneEveryTarget(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	h := handlePOSTSystemPrune(cli)
	admin := &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true}
	all := `{"prune_containers":true,"prune_images":true,"prune_volumes":true,"prune_networks":true,"prune_build_cache":true}`

	t.Run("authentication and body validation", func(t *testing.T) {
		rec := cov2McpRest(t, h, http.MethodPost, "/system/prune", all, nil)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		rec = cov2McpRest(t, h, http.MethodPost, "/system/prune", `{"prune_images":`, admin)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "Invalid prune request", cov2McpErrorOf(t, rec))
		assert.Zero(t, d.called("/prune"))
	})

	t.Run("every target is pruned and reported", func(t *testing.T) {
		rec := cov2McpRest(t, h, http.MethodPost, "/system/prune", all, admin)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp SystemPruneResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Equal(t, []string{"old1"}, resp.ContainersDeleted)
		assert.Equal(t, []string{"old:1"}, resp.ImagesDeleted)
		assert.Equal(t, []string{"oldvol"}, resp.VolumesDeleted)
		assert.Equal(t, []string{"oldnet"}, resp.NetworksDeleted)
		assert.EqualValues(t, 40, resp.BuildCacheReclaimed)
		assert.EqualValues(t, 100, resp.SpaceReclaimedBytes, "containers 10 + images 20 + volumes 30 + build cache 40")
		assert.Empty(t, resp.Errors)
		var entry db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "SYSTEM_PRUNE", "Success").First(&entry).Error)
		assert.Contains(t, entry.Message, "Reclaimed 100 bytes")
	})

	t.Run("a failing step is reported while the others still run", func(t *testing.T) {
		for name, key := range map[string]string{
			"containers": "POST /containers/prune", "images": "POST /images/prune",
			"volumes": "POST /volumes/prune", "build cache": "POST /build/prune",
		} {
			d.fail = map[string]int{key: 500}
			rec := cov2McpRest(t, h, http.MethodPost, "/system/prune", all, admin)
			require.Equal(t, http.StatusOK, rec.Code, name)
			var resp SystemPruneResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			require.Len(t, resp.Errors, 1, name)
			assert.True(t, strings.HasPrefix(resp.Errors[0], name+": "), resp.Errors[0])
			assert.Less(t, resp.SpaceReclaimedBytes, uint64(100), name)
		}
		d.fail = map[string]int{}
		var partial int64
		db.GormDB.Model(&db.AuditLog{}).Where("action = ? AND status = ?", "SYSTEM_PRUNE", "Partial").Count(&partial)
		assert.Equal(t, int64(4), partial)
	})

	t.Run("when every selected step fails the request fails", func(t *testing.T) {
		d.fail = map[string]int{"/prune": 500}
		rec := cov2McpRest(t, h, http.MethodPost, "/system/prune", `{"prune_containers":true,"prune_volumes":true,"prune_build_cache":true}`, admin)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, cov2McpErrorOf(t, rec), "Prune failed")
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "SYSTEM_PRUNE", "Failed"))
		d.fail = map[string]int{}
	})

	t.Run("the disk usage preview fails cleanly", func(t *testing.T) {
		d.fail["GET /system/df"] = 500
		rec := cov2McpRest(t, handleGETSystemDiskUsage(cli), http.MethodGet, "/system/df", "", admin)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, cov2McpErrorOf(t, rec), "Failed to inspect disk usage")
	})
}

// ─── operations REST ─────────────────────────────────────────────────────────

func TestCov2McpOperationsRESTHistoryAndStatuses(t *testing.T) {
	cov2McpEnv(t)
	_, cli := cov2McpNewDocker(t)
	admin := &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true}
	starter := cov2McpUser(mcpStarter)
	list := handleGETOperationRuns()

	t.Run("operation catalog refuses inactive accounts", func(t *testing.T) {
		rec := cov2McpRest(t, handleGETOperations(), http.MethodGet, "/operations", "", cov2McpUser(mcpDeactivated))
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "Account is not active", cov2McpErrorOf(t, rec))
	})

	t.Run("running an operation with a malformed body is a 400", func(t *testing.T) {
		rec := cov2McpRest(t, handlePOSTOperationRun(cli), http.MethodPost, "/x", `{"params":`, admin, "id", "container.start")
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "Invalid request", cov2McpErrorOf(t, rec))
	})

	// Seed history through the real pipeline: two successful starts by the starter
	// and one denied stop; the admin dry-runs a restart.
	for _, step := range []struct {
		user *UserClaims
		op   string
		body string
	}{
		{starter, "container.start", `{"params":{"container":"web"}}`},
		{starter, "container.start", `{"params":{"container":"web"}}`},
		{starter, "container.stop", `{"params":{"container":"web"}}`},
		{admin, "container.restart", `{"params":{"container":"web"},"dry_run":true}`},
	} {
		cov2McpRest(t, handlePOSTOperationRun(cli), http.MethodPost, "/x", step.body, step.user, "id", step.op)
	}
	decode := func(t *testing.T, claims *UserClaims, query string) []OperationRun {
		t.Helper()
		rec := cov2McpRest(t, list, http.MethodGet, "/operations/runs"+query, "", claims)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var runs []OperationRun
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &runs))
		return runs
	}

	t.Run("history requires an active account", func(t *testing.T) {
		rec := cov2McpRest(t, list, http.MethodGet, "/operations/runs", "", nil)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		for _, id := range []int{mcpDeactivated, mcpUnknown} {
			rec = cov2McpRest(t, list, http.MethodGet, "/operations/runs", "", cov2McpUser(id))
			assert.Equal(t, http.StatusForbidden, rec.Code, "account %d", id)
		}
	})

	t.Run("non-admins see only their own runs", func(t *testing.T) {
		own := decode(t, starter, "")
		require.Len(t, own, 3)
		for _, r := range own {
			assert.Equal(t, mcpStarter, r.ActorUserID)
		}
		assert.Len(t, decode(t, admin, ""), 4, "the admin sees everyone's runs")
	})

	t.Run("filters and limits", func(t *testing.T) {
		stops := decode(t, admin, "?op=container.stop")
		require.Len(t, stops, 1)
		assert.Equal(t, RunDenied, stops[0].Status)
		assert.Len(t, decode(t, admin, "?status=succeeded"), 2)
		assert.Len(t, decode(t, admin, "?op=container.start&status=denied"), 0)
		assert.Len(t, decode(t, admin, "?limit=2"), 2)
		assert.Len(t, decode(t, admin, "?limit=0"), 4, "a non-positive limit falls back to the default")
		assert.Len(t, decode(t, admin, "?limit=1000"), 4, "an oversized limit falls back to the default")
		assert.Len(t, decode(t, admin, "?limit=abc"), 4)
		newest := decode(t, admin, "?limit=1")
		assert.Equal(t, "container.restart", newest[0].OpID, "newest first")
	})

	t.Run("a database failure is a 500", func(t *testing.T) {
		require.NoError(t, db.GormDB.Exec("DROP TABLE operation_runs").Error)
		rec := cov2McpRest(t, list, http.MethodGet, "/operations/runs", "", admin)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to load runs", cov2McpErrorOf(t, rec))
	})
}

func TestCov2McpStatusForReport(t *testing.T) {
	report := func(status string, denial *accessError) *RunReport {
		return &RunReport{Run: OperationRun{Status: status}, Denial: denial}
	}
	assert.Equal(t, http.StatusOK, statusForReport(report(RunSucceeded, nil), nil))
	assert.Equal(t, http.StatusOK, statusForReport(report(RunDryRun, nil), nil))
	assert.Equal(t, http.StatusForbidden, statusForReport(report(RunDenied, nil), nil), "a denial without detail is a 403")
	assert.Equal(t, http.StatusForbidden, statusForReport(report(RunDenied, &accessError{}), nil), "a denial without a status is a 403")
	assert.Equal(t, http.StatusNotFound, statusForReport(report(RunDenied, &accessError{Status: http.StatusNotFound}), nil))
	assert.Equal(t, http.StatusConflict, statusForReport(report(RunBlocked, nil), nil))
	assert.Equal(t, http.StatusBadRequest, statusForReport(report(RunFailed, nil), fmt.Errorf("%w: x", ErrInvalidParams)))
	assert.Equal(t, http.StatusInternalServerError, statusForReport(report(RunFailed, nil), errors.New("boom")))
}

// ─── ops.go ──────────────────────────────────────────────────────────────────

// cov2McpRegisterOp registers a temporary operation and removes it afterwards.
func cov2McpRegisterOp(t *testing.T, op Operation) {
	t.Helper()
	RegisterOperation(op)
	t.Cleanup(func() {
		opsMu.Lock()
		delete(opsByID, op.ID)
		opsMu.Unlock()
	})
}

func TestCov2McpRunOperationEdgeCases(t *testing.T) {
	opsTestEnv(t)
	_, cli := cov2McpNewDocker(t)
	allow := func(OpContext) *accessError { return nil }
	ran := 0
	cov2McpRegisterOp(t, Operation{ID: "cov2.plain", Title: "Plain", Authorize: allow, Run: func(OpContext) (OpResult, error) { ran++; return OpResult{Message: "done"}, nil }})
	cov2McpRegisterOp(t, Operation{ID: "cov2.boom", Title: "Boom", Authorize: allow, Run: func(OpContext) (OpResult, error) { panic("kaboom") }})
	cov2McpRegisterOp(t, Operation{ID: "cov2.plan", Title: "Planner", Authorize: allow,
		Plan: func(OpContext) (string, error) { return "", errors.New("cannot plan") },
		Run:  func(OpContext) (OpResult, error) { ran++; return OpResult{}, nil }})

	t.Run("an operation without a named resource is audited under its own id", func(t *testing.T) {
		report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "cov2.plain", nil, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, report.Run.Status)
		assert.Equal(t, "cov2.plain", report.Run.Resource)
		var entry db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "OP:cov2.plain").First(&entry).Error)
		assert.Equal(t, "Success", entry.Status)
	})

	t.Run("an inactive actor is denied before anything runs", func(t *testing.T) {
		before := ran
		report, err := RunOperation(context.Background(), cli, userActor(mcpDeactivated), "cov2.plain", nil, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunDenied, report.Run.Status)
		assert.Equal(t, "account is not active", report.Run.Message)
		require.NotNil(t, report.Denial)
		assert.Equal(t, http.StatusForbidden, report.Denial.Status)
		assert.Equal(t, before, ran)

		_, err = resolveActorClaims(userActor(mcpUnknown))
		assert.Error(t, err, "an unknown account cannot be resolved")
	})

	t.Run("a crashing operation is a failure, not a crash", func(t *testing.T) {
		report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "cov2.boom", nil, RunOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "operation cov2.boom crashed: kaboom")
		assert.Equal(t, RunFailed, report.Run.Status)
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "OP:cov2.boom", "Failed"))
	})

	t.Run("a dry run whose plan cannot be built fails without running", func(t *testing.T) {
		before := ran
		report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "cov2.plan", nil, RunOptions{DryRun: true})
		require.EqualError(t, err, "cannot plan")
		assert.Equal(t, RunFailed, report.Run.Status)
		assert.Equal(t, before, ran)
	})

	t.Run("a guard that blocks stops the run; a message-less block still reports", func(t *testing.T) {
		RegisterOpGuard(func(OpContext, Operation) []Finding {
			return []Finding{{Severity: SeverityBlock, Code: "frozen"}}
		})
		before := ran
		report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "cov2.plain", nil, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunBlocked, report.Run.Status)
		assert.Equal(t, "", report.Run.Message, "the finding carries no message")
		assert.Equal(t, before, ran)
		assert.Equal(t, "blocked", firstBlockMessage(nil), "with no blocking finding the generic word is used")
		assert.Equal(t, "blocked", firstBlockMessage([]Finding{{Severity: SeverityWarn, Message: "just a warning"}}))
	})
}

func TestCov2McpOpResourceNaming(t *testing.T) {
	assert.Equal(t, "container:web", opResource(Operation{ID: "x"}, map[string]string{"container": "web"}))
	assert.Equal(t, "stack:s1", opResource(Operation{ID: "x"}, map[string]string{"stack": "s1", "network": "n"}), "the first known key wins")
	assert.Equal(t, "network:n", opResource(Operation{ID: "x"}, map[string]string{"network": "n"}))
	assert.Equal(t, "x", opResource(Operation{ID: "x"}, map[string]string{"other": "y"}))
	assert.Equal(t, "custom", opResource(Operation{ID: "x", Resource: func(map[string]string) string { return "custom" }}, nil))
}

// ─── built-in container and stack operations ─────────────────────────────────

func TestCov2McpBuiltinContainerOperations(t *testing.T) {
	opsTestEnv(t)
	d, cli := cov2McpNewDocker(t)
	run := func(user int, op string, params map[string]string, dry bool) *RunReport {
		t.Helper()
		report, _ := RunOperation(context.Background(), cli, userActor(user), op, params, RunOptions{DryRun: dry})
		require.NotNil(t, report)
		return report
	}

	t.Run("a bad container id is refused", func(t *testing.T) {
		report := run(mcpAdmin, "container.start", map[string]string{"container": "web;id"}, false)
		assert.Equal(t, RunDenied, report.Run.Status)
		require.NotNil(t, report.Denial)
		assert.Equal(t, http.StatusBadRequest, report.Denial.Status)
	})

	t.Run("the server switches bind non-admins and the claims bind everyone", func(t *testing.T) {
		CanStart = false
		report := run(mcpStarter, "container.start", map[string]string{"container": "web"}, false)
		assert.Equal(t, RunDenied, report.Run.Status)
		assert.Contains(t, report.Run.Message, "disabled on this server")
		report = run(mcpAdmin, "container.start", map[string]string{"container": "web"}, true)
		assert.Equal(t, RunDryRun, report.Run.Status, "admins bypass the switch")
		CanStart = true

		report = run(mcpObserver, "container.restart", map[string]string{"container": "web"}, false)
		assert.Equal(t, RunDenied, report.Run.Status)
		assert.Contains(t, report.Run.Message, "not permitted for this account")
		op, _ := GetOperation("container.restart")
		assert.False(t, op.Allowed(&UserClaims{ID: mcpObserver}))
		assert.True(t, op.Allowed(&UserClaims{ID: cov2McpRestarter, CanRestart: true}))
		CanRestart = false
		assert.False(t, op.Allowed(&UserClaims{ID: cov2McpRestarter, CanRestart: true}), "a disabled switch hides the operation from non-admins")
		CanRestart = true
		assert.False(t, claimsAllowContainerAction(&UserClaims{CanStart: true, CanStop: true, CanRestart: true, CanDelete: true}, "explode"), "an unknown action is never allowed")
		assert.Zero(t, d.called("POST /containers/id-web"))
	})

	t.Run("the platform container cannot be stopped or removed, even by admins", func(t *testing.T) {
		for _, action := range []string{"stop", "remove"} {
			report := run(mcpAdmin, "container."+action, map[string]string{"container": "lighthouse"}, false)
			assert.Equal(t, RunDenied, report.Run.Status, action)
			assert.Contains(t, report.Run.Message, "Cannot stop or remove the LightHouse platform container", action)
		}
		assert.Zero(t, d.called("DELETE"))
	})

	t.Run("a visible container outside the user's pattern is forbidden and audited", func(t *testing.T) {
		before := cov2McpAuditCount(t, "OP:container.remove", "Forbidden")
		report := run(mcpDeleter, "container.remove", map[string]string{"container": "db"}, false)
		assert.Equal(t, RunDenied, report.Run.Status)
		assert.Equal(t, http.StatusForbidden, report.Denial.Status)
		assert.Equal(t, before+1, cov2McpAuditCount(t, "OP:container.remove", "Forbidden"))
	})

	t.Run("removing a running container is blocked unless forced", func(t *testing.T) {
		report := run(mcpDeleter, "container.remove", map[string]string{"container": "web"}, false)
		assert.Equal(t, RunBlocked, report.Run.Status)
		require.NotEmpty(t, report.Findings)
		assert.Equal(t, "container_running", report.Findings[0].Code)
		assert.Zero(t, d.called("DELETE"))

		d.ctrs[0].Running = false
		report = run(mcpDeleter, "container.remove", map[string]string{"container": "web"}, true)
		assert.Equal(t, RunDryRun, report.Run.Status)
		assert.Equal(t, "Would remove container web (image nginx:alpine).", report.Plan)
		d.ctrs[0].Running = true
	})

	t.Run("a plan for an unknown container fails the dry run", func(t *testing.T) {
		report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "container.stop", map[string]string{"container": "ghost"}, RunOptions{DryRun: true})
		require.NotNil(t, report)
		assert.Equal(t, RunDenied, report.Run.Status, "authorization already reports the container as missing")
		assert.NoError(t, err)
		assert.Equal(t, http.StatusNotFound, report.Denial.Status)
	})

	t.Run("daemon failures are reported with the failed action", func(t *testing.T) {
		d.fail["/stop"] = 500
		report := run(mcpAdmin, "container.stop", map[string]string{"container": "web"}, false)
		assert.Equal(t, RunFailed, report.Run.Status)
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "OP:container.stop", "Failed"))
		delete(d.fail, "/stop")
	})

	t.Run("without a docker client the action cannot run", func(t *testing.T) {
		err := performContainerAction(context.Background(), nil, &opContainerTarget{ID: "x"}, "start", false)
		assert.EqualError(t, err, "docker is unavailable")
		err = performContainerAction(context.Background(), cli, &opContainerTarget{ID: "id-web"}, "explode", false)
		assert.EqualError(t, err, `unsupported action "explode"`)
	})
}

func TestCov2McpBuiltinContainerOperationsOnASpoke(t *testing.T) {
	opsTestEnv(t)
	_, cli := cov2McpNewDocker(t)
	cov2McpHub(t)
	webID, selfID, dbID := fleetContainerID('a'), fleetContainerID('b'), fleetContainerID('c')
	conn := &cov2McpSpokeConn{}
	cov2McpSeedSpoke("node-a", map[string]bool{"actions": true}, conn,
		fleetInventoryItem(webID, "web", "nginx:alpine", "running", nil),
		fleetInventoryItem(dbID, "db", "postgres:16", "running", nil),
		fleetInventoryItem(selfID, "lighthouse", "lighthouse:latest", "running", nil))
	run := func(user int, op string, id string) *RunReport {
		report, _ := RunOperation(context.Background(), cli, userActor(user), op, map[string]string{"container": id}, RunOptions{})
		require.NotNil(t, report)
		return report
	}

	report := run(mcpStarter, "container.start", webID)
	assert.Equal(t, RunSucceeded, report.Run.Status, report.Run.Message)
	assert.Contains(t, conn.actions(), "request:container_action", "the action is relayed to the owning node")

	report = run(mcpAdmin, "container.stop", selfID)
	assert.Equal(t, RunDenied, report.Run.Status)
	assert.Contains(t, report.Run.Message, "Cannot stop or remove the LightHouse platform container")

	report = run(mcpStarter, "container.start", dbID)
	assert.Equal(t, RunDenied, report.Run.Status)
	assert.Equal(t, http.StatusForbidden, report.Denial.Status, "outside the visibility pattern")
	report = run(mcpStarter, "container.start", selfID)
	assert.Equal(t, RunDenied, report.Run.Status)
	assert.Equal(t, http.StatusNotFound, report.Denial.Status, "the platform container is invisible to non-admins")

	excludedContainerNames = []string{"web"}
	report = run(mcpStarter, "container.start", webID)
	assert.Equal(t, RunDenied, report.Run.Status)
	assert.Equal(t, http.StatusNotFound, report.Denial.Status, "an excluded container looks missing to a non-admin")
	excludedContainerNames = nil

	conn.mu.Lock()
	conn.rpcErr = "spoke said no"
	conn.mu.Unlock()
	report = run(mcpAdmin, "container.restart", webID)
	assert.Equal(t, RunFailed, report.Run.Status)
	assert.Contains(t, report.Run.Message, "spoke said no")
}

func TestCov2McpBuiltinStackOperations(t *testing.T) {
	opsTestEnv(t)
	_, cli := cov2McpNewDocker(t)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "web", ComposeContent: "services: {}", Status: "stopped"}).Error)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "blank", ComposeContent: "  ", Status: "stopped"}).Error)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "other", ComposeContent: "services: {}", Status: "stopped"}).Error)
	calls := cov2McpStubCompose(t, "compose output", nil)
	run := func(user int, op, stack string, dry bool) *RunReport {
		t.Helper()
		report, _ := RunOperation(context.Background(), cli, userActor(user), op, map[string]string{"stack": stack}, RunOptions{DryRun: dry})
		require.NotNil(t, report)
		return report
	}

	t.Run("an unknown stack is a 404", func(t *testing.T) {
		report := run(mcpAdmin, "stack.stop", "ghost", false)
		assert.Equal(t, RunDenied, report.Run.Status)
		assert.Equal(t, http.StatusNotFound, report.Denial.Status)
	})

	t.Run("deploy needs a compose definition", func(t *testing.T) {
		report := run(mcpAdmin, "stack.deploy", "blank", false)
		assert.Equal(t, RunBlocked, report.Run.Status)
		require.NotEmpty(t, report.Findings)
		assert.Equal(t, "empty_compose", report.Findings[0].Code)
		assert.Empty(t, *calls)
	})

	t.Run("deploy by id runs compose and records the status", func(t *testing.T) {
		var web db.Stack
		require.NoError(t, db.GormDB.Where("name = ?", "web").First(&web).Error)
		report := run(mcpTeamDeploy, "stack.deploy", fmt.Sprint(web.ID), false)
		require.Equal(t, RunSucceeded, report.Run.Status, report.Run.Message)
		assert.Equal(t, []string{"up", "-d", "--remove-orphans"}, (*calls)[0].args)
		require.NoError(t, db.GormDB.First(&web, web.ID).Error)
		assert.Equal(t, "running", web.Status)
		assert.Equal(t, "web", report.Result.Data["stack"])
	})

	t.Run("a failing deploy marks the stack failed", func(t *testing.T) {
		cov2McpStubCompose(t, "image pull denied", errors.New("exit status 1"))
		report := run(mcpAdmin, "stack.deploy", "web", false)
		assert.Equal(t, RunFailed, report.Run.Status)
		assert.Contains(t, report.Run.Message, "docker compose deploy failed: image pull denied")
		var web db.Stack
		require.NoError(t, db.GormDB.Where("name = ?", "web").First(&web).Error)
		assert.Equal(t, "failed", web.Status)
	})

	t.Run("a failing stop leaves the status as it was", func(t *testing.T) {
		cov2McpStubCompose(t, "nope", errors.New("exit status 1"))
		report := run(mcpAdmin, "stack.stop", "web", false)
		assert.Equal(t, RunFailed, report.Run.Status)
		var web db.Stack
		require.NoError(t, db.GormDB.Where("name = ?", "web").First(&web).Error)
		assert.Equal(t, "failed", web.Status, "only a deploy records failure")
	})

	t.Run("stop and restart are limited to visible stacks for non-admins", func(t *testing.T) {
		report := run(mcpDeployer, "stack.stop", "other", false)
		assert.Equal(t, RunDenied, report.Run.Status)
		assert.Contains(t, report.Run.Message, "Access denied to this stack")
		report = run(mcpDeployer, "stack.stop", "web", true)
		assert.Equal(t, RunDryRun, report.Run.Status)
		assert.Equal(t, "Would run docker compose stop for stack web.", report.Plan)
	})

	t.Run("the server switches", func(t *testing.T) {
		CanStart = false
		report := run(mcpAdmin, "stack.deploy", "web", false)
		assert.Equal(t, RunDenied, report.Run.Status, "even admins cannot deploy when ALLOW_START is off")
		CanStart = true
		CanStop = false
		report = run(mcpDeployer, "stack.stop", "web", false)
		assert.Equal(t, RunDenied, report.Run.Status)
		assert.Contains(t, report.Run.Message, "disabled on this server")
		report = run(mcpObserver, "stack.stop", "web", false)
		assert.Equal(t, RunDenied, report.Run.Status)
		assert.Equal(t, "Permission denied", report.Run.Message)
		CanStop = true
	})
}

// ─── container files authorisation ───────────────────────────────────────────

func TestCov2McpAccessErrorIsAnError(t *testing.T) {
	var err error = &accessError{Status: http.StatusForbidden, Message: "nope"}
	assert.EqualError(t, err, "nope")
	var target *accessError
	assert.True(t, errors.As(err, &target))
	assert.Equal(t, http.StatusForbidden, target.Status)
}

func TestCov2McpExecCapture(t *testing.T) {
	cov2McpEnv(t)
	d, _ := cov2McpNewDocker(t)

	t.Run("stdout and the exit code are returned, stderr is dropped", func(t *testing.T) {
		d.execExit = 2
		cli := cov2McpHijackClient(t, d, append(cov2McpMux(1, "listing\n"), cov2McpMux(2, "oops\n")...), false)
		out, code, err := execCapture(context.Background(), cli, "id-web", []string{"ls", "-la"}, 1024)
		require.NoError(t, err)
		assert.Equal(t, "listing\n", out)
		assert.Equal(t, 2, code)
	})

	t.Run("output beyond the limit is discarded", func(t *testing.T) {
		d.execExit = 0
		cli := cov2McpHijackClient(t, d, cov2McpMux(1, strings.Repeat("x", 500)), false)
		out, _, err := execCapture(context.Background(), cli, "id-web", []string{"cat", "big"}, 100)
		require.NoError(t, err)
		assert.Len(t, out, 100)
	})

	t.Run("a command still running is polled until it finishes", func(t *testing.T) {
		d.execRunning, d.execExit = 1, 0
		cli := cov2McpHijackClient(t, d, cov2McpMux(1, "ok"), false)
		out, code, err := execCapture(context.Background(), cli, "id-web", []string{"true"}, 100)
		require.NoError(t, err)
		assert.Equal(t, "ok", out)
		assert.Zero(t, code)
	})

	for name, tc := range map[string]string{
		"create fails":  "POST /containers/id-web/exec",
		"attach fails":  "POST /exec/exec-1/start",
		"inspect fails": "GET /exec/exec-1/json",
	} {
		tc := tc
		t.Run(name, func(t *testing.T) {
			d.fail = map[string]int{tc: 500}
			cli := cov2McpHijackClient(t, d, cov2McpMux(1, "partial"), false)
			_, code, err := execCapture(context.Background(), cli, "id-web", []string{"ls"}, 100)
			require.Error(t, err)
			assert.Equal(t, -1, code)
			d.fail = map[string]int{}
		})
	}
}

// ─── file explorer endpoints ─────────────────────────────────────────────────

func TestCov2McpFileExplorerList(t *testing.T) {
	cov2McpEnv(t)
	d, _ := cov2McpNewDocker(t)
	ls := "total 8\ndrwxr-xr-x 2 root root 4096 Jan  1 10:00 sub/\n-rw-r--r-- 1 root root   12 Jan  1 10:00 a.txt\n"
	shell := cov2McpUser(mcpShellUser)

	call := func(t *testing.T, stream []byte, claims *UserClaims, target string) *httptest.ResponseRecorder {
		t.Helper()
		cli := cov2McpHijackClient(t, d, stream, false)
		return cov2McpRest(t, handleGETContainerFiles(cli), http.MethodGet, target, "", claims, "id", "web")
	}

	t.Run("a listing is parsed and audited", func(t *testing.T) {
		rec := call(t, cov2McpMux(1, ls), shell, "/files?path=/srv")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp struct {
			CurrentPath string      `json:"current_path"`
			Entries     []FileEntry `json:"entries"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Equal(t, "/srv", resp.CurrentPath)
		require.Len(t, resp.Entries, 2)
		assert.True(t, resp.Entries[0].IsDir)
		assert.Equal(t, "/srv/sub", resp.Entries[0].Path)
		assert.EqualValues(t, 12, resp.Entries[1].Size)
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "FILE_LIST", "Success"))
	})

	t.Run("busybox without -p falls back to plain -la", func(t *testing.T) {
		d.execExitSeq = []int{1, 0}
		before := d.called("POST /containers/id-web/exec")
		rec := call(t, cov2McpMux(1, ls), shell, "/files")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, before+2, d.called("POST /containers/id-web/exec"), "the listing was attempted twice")
	})

	t.Run("an unreadable path is a 404", func(t *testing.T) {
		d.execExit = 2
		rec := call(t, cov2McpMux(1, ""), shell, "/files?path=/nope")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Contains(t, cov2McpErrorOf(t, rec), "Path not found")
		d.execExit = 0
	})

	t.Run("a daemon failure is a 500", func(t *testing.T) {
		d.fail["POST /containers/id-web/exec"] = 500
		rec := call(t, nil, shell, "/files")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to read path entries", cov2McpErrorOf(t, rec))
		delete(d.fail, "POST /containers/id-web/exec")
	})

	t.Run("invalid input and missing credentials", func(t *testing.T) {
		rec := call(t, nil, shell, "/files?path=%00")
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		rec = call(t, nil, nil, "/files")
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})
}

func TestCov2McpFileExplorerContentDownloadUploadWrite(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	shell := cov2McpUser(mcpShellUser)
	d.archive = makeTar(t, "hostname", "web-1\n")
	get := func(h echo.HandlerFunc, target string) *httptest.ResponseRecorder {
		return cov2McpRest(t, h, http.MethodGet, target, "", shell, "id", "web")
	}

	t.Run("content: invalid and missing paths", func(t *testing.T) {
		h := handleGETContainerFileContent(cli)
		rec := get(h, "/files/content")
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "File path parameter required", cov2McpErrorOf(t, rec))
		rec = get(h, "/files/content?path=%00x")
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Zero(t, d.called("GET /containers/id-web/archive"))
	})

	t.Run("content: failures are reported without leaking details", func(t *testing.T) {
		h := handleGETContainerFileContent(cli)
		d.fail["GET /containers/id-web/archive"] = 404
		rec := get(h, "/files/content?path=/etc/missing")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "File not found or unreadable", cov2McpErrorOf(t, rec))
		delete(d.fail, "GET /containers/id-web/archive")

		d.archiveDir = true
		rec = get(h, "/files/content?path=/etc")
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, cov2McpErrorOf(t, rec), "directory")
		d.archiveDir = false

		d.archive = []byte(strings.Repeat("definitely not a tar archive ", 30))
		rec = get(h, "/files/content?path=/etc/hostname")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to read tar stream", cov2McpErrorOf(t, rec))

		d.archive = cov2McpTarWith(t, &tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0755}, "")
		rec = get(h, "/files/content?path=/etc/hostname")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "File not found in archive", cov2McpErrorOf(t, rec))
	})

	t.Run("content: a large file is truncated and flagged", func(t *testing.T) {
		big := strings.Repeat("b", 2*1024*1024+50)
		d.archive = cov2McpTarWith(t, &tar.Header{Name: "big", Mode: 0644, Size: int64(len(big))}, big)
		rec := get(handleGETContainerFileContent(cli), "/files/content?path=/var/big")
		require.Equal(t, http.StatusOK, rec.Code)
		var resp struct {
			Size      int64
			Content   string
			Truncated bool
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.True(t, resp.Truncated)
		assert.Len(t, resp.Content, 2*1024*1024)
		assert.EqualValues(t, len(big), resp.Size)
		d.archive = makeTar(t, "hostname", "web-1\n")
	})

	t.Run("download: missing and invalid paths, unreadable file", func(t *testing.T) {
		h := handleGETContainerFileDownload(cli)
		rec := get(h, "/files/download")
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "File path parameter required", cov2McpErrorOf(t, rec))
		rec = get(h, "/files/download?path=%0Ax")
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		d.fail["GET /containers/id-web/archive"] = 404
		rec = get(h, "/files/download?path=/nope")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Zero(t, cov2McpAuditCount(t, "FILE_DOWNLOAD", "Success"), "a failed download is not audited as a success")
		delete(d.fail, "GET /containers/id-web/archive")
	})

	t.Run("write: validation, directories and daemon failures", func(t *testing.T) {
		h := handlePUTContainerFileContent(cli)
		put := func(body string) *httptest.ResponseRecorder {
			return cov2McpRest(t, h, http.MethodPut, "/files/content", body, shell, "id", "web")
		}
		rec := put(`{"path":"","content":"x"}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		rec = put(`not json`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		rec = put(`{"path":"/","content":"x"}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "the root cannot be written")
		rec = put(`{"path":"/etc/a\nb","content":"x"}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		rec = put(`{"path":"/etc/x","content":"` + strings.Repeat("a", maxFileEditBytes+1) + `"}`)
		assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
		assert.Empty(t, d.putPath, "nothing was written for a refused request")

		d.archiveDir = true
		rec = put(`{"path":"/etc","content":"x"}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, cov2McpErrorOf(t, rec), "directory")
		d.archiveDir = false

		d.fail["PUT /containers/id-web/archive"] = 500
		rec = put(`{"path":"/etc/new.conf","content":"x"}`)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed copying file to container", cov2McpErrorOf(t, rec))
		assert.Zero(t, cov2McpAuditCount(t, "FILE_WRITE", "Success"))
		delete(d.fail, "PUT /containers/id-web/archive")
	})

	t.Run("upload: validation and daemon failure", func(t *testing.T) {
		h := handlePOSTContainerFileUpload(cli)
		upload := func(dir, filename string, withFile bool) *httptest.ResponseRecorder {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			_ = mw.WriteField("dir", dir)
			if withFile {
				fw, err := mw.CreateFormFile("file", filename)
				require.NoError(t, err)
				_, _ = fw.Write([]byte("payload"))
			}
			require.NoError(t, mw.Close())
			return cov2McpRestRaw(t, h, http.MethodPost, "/files/upload", strings.NewReader(buf.String()), mw.FormDataContentType(), shell, "id", "web")
		}
		assert.Equal(t, http.StatusBadRequest, upload("/tmp\x00", "a.txt", true).Code, "a NUL in the directory")
		rec := upload("/tmp", "", false)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "Uploaded file is required", cov2McpErrorOf(t, rec))
		assert.Equal(t, http.StatusBadRequest, upload("/tmp", "..", true).Code, "an unusable file name")
		assert.Empty(t, d.putPath)

		d.fail["PUT /containers/id-web/archive"] = 500
		rec = upload("/tmp", "a.txt", true)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed uploading to container", cov2McpErrorOf(t, rec))
		assert.Zero(t, cov2McpAuditCount(t, "FILE_UPLOAD", "Success"))
		delete(d.fail, "PUT /containers/id-web/archive")

		rec = upload("/tmp", "ok.txt", true)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, "/tmp", d.putPath)
		assert.Equal(t, "ok.txt", d.putTarName)
		assert.Equal(t, "payload", d.putTarBody)
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "FILE_UPLOAD", "Success"))
	})
}

// ─── edge cases of the file endpoints ────────────────────────────────────────

func TestCov2McpFileExplorerTruncatedAndSpecialArchives(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	shell := cov2McpUser(mcpShellUser)
	// The header promises 100 bytes but the archive ends after 10.
	var short bytes.Buffer
	tw := tar.NewWriter(&short)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "f", Mode: 0644, Size: 100}))
	_, _ = tw.Write([]byte("0123456789"))
	truncated := short.Bytes()[:512+10]

	t.Run("a file cut short in the archive is an error over REST and MCP", func(t *testing.T) {
		d.archive = truncated
		rec := cov2McpRest(t, handleGETContainerFileContent(cli), http.MethodGet, "/files/content?path=/f", "", shell, "id", "web")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed reading file data", cov2McpErrorOf(t, rec))
		assert.Zero(t, cov2McpAuditCount(t, "FILE_READ", "Success"))

		text, isErr := cov2McpRun(t, mcpReadContainerFileHandler(cli), mcpCtx(mcpShellUser), map[string]interface{}{"container_id": "web", "path": "/f"})
		assert.True(t, isErr)
		assert.Equal(t, "Failed reading file data", text)
	})

	t.Run("a path that is not a regular file is replaced as a new file", func(t *testing.T) {
		d.archive = cov2McpTarWith(t, &tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0777}, "")
		rec := cov2McpRest(t, handlePUTContainerFileContent(cli), http.MethodPut, "/files/content", `{"path":"/etc/link","content":"x"}`, shell, "id", "web")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.EqualValues(t, 0o644, d.putTarMode, "a symlink's mode is not inherited")
		assert.NotEqual(t, "true", d.putCopyIDs)
	})

	t.Run("an unparseable existing archive is treated as a new file", func(t *testing.T) {
		d.archive = []byte(strings.Repeat("garbage ", 100))
		rec := cov2McpRest(t, handlePUTContainerFileContent(cli), http.MethodPut, "/files/content", `{"path":"/etc/new","content":"x"}`, shell, "id", "web")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.EqualValues(t, 0o644, d.putTarMode)
	})
}

func TestCov2McpParseLsOutputSkipsShortAndSelfEntries(t *testing.T) {
	out := "total 8\nthis line is short\n\ndrwxr-xr-x 2 root root 4096 Jan  1 10:00 ./\ndrwxr-xr-x 2 root root 4096 Jan  1 10:00 ../\nlrwxrwxrwx 1 root root 9 Jan  1 10:00 etc -> /real/etc\n-rw-r--r-- 1 root root 7 Jan  1 10:00 name with spaces\n"
	entries := parseLsOutput("/srv", out)
	require.Len(t, entries, 2)
	assert.Equal(t, "etc", entries[0].Name, "the link target is dropped")
	assert.Equal(t, "/srv/etc", entries[0].Path)
	assert.Equal(t, "name with spaces", entries[1].Name)
	assert.EqualValues(t, 7, entries[1].Size)
}

func TestCov2McpExecCaptureBrokenStreamAndStackRestartPermission(t *testing.T) {
	cov2McpEnv(t)
	d, _ := cov2McpNewDocker(t)
	cli := cov2McpHijackClient(t, d, []byte{9, 0, 0, 0, 0, 0, 0, 2, 'h', 'i'}, false)
	_, code, err := execCapture(context.Background(), cli, "id-web", []string{"ls"}, 100)
	require.Error(t, err, "an unreadable stream is a failure, not a partial listing")
	assert.Equal(t, -1, code)

	restart, ok := GetOperation("stack.restart")
	require.True(t, ok)
	assert.True(t, restart.Allowed(&UserClaims{CanRestart: true}))
	assert.False(t, restart.Allowed(&UserClaims{CanStop: true}), "stopping is not restarting")
	CanRestart = false
	assert.False(t, restart.Allowed(&UserClaims{CanRestart: true}), "the server switch hides it from non-admins")
	assert.True(t, restart.Allowed(&UserClaims{IsAdmin: true}))
}
