package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cov2UpdatesStackUsers adds two non-admin users who may start containers and
// manage deployments: one scoped to the whole myapp-* family, one to a single container.
func cov2UpdatesStackUsers(t *testing.T) (scopedID, partialID int) {
	t.Helper()
	for _, u := range []db.User{
		{ID: 23, Username: "stackscoped", Email: "s23@t", IsActive: true, CanStart: true, CanCreateDeployments: true, IsRestrictedAccess: true, AllowedContainers: "^myapp-.*$"},
		{ID: 24, Username: "stackpartial", Email: "s24@t", IsActive: true, CanStart: true, CanCreateDeployments: true, IsRestrictedAccess: true, AllowedContainers: "^myapp-web-1$"},
	} {
		u := u
		require.NoError(t, db.GormDB.Create(&u).Error)
	}
	patternGeneration.Add(1)
	return 23, 24
}

func cov2UpdatesStackParams(extra ...string) map[string]string {
	p := map[string]string{"stack": "myapp", "health_timeout": "5"}
	for i := 0; i+1 < len(extra); i += 2 {
		p[extra[i]] = extra[i+1]
	}
	return p
}

func cov2UpdatesStackEnv(t *testing.T) *cov2UpdatesEnv {
	t.Helper()
	e := cov2UpdatesNewEnv(t)
	e.addStackContainers(t, "myapp")
	return e
}

func cov2UpdatesMarkUnhealthy(e *cov2UpdatesEnv, name string) {
	c := e.h.fd.byName(name)
	c.Config.Healthcheck = &container.HealthConfig{Test: []string{"CMD-SHELL", "false"}}
	c.State.Health = &container.Health{Status: container.Unhealthy, Log: []*container.HealthcheckResult{{Output: "connection refused"}}}
}

// ─── authorizeStackUpdate ────────────────────────────────────────────────────

func TestCov2UpdatesAuthorizeStackUpdate(t *testing.T) {
	e := cov2UpdatesStackEnv(t)
	scoped, partial := cov2UpdatesStackUsers(t)
	mk := func(claims *UserClaims, cli *client.Client, stack string) OpContext {
		return OpContext{Ctx: context.Background(), Cli: cli, Claims: claims, Params: map[string]string{"stack": stack}}
	}

	aerr := authorizeStackUpdate(mk(nil, e.cli, "myapp"))
	require.NotNil(t, aerr)
	assert.Equal(t, http.StatusUnauthorized, aerr.Status)

	// A user without deployment rights is refused before the stack is even looked up.
	aerr = authorizeStackUpdate(mk(liveClaims(t, mcpObserver), e.cli, "does-not-exist"))
	require.NotNil(t, aerr)
	assert.Equal(t, http.StatusForbidden, aerr.Status)
	assert.True(t, aerr.Audit)

	// Unknown stack.
	aerr = authorizeStackUpdate(mk(liveClaims(t, mcpAdmin), e.cli, "nope"))
	require.NotNil(t, aerr)
	assert.Equal(t, http.StatusNotFound, aerr.Status)
	aerr = authorizeStackUpdate(mk(liveClaims(t, scoped), e.cli, "nope"))
	require.NotNil(t, aerr)
	assert.Equal(t, http.StatusNotFound, aerr.Status)

	// Administrators may update any stack, by name or numeric ID, even without a Docker client.
	assert.Nil(t, authorizeStackUpdate(mk(liveClaims(t, mcpAdmin), e.cli, "myapp")))
	assert.Nil(t, authorizeStackUpdate(mk(liveClaims(t, mcpAdmin), e.cli, "1")))
	assert.Nil(t, authorizeStackUpdate(mk(liveClaims(t, mcpAdmin), nil, "myapp")))

	// Non-admins need every container of the stack inside their visibility.
	assert.Nil(t, authorizeStackUpdate(mk(liveClaims(t, scoped), e.cli, "myapp")))
	aerr = authorizeStackUpdate(mk(liveClaims(t, partial), e.cli, "myapp"))
	require.NotNil(t, aerr)
	assert.Equal(t, http.StatusForbidden, aerr.Status)
	assert.Contains(t, aerr.Message, "outside your visibility scope")
	assert.True(t, aerr.Audit)

	// A platform container inside the stack makes it off limits to non-admins, even when "visible".
	lh := simpleInspect(40, "myapp-agent-1", "lighthouse-agent:1")
	lh.Config.Labels = map[string]string{"com.docker.compose.project": "myapp"}
	e.h.fd.add(lh)
	aerr = authorizeStackUpdate(mk(liveClaims(t, scoped), e.cli, "myapp"))
	require.NotNil(t, aerr)
	assert.Contains(t, aerr.Message, "outside your visibility scope")
	assert.Nil(t, authorizeStackUpdate(mk(liveClaims(t, mcpAdmin), e.cli, "myapp")), "authorization alone does not block admins; preflight does")

	// Server-wide ALLOW_START=false stops non-admins only.
	prev := CanStart
	CanStart = false
	t.Cleanup(func() { CanStart = prev })
	aerr = authorizeStackUpdate(mk(liveClaims(t, scoped), e.cli, "myapp"))
	require.NotNil(t, aerr)
	assert.Equal(t, http.StatusForbidden, aerr.Status)
	assert.Contains(t, aerr.Message, "ALLOW_START=false")
	assert.Nil(t, authorizeStackUpdate(mk(liveClaims(t, mcpAdmin), e.cli, "myapp")))
	CanStart = true

	// Non-admin without a Docker client cannot be scope-checked, so the later run cannot proceed either.
	_, err := runStackUpdate(OpContext{Ctx: context.Background(), Claims: liveClaims(t, scoped), Params: map[string]string{"stack": "myapp"}})
	assert.EqualError(t, err, "docker is unavailable")
}

// ─── preflight and plan ──────────────────────────────────────────────────────

func TestCov2UpdatesPreflightAndPlanStack(t *testing.T) {
	e := cov2UpdatesStackEnv(t)
	ctx := context.Background()
	mk := func(params map[string]string, cli *client.Client) OpContext {
		return OpContext{Ctx: ctx, Cli: cli, Claims: liveClaims(t, mcpAdmin), Params: params}
	}

	fs := preflightStackUpdate(mk(map[string]string{"stack": "ghost"}, e.cli))
	require.Len(t, fs, 1)
	assert.Equal(t, "not_found", fs[0].Code)
	assert.Equal(t, SeverityBlock, fs[0].Severity)
	_, err := planStackUpdate(mk(map[string]string{"stack": "ghost"}, e.cli))
	assert.EqualError(t, err, "stack not found")

	assert.Empty(t, preflightStackUpdate(mk(cov2UpdatesStackParams(), e.cli)))
	assert.Empty(t, preflightStackUpdate(mk(cov2UpdatesStackParams(), nil)), "no Docker client: nothing to inspect")
	plan, err := planStackUpdate(mk(cov2UpdatesStackParams(), e.cli))
	require.NoError(t, err)
	assert.Equal(t, "Would pull latest images for stack myapp, check policy gates, redeploy via Compose, and verify service health.", plan)

	// A daemon that cannot list containers yields no findings (the run itself fails closed).
	e.h.fd.listFails = true
	assert.Empty(t, preflightStackUpdate(mk(cov2UpdatesStackParams(), e.cli)))
	e.h.fd.listFails = false

	// Unrelated projects' platform containers do not matter; this stack's do.
	other := simpleInspect(41, "other-lh", "lighthouse:latest")
	other.Config.Labels = map[string]string{"com.docker.compose.project": "other"}
	e.h.fd.add(other)
	assert.Empty(t, preflightStackUpdate(mk(cov2UpdatesStackParams(), e.cli)))
	lh := simpleInspect(42, "myapp-agent-1", "lighthouse-agent:1")
	lh.Config.Labels = map[string]string{"com.docker.compose.project": "myapp"}
	e.h.fd.add(lh)
	fs = preflightStackUpdate(mk(cov2UpdatesStackParams(), e.cli))
	require.Len(t, fs, 1)
	assert.Equal(t, "platform_container", fs[0].Code)
	assert.False(t, fs[0].Overridable, "the platform container block cannot be forced")

	rep, _ := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{Force: true})
	assert.Equal(t, RunBlocked, rep.Run.Status)
	assert.Zero(t, e.h.pullCount)
	assert.Empty(t, e.composeCalls)
}

func TestCov2UpdatesStackMaintenanceHold(t *testing.T) {
	e := cov2UpdatesStackEnv(t)
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	updatesNow = func() time.Time { return now }
	start, end := now.Add(-time.Hour), now.Add(time.Hour)
	require.NoError(t, db.GormDB.Create(&MaintenanceWindow{
		Name: "change-freeze", ScopeKind: maintScopeAll, StartsAt: &start, EndsAt: &end, HoldUpdates: true,
	}).Error)

	fs := preflightStackUpdate(OpContext{Ctx: context.Background(), Cli: e.cli, Claims: liveClaims(t, mcpAdmin), Params: cov2UpdatesStackParams()})
	require.Len(t, fs, 1)
	assert.Equal(t, "updates_held", fs[0].Code)
	assert.True(t, fs[0].Overridable)
	assert.Contains(t, fs[0].Message, `"change-freeze"`)

	rep, _ := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{})
	assert.Equal(t, RunBlocked, rep.Run.Status)
	assert.Contains(t, rep.Run.Message, "change-freeze")
	assert.Zero(t, e.h.pullCount)
	assert.Empty(t, e.composeCalls)
	assert.Zero(t, cov2UpdatesCount(t, &UpdateRun{}, "1 = 1"))

	// An administrator may force through an overridable hold.
	rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{Force: true})
	require.NoError(t, err)
	assert.Equal(t, RunSucceeded, rep.Run.Status)
	assert.Len(t, e.composeCalls, 1)

	// Outside the window the update is not held.
	updatesNow = func() time.Time { return now.Add(2 * time.Hour) }
	assert.Empty(t, preflightStackUpdate(OpContext{Ctx: context.Background(), Cli: e.cli, Claims: liveClaims(t, mcpAdmin), Params: cov2UpdatesStackParams()}))
}

// ─── runStackUpdate ──────────────────────────────────────────────────────────

func TestCov2UpdatesRunStackUpdateSuccess(t *testing.T) {
	e := cov2UpdatesStackEnv(t)
	e.backupErr = assert.AnError
	// A stopped service is updated too but is not health-verified.
	job := simpleInspect(43, "myapp-job-1", "busybox:1")
	job.Config.Labels = map[string]string{"com.docker.compose.project": "myapp"}
	job.State = &container.State{Status: container.StateExited}
	e.h.fd.add(job)
	// A container of another project is left alone.
	other := simpleInspect(44, "other-web-1", "redis:7")
	other.Config.Labels = map[string]string{"com.docker.compose.project": "other"}
	e.h.fd.add(other)

	composeStatusAtCall := ""
	e.composeFn = func(cov2UpdatesComposeCall) ([]byte, error) {
		var s db.Stack
		require.NoError(t, db.GormDB.Where("name = ?", "myapp").First(&s).Error)
		composeStatusAtCall = s.Status
		cov2UpdatesMarkUnhealthy(e, "myapp-job-1") // unhealthy but stopped: must be ignored
		return []byte("done"), nil
	}

	rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, RunSucceeded, rep.Run.Status)
	assert.Equal(t, "Updated stack myapp (3 container(s))", rep.Result.Message)
	assert.Equal(t, "success", rep.Result.Data["status"])

	require.Len(t, e.composeCalls, 1)
	assert.Equal(t, cov2UpdatesComposeCall{
		Project: "myapp", YAML: "services:\n  web:\n    image: nginx:1.25\n", Env: "A=1\n",
		Args: []string{"up", "-d", "--remove-orphans"},
	}, e.composeCalls[0])
	assert.Equal(t, "running", composeStatusAtCall)
	assert.Equal(t, []string{"update stack myapp"}, e.backups)
	assert.Len(t, e.pulls, 3, "every stack container is pulled, other projects are not")
	for _, p := range e.pulls {
		assert.NotContains(t, p, "redis")
	}

	run := cov2UpdatesLastRun(t, "myapp")
	assert.Equal(t, "stack", run.Kind)
	assert.Equal(t, "success", run.Status)
	assert.Equal(t, "myapp", run.StackName)
	assert.Equal(t, mcpAdmin, run.ActorUserID)
	assert.Equal(t, "admin", run.ActorName)
	assert.Contains(t, run.WarningsJSON, "Safety backup before update failed")
	assert.Contains(t, e.alerts, "update_applied:myapp")

	var stack db.Stack
	require.NoError(t, db.GormDB.Where("name = ?", "myapp").First(&stack).Error)
	assert.Equal(t, "running", stack.Status)
	assert.EqualValues(t, 1, cov2UpdatesCount(t, &StackRevision{}, "stack_id = ? AND source = ?", stack.ID, RevisionSourceDeploy))
}

func TestCov2UpdatesRunStackUpdateNonAdminAndLookup(t *testing.T) {
	e := cov2UpdatesStackEnv(t)
	scoped, partial := cov2UpdatesStackUsers(t)

	// Visible stack: allowed, and the run is attributed to the actual user.
	rep, err := cov2UpdatesRun(t, e, Actor{Kind: ActorUser, UserID: scoped}, updatesOpStackUpdate, map[string]string{"stack": "1", "health_timeout": "5"}, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, RunSucceeded, rep.Run.Status)
	run := cov2UpdatesLastRun(t, "myapp")
	assert.Equal(t, scoped, run.ActorUserID)
	assert.Equal(t, "stackscoped", run.ActorName)

	// Partially visible stack: denied, nothing runs.
	before := len(e.composeCalls)
	rep, _ = cov2UpdatesRun(t, e, Actor{Kind: ActorUser, UserID: partial}, updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{})
	assert.Equal(t, RunDenied, rep.Run.Status)
	require.NotNil(t, rep.Denial)
	assert.Equal(t, http.StatusForbidden, rep.Denial.Status)
	assert.Len(t, e.composeCalls, before)

	// Observer (no deployment right) and unknown stack are denied with the right codes.
	rep, _ = cov2UpdatesRun(t, e, Actor{Kind: ActorUser, UserID: mcpObserver}, updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{})
	assert.Equal(t, RunDenied, rep.Run.Status)
	assert.Equal(t, http.StatusForbidden, rep.Denial.Status)
	rep, _ = cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, map[string]string{"stack": "ghost"}, RunOptions{})
	assert.Equal(t, RunDenied, rep.Run.Status)
	assert.Equal(t, http.StatusNotFound, rep.Denial.Status)

	// Invalid parameters never reach the pipeline.
	_, err = RunOperation(context.Background(), e.cli, cov2UpdatesAdmin(), updatesOpStackUpdate, map[string]string{"stack": "myapp", "health_timeout": "soon"}, RunOptions{})
	assert.ErrorIs(t, err, ErrInvalidParams)
	_, err = RunOperation(context.Background(), e.cli, cov2UpdatesAdmin(), updatesOpStackUpdate, map[string]string{}, RunOptions{})
	assert.ErrorIs(t, err, ErrInvalidParams)

	// Dry run plans without side effects.
	pulls := len(e.pulls)
	rep, err = cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{DryRun: true})
	require.NoError(t, err)
	assert.Equal(t, RunDryRun, rep.Run.Status)
	assert.Contains(t, rep.Plan, "Would pull latest images for stack myapp")
	assert.Len(t, e.pulls, pulls)
	assert.Len(t, e.composeCalls, before)
}

func TestCov2UpdatesRunStackUpdateDirectGuards(t *testing.T) {
	e := cov2UpdatesStackEnv(t)
	ctx := context.Background()
	admin := liveClaims(t, mcpAdmin)
	oc := func(cli *client.Client, stack string) OpContext {
		return OpContext{Ctx: ctx, Cli: cli, Claims: admin, Actor: cov2UpdatesAdmin(), Params: map[string]string{"stack": stack}}
	}

	_, err := runStackUpdate(oc(nil, "myapp"))
	assert.EqualError(t, err, "docker is unavailable")
	_, err = runStackUpdate(oc(e.cli, "ghost"))
	assert.EqualError(t, err, "stack not found")

	e.h.fd.listFails = true
	_, err = runStackUpdate(oc(e.cli, "myapp"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "list unavailable")
	e.h.fd.listFails = false

	lh := simpleInspect(45, "myapp-agent-1", "lighthouse-agent:1")
	lh.Config.Labels = map[string]string{"com.docker.compose.project": "myapp"}
	e.h.fd.add(lh)
	_, err = runStackUpdate(oc(e.cli, "myapp"))
	assert.EqualError(t, err, "cannot update stack containing the LightHouse platform container")

	assert.Empty(t, e.pulls, "no image is pulled when the stack cannot be updated")
	assert.Empty(t, e.composeCalls)
	assert.Empty(t, e.backups)
	assert.Zero(t, cov2UpdatesCount(t, &UpdateRun{}, "1 = 1"))

	// Through the pipeline a daemon that cannot list containers fails the run instead of "updating" nothing.
	e.h.fd.mu.Lock()
	delete(e.h.fd.containers, lh.ID)
	e.h.fd.mu.Unlock()
	scoped, _ := cov2UpdatesStackUsers(t)
	e.h.fd.listFails = true
	rep, err := cov2UpdatesRun(t, e, Actor{Kind: ActorUser, UserID: scoped}, updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{})
	require.Error(t, err)
	assert.Equal(t, RunFailed, rep.Run.Status)
	assert.Empty(t, e.composeCalls)
}

func TestCov2UpdatesRunStackUpdateFailures(t *testing.T) {
	t.Run("pull failure stops before compose", func(t *testing.T) {
		e := cov2UpdatesStackEnv(t)
		e.failPull["postgres"] = "toomanyrequests: rate limit"
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{})
		require.Error(t, err)
		assert.Equal(t, RunFailed, rep.Run.Status)
		assert.Contains(t, err.Error(), "failed pulling postgres:16")
		assert.Contains(t, err.Error(), "rate limit")
		assert.Empty(t, e.composeCalls, "the stack is not redeployed when an image cannot be pulled")
		assert.NotContains(t, e.alerts, "update_applied:myapp")
		var stack db.Stack
		require.NoError(t, db.GormDB.Where("name = ?", "myapp").First(&stack).Error)
		assert.Equal(t, "running", stack.Status, "stack state is unchanged")
		assert.Zero(t, cov2UpdatesCount(t, &StackRevision{}, "source = ?", RevisionSourceDeploy))
	})

	t.Run("in-stream pull error is a failure too", func(t *testing.T) {
		e := cov2UpdatesStackEnv(t)
		e.streamPull["nginx"] = "manifest unknown"
		_, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "manifest unknown")
		assert.Empty(t, e.composeCalls)
	})

	t.Run("compose failure marks the stack failed and records the run", func(t *testing.T) {
		e := cov2UpdatesStackEnv(t)
		e.composeFn = func(cov2UpdatesComposeCall) ([]byte, error) {
			return []byte(strings.Repeat("E", 400)), assert.AnError
		}
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{})
		require.ErrorIs(t, err, assert.AnError)
		assert.Contains(t, err.Error(), "stack update failed")
		assert.Equal(t, RunFailed, rep.Run.Status)
		var stack db.Stack
		require.NoError(t, db.GormDB.Where("name = ?", "myapp").First(&stack).Error)
		assert.Equal(t, "failed", stack.Status)
		run := cov2UpdatesLastRun(t, "myapp")
		assert.Equal(t, "failed", run.Status)
		assert.Equal(t, "stack", run.Kind)
		assert.True(t, strings.HasPrefix(run.Message, "Compose up failed: EEEE"))
		assert.Less(t, len(run.Message), 300, "command output is truncated")
		assert.NotContains(t, e.alerts, "update_applied:myapp")
		assert.Zero(t, cov2UpdatesCount(t, &StackRevision{}, "source = ?", RevisionSourceDeploy))
	})

	t.Run("a service that is unhealthy after compose fails the update", func(t *testing.T) {
		e := cov2UpdatesStackEnv(t)
		e.composeFn = func(cov2UpdatesComposeCall) ([]byte, error) {
			cov2UpdatesMarkUnhealthy(e, "myapp-db-1")
			return []byte("ok"), nil
		}
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{})
		require.Error(t, err)
		assert.Equal(t, RunFailed, rep.Run.Status)
		assert.Contains(t, err.Error(), "service myapp-db-1 failed health verification after stack update")
		run := cov2UpdatesLastRun(t, "myapp")
		assert.Equal(t, "failed", run.Status)
		assert.Contains(t, run.Message, "myapp-db-1")
		assert.NotContains(t, e.alerts, "update_applied:myapp")
		assert.Zero(t, cov2UpdatesCount(t, &StackRevision{}, "source = ?", RevisionSourceDeploy), "an unhealthy stack is not recorded as deployed")
	})
}

func TestCov2UpdatesRunStackUpdateVulnerabilityGate(t *testing.T) {
	setup := func(t *testing.T, scan func(string) (map[string]interface{}, error)) (*cov2UpdatesEnv, *int) {
		e := cov2UpdatesStackEnv(t)
		require.NoError(t, db.GormDB.Create(&UpdatePolicy{
			Scope: updatesScopeStack, Subject: "myapp", Mode: updatesModeNotify, RequireScan: true, Pin: updatesPinNone,
		}).Error)
		e.h.pullTarget["nginx:1.25"] = updatesMockImage{ID: cov2UpdatesNewImageID, RepoDigests: []string{"docker.io/library/nginx@sha256:n1"}}
		e.h.pullTarget["postgres:16"] = updatesMockImage{ID: cov2UpdatesNewImageID2, RepoDigests: []string{"docker.io/library/postgres@sha256:p1"}}
		return e, cov2UpdatesStubScanner(t, scan)
	}
	clean := func(string) (map[string]interface{}, error) {
		return cov2UpdatesVulnReport(map[string]interface{}{"VulnerabilityID": "CVE-2024-7", "PkgName": "zlib", "InstalledVersion": "1", "Severity": "LOW"}), nil
	}
	onlyNginxCritical := func(image string) (map[string]interface{}, error) {
		if strings.HasPrefix(image, "nginx") {
			return cov2UpdatesVulnReport(cov2UpdatesCritical()), nil
		}
		return clean(image)
	}

	t.Run("a critical fixable CVE in a pulled image blocks the redeploy", func(t *testing.T) {
		e, scans := setup(t, onlyNginxCritical)
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{})
		require.Error(t, err)
		assert.Equal(t, RunFailed, rep.Run.Status)
		assert.Contains(t, err.Error(), "myapp-web-1 (nginx:1.25)")
		assert.Contains(t, err.Error(), "critical vulnerabilit")
		assert.Equal(t, 1, *scans)
		assert.Len(t, e.pulls, 1, "processing stops at the first blocked image")
		assert.Empty(t, e.composeCalls)
		assert.NotContains(t, e.alerts, "update_applied:myapp")
		assert.Zero(t, cov2UpdatesCount(t, &StackRevision{}, "source = ?", RevisionSourceDeploy))
	})

	t.Run("a non-admin cannot bypass the gate with ignore_gate", func(t *testing.T) {
		e, _ := setup(t, onlyNginxCritical)
		scoped, _ := cov2UpdatesStackUsers(t)
		_, err := cov2UpdatesRun(t, e, Actor{Kind: ActorUser, UserID: scoped}, updatesOpStackUpdate, cov2UpdatesStackParams("ignore_gate", "true"), RunOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "critical vulnerabilit")
		assert.Empty(t, e.composeCalls)
	})

	t.Run("an administrator can bypass the gate", func(t *testing.T) {
		e, scans := setup(t, onlyNginxCritical)
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams("ignore_gate", "true"), RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, rep.Run.Status)
		assert.Zero(t, *scans, "a bypassed gate does not scan")
		assert.Len(t, e.composeCalls, 1)
	})

	t.Run("clean scans let the update through", func(t *testing.T) {
		e, scans := setup(t, clean)
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, rep.Run.Status)
		assert.Equal(t, 2, *scans)
		assert.Len(t, e.composeCalls, 1)
	})

	t.Run("a scan that cannot run blocks when scans are required", func(t *testing.T) {
		e, scans := setup(t, func(string) (map[string]interface{}, error) { return nil, assert.AnError })
		_, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "myapp-web-1 (nginx:1.25)")
		assert.Equal(t, 1, *scans)
		assert.Empty(t, e.composeCalls)
	})

	t.Run("an already scanned pulled image is not scanned again", func(t *testing.T) {
		e, scans := setup(t, clean)
		supplySeedScan(t, "nginx:1.25", cov2UpdatesNewImageID, time.Minute, trivyJSON())
		supplySeedScan(t, "postgres:16", cov2UpdatesNewImageID2, time.Minute, trivyJSON())
		_, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpStackUpdate, cov2UpdatesStackParams(), RunOptions{})
		require.NoError(t, err)
		assert.Zero(t, *scans)
	})
}

// ─── vulnerability gate helpers ──────────────────────────────────────────────

func cov2UpdatesLowVulns(prefix string, n int) string {
	vs := make([]tv, n)
	for i := range vs {
		vs[i] = tv{fmt.Sprintf("CVE-%s-%03d", prefix, i), "pkg", "1", "", "LOW"}
	}
	return trivyJSON(vs...)
}

func TestCov2UpdatesEvaluateGateDiffAndEdges(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	prevCLI := supplyCLI.Load()
	supplyCLI.Store(nil)
	t.Cleanup(func() { supplyCLI.Store(prevCLI) })
	ctx := context.Background()
	d := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }

	supplySeedScan(t, "app:cur", d("1"), time.Hour, cov2UpdatesLowVulns("OLD", 1))
	supplySeedScan(t, "app:new", d("2"), time.Minute, cov2UpdatesLowVulns("NEW", 25))

	// New and fixed findings are counted in full but listed only up to the cap.
	gs := updatesEvaluateGate(ctx, "app:new", "app:cur", d("2"), true, false)
	assert.True(t, gs.Allowed, "low severity findings do not block")
	require.NotNil(t, gs.Diff)
	assert.True(t, gs.Diff.Available)
	assert.Equal(t, 25, gs.Diff.NewCount)
	assert.Len(t, gs.Diff.New, updatesGateMaxDiffItems)
	assert.Equal(t, 1, gs.Diff.FixedCount)
	assert.Len(t, gs.Diff.Fixed, 1)
	assert.Equal(t, 0, gs.Diff.UnchangedCount)
	assert.Equal(t, "app:new", gs.Image)

	supplySeedScan(t, "app:old25", d("3"), time.Hour, cov2UpdatesLowVulns("OLD25", 25))
	supplySeedScan(t, "app:clean", d("4"), time.Minute, trivyJSON())
	gs = updatesEvaluateGate(ctx, "app:clean", "app:old25", d("4"), true, false)
	require.NotNil(t, gs.Diff)
	assert.Equal(t, 25, gs.Diff.FixedCount)
	assert.Len(t, gs.Diff.Fixed, updatesGateMaxDiffItems)
	assert.Equal(t, 0, gs.Diff.NewCount)

	// Without a current image, or without a scan of it, there is a verdict but no diff.
	gs = updatesEvaluateGate(ctx, "app:new", "", d("2"), true, false)
	assert.True(t, gs.Allowed)
	assert.Nil(t, gs.Diff)
	gs = updatesEvaluateGate(ctx, "app:new", "app:never-scanned", d("2"), true, false)
	assert.True(t, gs.Allowed)
	assert.Nil(t, gs.Diff)

	// The scan is found by digest even when it was stored under another tag; with no digest, by tag.
	gs = updatesEvaluateGate(ctx, "app:renamed", "app:cur", d("2"), true, false)
	assert.Equal(t, "app:new", gs.Decision.Image)
	assert.Equal(t, "app:renamed", gs.Image)
	require.NotNil(t, gs.Diff)
	gs = updatesEvaluateGate(ctx, "app:new", "app:cur", "", true, false)
	assert.True(t, gs.Decision.Scanned)
	require.NotNil(t, gs.Diff)

	// An unscanned image: blocked only when a scan is required; never a diff.
	gs = updatesEvaluateGate(ctx, "app:unknown", "app:cur", "", true, false)
	assert.False(t, gs.Allowed)
	require.NotEmpty(t, gs.Decision.Reasons)
	assert.Equal(t, "not_scanned", gs.Decision.Reasons[0].Code)
	assert.Nil(t, gs.Diff)
	gs = updatesEvaluateGate(ctx, "app:unknown", "app:cur", "", false, false)
	assert.True(t, gs.Allowed)
	assert.NotEmpty(t, gs.Decision.Warnings)

	// Invalid image names are never allowed.
	gs = updatesEvaluateGate(ctx, "bad image;rm", "app:cur", "", false, false)
	assert.False(t, gs.Allowed)
	assert.Equal(t, "invalid_image", gs.Decision.Reasons[0].Code)

	// Newest scan for a digest wins; unknown or empty digests find nothing.
	supplySeedScan(t, "app:v1", d("5"), 2*time.Hour, trivyJSON())
	newer := supplySeedScan(t, "app:v2", d("5"), time.Minute, trivyJSON())
	got := updatesFindScanByDigest(d("5"))
	require.NotNil(t, got)
	assert.Equal(t, newer.ID, got.ID)
	assert.Nil(t, updatesFindScanByDigest(d("9")))
	assert.Nil(t, updatesFindScanByDigest(""))
}

func TestCov2UpdatesGateForPulled(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	prevCLI := supplyCLI.Load()
	supplyCLI.Store(nil)
	t.Cleanup(func() { supplyCLI.Store(prevCLI) })
	ctx := context.Background()
	id := "sha256:" + strings.Repeat("7", 64)

	// A daemon that reports the pulled image's ID (what the scan is keyed by).
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/json") && strings.Contains(req.URL.Path, "/images/") {
			return editorJSONResponse(200, map[string]interface{}{"Id": id}), nil
		}
		return errResponse(404, "not mocked"), nil
	})
	var scanned []string
	prevScan, prevSBOM := scanner.ScanImageFunc, scanner.GenerateSBOMFunc
	t.Cleanup(func() { scanner.ScanImageFunc, scanner.GenerateSBOMFunc = prevScan, prevSBOM })
	scanResult := func(string) (map[string]interface{}, error) { return nil, assert.AnError }
	scanner.ScanImageFunc = func(_ context.Context, _ *client.Client, image string) (map[string]interface{}, error) {
		scanned = append(scanned, image)
		return scanResult(image)
	}
	scanner.GenerateSBOMFunc = func(context.Context, *client.Client, string) ([]byte, error) { return nil, assert.AnError }

	// No client: nothing can be scanned, a required scan is therefore missing.
	gs := updatesGateForPulled(ctx, nil, "app:pulled", id)
	assert.False(t, gs.Allowed)
	assert.Empty(t, scanned)
	// Malformed image ID: treated as no digest, no scan is attempted.
	gs = updatesGateForPulled(ctx, cli, "app:pulled", "sha256:short")
	assert.False(t, gs.Allowed)
	assert.Empty(t, scanned)
	gs = updatesGateForPulled(ctx, cli, "app:pulled", "")
	assert.Empty(t, scanned)

	// Scan failure: logged, gate blocks (scan required). The failure marker is keyed by the same digest.
	gs = updatesGateForPulled(ctx, cli, "app:pulled", id)
	assert.False(t, gs.Allowed)
	assert.Equal(t, []string{"app:pulled"}, scanned)
	require.NotEmpty(t, gs.Decision.Reasons)
	assert.Equal(t, "not_scanned", gs.Decision.Reasons[0].Code)
	require.NotNil(t, updatesFindScanByDigest(id))
	assert.False(t, updatesScanUsable(updatesFindScanByDigest(id)))
	assert.False(t, updatesScanUsable(nil))

	// A failed earlier scan is retried (not trusted), and the successful scan decides the gate.
	scanned = nil
	scanResult = func(string) (map[string]interface{}, error) {
		return cov2UpdatesVulnReport(cov2UpdatesCritical()), nil
	}
	gs = updatesGateForPulled(ctx, cli, "app:pulled", id)
	assert.False(t, gs.Allowed)
	assert.Equal(t, []string{"app:pulled"}, scanned)
	require.NotEmpty(t, gs.Decision.Reasons)
	assert.Equal(t, "critical_fixable", gs.Decision.Reasons[0].Code)
	row := updatesFindScanByDigest(id)
	require.NotNil(t, row)
	assert.Equal(t, "app:pulled", row.Image)

	// Once the digest has a scan it is reused, not repeated.
	scanned = nil
	scanResult = func(string) (map[string]interface{}, error) { return cov2UpdatesVulnReport(), nil }
	gs = updatesGateForPulled(ctx, cli, "app:pulled", id)
	assert.Empty(t, scanned)
	assert.False(t, gs.Allowed, "the stored critical scan still applies")
}
