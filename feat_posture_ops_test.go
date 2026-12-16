package main

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// opsDaemon has a visible "web" container, a hidden "db" container and the
// LightHouse container.
func opsDaemon() *postureDaemon {
	d := newPostureDaemon()
	d.add("web", "nginx:1.27", func(m map[string]interface{}) {
		setPath(m, "HostConfig.Memory", 0)
		setPath(m, "HostConfig.NanoCpus", 0)
	})
	d.add("db", "postgres:16")
	d.add("lighthouse", "lighthouse:latest")
	return d
}

func runPostureOp(t *testing.T, d *postureDaemon, actor Actor, op string, params map[string]string, opts RunOptions) *RunReport {
	t.Helper()
	report, err := RunOperation(context.Background(), d.client(t), actor, op, params, opts)
	if report == nil {
		require.NoError(t, err)
	}
	return report
}

func TestPostureOperations_AreRegistered(t *testing.T) {
	for _, id := range []string{"container.set_limits", "container.set_restart_policy"} {
		op, ok := GetOperation(id)
		require.True(t, ok, id)
		assert.Equal(t, "container", op.Category)
		assert.NotNil(t, op.Authorize)
		assert.NotNil(t, op.Plan)
		assert.NotNil(t, op.Allowed)
	}
	setupPostureDB(t)
	op, _ := GetOperation("container.set_limits")
	assert.True(t, op.Allowed(&UserClaims{IsAdmin: true}))
	assert.True(t, op.Allowed(&UserClaims{CanStart: true}))
	assert.False(t, op.Allowed(&UserClaims{CanStop: true, CanRestart: true, CanDelete: true}), "only the start permission opens it")
	CanStart = false
	assert.False(t, op.Allowed(&UserClaims{CanStart: true}), "the server-wide ALLOW_START switch applies to non-admins")
	assert.True(t, op.Allowed(&UserClaims{IsAdmin: true}))
}

func TestSetLimits_PermissionsAndVisibility(t *testing.T) {
	setupPostureDB(t)
	web, db1, platform := fakeContainerID("web"), fakeContainerID("db"), fakeContainerID("lighthouse")
	mem := map[string]string{"memory_mb": "256"}
	with := func(container string) map[string]string {
		return map[string]string{"container": container, "memory_mb": mem["memory_mb"]}
	}

	for _, tc := range []struct {
		name      string
		actor     Actor
		container string
		wantState string
		wantHTTP  int
		updates   int
	}{
		{"admin may tune any container", Actor{Kind: ActorUser, UserID: mcpAdmin}, db1, RunSucceeded, 200, 1},
		{"a starter may tune a visible container", Actor{Kind: ActorUser, UserID: mcpStarter}, web, RunSucceeded, 200, 1},
		{"a starter may address it by name", Actor{Kind: ActorUser, UserID: mcpStarter}, "web", RunSucceeded, 200, 1},
		{"a starter may not tune a hidden container", Actor{Kind: ActorUser, UserID: mcpStarter}, db1, RunDenied, 403, 0},
		{"the platform container is invisible to a starter", Actor{Kind: ActorUser, UserID: mcpStarter}, platform, RunDenied, 404, 0},
		{"an observer has no action rights", Actor{Kind: ActorUser, UserID: mcpObserver}, web, RunDenied, 403, 0},
		{"an MCP agent acts with its owner's rights", Actor{Kind: ActorMCP, UserID: mcpObserver}, web, RunDenied, 403, 0},
		{"a deactivated account is refused", Actor{Kind: ActorUser, UserID: mcpDeactivated}, web, RunDenied, 403, 0},
		{"an unknown account is refused", Actor{Kind: ActorUser, UserID: mcpUnknown}, web, RunDenied, 403, 0},
		{"a hostile container id", Actor{Kind: ActorUser, UserID: mcpAdmin}, "../etc/passwd", RunDenied, 400, 0},
		{"a missing container", Actor{Kind: ActorUser, UserID: mcpAdmin}, "ghost", RunDenied, 404, 0},
		{"an automation loses what its owner loses", Actor{Kind: ActorAutomation, UserID: mcpStarter, Via: "rule 1"}, db1, RunDenied, 403, 0},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := opsDaemon()
			report := runPostureOp(t, d, tc.actor, "container.set_limits", with(tc.container), RunOptions{})
			assert.Equal(t, tc.wantState, report.Run.Status)
			if tc.wantState == RunDenied {
				assert.Equal(t, tc.wantHTTP, statusForReport(report, nil))
			}
			assert.Equal(t, tc.updates, d.updateCount(), "docker updates")
		})
	}

	t.Run("the server-wide start switch stops non-admins only", func(t *testing.T) {
		CanStart = false
		d := opsDaemon()
		report := runPostureOp(t, d, Actor{Kind: ActorUser, UserID: mcpStarter}, "container.set_limits", with(web), RunOptions{})
		assert.Equal(t, RunDenied, report.Run.Status)
		report = runPostureOp(t, d, Actor{Kind: ActorUser, UserID: mcpAdmin}, "container.set_limits", with(web), RunOptions{})
		assert.Equal(t, RunSucceeded, report.Run.Status)
		assert.Equal(t, 1, d.updateCount())
	})

	t.Run("a restricted user whose pattern is changed loses access immediately", func(t *testing.T) {
		d := opsDaemon()
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("allowed_containers", "^nothing$").Error)
		patternGeneration.Add(1)
		report := runPostureOp(t, d, Actor{Kind: ActorUser, UserID: mcpStarter}, "container.set_limits", with(web), RunOptions{})
		assert.Equal(t, RunDenied, report.Run.Status)
	})
}

func TestSetLimits_ParametersAreValidatedAndBounded(t *testing.T) {
	setupPostureDB(t)
	admin := Actor{Kind: ActorUser, UserID: mcpAdmin}
	web := fakeContainerID("web")
	for name, tc := range map[string]struct {
		params map[string]string
		state  string
		http   int
	}{
		"nothing to change":        {map[string]string{"container": web}, RunDenied, 400},
		"memory below the minimum": {map[string]string{"container": web, "memory_mb": "5"}, RunDenied, 400},
		"memory beyond bounds":     {map[string]string{"container": web, "memory_mb": "99999999999"}, RunDenied, 400},
		"memory not a number":      {map[string]string{"container": web, "memory_mb": "lots"}, RunFailed, 400},
		"negative memory":          {map[string]string{"container": web, "memory_mb": "-256"}, RunDenied, 400},
		"cpu zero":                 {map[string]string{"container": web, "cpus": "0"}, RunDenied, 400},
		"cpu negative":             {map[string]string{"container": web, "cpus": "-1"}, RunDenied, 400},
		"cpu not a number":         {map[string]string{"container": web, "cpus": "many"}, RunDenied, 400},
		"cpu NaN":                  {map[string]string{"container": web, "cpus": "NaN"}, RunDenied, 400},
		"cpu infinite":             {map[string]string{"container": web, "cpus": "Inf"}, RunDenied, 400},
		"cpu absurd":               {map[string]string{"container": web, "cpus": "100000"}, RunDenied, 400},
		"pids zero":                {map[string]string{"container": web, "pids_limit": "0"}, RunDenied, 400},
		"pids negative":            {map[string]string{"container": web, "pids_limit": "-1"}, RunDenied, 400},
		"pids absurd":              {map[string]string{"container": web, "pids_limit": "999999999"}, RunDenied, 400},
		"unknown parameter":        {map[string]string{"container": web, "memory_mb": "256", "privileged": "true"}, RunFailed, 400},
		"container is required":    {map[string]string{"memory_mb": "256"}, RunFailed, 400},
	} {
		d := opsDaemon()
		report, err := RunOperation(context.Background(), d.client(t), admin, "container.set_limits", tc.params, RunOptions{})
		require.NotNil(t, report, name)
		assert.Equal(t, tc.state, report.Run.Status, name)
		assert.Equal(t, tc.http, statusForReport(report, err), name)
		assert.Zero(t, d.updateCount(), "%s must not reach Docker", name)
	}
}

func TestSetLimits_UpdatesInPlaceWithTheRequestedLimits(t *testing.T) {
	setupPostureDB(t)
	d := opsDaemon()
	web := fakeContainerID("web")

	report := runPostureOp(t, d, Actor{Kind: ActorUser, UserID: mcpAdmin}, "container.set_limits",
		map[string]string{"container": web, "memory_mb": "256", "cpus": "1.5", "pids_limit": "200"}, RunOptions{})
	require.Equal(t, RunSucceeded, report.Run.Status, report.Run.Message)
	require.Equal(t, 1, d.updateCount())
	body := d.updates[0].Body
	assert.Equal(t, float64(256<<20), body["Memory"])
	assert.Equal(t, float64(1_500_000_000), body["NanoCpus"])
	assert.Equal(t, float64(200), body["PidsLimit"])
	assert.Equal(t, float64(0), body["MemorySwap"], "swap is left alone unless it would conflict")
	assert.Equal(t, web, d.updates[0].ID)
	assert.Equal(t, "web", report.Result.Data["container"])

	var run OperationRun
	require.NoError(t, db.GormDB.Where("op_id = ? AND status = ?", "container.set_limits", RunSucceeded).First(&run).Error)
	assert.Equal(t, "container:"+web, run.Resource)
	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "OP:container.set_limits").First(&audit).Error)
	assert.Equal(t, "Success", audit.Status)

	t.Run("a finite swap limit is kept consistent with the new memory limit", func(t *testing.T) {
		d := opsDaemon()
		setPath(d.containers["web"], "HostConfig.MemorySwap", 134217728)
		runPostureOp(t, d, Actor{Kind: ActorUser, UserID: mcpAdmin}, "container.set_limits", map[string]string{"container": web, "memory_mb": "256"}, RunOptions{})
		require.Equal(t, 1, d.updateCount())
		assert.Equal(t, float64(512<<20), d.updates[0].Body["MemorySwap"], "otherwise Docker would refuse the update")
	})
	t.Run("unlimited swap is left alone", func(t *testing.T) {
		d := opsDaemon()
		setPath(d.containers["web"], "HostConfig.MemorySwap", -1)
		runPostureOp(t, d, Actor{Kind: ActorUser, UserID: mcpAdmin}, "container.set_limits", map[string]string{"container": web, "memory_mb": "256"}, RunOptions{})
		assert.Equal(t, float64(0), d.updates[0].Body["MemorySwap"])
	})
}

func TestSetLimits_DryRunPlanAndPreflight(t *testing.T) {
	setupPostureDB(t)
	d := opsDaemon()
	web := fakeContainerID("web")
	admin := Actor{Kind: ActorUser, UserID: mcpAdmin}
	starter := Actor{Kind: ActorUser, UserID: mcpStarter}

	report := runPostureOp(t, d, admin, "container.set_limits", map[string]string{"container": web, "memory_mb": "256", "cpus": "2"}, RunOptions{DryRun: true})
	require.Equal(t, RunDryRun, report.Run.Status)
	assert.Equal(t, "Would update web in place (no restart): memory unlimited -> 256 MB, CPUs unlimited -> 2.", report.Plan)
	assert.Zero(t, d.updateCount(), "a dry run never touches Docker")
	var audits int64
	db.GormDB.Model(&db.AuditLog{}).Where("action = ?", "OP:container.set_limits").Count(&audits)
	assert.Zero(t, audits, "and is not audited as a change")

	setPath(d.containers["web"], "HostConfig.Memory", 512<<20)
	report = runPostureOp(t, d, admin, "container.set_limits", map[string]string{"container": web, "memory_mb": "1024"}, RunOptions{DryRun: true})
	assert.Contains(t, report.Plan, "memory 512 MB -> 1024 MB")

	// A limit below what the container uses right now would get it killed: blocked, and only an admin may override.
	liveStatsMu.Lock()
	liveStatsCache[web] = struct {
		CPU            float64
		Memory         int64
		NetRxBytes     int64
		NetTxBytes     int64
		DiskReadBytes  int64
		DiskWriteBytes int64
	}{Memory: 300 << 20}
	liveStatsMu.Unlock()
	t.Cleanup(func() { liveStatsMu.Lock(); delete(liveStatsCache, web); liveStatsMu.Unlock() })

	report = runPostureOp(t, d, starter, "container.set_limits", map[string]string{"container": web, "memory_mb": "100"}, RunOptions{Force: true})
	require.Equal(t, RunBlocked, report.Run.Status, "a non-admin cannot override")
	require.Len(t, report.Findings, 1)
	assert.Equal(t, "below_usage", report.Findings[0].Code)
	assert.True(t, report.Findings[0].Overridable)
	assert.Zero(t, d.updateCount())

	report = runPostureOp(t, d, admin, "container.set_limits", map[string]string{"container": web, "memory_mb": "100"}, RunOptions{})
	assert.Equal(t, RunBlocked, report.Run.Status)
	report = runPostureOp(t, d, admin, "container.set_limits", map[string]string{"container": web, "memory_mb": "100"}, RunOptions{Force: true})
	assert.Equal(t, RunSucceeded, report.Run.Status, "an administrator may override a limit below current use")
	assert.Equal(t, 1, d.updateCount())

	// The LightHouse container can be tuned by an administrator, with a warning.
	report = runPostureOp(t, d, admin, "container.set_limits", map[string]string{"container": "lighthouse", "memory_mb": "512"}, RunOptions{DryRun: true})
	require.Equal(t, RunDryRun, report.Run.Status)
	require.NotEmpty(t, report.Findings)
	assert.Equal(t, "platform_container", report.Findings[0].Code)
	assert.Equal(t, SeverityWarn, report.Findings[0].Severity)
}

func TestSetLimits_RemoteContainersAreBlockedNotGuessedAt(t *testing.T) {
	setupPostureDB(t)
	LighthouseMode = "hub"
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers["edge-1"] = []map[string]interface{}{{"ID": "remote-abc123", "Names": []interface{}{"/rweb"}, "Image": "nginx", "State": "running"}}
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeContainers, "edge-1")
		cluster.GlobalHub.Unlock()
	})
	d := opsDaemon()
	for _, op := range []struct {
		id     string
		params map[string]string
	}{
		{"container.set_limits", map[string]string{"container": "remote-abc123", "memory_mb": "256"}},
		{"container.set_restart_policy", map[string]string{"container": "remote-abc123", "policy": "always"}},
	} {
		report := runPostureOp(t, d, Actor{Kind: ActorUser, UserID: mcpAdmin}, op.id, op.params, RunOptions{Force: true})
		assert.Equal(t, RunBlocked, report.Run.Status, op.id)
		require.NotEmpty(t, report.Findings)
		assert.Equal(t, "remote_node", report.Findings[0].Code)
		assert.False(t, report.Findings[0].Overridable, "not even an administrator can force a change that cannot be made")
	}
	assert.Zero(t, d.updateCount())
}

func TestSetRestartPolicy(t *testing.T) {
	setupPostureDB(t)
	web := fakeContainerID("web")
	admin := Actor{Kind: ActorUser, UserID: mcpAdmin}

	t.Run("sets the policy in place", func(t *testing.T) {
		d := opsDaemon()
		report := runPostureOp(t, d, admin, "container.set_restart_policy", map[string]string{"container": web, "policy": "unless-stopped"}, RunOptions{})
		require.Equal(t, RunSucceeded, report.Run.Status, report.Run.Message)
		require.Equal(t, 1, d.updateCount())
		policy := d.updates[0].Body["RestartPolicy"].(map[string]interface{})
		assert.Equal(t, "unless-stopped", policy["Name"])
		assert.Equal(t, float64(0), policy["MaximumRetryCount"])
	})
	t.Run("on-failure takes a retry count", func(t *testing.T) {
		d := opsDaemon()
		report := runPostureOp(t, d, admin, "container.set_restart_policy", map[string]string{"container": web, "policy": "on-failure", "max_retries": "5"}, RunOptions{})
		require.Equal(t, RunSucceeded, report.Run.Status)
		assert.Equal(t, float64(5), d.updates[0].Body["RestartPolicy"].(map[string]interface{})["MaximumRetryCount"])
	})
	t.Run("dry run describes the change", func(t *testing.T) {
		d := opsDaemon()
		setPath(d.containers["web"], "HostConfig.RestartPolicy", map[string]interface{}{"Name": "no"})
		report := runPostureOp(t, d, admin, "container.set_restart_policy", map[string]string{"container": web, "policy": "always"}, RunOptions{DryRun: true})
		assert.Equal(t, `Would change the restart policy of web from "no" to always in place (no restart).`, report.Plan)
		assert.Zero(t, d.updateCount())
	})
	t.Run("hostile input is refused before Docker", func(t *testing.T) {
		for name, tc := range map[string]struct {
			params map[string]string
			state  string
		}{
			"unknown policy":                 {map[string]string{"container": web, "policy": "sometimes"}, RunFailed},
			"retries only for on-failure":    {map[string]string{"container": web, "policy": "always", "max_retries": "3"}, RunDenied},
			"negative retries":               {map[string]string{"container": web, "policy": "on-failure", "max_retries": "-1"}, RunDenied},
			"absurd retries":                 {map[string]string{"container": web, "policy": "on-failure", "max_retries": "1000000"}, RunDenied},
			"retries not a number":           {map[string]string{"container": web, "policy": "on-failure", "max_retries": "many"}, RunFailed},
			"missing policy":                 {map[string]string{"container": web}, RunFailed},
			"shell metacharacters as the id": {map[string]string{"container": "web;reboot", "policy": "always"}, RunDenied},
		} {
			d := opsDaemon()
			report := runPostureOp(t, d, admin, "container.set_restart_policy", tc.params, RunOptions{})
			assert.Equal(t, tc.state, report.Run.Status, name)
			assert.Zero(t, d.updateCount(), name)
		}
	})
	t.Run("same permissions as the other tuning operation", func(t *testing.T) {
		d := opsDaemon()
		for actor, want := range map[Actor]string{
			{Kind: ActorUser, UserID: mcpStarter}:  RunSucceeded,
			{Kind: ActorUser, UserID: mcpObserver}: RunDenied,
		} {
			report := runPostureOp(t, d, actor, "container.set_restart_policy", map[string]string{"container": web, "policy": "always"}, RunOptions{})
			assert.Equal(t, want, report.Run.Status, "user %d", actor.UserID)
		}
		report := runPostureOp(t, d, Actor{Kind: ActorUser, UserID: mcpStarter}, "container.set_restart_policy", map[string]string{"container": fakeContainerID("db"), "policy": "always"}, RunOptions{})
		assert.Equal(t, RunDenied, report.Run.Status, "a hidden container stays hidden")
	})
}

// The one-click fix on a finding is exactly the operation call the UI makes:
// dry-run it, run it, and the next evaluation closes the finding.
func TestPostureFix_RoundTripThroughTheOperationPipeline(t *testing.T) {
	setupPostureDB(t)
	d := newPostureDaemon()
	d.add("web", "nginx:1.27", func(m map[string]interface{}) {
		setPath(m, "HostConfig.Memory", 0)
		setPath(m, "HostConfig.RestartPolicy", map[string]interface{}{"Name": "no"})
	})
	eng := testEngine(t, d)
	_, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)
	require.Equal(t, []string{"PH-008", "PH-016"}, openIDs(t, "web"))

	starter := ActorFromClaims(&UserClaims{ID: mcpStarter, Username: "starter"})
	for _, id := range []string{"PH-008", "PH-016"} {
		f := oneFinding(t, id, "web")
		require.NotEmpty(t, f.FixOp, id)
		params := decodeFixParams(t, f)

		dry := runPostureOp(t, d, starter, f.FixOp, params, RunOptions{DryRun: true})
		require.Equal(t, RunDryRun, dry.Run.Status, id+": "+dry.Run.Message)
		assert.NotEmpty(t, dry.Plan)
	}
	assert.Zero(t, d.updateCount())

	for _, id := range []string{"PH-008", "PH-016"} {
		f := oneFinding(t, id, "web")
		report := runPostureOp(t, d, starter, f.FixOp, decodeFixParams(t, f), RunOptions{})
		require.Equal(t, RunSucceeded, report.Run.Status, id+": "+report.Run.Message)
	}
	assert.Equal(t, 2, d.updateCount())
	memBody := d.updates[0].Body
	assert.Equal(t, float64(512<<20), memBody["Memory"], "the suggested limit is applied")

	// Docker would now report the new settings; the next evaluation closes both findings.
	setPath(d.containers["web"], "HostConfig.Memory", 512<<20)
	setPath(d.containers["web"], "HostConfig.RestartPolicy", map[string]interface{}{"Name": "unless-stopped"})
	require.NoError(t, eng.EvaluateContainer(context.Background(), "web"))
	assert.Empty(t, openIDs(t, "web"))
	assert.Equal(t, postureStatusFixed, oneFinding(t, "PH-008", "web").Status)
}

func decodeFixParams(t *testing.T, f PostureFinding) map[string]string {
	t.Helper()
	view := (&postureViewer{Admin: true}).view(f)
	require.NotNil(t, view.Fix)
	return view.Fix.Params
}

func TestSetLimits_ResultNeverEchoesSecrets(t *testing.T) {
	setupPostureDB(t)
	d := opsDaemon()
	setPath(d.containers["web"], "Config.Env", []string{"DB_PASSWORD=hunter2-supersecret"})
	report := runPostureOp(t, d, Actor{Kind: ActorUser, UserID: mcpAdmin}, "container.set_limits", map[string]string{"container": fakeContainerID("web"), "memory_mb": "256"}, RunOptions{})
	require.Equal(t, RunSucceeded, report.Run.Status)
	blob, err := json.Marshal(report)
	require.NoError(t, err)
	assert.NotContains(t, string(blob), "hunter2")
	assert.Equal(t, http.StatusOK, statusForReport(report, nil))
}
