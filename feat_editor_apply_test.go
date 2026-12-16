package main

import (
	"net/http"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (e *editorEnv) webID(t *testing.T) string {
	t.Helper()
	w := e.fd.byName("web")
	require.NotNil(t, w)
	return w.ID
}

func addLabel(spec ContainerSpec, k, v string) ContainerSpec {
	spec.Labels[k] = v
	return spec
}

func TestApply_SuccessPath_CallOrderConfigurationAndBookkeeping(t *testing.T) {
	env := newEditorEnv(t)
	oldID := env.webID(t)
	spec := env.getSpec(t, adminUser(), "web")
	spec.Image = "nginx:1.26"
	for i := range spec.Env {
		if spec.Env[i].Key == "LOG_LEVEL" {
			spec.Env[i].Value = "debug"
		}
	}

	res := env.apply(t, adminUser(), "web", spec, map[string]interface{}{"note": "bump nginx"})
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.Equal(t, "applied", res.str("status"))
	assert.Equal(t, "recreate", res.str("result", "data", "mode"))

	assert.Equal(t, []string{
		"create web-lh-new-<ts>",
		"connect backend web-lh-new-<ts>",
		"stop web t=",
		"rename web -> web-lh-old-<ts>",
		"rename web-lh-new-<ts> -> web",
		"start web",
		"remove web-lh-old-<ts>",
	}, env.fd.calls(), "create first, switch over, remove the old one last")

	// What the new container was created with.
	require.Len(t, env.fd.creates, 1)
	req := env.fd.creates[0].Req
	assert.Equal(t, "nginx:1.26", req.Config.Image)
	assert.Contains(t, req.Config.Env, "LOG_LEVEL=debug", "the edit is applied")
	assert.Contains(t, req.Config.Env, "DB_PASSWORD=hunter2", "a kept secret is read back from the live container")
	assert.Contains(t, req.Config.Env, "API_TOKEN=tok-123")
	assert.NotContains(t, strings.Join(req.Config.Env, " "), envKeepSentinel)
	assert.EqualValues(t, 128<<20, req.HostConfig.ShmSize, "settings the editor does not cover are carried over")
	assert.Equal(t, "0-1", req.HostConfig.CpusetCpus)
	assert.Equal(t, []string{"/srv/config:/etc/web:ro,rslave", "cache:/cache:nocopy", "web-data:/var/www:ro"}, sortedStrings(req.HostConfig.Binds))
	assert.Equal(t, container.NetworkMode("frontend"), req.HostConfig.NetworkMode)
	assert.Equal(t, []string{"web", "www"}, req.NetworkingConfig.EndpointsConfig["frontend"].Aliases)
	assert.Len(t, req.NetworkingConfig.EndpointsConfig, 1, "the other networks are connected afterwards")

	// All networks are re-attached with their aliases and fixed addresses.
	require.Len(t, env.fd.connects, 1)
	conn := env.fd.connects[0]
	assert.Equal(t, "backend", conn.Network)
	require.NotNil(t, conn.Settings.IPAMConfig)
	assert.Equal(t, "172.20.0.10", conn.Settings.IPAMConfig.IPv4Address.String())

	// The result: one container named web, a new one, running; the old one gone.
	web := env.fd.byName("web")
	require.NotNil(t, web)
	assert.NotEqual(t, oldID, web.ID)
	assert.True(t, web.State.Running)
	assert.Nil(t, env.fd.containers[oldID])
	assert.ElementsMatch(t, []string{"web", "db", "lighthouse"}, env.fd.names())
	assert.Equal(t, web.ID, res.str("result", "data", "id"))
	assert.Equal(t, oldID, res.str("result", "data", "previous_id"))

	// Bookkeeping: operation run, audit entry and history.
	var run OperationRun
	require.NoError(t, db.GormDB.Where("op_id = ?", opRecreate).First(&run).Error)
	assert.Equal(t, RunSucceeded, run.Status)
	assert.Equal(t, mcpAdmin, run.ActorUserID)
	assert.Equal(t, "container:web", run.Resource)
	assert.NotContains(t, run.ParamsJSON, "hunter2")

	audits := auditRows(t, "OP:container.recreate")
	require.Len(t, audits, 1)
	assert.Equal(t, "Success", audits[0].Status)
	assert.Contains(t, audits[0].Message, "Recreated web: image, env.LOG_LEVEL")
	assert.Contains(t, audits[0].Message, "bump nginx")
	for _, a := range auditRows(t, "OP:container.recreate") {
		assert.NotContains(t, a.Message+a.Details, "hunter2")
		assert.NotContains(t, a.Message+a.Details, "debug", "values never reach the audit log")
	}

	views, err := listSpecRevisions("web")
	require.NoError(t, err)
	require.Len(t, views, 2)
	assert.Equal(t, []string{revisionApply, revisionInitial}, []string{views[0].Kind, views[1].Kind})
	assert.Equal(t, "bump nginx", views[0].Note)
	assert.Equal(t, "nginx:1.26", views[0].Image)
	assert.Equal(t, "nginx:1.25", views[1].Image, "the state before the first edit is kept so it can be restored")
	stored, _, err := loadSpecRevision(views[1].ID, "web")
	require.NoError(t, err)
	assert.Equal(t, "hunter2", envMap(stored.Env)["DB_PASSWORD"], "history keeps real values so a revert restores them")
}

func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func TestApply_ASecretCanBeReplacedAndAPlaceholderForNothingIsRefused(t *testing.T) {
	env := newEditorEnv(t)
	spec := env.getSpec(t, adminUser(), "web")
	for i := range spec.Env {
		if spec.Env[i].Key == "API_TOKEN" {
			spec.Env[i] = EnvVar{Key: "API_TOKEN", Value: "rotated-token"}
		}
	}
	res := env.apply(t, adminUser(), "web", spec, nil)
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	created := env.fd.creates[0].Req.Config.Env
	assert.Contains(t, created, "API_TOKEN=rotated-token")
	assert.Contains(t, created, "DB_PASSWORD=hunter2")
	assert.NotContains(t, string(res.Raw), "rotated-token", "the response never echoes a secret")
	assert.NotContains(t, string(res.Raw), "hunter2")

	ghost := env.getSpec(t, adminUser(), "web")
	ghost.Env = append(ghost.Env, EnvVar{Key: "NEW_PASSWORD", Value: envKeepSentinel, SecretMasked: true})
	before := len(env.fd.calls())
	res = env.apply(t, adminUser(), "web", ghost, nil)
	assert.Equal(t, http.StatusBadRequest, res.Code, string(res.Raw))
	assert.Contains(t, res.str("error"), "NEW_PASSWORD")
	assert.Len(t, env.fd.calls(), before, "the container is untouched")
}

func TestApply_HealthGateFailureRollsBackAndRestoresTheOldContainer(t *testing.T) {
	env := newEditorEnv(t)
	orig := env.webID(t)
	env.fd.afterStart = func(c *container.InspectResponse) {
		if c.ID != orig {
			c.State = &container.State{Status: container.StateExited, ExitCode: 3}
		}
	}
	spec := addLabel(env.getSpec(t, adminUser(), "web"), "release", "2")

	res := env.apply(t, adminUser(), "web", spec, nil)
	require.Equal(t, http.StatusUnprocessableEntity, res.Code, string(res.Raw))
	assert.Equal(t, outcomeRolledBack, res.str("status"))
	assert.Contains(t, res.str("result", "data", "reason"), "exit code 3")
	assert.Contains(t, res.str("error"), "rolled back")

	assert.Equal(t, []string{
		"create web-lh-new-<ts>",
		"connect backend web-lh-new-<ts>",
		"stop web t=",
		"rename web -> web-lh-old-<ts>",
		"rename web-lh-new-<ts> -> web",
		"start web",
		"stop web t=5",
		"remove web",
		"rename web-lh-old-<ts> -> web",
		"start web",
	}, env.fd.calls())

	web := env.fd.byName("web")
	require.NotNil(t, web)
	assert.Equal(t, orig, web.ID, "the original container is back under its own name")
	assert.True(t, web.State.Running, "and running")
	assert.ElementsMatch(t, []string{"web", "db", "lighthouse"}, env.fd.names(), "the failed one is gone")

	audits := auditRows(t, "OP:container.recreate")
	require.Len(t, audits, 1)
	assert.Equal(t, "Failed", audits[0].Status)
	assert.Contains(t, audits[0].Message, "rolled back")
	var run OperationRun
	require.NoError(t, db.GormDB.Where("op_id = ?", opRecreate).First(&run).Error)
	assert.Equal(t, RunFailed, run.Status)
	assert.EqualValues(t, 0, countSpecRevisions("web"), "a change that did not happen is not history")
}

func TestApply_UnhealthyNewContainerIsRolledBackWithTheProbeOutput(t *testing.T) {
	env := newEditorEnv(t)
	orig := env.webID(t)
	env.fd.afterStart = func(c *container.InspectResponse) {
		if c.ID != orig {
			c.State.Health = &container.Health{Status: container.Unhealthy, Log: []*container.HealthcheckResult{{Output: "connection refused"}}}
		}
	}
	res := env.apply(t, adminUser(), "web", addLabel(env.getSpec(t, adminUser(), "web"), "a", "b"), map[string]interface{}{"health_timeout": 5})
	require.Equal(t, http.StatusUnprocessableEntity, res.Code, string(res.Raw))
	assert.Contains(t, res.str("result", "data", "reason"), "unhealthy")
	assert.Equal(t, "connection refused", res.str("result", "data", "health_output"))
	assert.Equal(t, orig, env.fd.byName("web").ID)
}

func TestApply_RollbackScenarios(t *testing.T) {
	label := func(env *editorEnv) ContainerSpec { return addLabel(env.getSpec(t, adminUser(), "web"), "n", "1") }

	t.Run("the new container fails to start and the old one comes back", func(t *testing.T) {
		env := newEditorEnv(t)
		orig := env.webID(t)
		env.fd.failTimes["start web"] = 1
		res := env.apply(t, adminUser(), "web", label(env), nil)
		require.Equal(t, http.StatusUnprocessableEntity, res.Code, string(res.Raw))
		assert.Contains(t, res.str("result", "data", "reason"), "failed to start")
		web := env.fd.byName("web")
		assert.Equal(t, orig, web.ID)
		assert.True(t, web.State.Running)
		assert.ElementsMatch(t, []string{"web", "db", "lighthouse"}, env.fd.names())
	})

	t.Run("a network that cannot be attached stops everything before the old container is touched", func(t *testing.T) {
		env := newEditorEnv(t)
		env.fd.failOn["connect backend web-lh-new-<ts>"] = 500
		res := env.apply(t, adminUser(), "web", label(env), nil)
		require.Equal(t, http.StatusUnprocessableEntity, res.Code, string(res.Raw))
		assert.Contains(t, res.str("result", "data", "reason"), "attach")
		assert.Equal(t, []string{"create web-lh-new-<ts>", "connect backend web-lh-new-<ts>", "remove web-lh-new-<ts>"}, env.fd.calls(),
			"the old container was never stopped")
		assert.True(t, env.fd.byName("web").State.Running)
	})

	t.Run("an old container that will not stop is left running", func(t *testing.T) {
		env := newEditorEnv(t)
		env.fd.failOn["stop web t="] = 500
		res := env.apply(t, adminUser(), "web", label(env), nil)
		require.Equal(t, http.StatusUnprocessableEntity, res.Code, string(res.Raw))
		assert.Contains(t, res.str("result", "data", "reason"), "could not stop")
		assert.Equal(t, []string{"create web-lh-new-<ts>", "connect backend web-lh-new-<ts>", "stop web t=", "remove web-lh-new-<ts>", "start web"}, env.fd.calls())
		assert.True(t, env.fd.byName("web").State.Running)
	})

	t.Run("an old container that cannot be renamed is started again", func(t *testing.T) {
		env := newEditorEnv(t)
		env.fd.failOn["rename web -> web-lh-old-<ts>"] = 500
		res := env.apply(t, adminUser(), "web", label(env), nil)
		require.Equal(t, http.StatusUnprocessableEntity, res.Code, string(res.Raw))
		web := env.fd.byName("web")
		require.NotNil(t, web)
		assert.True(t, web.State.Running, "it had been stopped and is running again")
		assert.ElementsMatch(t, []string{"web", "db", "lighthouse"}, env.fd.names())
	})

	t.Run("a failed rollback is reported loudly and raises an attention item", func(t *testing.T) {
		env := newEditorEnv(t)
		env.fd.failOn["start web"] = 500
		res := env.apply(t, adminUser(), "web", label(env), nil)
		require.Equal(t, http.StatusInternalServerError, res.Code, string(res.Raw))
		assert.Equal(t, outcomeRollbackFailed, res.str("status"))
		assert.Contains(t, res.str("error"), "rollback also failed")

		var item AttentionItem
		require.NoError(t, db.GormDB.Where("item_key = ?", rollbackAttentionKey("web")).First(&item).Error)
		assert.Equal(t, AttentionOpen, item.Status)
		assert.Equal(t, AttentionHigh, item.Severity)
		assert.Equal(t, "web", item.Subject)

		// A later successful change closes it again.
		delete(env.fd.failOn, "start web")
		ok := env.apply(t, adminUser(), "web", label(env), nil)
		require.Equal(t, http.StatusOK, ok.Code, string(ok.Raw))
		require.NoError(t, db.GormDB.Where("item_key = ?", rollbackAttentionKey("web")).First(&item).Error)
		assert.Equal(t, AttentionResolved, item.Status)
	})

	t.Run("a new container that cannot be created changes nothing", func(t *testing.T) {
		env := newEditorEnv(t)
		spec := env.getSpec(t, adminUser(), "web")
		spec.Image = "nginx:9.99"
		res := env.apply(t, adminUser(), "web", spec, nil)
		require.Equal(t, http.StatusUnprocessableEntity, res.Code, string(res.Raw))
		assert.Equal(t, "failed", res.str("status"))
		assert.Contains(t, res.str("error"), "No such image")
		assert.Equal(t, []string{"create web-lh-new-<ts>"}, env.fd.calls(), "nothing was stopped, renamed or removed")
		assert.True(t, env.fd.byName("web").State.Running)
		assert.NotNil(t, res.finding("image_missing"), "the plan had warned about it")
	})
}

func TestApply_StoppedContainersStayStopped(t *testing.T) {
	env := newEditorEnv(t)
	env.fd.byName("web").State = &container.State{Status: container.StateExited}
	res := env.apply(t, adminUser(), "web", addLabel(env.getSpec(t, adminUser(), "web"), "a", "b"), nil)
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.Equal(t, []string{
		"create web-lh-new-<ts>",
		"connect backend web-lh-new-<ts>",
		"rename web -> web-lh-old-<ts>",
		"rename web-lh-new-<ts> -> web",
		"remove web-lh-old-<ts>",
	}, env.fd.calls(), "no stop, no start, no health gate")
	assert.Equal(t, container.StateCreated, env.fd.byName("web").State.Status)
	assert.NotNil(t, res.finding("not_running"))
}

func TestApply_KeepOldLeavesTheReplacedContainerStoppedAndInert(t *testing.T) {
	env := newEditorEnv(t)
	res := env.apply(t, adminUser(), "web", addLabel(env.getSpec(t, adminUser(), "web"), "a", "b"), map[string]interface{}{"keep_old": true})
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	calls := env.fd.calls()
	assert.Equal(t, "update web-lh-old-<ts>", calls[len(calls)-1], "its restart policy is switched off so a daemon restart cannot revive it")
	assert.NotContains(t, strings.Join(calls, "\n"), "remove")
	require.Len(t, env.fd.updates, 1)
	assert.Equal(t, container.RestartPolicyDisabled, env.fd.updates[0].Req.RestartPolicy.Name)
	assert.Contains(t, res.str("result", "data", "previous_name"), "web-lh-old-")
	assert.Len(t, env.fd.names(), 4)
}

func TestApply_AnOldContainerThatCannotBeRemovedIsAWarningNotAFailure(t *testing.T) {
	env := newEditorEnv(t)
	env.fd.failOn["remove web-lh-old-<ts>"] = 500
	res := env.apply(t, adminUser(), "web", addLabel(env.getSpec(t, adminUser(), "web"), "a", "b"), nil)
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	warnings, _ := res.dig("result", "data", "warnings").([]interface{})
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "could not be removed")
}

func TestApply_VolumesAreNeverRemoved(t *testing.T) {
	env := newEditorEnv(t)
	env.apply(t, adminUser(), "web", addLabel(env.getSpec(t, adminUser(), "web"), "a", "b"), nil)
	assert.NotContains(t, strings.Join(env.fd.calls(), "\n"), "+volumes")
}

func TestApply_StopTimeout(t *testing.T) {
	env := newEditorEnv(t)
	res := env.apply(t, adminUser(), "web", addLabel(env.getSpec(t, adminUser(), "web"), "a", "b"), map[string]interface{}{"stop_timeout": 5})
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.Contains(t, env.fd.calls(), "stop web t=5")

	env = newEditorEnv(t)
	db2 := env.fd.byName("db")
	spec := env.getSpec(t, adminUser(), "db")
	spec.Labels["a"] = "b"
	res = env.apply(t, adminUser(), "db", spec, nil)
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.Contains(t, env.fd.calls(), "stop db t=30", "the default grace period is 30 seconds when the container sets none")
	assert.NotEqual(t, db2.ID, env.fd.byName("db").ID)
}

func TestApply_InPlaceUpdatesLimitsWithoutRestarting(t *testing.T) {
	env := newEditorEnv(t)
	oldID := env.webID(t)
	spec := env.getSpec(t, adminUser(), "web")
	spec.Memory, spec.MemorySwap = 1<<30, 2<<30
	spec.RestartPolicy, spec.RestartMaxRetries = "always", 0

	plan := env.plan(t, adminUser(), "web", spec, nil)
	require.Equal(t, http.StatusOK, plan.Code, string(plan.Raw))
	assert.Equal(t, true, plan.dig("in_place_ok"))
	assert.Equal(t, false, plan.dig("recreate_required"))

	res := env.apply(t, adminUser(), "web", spec, nil)
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.Equal(t, "in_place", res.str("result", "data", "mode"))
	assert.Equal(t, []string{"update web"}, env.fd.calls(), "no create, no stop")
	require.Len(t, env.fd.updates, 1)
	up := env.fd.updates[0].Req
	assert.EqualValues(t, 1<<30, up.Memory)
	assert.EqualValues(t, 2<<30, up.MemorySwap)
	assert.Zero(t, up.CPUShares, "settings that did not change are left alone")
	assert.Equal(t, container.RestartPolicyAlways, up.RestartPolicy.Name)
	assert.Equal(t, oldID, env.fd.byName("web").ID)
	assert.EqualValues(t, 2, countSpecRevisions("web"), "an in-place change is history too")

	// Forcing a recreate for the same change.
	env2 := newEditorEnv(t)
	res = env2.apply(t, adminUser(), "web", spec, map[string]interface{}{"mode": "recreate"})
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.Equal(t, "recreate", res.str("result", "data", "mode"))
	assert.Contains(t, env2.fd.calls()[0], "create")
}

func TestApply_RemovingALimitNeedsARecreate(t *testing.T) {
	env := newEditorEnv(t)
	spec := env.getSpec(t, adminUser(), "web")
	spec.Memory, spec.MemorySwap = 0, 0
	plan := env.plan(t, adminUser(), "web", spec, nil)
	require.Equal(t, http.StatusOK, plan.Code, string(plan.Raw))
	assert.Equal(t, false, plan.dig("in_place_ok"), "docker update reads zero as 'unchanged', so it cannot remove a limit")
	assert.Equal(t, true, plan.dig("recreate_required"))

	res := env.apply(t, adminUser(), "web", spec, nil)
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.Zero(t, env.fd.creates[0].Req.HostConfig.Memory, "the limit is really gone, not inherited from the old container")
	assert.Empty(t, env.fd.updates)
}

func TestApply_ReplayedRequestsDoNothing(t *testing.T) {
	env := newEditorEnv(t)
	spec := addLabel(env.getSpec(t, adminUser(), "web"), "a", "b")
	first := env.apply(t, adminUser(), "web", spec, nil)
	require.Equal(t, http.StatusOK, first.Code, string(first.Raw))
	calls := len(env.fd.calls())

	second := env.apply(t, adminUser(), "web", spec, nil)
	require.Equal(t, http.StatusOK, second.Code, string(second.Raw))
	assert.Equal(t, "noop", second.str("status"), "the same change twice is applied once")
	assert.Len(t, env.fd.calls(), calls)

	// A recreate with no changes is only done when asked for.
	forced := env.apply(t, adminUser(), "web", spec, map[string]interface{}{"mode": "recreate"})
	require.Equal(t, http.StatusOK, forced.Code, string(forced.Raw))
	assert.Greater(t, len(env.fd.calls()), calls)
	assert.EqualValues(t, 2, countSpecRevisions("web"), "an identity recreate is not a history entry")
}

func TestApply_ASecondEditOfTheSameContainerIsRefusedWhileOneRuns(t *testing.T) {
	env := newEditorEnv(t)
	release, ok := tryLockEdit(env.webID(t))
	require.True(t, ok)
	defer release()
	res := env.apply(t, adminUser(), "web", addLabel(env.getSpec(t, adminUser(), "web"), "a", "b"), nil)
	assert.Equal(t, http.StatusConflict, res.Code, string(res.Raw))
	assert.Contains(t, res.str("error"), "already in progress")
	assert.Empty(t, env.fd.calls())
}

func TestApply_RefusesWhatItCannotRecreateSafely(t *testing.T) {
	anonymous := container.MountPoint{Type: "volume", Name: strings.Repeat("ab", 32), Destination: "/scratch"}
	tests := []struct {
		name   string
		mutate func(c *container.InspectResponse)
		code   string
	}{
		{"legacy links", func(c *container.InspectResponse) { c.HostConfig.Links = []string{"db:database"} }, "links"},
		{"volumes from another container", func(c *container.InspectResponse) { c.HostConfig.VolumesFrom = []string{"db"} }, "volumes_from"},
		{"another container's network", func(c *container.InspectResponse) { c.HostConfig.NetworkMode = "container:db" }, "shared_namespace"},
		{"another container's pid namespace", func(c *container.InspectResponse) { c.HostConfig.PidMode = "container:db" }, "shared_namespace"},
		{"anonymous volumes", func(c *container.InspectResponse) { c.Mounts = append(c.Mounts, anonymous) }, "anonymous_volumes"},
		{"a compose project", func(c *container.InspectResponse) { c.Config.Labels["com.docker.compose.project"] = "shop" }, "compose_managed"},
		{"a swarm service", func(c *container.InspectResponse) { c.Config.Labels["com.docker.swarm.service.id"] = "svc" }, "swarm_managed"},
		{"auto-remove", func(c *container.InspectResponse) { c.HostConfig.AutoRemove = true }, "auto_remove"},
		{"a paused container", func(c *container.InspectResponse) {
			c.State = &container.State{Status: container.StatePaused, Running: true}
		}, "bad_state"},
		{"a mount the editor cannot represent", func(c *container.InspectResponse) {
			c.HostConfig.Binds = nil
			c.HostConfig.Mounts = append(c.HostConfig.Mounts, mountImage("img", "/i"))
		}, "unsupported_setting"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newEditorEnv(t)
			tc.mutate(env.fd.byName("web"))
			spec := env.getSpec(t, adminUser(), "web")
			spec.Labels["touch"] = "1"

			res := env.apply(t, adminUser(), "web", spec, nil)
			assert.Equal(t, http.StatusConflict, res.Code, string(res.Raw))
			assert.Equal(t, "blocked", res.str("status"))
			f := res.finding(tc.code)
			require.NotNil(t, f, "findings: %v", res.findingCodes())
			assert.NotEmpty(t, f["message"], "the refusal is explained")
			assert.Empty(t, env.fd.calls(), "nothing may be touched")
			audits := auditRows(t, "OP:container.recreate")
			require.Len(t, audits, 1)
			assert.Equal(t, "Blocked", audits[0].Status)
		})
	}
}

func TestApply_BlockersDoNotStopInPlaceUpdates(t *testing.T) {
	env := newEditorEnv(t)
	env.fd.byName("web").HostConfig.Links = []string{"db:database"}
	spec := env.getSpec(t, adminUser(), "web")
	spec.Memory, spec.MemorySwap = 1<<30, 2<<30
	res := env.apply(t, adminUser(), "web", spec, nil)
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.Equal(t, []string{"update web"}, env.fd.calls(), "links only matter when the container is replaced")
}

func TestApply_AnonymousVolumesNeedExplicitConfirmationAndAreNeverDeleted(t *testing.T) {
	env := newEditorEnv(t)
	web := env.fd.byName("web")
	web.Mounts = append(web.Mounts, container.MountPoint{Type: "volume", Name: strings.Repeat("cd", 32), Destination: "/scratch"})
	web.Config.Volumes = map[string]struct{}{"/scratch": {}}
	spec := addLabel(env.getSpec(t, adminUser(), "web"), "a", "b")

	refused := env.apply(t, starterUser(), "web", spec, nil)
	assert.Equal(t, http.StatusConflict, refused.Code, string(refused.Raw))
	assert.Contains(t, refused.finding("anonymous_volumes")["message"], "/scratch")
	assert.Empty(t, env.fd.calls())

	accepted := env.apply(t, starterUser(), "web", spec, map[string]interface{}{"accept_anonymous_volume_loss": true})
	require.Equal(t, http.StatusOK, accepted.Code, string(accepted.Raw))
	assert.NotContains(t, strings.Join(env.fd.calls(), "\n"), "+volumes", "the old data stays on the host, unattached")
	assert.Contains(t, env.fd.creates[0].Req.Config.Volumes, "/scratch", "the new container gets a fresh volume at the same path")
}

func TestApply_ComposeManagedContainersNeedAnAdministratorsOverride(t *testing.T) {
	env := newEditorEnv(t)
	env.fd.byName("web").Config.Labels["com.docker.compose.project"] = "shop"
	spec := addLabel(env.getSpec(t, adminUser(), "web"), "a", "b")

	blocked := env.apply(t, adminUser(), "web", spec, nil)
	assert.Equal(t, http.StatusConflict, blocked.Code)
	assert.Contains(t, blocked.finding("compose_managed")["message"], "managed by compose project shop; edit the stack instead")
	assert.Equal(t, true, blocked.finding("compose_managed")["overridable"])

	nonAdmin := env.apply(t, starterUser(), "web", spec, map[string]interface{}{"force": true})
	assert.Equal(t, http.StatusConflict, nonAdmin.Code, "force is an administrator's tool")
	assert.Empty(t, env.fd.calls())

	forced := env.apply(t, adminUser(), "web", spec, map[string]interface{}{"force": true})
	assert.Equal(t, http.StatusOK, forced.Code, string(forced.Raw))
}

func TestApply_PreflightBlocksWhatWouldFailAnyway(t *testing.T) {
	t.Run("a host port another container publishes", func(t *testing.T) {
		env := newEditorEnv(t)
		db2 := env.fd.byName("db")
		db2.HostConfig.PortBindings = portMap("5432/tcp", "", "5432")
		db2.Config.ExposedPorts = nil
		spec := env.getSpec(t, adminUser(), "web")
		spec.Ports = append(spec.Ports, PortMapping{ContainerPort: 5432, Protocol: "tcp", HostPort: 5432})

		res := env.apply(t, adminUser(), "web", spec, nil)
		assert.Equal(t, http.StatusConflict, res.Code, string(res.Raw))
		assert.Contains(t, res.finding("port_conflict")["message"], "container db", "an administrator is told who holds the port")
		assert.Empty(t, env.fd.calls())
	})
	t.Run("a restricted user is not told which hidden container holds it", func(t *testing.T) {
		env := newEditorEnv(t)
		db2 := env.fd.byName("db")
		db2.HostConfig.PortBindings = portMap("5432/tcp", "", "5432")
		spec := env.getSpec(t, starterUser(), "web")
		spec.Ports = append(spec.Ports, PortMapping{ContainerPort: 5432, Protocol: "tcp", HostPort: 5432})
		res := env.plan(t, starterUser(), "web", spec, nil)
		require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
		msg, _ := res.finding("port_conflict")["message"].(string)
		assert.Contains(t, msg, "another container")
		assert.NotContains(t, msg, "db")
		assert.NotContains(t, string(res.Raw), "postgres")
	})
	t.Run("a stopped container does not hold its ports", func(t *testing.T) {
		env := newEditorEnv(t)
		db2 := env.fd.byName("db")
		db2.HostConfig.PortBindings = portMap("5432/tcp", "", "5432")
		db2.State = &container.State{Status: container.StateExited}
		spec := env.getSpec(t, adminUser(), "web")
		spec.Ports = append(spec.Ports, PortMapping{ContainerPort: 5432, Protocol: "tcp", HostPort: 5432})
		res := env.plan(t, adminUser(), "web", spec, nil)
		assert.Nil(t, res.finding("port_conflict"))
	})
	t.Run("the container's own ports are not a conflict", func(t *testing.T) {
		env := newEditorEnv(t)
		res := env.plan(t, adminUser(), "web", addLabel(env.getSpec(t, adminUser(), "web"), "a", "b"), nil)
		assert.Nil(t, res.finding("port_conflict"))
	})
	t.Run("a network that does not exist", func(t *testing.T) {
		env := newEditorEnv(t)
		spec := env.getSpec(t, adminUser(), "web")
		spec.Networks = append(spec.Networks, NetworkAttachment{Name: "ghost-net"})
		res := env.apply(t, adminUser(), "web", spec, nil)
		assert.Equal(t, http.StatusConflict, res.Code, string(res.Raw))
		assert.Contains(t, res.finding("network_missing")["message"], "ghost-net")
		assert.Empty(t, env.fd.calls())
	})
	t.Run("a name that is taken", func(t *testing.T) {
		env := newEditorEnv(t)
		spec := env.getSpec(t, adminUser(), "web")
		spec.Name = "db"
		res := env.apply(t, adminUser(), "web", spec, nil)
		assert.Equal(t, http.StatusConflict, res.Code, string(res.Raw))
		assert.NotNil(t, res.finding("name_conflict"))
		assert.Empty(t, env.fd.calls())
	})
}

func TestApply_ARenameInTheSpecMovesTheNameAndTheHistory(t *testing.T) {
	env := newEditorEnv(t)
	_, err := saveSpecRevision("web", revisionApply, "older", mcpAdmin, "admin", baseSpec(), nil)
	require.NoError(t, err)
	spec := env.getSpec(t, adminUser(), "web")
	spec.Name = "shop-web"

	res := env.apply(t, adminUser(), "web", spec, nil)
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.Contains(t, env.fd.calls(), "rename web-lh-new-<ts> -> shop-web")
	assert.ElementsMatch(t, []string{"shop-web", "db", "lighthouse"}, env.fd.names())
	assert.EqualValues(t, 0, countSpecRevisions("web"))
	assert.EqualValues(t, 2, countSpecRevisions("shop-web"), "the earlier revision followed the container; the first edit started a new history only if there was none")
	assert.NotNil(t, res.finding("renamed"))
}
