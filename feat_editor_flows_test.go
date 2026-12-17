package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func addEditorUser(t *testing.T, id int, name, pattern string) *UserClaims {
	t.Helper()
	require.NoError(t, db.GormDB.Create(&db.User{ID: uint(id), Username: name, Email: name + "@t", IsActive: true, CanStart: true, IsRestrictedAccess: true, AllowedContainers: pattern}).Error)
	patternGeneration.Add(1)
	return &UserClaims{ID: id, Username: name}
}

// ─── plan ────────────────────────────────────────────────────────────────────

func TestPlan_ReportsChangesFlagsAndFindingsWithoutTouchingDocker(t *testing.T) {
	env := newEditorEnv(t)
	spec := env.getSpec(t, adminUser(), "web")
	spec.Image = "postgres:16"
	spec.Env = append(spec.Env, EnvVar{Key: "TEMPLATE", Value: "${MISSING}-x"})
	spec.Mounts = append(spec.Mounts, MountSpec{Type: "bind", Source: "/srv/new", Target: "/new"})
	spec.Healthcheck.Interval = "2m"
	spec.Privileged = true

	res := env.plan(t, adminUser(), "web", spec, nil)
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.ElementsMatch(t, []string{"image", "env.TEMPLATE", "mounts./new", "healthcheck.interval", "privileged"}, res.changePaths())
	assert.Equal(t, true, res.dig("recreate_required"))
	assert.Equal(t, false, res.dig("in_place_ok"))
	assert.ElementsMatch(t, []string{"command_pinned", "env_placeholder", "bind_unverifiable", "health_timeout", "dangerous_setting", "recreate_plan"}[:5], res.findingCodes()[:5])

	for code, severity := range map[string]string{
		"command_pinned": SeverityWarn, "env_placeholder": SeverityWarn, "bind_unverifiable": SeverityInfo,
		"health_timeout": SeverityWarn, "dangerous_setting": SeverityWarn,
	} {
		f := res.finding(code)
		require.NotNil(t, f, "%s in %v", code, res.findingCodes())
		assert.Equal(t, severity, f["severity"], code)
	}
	assert.Contains(t, res.finding("env_placeholder")["message"], "${MISSING}")
	for _, c := range res.JSON["changes"].([]interface{}) {
		m := c.(map[string]interface{})
		if m["path"] == "privileged" {
			assert.Equal(t, "high", m["risk"])
		}
	}
	assert.Empty(t, env.fd.calls(), "planning only reads")
}

func TestPlan_Flags(t *testing.T) {
	env := newEditorEnv(t)
	base := env.getSpec(t, adminUser(), "web")

	none := env.plan(t, adminUser(), "web", base, nil)
	require.Equal(t, http.StatusOK, none.Code)
	assert.Equal(t, []interface{}{}, none.JSON["changes"], "no changes is [] and never null")
	assert.Equal(t, false, none.dig("recreate_required"))
	assert.Equal(t, false, none.dig("in_place_ok"))
	assert.Equal(t, []interface{}{}, none.JSON["findings"])

	forced := env.plan(t, adminUser(), "web", base, map[string]interface{}{"mode": "recreate"})
	assert.Equal(t, true, forced.dig("recreate_required"))

	limits := base
	limits.Memory, limits.MemorySwap = 1<<30, 2<<30
	assert.Equal(t, true, env.plan(t, adminUser(), "web", limits, nil).dig("in_place_ok"))

	missing := base
	missing.Image = "nginx:9.99"
	res := env.plan(t, adminUser(), "web", missing, nil)
	assert.Equal(t, SeverityWarn, res.finding("image_missing")["severity"], "a missing image is a warning: the create step reports it")

	env.fd.byName("web").State = &container.State{Status: container.StateExited}
	stopped := env.plan(t, adminUser(), "web", addLabel(base, "a", "b"), nil)
	assert.NotNil(t, stopped.finding("not_running"))
}

func TestPlan_ChecksStaySilentWhenTheyCannotRun(t *testing.T) {
	env := newEditorEnv(t)
	env.fd.listFails = true
	res := env.plan(t, adminUser(), "web", addLabel(env.getSpec(t, adminUser(), "web"), "a", "b"), nil)
	require.Equal(t, http.StatusOK, res.Code)
	f := res.finding("check_skipped")
	require.NotNil(t, f, "a check that could not run is said so; its absence never reads as 'all clear'")
	assert.Equal(t, SeverityWarn, f["severity"])
}

func TestPlan_AndApply_RejectMalformedRequests(t *testing.T) {
	env := newEditorEnv(t)
	good := specJSON(t, env.getSpec(t, adminUser(), "web"), nil)
	for name, h := range map[string]func(string) editorResp{
		"plan": func(body string) editorResp {
			return callEditor(t, handlePOSTContainerSpecPlan(env.cli), http.MethodPost, "/", body, adminUser(), "web")
		},
		"apply": func(body string) editorResp {
			return callEditor(t, handlePOSTContainerSpecApply(env.cli), http.MethodPost, "/", body, adminUser(), "web")
		},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, http.StatusBadRequest, h(`{`).Code, "broken JSON")
			assert.Equal(t, http.StatusBadRequest, h(``).Code, "empty body")
			assert.Equal(t, http.StatusBadRequest, h(`[]`).Code)
			assert.Equal(t, http.StatusBadRequest, h(`{"spec":{"image":"nginx","cpus":2}}`).Code, "an unknown setting is an error, never silently dropped")
			assert.Equal(t, http.StatusBadRequest, h(`{"spec":{"image":"nginx"},"mode":"turbo"}`).Code)
			assert.Equal(t, http.StatusBadRequest, h(`{"spec":{"image":"nginx"},"health_timeout":0}`).Code)
			assert.Equal(t, http.StatusBadRequest, h(`{"spec":{"image":"nginx"},"health_timeout":99999}`).Code)
			assert.Equal(t, http.StatusBadRequest, h(`{"spec":{"image":"nginx"},"stop_timeout":-1}`).Code)
			assert.Equal(t, http.StatusBadRequest, h(good+` {"extra":1}`).Code, "data after the document")
			assert.Equal(t, http.StatusBadRequest, h(`{"spec":{"image":"nginx; rm -rf /"}}`).Code)

			bad := h(`{"spec":{"image":"nginx","ports":[{"container_port":0}]}}`)
			assert.Equal(t, http.StatusBadRequest, bad.Code)
			assert.Equal(t, "ports[0].container_port", bad.str("field"), "the form can point at the field")

			huge := `{"spec":{"image":"nginx","labels":{"k":"` + strings.Repeat("a", maxSpecBytes+10) + `"}}}`
			assert.Equal(t, http.StatusRequestEntityTooLarge, h(huge).Code, "request bodies are capped")
		})
	}
	assert.Empty(t, env.fd.calls())
}

func TestPlan_Permissions(t *testing.T) {
	env := newEditorEnv(t)
	spec := env.getSpec(t, adminUser(), "web")
	assert.Equal(t, http.StatusUnauthorized, env.plan(t, nil, "web", spec, nil).Code)
	assert.Equal(t, http.StatusForbidden, env.plan(t, observerUser(), "web", spec, nil).Code)
	assert.Equal(t, http.StatusForbidden, env.plan(t, starterUser(), "db", spec, nil).Code, "a hidden container")
	assert.Equal(t, http.StatusNotFound, env.plan(t, starterUser(), "lighthouse", spec, nil).Code)
	assert.Equal(t, http.StatusNotFound, env.plan(t, adminUser(), "ghost", spec, nil).Code)
	assert.Equal(t, http.StatusBadRequest, env.plan(t, adminUser(), "../etc", spec, nil).Code)
	platform := env.plan(t, adminUser(), "lighthouse", spec, nil)
	assert.Equal(t, http.StatusForbidden, platform.Code, "even an administrator cannot plan an edit of the platform container")
	assert.Contains(t, platform.str("error"), "platform")
	assert.Equal(t, http.StatusOK, env.plan(t, starterUser(), "web", spec, nil).Code)
}

// ─── dangerous settings ──────────────────────────────────────────────────────

var dangerousEdits = map[string]func(*ContainerSpec){
	"privileged mode":                     func(s *ContainerSpec) { s.Privileged = true },
	"a capability beyond the default set": func(s *ContainerSpec) { s.CapAdd = append(s.CapAdd, "SYS_ADMIN") },
	"all capabilities":                    func(s *ContainerSpec) { s.CapAdd = []string{"ALL"} },
	"the host network":                    func(s *ContainerSpec) { s.NetworkMode, s.Networks = "host", nil },
	"the host pid namespace":              func(s *ContainerSpec) { s.PidMode = "host" },
	"the host ipc namespace":              func(s *ContainerSpec) { s.IpcMode = "host" },
	"the docker socket": func(s *ContainerSpec) {
		s.Mounts = append(s.Mounts, MountSpec{Type: "bind", Source: "/var/run/docker.sock", Target: "/var/run/docker.sock"})
	},
	"the host root": func(s *ContainerSpec) {
		s.Mounts = append(s.Mounts, MountSpec{Type: "bind", Source: "/", Target: "/host"})
	},
	"another device": func(s *ContainerSpec) {
		s.Devices = append(s.Devices, DeviceSpec{HostPath: "/dev/sda", ContainerPath: "/dev/sda", Permissions: "rwm"})
	},
	"a changed device mapping": func(s *ContainerSpec) { s.Devices[0].Permissions = "r" },
	"an unconfined profile":    func(s *ContainerSpec) { s.SecurityOpt = append(s.SecurityOpt, "seccomp=unconfined") },
}

func TestDangerousSettings_OnlyAdministratorsMayIntroduceOrChangeThem(t *testing.T) {
	for name, edit := range dangerousEdits {
		t.Run(name, func(t *testing.T) {
			env := newEditorEnv(t)
			spec := env.getSpec(t, starterUser(), "web")
			edit(&spec)

			plan := env.plan(t, starterUser(), "web", spec, nil)
			assert.Equal(t, http.StatusForbidden, plan.Code, string(plan.Raw))
			assert.Contains(t, plan.str("error"), "Only an administrator")
			assert.NotEmpty(t, plan.JSON["dangerous"], "the reason is listed")

			res := env.apply(t, starterUser(), "web", spec, nil)
			assert.Equal(t, http.StatusForbidden, res.Code, string(res.Raw))
			assert.Contains(t, res.str("error"), "Only an administrator")
			assert.Empty(t, env.fd.calls(), "nothing reaches Docker")
			audits := auditRows(t, "OP:container.recreate")
			require.Len(t, audits, 1)
			assert.Equal(t, "Forbidden", audits[0].Status)
			assert.Equal(t, uint(mcpStarter), audits[0].UserID)

			// The administrator may, and sees the risk in the diff.
			adminPlan := env.plan(t, adminUser(), "web", spec, nil)
			require.Equal(t, http.StatusOK, adminPlan.Code, string(adminPlan.Raw))
			high := 0
			for _, c := range adminPlan.JSON["changes"].([]interface{}) {
				if c.(map[string]interface{})["risk"] == "high" {
					high++
				}
			}
			assert.GreaterOrEqual(t, high, 1, "marked risk: high in the diff")
			assert.NotNil(t, adminPlan.finding("dangerous_setting"))
		})
	}
}

func TestDangerousSettings_AnAdministratorsChangeGoesThrough(t *testing.T) {
	env := newEditorEnv(t)
	require.NoError(t, SetFeatureSetting(policySettingAdminExempt, "true"))
	spec := env.getSpec(t, adminUser(), "web")
	spec.Privileged = true
	res := env.apply(t, adminUser(), "web", spec, nil)
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.True(t, env.fd.creates[0].Req.HostConfig.Privileged)
}

func TestDangerousSettings_ExistingOnesDoNotBlockUnrelatedEdits(t *testing.T) {
	env := newEditorEnv(t)
	// web already has the /dev/fuse device and the starter may still edit it.
	spec := addLabel(env.getSpec(t, starterUser(), "web"), "owner", "starter")
	res := env.apply(t, starterUser(), "web", spec, nil)
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.Equal(t, []container.DeviceMapping{{PathOnHost: "/dev/fuse", PathInContainer: "/dev/fuse", CgroupPermissions: "rwm"}}, env.fd.creates[0].Req.HostConfig.Devices)

	// Removing a dangerous setting is always allowed.
	next := env.getSpec(t, starterUser(), "web")
	next.Devices = nil
	res = env.apply(t, starterUser(), "web", next, nil)
	assert.Equal(t, http.StatusOK, res.Code, string(res.Raw))
}

// ─── authorization of apply ──────────────────────────────────────────────────

func TestApply_Authorization(t *testing.T) {
	env := newEditorEnv(t)
	spec := env.getSpec(t, adminUser(), "web")
	spec = addLabel(spec, "a", "b")

	assert.Equal(t, http.StatusUnauthorized, env.apply(t, nil, "web", spec, nil).Code)
	assert.Equal(t, http.StatusForbidden, env.apply(t, observerUser(), "web", spec, nil).Code, "no right to start containers")
	assert.Equal(t, http.StatusForbidden, env.apply(t, &UserClaims{ID: mcpDeactivated, Username: "gone", IsAdmin: true}, "web", spec, nil).Code)
	assert.Equal(t, http.StatusForbidden, env.apply(t, &UserClaims{ID: mcpUnknown, Username: "ghost", IsAdmin: true}, "web", spec, nil).Code)
	assert.Equal(t, http.StatusForbidden, env.apply(t, starterUser(), "db", spec, nil).Code, "a hidden container")
	assert.Equal(t, http.StatusNotFound, env.apply(t, starterUser(), "lighthouse", spec, nil).Code, "the platform container does not exist for a non-admin")
	assert.Equal(t, http.StatusNotFound, env.apply(t, adminUser(), "ghost", spec, nil).Code)
	assert.Equal(t, http.StatusBadRequest, env.apply(t, adminUser(), "../etc", spec, nil).Code)
	platform := env.apply(t, adminUser(), "lighthouse", spec, nil)
	assert.Equal(t, http.StatusForbidden, platform.Code, "an administrator may not edit the platform container")
	assert.Contains(t, platform.str("error"), "platform container")
	assert.Empty(t, env.fd.calls(), "none of this reached Docker")

	denied := auditRows(t, "OP:container.recreate")
	require.NotEmpty(t, denied)
	for _, a := range denied {
		assert.Equal(t, "Forbidden", a.Status)
	}

	// The permission is the live one, not the token's claim.
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("can_start", false).Error)
	assert.Equal(t, http.StatusForbidden, env.apply(t, &UserClaims{ID: mcpStarter, Username: "starter", CanStart: true}, "web", spec, nil).Code)
}

func TestApply_TheServerToggleBindsNonAdministratorsOnly(t *testing.T) {
	env := newEditorEnv(t)
	CanStart = false
	spec := addLabel(env.getSpec(t, adminUser(), "web"), "a", "b")
	res := env.apply(t, starterUser(), "web", spec, nil)
	assert.Equal(t, http.StatusForbidden, res.Code)
	assert.Contains(t, res.str("error"), "disabled on this server")
	assert.Empty(t, env.fd.calls())
	assert.Equal(t, http.StatusOK, env.apply(t, adminUser(), "web", spec, nil).Code, "administrators bypass the toggle, as everywhere else")
}

func TestApply_ANewNameMustStayWithinWhatTheCallerMayManage(t *testing.T) {
	env := newEditorEnv(t)
	webteam := addEditorUser(t, 701, "webteam", "^web.*$")
	excludedContainerNames = []string{"hidden-svc"}

	rename := func(claims *UserClaims, name string) editorResp {
		spec := env.getSpec(t, claims, "web")
		spec.Name = name
		return env.apply(t, claims, "web", spec, nil)
	}
	assert.Equal(t, http.StatusForbidden, rename(starterUser(), "elsewhere").Code, "a name outside the caller's pattern")
	assert.Equal(t, http.StatusForbidden, rename(webteam, "lighthouse").Code, "the platform's name is reserved")
	assert.Equal(t, http.StatusForbidden, rename(webteam, "Lighthouse").Code, "whatever the case")
	assert.Equal(t, http.StatusForbidden, rename(webteam, "hidden-svc").Code, "a name that hides a container from everyone else")
	assert.Equal(t, http.StatusBadRequest, rename(webteam, "web ../x").Code)
	assert.Empty(t, env.fd.calls())
	assert.Equal(t, http.StatusForbidden, rename(adminUser(), "lighthouse").Code, "not even an administrator takes the platform's name")
	assert.Equal(t, http.StatusOK, rename(webteam, "web-v2").Code)
}

// ─── history and revert ──────────────────────────────────────────────────────

func historyOf(t *testing.T, env *editorEnv, claims *UserClaims) []map[string]interface{} {
	t.Helper()
	res := callEditor(t, handleGETContainerSpecHistory(env.cli), http.MethodGet, "/", "", claims, "web")
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	var out []map[string]interface{}
	for _, r := range res.List {
		out = append(out, r.(map[string]interface{}))
	}
	return out
}

func revertBody(t *testing.T, fields map[string]interface{}) string {
	b, err := json.Marshal(fields)
	require.NoError(t, err)
	return string(b)
}

func TestHistoryAndRevert(t *testing.T) {
	env := newEditorEnv(t)

	a := addLabel(env.getSpec(t, adminUser(), "web"), "owner", "me")
	require.Equal(t, http.StatusOK, env.apply(t, adminUser(), "web", a, map[string]interface{}{"note": "label it"}).Code)
	b := env.getSpec(t, adminUser(), "web")
	for i := range b.Env {
		if b.Env[i].Key == "LOG_LEVEL" {
			b.Env[i].Value = "debug"
		}
	}
	require.Equal(t, http.StatusOK, env.apply(t, adminUser(), "web", b, map[string]interface{}{"note": "more logs"}).Code)

	history := historyOf(t, env, starterUser())
	require.Len(t, history, 3)
	assert.Equal(t, []interface{}{"apply", "apply", "initial"}, []interface{}{history[0]["kind"], history[1]["kind"], history[2]["kind"]})
	assert.Equal(t, "more logs", history[0]["note"])
	assert.Equal(t, "admin", history[0]["actor_name"])
	assert.NotContains(t, string(mustJSON(t, history)), "hunter2", "history never shows a spec, let alone a secret")
	assert.NotContains(t, string(mustJSON(t, history)), "spec")
	initialID := uint64(history[2]["id"].(float64))

	callsBefore := len(env.fd.calls())
	dry := callEditor(t, handlePOSTContainerSpecRevert(env.cli), http.MethodPost, "/", revertBody(t, map[string]interface{}{"revision_id": initialID, "dry_run": true}), adminUser(), "web")
	require.Equal(t, http.StatusOK, dry.Code, string(dry.Raw))
	assert.ElementsMatch(t, []string{"labels.owner", "env.LOG_LEVEL"}, dry.changePaths(), "the preview shows what restoring would undo")
	assert.Len(t, env.fd.calls(), callsBefore, "a preview changes nothing")

	res := callEditor(t, handlePOSTContainerSpecRevert(env.cli), http.MethodPost, "/", revertBody(t, map[string]interface{}{"revision_id": initialID, "note": "back to normal"}), starterUser(), "web")
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.Equal(t, "applied", res.str("status"))

	restored := env.getSpec(t, adminUser(), "web")
	assert.NotContains(t, restored.Labels, "owner")
	assert.Equal(t, "info", envMap(restored.Env)["LOG_LEVEL"])
	assert.Contains(t, env.fd.byName("web").Config.Env, "DB_PASSWORD=hunter2", "secrets come back with the revision")

	history = historyOf(t, env, adminUser())
	require.Len(t, history, 4)
	assert.Equal(t, "revert", history[0]["kind"])
	assert.Contains(t, history[0]["note"], "Revert to revision #"+strconv.FormatUint(initialID, 10))
	assert.Contains(t, history[0]["note"], "back to normal")
	assert.Equal(t, "starter", history[0]["actor_name"])
	audits := auditRows(t, "OP:container.recreate")
	assert.Contains(t, audits[len(audits)-1].Message, "Revert to revision")
}

func mustJSON(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func TestRevert_RejectsBadAndForeignRevisions(t *testing.T) {
	env := newEditorEnv(t)
	foreign, err := saveSpecRevision("db", revisionApply, "db's", mcpAdmin, "admin", env.getSpec(t, adminUser(), "db"), nil)
	require.NoError(t, err)
	own, err := saveSpecRevision("web", revisionApply, "web's", mcpAdmin, "admin", baseSpec(), nil)
	require.NoError(t, err)
	revert := func(claims *UserClaims, body string) editorResp {
		return callEditor(t, handlePOSTContainerSpecRevert(env.cli), http.MethodPost, "/", body, claims, "web")
	}

	assert.Equal(t, http.StatusNotFound, revert(adminUser(), revertBody(t, map[string]interface{}{"revision_id": foreign})).Code,
		"another container's revision is reported as missing, not as forbidden")
	assert.Equal(t, http.StatusNotFound, revert(adminUser(), `{"revision_id":999999}`).Code)
	assert.Equal(t, http.StatusBadRequest, revert(adminUser(), `{"revision_id":0}`).Code)
	assert.Equal(t, http.StatusBadRequest, revert(adminUser(), `{}`).Code)
	assert.Equal(t, http.StatusBadRequest, revert(adminUser(), `{"revision_id":"1 OR 1=1"}`).Code, "ids are numbers")
	assert.Equal(t, http.StatusBadRequest, revert(adminUser(), `{"revision_id":-1}`).Code)
	assert.Equal(t, http.StatusBadRequest, revert(adminUser(), `{"revision_id":99999999999}`).Code)
	assert.Equal(t, http.StatusBadRequest, revert(adminUser(), `{"revision_id":1,"extra":true}`).Code)
	assert.Equal(t, http.StatusUnauthorized, revert(nil, revertBody(t, map[string]interface{}{"revision_id": own})).Code)
	assert.Equal(t, http.StatusForbidden, revert(observerUser(), revertBody(t, map[string]interface{}{"revision_id": own})).Code)
	hidden := callEditor(t, handlePOSTContainerSpecRevert(env.cli), http.MethodPost, "/", revertBody(t, map[string]interface{}{"revision_id": foreign}), starterUser(), "db")
	assert.Equal(t, http.StatusForbidden, hidden.Code)
	assert.Empty(t, env.fd.calls())
}

func TestRevert_CannotSmuggleInDangerousSettingsForANonAdministrator(t *testing.T) {
	env := newEditorEnv(t)
	require.NoError(t, SetFeatureSetting(policySettingAdminExempt, "true"))
	risky := baseSpec()
	risky.Privileged = true
	id, err := saveSpecRevision("web", revisionApply, "admin's privileged setup", mcpAdmin, "admin", risky, nil)
	require.NoError(t, err)
	body := revertBody(t, map[string]interface{}{"revision_id": id})

	denied := callEditor(t, handlePOSTContainerSpecRevert(env.cli), http.MethodPost, "/", body, starterUser(), "web")
	assert.Equal(t, http.StatusForbidden, denied.Code, string(denied.Raw))
	assert.Empty(t, env.fd.calls())
	preview := callEditor(t, handlePOSTContainerSpecRevert(env.cli), http.MethodPost, "/", revertBody(t, map[string]interface{}{"revision_id": id, "dry_run": true}), starterUser(), "web")
	assert.Equal(t, http.StatusForbidden, preview.Code, "the preview is refused for the same reason")

	allowed := callEditor(t, handlePOSTContainerSpecRevert(env.cli), http.MethodPost, "/", body, adminUser(), "web")
	assert.Equal(t, http.StatusOK, allowed.Code, string(allowed.Raw))
	assert.True(t, env.fd.creates[0].Req.HostConfig.Privileged)
}

func TestRevert_KeepsTheCurrentNameEvenIfTheRevisionHadAnother(t *testing.T) {
	env := newEditorEnv(t)
	old := baseSpec()
	old.Name = "web-old-name"
	old.Labels["from"] = "history"
	id, err := saveSpecRevision("web", revisionApply, "", mcpAdmin, "admin", old, nil)
	require.NoError(t, err)
	res := callEditor(t, handlePOSTContainerSpecRevert(env.cli), http.MethodPost, "/", revertBody(t, map[string]interface{}{"revision_id": id}), adminUser(), "web")
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.ElementsMatch(t, []string{"web", "db", "lighthouse"}, env.fd.names())
	assert.Equal(t, "history", env.fd.byName("web").Config.Labels["from"])
}

// ─── duplicate ───────────────────────────────────────────────────────────────

func duplicate(t *testing.T, env *editorEnv, claims *UserClaims, id string, body map[string]interface{}) editorResp {
	t.Helper()
	return callEditor(t, handlePOSTContainerDuplicate(env.cli), http.MethodPost, "/", revertBody(t, body), claims, id)
}

func TestDuplicate(t *testing.T) {
	t.Run("creates a copy with changes and leaves the original alone", func(t *testing.T) {
		env := newEditorEnv(t)
		require.NoError(t, SetFeatureSetting(policySettingAdminExempt, "true"))
		orig := env.fd.byName("web")
		origID := orig.ID
		orig.Config.Labels["com.docker.compose.project"] = "shop"
		orig.Config.Labels["com.docker.compose.service"] = "web"

		spec := env.getSpec(t, adminUser(), "web")
		spec.Ports = nil
		spec.Env = append(spec.Env, EnvVar{Key: "ROLE", Value: "canary"})
		res := duplicate(t, env, adminUser(), "web", map[string]interface{}{"name": "web-canary", "spec": spec})
		require.Equal(t, http.StatusOK, res.Code, string(res.Raw))

		assert.Equal(t, []string{"create web-canary", "connect backend web-canary"}, env.fd.calls(), "the original is never stopped, renamed or removed")
		req := env.fd.creates[0].Req
		assert.Contains(t, req.Config.Env, "ROLE=canary")
		assert.Contains(t, req.Config.Env, "DB_PASSWORD=hunter2", "the copy gets the real secret values")
		assert.Empty(t, req.HostConfig.PortBindings)
		assert.NotContains(t, req.Config.Labels, "com.docker.compose.project", "compose must not take the copy for a replica")
		assert.NotContains(t, req.Config.Labels, "com.docker.compose.service")
		assert.Equal(t, "platform", req.Config.Labels["team"])
		assert.EqualValues(t, 128<<20, req.HostConfig.ShmSize)

		copyC := env.fd.byName("web-canary")
		require.NotNil(t, copyC)
		assert.Equal(t, container.StateCreated, copyC.State.Status, "a copy is not started unless asked")
		assert.Equal(t, origID, env.fd.byName("web").ID)
		assert.True(t, env.fd.byName("web").State.Running)
		assert.Equal(t, "web-canary", res.str("result", "data", "container"))
		assert.NotNil(t, res.finding("shared_data"), "the copy shares the original's volumes: the user is warned")
		audits := auditRows(t, "OP:container.duplicate")
		require.Len(t, audits, 1)
		assert.Equal(t, "Success", audits[0].Status)
	})

	t.Run("start it right away", func(t *testing.T) {
		env := newEditorEnv(t)
		require.NoError(t, SetFeatureSetting(policySettingAdminExempt, "true"))
		spec := env.getSpec(t, adminUser(), "web")
		spec.Ports = nil
		res := duplicate(t, env, adminUser(), "web", map[string]interface{}{"name": "web-two", "spec": spec, "start": true})
		require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
		assert.Equal(t, []string{"create web-two", "connect backend web-two", "start web-two"}, env.fd.calls())
		assert.True(t, env.fd.byName("web-two").State.Running)
		assert.Equal(t, true, res.dig("result", "data", "started"))
	})

	t.Run("a copy that cannot start is reported, not hidden", func(t *testing.T) {
		env := newEditorEnv(t)
		require.NoError(t, SetFeatureSetting(policySettingAdminExempt, "true"))
		env.fd.failOn["start web-two"] = 500
		spec := env.getSpec(t, adminUser(), "web")
		spec.Ports = nil
		res := duplicate(t, env, adminUser(), "web", map[string]interface{}{"name": "web-two", "spec": spec, "start": true})
		require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
		assert.Equal(t, false, res.dig("result", "data", "started"))
		assert.Contains(t, res.str("result", "message"), "could not be started")
		assert.NotNil(t, env.fd.byName("web-two"))
	})

	t.Run("the same host ports as the original are a conflict", func(t *testing.T) {
		env := newEditorEnv(t)
		require.NoError(t, SetFeatureSetting(policySettingAdminExempt, "true"))
		res := duplicate(t, env, adminUser(), "web", map[string]interface{}{"name": "web-copy"})
		assert.Equal(t, http.StatusConflict, res.Code, string(res.Raw))
		assert.NotNil(t, res.finding("port_conflict"))
		assert.Empty(t, env.fd.calls())
	})

	t.Run("a name in use", func(t *testing.T) {
		env := newEditorEnv(t)
		require.NoError(t, SetFeatureSetting(policySettingAdminExempt, "true"))
		spec := env.getSpec(t, adminUser(), "web")
		spec.Ports = nil
		res := duplicate(t, env, adminUser(), "web", map[string]interface{}{"name": "db", "spec": spec})
		assert.Equal(t, http.StatusConflict, res.Code)
		assert.NotNil(t, res.finding("name_conflict"))
	})

	t.Run("bad names", func(t *testing.T) {
		env := newEditorEnv(t)
		for _, name := range []string{"", "a", "-x", "../etc", "has space", strings.Repeat("a", 129), "semi;colon"} {
			res := duplicate(t, env, adminUser(), "web", map[string]interface{}{"name": name})
			assert.Equal(t, http.StatusBadRequest, res.Code, "%q", name)
		}
		res := duplicate(t, env, adminUser(), "web", map[string]interface{}{"name": "lighthouse"})
		assert.Equal(t, http.StatusForbidden, res.Code, "the platform's name is reserved even for administrators")
		assert.Empty(t, env.fd.calls())
	})

	t.Run("a copy introduces every dangerous setting of the original", func(t *testing.T) {
		env := newEditorEnv(t)
		webteam := addEditorUser(t, 702, "webteam2", "^web.*$")
		spec := env.getSpec(t, webteam, "web")
		spec.Ports = nil
		res := duplicate(t, env, webteam, "web", map[string]interface{}{"name": "web-copy", "spec": spec})
		assert.Equal(t, http.StatusForbidden, res.Code, "web has the /dev/fuse device, which only an administrator may hand to a new container")
		assert.Contains(t, res.str("error"), "Only an administrator")

		spec.Devices = nil
		ok := duplicate(t, env, webteam, "web", map[string]interface{}{"name": "web-copy", "spec": spec})
		assert.Equal(t, http.StatusOK, ok.Code, string(ok.Raw))
	})

	t.Run("names must match the caller's pattern", func(t *testing.T) {
		env := newEditorEnv(t)
		spec := env.getSpec(t, starterUser(), "web")
		spec.Ports, spec.Devices = nil, nil
		res := duplicate(t, env, starterUser(), "web", map[string]interface{}{"name": "other", "spec": spec})
		assert.Equal(t, http.StatusForbidden, res.Code, "the starter manages only containers named exactly web")
	})

	t.Run("visibility and permissions", func(t *testing.T) {
		env := newEditorEnv(t)
		assert.Equal(t, http.StatusUnauthorized, duplicate(t, env, nil, "web", map[string]interface{}{"name": "web-x"}).Code)
		assert.Equal(t, http.StatusForbidden, duplicate(t, env, observerUser(), "web", map[string]interface{}{"name": "web-x"}).Code)
		assert.Equal(t, http.StatusForbidden, duplicate(t, env, starterUser(), "db", map[string]interface{}{"name": "web-x"}).Code)
		assert.Equal(t, http.StatusNotFound, duplicate(t, env, starterUser(), "lighthouse", map[string]interface{}{"name": "web-x"}).Code)
		assert.Equal(t, http.StatusForbidden, duplicate(t, env, adminUser(), "lighthouse", map[string]interface{}{"name": "web-x"}).Code)
		assert.Equal(t, http.StatusNotFound, duplicate(t, env, adminUser(), "ghost", map[string]interface{}{"name": "web-x"}).Code)
		assert.Empty(t, env.fd.calls())
	})

	t.Run("links make a copy ambiguous, anonymous volumes do not", func(t *testing.T) {
		env := newEditorEnv(t)
		require.NoError(t, SetFeatureSetting(policySettingAdminExempt, "true"))
		web := env.fd.byName("web")
		web.Mounts = append(web.Mounts, container.MountPoint{Type: "volume", Name: strings.Repeat("ef", 32), Destination: "/scratch"})
		spec := env.getSpec(t, adminUser(), "web")
		spec.Ports = nil
		assert.Equal(t, http.StatusOK, duplicate(t, env, adminUser(), "web", map[string]interface{}{"name": "web-a", "spec": spec}).Code,
			"a copy gets fresh anonymous volumes, so nothing is orphaned")

		web.HostConfig.Links = []string{"db:database"}
		res := duplicate(t, env, adminUser(), "web", map[string]interface{}{"name": "web-b", "spec": spec})
		assert.Equal(t, http.StatusConflict, res.Code, string(res.Raw))
		assert.NotNil(t, res.finding("links"))
	})

	t.Run("a failed network attachment removes the half-made copy", func(t *testing.T) {
		env := newEditorEnv(t)
		require.NoError(t, SetFeatureSetting(policySettingAdminExempt, "true"))
		env.fd.failOn["connect backend web-copy"] = 500
		spec := env.getSpec(t, adminUser(), "web")
		spec.Ports = nil
		res := duplicate(t, env, adminUser(), "web", map[string]interface{}{"name": "web-copy", "spec": spec})
		assert.Equal(t, http.StatusInternalServerError, res.Code, string(res.Raw))
		assert.Nil(t, env.fd.byName("web-copy"))
		assert.Equal(t, []string{"create web-copy", "connect backend web-copy", "remove web-copy"}, env.fd.calls())
	})

	t.Run("hostile bodies", func(t *testing.T) {
		env := newEditorEnv(t)
		call := func(body string) editorResp {
			return callEditor(t, handlePOSTContainerDuplicate(env.cli), http.MethodPost, "/", body, adminUser(), "web")
		}
		assert.Equal(t, http.StatusBadRequest, call(`{`).Code)
		assert.Equal(t, http.StatusBadRequest, call(`{"name":"web-x","bogus":1}`).Code)
		assert.Equal(t, http.StatusBadRequest, call(`{"name":"web-x","spec":{"image":"a b"}}`).Code)
		assert.Equal(t, http.StatusRequestEntityTooLarge, call(`{"name":"web-x","spec":{"image":"nginx","labels":{"k":"`+strings.Repeat("a", maxSpecBytes)+`"}}}`).Code)
	})
}

// ─── rename ──────────────────────────────────────────────────────────────────

func rename(t *testing.T, env *editorEnv, claims *UserClaims, id, name string) editorResp {
	t.Helper()
	return callEditor(t, handlePOSTContainerRename(env.cli), http.MethodPost, "/", revertBody(t, map[string]interface{}{"name": name}), claims, id)
}

func TestRename(t *testing.T) {
	t.Run("renames without recreating and moves the history", func(t *testing.T) {
		env := newEditorEnv(t)
		origID := env.webID(t)
		_, err := saveSpecRevision("web", revisionApply, "earlier", mcpAdmin, "admin", baseSpec(), nil)
		require.NoError(t, err)

		res := rename(t, env, adminUser(), "web", "shop-web")
		require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
		assert.Equal(t, []string{"rename web -> shop-web"}, env.fd.calls(), "a plain Docker rename: no stop, no recreate")
		assert.Equal(t, origID, env.fd.byName("shop-web").ID)
		assert.True(t, env.fd.byName("shop-web").State.Running)
		assert.EqualValues(t, 1, countSpecRevisions("shop-web"))
		assert.EqualValues(t, 0, countSpecRevisions("web"))
		audits := auditRows(t, "OP:container.rename")
		require.Len(t, audits, 1)
		assert.Equal(t, "Success", audits[0].Status)
		assert.Contains(t, audits[0].Message, "Renamed container web to shop-web")
		assert.NotNil(t, res.finding("renamed"))
	})

	t.Run("names are validated", func(t *testing.T) {
		env := newEditorEnv(t)
		for _, name := range []string{"", "a", "-x", ".x", "a b", "../etc", "web;rm", "web\nx", strings.Repeat("x", 129)} {
			assert.Equal(t, http.StatusBadRequest, rename(t, env, adminUser(), "web", name).Code, "%q", name)
		}
		assert.Empty(t, env.fd.calls())
	})

	t.Run("reserved, taken and unchanged names", func(t *testing.T) {
		env := newEditorEnv(t)
		assert.Equal(t, http.StatusForbidden, rename(t, env, adminUser(), "web", "lighthouse").Code)
		assert.Equal(t, http.StatusForbidden, rename(t, env, adminUser(), "web", "LIGHTHOUSE").Code)
		taken := rename(t, env, adminUser(), "web", "db")
		assert.Equal(t, http.StatusConflict, taken.Code, string(taken.Raw))
		assert.NotNil(t, taken.finding("name_conflict"))
		same := rename(t, env, adminUser(), "web", "web")
		assert.Equal(t, http.StatusConflict, same.Code)
		assert.NotNil(t, same.finding("same_name"))
		assert.Empty(t, env.fd.calls())
	})

	t.Run("a restricted user cannot rename a container out of their reach", func(t *testing.T) {
		env := newEditorEnv(t)
		webteam := addEditorUser(t, 703, "webteam3", "^web.*$")
		excludedContainerNames = []string{"hidden-svc"}
		assert.Equal(t, http.StatusForbidden, rename(t, env, webteam, "web", "elsewhere").Code)
		assert.Equal(t, http.StatusForbidden, rename(t, env, webteam, "web", "hidden-svc").Code)
		assert.Equal(t, http.StatusForbidden, rename(t, env, webteam, "web", "lighthouse").Code)
		assert.Equal(t, http.StatusForbidden, rename(t, env, starterUser(), "web", "web2").Code)
		assert.Empty(t, env.fd.calls())
		assert.Equal(t, http.StatusOK, rename(t, env, webteam, "web", "web-renamed").Code)
		assert.Equal(t, http.StatusOK, rename(t, env, adminUser(), "web-renamed", "hidden-svc").Code, "administrators see excluded containers")
	})

	t.Run("visibility and permissions", func(t *testing.T) {
		env := newEditorEnv(t)
		assert.Equal(t, http.StatusUnauthorized, rename(t, env, nil, "web", "web-x").Code)
		assert.Equal(t, http.StatusForbidden, rename(t, env, observerUser(), "web", "web-x").Code)
		assert.Equal(t, http.StatusForbidden, rename(t, env, starterUser(), "db", "web-x").Code)
		assert.Equal(t, http.StatusNotFound, rename(t, env, starterUser(), "lighthouse", "web-x").Code)
		assert.Equal(t, http.StatusForbidden, rename(t, env, adminUser(), "lighthouse", "platform-x").Code, "renaming the platform container would defeat its protection")
		assert.Equal(t, http.StatusNotFound, rename(t, env, adminUser(), "ghost", "web-x").Code)
		assert.Equal(t, http.StatusBadRequest, rename(t, env, adminUser(), "../etc", "web-x").Code)
		assert.Empty(t, env.fd.calls())
		for _, a := range auditRows(t, "OP:container.rename") {
			assert.Equal(t, "Forbidden", a.Status)
		}
	})

	t.Run("a compose container is renamed with a warning", func(t *testing.T) {
		env := newEditorEnv(t)
		env.fd.byName("web").Config.Labels["com.docker.compose.project"] = "shop"
		res := rename(t, env, adminUser(), "web", "web-shop")
		require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
		assert.Equal(t, SeverityWarn, res.finding("compose_managed")["severity"])
	})

	t.Run("a Docker failure is reported", func(t *testing.T) {
		env := newEditorEnv(t)
		env.fd.failOn["rename web -> web-x"] = 500
		res := rename(t, env, adminUser(), "web", "web-x")
		assert.Equal(t, http.StatusInternalServerError, res.Code, string(res.Raw))
		assert.Contains(t, res.str("error"), "could not rename")
	})

	t.Run("hostile bodies", func(t *testing.T) {
		env := newEditorEnv(t)
		call := func(body string) editorResp {
			return callEditor(t, handlePOSTContainerRename(env.cli), http.MethodPost, "/", body, adminUser(), "web")
		}
		assert.Equal(t, http.StatusBadRequest, call(`{`).Code)
		assert.Equal(t, http.StatusBadRequest, call(`{"name":"web-x","force":true}`).Code)
		assert.Equal(t, http.StatusRequestEntityTooLarge, call(`{"name":"`+strings.Repeat("a", 20000)+`"}`).Code)
		assert.Empty(t, env.fd.calls())
	})
}

// ─── compose export and docker run import ────────────────────────────────────

func TestComposeExport(t *testing.T) {
	env := newEditorEnv(t)
	res := callEditor(t, handleGETContainerCompose(env.cli), http.MethodGet, "/", "", starterUser(), "web")
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	assert.Equal(t, "web", res.str("service"))
	doc := res.str("yaml")
	assert.Contains(t, doc, "services:")
	assert.Contains(t, doc, "${DB_PASSWORD}")
	assert.NotContains(t, string(res.Raw), "hunter2")
	assert.NotContains(t, string(res.Raw), "tok-123")
	assert.NotEmpty(t, res.JSON["warnings"])
	root := parseYAML(t, doc)
	assert.Contains(t, asMap(t, root["services"]), "web")

	raw := callEditor(t, handleGETContainerCompose(env.cli), http.MethodGet, "/?format=yaml", "", starterUser(), "web")
	require.Equal(t, http.StatusOK, raw.Code)
	assert.Equal(t, doc, string(raw.Raw), "?format=yaml returns the bare file")

	assert.Equal(t, http.StatusUnauthorized, callEditor(t, handleGETContainerCompose(env.cli), http.MethodGet, "/", "", nil, "web").Code)
	assert.Equal(t, http.StatusForbidden, callEditor(t, handleGETContainerCompose(env.cli), http.MethodGet, "/", "", observerUser(), "web").Code)
	assert.Equal(t, http.StatusForbidden, callEditor(t, handleGETContainerCompose(env.cli), http.MethodGet, "/", "", starterUser(), "db").Code)
	assert.Equal(t, http.StatusNotFound, callEditor(t, handleGETContainerCompose(env.cli), http.MethodGet, "/", "", starterUser(), "lighthouse").Code)
	assert.Equal(t, http.StatusNotFound, callEditor(t, handleGETContainerCompose(env.cli), http.MethodGet, "/", "", adminUser(), "ghost").Code)
	assert.Equal(t, http.StatusBadRequest, callEditor(t, handleGETContainerCompose(env.cli), http.MethodGet, "/", "", adminUser(), "a/b").Code)
}

func TestParseRunEndpoint(t *testing.T) {
	call := func(claims *UserClaims, body string) editorResp {
		return callEditor(t, handlePOSTContainerParseRun(), http.MethodPost, "/", body, claims, "")
	}
	newEditorEnv(t)

	ok := call(starterUser(), `{"command":"docker run -d --name xy -p 8080:80 -e A=b nginx:1.25"}`)
	require.Equal(t, http.StatusOK, ok.Code, string(ok.Raw))
	assert.Equal(t, "nginx:1.25", ok.str("spec", "image"))
	assert.Equal(t, "xy", ok.str("spec", "name"))
	assert.Equal(t, []interface{}{}, ok.JSON["warnings"])

	assert.Equal(t, http.StatusOK, call(adminUser(), `{"command":"docker run nginx"}`).Code)
	assert.Equal(t, http.StatusOK, call(&UserClaims{ID: mcpDeployer, Username: "deployer"}, `{"command":"docker run nginx"}`).Code, "whoever may create containers may import a command")
	assert.Equal(t, http.StatusForbidden, call(observerUser(), `{"command":"docker run nginx"}`).Code)
	assert.Equal(t, http.StatusUnauthorized, call(nil, `{"command":"docker run nginx"}`).Code)

	bad := call(adminUser(), `{"command":"docker run --gpus all nginx"}`)
	assert.Equal(t, http.StatusBadRequest, bad.Code)
	assert.Contains(t, bad.str("error"), "--gpus")
	assert.Equal(t, http.StatusBadRequest, call(adminUser(), `{"command":"docker run -e 'A=b nginx"}`).Code)
	assert.Equal(t, http.StatusBadRequest, call(adminUser(), `{"command":"rm -rf /"}`).Code)
	assert.Equal(t, http.StatusBadRequest, call(adminUser(), `{"cmd":"docker run nginx"}`).Code)
	assert.Equal(t, http.StatusBadRequest, call(adminUser(), `{`).Code)

	long := call(adminUser(), `{"command":"docker run -e A=`+strings.Repeat("x", 40<<10)+` nginx"}`)
	assert.Equal(t, http.StatusBadRequest, long.Code)
	assert.Contains(t, long.str("error"), "too long")
	assert.Equal(t, http.StatusRequestEntityTooLarge, call(adminUser(), `{"command":"`+strings.Repeat("a", 80<<10)+`"}`).Code, "the body is capped before it is parsed")

	meta := call(adminUser(), `{"command":"docker run -e 'X=$(id)' nginx && echo done"}`)
	require.Equal(t, http.StatusOK, meta.Code)
	assert.NotEmpty(t, meta.JSON["warnings"], "shell syntax is flagged, never run")
}

// ─── the operations ──────────────────────────────────────────────────────────

func TestEditorOperationsAreRegisteredAndPermissionAware(t *testing.T) {
	env := newEditorEnv(t)
	for _, id := range []string{opRecreate, opDuplicate, opRename} {
		op, ok := GetOperation(id)
		require.True(t, ok, id)
		assert.Equal(t, OpRiskHigh, op.Risk, id)
		assert.Equal(t, "container", op.Category)
		assert.NotNil(t, op.Authorize)
		assert.NotNil(t, op.Preflight)
		assert.NotNil(t, op.Plan)
		assert.True(t, op.Allowed(&UserClaims{IsAdmin: true}))
		assert.True(t, op.Allowed(&UserClaims{CanStart: true}))
		assert.False(t, op.Allowed(&UserClaims{CanStop: true, CanRestart: true, CanDelete: true}), "start permission is what it takes")
		CanStart = false
		assert.False(t, op.Allowed(&UserClaims{CanStart: true}), "and the server must allow it")
		assert.True(t, op.Allowed(&UserClaims{IsAdmin: true}))
		CanStart = true
	}
	_ = env
}

func TestRecreateOperation_DryRunPlansWithoutTouchingAnything(t *testing.T) {
	env := newEditorEnv(t)
	spec := addLabel(env.getSpec(t, adminUser(), "web"), "a", "b")
	ref := putPendingSpec(pendingSpec{UserID: mcpAdmin, Container: "web", Spec: spec, Kind: revisionApply})
	defer dropPendingSpec(ref)

	report, err := RunOperation(context.Background(), env.cli, editorActor(mcpAdmin), opRecreate, map[string]string{"container": "web", "spec_ref": ref}, RunOptions{DryRun: true})
	require.NoError(t, err)
	assert.Equal(t, RunDryRun, report.Run.Status)
	assert.Contains(t, report.Plan, "Would recreate container web (labels.a)")
	assert.Contains(t, report.Plan, "restored")
	assert.Empty(t, env.fd.calls())
	assert.Empty(t, auditRows(t, "OP:container.recreate"), "dry runs are not audited")

	identity, err := RunOperation(context.Background(), env.cli, editorActor(mcpAdmin), opRecreate, map[string]string{"container": "web"}, RunOptions{DryRun: true})
	require.NoError(t, err)
	assert.Contains(t, identity.Plan, "its current configuration")

	// A copy that keeps the original's host ports would be blocked (the original
	// still holds them), so the copy is prepared without ports.
	require.NoError(t, SetFeatureSetting(policySettingAdminExempt, "true"))
	noPorts := env.getSpec(t, adminUser(), "web")
	noPorts.Ports = nil
	copyRef := putPendingSpec(pendingSpec{UserID: mcpAdmin, Container: "web", Spec: noPorts, Kind: "duplicate"})
	defer dropPendingSpec(copyRef)
	for op, params := range map[string]map[string]string{
		opDuplicate: {"container": "web", "name": "web-x", "spec_ref": copyRef},
		opRename:    {"container": "web", "name": "web-y"},
	} {
		r, err := RunOperation(context.Background(), env.cli, editorActor(mcpAdmin), op, params, RunOptions{DryRun: true})
		require.NoError(t, err)
		assert.Equal(t, RunDryRun, r.Run.Status, "%s: %s", op, r.Run.Message)
		assert.Contains(t, r.Plan, "Would ")
	}
	assert.Empty(t, env.fd.calls())
}

func TestRecreateOperation_PreparedChangesBelongToOneAccountAndContainer(t *testing.T) {
	env := newEditorEnv(t)
	spec := addLabel(env.getSpec(t, adminUser(), "web"), "a", "b")
	ref := putPendingSpec(pendingSpec{UserID: mcpAdmin, Container: "web", Spec: spec, Kind: revisionApply})
	defer dropPendingSpec(ref)

	run := func(actor Actor, params map[string]string) *RunReport {
		r, err := RunOperation(context.Background(), env.cli, actor, opRecreate, params, RunOptions{})
		require.NoError(t, err)
		return r
	}
	stolen := run(editorActor(mcpStarter), map[string]string{"container": "web", "spec_ref": ref})
	assert.Equal(t, RunDenied, stolen.Run.Status, "someone else's prepared change cannot be replayed")
	assert.Equal(t, http.StatusForbidden, stolen.Denial.Status)

	wrongContainer := run(editorActor(mcpAdmin), map[string]string{"container": fakeID(1), "spec_ref": ref})
	assert.Equal(t, RunDenied, wrongContainer.Run.Status, "a change prepared for 'web' is not valid for the same container under another spelling")

	unknown := run(editorActor(mcpAdmin), map[string]string{"container": "web", "spec_ref": strings.Repeat("0", 64)})
	assert.Equal(t, RunDenied, unknown.Run.Status)
	assert.Equal(t, http.StatusBadRequest, unknown.Denial.Status)
	assert.Empty(t, env.fd.calls())

	good := run(editorActor(mcpAdmin), map[string]string{"container": "web", "spec_ref": ref})
	assert.Equal(t, RunSucceeded, good.Run.Status)
	assert.NotContains(t, good.Run.ParamsJSON, "hunter2")
}

func TestRecreateOperation_WithoutAChangeRecreatesWithTheCurrentConfiguration(t *testing.T) {
	env := newEditorEnv(t)
	oldID := env.webID(t)
	report, err := RunOperation(context.Background(), env.cli, editorActor(mcpStarter), opRecreate, map[string]string{"container": "web"}, RunOptions{})
	require.NoError(t, err)
	require.Equal(t, RunSucceeded, report.Run.Status, report.Run.Message)
	assert.NotEqual(t, oldID, env.fd.byName("web").ID)
	assert.Contains(t, report.Run.Message, "with its current configuration")
	assert.EqualValues(t, 0, countSpecRevisions("web"))
	assert.Contains(t, env.fd.creates[0].Req.Config.Env, "DB_PASSWORD=hunter2", "secrets survive an identity recreate")
}

func TestRecreateOperation_RejectsBadParameters(t *testing.T) {
	env := newEditorEnv(t)
	for name, params := range map[string]map[string]string{
		"unknown parameter":   {"container": "web", "privileged": "true"},
		"bad mode":            {"container": "web", "mode": "turbo"},
		"bad bool":            {"container": "web", "keep_old": "maybe"},
		"non-numeric timeout": {"container": "web", "health_timeout": "soon"},
		"missing container":   {},
		"oversized parameter": {"container": "web", "spec_ref": strings.Repeat("a", 5000)},
	} {
		report, err := RunOperation(context.Background(), env.cli, editorActor(mcpAdmin), opRecreate, params, RunOptions{})
		require.Error(t, err, name)
		assert.ErrorIs(t, err, ErrInvalidParams, name)
		assert.Equal(t, RunFailed, report.Run.Status, name)
	}
	for name, params := range map[string]map[string]string{
		"timeout out of range": {"container": "web", "health_timeout": "5000"},
		"stop timeout":         {"container": "web", "stop_timeout": "-3"},
	} {
		report, err := RunOperation(context.Background(), env.cli, editorActor(mcpAdmin), opRecreate, params, RunOptions{})
		if err == nil {
			assert.Equal(t, RunDenied, report.Run.Status, name)
			assert.Equal(t, http.StatusBadRequest, report.Denial.Status, name)
		}
	}
	assert.Empty(t, env.fd.calls())
}

func TestEditorOperations_ThroughTheGenericOperationsEndpoint(t *testing.T) {
	env := newEditorEnv(t)
	run := func(claims *UserClaims, op, body string) editorResp {
		return callEditor(t, handlePOSTOperationRun(env.cli), http.MethodPost, "/", body, claims, op)
	}

	res := run(starterUser(), opRename, `{"params":{"container":"web","name":"web"}}`)
	assert.Equal(t, http.StatusConflict, res.Code, "the same pipeline: preflight blocks renaming to the current name")

	res = run(starterUser(), opRecreate, `{"params":{"container":"db"}}`)
	assert.Equal(t, http.StatusForbidden, res.Code, "visibility applies here too")
	res = run(starterUser(), opRecreate, `{"params":{"container":"lighthouse"}}`)
	assert.Equal(t, http.StatusNotFound, res.Code)
	res = run(adminUser(), opRecreate, `{"params":{"container":"lighthouse"}}`)
	assert.Equal(t, http.StatusForbidden, res.Code)
	res = run(observerUser(), opRecreate, `{"params":{"container":"web"}}`)
	assert.Equal(t, http.StatusForbidden, res.Code)
	res = run(adminUser(), opRecreate, `{"params":{"container":"web","spec_ref":"not-a-real-reference"}}`)
	assert.Equal(t, http.StatusBadRequest, res.Code)
	res = run(adminUser(), opRecreate, `{"params":{"container":"web","bogus":"1"}}`)
	assert.Equal(t, http.StatusBadRequest, res.Code)
	assert.Empty(t, env.fd.calls())

	res = run(adminUser(), opRecreate, `{"params":{"container":"db"},"dry_run":true}`)
	assert.Equal(t, http.StatusOK, res.Code)
	assert.Equal(t, "dry_run", res.str("run", "status"))
}

func TestEditorOperations_ThroughMCP(t *testing.T) {
	env := newEditorEnv(t)
	run := mcpRunOperationHandler(env.cli)

	res, err := run(mcpCtx(mcpStarter), mockMCPRequestWithMap("run_operation", map[string]interface{}{
		"operation": opRecreate, "params": map[string]interface{}{"container": "web"}, "dry_run": true,
	}))
	require.NoError(t, err)
	require.False(t, res.IsError, resultText(res))
	assert.Contains(t, resultText(res), "Would recreate container web")

	res, err = run(mcpCtx(mcpObserver), mockMCPRequestWithMap("run_operation", map[string]interface{}{
		"operation": opRecreate, "params": map[string]interface{}{"container": "web"},
	}))
	require.NoError(t, err)
	assert.True(t, res.IsError, "an agent acts with its owner's live permissions")

	res, err = run(mcpCtx(mcpStarter), mockMCPRequestWithMap("run_operation", map[string]interface{}{
		"operation": opRename, "params": map[string]interface{}{"container": "db", "name": "db-two"},
	}))
	require.NoError(t, err)
	assert.True(t, res.IsError, "and its owner's visibility")
	assert.Empty(t, env.fd.calls())
}

func TestApply_AuditTrailCoversSuccessFailureAndDenial(t *testing.T) {
	env := newEditorEnv(t)
	spec := addLabel(env.getSpec(t, adminUser(), "web"), "a", "b")

	env.apply(t, observerUser(), "web", spec, nil)
	env.apply(t, adminUser(), "web", spec, nil)
	orig := env.webID(t)
	env.fd.afterStart = func(c *container.InspectResponse) {
		if c.ID != orig {
			c.State = &container.State{Status: container.StateExited, ExitCode: 1}
		}
	}
	env.apply(t, adminUser(), "web", addLabel(spec, "c", "d"), nil)

	var statuses []string
	for _, a := range auditRows(t, "OP:container.recreate") {
		statuses = append(statuses, a.Status)
		assert.NotEmpty(t, a.Username)
		assert.Equal(t, "container:web", a.Resource)
	}
	assert.Equal(t, []string{"Forbidden", "Success", "Failed"}, statuses)
}
