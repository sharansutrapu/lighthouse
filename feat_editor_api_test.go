package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type editorResp struct {
	Code int
	Raw  []byte
	JSON map[string]interface{}
	List []interface{}
}

func callEditor(t *testing.T, h echo.HandlerFunc, method, target, body string, claims *UserClaims, id string) editorResp {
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
	require.NoError(t, h(c))
	out := editorResp{Code: rec.Code, Raw: rec.Body.Bytes()}
	if json.Unmarshal(out.Raw, &out.JSON) != nil {
		_ = json.Unmarshal(out.Raw, &out.List)
	}
	return out
}

func adminUser() *UserClaims    { return &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true} }
func starterUser() *UserClaims  { return &UserClaims{ID: mcpStarter, Username: "starter"} }
func observerUser() *UserClaims { return &UserClaims{ID: mcpObserver, Username: "observer"} }

// dig walks nested JSON objects.
func (r editorResp) dig(path ...string) interface{} {
	var cur interface{} = r.JSON
	for _, p := range path {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return nil
		}
		cur = m[p]
	}
	return cur
}

func (r editorResp) str(path ...string) string {
	s, _ := r.dig(path...).(string)
	return s
}

// getSpec reads a container's editable spec through the real endpoint.
func (e *editorEnv) getSpec(t *testing.T, claims *UserClaims, id string) ContainerSpec {
	t.Helper()
	res := callEditor(t, handleGETContainerSpec(e.cli), http.MethodGet, "/", "", claims, id)
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))
	b, err := json.Marshal(res.JSON["spec"])
	require.NoError(t, err)
	var spec ContainerSpec
	require.NoError(t, json.Unmarshal(b, &spec))
	return spec
}

func specJSON(t *testing.T, spec ContainerSpec, extra map[string]interface{}) string {
	t.Helper()
	body := map[string]interface{}{"spec": spec}
	for k, v := range extra {
		body[k] = v
	}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return string(b)
}

func (e *editorEnv) apply(t *testing.T, claims *UserClaims, id string, spec ContainerSpec, extra map[string]interface{}) editorResp {
	t.Helper()
	return callEditor(t, handlePOSTContainerSpecApply(e.cli), http.MethodPost, "/", specJSON(t, spec, extra), claims, id)
}

func (e *editorEnv) plan(t *testing.T, claims *UserClaims, id string, spec ContainerSpec, extra map[string]interface{}) editorResp {
	t.Helper()
	return callEditor(t, handlePOSTContainerSpecPlan(e.cli), http.MethodPost, "/", specJSON(t, spec, extra), claims, id)
}

func (r editorResp) findingCodes() []string {
	var codes []string
	list, _ := r.JSON["findings"].([]interface{})
	for _, f := range list {
		if m, ok := f.(map[string]interface{}); ok {
			codes = append(codes, m["code"].(string))
		}
	}
	return codes
}

func (r editorResp) finding(code string) map[string]interface{} {
	list, _ := r.JSON["findings"].([]interface{})
	for _, f := range list {
		if m, ok := f.(map[string]interface{}); ok && m["code"] == code {
			return m
		}
	}
	return nil
}

func (r editorResp) changePaths() []string {
	var paths []string
	list, _ := r.JSON["changes"].([]interface{})
	for _, c := range list {
		paths = append(paths, c.(map[string]interface{})["path"].(string))
	}
	return paths
}

func auditRows(t *testing.T, action string) []db.AuditLog {
	t.Helper()
	var rows []db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", action).Order("id asc").Find(&rows).Error)
	return rows
}

func asHub(t *testing.T, containerID, name, image string) {
	t.Helper()
	prev := LighthouseMode
	LighthouseMode = "hub"
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers["editor-node"] = []map[string]interface{}{{"ID": containerID, "Names": []interface{}{"/" + name}, "Image": image}}
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		LighthouseMode = prev
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeContainers, "editor-node")
		cluster.GlobalHub.Unlock()
	})
}

// ─── GET /containers/:id/spec ────────────────────────────────────────────────

func TestGETSpec_ReturnsTheMaskedSpecOfAVisibleContainer(t *testing.T) {
	env := newEditorEnv(t)
	res := callEditor(t, handleGETContainerSpec(env.cli), http.MethodGet, "/", "", starterUser(), "web")
	require.Equal(t, http.StatusOK, res.Code, string(res.Raw))

	assert.NotContains(t, string(res.Raw), "hunter2", "secret values never leave the server")
	assert.NotContains(t, string(res.Raw), "tok-123")
	assert.Equal(t, "web", res.str("name"))
	assert.Equal(t, "running", res.str("state"))
	assert.Equal(t, true, res.dig("editable"))
	assert.Equal(t, false, res.dig("can_edit_dangerous"), "the UI is told a non-admin may not toggle dangerous settings")
	assert.Equal(t, false, res.dig("can_force"))
	env1 := envMap(env.getSpec(t, starterUser(), "web").Env)
	assert.Equal(t, envKeepSentinel, env1["DB_PASSWORD"])
	assert.Equal(t, "info", env1["LOG_LEVEL"])

	adminRes := callEditor(t, handleGETContainerSpec(env.cli), http.MethodGet, "/", "", adminUser(), "web")
	assert.Equal(t, true, adminRes.dig("can_edit_dangerous"))

	// The full ID works as well as the name.
	byID := callEditor(t, handleGETContainerSpec(env.cli), http.MethodGet, "/", "", adminUser(), fakeID(1))
	assert.Equal(t, http.StatusOK, byID.Code)
}

func TestGETSpec_ReportsWhatBlocksARecreateUpFront(t *testing.T) {
	env := newEditorEnv(t)
	web := env.fd.byName("web")
	web.HostConfig.Links = []string{"db:database"}
	web.Config.Labels["com.docker.compose.project"] = "shop"
	web.Mounts = append(web.Mounts, container.MountPoint{Type: "volume", Name: strings.Repeat("0f", 32), Destination: "/scratch"})

	res := callEditor(t, handleGETContainerSpec(env.cli), http.MethodGet, "/", "", adminUser(), "web")
	require.Equal(t, http.StatusOK, res.Code)
	assert.ElementsMatch(t, []string{"links", "anonymous_volumes", "compose_managed"}, res.findingCodes())
	assert.Equal(t, "shop", res.str("compose_project"))
	vols, _ := res.JSON["anonymous_volumes"].([]interface{})
	require.Len(t, vols, 1)
	assert.Equal(t, "/scratch", vols[0].(map[string]interface{})["target"])
}

func TestGETSpec_VisibilityAndPermissions(t *testing.T) {
	env := newEditorEnv(t)
	get := func(claims *UserClaims, id string) editorResp {
		return callEditor(t, handleGETContainerSpec(env.cli), http.MethodGet, "/", "", claims, id)
	}

	assert.Equal(t, http.StatusUnauthorized, get(nil, "web").Code)
	assert.Equal(t, http.StatusForbidden, get(observerUser(), "web").Code, "reading the editor needs the right to start containers")
	assert.Equal(t, http.StatusForbidden, get(&UserClaims{ID: mcpUnknown, Username: "ghost", IsAdmin: true}, "web").Code, "an unknown account is refused whatever its token says")
	assert.Equal(t, http.StatusForbidden, get(&UserClaims{ID: mcpDeactivated, Username: "gone", IsAdmin: true}, "web").Code)

	hidden := get(starterUser(), "db")
	assert.Equal(t, http.StatusForbidden, hidden.Code, "a container outside the caller's pattern")
	assert.NotContains(t, string(hidden.Raw), "postgres", "nothing about the hidden container is described")
	assert.Equal(t, http.StatusNotFound, get(adminUser(), "ghost").Code)
	assert.Equal(t, http.StatusBadRequest, get(adminUser(), "../etc").Code)
	assert.Equal(t, http.StatusBadRequest, get(adminUser(), "a b").Code)

	assert.Equal(t, http.StatusNotFound, get(starterUser(), "lighthouse").Code, "the platform container does not exist for non-admins")
	platform := get(adminUser(), "lighthouse")
	require.Equal(t, http.StatusOK, platform.Code, "an administrator may read it")
	assert.Equal(t, false, platform.dig("editable"))
	assert.Equal(t, true, platform.dig("platform"))
	assert.NotNil(t, platform.finding("platform"))

	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("can_start", false).Error)
	assert.Equal(t, http.StatusForbidden, get(starterUser(), "web").Code, "the live permission wins over the token's claims")
}

func TestEditorEndpoints_RefuseRemoteContainersInHubMode(t *testing.T) {
	env := newEditorEnv(t)
	asHub(t, "remoteweb1", "web", "nginx:1.25")
	spec := env.getSpec(t, adminUser(), "web")

	for name, res := range map[string]editorResp{
		"spec":      callEditor(t, handleGETContainerSpec(env.cli), http.MethodGet, "/", "", starterUser(), "remoteweb1"),
		"plan":      env.plan(t, starterUser(), "remoteweb1", spec, nil),
		"apply":     env.apply(t, starterUser(), "remoteweb1", spec, nil),
		"history":   callEditor(t, handleGETContainerSpecHistory(env.cli), http.MethodGet, "/", "", starterUser(), "remoteweb1"),
		"compose":   callEditor(t, handleGETContainerCompose(env.cli), http.MethodGet, "/", "", starterUser(), "remoteweb1"),
		"duplicate": callEditor(t, handlePOSTContainerDuplicate(env.cli), http.MethodPost, "/", `{"name":"web-copy"}`, starterUser(), "remoteweb1"),
		"rename":    callEditor(t, handlePOSTContainerRename(env.cli), http.MethodPost, "/", `{"name":"web-two"}`, starterUser(), "remoteweb1"),
		"revert":    callEditor(t, handlePOSTContainerSpecRevert(env.cli), http.MethodPost, "/", `{"revision_id":1}`, starterUser(), "remoteweb1"),
	} {
		assert.Equal(t, http.StatusNotImplemented, res.Code, "%s: %s", name, string(res.Raw))
		assert.Contains(t, string(res.Raw), "remote editing is not supported yet", name)
	}
	assert.Empty(t, env.fd.calls(), "nothing may be half-done on a remote container")

	// Visibility still applies before the refusal.
	assert.Equal(t, http.StatusForbidden, callEditor(t, handleGETContainerSpec(env.cli), http.MethodGet, "/", "", observerUser(), "remoteweb1").Code)
	assert.Equal(t, http.StatusNotFound, callEditor(t, handleGETContainerSpec(env.cli), http.MethodGet, "/", "", adminUser(), "unknownremote").Code,
		"an id no spoke owns is looked up on the local daemon")
}
