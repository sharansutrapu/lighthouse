package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"lighthouse/cluster"
	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Users added for the explainer tests.
const (
	accOperator     = 9221 // ^web$, every permission
	accAdminNoShell = 9222 // administrator whose can_shell flag is off
	accGlobStarter  = 9223 // we*, can_start and can_run_scans only
	accBrokenOnly   = 9224 // restricted, only an invalid pattern
)

// matrixDocker is a mocked daemon that answers every call the real handlers
// make for four containers: web, db, the LightHouse platform container and one
// listed in EXCLUDE_CONTAINERS.
type matrixDocker struct {
	mu    sync.Mutex
	calls []string
}

type matrixContainer struct{ name, image string }

var matrixContainers = map[string]matrixContainer{
	strings.Repeat("a1", 32): {"web", "nginx:alpine"},
	strings.Repeat("b2", 32): {"db", "postgres:16"},
	strings.Repeat("c3", 32): {"lighthouse", "lighthouse:latest"},
	strings.Repeat("d4", 32): {"secret-internal", "vault:1"},
}

func matrixID(name string) string {
	for id, c := range matrixContainers {
		if c.name == name {
			return id
		}
	}
	return ""
}

func (m *matrixDocker) lookup(ref string) (string, matrixContainer, bool) {
	for id, c := range matrixContainers {
		if ref == id || ref == c.name || (len(ref) >= 4 && strings.HasPrefix(id, ref)) {
			return id, c, true
		}
	}
	return "", matrixContainer{}, false
}

func (m *matrixDocker) handler(req *http.Request) (*http.Response, error) {
	m.mu.Lock()
	m.calls = append(m.calls, req.Method+" "+req.URL.Path)
	m.mu.Unlock()
	p := req.URL.Path
	if strings.HasSuffix(p, "/containers/json") && req.Method == http.MethodGet {
		var items []string
		for id, c := range matrixContainers {
			items = append(items, fmt.Sprintf(`{"Id":%q,"Names":["/%s"],"Image":%q,"State":"running","Status":"Up"}`, id, c.name, c.image))
		}
		return makeResponse(http.StatusOK, "["+strings.Join(items, ",")+"]"), nil
	}
	if i := strings.Index(p, "/containers/"); i >= 0 {
		rest := p[i+len("/containers/"):]
		ref, action, _ := strings.Cut(rest, "/")
		id, c, ok := m.lookup(ref)
		if !ok {
			return makeResponse(http.StatusNotFound, `{"message":"no such container"}`), nil
		}
		switch {
		case action == "json" && req.Method == http.MethodGet:
			body, _ := json.Marshal(map[string]interface{}{
				"Id": id, "Name": "/" + c.name, "State": map[string]interface{}{"Running": true},
				"Config": map[string]interface{}{"Image": c.image, "Tty": false}, "HostConfig": map[string]interface{}{"Memory": 0},
			})
			return makeResponse(http.StatusOK, string(body)), nil
		case action == "logs":
			return makeResponse(http.StatusOK, ``), nil
		case action == "update":
			return makeResponse(http.StatusOK, `{"Warnings":[]}`), nil
		case action == "start" || action == "stop" || action == "restart" || (action == "" && req.Method == http.MethodDelete):
			return makeResponse(http.StatusNoContent, ``), nil
		}
	}
	return makeResponse(http.StatusNotFound, `{"message":"not mocked: `+req.Method+" "+p+`"}`), nil
}

// matrixSetup seeds the accounts and server settings of the agreement tests.
func matrixSetup(t *testing.T, toggles [5]bool) *client.Client {
	t.Helper()
	accessEnv(t)
	CanStart, CanStop, CanRestart, CanDelete, AllowShell = toggles[0], toggles[1], toggles[2], toggles[3], toggles[4]
	setupAccessDB(t)

	all := map[string]interface{}{"can_start": true, "can_stop": true, "can_restart": true, "can_delete": true, "can_shell": true, "can_run_scans": true}
	for _, id := range []int{accUnbounded, accMatchAll, accNoPatterns, accInactive} {
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", id).Updates(all).Error)
	}
	require.NoError(t, db.GormDB.Model(&db.Team{}).Where("id = ?", accTeamID).Updates(map[string]interface{}{"can_restart": true, "can_shell": true, "can_run_scans": true, "can_start": true}).Error)
	seedAccessUser(t, db.User{ID: accOperator, IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^web$", CanStart: true, CanStop: true, CanRestart: true, CanDelete: true, CanShell: true, CanRunScans: true})
	seedAccessUser(t, db.User{ID: accAdminNoShell, IsActive: true, IsAdmin: true, CanStart: true, CanStop: true, CanRestart: true, CanDelete: true, CanShell: false})
	seedAccessUser(t, db.User{ID: accGlobStarter, IsActive: true, IsRestrictedAccess: true, AllowedContainers: "we*", CanStart: true, CanRunScans: true})
	seedAccessUser(t, db.User{ID: accBrokenOnly, IsActive: true, IsRestrictedAccess: true, AllowedContainers: "(unclosed", CanStart: true, CanStop: true})
	patternGeneration.Add(1)

	return mockDockerClientWithRoundTripper(t, (&matrixDocker{}).handler)
}

var matrixUsers = []int{accAdmin, accAdminNoShell, accWebOnly, accOperator, accTeamDB, accUnbounded, accMatchAll, accNoPatterns, accGlobStarter, accBrokenOnly, accHealth, accInactive}
var matrixCapabilityIDs = []string{"view", "logs", "start", "stop", "restart", "remove", "shell", "files", "scan", "update-limits"}

func matrixClaims(userID int) *UserClaims {
	claims := &UserClaims{ID: userID}
	if err := refreshClaimsFromDBOpts(claims, false); err != nil {
		return nil
	}
	return claims
}

func matrixContext(method, target string, claims *UserClaims, id string, form url.Values, body string) (echo.Context, *httptest.ResponseRecorder) {
	var req *http.Request
	switch {
	case form != nil:
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
	case body != "":
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	default:
		req = httptest.NewRequest(method, target, nil)
	}
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	if id != "" {
		c.SetParamNames("id")
		c.SetParamValues(id)
	}
	if claims != nil {
		mockClaimsContext(c, claims)
	}
	return c, rec
}

// realOutcome runs the handler that really enforces a capability and reports
// whether the request got past authorisation. A deactivated account never gets
// that far: the session middleware refuses it first.
func realOutcome(t *testing.T, cli *client.Client, userID int, container, capability string) bool {
	t.Helper()
	claims := matrixClaims(userID)
	if claims == nil {
		return false
	}
	id := matrixID(container)
	passed := func(code int) bool {
		return code != http.StatusUnauthorized && code != http.StatusForbidden && code != http.StatusNotFound && code != http.StatusBadRequest
	}

	switch capability {
	case "view":
		c, rec := matrixContext(http.MethodGet, "/containers/"+id+"/inspect", claims, id, nil, "")
		require.NoError(t, handleGETContainersIdInspect(cli)(c))
		return rec.Code == http.StatusOK
	case "logs":
		c, rec := matrixContext(http.MethodGet, "/containers/"+id+"/logs", claims, id, nil, "")
		require.NoError(t, handleGETContainersIdLogs(cli)(c))
		return rec.Code == http.StatusOK
	case "start", "stop", "restart", "remove":
		c, rec := matrixContext(http.MethodPost, "/containers/"+id+"/action", claims, id, url.Values{"action": {capability}}, "")
		require.NoError(t, handlePOSTContainersIdAction(cli)(c))
		restAllowed := rec.Code == http.StatusOK

		report, err := RunOperation(t.Context(), cli, Actor{Kind: ActorUser, UserID: userID}, "container."+capability, map[string]string{"container": id}, RunOptions{DryRun: true})
		require.NoError(t, err)
		opAllowed := report.Run.Status != RunDenied
		require.Equal(t, restAllowed, opAllowed, "the REST action endpoint and the operation pipeline disagree for user %d %s %s", userID, capability, container)
		return restAllowed
	case "shell":
		token := issueTestAccessToken(t, &UserClaims{ID: userID, PasswordVersion: 1, PasswordChanged: true})
		req := httptest.NewRequest(http.MethodGet, "/ws/shell/"+id, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		c := echo.New().NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues(id)
		require.NoError(t, handleGETWsShellId(cli)(c))
		// Past authorisation the plain HTTP request fails the WebSocket upgrade with 400.
		return rec.Code == http.StatusBadRequest
	case "files":
		c, rec := matrixContext(http.MethodGet, "/containers/"+id+"/files", claims, id, nil, "")
		require.NoError(t, handleGETContainerFiles(cli)(c))
		return passed(rec.Code)
	case "scan":
		c, rec := matrixContext(http.MethodPost, "/containers/"+id+"/scan", claims, id, nil, "")
		require.NoError(t, handlePOSTContainersIdScan(cli)(c))
		return rec.Code == http.StatusOK
	case "update-limits":
		c, rec := matrixContext(http.MethodPost, "/containers/"+id+"/update", claims, id, nil, `{"memory_mb":64}`)
		require.NoError(t, handlePOSTContainersUpdate(cli)(c))
		return rec.Code == http.StatusOK
	}
	t.Fatalf("unknown capability %q", capability)
	return false
}

type explainedCapability struct {
	Allowed bool           `json:"allowed"`
	Summary string         `json:"summary"`
	Reasons []accessReason `json:"reasons"`
}

type explainResponse struct {
	User struct {
		ID           uint   `json:"id"`
		Username     string `json:"username"`
		IsRestricted bool   `json:"is_restricted"`
	} `json:"user"`
	Container struct {
		Name       string `json:"name"`
		IsPlatform bool   `json:"is_platform"`
		IsExcluded bool   `json:"is_excluded"`
		IsRemote   bool   `json:"is_remote"`
	} `json:"container"`
	Patterns     []explainPatternView `json:"patterns"`
	Capabilities []struct {
		Capability string `json:"capability"`
		explainedCapability
	} `json:"capabilities"`
	Warnings []string        `json:"warnings"`
	Toggles  map[string]bool `json:"server_toggles"`
}

func (r explainResponse) capability(id string) explainedCapability {
	for _, c := range r.Capabilities {
		if c.Capability == id {
			return c.explainedCapability
		}
	}
	return explainedCapability{}
}

func explain(t *testing.T, e *echo.Echo, userID int, container string) explainResponse {
	t.Helper()
	rec := accessCall(e, accAdmin, http.MethodGet, fmt.Sprintf("/api/admin/access/explain?user_id=%d&container=%s", userID, container), "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out explainResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

// The explainer is only worth anything if it agrees with the handlers that
// really enforce access. For every account, container and capability the answer
// of the real handler (and, for lifecycle actions, of both the REST endpoint and
// the operation pipeline) must equal the explanation.
func TestExplain_AgreesWithEnforcementMatrix(t *testing.T) {
	configs := map[string][5]bool{
		"everything enabled":    {true, true, true, true, true},
		"restrictive server":    {true, false, true, false, false},
		"nothing on the server": {false, false, false, false, false},
	}
	blocked := make(chan struct{})
	prevScan := scanner.ScanImageFunc
	scanner.ScanImageFunc = func(ctx context.Context, _ *client.Client, _ string) (map[string]interface{}, error) {
		<-blocked
		return nil, errors.New("scan fake released")
	}
	t.Cleanup(func() { scanner.ScanImageFunc = prevScan })

	for name, toggles := range configs {
		toggles := toggles
		t.Run(name, func(t *testing.T) {
			cli := matrixSetup(t, toggles)
			excludedContainerNames = []string{"secret-internal"}
			e := newAccessEcho(cli, registerAccessRoutes)

			for _, user := range matrixUsers {
				for _, container := range []string{"web", "db", "lighthouse", "secret-internal"} {
					explained := explain(t, e, user, container)
					for _, id := range matrixCapabilityIDs {
						got := explained.capability(id)
						want := realOutcome(t, cli, user, container, id)
						assert.Equal(t, want, got.Allowed, "user %d on %q, %s: the explainer says %q but enforcement answered allowed=%v", user, container, id, got.Summary, want)
						for _, r := range got.Reasons {
							assert.NotEqual(t, "explainer_mismatch", r.Code, "user %d on %q, %s: the reason chain disagrees with its enforcement code path", user, container, id)
						}
						if !got.Allowed {
							assert.True(t, strings.HasPrefix(got.Summary, "Denied"), got.Summary)
						}
					}
				}
			}
		})
	}
}

// The container list must agree with the explainer's "view" too.
func TestExplain_ViewAgreesWithTheContainerList(t *testing.T) {
	cli := matrixSetup(t, [5]bool{true, true, true, true, true})
	excludedContainerNames = []string{"secret-internal"}
	e := newAccessEcho(cli, registerAccessRoutes)
	for _, user := range matrixUsers {
		claims := matrixClaims(user)
		if claims == nil {
			continue
		}
		apiContainersCacheMu.Lock()
		apiContainersCacheTS = apiContainersCacheTS.AddDate(-1, 0, 0)
		apiContainersCache = nil
		apiContainersCacheMu.Unlock()
		c, rec := matrixContext(http.MethodGet, "/containers", claims, "", nil, "")
		require.NoError(t, handleGETContainers(cli)(c))
		require.Equal(t, http.StatusOK, rec.Code)
		var listed []Container
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listed))
		visible := map[string]bool{}
		for _, ctr := range listed {
			visible[ctr.Name] = true
		}
		for _, container := range []string{"web", "db", "lighthouse", "secret-internal"} {
			assert.Equal(t, visible[container], explain(t, e, user, container).capability("view").Allowed, "user %d, container %q", user, container)
		}
	}
}

func TestExplain_ReasonsNameTheDecidingCheck(t *testing.T) {
	cli := matrixSetup(t, [5]bool{true, false, true, true, true})
	excludedContainerNames = []string{"secret-internal"}
	e := newAccessEcho(cli, registerAccessRoutes)

	reason := func(r explainedCapability, code string) *accessReason {
		for i := range r.Reasons {
			if r.Reasons[i].Code == code {
				return &r.Reasons[i]
			}
		}
		return nil
	}

	t.Run("a pattern from the team is credited to the team", func(t *testing.T) {
		out := explain(t, e, accTeamDB, "db")
		restart := out.capability("restart")
		require.True(t, restart.Allowed, restart.Summary)
		p := reason(restart, "pattern")
		require.NotNil(t, p)
		assert.Equal(t, reasonPass, p.Status)
		assert.Equal(t, patternSourceTeam, p.Source)
		assert.Contains(t, p.Message, `"^db$"`)
		assert.Contains(t, p.Message, "db-team")
		f := reason(restart, "permission_flag")
		require.NotNil(t, f)
		assert.Equal(t, patternSourceTeam, f.Source, "can_restart comes from the team, not the account")
		assert.Contains(t, out.Warnings[0], "replaced by team", "the account's own .* is replaced, not merged")
		require.Len(t, out.Patterns, 1)
		assert.True(t, out.Patterns[0].Matches)
	})

	t.Run("a hidden container is denied by the pattern, naming the patterns", func(t *testing.T) {
		out := explain(t, e, accWebOnly, "db")
		view := out.capability("view")
		assert.False(t, view.Allowed)
		p := reason(view, "pattern")
		require.NotNil(t, p)
		assert.Equal(t, reasonFail, p.Status)
		assert.Contains(t, p.Message, "^web$ (user)")
		assert.True(t, strings.HasPrefix(view.Summary, "Denied: No visibility pattern matches"))
	})

	t.Run("the server toggle is named as the toggle", func(t *testing.T) {
		stop := explain(t, e, accOperator, "web").capability("stop")
		assert.False(t, stop.Allowed)
		tg := reason(stop, "server_toggle")
		require.NotNil(t, tg)
		assert.Equal(t, reasonFail, tg.Status)
		assert.Contains(t, tg.Message, "ALLOW_STOP is off")
		flag := reason(stop, "permission_flag")
		assert.Equal(t, reasonPass, flag.Status, "the account holds can_stop; it is the server that says no")

		adminStop := explain(t, e, accAdmin, "web").capability("stop")
		assert.True(t, adminStop.Allowed, "administrators bypass the toggle")
		assert.Equal(t, reasonSkip, reason(adminStop, "server_toggle").Status)
	})

	t.Run("a missing permission flag is reported for the account and its team", func(t *testing.T) {
		restart := explain(t, e, accWebOnly, "web").capability("restart")
		assert.False(t, restart.Allowed)
		f := reason(restart, "permission_flag")
		assert.Equal(t, reasonFail, f.Status)
		assert.Contains(t, f.Message, "can_restart is not granted")
		team := explain(t, e, accTeamHealth, "web").capability("restart")
		assert.Contains(t, reason(team, "permission_flag").Message, `"sre"`, "a team member is told the team was checked too")
	})

	t.Run("the platform container is protected and EXCLUDE_CONTAINERS hides even from administrators", func(t *testing.T) {
		out := explain(t, e, accAdmin, "lighthouse")
		assert.True(t, out.Container.IsPlatform)
		stop := out.capability("stop")
		assert.False(t, stop.Allowed)
		assert.Equal(t, reasonFail, reason(stop, "platform_container").Status)
		assert.True(t, out.capability("restart").Allowed, "administrators may restart the platform container")

		matchAll := explain(t, e, accMatchAll, "lighthouse")
		assert.True(t, matchAll.capability("view").Allowed, "a pattern that matches the platform container makes it readable")
		assert.False(t, matchAll.capability("restart").Allowed)
		assert.False(t, matchAll.capability("files").Allowed)
		assert.Contains(t, matchAll.Warnings[len(matchAll.Warnings)-1], "platform container")

		excluded := explain(t, e, accAdmin, "secret-internal")
		assert.True(t, excluded.Container.IsExcluded)
		view := excluded.capability("view")
		assert.False(t, view.Allowed)
		assert.Equal(t, reasonFail, reason(view, "excluded_container").Status)
		assert.True(t, excluded.capability("logs").Allowed, "administrators can still read the logs of an excluded container")
		assert.Equal(t, reasonSkip, reason(excluded.capability("logs"), "excluded_container").Status)
	})

	t.Run("an administrator still needs ALLOW_SHELL and, for the terminal, can_shell", func(t *testing.T) {
		out := explain(t, e, accAdminNoShell, "web")
		shell := out.capability("shell")
		assert.False(t, shell.Allowed)
		assert.Equal(t, reasonFail, reason(shell, "permission_flag").Status)
		assert.True(t, out.capability("files").Allowed, "the file explorer does not require the flag from administrators")
	})

	t.Run("a deactivated account is refused everywhere", func(t *testing.T) {
		out := explain(t, e, accInactive, "web")
		for _, c := range out.Capabilities {
			assert.False(t, c.Allowed, c.Capability)
			assert.Equal(t, "account_active", c.Reasons[0].Code)
			assert.Equal(t, reasonFail, c.Reasons[0].Status)
		}
	})

	t.Run("patterns that enforcement skips are called out", func(t *testing.T) {
		out := explain(t, e, accBrokenOnly, "web")
		require.Len(t, out.Patterns, 1)
		assert.False(t, out.Patterns[0].Valid)
		assert.NotEmpty(t, out.Patterns[0].Error)
		joined := strings.Join(out.Warnings, "\n")
		assert.Contains(t, joined, "is ignored by enforcement")
		assert.False(t, out.capability("view").Allowed)
		assert.Contains(t, out.capability("view").Summary, "None of the account's visibility patterns is usable")
	})

	t.Run("a team member without the restricted flag is explained", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", accTeamDB).Update("is_restricted_access", false).Error)
		patternGeneration.Add(1)
		out := explain(t, e, accTeamDB, "web")
		assert.True(t, out.User.IsRestricted)
		assert.Contains(t, strings.Join(out.Warnings, "\n"), "restricted to the visibility patterns")
		assert.False(t, out.capability("view").Allowed, "the team's ^db$ applies")
	})

	t.Run("server toggles are echoed", func(t *testing.T) {
		out := explain(t, e, accAdmin, "web")
		assert.Equal(t, map[string]bool{"allow_start": true, "allow_stop": false, "allow_restart": true, "allow_delete": true, "allow_shell": true}, out.Toggles)
	})
}

func TestExplain_RejectsBadRequests(t *testing.T) {
	cli := matrixSetup(t, [5]bool{true, true, true, true, true})
	e := newAccessEcho(cli, registerAccessRoutes)
	tests := []struct {
		name  string
		query string
		want  int
	}{
		{"missing user", "container=web", http.StatusBadRequest},
		{"non-numeric user", "user_id=abc&container=web", http.StatusBadRequest},
		{"zero user", "user_id=0&container=web", http.StatusBadRequest},
		{"injection in user", "user_id=1%20OR%201=1&container=web", http.StatusBadRequest},
		{"missing container", "user_id=1", http.StatusBadRequest},
		{"path traversal", "user_id=1&container=../etc/passwd", http.StatusBadRequest},
		{"space in container", "user_id=1&container=a%20b", http.StatusBadRequest},
		{"newline in container", "user_id=1&container=a%0Ab", http.StatusBadRequest},
		{"huge container", "user_id=1&container=" + strings.Repeat("a", 300), http.StatusBadRequest},
		{"bad node", "user_id=1&container=web&node_id=bad%20node", http.StatusBadRequest},
		{"unknown user", "user_id=424242&container=web", http.StatusNotFound},
		{"unknown container", fmt.Sprintf("user_id=%d&container=ghost", accWebOnly), http.StatusNotFound},
		{"container on another node", fmt.Sprintf("user_id=%d&container=web&node_id=elsewhere", accWebOnly), http.StatusNotFound},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			rec := accessCall(e, accAdmin, http.MethodGet, "/api/admin/access/explain?"+tc.query, "")
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
		})
	}
}

func TestExplain_WarningsIsAnEmptyListNotNull(t *testing.T) {
	cli := matrixSetup(t, [5]bool{true, true, true, true, true})
	e := newAccessEcho(cli, registerAccessRoutes)
	rec := accessCall(e, accAdmin, http.MethodGet, fmt.Sprintf("/api/admin/access/explain?user_id=%d&container=web", accAdmin), "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	assert.JSONEq(t, `[]`, string(raw["warnings"]))
}

func TestExplain_RemoteContainersUseNodeCapabilities(t *testing.T) {
	cli := matrixSetup(t, [5]bool{true, true, true, true, true})
	LighthouseMode = "hub"
	NodeID = "hub-node"
	conn := &resourceRPCConn{responses: map[string]json.RawMessage{"container_action": json.RawMessage(`{"status":"success"}`)}}
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.Spokes["exp-spoke"] = conn
	cluster.GlobalHub.SpokeCapabilities["exp-spoke"] = map[string]bool{"actions": true, "logs": true}
	cluster.GlobalHub.SpokeContainers["exp-spoke"] = []map[string]interface{}{
		{"Id": strings.Repeat("e5", 32), "Names": []interface{}{"/web-remote"}, "Image": "nginx", "State": "running"},
	}
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.Spokes, "exp-spoke")
		delete(cluster.GlobalHub.SpokeCapabilities, "exp-spoke")
		delete(cluster.GlobalHub.SpokeContainers, "exp-spoke")
		cluster.GlobalHub.Unlock()
	})
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", accOperator).Update("allowed_containers", "^web-remote$").Error)
	patternGeneration.Add(1)
	e := newAccessEcho(cli, registerAccessRoutes)

	out := explain(t, e, accOperator, "web-remote")
	assert.True(t, out.Container.IsRemote)
	assert.True(t, out.capability("view").Allowed)
	assert.True(t, out.capability("logs").Allowed)
	assert.True(t, out.capability("restart").Allowed)
	shell := out.capability("shell")
	assert.False(t, shell.Allowed, "the node did not announce the shell capability")
	assert.Contains(t, shell.Summary, "has not announced")
	assert.False(t, out.capability("files").Allowed)
	assert.Contains(t, out.capability("files").Summary, "remote nodes")
	assert.False(t, out.capability("update-limits").Allowed)

	// The REST endpoint and the operation pipeline agree with the explanation.
	claims := matrixClaims(accOperator)
	c, rec := matrixContext(http.MethodPost, "/containers/x/action", claims, strings.Repeat("e5", 32), url.Values{"action": {"restart"}}, "")
	require.NoError(t, handlePOSTContainersIdAction(cli)(c))
	assert.Equal(t, http.StatusOK, rec.Code)

	other := explain(t, e, accWebOnly, "web-remote")
	assert.False(t, other.capability("view").Allowed, "a remote container is subject to the same patterns")
	assert.False(t, other.capability("restart").Allowed)

	byID := explain(t, e, accOperator, strings.Repeat("e5", 32)[:16])
	assert.Equal(t, "web-remote", byID.Container.Name, "remote containers can be named by ID prefix")
}

func TestAccessUsers_PickerIsSearchableAndBounded(t *testing.T) {
	cli := matrixSetup(t, [5]bool{true, true, true, true, true})
	e := newAccessEcho(cli, registerAccessRoutes)
	var seeded int64
	require.NoError(t, db.GormDB.Model(&db.User{}).Count(&seeded).Error)
	var bulk []db.User
	for i := 0; i < 120; i++ {
		bulk = append(bulk, db.User{Username: fmt.Sprintf("bulk-user-%03d", i), Email: fmt.Sprintf("bulk-%d@test", i)})
	}
	require.NoError(t, db.GormDB.CreateInBatches(&bulk, 50).Error)

	type usersResponse struct {
		Users []struct {
			ID       uint        `json:"id"`
			Username string      `json:"username"`
			Team     interface{} `json:"team"`
		} `json:"users"`
	}
	list := func(query string) usersResponse {
		rec := accessCall(e, accAdmin, http.MethodGet, "/api/admin/access/users"+query, "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out usersResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out
	}
	assert.Len(t, list("").Users, 50, "the default page is bounded")
	assert.Len(t, list("?limit=3").Users, 3)
	assert.Len(t, list("?limit=100").Users, 100)
	assert.Len(t, list("?limit=100000").Users, 50, "an absurd limit falls back to the default")
	assert.Len(t, list("?limit=abc").Users, 50)
	found := list("?q=" + fmt.Sprintf("acc-user-%d", accWebOnly))
	require.Len(t, found.Users, 1)
	assert.Equal(t, uint(accWebOnly), found.Users[0].ID)
	assert.Len(t, list("?q=ACC-USER-92&limit=100").Users, int(seeded), "the search ignores case")
	assert.Empty(t, list("?q=%25").Users, "LIKE wildcards in the search term are literal")
	assert.Empty(t, list("?q=_____________").Users)
	assert.Equal(t, http.StatusBadRequest, accessCall(e, accAdmin, http.MethodGet, "/api/admin/access/users?q="+strings.Repeat("a", 65), "").Code)
	assert.NotContains(t, accessCall(e, accAdmin, http.MethodGet, "/api/admin/access/users", "").Body.String(), "password")
}

// The REST action endpoint used to let a non-administrator whose pattern matched
// the LightHouse container restart it, while the operation pipeline refused.
func TestRESTAction_PlatformContainerIsForAdministrators(t *testing.T) {
	cli := matrixSetup(t, [5]bool{true, true, true, true, true})
	platform := matrixID("lighthouse")
	call := func(user int, action string) int {
		c, rec := matrixContext(http.MethodPost, "/containers/x/action", matrixClaims(user), platform, url.Values{"action": {action}}, "")
		require.NoError(t, handlePOSTContainersIdAction(cli)(c))
		return rec.Code
	}
	assert.Equal(t, http.StatusNotFound, call(accMatchAll, "restart"), "a pattern match is not enough to touch the platform container")
	assert.Equal(t, http.StatusNotFound, call(accMatchAll, "start"))
	assert.Equal(t, http.StatusForbidden, call(accMatchAll, "stop"))
	assert.Equal(t, http.StatusOK, call(accAdmin, "restart"))
	assert.Equal(t, http.StatusForbidden, call(accAdmin, "stop"))
	assert.Equal(t, http.StatusForbidden, call(accAdmin, "remove"))
}
