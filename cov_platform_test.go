package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/require"
	"lighthouse/db"
)

// covPlatEnv is the whole HTTP stack (buildRouter: JWT auth, session gate,
// policy gates, feature routes) over a fresh in-memory database with one user
// per role. Requests carry real bearer tokens, so every call passes through the
// same middleware as production.
type covPlatEnv struct {
	t      *testing.T
	e      *echo.Echo
	users  map[string]*db.User
	tokens map[string]string
}

// covPlatNewEnv creates the users admin, health (system health permission),
// plain (restricted, sees only "^web$"), deleter (can_delete) and ghost
// (deactivated after its token was issued).
func covPlatNewEnv(t *testing.T, cli *client.Client) *covPlatEnv {
	t.Helper()
	setupIdentityDB(t)
	origMode, origClient, origProxy, origExcluded := LighthouseMode, ClientAccessEnabled, TrustProxy, excludedContainerNames
	LighthouseMode, ClientAccessEnabled, TrustProxy, excludedContainerNames = "standalone", false, false, nil
	t.Cleanup(func() {
		LighthouseMode, ClientAccessEnabled, TrustProxy, excludedContainerNames = origMode, origClient, origProxy, origExcluded
	})

	env := &covPlatEnv{t: t, users: map[string]*db.User{}, tokens: map[string]string{}}
	env.e = buildRouter(cli, nil, false)
	env.addUser("admin", true, nil)
	env.addUser("health", false, map[string]interface{}{"can_view_system_health": true})
	env.addUser("plain", false, map[string]interface{}{"allowed_containers": "^web$"})
	env.addUser("deleter", false, map[string]interface{}{"can_delete": true})
	env.addUser("ghost", false, nil)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", env.users["ghost"].ID).Update("is_active", false).Error)
	patternGeneration.Add(1)
	return env
}

func (env *covPlatEnv) addUser(name string, admin bool, updates map[string]interface{}) *db.User {
	env.t.Helper()
	u := createIdentityUser(env.t, name, admin)
	if len(updates) > 0 {
		require.NoError(env.t, db.GormDB.Model(&db.User{}).Where("id = ?", u.ID).Updates(updates).Error)
	}
	require.NoError(env.t, db.GormDB.First(u, u.ID).Error)
	env.users[name] = u
	env.tokens[name] = identitySessionToken(env.t, env.e, u)
	return u
}

// do sends a request as the named user ("" = unauthenticated). A body that is
// not empty is sent as JSON.
func (env *covPlatEnv) do(who, method, target, body string) *httptest.ResponseRecorder {
	env.t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, target, nil)
	} else {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	}
	if who != "" {
		tok, ok := env.tokens[who]
		require.True(env.t, ok, "unknown test user %q", who)
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	env.e.ServeHTTP(rec, req)
	return rec
}

// doWithHeader sends a request with custom headers and no session token.
func (env *covPlatEnv) doWithHeader(method, target string, headers map[string]string) *httptest.ResponseRecorder {
	env.t.Helper()
	req := httptest.NewRequest(method, target, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	env.e.ServeHTTP(rec, req)
	return rec
}

// json decodes the recorded body into a generic map.
func covPlatJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	return out
}

func covPlatAuditCount(t *testing.T, action string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("action = ?", action).Count(&n).Error)
	return n
}

// covPlatDocker is a minimal mocked Docker daemon: the handler map is keyed by
// "METHOD suffix-of-path" and the first matching entry wins; anything else is a
// 404 so unexpected calls surface as errors.
type covPlatDocker struct {
	routes []covPlatRoute
	// fallback answers requests no route matches (ok=false -> 404).
	fallback func(req *http.Request) (status int, body string, ok bool)
	mu       sync.Mutex
	calls    []string
}

type covPlatRoute struct {
	method, suffix string
	status         int
	body           string
}

func (d *covPlatDocker) client(t *testing.T) *client.Client {
	return mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		d.mu.Lock()
		d.calls = append(d.calls, req.Method+" "+req.URL.Path)
		d.mu.Unlock()
		for _, r := range d.routes {
			if r.method == req.Method && strings.HasSuffix(req.URL.Path, r.suffix) {
				return makeResponse(r.status, r.body), nil
			}
		}
		if d.fallback != nil {
			if status, body, ok := d.fallback(req); ok {
				return makeResponse(status, body), nil
			}
		}
		return makeResponse(http.StatusNotFound, `{"message":"not found"}`), nil
	})
}
