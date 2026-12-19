package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"

	"lighthouse/db"
)

// Route matrix guard.
//
// The real router (buildRouter, the same constructor main() uses) is enumerated
// with e.Routes() and every route is pushed through the auth layer: the route
// policy matrix in feat_apicli_routes.go must classify every route, and each
// class must behave as classified. The registered route list is also pinned in
// frontend/tests/fixtures/backend-routes.json (regenerate with UPDATE_ROUTES=1)
// so the frontend contract test and this suite are forced to follow any change.

const (
	rmGoldenRel   = "frontend/tests/fixtures/backend-routes.json"
	rmDummyParam  = "999999"
	rmSecretKey   = "route-matrix-signing-key-0123456789abcdef"
	rmMetricsTok  = "rm-metrics-token"
	rmReqTimeout  = 500 * time.Millisecond
	rmNotFoundKey = "echo_route_not_found"
)

type rmRoute struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

func (r rmRoute) String() string { return r.Method + " " + r.Path }

var (
	rmParamRe = regexp.MustCompile(`:[A-Za-z0-9_]+`)
	rmAddrSeq atomic.Uint64
)

// rmConcrete substitutes a dummy value for every :param and wildcard.
func rmConcrete(path string) string {
	return strings.ReplaceAll(rmParamRe.ReplaceAllString(path, rmDummyParam), "*", "x")
}

// rmNextAddr gives every request its own client address so the global rate
// limiter (100 req/s per IP) never interferes with the matrix.
func rmNextAddr() string {
	n := rmAddrSeq.Add(1)
	return fmt.Sprintf("10.%d.%d.%d:4000", (n>>16)&255, (n>>8)&255, n&255)
}

type rmEnv struct {
	e      *echo.Echo
	routes []rmRoute

	adminJWT, userJWT, forceJWT, deactJWT string
	patReadAdmin                          string // admin-owned, scopes: read
	patFullAdmin                          string // admin-owned, scopes: read,write,exec
	patWriteAdmin                         string // admin-owned, scopes: read,write
	patDeactivated                        string // owner deactivated
	secrets                               []string
}

func rmRealRoutes(e *echo.Echo) []rmRoute {
	seen := map[string]bool{}
	var out []rmRoute
	for _, r := range e.Routes() {
		if r.Method == rmNotFoundKey {
			continue
		}
		rt := rmRoute{Method: r.Method, Path: r.Path}
		if !seen[rt.String()] {
			seen[rt.String()] = true
			out = append(out, rt)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}

// rmSetClientAccess deliberately sets strict/relaxed client access and restores
// the previous values afterwards.
func rmSetClientAccess(t *testing.T, strict bool) {
	t.Helper()
	prevEnabled, prevOrigins := ClientAccessEnabled, allowedOrigins
	ClientAccessEnabled, allowedOrigins = strict, nil
	t.Cleanup(func() { ClientAccessEnabled, allowedOrigins = prevEnabled, prevOrigins })
}

func rmSign(t *testing.T, claims UserClaims, tokenType string, ttl time.Duration, key []byte) string {
	t.Helper()
	claims.TokenType = tokenType
	claims.RegisteredClaims = jwt.RegisteredClaims{
		ID:        identityNewUUID(),
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(ttl)),
		IssuedAt:  jwt.NewNumericDate(time.Now().Add(-time.Minute)),
	}
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, &claims).SignedString(key)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return s
}

func rmCreateUser(t *testing.T, u db.User, active bool) db.User {
	t.Helper()
	if err := db.GormDB.Create(&u).Error; err != nil {
		t.Fatalf("create user %s: %v", u.Username, err)
	}
	if !active {
		if err := db.GormDB.Model(&db.User{}).Where("id = ?", u.ID).Update("is_active", false).Error; err != nil {
			t.Fatalf("deactivate %s: %v", u.Username, err)
		}
	}
	return u
}

func rmCreatePAT(t *testing.T, owner db.User, scopes string) string {
	t.Helper()
	plain, err := generateApiTokenString()
	if err != nil {
		t.Fatalf("generate pat: %v", err)
	}
	exp := time.Now().Add(24 * time.Hour)
	tok := db.ApiToken{UserID: owner.ID, Name: "rm-" + scopes, Token: hashApiToken(plain), Prefix: plain[:12], Scopes: scopes, ExpiresAt: &exp}
	if err := db.GormDB.Create(&tok).Error; err != nil {
		t.Fatalf("create pat: %v", err)
	}
	return plain
}

// rmNewEnv builds the real router on a fresh in-memory database with one user
// per scenario. Process-wide settings it touches are restored on cleanup.
func rmNewEnv(t *testing.T) *rmEnv {
	t.Helper()
	prevMode, prevKey, prevTrust := LighthouseMode, SECRET_KEY, TrustProxy
	LighthouseMode, SECRET_KEY, TrustProxy = "standalone", []byte(rmSecretKey), false
	t.Cleanup(func() { LighthouseMode, SECRET_KEY, TrustProxy = prevMode, prevKey, prevTrust })
	t.Setenv("DEMO_MODE", "")
	t.Setenv("METRICS_TOKEN", rmMetricsTok)
	rmSetClientAccess(t, false)

	if err := db.InitDB(":memory:"); err != nil {
		t.Fatalf("init db: %v", err)
	}
	// Leave a pristine database behind for tests that rely on the package default.
	t.Cleanup(func() { _ = db.InitDB(":memory:") })

	env := &rmEnv{}
	admin := rmCreateUser(t, db.User{Username: "rm-admin", Email: "rm-admin@example.test", Password: "rm-admin-pw-hash", IsAdmin: true, PasswordChanged: true, IsActive: true}, true)
	user := rmCreateUser(t, db.User{Username: "rm-viewer", Email: "rm-viewer@example.test", Password: "rm-viewer-pw-hash", PasswordChanged: true, IsActive: true}, true)
	force := rmCreateUser(t, db.User{Username: "rm-forcepw", Email: "rm-forcepw@example.test", Password: "rm-force-pw-hash", IsActive: true}, true)
	deact := rmCreateUser(t, db.User{Username: "rm-deactivated", Email: "rm-deact@example.test", Password: "rm-deact-pw-hash", PasswordChanged: true, IsAdmin: true}, false)
	deactOwner := rmCreateUser(t, db.User{Username: "rm-deact-pat-owner", Email: "rm-deact-pat@example.test", Password: "rm-deact2-pw-hash", PasswordChanged: true, IsAdmin: true}, true)

	claimsFor := func(u db.User) UserClaims {
		return UserClaims{ID: int(u.ID), Username: u.Username, PasswordVersion: 1, IsActive: true, PasswordChanged: u.PasswordChanged, IsAdmin: u.IsAdmin}
	}
	key := []byte(rmSecretKey)
	env.adminJWT = rmSign(t, claimsFor(admin), tokenTypeAccess, time.Hour, key)
	env.userJWT = rmSign(t, claimsFor(user), tokenTypeAccess, time.Hour, key)
	env.forceJWT = rmSign(t, claimsFor(force), tokenTypeAccess, time.Hour, key)
	env.deactJWT = rmSign(t, claimsFor(deact), tokenTypeAccess, time.Hour, key)
	env.patReadAdmin = rmCreatePAT(t, admin, "read")
	env.patWriteAdmin = rmCreatePAT(t, admin, "read,write")
	env.patFullAdmin = rmCreatePAT(t, admin, "read,write,exec")
	env.patDeactivated = rmCreatePAT(t, deactOwner, "read,write,exec")
	if err := db.GormDB.Model(&db.User{}).Where("id = ?", deactOwner.ID).Update("is_active", false).Error; err != nil {
		t.Fatalf("deactivate pat owner: %v", err)
	}

	env.secrets = []string{
		rmSecretKey, rmMetricsTok, env.adminJWT, env.userJWT, env.patReadAdmin, env.patFullAdmin,
		"rm-admin-pw-hash", "rm-viewer-pw-hash", "rm-admin@example.test", "rm-viewer@example.test", "rm-forcepw@example.test",
	}

	env.e = buildRouter(nil, nil, false)
	env.routes = rmRealRoutes(env.e)
	return env
}

type rmResp struct {
	Code int
	Body string
	Hdr  http.Header
}

func (r rmResp) errCode() string {
	var m map[string]any
	if json.Unmarshal([]byte(r.Body), &m) != nil {
		return ""
	}
	s, _ := m["code"].(string)
	return s
}

func (r rmResp) isJWTLayerRejection() bool {
	return strings.Contains(r.Body, "missing or malformed jwt") || strings.Contains(r.Body, "invalid or expired jwt")
}

// do serves one request through the whole middleware chain. headers override
// the default same-origin web client headers when non-nil.
func (env *rmEnv) do(rt rmRoute, bearer string, headers map[string]string) rmResp {
	ctx, cancel := context.WithTimeout(context.Background(), rmReqTimeout)
	defer cancel()
	req := httptest.NewRequest(rt.Method, rmConcrete(rt.Path), nil).WithContext(ctx)
	req.RemoteAddr = rmNextAddr()
	if headers == nil {
		headers = map[string]string{headerLightHouseClient: clientHeaderWeb, "Origin": "http://" + req.Host}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	env.e.ServeHTTP(rec, req)
	return rmResp{Code: rec.Code, Body: rec.Body.String(), Hdr: rec.Header()}
}

func rmIsWS(rt rmRoute) bool { return strings.HasPrefix(rt.Path, "/ws/") }

func rmAnn(t *testing.T, rt rmRoute) RouteAnnotation {
	t.Helper()
	ann, ok := LookupRouteAnnotation(rt.Method, rt.Path)
	if !ok {
		t.Fatalf("route %s has no entry in the route policy matrix", rt)
	}
	return ann
}

// rmIsOpen reports whether a route is served outside the JWT-protected /api group.
func rmIsOpen(ann RouteAnnotation) bool {
	return ann.Class == RoutePublic || ann.Class == RouteHealth || ann.Class == RouteMetrics
}

// rmProtected returns the routes behind the JWT middleware (REST routes of
// authenticated/admin class).
func (env *rmEnv) protected(t *testing.T) []rmRoute {
	t.Helper()
	var out []rmRoute
	for _, rt := range env.routes {
		ann := rmAnn(t, rt)
		if rmIsOpen(ann) {
			continue
		}
		out = append(out, rt)
	}
	return out
}

func rmIsAdminRoute(rt rmRoute, ann RouteAnnotation) bool {
	return ann.Class == RouteAdmin || ann.Permission == "admin" || strings.HasPrefix(rt.Path, "/api/admin/")
}

func TestRouteMatrix_Classification(t *testing.T) {
	env := rmNewEnv(t)
	if len(env.routes) < 100 {
		t.Fatalf("suspiciously few routes registered: %d", len(env.routes))
	}

	registered := map[string]bool{}
	valid := map[RouteClass]bool{RoutePublic: true, RouteHealth: true, RouteMetrics: true, RouteAuthenticated: true, RouteAdmin: true, RouteHub: true}
	var unclassified, invalid, openUnderAPIGroup, adminMismatch []string
	for _, rt := range env.routes {
		registered[routeAnnKey(rt.Method, rt.Path)] = true
		ann, ok := LookupRouteAnnotation(rt.Method, rt.Path)
		if !ok {
			unclassified = append(unclassified, rt.String())
			continue
		}
		if !valid[ann.Class] {
			invalid = append(invalid, fmt.Sprintf("%s -> %q", rt, ann.Class))
		}
		// Anything under /api that is not on the explicit self-authenticating list
		// sits behind the JWT group, so it must not be classified as open.
		if rmIsOpen(ann) && strings.HasPrefix(rt.Path, "/api/") && !rmOpenAPIRoutes[rt.String()] {
			openUnderAPIGroup = append(openUnderAPIGroup, rt.String())
		}
		if strings.HasPrefix(rt.Path, "/api/admin/") && !rmIsAdminRoute(rt, ann) {
			adminMismatch = append(adminMismatch, rt.String())
		}
	}
	var stale []string
	classes := map[RouteClass]int{}
	for _, rt := range env.routes {
		if ann, ok := LookupRouteAnnotation(rt.Method, rt.Path); ok {
			c := ann.Class
			if c == RouteAuthenticated && rmIsAdminRoute(rt, ann) {
				c = "authenticated(admin-gated)"
			}
			classes[c]++
		}
	}
	t.Logf("%d routes; classes: %v", len(env.routes), classes)
	for k := range AllRouteAnnotations() {
		if !registered[k] {
			stale = append(stale, k)
		}
	}
	for name, list := range map[string][]string{
		"routes without a policy-matrix entry":  unclassified,
		"routes with an unknown class":          invalid,
		"stale matrix entries (not registered)": stale,
		"open-class routes inside the JWT-protected /api group (add to rmOpenAPIRoutes only if they self-authenticate)": openUnderAPIGroup,
		"/api/admin routes not classified as admin": adminMismatch,
	} {
		sort.Strings(list)
		if len(list) > 0 {
			t.Errorf("%s (%d):\n  %s", name, len(list), strings.Join(list, "\n  "))
		}
	}
}

// rmOpenAPIRoutes are the /api routes that are deliberately reachable without a
// session because they are how a session is obtained (or describe the login UI).
var rmOpenAPIRoutes = map[string]bool{
	"GET /api/config":             true,
	"POST /api/token":             true,
	"POST /api/token/exchange":    true,
	"POST /api/token/refresh":     true,
	"POST /api/token/mfa":         true,
	"GET /api/auth/providers":     true,
	"GET /api/auth/oidc/login":    true,
	"GET /api/auth/oidc/callback": true,
}

func TestRouteMatrix_OpenRoutesDoNotRequireAuthOrLeak(t *testing.T) {
	env := rmNewEnv(t)
	for _, rt := range env.routes {
		ann := rmAnn(t, rt)
		if !rmIsOpen(ann) || rmIsWS(rt) {
			continue
		}
		t.Run(rt.String(), func(t *testing.T) {
			for name, bearer := range map[string]string{"anonymous": "", "garbage-bearer": "not.a.jwt"} {
				resp := env.do(rt, bearer, nil)
				if resp.isJWTLayerRejection() {
					t.Errorf("%s: public route is behind the JWT layer: %d %s", name, resp.Code, resp.Body)
				}
				if resp.Code >= 500 && !(rt.Path == "/auth/google" && strings.Contains(resp.Body, "not configured")) {
					t.Errorf("%s: unexpected server error %d %s", name, resp.Code, resp.Body)
				}
				for _, s := range env.secrets {
					if strings.Contains(resp.Body, s) {
						t.Errorf("%s: response leaks %q", name, s)
					}
				}
				if ann.Class == RouteMetrics {
					if resp.Code != http.StatusUnauthorized {
						t.Errorf("%s: /metrics with METRICS_TOKEN set must be 401, got %d", name, resp.Code)
					}
					continue
				}
				// Only the credential-taking endpoints may answer an anonymous call
				// with 401/403, and only from their own handler.
				if (resp.Code == http.StatusUnauthorized || resp.Code == http.StatusForbidden) && !rmCredentialRoutes[rt.String()] {
					t.Errorf("%s: public route answered %d %s", name, resp.Code, resp.Body)
				}
			}
		})
	}

	t.Run("metrics accepts the configured token", func(t *testing.T) {
		resp := env.do(rmRoute{http.MethodGet, "/metrics"}, rmMetricsTok, nil)
		if resp.Code == http.StatusUnauthorized || resp.Code == http.StatusForbidden {
			t.Fatalf("metrics rejected the right token: %d", resp.Code)
		}
	})
	t.Run("health and config are open", func(t *testing.T) {
		for _, p := range []string{"/health", "/api/config"} {
			if resp := env.do(rmRoute{http.MethodGet, p}, "", nil); resp.Code != http.StatusOK {
				t.Errorf("GET %s = %d, want 200 (%s)", p, resp.Code, resp.Body)
			}
		}
	})
}

// rmCredentialRoutes verify a credential supplied in the request itself (login,
// refresh token, signed link, webhook signature) and so may reject with 401/403.
var rmCredentialRoutes = map[string]bool{
	"POST /api/token":          true,
	"POST /api/token/exchange": true,
	"POST /api/token/refresh":  true,
	"POST /api/token/mfa":      true,
	"POST /hooks/gitops/:id":   true,
	"GET /ack/oncall/:token":   true,
}

func TestRouteMatrix_NegativeAuth(t *testing.T) {
	env := rmNewEnv(t)
	other := []byte("a-different-signing-key-not-the-servers!!")
	base := UserClaims{ID: 1, Username: "rm-admin", PasswordVersion: 1, IsActive: true, PasswordChanged: true, IsAdmin: true}
	stale := base
	stale.PasswordVersion = 99
	ghost := base
	ghost.ID = 424242
	noneTok, err := jwt.NewWithClaims(jwt.SigningMethodNone, &UserClaims{ID: 1, Username: "rm-admin", IsAdmin: true, IsActive: true, PasswordChanged: true, PasswordVersion: 1,
		RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}

	creds := []struct{ name, bearer string }{
		{"no-credentials", ""},
		{"garbage-bearer", "garbage"},
		{"malformed-jwt", "aaa.bbb.ccc"},
		{"garbage-pat", patIDPrefix + "00000000000000000000000000000000"},
		{"jwt-wrong-key", rmSign(t, base, tokenTypeAccess, time.Hour, other)},
		{"jwt-expired", rmSign(t, base, tokenTypeAccess, -time.Hour, []byte(rmSecretKey))},
		{"jwt-alg-none", noneTok},
		{"refresh-token-as-access", rmSign(t, base, tokenTypeRefresh, time.Hour, []byte(rmSecretKey))},
		{"stale-password-version", rmSign(t, stale, tokenTypeAccess, time.Hour, []byte(rmSecretKey))},
		{"unknown-user", rmSign(t, ghost, tokenTypeAccess, time.Hour, []byte(rmSecretKey))},
	}

	n := 0
	for _, rt := range env.routes {
		ann := rmAnn(t, rt)
		ws := rmIsWS(rt)
		if rmIsOpen(ann) && !ws {
			continue
		}
		for _, c := range creds {
			n++
			resp := env.do(rt, c.bearer, nil)
			if resp.Code != http.StatusUnauthorized {
				t.Errorf("%s with %s: want 401, got %d %.120s", rt, c.name, resp.Code, resp.Body)
			}
			for _, s := range env.secrets {
				if strings.Contains(resp.Body, s) {
					t.Errorf("%s with %s: rejection leaks %q", rt, c.name, s)
				}
			}
		}
	}
	t.Logf("%d unauthenticated requests rejected", n)
}

func TestRouteMatrix_NonAdminForbiddenOnAdminRoutes(t *testing.T) {
	env := rmNewEnv(t)
	n := 0
	for _, rt := range env.protected(t) {
		ann := rmAnn(t, rt)
		if !rmIsAdminRoute(rt, ann) || rmIsWS(rt) {
			continue
		}
		n++
		resp := env.do(rt, env.userJWT, nil)
		if resp.Code != http.StatusForbidden {
			t.Errorf("non-admin %s: want 403, got %d %.160s", rt, resp.Code, resp.Body)
		}
	}
	if n < 30 {
		t.Fatalf("only %d admin-class routes found", n)
	}
	t.Logf("%d admin-class routes forbidden to a non-admin", n)
}

func TestRouteMatrix_NonAdminCannotUseAdminOwnedPATRoutesViaAnotherUsersToken(t *testing.T) {
	// A PAT inherits its owner's rights, nothing more: a PAT owned by the
	// no-permission user must be forbidden on admin routes just like their JWT.
	env := rmNewEnv(t)
	var viewer db.User
	if err := db.GormDB.Where("username = ?", "rm-viewer").First(&viewer).Error; err != nil {
		t.Fatal(err)
	}
	pat := rmCreatePAT(t, viewer, "read,write,exec")
	for _, rt := range env.protected(t) {
		ann := rmAnn(t, rt)
		if !rmIsAdminRoute(rt, ann) || rmIsWS(rt) {
			continue
		}
		resp := env.do(rt, pat, nil)
		if resp.Code != http.StatusForbidden {
			t.Errorf("non-admin PAT %s: want 403, got %d %.160s", rt, resp.Code, resp.Body)
		}
	}
}

func TestRouteMatrix_NoPermissionUserForbiddenOnPermissionedRoutes(t *testing.T) {
	env := rmNewEnv(t)
	n := 0
	for _, rt := range env.protected(t) {
		ann := rmAnn(t, rt)
		if !strings.HasPrefix(ann.Permission, "can_") || rmIsWS(rt) {
			continue
		}
		n++
		resp := env.do(rt, env.userJWT, nil)
		if resp.Code != http.StatusForbidden {
			t.Errorf("user without %s on %s: want 403, got %d %.120s", ann.Permission, rt, resp.Code, resp.Body)
		}
	}
	t.Logf("%d permission-gated routes forbidden to a user without permissions", n)
}

func TestRouteMatrix_ClientAccessStrict(t *testing.T) {
	env := rmNewEnv(t)
	rmSetClientAccess(t, true)

	variants := []struct {
		name    string
		headers map[string]string
	}{
		{"no-client-header-no-origin", map[string]string{}},
		{"origin-but-no-client-header", map[string]string{"Origin": "http://example.com"}},
		{"client-header-but-no-origin", map[string]string{headerLightHouseClient: clientHeaderWeb}},
		{"wrong-client-header", map[string]string{headerLightHouseClient: "cli", "Origin": "http://example.com"}},
		{"cross-origin", map[string]string{headerLightHouseClient: clientHeaderWeb, "Origin": "http://evil.example"}},
	}
	n := 0
	for _, rt := range env.routes {
		if !strings.HasPrefix(rt.Path, "/api") && !strings.HasPrefix(rt.Path, "/ws") {
			continue
		}
		for _, v := range variants {
			if rmIsWS(rt) && (v.name == "origin-but-no-client-header" || v.name == "wrong-client-header") {
				continue // WebSockets are guarded by Origin alone; these variants carry a valid one
			}
			n++
			resp := env.do(rt, env.adminJWT, v.headers)
			if resp.Code != http.StatusForbidden || !strings.Contains(resp.Body, "Access denied") {
				t.Errorf("strict client access, %s: %s with a valid admin token: want 403 Access denied, got %d %.120s", v.name, rt, resp.Code, resp.Body)
			}
		}
	}

	t.Run("state-changing routes reject anonymous cross-site posts", func(t *testing.T) {
		for _, rt := range env.routes {
			if rt.Method == http.MethodGet || !strings.HasPrefix(rt.Path, "/api") {
				continue
			}
			resp := env.do(rt, "", map[string]string{"Origin": "http://evil.example"})
			if resp.Code != http.StatusForbidden {
				t.Errorf("%s from a foreign origin: want 403, got %d", rt, resp.Code)
			}
		}
	})

	t.Run("web client headers are accepted", func(t *testing.T) {
		resp := env.do(rmRoute{http.MethodGet, "/api/user/me"}, env.adminJWT, nil)
		if resp.Code != http.StatusOK {
			t.Fatalf("same-origin web request rejected: %d %s", resp.Code, resp.Body)
		}
	})

	t.Run("PATs bypass the browser header check but not authentication", func(t *testing.T) {
		resp := env.do(rmRoute{http.MethodGet, "/api/user/me"}, env.patReadAdmin, map[string]string{})
		if resp.Code != http.StatusOK {
			t.Fatalf("PAT without web headers: want 200, got %d %s", resp.Code, resp.Body)
		}
		resp = env.do(rmRoute{http.MethodGet, "/api/user/me"}, patIDPrefix+"garbage", map[string]string{})
		if resp.Code != http.StatusUnauthorized {
			t.Fatalf("garbage PAT without web headers: want 401, got %d %s", resp.Code, resp.Body)
		}
	})
	t.Logf("%d strict client-access requests rejected", n)
}

func TestRouteMatrix_ForcePasswordChange(t *testing.T) {
	env := rmNewEnv(t)
	exempt := map[string]bool{"/api/user/change-password": true, "/api/user/me": true}
	n := 0
	for _, rt := range env.protected(t) {
		if rmIsWS(rt) {
			resp := env.do(rt, env.forceJWT, nil)
			if resp.Code != http.StatusUnauthorized {
				t.Errorf("force-password user on %s: want 401, got %d", rt, resp.Code)
			}
			continue
		}
		resp := env.do(rt, env.forceJWT, nil)
		if exempt[rt.Path] {
			if resp.errCode() == "FORCE_PASSWORD_CHANGE" {
				t.Errorf("%s must stay reachable while a password change is pending", rt)
			}
			continue
		}
		n++
		if resp.Code != http.StatusForbidden || resp.errCode() != "FORCE_PASSWORD_CHANGE" {
			t.Errorf("force-password user on %s: want 403 FORCE_PASSWORD_CHANGE, got %d %.120s", rt, resp.Code, resp.Body)
		}
	}
	t.Logf("%d routes blocked by FORCE_PASSWORD_CHANGE", n)
}

func TestRouteMatrix_DeactivatedUserRejectedEverywhere(t *testing.T) {
	env := rmNewEnv(t)
	for _, rt := range env.protected(t) {
		jwtResp := env.do(rt, env.deactJWT, nil)
		patResp := env.do(rt, env.patDeactivated, nil)
		if rmIsWS(rt) {
			if jwtResp.Code != http.StatusUnauthorized {
				t.Errorf("deactivated JWT on %s: want 401, got %d", rt, jwtResp.Code)
			}
			if patResp.Code != http.StatusUnauthorized {
				t.Errorf("deactivated PAT on %s: want 401, got %d", rt, patResp.Code)
			}
			continue
		}
		if jwtResp.Code != http.StatusForbidden || jwtResp.errCode() != "ACCOUNT_DEACTIVATED" {
			t.Errorf("deactivated admin JWT on %s: want 403 ACCOUNT_DEACTIVATED, got %d %.120s", rt, jwtResp.Code, jwtResp.Body)
		}
		if patResp.Code != http.StatusUnauthorized {
			t.Errorf("PAT of a deactivated admin on %s: want 401, got %d %.120s", rt, patResp.Code, patResp.Body)
		}
	}
}

// rmReadScopedMutations are non-GET routes that a read-only token may legitimately
// reach: the MCP transports, whose per-tool scope is enforced on every tool call
// (see identityMCPScopeMiddleware).
func rmReadScopedMutation(rt rmRoute) bool {
	return strings.HasPrefix(rt.Path, "/api/mcp/")
}

func TestRouteMatrix_PATScopes(t *testing.T) {
	env := rmNewEnv(t)
	blocked, sessionOnly, execOnly := 0, 0, 0
	for _, rt := range env.protected(t) {
		if rmIsWS(rt) {
			continue
		}
		need := requiredRouteScope(rt.Method, rt.Path)
		stateChanging := rt.Method != http.MethodGet && rt.Method != http.MethodHead && rt.Method != http.MethodOptions

		if stateChanging {
			if need == scopeRead {
				if !rmReadScopedMutation(rt) {
					t.Errorf("%s changes state but is classified as a read-scope route for personal access tokens", rt)
				}
			} else {
				blocked++
				resp := env.do(rt, env.patReadAdmin, nil)
				if resp.Code != http.StatusForbidden || (resp.errCode() != "PAT_SCOPE_DENIED" && resp.errCode() != "PAT_SESSION_REQUIRED") {
					t.Errorf("read-only PAT on %s: want 403 PAT_SCOPE_DENIED, got %d %.120s", rt, resp.Code, resp.Body)
				}
			}
		} else {
			resp := env.do(rt, env.patReadAdmin, nil)
			if resp.Code == http.StatusUnauthorized || resp.errCode() == "PAT_SCOPE_DENIED" {
				t.Errorf("read-only PAT on safe route %s: want it to pass the scope gate, got %d %.120s", rt, resp.Code, resp.Body)
			}
		}

		switch need {
		case scopeSessionOnly:
			sessionOnly++
			resp := env.do(rt, env.patFullAdmin, nil)
			if resp.Code != http.StatusForbidden || resp.errCode() != "PAT_SESSION_REQUIRED" {
				t.Errorf("full-scope PAT on session-only %s: want 403 PAT_SESSION_REQUIRED, got %d %.120s", rt, resp.Code, resp.Body)
			}
		case scopeExec:
			execOnly++
			resp := env.do(rt, env.patWriteAdmin, nil)
			if resp.Code != http.StatusForbidden || resp.errCode() != "PAT_SCOPE_DENIED" {
				t.Errorf("write-only PAT on exec %s: want 403 PAT_SCOPE_DENIED, got %d %.120s", rt, resp.Code, resp.Body)
			}
		}
	}
	if blocked < 50 || sessionOnly == 0 || execOnly == 0 {
		t.Fatalf("scope matrix looks too small: blocked=%d session=%d exec=%d", blocked, sessionOnly, execOnly)
	}
	t.Logf("read-only PAT blocked on %d state-changing routes; %d session-only, %d exec-only", blocked, sessionOnly, execOnly)
}

// rmAdminForbiddenByDesign lists the routes where an authenticated admin is
// still answered 403 by the handler itself because a host-level switch
// (ALLOW_START, ALLOW_SHELL, file access) is off; the value is the text the
// refusal must carry so that an auth rejection can never hide behind this list.
var rmAdminForbiddenByDesign = map[string]string{
	"GET /api/containers/:id/files":          "File access is disabled",
	"GET /api/containers/:id/files/content":  "File access is disabled",
	"PUT /api/containers/:id/files/content":  "File access is disabled",
	"GET /api/containers/:id/files/download": "File access is disabled",
	"POST /api/containers/:id/files/upload":  "File access is disabled",
	"POST /api/containers/create":            "ALLOW_START",
	"POST /api/stacks/:id/deploy":            "ALLOW_START",
	"GET /ws/shell/:id":                      "Shell access is disabled",
}

func TestRouteMatrix_AdminPositiveControl(t *testing.T) {
	env := rmNewEnv(t)
	// Handlers may touch the working directory (snapshots, bundles); keep them away from the source tree.
	dir := t.TempDir()
	t.Chdir(dir)

	n := 0
	for _, rt := range env.routes {
		ann := rmAnn(t, rt)
		if rmIsOpen(ann) && !rmIsWS(rt) {
			continue
		}
		n++
		resp := env.do(rt, env.adminJWT, nil)
		if resp.Code == http.StatusUnauthorized || resp.Code == http.StatusForbidden {
			if want, ok := rmAdminForbiddenByDesign[rt.String()]; ok && resp.Code == http.StatusForbidden && strings.Contains(resp.Body, want) {
				continue
			}
			t.Errorf("admin on %s: auth layer rejected a valid admin: %d %.160s", rt, resp.Code, resp.Body)
		}
	}
	t.Logf("%d routes reachable by an admin", n)
}

func TestRouteMatrix_GoldenFile(t *testing.T) {
	// Run without touching the database: only the route table matters here.
	prevMode, prevTrust := LighthouseMode, TrustProxy
	LighthouseMode, TrustProxy = "standalone", false
	t.Cleanup(func() { LighthouseMode, TrustProxy = prevMode, prevTrust })
	routes := rmRealRoutes(buildRouter(nil, nil, false))

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join(wd, filepath.FromSlash(rmGoldenRel))

	if os.Getenv("UPDATE_ROUTES") == "1" {
		data, err := json.MarshalIndent(routes, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %d routes to %s", len(routes), golden)
		return
	}

	raw, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("cannot read %s: %v\nRun: UPDATE_ROUTES=1 go test -count=1 -run TestRouteMatrix_GoldenFile .", rmGoldenRel, err)
	}
	var want []rmRoute
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("%s is not valid JSON: %v", rmGoldenRel, err)
	}
	have := map[string]bool{}
	for _, r := range routes {
		have[r.String()] = true
	}
	known := map[string]bool{}
	var added, removed []string
	for _, r := range want {
		known[r.String()] = true
		if !have[r.String()] {
			removed = append(removed, r.String())
		}
	}
	for _, r := range routes {
		if !known[r.String()] {
			added = append(added, r.String())
		}
	}
	if len(added)+len(removed) > 0 {
		t.Fatalf("the registered backend routes differ from %s.\n  added (not in fixture):\n    %s\n  removed (still in fixture):\n    %s\n"+
			"Update the contract fixture with:  UPDATE_ROUTES=1 go test -count=1 -run TestRouteMatrix_GoldenFile .\n"+
			"then re-run the frontend tests (npm test) and add auth/scope entries for any new route to the policy matrix in feat_apicli_routes.go.",
			rmGoldenRel, strings.Join(added, "\n    "), strings.Join(removed, "\n    "))
	}
}
