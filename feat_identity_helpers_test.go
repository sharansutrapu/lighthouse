package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"lighthouse/db"
)

// Shared helpers for the identity tests (feat_identity_*_test.go).

const identityTestPassword = "correct horse battery"

// setupIdentityDB starts a fresh in-memory database and clears every piece of
// in-process identity state, so tests cannot influence each other.
func setupIdentityDB(t *testing.T) {
	t.Helper()
	require.NoError(t, db.InitDB(":memory:"))
	initSecretKey()
	resetSessionCache()
	identityResetPATState()
	loginRateLimit.mu.Lock()
	loginRateLimit.attempts = nil
	loginRateLimit.mu.Unlock()
	t.Setenv("LIGHTHOUSE_FORCE_LOCAL_LOGIN", "")
}

// createIdentityUser inserts an active user with a known password.
func createIdentityUser(t *testing.T, username string, admin bool) *db.User {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(identityTestPassword), bcrypt.MinCost)
	require.NoError(t, err)
	u := &db.User{
		Username: username, Email: username + "@example.test", Password: string(hash),
		IsActive: true, PasswordChanged: true, IsAdmin: admin, PasswordVersion: 1,
		IsRestrictedAccess: !admin, AllowedContainers: ".*",
	}
	require.NoError(t, db.GormDB.Create(u).Error)
	return u
}

// identityEnableMFA turns TOTP on for a user and returns the raw secret and the
// plaintext recovery codes.
func identityEnableMFA(t *testing.T, userID uint) ([]byte, []string) {
	t.Helper()
	secret, err := newTOTPSecret()
	require.NoError(t, err)
	sealed, err := sealSecret(secret)
	require.NoError(t, err)
	now := time.Now()
	require.NoError(t, db.GormDB.Save(&UserMFA{UserID: userID, Secret: sealed, Enabled: true, EnabledAt: &now, CreatedAt: now}).Error)
	codes, err := generateRecoveryCodes(recoveryCodeCount)
	require.NoError(t, err)
	for _, code := range codes {
		normalized, _ := normalizeRecoveryCode(code)
		require.NoError(t, db.GormDB.Create(&UserRecoveryCode{UserID: userID, CodeHash: hashRecoveryCode(normalized), CreatedAt: now}).Error)
	}
	raw, err := totpEncoding.DecodeString(secret)
	require.NoError(t, err)
	return raw, codes
}

// newIdentityTestEcho builds the authentication chain exactly as main() does
// (token auth, session gate, policy gates), plus the public sign-in routes and
// the identity routes, with a few probe routes to call.
func newIdentityTestEcho() *echo.Echo {
	e := echo.New()
	e.IPExtractor = echo.ExtractIPDirect()
	e.POST("/api/token", handlePOSTApiToken())
	e.POST("/api/token/refresh", handlePOSTApiTokenRefresh())
	e.POST("/api/token/exchange", handlePOSTApiTokenExchange())
	registerIdentityPublicRoutes(e, nil)

	r := e.Group("/api")
	r.Use(echojwt.WithConfig(echojwt.Config{
		NewClaimsFunc: func(c echo.Context) jwt.Claims { return new(UserClaims) },
		SigningKey:    SECRET_KEY,
		Skipper:       patAuthSkipper,
	}))
	r.Use(identitySessionGate())
	r.Use(identityPolicyGates()...)
	registerApiTokenRoutes(r)
	registerIdentityRoutes(r, nil)
	r.GET("/user/me", func(c echo.Context) error { return c.JSON(http.StatusOK, map[string]string{"ok": "me"}) })
	r.POST("/user/change-password", handlePOSTUserChangePassword())
	r.GET("/containers", func(c echo.Context) error { return c.JSON(http.StatusOK, []string{}) })
	r.POST("/containers/:id/action", func(c echo.Context) error { return c.JSON(http.StatusOK, map[string]string{"ok": "action"}) })
	r.PUT("/containers/:id/files/content", func(c echo.Context) error { return c.JSON(http.StatusOK, map[string]string{"ok": "write-file"}) })
	r.GET("/ping", func(c echo.Context) error { return c.JSON(http.StatusOK, map[string]string{"ok": "pong"}) })
	return e
}

type identityResponse struct {
	Code int
	Body map[string]interface{}
	Raw  string
	Head http.Header
}

func identityServe(e *echo.Echo, req *http.Request) identityResponse {
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	out := identityResponse{Code: rec.Code, Raw: rec.Body.String(), Head: rec.Header()}
	_ = json.Unmarshal(rec.Body.Bytes(), &out.Body)
	return out
}

func identityForm(path string, values url.Values, ip string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
	req.RemoteAddr = net.JoinHostPort(ip, "4321")
	return req
}

func identityJSON(method, path, body, bearer, ip string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	}
	if bearer != "" {
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+bearer)
	}
	req.RemoteAddr = net.JoinHostPort(ip, "4321")
	return req
}

// identityLogin signs in with the test password and returns the response.
func identityLogin(e *echo.Echo, username, ip string) identityResponse {
	return identityServe(e, identityForm("/api/token", url.Values{"username": {username}, "password": {identityTestPassword}}, ip))
}

func identityStr(m map[string]interface{}, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func identityAuditCount(t *testing.T, action string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("action = ?", action).Count(&n).Error)
	return n
}

func identityResetPATState() {
	patAuditThrottle.Lock()
	patAuditThrottle.last = map[string]time.Time{}
	patAuditThrottle.Unlock()
}

func identityPtr[T any](v T) *T { return &v }

func identityUintStr(id uint) string { return strconv.FormatUint(uint64(id), 10) }

// identityList decodes a JSON array response.
func identityList(t *testing.T, raw string) []map[string]interface{} {
	t.Helper()
	var out []map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(raw), &out), raw)
	return out
}

// identityBearer adds a bearer token to a request.
func identityBearer(req *http.Request, token string) *http.Request {
	req.Header.Set(echo.HeaderAuthorization, "Bearer "+token)
	return req
}

// identitySessionToken opens a session for user without a password login (useful
// for accounts whose login would demand a second factor) and returns its access token.
func identitySessionToken(t *testing.T, e *echo.Echo, user *db.User) string {
	t.Helper()
	c := e.NewContext(identityJSON(http.MethodGet, "/", "", "", "198.51.100.200"), nil)
	claims, err := buildClaimsForUser(user)
	require.NoError(t, err)
	access, _, err := identityStartSession(c, claims, authMethodPassword)
	require.NoError(t, err)
	return access
}

// identityCreatePAT stores a token for userID and returns its plaintext. A nil scopes
// slice creates a legacy token; expires may be nil only for legacy tokens.
func identityCreatePAT(t *testing.T, userID uint, scopes []string, expires *time.Time, cidrs string) (string, *db.ApiToken) {
	t.Helper()
	plain, err := generateApiTokenString()
	require.NoError(t, err)
	tok := &db.ApiToken{
		UserID: userID, Name: "test-token", Token: hashApiToken(plain), Prefix: plain[:15],
		Scopes: strings.Join(scopes, ","), ExpiresAt: expires, AllowedCIDRs: cidrs,
	}
	require.NoError(t, db.GormDB.Create(tok).Error)
	return plain, tok
}
