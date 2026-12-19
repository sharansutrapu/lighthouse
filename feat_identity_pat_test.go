package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"lighthouse/db"
)

func TestPATCreationDefaultsAndStorage(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "alice", false)
	ip := "198.51.100.60"
	access := identityAccess(t, e, "alice", ip)

	res := identityServe(e, identityJSON(http.MethodPost, "/api/tokens", `{"name":"ci"}`, access, ip))
	require.Equal(t, http.StatusOK, res.Code, res.Raw)
	plain := identityStr(res.Body, "token")
	require.Regexp(t, `^lh_pat_[0-9a-f]{64}$`, plain)
	assert.Equal(t, plain[:15], identityStr(res.Body, "prefix"))
	assert.Equal(t, []interface{}{"read"}, res.Body["scopes"], "read-only unless more is asked for")

	expires, err := time.Parse(time.RFC3339, identityStr(res.Body, "expires_at"))
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now().Add(90*24*time.Hour), expires, time.Minute, "default lifetime is 90 days")

	var stored db.ApiToken
	require.NoError(t, db.GormDB.First(&stored, "user_id = ?", user.ID).Error)
	assert.Equal(t, hashApiToken(plain), stored.Token, "only the hash is stored")
	assert.NotContains(t, stored.Token, plain)
	assert.Equal(t, "read", stored.Scopes)
	assert.EqualValues(t, 1, identityAuditCount(t, "PAT_CREATED"))

	list := identityServe(e, identityJSON(http.MethodGet, "/api/tokens", "", access, ip))
	assert.NotContains(t, list.Raw, plain, "the list never carries the secret")
	assert.NotContains(t, list.Raw, stored.Token, "nor its hash")
	rows := identityList(t, list.Raw)
	require.Len(t, rows, 1)
	assert.Equal(t, plain[:15], rows[0]["prefix"])
	assert.Equal(t, false, rows[0]["legacy"])
	assert.NotContains(t, rows[0], "token")

	// The new token works, read-only.
	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", plain, ip)).Code)
	assert.Equal(t, http.StatusForbidden, identityServe(e, identityJSON(http.MethodPost, "/api/containers/web/action", "{}", plain, ip)).Code)
}

func TestPATCreationValidation(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "alice", false)
	ip := "198.51.100.61"
	access := identityAccess(t, e, "alice", ip)
	create := func(body string) identityResponse {
		return identityServe(e, identityJSON(http.MethodPost, "/api/tokens", body, access, ip))
	}

	tooMany := make([]string, maxPATCIDRs+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("10.0.%d.1", i)
	}
	tooManyJSON, _ := json.Marshal(tooMany)
	rejected := map[string]string{
		"unknown scope":         `{"name":"x","scopes":["admin"]}`,
		"zero days":             `{"name":"x","expires_in_days":0}`,
		"negative days":         `{"name":"x","expires_in_days":-5}`,
		"more than a year":      `{"name":"x","expires_in_days":366}`,
		"not a network":         `{"name":"x","allowed_cidrs":["not-an-ip"]}`,
		"every IPv4 address":    `{"name":"x","allowed_cidrs":["0.0.0.0/0"]}`,
		"every IPv6 address":    `{"name":"x","allowed_cidrs":["::/0"]}`,
		"empty entry":           `{"name":"x","allowed_cidrs":[""]}`,
		"mapped IPv6 prefix":    `{"name":"x","allowed_cidrs":["::ffff:10.0.0.0/104"]}`,
		"too many networks":     `{"name":"x","allowed_cidrs":` + string(tooManyJSON) + `}`,
		"name too long":         `{"name":"` + strings.Repeat("n", maxPATNameLen+1) + `"}`,
		"control char in name":  `{"name":"a\nb"}`,
		"blank name":            `{"name":"   "}`,
		"malformed JSON":        `{"name":`,
		"wrong type for scopes": `{"name":"x","scopes":"read"}`,
	}
	for label, body := range rejected {
		res := create(body)
		assert.Equal(t, http.StatusBadRequest, res.Code, "%s: %s", label, res.Raw)
	}
	var n int64
	db.GormDB.Model(&db.ApiToken{}).Count(&n)
	assert.EqualValues(t, 0, n, "nothing was created by the rejected requests")

	ok := create(`{"name":"all","scopes":["WRITE"," exec ","read","write"],"expires_in_days":365,"allowed_cidrs":["10.1.2.3/8","192.0.2.7","2001:db8::1","10.0.0.0/8"]}`)
	require.Equal(t, http.StatusOK, ok.Code, ok.Raw)
	assert.Equal(t, []interface{}{"read", "write", "exec"}, ok.Body["scopes"])
	assert.Equal(t, []interface{}{"10.0.0.0/8", "192.0.2.7/32", "2001:db8::1/128"}, ok.Body["allowed_cidrs"], "normalised and de-duplicated")
	expires, _ := time.Parse(time.RFC3339, identityStr(ok.Body, "expires_at"))
	assert.WithinDuration(t, time.Now().Add(365*24*time.Hour), expires, time.Minute)
	assert.Equal(t, http.StatusOK, create(`{"name":"one-day","expires_in_days":1}`).Code)
}

func TestPATCountPerUserIsBounded(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "alice", false)
	ip := "198.51.100.62"
	access := identityAccess(t, e, "alice", ip)
	for i := 0; i < maxPATsPerUser; i++ {
		identityCreatePAT(t, user.ID, []string{scopeRead}, identityPtr(time.Now().Add(time.Hour)), "")
	}
	res := identityServe(e, identityJSON(http.MethodPost, "/api/tokens", `{"name":"one too many"}`, access, ip))
	assert.Equal(t, http.StatusConflict, res.Code)
	assert.Equal(t, "PAT_LIMIT", identityStr(res.Body, "code"))
}

func TestPATCannotMintRevokeOrManageIdentity(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "alice", false)
	ip := "198.51.100.63"
	pat, tok := identityCreatePAT(t, user.ID, []string{scopeRead, scopeWrite, scopeExec}, identityPtr(time.Now().Add(time.Hour)), "")

	blocked := []struct{ method, path, body string }{
		{http.MethodPost, "/api/tokens", `{"name":"escalate","scopes":["read","write","exec"]}`},
		{http.MethodDelete, "/api/tokens/" + identityUintStr(tok.ID), ""},
		{http.MethodPost, "/api/user/change-password", ""},
		{http.MethodPost, "/api/user/mfa/setup", ""},
		{http.MethodDelete, "/api/user/sessions", ""},
	}
	for _, b := range blocked {
		res := identityServe(e, identityJSON(b.method, b.path, b.body, pat, ip))
		assert.Equal(t, http.StatusForbidden, res.Code, "%s %s", b.method, b.path)
		assert.Equal(t, "PAT_SESSION_REQUIRED", identityStr(res.Body, "code"), "%s %s", b.method, b.path)
	}
	var n int64
	db.GormDB.Model(&db.ApiToken{}).Count(&n)
	assert.EqualValues(t, 1, n, "no token was minted or revoked")
	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/tokens", "", pat, ip)).Code, "listing is read-only")

	// The handlers refuse on their own as well, in case the gate is ever bypassed.
	pc := &UserClaims{ID: int(user.ID), Username: "alice", PAT: &patContext{TokenID: tok.ID, Scopes: []string{scopeRead, scopeWrite, scopeExec}}}
	_, c, rec := newJSONRequestG(http.MethodPost, "/", `{"name":"x"}`)
	mockClaimsContext(c, pc)
	require.NoError(t, handlePOSTTokens()(c))
	assert.Equal(t, http.StatusForbidden, rec.Code)
	_, c, rec = newJSONRequestG(http.MethodDelete, "/", "")
	mockClaimsContext(c, pc)
	c.SetParamNames("id")
	c.SetParamValues(identityUintStr(tok.ID))
	require.NoError(t, handleDELETETokensId()(c))
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.EqualValues(t, 5, identityAuditCount(t, "PAT_DENIED"))
}

func TestPATCreationNeedsThePasswordWhenMFAIsOn(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "alice", false)
	identityEnableMFA(t, user.ID)
	ip := "198.51.100.64"
	ctx := e.NewContext(identityJSON(http.MethodGet, "/", "", "", ip), nil)
	claims, err := buildClaimsForUser(user)
	require.NoError(t, err)
	access, _, err := identityStartSession(ctx, claims, authMethodMFA)
	require.NoError(t, err)
	create := func(body string) identityResponse {
		return identityServe(e, identityJSON(http.MethodPost, "/api/tokens", body, access, ip))
	}

	missing := create(`{"name":"ci"}`)
	assert.Equal(t, http.StatusBadRequest, missing.Code)
	assert.Equal(t, "PASSWORD_REQUIRED", identityStr(missing.Body, "code"))
	assert.Equal(t, http.StatusUnauthorized, create(`{"name":"ci","password":"wrong"}`).Code)
	assert.Equal(t, http.StatusOK, create(`{"name":"ci","password":"`+identityTestPassword+`"}`).Code)

	for i := 0; i < 5; i++ {
		create(`{"name":"ci","password":"wrong"}`)
	}
	assert.Equal(t, http.StatusTooManyRequests, create(`{"name":"ci","password":"`+identityTestPassword+`"}`).Code, "password guessing here is rate limited too")
}

func TestPATExpiryIPAllowListAndUsageTracking(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "alice", false)
	soon := identityPtr(time.Now().Add(time.Hour))

	t.Run("expired", func(t *testing.T) {
		pat, _ := identityCreatePAT(t, user.ID, []string{scopeRead}, identityPtr(time.Now().Add(-time.Minute)), "")
		for i := 0; i < 3; i++ {
			assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", pat, "198.51.100.70")).Code)
		}
		assert.EqualValues(t, 1, identityAuditCount(t, "PAT_DENIED"), "a repeated refusal is audited once a minute, not on every request")
	})

	t.Run("allow-list", func(t *testing.T) {
		pat, _ := identityCreatePAT(t, user.ID, []string{scopeRead}, soon, "10.0.0.0/8,2001:db8::/32,192.0.2.7/32")
		allowed := map[string]int{
			"10.1.2.3":        http.StatusOK,
			"2001:db8::5":     http.StatusOK,
			"192.0.2.7":       http.StatusOK,
			"192.0.2.8":       http.StatusUnauthorized,
			"11.0.0.1":        http.StatusUnauthorized,
			"2001:db9::1":     http.StatusUnauthorized,
			"::ffff:10.0.0.9": http.StatusOK, // an IPv4-mapped address is matched as IPv4
		}
		for ip, want := range allowed {
			assert.Equal(t, want, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", pat, ip)).Code, ip)
		}
		var denied int64
		db.GormDB.Model(&db.AuditLog{}).Where("action = ? AND message LIKE ?", "PAT_DENIED", "%ip_not_allowed%").Count(&denied)
		assert.EqualValues(t, 1, denied, "refusals of one token for one reason are audited once a minute")
	})

	t.Run("no allow-list means anywhere", func(t *testing.T) {
		pat, _ := identityCreatePAT(t, user.ID, []string{scopeRead}, soon, "")
		assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", pat, "203.0.113.200")).Code)
	})

	t.Run("usage is tracked", func(t *testing.T) {
		pat, tok := identityCreatePAT(t, user.ID, []string{scopeRead}, soon, "")
		for _, ip := range []string{"203.0.113.10", "203.0.113.10", "203.0.113.11"} {
			require.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", pat, ip)).Code)
		}
		var got db.ApiToken
		require.NoError(t, db.GormDB.First(&got, tok.ID).Error)
		assert.WithinDuration(t, time.Now(), got.LastUsed, time.Minute)
		assert.Equal(t, "203.0.113.11", got.LastUsedIP)
		var first int64
		db.GormDB.Model(&db.AuditLog{}).Where("action = ? AND resource = ?", "PAT_USED_FIRST", fmt.Sprintf("Token:%d", tok.ID)).Count(&first)
		assert.EqualValues(t, 1, first, "first use is audited exactly once")
	})

	t.Run("owner deactivated", func(t *testing.T) {
		other := createIdentityUser(t, "gone", false)
		pat, _ := identityCreatePAT(t, other.ID, []string{scopeRead}, soon, "")
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", other.ID).Update("is_active", false).Error)
		assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", pat, "203.0.113.20")).Code)
	})

	t.Run("revoked, unknown and oversized tokens", func(t *testing.T) {
		pat, tok := identityCreatePAT(t, user.ID, []string{scopeRead}, soon, "")
		require.NoError(t, db.GormDB.Delete(&db.ApiToken{}, tok.ID).Error)
		assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", pat, "203.0.113.21")).Code)
		assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", "lh_pat_"+strings.Repeat("0", 64), "203.0.113.21")).Code)
		assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", "lh_pat_"+strings.Repeat("a", 500), "203.0.113.21")).Code)
	})
}

func TestPATScopeMatrixOnRESTRoutes(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "alice", false)
	soon := identityPtr(time.Now().Add(time.Hour))
	ip := "198.51.100.65"

	requests := []struct{ name, method, path string }{
		{"read a list", http.MethodGet, "/api/containers"},
		{"change something", http.MethodPost, "/api/containers/web/action"},
		{"write a file in a container", http.MethodPut, "/api/containers/web/files/content"},
		{"mint a token", http.MethodPost, "/api/tokens"},
		{"change the password", http.MethodPost, "/api/user/change-password"},
	}
	const (
		ok   = http.StatusOK
		deny = http.StatusForbidden
	)
	matrix := []struct {
		label  string
		scopes []string
		want   []int // one per request above
	}{
		{"read", []string{scopeRead}, []int{ok, deny, deny, deny, deny}},
		{"read+write", []string{scopeRead, scopeWrite}, []int{ok, ok, deny, deny, deny}},
		{"read+exec", []string{scopeRead, scopeExec}, []int{ok, deny, ok, deny, deny}},
		{"read+write+exec", []string{scopeRead, scopeWrite, scopeExec}, []int{ok, ok, ok, deny, deny}},
		{"legacy (no scopes recorded)", nil, []int{ok, ok, deny, deny, deny}},
	}
	for _, m := range matrix {
		expires := soon
		if m.scopes == nil {
			expires = nil
		}
		pat, _ := identityCreatePAT(t, user.ID, m.scopes, expires, "")
		for i, r := range requests {
			res := identityServe(e, identityJSON(r.method, r.path, "", pat, ip))
			if m.want[i] == ok {
				assert.NotEqual(t, http.StatusForbidden, res.Code, "%s / %s: %s", m.label, r.name, res.Raw)
				continue
			}
			assert.Equal(t, http.StatusForbidden, res.Code, "%s / %s", m.label, r.name)
			assert.Contains(t, []string{"PAT_SCOPE_DENIED", "PAT_SESSION_REQUIRED"}, identityStr(res.Body, "code"), "%s / %s", m.label, r.name)
		}
	}

	denied := identityServe(e, identityJSON(http.MethodPost, "/api/containers/web/action", "", func() string {
		pat, _ := identityCreatePAT(t, user.ID, []string{scopeRead}, soon, "")
		return pat
	}(), ip))
	assert.Equal(t, "write", identityStr(denied.Body, "required_scope"))

	// The very same routes are fully open to an interactive session.
	access := identityAccess(t, e, "alice", ip)
	for _, r := range requests[:3] {
		assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(r.method, r.path, "", access, ip)).Code, r.name)
	}
}

func TestRouteScopeClassification(t *testing.T) {
	for _, tc := range []struct{ method, pattern, want string }{
		{http.MethodGet, "/api/anything", scopeRead},
		{http.MethodHead, "/api/anything", scopeRead},
		{http.MethodOptions, "/api/anything", scopeRead},
		{http.MethodPost, "/api/anything", scopeWrite},
		{http.MethodPut, "/api/anything", scopeWrite},
		{http.MethodDelete, "/api/anything", scopeWrite},
		{http.MethodPatch, "/api/anything", scopeWrite},
		{"PROPFIND", "/api/anything", scopeWrite},
		{http.MethodPost, "/api/mcp/message", scopeRead},
		{http.MethodGet, "/api/mcp/sse", scopeRead},
		{http.MethodPut, "/api/containers/:id/files/content", scopeExec},
		{http.MethodPost, "/api/containers/:id/files/upload", scopeExec},
		{http.MethodGet, "/api/containers/:id/files/content", scopeRead},
		{http.MethodPost, "/api/tokens", scopeSessionOnly},
		{http.MethodGet, "/api/tokens", scopeRead},
		{http.MethodPut, "/api/admin/users/:id/password", scopeSessionOnly},
	} {
		assert.Equal(t, tc.want, requiredRouteScope(tc.method, tc.pattern), "%s %s", tc.method, tc.pattern)
	}

	RegisterRouteScope("post", "/api/test-only/run", scopeExec)
	assert.Equal(t, scopeExec, requiredRouteScope(http.MethodPost, "/api/test-only/run"), "features can classify their own routes")
	scopeMu.Lock()
	delete(routeScopes, "POST /api/test-only/run")
	scopeMu.Unlock()
}

func TestNormalizePATScopes(t *testing.T) {
	for in, want := range map[string][]string{
		"":                {"read"},
		"read":            {"read"},
		"write":           {"read", "write"},
		"exec":            {"read", "exec"},
		"exec,write,read": {"read", "write", "exec"},
		" WRITE , Exec ":  {"read", "write", "exec"},
	} {
		var requested []string
		if in != "" {
			requested = strings.Split(in, ",")
		}
		got, err := normalizePATScopes(requested)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, bad := range []string{"admin", "read,root", "*", "all", "session"} {
		_, err := normalizePATScopes(strings.Split(bad, ","))
		assert.Error(t, err, bad)
	}

	scopes, legacy := effectivePATScopes("")
	assert.True(t, legacy)
	assert.Equal(t, []string{"read", "write"}, scopes)
	scopes, legacy = effectivePATScopes("read,bogus,exec")
	assert.False(t, legacy)
	assert.Equal(t, []string{"read", "exec"}, scopes, "unknown stored scopes grant nothing")
}

func TestAllowListParsing(t *testing.T) {
	got, err := patParseCIDRs([]string{"10.1.2.3/8", " 192.0.2.7 ", "::ffff:192.0.2.9", "2001:db8::1", "2001:db8::/32", "10.0.0.0/8"})
	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.0.0/8", "192.0.2.7/32", "192.0.2.9/32", "2001:db8::1/128", "2001:db8::/32"}, got)

	for _, bad := range []string{"", "x", "10.0.0.0/33", "10.0.0.0/-1", "0.0.0.0/0", "::/0", "10.0.0.1/8/8", "fe80::1%eth0", strings.Repeat("1", 80)} {
		_, err := patParseCIDRs([]string{bad})
		assert.Error(t, err, "%q", bad)
	}
	assert.True(t, patIPAllowed("", "203.0.113.1"), "an empty list allows everything")
	assert.False(t, patIPAllowed("10.0.0.0/8", "not an ip"), "an unparsable client address is refused when a list exists")
	assert.False(t, patIPAllowed("garbage,10.0.0.0/8", "11.0.0.1"))
	assert.True(t, patIPAllowed("garbage,10.0.0.0/8", "10.0.0.1"))
}

func TestPATOwnershipAndIDsOnRevoke(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	alice := createIdentityUser(t, "alice", false)
	createIdentityUser(t, "bob", false)
	ip := "198.51.100.66"
	bob := identityAccess(t, e, "bob", ip)
	_, tok := identityCreatePAT(t, alice.ID, []string{scopeRead}, identityPtr(time.Now().Add(time.Hour)), "")

	res := identityServe(e, identityJSON(http.MethodDelete, "/api/tokens/"+identityUintStr(tok.ID), "", bob, ip))
	assert.Equal(t, http.StatusNotFound, res.Code, "someone else's token")
	var n int64
	db.GormDB.Model(&db.ApiToken{}).Count(&n)
	assert.EqualValues(t, 1, n)
	for _, id := range []string{"abc", "0", "-1", "1 OR 1=1", "99999999999"} {
		got := identityServe(e, identityJSON(http.MethodDelete, "/api/tokens/"+url.PathEscape(id), "", bob, ip))
		assert.Equal(t, http.StatusBadRequest, got.Code, id)
	}
	assert.Equal(t, http.StatusNotFound, identityServe(e, identityJSON(http.MethodDelete, "/api/tokens/424242", "", bob, ip)).Code)

	owner := identityAccess(t, e, "alice", ip)
	del := identityServe(e, identityJSON(http.MethodDelete, "/api/tokens/"+identityUintStr(tok.ID), "", owner, ip))
	assert.Equal(t, http.StatusOK, del.Code)
	assert.EqualValues(t, 1, identityAuditCount(t, "PAT_REVOKED"))
}

func TestLegacyPATsKeepWorkingAndAreFlagged(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "alice", false)
	ip := "198.51.100.67"
	// A token as it existed before PAT v2: no prefix, scopes, expiry or allow-list.
	plain, err := generateApiTokenString()
	require.NoError(t, err)
	require.NoError(t, db.GormDB.Exec("INSERT INTO api_tokens (user_id, name, token, created_at) VALUES (?, ?, ?, ?)", user.ID, "old", hashApiToken(plain), time.Now()).Error)

	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", plain, ip)).Code)
	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodPost, "/api/containers/web/action", "", plain, ip)).Code, "legacy tokens keep write access")
	assert.Equal(t, http.StatusForbidden, identityServe(e, identityJSON(http.MethodPut, "/api/containers/web/files/content", "", plain, ip)).Code, "but never exec")

	rows := identityList(t, identityServe(e, identityJSON(http.MethodGet, "/api/tokens", "", identityAccess(t, e, "alice", ip), ip)).Raw)
	require.Len(t, rows, 1)
	assert.Equal(t, true, rows[0]["legacy"])
	assert.Equal(t, []interface{}{"read", "write"}, rows[0]["scopes"])
	assert.Nil(t, rows[0]["expires_at"], "legacy tokens do not expire")
}

var toolNamePattern = regexp.MustCompile(`mcp\.NewTool\(\s*"([a-z_]+)"`)

// A table created before PAT v2 gains the new columns without touching its
// rows, which then work as legacy tokens.
func TestPATSchemaMigratesAndOldRowsStayValid(t *testing.T) {
	setupIdentityDB(t)
	user := createIdentityUser(t, "alice", false)
	require.NoError(t, db.GormDB.Exec("DROP TABLE api_tokens").Error)
	require.NoError(t, db.GormDB.Exec(`CREATE TABLE api_tokens (id integer primary key autoincrement, user_id integer, name text, token text, created_at datetime, last_used datetime)`).Error)
	require.NoError(t, db.GormDB.Exec(`CREATE UNIQUE INDEX idx_api_tokens_token ON api_tokens(token)`).Error)
	plain, err := generateApiTokenString()
	require.NoError(t, err)
	require.NoError(t, db.GormDB.Exec("INSERT INTO api_tokens (user_id, name, token, created_at) VALUES (?, 'old', ?, ?)", user.ID, hashApiToken(plain), time.Now()).Error)

	require.NoError(t, db.GormDB.AutoMigrate(&db.ApiToken{}))

	var got db.ApiToken
	require.NoError(t, db.GormDB.First(&got).Error)
	assert.Equal(t, "old", got.Name)
	assert.Empty(t, got.Scopes)
	assert.Nil(t, got.ExpiresAt)
	assert.Equal(t, http.StatusOK, identityServe(newIdentityTestEcho(), identityJSON(http.MethodGet, "/api/ping", "", plain, "198.51.100.90")).Code)
}

// Every tool the server ships, base or feature, must be classified explicitly;
// an unclassified one would silently fall back to "write" and be unreachable
// with a read-only token.
func TestEveryBaseMCPToolHasAnExplicitScope(t *testing.T) {
	found := 0
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		require.NoError(t, err)
		for _, m := range toolNamePattern.FindAllStringSubmatch(string(src), -1) {
			found++
			scopeMu.RLock()
			scope, ok := toolScopes[m[1]]
			scopeMu.RUnlock()
			assert.True(t, ok, "MCP tool %q has no entry in toolScopes", m[1])
			assert.Contains(t, []string{scopeRead, scopeWrite, scopeExec}, scope, m[1])
		}
	}
	assert.GreaterOrEqual(t, found, 40, "the scan should see the base tools")

	for tool, want := range map[string]string{
		"list_containers": scopeRead, "get_audit_logs": scopeRead, "read_container_file": scopeRead, "list_operations": scopeRead, "list_projects": scopeRead, "policy_simulate": scopeRead,
		"start_container": scopeWrite, "delete_container": scopeWrite, "deploy_stack": scopeWrite, "run_operation": scopeWrite, "prune_system": scopeWrite, "set_node_maintenance": scopeWrite,
		"execute_container_command": scopeExec, "write_container_file": scopeExec,
		"a_tool_nobody_classified": scopeWrite,
	} {
		assert.Equal(t, want, requiredToolScope(tool), tool)
	}
	RegisterMCPToolScope("test_only_tool", scopeRead)
	assert.Equal(t, scopeRead, requiredToolScope("test_only_tool"))
	scopeMu.Lock()
	delete(toolScopes, "test_only_tool")
	scopeMu.Unlock()
}

func TestMCPScopeMiddlewareMatrix(t *testing.T) {
	setupIdentityDB(t)
	user := createIdentityUser(t, "alice", false)
	reached := false
	next := func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		reached = true
		return mcp.NewToolResultText("ran"), nil
	}
	call := func(claims *UserClaims, tool string) *mcp.CallToolResult {
		reached = false
		req := mcp.CallToolRequest{}
		req.Params.Name = tool
		ctx := context.WithValue(context.Background(), "userClaims", claims)
		res, err := identityMCPScopeMiddleware(next)(ctx, req)
		require.NoError(t, err)
		return res
	}
	pat := func(scopes ...string) *UserClaims {
		return &UserClaims{ID: int(user.ID), Username: "alice", PAT: &patContext{TokenID: 7, Scopes: scopes}}
	}

	tools := []struct{ tool, class string }{
		{"list_containers", scopeRead},
		{"start_container", scopeWrite},
		{"execute_container_command", scopeExec},
		{"write_container_file", scopeExec},
		{"unclassified_feature_tool", scopeWrite},
	}
	sets := map[string][]string{
		"read":       {scopeRead},
		"read+write": {scopeRead, scopeWrite},
		"read+exec":  {scopeRead, scopeExec},
		"all":        {scopeRead, scopeWrite, scopeExec},
		"none":       {},
	}
	for label, scopes := range sets {
		for _, tc := range tools {
			res := call(pat(scopes...), tc.tool)
			granted := false
			for _, s := range scopes {
				granted = granted || s == tc.class
			}
			if granted {
				assert.True(t, reached, "%s should reach %s", label, tc.tool)
				assert.False(t, res.IsError)
			} else {
				assert.False(t, reached, "%s must not reach %s", label, tc.tool)
				assert.True(t, res.IsError, "%s / %s", label, tc.tool)
				assert.Contains(t, resultText(res), "Permission denied", "%s / %s", label, tc.tool)
			}
		}
	}

	// People and sessions are not limited by token scopes.
	for _, tc := range tools {
		call(&UserClaims{ID: int(user.ID), Username: "alice"}, tc.tool)
		assert.True(t, reached, tc.tool)
	}
	call(nil, "start_container")
	assert.True(t, reached, "no claims at all is handled by the tool itself (it answers Unauthorized)")
	assert.GreaterOrEqual(t, identityAuditCount(t, "PAT_DENIED"), int64(5))
}

// A real MCP session over SSE: the token's scope limits which tools answer.
func TestMCPOverSSEEnforcesTokenScopes(t *testing.T) {
	setupIdentityDB(t)
	// An administrator owner, so the read tool has something to list; the token's
	// scopes, not the owner's rights, are what is under test.
	user := createIdentityUser(t, "agent", true)
	soon := identityPtr(time.Now().Add(time.Hour))
	readPAT, _ := identityCreatePAT(t, user.ID, []string{scopeRead}, soon, "")
	writePAT, _ := identityCreatePAT(t, user.ID, []string{scopeRead, scopeWrite}, soon, "")

	e := echo.New()
	e.IPExtractor = echo.ExtractIPDirect()
	g := e.Group("/api")
	g.Use(echojwt.WithConfig(echojwt.Config{
		NewClaimsFunc: func(c echo.Context) jwt.Claims { return new(UserClaims) },
		SigningKey:    SECRET_KEY,
		Skipper:       patAuthSkipper,
	}))
	g.Use(identitySessionGate())
	g.Use(identityPolicyGates()...)
	registerMCPRoutes(g, nil)
	srv := httptest.NewServer(e)
	defer srv.Close()

	callTool := func(token, tool string, args map[string]interface{}) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/mcp/sse", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		events := make(chan [2]string, 16)
		go func() {
			reader := bufio.NewReader(resp.Body)
			var name, data string
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				line = strings.TrimRight(line, "\r\n")
				switch {
				case strings.HasPrefix(line, "event:"):
					name = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
				case strings.HasPrefix(line, "data:"):
					data = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
				case line == "":
					if name != "" {
						events <- [2]string{name, data}
					}
					name, data = "", ""
				}
			}
		}()
		next := func(want string) string {
			deadline := time.After(8 * time.Second)
			for {
				select {
				case ev := <-events:
					if ev[0] == want {
						return ev[1]
					}
				case <-deadline:
					t.Fatalf("no %q event from the MCP server", want)
				}
			}
		}

		endpoint := next("endpoint")
		if !strings.HasPrefix(endpoint, "http") {
			endpoint = srv.URL + endpoint
		}
		post := func(payload string) {
			r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(payload))
			require.NoError(t, err)
			r.Header.Set("Authorization", "Bearer "+token)
			r.Header.Set("Content-Type", "application/json")
			pr, err := http.DefaultClient.Do(r)
			require.NoError(t, err)
			pr.Body.Close()
			require.Equal(t, http.StatusAccepted, pr.StatusCode, "the transport route is open to a read token")
		}
		post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`)
		next("message")
		argJSON, _ := json.Marshal(args)
		post(fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tool, argJSON))
		var rpc struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		require.NoError(t, json.Unmarshal([]byte(next("message")), &rpc))
		if len(rpc.Result.Content) == 0 {
			return ""
		}
		return rpc.Result.Content[0].Text
	}

	assert.Contains(t, callTool(readPAT, "list_operations", nil), "container.restart", "a read token may call a read tool")
	assert.Contains(t, callTool(readPAT, "run_operation", map[string]interface{}{"operation": "container.restart", "dry_run": true}), "does not have the 'write' scope")
	assert.Contains(t, callTool(readPAT, "execute_container_command", map[string]interface{}{"container_id": "web", "command": "id"}), "does not have the 'exec' scope")
	assert.NotContains(t, callTool(writePAT, "delete_container", map[string]interface{}{}), "does not have the", "a write token reaches write tools")
	assert.Contains(t, callTool(writePAT, "execute_container_command", map[string]interface{}{"container_id": "web", "command": "id"}), "does not have the 'exec' scope", "write is not exec")
}
