package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"lighthouse/alerts"
	"lighthouse/db"
)

// cov2CoreFailDB makes every statement of the given kind ("create", "update",
// "delete" or "query") against model's table fail until the test ends. It is
// how the "database write failed" branches are reached on a healthy database.
func cov2CoreFailDB(t *testing.T, op string, model interface{}) {
	t.Helper()
	cov2CoreFailDBAfter(t, op, model, 0)
}

// cov2CoreFailDBAfter is cov2CoreFailDB, but the first skip matching statements
// still succeed: it reaches a failure in the middle of a multi-step operation.
func cov2CoreFailDBAfter(t *testing.T, op string, model interface{}, skip int) {
	t.Helper()
	gdb := db.GormDB
	stmt := &gorm.Statement{DB: gdb}
	require.NoError(t, stmt.Parse(model))
	table := stmt.Schema.Table
	name := "cov2core:" + op + ":" + table + ":" + t.Name()
	var seen atomic.Int32
	fail := func(tx *gorm.DB) {
		if tx.Statement != nil && tx.Statement.Table == table {
			if int(seen.Add(1)) > skip {
				_ = tx.AddError(errors.New("cov2 injected failure"))
			}
		}
	}
	switch op {
	case "create":
		require.NoError(t, gdb.Callback().Create().Before("gorm:create").Register(name, fail))
		t.Cleanup(func() { _ = gdb.Callback().Create().Remove(name) })
	case "update":
		require.NoError(t, gdb.Callback().Update().Before("gorm:update").Register(name, fail))
		t.Cleanup(func() { _ = gdb.Callback().Update().Remove(name) })
	case "delete":
		require.NoError(t, gdb.Callback().Delete().Before("gorm:delete").Register(name, fail))
		t.Cleanup(func() { _ = gdb.Callback().Delete().Remove(name) })
	case "query":
		require.NoError(t, gdb.Callback().Query().Before("gorm:query").Register(name, fail))
		t.Cleanup(func() { _ = gdb.Callback().Query().Remove(name) })
	default:
		t.Fatalf("unknown op %q", op)
	}
}

// cov2CoreDo sends a form request through the whole router as the named user.
func cov2CoreDo(env *covPlatEnv, who, method, target string, form url.Values) *httptest.ResponseRecorder {
	env.t.Helper()
	var req *http.Request
	if form == nil {
		req = httptest.NewRequest(method, target, nil)
	} else {
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
	}
	if who != "" {
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+env.tokens[who])
	}
	rec := httptest.NewRecorder()
	env.e.ServeHTTP(rec, req)
	return rec
}

func cov2CoreCtx(method, target string, form url.Values, claims *UserClaims) (echo.Context, *httptest.ResponseRecorder) {
	_, c, rec := newFormRequest(method, target, form)
	if claims != nil {
		mockClaimsContext(c, claims)
	}
	return c, rec
}

func cov2CoreAdminClaims() *UserClaims {
	return &UserClaims{ID: 1, Username: "admin", IsAdmin: true}
}

// ---- PUT /api/admin/users/:id/password ----

func TestCov2Core_AdminResetPassword(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	victim := env.users["plain"]
	path := "/api/admin/users/" + identityUintStr(victim.ID) + "/password"
	oldHash := victim.Password
	strong := "a-brand-new-password"

	stored := func() db.User {
		var u db.User
		require.NoError(t, db.GormDB.First(&u, victim.ID).Error)
		return u
	}

	t.Run("unauthenticated and non-admin callers are refused and nothing changes", func(t *testing.T) {
		assert.Equal(t, http.StatusUnauthorized, cov2CoreDo(env, "", http.MethodPut, path, url.Values{"password": {strong}}).Code)
		assert.Equal(t, http.StatusForbidden, cov2CoreDo(env, "plain", http.MethodPut, path, url.Values{"password": {strong}}).Code)
		assert.Equal(t, oldHash, stored().Password)
	})

	t.Run("invalid input is rejected", func(t *testing.T) {
		for name, tc := range map[string]struct {
			path, pw, want string
		}{
			"non numeric id":  {"/api/admin/users/abc/password", strong, "Invalid user ID format"},
			"zero id":         {"/api/admin/users/0/password", strong, "Invalid user ID format"},
			"too short":       {path, "short", "at least"},
			"over bcrypt cap": {path, strings.Repeat("x", maxPasswordLength+1), "must not exceed"},
		} {
			rec := cov2CoreDo(env, "admin", http.MethodPut, tc.path, url.Values{"password": {tc.pw}})
			assert.Equal(t, http.StatusBadRequest, rec.Code, name)
			assert.Contains(t, rec.Body.String(), tc.want, name)
		}
		assert.Equal(t, oldHash, stored().Password)
		// the boundary itself is accepted further down; exactly the cap must be valid
	})

	t.Run("unknown user is a 404", func(t *testing.T) {
		rec := cov2CoreDo(env, "admin", http.MethodPut, "/api/admin/users/987654/password", url.Values{"password": {strong}})
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("database failure is a 500 and the password is unchanged", func(t *testing.T) {
		cov2CoreFailDB(t, "update", &db.User{})
		rec := cov2CoreDo(env, "admin", http.MethodPut, path, url.Values{"password": {strong}})
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Failed to reset password")
		assert.Equal(t, oldHash, stored().Password)
	})

	t.Run("success rotates the hash, bumps the version, revokes sessions and audits", func(t *testing.T) {
		before := stored()
		require.Equal(t, http.StatusOK, cov2CoreDo(env, "plain", http.MethodGet, "/api/user/me", nil).Code)
		exactCap := strings.Repeat("y", maxPasswordLength)
		rec := cov2CoreDo(env, "admin", http.MethodPut, path, url.Values{"password": {exactCap}})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		after := stored()
		assert.NoError(t, bcrypt.CompareHashAndPassword([]byte(after.Password), []byte(exactCap)))
		assert.True(t, after.PasswordChanged)
		assert.Greater(t, after.PasswordVersion, before.PasswordVersion)
		assert.EqualValues(t, 1, covPlatAuditCount(t, "RESET_PASSWORD"))
		assert.Equal(t, http.StatusUnauthorized, cov2CoreDo(env, "plain", http.MethodGet, "/api/user/me", nil).Code,
			"the victim's existing session must stop working")
	})
}

// ---- GET /api/system/storage ----

func TestCov2Core_SystemStorage(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	orig := systemStorageUsage
	t.Cleanup(func() { systemStorageUsage = orig })

	systemStorageUsage = func() (int64, int64, error) { return 1000, 250, nil }
	rec := cov2CoreDo(env, "health", http.MethodGet, "/api/system/storage", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	body := covPlatJSON(t, rec)
	assert.EqualValues(t, 1000, body["total_bytes"])
	assert.EqualValues(t, 250, body["used_bytes"])

	assert.Equal(t, http.StatusUnauthorized, cov2CoreDo(env, "", http.MethodGet, "/api/system/storage", nil).Code)
	assert.Equal(t, http.StatusForbidden, cov2CoreDo(env, "plain", http.MethodGet, "/api/system/storage", nil).Code)

	systemStorageUsage = func() (int64, int64, error) { return 0, 0, errors.New("statfs: boom") }
	rec = cov2CoreDo(env, "admin", http.MethodGet, "/api/system/storage", nil)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "Failed to query storage")
	assert.NotContains(t, rec.Body.String(), "boom", "internal error detail must not leak")
}

// ---- Google sign-in ----

func cov2CoreGoogleInfo(id, email, name string, verified *bool) *fakeGoogleTransport {
	body := `{"id":"` + id + `","email":"` + email + `","name":"` + name + `"`
	if verified != nil {
		if *verified {
			body += `,"verified_email":true`
		} else {
			body += `,"verified_email":false`
		}
	}
	body += `}`
	return &fakeGoogleTransport{tokenStatus: 200, tokenBody: validTokenJSON(), userinfoStatus: 200, userinfoBody: body}
}

func cov2CoreCallback(t *testing.T, state string, ft *fakeGoogleTransport) *httptest.ResponseRecorder {
	t.Helper()
	withFakeGoogle(t, ft)
	rec, c, _ := buildCallbackRequest(state, "authcode")
	require.NoError(t, handleGETAuthGoogleCallback()(c))
	return rec
}

func cov2CoreRedeem(t *testing.T, rec *httptest.ResponseRecorder) *UserClaims {
	t.Helper()
	loc := rec.Header().Get("Location")
	require.True(t, strings.HasPrefix(loc, "/?code="), loc)
	data, ok := pendingAuthCodes.LoadAndDelete(strings.TrimPrefix(loc, "/?code="))
	require.True(t, ok)
	access := data.(map[string]interface{})["access_token"].(string)
	claims := &UserClaims{}
	_, err := jwt.ParseWithClaims(access, claims, func(*jwt.Token) (interface{}, error) { return SECRET_KEY, nil })
	require.NoError(t, err)
	return claims
}

func TestCov2Core_GoogleCallback(t *testing.T) {
	yes, no := true, false

	t.Run("userinfo endpoint answering non-200 is a parse failure", func(t *testing.T) {
		setupIdentityDB(t)
		ft := cov2CoreGoogleInfo("g1", "a@example.com", "A", nil)
		ft.userinfoStatus = 500
		rec := cov2CoreCallback(t, "s-1", ft)
		assert.Contains(t, rec.Header().Get("Location"), "Failed+to+parse+user+info")
	})

	t.Run("unverified or empty email is refused and no user is created", func(t *testing.T) {
		setupIdentityDB(t)
		var before int64
		db.GormDB.Model(&db.User{}).Count(&before)
		rec := cov2CoreCallback(t, "s-2", cov2CoreGoogleInfo("g2", "a@example.com", "A", &no))
		assert.Contains(t, rec.Header().Get("Location"), "must+be+verified")
		rec = cov2CoreCallback(t, "s-3", cov2CoreGoogleInfo("g3", "  ", "A", &yes))
		assert.Contains(t, rec.Header().Get("Location"), "must+be+verified")
		var after int64
		db.GormDB.Model(&db.User{}).Count(&after)
		assert.Equal(t, before, after)
	})

	t.Run("first user without a display name falls back to the email and becomes admin", func(t *testing.T) {
		setupIdentityDB(t)
		db.GormDB.Where("1 = 1").Delete(&db.User{})
		rec := cov2CoreCallback(t, "s-4", cov2CoreGoogleInfo("g4", "boss@example.com", "", &yes))
		claims := cov2CoreRedeem(t, rec)
		assert.True(t, claims.IsAdmin)
		var u db.User
		require.NoError(t, db.GormDB.Where("email = ?", "boss@example.com").First(&u).Error)
		assert.Equal(t, "boss@example.com", u.Username)
		assert.Equal(t, "g4", u.GoogleID)
		assert.True(t, u.IsAdmin)
	})

	t.Run("bootstrap create failure is reported and nothing is stored", func(t *testing.T) {
		setupIdentityDB(t)
		db.GormDB.Where("1 = 1").Delete(&db.User{})
		cov2CoreFailDB(t, "create", &db.User{})
		rec := cov2CoreCallback(t, "s-5", cov2CoreGoogleInfo("g5", "x@example.com", "X", &yes))
		assert.Contains(t, rec.Header().Get("Location"), "Failed+to+bootstrap+admin+user")
		assert.NotContains(t, rec.Header().Get("Location"), "code=")
	})

	t.Run("team permissions and allowed containers are merged into the session", func(t *testing.T) {
		setupIdentityDB(t)
		team := db.Team{Name: "ops", CanStart: true, CanShell: true, CanRunScans: true, CanViewSystemHealth: true,
			CanCreateDeployments: true, CanEditDeployments: true, CanDeleteDeployments: true, AllowedContainers: "^ops-.*"}
		require.NoError(t, db.GormDB.Create(&team).Error)
		member := db.User{Username: "member", Email: "member@example.com", IsActive: true, GoogleID: "g6", TeamID: &team.ID,
			CanStop: true, AllowedContainers: "^mine$", IsRestrictedAccess: true}
		require.NoError(t, db.GormDB.Create(&member).Error)

		claims := cov2CoreRedeem(t, cov2CoreCallback(t, "s-6", cov2CoreGoogleInfo("g6", "member@example.com", "member", &yes)))
		assert.Equal(t, "^mine$,^ops-.*", claims.AllowedContainers)
		assert.True(t, claims.CanStart && claims.CanStop && claims.CanShell && claims.CanRunScans)
		assert.True(t, claims.CanViewSystemHealth && claims.CanCreateDeployments && claims.CanEditDeployments && claims.CanDeleteDeployments)
		assert.False(t, claims.CanRestart || claims.CanDelete, "permissions neither the user nor the team holds stay off")
		assert.False(t, claims.IsAdmin)
		assert.Equal(t, "member@example.com", claims.Username)
	})

	t.Run("an open user pattern is replaced by the team pattern", func(t *testing.T) {
		setupIdentityDB(t)
		team := db.Team{Name: "web", AllowedContainers: "^web$"}
		require.NoError(t, db.GormDB.Create(&team).Error)
		require.NoError(t, db.GormDB.Create(&db.User{Username: "u7", Email: "u7@example.com", IsActive: true, GoogleID: "g7", TeamID: &team.ID, AllowedContainers: ".*"}).Error)
		claims := cov2CoreRedeem(t, cov2CoreCallback(t, "s-7", cov2CoreGoogleInfo("g7", "u7@example.com", "u7", &yes)))
		assert.Equal(t, "^web$", claims.AllowedContainers)
	})

	t.Run("binding failure on an unbound account is an internal error and leaves it unbound", func(t *testing.T) {
		setupIdentityDB(t)
		require.NoError(t, db.GormDB.Create(&db.User{Username: "u8", Email: "u8@example.com", IsActive: true}).Error)
		cov2CoreFailDB(t, "update", &db.User{})
		rec := cov2CoreCallback(t, "s-8", cov2CoreGoogleInfo("g8", "u8@example.com", "u8", &yes))
		assert.Contains(t, rec.Header().Get("Location"), "Internal+database+error")
		var u db.User
		require.NoError(t, db.GormDB.Where("email = ?", "u8@example.com").First(&u).Error)
		assert.Empty(t, u.GoogleID)
	})

	t.Run("binding failure while consuming an invite keeps the invite valid", func(t *testing.T) {
		setupIdentityDB(t)
		exp := time.Now().Add(time.Hour)
		require.NoError(t, db.GormDB.Create(&db.User{Username: "u9", Email: "u9@example.com", IsActive: true, InviteToken: "tok9", InviteExpiresAt: &exp}).Error)
		cov2CoreFailDB(t, "update", &db.User{})
		rec := cov2CoreCallback(t, "s-9:tok9", cov2CoreGoogleInfo("g9", "u9@example.com", "u9", &yes))
		assert.Contains(t, rec.Header().Get("Location"), "Internal+database+error")
		var u db.User
		require.NoError(t, db.GormDB.Where("email = ?", "u9@example.com").First(&u).Error)
		assert.Equal(t, "tok9", u.InviteToken)
	})

	t.Run("a taken display name does not block sign-in and the old username stays", func(t *testing.T) {
		setupIdentityDB(t)
		require.NoError(t, db.GormDB.Create(&db.User{Username: "taken-name", Email: "other@example.com", IsActive: true, GoogleID: "other"}).Error)
		require.NoError(t, db.GormDB.Create(&db.User{Username: "u10", Email: "u10@example.com", IsActive: true}).Error)
		rec := cov2CoreCallback(t, "s-10", cov2CoreGoogleInfo("g10", "u10@example.com", "taken-name", &yes))
		cov2CoreRedeem(t, rec)
		var u db.User
		require.NoError(t, db.GormDB.Where("email = ?", "u10@example.com").First(&u).Error)
		assert.Equal(t, "g10", u.GoogleID)
		assert.Equal(t, "u10", u.Username)
	})

	t.Run("a valid invite is consumed once", func(t *testing.T) {
		setupIdentityDB(t)
		exp := time.Now().Add(time.Hour)
		require.NoError(t, db.GormDB.Create(&db.User{Username: "u11", Email: "u11@example.com", IsActive: true, InviteToken: "tok11", InviteExpiresAt: &exp}).Error)
		cov2CoreRedeem(t, cov2CoreCallback(t, "s-11:tok11", cov2CoreGoogleInfo("g11", "u11@example.com", "Eleven", &yes)))
		var u db.User
		require.NoError(t, db.GormDB.Where("email = ?", "u11@example.com").First(&u).Error)
		assert.Empty(t, u.InviteToken)
		assert.Nil(t, u.InviteExpiresAt)
		assert.Equal(t, "g11", u.GoogleID)
		assert.Equal(t, "Eleven", u.Username)

		// replaying the same flow without an invite now only needs the bound identity
		cov2CoreRedeem(t, cov2CoreCallback(t, "s-12", cov2CoreGoogleInfo("g11", "u11@example.com", "Eleven", &yes)))
	})
}

func TestCov2Core_GoogleStart(t *testing.T) {
	setupIdentityDB(t)
	e := echo.New()
	get := func(target string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		_ = handleGETAuthGoogle()(e.NewContext(httptest.NewRequest(http.MethodGet, target, nil), rec))
		return rec
	}

	assert.Equal(t, http.StatusInternalServerError, get("/auth/google").Code, "not configured")

	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(map[string]interface{}{
		"google_client_id": "cid", "google_client_secret": "csecret"}).Error)

	rec := get("/auth/google?invite_token=abc123")
	require.Equal(t, http.StatusTemporaryRedirect, rec.Code)
	loc, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "cid", loc.Query().Get("client_id"))
	state := loc.Query().Get("state")
	assert.True(t, strings.HasSuffix(state, ":abc123"), "the invite token rides along in the state")
	var cookieState string
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "oauth_state" {
			cookieState = ck.Value
			assert.True(t, ck.HttpOnly)
		}
	}
	assert.Equal(t, state, cookieState)

	plain := get("/auth/google")
	plainLoc, err := url.Parse(plain.Header().Get("Location"))
	require.NoError(t, err)
	assert.NotContains(t, plainLoc.Query().Get("state"), ":", "no invite means a plain state")
	for _, bad := range []string{"a:b", "a b", "a;b", strings.Repeat("a", 129)} {
		rec := get("/auth/google?invite_token=" + url.QueryEscape(bad))
		assert.Equal(t, http.StatusBadRequest, rec.Code, bad)
		assert.Empty(t, rec.Result().Cookies(), "no state cookie is issued for a rejected invite token")
	}
}

// ---- admin CRUD failure and boundary branches ----

func TestCov2Core_TeamsAndRoleTemplates(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	longName := strings.Repeat("n", 101)
	badPattern := "(unclosed"

	t.Run("list fails with 500 when the database is unavailable", func(t *testing.T) {
		cov2CoreFailDB(t, "query", &db.Team{})
		c, rec := cov2CoreCtx(http.MethodGet, "/teams", nil, cov2CoreAdminClaims())
		require.NoError(t, handleGETTeams()(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})

	t.Run("create validation", func(t *testing.T) {
		for name, form := range map[string]url.Values{
			"name too long": {"name": {longName}},
			"bad pattern":   {"name": {"ok"}, "allowed_containers": {badPattern}},
			"missing name":  {"name": {"  "}},
		} {
			c, rec := cov2CoreCtx(http.MethodPost, "/teams", form, cov2CoreAdminClaims())
			require.NoError(t, handlePOSTTeams()(c))
			assert.Equal(t, http.StatusBadRequest, rec.Code, name)
		}
		var n int64
		db.GormDB.Model(&db.Team{}).Count(&n)
		assert.Zero(t, n)

		c, rec := cov2CoreCtx(http.MethodPost, "/teams", url.Values{"name": {strings.Repeat("n", 100)}}, cov2CoreAdminClaims())
		require.NoError(t, handlePOSTTeams()(c))
		assert.Equal(t, http.StatusCreated, rec.Code, "exactly 100 characters is the allowed boundary")
	})

	t.Run("update validation and failures", func(t *testing.T) {
		team := db.Team{Name: "upd"}
		require.NoError(t, db.GormDB.Create(&team).Error)
		id := identityUintStr(team.ID)
		put := func(form url.Values) *httptest.ResponseRecorder {
			c, rec := cov2CoreCtx(http.MethodPut, "/teams/"+id, form, cov2CoreAdminClaims())
			c.SetParamNames("id")
			c.SetParamValues(id)
			require.NoError(t, handlePUTTeamsId()(c))
			return rec
		}
		assert.Equal(t, http.StatusBadRequest, put(url.Values{"name": {longName}}).Code)
		assert.Equal(t, http.StatusBadRequest, put(url.Values{"name": {"x"}, "allowed_containers": {badPattern}}).Code)
		cov2CoreFailDB(t, "update", &db.Team{})
		rec := put(url.Values{"name": {"renamed"}})
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		var got db.Team
		require.NoError(t, db.GormDB.First(&got, team.ID).Error)
		assert.Equal(t, "upd", got.Name)
	})

	t.Run("delete failure is a 500 and the team survives", func(t *testing.T) {
		team := db.Team{Name: "del"}
		require.NoError(t, db.GormDB.Create(&team).Error)
		id := identityUintStr(team.ID)
		cov2CoreFailDB(t, "delete", &db.Team{})
		c, rec := cov2CoreCtx(http.MethodDelete, "/teams/"+id, nil, cov2CoreAdminClaims())
		c.SetParamNames("id")
		c.SetParamValues(id)
		require.NoError(t, handleDELETETeamsId()(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		var n int64
		db.GormDB.Model(&db.Team{}).Where("id = ?", team.ID).Count(&n)
		assert.EqualValues(t, 1, n)
	})

	t.Run("role template create rejects bad patterns, duplicates and storage failures", func(t *testing.T) {
		post := func(body string) *httptest.ResponseRecorder {
			_, c, rec := newJSONRequestG(http.MethodPost, "/role_templates", body)
			mockClaimsContext(c, cov2CoreAdminClaims())
			require.NoError(t, handlePOSTRoleTemplates()(c))
			return rec
		}
		assert.Equal(t, http.StatusBadRequest, post(`{"name":"rt","allowed_containers":"(unclosed"}`).Code)
		assert.Equal(t, http.StatusCreated, post(`{"name":"rt"}`).Code)
		assert.Equal(t, http.StatusConflict, post(`{"name":"rt"}`).Code)
		cov2CoreFailDB(t, "create", &db.RoleTemplate{})
		assert.Equal(t, http.StatusInternalServerError, post(`{"name":"rt2"}`).Code)
		var n int64
		db.GormDB.Model(&db.RoleTemplate{}).Where("name = ?", "rt2").Count(&n)
		assert.Zero(t, n)
	})
}

func TestCov2Core_Users(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	claims := cov2CoreAdminClaims()

	post := func(form url.Values) *httptest.ResponseRecorder {
		c, rec := cov2CoreCtx(http.MethodPost, "/users", form, claims)
		require.NoError(t, handlePOSTUsers()(c))
		return rec
	}

	t.Run("create validation", func(t *testing.T) {
		base := func(extra url.Values) url.Values {
			v := url.Values{"authMethod": {"local"}, "role_template_id": {"1"}, "username": {"newbie"}, "password": {"long-enough-pw"}}
			for k, val := range extra {
				v[k] = val
			}
			return v
		}
		assert.Equal(t, http.StatusBadRequest, post(base(url.Values{"role_template_id": {"abc"}})).Code, "non numeric template id")
		assert.Equal(t, http.StatusBadRequest, post(base(url.Values{"username": {strings.Repeat("u", 101)}})).Code)
		assert.Equal(t, http.StatusBadRequest, post(base(url.Values{"password": {"short"}})).Code)
		assert.Equal(t, http.StatusBadRequest, post(base(url.Values{"allowed_containers": {"(unclosed"}})).Code)
		assert.Equal(t, http.StatusBadRequest, post(base(url.Values{"team_id": {"999"}})).Code, "unknown team")
		var n int64
		db.GormDB.Model(&db.User{}).Where("username = ?", "newbie").Count(&n)
		assert.Zero(t, n)
	})

	t.Run("invite email validation and duplicate", func(t *testing.T) {
		inv := func(email string) *httptest.ResponseRecorder {
			return post(url.Values{"authMethod": {"invite"}, "role_template_id": {"1"}, "email": {email}})
		}
		assert.Equal(t, http.StatusBadRequest, inv("not an email").Code)
		assert.Equal(t, http.StatusBadRequest, inv("a@example.com\r\nBcc: x@evil.test").Code, "header injection attempt")
		rec := inv("Dup@Example.com")
		require.Equal(t, http.StatusCreated, rec.Code)
		assert.Contains(t, rec.Body.String(), "invite_url")
		var u db.User
		require.NoError(t, db.GormDB.Where("email = ?", "dup@example.com").First(&u).Error)
		assert.NotEmpty(t, u.InviteToken, "the email is normalised to lower case")
		dup := inv("dup@example.com")
		assert.Equal(t, http.StatusBadRequest, dup.Code)
		assert.Contains(t, dup.Body.String(), "already exists")
	})

	t.Run("active toggle, permissions and delete failures", func(t *testing.T) {
		u := db.User{Username: "victim", Email: "victim@example.com", IsActive: true}
		require.NoError(t, db.GormDB.Create(&u).Error)
		id := identityUintStr(u.ID)
		param := func(c echo.Context, v string) { c.SetParamNames("id"); c.SetParamValues(v) }

		c, rec := cov2CoreCtx(http.MethodPut, "/users/x/active", url.Values{"is_active": {"false"}}, claims)
		param(c, "abc")
		require.NoError(t, handlePUTUsersIdActive()(c))
		assert.Equal(t, http.StatusBadRequest, rec.Code)

		c, rec = cov2CoreCtx(http.MethodPut, "/users/x/permissions", url.Values{"allowed_containers": {"(unclosed"}}, claims)
		param(c, id)
		require.NoError(t, handlePUTUsersIdPermissions()(c))
		assert.Equal(t, http.StatusBadRequest, rec.Code)

		c, rec = cov2CoreCtx(http.MethodPut, "/users/x/permissions", url.Values{"team_id": {"4242"}}, claims)
		param(c, id)
		require.NoError(t, handlePUTUsersIdPermissions()(c))
		assert.Equal(t, http.StatusBadRequest, rec.Code)

		cov2CoreFailDB(t, "update", &db.User{})
		c, rec = cov2CoreCtx(http.MethodPut, "/users/x/permissions", url.Values{"can_start": {"true"}}, claims)
		param(c, id)
		require.NoError(t, handlePUTUsersIdPermissions()(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		var got db.User
		require.NoError(t, db.GormDB.First(&got, u.ID).Error)
		assert.False(t, got.CanStart)

		cov2CoreFailDB(t, "delete", &db.User{})
		c, rec = cov2CoreCtx(http.MethodDelete, "/users/x", nil, claims)
		param(c, id)
		require.NoError(t, handleDELETEUsersId()(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		var n int64
		db.GormDB.Model(&db.User{}).Where("id = ?", u.ID).Count(&n)
		assert.EqualValues(t, 1, n)
	})

	t.Run("change password rate limit trips after repeated failures", func(t *testing.T) {
		hash, _ := bcrypt.GenerateFromPassword([]byte("old-password-1"), bcrypt.MinCost)
		u := db.User{Username: "rl", Email: "rl@example.com", IsActive: true, PasswordChanged: true, Password: string(hash)}
		require.NoError(t, db.GormDB.Create(&u).Error)
		loginRateLimit.mu.Lock()
		loginRateLimit.attempts = nil
		loginRateLimit.mu.Unlock()
		t.Cleanup(func() {
			loginRateLimit.mu.Lock()
			loginRateLimit.attempts = nil
			loginRateLimit.mu.Unlock()
		})
		try := func(cur string) int {
			c, rec := cov2CoreCtx(http.MethodPost, "/user/change-password", url.Values{"password": {"another-new-pw"}, "current_password": {cur}},
				&UserClaims{ID: int(u.ID), Username: "rl"})
			require.NoError(t, handlePOSTUserChangePassword()(c))
			return rec.Code
		}
		for i := 0; i < 5; i++ {
			assert.Equal(t, http.StatusUnauthorized, try("wrong-"+identityUintStr(uint(i))))
		}
		assert.Equal(t, http.StatusTooManyRequests, try("old-password-1"), "even the correct password is refused while limited")
		var got db.User
		require.NoError(t, db.GormDB.First(&got, u.ID).Error)
		assert.NoError(t, bcrypt.CompareHashAndPassword([]byte(got.Password), []byte("old-password-1")), "password unchanged")
	})

	t.Run("change password database failure", func(t *testing.T) {
		u := db.User{Username: "cp", Email: "cp@example.com", IsActive: true}
		require.NoError(t, db.GormDB.Create(&u).Error)
		cov2CoreFailDB(t, "update", &db.User{})
		c, rec := cov2CoreCtx(http.MethodPost, "/user/change-password", url.Values{"password": {"another-new-pw"}}, &UserClaims{ID: int(u.ID), Username: "cp"})
		require.NoError(t, handlePOSTUserChangePassword()(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})

	t.Run("me reports a deactivated account", func(t *testing.T) {
		u := db.User{Username: "off", Email: "off@example.com", IsActive: true}
		require.NoError(t, db.GormDB.Create(&u).Error)
		require.NoError(t, db.GormDB.Model(&u).Update("is_active", false).Error)
		c, rec := cov2CoreCtx(http.MethodGet, "/user/me", nil, &UserClaims{ID: int(u.ID)})
		require.NoError(t, handleGETUserMe()(c))
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, rec.Body.String(), "ACCOUNT_DEACTIVATED")
	})
}

// ---- settings tests ----

func TestCov2Core_SettingsFailureAndSuccessProbes(t *testing.T) {
	cli := newSettingsClient(t)

	t.Run("update failure is a 500", func(t *testing.T) {
		require.NoError(t, db.InitDB(":memory:"))
		cov2CoreFailDB(t, "update", &db.Setting{})
		_, c, rec := newJSONRequestG(http.MethodPut, "/settings", `{"smtp_host":"mail.example.test"}`)
		mockClaimsContext(c, cov2CoreAdminClaims())
		require.NoError(t, handlePUTSettings(cli)(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Failed to update settings")
	})

	t.Run("a local backup test succeeds and writes an archive", func(t *testing.T) {
		_, backupDir := setupBackupAPI(t)
		require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Update("backup_provider", "local").Error)
		c, rec := cov2CoreCtx(http.MethodPost, "/settings/backup/test", nil, cov2CoreAdminClaims())
		require.NoError(t, handlePOSTSettingsBackupTest()(c))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "Backup successful")
		entries, err := os.ReadDir(backupDir)
		require.NoError(t, err)
		assert.NotEmpty(t, entries)
	})

	t.Run("a failing backup hides the cause from the client", func(t *testing.T) {
		require.NoError(t, db.InitDB(":memory:"))
		require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Update("backup_provider", "bogus").Error)
		c, rec := cov2CoreCtx(http.MethodPost, "/settings/backup/test", nil, cov2CoreAdminClaims())
		require.NoError(t, handlePOSTSettingsBackupTest()(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.NotContains(t, rec.Body.String(), "bogus")
	})

	t.Run("an archival run with nothing selected succeeds and failure is opaque", func(t *testing.T) {
		require.NoError(t, db.InitDB(":memory:"))
		require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(map[string]interface{}{
			"archival_provider": "s3", "archival_endpoint": "127.0.0.1:1", "archival_auth1": "k", "archival_auth2": "s",
			"archive_metrics": false, "archive_logs": false}).Error)
		c, rec := cov2CoreCtx(http.MethodPost, "/settings/archival/test", nil, cov2CoreAdminClaims())
		require.NoError(t, handlePOSTSettingsArchivalTest()(c))
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "Archival successful")

		require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Update("archival_provider", "nope").Error)
		c, rec = cov2CoreCtx(http.MethodPost, "/settings/archival/test", nil, cov2CoreAdminClaims())
		require.NoError(t, handlePOSTSettingsArchivalTest()(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.NotContains(t, rec.Body.String(), "nope")
	})
}

// ---- alert rules and GitOps failure branches ----

func TestCov2Core_AlertRuleFailures(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	am := newTestAlertManager(t)
	rule := alerts.AlertRule{Name: "orig"}
	require.NoError(t, db.GormDB.Create(&rule).Error)
	id := identityUintStr(uint(rule.ID))

	t.Run("get rejects a malformed id", func(t *testing.T) {
		c, rec := cov2CoreCtx(http.MethodGet, "/alerts/rules/x", nil, cov2CoreAdminClaims())
		c.SetParamNames("id")
		c.SetParamValues("../x")
		require.NoError(t, handleGETAlertsRulesId()(c))
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("create failure is a 500 and stores nothing", func(t *testing.T) {
		cov2CoreFailDB(t, "create", &alerts.AlertRule{})
		c, rec := cov2CoreCtx(http.MethodPost, "/alerts/rules", url.Values{"name": {"new-rule"}}, cov2CoreAdminClaims())
		require.NoError(t, handlePOSTAlertsRules(am)(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		var n int64
		db.GormDB.Model(&alerts.AlertRule{}).Where("name = ?", "new-rule").Count(&n)
		assert.Zero(t, n)
	})

	t.Run("update failure is a 500 and the rule is unchanged", func(t *testing.T) {
		cov2CoreFailDB(t, "update", &alerts.AlertRule{})
		c, rec := cov2CoreCtx(http.MethodPut, "/alerts/rules/"+id, url.Values{"name": {"changed"}}, cov2CoreAdminClaims())
		c.SetParamNames("id")
		c.SetParamValues(id)
		require.NoError(t, handlePUTAlertsRulesId(am)(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		var got alerts.AlertRule
		require.NoError(t, db.GormDB.First(&got, rule.ID).Error)
		assert.Equal(t, "orig", got.Name)
	})

	t.Run("bulk channel update failure is a 500", func(t *testing.T) {
		cov2CoreFailDB(t, "update", &alerts.AlertRule{})
		_, c, rec := newJSONRequestG(http.MethodPost, "/alerts/rules/bulk-channels", `{"rule_ids":[`+id+`],"enable_slack":true}`)
		mockClaimsContext(c, cov2CoreAdminClaims())
		require.NoError(t, handlePOSTAlertsRulesBulkChannels(am)(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		var got alerts.AlertRule
		require.NoError(t, db.GormDB.First(&got, rule.ID).Error)
		assert.False(t, got.EnableSlack)
	})

	t.Run("clearing history still succeeds when the delivery rows cannot be removed", func(t *testing.T) {
		require.NoError(t, db.GormDB.Create(&db.AlertHistory{RuleName: "h"}).Error)
		cov2CoreFailDB(t, "delete", &alerts.AlertDelivery{})
		c, rec := cov2CoreCtx(http.MethodDelete, "/alerts/history", nil, cov2CoreAdminClaims())
		require.NoError(t, handleDELETEAlertsHistory()(c))
		assert.Equal(t, http.StatusOK, rec.Code)
		var n int64
		db.GormDB.Model(&db.AlertHistory{}).Count(&n)
		assert.Zero(t, n)
	})
}

func TestCov2Core_GitopsFailureAndVisibility(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	admin := cov2CoreAdminClaims()
	inline := db.GitProject{Name: "p-inline", SourceType: "inline", ComposeContent: "a: 1"}
	require.NoError(t, db.GormDB.Create(&inline).Error)
	id := strconv.Itoa(int(inline.ID))
	withID := func(c echo.Context, v string) { c.SetParamNames("id"); c.SetParamValues(v) }

	t.Run("update failure is a 500 and the project is unchanged", func(t *testing.T) {
		cov2CoreFailDB(t, "update", &db.GitProject{})
		_, c, rec := newJSONRequestG(http.MethodPut, "/gitops/projects/"+id, `{"name":"renamed","compose_content":"b: 2"}`)
		mockClaimsContext(c, admin)
		withID(c, id)
		require.NoError(t, handlePUTGitopsProjectsId()(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		var got db.GitProject
		require.NoError(t, db.GormDB.First(&got, inline.ID).Error)
		assert.Equal(t, "p-inline", got.Name)
		assert.Equal(t, "a: 1", got.ComposeContent)
	})

	t.Run("sync trigger failure is a 500", func(t *testing.T) {
		cov2CoreFailDB(t, "update", &db.GitProject{})
		c, rec := cov2CoreCtx(http.MethodPost, "/gitops/projects/"+id+"/sync", nil, admin)
		withID(c, id)
		require.NoError(t, handlePOSTGitopsProjectsIdSync()(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Zero(t, covPlatAuditCount(t, auditActionGitOpsSync))
	})

	t.Run("delete failure is a 500 and the project remains", func(t *testing.T) {
		cov2CoreFailDB(t, "delete", &db.GitProject{})
		c, rec := cov2CoreCtx(http.MethodDelete, "/gitops/projects/"+id, nil, admin)
		withID(c, id)
		require.NoError(t, handleDELETEGitopsProjectsId()(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		var n int64
		db.GormDB.Model(&db.GitProject{}).Where("id = ?", inline.ID).Count(&n)
		assert.EqualValues(t, 1, n)
	})

	t.Run("operator-excluded projects are invisible to non-admins", func(t *testing.T) {
		orig := excludedContainerNames
		t.Cleanup(func() { excludedContainerNames = orig; patternGeneration.Add(1) })
		excludedContainerNames = []string{"hidden-proj"}
		hidden := db.GitProject{Name: "hidden-proj", SourceType: "inline"}
		require.NoError(t, db.GormDB.Create(&hidden).Error)
		require.NoError(t, db.GormDB.Create(&db.User{ID: 71, Username: "viewer", Email: "v@example.test", IsActive: true,
			IsRestrictedAccess: true, AllowedContainers: ".*", CanDeleteDeployments: true}).Error)
		patternGeneration.Add(1)
		viewer := &UserClaims{ID: 71, Username: "viewer", CanDeleteDeployments: true}

		c, rec := cov2CoreCtx(http.MethodGet, "/gitops/projects", nil, viewer)
		require.NoError(t, handleGETGitopsProjects()(c))
		require.Equal(t, http.StatusOK, rec.Code)
		assert.NotContains(t, rec.Body.String(), "hidden-proj")
		assert.Contains(t, rec.Body.String(), "p-inline")

		hid := strconv.Itoa(int(hidden.ID))
		c, rec = cov2CoreCtx(http.MethodDelete, "/gitops/projects/"+hid, nil, viewer)
		withID(c, hid)
		require.NoError(t, handleDELETEGitopsProjectsId()(c))
		assert.Equal(t, http.StatusNotFound, rec.Code)
		var n int64
		db.GormDB.Model(&db.GitProject{}).Where("id = ?", hidden.ID).Count(&n)
		assert.EqualValues(t, 1, n)
	})

	t.Run("a compose path that escapes the repository is rejected on create", func(t *testing.T) {
		_, c, rec := newJSONRequestG(http.MethodPost, "/gitops/projects", `{"name":"esc","source_type":"git","repo_url":"https://example.com/r.git","compose_path":"/abs/x.yml"}`)
		mockClaimsContext(c, admin)
		require.NoError(t, handlePOSTGitopsProjects()(c))
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})
}

// ---- router wiring ----

func TestCov2Core_BuildRouterModes(t *testing.T) {
	setupIdentityDB(t)
	prevMode, prevAccess := LighthouseMode, ClientAccessEnabled
	t.Cleanup(func() { LighthouseMode, ClientAccessEnabled = prevMode, prevAccess })
	ClientAccessEnabled = false

	t.Run("hub mode mounts the spoke endpoint", func(t *testing.T) {
		LighthouseMode = "hub"
		t.Setenv("HUB_TOKEN", "cov2-hub-token")
		e := buildRouter(nil, nil, false)
		found := false
		for _, r := range e.Routes() {
			if strings.Contains(r.Path, "spoke") || strings.HasPrefix(r.Path, "/ws/hub") {
				found = true
			}
		}
		assert.True(t, found, "hub routes registered")
	})

	t.Run("standalone mode does not", func(t *testing.T) {
		LighthouseMode = "standalone"
		e := buildRouter(nil, nil, false)
		for _, r := range e.Routes() {
			assert.NotContains(t, r.Path, "spoke")
		}
	})

	t.Run("with the frontend: API and WS paths never fall through to the SPA", func(t *testing.T) {
		LighthouseMode = "standalone"
		e := buildRouter(nil, nil, true)
		for _, p := range []string{"/api/does-not-exist", "/ws/does-not-exist", "/assets/app.js"} {
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
			assert.NotEqual(t, http.StatusOK, rec.Code, p)
		}
	})
}

func TestCov2Core_SessionValidationDatabaseError(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	require.Equal(t, http.StatusOK, cov2CoreDo(env, "admin", http.MethodGet, "/api/user/me", nil).Code)
	cov2CoreFailDB(t, "query", &db.User{})
	rec := cov2CoreDo(env, "admin", http.MethodGet, "/api/system/stats", nil)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "session validation")
}

func TestCov2Core_LogAuditNegativeUserID(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	logAudit(-5, "ghost", "COV2_ACTION", "target", "Success", "negative user id")
	var row db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "COV2_ACTION").First(&row).Error)
	assert.Zero(t, row.UserID, "a negative id is stored as 0")
}

func TestCov2Core_SeedAdminFromEnv(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	db.GormDB.Where("1 = 1").Delete(&db.User{})
	t.Setenv("ADMIN_PASSWORD", "operator-chosen-pw")
	seedAdmin()
	var admin db.User
	require.NoError(t, db.GormDB.Where("username = ?", "admin").First(&admin).Error)
	assert.True(t, admin.IsAdmin)
	assert.False(t, admin.PasswordChanged, "the operator password must be changed at first login")
	assert.NoError(t, bcrypt.CompareHashAndPassword([]byte(admin.Password), []byte("operator-chosen-pw")))

	seedAdmin()
	var n int64
	db.GormDB.Model(&db.User{}).Where("username = ?", "admin").Count(&n)
	assert.EqualValues(t, 1, n, "seeding is idempotent")
}

func TestCov2Core_PruneAndCleanupFailuresAreNonFatal(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	old := time.Now().AddDate(-1, 0, 0)
	require.NoError(t, db.GormDB.Create(&db.AlertHistory{RuleName: "old", Timestamp: old}).Error)
	require.NoError(t, db.GormDB.Create(&db.Stat{ContainerID: "c", Timestamp: old}).Error)

	cov2CoreFailDB(t, "delete", &db.AlertHistory{})
	cov2CoreFailDB(t, "delete", &db.Stat{})
	pruneOldStats()
	var n int64
	db.GormDB.Model(&db.AlertHistory{}).Count(&n)
	assert.EqualValues(t, 1, n, "a failed prune leaves the rows alone")
	db.GormDB.Model(&db.Stat{}).Count(&n)
	assert.EqualValues(t, 1, n)

}

func TestCov2Core_CleanupStaleAlerts(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	require.NoError(t, db.GormDB.Create(&db.AlertHistory{RuleName: "stale", DeliveryStatus: ""}).Error)
	require.NoError(t, db.GormDB.Create(&db.AlertHistory{RuleName: "done", DeliveryStatus: "Delivered"}).Error)

	cov2CoreFailDB(t, "update", &db.AlertHistory{})
	cleanupStaleAlerts()
	var stale db.AlertHistory
	require.NoError(t, db.GormDB.Where("rule_name = ?", "stale").First(&stale).Error)
	assert.Equal(t, "", stale.DeliveryStatus, "a failing cleanup changes nothing")
}

func TestCov2Core_CleanupStaleAlertsMarksPending(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	require.NoError(t, db.GormDB.Create(&db.AlertHistory{RuleName: "stale", DeliveryStatus: ""}).Error)
	require.NoError(t, db.GormDB.Create(&db.AlertHistory{RuleName: "done", DeliveryStatus: "Delivered"}).Error)
	cleanupStaleAlerts()
	var rows []db.AlertHistory
	require.NoError(t, db.GormDB.Order("rule_name").Find(&rows).Error)
	require.Len(t, rows, 2)
	assert.Equal(t, "Delivered", rows[0].DeliveryStatus)
	assert.Equal(t, "Failed (Stale)", rows[1].DeliveryStatus)
}
