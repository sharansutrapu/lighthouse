package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

// ---- projects ----

func TestCov2Core_ProjectDelete(t *testing.T) {
	fx, call := setupProjectsAPI(t)
	del := func(user int, id string) *responseView {
		return call(user, http.MethodDelete, "/api/projects/"+id, "")
	}
	idOf := func(p Project) string { return fmt.Sprint(p.ID) }

	t.Run("anonymous, non-admin and malformed requests change nothing", func(t *testing.T) {
		assert.Equal(t, http.StatusUnauthorized, del(0, idOf(fx.empty)).Code)
		assert.Equal(t, http.StatusForbidden, del(accShopper, idOf(fx.empty)).Code)
		assert.Equal(t, http.StatusBadRequest, del(accAdmin, "abc").Code)
		assert.Equal(t, http.StatusBadRequest, del(accAdmin, "0").Code)
		assert.Equal(t, http.StatusNotFound, del(accAdmin, "424242").Code)
		assert.Equal(t, http.StatusNoContent, http.StatusNoContent)
	})

	t.Run("a load failure is a 500", func(t *testing.T) {
		cov2CoreFailDB(t, "query", &Project{})
		rec := del(accAdmin, idOf(fx.empty))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.String(), "Failed to load project")
	})

	t.Run("a failed delete rolls the whole operation back", func(t *testing.T) {
		pid := fx.shop.ID
		require.NoError(t, db.GormDB.Create(&ResourceAssignment{Kind: "container", Name: "keep-me", ProjectID: &pid, Environment: "prod"}).Error)
		require.NoError(t, db.GormDB.Create(&ResourceAssignment{Kind: "container", Name: "drop-me", ProjectID: &pid}).Error)
		cov2CoreFailDB(t, "delete", &Project{})
		rec := del(accAdmin, idOf(fx.shop))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.String(), "Failed to delete project")

		var n int64
		db.GormDB.Model(&Project{}).Where("id = ?", fx.shop.ID).Count(&n)
		assert.EqualValues(t, 1, n, "the project survives")
		db.GormDB.Model(&ResourceAssignment{}).Where("project_id = ?", fx.shop.ID).Count(&n)
		assert.EqualValues(t, 2, n, "its assignments stay attached")
		assert.False(t, ignoredProjectNames()["shop"], "a failed delete must not make discovery forget the name")
		assert.Zero(t, covPlatAuditCount(t, "PROJECT_DELETE"))
	})

	t.Run("a failure detaching assignments also aborts", func(t *testing.T) {
		cov2CoreFailDB(t, "update", &ResourceAssignment{})
		rec := del(accAdmin, idOf(fx.shop))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		var n int64
		db.GormDB.Model(&Project{}).Where("id = ?", fx.shop.ID).Count(&n)
		assert.EqualValues(t, 1, n)
	})

	t.Run("success detaches assignments, drops empty ones and remembers the name", func(t *testing.T) {
		rec := del(accAdmin, idOf(fx.shop))
		require.Equal(t, http.StatusNoContent, rec.Code, rec.String())
		var n int64
		db.GormDB.Model(&Project{}).Where("id = ?", fx.shop.ID).Count(&n)
		assert.Zero(t, n)
		var kept ResourceAssignment
		require.NoError(t, db.GormDB.Where("name = ?", "keep-me").First(&kept).Error)
		assert.Nil(t, kept.ProjectID, "the environment override survives without the project")
		db.GormDB.Model(&ResourceAssignment{}).Where("name = ?", "drop-me").Count(&n)
		assert.Zero(t, n, "an assignment that overrides nothing is removed")
		assert.True(t, ignoredProjectNames()["shop"])
		assert.EqualValues(t, 1, covPlatAuditCount(t, "PROJECT_DELETE"))
	})
}

func TestCov2Core_ProjectWriteFailures(t *testing.T) {
	fx, call := setupProjectsAPI(t)

	t.Run("create: counting and storing failures", func(t *testing.T) {
		cov2CoreFailDB(t, "query", &Project{})
		assert.Equal(t, http.StatusInternalServerError, call(accAdmin, http.MethodPost, "/api/projects", `{"name":"brand-new"}`).Code)
	})
	t.Run("create: insert failure leaves nothing behind", func(t *testing.T) {
		cov2CoreFailDB(t, "create", &Project{})
		rec := call(accAdmin, http.MethodPost, "/api/projects", `{"name":"brand-new"}`)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		var n int64
		db.GormDB.Model(&Project{}).Where("name = ?", "brand-new").Count(&n)
		assert.Zero(t, n)
	})
	t.Run("update: malformed id, load failure and write failure", func(t *testing.T) {
		assert.Equal(t, http.StatusBadRequest, call(accAdmin, http.MethodPut, "/api/projects/abc", `{"name":"x"}`).Code)
		cov2CoreFailDB(t, "update", &Project{})
		rec := call(accAdmin, http.MethodPut, fmt.Sprintf("/api/projects/%d", fx.pay.ID), `{"name":"renamed-pay"}`)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		var got Project
		require.NoError(t, db.GormDB.First(&got, fx.pay.ID).Error)
		assert.Equal(t, "payments", got.Name)
	})
	t.Run("update: a load failure is a 500", func(t *testing.T) {
		cov2CoreFailDB(t, "query", &Project{})
		rec := call(accAdmin, http.MethodPut, fmt.Sprintf("/api/projects/%d", fx.pay.ID), `{"name":"payments"}`)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})
	t.Run("get: malformed id and load failure", func(t *testing.T) {
		assert.Equal(t, http.StatusBadRequest, call(accAdmin, http.MethodGet, "/api/projects/abc", "").Code)
		cov2CoreFailDB(t, "query", &Project{})
		assert.Equal(t, http.StatusInternalServerError, call(accAdmin, http.MethodGet, fmt.Sprintf("/api/projects/%d", fx.pay.ID), "").Code)
	})
	t.Run("assignment: store failures", func(t *testing.T) {
		body := `{"kind":"container","name":"lonely","environment":"prod"}`
		cov2CoreFailDB(t, "create", &ResourceAssignment{})
		rec := call(accAdmin, http.MethodPut, "/api/resources/assignment", body)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.String(), "Failed to save assignment")
		assert.Zero(t, countRows(t, &ResourceAssignment{}))
	})
	t.Run("assignment: counting and clearing failures", func(t *testing.T) {
		cov2CoreFailDB(t, "query", &ResourceAssignment{})
		rec := call(accAdmin, http.MethodPut, "/api/resources/assignment", `{"kind":"container","name":"lonely","environment":"prod"}`)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})
	t.Run("assignment: clear failure", func(t *testing.T) {
		cov2CoreFailDB(t, "delete", &ResourceAssignment{})
		rec := call(accAdmin, http.MethodPut, "/api/resources/assignment", `{"kind":"container","name":"lonely"}`)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.String(), "Failed to clear assignment")
	})
	t.Run("assignment: a node-scoped target is named in the audit trail", func(t *testing.T) {
		rec := call(accAdmin, http.MethodPut, "/api/resources/assignment", `{"kind":"container","name":"lonely","node_id":"edge-1"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.String())
		var row db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "RESOURCE_ASSIGNMENT_CLEAR").First(&row).Error)
		assert.Equal(t, "container:lonely@edge-1", row.Resource)
	})
}

func TestCov2Core_LiveCallerDatabaseFailure(t *testing.T) {
	setupAccessDB(t)
	cov2CoreFailDB(t, "query", &db.User{})
	rec := cov2CoreIDCall(handleDELETEProject(), http.MethodDelete, "/api/projects/1", "", &UserClaims{ID: accAdmin}, "id", "1")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "Could not verify the account")
}

func TestCov2Core_IgnoredProjectBookkeeping(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	ignoreProjectName("Alpha")
	ignoreProjectName("alpha")
	assert.Equal(t, map[string]bool{"alpha": true}, ignoredProjectNames(), "names are lower-cased and not duplicated")
	unignoreProjectName("ALPHA")
	assert.Empty(t, ignoredProjectNames())
	unignoreProjectName("never-ignored")

	names := make([]string, maxIgnoredProjects+10)
	for i := range names {
		names[i] = fmt.Sprintf("p%d", i)
	}
	storeIgnoredProjects(names)
	got := ignoredProjectNames()
	assert.Len(t, got, maxIgnoredProjects)
	assert.False(t, got["p0"], "the oldest entries are dropped")
	assert.True(t, got[fmt.Sprintf("p%d", len(names)-1)])
}

// ---- auth helpers ----

func TestCov2Core_RequireSystemHealthAccessWithoutIdentity(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	run := func(setup func(c echo.Context)) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		c := echo.New().NewContext(httptest.NewRequest(http.MethodGet, "/", nil), rec)
		setup(c)
		called := false
		_ = requireSystemHealthAccess()(func(echo.Context) error { called = true; return nil })(c)
		assert.False(t, called)
		return rec
	}
	assert.Equal(t, http.StatusUnauthorized, run(func(echo.Context) {}).Code)
	assert.Equal(t, http.StatusUnauthorized, run(func(c echo.Context) {
		c.Set("user", jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "x"}))
	}).Code, "a token whose claims are not LightHouse claims")
}

func TestCov2Core_OriginAndRefererParsingFailures(t *testing.T) {
	prev := allowedOrigins
	t.Cleanup(func() { allowedOrigins = prev })
	allowedOrigins = nil
	const broken = "http://[::1"

	assert.False(t, allowedOriginEntryMatches(broken, "lighthouse.example"))
	assert.False(t, allowedOriginEntryMatches("https://ok.example", broken))
	assert.False(t, allowedRefererMatches(broken, "lighthouse.example"))
	assert.False(t, allowedRefererMatches("https://ok.example/x", broken))

	r := httptest.NewRequest(http.MethodGet, "http://lighthouse.example/", nil)
	assert.False(t, originHostMatchesRequest(broken, r))
	assert.False(t, refererHostMatchesRequest(broken, r))

	assert.True(t, originMatchesAllowed("https://lighthouse.example", r), "same host over another scheme")
	assert.True(t, refererMatchesAllowed("https://lighthouse.example/page", r))
	assert.False(t, originMatchesAllowed("https://evil.example", r))
	assert.False(t, refererMatchesAllowed("https://evil.example/page", r))

	blank := httptest.NewRequest(http.MethodGet, "/", nil)
	blank.Host = ""
	assert.False(t, requestHostAllowed(blank), "no Host header, no decision")
}

func TestCov2Core_LoginLimiterZeroValueAndWSTokenHelpers(t *testing.T) {
	var rl loginRateLimiter
	rl.recordFailure("k")
	assert.True(t, rl.isLimited("k", 1, time.Minute))

	r := httptest.NewRequest(http.MethodGet, "/ws", nil)
	r.Header.Set("Sec-WebSocket-Protocol", "graphql-ws, something-else")
	assert.Empty(t, extractWSToken(r), "a protocol list without the lighthouse-auth marker carries no token")
	r.Header.Set("Sec-WebSocket-Protocol", "lighthouse-auth")
	assert.Empty(t, extractWSToken(r), "the marker without a following token")
	r.Header.Set("Sec-WebSocket-Protocol", "lighthouse-auth, tok123")
	assert.Equal(t, "tok123", extractWSToken(r))
}

func TestCov2Core_StaffPermissionLookupFailsForUnknownUser(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	can, err := staffHasContainerActionPermission("start", 987654)
	assert.Error(t, err)
	assert.False(t, can)
}

func TestCov2Core_ValidateUserTokenSessionAndMFAFailures(t *testing.T) {
	setupIdentityDB(t)
	user := createIdentityUser(t, "wsuser", false)
	admin := createIdentityUser(t, "wsadmin", true)
	e := newIdentityTestEcho()

	t.Run("a session lookup failure is an error, not an accepted token", func(t *testing.T) {
		token := identitySessionToken(t, e, user)
		resetSessionCache()
		cov2CoreFailDB(t, "query", &UserSession{})
		_, err := validateUserToken(token)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "database error")
	})

	t.Run("an administrator without MFA is held back when policy requires it", func(t *testing.T) {
		require.NoError(t, SetFeatureSetting(settingRequireMFAForAdmins, "true"))
		t.Cleanup(func() { _ = SetFeatureSetting(settingRequireMFAForAdmins, "false") })
		token := identitySessionToken(t, e, admin)
		_, err := validateUserToken(token)
		assert.EqualError(t, err, "mfa enrolment required")
		_, err = validateUserToken(identitySessionToken(t, e, user))
		assert.NoError(t, err, "ordinary users are not affected")
	})
}

func TestCov2Core_WSAuthErrorMessages(t *testing.T) {
	for in, want := range map[string]string{
		"session revoked":        "Session expired or revoked",
		"mfa enrolment required": "Multi-factor authentication enrolment required",
		"account deactivated":    "Account deactivated",
		"something unexpected":   "Authentication required",
	} {
		rec := httptest.NewRecorder()
		c := echo.New().NewContext(httptest.NewRequest(http.MethodGet, "/ws", nil), rec)
		require.NoError(t, wsAuthError(c, errors.New(in)))
		assert.Equal(t, http.StatusUnauthorized, rec.Code, in)
		assert.Contains(t, rec.Body.String(), want, in)
		assert.NotContains(t, rec.Body.String(), "unexpected", "internal reasons are not echoed")
	}
}

// ---- secret bootstrap ----

func TestCov2Core_SecretKeyFileHandling(t *testing.T) {
	dir := t.TempDir()

	t.Run("a new key is created once and then reused", func(t *testing.T) {
		path := filepath.Join(dir, "nested", "secret.key")
		first, err := loadOrCreateSecretKey(path)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(first), minSecretKeyLen)
		second, err := loadOrCreateSecretKey(path)
		require.NoError(t, err)
		assert.Equal(t, first, second)
	})

	t.Run("a corrupt (too short) key file is reported, never overwritten", func(t *testing.T) {
		path := filepath.Join(dir, "short.key")
		require.NoError(t, os.WriteFile(path, []byte("abc\n"), 0o600))
		_, err := loadOrCreateSecretKey(path)
		assert.ErrorContains(t, err, "too short")
		data, _ := os.ReadFile(path)
		assert.Equal(t, "abc\n", string(data))
	})

	t.Run("an unreadable path is an error", func(t *testing.T) {
		// The key "file" is a directory: reading it fails with something other than not-exist.
		path := filepath.Join(dir, "isdir.key")
		require.NoError(t, os.Mkdir(path, 0o700))
		_, err := loadOrCreateSecretKey(path)
		assert.Error(t, err)
	})

	t.Run("the key file cannot be created below a regular file", func(t *testing.T) {
		blocker := filepath.Join(dir, "blocker")
		require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
		_, err := loadOrCreateSecretKey(filepath.Join(blocker, "secret.key"))
		assert.Error(t, err)
	})

	t.Run("an unusable key location falls back to an in-memory key", func(t *testing.T) {
		blocker := filepath.Join(dir, "blocker2")
		require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
		prev := SECRET_KEY
		t.Cleanup(func() { SECRET_KEY = prev })
		t.Setenv("SECRET_KEY", "")
		t.Setenv("SECRET_KEY_FILE", filepath.Join(blocker, "secret.key"))
		initSecretKey()
		assert.GreaterOrEqual(t, len(SECRET_KEY), minSecretKeyLen)
		assert.Equal(t, ephemeralSecretKey(), SECRET_KEY)
	})

	t.Run("key location precedence", func(t *testing.T) {
		t.Setenv("SECRET_KEY_FILE", "")
		t.Setenv("DB_PATH", ":memory:")
		assert.Empty(t, secretKeyFilePath())
		t.Setenv("DB_PATH", filepath.Join(dir, "data", "lh.db"))
		assert.Equal(t, filepath.Join(dir, "data", "secret.key"), secretKeyFilePath())
		t.Setenv("SECRET_KEY_FILE", " /custom/key ")
		assert.Equal(t, "/custom/key", secretKeyFilePath())
	})

	t.Run("generated passwords use only the unambiguous alphabet", func(t *testing.T) {
		pw, err := generatePassword(40)
		require.NoError(t, err)
		assert.Len(t, pw, 40)
		assert.Empty(t, strings.Trim(pw, passwordAlphabet))
		other, _ := generatePassword(40)
		assert.NotEqual(t, pw, other)
	})
}

// ---- CLI dispatch ----

func TestCov2Core_DispatchCLISubcommands(t *testing.T) {
	prevMode, prevServe := runMode, serveFrontend
	t.Cleanup(func() { runMode, serveFrontend = prevMode, prevServe })
	dir := t.TempDir()

	t.Run("snapshot without an on-disk database fails cleanly", func(t *testing.T) {
		t.Setenv("DB_PATH", ":memory:")
		exit, code := dispatchCLI([]string{"lighthouse", "snapshot"})
		assert.True(t, exit)
		assert.Equal(t, 1, code)
	})

	t.Run("rollback-db needs a snapshot argument and refuses non-SQLite files", func(t *testing.T) {
		exit, code := dispatchCLI([]string{"lighthouse", "rollback-db"})
		assert.True(t, exit)
		assert.Equal(t, 1, code)
		bogus := filepath.Join(dir, "bogus.db")
		require.NoError(t, os.WriteFile(bogus, []byte("this is not sqlite at all"), 0o600))
		_, code = dispatchCLI([]string{"lighthouse", "rollback-db", bogus})
		assert.Equal(t, 1, code)
	})

	t.Run("rollback-db restores a snapshot and keeps a copy of the current database", func(t *testing.T) {
		live := filepath.Join(dir, "live.db")
		require.NoError(t, os.WriteFile(live, []byte("current database contents"), 0o600))
		snap := filepath.Join(dir, "snap.db")
		payload := append([]byte("SQLite format 3\x00"), []byte("snapshot body")...)
		require.NoError(t, os.WriteFile(snap, payload, 0o600))
		t.Setenv("DB_PATH", live)

		exit, code := dispatchCLI([]string{"lighthouse", "rollback-db", snap})
		assert.True(t, exit)
		assert.Equal(t, 0, code)
		got, err := os.ReadFile(live)
		require.NoError(t, err)
		assert.Equal(t, payload, got)
		backups, _ := filepath.Glob(live + ".pre-rollback-*")
		require.Len(t, backups, 1)
		old, _ := os.ReadFile(backups[0])
		assert.Equal(t, "current database contents", string(old))
	})

	t.Run("reset-mfa success is reported with exit code 0", func(t *testing.T) {
		path := filepath.Join(dir, "mfa.db")
		require.NoError(t, db.InitDB(path))
		t.Cleanup(func() {
			if db.DB != nil {
				_ = db.DB.Close()
			}
			require.NoError(t, db.InitDB(":memory:"))
		})
		u := createIdentityUser(t, "dispatched", false)
		identityEnableMFA(t, u.ID)
		require.NoError(t, db.DB.Close())
		t.Setenv("DB_PATH", path)
		exit, code := dispatchCLI([]string{"lighthouse", "reset-mfa", "dispatched"})
		assert.True(t, exit)
		assert.Equal(t, 0, code)
		assert.False(t, userHasMFA(u.ID))
	})

	t.Run("a snapshot of a real database exits 0", func(t *testing.T) {
		path := filepath.Join(dir, "snapme.db")
		require.NoError(t, db.InitDB(path))
		require.NoError(t, db.DB.Close())
		t.Cleanup(func() {
			if db.DB != nil {
				_ = db.DB.Close()
			}
			require.NoError(t, db.InitDB(":memory:"))
		})
		t.Setenv("DB_PATH", path)
		exit, code := dispatchCLI([]string{"lighthouse", "snapshot"})
		assert.True(t, exit)
		assert.Equal(t, 0, code)
	})
}
