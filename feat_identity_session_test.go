package main

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"lighthouse/db"
)

func sessionIDOf(t *testing.T, access string) string {
	t.Helper()
	claims, err := parseUserToken(access)
	require.NoError(t, err)
	require.NotEmpty(t, claims.SessionID)
	return claims.SessionID
}

func TestSessionRevocationTakesEffectImmediately(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "alice", false)
	ip := "198.51.100.40"
	access := identityAccess(t, e, "alice", ip)
	sid := sessionIDOf(t, access)

	// The first request caches a "valid" verdict for the session.
	require.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", access, ip)).Code)

	del := identityServe(e, identityJSON(http.MethodDelete, "/api/user/sessions/"+sid, "", access, ip))
	require.Equal(t, http.StatusOK, del.Code, del.Raw)

	res := identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", access, ip))
	assert.Equal(t, http.StatusUnauthorized, res.Code, "revocation must not wait for the cache to expire")
	assert.Equal(t, "SESSION_REVOKED", identityStr(res.Body, "code"))
	assert.EqualValues(t, 1, identityAuditCount(t, "SESSION_REVOKED"))
}

func TestRefreshTokenRotationDetectsReuse(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "alice", false)
	ip := "198.51.100.41"
	login := identityLogin(e, "alice", ip)
	access1, refresh1 := identityStr(login.Body, "access_token"), identityStr(login.Body, "refresh_token")
	sid := sessionIDOf(t, access1)
	refresh := func(token string) identityResponse {
		return identityServe(e, identityForm("/api/token/refresh", url.Values{"refresh_token": {token}}, ip))
	}

	first := refresh(refresh1)
	require.Equal(t, http.StatusOK, first.Code, first.Raw)
	access2, refresh2 := identityStr(first.Body, "access_token"), identityStr(first.Body, "refresh_token")
	assert.NotEqual(t, refresh1, refresh2, "the refresh token rotates")
	assert.Equal(t, sid, sessionIDOf(t, access2), "rotation stays inside the session")
	var s UserSession
	require.NoError(t, db.GormDB.First(&s, "id = ?", sid).Error)
	assert.Equal(t, identityHash(refresh2), s.RefreshTokenHash)
	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", access2, ip)).Code)

	// Presenting the rotated-out token means it was copied: kill the session.
	reuse := refresh(refresh1)
	assert.Equal(t, http.StatusUnauthorized, reuse.Code)
	require.NoError(t, db.GormDB.First(&s, "id = ?", sid).Error)
	require.NotNil(t, s.RevokedAt)
	assert.Equal(t, "refresh_reuse", s.RevokedReason)

	assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", access2, ip)).Code, "the new access token dies with the session")
	assert.Equal(t, http.StatusUnauthorized, refresh(refresh2).Code, "so does the new refresh token")
	assert.EqualValues(t, 1, identityAuditCount(t, "SESSION_REVOKED"))
}

func TestRefreshRejectsAccessTokensAndDeadSessions(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "alice", false)
	ip := "198.51.100.42"
	refresh := func(token string) identityResponse {
		return identityServe(e, identityForm("/api/token/refresh", url.Values{"refresh_token": {token}}, ip))
	}

	login := identityLogin(e, "alice", ip)
	assert.Equal(t, http.StatusUnauthorized, refresh(identityStr(login.Body, "access_token")).Code, "an access token is not a refresh token")
	assert.Equal(t, http.StatusUnauthorized, refresh("").Code)
	assert.Equal(t, http.StatusUnauthorized, refresh("not.a.jwt").Code)

	sid := sessionIDOf(t, identityStr(login.Body, "access_token"))
	require.NoError(t, db.GormDB.Model(&UserSession{}).Where("id = ?", sid).Update("expires_at", time.Now().Add(-time.Minute)).Error)
	assert.Equal(t, http.StatusUnauthorized, refresh(identityStr(login.Body, "refresh_token")).Code, "expired session")

	login = identityLogin(e, "alice", ip)
	identityRevokeSession(sessionIDOf(t, identityStr(login.Body, "access_token")), "test")
	assert.Equal(t, http.StatusUnauthorized, refresh(identityStr(login.Body, "refresh_token")).Code, "revoked session")
}

func TestRefreshHonoursPasswordChanges(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "alice", false)
	ip := "198.51.100.43"
	login := identityLogin(e, "alice", ip)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", user.ID).Update("password_version", 2).Error)
	res := identityServe(e, identityForm("/api/token/refresh", url.Values{"refresh_token": {identityStr(login.Body, "refresh_token")}}, ip))
	assert.Equal(t, http.StatusUnauthorized, res.Code)
}

func TestTokensWithoutSessionIDKeepWorking(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "alice", false)
	ip := "198.51.100.44"
	claims := &UserClaims{ID: int(user.ID), Username: "alice", PasswordVersion: 1, IsActive: true, PasswordChanged: true}
	access, refresh, err := issueTokenPair(claims)
	require.NoError(t, err)

	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", access, ip)).Code, "old access tokens are accepted")
	_, err = validateUserToken(access)
	assert.NoError(t, err)

	res := identityServe(e, identityForm("/api/token/refresh", url.Values{"refresh_token": {refresh}}, ip))
	require.Equal(t, http.StatusOK, res.Code, res.Raw)
	upgraded := identityStr(res.Body, "access_token")
	sid := sessionIDOf(t, upgraded)
	var s UserSession
	require.NoError(t, db.GormDB.First(&s, "id = ?", sid).Error)
	assert.Equal(t, authMethodLegacy, s.AuthMethod, "a pre-session token is upgraded to a revocable session")
}

func TestValidateUserTokenChecksTheSessionForWebSockets(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "alice", false)
	access := identityAccess(t, e, "alice", "198.51.100.45")

	_, err := validateUserToken(access)
	require.NoError(t, err)
	identityRevokeSession(sessionIDOf(t, access), "test")
	_, err = validateUserToken(access)
	require.Error(t, err)
	assert.Equal(t, "session revoked", err.Error())
}

func TestSessionListShowsOnlyOwnLiveSessions(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "alice", false)
	createIdentityUser(t, "bob", false)
	ip := "198.51.100.46"
	a1 := identityAccess(t, e, "alice", ip)
	a2 := identityAccess(t, e, "alice", "198.51.100.47")
	b1 := identityAccess(t, e, "bob", ip)

	list := identityList(t, identityServe(e, identityJSON(http.MethodGet, "/api/user/sessions", "", a1, ip)).Raw)
	require.Len(t, list, 2)
	current := 0
	for _, s := range list {
		if s["current"] == true {
			current++
			assert.Equal(t, sessionIDOf(t, a1), s["id"])
		}
		assert.NotContains(t, s, "refresh_token_hash")
	}
	assert.Equal(t, 1, current)

	// Another user's session is "not found", and stays alive.
	other := identityServe(e, identityJSON(http.MethodDelete, "/api/user/sessions/"+sessionIDOf(t, b1), "", a1, ip))
	assert.Equal(t, http.StatusNotFound, other.Code)
	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", b1, ip)).Code)
	assert.Equal(t, http.StatusBadRequest, identityServe(e, identityJSON(http.MethodDelete, "/api/user/sessions/not-a-uuid", "", a1, ip)).Code)
	assert.Equal(t, http.StatusBadRequest, identityServe(e, identityJSON(http.MethodDelete, "/api/user/sessions/"+url.PathEscape("1' OR '1'='1"), "", a1, ip)).Code)
	assert.Equal(t, http.StatusNotFound, identityServe(e, identityJSON(http.MethodDelete, "/api/user/sessions/"+identityNewUUID(), "", a1, ip)).Code)

	all := identityServe(e, identityJSON(http.MethodDelete, "/api/user/sessions", "", a1, ip))
	require.Equal(t, http.StatusOK, all.Code)
	assert.EqualValues(t, 1, all.Body["revoked"])
	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", a1, ip)).Code, "the current session survives")
	assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", a2, ip)).Code)
	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", b1, ip)).Code, "other users are untouched")
	assert.Len(t, identityList(t, identityServe(e, identityJSON(http.MethodGet, "/api/user/sessions", "", a1, ip)).Raw), 1)
}

func TestLogoutEndsTheServerSideSession(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "alice", false)
	ip := "198.51.100.48"
	access := identityAccess(t, e, "alice", ip)
	require.Equal(t, http.StatusNoContent, identityServe(e, identityJSON(http.MethodPost, "/api/user/logout", "", access, ip)).Code)
	assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", access, ip)).Code)
}

func TestPasswordChangeRevokesEverySession(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "alice", false)
	ip := "198.51.100.49"
	a1 := identityAccess(t, e, "alice", ip)
	a2 := identityAccess(t, e, "alice", "198.51.100.50")

	req := identityBearer(identityForm("/api/user/change-password", url.Values{"password": {"a brand new password"}, "current_password": {identityTestPassword}}, ip), a1)
	res := identityServe(e, req)
	require.Equal(t, http.StatusOK, res.Code, res.Raw)

	for _, token := range []string{a1, a2} {
		got := identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", token, ip))
		assert.Equal(t, http.StatusUnauthorized, got.Code)
		assert.Equal(t, "SESSION_REVOKED", identityStr(got.Body, "code"))
	}
	assert.EqualValues(t, 1, identityAuditCount(t, "PASSWORD_CHANGED"))
	assert.EqualValues(t, 1, identityAuditCount(t, "SESSION_REVOKED"), "the bulk revocation is audited once for the account")
}

func TestDeactivationResetAndDeletionEndSessions(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	root := createIdentityUser(t, "root", true) // id 1: the protected bootstrap admin
	adminClaims := &UserClaims{ID: int(root.ID), Username: "root", IsAdmin: true}
	ip := "198.51.100.51"
	call := func(h func() error) { require.NoError(t, h()) }

	// Deactivation.
	victim := createIdentityUser(t, "victim", false)
	token := identityAccess(t, e, "victim", ip)
	_, c, rec := newFormRequest(http.MethodPut, "/", url.Values{"is_active": {"false"}})
	mockClaimsContext(c, adminClaims)
	c.SetParamNames("id")
	c.SetParamValues(identityUintStr(victim.ID))
	call(func() error { return handlePUTUsersIdActive()(c) })
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", token, ip)).Code)

	// Reactivation does not resurrect the old session.
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", victim.ID).Update("is_active", true).Error)
	assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", token, ip)).Code)

	// Administrator password reset.
	token = identityAccess(t, e, "victim", ip)
	_, c, rec = newFormRequest(http.MethodPut, "/", url.Values{"password": {"another long password"}})
	mockClaimsContext(c, adminClaims)
	c.SetParamNames("id")
	c.SetParamValues(identityUintStr(victim.ID))
	call(func() error { return handlePUTUsersIdPassword()(c) })
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", token, ip)).Code)

	// Deletion purges every identity row.
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", victim.ID).Updates(map[string]interface{}{"password": root.Password}).Error)
	identityAccess(t, e, "victim", ip)
	identityEnableMFA(t, victim.ID)
	identityCreatePAT(t, victim.ID, []string{scopeRead}, identityPtr(time.Now().Add(time.Hour)), "")
	_, c, rec = newFormRequest(http.MethodDelete, "/", url.Values{})
	mockClaimsContext(c, adminClaims)
	c.SetParamNames("id")
	c.SetParamValues(identityUintStr(victim.ID))
	call(func() error { return handleDELETEUsersId()(c) })
	require.Equal(t, http.StatusOK, rec.Code)
	for _, model := range []interface{}{&UserSession{}, &UserMFA{}, &UserRecoveryCode{}, &db.ApiToken{}} {
		var n int64
		db.GormDB.Model(model).Where("user_id = ?", victim.ID).Count(&n)
		assert.EqualValues(t, 0, n, "%T", model)
	}
}

func TestAdminCanRevokeSessionsAndTokens(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "root", true)
	alice := createIdentityUser(t, "alice", false)
	createIdentityUser(t, "bob", false)
	ip := "198.51.100.52"
	rootToken := identityAccess(t, e, "root", ip)
	bobToken := identityAccess(t, e, "bob", ip)
	a1 := identityAccess(t, e, "alice", ip)
	identityAccess(t, e, "alice", "198.51.100.53")
	identityCreatePAT(t, alice.ID, []string{scopeRead}, identityPtr(time.Now().Add(time.Hour)), "")
	path := "/api/admin/users/" + identityUintStr(alice.ID) + "/sessions"

	assert.Equal(t, http.StatusForbidden, identityServe(e, identityJSON(http.MethodDelete, path, "", bobToken, ip)).Code, "non-admin")
	assert.Equal(t, http.StatusBadRequest, identityServe(e, identityJSON(http.MethodDelete, "/api/admin/users/x/sessions", "", rootToken, ip)).Code)
	assert.Equal(t, http.StatusNotFound, identityServe(e, identityJSON(http.MethodDelete, "/api/admin/users/9999/sessions", "", rootToken, ip)).Code)

	res := identityServe(e, identityJSON(http.MethodDelete, path, "", rootToken, ip))
	require.Equal(t, http.StatusOK, res.Code, res.Raw)
	assert.EqualValues(t, 2, res.Body["revoked_sessions"])
	assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", a1, ip)).Code)
	var tokens int64
	db.GormDB.Model(&db.ApiToken{}).Where("user_id = ?", alice.ID).Count(&tokens)
	assert.EqualValues(t, 1, tokens, "tokens are only revoked when asked")

	res = identityServe(e, identityJSON(http.MethodDelete, path+"?include_tokens=true", "", rootToken, ip))
	require.Equal(t, http.StatusOK, res.Code)
	assert.EqualValues(t, 1, res.Body["revoked_tokens"])
	db.GormDB.Model(&db.ApiToken{}).Where("user_id = ?", alice.ID).Count(&tokens)
	assert.EqualValues(t, 0, tokens)
	assert.EqualValues(t, 1, identityAuditCount(t, "PAT_REVOKED"))
}

func TestAdminCanUnlockAnAccountAndSeeIdentityStatus(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "root", true)
	bob := createIdentityUser(t, "bob", false)
	identityEnableMFA(t, bob.ID)
	ip := "198.51.100.54"
	rootToken := identityAccess(t, e, "root", ip)
	plainToken := func() string {
		createIdentityUser(t, "plain", false)
		return identityAccess(t, e, "plain", ip)
	}()
	for i := 0; i < lockoutThreshold; i++ {
		identityServe(e, identityForm("/api/token", url.Values{"username": {"bob"}, "password": {"x"}}, "198.51.100."+identityUintStr(uint(60+i))))
	}

	status := identityServe(e, identityJSON(http.MethodGet, "/api/admin/identity/users?ids="+identityUintStr(bob.ID)+",1", "", rootToken, ip))
	require.Equal(t, http.StatusOK, status.Code, status.Raw)
	rows := identityList(t, status.Raw)
	require.Len(t, rows, 2)
	for _, r := range rows {
		if uint(r["id"].(float64)) == bob.ID {
			assert.Equal(t, true, r["mfa_enabled"])
			assert.NotNil(t, r["locked_until"], "the lock is visible to administrators")
			assert.Equal(t, true, r["has_password"])
		}
	}
	assert.Equal(t, http.StatusForbidden, identityServe(e, identityJSON(http.MethodGet, "/api/admin/identity/users?ids=1", "", plainToken, ip)).Code)
	assert.Equal(t, http.StatusBadRequest, identityServe(e, identityJSON(http.MethodGet, "/api/admin/identity/users?ids=1,abc", "", rootToken, ip)).Code)

	unlockPath := "/api/admin/users/" + identityUintStr(bob.ID) + "/unlock"
	assert.Equal(t, http.StatusForbidden, identityServe(e, identityJSON(http.MethodPost, unlockPath, "", plainToken, ip)).Code)
	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodPost, unlockPath, "", rootToken, ip)).Code)
	assert.Zero(t, accountLockRemaining(lockoutKeyFor("bob"), time.Now()))
	assert.EqualValues(t, 1, identityAuditCount(t, "ACCOUNT_UNLOCKED"))
}

func TestSessionLimitRevokesTheLeastRecentlyUsed(t *testing.T) {
	setupIdentityDB(t)
	user := createIdentityUser(t, "alice", false)
	now := time.Now()
	for i := 0; i < maxSessionsPerUser+5; i++ {
		require.NoError(t, db.GormDB.Create(&UserSession{
			ID: identityNewUUID(), UserID: user.ID, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
			LastUsedAt: now.Add(-time.Duration(i) * time.Minute),
		}).Error)
	}
	trimUserSessions(user.ID, now)

	var live int64
	db.GormDB.Model(&UserSession{}).Where("user_id = ? AND revoked_at IS NULL", user.ID).Count(&live)
	assert.EqualValues(t, maxSessionsPerUser, live)
	var stale []UserSession
	db.GormDB.Where("revoked_at IS NOT NULL").Find(&stale)
	require.Len(t, stale, 5)
	for _, s := range stale {
		assert.True(t, s.LastUsedAt.Before(now.Add(-time.Duration(maxSessionsPerUser-1)*time.Minute)), "only the oldest are dropped")
	}
}

func TestPruneRemovesStaleIdentityData(t *testing.T) {
	setupIdentityDB(t)
	user := createIdentityUser(t, "alice", false)
	now := time.Now()
	old := now.Add(-40 * 24 * time.Hour)
	revoked := now.Add(-10 * 24 * time.Hour)

	mk := func(expires time.Time, revokedAt *time.Time) string {
		s := UserSession{ID: identityNewUUID(), UserID: user.ID, CreatedAt: old, LastUsedAt: old, ExpiresAt: expires, RevokedAt: revokedAt}
		require.NoError(t, db.GormDB.Create(&s).Error)
		return s.ID
	}
	live := mk(now.Add(time.Hour), nil)
	longExpired := mk(old, nil)
	recentlyExpired := mk(now.Add(-time.Hour), nil)
	longRevoked := mk(now.Add(time.Hour), &revoked)
	orphan := UserSession{ID: identityNewUUID(), UserID: 9999, CreatedAt: now, LastUsedAt: now, ExpiresAt: now.Add(time.Hour)}
	require.NoError(t, db.GormDB.Create(&orphan).Error)

	require.NoError(t, db.GormDB.Create(&LoginAttempt{AccountKey: "login:old", Failures: 3, LastFailureAt: now.Add(-lockoutDecay - time.Hour)}).Error)
	require.NoError(t, db.GormDB.Create(&LoginAttempt{AccountKey: "login:fresh", Failures: 3, LastFailureAt: now}).Error)
	require.NoError(t, db.GormDB.Create(&UsedAuthToken{JTI: "old", ExpiresAt: now.Add(-time.Minute)}).Error)
	require.NoError(t, db.GormDB.Create(&UsedAuthToken{JTI: "new", ExpiresAt: now.Add(time.Minute)}).Error)
	identityCreatePAT(t, user.ID, []string{scopeRead}, identityPtr(now.Add(-expiredPATRetention-time.Hour)), "")
	_, keep := identityCreatePAT(t, user.ID, []string{scopeRead}, identityPtr(now.Add(time.Hour)), "")
	_, legacy := identityCreatePAT(t, user.ID, nil, nil, "")
	require.NoError(t, db.GormDB.Create(&db.ApiToken{UserID: 9999, Name: "orphan", Token: "orphan-hash"}).Error)

	pruneIdentityData(now)

	exists := func(id string) bool {
		var n int64
		db.GormDB.Model(&UserSession{}).Where("id = ?", id).Count(&n)
		return n > 0
	}
	assert.True(t, exists(live))
	assert.True(t, exists(recentlyExpired), "recently expired sessions are kept briefly")
	assert.False(t, exists(longExpired))
	assert.False(t, exists(longRevoked))
	assert.False(t, exists(orphan.ID))

	var attempts, spent, tokens int64
	db.GormDB.Model(&LoginAttempt{}).Count(&attempts)
	db.GormDB.Model(&UsedAuthToken{}).Count(&spent)
	db.GormDB.Model(&db.ApiToken{}).Count(&tokens)
	assert.EqualValues(t, 1, attempts)
	assert.EqualValues(t, 1, spent)
	assert.EqualValues(t, 2, tokens, "an expired token is dropped after the retention period; legacy and live ones stay")
	var kept []db.ApiToken
	db.GormDB.Find(&kept)
	ids := []uint{kept[0].ID, kept[1].ID}
	assert.ElementsMatch(t, []uint{keep.ID, legacy.ID}, ids)
}

func TestRateLimiterSweepForgetsQuietKeys(t *testing.T) {
	var rl loginRateLimiter
	now := time.Now()
	rl.attempts = map[string][]time.Time{
		"quiet":  {now.Add(-2 * time.Hour)},
		"recent": {now.Add(-time.Minute)},
		"mixed":  {now.Add(-3 * time.Hour), now.Add(-time.Second)},
		"empty":  nil,
	}
	rl.sweep(now, time.Hour)
	assert.Len(t, rl.attempts, 2)
	assert.Contains(t, rl.attempts, "recent")
	assert.Contains(t, rl.attempts, "mixed")
}
