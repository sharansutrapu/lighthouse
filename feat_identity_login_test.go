package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"lighthouse/db"
)

func TestLoginWithoutMFAIssuesSessionTokens(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "alice", false)

	res := identityLogin(e, "alice", "198.51.100.1")
	require.Equal(t, http.StatusOK, res.Code)
	access, refresh := identityStr(res.Body, "access_token"), identityStr(res.Body, "refresh_token")
	require.NotEmpty(t, access)
	require.NotEmpty(t, refresh)
	assert.Equal(t, false, res.Body["mfa_enrolment_required"])

	claims, err := parseUserToken(access)
	require.NoError(t, err)
	assert.NotEmpty(t, claims.SessionID)
	assert.Equal(t, authMethodPassword, claims.AuthMethod)
	assert.Equal(t, int(user.ID), claims.ID)

	var s UserSession
	require.NoError(t, db.GormDB.First(&s, "id = ?", claims.SessionID).Error)
	assert.Equal(t, user.ID, s.UserID)
	assert.Equal(t, "198.51.100.1", s.IP)
	assert.Equal(t, identityHash(refresh), s.RefreshTokenHash, "only the refresh token's hash is stored")
	assert.Nil(t, s.RevokedAt)

	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", access, "198.51.100.1")).Code)
	assert.EqualValues(t, 1, identityAuditCount(t, "LOGIN"))
}

func TestLoginFailuresAreUniformAndAudited(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "alice", false)

	wrong := identityServe(e, identityForm("/api/token", url.Values{"username": {"alice"}, "password": {"nope"}}, "198.51.100.2"))
	unknown := identityServe(e, identityForm("/api/token", url.Values{"username": {"nobody"}, "password": {"nope"}}, "198.51.100.3"))
	assert.Equal(t, http.StatusUnauthorized, wrong.Code)
	assert.Equal(t, wrong.Code, unknown.Code)
	assert.Equal(t, wrong.Raw, unknown.Raw, "no difference between a wrong password and an unknown account")
	assert.EqualValues(t, 2, identityAuditCount(t, "LOGIN_FAILED"))
}

func TestLoginAuditNeverContainsThePassword(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "alice", false)
	identityServe(e, identityForm("/api/token", url.Values{"username": {"alice\r\nforged"}, "password": {"s3cret-Passw0rd"}}, "198.51.100.4"))

	var logs []db.AuditLog
	require.NoError(t, db.GormDB.Find(&logs).Error)
	for _, l := range logs {
		assert.NotContains(t, l.Message+l.Username+l.Resource, "s3cret-Passw0rd")
		assert.NotContains(t, l.Username, "\n")
	}
}

func TestLoginRejectsOverlongInputAndDeactivatedUsers(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "alice", false)

	long := identityServe(e, identityForm("/api/token", url.Values{"username": {"alice"}, "password": {strings.Repeat("a", maxPasswordLength+1)}}, "198.51.100.5"))
	assert.Equal(t, http.StatusBadRequest, long.Code)

	hugeName := identityServe(e, identityForm("/api/token", url.Values{"username": {strings.Repeat("u", 5000)}, "password": {"x"}}, "198.51.100.5"))
	assert.Equal(t, http.StatusUnauthorized, hugeName.Code)

	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", user.ID).Update("is_active", false).Error)
	res := identityLogin(e, "alice", "198.51.100.6")
	assert.Equal(t, http.StatusForbidden, res.Code)
	assert.Empty(t, identityStr(res.Body, "access_token"))
}

func TestIPRateLimitStillApplies(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	for i := 0; i < 5; i++ {
		res := identityServe(e, identityForm("/api/token", url.Values{"username": {fmt.Sprintf("ghost%d", i)}, "password": {"x"}}, "203.0.113.9"))
		assert.Equal(t, http.StatusUnauthorized, res.Code)
	}
	res := identityServe(e, identityForm("/api/token", url.Values{"username": {"ghost9"}, "password": {"x"}}, "203.0.113.9"))
	assert.Equal(t, http.StatusTooManyRequests, res.Code)
	assert.NotEqual(t, "ACCOUNT_LOCKED", identityStr(res.Body, "code"), "this is the IP limiter, not an account lock")
}

func TestLockoutDurationIsProgressiveAndCapped(t *testing.T) {
	want := map[int]time.Duration{
		1: 0, 4: 0,
		5: 30 * time.Second, 6: time.Minute, 7: 2 * time.Minute, 8: 4 * time.Minute, 9: 8 * time.Minute,
		10: 15 * time.Minute, 11: 15 * time.Minute, 500: 15 * time.Minute,
	}
	for failures, d := range want {
		assert.Equal(t, d, lockoutDuration(failures), "%d failures", failures)
	}
}

func TestAccountLockoutIsPersistedAndAppliesToUnknownNamesToo(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "bob", false)

	// Distinct source addresses, so only the per-account lockout can react.
	for i := 0; i < lockoutThreshold; i++ {
		res := identityServe(e, identityForm("/api/token", url.Values{"username": {"bob"}, "password": {"wrong"}}, fmt.Sprintf("198.51.100.%d", 10+i)))
		require.Equal(t, http.StatusUnauthorized, res.Code)
	}

	locked := identityLogin(e, "bob", "198.51.100.50") // the correct password does not help while locked
	assert.Equal(t, http.StatusTooManyRequests, locked.Code)
	assert.Equal(t, "ACCOUNT_LOCKED", identityStr(locked.Body, "code"))
	assert.NotEmpty(t, locked.Head.Get("Retry-After"))
	assert.Empty(t, identityStr(locked.Body, "access_token"))

	var a LoginAttempt
	require.NoError(t, db.GormDB.First(&a, "account_key = ?", lockoutKeyFor("BOB")).Error, "the lock lives in the database and ignores case")
	assert.Equal(t, lockoutThreshold, a.Failures)
	assert.True(t, a.LockedUntil.After(time.Now()))

	// An account that does not exist behaves identically.
	for i := 0; i < lockoutThreshold; i++ {
		identityServe(e, identityForm("/api/token", url.Values{"username": {"ghost"}, "password": {"wrong"}}, fmt.Sprintf("198.51.100.%d", 60+i)))
	}
	ghost := identityServe(e, identityForm("/api/token", url.Values{"username": {"ghost"}, "password": {"wrong"}}, "198.51.100.70"))
	assert.Equal(t, http.StatusTooManyRequests, ghost.Code)
	assert.Equal(t, "ACCOUNT_LOCKED", identityStr(ghost.Body, "code"))

	// The lock expires and a completed sign-in clears the counter.
	require.NoError(t, db.GormDB.Model(&LoginAttempt{}).Where("account_key = ?", lockoutKeyFor("bob")).Update("locked_until", time.Now().Add(-time.Second)).Error)
	ok := identityLogin(e, "bob", "198.51.100.51")
	assert.Equal(t, http.StatusOK, ok.Code)
	var n int64
	db.GormDB.Model(&LoginAttempt{}).Where("account_key = ?", lockoutKeyFor("bob")).Count(&n)
	assert.EqualValues(t, 0, n)
}

func TestLockoutCounterDecaysWhenIdle(t *testing.T) {
	setupIdentityDB(t)
	old := time.Now().Add(-lockoutDecay - time.Hour)
	require.NoError(t, db.GormDB.Create(&LoginAttempt{AccountKey: "login:idle", Failures: 9, LastFailureAt: old, LockedUntil: old}).Error)
	failures, lock := recordAccountFailure("login:idle", time.Now())
	assert.Equal(t, 1, failures, "a counter untouched for a day starts over")
	assert.Zero(t, lock)
}

func TestLocalLoginCanBeDisabledWithAnOperatorOverride(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "alice", false)
	require.NoError(t, SetFeatureSetting(settingLocalLoginDisabled, "true"))

	res := identityLogin(e, "alice", "198.51.100.7")
	assert.Equal(t, http.StatusForbidden, res.Code)
	assert.Equal(t, "LOCAL_LOGIN_DISABLED", identityStr(res.Body, "code"))

	t.Setenv("LIGHTHOUSE_FORCE_LOCAL_LOGIN", "true")
	assert.Equal(t, http.StatusOK, identityLogin(e, "alice", "198.51.100.7").Code)
}

func TestMFALoginNeedsAChallengeAndAValidCode(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "carol", false)
	secret, _ := identityEnableMFA(t, user.ID)
	ip := "198.51.100.20"

	first := identityLogin(e, "carol", ip)
	require.Equal(t, http.StatusOK, first.Code)
	assert.Equal(t, true, first.Body["mfa_required"])
	assert.Empty(t, identityStr(first.Body, "access_token"), "no tokens before the second factor")
	assert.Empty(t, identityStr(first.Body, "refresh_token"))
	challenge := identityStr(first.Body, "mfa_token")
	require.NotEmpty(t, challenge)
	var sessions int64
	db.GormDB.Model(&UserSession{}).Count(&sessions)
	assert.EqualValues(t, 0, sessions, "no session until MFA is done")

	wrong := identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", `{"mfa_token":"`+challenge+`","code":"000000"}`, "", ip))
	assert.Equal(t, http.StatusUnauthorized, wrong.Code)
	assert.EqualValues(t, 1, identityAuditCount(t, "MFA_FAILED"))

	good := identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", `{"mfa_token":"`+challenge+`","code":"`+totpCodeAt(secret, time.Now())+`"}`, "", ip))
	require.Equal(t, http.StatusOK, good.Code, good.Raw)
	claims, err := parseUserToken(identityStr(good.Body, "access_token"))
	require.NoError(t, err)
	assert.Equal(t, authMethodMFA, claims.AuthMethod)
	assert.NotEmpty(t, claims.SessionID)
	assert.EqualValues(t, 1, identityAuditCount(t, "LOGIN"))
}

func TestMFAChallengeIsSingleUse(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "carol", false)
	secret, _ := identityEnableMFA(t, user.ID)
	ip := "198.51.100.21"

	challenge := identityStr(identityLogin(e, "carol", ip).Body, "mfa_token")
	body := func(code string) string { return `{"mfa_token":"` + challenge + `","code":"` + code + `"}` }
	require.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", body(totpCodeAt(secret, time.Now())), "", ip)).Code)

	// A different, still-valid code (the next time step) does not revive the spent challenge.
	next := totpCodeAt(secret, time.Now().Add(totpPeriodSeconds*time.Second))
	replay := identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", body(next), "", ip))
	assert.Equal(t, http.StatusUnauthorized, replay.Code)
	assert.Equal(t, "MFA_CHALLENGE_INVALID", identityStr(replay.Body, "code"))
}

func TestMFACodeCannotBeReplayedOnANewLogin(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "carol", false)
	secret, _ := identityEnableMFA(t, user.ID)
	ip := "198.51.100.22"
	code := totpCodeAt(secret, time.Now())

	for i, want := range []int{http.StatusOK, http.StatusUnauthorized} {
		challenge := identityStr(identityLogin(e, "carol", ip).Body, "mfa_token")
		res := identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", `{"mfa_token":"`+challenge+`","code":"`+code+`"}`, "", ip))
		assert.Equal(t, want, res.Code, "attempt %d with the same code", i)
	}
}

func TestMFAChallengeRejectsForgeriesAndStaleState(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "carol", false)
	secret, _ := identityEnableMFA(t, user.ID)
	ip := "198.51.100.23"
	code := totpCodeAt(secret, time.Now())
	submit := func(token string) identityResponse {
		return identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", `{"mfa_token":"`+token+`","code":"`+code+`"}`, "", ip))
	}

	expired, err := signMFAChallenge(user, time.Now().Add(-mfaChallengeTTL-time.Minute))
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, submit(expired).Code, "expired challenge")

	foreignKey := jwt.NewWithClaims(jwt.SigningMethodHS256, &mfaChallengeClaims{
		UserID: user.ID, PasswordVersion: 1, Purpose: mfaChallengePurpose,
		RegisteredClaims: jwt.RegisteredClaims{ID: "x", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute))},
	})
	signedWithSessionKey, err := foreignKey.SignedString(SECRET_KEY)
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, submit(signedWithSessionKey).Code, "signed with the session key instead of the challenge key")

	none := jwt.NewWithClaims(jwt.SigningMethodNone, &mfaChallengeClaims{
		UserID: user.ID, PasswordVersion: 1, Purpose: mfaChallengePurpose,
		RegisteredClaims: jwt.RegisteredClaims{ID: "y", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute))},
	})
	unsigned, err := none.SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, submit(unsigned).Code, "alg none")

	fresh := identityStr(identityServe(e, identityForm("/api/token", url.Values{"username": {"carol"}, "password": {identityTestPassword}}, ip)).Body, "mfa_token")
	require.NotEmpty(t, fresh)
	// A challenge is not a session token.
	assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", fresh, ip)).Code)

	// A password change after the challenge was issued voids it.
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", user.ID).Update("password_version", 2).Error)
	assert.Equal(t, http.StatusUnauthorized, submit(fresh).Code)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", user.ID).Update("password_version", 1).Error)

	// So does deactivating the account.
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", user.ID).Update("is_active", false).Error)
	assert.Equal(t, http.StatusUnauthorized, submit(fresh).Code)

	assert.Equal(t, http.StatusBadRequest, identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", `{"mfa_token":"`+strings.Repeat("a", 3000)+`"}`, "", ip)).Code, "oversized token")
	assert.Equal(t, http.StatusBadRequest, identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", `{not json`, "", ip)).Code)
}

func TestRecoveryCodeLoginIsSingleUseAndAudited(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "carol", false)
	_, codes := identityEnableMFA(t, user.ID)
	ip := "198.51.100.24"

	// People type codes in lower case, without the dashes.
	typed := strings.ToLower(strings.ReplaceAll(codes[0], "-", ""))
	challenge := identityStr(identityLogin(e, "carol", ip).Body, "mfa_token")
	res := identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", `{"mfa_token":"`+challenge+`","recovery_code":"`+typed+`"}`, "", ip))
	require.Equal(t, http.StatusOK, res.Code, res.Raw)
	assert.EqualValues(t, recoveryCodeCount-1, res.Body["recovery_codes_remaining"])
	assert.EqualValues(t, 1, identityAuditCount(t, "RECOVERY_CODE_USED"))
	assert.Equal(t, 9, remainingRecoveryCodes(user.ID))

	challenge = identityStr(identityLogin(e, "carol", ip).Body, "mfa_token")
	again := identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", `{"mfa_token":"`+challenge+`","recovery_code":"`+codes[0]+`"}`, "", ip))
	assert.Equal(t, http.StatusUnauthorized, again.Code, "a recovery code works once")
	assert.EqualValues(t, 1, identityAuditCount(t, "RECOVERY_CODE_USED"))

	other := identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", `{"mfa_token":"`+challenge+`","recovery_code":"`+codes[1]+`"}`, "", ip))
	assert.Equal(t, http.StatusOK, other.Code, "the rest still work")
}

func TestRecoveryCodesAreStoredHashedAndNormalised(t *testing.T) {
	codes, err := generateRecoveryCodes(recoveryCodeCount)
	require.NoError(t, err)
	seen := map[string]bool{}
	for _, c := range codes {
		assert.Regexp(t, `^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$`, c)
		assert.False(t, seen[c], "codes must be distinct")
		seen[c] = true
		n, ok := normalizeRecoveryCode(strings.ToLower(c))
		require.True(t, ok)
		assert.Len(t, n, recoveryCodeLength)
		assert.NotContains(t, hashRecoveryCode(n), n)
	}
	for _, bad := range []string{"", "ABCD", "ABCD-EFGH-IJKL-MN0P", "ABCD-EFGH-IJKL-MNOP-QRST", "!!!!-!!!!-!!!!-!!!!"} {
		_, ok := normalizeRecoveryCode(bad)
		assert.False(t, ok, "%q", bad)
	}
}

func TestMFAFailuresLockTheAccountAndPasswordSuccessDoesNotReset(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "carol", false)
	secret, _ := identityEnableMFA(t, user.ID)

	// Four wrong passwords, then the right one: the counter must survive,
	// otherwise knowing the password would allow unlimited code guessing.
	for i := 0; i < 4; i++ {
		identityServe(e, identityForm("/api/token", url.Values{"username": {"carol"}, "password": {"wrong"}}, fmt.Sprintf("198.51.100.%d", 100+i)))
	}
	challenge := identityStr(identityLogin(e, "carol", "198.51.100.110").Body, "mfa_token")
	require.NotEmpty(t, challenge)
	var a LoginAttempt
	require.NoError(t, db.GormDB.First(&a, "account_key = ?", lockoutKeyFor("carol")).Error)
	assert.Equal(t, 4, a.Failures)

	bad := identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", `{"mfa_token":"`+challenge+`","code":"000000"}`, "", "198.51.100.111"))
	assert.Equal(t, http.StatusUnauthorized, bad.Code)

	locked := identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", `{"mfa_token":"`+challenge+`","code":"`+totpCodeAt(secret, time.Now())+`"}`, "", "198.51.100.112"))
	assert.Equal(t, http.StatusTooManyRequests, locked.Code)
	assert.Equal(t, "ACCOUNT_LOCKED", identityStr(locked.Body, "code"))
}

func TestMFAEndpointHasItsOwnIPLimit(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	for i := 0; i < 10; i++ {
		res := identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", `{"mfa_token":"garbage"}`, "", "203.0.113.30"))
		assert.Equal(t, http.StatusUnauthorized, res.Code)
	}
	res := identityServe(e, identityJSON(http.MethodPost, "/api/token/mfa", `{"mfa_token":"garbage"}`, "", "203.0.113.30"))
	assert.Equal(t, http.StatusTooManyRequests, res.Code)
}
