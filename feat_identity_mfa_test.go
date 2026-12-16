package main

import (
	"net/http"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"lighthouse/db"
)

func identityAccess(t *testing.T, e *echo.Echo, username, ip string) string {
	t.Helper()
	res := identityLogin(e, username, ip)
	require.Equal(t, http.StatusOK, res.Code, res.Raw)
	return identityStr(res.Body, "access_token")
}

func TestMFAEnrolmentFlow(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "dave", false)
	ip := "198.51.100.30"
	token := identityAccess(t, e, "dave", ip)

	status := identityServe(e, identityJSON(http.MethodGet, "/api/user/mfa", "", token, ip))
	require.Equal(t, http.StatusOK, status.Code)
	assert.Equal(t, false, status.Body["enabled"])
	assert.Equal(t, true, status.Body["supported"])

	early := identityServe(e, identityJSON(http.MethodPost, "/api/user/mfa/enable", `{"code":"123456"}`, token, ip))
	assert.Equal(t, http.StatusConflict, early.Code, "enable before setup")

	setup := identityServe(e, identityJSON(http.MethodPost, "/api/user/mfa/setup", "", token, ip))
	require.Equal(t, http.StatusOK, setup.Code, setup.Raw)
	secret := identityStr(setup.Body, "secret")
	require.NotEmpty(t, secret)
	assert.Contains(t, identityStr(setup.Body, "otpauth_uri"), "secret="+secret)
	assert.Contains(t, identityStr(setup.Body, "otpauth_uri"), "otpauth://totp/LightHouse:dave")
	assert.False(t, userHasMFA(user.ID), "setup alone must not enable MFA")

	raw, err := totpEncoding.DecodeString(secret)
	require.NoError(t, err)

	bad := identityServe(e, identityJSON(http.MethodPost, "/api/user/mfa/enable", `{"code":"000000"}`, token, ip))
	assert.Equal(t, http.StatusUnauthorized, bad.Code)
	assert.EqualValues(t, 1, identityAuditCount(t, "MFA_FAILED"))
	assert.False(t, userHasMFA(user.ID))

	good := identityServe(e, identityJSON(http.MethodPost, "/api/user/mfa/enable", `{"code":"`+totpCodeAt(raw, time.Now())+`"}`, token, ip))
	require.Equal(t, http.StatusOK, good.Code, good.Raw)
	codes, _ := good.Body["recovery_codes"].([]interface{})
	require.Len(t, codes, recoveryCodeCount)
	assert.True(t, userHasMFA(user.ID))
	assert.EqualValues(t, 1, identityAuditCount(t, "MFA_ENABLED"))

	var rows []UserRecoveryCode
	require.NoError(t, db.GormDB.Where("user_id = ?", user.ID).Find(&rows).Error)
	require.Len(t, rows, recoveryCodeCount)
	for _, r := range rows {
		for _, c := range codes {
			assert.NotContains(t, r.CodeHash, c, "only hashes are stored")
		}
	}

	again := identityServe(e, identityJSON(http.MethodPost, "/api/user/mfa/setup", "", token, ip))
	assert.Equal(t, http.StatusConflict, again.Code, "cannot re-enrol while enabled")

	status = identityServe(e, identityJSON(http.MethodGet, "/api/user/mfa", "", token, ip))
	assert.Equal(t, true, status.Body["enabled"])
	assert.EqualValues(t, recoveryCodeCount, status.Body["recovery_codes_remaining"])
}

func TestMFASetupSecretIsStoredSealed(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "erin", false)
	ip := "198.51.100.31"

	prevSeal, prevOpen := sealSecret, openSecret
	sealSecret = func(plain string) (string, error) { return "sealed:" + plain, nil }
	openSecret = func(stored string) (string, error) { return stored[len("sealed:"):], nil }
	t.Cleanup(func() { sealSecret, openSecret = prevSeal, prevOpen })

	token := identityAccess(t, e, "erin", ip)
	setup := identityServe(e, identityJSON(http.MethodPost, "/api/user/mfa/setup", "", token, ip))
	require.Equal(t, http.StatusOK, setup.Code)
	secret := identityStr(setup.Body, "secret")

	var m UserMFA
	require.NoError(t, db.GormDB.First(&m, "user_id = ?", user.ID).Error)
	assert.Equal(t, "sealed:"+secret, m.Secret, "the stored value goes through sealSecret")

	raw, _ := totpEncoding.DecodeString(secret)
	enable := identityServe(e, identityJSON(http.MethodPost, "/api/user/mfa/enable", `{"code":"`+totpCodeAt(raw, time.Now())+`"}`, token, ip))
	assert.Equal(t, http.StatusOK, enable.Code, "verification opens the sealed secret")
}

func TestMFADisableNeedsPasswordAndCode(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "frank", false)
	secret, codes := identityEnableMFA(t, user.ID)
	ip := "198.51.100.32"
	// A session that predates MFA, so no second factor is needed to hold it.
	loginTokens := func() string {
		c := e.NewContext(identityJSON(http.MethodGet, "/", "", "", ip), nil)
		claims, err := buildClaimsForUser(user)
		require.NoError(t, err)
		access, _, err := identityStartSession(c, claims, authMethodPassword)
		require.NoError(t, err)
		return access
	}
	token := loginTokens()
	disable := func(body string) identityResponse {
		return identityServe(e, identityJSON(http.MethodPost, "/api/user/mfa/disable", body, token, ip))
	}

	assert.Equal(t, http.StatusUnauthorized, disable(`{"password":"wrong","code":"`+totpCodeAt(secret, time.Now())+`"}`).Code, "wrong password")
	assert.Equal(t, http.StatusUnauthorized, disable(`{"password":"`+identityTestPassword+`","code":"000000"}`).Code, "wrong code")
	assert.True(t, userHasMFA(user.ID))

	ok := disable(`{"password":"` + identityTestPassword + `","code":"` + totpCodeAt(secret, time.Now()) + `"}`)
	require.Equal(t, http.StatusOK, ok.Code, ok.Raw)
	assert.False(t, userHasMFA(user.ID))
	assert.EqualValues(t, 1, identityAuditCount(t, "MFA_DISABLED"))
	var left int64
	db.GormDB.Model(&UserRecoveryCode{}).Where("user_id = ?", user.ID).Count(&left)
	assert.EqualValues(t, 0, left, "recovery codes go with MFA")
	assert.Equal(t, http.StatusConflict, disable(`{"password":"`+identityTestPassword+`","code":"000000"}`).Code, "already off")

	// A recovery code is accepted in place of an authenticator code.
	secret2, codes2 := identityEnableMFA(t, user.ID)
	_ = secret2
	_ = codes
	viaRecovery := disable(`{"password":"` + identityTestPassword + `","code":"` + codes2[0] + `"}`)
	assert.Equal(t, http.StatusOK, viaRecovery.Code, viaRecovery.Raw)
	assert.EqualValues(t, 1, identityAuditCount(t, "RECOVERY_CODE_USED"))
}

func TestMFAEndpointsAreForInteractiveSessionsOnly(t *testing.T) {
	setupIdentityDB(t)
	user := createIdentityUser(t, "gina", false)
	pat := &UserClaims{ID: int(user.ID), Username: "gina", PAT: &patContext{TokenID: 1, Scopes: []string{scopeRead, scopeWrite, scopeExec}}}
	handlers := map[string]echo.HandlerFunc{
		"setup":   handlePOSTUserMFASetup(),
		"enable":  handlePOSTUserMFAEnable(),
		"disable": handlePOSTUserMFADisable(),
	}
	for name, h := range handlers {
		_, c, rec := newJSONRequestG(http.MethodPost, "/", `{"code":"123456","password":"x"}`)
		mockClaimsContext(c, pat)
		require.NoError(t, h(c), name)
		assert.Equal(t, http.StatusForbidden, rec.Code, name)
		assert.Contains(t, rec.Body.String(), "PAT_SESSION_REQUIRED", name)
	}
}

func TestMFAIsNotOfferedToAccountsWithoutALocalPassword(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	sso := &db.User{Username: "sso", Email: "sso@example.test", IsActive: true, PasswordChanged: true, PasswordVersion: 1}
	require.NoError(t, db.GormDB.Create(sso).Error)
	c := e.NewContext(identityJSON(http.MethodGet, "/", "", "", "198.51.100.33"), nil)
	claims, err := buildClaimsForUser(sso)
	require.NoError(t, err)
	token, _, err := identityStartSession(c, claims, authMethodOIDC)
	require.NoError(t, err)

	res := identityServe(e, identityJSON(http.MethodPost, "/api/user/mfa/setup", "", token, "198.51.100.33"))
	assert.Equal(t, http.StatusBadRequest, res.Code)
	assert.Equal(t, "MFA_NOT_SUPPORTED", identityStr(res.Body, "code"))
	status := identityServe(e, identityJSON(http.MethodGet, "/api/user/mfa", "", token, "198.51.100.33"))
	assert.Equal(t, false, status.Body["supported"])
}

func TestRequireMFAForAdminsForcesEnrolment(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	admin := createIdentityUser(t, "root", true)
	createIdentityUser(t, "plain", false)
	ip := "198.51.100.34"
	require.NoError(t, SetFeatureSetting(settingRequireMFAForAdmins, "true"))

	login := identityLogin(e, "root", ip)
	require.Equal(t, http.StatusOK, login.Code)
	assert.Equal(t, true, login.Body["mfa_enrolment_required"])
	token := identityStr(login.Body, "access_token")

	blocked := identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", token, ip))
	assert.Equal(t, http.StatusForbidden, blocked.Code)
	assert.Equal(t, "FORCE_MFA_ENROLMENT", identityStr(blocked.Body, "code"))

	for _, path := range []string{"/api/user/me", "/api/user/mfa"} {
		assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, path, "", token, ip)).Code, path)
	}
	status := identityServe(e, identityJSON(http.MethodGet, "/api/user/mfa", "", token, ip))
	assert.Equal(t, true, status.Body["enrolment_required"])

	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", identityAccess(t, e, "plain", ip), ip)).Code, "non-admins are unaffected")

	setup := identityServe(e, identityJSON(http.MethodPost, "/api/user/mfa/setup", "", token, ip))
	require.Equal(t, http.StatusOK, setup.Code)
	raw, _ := totpEncoding.DecodeString(identityStr(setup.Body, "secret"))
	enable := identityServe(e, identityJSON(http.MethodPost, "/api/user/mfa/enable", `{"code":"`+totpCodeAt(raw, time.Now())+`"}`, token, ip))
	require.Equal(t, http.StatusOK, enable.Code)
	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", token, ip)).Code, "the gate lifts as soon as MFA is on")

	// Administrators cannot opt back out while the policy is on.
	disable := identityServe(e, identityJSON(http.MethodPost, "/api/user/mfa/disable", `{"password":"`+identityTestPassword+`","code":"`+totpCodeAt(raw, time.Now().Add(totpPeriodSeconds*time.Second))+`"}`, token, ip))
	assert.Equal(t, http.StatusForbidden, disable.Code)
	assert.Equal(t, "MFA_REQUIRED", identityStr(disable.Body, "code"))
	assert.True(t, userHasMFA(admin.ID))
}

func TestEnrolmentGateIsOffWhenThePolicyIsOff(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	createIdentityUser(t, "root", true)
	ip := "198.51.100.37"

	login := identityLogin(e, "root", ip)
	assert.Equal(t, false, login.Body["mfa_enrolment_required"])
	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", identityStr(login.Body, "access_token"), ip)).Code)
}

func TestForcedEnrolmentExemptsSingleSignOnAndTokens(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	admin := createIdentityUser(t, "root", true)
	require.NoError(t, SetFeatureSetting(settingRequireMFAForAdmins, "true"))

	for _, method := range []string{authMethodOIDC, authMethodGoogle} {
		c := e.NewContext(identityJSON(http.MethodGet, "/", "", "", "198.51.100.35"), nil)
		claims, err := buildClaimsForUser(admin)
		require.NoError(t, err)
		token, _, err := identityStartSession(c, claims, method)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", token, "198.51.100.35")).Code, method)
	}

	pat, _ := identityCreatePAT(t, admin.ID, []string{scopeRead}, identityPtr(time.Now().Add(time.Hour)), "")
	assert.Equal(t, http.StatusOK, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", pat, "198.51.100.35")).Code, "personal access token")
}

func TestAdminCanResetAUsersMFA(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	admin := createIdentityUser(t, "root", true)
	user := createIdentityUser(t, "henry", false)
	identityEnableMFA(t, user.ID)
	c := e.NewContext(identityJSON(http.MethodGet, "/", "", "", "198.51.100.36"), nil)
	claims, _ := buildClaimsForUser(admin)
	adminToken, _, err := identityStartSession(c, claims, authMethodPassword)
	require.NoError(t, err)
	plainToken := func() string {
		cl, _ := buildClaimsForUser(user)
		tok, _, err := identityStartSession(c, cl, authMethodPassword)
		require.NoError(t, err)
		return tok
	}()
	ip := "198.51.100.36"
	path := func(id string) string { return "/api/admin/users/" + id + "/mfa/reset" }

	assert.Equal(t, http.StatusForbidden, identityServe(e, identityJSON(http.MethodPost, path("1"), "", plainToken, ip)).Code, "non-admin")
	assert.True(t, userHasMFA(user.ID))
	assert.Equal(t, http.StatusBadRequest, identityServe(e, identityJSON(http.MethodPost, path("abc"), "", adminToken, ip)).Code)
	assert.Equal(t, http.StatusBadRequest, identityServe(e, identityJSON(http.MethodPost, path("0"), "", adminToken, ip)).Code)
	assert.Equal(t, http.StatusNotFound, identityServe(e, identityJSON(http.MethodPost, path("9999"), "", adminToken, ip)).Code)

	ok := identityServe(e, identityJSON(http.MethodPost, path(identityUintStr(user.ID)), "", adminToken, ip))
	assert.Equal(t, http.StatusOK, ok.Code, ok.Raw)
	assert.False(t, userHasMFA(user.ID))
	assert.EqualValues(t, 1, identityAuditCount(t, "MFA_DISABLED"))
}
