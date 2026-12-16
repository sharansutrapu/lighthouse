package main

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"lighthouse/db"
)

func TestResetUserMFARemovesEnrolmentSessionsAndLockout(t *testing.T) {
	setupIdentityDB(t)
	e := newIdentityTestEcho()
	user := createIdentityUser(t, "locked-out", true)
	other := createIdentityUser(t, "bystander", false)
	identityEnableMFA(t, user.ID)
	identityEnableMFA(t, other.ID)
	token := identitySessionToken(t, e, user)
	require.NoError(t, db.GormDB.Create(&LoginAttempt{AccountKey: lockoutKeyFor("locked-out"), Failures: 6, LastFailureAt: time.Now(), LockedUntil: time.Now().Add(time.Hour)}).Error)

	require.NoError(t, resetUserMFA("locked-out"))

	assert.False(t, userHasMFA(user.ID))
	assert.True(t, userHasMFA(other.ID), "only the named account is touched")
	assert.Equal(t, 0, remainingRecoveryCodes(user.ID))
	assert.Equal(t, http.StatusUnauthorized, identityServe(e, identityJSON(http.MethodGet, "/api/ping", "", token, "198.51.100.80")).Code, "existing sessions end")
	assert.Zero(t, accountLockRemaining(lockoutKeyFor("locked-out"), time.Now()))
	assert.EqualValues(t, 1, identityAuditCount(t, "MFA_DISABLED"))
	assert.Equal(t, http.StatusOK, identityLogin(e, "locked-out", "198.51.100.80").Code, "the password alone works again")

	assert.Error(t, resetUserMFA("nobody"))
}

func TestResetMFACLIChecksItsArguments(t *testing.T) {
	assert.ErrorContains(t, runResetMFACLI(nil), "usage")
	assert.ErrorContains(t, runResetMFACLI([]string{"   "}), "usage")
	t.Setenv("DB_PATH", ":memory:")
	assert.ErrorContains(t, runResetMFACLI([]string{"admin"}), "in-memory")

	exit, code := dispatchCLI([]string{"lighthouse", "reset-mfa"})
	assert.True(t, exit)
	assert.Equal(t, 1, code)
	exit, code = dispatchCLI([]string{"lighthouse", "help", "reset-mfa"})
	assert.True(t, exit)
	assert.Equal(t, 0, code)
}
