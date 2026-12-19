package main

import (
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"
	"lighthouse/db"
)

// mfaEnrolmentPath reports whether path is one of the only endpoints an
// administrator who still has to enrol in MFA may use: enough to read their
// profile, enrol, change the password and sign out.
func mfaEnrolmentPath(path string) bool {
	switch path {
	case "/api/user/me", "/api/user/change-password", "/api/user/logout":
		return true
	}
	return path == "/api/user/mfa" || strings.HasPrefix(path, "/api/user/mfa/")
}

// mfaEnrolmentRequiredFor reports whether the identity in claims is an
// administrator who must enrol in MFA first. Single sign-on sessions and
// personal access tokens are exempt: the identity provider owns the former's
// MFA, and a token is only ever created from an interactive session.
func mfaEnrolmentRequiredFor(claims *UserClaims) bool {
	if claims == nil || claims.PAT != nil || isExternalAuth(claims.AuthMethod) || !identityRequireMFAForAdmins() {
		return false
	}
	var u db.User
	if err := db.GormDB.Select("id", "is_admin").First(&u, claims.ID).Error; err != nil || !u.IsAdmin {
		return false
	}
	return !userHasMFA(u.ID)
}

// identityMFAEnrolmentGate forces administrators without MFA through
// enrolment when the identity.require_mfa_for_admins policy is on, the same way
// a pending password change blocks everything but the password form.
func identityMFAEnrolmentGate() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if mfaEnrolmentPath(c.Path()) || !mfaEnrolmentRequiredFor(claimsFromContext(c)) {
				return next(c)
			}
			return identityError(c, http.StatusForbidden, "Multi-factor authentication enrolment is required for administrators.", "FORCE_MFA_ENROLMENT")
		}
	}
}

// identityPolicyGates returns the identity middleware that must run after the
// token has been authenticated and the claims refreshed from the database:
// personal access token scopes, then forced MFA enrolment.
func identityPolicyGates() []echo.MiddlewareFunc {
	return []echo.MiddlewareFunc{identityScopeGate(), identityMFAEnrolmentGate()}
}
