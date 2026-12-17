package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"golang.org/x/crypto/bcrypt"
	"lighthouse/alerts"
	"lighthouse/db"
)

const (
	authMethodPassword = "pwd"
	authMethodMFA      = "mfa"
	authMethodOIDC     = "oidc"
	authMethodGoogle   = "google"
	authMethodLegacy   = "legacy"

	mfaChallengeTTL     = 5 * time.Minute
	mfaChallengePurpose = "login_mfa"
)

// isExternalAuth reports whether the session was established by an external
// identity provider, which is then responsible for the user's MFA.
func isExternalAuth(method string) bool {
	return method == authMethodOIDC || method == authMethodGoogle
}

var (
	dummyHashOnce sync.Once
	dummyHash     []byte
)

// burnPasswordCheck spends one bcrypt verification so that an unknown username
// takes as long to reject as a wrong password for a real one.
func burnPasswordCheck(password string) {
	dummyHashOnce.Do(func() {
		dummyHash, _ = bcrypt.GenerateFromPassword([]byte("lighthouse-timing-equaliser"), bcrypt.DefaultCost)
	})
	_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
}

func normalizedPasswordVersion(v int) int {
	if v == 0 {
		return 1
	}
	return v
}

// buildClaimsForUser builds fresh claims, with the user's and team's effective
// permissions merged, for a user who has just authenticated.
func buildClaimsForUser(user *db.User) (*UserClaims, error) {
	if user.TeamID != nil && user.Team == nil {
		var team db.Team
		if err := db.GormDB.First(&team, *user.TeamID).Error; err == nil {
			user.Team = &team
		}
	}
	claims := &UserClaims{
		ID:              int(user.ID),
		Username:        user.Username,
		PasswordVersion: normalizedPasswordVersion(user.PasswordVersion),
	}
	if err := applyUserToClaims(user, claims, false); err != nil {
		return nil, err
	}
	return claims, nil
}

// identityCompleteLogin opens a session for an authenticated user and returns the token
// response body shared by password, MFA and single sign-on logins.
func identityCompleteLogin(c echo.Context, user *db.User, method, how string) (map[string]interface{}, error) {
	claims, err := buildClaimsForUser(user)
	if err != nil {
		return nil, err
	}
	access, refresh, err := identityStartSession(c, claims, method)
	if err != nil {
		return nil, err
	}
	logAudit(int(user.ID), user.Username, "LOGIN", "Auth", "Success",
		fmt.Sprintf("Signed in with %s from %s (session %s)", how, identitySanitize(c.RealIP(), 64), identityShortID(claims.SessionID)))
	return map[string]interface{}{
		"access_token":           access,
		"refresh_token":          refresh,
		"is_admin":               user.IsAdmin,
		"password_changed":       user.PasswordChanged,
		"mfa_enrolment_required": !isExternalAuth(method) && mfaEnrolmentRequired(user.ID, user.IsAdmin),
	}, nil
}

type mfaChallengeClaims struct {
	UserID          uint   `json:"uid"`
	PasswordVersion int    `json:"pv"`
	Purpose         string `json:"purpose"`
	jwt.RegisteredClaims
}

// signMFAChallenge mints the short-lived, single-purpose token that carries a
// password-verified login to the MFA step. It is signed with a key derived for
// that purpose, so it can never be mistaken for a session token.
func signMFAChallenge(user *db.User, now time.Time) (string, error) {
	claims := mfaChallengeClaims{
		UserID:          user.ID,
		PasswordVersion: normalizedPasswordVersion(user.PasswordVersion),
		Purpose:         mfaChallengePurpose,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        identityNewUUID(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(mfaChallengeTTL)),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, &claims).SignedString(identityKey("mfa-challenge"))
}

func parseMFAChallenge(token string) (*mfaChallengeClaims, error) {
	claims := &mfaChallengeClaims{}
	parsed, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (interface{}, error) {
		return identityKey("mfa-challenge"), nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
	if err != nil || !parsed.Valid || claims.Purpose != mfaChallengePurpose || claims.ID == "" || claims.UserID == 0 {
		return nil, errors.New("invalid MFA challenge")
	}
	return claims, nil
}

func identityRetryAfter(d time.Duration) string {
	return strconv.Itoa(int(d.Seconds()) + 1)
}

// handlePOSTApiToken is the username/password login endpoint (`/api/token`).
// It enforces the IP limiter and the per-account lockout, verifies the bcrypt
// hash (also for unknown usernames, so timing does not reveal them) and then
// either returns a fresh token pair or, for an account with MFA, a short-lived
// challenge that /api/token/mfa turns into one.
func handlePOSTApiToken() echo.HandlerFunc {
	return func(c echo.Context) error {
		ip := c.RealIP()
		if loginRateLimit.isLimited(ip, 5, 15*time.Minute) {
			alerts.Global.TriggerSystemAlert("auth_failed", fmt.Sprintf("Multiple failed login attempts detected from IP: %s", ip))
			return c.JSON(http.StatusTooManyRequests, map[string]string{"error": "Too many login attempts. Try again later."})
		}

		username := strings.TrimSpace(c.FormValue("username"))
		password := c.FormValue("password")

		if len(password) > maxPasswordLength {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("Password must not exceed %d characters", maxPasswordLength)})
		}
		if identityLocalLoginDisabled() {
			return identityError(c, http.StatusForbidden, "Password sign-in is disabled. Use single sign-on.", "LOCAL_LOGIN_DISABLED")
		}

		now := time.Now()
		key := lockoutKeyFor(username)
		auditName := identitySanitize(username, 64)
		if remaining := accountLockRemaining(key, now); remaining > 0 {
			logAudit(0, auditName, "LOGIN_FAILED", "Auth", "Denied", "Account temporarily locked after repeated failures; from "+identitySanitize(ip, 64))
			c.Response().Header().Set("Retry-After", identityRetryAfter(remaining))
			return identityError(c, http.StatusTooManyRequests, "Too many failed attempts. Try again later.", "ACCOUNT_LOCKED")
		}

		var user db.User
		known := false
		if username != "" && len(username) <= maxLoginNameLen {
			known = db.GormDB.Preload("Team").Where("username = ?", username).First(&user).Error == nil
		}
		if !known {
			burnPasswordCheck(password)
		}
		if !known || bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(password)) != nil {
			var userID uint
			if known {
				userID = user.ID
			}
			return identityFailLogin(c, ip, key, userID, auditName, "Wrong username or password")
		}

		loginRateLimit.clear(ip)

		if !user.IsActive {
			logAudit(int(user.ID), user.Username, "LOGIN_FAILED", "Auth", "Denied", "Account is deactivated; from "+identitySanitize(ip, 64))
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Account deactivated. Please contact administrator."})
		}

		if userHasMFA(user.ID) {
			challenge, err := signMFAChallenge(&user, now)
			if err != nil {
				log.Printf("Failed to sign MFA challenge: %v", err)
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to generate authentication tokens"})
			}
			return c.JSON(http.StatusOK, map[string]interface{}{
				"mfa_required":   true,
				"mfa_token":      challenge,
				"mfa_expires_in": int(mfaChallengeTTL.Seconds()),
			})
		}

		clearAccountFailures(key)
		body, err := identityCompleteLogin(c, &user, authMethodPassword, "password")
		if err != nil {
			log.Printf("Failed to issue session: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to generate authentication tokens"})
		}
		return c.JSON(http.StatusOK, body)
	}
}

// identityFailLogin records a failed password attempt against the IP and the account,
// audits it and returns the uniform "Invalid credentials" response.
func identityFailLogin(c echo.Context, ip, key string, userID uint, auditName, reason string) error {
	loginRateLimit.recordFailure(ip)
	failures, lock := recordAccountFailure(key, time.Now())
	logAudit(int(userID), auditName, "LOGIN_FAILED", "Auth", "Failed", reason+"; from "+identitySanitize(ip, 64))
	if lock > 0 && failures == lockoutThreshold {
		alerts.Global.TriggerSystemAlert("auth_failed", fmt.Sprintf("Account %q locked after %d failed sign-ins (last from %s)", auditName, failures, ip))
	}
	return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Invalid credentials"})
}

type mfaLoginRequest struct {
	MFAToken     string `json:"mfa_token" form:"mfa_token"`
	Code         string `json:"code" form:"code"`
	RecoveryCode string `json:"recovery_code" form:"recovery_code"`
}

// handlePOSTApiTokenMFA completes a login that /api/token answered with an MFA
// challenge. It needs the challenge plus either a TOTP code or a recovery
// code; every failure counts against both the IP and the account.
func handlePOSTApiTokenMFA() echo.HandlerFunc {
	return func(c echo.Context) error {
		ip := c.RealIP()
		ipKey := "mfa:" + ip
		if loginRateLimit.isLimited(ipKey, 10, 15*time.Minute) {
			return identityError(c, http.StatusTooManyRequests, "Too many verification attempts. Try again later.", "")
		}

		var req mfaLoginRequest
		if err := c.Bind(&req); err != nil || len(req.MFAToken) > 2048 || len(req.Code) > 32 || len(req.RecoveryCode) > 64 {
			return identityError(c, http.StatusBadRequest, "Invalid request payload", "")
		}
		challengeFailed := func() error {
			loginRateLimit.recordFailure(ipKey)
			return identityError(c, http.StatusUnauthorized, "The verification session is invalid or has expired. Sign in again.", "MFA_CHALLENGE_INVALID")
		}
		challenge, err := parseMFAChallenge(req.MFAToken)
		if err != nil {
			return challengeFailed()
		}
		var spent int64
		db.GormDB.Model(&UsedAuthToken{}).Where("jti = ?", "mfa:"+challenge.ID).Count(&spent)
		if spent > 0 {
			return challengeFailed()
		}
		var user db.User
		if err := db.GormDB.Where("id = ?", challenge.UserID).First(&user).Error; err != nil || !user.IsActive ||
			normalizedPasswordVersion(user.PasswordVersion) != challenge.PasswordVersion {
			return challengeFailed()
		}

		now := time.Now()
		key := lockoutKeyFor(user.Username)
		if remaining := accountLockRemaining(key, now); remaining > 0 {
			logAudit(int(user.ID), user.Username, "MFA_FAILED", "Auth", "Denied", "Account temporarily locked; from "+identitySanitize(ip, 64))
			c.Response().Header().Set("Retry-After", identityRetryAfter(remaining))
			return identityError(c, http.StatusTooManyRequests, "Too many failed attempts. Try again later.", "ACCOUNT_LOCKED")
		}

		usedRecovery := req.RecoveryCode != ""
		remainingCodes := 0
		verified := false
		if usedRecovery {
			remainingCodes, verified = consumeRecoveryCode(user.ID, req.RecoveryCode, now)
		} else {
			verified = consumeTOTP(user.ID, req.Code, now)
		}
		if !verified {
			loginRateLimit.recordFailure(ipKey)
			failures, lock := recordAccountFailure(key, now)
			logAudit(int(user.ID), user.Username, "MFA_FAILED", "Auth", "Failed", "Invalid verification code; from "+identitySanitize(ip, 64))
			if lock > 0 && failures == lockoutThreshold {
				alerts.Global.TriggerSystemAlert("auth_failed", fmt.Sprintf("Account %q locked after %d failed sign-ins (last from %s)", identitySanitize(user.Username, 64), failures, ip))
			}
			return identityError(c, http.StatusUnauthorized, "Invalid verification code", "")
		}
		if !identitySpendOnce("mfa:"+challenge.ID, challenge.ExpiresAt.Time) {
			return challengeFailed()
		}

		clearAccountFailures(key)
		loginRateLimit.clear(ipKey)
		how := "password and authenticator code"
		if usedRecovery {
			how = "password and recovery code"
			logAudit(int(user.ID), user.Username, "RECOVERY_CODE_USED", "Auth", "Success",
				fmt.Sprintf("Recovery code used to sign in; %d remaining; from %s", remainingCodes, identitySanitize(ip, 64)))
		}
		body, err := identityCompleteLogin(c, &user, authMethodMFA, how)
		if err != nil {
			log.Printf("Failed to issue session: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to generate authentication tokens"})
		}
		if usedRecovery {
			body["recovery_codes_remaining"] = remainingCodes
		}
		return c.JSON(http.StatusOK, body)
	}
}

// handlePOSTApiTokenRefresh exchanges a valid refresh token for a new
// access/refresh pair. For a session-bound token the refresh token is rotated
// and any reuse of an old one revokes the session. A token issued before
// sessions existed is accepted once and upgraded to a session.
func handlePOSTApiTokenRefresh() echo.HandlerFunc {
	return func(c echo.Context) error {
		refreshToken := strings.TrimSpace(c.FormValue("refresh_token"))
		if refreshToken == "" {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Missing refresh token"})
		}
		rateKey := "refresh:" + c.RealIP()
		if loginRateLimit.isLimited(rateKey, 30, 15*time.Minute) {
			return identityError(c, http.StatusTooManyRequests, "Too many refresh attempts. Try again later.", "")
		}

		claims, err := validateRefreshToken(refreshToken)
		if err != nil {
			loginRateLimit.recordFailure(rateKey)
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Invalid refresh token"})
		}

		var accessToken, newRefreshToken string
		if claims.SessionID != "" {
			accessToken, newRefreshToken, err = identityRotateSession(c, claims, refreshToken)
			switch {
			case errors.Is(err, errRefreshReuse):
				loginRateLimit.recordFailure(rateKey)
				logAudit(claims.ID, claims.Username, "SESSION_REVOKED", "Session:"+identityShortID(claims.SessionID), "Success",
					"Refresh token reuse detected; the session was revoked")
				alerts.Global.TriggerSystemAlert("auth_failed", fmt.Sprintf("Refresh token reuse detected for %q; the session was revoked", identitySanitize(claims.Username, 64)))
				return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Invalid refresh token"})
			case errors.Is(err, errSessionInvalid):
				loginRateLimit.recordFailure(rateKey)
				return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Invalid refresh token"})
			}
		} else {
			exp := time.Now().UTC().Add(24 * time.Hour)
			if claims.ExpiresAt != nil {
				exp = claims.ExpiresAt.Time
			}
			spendKey := "legacy-refresh:" + claims.RegisteredClaims.ID
			if claims.RegisteredClaims.ID == "" {
				spendKey = fmt.Sprintf("legacy-refresh:%d:%d", claims.ID, exp.Unix())
			}
			if !identitySpendOnce(spendKey, exp) {
				loginRateLimit.recordFailure(rateKey)
				return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Invalid refresh token"})
			}
			accessToken, newRefreshToken, err = identityStartSession(c, claims, authMethodLegacy)
		}
		if err != nil {
			log.Printf("Failed to issue refreshed token pair: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to generate authentication tokens"})
		}

		return c.JSON(http.StatusOK, map[string]interface{}{
			"access_token":     accessToken,
			"refresh_token":    newRefreshToken,
			"is_admin":         claims.IsAdmin,
			"password_changed": claims.PasswordChanged,
		})
	}
}
