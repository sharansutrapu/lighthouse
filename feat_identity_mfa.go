package main

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
)

const (
	settingRequireMFAForAdmins = "identity.require_mfa_for_admins"
	settingLocalLoginDisabled  = "identity.local_login_disabled"

	recoveryCodeCount    = 10
	recoveryCodeLength   = 16 // base32 characters: 80 bits of entropy per code
	recoveryCodeAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)

// identityRequireMFAForAdmins reports whether administrators must have MFA.
func identityRequireMFAForAdmins() bool {
	return GetFeatureSettingBool(settingRequireMFAForAdmins, false)
}

// identityLocalLoginDisabled reports whether password sign-in is switched off
// (single sign-on only). LIGHTHOUSE_FORCE_LOCAL_LOGIN=true overrides the
// setting so an operator can recover from a broken identity provider.
func identityLocalLoginDisabled() bool {
	if os.Getenv("LIGHTHOUSE_FORCE_LOCAL_LOGIN") == "true" {
		return false
	}
	return GetFeatureSettingBool(settingLocalLoginDisabled, false)
}

// userHasMFA reports whether the user has completed TOTP enrolment.
func userHasMFA(userID uint) bool {
	var n int64
	db.GormDB.Model(&UserMFA{}).Where("user_id = ? AND enabled = ?", userID, true).Count(&n)
	return n > 0
}

// mfaEnrolmentRequired reports whether policy obliges this user to enrol in MFA
// before doing anything else.
func mfaEnrolmentRequired(userID uint, isAdmin bool) bool {
	return isAdmin && identityRequireMFAForAdmins() && !userHasMFA(userID)
}

// verifyTOTPForRecord checks code against the record's secret and, if it is
// valid and newer than every code already used, burns its time step. The
// compare-and-set makes the burn safe against concurrent attempts with the same
// code.
func verifyTOTPForRecord(m *UserMFA, code string, now time.Time) bool {
	secret, err := openSecret(m.Secret)
	if err != nil {
		return false
	}
	raw, err := totpEncoding.DecodeString(secret)
	if err != nil {
		return false
	}
	step, ok := totpMatchStep(raw, code, now)
	if !ok || step <= m.LastUsedStep {
		return false
	}
	res := db.GormDB.Model(&UserMFA{}).Where("user_id = ? AND last_used_step < ?", m.UserID, step).Update("last_used_step", step)
	return res.Error == nil && res.RowsAffected == 1
}

// consumeTOTP verifies a code for a user whose MFA is enabled.
func consumeTOTP(userID uint, code string, now time.Time) bool {
	var m UserMFA
	if err := db.GormDB.Where("user_id = ? AND enabled = ?", userID, true).First(&m).Error; err != nil {
		return false
	}
	return verifyTOTPForRecord(&m, code, now)
}

// generateRecoveryCodes returns n fresh single-use recovery codes in the
// display form ABCD-EFGH-IJKL-MNOP.
func generateRecoveryCodes(n int) ([]string, error) {
	codes := make([]string, 0, n)
	for len(codes) < n {
		raw := make([]byte, recoveryCodeLength)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		var b strings.Builder
		for i, v := range raw {
			if i > 0 && i%4 == 0 {
				b.WriteByte('-')
			}
			b.WriteByte(recoveryCodeAlphabet[int(v)%len(recoveryCodeAlphabet)])
		}
		codes = append(codes, b.String())
	}
	return codes, nil
}

// normalizeRecoveryCode canonicalises what a person typed (case, dashes,
// spaces) and rejects anything that cannot be a recovery code.
func normalizeRecoveryCode(raw string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(raw) {
		switch {
		case r == '-' || r == ' ':
		case strings.ContainsRune(recoveryCodeAlphabet, r):
			b.WriteRune(r)
		default:
			return "", false
		}
	}
	code := b.String()
	return code, len(code) == recoveryCodeLength
}

func hashRecoveryCode(normalized string) string {
	return identityHash("lighthouse-recovery:" + normalized)
}

// consumeRecoveryCode spends one of the user's recovery codes. It returns how
// many remain. Every stored hash is compared in constant time and the spend is
// a conditional update, so a code works exactly once even under concurrency.
func consumeRecoveryCode(userID uint, input string, now time.Time) (int, bool) {
	normalized, ok := normalizeRecoveryCode(input)
	if !ok {
		return 0, false
	}
	var codes []UserRecoveryCode
	if err := db.GormDB.Where("user_id = ? AND used_at IS NULL", userID).Find(&codes).Error; err != nil {
		return 0, false
	}
	want := []byte(hashRecoveryCode(normalized))
	var match *UserRecoveryCode
	for i := range codes {
		if subtle.ConstantTimeCompare([]byte(codes[i].CodeHash), want) == 1 {
			match = &codes[i]
		}
	}
	if match == nil {
		return 0, false
	}
	res := db.GormDB.Model(&UserRecoveryCode{}).Where("id = ? AND used_at IS NULL", match.ID).Update("used_at", now)
	if res.Error != nil || res.RowsAffected != 1 {
		return 0, false
	}
	return len(codes) - 1, true
}

func remainingRecoveryCodes(userID uint) int {
	var n int64
	db.GormDB.Model(&UserRecoveryCode{}).Where("user_id = ? AND used_at IS NULL", userID).Count(&n)
	return int(n)
}

// identityRejectPAT refuses a request authenticated with a personal access token:
// identity management is for interactive sessions only. It reports whether it
// wrote a response.
func identityRejectPAT(c echo.Context, claims *UserClaims) bool {
	if claims.PAT == nil {
		return false
	}
	_ = identityError(c, http.StatusForbidden, "This action requires an interactive session; personal access tokens cannot perform it.", "PAT_SESSION_REQUIRED")
	return true
}

// identityLoadUser reads the caller's account from the database.
func identityLoadUser(claims *UserClaims) (*db.User, bool) {
	var u db.User
	if err := db.GormDB.Where("id = ? AND is_active = ?", claims.ID, true).First(&u).Error; err != nil {
		return nil, false
	}
	return &u, true
}

// checkPasswordForSensitiveAction verifies the caller's current password for an
// action that needs re-authentication, counting failures against the limiter
// key. It reports a ready-made response status when the check fails.
func checkPasswordForSensitiveAction(user *db.User, password, rateKey string) (int, string) {
	if loginRateLimit.isLimited(rateKey, 5, 15*time.Minute) {
		return http.StatusTooManyRequests, "Too many attempts. Try again later."
	}
	if user.Password == "" || len(password) > maxPasswordLength || bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(password)) != nil {
		loginRateLimit.recordFailure(rateKey)
		return http.StatusUnauthorized, "Current password is incorrect"
	}
	return 0, ""
}

type mfaStatusResponse struct {
	Enabled                bool       `json:"enabled"`
	EnabledAt              *time.Time `json:"enabled_at"`
	PendingSetup           bool       `json:"pending_setup"`
	RecoveryCodesRemaining int        `json:"recovery_codes_remaining"`
	Supported              bool       `json:"supported"`
	Required               bool       `json:"required"`
	EnrolmentRequired      bool       `json:"enrolment_required"`
}

// handleGETUserMFA reports the caller's MFA state and whether policy requires it.
func handleGETUserMFA() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return identityError(c, http.StatusUnauthorized, "Authentication required", "")
		}
		user, ok := identityLoadUser(claims)
		if !ok {
			return identityError(c, http.StatusUnauthorized, "User not found", "")
		}
		var m UserMFA
		found := db.GormDB.Where("user_id = ?", user.ID).First(&m).Error == nil
		resp := mfaStatusResponse{
			Enabled:      found && m.Enabled,
			PendingSetup: found && !m.Enabled,
			Supported:    user.Password != "",
			Required:     user.IsAdmin && identityRequireMFAForAdmins(),
		}
		if resp.Enabled {
			resp.EnabledAt = m.EnabledAt
			resp.RecoveryCodesRemaining = remainingRecoveryCodes(user.ID)
		}
		resp.EnrolmentRequired = resp.Required && !resp.Enabled
		return c.JSON(http.StatusOK, resp)
	}
}

// handlePOSTUserMFASetup starts (or restarts) enrolment: it issues a new TOTP
// secret, stores it sealed and still disabled, and returns it once together
// with the otpauth:// URI for the authenticator app.
func handlePOSTUserMFASetup() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return identityError(c, http.StatusUnauthorized, "Authentication required", "")
		}
		if identityRejectPAT(c, claims) {
			return nil
		}
		user, ok := identityLoadUser(claims)
		if !ok {
			return identityError(c, http.StatusUnauthorized, "User not found", "")
		}
		if user.Password == "" {
			return identityError(c, http.StatusBadRequest, "This account signs in through an external identity provider, which handles multi-factor authentication.", "MFA_NOT_SUPPORTED")
		}
		rateKey := fmt.Sprintf("mfa_setup:%d", user.ID)
		if loginRateLimit.isLimited(rateKey, 10, time.Hour) {
			return identityError(c, http.StatusTooManyRequests, "Too many attempts. Try again later.", "")
		}
		loginRateLimit.recordFailure(rateKey)
		if userHasMFA(user.ID) {
			return identityError(c, http.StatusConflict, "MFA is already enabled. Disable it before enrolling a new device.", "MFA_ALREADY_ENABLED")
		}

		secret, err := newTOTPSecret()
		if err != nil {
			return identityError(c, http.StatusInternalServerError, "Failed to generate a secret", "")
		}
		sealed, err := sealSecret(secret)
		if err != nil {
			return identityError(c, http.StatusInternalServerError, "Failed to store the secret", "")
		}
		if err := db.GormDB.Save(&UserMFA{UserID: user.ID, Secret: sealed, CreatedAt: time.Now()}).Error; err != nil {
			return identityError(c, http.StatusInternalServerError, "Failed to store the secret", "")
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"secret":      secret,
			"otpauth_uri": totpProvisioningURI(user.Username, secret),
			"issuer":      totpIssuer,
			"account":     user.Username,
			"digits":      totpDigits,
			"period":      totpPeriodSeconds,
		})
	}
}

type mfaCodeRequest struct {
	Code     string `json:"code"`
	Password string `json:"password"`
}

// valid bounds the fields: a code is at most a few dozen characters and a
// password never longer than the accepted maximum.
func (r mfaCodeRequest) valid() bool {
	return len(r.Code) <= 64 && len(r.Password) <= maxPasswordLength
}

// handlePOSTUserMFAEnable completes enrolment: a valid code proves the device
// holds the secret. The response carries the one-time recovery codes, which
// are not retrievable afterwards.
func handlePOSTUserMFAEnable() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return identityError(c, http.StatusUnauthorized, "Authentication required", "")
		}
		if identityRejectPAT(c, claims) {
			return nil
		}
		var req mfaCodeRequest
		if err := bindIdentityJSON(c, &req); err != nil || !req.valid() {
			return identityError(c, http.StatusBadRequest, "Invalid request payload", "")
		}
		user, ok := identityLoadUser(claims)
		if !ok {
			return identityError(c, http.StatusUnauthorized, "User not found", "")
		}
		rateKey := fmt.Sprintf("mfa_enable:%d", user.ID)
		if loginRateLimit.isLimited(rateKey, 5, 15*time.Minute) {
			return identityError(c, http.StatusTooManyRequests, "Too many attempts. Try again later.", "")
		}

		var m UserMFA
		if err := db.GormDB.Where("user_id = ?", user.ID).First(&m).Error; err != nil {
			return identityError(c, http.StatusConflict, "Start MFA setup first.", "MFA_NOT_STARTED")
		}
		if m.Enabled {
			return identityError(c, http.StatusConflict, "MFA is already enabled.", "MFA_ALREADY_ENABLED")
		}
		if !verifyTOTPForRecord(&m, req.Code, time.Now()) {
			loginRateLimit.recordFailure(rateKey)
			logAudit(claims.ID, claims.Username, "MFA_FAILED", "MFA", "Failed", "Invalid code during MFA enrolment")
			return identityError(c, http.StatusUnauthorized, "Invalid verification code", "")
		}

		plain, err := generateRecoveryCodes(recoveryCodeCount)
		if err != nil {
			return identityError(c, http.StatusInternalServerError, "Failed to generate recovery codes", "")
		}
		now := time.Now()
		err = db.GormDB.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&UserMFA{}).Where("user_id = ?", user.ID).Updates(map[string]interface{}{"enabled": true, "enabled_at": now}).Error; err != nil {
				return err
			}
			if err := tx.Where("user_id = ?", user.ID).Delete(&UserRecoveryCode{}).Error; err != nil {
				return err
			}
			for _, code := range plain {
				normalized, _ := normalizeRecoveryCode(code)
				if err := tx.Create(&UserRecoveryCode{UserID: user.ID, CodeHash: hashRecoveryCode(normalized), CreatedAt: now}).Error; err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return identityError(c, http.StatusInternalServerError, "Failed to enable MFA", "")
		}
		loginRateLimit.clear(rateKey)
		logAudit(claims.ID, claims.Username, "MFA_ENABLED", "User:"+claims.Username, "Success", "TOTP multi-factor authentication enabled")
		return c.JSON(http.StatusOK, map[string]interface{}{"recovery_codes": plain})
	}
}

// handlePOSTUserMFADisable removes MFA. It needs the current password and
// either a TOTP code or an unused recovery code.
func handlePOSTUserMFADisable() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return identityError(c, http.StatusUnauthorized, "Authentication required", "")
		}
		if identityRejectPAT(c, claims) {
			return nil
		}
		var req mfaCodeRequest
		if err := bindIdentityJSON(c, &req); err != nil || !req.valid() {
			return identityError(c, http.StatusBadRequest, "Invalid request payload", "")
		}
		user, ok := identityLoadUser(claims)
		if !ok {
			return identityError(c, http.StatusUnauthorized, "User not found", "")
		}
		if !userHasMFA(user.ID) {
			return identityError(c, http.StatusConflict, "MFA is not enabled.", "MFA_NOT_ENABLED")
		}
		if user.IsAdmin && identityRequireMFAForAdmins() {
			return identityError(c, http.StatusForbidden, "MFA is required for administrators and cannot be disabled.", "MFA_REQUIRED")
		}

		rateKey := fmt.Sprintf("mfa_disable:%d", user.ID)
		if status, msg := checkPasswordForSensitiveAction(user, req.Password, rateKey); status != 0 {
			logAudit(claims.ID, claims.Username, "MFA_FAILED", "MFA", "Failed", "Wrong password while disabling MFA")
			return identityError(c, status, msg, "")
		}
		now := time.Now()
		if !consumeTOTP(user.ID, req.Code, now) {
			if _, ok := consumeRecoveryCode(user.ID, req.Code, now); !ok {
				loginRateLimit.recordFailure(rateKey)
				logAudit(claims.ID, claims.Username, "MFA_FAILED", "MFA", "Failed", "Invalid code while disabling MFA")
				return identityError(c, http.StatusUnauthorized, "Invalid verification code", "")
			}
			logAudit(claims.ID, claims.Username, "RECOVERY_CODE_USED", "User:"+claims.Username, "Success", "Recovery code used to disable MFA")
		}
		if err := removeUserMFA(user.ID); err != nil {
			return identityError(c, http.StatusInternalServerError, "Failed to disable MFA", "")
		}
		loginRateLimit.clear(rateKey)
		logAudit(claims.ID, claims.Username, "MFA_DISABLED", "User:"+claims.Username, "Success", "TOTP multi-factor authentication disabled")
		return c.JSON(http.StatusOK, map[string]string{"message": "MFA disabled"})
	}
}

// removeUserMFA deletes a user's enrolment and recovery codes.
func removeUserMFA(userID uint) error {
	return db.GormDB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_id = ?", userID).Delete(&UserRecoveryCode{}).Error; err != nil {
			return err
		}
		return tx.Where("user_id = ?", userID).Delete(&UserMFA{}).Error
	})
}

// handlePOSTAdminUserMFAReset lets an administrator remove a user's MFA, for
// example after the user lost their device and recovery codes.
func handlePOSTAdminUserMFAReset() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin := identityRequireAdmin(c)
		if admin == nil {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return identityError(c, http.StatusBadRequest, "Invalid user ID", "")
		}
		var target db.User
		if err := db.GormDB.Select("id", "username").First(&target, id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return identityError(c, http.StatusNotFound, "User not found", "")
			}
			return identityError(c, http.StatusInternalServerError, "Failed to load user", "")
		}
		if err := removeUserMFA(target.ID); err != nil {
			return identityError(c, http.StatusInternalServerError, "Failed to reset MFA", "")
		}
		logAudit(admin.ID, admin.Username, "MFA_DISABLED", "User:"+target.Username, "Success", "Administrator reset the user's MFA")
		return c.JSON(http.StatusOK, map[string]string{"message": "MFA reset"})
	}
}
