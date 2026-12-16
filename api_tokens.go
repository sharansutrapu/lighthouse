package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
	"lighthouse/db"
)

// generateApiTokenString creates a new random `lh_pat_<64 hex chars>` API
// token, used by scripts and MCP/AI agents to authenticate without a login
// session. Each token carries scopes, an expiry and an optional IP allow-list.
func generateApiTokenString() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return patIDPrefix + hex.EncodeToString(b), nil
}

// hashApiToken returns the SHA-256 hex digest of a token. API tokens are
// high-entropy random values (never user-chosen), so a fast cryptographic
// hash is sufficient — the risk being mitigated is DB-at-rest exposure
// (backup leak, insider read access), not brute-force guessing.
func hashApiToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// patView is the list representation of a token. The secret is never part of
// it: only the prefix identifies a token after creation.
type patView struct {
	ID           uint       `json:"id"`
	Name         string     `json:"name"`
	Prefix       string     `json:"prefix"`
	Scopes       []string   `json:"scopes"`
	Legacy       bool       `json:"legacy"`
	ExpiresAt    *time.Time `json:"expires_at"`
	Expired      bool       `json:"expired"`
	AllowedCIDRs []string   `json:"allowed_cidrs"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsed     time.Time  `json:"last_used"`
	LastUsedAt   *time.Time `json:"last_used_at"`
	LastUsedIP   string     `json:"last_used_ip"`
}

func toPATView(t db.ApiToken, now time.Time) patView {
	scopes, legacy := effectivePATScopes(t.Scopes)
	if scopes == nil {
		scopes = []string{}
	}
	cidrs := []string{}
	if t.AllowedCIDRs != "" {
		cidrs = strings.Split(t.AllowedCIDRs, ",")
	}
	v := patView{
		ID: t.ID, Name: t.Name, Prefix: t.Prefix, Scopes: scopes, Legacy: legacy,
		ExpiresAt: t.ExpiresAt, Expired: t.ExpiresAt != nil && !now.Before(*t.ExpiresAt),
		AllowedCIDRs: cidrs, CreatedAt: t.CreatedAt, LastUsed: t.LastUsed, LastUsedIP: t.LastUsedIP,
	}
	if !t.LastUsed.IsZero() {
		used := t.LastUsed
		v.LastUsedAt = &used
	}
	return v
}

// handleGETTokens lists the calling user's own API tokens (metadata only —
// the plaintext token value is never retrievable after creation).
func handleGETTokens() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return identityError(c, http.StatusUnauthorized, "Authentication required", "")
		}

		var tokens []db.ApiToken
		if err := db.GormDB.Where("user_id = ?", claims.ID).Order("created_at desc").Limit(500).Find(&tokens).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch tokens"})
		}
		now := time.Now()
		res := make([]patView, 0, len(tokens))
		for _, t := range tokens {
			res = append(res, toPATView(t, now))
		}
		return c.JSON(http.StatusOK, res)
	}
}

type createTokenRequest struct {
	Name          string   `json:"name"`
	Scopes        []string `json:"scopes"`
	ExpiresInDays *int     `json:"expires_in_days"`
	AllowedCIDRs  []string `json:"allowed_cidrs"`
	Password      string   `json:"password"`
}

// handlePOSTTokens creates a new API token for the calling user. The plaintext
// value is returned exactly once in this response; only its hash is ever
// stored, so losing this response means the token must be regenerated.
//
// Only an interactive session can mint tokens (a token can never create
// another), and an account with MFA must re-enter its password to do so.
func handlePOSTTokens() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return identityError(c, http.StatusUnauthorized, "Authentication required", "")
		}
		if identityRejectPAT(c, claims) {
			return nil
		}

		var req createTokenRequest
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request payload"})
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Name is required"})
		}
		if len(name) > maxPATNameLen || strings.ContainsFunc(name, unicode.IsControl) {
			return identityError(c, http.StatusBadRequest, fmt.Sprintf("Name must be at most %d characters and contain no control characters", maxPATNameLen), "")
		}
		scopes, err := normalizePATScopes(req.Scopes)
		if err != nil {
			return identityError(c, http.StatusBadRequest, err.Error(), "")
		}
		days := defaultPATLifetime
		if req.ExpiresInDays != nil {
			days = *req.ExpiresInDays
		}
		if days < 1 || days > maxPATLifetimeDays {
			return identityError(c, http.StatusBadRequest, fmt.Sprintf("expires_in_days must be between 1 and %d", maxPATLifetimeDays), "")
		}
		cidrs, err := patParseCIDRs(req.AllowedCIDRs)
		if err != nil {
			return identityError(c, http.StatusBadRequest, err.Error(), "")
		}

		if userHasMFA(uint(claims.ID)) {
			user, ok := identityLoadUser(claims)
			if !ok {
				return identityError(c, http.StatusUnauthorized, "User not found", "")
			}
			if req.Password == "" {
				return identityError(c, http.StatusBadRequest, "Enter your password to create a token.", "PASSWORD_REQUIRED")
			}
			if status, msg := checkPasswordForSensitiveAction(user, req.Password, fmt.Sprintf("pat_create:%d", claims.ID)); status != 0 {
				return identityError(c, status, msg, "")
			}
			loginRateLimit.clear(fmt.Sprintf("pat_create:%d", claims.ID))
		}

		var existing int64
		if err := db.GormDB.Model(&db.ApiToken{}).Where("user_id = ?", claims.ID).Count(&existing).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to create token"})
		}
		if existing >= maxPATsPerUser {
			return identityError(c, http.StatusConflict, fmt.Sprintf("Token limit reached (%d). Revoke a token you no longer use first.", maxPATsPerUser), "PAT_LIMIT")
		}

		plaintext, err := generateApiTokenString()
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to generate token"})
		}
		expires := time.Now().Add(time.Duration(days) * 24 * time.Hour)
		apiToken := db.ApiToken{
			UserID: uint(claims.ID),
			Name:   name,
			// Only the hash is persisted; the plaintext is shown once below and never stored.
			Token:        hashApiToken(plaintext),
			Prefix:       plaintext[:len(patIDPrefix)+patPrefixHexChars],
			Scopes:       strings.Join(scopes, ","),
			ExpiresAt:    &expires,
			AllowedCIDRs: strings.Join(cidrs, ","),
		}
		if err := db.GormDB.Create(&apiToken).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to create token"})
		}

		logAudit(claims.ID, claims.Username, "PAT_CREATED", fmt.Sprintf("Token:%d", apiToken.ID), "Success",
			fmt.Sprintf("Created token %q (%s…) with scopes %s, expiring %s, %d allowed networks",
				name, apiToken.Prefix, apiToken.Scopes, expires.Format("2006-01-02"), len(cidrs)))

		view := toPATView(apiToken, time.Now())
		return c.JSON(http.StatusOK, map[string]interface{}{
			"id":            apiToken.ID,
			"name":          apiToken.Name,
			"token":         plaintext,
			"prefix":        apiToken.Prefix,
			"scopes":        view.Scopes,
			"expires_at":    apiToken.ExpiresAt,
			"allowed_cidrs": view.AllowedCIDRs,
			"created_at":    apiToken.CreatedAt,
		})
	}
}

// handleDELETETokensId revokes one of the calling user's own API tokens. A
// token cannot revoke tokens: that needs an interactive session.
func handleDELETETokensId() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return identityError(c, http.StatusUnauthorized, "Authentication required", "")
		}
		if identityRejectPAT(c, claims) {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid token ID"})
		}

		var tok db.ApiToken
		if err := db.GormDB.Where("id = ? AND user_id = ?", id, claims.ID).First(&tok).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return c.JSON(http.StatusNotFound, map[string]string{"error": "Token not found"})
			}
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to delete token"})
		}
		if err := db.GormDB.Where("id = ? AND user_id = ?", id, claims.ID).Delete(&db.ApiToken{}).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to delete token"})
		}
		logAudit(claims.ID, claims.Username, "PAT_REVOKED", fmt.Sprintf("Token:%d", tok.ID), "Success",
			fmt.Sprintf("Revoked token %q (%s…)", identitySanitize(tok.Name, maxPATNameLen), tok.Prefix))

		return c.JSON(http.StatusOK, map[string]string{"message": "Token deleted"})
	}
}

// registerApiTokenRoutes wires up the self-service /api/tokens endpoints
// users call to manage their own API tokens.
func registerApiTokenRoutes(r *echo.Group) {
	r.GET("/tokens", handleGETTokens())
	r.POST("/tokens", handlePOSTTokens())
	r.DELETE("/tokens/:id", handleDELETETokensId())
}
