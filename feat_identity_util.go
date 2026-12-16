package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/labstack/echo/v4"
	"lighthouse/db"
)

// maxIdentityBody caps the JSON bodies of the identity endpoints, which only
// ever carry a handful of short fields.
const maxIdentityBody = 64 << 10

// identityHash returns the SHA-256 digest of s as lowercase hex. It is used for
// high-entropy random secrets (refresh tokens, recovery codes), where a fast
// hash is appropriate: there is nothing to brute-force.
func identityHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// identityNewUUID returns a random RFC 4122 version 4 UUID.
func identityNewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// identityKey derives a signing key for one purpose from SECRET_KEY, so a token
// minted for one purpose (an MFA challenge, an OIDC state) can never be
// accepted as another, nor as a session token.
func identityKey(purpose string) []byte {
	mac := hmac.New(sha256.New, SECRET_KEY)
	mac.Write([]byte("lighthouse/identity/" + purpose))
	return mac.Sum(nil)
}

// identitySanitize makes a client-supplied string safe to put in audit
// messages and alerts: control characters are dropped and the length is capped.
func identitySanitize(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}

// identitySpendOnce records id as used and reports whether this call was the first to
// do so. Any database failure counts as "already used": a replay check must
// fail closed.
func identitySpendOnce(id string, expires time.Time) bool {
	return db.GormDB.Create(&UsedAuthToken{JTI: id, ExpiresAt: expires}).Error == nil
}

// identityShortID abbreviates an identifier for audit messages.
func identityShortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// bindIdentityJSON decodes a small JSON request body into v.
func bindIdentityJSON(c echo.Context, v interface{}) error {
	body := http.MaxBytesReader(c.Response(), c.Request().Body, maxIdentityBody)
	return json.NewDecoder(body).Decode(v)
}

func identityError(c echo.Context, status int, message, code string) error {
	body := map[string]string{"error": message}
	if code != "" {
		body["code"] = code
	}
	return c.JSON(status, body)
}

// identityRequireAdmin authenticates the caller and confirms against the database
// (not the token snapshot) that they are an active administrator. On failure it
// has already written the response and returns nil.
func identityRequireAdmin(c echo.Context) *UserClaims {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = identityError(c, http.StatusUnauthorized, "Authentication required", "")
		return nil
	}
	var u db.User
	if err := db.GormDB.Select("id", "is_admin", "is_active").Where("id = ? AND is_active = ?", claims.ID, true).First(&u).Error; err != nil || !u.IsAdmin {
		_ = identityError(c, http.StatusForbidden, "Admin access required", "")
		return nil
	}
	return claims
}
