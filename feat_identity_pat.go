package main

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"lighthouse/db"
)

const (
	authMethodPAT = "pat"

	patIDPrefix        = "lh_pat_"
	patPrefixHexChars  = 8 // random characters kept in db.ApiToken.Prefix
	patMaxTokenLen     = 128
	patTouchInterval   = time.Minute
	patAuditInterval   = time.Minute
	patAuditMaxEntries = 10000
	maxPATsPerUser     = 25
	maxPATNameLen      = 64
	maxPATCIDRs        = 16
	defaultPATLifetime = 90
	maxPATLifetimeDays = 365
)

// patAuditThrottle keeps a client that hammers the API with a refused token
// from flooding the audit log: one PAT_DENIED entry per token and reason a minute.
var patAuditThrottle = struct {
	sync.Mutex
	last map[string]time.Time
}{last: map[string]time.Time{}}

func shouldAuditPAT(key string, now time.Time) bool {
	patAuditThrottle.Lock()
	defer patAuditThrottle.Unlock()
	if len(patAuditThrottle.last) >= patAuditMaxEntries {
		patAuditThrottle.last = map[string]time.Time{}
	}
	if prev, ok := patAuditThrottle.last[key]; ok && now.Sub(prev) < patAuditInterval {
		return false
	}
	patAuditThrottle.last[key] = now
	return true
}

// auditPATDenied records a refused use of a personal access token.
func auditPATDenied(claims *UserClaims, reason, detail, ip string) {
	var tokenID uint
	if claims.PAT != nil {
		tokenID = claims.PAT.TokenID
	}
	if !shouldAuditPAT(fmt.Sprintf("%d|%s|%s", tokenID, reason, detail), time.Now()) {
		return
	}
	msg := "Token denied (" + reason + "): " + identitySanitize(detail, 200)
	if ip != "" {
		msg += "; from " + identitySanitize(ip, 64)
	}
	logAudit(claims.ID, claims.Username, "PAT_DENIED", fmt.Sprintf("Token:%d", tokenID), "Denied", msg)
}

// patParseCIDRs validates an IP allow-list and returns it normalised:
// networks in canonical masked form, bare addresses as /32 or /128. An entry
// that would allow every address is rejected, as that is an empty list.
func patParseCIDRs(entries []string) ([]string, error) {
	if len(entries) > maxPATCIDRs {
		return nil, fmt.Errorf("at most %d allowed networks", maxPATCIDRs)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(entries))
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" || len(entry) > 64 {
			return nil, fmt.Errorf("invalid network %q", identitySanitize(raw, 40))
		}
		var prefix netip.Prefix
		if strings.Contains(entry, "/") {
			p, err := netip.ParsePrefix(entry)
			if err != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" {
				return nil, fmt.Errorf("invalid network %q", identitySanitize(raw, 40))
			}
			prefix = p.Masked()
		} else {
			addr, err := netip.ParseAddr(entry)
			if err != nil || addr.Zone() != "" {
				return nil, fmt.Errorf("invalid address %q", identitySanitize(raw, 40))
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("%q allows every address; leave the allow-list empty instead", identitySanitize(raw, 40))
		}
		if s := prefix.String(); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

// patIPAllowed reports whether ip falls inside the stored comma-separated
// allow-list. An empty list allows every address; an unparsable client address
// is refused when a list exists.
func patIPAllowed(stored, ip string) bool {
	if strings.TrimSpace(stored) == "" {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, entry := range strings.Split(stored, ",") {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(entry)); err == nil && prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// patAuthSkipper authenticates `Authorization: Bearer lh_pat_...` requests for
// the JWT middleware. On success it installs the caller's claims (including the
// token's scopes) and reports true so the JWT check is skipped. For anything
// else it reports false and the JWT middleware rejects the credential, so an
// expired, revoked, wrongly-scoped-network or unknown token is a plain 401.
func patAuthSkipper(c echo.Context) bool {
	auth := c.Request().Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer "+patIDPrefix) {
		return false
	}
	plaintext := strings.TrimPrefix(auth, "Bearer ")
	if len(plaintext) > patMaxTokenLen {
		return false
	}
	claims := authenticatePAT(c, plaintext)
	if claims == nil {
		return false
	}
	c.Set("user", jwt.NewWithClaims(jwt.SigningMethodHS256, claims))
	return true
}

// authenticatePAT resolves a personal access token to the claims of its owner,
// or nil when the token is unknown, expired, used from a disallowed address or
// owned by a deactivated account. Refusals of a known token are audited.
func authenticatePAT(c echo.Context, plaintext string) *UserClaims {
	var tok db.ApiToken
	if err := db.GormDB.Where("token = ?", hashApiToken(plaintext)).First(&tok).Error; err != nil {
		return nil
	}
	var user db.User
	if err := db.GormDB.Preload("Team").First(&user, tok.UserID).Error; err != nil {
		return nil
	}
	now := time.Now()
	ip := c.RealIP()
	denied := &UserClaims{ID: int(user.ID), Username: user.Username, PAT: &patContext{TokenID: tok.ID}}

	if tok.ExpiresAt != nil && !now.Before(*tok.ExpiresAt) {
		auditPATDenied(denied, "expired", "token expired", ip)
		return nil
	}
	if !patIPAllowed(tok.AllowedCIDRs, ip) {
		auditPATDenied(denied, "ip_not_allowed", "address not in the token's allow-list", ip)
		return nil
	}
	if !user.IsActive {
		auditPATDenied(denied, "account_inactive", "owner account is deactivated", ip)
		return nil
	}
	claims, err := buildClaimsForUser(&user)
	if err != nil {
		return nil
	}

	touchPAT(&tok, user.Username, ip, now)
	scopes, legacy := effectivePATScopes(tok.Scopes)
	claims.TokenType = tokenTypeAccess
	claims.AuthMethod = authMethodPAT
	claims.PAT = &patContext{TokenID: tok.ID, Scopes: scopes, Legacy: legacy}
	return claims
}

// touchPAT records use of a token: the first use is audited, and the last-used
// time and address are refreshed at most once a minute so a busy token does not
// turn every request into a write.
func touchPAT(tok *db.ApiToken, username, ip string, now time.Time) {
	first := tok.LastUsed.IsZero()
	if !first && now.Sub(tok.LastUsed) < patTouchInterval && tok.LastUsedIP == ip {
		return
	}
	db.GormDB.Model(&db.ApiToken{}).Where("id = ?", tok.ID).Updates(map[string]interface{}{"last_used": now, "last_used_ip": identitySanitize(ip, 64)})
	if first {
		logAudit(int(tok.UserID), username, "PAT_USED_FIRST", fmt.Sprintf("Token:%d", tok.ID), "Success",
			fmt.Sprintf("Token %q (%s…) used for the first time from %s", identitySanitize(tok.Name, maxPATNameLen), tok.Prefix, identitySanitize(ip, 64)))
	}
}
