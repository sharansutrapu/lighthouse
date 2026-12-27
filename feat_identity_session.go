package main

import (
	"crypto/subtle"
	"errors"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
	"lighthouse/db"
)

// Server-side sessions. Every interactive sign-in creates a UserSession whose
// id travels in the access and refresh tokens (the "sid" claim). The refresh
// token is rotated on every use and only its hash is stored; presenting an
// older refresh token for the session means it was copied, so the whole session
// is revoked.
const (
	sessionAccessTTL   = time.Hour
	sessionRefreshTTL  = 7 * 24 * time.Hour
	sessionMaxLifetime = 30 * 24 * time.Hour
	maxSessionsPerUser = 20
	sessionCacheTTL    = 10 * time.Second
	sessionTouchEvery  = time.Minute
	sessionCacheMax    = 10000
	maxSessionList     = 100
)

var (
	errSessionInvalid = errors.New("session is not valid")
	errRefreshReuse   = errors.New("refresh token reuse detected")
	sessionIDPattern  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// sessionCache remembers recent validity decisions so a request does not cost a
// database read. Entries live for sessionCacheTTL and are dropped as soon as a
// session is revoked on this instance; on other replicas the TTL bounds how
// long a revoked session can still be accepted.
var sessionCache = struct {
	sync.Mutex
	entries map[string]sessionCacheEntry
}{entries: map[string]sessionCacheEntry{}}

type sessionCacheEntry struct {
	userID  int
	valid   bool
	expires time.Time
}

func cacheSessionState(sid string, userID int, valid bool, now time.Time) {
	sessionCache.Lock()
	defer sessionCache.Unlock()
	if len(sessionCache.entries) >= sessionCacheMax {
		sessionCache.entries = map[string]sessionCacheEntry{}
	}
	sessionCache.entries[sid] = sessionCacheEntry{userID: userID, valid: valid, expires: now.Add(sessionCacheTTL)}
}

func invalidateSessionCache(sids ...string) {
	sessionCache.Lock()
	defer sessionCache.Unlock()
	for _, sid := range sids {
		delete(sessionCache.entries, sid)
	}
}

func resetSessionCache() {
	sessionCache.Lock()
	defer sessionCache.Unlock()
	sessionCache.entries = map[string]sessionCacheEntry{}
}

// sessionIsActive reports whether session sid exists for userID and is neither
// revoked nor expired. A non-nil error means the answer is unknown (a database
// failure) and must not be treated as a revocation.
func sessionIsActive(sid string, userID int, now time.Time) (bool, error) {
	sessionCache.Lock()
	entry, ok := sessionCache.entries[sid]
	sessionCache.Unlock()
	if ok && now.Before(entry.expires) && entry.userID == userID {
		return entry.valid, nil
	}

	var s UserSession
	if err := db.GormDB.Select("id", "user_id", "expires_at", "revoked_at", "last_used_at").Where("id = ?", sid).First(&s).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			cacheSessionState(sid, userID, false, now)
			return false, nil
		}
		return false, err
	}
	valid := s.RevokedAt == nil && s.ExpiresAt.After(now) && int(s.UserID) == userID
	cacheSessionState(sid, userID, valid, now)
	if valid && now.Sub(s.LastUsedAt) > sessionTouchEvery {
		db.GormDB.Model(&UserSession{}).Where("id = ?", sid).Update("last_used_at", now)
	}
	return valid, nil
}

// identitySessionGate rejects requests whose token belongs to a revoked or
// expired session. Tokens without a session id (issued before sessions existed)
// and personal access tokens pass through untouched.
func identitySessionGate() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			claims := claimsFromContext(c)
			if claims == nil || claims.SessionID == "" {
				return next(c)
			}
			active, err := sessionIsActive(claims.SessionID, claims.ID, time.Now())
			if err != nil {
				// A transient database error must not sign people out.
				return identityError(c, http.StatusInternalServerError, "Internal server error during session validation", "")
			}
			if !active {
				return identityError(c, http.StatusUnauthorized, "Session expired or revoked. Please sign in again.", "SESSION_REVOKED")
			}
			return next(c)
		}
	}
}

// signSessionTokens signs an access and refresh token for claims, neither
// outliving the session itself.
func signSessionTokens(claims *UserClaims, sessionExpiry, now time.Time) (access, refresh string, err error) {
	remaining := sessionExpiry.Sub(now)
	if remaining <= 0 {
		return "", "", errSessionInvalid
	}
	access, err = signUserToken(claims, tokenTypeAccess, min(sessionAccessTTL, remaining))
	if err != nil {
		return "", "", err
	}
	refresh, err = signUserToken(claims, tokenTypeRefresh, min(sessionRefreshTTL, remaining))
	if err != nil {
		return "", "", err
	}
	return access, refresh, nil
}

// identityStartSession creates a session for the user in claims and returns its first
// token pair. method records how the user authenticated ("pwd", "mfa", "oidc").
func identityStartSession(c echo.Context, claims *UserClaims, method string) (access, refresh string, err error) {
	now := time.Now()
	sess := UserSession{
		ID:         identityNewUUID(),
		UserID:     uint(claims.ID),
		AuthMethod: method,
		UserAgent:  identitySanitize(c.Request().UserAgent(), 256),
		IP:         identitySanitize(c.RealIP(), 64),
		CreatedAt:  now,
		LastUsedAt: now,
		ExpiresAt:  now.Add(sessionMaxLifetime),
	}
	claims.SessionID = sess.ID
	claims.AuthMethod = method
	access, refresh, err = signSessionTokens(claims, sess.ExpiresAt, now)
	if err != nil {
		return "", "", err
	}
	sess.RefreshTokenHash = identityHash(refresh)
	if err := db.GormDB.Create(&sess).Error; err != nil {
		return "", "", err
	}
	trimUserSessions(sess.UserID, now)
	return access, refresh, nil
}

// trimUserSessions keeps a user to maxSessionsPerUser live sessions by
// revoking the least recently used ones.
func trimUserSessions(userID uint, now time.Time) {
	var ids []string
	if err := db.GormDB.Model(&UserSession{}).
		Where("user_id = ? AND revoked_at IS NULL AND expires_at > ?", userID, now).
		Order("last_used_at DESC").Offset(maxSessionsPerUser).Pluck("id", &ids).Error; err != nil || len(ids) == 0 {
		return
	}
	db.GormDB.Model(&UserSession{}).Where("id IN ?", ids).Updates(map[string]interface{}{"revoked_at": now, "revoked_reason": "session_limit"})
	invalidateSessionCache(ids...)
}

// identityRotateSession validates a presented refresh token against its session and
// swaps it for a new token pair. claims must already be verified (signature,
// type, live user). Reuse of an old refresh token revokes the session.
func identityRotateSession(c echo.Context, claims *UserClaims, presented string) (access, refresh string, err error) {
	now := time.Now()
	var sess UserSession
	if err := db.GormDB.Where("id = ?", claims.SessionID).First(&sess).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", "", errSessionInvalid
		}
		return "", "", err
	}
	if sess.RevokedAt != nil || !sess.ExpiresAt.After(now) || int(sess.UserID) != claims.ID {
		return "", "", errSessionInvalid
	}
	if subtle.ConstantTimeCompare([]byte(identityHash(presented)), []byte(sess.RefreshTokenHash)) != 1 {
		identityRevokeSession(sess.ID, "refresh_reuse")
		return "", "", errRefreshReuse
	}

	claims.AuthMethod = sess.AuthMethod
	access, refresh, err = signSessionTokens(claims, sess.ExpiresAt, now)
	if err != nil {
		return "", "", err
	}
	res := db.GormDB.Model(&UserSession{}).
		Where("id = ? AND refresh_token_hash = ? AND revoked_at IS NULL", sess.ID, sess.RefreshTokenHash).
		Updates(map[string]interface{}{
			"refresh_token_hash": identityHash(refresh),
			"last_used_at":       now,
			"ip":                 identitySanitize(c.RealIP(), 64),
			"user_agent":         identitySanitize(c.Request().UserAgent(), 256),
		})
	if res.Error != nil {
		return "", "", res.Error
	}
	if res.RowsAffected != 1 {
		// Someone else rotated this session's token between our read and write:
		// two holders of the same refresh token.
		identityRevokeSession(sess.ID, "refresh_reuse")
		return "", "", errRefreshReuse
	}
	return access, refresh, nil
}

// identityRevokeSession ends one session and reports whether a live session was ended.
func identityRevokeSession(sid, reason string) bool {
	res := db.GormDB.Model(&UserSession{}).Where("id = ? AND revoked_at IS NULL", sid).
		Updates(map[string]interface{}{"revoked_at": time.Now(), "revoked_reason": reason})
	invalidateSessionCache(sid)
	return res.Error == nil && res.RowsAffected > 0
}

// identityRevokeUserSessions ends every live session of a user except exceptSID (which
// may be empty) and returns how many it ended.
func identityRevokeUserSessions(userID uint, exceptSID, reason string) int64 {
	now := time.Now()
	q := db.GormDB.Model(&UserSession{}).Where("user_id = ? AND revoked_at IS NULL AND expires_at > ?", userID, now)
	if exceptSID != "" {
		q = q.Where("id <> ?", exceptSID)
	}
	var ids []string
	if err := q.Pluck("id", &ids).Error; err != nil || len(ids) == 0 {
		return 0
	}
	res := db.GormDB.Model(&UserSession{}).Where("id IN ?", ids).Updates(map[string]interface{}{"revoked_at": now, "revoked_reason": reason})
	invalidateSessionCache(ids...)
	return res.RowsAffected
}

// identityRevokeAllAudited ends every session of a user whose account changed
// under them (password change or reset, deactivation) and audits it.
func identityRevokeAllAudited(userID uint, reason string) {
	n := identityRevokeUserSessions(userID, "", reason)
	if n == 0 {
		return
	}
	var u db.User
	db.GormDB.Select("id", "username").First(&u, userID)
	actorID := 0
	if userID <= math.MaxInt {
		actorID = int(userID)
	}
	logAudit(actorID, u.Username, "SESSION_REVOKED", "User:"+u.Username, "Success", strconv.FormatInt(n, 10)+" session(s) revoked: "+reason)
}

type sessionView struct {
	ID         string    `json:"id"`
	UserAgent  string    `json:"user_agent"`
	IP         string    `json:"ip"`
	AuthMethod string    `json:"auth_method"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Current    bool      `json:"current"`
}

// handleGETUserSessions lists the caller's own live sessions.
func handleGETUserSessions() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return identityError(c, http.StatusUnauthorized, "Authentication required", "")
		}
		var rows []UserSession
		if err := db.GormDB.Where("user_id = ? AND revoked_at IS NULL AND expires_at > ?", claims.ID, time.Now()).
			Order("last_used_at DESC").Limit(maxSessionList).Find(&rows).Error; err != nil {
			return identityError(c, http.StatusInternalServerError, "Failed to load sessions", "")
		}
		views := make([]sessionView, 0, len(rows))
		for _, s := range rows {
			views = append(views, sessionView{
				ID: s.ID, UserAgent: s.UserAgent, IP: s.IP, AuthMethod: s.AuthMethod,
				CreatedAt: s.CreatedAt, LastUsedAt: s.LastUsedAt, ExpiresAt: s.ExpiresAt,
				Current: s.ID == claims.SessionID,
			})
		}
		return c.JSON(http.StatusOK, views)
	}
}

// handleDELETEUserSession revokes one of the caller's own sessions. Another
// user's session id is reported as not found.
func handleDELETEUserSession() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return identityError(c, http.StatusUnauthorized, "Authentication required", "")
		}
		sid := c.Param("id")
		if !sessionIDPattern.MatchString(sid) {
			return identityError(c, http.StatusBadRequest, "Invalid session id", "")
		}
		var s UserSession
		if err := db.GormDB.Select("id").Where("id = ? AND user_id = ? AND revoked_at IS NULL", sid, claims.ID).First(&s).Error; err != nil {
			return identityError(c, http.StatusNotFound, "Session not found", "")
		}
		identityRevokeSession(sid, "user_revoked")
		logAudit(claims.ID, claims.Username, "SESSION_REVOKED", "Session:"+identityShortID(sid), "Success", "User revoked a session")
		return c.JSON(http.StatusOK, map[string]string{"message": "Session revoked"})
	}
}

// handleDELETEUserSessions signs the caller out everywhere else.
func handleDELETEUserSessions() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return identityError(c, http.StatusUnauthorized, "Authentication required", "")
		}
		n := identityRevokeUserSessions(uint(claims.ID), claims.SessionID, "user_revoked_all")
		logAudit(claims.ID, claims.Username, "SESSION_REVOKED", "User:"+claims.Username, "Success", "User revoked all other sessions ("+strconv.FormatInt(n, 10)+")")
		return c.JSON(http.StatusOK, map[string]int64{"revoked": n})
	}
}

// handlePOSTUserLogout ends the caller's current session on the server so a
// copied token stops working the moment the user signs out.
func handlePOSTUserLogout() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return identityError(c, http.StatusUnauthorized, "Authentication required", "")
		}
		if claims.SessionID != "" && identityRevokeSession(claims.SessionID, "logout") {
			logAudit(claims.ID, claims.Username, "SESSION_REVOKED", "Session:"+identityShortID(claims.SessionID), "Success", "User signed out")
		}
		return c.NoContent(http.StatusNoContent)
	}
}
