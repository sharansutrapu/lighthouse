package main

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	"lighthouse/db"
)

const maxAdminStatusIDs = 100

// handleDELETEAdminUserSessions signs a user out everywhere. With
// include_tokens=true it also revokes their personal access tokens, the
// complete answer to a suspected account compromise.
func handleDELETEAdminUserSessions() echo.HandlerFunc {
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
			return identityError(c, http.StatusNotFound, "User not found", "")
		}
		revoked := identityRevokeUserSessions(target.ID, "", "admin_revoked")
		logAudit(admin.ID, admin.Username, "SESSION_REVOKED", "User:"+target.Username, "Success",
			"Administrator revoked all sessions ("+strconv.FormatInt(revoked, 10)+")")

		resp := map[string]int64{"revoked_sessions": revoked}
		if c.QueryParam("include_tokens") == "true" {
			res := db.GormDB.Where("user_id = ?", target.ID).Delete(&db.ApiToken{})
			if res.Error != nil {
				return identityError(c, http.StatusInternalServerError, "Failed to revoke access tokens", "")
			}
			resp["revoked_tokens"] = res.RowsAffected
			logAudit(admin.ID, admin.Username, "PAT_REVOKED", "User:"+target.Username, "Success",
				"Administrator revoked all personal access tokens ("+strconv.FormatInt(res.RowsAffected, 10)+")")
		}
		return c.JSON(http.StatusOK, resp)
	}
}

// handlePOSTAdminUserUnlock clears the sign-in lockout of a user's account.
func handlePOSTAdminUserUnlock() echo.HandlerFunc {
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
			return identityError(c, http.StatusNotFound, "User not found", "")
		}
		clearAccountFailures(lockoutKeyFor(target.Username))
		logAudit(admin.ID, admin.Username, "ACCOUNT_UNLOCKED", "User:"+target.Username, "Success", "Administrator cleared the sign-in lockout")
		return c.JSON(http.StatusOK, map[string]string{"message": "Account unlocked"})
	}
}

type identityUserStatus struct {
	ID             uint       `json:"id"`
	MFAEnabled     bool       `json:"mfa_enabled"`
	ActiveSessions int64      `json:"active_sessions"`
	HasPassword    bool       `json:"has_password"`
	SSOLinked      bool       `json:"sso_linked"`
	LockedUntil    *time.Time `json:"locked_until"`
}

// handleGETAdminIdentityUsers reports MFA, session, SSO and lockout state for
// the requested user ids (at most maxAdminStatusIDs), so the admin user list can
// show it next to each account.
func handleGETAdminIdentityUsers() echo.HandlerFunc {
	return func(c echo.Context) error {
		if identityRequireAdmin(c) == nil {
			return nil
		}
		var ids []uint
		for _, part := range strings.Split(c.QueryParam("ids"), ",") {
			if part = strings.TrimSpace(part); part == "" {
				continue
			}
			id, ok := parseUintParam(part)
			if !ok || len(ids) >= maxAdminStatusIDs {
				return identityError(c, http.StatusBadRequest, "ids must be a comma-separated list of at most "+strconv.Itoa(maxAdminStatusIDs)+" user ids", "")
			}
			ids = append(ids, id)
		}
		out := []identityUserStatus{}
		if len(ids) == 0 {
			return c.JSON(http.StatusOK, out)
		}

		var users []db.User
		if err := db.GormDB.Select("id", "username", "password").Where("id IN ?", ids).Find(&users).Error; err != nil {
			return identityError(c, http.StatusInternalServerError, "Failed to load users", "")
		}
		mfaOn := map[uint]bool{}
		var mfaRows []UserMFA
		db.GormDB.Select("user_id").Where("user_id IN ? AND enabled = ?", ids, true).Find(&mfaRows)
		for _, m := range mfaRows {
			mfaOn[m.UserID] = true
		}
		sessionCount := map[uint]int64{}
		var counts []struct {
			UserID uint
			N      int64
		}
		db.GormDB.Model(&UserSession{}).Select("user_id, COUNT(*) AS n").
			Where("user_id IN ? AND revoked_at IS NULL AND expires_at > ?", ids, time.Now()).Group("user_id").Scan(&counts)
		for _, row := range counts {
			sessionCount[row.UserID] = row.N
		}
		linked := map[uint]bool{}
		var links []UserIdentity
		db.GormDB.Select("user_id").Where("user_id IN ?", ids).Find(&links)
		for _, l := range links {
			linked[l.UserID] = true
		}

		now := time.Now()
		for _, u := range users {
			st := identityUserStatus{
				ID: u.ID, MFAEnabled: mfaOn[u.ID], ActiveSessions: sessionCount[u.ID],
				HasPassword: u.Password != "", SSOLinked: linked[u.ID],
			}
			if remaining := accountLockRemaining(lockoutKeyFor(u.Username), now); remaining > 0 {
				until := now.Add(remaining)
				st.LockedUntil = &until
			}
			out = append(out, st)
		}
		return c.JSON(http.StatusOK, out)
	}
}
