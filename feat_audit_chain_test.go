package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"lighthouse/alerts"
	"lighthouse/db"
)

func setupAuditTestDB(t *testing.T) {
	t.Helper()
	require.NoError(t, db.InitDB(":memory:"))
	initSecretKey()
	db.OnAuditLogged = nil
}

func seedAuditUsers(t *testing.T) (admin *db.User, staff *db.User) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("CurrentPass123!"), bcrypt.MinCost)
	require.NoError(t, err)
	admin = &db.User{
		Username: "auditadmin", Email: "auditadmin@test", Password: string(hash),
		IsAdmin: true, IsActive: true, PasswordChanged: true, PasswordVersion: 1,
		AllowedContainers: ".*",
	}
	staff = &db.User{
		Username: "auditstaff", Email: "auditstaff@test", Password: string(hash),
		IsAdmin: false, IsActive: true, PasswordChanged: true, PasswordVersion: 1,
		IsRestrictedAccess: true, AllowedContainers: "^web-.*",
		CanCreateDeployments: true, CanEditDeployments: true, CanDeleteDeployments: true,
	}
	require.NoError(t, db.GormDB.Create(admin).Error)
	require.NoError(t, db.GormDB.Create(staff).Error)
	return admin, staff
}

func TestAuditHashChain_WriteVerifyTamperAndPrune(t *testing.T) {
	setupAuditTestDB(t)

	// Legacy pre-feature rows have empty Hash; the chain begins at "genesis".
	legacy := db.AuditLog{
		Username: "legacy", Action: "LOGIN", Resource: "Auth", Status: "Success",
		Message: "legacy row", Timestamp: time.Now().UTC().Add(-450 * 24 * time.Hour),
	}
	require.NoError(t, db.GormDB.Create(&legacy).Error)

	// Concurrent writes stay strictly chained under mutex.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			logAudit(1, "admin", auditActionLogin, "Auth", "Success", "entry "+strconv.Itoa(idx))
		}(i)
	}
	wg.Wait()

	res, err := verifyAuditChain()
	require.NoError(t, err)
	assert.True(t, res.Valid)
	assert.Equal(t, 12, res.Checked)
	assert.Equal(t, 1, res.LegacySkipped)

	var rows []db.AuditLog
	require.NoError(t, db.GormDB.Order("id ASC").Find(&rows).Error)
	require.Len(t, rows, 13)
	assert.Equal(t, auditGenesisHash, rows[1].PrevHash)
	for i := 2; i < len(rows); i++ {
		assert.Equal(t, rows[i-1].Hash, rows[i].PrevHash)
	}

	t.Run("tamper: modifying a field breaks verification at that row", func(t *testing.T) {
		targetID := rows[5].ID
		origMsg := rows[5].Message
		require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("id = ?", targetID).Update("message", "tampered!").Error)
		bad, err := verifyAuditChain()
		require.NoError(t, err)
		assert.False(t, bad.Valid)
		assert.Equal(t, targetID, bad.FirstBrokenID)

		// Restore so subsequent subtests run cleanly.
		require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("id = ?", targetID).Update("message", origMsg).Error)
		okRes, err := verifyAuditChain()
		require.NoError(t, err)
		assert.True(t, okRes.Valid)
	})

	t.Run("tamper: deleting a middle row breaks verification at the successor", func(t *testing.T) {
		setupAuditTestDB(t)
		for i := 0; i < 4; i++ {
			logAudit(1, "admin", auditActionCreateUser, "User:u"+strconv.Itoa(i), "Success", "ok")
		}
		var all []db.AuditLog
		require.NoError(t, db.GormDB.Order("id ASC").Find(&all).Error)
		require.NoError(t, db.GormDB.Delete(&db.AuditLog{}, all[1].ID).Error)

		bad, err := verifyAuditChain()
		require.NoError(t, err)
		assert.False(t, bad.Valid)
		assert.Equal(t, all[2].ID, bad.FirstBrokenID)
	})

	t.Run("tamper: inserting an unhashed row after chain started fails verification", func(t *testing.T) {
		setupAuditTestDB(t)
		logAudit(1, "admin", auditActionLogin, "Auth", "Success", "one")
		require.NoError(t, db.GormDB.Create(&db.AuditLog{
			Username: "attacker", Action: "LOGIN", Resource: "Auth", Status: "Success",
		}).Error)
		bad, err := verifyAuditChain()
		require.NoError(t, err)
		assert.False(t, bad.Valid)
	})

	t.Run("retention prune writes signed checkpoint and preserves verification", func(t *testing.T) {
		setupAuditTestDB(t)
		oldTime := time.Now().UTC().AddDate(0, 0, -450).Truncate(time.Microsecond)
		recentTime := time.Now().UTC().AddDate(0, 0, -5).Truncate(time.Microsecond)
		for i := 0; i < 3; i++ {
			require.NoError(t, writeAuditEntry(&db.AuditLog{
				UserID: 1, Username: "admin", Action: auditActionLogin, Resource: "Auth",
				Status: "Success", Message: "old", Timestamp: oldTime.Add(time.Duration(i) * time.Second),
			}))
		}
		for i := 0; i < 2; i++ {
			require.NoError(t, writeAuditEntry(&db.AuditLog{
				UserID: 1, Username: "admin", Action: auditActionLogin, Resource: "Auth",
				Status: "Success", Message: "recent", Timestamp: recentTime.Add(time.Duration(i) * time.Second),
			}))
		}

		// pruneOldStats must NOT delete audit logs.
		pruneOldStats()
		var countBefore int64
		db.GormDB.Model(&db.AuditLog{}).Count(&countBefore)
		assert.Equal(t, int64(5), countBefore)

		cutoff := time.Now().UTC().AddDate(0, 0, -400)
		pruned, err := pruneAuditLogsBefore(cutoff)
		require.NoError(t, err)
		assert.Equal(t, int64(3), pruned)

		vRes, err := verifyAuditChain()
		require.NoError(t, err)
		assert.True(t, vRes.Valid, vRes.Reason)
		assert.NotEmpty(t, vRes.CheckpointHash)
		assert.Equal(t, 3, vRes.Checked) // 2 recent + 1 checkpoint

		// Tampering with checkpoint details fails signature verification.
		require.NoError(t, db.GormDB.Model(&db.AuditLog{}).
			Where("action = ?", auditActionAuditPruneCheckpoint).
			Update("details", `{"pruned_up_to_id":1,"pruned_up_to_hash":"fake","signature":"bad"}`).Error)
		badRes, err := verifyAuditChain()
		require.NoError(t, err)
		assert.False(t, badRes.Valid)
	})
}

func TestAuditS13_MissingCoverageRealHandlers(t *testing.T) {
	setupAuditTestDB(t)
	admin, staff := seedAuditUsers(t)
	cli := newSettingsClient(t)
	alertMgr := alerts.NewAlertManager(cli)

	e := echo.New()

	runAuthed := func(method, target, body, contentType, reqID string, u *db.User, h echo.HandlerFunc, params ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if contentType != "" {
			req.Header.Set(echo.HeaderContentType, contentType)
		}
		if reqID != "" {
			req.Header.Set("X-Request-ID", reqID)
		}
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		if len(params) >= 2 {
			c.SetParamNames(params[0])
			c.SetParamValues(params[1])
		}
		if u != nil {
			mockUserContext(c, u.ID, u.IsAdmin)
			if cl := claimsFromContext(c); cl != nil {
				cl.Username = u.Username
				cl.CanCreateDeployments = u.CanCreateDeployments
				cl.CanEditDeployments = u.CanEditDeployments
				cl.CanDeleteDeployments = u.CanDeleteDeployments
			}
		}
		mw := auditRequestIDMiddleware()(h)
		require.NoError(t, mw(c))
		return rec
	}

	// Self password change (failure)
	fBad := url.Values{"current_password": {"wrong"}, "password": {"NewStrongPass123!"}}
	rec := runAuthed(http.MethodPost, "/api/user/change-password", fBad.Encode(), echo.MIMEApplicationForm, "req-pwd-1", staff, handlePOSTUserChangePassword())
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// Self password change (success)
	fGood := url.Values{"current_password": {"CurrentPass123!"}, "password": {"NewStrongPass123!"}}
	rec = runAuthed(http.MethodPost, "/api/user/change-password", fGood.Encode(), echo.MIMEApplicationForm, "req-pwd-2", staff, handlePOSTUserChangePassword())
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "req-pwd-2", rec.Header().Get("X-Request-ID"))

	var pwdRows []db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", auditActionPasswordChanged).Order("id ASC").Find(&pwdRows).Error)
	require.Len(t, pwdRows, 2)
	assert.Equal(t, "Failed", pwdRows[0].Status)
	assert.Equal(t, "Success", pwdRows[1].Status)
	assert.Equal(t, "req-pwd-2", pwdRows[1].RequestID)
	assert.Equal(t, auditCatAuth, pwdRows[1].Category)

	// 2. Team CRUD
	teamForm := url.Values{"name": {"ops-team"}, "description": {"Ops"}, "can_start": {"true"}}
	rec = runAuthed(http.MethodPost, "/api/admin/teams", teamForm.Encode(), echo.MIMEApplicationForm, "req-team-1", admin, handlePOSTTeams())
	assert.Equal(t, http.StatusCreated, rec.Code)
	var team db.Team
	require.NoError(t, db.GormDB.Where("name = ?", "ops-team").First(&team).Error)

	teamUpdate := url.Values{"name": {"ops-team-v2"}, "can_stop": {"true"}}
	rec = runAuthed(http.MethodPut, "/api/admin/teams/1", teamUpdate.Encode(), echo.MIMEApplicationForm, "req-team-2", admin, handlePUTTeamsId(), "id", strconv.Itoa(int(team.ID)))
	assert.Equal(t, http.StatusOK, rec.Code)

	rec = runAuthed(http.MethodDelete, "/api/admin/teams/1", "", "", "req-team-3", admin, handleDELETETeamsId(), "id", strconv.Itoa(int(team.ID)))
	assert.Equal(t, http.StatusOK, rec.Code)

	for _, act := range []string{auditActionTeamCreate, auditActionTeamUpdate, auditActionTeamDelete} {
		var row db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", act).First(&row).Error, act)
		assert.Equal(t, auditCatAccess, row.Category)
	}

	// 3. RoleTemplate CRUD
	rec = runAuthed(http.MethodPost, "/api/admin/role_templates", `{"name":"Deployer","can_start":true}`, echo.MIMEApplicationJSON, "req-rt-1", admin, handlePOSTRoleTemplates())
	assert.Equal(t, http.StatusCreated, rec.Code)
	var rt db.RoleTemplate
	require.NoError(t, db.GormDB.Where("name = ?", "Deployer").First(&rt).Error)

	rec = runAuthed(http.MethodDelete, "/api/admin/role_templates/1", "", "", "req-rt-2", admin, handleDELETERoleTemplatesId(), "id", strconv.Itoa(int(rt.ID)))
	assert.Equal(t, http.StatusOK, rec.Code)

	var rtCreate, rtDel db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", auditActionRoleTemplateCreate).First(&rtCreate).Error)
	require.NoError(t, db.GormDB.Where("action = ?", auditActionRoleTemplateDelete).First(&rtDel).Error)
	assert.Equal(t, "RoleTemplate:Deployer", rtDel.Resource)

	// 4. GitOps project CRUD + sync
	rec = runAuthed(http.MethodPost, "/api/gitops/projects", `{"name":"web-app","source_type":"inline","compose_content":"services:\n  web:\n    image: nginx"}`, echo.MIMEApplicationJSON, "req-git-1", staff, handlePOSTGitopsProjects())
	assert.Equal(t, http.StatusOK, rec.Code)
	var proj db.GitProject
	require.NoError(t, db.GormDB.Where("name = ?", "web-app").First(&proj).Error)

	pidStr := strconv.Itoa(proj.ID)
	rec = runAuthed(http.MethodPut, "/api/gitops/projects/"+pidStr, `{"name":"web-app","compose_content":"services:\n  web:\n    image: nginx:alpine"}`, echo.MIMEApplicationJSON, "req-git-2", staff, handlePUTGitopsProjectsId(), "id", pidStr)
	assert.Equal(t, http.StatusOK, rec.Code)

	rec = runAuthed(http.MethodPost, "/api/gitops/projects/"+pidStr+"/sync", "", "", "req-git-3", staff, handlePOSTGitopsProjectsIdSync(), "id", pidStr)
	assert.Equal(t, http.StatusOK, rec.Code)

	rec = runAuthed(http.MethodDelete, "/api/gitops/projects/"+pidStr, "", "", "req-git-4", staff, handleDELETEGitopsProjectsId(), "id", pidStr)
	assert.Equal(t, http.StatusOK, rec.Code)

	for _, act := range []string{auditActionGitOpsCreate, auditActionGitOpsUpdate, auditActionGitOpsSync, auditActionGitOpsDelete} {
		var row db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", act).First(&row).Error, act)
		assert.Equal(t, auditCatGitOps, row.Category)
	}

	// 5. Alert rule toggle + history wipe
	var rule alerts.AlertRule
	require.NoError(t, db.GormDB.First(&rule).Error)
	ridStr := strconv.Itoa(int(rule.ID))
	rec = runAuthed(http.MethodPut, "/api/admin/alerts/rules/"+ridStr+"/toggle", "enabled=false", echo.MIMEApplicationForm, "req-al-1", admin, handlePUTAlertsRulesIdToggle(alertMgr), "id", ridStr)
	assert.Equal(t, http.StatusOK, rec.Code)

	rec = runAuthed(http.MethodDelete, "/api/admin/alerts/history", "", "", "req-al-2", admin, handleDELETEAlertsHistory())
	assert.Equal(t, http.StatusOK, rec.Code)

	var toggleRow, wipeRow db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", auditActionToggleAlertRule).First(&toggleRow).Error)
	require.NoError(t, db.GormDB.Where("action = ?", auditActionWipeAlertHistory).First(&wipeRow).Error)
	assert.Equal(t, auditCatAlerts, toggleRow.Category)
	assert.Equal(t, auditCatAlerts, wipeRow.Category)

	// 6. Settings change diff: non-secret old->new, secret only "changed"
	rec = runAuthed(http.MethodPut, "/api/admin/settings",
		`{"metrics_retention_days":90,"smtp_host":"smtp.example.com","smtp_port":587,"smtp_pass":"super-secret-value","slack_webhook_url":"https://hooks.slack.com/services/T0/B0/SECRET"}`,
		echo.MIMEApplicationJSON, "req-set-1", admin, handlePUTSettings(cli))
	assert.Equal(t, http.StatusOK, rec.Code)

	var setRow db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", auditActionUpdateSettings).First(&setRow).Error)
	assert.Contains(t, setRow.Message, "metrics_retention_days (30 -> 90)")
	assert.Contains(t, setRow.Message, "smtp_host ( -> smtp.example.com)")
	assert.Contains(t, setRow.Message, "smtp_pass (changed)")
	assert.Contains(t, setRow.Message, "slack_webhook_url (changed)")
	assert.NotContains(t, setRow.Message, "super-secret-value")
	assert.NotContains(t, setRow.Message, "hooks.slack.com")
	assert.NotContains(t, setRow.Details, "super-secret-value")
	assert.NotContains(t, setRow.Details, "hooks.slack.com")

	var diffMap map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(setRow.Details), &diffMap))
	assert.Equal(t, "changed", diffMap["smtp_pass"])
	assert.Equal(t, "changed", diffMap["slack_webhook_url"])

	// Whole chain stays verifiable across all emitted events.
	vRes, err := verifyAuditChain()
	require.NoError(t, err)
	assert.True(t, vRes.Valid, vRes.Reason)
}

func TestAuditQuery_PaginationFiltersExportAndAuthz(t *testing.T) {
	setupAuditTestDB(t)
	admin, staff := seedAuditUsers(t)

	// Seed 5 entries across categories, users, and CSV-injection payloads.
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	entries := []db.AuditLog{
		{UserID: admin.ID, Username: admin.Username, ActorType: auditActorUser, Category: auditCatAuth, Action: auditActionLogin, Resource: "Auth", Status: "Success", Message: "ok1", Timestamp: base},
		{UserID: staff.ID, Username: staff.Username, ActorType: auditActorPAT, Category: auditCatContainer, Action: auditActionContainerStart, Resource: "Container:web-1", Status: "Success", Message: "=cmd|' /C calc'!A0", Timestamp: base.Add(1 * time.Minute)},
		{UserID: staff.ID, Username: staff.Username, ActorType: auditActorPAT, Category: auditCatContainer, Action: auditActionContainerStop, Resource: "Container:web-2", Status: "Failed", Message: "+1+1", Timestamp: base.Add(2 * time.Minute)},
		{UserID: admin.ID, Username: admin.Username, ActorType: auditActorUser, Category: auditCatSettings, Action: auditActionUpdateSettings, Resource: "GlobalSettings", Status: "Success", Message: "-danger", Timestamp: base.Add(3 * time.Minute)},
		{UserID: admin.ID, Username: admin.Username, ActorType: auditActorAgent, Category: auditCatShell, Action: auditActionShellOpen, Resource: "Container:db-1", Status: "Success", Message: "@SUM(1,1)", Timestamp: base.Add(4 * time.Minute)},
	}
	for i := range entries {
		require.NoError(t, writeAuditEntry(&entries[i]))
	}

	e := echo.New()
	adminTok := issueTestAccessToken(t, &UserClaims{ID: int(admin.ID), Username: admin.Username, IsAdmin: true, PasswordVersion: 1, PasswordChanged: true})
	staffTok := issueTestAccessToken(t, &UserClaims{ID: int(staff.ID), Username: staff.Username, IsAdmin: false, PasswordVersion: 1, PasswordChanged: true})

	callAuditRoute := func(tok, method, target string, h echo.HandlerFunc) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		if tok != "" {
			uid, isAdm := int(staff.ID), false
			uname := staff.Username
			if tok == adminTok {
				uid, isAdm, uname = int(admin.ID), true, admin.Username
			}
			mockUserContext(c, uint(uid), isAdm)
			claimsFromContext(c).Username = uname
		}
		require.NoError(t, h(c))
		return rec
	}

	// Admin-only enforcement on new endpoints
	for _, tc := range []struct {
		name string
		h    echo.HandlerFunc
		path string
	}{
		{"verify", handleGETAuditVerify(), "/api/admin/audit/verify"},
		{"export", handleGETAuditExport(), "/api/admin/audit/export"},
		{"get settings", handleGETAuditSettings(), "/api/admin/audit/settings"},
		{"put settings", handlePUTAuditSettings(), "/api/admin/audit/settings"},
	} {
		assert.Equal(t, http.StatusUnauthorized, callAuditRoute("", http.MethodGet, tc.path, tc.h).Code, tc.name+" unauth")
		assert.Equal(t, http.StatusForbidden, callAuditRoute(staffTok, http.MethodGet, tc.path, tc.h).Code, tc.name+" non-admin")
	}

	// Legacy shape without filter/cursor params
	recLegacy := callAuditRoute(adminTok, http.MethodGet, "/api/admin/audit", handleGETAudit())
	assert.Equal(t, http.StatusOK, recLegacy.Code)
	var legacyArr []map[string]interface{}
	require.NoError(t, json.Unmarshal(recLegacy.Body.Bytes(), &legacyArr))
	assert.Len(t, legacyArr, 5)

	// Cursor pagination: limit=2 across 5 entries -> 2 + 2 + 1
	recP1 := callAuditRoute(adminTok, http.MethodGet, "/api/admin/audit?limit=2", handleGETAudit())
	assert.Equal(t, http.StatusOK, recP1.Code)
	var p1 struct {
		Items      []map[string]interface{} `json:"items"`
		NextCursor uint                     `json:"next_cursor"`
		HasMore    bool                     `json:"has_more"`
	}
	require.NoError(t, json.Unmarshal(recP1.Body.Bytes(), &p1))
	assert.Len(t, p1.Items, 2)
	assert.True(t, p1.HasMore)
	assert.NotZero(t, p1.NextCursor)

	recP2 := callAuditRoute(adminTok, http.MethodGet, "/api/admin/audit?limit=2&cursor="+strconv.Itoa(int(p1.NextCursor)), handleGETAudit())
	var p2 struct {
		Items      []map[string]interface{} `json:"items"`
		NextCursor uint                     `json:"next_cursor"`
		HasMore    bool                     `json:"has_more"`
	}
	require.NoError(t, json.Unmarshal(recP2.Body.Bytes(), &p2))
	assert.Len(t, p2.Items, 2)
	assert.True(t, p2.HasMore)

	recP3 := callAuditRoute(adminTok, http.MethodGet, "/api/admin/audit?limit=2&cursor="+strconv.Itoa(int(p2.NextCursor)), handleGETAudit())
	var p3 struct {
		Items      []map[string]interface{} `json:"items"`
		NextCursor uint                     `json:"next_cursor"`
		HasMore    bool                     `json:"has_more"`
	}
	require.NoError(t, json.Unmarshal(recP3.Body.Bytes(), &p3))
	assert.Len(t, p3.Items, 1)
	assert.False(t, p3.HasMore)

	// Server-side filters: category + resource contains + actor_type + status
	recFilt := callAuditRoute(adminTok, http.MethodGet, "/api/admin/audit?category=container&resource=web-&actor_type=pat&status=failed", handleGETAudit())
	var fRes struct {
		Items []map[string]interface{} `json:"items"`
	}
	require.NoError(t, json.Unmarshal(recFilt.Body.Bytes(), &fRes))
	require.Len(t, fRes.Items, 1)
	assert.Equal(t, "Container:web-2", fRes.Items[0]["resource"])

	// CSV export & formula injection neutralization + AUDIT_EXPORT audit entry
	recCSV := callAuditRoute(adminTok, http.MethodGet, "/api/admin/audit/export?format=csv", handleGETAuditExport())
	assert.Equal(t, http.StatusOK, recCSV.Code)
	csvRows, err := csv.NewReader(bytes.NewReader(recCSV.Body.Bytes())).ReadAll()
	require.NoError(t, err)
	require.Len(t, csvRows, 6) // header + 5 rows
	joinedCSV := recCSV.Body.String()
	assert.Contains(t, joinedCSV, "'=cmd|")
	assert.Contains(t, joinedCSV, "'+1+1")
	assert.Contains(t, joinedCSV, "'-danger")
	assert.Contains(t, joinedCSV, "'@SUM(1,1)")

	var exportAudit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", auditActionAuditExport).First(&exportAudit).Error)

	// JSON export
	recJSON := callAuditRoute(adminTok, http.MethodGet, "/api/admin/audit/export?format=json&category=shell", handleGETAuditExport())
	assert.Equal(t, http.StatusOK, recJSON.Code)
	var exportedJSON []map[string]interface{}
	require.NoError(t, json.Unmarshal(recJSON.Body.Bytes(), &exportedJSON))
	require.Len(t, exportedJSON, 1)
	assert.Equal(t, "Container:db-1", exportedJSON[0]["resource"])

	// Verify endpoint
	recVer := callAuditRoute(adminTok, http.MethodGet, "/api/admin/audit/verify", handleGETAuditVerify())
	assert.Equal(t, http.StatusOK, recVer.Code)
	var verRes auditVerifyResult
	require.NoError(t, json.Unmarshal(recVer.Body.Bytes(), &verRes))
	assert.True(t, verRes.Valid)
}

func TestAuditForwarding_WebhookSyslogAndSSRF(t *testing.T) {
	setupAuditTestDB(t)

	// SSRF guard blocks loopback & metadata when auditSkipSSRFCheck is false.
	auditSkipSSRFCheck = false
	assert.False(t, isAuditAllowedWebhookURL("http://127.0.0.1:8080/hook"))
	assert.False(t, isAuditAllowedWebhookURL("http://169.254.169.254/latest/meta-data"))
	_, _, err := validateAuditSyslogAddr("udp://127.0.0.1:514")
	assert.Error(t, err)

	// Enable loopback for local test servers.
	prevSkip := auditSkipSSRFCheck
	auditSkipSSRFCheck = true
	t.Cleanup(func() { auditSkipSSRFCheck = prevSkip })

	var hookBody []byte
	var hookMu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hookMu.Lock()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		hookBody = buf.Bytes()
		hookMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()

	require.NoError(t, SetFeatureSecret(settingAuditWebhookURL, srv.URL))
	require.NoError(t, SetFeatureSetting(settingAuditSyslogAddr, "udp://"+pc.LocalAddr().String()))

	entry := db.AuditLog{
		UserID: 1, Username: "alice", ActorType: auditActorUser,
		Category: auditCatAuth, Action: auditActionLogin, Resource: "Auth",
		Status: "Success", Message: "logged in", RequestID: "req-fwd-1",
		Timestamp: time.Now().UTC(),
	}
	forwardAuditEntry(entry)

	hookMu.Lock()
	assert.Contains(t, string(hookBody), `"action":"LOGIN"`)
	hookMu.Unlock()

	buf := make([]byte, 2048)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, readErr := pc.ReadFrom(buf)
	require.NoError(t, readErr)
	syslogLine := string(buf[:n])
	assert.Contains(t, syslogLine, "<134>1 ")
	assert.Contains(t, syslogLine, "lighthouse - LOGIN -")
	assert.Contains(t, syslogLine, "actor=alice(user)")
}
