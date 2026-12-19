package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureRoutes(registerUpdatesFeatureRoutes)
	RegisterFeatureMCP(registerUpdatesMCP)
}

func registerUpdatesFeatureRoutes(r *echo.Group, cli *client.Client) {
	r.POST("/updates/check", handlePOSTCheckUpdates(cli))
	r.GET("/updates/candidates", handleGETUpdateCandidates())
	r.GET("/updates/policies", handleGETUpdatePolicies())
	r.POST("/updates/policies", handlePOSTUpdatePolicy())
	r.PUT("/updates/policies/:id", handlePUTUpdatePolicy())
	r.DELETE("/updates/policies/:id", handleDELETEUpdatePolicy())
	r.GET("/updates/approvals", handleGETUpdateApprovals())
	r.POST("/updates/approvals", handlePOSTRequestUpdateApproval())
	r.POST("/updates/approvals/:id/approve", handlePOSTApproveUpdate(cli))
	r.POST("/updates/approvals/:id/deny", handlePOSTDenyUpdate())
	r.GET("/updates/runs", handleGETUpdateRuns())
	r.POST("/updates/rollback", handlePOSTUpdateRollback(cli))
}

const updatesDecisionNoteMax = 400 // matches the size of UpdateApproval.DecisionNote

// updatesDecisionNote trims a reviewer note to the column width, ellipsis
// included, so it can never overflow a varchar(400) on PostgreSQL.
func updatesDecisionNote(raw string) string {
	note := strings.TrimSpace(raw)
	runes := []rune(note)
	if len(runes) <= updatesDecisionNoteMax {
		return note
	}
	return string(runes[:updatesDecisionNoteMax-1]) + "…"
}

func updatesClaims(c echo.Context) (*UserClaims, bool) {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		return nil, false
	}
	fresh := *claims
	if err := refreshClaimsFromDBOpts(&fresh, false); err != nil {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Account is not active"})
		return nil, false
	}
	return &fresh, true
}

func updatesRequireAdmin(c echo.Context) (*UserClaims, bool) {
	claims, ok := updatesClaims(c)
	if !ok {
		return nil, false
	}
	if !claims.IsAdmin {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Admin permission required"})
		return nil, false
	}
	return claims, true
}

// ─── Check & Candidates ──────────────────────────────────────────────────────

func handlePOSTCheckUpdates(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := updatesClaims(c)
		if !ok {
			return nil
		}
		var req struct {
			Subject string `json:"subject"`
			Remote  *bool  `json:"remote"`
		}
		_ = c.Bind(&req)
		remote := true
		if req.Remote != nil {
			remote = *req.Remote
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 45*time.Second)
		defer cancel()

		var views []updateCandidateView
		subject := strings.TrimSpace(req.Subject)
		// A full check queries every registry; repeated clicks reuse the result
		// of the one that just ran instead of hammering them.
		if remote && subject == "" && !updatesClaimFullCheck(updatesNow()) {
			remote = false
		}
		if remote {
			eng := getSharedUpdatesEngine(cli)
			cands, err := eng.CheckSubject(ctx, subject, false)
			if err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed checking updates: " + err.Error()})
			}
			for _, cand := range cands {
				if claims.IsAdmin || (!isLightHouseSelfContainer(cand.Subject, cand.Image) && accessCanSee(claims, cand.Subject, cand.Image)) {
					views = append(views, toUpdateCandidateView(cand))
				}
			}
		} else {
			views = visibleUpdateCandidates(claims, "", 200)
		}

		if views == nil {
			views = []updateCandidateView{}
		}
		avail := 0
		for _, v := range views {
			if v.UpdateAvailable {
				avail++
			}
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"checked":           len(views),
			"updates_available": avail,
			"candidates":        views,
		})
	}
}

const updatesFullCheckGap = 30 * time.Second

var (
	updatesFullCheckMu   sync.Mutex
	updatesLastFullCheck time.Time
)

// updatesClaimFullCheck reports whether a full live check may start now.
func updatesClaimFullCheck(now time.Time) bool {
	updatesFullCheckMu.Lock()
	defer updatesFullCheckMu.Unlock()
	if now.Sub(updatesLastFullCheck) < updatesFullCheckGap {
		return false
	}
	updatesLastFullCheck = now
	return true
}

func visibleUpdateCandidates(claims *UserClaims, status string, limit int) []updateCandidateView {
	if db.GormDB == nil {
		return []updateCandidateView{}
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := db.GormDB.Model(&UpdateCandidate{}).Order("last_checked_at desc, subject asc").Limit(500)
	if status != "" {
		q = q.Where("status = ?", status)
	}
	var rows []UpdateCandidate
	if err := q.Find(&rows).Error; err != nil {
		return []updateCandidateView{}
	}
	views := make([]updateCandidateView, 0, len(rows))
	for _, r := range rows {
		if len(views) >= limit {
			break
		}
		if claims.IsAdmin || (!isLightHouseSelfContainer(r.Subject, r.Image) && accessCanSee(claims, r.Subject, r.Image)) {
			views = append(views, toUpdateCandidateView(r))
		}
	}
	return views
}

func handleGETUpdateCandidates() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := updatesClaims(c)
		if !ok {
			return nil
		}
		status := strings.TrimSpace(c.QueryParam("status"))
		limit := 200
		if n, ok := parseUintParam(c.QueryParam("limit")); ok && n > 0 && n <= 500 {
			limit = int(n)
		}
		return c.JSON(http.StatusOK, visibleUpdateCandidates(claims, status, limit))
	}
}

// ─── Policies (Admin only) ───────────────────────────────────────────────────

func handleGETUpdatePolicies() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := updatesRequireAdmin(c); !ok {
			return nil
		}
		var policies []UpdatePolicy
		if err := db.GormDB.Order("scope asc, subject asc").Find(&policies).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load update policies"})
		}
		if policies == nil {
			policies = []UpdatePolicy{}
		}
		return c.JSON(http.StatusOK, policies)
	}
}

type updatePolicyRequest struct {
	Scope                string `json:"scope"`
	Subject              string `json:"subject"`
	Mode                 string `json:"mode"`
	Window               string `json:"window"`
	CooldownHours        *int   `json:"cooldown_hours"`
	Pin                  string `json:"pin"`
	RequireScan          bool   `json:"require_scan"`
	HealthTimeoutSeconds int    `json:"health_timeout_seconds"`
}

func handlePOSTUpdatePolicy() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := updatesRequireAdmin(c)
		if !ok {
			return nil
		}
		var req updatePolicyRequest
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid policy payload"})
		}
		cooldown := updatesDefaultCooldownHours
		if req.CooldownHours != nil {
			cooldown = *req.CooldownHours
		}
		pol := UpdatePolicy{
			Scope:                req.Scope,
			Subject:              req.Subject,
			Mode:                 req.Mode,
			Window:               req.Window,
			CooldownHours:        cooldown,
			Pin:                  req.Pin,
			RequireScan:          req.RequireScan,
			HealthTimeoutSeconds: req.HealthTimeoutSeconds,
			OwnerUserID:          uint(claims.ID),
			CreatedBy:            claims.Username,
			CreatedAt:            updatesNow(),
			UpdatedAt:            updatesNow(),
		}
		if err := validateUpdatePolicy(&pol); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		wantReqScan := pol.RequireScan
		if err := db.GormDB.Create(&pol).Error; err != nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "A policy for that scope and subject already exists"})
		}
		if !wantReqScan {
			_ = db.GormDB.Model(&UpdatePolicy{}).Where("id = ?", pol.ID).Update("require_scan", false).Error
			pol.RequireScan = false
		}
		logAudit(claims.ID, claims.Username, "UPDATE_POLICY_CREATE", pol.Scope+":"+pol.Subject, "Success", "Mode "+pol.Mode)
		return c.JSON(http.StatusCreated, pol)
	}
}

func handlePUTUpdatePolicy() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := updatesRequireAdmin(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Policy not found"})
		}
		var existing UpdatePolicy
		if err := db.GormDB.First(&existing, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Policy not found"})
		}
		var req updatePolicyRequest
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid policy payload"})
		}
		if req.Scope != "" {
			existing.Scope = req.Scope
		}
		if req.Subject != "" {
			existing.Subject = req.Subject
		}
		if req.Mode != "" {
			existing.Mode = req.Mode
		}
		existing.Window = req.Window
		if req.CooldownHours != nil {
			existing.CooldownHours = *req.CooldownHours
		}
		if req.Pin != "" {
			existing.Pin = req.Pin
		}
		existing.RequireScan = req.RequireScan
		if req.HealthTimeoutSeconds > 0 {
			existing.HealthTimeoutSeconds = req.HealthTimeoutSeconds
		}
		existing.OwnerUserID = uint(claims.ID)
		existing.UpdatedAt = updatesNow()
		if err := validateUpdatePolicy(&existing); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		if err := db.GormDB.Save(&existing).Error; err != nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Failed updating policy"})
		}
		logAudit(claims.ID, claims.Username, "UPDATE_POLICY_UPDATE", existing.Scope+":"+existing.Subject, "Success", "Mode "+existing.Mode)
		return c.JSON(http.StatusOK, existing)
	}
}

func handleDELETEUpdatePolicy() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := updatesRequireAdmin(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Policy not found"})
		}
		var existing UpdatePolicy
		if err := db.GormDB.First(&existing, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Policy not found"})
		}
		if err := db.GormDB.Delete(&existing).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to delete policy"})
		}
		logAudit(claims.ID, claims.Username, "UPDATE_POLICY_DELETE", existing.Scope+":"+existing.Subject, "Success", "Deleted update policy")
		return c.JSON(http.StatusOK, map[string]string{"message": "Policy deleted"})
	}
}

// ─── Approvals (Admin only; self-approval rejected) ──────────────────────────

func handleGETUpdateApprovals() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := updatesRequireAdmin(c); !ok {
			return nil
		}
		var rows []UpdateApproval
		if err := db.GormDB.Order("CASE WHEN status = 'pending' THEN 0 ELSE 1 END asc, created_at desc, id desc").Limit(200).Find(&rows).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load approval queue"})
		}
		views := make([]updateApprovalView, 0, len(rows))
		for _, r := range rows {
			views = append(views, toUpdateApprovalView(r))
		}
		return c.JSON(http.StatusOK, views)
	}
}

func handlePOSTRequestUpdateApproval() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := updatesClaims(c)
		if !ok {
			return nil
		}
		var req struct {
			Subject string `json:"subject"`
			Note    string `json:"note"`
		}
		if err := c.Bind(&req); err != nil || strings.TrimSpace(req.Subject) == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "subject is required"})
		}
		subject := strings.TrimSpace(req.Subject)
		if !claims.IsAdmin && (isLightHouseSelfContainer(subject, "") || !accessCanSee(claims, subject, "")) {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Candidate not found"})
		}
		var cand UpdateCandidate
		if err := db.GormDB.Where("subject = ?", subject).First(&cand).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Update candidate not found"})
		}
		app := UpdateApproval{
			CandidateID:      cand.ID,
			Subject:          cand.Subject,
			NodeID:           cand.NodeID,
			StackName:        cand.StackName,
			Image:            cand.Image,
			CurrentDigest:    cand.CurrentDigest,
			NewDigest:        cand.NewDigest,
			SemverJump:       cand.SemverJump,
			ReleaseNotesURL:  cand.ReleaseNotesURL,
			GateAllowed:      cand.GateAllowed,
			GateDecisionJSON: cand.GateDecisionJSON,
			Status:           updatesApprovalPending,
			RequestedByID:    claims.ID,
			RequestedBy:      claims.Username,
			DecisionNote:     updatesDecisionNote(req.Note),
			CreatedAt:        updatesNow(),
		}
		if err := db.GormDB.Create(&app).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to create approval request"})
		}
		_ = db.GormDB.Model(&UpdateCandidate{}).Where("id = ?", cand.ID).Update("status", updatesCandPendingApproval).Error
		logAudit(claims.ID, claims.Username, "UPDATE_APPROVAL_REQUEST", "Container:"+cand.Subject, "Success", "Requested update approval")
		return c.JSON(http.StatusCreated, toUpdateApprovalView(app))
	}
}

func handlePOSTApproveUpdate(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := updatesRequireAdmin(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Approval request not found"})
		}
		var app UpdateApproval
		if err := db.GormDB.First(&app, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Approval request not found"})
		}
		if app.Status != updatesApprovalPending {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Approval request is already " + app.Status})
		}
		// Enforce separation of duties: the requester cannot approve their own update.
		if app.RequestedByID != 0 && app.RequestedByID == claims.ID {
			logAudit(claims.ID, claims.Username, "UPDATE_APPROVE", "Container:"+app.Subject, "Forbidden", "Self-approval rejected")
			return c.JSON(http.StatusForbidden, map[string]string{"error": "A different administrator must approve this update (self-approval is not allowed)."})
		}

		var req struct {
			Note       string `json:"note"`
			DryRun     bool   `json:"dry_run"`
			IgnoreGate bool   `json:"ignore_gate"`
			Force      bool   `json:"force"`
		}
		_ = c.Bind(&req)

		now := updatesNow()
		params := map[string]string{
			"container": app.Subject,
			"digest":    app.NewDigest,
			"trigger":   "approval",
		}
		if req.IgnoreGate {
			params["ignore_gate"] = "true"
		}

		report, opErr := RunOperation(c.Request().Context(), cli, ActorFromClaims(claims), updatesOpContainerUpdate, params, RunOptions{
			DryRun: req.DryRun,
			Force:  req.Force,
		})
		if req.DryRun {
			if report == nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": opErr.Error()})
			}
			return c.JSON(statusForReport(report, opErr), report)
		}

		status := updatesApprovalApplied
		if report == nil || report.Run.Status != RunSucceeded {
			status = updatesApprovalFailed
		}
		var runID uint
		if report != nil && report.Result.Data != nil {
			if rawID, ok := report.Result.Data["run_id"].(uint); ok {
				runID = rawID
			}
		}
		_ = db.GormDB.Model(&UpdateApproval{}).Where("id = ?", app.ID).Updates(map[string]interface{}{
			"status":        status,
			"decided_by_id": claims.ID,
			"decided_by":    claims.Username,
			"decision_note": updatesDecisionNote(req.Note),
			"decided_at":    &now,
			"run_id":        runID,
		}).Error
		_ = db.GormDB.First(&app, app.ID).Error
		logAudit(claims.ID, claims.Username, "UPDATE_APPROVE", "Container:"+app.Subject, status, "Approved update")

		if report == nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Update execution failed"})
		}
		return c.JSON(statusForReport(report, opErr), map[string]interface{}{
			"approval": toUpdateApprovalView(app),
			"report":   report,
		})
	}
}

func handlePOSTDenyUpdate() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := updatesRequireAdmin(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Approval request not found"})
		}
		var app UpdateApproval
		if err := db.GormDB.First(&app, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Approval request not found"})
		}
		if app.Status != updatesApprovalPending {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Approval request is already " + app.Status})
		}
		var req struct {
			Note string `json:"note"`
		}
		_ = c.Bind(&req)

		now := updatesNow()
		_ = db.GormDB.Model(&UpdateApproval{}).Where("id = ?", app.ID).Updates(map[string]interface{}{
			"status":        updatesApprovalDenied,
			"decided_by_id": claims.ID,
			"decided_by":    claims.Username,
			"decision_note": updatesDecisionNote(req.Note),
			"decided_at":    &now,
		}).Error
		if app.CandidateID > 0 {
			_ = db.GormDB.Model(&UpdateCandidate{}).Where("id = ?", app.CandidateID).Update("status", updatesCandDismissed).Error
		}
		_, _ = ResolveAttention(updatesAlertKeyPrefix+app.Subject, "Update approval denied by "+claims.Username)
		_ = db.GormDB.First(&app, app.ID).Error
		logAudit(claims.ID, claims.Username, "UPDATE_DENY", "Container:"+app.Subject, "Success", "Denied update")
		return c.JSON(http.StatusOK, toUpdateApprovalView(app))
	}
}

// ─── Runs & Rollback ─────────────────────────────────────────────────────────

func handleGETUpdateRuns() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := updatesClaims(c)
		if !ok {
			return nil
		}
		limit := 100
		if n, ok := parseUintParam(c.QueryParam("limit")); ok && n > 0 && n <= 200 {
			limit = int(n)
		}
		var rows []UpdateRun
		if err := db.GormDB.Order("started_at desc, id desc").Limit(500).Find(&rows).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load update runs"})
		}
		views := make([]updateRunView, 0, limit)
		for _, r := range rows {
			if len(views) >= limit {
				break
			}
			if claims.IsAdmin || (!isLightHouseSelfContainer(r.Subject, r.Image) && accessCanSee(claims, r.Subject, r.Image)) {
				views = append(views, toUpdateRunView(r))
			}
		}
		return c.JSON(http.StatusOK, views)
	}
}

func handlePOSTUpdateRollback(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := updatesClaims(c)
		if !ok {
			return nil
		}
		var req struct {
			RunID uint `json:"run_id"`
		}
		if err := c.Bind(&req); err != nil || req.RunID == 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "run_id is required"})
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 3*time.Minute)
		defer cancel()

		rbRun, status, err := updatesRollbackRun(ctx, cli, claims, req.RunID)
		if err != nil {
			if errors.Is(err, errEditInProgress) {
				status = http.StatusConflict
			}
			return c.JSON(status, map[string]string{"error": err.Error()})
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"status":  rbRun.Status,
			"message": rbRun.Message,
			"run":     toUpdateRunView(*rbRun),
		})
	}
}

// ─── MCP Tool ────────────────────────────────────────────────────────────────

func registerUpdatesMCP(s *server.MCPServer, _ *client.Client) {
	s.AddTool(mcp.NewTool("list_update_candidates",
		mcp.WithDescription("List detected container image update candidates, including current vs new digest, semver jump, release notes URL, policy mode, and vulnerability gate verdict. Only containers this account may see are returned."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithString("status", mcp.Description("Optional status filter (available, pinned, cooldown, held, pending_approval, blocked_gate, up_to_date, applied).")),
		mcp.WithNumber("limit", mcp.Description("Maximum candidates to return (default 20, max 50).")),
	), mcpListUpdateCandidatesHandler())
}

func mcpListUpdateCandidatesHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		status := strings.TrimSpace(getMCPStringParam(request, "status"))
		limit := min(getMCPIntParam(request, "limit", 20), 50)
		if limit < 1 {
			limit = 20
		}
		views := visibleUpdateCandidates(caller, status, limit)
		b, _ := json.MarshalIndent(views, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}
