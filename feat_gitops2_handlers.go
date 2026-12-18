package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"lighthouse/db"
	"lighthouse/gitops"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"gorm.io/gorm"
)

func registerGitOps2Routes(r *echo.Group, _ *client.Client) {
	r.POST("/gitops/projects/:id/webhook/rotate", handlePOSTGitops2WebhookRotate())
	r.GET("/gitops/projects/:id/deploy-key", handleGETGitops2DeployKey())
	r.POST("/gitops/projects/:id/deploy-key/rotate", handlePOSTGitops2DeployKeyRotate())
	r.GET("/gitops/projects/:id/drift", handleGETGitops2Drift())
	r.POST("/gitops/projects/:id/rollback", handlePOSTGitops2Rollback())
	r.POST("/gitops/projects/:id/pin", handlePOSTGitops2Pin(true))
	r.POST("/gitops/projects/:id/unpin", handlePOSTGitops2Pin(false))
	r.POST("/gitops/projects/:id/approve", handlePOSTGitops2Approve())
}

func generateGitOps2WebhookSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func gitopsCaller(c echo.Context) (*UserClaims, bool) {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = jsonError(c, http.StatusUnauthorized, "Authentication required")
		return nil, false
	}
	if db.GormDB != nil && claims.ID > 0 {
		var u db.User
		if err := db.GormDB.First(&u, claims.ID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return claims, true
			}
			_ = jsonError(c, http.StatusUnauthorized, "Authentication required")
			return nil, false
		}
		fresh := *claims
		if err := refreshClaimsFromDBOpts(&fresh, false); err != nil {
			_ = jsonError(c, http.StatusUnauthorized, "Authentication required")
			return nil, false
		}
		return &fresh, true
	}
	return claims, true
}

func loadAuthorizedGitOps2Project(c echo.Context, requireEdit bool) (*UserClaims, *db.GitProject, bool) {
	rawID := c.Param("id")
	if strings.Contains(rawID, "/") || strings.Contains(rawID, "..") {
		_ = jsonError(c, http.StatusBadRequest, "Invalid project ID")
		return nil, nil, false
	}
	projectID, ok := parseUintParam(rawID)
	if !ok {
		_ = jsonError(c, http.StatusNotFound, "Project not found")
		return nil, nil, false
	}
	caller, ok := gitopsCaller(c)
	if !ok {
		return nil, nil, false
	}
	if requireEdit && !caller.IsAdmin && !caller.CanEditDeployments {
		_ = jsonError(c, http.StatusForbidden, "Access Denied")
		return nil, nil, false
	}
	var project db.GitProject
	if err := db.GormDB.First(&project, projectID).Error; err != nil {
		_ = jsonError(c, http.StatusNotFound, "Project not found")
		return nil, nil, false
	}
	if !caller.IsAdmin {
		if isExcludedContainer(project.Name, "") {
			_ = jsonError(c, http.StatusNotFound, "Project not found")
			return nil, nil, false
		}
		if !matchesAuthorizedContainer(caller.ID, project.Name) {
			_ = jsonError(c, http.StatusForbidden, "Security Restriction: You are not authorized to interact with this project resource.")
			return nil, nil, false
		}
	}
	return caller, &project, true
}

func handlePOSTGitops2WebhookRotate() echo.HandlerFunc {
	return func(c echo.Context) error {
		caller, project, ok := loadAuthorizedGitOps2Project(c, true)
		if !ok {
			return nil
		}
		secret, err := generateGitOps2WebhookSecret()
		if err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to generate webhook secret")
		}
		if err := SetFeatureSecret(fmt.Sprintf("gitops.webhook_secret.%d", project.ID), secret); err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to store webhook secret")
		}
		logAuditCtx(c, caller.ID, caller.Username, auditActionGitOpsWebhookRotate, "GitOps:"+project.Name, "Success", fmt.Sprintf("Rotated webhook secret for project %s", project.Name))
		return c.JSON(http.StatusOK, map[string]interface{}{
			"project_id":         project.ID,
			"webhook_secret":     secret,
			"has_webhook_secret": true,
			"webhook_url":        fmt.Sprintf("/hooks/gitops/%d", project.ID),
		})
	}
}

func handleGETGitops2DeployKey() echo.HandlerFunc {
	return func(c echo.Context) error {
		_, project, ok := loadAuthorizedGitOps2Project(c, false)
		if !ok {
			return nil
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"project_id":     project.ID,
			"has_deploy_key": project.SSHPublicKey != "",
			"public_key":     project.SSHPublicKey,
		})
	}
}

func handlePOSTGitops2DeployKeyRotate() echo.HandlerFunc {
	return func(c echo.Context) error {
		caller, project, ok := loadAuthorizedGitOps2Project(c, true)
		if !ok {
			return nil
		}
		pub, privPEM, err := gitops.GenerateDeployKeyPair()
		if err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to generate SSH deploy key")
		}
		if err := SetFeatureSecret(fmt.Sprintf("gitops.ssh_priv.%d", project.ID), privPEM); err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to store SSH deploy key")
		}
		// Reset known_hosts on key rotation only if requested; keep existing pin by default.
		if err := db.GormDB.Model(project).Updates(map[string]interface{}{
			"ssh_public_key": pub,
			"auth_type":      "ssh",
			"last_editor_id": uint(caller.ID),
		}).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to update project deploy key")
		}
		logAuditCtx(c, caller.ID, caller.Username, auditActionGitOpsDeployKeyRotate, "GitOps:"+project.Name, "Success", fmt.Sprintf("Rotated SSH deploy key for project %s", project.Name))
		return c.JSON(http.StatusOK, map[string]interface{}{
			"project_id":     project.ID,
			"has_deploy_key": true,
			"public_key":     pub,
		})
	}
}

func handleGETGitops2Drift() echo.HandlerFunc {
	return func(c echo.Context) error {
		_, project, ok := loadAuthorizedGitOps2Project(c, false)
		if !ok {
			return nil
		}
		var report GitOps2DriftReport
		if err := db.GormDB.Where("project_id = ?", project.ID).First(&report).Error; err != nil {
			return c.JSON(http.StatusOK, map[string]interface{}{
				"project_id":    project.ID,
				"in_sync":       true,
				"drifted_count": 0,
				"items":         []GitOps2DriftItem{},
			})
		}
		var items []GitOps2DriftItem
		if report.ItemsJSON != "" {
			_ = json.Unmarshal([]byte(report.ItemsJSON), &items)
		}
		if items == nil {
			items = []GitOps2DriftItem{}
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"project_id":       project.ID,
			"in_sync":          report.InSync,
			"drifted_count":    report.DriftedCount,
			"items":            items,
			"checked_at":       report.CheckedAt,
			"first_drifted_at": report.FirstDriftedAt,
			"heal_attempts":    report.HealAttempts,
		})
	}
}

func handlePOSTGitops2Rollback() echo.HandlerFunc {
	return func(c echo.Context) error {
		caller, project, ok := loadAuthorizedGitOps2Project(c, true)
		if !ok {
			return nil
		}
		var req struct {
			Commit string `json:"commit"`
		}
		_ = c.Bind(&req)
		commit := strings.TrimSpace(req.Commit)

		if err := gitops.RollbackProject(*project, commit); err != nil {
			logAuditCtx(c, caller.ID, caller.Username, auditActionGitOpsRollback, "GitOps:"+project.Name, "Failed", err.Error())
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		logAuditCtx(c, caller.ID, caller.Username, auditActionGitOpsRollback, "GitOps:"+project.Name, "Success", fmt.Sprintf("Rolled back project %s (commit=%s) and pinned", project.Name, commit))
		var updated db.GitProject
		_ = db.GormDB.First(&updated, project.ID).Error
		return c.JSON(http.StatusOK, toGitProjectView(updated))
	}
}

func handlePOSTGitops2Pin(pinned bool) echo.HandlerFunc {
	return func(c echo.Context) error {
		caller, project, ok := loadAuthorizedGitOps2Project(c, true)
		if !ok {
			return nil
		}
		updates := map[string]interface{}{
			"pinned":         pinned,
			"last_editor_id": uint(caller.ID),
		}
		if !pinned {
			updates["next_retry_at"] = nil
		}
		if err := db.GormDB.Model(project).Updates(updates).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to update pin state")
		}
		action := auditActionGitOpsPin
		msg := "Pinned project to current commit"
		if !pinned {
			action = auditActionGitOpsUnpin
			msg = "Unpinned project; auto-sync resumed"
		}
		logAuditCtx(c, caller.ID, caller.Username, action, "GitOps:"+project.Name, "Success", msg)
		var updated db.GitProject
		_ = db.GormDB.First(&updated, project.ID).Error
		return c.JSON(http.StatusOK, toGitProjectView(updated))
	}
}

func handlePOSTGitops2Approve() echo.HandlerFunc {
	return func(c echo.Context) error {
		caller, project, ok := loadAuthorizedGitOps2Project(c, true)
		if !ok {
			return nil
		}
		if project.Status != "awaiting_approval" || project.PendingCommit == "" {
			return jsonError(c, http.StatusBadRequest, "Project is not awaiting approval")
		}
		callerUID := uint(caller.ID)
		if (project.OwnerID != 0 && callerUID == project.OwnerID) || (project.LastEditorID != 0 && callerUID == project.LastEditorID) {
			return jsonError(c, http.StatusForbidden, "Self-approval is not permitted: a different authorized user must approve")
		}

		// Run GitOpsPreApply hooks before approving deployment.
		if composeStr, readErr := gitops.ReadPrimaryComposeContent(*project); readErr == nil && composeStr != "" {
			findings := gitops.EvaluatePreApplyHooks(*project, composeStr)
			var blockers []gitops.PreApplyFinding
			for _, f := range findings {
				if f.Blocking {
					blockers = append(blockers, f)
				}
			}
			if len(blockers) > 0 {
				return c.JSON(http.StatusUnprocessableEntity, map[string]interface{}{
					"error":    "Deployment blocked by pre-apply policy gate",
					"findings": blockers,
				})
			}
		}

		if err := db.GormDB.Model(project).Updates(map[string]interface{}{
			"approved_commit": project.PendingCommit,
			"status":          "pending_approved",
			"next_retry_at":   nil,
		}).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to approve deployment")
		}
		logAuditCtx(c, caller.ID, caller.Username, auditActionGitOpsApprove, "GitOps:"+project.Name, "Success", fmt.Sprintf("Approved commit %s for project %s", project.PendingCommit, project.Name))

		var refreshed db.GitProject
		_ = db.GormDB.First(&refreshed, project.ID).Error
		if err := gitops.ProcessProject(refreshed); err != nil {
			return jsonError(c, http.StatusInternalServerError, err.Error())
		}
		_ = db.GormDB.First(&refreshed, project.ID).Error
		return c.JSON(http.StatusOK, toGitProjectView(refreshed))
	}
}
