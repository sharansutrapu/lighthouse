package main

import (
	"context"
	"net/http"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

// RegisterUpdateRoutes registers Watchtower & Canary Auto-Update endpoints.
func RegisterUpdateRoutes(r *echo.Group, cli *client.Client) {
	// GET /updates/check - inspect running containers for available image updates
	r.GET("/updates/check", handleGETCheckUpdates(cli))

	// POST /updates/apply - safe image update via audited operation pipeline
	r.POST("/updates/apply", handlePOSTApplyUpdateWithRollback(cli))

	// GET /updates/history - view historical update & rollback events
	r.GET("/updates/history", handleGETUpdateHistory())
}

type UpdateCheckItem struct {
	ContainerID     string `json:"container_id"`
	ContainerName   string `json:"container_name"`
	Image           string `json:"image"`
	CurrentImageID  string `json:"current_image_id"`
	UpdateAvailable bool   `json:"update_available"`
	CurrentDigest   string `json:"current_digest,omitempty"`
	NewDigest       string `json:"new_digest,omitempty"`
	SemverJump      string `json:"semver_jump,omitempty"`
	ReleaseNotesURL string `json:"release_notes_url,omitempty"`
	PolicyMode      string `json:"policy_mode,omitempty"`
	StackName       string `json:"stack_name,omitempty"`
	GateAllowed     *bool  `json:"gate_allowed,omitempty"`
	Status          string `json:"status,omitempty"`
	RemoteChecked   bool   `json:"remote_checked,omitempty"`
	Error           string `json:"error,omitempty"`
}

func handleGETCheckUpdates(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		fresh := *claims
		if db.GormDB != nil {
			if err := refreshClaimsFromDBOpts(&fresh, false); err != nil {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Account is not active"})
			}
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 30*time.Second)
		defer cancel()

		remote := c.QueryParam("remote") == "true"
		if remote {
			eng := getSharedUpdatesEngine(cli)
			cands, err := eng.RunCycle(ctx, false)
			if err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to list containers"})
			}
			items := make([]UpdateCheckItem, 0, len(cands))
			for _, cand := range cands {
				if !fresh.IsAdmin && (isExcludedContainer(cand.Subject, cand.Image) || !accessCanSee(&fresh, cand.Subject, cand.Image)) {
					continue
				}
				v := toUpdateCandidateView(cand)
				items = append(items, UpdateCheckItem{
					ContainerID:     cand.ContainerID,
					ContainerName:   cand.Subject,
					Image:           cand.Image,
					CurrentImageID:  cand.CurrentImageID,
					UpdateAvailable: v.UpdateAvailable,
					CurrentDigest:   cand.CurrentDigest,
					NewDigest:       cand.NewDigest,
					SemverJump:      cand.SemverJump,
					ReleaseNotesURL: cand.ReleaseNotesURL,
					PolicyMode:      cand.PolicyMode,
					StackName:       cand.StackName,
					GateAllowed:     cand.GateAllowed,
					Status:          cand.Status,
					RemoteChecked:   true,
					Error:           cand.LastError,
				})
			}
			return c.JSON(http.StatusOK, items)
		}

		containersRes, err := cli.ContainerList(ctx, client.ContainerListOptions{})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to list containers"})
		}

		cachedBySubject := map[string]UpdateCandidate{}
		if db.GormDB != nil {
			var cached []UpdateCandidate
			if err := db.GormDB.Where("node_id = ?", NodeID).Find(&cached).Error; err == nil {
				for _, row := range cached {
					cachedBySubject[row.Subject] = row
				}
			}
		}

		var items []UpdateCheckItem
		for _, ctr := range containersRes.Items {
			name := ""
			if len(ctr.Names) > 0 {
				name = strings.TrimPrefix(ctr.Names[0], "/")
			}
			if isLightHouseSelfContainer(name, ctr.Image) {
				continue
			}
			if !fresh.IsAdmin && (isExcludedContainer(name, ctr.Image) || !accessCanSee(&fresh, name, ctr.Image)) {
				continue
			}

			shortID := ctr.ID
			if len(shortID) > 12 {
				shortID = shortID[:12]
			}
			item := UpdateCheckItem{
				ContainerID:     shortID,
				ContainerName:   name,
				Image:           ctr.Image,
				CurrentImageID:  ctr.ImageID,
				UpdateAvailable: false,
			}
			if cand, ok := cachedBySubject[name]; ok && cand.Image == ctr.Image {
				v := toUpdateCandidateView(cand)
				item.UpdateAvailable = v.UpdateAvailable
				item.CurrentDigest = cand.CurrentDigest
				item.NewDigest = cand.NewDigest
				item.SemverJump = cand.SemverJump
				item.ReleaseNotesURL = cand.ReleaseNotesURL
				item.PolicyMode = cand.PolicyMode
				item.StackName = cand.StackName
				item.GateAllowed = cand.GateAllowed
				item.Status = cand.Status
			}
			items = append(items, item)
		}

		if items == nil {
			items = []UpdateCheckItem{}
		}
		return c.JSON(http.StatusOK, items)
	}
}

func handlePOSTApplyUpdateWithRollback(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := updatesClaims(c)
		if !ok {
			return nil
		}
		if aerr := updatesCanRunContainerUpdate(claims); aerr != nil {
			return c.JSON(aerr.Status, map[string]string{"error": aerr.Message})
		}

		var req struct {
			Subject     string `json:"subject"`
			ContainerID string `json:"container_id"`
			Digest      string `json:"digest"`
			DryRun      bool   `json:"dry_run"`
			Force       bool   `json:"force"`
			IgnoreGate  bool   `json:"ignore_gate"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request payload"})
		}
		targetRef := strings.TrimSpace(req.Subject)
		if targetRef == "" {
			targetRef = strings.TrimSpace(req.ContainerID)
		}
		if targetRef == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "subject or container_id is required"})
		}
		if !isValidContainerID(targetRef) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container reference"})
		}

		params := map[string]string{
			"container": targetRef,
			"trigger":   "manual",
		}
		if dig := strings.TrimSpace(req.Digest); dig != "" {
			if !isValidSHA256Digest(dig) {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid sha256 digest format"})
			}
			params["digest"] = dig
		}
		if req.IgnoreGate {
			if !claims.IsAdmin {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin privileges required to ignore vulnerability gate"})
			}
			params["ignore_gate"] = "true"
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 6*time.Minute)
		defer cancel()

		report, opErr := RunOperation(ctx, cli, ActorFromClaims(claims), updatesOpContainerUpdate, params, RunOptions{
			DryRun: req.DryRun,
			Force:  req.Force,
		})
		if report == nil {
			msg := "Update could not be started"
			if opErr != nil {
				msg = opErr.Error()
			}
			return c.JSON(http.StatusBadRequest, map[string]string{"error": msg})
		}
		if req.DryRun {
			return c.JSON(statusForReport(report, opErr), report)
		}

		if report.Run.Status == RunDenied {
			status := http.StatusForbidden
			if report.Denial != nil && report.Denial.Status != 0 {
				status = report.Denial.Status
			}
			return c.JSON(status, map[string]string{"error": report.Run.Message})
		}
		if report.Run.Status == RunBlocked {
			return c.JSON(http.StatusConflict, map[string]interface{}{
				"status":   "blocked",
				"error":    report.Run.Message,
				"findings": report.Findings,
			})
		}

		if data := report.Result.Data; data != nil {
			if st, _ := data["status"].(string); st == outcomeRolledBack {
				return c.JSON(http.StatusOK, map[string]interface{}{
					"status":  outcomeRolledBack,
					"message": report.Result.Message,
					"run_id":  data["run_id"],
				})
			}
		}

		if opErr != nil {
			return c.JSON(http.StatusInternalServerError, map[string]interface{}{
				"status": "failed",
				"error":  opErr.Error(),
				"run":    report.Run,
			})
		}

		resp := map[string]interface{}{
			"status":  "success",
			"message": report.Result.Message,
		}
		for k, v := range report.Result.Data {
			resp[k] = v
		}
		return c.JSON(http.StatusOK, resp)
	}
}

func isValidSHA256Digest(d string) bool {
	if !strings.HasPrefix(d, "sha256:") || len(d) != 7+64 {
		return false
	}
	for _, ch := range d[7:] {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			return false
		}
	}
	return true
}

func handleGETUpdateHistory() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		return c.JSON(http.StatusOK, visibleUpdateHistory(claims, 100))
	}
}
