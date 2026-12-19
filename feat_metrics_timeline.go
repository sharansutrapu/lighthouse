package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"
	"lighthouse/eventbus"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

const (
	metricsTimelineRetentionDays = 90
	metricsTimelineMaxRows       = 100000
	metricsTimelineDefaultLimit  = 100
	metricsTimelineMaxLimit      = 500
	metricsTimelineSyncInterval  = 30 * time.Second
)

// TimelineEvent records a significant container, operation, deploy, alert, or
// audit event for the "what changed before it broke" timeline.
type TimelineEvent struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	Time       time.Time `gorm:"index" json:"time"`
	Kind       string    `gorm:"index" json:"kind"` // docker|operation|deploy|alert|audit|check|capacity
	Subject    string    `gorm:"index" json:"subject"`
	NodeID     string    `gorm:"index" json:"node_id"`
	Title      string    `json:"title"`
	DetailJSON string    `gorm:"type:text" json:"detail_json"`
	Severity   string    `gorm:"index" json:"severity"` // info|warning|error|critical
	SourceKey  string    `gorm:"index" json:"-"`
}

func init() {
	db.RegisterModels(&TimelineEvent{})
	RegisterFeatureRoutes(registerMetricsTimelineRoutes)
	RegisterFeatureWorker("metrics-timeline", metricsTimelineWorkerMain)
	RegisterFeatureMCP(registerMetricsTimelineMCP)
}

func registerMetricsTimelineRoutes(r *echo.Group, _ *client.Client) {
	r.GET("/timeline", handleGETMetricsTimeline())
}

func registerMetricsTimelineMCP(s *server.MCPServer, _ *client.Client) {
	s.AddTool(mcp.NewTool("get_timeline",
		mcp.WithDescription("Query the 'what changed before it broke' timeline of Docker lifecycle events, operations, deploys, alerts, uptime checks, and audit highlights."),
		mcp.WithString("subject", mcp.Description("Optional container or subject name to filter by.")),
		mcp.WithString("kinds", mcp.Description("Optional comma-separated kinds: docker,operation,deploy,alert,audit,check,capacity.")),
		mcp.WithNumber("limit", mcp.Description("Maximum events to return (default 50, max 200).")),
	), mcpGetTimelineHandler())
}

// metricsShouldCaptureDockerEvent filters out noisy exec_* spam and keeps
// meaningful lifecycle events.
func metricsShouldCaptureDockerEvent(ev eventbus.Event) bool {
	if ev.Scope != "container" && ev.Scope != "daemon" {
		return false
	}
	action := strings.ToLower(strings.TrimSpace(ev.Action))
	if strings.HasPrefix(action, "exec_") {
		return false
	}
	if strings.HasPrefix(action, "health_status") {
		return true
	}
	switch action {
	case "create", "start", "die", "oom", "update", "destroy", "kill", "restart", "stop", "pause", "unpause":
		return true
	default:
		return false
	}
}

func metricsRecordDockerTimelineEvent(ev eventbus.Event) {
	if db.GormDB == nil || !metricsShouldCaptureDockerEvent(ev) {
		return
	}
	subject := strings.TrimPrefix(strings.TrimSpace(ev.Name), "/")
	if subject == "" {
		subject = ev.ActorID
		if len(subject) > 12 {
			subject = subject[:12]
		}
	}
	if subject == "" {
		subject = "system"
	}

	action := strings.TrimSpace(ev.Action)
	severity := "info"
	title := fmt.Sprintf("Container %s: %s", subject, action)
	switch {
	case action == "oom":
		severity = "critical"
		title = fmt.Sprintf("Container %s killed by OOM", subject)
	case action == "die":
		code, ok := ev.ExitCode()
		if ok && code != 0 {
			severity = "error"
			title = fmt.Sprintf("Container %s exited with code %d", subject, code)
		} else {
			title = fmt.Sprintf("Container %s stopped (exit 0)", subject)
		}
	case strings.Contains(action, "unhealthy"):
		severity = "warning"
		title = fmt.Sprintf("Container %s became unhealthy", subject)
	case strings.Contains(action, "healthy"):
		title = fmt.Sprintf("Container %s became healthy", subject)
	case action == "update":
		title = fmt.Sprintf("Container %s configuration updated", subject)
	}

	detail, _ := json.Marshal(map[string]interface{}{
		"scope":      ev.Scope,
		"action":     ev.Action,
		"actor_id":   ev.ActorID,
		"image":      ev.Image,
		"attributes": ev.Attributes,
	})
	ts := ev.Time
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	row := TimelineEvent{
		Time:       ts.UTC(),
		Kind:       "docker",
		Subject:    subject,
		NodeID:     ev.NodeID,
		Title:      title,
		DetailJSON: string(detail),
		Severity:   severity,
	}
	db.GormDB.Create(&row)
}

func metricsRecordTimelineEvent(ev TimelineEvent) {
	if db.GormDB == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}
	if ev.DetailJSON == "" {
		ev.DetailJSON = "{}"
	}
	if ev.SourceKey != "" {
		var existing TimelineEvent
		if err := db.GormDB.Where("source_key = ?", ev.SourceKey).Limit(1).Find(&existing).Error; err == nil && existing.ID != 0 {
			return
		}
	}
	db.GormDB.Create(&ev)
}

// metricsSyncTimelineFromDB pulls recent OperationRun, AlertHistory, and
// AuditLog highlights into TimelineEvent idempotently via SourceKey.
func metricsSyncTimelineFromDB(now time.Time) {
	if db.GormDB == nil {
		return
	}
	since := now.UTC().Add(-24 * time.Hour)

	var runs []OperationRun
	if err := db.GormDB.Where("started_at >= ? AND dry_run = ?", since, false).Order("started_at DESC").Limit(100).Find(&runs).Error; err == nil {
		for _, r := range runs {
			kind := "operation"
			if strings.Contains(r.OpID, "deploy") || strings.Contains(r.OpID, "stack") {
				kind = "deploy"
			}
			sev := "info"
			if r.Status == "failed" || r.Status == "error" || r.Status == "denied" {
				sev = "error"
			}
			subject := strings.TrimPrefix(strings.TrimSpace(r.Resource), "/")
			if subject == "" {
				subject = "system"
			}
			detail, _ := json.Marshal(map[string]interface{}{
				"op_id":       r.OpID,
				"actor":       r.ActorName,
				"via":         r.Via,
				"status":      r.Status,
				"duration_ms": r.DurationMs,
				"message":     r.Message,
			})
			metricsRecordTimelineEvent(TimelineEvent{
				Time:       r.StartedAt.UTC(),
				Kind:       kind,
				Subject:    subject,
				NodeID:     NodeID,
				Title:      fmt.Sprintf("%s (%s) by %s", r.OpID, r.Status, r.ActorName),
				DetailJSON: string(detail),
				Severity:   sev,
				SourceKey:  fmt.Sprintf("op:%d", r.ID),
			})
		}
	}

	var alerts []db.AlertHistory
	if err := db.GormDB.Where("timestamp >= ?", since).Order("timestamp DESC").Limit(100).Find(&alerts).Error; err == nil {
		for _, a := range alerts {
			subject := strings.TrimPrefix(strings.TrimSpace(a.ContainerName), "/")
			if subject == "" || strings.EqualFold(subject, "system") {
				subject = "system"
			}
			sev := "warning"
			if strings.Contains(strings.ToLower(a.AlertType), "oom") || strings.Contains(strings.ToLower(a.AlertType), "critical") || strings.Contains(strings.ToLower(a.AlertType), "failed") {
				sev = "critical"
			}
			detail, _ := json.Marshal(map[string]interface{}{
				"rule_name":       a.RuleName,
				"alert_type":      a.AlertType,
				"details":         a.Details,
				"delivery_status": a.DeliveryStatus,
			})
			metricsRecordTimelineEvent(TimelineEvent{
				Time:       a.Timestamp.UTC(),
				Kind:       "alert",
				Subject:    subject,
				NodeID:     a.NodeID,
				Title:      fmt.Sprintf("Alert %s: %s", a.AlertType, a.RuleName),
				DetailJSON: string(detail),
				Severity:   sev,
				SourceKey:  fmt.Sprintf("alert:%d", a.ID),
			})
		}
	}

	var audits []db.AuditLog
	if err := db.GormDB.Where("timestamp >= ? AND category IN ?", since, []string{"stack", "gitops", "settings", "access", "container"}).
		Order("timestamp DESC").Limit(100).Find(&audits).Error; err == nil {
		for _, a := range audits {
			if strings.HasPrefix(a.Action, "OP:") {
				continue // already recorded via OperationRun
			}
			subject := strings.TrimPrefix(strings.TrimSpace(a.Resource), "/")
			if subject == "" {
				subject = "system"
			}
			sev := "info"
			if !strings.EqualFold(a.Status, "success") {
				sev = "warning"
			}
			detail, _ := json.Marshal(map[string]interface{}{
				"category": a.Category,
				"action":   a.Action,
				"username": a.Username,
				"status":   a.Status,
				"message":  a.Message,
			})
			metricsRecordTimelineEvent(TimelineEvent{
				Time:       a.Timestamp.UTC(),
				Kind:       "audit",
				Subject:    subject,
				NodeID:     a.NodeID,
				Title:      fmt.Sprintf("%s: %s (%s)", a.Category, a.Action, a.Status),
				DetailJSON: string(detail),
				Severity:   sev,
				SourceKey:  fmt.Sprintf("audit:%d", a.ID),
			})
		}
	}
}

func metricsPruneTimeline(now time.Time) {
	if db.GormDB == nil {
		return
	}
	cutoff := now.UTC().AddDate(0, 0, -metricsTimelineRetentionDays)
	db.GormDB.Where("time < ?", cutoff).Delete(&TimelineEvent{})

	var total int64
	if err := db.GormDB.Model(&TimelineEvent{}).Count(&total).Error; err == nil && total > metricsTimelineMaxRows {
		excess := int(total - metricsTimelineMaxRows)
		var oldIDs []uint
		db.GormDB.Model(&TimelineEvent{}).Order("time ASC").Limit(excess).Pluck("id", &oldIDs)
		if len(oldIDs) > 0 {
			db.GormDB.Where("id IN ?", oldIDs).Delete(&TimelineEvent{})
		}
	}
}

func metricsTimelineWorkerMain(ctx context.Context, _ *client.Client) {
	ch, cancel := eventbus.Default.Subscribe("metrics-timeline", 256)
	defer cancel()

	metricsSyncTimelineFromDB(time.Now().UTC())

	ticker := time.NewTicker(metricsTimelineSyncInterval)
	defer ticker.Stop()
	pruneCount := 0

	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			metricsRecordDockerTimelineEvent(ev)
		case now := <-ticker.C:
			metricsSyncTimelineFromDB(now)
			pruneCount++
			if pruneCount%20 == 0 {
				metricsPruneTimeline(now)
			}
		}
	}
}

func metricsTimelineEventVisible(claims *UserClaims, ev TimelineEvent, forMCP bool) bool {
	if claims == nil {
		return false
	}
	subj := strings.TrimPrefix(strings.TrimSpace(ev.Subject), "/")
	isSystem := subj == "" || strings.EqualFold(subj, "system") || strings.EqualFold(subj, "__HOST__") || ev.Kind == "capacity"
	if isSystem {
		return claims.IsAdmin || claims.CanViewSystemHealth
	}
	if forMCP {
		if isLightHouseSelfContainer(subj, "") {
			return false
		}
	}
	if !claims.IsAdmin && isExcludedContainer(subj, "") {
		return false
	}
	if claims.IsAdmin {
		return true
	}
	return accessCanSee(claims, subj, "")
}

func metricsQueryTimeline(claims *UserClaims, subject string, kinds []string, since, until time.Time, limit int, forMCP bool) ([]TimelineEvent, error) {
	if limit <= 0 {
		limit = metricsTimelineDefaultLimit
	}
	if limit > metricsTimelineMaxLimit {
		limit = metricsTimelineMaxLimit
	}
	q := db.GormDB.Model(&TimelineEvent{})
	if subject != "" {
		q = q.Where("subject = ?", strings.TrimPrefix(subject, "/"))
	}
	if len(kinds) > 0 {
		q = q.Where("kind IN ?", kinds)
	}
	if !since.IsZero() {
		q = q.Where("time >= ?", since.UTC())
	}
	if !until.IsZero() {
		q = q.Where("time <= ?", until.UTC())
	}

	// Over-fetch slightly so visibility filtering still fills the requested limit.
	fetchCap := limit * 3
	if fetchCap > 1500 {
		fetchCap = 1500
	}
	var raw []TimelineEvent
	if err := q.Order("time DESC").Limit(fetchCap).Find(&raw).Error; err != nil {
		return nil, err
	}

	out := make([]TimelineEvent, 0, limit)
	for _, ev := range raw {
		if !metricsTimelineEventVisible(claims, ev, forMCP) {
			continue
		}
		out = append(out, ev)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func handleGETMetricsTimeline() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}

		subject := strings.TrimSpace(c.QueryParam("subject"))
		var kinds []string
		if rawKinds := strings.TrimSpace(c.QueryParam("kinds")); rawKinds != "" {
			for _, k := range strings.Split(rawKinds, ",") {
				k = strings.TrimSpace(k)
				if k != "" {
					kinds = append(kinds, k)
				}
			}
		}

		var since, until time.Time
		if raw := strings.TrimSpace(c.QueryParam("since")); raw != "" {
			if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
				since = t
			} else if d, err := time.ParseDuration(raw); err == nil && d > 0 {
				since = time.Now().UTC().Add(-d)
			}
		}
		if raw := strings.TrimSpace(c.QueryParam("until")); raw != "" {
			if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
				until = t
			}
		}

		limit := metricsTimelineDefaultLimit
		if raw := strings.TrimSpace(c.QueryParam("limit")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				limit = n
			}
		}

		events, err := metricsQueryTimeline(claims, subject, kinds, since, until, limit, false)
		if err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to query timeline")
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"events": events,
			"count":  len(events),
		})
	}
}

func mcpGetTimelineHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		subject := getMCPStringParam(request, "subject")
		rawKinds := getMCPStringParam(request, "kinds")
		var kinds []string
		if rawKinds != "" {
			for _, k := range strings.Split(rawKinds, ",") {
				k = strings.TrimSpace(k)
				if k != "" {
					kinds = append(kinds, k)
				}
			}
		}
		limit := 50
		if rawLimit := getMCPStringParam(request, "limit"); rawLimit != "" {
			if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 && n <= 200 {
				limit = n
			}
		}
		events, err := metricsQueryTimeline(caller, subject, kinds, time.Time{}, time.Time{}, limit, true)
		if err != nil {
			return mcp.NewToolResultError("Failed to query timeline"), nil
		}
		b, _ := json.Marshal(map[string]interface{}{
			"events": events,
			"count":  len(events),
		})
		return mcp.NewToolResultText(string(b)), nil
	}
}
