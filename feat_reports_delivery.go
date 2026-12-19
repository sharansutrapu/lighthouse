package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

type ReportSubscription struct {
	ID         uint       `gorm:"primaryKey" json:"id"`
	Name       string     `gorm:"size:128;not null" json:"name"`
	Window     string     `gorm:"size:16;default:'7d'" json:"window"`
	Schedule   string     `gorm:"size:32;default:'weekly'" json:"schedule"` // daily, weekly, monthly
	Channel    string     `gorm:"size:32;default:'email'" json:"channel"`   // email, slack, discord, webhook
	Recipient  string     `gorm:"size:256" json:"recipient"`
	Enabled    bool       `gorm:"default:true" json:"enabled"`
	CreatedBy  string     `gorm:"size:128" json:"created_by"`
	CreatedAt  time.Time  `gorm:"autoCreateTime" json:"created_at"`
	LastSentAt *time.Time `json:"last_sent_at"`
}

type ReportRun struct {
	ID             uint      `gorm:"primaryKey" json:"id"`
	SubscriptionID uint      `gorm:"index" json:"subscription_id"`
	Window         string    `gorm:"size:16" json:"window"`
	Format         string    `gorm:"size:16" json:"format"`
	Status         string    `gorm:"size:32" json:"status"`
	TriggeredBy    string    `gorm:"size:128" json:"triggered_by"`
	CreatedAt      time.Time `gorm:"autoCreateTime" json:"created_at"`
}

const reportSchedulerInterval = time.Minute

func init() {
	db.RegisterModels(&ReportSubscription{}, &ReportRun{})

	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.GET("/reports/preview", handleGETReportPreview(cli))
		r.GET("/reports/subscriptions", handleGETReportSubscriptions())
		r.POST("/reports/subscriptions", handlePOSTReportSubscription())
		r.DELETE("/reports/subscriptions/:id", handleDELETEReportSubscription())
		r.POST("/reports/send", handlePOSTReportSend(cli))
		r.GET("/reports/runs", handleGETReportRuns())
	})

	RegisterFeatureWorker("reports-scheduler", runReportScheduler)
}

// reportNextDue returns when a subscription is due after its last delivery (or,
// before the first one, after it was created).
func reportNextDue(sub ReportSubscription) time.Time {
	base := sub.CreatedAt
	if sub.LastSentAt != nil {
		base = *sub.LastSentAt
	}
	switch sub.Schedule {
	case "daily":
		return base.AddDate(0, 0, 1)
	case "monthly":
		return base.AddDate(0, 1, 0)
	default:
		return base.AddDate(0, 0, 7)
	}
}

func runReportScheduler(ctx context.Context, cli *client.Client) {
	ticker := time.NewTicker(reportSchedulerInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			deliverDueReports(ctx, cli, time.Now())
		}
	}
}

func deliverDueReports(ctx context.Context, cli *client.Client, now time.Time) {
	if db.GormDB == nil {
		return
	}
	var subs []ReportSubscription
	if err := db.GormDB.Where("enabled = ?", true).Find(&subs).Error; err != nil {
		return
	}
	for _, sub := range subs {
		if ctx.Err() != nil {
			return
		}
		if now.Before(reportNextDue(sub)) {
			continue
		}
		// Stamp before sending so a slow or failing destination is retried at
		// the next period, not every tick.
		stamp := now
		if err := db.GormDB.Model(&ReportSubscription{}).Where("id = ?", sub.ID).Update("last_sent_at", stamp).Error; err != nil {
			continue
		}
		status := "delivered"
		if err := deliverReportSubscription(ctx, cli, sub); err != nil {
			status = "failed"
			log.Printf("[Reports] delivery of subscription %d (%s) failed: %v", sub.ID, sub.Channel, err)
		}
		_ = db.GormDB.Create(&ReportRun{SubscriptionID: sub.ID, Window: sub.Window, Format: "summary", Status: status, TriggeredBy: "scheduler"}).Error
	}
}

// reportPlainText renders a report as the short text sent to chat channels.
func reportPlainText(rep OpsReport) string {
	var b strings.Builder
	for _, s := range rep.Sections {
		b.WriteString("• " + s.Title + ": " + s.Summary + "\n")
	}
	return strings.TrimSpace(b.String())
}

func deliverReportSubscription(ctx context.Context, cli *client.Client, sub ReportSubscription) error {
	rep := buildOpsReport(ctx, cli, sub.Window, "")
	switch sub.Channel {
	case "email":
		return sendReportEmail(sub.Recipient, rep)
	case "slack", "discord", "webhook":
		channel, key := "slack", "url"
		switch sub.Channel {
		case "discord":
			channel, key = alerts.ChannelDiscord, "webhook_url"
		case "webhook":
			channel = "generic_webhook"
		}
		return alerts.DeliverNotification(channel, fmt.Sprintf(`{%q:%q}`, key, sub.Recipient), alerts.NotificationPayload{
			RuleName:      rep.Title,
			ContainerName: "LightHouse",
			Type:          "audit",
			Details:       reportPlainText(rep),
			Timestamp:     rep.GeneratedAt,
		})
	default:
		return fmt.Errorf("unsupported report channel %q", sub.Channel)
	}
}

func sendReportEmail(recipient string, rep OpsReport) error {
	addr, err := mail.ParseAddress(recipient)
	if err != nil || strings.ContainsAny(recipient, "\r\n") {
		return fmt.Errorf("invalid recipient address")
	}
	var s db.Setting
	if err := db.GormDB.First(&s).Error; err != nil || strings.TrimSpace(s.SmtpHost) == "" {
		return fmt.Errorf("SMTP is not configured")
	}
	from := strings.NewReplacer("\r", "", "\n", "").Replace(s.SmtpUser)
	if from == "" {
		from = "lighthouse@localhost"
	}
	subject := strings.NewReplacer("\r", " ", "\n", " ").Replace(rep.Title)
	msg := []byte("From: " + from + "\r\nTo: " + addr.Address + "\r\nSubject: " + subject + "\r\nMIME-version: 1.0;\r\nContent-Type: text/html; charset=\"UTF-8\"\r\n\r\n" + renderOpsReportHTML(rep))
	return alerts.SendRawEmail(s.SmtpHost, s.SmtpPort, s.SmtpUser, s.SmtpPass, from, []string{addr.Address}, msg)
}

func validateReportSubscription(sub *ReportSubscription) string {
	sub.Name = strings.TrimSpace(sub.Name)
	if sub.Name == "" || len(sub.Name) > 128 {
		return "Subscription name is required (max 128 characters)"
	}
	sub.Window = strings.ToLower(strings.TrimSpace(sub.Window))
	switch sub.Window {
	case "":
		sub.Window = "7d"
	case "24h", "7d", "30d":
	default:
		return "window must be 24h, 7d or 30d"
	}
	sub.Schedule = strings.ToLower(strings.TrimSpace(sub.Schedule))
	switch sub.Schedule {
	case "":
		sub.Schedule = "weekly"
	case "daily", "weekly", "monthly":
	default:
		return "schedule must be daily, weekly or monthly"
	}
	sub.Channel = strings.ToLower(strings.TrimSpace(sub.Channel))
	if sub.Channel == "" {
		sub.Channel = "email"
	}
	sub.Recipient = strings.TrimSpace(sub.Recipient)
	if len(sub.Recipient) > 256 {
		return "recipient is too long"
	}
	switch sub.Channel {
	case "email":
		addr, err := mail.ParseAddress(sub.Recipient)
		if err != nil || strings.ContainsAny(sub.Recipient, "\r\n") {
			return "recipient must be a valid email address"
		}
		sub.Recipient = addr.Address
	case "slack", "webhook":
		if err := validateEventWebhookURL(sub.Recipient); err != nil {
			return "recipient must be a public https:// URL"
		}
	case "discord":
		if err := alerts.ValidateChannelValue(alerts.ChannelDiscord, "webhook_url", sub.Recipient); err != nil {
			return err.Error()
		}
	default:
		return "channel must be email, slack, discord or webhook"
	}
	return ""
}

func handleGETReportPreview(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return nil
		}
		window := c.QueryParam("window")
		format := strings.ToLower(strings.TrimSpace(c.QueryParam("format")))
		rep := buildOpsReport(c.Request().Context(), cli, window, "")
		switch format {
		case "html":
			return c.HTML(http.StatusOK, renderOpsReportHTML(rep))
		case "csv":
			c.Response().Header().Set("Content-Disposition", `attachment; filename="lighthouse-report.csv"`)
			return c.Blob(http.StatusOK, "text/csv; charset=utf-8", []byte(renderOpsReportCSV(rep)))
		default:
			return c.JSON(http.StatusOK, rep)
		}
	}
}

func handleGETReportSubscriptions() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return nil
		}
		subs := []ReportSubscription{}
		if err := db.GormDB.Order("id DESC").Find(&subs).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to list subscriptions")
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"subscriptions": subs})
	}
}

func handlePOSTReportSubscription() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var req ReportSubscription
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		if msg := validateReportSubscription(&req); msg != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": msg})
		}
		req.ID = 0
		req.Enabled = true
		req.CreatedBy = admin.Username
		req.CreatedAt = time.Time{}
		req.LastSentAt = nil
		if err := db.GormDB.Create(&req).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to create subscription"})
		}
		logAuditCtx(c, admin.ID, admin.Username, "REPORT_SUBSCRIPTION_SAVE", fmt.Sprintf("%d", req.ID), "Success", "Created report subscription "+req.Name)
		return c.JSON(http.StatusCreated, req)
	}
}

func handleDELETEReportSubscription() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid id"})
		}
		res := db.GormDB.Delete(&ReportSubscription{}, id)
		if res.Error != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to delete subscription")
		}
		if res.RowsAffected == 0 {
			return jsonError(c, http.StatusNotFound, "Subscription not found")
		}
		logAuditCtx(c, admin.ID, admin.Username, "REPORT_SUBSCRIPTION_DELETE", fmt.Sprintf("%d", id), "Success", "Deleted report subscription")
		return c.JSON(http.StatusOK, map[string]uint{"deleted": id})
	}
}

// handlePOSTReportSend runs a report now. With a subscription_id it delivers
// the report to that subscription's destination; without one it only
// generates the report and returns it.
func handlePOSTReportSend(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var req struct {
			SubscriptionID uint   `json:"subscription_id"`
			Window         string `json:"window"`
			Format         string `json:"format"`
		}
		_ = c.Bind(&req)
		window := req.Window
		var sub ReportSubscription
		if req.SubscriptionID != 0 {
			if err := db.GormDB.First(&sub, req.SubscriptionID).Error; err != nil {
				return jsonError(c, http.StatusNotFound, "Subscription not found")
			}
			if strings.TrimSpace(window) == "" {
				window = sub.Window
			}
		}
		rep := buildOpsReport(c.Request().Context(), cli, window, "")
		run := ReportRun{
			SubscriptionID: req.SubscriptionID,
			Window:         rep.Window,
			Format:         defaultString(req.Format, "json"),
			Status:         "generated",
			TriggeredBy:    admin.Username,
		}
		var sendErr error
		if req.SubscriptionID != 0 {
			sub.Window = rep.Window
			if sendErr = deliverReportSubscription(c.Request().Context(), cli, sub); sendErr != nil {
				run.Status = "failed"
			} else {
				run.Status = "delivered"
			}
		}
		_ = db.GormDB.Create(&run).Error
		logAuditCtx(c, admin.ID, admin.Username, "REPORT_SEND", fmt.Sprintf("%d", run.ID), strings.ToUpper(run.Status[:1])+run.Status[1:], "Ran ops report ("+run.Status+")")
		if sendErr != nil {
			return c.JSON(http.StatusBadGateway, map[string]interface{}{"error": "Report delivery failed: " + alerts.RedactSecrets(sendErr.Error()), "run": run})
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"run": run, "report": rep})
	}
}

func handleGETReportRuns() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return nil
		}
		runs := []ReportRun{}
		if err := db.GormDB.Order("id DESC").Limit(50).Find(&runs).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to list report runs")
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"runs": runs})
	}
}

func defaultString(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
