package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"lighthouse/db"
	"lighthouse/gitops"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

type EventWebhook struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Name      string    `gorm:"size:128;not null" json:"name"`
	URL       string    `gorm:"size:512;not null" json:"url"`
	EventsCSV string    `gorm:"size:256;not null" json:"events_csv"`
	Secret    string    `gorm:"type:text;serializer:vault" json:"-"`
	Enabled   bool      `gorm:"default:true" json:"enabled"`
	CreatedAt time.Time `gorm:"autoCreateTime" json:"created_at"`
}

type outboundEventJob struct {
	EventKind string
	EntityID  string
	Title     string
}

var eventWebhookQueue = make(chan outboundEventJob, 128)

func init() {
	db.RegisterModels(&EventWebhook{})

	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.GET("/admin/event-webhooks", handleGETEventWebhooks())
		r.POST("/admin/event-webhooks", handlePOSTEventWebhook())
		r.DELETE("/admin/event-webhooks/:id", handleDELETEEventWebhook())
	})

	RegisterFeatureWorker("apicli-event-webhooks", func(ctx context.Context, cli *client.Client) {
		hc := &http.Client{Timeout: 5 * time.Second}
		for {
			select {
			case <-ctx.Done():
				return
			case job := <-eventWebhookQueue:
				deliverEventWebhookJob(ctx, hc, job)
			}
		}
	})
}

// EmitEventWebhook enqueues an outbound webhook event (non-blocking).
func EmitEventWebhook(eventKind, entityID, title string) {
	select {
	case eventWebhookQueue <- outboundEventJob{EventKind: eventKind, EntityID: entityID, Title: title}:
	default:
	}
}

func deliverEventWebhookJob(ctx context.Context, hc *http.Client, job outboundEventJob) {
	if db.GormDB == nil {
		return
	}
	var hooks []EventWebhook
	if err := db.GormDB.Where("enabled = ?", true).Find(&hooks).Error; err != nil {
		return
	}
	payload, _ := json.Marshal(map[string]string{
		"event":     job.EventKind,
		"id":        job.EntityID,
		"title":     job.Title,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})

	for _, h := range hooks {
		if !webhookMatchesEvent(h.EventsCSV, job.EventKind) {
			continue
		}
		for attempt := 0; attempt < 3; attempt++ {
			if err := postSignedWebhook(ctx, hc, h.URL, h.Secret, payload); err == nil {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(attempt+1) * 250 * time.Millisecond):
			}
		}
	}
}

func webhookMatchesEvent(eventsCSV, kind string) bool {
	for _, ev := range strings.Split(eventsCSV, ",") {
		e := strings.TrimSpace(ev)
		if e == "*" || e == kind {
			return true
		}
	}
	return false
}

func postSignedWebhook(ctx context.Context, hc *http.Client, targetURL, secret string, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(payload)
		req.Header.Set("X-LightHouse-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func validateEventWebhookURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return err
	}
	if u.Scheme != "https" {
		return fmt.Errorf("event webhook URL must use https://")
	}
	return gitops.ValidateRepoURL(raw)
}

func handleGETEventWebhooks() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var hooks []EventWebhook
		_ = db.GormDB.Order("id DESC").Find(&hooks).Error
		return c.JSON(http.StatusOK, map[string]interface{}{"webhooks": hooks})
	}
}

func handlePOSTEventWebhook() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var req struct {
			Name      string `json:"name"`
			URL       string `json:"url"`
			EventsCSV string `json:"events_csv"`
			Secret    string `json:"secret"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.EventsCSV) == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "name and events_csv are required"})
		}
		if err := validateEventWebhookURL(req.URL); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		hook := EventWebhook{
			Name:      strings.TrimSpace(req.Name),
			URL:       strings.TrimSpace(req.URL),
			EventsCSV: strings.TrimSpace(req.EventsCSV),
			Secret:    req.Secret,
			Enabled:   true,
		}
		if err := db.GormDB.Create(&hook).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to save webhook"})
		}
		logAuditCtx(c, admin.ID, admin.Username, "EVENT_WEBHOOK_SAVE", hook.Name, "success", "Created outbound event webhook")
		return c.JSON(http.StatusCreated, hook)
	}
}

func handleDELETEEventWebhook() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid id"})
		}
		_ = db.GormDB.Delete(&EventWebhook{}, id).Error
		logAuditCtx(c, admin.ID, admin.Username, "EVENT_WEBHOOK_DELETE", fmt.Sprintf("%d", id), "success", "Deleted outbound event webhook")
		return c.JSON(http.StatusOK, map[string]uint{"deleted": id})
	}
}
