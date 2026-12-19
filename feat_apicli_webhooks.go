package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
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

	RegisterFeatureWorker("apicli-event-webhooks", runEventWebhookWorker)
}

const (
	eventAttentionOpened   = "attention.opened"
	eventAttentionResolved = "attention.resolved"

	eventWebhookPollInterval = 15 * time.Second
)

var eventWebhookKinds = map[string]bool{
	"*":                    true,
	eventAttentionOpened:   true,
	eventAttentionResolved: true,
}

// eventWebhookNonPublicNets lists ranges that net.IP helpers do not classify
// as private but that are not public Internet destinations.
var eventWebhookNonPublicNets = func() []*net.IPNet {
	var nets []*net.IPNet
	for _, cidr := range []string{"100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "0.0.0.0/8", "240.0.0.0/4"} {
		if _, n, err := net.ParseCIDR(cidr); err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}()

func eventWebhookPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, n := range eventWebhookNonPublicNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// newPublicHTTPClient returns an HTTP client that refuses to connect to
// non-public addresses (checked on the resolved IP actually being dialed, so
// DNS rebinding cannot bypass a URL check done earlier) and never follows
// redirects.
func newPublicHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if !eventWebhookPublicIP(net.ParseIP(host)) {
				return fmt.Errorf("blocked non-public address %s", host)
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			TLSHandshakeTimeout: 5 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func runEventWebhookWorker(ctx context.Context, _ *client.Client) {
	hc := newPublicHTTPClient(5 * time.Second)
	ticker := time.NewTicker(eventWebhookPollInterval)
	defer ticker.Stop()
	cursor := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-eventWebhookQueue:
			deliverEventWebhookJob(ctx, hc, job)
		case <-ticker.C:
			cursor = emitAttentionEvents(cursor)
		}
	}
}

// emitAttentionEvents enqueues attention.opened / attention.resolved events for
// items that changed since the cursor and returns the new cursor. Times are
// re-checked in Go so storage-format differences cannot skip or repeat events.
func emitAttentionEvents(since time.Time) time.Time {
	if db.GormDB == nil {
		return since
	}
	now := time.Now()
	margin := since.Add(-time.Minute)

	var opened []AttentionItem
	if err := db.GormDB.Where("first_seen > ?", margin).Find(&opened).Error; err != nil {
		return since
	}
	var resolved []AttentionItem
	if err := db.GormDB.Where("resolved_at > ?", margin).Find(&resolved).Error; err != nil {
		return since
	}
	// Events in [since, now) are emitted; the next poll starts at now, so a change
	// on the clock tick of the cursor is neither lost nor repeated.
	for _, it := range opened {
		if !it.FirstSeen.Before(since) && it.FirstSeen.Before(now) {
			EmitEventWebhook(eventAttentionOpened, it.Key, it.Title)
		}
	}
	for _, it := range resolved {
		if it.ResolvedAt != nil && !it.ResolvedAt.Before(since) && it.ResolvedAt.Before(now) {
			EmitEventWebhook(eventAttentionResolved, it.Key, it.Title)
		}
	}
	return now
}

func validateEventWebhookEvents(eventsCSV string) error {
	for _, ev := range strings.Split(eventsCSV, ",") {
		if !eventWebhookKinds[strings.TrimSpace(ev)] {
			return fmt.Errorf("unsupported event %q (supported: *, %s, %s)", strings.TrimSpace(ev), eventAttentionOpened, eventAttentionResolved)
		}
	}
	return nil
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
		delivered := false
		for attempt := 0; attempt < 3; attempt++ {
			if err := postSignedWebhook(ctx, hc, h.URL, h.Secret, payload); err == nil {
				delivered = true
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(attempt+1) * 250 * time.Millisecond):
			}
		}
		if !delivered {
			log.Printf("[EventWebhook] delivery of %s to %q failed after 3 attempts", job.EventKind, h.Name)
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
			return nil
		}
		var hooks []EventWebhook
		if err := db.GormDB.Order("id DESC").Find(&hooks).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to list webhooks")
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"webhooks": hooks})
	}
}

func handlePOSTEventWebhook() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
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
		name := strings.TrimSpace(req.Name)
		eventsCSV := strings.TrimSpace(req.EventsCSV)
		targetURL := strings.TrimSpace(req.URL)
		if name == "" || eventsCSV == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "name and events_csv are required"})
		}
		if len(name) > 128 || len(eventsCSV) > 256 || len(targetURL) > 512 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "name, events_csv or url is too long"})
		}
		if err := validateEventWebhookEvents(eventsCSV); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		if err := validateEventWebhookURL(targetURL); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		hook := EventWebhook{
			Name:      name,
			URL:       targetURL,
			EventsCSV: eventsCSV,
			Secret:    req.Secret,
			Enabled:   true,
		}
		if err := db.GormDB.Create(&hook).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to save webhook"})
		}
		logAuditCtx(c, admin.ID, admin.Username, "EVENT_WEBHOOK_SAVE", hook.Name, "Success", "Created outbound event webhook")
		return c.JSON(http.StatusCreated, hook)
	}
}

func handleDELETEEventWebhook() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid id"})
		}
		res := db.GormDB.Delete(&EventWebhook{}, id)
		if res.Error != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to delete webhook")
		}
		if res.RowsAffected == 0 {
			return jsonError(c, http.StatusNotFound, "Webhook not found")
		}
		logAuditCtx(c, admin.ID, admin.Username, "EVENT_WEBHOOK_DELETE", fmt.Sprintf("%d", id), "Success", "Deleted outbound event webhook")
		return c.JSON(http.StatusOK, map[string]uint{"deleted": id})
	}
}
