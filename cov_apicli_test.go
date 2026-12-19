package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const covApicliAnon = -1

// covApicliDo serves one request against the given routes with claims for
// userID. The claims are deliberately over-privileged: the DB record must win.
func covApicliDo(t *testing.T, register func(g *echo.Group), userID int, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	e := echo.New()
	g := e.Group("/api")
	g.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if userID != covApicliAnon {
				mockClaimsContext(c, &UserClaims{ID: userID, Username: "u", IsAdmin: true})
			}
			return next(c)
		}
	})
	register(g)
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func covApicliWebhookRoutes(g *echo.Group) {
	g.GET("/admin/event-webhooks", handleGETEventWebhooks())
	g.POST("/admin/event-webhooks", handlePOSTEventWebhook())
	g.DELETE("/admin/event-webhooks/:id", handleDELETEEventWebhook())
}

func covApicliErr(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &e), rec.Body.String())
	return e["error"]
}

func covApicliAudit(t *testing.T, action, resource string) []db.AuditLog {
	t.Helper()
	var rows []db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ? AND resource = ?", action, resource).Find(&rows).Error)
	return rows
}

func covApicliDrainQueue() {
	for {
		select {
		case <-eventWebhookQueue:
		default:
			return
		}
	}
}

func TestCovApicli_EventWebhookAccessControl(t *testing.T) {
	setupMCPAuthzDB(t)
	routes := []struct{ method, path string }{
		{http.MethodGet, "/api/admin/event-webhooks"},
		{http.MethodPost, "/api/admin/event-webhooks"},
		{http.MethodDelete, "/api/admin/event-webhooks/1"},
	}
	body := `{"name":"n","url":"https://hooks.example.com/x","events_csv":"*"}`
	cases := []struct {
		name string
		user int
		want int
	}{
		{"no claims", covApicliAnon, http.StatusUnauthorized},
		{"unknown user", mcpUnknown, http.StatusUnauthorized},
		{"deactivated admin", mcpDeactivated, http.StatusForbidden},
		{"observer", mcpObserver, http.StatusForbidden},
		{"team deployer", mcpTeamDeploy, http.StatusForbidden},
		{"editor", mcpEditor, http.StatusForbidden},
	}
	for _, rt := range routes {
		for _, tc := range cases {
			t.Run(rt.method+"/"+tc.name, func(t *testing.T) {
				rec := covApicliDo(t, covApicliWebhookRoutes, tc.user, rt.method, rt.path, body)
				assert.Equal(t, tc.want, rec.Code, rec.Body.String())
				assert.NotEmpty(t, covApicliErr(t, rec))
			})
		}
	}
	var n int64
	require.NoError(t, db.GormDB.Model(&EventWebhook{}).Count(&n).Error)
	assert.Zero(t, n, "denied requests must not create webhooks")
}

func TestCovApicli_EventWebhookCreateValidation(t *testing.T) {
	setupMCPAuthzDB(t)
	long := func(prefix string, n int) string { return prefix + strings.Repeat("a", n-len(prefix)) }
	manyEvents := strings.Repeat("*,", 127) + "*" // 255 characters
	cases := []struct {
		name    string
		body    string
		wantErr string
	}{
		{"malformed json", `{"name":`, "Invalid request"},
		{"wrong field type", `{"name":5,"url":"https://hooks.example.com","events_csv":"*"}`, "Invalid request"},
		{"empty body", ``, "name and events_csv are required"},
		{"missing name", `{"url":"https://hooks.example.com","events_csv":"*"}`, "name and events_csv are required"},
		{"blank name", `{"name":"  ","url":"https://hooks.example.com","events_csv":"*"}`, "name and events_csv are required"},
		{"missing events", `{"name":"n","url":"https://hooks.example.com"}`, "name and events_csv are required"},
		{"name too long", `{"name":"` + strings.Repeat("n", 129) + `","url":"https://hooks.example.com","events_csv":"*"}`, "too long"},
		{"events too long", `{"name":"n","url":"https://hooks.example.com","events_csv":"` + strings.Repeat("*,", 129) + `*"}`, "too long"},
		{"url too long", `{"name":"n","url":"` + long("https://hooks.example.com/", 513) + `","events_csv":"*"}`, "too long"},
		{"unknown event", `{"name":"n","url":"https://hooks.example.com","events_csv":"container.died"}`, "unsupported event"},
		{"one unknown among valid events", `{"name":"n","url":"https://hooks.example.com","events_csv":"attention.opened,bogus"}`, "unsupported event"},
		{"empty list element", `{"name":"n","url":"https://hooks.example.com","events_csv":"attention.opened,"}`, "unsupported event"},
		{"events are case sensitive", `{"name":"n","url":"https://hooks.example.com","events_csv":"Attention.Opened"}`, "unsupported event"},
		{"missing url", `{"name":"n","events_csv":"*"}`, "https"},
		{"plain http", `{"name":"n","url":"http://hooks.example.com/x","events_csv":"*"}`, "https"},
		{"ftp scheme", `{"name":"n","url":"ftp://hooks.example.com/x","events_csv":"*"}`, "https"},
		{"scheme relative", `{"name":"n","url":"//hooks.example.com/x","events_csv":"*"}`, "https"},
		{"git transport helper", `{"name":"n","url":"https://hooks.example.com/x::y","events_csv":"*"}`, "transport"},
		{"loopback ipv4", `{"name":"n","url":"https://127.0.0.1/hook","events_csv":"*"}`, "not permitted"},
		{"ipv6 literal", `{"name":"n","url":"https://[::1]/hook","events_csv":"*"}`, "transport"},
		{"localhost", `{"name":"n","url":"https://localhost/hook","events_csv":"*"}`, "not permitted"},
		{"localhost subdomain", `{"name":"n","url":"https://api.localhost/hook","events_csv":"*"}`, "not permitted"},
		{"internal suffix", `{"name":"n","url":"https://metadata.google.internal/hook","events_csv":"*"}`, "not permitted"},
		{"cloud metadata address", `{"name":"n","url":"https://169.254.169.254/latest","events_csv":"*"}`, "not permitted"},
		{"unspecified address", `{"name":"n","url":"https://0.0.0.0/hook","events_csv":"*"}`, "not permitted"},
		{"multicast address", `{"name":"n","url":"https://224.0.0.1/hook","events_csv":"*"}`, "not permitted"},
		{"decimal encoded ip", `{"name":"n","url":"https://2130706433/hook","events_csv":"*"}`, "dotted-decimal"},
		{"hex encoded ip", `{"name":"n","url":"https://0x7f000001/hook","events_csv":"*"}`, "dotted-decimal"},
		{"url with whitespace in the host", `{"name":"n","url":"https://hooks .example.com/x","events_csv":"*"}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := covApicliDo(t, covApicliWebhookRoutes, mcpAdmin, http.MethodPost, "/api/admin/event-webhooks", tc.body)
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Contains(t, covApicliErr(t, rec), tc.wantErr)
		})
	}
	var n int64
	require.NoError(t, db.GormDB.Model(&EventWebhook{}).Count(&n).Error)
	assert.Zero(t, n, "rejected requests must not create webhooks")
	assert.Empty(t, covApicliAudit(t, "EVENT_WEBHOOK_SAVE", "n"))

	accepted := []struct{ name, body string }{
		{"name of exactly 128 characters", `{"name":"` + strings.Repeat("n", 128) + `","url":"https://hooks.example.com/x","events_csv":"*"}`},
		{"url of exactly 512 characters", `{"name":"u","url":"` + long("https://hooks.example.com/", 512) + `","events_csv":"*"}`},
		{"255 characters of events", `{"name":"e","url":"https://hooks.example.com/x","events_csv":"` + manyEvents + `"}`},
		{"events with spaces", `{"name":"s","url":"https://hooks.example.com/x","events_csv":" attention.opened , attention.resolved "}`},
		{"private address is only blocked at dial time", `{"name":"p","url":"https://10.1.2.3/hook","events_csv":"attention.opened"}`},
		{"unknown fields are ignored", `{"name":"f","url":"https://hooks.example.com/x","events_csv":"*","enabled":false,"id":99,"bogus":1}`},
	}
	for _, tc := range accepted {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			rec := covApicliDo(t, covApicliWebhookRoutes, mcpAdmin, http.MethodPost, "/api/admin/event-webhooks", tc.body)
			assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		})
	}
	var hook EventWebhook
	require.NoError(t, db.GormDB.Where("name = ?", "f").First(&hook).Error)
	assert.True(t, hook.Enabled, "the body cannot create a disabled webhook or choose its id")
	assert.NotEqual(t, uint(99), hook.ID)
}

func TestCovApicli_EventWebhookLifecycle(t *testing.T) {
	setupMCPAuthzDB(t)
	do := func(user int, method, path, body string) *httptest.ResponseRecorder {
		return covApicliDo(t, covApicliWebhookRoutes, user, method, path, body)
	}

	rec := do(mcpAdmin, http.MethodGet, "/api/admin/event-webhooks", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"webhooks":[]}`, rec.Body.String(), "an empty list is [] rather than null")

	rec = do(mcpAdmin, http.MethodPost, "/api/admin/event-webhooks",
		`{"name":" Pager ","url":" https://hooks.example.com/pager ","events_csv":" attention.opened ","secret":"s3cr3t-value"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var first map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &first))
	assert.Equal(t, "Pager", first["name"], "values are trimmed")
	assert.Equal(t, "https://hooks.example.com/pager", first["url"])
	assert.Equal(t, "attention.opened", first["events_csv"])
	assert.Equal(t, true, first["enabled"])
	assert.NotEmpty(t, first["created_at"])
	assert.NotContains(t, rec.Body.String(), "s3cr3t-value", "the secret is never returned")
	assert.NotContains(t, first, "secret")
	firstID := uint(first["id"].(float64))

	var hook EventWebhook
	require.NoError(t, db.GormDB.First(&hook, firstID).Error)
	assert.Equal(t, "s3cr3t-value", hook.Secret, "the secret round-trips through the vault serializer")

	rows := covApicliAudit(t, "EVENT_WEBHOOK_SAVE", "Pager")
	require.Len(t, rows, 1)
	assert.Equal(t, "Success", rows[0].Status)
	assert.Equal(t, uint(mcpAdmin), rows[0].UserID)
	assert.NotContains(t, rows[0].Message+rows[0].Details, "s3cr3t-value")

	rec = do(mcpAdmin, http.MethodPost, "/api/admin/event-webhooks", `{"name":"All","url":"https://hooks.example.com/all","events_csv":"*"}`)
	require.Equal(t, http.StatusCreated, rec.Code)
	var second map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &second))
	secondID := uint(second["id"].(float64))
	assert.Greater(t, secondID, firstID)

	// Data flow: both webhooks are listed newest first, without secrets.
	rec = do(mcpAdmin, http.MethodGet, "/api/admin/event-webhooks", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), "s3cr3t-value")
	var list struct {
		Webhooks []map[string]interface{} `json:"webhooks"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Len(t, list.Webhooks, 2)
	assert.Equal(t, "All", list.Webhooks[0]["name"])
	assert.Equal(t, "Pager", list.Webhooks[1]["name"])

	t.Run("delete rejects bad ids", func(t *testing.T) {
		for _, bad := range []string{"abc", "0", "-1", "1.5", "99999999999999999999", "1%20OR%201=1"} {
			rec := do(mcpAdmin, http.MethodDelete, "/api/admin/event-webhooks/"+bad, "")
			assert.Equal(t, http.StatusBadRequest, rec.Code, bad)
			assert.Equal(t, "Invalid id", covApicliErr(t, rec))
		}
		rec := do(mcpAdmin, http.MethodDelete, "/api/admin/event-webhooks/987654", "")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "Webhook not found", covApicliErr(t, rec))
		var n int64
		require.NoError(t, db.GormDB.Model(&EventWebhook{}).Count(&n).Error)
		assert.EqualValues(t, 2, n)
	})

	t.Run("delete removes only the requested webhook", func(t *testing.T) {
		rec := do(mcpAdmin, http.MethodDelete, fmt.Sprintf("/api/admin/event-webhooks/%d", firstID), "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.JSONEq(t, fmt.Sprintf(`{"deleted":%d}`, firstID), rec.Body.String())
		assert.Len(t, covApicliAudit(t, "EVENT_WEBHOOK_DELETE", fmt.Sprint(firstID)), 1)

		rec = do(mcpAdmin, http.MethodDelete, fmt.Sprintf("/api/admin/event-webhooks/%d", firstID), "")
		assert.Equal(t, http.StatusNotFound, rec.Code, "second delete")

		rec = do(mcpAdmin, http.MethodGet, "/api/admin/event-webhooks", "")
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
		require.Len(t, list.Webhooks, 1)
		assert.Equal(t, "All", list.Webhooks[0]["name"])
	})

	t.Run("database failures are reported", func(t *testing.T) {
		require.NoError(t, db.GormDB.Migrator().DropTable(&EventWebhook{}))
		rec := do(mcpAdmin, http.MethodGet, "/api/admin/event-webhooks", "")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to list webhooks", covApicliErr(t, rec))
		rec = do(mcpAdmin, http.MethodPost, "/api/admin/event-webhooks", `{"name":"x","url":"https://hooks.example.com/x","events_csv":"*"}`)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to save webhook", covApicliErr(t, rec))
		rec = do(mcpAdmin, http.MethodDelete, "/api/admin/event-webhooks/1", "")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to delete webhook", covApicliErr(t, rec))
	})
}

func TestCovApicli_WebhookMatchesEvent(t *testing.T) {
	cases := []struct {
		csv, kind string
		want      bool
	}{
		{"*", eventAttentionOpened, true},
		{"*", "anything", true},
		{eventAttentionOpened, eventAttentionOpened, true},
		{eventAttentionOpened, eventAttentionResolved, false},
		{" attention.opened , attention.resolved ", eventAttentionResolved, true},
		{"attention.opened,*", eventAttentionResolved, true},
		{"", eventAttentionOpened, false},
		{"attention.opened.extra", eventAttentionOpened, false},
		{"Attention.Opened", eventAttentionOpened, false},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%q matches %q", tc.csv, tc.kind), func(t *testing.T) {
			assert.Equal(t, tc.want, webhookMatchesEvent(tc.csv, tc.kind))
		})
	}
}

func TestCovApicli_PublicAddressClassification(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.255.255.254", "::1", "10.0.0.1", "172.16.5.5", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "100.127.255.255", "198.18.0.1", "198.19.255.255", "192.0.0.8", "0.0.0.0", "0.1.2.3",
		"240.0.0.1", "255.255.255.255", "224.0.0.1", "ff02::1", "fe80::1", "fc00::1", "::",
	}
	for _, ip := range blocked {
		assert.False(t, eventWebhookPublicIP(net.ParseIP(ip)), ip)
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "100.128.0.1", "198.20.0.1", "2606:4700:4700::1111", "93.184.216.34"} {
		assert.True(t, eventWebhookPublicIP(net.ParseIP(ip)), ip)
	}
	assert.False(t, eventWebhookPublicIP(nil), "an unparsable address is never public")
}

func TestCovApicli_PublicHTTPClient(t *testing.T) {
	hc := newPublicHTTPClient(1500 * time.Millisecond)
	assert.Equal(t, 1500*time.Millisecond, hc.Timeout)
	assert.Equal(t, http.ErrUseLastResponse, hc.CheckRedirect(nil, nil), "redirects are never followed")

	var hits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	for _, target := range []string{srv.URL, strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)} {
		// Resolving "localhost" can be slow on some hosts, so the timeout must not race the guard.
		slow := newPublicHTTPClient(15 * time.Second)
		err := postSignedWebhook(t.Context(), slow, target, "k", []byte(`{}`))
		require.Error(t, err, target)
		assert.Contains(t, err.Error(), "blocked non-public address")
	}
	mu.Lock()
	assert.Zero(t, hits, "the SSRF guard stops the connection before any request is sent")
	mu.Unlock()
}

func TestCovApicli_PostSignedWebhook(t *testing.T) {
	type seen struct {
		sig, ctype, method string
		body               []byte
	}
	var got seen
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = seen{sig: r.Header.Get("X-LightHouse-Signature"), ctype: r.Header.Get("Content-Type"), method: r.Method}
		got.body, _ = io.ReadAll(r.Body)
		w.WriteHeader(status)
	}))
	defer srv.Close()
	payload := []byte(`{"event":"attention.opened"}`)

	t.Run("signed delivery", func(t *testing.T) {
		require.NoError(t, postSignedWebhook(t.Context(), srv.Client(), srv.URL, "topsecret", payload))
		assert.Equal(t, http.MethodPost, got.method)
		assert.Equal(t, "application/json", got.ctype)
		assert.Equal(t, payload, got.body)
		assert.Equal(t, "sha256="+covGitops2Sha256("topsecret", payload), got.sig)
	})
	t.Run("no secret means no signature header", func(t *testing.T) {
		require.NoError(t, postSignedWebhook(t.Context(), srv.Client(), srv.URL, "", payload))
		assert.Empty(t, got.sig)
	})
	t.Run("error statuses fail the delivery", func(t *testing.T) {
		for _, code := range []int{400, 404, 429, 500, 503} {
			status = code
			err := postSignedWebhook(t.Context(), srv.Client(), srv.URL, "", payload)
			require.Error(t, err, code)
			assert.Equal(t, fmt.Sprintf("HTTP %d", code), err.Error())
		}
		status = http.StatusNoContent
		assert.NoError(t, postSignedWebhook(t.Context(), srv.Client(), srv.URL, "", payload))
	})
	t.Run("invalid target and unreachable host", func(t *testing.T) {
		assert.Error(t, postSignedWebhook(t.Context(), srv.Client(), "://bad", "", payload))
		assert.Error(t, postSignedWebhook(t.Context(), srv.Client(), "http://127.0.0.1:1/", "", payload))
	})
	t.Run("cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		assert.Error(t, postSignedWebhook(ctx, srv.Client(), srv.URL, "", payload))
	})
}

type covApicliReceiver struct {
	mu       sync.Mutex
	requests []covApicliRequest
	failWith int
}

type covApicliRequest struct {
	sig  string
	body map[string]string
	raw  []byte
}

func (r *covApicliReceiver) handler(w http.ResponseWriter, req *http.Request) {
	raw, _ := io.ReadAll(req.Body)
	var body map[string]string
	_ = json.Unmarshal(raw, &body)
	r.mu.Lock()
	r.requests = append(r.requests, covApicliRequest{sig: req.Header.Get("X-LightHouse-Signature"), body: body, raw: raw})
	status := r.failWith
	r.mu.Unlock()
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
}

func (r *covApicliReceiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.requests)
}

func TestCovApicli_EventDelivery(t *testing.T) {
	setupMCPAuthzDB(t)
	recv := &covApicliReceiver{}
	srv := httptest.NewServer(http.HandlerFunc(recv.handler))
	defer srv.Close()

	// Hooks are written straight to the table: the loopback URL would be refused by the API.
	mk := func(name, events, secret string, enabled bool) {
		t.Helper()
		h := EventWebhook{Name: name, URL: srv.URL, EventsCSV: events, Secret: secret, Enabled: true}
		require.NoError(t, db.GormDB.Create(&h).Error)
		if !enabled {
			require.NoError(t, db.GormDB.Model(&h).Update("enabled", false).Error)
		}
	}
	mk("opened-only", eventAttentionOpened, "sec-1", true)
	mk("wildcard", "*", "", true)
	mk("resolved-only", eventAttentionResolved, "sec-3", true)
	mk("disabled", "*", "sec-4", false)

	deliverEventWebhookJob(t.Context(), srv.Client(), outboundEventJob{EventKind: eventAttentionOpened, EntityID: "disk:full", Title: "Disk full"})
	require.Equal(t, 2, recv.count(), "only the enabled hooks subscribed to the event are called")
	signed, unsigned := 0, 0
	for _, r := range recv.requests {
		assert.Equal(t, eventAttentionOpened, r.body["event"])
		assert.Equal(t, "disk:full", r.body["id"])
		assert.Equal(t, "Disk full", r.body["title"])
		_, err := time.Parse(time.RFC3339, r.body["timestamp"])
		assert.NoError(t, err)
		if r.sig != "" {
			signed++
			assert.Equal(t, "sha256="+covGitops2Sha256("sec-1", r.raw), r.sig)
		} else {
			unsigned++
		}
	}
	assert.Equal(t, 1, signed)
	assert.Equal(t, 1, unsigned)

	t.Run("an event only wildcard hooks subscribe to reaches just them", func(t *testing.T) {
		before := recv.count()
		deliverEventWebhookJob(t.Context(), srv.Client(), outboundEventJob{EventKind: "container.died", EntityID: "x"})
		assert.Equal(t, before+1, recv.count())
	})

	t.Run("a failing receiver is retried until the context ends", func(t *testing.T) {
		recv.mu.Lock()
		recv.failWith = http.StatusInternalServerError
		recv.requests = nil
		recv.mu.Unlock()
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
		defer cancel()
		deliverEventWebhookJob(ctx, srv.Client(), outboundEventJob{EventKind: eventAttentionResolved, EntityID: "k", Title: "t"})
		assert.GreaterOrEqual(t, recv.count(), 1, "the first attempt is made")
		assert.LessOrEqual(t, recv.count(), 2, "delivery stops once the context is done")
	})

	t.Run("the SSRF-safe client never reaches a loopback receiver", func(t *testing.T) {
		recv.mu.Lock()
		recv.failWith = 0
		recv.requests = nil
		recv.mu.Unlock()
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
		defer cancel()
		deliverEventWebhookJob(ctx, newPublicHTTPClient(time.Second), outboundEventJob{EventKind: eventAttentionOpened, EntityID: "k"})
		assert.Zero(t, recv.count())
	})

	t.Run("no database", func(t *testing.T) {
		prev := db.GormDB
		db.GormDB = nil
		defer func() { db.GormDB = prev }()
		assert.NotPanics(t, func() {
			deliverEventWebhookJob(t.Context(), srv.Client(), outboundEventJob{EventKind: eventAttentionOpened})
		})
	})

	t.Run("unreadable webhook table", func(t *testing.T) {
		require.NoError(t, db.GormDB.Migrator().DropTable(&EventWebhook{}))
		before := recv.count()
		deliverEventWebhookJob(t.Context(), srv.Client(), outboundEventJob{EventKind: eventAttentionOpened})
		assert.Equal(t, before, recv.count())
	})
}

func TestCovApicli_AttentionEventsReachSubscribers(t *testing.T) {
	setupMCPAuthzDB(t)
	covApicliDrainQueue()
	defer covApicliDrainQueue()
	recv := &covApicliReceiver{}
	srv := httptest.NewServer(http.HandlerFunc(recv.handler))
	defer srv.Close()
	require.NoError(t, db.GormDB.Create(&EventWebhook{Name: "all", URL: srv.URL, EventsCSV: "*", Secret: "k", Enabled: true}).Error)

	drain := func() {
		for {
			select {
			case job := <-eventWebhookQueue:
				deliverEventWebhookJob(t.Context(), srv.Client(), job)
			default:
				return
			}
		}
	}

	since := time.Now().Add(-time.Second)
	_, err := RaiseAttention(AttentionInput{Key: "cov:apicli:disk", Title: "Disk almost full", Severity: AttentionHigh})
	require.NoError(t, err)
	time.Sleep(5 * time.Millisecond)
	cursor := emitAttentionEvents(since)
	assert.True(t, cursor.After(since))
	drain()
	require.Equal(t, 1, recv.count())
	assert.Equal(t, eventAttentionOpened, recv.requests[0].body["event"])
	assert.Equal(t, "cov:apicli:disk", recv.requests[0].body["id"])
	assert.Equal(t, "Disk almost full", recv.requests[0].body["title"])

	// Polling again without changes emits nothing.
	cursor = emitAttentionEvents(cursor)
	drain()
	assert.Equal(t, 1, recv.count())

	_, err = ResolveAttention("cov:apicli:disk", "freed space")
	require.NoError(t, err)
	time.Sleep(5 * time.Millisecond)
	emitAttentionEvents(cursor)
	drain()
	require.Equal(t, 2, recv.count())
	assert.Equal(t, eventAttentionResolved, recv.requests[1].body["event"])
	assert.Equal(t, "cov:apicli:disk", recv.requests[1].body["id"])

	t.Run("no database keeps the cursor", func(t *testing.T) {
		prev := db.GormDB
		db.GormDB = nil
		defer func() { db.GormDB = prev }()
		assert.Equal(t, since, emitAttentionEvents(since))
	})
	t.Run("unreadable attention table keeps the cursor", func(t *testing.T) {
		require.NoError(t, db.GormDB.Migrator().DropTable(&AttentionItem{}))
		assert.Equal(t, since, emitAttentionEvents(since))
	})
}

func TestCovApicli_EmitIsNonBlockingAndWorkerDrainsQueue(t *testing.T) {
	setupMCPAuthzDB(t)
	covApicliDrainQueue()
	defer covApicliDrainQueue()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < cap(eventWebhookQueue)+25; i++ {
			EmitEventWebhook(eventAttentionOpened, fmt.Sprint(i), "t")
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("EmitEventWebhook blocked on a full queue")
	}
	assert.Equal(t, cap(eventWebhookQueue), len(eventWebhookQueue), "overflow events are dropped")
	job := <-eventWebhookQueue
	assert.Equal(t, "0", job.EntityID, "the oldest events are kept in order")
	covApicliDrainQueue()

	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		runEventWebhookWorker(ctx, nil)
	}()
	EmitEventWebhook(eventAttentionOpened, "k", "t")
	deadline := time.Now().Add(2 * time.Second)
	for len(eventWebhookQueue) > 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	assert.Zero(t, len(eventWebhookQueue), "the worker consumes queued events")
	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("the worker did not stop when its context was cancelled")
	}
}

// ───────────────────────────── OpenAPI ─────────────────────────────

func covApicliOpenAPIRoute(g *echo.Group) { g.GET("/openapi.json", handleGETOpenAPI()) }

func covApicliDecodeDoc(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(body, &doc))
	return doc
}

func TestCovApicli_OpenAPIAccessAndContent(t *testing.T) {
	setupMCPAuthzDB(t)
	for _, tc := range []struct {
		name string
		user int
		want int
	}{
		{"no claims", covApicliAnon, http.StatusUnauthorized},
		{"unknown user", mcpUnknown, http.StatusUnauthorized},
		{"deactivated user", mcpDeactivated, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := covApicliDo(t, covApicliOpenAPIRoute, tc.user, http.MethodGet, "/api/openapi.json", "")
			assert.Equal(t, tc.want, rec.Code)
			assert.NotContains(t, rec.Body.String(), "openapi", "the specification is not leaked to rejected callers")
		})
	}

	// Any active user, regardless of role, may read the specification.
	for _, user := range []int{mcpObserver, mcpStarter, mcpAdmin} {
		rec := covApicliDo(t, covApicliOpenAPIRoute, user, http.MethodGet, "/api/openapi.json", "")
		require.Equal(t, http.StatusOK, rec.Code, "user %d", user)
		assert.Contains(t, rec.Header().Get("Content-Type"), "application/json")
	}

	rec := covApicliDo(t, covApicliOpenAPIRoute, mcpObserver, http.MethodGet, "/api/openapi.json", "")
	doc := covApicliDecodeDoc(t, rec.Body.Bytes())
	assert.Equal(t, "3.1.0", doc["openapi"])
	info := doc["info"].(map[string]interface{})
	assert.Equal(t, "LightHouse API", info["title"])
	assert.Equal(t, Version, info["version"])

	components := doc["components"].(map[string]interface{})
	schemes := components["securitySchemes"].(map[string]interface{})
	bearer := schemes["bearerAuth"].(map[string]interface{})
	assert.Equal(t, "http", bearer["type"])
	assert.Equal(t, "bearer", bearer["scheme"])
	assert.Equal(t, "JWT or PAT", bearer["bearerFormat"])
	schemas := components["schemas"].(map[string]interface{})
	for _, name := range []string{"Container", "Stack", "Operation", "AttentionItem", "User", "Team", "AuditLog", "Setting", "AlertRule"} {
		s, ok := schemas[name].(map[string]interface{})
		require.True(t, ok, "schema %s", name)
		assert.Equal(t, "object", s["type"])
		assert.NotEmpty(t, s["properties"], name)
	}

	other := covApicliDo(t, covApicliOpenAPIRoute, mcpAdmin, http.MethodGet, "/api/openapi.json", "")
	assert.Equal(t, rec.Body.String(), other.Body.String(), "the document is deterministic and caller-independent")
}

func TestCovApicli_OpenAPIDocumentsEveryRegisteredRoute(t *testing.T) {
	setupTestDB()
	e := buildRouter(nil, nil, false)
	doc := buildOpenAPIDocument()
	paths := doc["paths"].(map[string]map[string]interface{})

	opIDs := map[string]string{}
	for p, ops := range paths {
		assert.True(t, strings.HasPrefix(p, "/api/"), p)
		assert.NotContains(t, p, ":", "echo style parameters must be converted: %s", p)
		for method, raw := range ops {
			op := raw.(map[string]interface{})
			id, _ := op["operationId"].(string)
			require.NotEmpty(t, id, "%s %s", method, p)
			if prev, dup := opIDs[id]; dup {
				t.Errorf("operationId %q used by both %s and %s %s", id, prev, method, p)
			}
			opIDs[id] = method + " " + p
			assert.NotEmpty(t, op["summary"], "%s %s", method, p)
			responses := op["responses"].(map[string]interface{})
			for _, code := range []string{"200", "401", "403"} {
				assert.Contains(t, responses, code, "%s %s", method, p)
			}
			wantParams := strings.Count(p, "{")
			params, _ := op["parameters"].([]map[string]interface{})
			assert.Len(t, params, wantParams, "%s %s", method, p)
			for _, prm := range params {
				assert.Equal(t, "path", prm["in"])
				assert.Equal(t, true, prm["required"])
				assert.Contains(t, p, "{"+prm["name"].(string)+"}")
			}
		}
	}

	var missing []string
	covered := 0
	for _, rt := range e.Routes() {
		if !strings.HasPrefix(rt.Path, "/api/") || rt.Method == "echo_route_not_found" {
			continue
		}
		if _, annotated := LookupRouteAnnotation(rt.Method, rt.Path); !annotated {
			continue
		}
		ops, ok := paths[echoPathToOpenAPI(rt.Path)]
		if !ok || ops[strings.ToLower(rt.Method)] == nil {
			missing = append(missing, rt.Method+" "+rt.Path)
			continue
		}
		covered++
	}
	sort.Strings(missing)
	assert.Empty(t, missing, "registered routes missing from the OpenAPI document")
	assert.Greater(t, covered, 100, "the router exposes a large API surface")

	// Annotated routes outside /api (health, websockets, webhooks) are not documented.
	for _, k := range []string{"/health", "/metrics", "/hooks/gitops/{id}", "/ws/events"} {
		assert.NotContains(t, paths, k)
	}
	// This slice's own routes are documented with their path parameters.
	for _, c := range []struct{ path, method string }{
		{"/api/updates/policies/{id}", "put"},
		{"/api/updates/approvals/{id}/approve", "post"},
		{"/api/gitops/projects/{id}/pin", "post"},
		{"/api/admin/event-webhooks/{id}", "delete"},
		{"/api/openapi.json", "get"},
	} {
		require.Contains(t, paths, c.path)
		assert.Contains(t, paths[c.path], c.method, c.path)
	}
}

func TestCovApicli_OpenAPISecurityMetadata(t *testing.T) {
	setupTestDB()
	paths := buildOpenAPIDocument()["paths"].(map[string]map[string]interface{})
	anns := AllRouteAnnotations()
	checked := 0
	for key, ann := range anns {
		parts := strings.SplitN(key, " ", 2)
		if !strings.HasPrefix(parts[1], "/api/") {
			continue
		}
		op := paths[echoPathToOpenAPI(parts[1])][strings.ToLower(parts[0])].(map[string]interface{})
		assert.Equal(t, ann.Class, op["x-class"], key)
		assert.Equal(t, ann.Risk, op["x-risk"], key)
		if ann.Class == RoutePublic {
			assert.NotContains(t, op, "security", "%s is public", key)
		} else {
			assert.Equal(t, []map[string][]string{{"bearerAuth": {}}}, op["security"], key)
		}
		if ann.Summary != "" {
			assert.Equal(t, ann.Summary, op["summary"], key)
		} else {
			assert.Equal(t, key, op["summary"], "falls back to the route key")
		}
		checked++
	}
	assert.Greater(t, checked, 100)
	assert.NotContains(t, paths["/api/token"]["post"], "security", "login does not require a token")
	assert.Contains(t, paths["/api/containers"]["get"], "security")
}

func TestCovApicli_OpenAPIOperationIDs(t *testing.T) {
	for _, tc := range []struct{ method, path, want string }{
		{"GET", "/api/containers", "get_api_containers"},
		{"POST", "/api/containers/:id/start", "post_api_containers_id_start"},
		{"DELETE", "/api/admin/event-webhooks/:id", "delete_api_admin_event_webhooks_id"},
		{"GET", "/api/openapi.json", "get_api_openapi_json"},
		{"PUT", "/api/{id}/x", "put_api_id_x"},
	} {
		assert.Equal(t, tc.want, makeOperationID(tc.method, tc.path))
	}
	assert.Equal(t, "/api/a/{id}/b/{name}", echoPathToOpenAPI("/api/a/:id/b/:name"))
	assert.Equal(t, "/api/plain", echoPathToOpenAPI("/api/plain"))

	// Different paths that flatten to the same id still get unique operationIds.
	colliding := []string{"/api/zz-cov/a-b", "/api/zz-cov/a.b", "/api/zz-cov/a_b"}
	for _, p := range colliding {
		AnnotateRoute("GET", p, RouteAnnotation{Class: RouteAuthenticated, Risk: RiskRead})
	}
	defer func() {
		routeAnnMu.Lock()
		for _, p := range colliding {
			delete(routeAnn, routeAnnKey("GET", p))
		}
		routeAnnMu.Unlock()
	}()
	paths := buildOpenAPIDocument()["paths"].(map[string]map[string]interface{})
	ids := map[string]bool{}
	for _, p := range colliding {
		op := paths[p]["get"].(map[string]interface{})
		id := op["operationId"].(string)
		assert.False(t, ids[id], "duplicate operationId %s", id)
		ids[id] = true
	}
	assert.Len(t, ids, 3)
}

func TestCovApicli_OpenAPIAndWebhooksThroughTheRouter(t *testing.T) {
	prevAccess, prevOrigins := ClientAccessEnabled, allowedOrigins
	ClientAccessEnabled, allowedOrigins = false, nil
	t.Cleanup(func() { ClientAccessEnabled, allowedOrigins = prevAccess, prevOrigins })
	setupTestDB()
	e := buildRouter(nil, nil, false)
	mkToken := func(name string, admin bool) string {
		t.Helper()
		u := db.User{Username: name, Email: name + "@t", IsAdmin: admin, IsActive: true, PasswordChanged: true, PasswordVersion: 1}
		require.NoError(t, db.GormDB.Create(&u).Error)
		claims := &UserClaims{
			ID: int(u.ID), Username: u.Username, IsAdmin: admin, IsActive: true, PasswordChanged: true, PasswordVersion: 1,
			RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))},
		}
		tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(SECRET_KEY)
		require.NoError(t, err)
		return tok
	}
	n := 0
	call := func(token, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		n++
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = fmt.Sprintf("10.9.%d.%d:1234", n/250, n%250+1)
		req.Header.Set(headerLightHouseClient, "web")
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		return rec
	}
	admin := mkToken("cov-apicli-admin", true)
	viewer := mkToken("cov-apicli-viewer", false)

	assert.Equal(t, http.StatusUnauthorized, call("", http.MethodGet, "/api/openapi.json", "").Code)
	rec := call(viewer, http.MethodGet, "/api/openapi.json", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "3.1.0", covApicliDecodeDoc(t, rec.Body.Bytes())["openapi"])

	assert.Equal(t, http.StatusUnauthorized, call("", http.MethodGet, "/api/admin/event-webhooks", "").Code)
	assert.Equal(t, http.StatusForbidden, call(viewer, http.MethodGet, "/api/admin/event-webhooks", "").Code)
	assert.Equal(t, http.StatusForbidden, call(viewer, http.MethodPost, "/api/admin/event-webhooks", `{"name":"x","url":"https://hooks.example.com","events_csv":"*"}`).Code)

	rec = call(admin, http.MethodPost, "/api/admin/event-webhooks", `{"name":"routed","url":"https://hooks.example.com/r","events_csv":"attention.resolved","secret":"abc"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var created EventWebhook
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	rec = call(admin, http.MethodGet, "/api/admin/event-webhooks", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "routed")
	assert.NotContains(t, rec.Body.String(), `"abc"`)
	rec = call(admin, http.MethodDelete, fmt.Sprintf("/api/admin/event-webhooks/%d", created.ID), "")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, http.StatusNotFound, call(admin, http.MethodDelete, fmt.Sprintf("/api/admin/event-webhooks/%d", created.ID), "").Code)
}
