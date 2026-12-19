package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Users seeded by covReportsSetup. IDs are far from the ones other fixtures use.
const (
	covReportsAdmin    = 101 // administrator
	covReportsViewer   = 102 // active, no permissions
	covReportsDeployer = 103 // can create deployments, restricted to ^web-.*$
	covReportsEditor   = 104 // can edit deployments, restricted to ^web-.*$
	covReportsOperator = 105 // can start containers, restricted to ^web-.*$
	covReportsInactive = 106 // administrator whose account is deactivated
	covReportsUnknown  = 999 // not in the database
)

func covReportsSetup(t *testing.T) {
	t.Helper()
	require.NoError(t, db.InitDB(":memory:"))
	users := []db.User{
		{ID: covReportsAdmin, Username: "root", Email: "root@t", IsAdmin: true, IsActive: true},
		{ID: covReportsViewer, Username: "viewer", Email: "viewer@t", IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^nothing$"},
		{ID: covReportsDeployer, Username: "deployer", Email: "deployer@t", IsActive: true, CanCreateDeployments: true, IsRestrictedAccess: true, AllowedContainers: "^web-.*$"},
		{ID: covReportsEditor, Username: "editor", Email: "editor@t", IsActive: true, CanEditDeployments: true, IsRestrictedAccess: true, AllowedContainers: "^web-.*$"},
		{ID: covReportsOperator, Username: "operator", Email: "operator@t", IsActive: true, CanStart: true, IsRestrictedAccess: true, AllowedContainers: "^web-.*$"},
		{ID: covReportsInactive, Username: "gone", Email: "gone@t", IsAdmin: true, IsActive: true},
	}
	for i := range users {
		require.NoError(t, db.GormDB.Create(&users[i]).Error)
	}
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", covReportsInactive).Update("is_active", false).Error)
	patternGeneration.Add(1)
}

// covReportsApp mounts the real feature routes behind a stub authenticator:
// X-Cov-User carries the token's user id, X-Cov-Claim-Admin an (untrusted)
// admin claim. A request without X-Cov-User carries no token at all.
func covReportsApp(cli *client.Client) *echo.Echo {
	e := echo.New()
	auth := func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if raw := c.Request().Header.Get("X-Cov-User"); raw != "" {
				id, _ := strconv.Atoi(raw)
				tok := jwt.New(jwt.SigningMethodHS256)
				tok.Claims = &UserClaims{ID: id, IsAdmin: c.Request().Header.Get("X-Cov-Claim-Admin") == "1"}
				c.Set("user", tok)
			}
			return next(c)
		}
	}
	mountFeaturePublicRoutes(e, cli)
	mountFeatureRoutes(e.Group("/api", auth), cli)
	return e
}

func covReportsRequest(method, path, body string, uid int) *http.Request {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	if body != "" {
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	}
	if uid != 0 {
		req.Header.Set("X-Cov-User", strconv.Itoa(uid))
	}
	return req
}

func covReportsServe(e *echo.Echo, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func covReportsDo(e *echo.Echo, method, path, body string, uid int) *httptest.ResponseRecorder {
	return covReportsServe(e, covReportsRequest(method, path, body, uid))
}

func covReportsMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &m), rec.Body.String())
	return m
}

func covReportsAudits(t *testing.T, action string) []db.AuditLog {
	t.Helper()
	var rows []db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", action).Order("id ASC").Find(&rows).Error)
	return rows
}

func covReportsCount(t *testing.T, model interface{}) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(model).Count(&n).Error)
	return n
}

func covReportsAllowLoopback(t *testing.T) {
	t.Helper()
	prev := alerts.SkipSSRFCheck
	alerts.SkipSSRFCheck = true
	t.Cleanup(func() { alerts.SkipSSRFCheck = prev })
}

// covReportsSink is a fake webhook endpoint that records what it receives.
type covReportsSink struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []string
	paths  []string
}

func covReportsNewSink(t *testing.T, status int) *covReportsSink {
	t.Helper()
	s := &covReportsSink{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.bodies = append(s.bodies, string(b))
		s.paths = append(s.paths, r.URL.Path)
		s.mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *covReportsSink) received() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.bodies...)
}

// covReportsSMTP is a minimal SMTP server that accepts one message per connection.
type covReportsSMTP struct {
	Port       int
	rejectRcpt bool
	mu         sync.Mutex
	rcpts      []string
	messages   []string
}

func covReportsNewSMTP(t *testing.T, rejectRcpt bool) *covReportsSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	s := &covReportsSMTP{Port: ln.Addr().(*net.TCPAddr).Port, rejectRcpt: rejectRcpt}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

func (s *covReportsSMTP) serve(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	rd := bufio.NewReader(conn)
	say := func(line string) { _, _ = io.WriteString(conn, line+"\r\n") }
	say("220 fake ESMTP")
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			say("250 fake")
		case strings.HasPrefix(cmd, "MAIL"):
			say("250 ok")
		case strings.HasPrefix(cmd, "RCPT"):
			if s.rejectRcpt {
				say("550 no such user")
				continue
			}
			s.mu.Lock()
			s.rcpts = append(s.rcpts, strings.TrimSpace(line))
			s.mu.Unlock()
			say("250 ok")
		case cmd == "DATA":
			say("354 go ahead")
			var msg strings.Builder
			for {
				l, err := rd.ReadString('\n')
				if err != nil || strings.TrimRight(l, "\r\n") == "." {
					break
				}
				msg.WriteString(l)
			}
			s.mu.Lock()
			s.messages = append(s.messages, msg.String())
			s.mu.Unlock()
			say("250 queued")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func covReportsUseSMTP(t *testing.T, host string, port int) {
	t.Helper()
	var s db.Setting
	require.NoError(t, db.GormDB.FirstOrCreate(&s).Error)
	require.NoError(t, db.GormDB.Model(&s).Updates(map[string]interface{}{"smtp_host": host, "smtp_port": port, "smtp_user": ""}).Error)
}

// covReportsSub stores a subscription directly (bypassing request validation,
// which only accepts public https URLs).
func covReportsSub(t *testing.T, sub ReportSubscription) ReportSubscription {
	t.Helper()
	enabled := sub.Enabled
	require.NoError(t, db.GormDB.Create(&sub).Error)
	if !enabled {
		require.NoError(t, db.GormDB.Model(&sub).Update("enabled", false).Error)
		sub.Enabled = false
	}
	return sub
}

func TestCovReports_EveryRouteRequiresAnAdmin(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)

	endpoints := []struct{ method, path, body string }{
		{http.MethodGet, "/api/reports/preview", ""},
		{http.MethodGet, "/api/reports/subscriptions", ""},
		{http.MethodPost, "/api/reports/subscriptions", `{"name":"n","channel":"email","recipient":"a@b.co"}`},
		{http.MethodDelete, "/api/reports/subscriptions/1", ""},
		{http.MethodPost, "/api/reports/send", `{}`},
		{http.MethodGet, "/api/reports/runs", ""},
		{http.MethodGet, "/api/msp/summary", ""},
		{http.MethodGet, "/api/msp/tenants", ""},
		{http.MethodPost, "/api/msp/tenants", `{"slug":"acme","name":"Acme"}`},
		{http.MethodDelete, "/api/msp/tenants/1", ""},
		{http.MethodGet, "/api/msp/tenants/1/report", ""},
		{http.MethodPost, "/api/oncall/rotations", `{"name":"p","members_csv":"a"}`},
		{http.MethodDelete, "/api/oncall/rotations/1", ""},
		{http.MethodPost, "/api/oncall/ack-link", `{"alert_id":1}`},
	}
	callers := []struct {
		name  string
		uid   int
		admin string // value of the untrusted admin claim
		want  int
	}{
		{"no token", 0, "", http.StatusUnauthorized},
		{"token for a user that no longer exists", covReportsUnknown, "1", http.StatusUnauthorized},
		{"deactivated administrator", covReportsInactive, "1", http.StatusForbidden},
		{"user without permissions", covReportsViewer, "", http.StatusForbidden},
		{"deployer", covReportsDeployer, "", http.StatusForbidden},
		{"token claims admin but the account is not", covReportsViewer, "1", http.StatusForbidden},
	}
	for _, ep := range endpoints {
		for _, cl := range callers {
			t.Run(ep.method+" "+ep.path+" / "+cl.name, func(t *testing.T) {
				var r io.Reader
				if ep.body != "" {
					r = strings.NewReader(ep.body)
				}
				req := httptest.NewRequest(ep.method, ep.path, r)
				req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
				if cl.uid != 0 {
					req.Header.Set("X-Cov-User", strconv.Itoa(cl.uid))
				}
				if cl.admin != "" {
					req.Header.Set("X-Cov-Claim-Admin", cl.admin)
				}
				rec := httptest.NewRecorder()
				e.ServeHTTP(rec, req)
				assert.Equal(t, cl.want, rec.Code, rec.Body.String())
				assert.NotEmpty(t, covReportsMap(t, rec)["error"])
			})
		}
	}

	assert.Zero(t, covReportsCount(t, &ReportSubscription{}))
	assert.Zero(t, covReportsCount(t, &ReportRun{}))
	assert.Zero(t, covReportsCount(t, &Tenant{}))
	assert.Zero(t, covReportsCount(t, &OnCallRotation{}))
	for _, a := range []string{"REPORT_SUBSCRIPTION_SAVE", "REPORT_SEND", "MSP_TENANT_SAVE", "ONCALL_ROTATION_SAVE"} {
		assert.Empty(t, covReportsAudits(t, a), a)
	}
}

func TestCovReports_PreviewFormats(t *testing.T) {
	covReportsSetup(t)
	require.NoError(t, db.GormDB.Create(&db.AlertHistory{RuleName: "<b>loud</b>", ContainerName: "web", Timestamp: time.Now()}).Error)
	e := covReportsApp(nil)

	rec := covReportsDo(e, http.MethodGet, "/api/reports/preview", "", covReportsAdmin)
	require.Equal(t, http.StatusOK, rec.Code)
	body := covReportsMap(t, rec)
	assert.Equal(t, "24h", body["window"], "no window defaults to 24h")
	assert.Contains(t, body["title"], "LightHouse Operations Report")
	assert.GreaterOrEqual(t, len(body["sections"].([]interface{})), 8)

	for q, want := range map[string]string{"?window=7d": "7d", "?window=30D": "30d", "?window=bogus": "24h", "?window=%20": "24h"} {
		rec = covReportsDo(e, http.MethodGet, "/api/reports/preview"+q, "", covReportsAdmin)
		require.Equal(t, http.StatusOK, rec.Code, q)
		assert.Equal(t, want, covReportsMap(t, rec)["window"], q)
	}

	rec = covReportsDo(e, http.MethodGet, "/api/reports/preview?format=HTML&window=7d", "", covReportsAdmin)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("Content-Type"), "text/html")
	assert.Contains(t, rec.Body.String(), "<h1>LightHouse Operations Report (7d)</h1>")
	assert.NotContains(t, rec.Body.String(), "<b>loud</b>", "alert rule names are escaped")
	assert.Contains(t, rec.Body.String(), "&lt;b&gt;loud&lt;/b&gt;")

	rec = covReportsDo(e, http.MethodGet, "/api/reports/preview?format=csv", "", covReportsAdmin)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "text/csv; charset=utf-8", rec.Header().Get("Content-Type"))
	assert.Contains(t, rec.Header().Get("Content-Disposition"), "lighthouse-report.csv")
	assert.True(t, strings.HasPrefix(rec.Body.String(), "section_id,title,summary\n"))
	assert.Contains(t, rec.Body.String(), "incidents,Alerts & Incidents,1 alert events since")

	rec = covReportsDo(e, http.MethodGet, "/api/reports/preview?format=pdf", "", covReportsAdmin)
	assert.Equal(t, http.StatusOK, rec.Code, "an unknown format falls back to JSON")
	assert.Contains(t, rec.Header().Get("Content-Type"), "application/json")
}

func TestCovReports_PreviewCountsContainersFromDocker(t *testing.T) {
	covReportsSetup(t)
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/containers/json") {
			return makeResponse(http.StatusOK, `[{"Id":"a","Names":["/a"],"State":"running"},{"Id":"b","Names":["/b"],"State":"exited"},{"Id":"c","Names":["/c"],"State":"running"}]`), nil
		}
		return makeResponse(http.StatusNotFound, `{"message":"nope"}`), nil
	})
	rec := covReportsDo(covReportsApp(cli), http.MethodGet, "/api/reports/preview", "", covReportsAdmin)
	require.Equal(t, http.StatusOK, rec.Code)
	var rep OpsReport
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rep))
	for _, s := range rep.Sections {
		if s.ID == "availability" {
			assert.Equal(t, "2 running, 1 stopped", s.Summary)
			return
		}
	}
	t.Fatal("availability section missing")
}

func TestCovReports_SubscriptionLifecycle(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)

	rec := covReportsDo(e, http.MethodGet, "/api/reports/subscriptions", "", covReportsAdmin)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"subscriptions":[]}`, rec.Body.String())

	// The server owns id, enabled, created_by, created_at and last_sent_at.
	rec = covReportsDo(e, http.MethodPost, "/api/reports/subscriptions",
		`{"id":777,"name":"  Weekly ops  ","window":" 7D ","schedule":"DAILY","channel":"Email","recipient":"Ops Team <ops@example.com>",`+
			`"enabled":false,"created_by":"mallory","last_sent_at":"2030-01-01T00:00:00Z","unknown_field":1}`, covReportsAdmin)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	created := covReportsMap(t, rec)
	assert.NotEqual(t, float64(777), created["id"])
	assert.Equal(t, "Weekly ops", created["name"])
	assert.Equal(t, "7d", created["window"])
	assert.Equal(t, "daily", created["schedule"])
	assert.Equal(t, "email", created["channel"])
	assert.Equal(t, "ops@example.com", created["recipient"], "display name is stripped")
	assert.Equal(t, true, created["enabled"])
	assert.Equal(t, "root", created["created_by"])
	assert.Nil(t, created["last_sent_at"])

	// Defaults for an otherwise empty request: weekly 7d email.
	rec = covReportsDo(e, http.MethodPost, "/api/reports/subscriptions", `{"name":"defaults","recipient":"a@b.co"}`, covReportsAdmin)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	second := covReportsMap(t, rec)
	assert.Equal(t, "weekly", second["schedule"])
	assert.Equal(t, "7d", second["window"])
	assert.Equal(t, "email", second["channel"])

	audits := covReportsAudits(t, "REPORT_SUBSCRIPTION_SAVE")
	require.Len(t, audits, 2)
	assert.Equal(t, fmt.Sprintf("%d", int(created["id"].(float64))), audits[0].Resource)
	assert.Equal(t, "Success", audits[0].Status)
	assert.Equal(t, uint(covReportsAdmin), audits[0].UserID)
	assert.Contains(t, audits[0].Message, "Weekly ops")

	// Subsequent GET sees both, newest first, with the stored values.
	rec = covReportsDo(e, http.MethodGet, "/api/reports/subscriptions", "", covReportsAdmin)
	require.Equal(t, http.StatusOK, rec.Code)
	list := covReportsMap(t, rec)["subscriptions"].([]interface{})
	require.Len(t, list, 2)
	assert.Equal(t, "defaults", list[0].(map[string]interface{})["name"])
	assert.Equal(t, "Weekly ops", list[1].(map[string]interface{})["name"])

	var stored ReportSubscription
	require.NoError(t, db.GormDB.First(&stored, uint(created["id"].(float64))).Error)
	assert.True(t, stored.Enabled)
	assert.Nil(t, stored.LastSentAt)
	assert.WithinDuration(t, time.Now(), stored.CreatedAt, time.Minute)

	// Delete one, then deleting it again is a 404.
	path := fmt.Sprintf("/api/reports/subscriptions/%d", stored.ID)
	rec = covReportsDo(e, http.MethodDelete, path, "", covReportsAdmin)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, fmt.Sprintf(`{"deleted":%d}`, stored.ID), rec.Body.String())
	assert.EqualValues(t, 1, covReportsCount(t, &ReportSubscription{}))
	del := covReportsAudits(t, "REPORT_SUBSCRIPTION_DELETE")
	require.Len(t, del, 1)
	assert.Equal(t, fmt.Sprintf("%d", stored.ID), del[0].Resource)

	rec = covReportsDo(e, http.MethodDelete, path, "", covReportsAdmin)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Len(t, covReportsAudits(t, "REPORT_SUBSCRIPTION_DELETE"), 1, "a failed delete is not audited as a success")

	rec = covReportsDo(e, http.MethodGet, "/api/reports/subscriptions", "", covReportsAdmin)
	assert.Len(t, covReportsMap(t, rec)["subscriptions"], 1)
}

func TestCovReports_SubscriptionValidation(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	email256 := strings.Repeat("a", 256-len("@example.com")) + "@example.com"

	cases := []struct {
		name string
		body string
		want int
		msg  string
	}{
		{"malformed JSON", `{"name":`, 400, "Invalid request"},
		{"JSON of the wrong type", `{"name":123}`, 400, "Invalid request"},
		{"empty body", ``, 400, "name is required"},
		{"blank name", `{"name":"   ","recipient":"a@b.co"}`, 400, "name is required"},
		{"name of 129 characters", `{"name":"` + strings.Repeat("n", 129) + `","recipient":"a@b.co"}`, 400, "max 128"},
		{"name of exactly 128 characters", `{"name":"` + strings.Repeat("n", 128) + `","recipient":"a@b.co"}`, 201, ""},
		{"unsupported window", `{"name":"x","window":"1y","recipient":"a@b.co"}`, 400, "window must be"},
		{"unsupported schedule", `{"name":"x","schedule":"hourly","recipient":"a@b.co"}`, 400, "schedule must be"},
		{"unsupported channel", `{"name":"x","channel":"fax","recipient":"1"}`, 400, "channel must be"},
		{"email without a recipient", `{"name":"x","channel":"email"}`, 400, "valid email"},
		{"email that is not an address", `{"name":"x","recipient":"not-an-email"}`, 400, "valid email"},
		{"email header injection", `{"name":"x","recipient":"a@b.co\r\nBcc: evil@x.co"}`, 400, "valid email"},
		{"recipient of 257 characters", `{"name":"x","recipient":"` + "a" + email256 + `"}`, 400, "too long"},
		{"recipient of exactly 256 characters", `{"name":"x","recipient":"` + email256 + `"}`, 201, ""},
		{"slack over plain http", `{"name":"x","channel":"slack","recipient":"http://hooks.example.com/x"}`, 400, "https"},
		{"slack to loopback", `{"name":"x","channel":"slack","recipient":"https://127.0.0.1/x"}`, 400, "https"},
		{"slack to localhost", `{"name":"x","channel":"slack","recipient":"https://localhost/x"}`, 400, "https"},
		{"slack to the cloud metadata address", `{"name":"x","channel":"webhook","recipient":"https://169.254.169.254/latest"}`, 400, "https"},
		{"webhook with a non-URL", `{"name":"x","channel":"webhook","recipient":"just text"}`, 400, "https"},
		{"slack with a public https URL", `{"name":"x","channel":"slack","recipient":"https://hooks.example.com/services/T/B/x"}`, 201, ""},
		{"webhook with a public https URL", `{"name":"x","channel":"WEBHOOK","recipient":"https://8.8.8.8/hook"}`, 201, ""},
		{"discord on a foreign host", `{"name":"x","channel":"discord","recipient":"https://evil.example.com/api/webhooks/1/a"}`, 400, "discord"},
		{"discord with the wrong path", `{"name":"x","channel":"discord","recipient":"https://discord.com/other/1/a"}`, 400, "discord"},
		{"discord webhook", `{"name":"x","channel":"discord","recipient":"https://discord.com/api/webhooks/123/abc"}`, 201, ""},
	}
	accepted := 0
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := covReportsDo(e, http.MethodPost, "/api/reports/subscriptions", tc.body, covReportsAdmin)
			require.Equal(t, tc.want, rec.Code, rec.Body.String())
			if tc.want == 201 {
				accepted++
				return
			}
			assert.Contains(t, covReportsMap(t, rec)["error"], tc.msg)
		})
	}
	assert.EqualValues(t, accepted, covReportsCount(t, &ReportSubscription{}), "rejected requests store nothing")
	assert.Len(t, covReportsAudits(t, "REPORT_SUBSCRIPTION_SAVE"), accepted)
}

func TestCovReports_DeleteSubscriptionRejectsBadIDs(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	keep := covReportsSub(t, ReportSubscription{Name: "keep", Channel: "email", Recipient: "a@b.co", Enabled: true})
	for _, id := range []string{"abc", "0", "-1", "1;DROP", "1%20OR%201=1", "99999999999"} {
		rec := covReportsDo(e, http.MethodDelete, "/api/reports/subscriptions/"+id, "", covReportsAdmin)
		assert.Equal(t, http.StatusBadRequest, rec.Code, id)
	}
	rec := covReportsDo(e, http.MethodDelete, "/api/reports/subscriptions/424242", "", covReportsAdmin)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.EqualValues(t, 1, covReportsCount(t, &ReportSubscription{}), "subscription %d must survive", keep.ID)
}

func TestCovReports_SendWithoutSubscriptionOnlyGenerates(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)

	rec := covReportsDo(e, http.MethodPost, "/api/reports/send", `{"window":"30d","format":"csv"}`, covReportsAdmin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	out := covReportsMap(t, rec)
	run := out["run"].(map[string]interface{})
	assert.Equal(t, "generated", run["status"])
	assert.Equal(t, "30d", run["window"])
	assert.Equal(t, "csv", run["format"])
	assert.Equal(t, "root", run["triggered_by"])
	assert.Equal(t, float64(0), run["subscription_id"])
	assert.Equal(t, "30d", out["report"].(map[string]interface{})["window"])

	// Missing/garbage bodies fall back to defaults instead of failing.
	for _, body := range []string{``, `{}`, `not json`, `{"subscription_id":"abc"}`} {
		rec = covReportsDo(e, http.MethodPost, "/api/reports/send", body, covReportsAdmin)
		require.Equal(t, http.StatusOK, rec.Code, body)
		r := covReportsMap(t, rec)["run"].(map[string]interface{})
		assert.Equal(t, "json", r["format"], body)
		assert.Equal(t, "24h", r["window"], body)
	}

	var runs []ReportRun
	require.NoError(t, db.GormDB.Order("id ASC").Find(&runs).Error)
	require.Len(t, runs, 5)
	assert.Equal(t, "generated", runs[0].Status)

	audits := covReportsAudits(t, "REPORT_SEND")
	require.Len(t, audits, 5)
	assert.Equal(t, "Generated", audits[0].Status)
	assert.Equal(t, fmt.Sprintf("%d", runs[0].ID), audits[0].Resource)
	assert.Equal(t, "root", audits[0].Username)

	// The runs appear on the next GET, newest first.
	rec = covReportsDo(e, http.MethodGet, "/api/reports/runs", "", covReportsAdmin)
	list := covReportsMap(t, rec)["runs"].([]interface{})
	require.Len(t, list, 5)
	assert.Equal(t, float64(runs[4].ID), list[0].(map[string]interface{})["id"])
}

func TestCovReports_SendUnknownSubscriptionIsNotFound(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	rec := covReportsDo(e, http.MethodPost, "/api/reports/send", `{"subscription_id":4242}`, covReportsAdmin)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Zero(t, covReportsCount(t, &ReportRun{}))
	assert.Empty(t, covReportsAudits(t, "REPORT_SEND"))
}

func TestCovReports_SendDeliversToEachChannel(t *testing.T) {
	covReportsSetup(t)
	covReportsAllowLoopback(t)
	e := covReportsApp(nil)
	require.NoError(t, db.GormDB.Create(&db.AuditLog{Username: "seed", Action: "X", Timestamp: time.Now()}).Error)

	slack := covReportsNewSink(t, http.StatusOK)
	discord := covReportsNewSink(t, http.StatusNoContent)
	hook := covReportsNewSink(t, http.StatusAccepted)
	smtp := covReportsNewSMTP(t, false)
	covReportsUseSMTP(t, "127.0.0.1", smtp.Port)

	subs := map[string]ReportSubscription{
		"slack":   covReportsSub(t, ReportSubscription{Name: "s", Window: "30d", Channel: "slack", Recipient: slack.URL + "/services/T/B/x", Enabled: true}),
		"discord": covReportsSub(t, ReportSubscription{Name: "d", Window: "7d", Channel: "discord", Recipient: discord.URL + "/api/webhooks/1/abc", Enabled: true}),
		"webhook": covReportsSub(t, ReportSubscription{Name: "w", Window: "24h", Channel: "webhook", Recipient: hook.URL + "/in", Enabled: true}),
		"email":   covReportsSub(t, ReportSubscription{Name: "m", Window: "7d", Channel: "email", Recipient: "ops@example.com", Enabled: true}),
	}

	for name, sub := range subs {
		rec := covReportsDo(e, http.MethodPost, "/api/reports/send", fmt.Sprintf(`{"subscription_id":%d}`, sub.ID), covReportsAdmin)
		require.Equal(t, http.StatusOK, rec.Code, "%s: %s", name, rec.Body.String())
		run := covReportsMap(t, rec)["run"].(map[string]interface{})
		assert.Equal(t, "delivered", run["status"], name)
		assert.Equal(t, float64(sub.ID), run["subscription_id"], name)
		assert.Equal(t, sub.Window, run["window"], "the subscription's window is the default for %s", name)
	}

	require.Len(t, slack.received(), 1)
	assert.Equal(t, "/services/T/B/x", slack.paths[0])
	assert.Contains(t, slack.received()[0], "LightHouse Operations Report (30d)")
	assert.Contains(t, slack.received()[0], "Container Availability")
	require.Len(t, discord.received(), 1)
	assert.Contains(t, discord.received()[0], "Operations Report (7d)")
	require.Len(t, hook.received(), 1)
	assert.Contains(t, hook.received()[0], "Container Availability")

	smtp.mu.Lock()
	defer smtp.mu.Unlock()
	require.Len(t, smtp.messages, 1)
	assert.Contains(t, smtp.messages[0], "To: ops@example.com")
	assert.Contains(t, smtp.messages[0], "Subject: LightHouse Operations Report (7d)")
	assert.Contains(t, smtp.messages[0], "<h2>Container Availability</h2>")
	require.Len(t, smtp.rcpts, 1)
	assert.Contains(t, smtp.rcpts[0], "ops@example.com")

	assert.EqualValues(t, 4, covReportsCount(t, &ReportRun{}))
	for _, a := range covReportsAudits(t, "REPORT_SEND") {
		assert.Equal(t, "Delivered", a.Status)
	}
}

func TestCovReports_SendReportsDeliveryFailures(t *testing.T) {
	covReportsSetup(t)
	covReportsAllowLoopback(t)
	e := covReportsApp(nil)

	broken := covReportsNewSink(t, http.StatusInternalServerError)
	dead := covReportsNewSink(t, http.StatusOK)
	deadURL := dead.URL + "/hook/SECRETTOKEN123"
	dead.Close()
	rejecting := covReportsNewSMTP(t, true)

	cases := []struct {
		name string
		sub  ReportSubscription
		smtp func()
		want string
	}{
		{"webhook answers 500", ReportSubscription{Channel: "slack", Recipient: broken.URL + "/x"}, nil, "status 500"},
		{"webhook is unreachable", ReportSubscription{Channel: "webhook", Recipient: deadURL}, nil, "HTTP request failed"},
		{"channel no longer supported", ReportSubscription{Channel: "fax", Recipient: "1"}, nil, `unsupported report channel "fax"`},
		{"discord address is no longer valid", ReportSubscription{Channel: "discord", Recipient: "https://evil.example.com/x"}, nil, "discord"},
		{"stored email address is invalid", ReportSubscription{Channel: "email", Recipient: "not-an-email"}, nil, "invalid recipient address"},
		{"SMTP is not configured", ReportSubscription{Channel: "email", Recipient: "a@b.co"}, func() { covReportsUseSMTP(t, "", 25) }, "SMTP is not configured"},
		{"SMTP server refuses the recipient", ReportSubscription{Channel: "email", Recipient: "a@b.co"}, func() { covReportsUseSMTP(t, "127.0.0.1", rejecting.Port) }, "no such user"},
		{"SMTP server is down", ReportSubscription{Channel: "email", Recipient: "a@b.co"}, func() { covReportsUseSMTP(t, "127.0.0.1", 1) }, ""},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.smtp != nil {
				tc.smtp()
			}
			tc.sub.Name, tc.sub.Enabled = fmt.Sprintf("sub-%d", i), true
			sub := covReportsSub(t, tc.sub)
			rec := covReportsDo(e, http.MethodPost, "/api/reports/send", fmt.Sprintf(`{"subscription_id":%d}`, sub.ID), covReportsAdmin)
			require.Equal(t, http.StatusBadGateway, rec.Code, rec.Body.String())
			out := covReportsMap(t, rec)
			assert.Contains(t, out["error"], "Report delivery failed")
			assert.Contains(t, out["error"], tc.want)
			assert.NotContains(t, rec.Body.String(), "SECRETTOKEN123", "a secret in the URL must not leak into the response")
			assert.Equal(t, "failed", out["run"].(map[string]interface{})["status"])

			var run ReportRun
			require.NoError(t, db.GormDB.Where("subscription_id = ?", sub.ID).First(&run).Error)
			assert.Equal(t, "failed", run.Status)
			audits := covReportsAudits(t, "REPORT_SEND")
			assert.Equal(t, "Failed", audits[len(audits)-1].Status)
		})
	}
}

func TestCovReports_SendRefusesLoopbackTargetsWhenSSRFGuardIsOn(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	sink := covReportsNewSink(t, http.StatusOK)
	sub := covReportsSub(t, ReportSubscription{Name: "internal", Channel: "webhook", Recipient: sink.URL + "/in", Enabled: true})

	rec := covReportsDo(e, http.MethodPost, "/api/reports/send", fmt.Sprintf(`{"subscription_id":%d}`, sub.ID), covReportsAdmin)
	assert.Equal(t, http.StatusBadGateway, rec.Code)
	assert.Contains(t, rec.Body.String(), "not allowed")
	assert.Empty(t, sink.received(), "nothing reached the internal endpoint")
}

func TestCovReports_RunsListIsCappedAtFifty(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	rec := covReportsDo(e, http.MethodGet, "/api/reports/runs", "", covReportsAdmin)
	assert.JSONEq(t, `{"runs":[]}`, rec.Body.String())

	for i := 1; i <= 55; i++ {
		require.NoError(t, db.GormDB.Create(&ReportRun{SubscriptionID: uint(i), Status: "delivered", TriggeredBy: "scheduler"}).Error)
	}
	rec = covReportsDo(e, http.MethodGet, "/api/reports/runs", "", covReportsAdmin)
	runs := covReportsMap(t, rec)["runs"].([]interface{})
	require.Len(t, runs, 50)
	assert.Equal(t, float64(55), runs[0].(map[string]interface{})["subscription_id"])
	assert.Equal(t, float64(6), runs[49].(map[string]interface{})["subscription_id"])
}

func TestCovReports_SchedulerDeliversOnlyDueEnabledSubscriptions(t *testing.T) {
	covReportsSetup(t)
	covReportsAllowLoopback(t)
	now := time.Now()
	good := covReportsNewSink(t, http.StatusOK)
	bad := covReportsNewSink(t, http.StatusBadGateway)
	untouched := covReportsNewSink(t, http.StatusOK)

	due := covReportsSub(t, ReportSubscription{Name: "due", Schedule: "daily", Channel: "slack", Recipient: good.URL + "/a", Enabled: true, CreatedAt: now.Add(-48 * time.Hour)})
	notDue := covReportsSub(t, ReportSubscription{Name: "fresh", Schedule: "weekly", Channel: "slack", Recipient: untouched.URL + "/b", Enabled: true, CreatedAt: now.Add(-time.Hour)})
	disabled := covReportsSub(t, ReportSubscription{Name: "off", Schedule: "daily", Channel: "slack", Recipient: untouched.URL + "/c", Enabled: false, CreatedAt: now.Add(-72 * time.Hour)})
	sentLast := now.Add(-40 * 24 * time.Hour)
	failing := covReportsSub(t, ReportSubscription{Name: "flaky", Schedule: "monthly", Channel: "webhook", Recipient: bad.URL + "/d", Enabled: true, CreatedAt: now.Add(-90 * 24 * time.Hour), LastSentAt: &sentLast})
	unsupported := covReportsSub(t, ReportSubscription{Name: "legacy", Schedule: "daily", Channel: "fax", Recipient: "1", Enabled: true, CreatedAt: now.Add(-48 * time.Hour)})

	deliverDueReports(context.Background(), nil, now)

	assert.Len(t, good.received(), 1)
	assert.Len(t, bad.received(), 1)
	assert.Empty(t, untouched.received(), "neither a subscription that is not due nor a disabled one is sent")

	status := map[uint]string{}
	var runs []ReportRun
	require.NoError(t, db.GormDB.Find(&runs).Error)
	for _, r := range runs {
		status[r.SubscriptionID] = r.Status
		assert.Equal(t, "scheduler", r.TriggeredBy)
		assert.Equal(t, "summary", r.Format)
	}
	assert.Equal(t, map[uint]string{due.ID: "delivered", failing.ID: "failed", unsupported.ID: "failed"}, status)

	for _, id := range []uint{due.ID, failing.ID, unsupported.ID} {
		var s ReportSubscription
		require.NoError(t, db.GormDB.First(&s, id).Error)
		require.NotNil(t, s.LastSentAt, "a failed delivery is still stamped so it is retried next period, not every tick")
		assert.WithinDuration(t, now, *s.LastSentAt, 2*time.Second)
	}
	for _, id := range []uint{notDue.ID, disabled.ID} {
		var s ReportSubscription
		require.NoError(t, db.GormDB.First(&s, id).Error)
		assert.Nil(t, s.LastSentAt)
	}

	// Running the scheduler again in the same period sends nothing more.
	deliverDueReports(context.Background(), nil, now.Add(time.Minute))
	assert.Len(t, good.received(), 1)
	assert.EqualValues(t, 3, covReportsCount(t, &ReportRun{}))

	// A cancelled context stops delivery before it starts.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	deliverDueReports(ctx, nil, now.Add(400*24*time.Hour))
	assert.EqualValues(t, 3, covReportsCount(t, &ReportRun{}))
}

func TestCovReports_SchedulerLoopAndNilDatabase(t *testing.T) {
	covReportsSetup(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { runReportScheduler(ctx, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not stop when its context was cancelled")
	}

	saved := db.GormDB
	db.GormDB = nil
	defer func() { db.GormDB = saved }()
	deliverDueReports(context.Background(), nil, time.Now()) // must not panic
}

func TestCovReports_MSPTenantLifecycle(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)

	rec := covReportsDo(e, http.MethodGet, "/api/msp/summary", "", covReportsAdmin)
	require.Equal(t, http.StatusOK, rec.Code)
	sum := covReportsMap(t, rec)
	assert.Equal(t, "organizational_only", sum["isolation"])
	assert.EqualValues(t, 0, sum["tenant_count"])
	assert.NotEmpty(t, sum["note"])

	rec = covReportsDo(e, http.MethodPost, "/api/msp/tenants", `{"id":55,"slug":"  ZETA-Corp ","name":"  Zeta  ","description":"d","extra":true}`, covReportsAdmin)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	zeta := covReportsMap(t, rec)
	assert.Equal(t, "zeta-corp", zeta["slug"])
	assert.Equal(t, "Zeta", zeta["name"])
	assert.NotEqual(t, float64(55), zeta["id"], "the client cannot choose the id")
	rec = covReportsDo(e, http.MethodPost, "/api/msp/tenants", `{"slug":"alpha","name":"Alpha"}`, covReportsAdmin)
	require.Equal(t, http.StatusCreated, rec.Code)
	alpha := covReportsMap(t, rec)

	audits := covReportsAudits(t, "MSP_TENANT_SAVE")
	require.Len(t, audits, 2)
	assert.Equal(t, "zeta-corp", audits[0].Resource)
	assert.Equal(t, "Success", audits[0].Status)

	// Listed by name, in both the list and the summary.
	for _, p := range []string{"/api/msp/tenants", "/api/msp/summary"} {
		rec = covReportsDo(e, http.MethodGet, p, "", covReportsAdmin)
		tenants := covReportsMap(t, rec)["tenants"].([]interface{})
		require.Len(t, tenants, 2, p)
		assert.Equal(t, "Alpha", tenants[0].(map[string]interface{})["name"], p)
		assert.Equal(t, "Zeta", tenants[1].(map[string]interface{})["name"], p)
	}
	assert.EqualValues(t, 2, covReportsMap(t, covReportsDo(e, http.MethodGet, "/api/msp/summary", "", covReportsAdmin))["tenant_count"])

	// Deleting a tenant removes its nodes and members, and only its own.
	alphaID, zetaID := uint(alpha["id"].(float64)), uint(zeta["id"].(float64))
	require.NoError(t, db.GormDB.Create(&TenantNode{TenantID: alphaID, NodeID: "n1"}).Error)
	require.NoError(t, db.GormDB.Create(&TenantMember{TenantID: alphaID, UserID: covReportsViewer}).Error)
	require.NoError(t, db.GormDB.Create(&TenantNode{TenantID: zetaID, NodeID: "n2"}).Error)
	rec = covReportsDo(e, http.MethodDelete, fmt.Sprintf("/api/msp/tenants/%d", alphaID), "", covReportsAdmin)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, fmt.Sprintf(`{"deleted":%d}`, alphaID), rec.Body.String())
	assert.EqualValues(t, 1, covReportsCount(t, &Tenant{}))
	assert.EqualValues(t, 1, covReportsCount(t, &TenantNode{}))
	assert.Zero(t, covReportsCount(t, &TenantMember{}))
	del := covReportsAudits(t, "MSP_TENANT_DELETE")
	require.Len(t, del, 1)
	assert.Equal(t, fmt.Sprintf("%d", alphaID), del[0].Resource)

	rec = covReportsDo(e, http.MethodDelete, fmt.Sprintf("/api/msp/tenants/%d", alphaID), "", covReportsAdmin)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Len(t, covReportsAudits(t, "MSP_TENANT_DELETE"), 1)
}

func TestCovReports_MSPTenantValidation(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	require.Equal(t, http.StatusCreated, covReportsDo(e, http.MethodPost, "/api/msp/tenants", `{"slug":"acme","name":"Acme"}`, covReportsAdmin).Code)

	cases := []struct {
		name string
		body string
		want int
	}{
		{"malformed JSON", `{"slug":`, 400},
		{"empty body", ``, 400},
		{"missing name", `{"slug":"beta"}`, 400},
		{"blank name", `{"slug":"beta","name":"  "}`, 400},
		{"missing slug", `{"name":"Beta"}`, 400},
		{"slug too short", `{"slug":"ab","name":"Beta"}`, 400},
		{"slug of exactly 3 characters", `{"slug":"abc","name":"Beta"}`, 201},
		{"slug with an underscore", `{"slug":"be_ta","name":"Beta"}`, 400},
		{"slug with spaces", `{"slug":"be ta","name":"Beta"}`, 400},
		{"slug that traverses paths", `{"slug":"../etc","name":"Beta"}`, 400},
		{"slug starting with a dash", `{"slug":"-beta","name":"Beta"}`, 400},
		{"slug of 65 characters", `{"slug":"` + strings.Repeat("a", 65) + `","name":"Beta"}`, 400},
		{"slug of 64 characters", `{"slug":"` + strings.Repeat("a", 64) + `","name":"Beta"}`, 201},
		{"slug of 63 characters", `{"slug":"` + strings.Repeat("a", 63) + `","name":"Beta"}`, 201},
		{"name of 129 characters", `{"slug":"gamma","name":"` + strings.Repeat("n", 129) + `"}`, 400},
		{"name of 128 characters", `{"slug":"gamma","name":"` + strings.Repeat("n", 128) + `"}`, 201},
		{"description of 513 characters", `{"slug":"delta","name":"D","description":"` + strings.Repeat("d", 513) + `"}`, 400},
		{"description of 512 characters", `{"slug":"delta","name":"D","description":"` + strings.Repeat("d", 512) + `"}`, 201},
		{"duplicate slug", `{"slug":"acme","name":"Other"}`, 409},
		{"duplicate slug differing only by case", `{"slug":"ACME","name":"Other"}`, 409},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := covReportsDo(e, http.MethodPost, "/api/msp/tenants", tc.body, covReportsAdmin)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
		})
	}
	var acme Tenant
	require.NoError(t, db.GormDB.Where("slug = ?", "acme").First(&acme).Error)
	assert.Equal(t, "Acme", acme.Name, "a conflicting create does not overwrite")
	assert.EqualValues(t, 6, covReportsCount(t, &Tenant{}))
}

func TestCovReports_MSPTenantIDsAndReport(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	tenant := Tenant{Slug: "client-a", Name: "Client <A>"}
	require.NoError(t, db.GormDB.Create(&tenant).Error)

	for _, id := range []string{"abc", "0", "-3", "1%27%20OR%20%271%27=%271"} {
		assert.Equal(t, http.StatusBadRequest, covReportsDo(e, http.MethodDelete, "/api/msp/tenants/"+id, "", covReportsAdmin).Code, "delete "+id)
		assert.Equal(t, http.StatusBadRequest, covReportsDo(e, http.MethodGet, "/api/msp/tenants/"+id+"/report", "", covReportsAdmin).Code, "report "+id)
	}
	assert.Equal(t, http.StatusNotFound, covReportsDo(e, http.MethodDelete, "/api/msp/tenants/9999", "", covReportsAdmin).Code)
	assert.Equal(t, http.StatusNotFound, covReportsDo(e, http.MethodGet, "/api/msp/tenants/9999/report", "", covReportsAdmin).Code)
	assert.EqualValues(t, 1, covReportsCount(t, &Tenant{}))

	rec := covReportsDo(e, http.MethodGet, fmt.Sprintf("/api/msp/tenants/%d/report?window=30d", tenant.ID), "", covReportsAdmin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	out := covReportsMap(t, rec)
	assert.Equal(t, "organizational_only", out["isolation"])
	assert.Equal(t, "client-a", out["tenant"].(map[string]interface{})["slug"])
	rep := out["report"].(map[string]interface{})
	assert.Equal(t, "30d", rep["window"])
	assert.Equal(t, "Client <A>", rep["tenant_label"])
	assert.Contains(t, rep["title"], "Client <A>")
	assert.GreaterOrEqual(t, len(rep["sections"].([]interface{})), 8)
}

func TestCovReports_OnCallRotationLifecycle(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)

	// Any signed-in user may read the rotations.
	rec := covReportsDo(e, http.MethodGet, "/api/oncall/rotations", "", covReportsViewer)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"rotations":[]}`, rec.Body.String())
	assert.Equal(t, http.StatusUnauthorized, covReportsDo(e, http.MethodGet, "/api/oncall/rotations", "", 0).Code)
	assert.Equal(t, http.StatusUnauthorized, covReportsDo(e, http.MethodGet, "/api/oncall/rotations", "", covReportsUnknown).Code)
	assert.Equal(t, http.StatusForbidden, covReportsDo(e, http.MethodGet, "/api/oncall/rotations", "", covReportsInactive).Code)

	anchor := time.Now().UTC().Add(-49 * time.Hour).Format(time.RFC3339)
	rec = covReportsDo(e, http.MethodPost, "/api/oncall/rotations",
		fmt.Sprintf(`{"id":9,"name":"  primary ","cadence":" DAILY ","members_csv":" alice, bob ,, carol ","anchor_time":%q,"x":1}`, anchor), covReportsAdmin)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	primary := covReportsMap(t, rec)
	assert.NotEqual(t, float64(9), primary["id"])
	assert.Equal(t, "primary", primary["name"])
	assert.Equal(t, "daily", primary["cadence"])
	assert.Equal(t, "alice, bob ,, carol", primary["members_csv"])

	// Weekly is the default cadence and "now" the default anchor: the first member is on call.
	rec = covReportsDo(e, http.MethodPost, "/api/oncall/rotations", `{"name":"secondary","members_csv":"dave,erin"}`, covReportsAdmin)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Equal(t, "weekly", covReportsMap(t, rec)["cadence"])

	audits := covReportsAudits(t, "ONCALL_ROTATION_SAVE")
	require.Len(t, audits, 2)
	assert.Equal(t, "primary", audits[0].Resource)

	// 49 hours into a daily rotation of three people: the third is on call.
	rec = covReportsDo(e, http.MethodGet, "/api/oncall/rotations", "", covReportsViewer)
	list := covReportsMap(t, rec)["rotations"].([]interface{})
	require.Len(t, list, 2)
	first, second := list[0].(map[string]interface{}), list[1].(map[string]interface{})
	assert.Equal(t, "primary", first["name"])
	assert.Equal(t, "carol", first["current_on_call"])
	assert.Equal(t, "dave", second["current_on_call"])

	rec = covReportsDo(e, http.MethodDelete, fmt.Sprintf("/api/oncall/rotations/%d", int(first["id"].(float64))), "", covReportsAdmin)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.EqualValues(t, 1, covReportsCount(t, &OnCallRotation{}))
	del := covReportsAudits(t, "ONCALL_ROTATION_DELETE")
	require.Len(t, del, 1)
	assert.Equal(t, fmt.Sprintf("%d", int(first["id"].(float64))), del[0].Resource)
	assert.Equal(t, http.StatusNotFound, covReportsDo(e, http.MethodDelete, fmt.Sprintf("/api/oncall/rotations/%d", int(first["id"].(float64))), "", covReportsAdmin).Code)
	for _, id := range []string{"abc", "0", "-1", "1%20OR%201=1"} {
		assert.Equal(t, http.StatusBadRequest, covReportsDo(e, http.MethodDelete, "/api/oncall/rotations/"+id, "", covReportsAdmin).Code, id)
	}
	assert.EqualValues(t, 1, covReportsCount(t, &OnCallRotation{}))
}

func TestCovReports_OnCallRotationValidation(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	cases := []struct {
		name string
		body string
		want int
	}{
		{"malformed JSON", `{"name":`, 400},
		{"empty body", ``, 400},
		{"missing name", `{"members_csv":"a"}`, 400},
		{"missing members", `{"name":"p"}`, 400},
		{"blank members", `{"name":"p","members_csv":"   "}`, 400},
		{"members that are only separators", `{"name":"p","members_csv":" , ,, "}`, 400},
		{"name of 129 characters", `{"name":"` + strings.Repeat("n", 129) + `","members_csv":"a"}`, 400},
		{"members of 2049 characters", `{"name":"p","members_csv":"` + strings.Repeat("m", 2049) + `"}`, 400},
		{"unsupported cadence", `{"name":"p","cadence":"hourly","members_csv":"a"}`, 400},
		{"name of exactly 128 characters", `{"name":"` + strings.Repeat("n", 128) + `","members_csv":"a"}`, 201},
		{"members of exactly 2048 characters", `{"name":"big","members_csv":"` + strings.Repeat("m", 2048) + `"}`, 201},
		{"valid", `{"name":"p","cadence":"weekly","members_csv":"a,b"}`, 201},
		{"duplicate name", `{"name":"p","members_csv":"c"}`, 409},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := covReportsDo(e, http.MethodPost, "/api/oncall/rotations", tc.body, covReportsAdmin)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
		})
	}
	assert.EqualValues(t, 3, covReportsCount(t, &OnCallRotation{}))
	var p OnCallRotation
	require.NoError(t, db.GormDB.Where("name = ?", "p").First(&p).Error)
	assert.Equal(t, "a,b", p.MembersCSV, "a conflicting create does not overwrite")
}

func TestCovReports_ResolveCurrentOnCallEdges(t *testing.T) {
	anchor := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	weekly := OnCallRotation{Cadence: "weekly", MembersCSV: "a,b", AnchorTime: anchor}
	assert.Equal(t, "a", resolveCurrentOnCall(weekly, anchor.Add(-time.Hour)), "before the anchor the first member is on call")
	assert.Equal(t, "a", resolveCurrentOnCall(weekly, anchor.Add(6*24*time.Hour)))
	assert.Equal(t, "b", resolveCurrentOnCall(weekly, anchor.Add(7*24*time.Hour)))
	assert.Equal(t, "a", resolveCurrentOnCall(weekly, anchor.Add(14*24*time.Hour)), "the rotation wraps around")
	assert.Equal(t, "", resolveCurrentOnCall(OnCallRotation{MembersCSV: " , "}, anchor))
	fallback := OnCallRotation{Cadence: "DAILY", MembersCSV: "a,b", CreatedAt: anchor}
	assert.Equal(t, "b", resolveCurrentOnCall(fallback, anchor.Add(25*time.Hour)), "created_at anchors rotations without an anchor_time")
	assert.Equal(t, "a", resolveCurrentOnCall(OnCallRotation{MembersCSV: "a,b"}, anchor), "no anchor at all")
}

func covReportsIncident(t *testing.T, status string) (alerts.AlertIncident, db.AlertHistory) {
	t.Helper()
	inc := alerts.AlertIncident{ContainerName: "web", Title: "web down", Status: status}
	require.NoError(t, db.GormDB.Create(&inc).Error)
	hist := db.AlertHistory{RuleName: "r", ContainerName: "web", IncidentID: &inc.ID, Timestamp: time.Now()}
	require.NoError(t, db.GormDB.Create(&hist).Error)
	return inc, hist
}

func TestCovReports_AckLinkIssuanceValidation(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	_, hist := covReportsIncident(t, alerts.IncidentOpen)
	post := func(body string) *httptest.ResponseRecorder {
		return covReportsDo(e, http.MethodPost, "/api/oncall/ack-link", body, covReportsAdmin)
	}

	cases := []struct {
		name string
		body string
		want int
	}{
		{"malformed JSON", `{"alert_id":`, 400},
		{"empty body", ``, 400},
		{"missing alert id", `{"responder":"bob"}`, 400},
		{"zero alert id", `{"alert_id":0}`, 400},
		{"negative alert id", `{"alert_id":-4}`, 400},
		{"alert id of the wrong type", `{"alert_id":"1"}`, 400},
		{"unknown alert", `{"alert_id":987654}`, 404},
		{"responder containing the token separator", fmt.Sprintf(`{"alert_id":%d,"responder":"a|b"}`, hist.ID), 400},
		{"responder containing a line break", fmt.Sprintf(`{"alert_id":%d,"responder":"a\nb"}`, hist.ID), 400},
		{"responder of 129 characters", fmt.Sprintf(`{"alert_id":%d,"responder":%q}`, hist.ID, strings.Repeat("r", 129)), 400},
		{"responder of 128 characters", fmt.Sprintf(`{"alert_id":%d,"responder":%q}`, hist.ID, strings.Repeat("r", 128)), 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := post(tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			if tc.want != 200 {
				assert.NotEmpty(t, covReportsMap(t, rec)["error"])
				assert.NotContains(t, rec.Body.String(), "token")
			}
		})
	}
}

func TestCovReports_AckLinkEndToEnd(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	inc, hist := covReportsIncident(t, alerts.IncidentOpen)

	// Without a responder the link names the administrator who minted it.
	rec := covReportsDo(e, http.MethodPost, "/api/oncall/ack-link", fmt.Sprintf(`{"alert_id":%d}`, hist.ID), covReportsAdmin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	link := covReportsMap(t, rec)
	token := link["token"].(string)
	assert.Equal(t, "/ack/oncall/"+token, link["path"])
	id, who, ok := verifyOnCallAckToken(token, time.Now())
	require.True(t, ok)
	assert.Equal(t, hist.ID, id)
	assert.Equal(t, "root", who)
	_, _, ok = verifyOnCallAckToken(token, time.Now().Add(23*time.Hour))
	assert.True(t, ok, "valid for about a day")
	_, _, ok = verifyOnCallAckToken(token, time.Now().Add(25*time.Hour))
	assert.False(t, ok, "expired after a day")

	// Minting a link changes nothing by itself.
	var cur alerts.AlertIncident
	require.NoError(t, db.GormDB.First(&cur, inc.ID).Error)
	assert.Equal(t, alerts.IncidentOpen, cur.Status)

	// The link needs no session: opening it acknowledges the incident.
	custom := covReportsDo(e, http.MethodPost, "/api/oncall/ack-link", fmt.Sprintf(`{"alert_id":%d,"responder":"  <b>bob</b> "}`, hist.ID), covReportsAdmin)
	require.Equal(t, http.StatusOK, custom.Code)
	path := covReportsMap(t, custom)["path"].(string)

	rec = covReportsDo(e, http.MethodGet, path, "", 0)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("Content-Type"), "text/html")
	assert.Contains(t, rec.Body.String(), fmt.Sprintf("Alert #%d acknowledged by &lt;b&gt;bob&lt;/b&gt;", hist.ID))
	assert.NotContains(t, rec.Body.String(), "<b>bob</b>")

	require.NoError(t, db.GormDB.First(&cur, inc.ID).Error)
	assert.Equal(t, alerts.IncidentAcknowledged, cur.Status)
	assert.Equal(t, "<b>bob</b> (on-call link)", cur.AckedBy)
	require.NotNil(t, cur.AckedAt)
	var events []alerts.AlertIncidentEvent
	require.NoError(t, db.GormDB.Where("incident_id = ? AND kind = ?", inc.ID, "ack").Find(&events).Error)
	require.Len(t, events, 1)

	audits := covReportsAudits(t, "ONCALL_ACK")
	require.Len(t, audits, 1)
	assert.Equal(t, uint(0), audits[0].UserID, "the link is the only credential: there is no user")
	assert.Equal(t, "<b>bob</b>", audits[0].Username)
	assert.Equal(t, fmt.Sprintf("%d", hist.ID), audits[0].Resource)

	// Opening the same link again (e.g. a mail scanner) is harmless but audited.
	again := covReportsDo(e, http.MethodGet, path, "", 0)
	assert.Equal(t, http.StatusOK, again.Code)
	require.NoError(t, db.GormDB.Where("incident_id = ? AND kind = ?", inc.ID, "ack").Find(&events).Error)
	assert.Len(t, events, 1, "a second use adds no second acknowledgement")
	var after alerts.AlertIncident
	require.NoError(t, db.GormDB.First(&after, inc.ID).Error)
	assert.Equal(t, cur.AckedBy, after.AckedBy)
	assert.Len(t, covReportsAudits(t, "ONCALL_ACK"), 2)

	// Only GET is routed: the state change cannot be triggered any other way.
	assert.Equal(t, http.StatusMethodNotAllowed, covReportsDo(e, http.MethodPost, path, "", 0).Code)
}

func TestCovReports_AckLinkRejectsBadTokens(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	inc, hist := covReportsIncident(t, alerts.IncidentOpen)
	good := signOnCallAckToken(hist.ID, "bob", time.Now().Add(time.Hour).Unix())
	enc := base64.RawURLEncoding.EncodeToString
	payloadSig := func(payload string) string {
		return enc([]byte(payload)) + "." + enc(onCallAckMAC([]byte(payload)))
	}
	parts := strings.SplitN(good, ".", 2)
	otherPayload := enc([]byte(fmt.Sprintf("%d|mallory|%d", hist.ID, time.Now().Add(time.Hour).Unix())))
	// A MAC without the domain prefix, as another feature signing with the same key would produce.
	noDomain := func() string {
		payload := fmt.Sprintf("%d|bob|%d", hist.ID, time.Now().Add(time.Hour).Unix())
		return enc([]byte(payload)) + "." + enc(covReportsPlainMAC([]byte(payload)))
	}()

	tokens := map[string]string{
		"expired":                                 signOnCallAckToken(hist.ID, "bob", time.Now().Add(-time.Second).Unix()),
		"no separator":                            strings.ReplaceAll(good, ".", ""),
		"empty signature":                         parts[0] + ".",
		"payload that is not base64":              "!!!." + parts[1],
		"signature that is not base64":            parts[0] + ".!!!",
		"payload swapped under a valid signature": otherPayload + "." + parts[1],
		"truncated signature":                     good[:len(good)-4],
		"extra suffix":                            good + "x",
		"signature from another purpose":          noDomain,
		"too few fields":                          payloadSig("1|bob"),
		"non numeric alert id":                    payloadSig("abc|bob|9999999999"),
		"negative alert id":                       payloadSig("-1|bob|9999999999"),
		"non numeric expiry":                      payloadSig(fmt.Sprintf("%d|bob|soon", hist.ID)),
		"garbage":                                 "garbage",
	}
	for name, tok := range tokens {
		t.Run(name, func(t *testing.T) {
			rec := covReportsDo(e, http.MethodGet, "/ack/oncall/"+tok, "", 0)
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "Invalid or expired")
		})
	}
	var cur alerts.AlertIncident
	require.NoError(t, db.GormDB.First(&cur, inc.ID).Error)
	assert.Equal(t, alerts.IncidentOpen, cur.Status, "no rejected link acknowledged anything")
	assert.Empty(t, covReportsAudits(t, "ONCALL_ACK"))
}

func TestCovReports_AckLinkOutcomesForOtherAlertStates(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	token := func(alertID uint) string {
		return "/ack/oncall/" + signOnCallAckToken(alertID, "bob", time.Now().Add(time.Hour).Unix())
	}

	t.Run("alert was deleted", func(t *testing.T) {
		rec := covReportsDo(e, http.MethodGet, token(31337), "", 0)
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Contains(t, rec.Body.String(), "no longer exists")
	})

	t.Run("alert without an incident", func(t *testing.T) {
		h := db.AlertHistory{RuleName: "r", ContainerName: "web", Timestamp: time.Now()}
		require.NoError(t, db.GormDB.Create(&h).Error)
		rec := covReportsDo(e, http.MethodGet, token(h.ID), "", 0)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "no open incident")
		assert.Empty(t, covReportsAudits(t, "ONCALL_ACK"))
	})

	t.Run("incident already resolved", func(t *testing.T) {
		inc, h := covReportsIncident(t, alerts.IncidentResolved)
		rec := covReportsDo(e, http.MethodGet, token(h.ID), "", 0)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "already resolved")
		var cur alerts.AlertIncident
		require.NoError(t, db.GormDB.First(&cur, inc.ID).Error)
		assert.Equal(t, alerts.IncidentResolved, cur.Status, "a resolved incident is never reopened as acknowledged")
		assert.Empty(t, covReportsAudits(t, "ONCALL_ACK"))
	})

	t.Run("incident already acknowledged by someone else", func(t *testing.T) {
		inc, h := covReportsIncident(t, alerts.IncidentOpen)
		_, err := alerts.AckIncident(inc.ID, "alice", time.Now())
		require.NoError(t, err)
		rec := covReportsDo(e, http.MethodGet, token(h.ID), "", 0)
		assert.Equal(t, http.StatusOK, rec.Code)
		var cur alerts.AlertIncident
		require.NoError(t, db.GormDB.First(&cur, inc.ID).Error)
		assert.Equal(t, "alice", cur.AckedBy, "the first acknowledgement is kept")
	})

	t.Run("incident row is gone", func(t *testing.T) {
		missing := uint(424242)
		h := db.AlertHistory{RuleName: "r", ContainerName: "web", IncidentID: &missing, Timestamp: time.Now()}
		require.NoError(t, db.GormDB.Create(&h).Error)
		rec := covReportsDo(e, http.MethodGet, token(h.ID), "", 0)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Could not acknowledge")
	})
}

func covReportsPlainMAC(payload []byte) []byte {
	mac := hmac.New(sha256.New, SECRET_KEY)
	mac.Write(payload)
	return mac.Sum(nil)
}

func TestCovReports_StorageFailuresAreServerErrors(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	for _, m := range []interface{}{&ReportSubscription{}, &ReportRun{}, &Tenant{}, &OnCallRotation{}, &db.AlertHistory{}} {
		require.NoError(t, db.GormDB.Migrator().DropTable(m))
	}
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/reports/subscriptions", ""},
		{http.MethodPost, "/api/reports/subscriptions", `{"name":"n","recipient":"a@b.co"}`},
		{http.MethodDelete, "/api/reports/subscriptions/1", ""},
		{http.MethodGet, "/api/reports/runs", ""},
		{http.MethodGet, "/api/msp/summary", ""},
		{http.MethodGet, "/api/msp/tenants", ""},
		{http.MethodDelete, "/api/msp/tenants/1", ""},
		{http.MethodGet, "/api/oncall/rotations", ""},
		{http.MethodDelete, "/api/oncall/rotations/1", ""},
		{http.MethodPost, "/api/oncall/ack-link", `{"alert_id":1}`},
	} {
		rec := covReportsDo(e, tc.method, tc.path, tc.body, covReportsAdmin)
		assert.Equal(t, http.StatusInternalServerError, rec.Code, tc.method+" "+tc.path)
		assert.NotContains(t, rec.Body.String(), "no such table", "internal errors are not echoed to the client")
	}
}
