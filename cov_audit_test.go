package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	covAuditAdmin    = 1
	covAuditStaff    = 2
	covAuditInactive = 3
)

func covAuditEnv(t *testing.T) {
	t.Helper()
	setupAuditTestDB(t)
	prevSkip, prevMode, prevNode, prevLookup := auditSkipSSRFCheck, LighthouseMode, NodeID, auditLookupHost
	prevShell := AllowShell
	LighthouseMode, NodeID = "standalone", "local"
	auditSkipSSRFCheck = false
	t.Cleanup(func() {
		auditSkipSSRFCheck, LighthouseMode, NodeID, auditLookupHost = prevSkip, prevMode, prevNode, prevLookup
		AllowShell = prevShell
	})

	users := []db.User{
		{ID: covAuditAdmin, Username: "auditadmin", Email: "a@t", IsAdmin: true, IsActive: true},
		{ID: covAuditStaff, Username: "auditstaff", Email: "s@t", IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^web-.*"},
		{ID: covAuditInactive, Username: "auditgone", Email: "g@t", IsAdmin: true, IsActive: true},
	}
	for i := range users {
		require.NoError(t, db.GormDB.Create(&users[i]).Error)
	}
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", covAuditInactive).Update("is_active", false).Error)
}

var covAuditNames = map[int]string{covAuditAdmin: "auditadmin", covAuditStaff: "auditstaff", covAuditInactive: "auditgone"}

// covAuditCall invokes handler as userID (<=0: no claims) with deliberately
// over-privileged claims; requireAuditAdmin must consult the database instead.
func covAuditCall(t *testing.T, handler echo.HandlerFunc, method, target, body string, userID int, params map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	_, c, rec := newJSONRequestG(method, target, body)
	for k, v := range params {
		c.SetParamNames(k)
		c.SetParamValues(v)
	}
	if userID > 0 {
		mockClaimsContext(c, &UserClaims{ID: userID, Username: covAuditNames[userID], IsAdmin: true})
	}
	require.NoError(t, handler(c))
	return rec
}

func covAuditJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), "body=%s", rec.Body.String())
	return out
}

func covAuditErr(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	s, _ := covAuditJSON(t, rec)["error"].(string)
	return s
}

func covAuditRows(t *testing.T, action string) []db.AuditLog {
	t.Helper()
	var rows []db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", action).Order("id").Find(&rows).Error)
	return rows
}

func covAuditDocker(t *testing.T, containersJSON string) *client.Client {
	t.Helper()
	return mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Path, "/containers/json") {
			return makeResponse(http.StatusOK, containersJSON), nil
		}
		return makeResponse(http.StatusOK, `{}`), nil
	})
}

const covAuditContainers = `[
	{"Id":"c1","Names":["/web-api"],"Image":"nginx","State":"running"},
	{"Id":"c2","Names":["/db-main"],"Image":"postgres","State":"running"},
	{"Id":"c3","Names":["/lighthouse"],"Image":"lighthouse:latest","State":"running"}
]`

func TestCovAuditAuthMatrixAndRoutes(t *testing.T) {
	covAuditEnv(t)
	cli := covAuditDocker(t, covAuditContainers)
	e := covPolicyRouter(registerAuditRoutes, cli)

	type route struct{ method, path, body string }
	routes := []route{
		{http.MethodGet, "/api/admin/audit/verify", ""},
		{http.MethodGet, "/api/admin/audit/export", ""},
		{http.MethodGet, "/api/admin/audit/settings", ""},
		{http.MethodPut, "/api/admin/audit/settings", `{"retention_days":5}`},
		{http.MethodGet, "/api/admin/shell-sessions", ""},
		{http.MethodPost, "/api/admin/shell-sessions/abc/terminate", ""},
		{http.MethodGet, "/api/admin/shell-sessions/abc/cast", ""},
		{http.MethodGet, "/api/admin/access-review", ""},
		{http.MethodGet, "/api/admin/access-review/export", ""},
		{http.MethodGet, "/api/admin/access-review/diff", ""},
		{http.MethodGet, "/api/admin/access-review/snapshots", ""},
		{http.MethodPost, "/api/admin/access-review/snapshots", ""},
	}
	registered := map[string]bool{}
	for _, r := range e.Routes() {
		registered[r.Method+" "+r.Path] = true
	}
	for _, r := range routes {
		path := strings.NewReplacer("/abc/", "/:id/").Replace(r.path)
		assert.True(t, registered[r.method+" "+path], "%s %s is routed", r.method, path)

		assert.Equal(t, http.StatusUnauthorized, covPolicyServe(e, r.method, r.path, r.body, 0).Code, "%s %s anonymous", r.method, r.path)
		assert.Equal(t, http.StatusForbidden, covPolicyServe(e, r.method, r.path, r.body, covAuditStaff).Code, "%s %s non-admin", r.method, r.path)
		assert.Equal(t, http.StatusForbidden, covPolicyServe(e, r.method, r.path, r.body, covAuditInactive).Code, "%s %s deactivated admin", r.method, r.path)
		assert.Equal(t, http.StatusForbidden, covPolicyServe(e, r.method, r.path, r.body, 424242).Code, "%s %s unknown user", r.method, r.path)
	}
	assert.True(t, registered["GET /api/admin/access-review/export"])

	// Nothing above may have changed settings, created snapshots or written audit rows.
	assert.Equal(t, defaultAuditRetentionDays, getAuditRetentionDays())
	var n int64
	db.GormDB.Model(&AccessReviewSnapshot{}).Count(&n)
	assert.Zero(t, n)
	for _, act := range []string{auditActionAuditSettingsUpdate, auditActionAuditExport, auditActionAccessReviewSnapshot, auditActionAccessReviewExport} {
		assert.Empty(t, covAuditRows(t, act), act)
	}

	// Routed happy paths with path parameters.
	assert.Equal(t, http.StatusOK, covPolicyServe(e, http.MethodGet, "/api/admin/audit/settings", "", covAuditAdmin).Code)
	assert.Equal(t, http.StatusNotFound, covPolicyServe(e, http.MethodGet, "/api/admin/shell-sessions/missing/cast", "", covAuditAdmin).Code)
	assert.Equal(t, http.StatusNotFound, covPolicyServe(e, http.MethodPost, "/api/admin/shell-sessions/missing/terminate", "", covAuditAdmin).Code)
	assert.Equal(t, http.StatusCreated, covPolicyServe(e, http.MethodPost, "/api/admin/access-review/snapshots", "", covAuditAdmin).Code)
}

func TestCovAuditVerify(t *testing.T) {
	covAuditEnv(t)
	verify := func() (*httptest.ResponseRecorder, auditVerifyResult) {
		rec := covAuditCall(t, handleGETAuditVerify(), http.MethodGet, "/api/admin/audit/verify", "", covAuditAdmin, nil)
		var res auditVerifyResult
		if rec.Code == http.StatusOK {
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
		}
		return rec, res
	}

	rec, res := verify()
	require.Equal(t, http.StatusOK, rec.Code)
	assert.True(t, res.Valid)
	assert.Zero(t, res.Checked)

	for i := 1; i <= 3; i++ {
		logAudit(covAuditAdmin, "auditadmin", "TEST_ACTION", fmt.Sprintf("Res:%d", i), "Success", "msg")
	}
	_, res = verify()
	assert.True(t, res.Valid)
	assert.Equal(t, 3, res.Checked)
	assert.NotEmpty(t, res.HeadHash)

	var rows []db.AuditLog
	require.NoError(t, db.GormDB.Order("id").Find(&rows).Error)
	require.Len(t, rows, 3)
	assert.Equal(t, rows[2].Hash, res.HeadHash)

	t.Run("edited row is detected", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("id = ?", rows[1].ID).Update("message", "tampered").Error)
		_, res := verify()
		assert.False(t, res.Valid)
		assert.Equal(t, rows[1].ID, res.FirstBrokenID)
		assert.Contains(t, res.Reason, "tampered")
		require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("id = ?", rows[1].ID).Update("message", "msg").Error)
		_, res = verify()
		assert.True(t, res.Valid, "restoring the row restores validity")
	})

	t.Run("removed row is detected", func(t *testing.T) {
		require.NoError(t, db.GormDB.Delete(&db.AuditLog{}, rows[1].ID).Error)
		_, res := verify()
		assert.False(t, res.Valid)
		assert.Equal(t, rows[2].ID, res.FirstBrokenID)
		assert.Contains(t, res.Reason, "prev_hash mismatch")
	})

	t.Run("unhashed row after the chain started", func(t *testing.T) {
		require.NoError(t, db.GormDB.Exec("DELETE FROM audit_logs").Error)
		logAudit(covAuditAdmin, "auditadmin", "TEST_ACTION", "R", "Success", "m")
		require.NoError(t, db.GormDB.Create(&db.AuditLog{Username: "x", Action: "LEGACY", Resource: "r", Status: "Success"}).Error)
		_, res := verify()
		assert.False(t, res.Valid)
		assert.Contains(t, res.Reason, "unhashed row")
	})

	t.Run("storage failure", func(t *testing.T) {
		require.NoError(t, db.GormDB.Migrator().DropTable(&db.AuditLog{}))
		rec, _ := verify()
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to verify audit chain", covAuditErr(t, rec))
	})
}

func TestCovAuditExport(t *testing.T) {
	covAuditEnv(t)
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	seed := []db.AuditLog{
		{UserID: covAuditAdmin, Username: "auditadmin", NodeID: "n1", Action: "LOGIN", Resource: "Auth", Status: "Success", Message: "=SUM(A1)", Timestamp: base},
		{UserID: covAuditStaff, Username: "auditstaff", NodeID: "n2", Action: "CONTAINER_START", Resource: "Container:web_1", Status: "Failed", Message: "  =padded", Details: "\t@tab", Timestamp: base.Add(24 * time.Hour)},
		{UserID: covAuditStaff, Username: "auditstaff", Action: "CONTAINER_STOP", Resource: "Container:web%1", Status: "Success", Message: `100% "quoted", comma`, Timestamp: base.Add(48 * time.Hour)},
	}
	for i := range seed {
		require.NoError(t, writeAuditEntry(&seed[i]))
	}

	export := func(query string) *httptest.ResponseRecorder {
		return covAuditCall(t, handleGETAuditExport(), http.MethodGet, "/api/admin/audit/export"+query, "", covAuditAdmin, nil)
	}
	csvRows := func(rec *httptest.ResponseRecorder) [][]string {
		rows, err := csv.NewReader(bytes.NewReader(rec.Body.Bytes())).ReadAll()
		require.NoError(t, err, rec.Body.String())
		return rows
	}

	t.Run("rejects bad parameters before streaming", func(t *testing.T) {
		for query, want := range map[string]string{
			"?format=xml":          "format must be csv or json",
			"?limit=abc":           "invalid limit",
			"?limit=0":             "invalid limit",
			"?limit=-5":            "invalid limit",
			"?from=yesterday":      "invalid from timestamp",
			"?to=2026-13-45":       "invalid to timestamp",
			"?cursor=abc":          "invalid cursor",
			"?cursor=0":            "invalid cursor",
			"?format=json&limit=x": "invalid limit",
		} {
			rec := export(query)
			assert.Equal(t, http.StatusBadRequest, rec.Code, query)
			assert.Equal(t, want, covAuditErr(t, rec), query)
			assert.Contains(t, rec.Header().Get(echo.HeaderContentType), "application/json", "errors are JSON, not a half-written CSV: %s", query)
		}
		assert.Empty(t, covAuditRows(t, auditActionAuditExport))
	})

	t.Run("csv shape, headers, formula neutralisation and audit row", func(t *testing.T) {
		rec := export("")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "text/csv; charset=utf-8", rec.Header().Get(echo.HeaderContentType))
		assert.Contains(t, rec.Header().Get(echo.HeaderContentDisposition), "lighthouse-audit.csv")
		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		rows := csvRows(rec)
		require.Len(t, rows, 4)
		assert.Equal(t, []string{"id", "timestamp", "node_id", "user_id", "username", "actor_type", "ip", "request_id", "category", "action", "resource", "status", "message", "details", "prev_hash", "hash"}, rows[0])
		// Newest first.
		assert.Equal(t, "CONTAINER_STOP", rows[1][9])
		assert.Equal(t, `100% "quoted", comma`, rows[1][12], "quotes and commas survive CSV encoding")
		assert.Equal(t, "'  =padded", rows[2][12], "leading spaces do not hide a formula")
		assert.Equal(t, "'\t@tab", rows[2][13])
		assert.Equal(t, "'=SUM(A1)", rows[3][12])
		assert.NotEmpty(t, rows[3][15], "hash column is exported for offline verification")

		exp := covAuditRows(t, auditActionAuditExport)
		require.Len(t, exp, 1)
		assert.Equal(t, "auditadmin", exp[0].Username)
		assert.Contains(t, exp[0].Message, "Exported 3 audit record(s) as csv")
	})

	t.Run("json export honours filters", func(t *testing.T) {
		parse := func(query string) []map[string]interface{} {
			rec := export(query)
			require.Equal(t, http.StatusOK, rec.Code, query)
			assert.Contains(t, rec.Header().Get(echo.HeaderContentDisposition), "lighthouse-audit.json")
			var out []map[string]interface{}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
			return out
		}
		assert.Len(t, parse("?format=json"), 4, "three seeded rows plus the earlier AUDIT_EXPORT")
		assert.Len(t, parse("?format=JSON&user=AUDITSTAFF"), 2, "user filter is case-insensitive")
		assert.Len(t, parse("?format=json&action=login"), 1)
		assert.Len(t, parse("?format=json&node_id=n2"), 1)
		assert.Len(t, parse("?format=json&status=failed"), 1)
		assert.Len(t, parse("?format=json&limit=1"), 1)
		assert.Empty(t, parse("?format=json&user=nobody"), "no rows still yields a valid JSON array")

		// % and _ in free text are literals, not LIKE wildcards.
		assert.Len(t, parse("?format=json&resource=web%25"), 1)
		assert.Len(t, parse("?format=json&resource=web_"), 1)
		assert.Len(t, parse("?format=json&q=100%25"), 1)
		assert.Len(t, parse("?format=json&q=padded"), 1)

		// Date-only "to" covers the entire day; "from" starts at midnight.
		assert.Len(t, parse("?format=json&from=2026-12-01&to=2026-12-01&action=LOGIN"), 1)
		assert.Empty(t, parse("?format=json&from=2026-12-02&to=2026-12-02&action=LOGIN"))
		assert.Len(t, parse("?format=json&from=2026-12-02T00:00:00Z&to=2026-12-02T23:59:59Z&action=CONTAINER_START"), 1)
		assert.Len(t, parse("?format=json&from=2026-12-01%2010:00&to=2026-12-01T10:00:00.5Z&action=LOGIN"), 1)
	})

	t.Run("large exports are batched and capped", func(t *testing.T) {
		bulk := make([]db.AuditLog, 1200)
		for i := range bulk {
			bulk[i] = db.AuditLog{UserID: covAuditStaff, Username: "bulk", Action: "BULK", Resource: fmt.Sprintf("r%d", i), Status: "Success", Timestamp: base}
		}
		require.NoError(t, db.GormDB.CreateInBatches(&bulk, 200).Error)
		rec := export("?format=json&user=bulk&limit=1100")
		var out []map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		assert.Len(t, out, 1100, "limit spans multiple 500-row batches")
		seen := map[interface{}]bool{}
		for _, r := range out {
			assert.False(t, seen[r["id"]], "no row repeated across batches")
			seen[r["id"]] = true
		}
		rows := csvRows(export("?user=bulk&limit=999999"))
		assert.Len(t, rows, 1201, "limit above the maximum is clamped, all matching rows returned")
	})
}

func TestCovAuditQueryFiltersV2(t *testing.T) {
	covAuditEnv(t)
	for i := 0; i < 5; i++ {
		e := db.AuditLog{UserID: covAuditAdmin, Username: "auditadmin", Action: "LOGIN", Resource: "Auth", Status: "Success", Message: fmt.Sprintf("m%d", i)}
		require.NoError(t, writeAuditEntry(&e))
	}
	call := func(query string) *httptest.ResponseRecorder {
		_, c, rec := newJSONRequestG(http.MethodGet, "/api/admin/audit"+query, "")
		require.NoError(t, handleGETAuditV2(c))
		return rec
	}
	for query, want := range map[string]string{
		"?limit=0": "invalid limit", "?limit=abc": "invalid limit", "?page_size=-1": "invalid limit",
		"?cursor=x": "invalid cursor", "?from=bad": "invalid from timestamp", "?to=bad": "invalid to timestamp",
	} {
		rec := call(query)
		assert.Equal(t, http.StatusBadRequest, rec.Code, query)
		assert.Equal(t, want, covAuditErr(t, rec), query)
	}

	page := func(query string) (items []interface{}, next float64, more bool) {
		rec := call(query)
		require.Equal(t, http.StatusOK, rec.Code, query)
		body := covAuditJSON(t, rec)
		items, _ = body["items"].([]interface{})
		next, _ = body["next_cursor"].(float64)
		more, _ = body["has_more"].(bool)
		return
	}
	items, next, more := page("?page_size=2")
	assert.Len(t, items, 2)
	assert.True(t, more)
	assert.NotZero(t, next)
	items, next, more = page("?limit=9999&q=m3")
	assert.Len(t, items, 1, "limit is clamped to the maximum and q searches message text")
	assert.False(t, more)
	assert.Zero(t, next)

	// Legacy shape: array, and from/to need both to apply.
	rec := call("?from=2020-01-01")
	var arr []map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &arr))
	assert.Len(t, arr, 5)
	assert.Equal(t, "LOGIN", arr[0]["action"])
	assert.NotEmpty(t, arr[0]["category"])
	assert.NotEmpty(t, arr[0]["actor_type"])
}

func TestCovAuditSettings(t *testing.T) {
	covAuditEnv(t)
	get := func() map[string]interface{} {
		rec := covAuditCall(t, handleGETAuditSettings(), http.MethodGet, "/api/admin/audit/settings", "", covAuditAdmin, nil)
		require.Equal(t, http.StatusOK, rec.Code)
		return covAuditJSON(t, rec)
	}
	put := func(body string) *httptest.ResponseRecorder {
		return covAuditCall(t, handlePUTAuditSettings(), http.MethodPut, "/api/admin/audit/settings", body, covAuditAdmin, nil)
	}

	def := get()
	assert.EqualValues(t, defaultAuditRetentionDays, def["retention_days"])
	assert.EqualValues(t, defaultShellRetentionDays, def["shell_retention_days"])
	assert.Equal(t, false, def["shell_record_input"])
	assert.Equal(t, "", def["syslog_addr"])
	assert.Equal(t, "", def["webhook_url"])
	assert.Equal(t, false, def["has_webhook_url"])
	cats, _ := def["categories"].([]interface{})
	assert.Len(t, cats, len(auditAllCategories))

	t.Run("invalid values are rejected", func(t *testing.T) {
		for name, tc := range map[string]struct{ body, want string }{
			"malformed":             {`{"retention_days":`, "Invalid JSON payload"},
			"wrong type":            {`{"retention_days":"x"}`, "Invalid JSON payload"},
			"fractional":            {`{"retention_days":1.5}`, "Invalid JSON payload"},
			"bool wrong type":       {`{"shell_record_input":"yes"}`, "Invalid JSON payload"},
			"retention negative":    {`{"retention_days":-1}`, "retention_days must be between 0 and 36500"},
			"retention too large":   {`{"retention_days":36501}`, "retention_days must be between 0 and 36500"},
			"shell negative":        {`{"shell_retention_days":-1}`, "shell_retention_days must be between 0 and 36500"},
			"shell too large":       {`{"shell_retention_days":36501}`, "shell_retention_days must be between 0 and 36500"},
			"syslog no port":        {`{"syslog_addr":"loghost"}`, "syslog_addr must be host:port"},
			"syslog no host":        {`{"syslog_addr":"tcp://:514"}`, "syslog_addr must be host:port"},
			"syslog loopback":       {`{"syslog_addr":"127.0.0.1:514"}`, "not allowed"},
			"syslog private":        {`{"syslog_addr":"udp://10.0.0.5:514"}`, "not allowed"},
			"syslog metadata name":  {`{"syslog_addr":"metadata.google.internal:514"}`, "not allowed"},
			"syslog metadata ip":    {`{"syslog_addr":"169.254.169.254:514"}`, "not allowed"},
			"webhook loopback":      {`{"webhook_url":"http://127.0.0.1:9/hook"}`, "webhook_url is not allowed"},
			"webhook metadata":      {`{"webhook_url":"http://169.254.169.254/latest/meta-data"}`, "webhook_url is not allowed"},
			"webhook private":       {`{"webhook_url":"https://10.1.2.3/x"}`, "webhook_url is not allowed"},
			"webhook cgnat":         {`{"webhook_url":"http://100.64.0.1/x"}`, "webhook_url is not allowed"},
			"webhook ipv6 loopback": {`{"webhook_url":"http://[::1]/x"}`, "webhook_url is not allowed"},
			"webhook scheme":        {`{"webhook_url":"ftp://example.com/x"}`, "webhook_url is not allowed"},
			"webhook file":          {`{"webhook_url":"file:///etc/passwd"}`, "webhook_url is not allowed"},
			"webhook no host":       {`{"webhook_url":"http:///path"}`, "webhook_url is not allowed"},
		} {
			rec := put(tc.body)
			assert.Equal(t, http.StatusBadRequest, rec.Code, name)
			assert.Contains(t, covAuditErr(t, rec), tc.want, name)
		}
		assert.Equal(t, def, get(), "rejected requests change nothing")
		assert.Empty(t, covAuditRows(t, auditActionAuditSettingsUpdate))
	})

	t.Run("hostnames are resolved and every address must be public", func(t *testing.T) {
		auditLookupHost = func(host string) ([]string, error) {
			switch host {
			case "internal.example":
				return []string{"10.0.0.7"}, nil
			case "mixed.example":
				return []string{"93.184.216.34", "192.168.1.5"}, nil
			case "empty.example":
				return nil, nil
			}
			return nil, fmt.Errorf("no such host")
		}
		for _, host := range []string{"internal.example", "mixed.example", "empty.example", "nxdomain.example"} {
			rec := put(`{"webhook_url":"https://` + host + `/hook"}`)
			assert.Equal(t, http.StatusBadRequest, rec.Code, host)
			rec = put(`{"syslog_addr":"` + host + `:514"}`)
			assert.Equal(t, http.StatusBadRequest, rec.Code, host)
		}
		assert.Equal(t, def, get())
	})

	t.Run("a rejected request applies nothing", func(t *testing.T) {
		rec := put(`{"retention_days":10,"shell_retention_days":11,"shell_record_input":true,"syslog_addr":"127.0.0.1:514"}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, def, get(), "validation failures must not leave a half-applied configuration")

		rec = put(`{"retention_days":10,"webhook_url":"http://127.0.0.1/hook"}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, def, get())

		rec = put(`{"retention_days":10,"shell_retention_days":-4}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, def, get())
	})

	t.Run("update, boundaries and change summary", func(t *testing.T) {
		rec := put(`{"retention_days":30,"shell_retention_days":0,"shell_record_input":true,"unknown_field":1}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covAuditJSON(t, rec)
		assert.EqualValues(t, 30, body["retention_days"])
		assert.EqualValues(t, 0, body["shell_retention_days"], "0 disables shell retention")
		assert.Equal(t, true, body["shell_record_input"])
		assert.Equal(t, body["retention_days"], get()["retention_days"])
		assert.Equal(t, 30, getAuditRetentionDays())
		assert.Equal(t, 0, getShellRetentionDays())

		rows := covAuditRows(t, auditActionAuditSettingsUpdate)
		require.Len(t, rows, 1)
		assert.Equal(t, "auditadmin", rows[0].Username)
		assert.Contains(t, rows[0].Message, fmt.Sprintf("retention_days (%d -> 30)", defaultAuditRetentionDays))
		assert.Contains(t, rows[0].Message, "shell_retention_days (30 -> 0)")
		assert.Contains(t, rows[0].Message, "shell_record_input (false -> true)")

		// Same values again: accepted, but not reported as changes.
		rec = put(`{"retention_days":30}`)
		require.Equal(t, http.StatusOK, rec.Code)
		rows = covAuditRows(t, auditActionAuditSettingsUpdate)
		require.Len(t, rows, 2)
		assert.Equal(t, "Updated audit settings", rows[1].Message)

		for _, v := range []int{0, 36500} {
			rec = put(fmt.Sprintf(`{"retention_days":%d,"shell_retention_days":%d}`, v, v))
			require.Equal(t, http.StatusOK, rec.Code, "boundary %d", v)
			assert.Equal(t, v, getAuditRetentionDays())
		}
		assert.Equal(t, http.StatusOK, put(`{}`).Code, "an empty update is a no-op")
	})

	t.Run("syslog and webhook, secrets never echoed", func(t *testing.T) {
		auditSkipSSRFCheck = true // permit loopback targets; nothing listens there
		const hook = "http://127.0.0.1:9/hook?token=s3cr3t"
		rec := put(`{"syslog_addr":" udp://127.0.0.1:5514 ","webhook_url":"` + hook + `"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.NotContains(t, rec.Body.String(), "s3cr3t")
		body := covAuditJSON(t, rec)
		assert.Equal(t, "udp://127.0.0.1:5514", body["syslog_addr"])
		assert.Equal(t, true, body["has_webhook_url"])
		assert.Equal(t, hook, GetFeatureSecret(settingAuditWebhookURL))

		got := covAuditCall(t, handleGETAuditSettings(), http.MethodGet, "/s", "", covAuditAdmin, nil)
		assert.NotContains(t, got.Body.String(), "s3cr3t")
		assert.Equal(t, "", covAuditJSON(t, got)["webhook_url"])

		msgs := ""
		for _, r := range covAuditRows(t, auditActionAuditSettingsUpdate) {
			msgs += r.Message + "\n"
		}
		assert.Contains(t, msgs, "webhook_url (changed)")
		assert.NotContains(t, msgs, "s3cr3t", "secrets never reach the audit trail")

		// The masked placeholder and blanks keep the stored secret.
		for _, v := range []string{legacyMask, "   ", ""} {
			require.Equal(t, http.StatusOK, put(`{"webhook_url":"`+v+`"}`).Code)
			assert.Equal(t, hook, GetFeatureSecret(settingAuditWebhookURL), "value %q", v)
		}

		// clear_webhook_url wins over a supplied URL; syslog is cleared with a blank address.
		rec = put(`{"clear_webhook_url":true,"webhook_url":"http://127.0.0.1:9/other","syslog_addr":"  "}`)
		require.Equal(t, http.StatusOK, rec.Code)
		body = covAuditJSON(t, rec)
		assert.Equal(t, false, body["has_webhook_url"])
		assert.Equal(t, "", body["syslog_addr"])
		assert.Equal(t, "", GetFeatureSecret(settingAuditWebhookURL))
	})
}

func TestCovAuditShellSessions(t *testing.T) {
	covAuditEnv(t)
	now := time.Now().UTC()
	sessions := []ShellSession{
		{ID: "s-old", UserID: covAuditStaff, Username: "auditstaff", ContainerName: "web-1", NodeID: "local", Shell: "/bin/sh", StartedAt: now.Add(-3 * time.Hour), Status: shellStatusEnded},
		{ID: "s-mid", UserID: covAuditAdmin, Username: "AuditAdmin", ContainerName: "db-1", NodeID: "node-b", Shell: "/bin/bash", StartedAt: now.Add(-2 * time.Hour), Status: shellStatusTerminated},
		{ID: "s-new", UserID: covAuditStaff, Username: "auditstaff", ContainerName: "web-2", NodeID: "local", Shell: "/bin/sh", StartedAt: now.Add(-1 * time.Hour), Status: shellStatusActive},
	}
	for i := range sessions {
		require.NoError(t, db.GormDB.Create(&sessions[i]).Error)
	}
	list := func(query string) *httptest.ResponseRecorder {
		return covAuditCall(t, handleGETShellSessions(), http.MethodGet, "/api/admin/shell-sessions"+query, "", covAuditAdmin, nil)
	}
	ids := func(query string) []string {
		rec := list(query)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var body struct {
			Items       []ShellSession `json:"items"`
			RecordInput bool           `json:"record_input"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		out := []string{}
		for _, s := range body.Items {
			out = append(out, s.ID)
		}
		return out
	}

	t.Run("list, filter and limit", func(t *testing.T) {
		assert.Equal(t, []string{"s-new", "s-mid", "s-old"}, ids(""), "newest first")
		assert.Equal(t, []string{"s-new"}, ids("?status=ACTIVE"), "status is case-insensitive")
		assert.Equal(t, []string{"s-new", "s-old"}, ids("?user=AUDITSTAFF"))
		assert.Equal(t, []string{"s-mid"}, ids("?node_id=node-b"))
		assert.Equal(t, []string{"s-new"}, ids("?status=active&user=auditstaff&node_id=local"))
		assert.Equal(t, []string{"s-new", "s-mid"}, ids("?limit=2"))
		assert.Equal(t, []string{"s-new", "s-mid", "s-old"}, ids("?limit=100000"), "oversized limits are clamped, not rejected")
		assert.Empty(t, ids("?status=bogus"))
		for _, bad := range []string{"?limit=0", "?limit=-1", "?limit=abc", "?limit=1.5"} {
			rec := list(bad)
			assert.Equal(t, http.StatusBadRequest, rec.Code, bad)
			assert.Equal(t, "invalid limit", covAuditErr(t, rec))
		}

		var empty struct {
			Items json.RawMessage `json:"items"`
		}
		require.NoError(t, json.Unmarshal(list("?status=bogus").Body.Bytes(), &empty))
		assert.JSONEq(t, `[]`, string(empty.Items), "no sessions is an empty array, never null")
	})

	t.Run("record_input follows the audit setting", func(t *testing.T) {
		assert.Equal(t, false, covAuditJSON(t, list(""))["record_input"])
		require.Equal(t, http.StatusOK, covAuditCall(t, handlePUTAuditSettings(), http.MethodPut, "/s", `{"shell_record_input":true}`, covAuditAdmin, nil).Code)
		assert.Equal(t, true, covAuditJSON(t, list(""))["record_input"])
	})

	terminate := func(id string) *httptest.ResponseRecorder {
		return covAuditCall(t, handlePOSTShellSessionTerminate(), http.MethodPost, "/api/admin/shell-sessions/"+id+"/terminate", "", covAuditAdmin, map[string]string{"id": id})
	}

	t.Run("terminate validation", func(t *testing.T) {
		rec := terminate(strings.Repeat("x", 65))
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "Invalid session ID", covAuditErr(t, rec))
		rec = covAuditCall(t, handlePOSTShellSessionTerminate(), http.MethodPost, "/x", "", covAuditAdmin, map[string]string{"id": "  "})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		rec = terminate("nope")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "Shell session not found", covAuditErr(t, rec))
		for _, id := range []string{"s-old", "s-mid"} {
			rec = terminate(id)
			assert.Equal(t, http.StatusConflict, rec.Code, id)
			assert.Equal(t, "Shell session is no longer active", covAuditErr(t, rec))
		}
		assert.Empty(t, covAuditRows(t, auditActionShellTerminate))
	})

	t.Run("terminating an active row without a live shell marks it terminated", func(t *testing.T) {
		rec := terminate("s-new")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, "s-new", covAuditJSON(t, rec)["id"])
		assert.Equal(t, shellStatusTerminated, covAuditJSON(t, rec)["status"])
		var row ShellSession
		require.NoError(t, db.GormDB.First(&row, "id = ?", "s-new").Error)
		assert.Equal(t, shellStatusTerminated, row.Status)
		require.NotNil(t, row.EndedAt)
		logs := covAuditRows(t, auditActionShellTerminate)
		require.Len(t, logs, 1)
		assert.Equal(t, "ShellSession:s-new (web-2)", logs[0].Resource)
		assert.Contains(t, logs[0].Message, "auditstaff")
		assert.Equal(t, []string{"s-mid"}, ids("?status=terminated&node_id=node-b"))
	})

	t.Run("live shell is cancelled and its socket closed", func(t *testing.T) {
		require.NoError(t, db.GormDB.Create(&ShellSession{ID: "live-1", Username: "auditstaff", ContainerName: "web-3", StartedAt: now, Status: shellStatusActive}).Error)
		var cancelled, closed atomic.Bool
		h := &activeShellHandle{id: "live-1", cancel: func() { cancelled.Store(true) }, closeWS: func() { closed.Store(true) }}
		registerActiveShellSession(h)
		t.Cleanup(func() { unregisterActiveShellSession("live-1") })

		rec := terminate("live-1")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.True(t, cancelled.Load())
		assert.True(t, closed.Load())
		assert.True(t, h.terminated.Load())

		// A session the DB already considers ended is still terminable while a shell is live.
		require.NoError(t, db.GormDB.Model(&ShellSession{}).Where("id = ?", "live-1").Update("status", shellStatusEnded).Error)
		assert.Equal(t, http.StatusOK, terminate("live-1").Code)
		unregisterActiveShellSession("live-1")
		assert.Equal(t, http.StatusConflict, terminate("live-1").Code, "no live shell and the row is already terminated")
	})

	t.Run("storage failures", func(t *testing.T) {
		require.NoError(t, db.GormDB.Migrator().DropTable(&ShellSession{}))
		assert.Equal(t, http.StatusInternalServerError, list("").Code)
		assert.Equal(t, "Failed to fetch shell sessions", covAuditErr(t, list("")))
		rec := terminate("s-old")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to load shell session", covAuditErr(t, rec))
	})
}

func covAuditGzip(t *testing.T, payload string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, err := zw.Write([]byte(payload))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestCovAuditShellRecordingLifecycleAndCast(t *testing.T) {
	covAuditEnv(t)
	cast := func(id string) *httptest.ResponseRecorder {
		return covAuditCall(t, handleGETShellSessionCast(), http.MethodGet, "/api/admin/shell-sessions/"+id+"/cast", "", covAuditAdmin, map[string]string{"id": id})
	}

	t.Run("recorded shell -> terminate -> close -> cast", func(t *testing.T) {
		_, c, _ := newJSONRequestG(http.MethodGet, "/ws", "")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var closedWS atomic.Bool
		sess := beginShellSession(c, covAuditStaff, "auditstaff", "cid-1", "web-1", "", "/bin/sh", "", cancel, func() { closedWS.Store(true) })
		require.NotNil(t, sess)
		sess.recorder.RecordOutput([]byte("héllo wörld\r\n"))

		var row ShellSession
		require.NoError(t, db.GormDB.First(&row, "id = ?", sess.id).Error)
		assert.Equal(t, shellStatusActive, row.Status)
		assert.Equal(t, "local", row.NodeID, "empty node defaults to this node")
		assert.NotEmpty(t, covAuditRows(t, auditActionShellOpen))

		// No recording exists until the session closes.
		rec := cast(sess.id)
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "Recording not available for this session", covAuditErr(t, rec))

		term := covAuditCall(t, handlePOSTShellSessionTerminate(), http.MethodPost, "/t", "", covAuditAdmin, map[string]string{"id": sess.id})
		require.Equal(t, http.StatusOK, term.Code, term.Body.String())
		assert.True(t, closedWS.Load())
		assert.Error(t, ctx.Err(), "terminating cancels the shell's context")

		sess.Close(c)
		sess.Close(c) // idempotent
		require.NoError(t, db.GormDB.First(&row, "id = ?", sess.id).Error)
		assert.Equal(t, shellStatusTerminated, row.Status)
		assert.Positive(t, row.RecordingSize)
		assert.Len(t, covAuditRows(t, auditActionShellClose), 1)

		rec = cast(sess.id)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, "application/x-asciicast; charset=utf-8", rec.Header().Get(echo.HeaderContentType))
		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
		require.GreaterOrEqual(t, len(lines), 2)
		var header map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(lines[0]), &header))
		assert.EqualValues(t, 2, header["version"])
		assert.Contains(t, rec.Body.String(), "héllo wörld")

		views := covAuditRows(t, auditActionShellRecordingView)
		require.Len(t, views, 1)
		assert.Equal(t, "auditadmin", views[0].Username)
		assert.Contains(t, views[0].Resource, sess.id)
	})

	t.Run("validation and unavailable recordings", func(t *testing.T) {
		rec := cast(strings.Repeat("x", 65))
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "Invalid session ID", covAuditErr(t, rec))
		rec = covAuditCall(t, handleGETShellSessionCast(), http.MethodGet, "/x", "", covAuditAdmin, map[string]string{"id": " "})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		rec = cast("missing")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "Shell session not found", covAuditErr(t, rec))
		before := len(covAuditRows(t, auditActionShellRecordingView))

		require.NoError(t, db.GormDB.Create(&ShellSession{ID: "plain", Username: "u", ContainerName: "web-9", StartedAt: time.Now(), Status: shellStatusEnded}).Error)
		assert.Equal(t, http.StatusNotFound, cast("plain").Code, "session without recording")

		require.NoError(t, db.GormDB.Create(&ShellRecording{SessionID: "plain", Encoding: "", Data: []byte("raw-cast-bytes")}).Error)
		rec = cast("plain")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "raw-cast-bytes", rec.Body.String(), "non-gzip recordings are served as stored")

		require.NoError(t, db.GormDB.Model(&ShellRecording{}).Where("session_id = ?", "plain").Updates(map[string]interface{}{"encoding": "gzip", "data": []byte("not gzip")}).Error)
		rec = cast("plain")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to decode recording", covAuditErr(t, rec))

		good := covAuditGzip(t, strings.Repeat("0123456789", 2000))
		require.NoError(t, db.GormDB.Model(&ShellRecording{}).Where("session_id = ?", "plain").Update("data", good[:len(good)-12]).Error)
		rec = cast("plain")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to read recording", covAuditErr(t, rec), "truncated gzip stream")

		assert.Len(t, covAuditRows(t, auditActionShellRecordingView), before+1, "only the successful view is audited")
	})

	t.Run("oversized recordings are bounded", func(t *testing.T) {
		huge := covAuditGzip(t, strings.Repeat("A", shellRecordingMaxBytes+256*1024))
		require.NoError(t, db.GormDB.Model(&ShellRecording{}).Where("session_id = ?", "plain").Update("data", huge).Error)
		rec := cast("plain")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.LessOrEqual(t, rec.Body.Len(), shellRecordingMaxBytes+64*1024, "decompression bomb is capped")
	})

	t.Run("storage failure", func(t *testing.T) {
		require.NoError(t, db.GormDB.Migrator().DropTable(&ShellRecording{}))
		rec := cast("plain")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to load recording", covAuditErr(t, rec))
		require.NoError(t, db.GormDB.Migrator().DropTable(&ShellSession{}))
		rec = cast("plain")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to load shell session", covAuditErr(t, rec))
	})
}

func TestCovAuditRetentionDataFlow(t *testing.T) {
	covAuditEnv(t)
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -60)
	for i := 0; i < 3; i++ {
		e := db.AuditLog{UserID: covAuditAdmin, Username: "auditadmin", Action: "OLD", Resource: fmt.Sprint(i), Status: "Success", Timestamp: old}
		require.NoError(t, writeAuditEntry(&e))
	}
	recent := db.AuditLog{UserID: covAuditAdmin, Username: "auditadmin", Action: "RECENT", Resource: "r", Status: "Success", Timestamp: now}
	require.NoError(t, writeAuditEntry(&recent))
	require.NoError(t, db.GormDB.Create(&ShellSession{ID: "old-shell", Username: "u", StartedAt: old, Status: shellStatusEnded}).Error)

	put := func(body string) {
		require.Equal(t, http.StatusOK, covAuditCall(t, handlePUTAuditSettings(), http.MethodPut, "/s", body, covAuditAdmin, nil).Code)
	}
	count := func(model interface{}) int64 {
		var n int64
		require.NoError(t, db.GormDB.Model(model).Count(&n).Error)
		return n
	}

	// Retention 0 disables pruning entirely.
	put(`{"retention_days":0,"shell_retention_days":0}`)
	pruneAuditAndShellNow(now)
	assert.EqualValues(t, 5, count(&db.AuditLog{}), "3 old + 1 recent + the settings-change row")
	assert.EqualValues(t, 1, count(&ShellSession{}))

	put(`{"retention_days":30,"shell_retention_days":30}`)
	pruneAuditAndShellNow(now)
	assert.EqualValues(t, 0, count(&ShellSession{}))
	var left []db.AuditLog
	require.NoError(t, db.GormDB.Order("id").Find(&left).Error)
	for _, r := range left {
		assert.NotEqual(t, "OLD", r.Action)
	}

	rec := covAuditCall(t, handleGETAuditVerify(), http.MethodGet, "/v", "", covAuditAdmin, nil)
	var res auditVerifyResult
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
	assert.True(t, res.Valid, "pruning keeps the chain verifiable: %+v", res)
	assert.NotEmpty(t, res.CheckpointHash)
}

type covAuditPAT struct {
	user   uint
	scopes string
	exp    *time.Time
}

func TestCovAuditAccessReview(t *testing.T) {
	covAuditEnv(t)
	prevStart, prevStop, prevRestart, prevDel := CanStart, CanStop, CanRestart, CanDelete
	AllowShell = true
	CanStart, CanStop, CanRestart, CanDelete = true, false, false, false
	t.Cleanup(func() { CanStart, CanStop, CanRestart, CanDelete = prevStart, prevStop, prevRestart, prevDel })

	team := db.Team{Name: "web-ops", AllowedContainers: "^web-.*", CanStart: true, CanShell: true}
	require.NoError(t, db.GormDB.Create(&team).Error)
	teamID := team.ID
	dev := db.User{Username: "=dev", Email: "dev@t", IsActive: true, IsRestrictedAccess: true, AllowedContainers: ".*", TeamID: &teamID, CanStop: true}
	require.NoError(t, db.GormDB.Create(&dev).Error)

	future, past := time.Now().UTC().Add(24*time.Hour), time.Now().UTC().Add(-24*time.Hour)
	for i, p := range []covAuditPAT{{dev.ID, "read,write", &future}, {dev.ID, "read,exec", &past}, {dev.ID, "read", nil}} {
		require.NoError(t, db.GormDB.Create(&db.ApiToken{UserID: p.user, Name: fmt.Sprintf("t%d", i), Token: fmt.Sprintf("h%d", i), Prefix: fmt.Sprintf("lh_pat_%04d", i), Scopes: p.scopes, ExpiresAt: p.exp}).Error)
	}
	loginAt := time.Now().UTC().Add(-2 * time.Hour)
	require.NoError(t, db.GormDB.Create(&UserSession{ID: "sess-1", UserID: dev.ID, CreatedAt: loginAt, LastUsedAt: loginAt, ExpiresAt: future}).Error)

	cli := covAuditDocker(t, covAuditContainers)
	call := func(h echo.HandlerFunc, method, target string, user int) *httptest.ResponseRecorder {
		return covAuditCall(t, h, method, target, "", user, nil)
	}
	report := func(cli2 *client.Client) accessReviewReport {
		rec := call(handleGETAccessReview(cli2), http.MethodGet, "/api/admin/access-review", covAuditAdmin)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var rep accessReviewReport
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rep))
		return rep
	}
	entry := func(rep accessReviewReport, name string) accessReviewUserEntry {
		for _, u := range rep.Users {
			if u.Username == name {
				return u
			}
		}
		t.Fatalf("user %q not in report", name)
		return accessReviewUserEntry{}
	}

	t.Run("report content", func(t *testing.T) {
		rep := report(cli)
		require.Len(t, rep.Users, 4)
		assert.False(t, rep.DockerUnavailable)
		adm := entry(rep, "auditadmin")
		assert.Equal(t, 3, adm.ResolvedContainerCount, "admins see every container, including the platform one")
		assert.True(t, adm.EffectiveActions["stop"], "admins bypass the server stop toggle")
		assert.False(t, adm.ShellPermission, "shell still needs an explicit grant")

		d := entry(rep, "=dev")
		assert.True(t, d.EffectiveActions["start"], "from the team")
		assert.False(t, d.EffectiveActions["stop"], "server ALLOW_STOP=false clamps the user flag")
		assert.True(t, d.ShellPermission)
		assert.Equal(t, "web-ops", d.TeamName)
		require.Len(t, d.ResolvedContainers, 1)
		assert.Equal(t, "web-api", d.ResolvedContainers[0].Name)
		assert.Equal(t, 2, d.PATCount, "expired tokens are not counted")
		assert.Equal(t, []string{"read", "write"}, d.PATScopes)
		require.NotNil(t, d.LastLoginAt)
		assert.WithinDuration(t, loginAt, *d.LastLoginAt, time.Second)

		gone := entry(rep, "auditgone")
		assert.False(t, gone.IsActive)
		assert.Empty(t, gone.ResolvedContainers, "inactive accounts resolve nothing")
		assert.False(t, gone.EffectiveActions["start"])
		assert.Equal(t, []string{}, gone.PATScopes)

		staff := entry(rep, "auditstaff")
		assert.Equal(t, []string{"^web-.*"}, staff.EffectivePatterns)
		assert.Nil(t, staff.LastLoginAt)
	})

	t.Run("docker unavailable is reported, not fatal", func(t *testing.T) {
		rep := report(nil)
		assert.True(t, rep.DockerUnavailable)
		for _, u := range rep.Users {
			assert.Empty(t, u.ResolvedContainers)
		}
		broken := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("daemon down")
		})
		assert.True(t, report(broken).DockerUnavailable)
	})

	t.Run("csv via format flag and export route", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			h    echo.HandlerFunc
			url  string
		}{
			{"format=csv", handleGETAccessReview(cli), "/api/admin/access-review?format=CSV"},
			{"export", handleGETAccessReviewExport(cli), "/api/admin/access-review/export"},
		} {
			rec := call(tc.h, http.MethodGet, tc.url, covAuditAdmin)
			require.Equal(t, http.StatusOK, rec.Code, tc.name)
			assert.Equal(t, "text/csv; charset=utf-8", rec.Header().Get(echo.HeaderContentType))
			assert.Contains(t, rec.Header().Get(echo.HeaderContentDisposition), "lighthouse-access-review.csv")
			rows, err := csv.NewReader(bytes.NewReader(rec.Body.Bytes())).ReadAll()
			require.NoError(t, err)
			require.Len(t, rows, 5, tc.name)
			assert.Len(t, rows[0], 14)
			var found bool
			for _, r := range rows[1:] {
				if r[1] == "'=dev" {
					found = true
					assert.Equal(t, "web-ops", r[5])
					assert.Equal(t, "web-api", r[10])
					assert.Equal(t, "read,write", r[12])
					assert.NotEmpty(t, r[13])
				}
			}
			assert.True(t, found, "formula-looking usernames are neutralised: %s", tc.name)
		}
		assert.Len(t, covAuditRows(t, auditActionAccessReviewExport), 2)
	})

	t.Run("snapshots list, diff baselines and retention", func(t *testing.T) {
		diff := func(query string) *httptest.ResponseRecorder {
			return call(handleGETAccessReviewDiff(cli), http.MethodGet, "/api/admin/access-review/diff"+query, covAuditAdmin)
		}
		listSnaps := func() []map[string]interface{} {
			rec := call(handleGETAccessReviewSnapshots(), http.MethodGet, "/api/admin/access-review/snapshots", covAuditAdmin)
			require.Equal(t, http.StatusOK, rec.Code)
			var out []map[string]interface{}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
			return out
		}

		assert.JSONEq(t, `[]`, call(handleGETAccessReviewSnapshots(), http.MethodGet, "/s", covAuditAdmin).Body.String())
		rec := diff("")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "No baseline access review snapshot found", covAuditErr(t, rec))

		rec = call(handlePOSTAccessReviewSnapshot(cli), http.MethodPost, "/s", covAuditAdmin)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		snap := covAuditJSON(t, rec)
		assert.Equal(t, "manual", snap["trigger"])
		snapID := fmt.Sprint(snap["id"])
		snapRows := covAuditRows(t, auditActionAccessReviewSnapshot)
		require.Len(t, snapRows, 1)
		assert.Equal(t, "Snapshot:"+snapID, snapRows[0].Resource)

		list := listSnaps()
		require.Len(t, list, 1)
		assert.EqualValues(t, 4, list[0]["user_count"])

		// No changes yet.
		rec = diff("?since=" + snapID)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var res accessReviewDiffResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
		assert.Empty(t, res.AddedUsers)
		assert.Empty(t, res.RemovedUsers)
		assert.Empty(t, res.ChangedUsers)
		assert.EqualValues(t, snap["id"], res.BaselineSnapshotID)
		assert.JSONEq(t, `[]`, string(covAuditMustJSON(res.AddedUsers)), "empty lists are arrays")

		// Change permissions, membership, activation and tokens.
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", covAuditStaff).Update("is_admin", true).Error)
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", dev.ID).Update("is_active", false).Error)
		require.NoError(t, db.GormDB.Delete(&db.User{}, covAuditInactive).Error)
		added := db.User{Username: "newbie", Email: "n@t", IsActive: true}
		require.NoError(t, db.GormDB.Create(&added).Error)
		require.NoError(t, db.GormDB.Create(&db.ApiToken{UserID: covAuditStaff, Name: "x", Token: "hx", Prefix: "lh_pat_9999", Scopes: "read"}).Error)

		for _, q := range []string{"", "?since=" + snapID, "?since=" + time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
			"?since=" + time.Now().UTC().Add(-time.Hour*24*365).Format("2006-01-02")} {
			rec = diff(q)
			require.Equal(t, http.StatusOK, rec.Code, "%q: %s", q, rec.Body.String())
			res = accessReviewDiffResult{}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
			assert.Equal(t, []string{"newbie"}, res.AddedUsers, q)
			assert.Equal(t, []string{"auditgone"}, res.RemovedUsers, q)
			byName := map[string]accessReviewUserDiff{}
			for _, c := range res.ChangedUsers {
				byName[c.Username] = c
			}
			staffDiff := byName["auditstaff"]
			require.NotNil(t, staffDiff.AdminChanged, q)
			assert.True(t, *staffDiff.AdminChanged)
			assert.Equal(t, 1, staffDiff.PATCountDelta)
			assert.Contains(t, staffDiff.GainedPermissions, "delete_deployments")
			devDiff := byName["=dev"]
			require.NotNil(t, devDiff.ActiveChanged, q)
			assert.False(t, *devDiff.ActiveChanged)
			assert.Contains(t, devDiff.LostPermissions, "start")
			assert.Equal(t, []string{"web-api"}, devDiff.LostContainers)
		}

		for _, bad := range []string{"?since=not-a-time", "?since=0", "?since=2026-99-99", "?since=-1"} {
			rec = diff(bad)
			assert.Equal(t, http.StatusBadRequest, rec.Code, bad)
			assert.Equal(t, "since must be a snapshot ID or ISO timestamp", covAuditErr(t, rec))
		}
		rec = diff("?since=999999")
		assert.Equal(t, http.StatusNotFound, rec.Code)

		require.NoError(t, db.GormDB.Create(&AccessReviewSnapshot{Trigger: "weekly", Summary: "not json", CreatedAt: time.Now().UTC().Add(time.Minute)}).Error)
		rec = diff("")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Corrupted baseline snapshot", covAuditErr(t, rec))

		// Only the newest 52 snapshots are kept.
		for i := 0; i < maxAccessReviewSnapshots; i++ {
			require.NoError(t, db.GormDB.Create(&AccessReviewSnapshot{Trigger: "weekly", Summary: "[]", CreatedAt: time.Now().UTC().Add(time.Duration(i+2) * time.Minute)}).Error)
		}
		rec = call(handlePOSTAccessReviewSnapshot(cli), http.MethodPost, "/s", covAuditAdmin)
		require.Equal(t, http.StatusCreated, rec.Code)
		var n int64
		db.GormDB.Model(&AccessReviewSnapshot{}).Count(&n)
		assert.EqualValues(t, maxAccessReviewSnapshots, n)
		assert.Len(t, listSnaps(), maxAccessReviewSnapshots)
		var first AccessReviewSnapshot
		assert.Error(t, db.GormDB.First(&first, snapID).Error, "oldest snapshot was pruned")
	})

	t.Run("storage failures", func(t *testing.T) {
		// Without the teams table the report cannot be built, so every consumer of it fails.
		require.NoError(t, db.GormDB.Exec("PRAGMA foreign_keys = OFF").Error)
		require.NoError(t, db.GormDB.Migrator().DropTable(&db.Team{}))
		require.NoError(t, db.GormDB.Exec("PRAGMA foreign_keys = ON").Error)
		for name, h := range map[string]echo.HandlerFunc{"report": handleGETAccessReview(cli), "export": handleGETAccessReviewExport(cli)} {
			rec := covAuditCall(t, h, http.MethodGet, "/x", "", covAuditAdmin, nil)
			assert.Equal(t, http.StatusInternalServerError, rec.Code, name)
			assert.Equal(t, "Failed to build access review report", covAuditErr(t, rec), name)
		}
		rec := covAuditCall(t, handleGETAccessReview(cli), http.MethodGet, "/x?format=csv", "", covAuditAdmin, nil)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		rec = call(handlePOSTAccessReviewSnapshot(cli), http.MethodPost, "/s", covAuditAdmin)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to capture snapshot", covAuditErr(t, rec))
		rec = call(handleGETAccessReviewDiff(cli), http.MethodGet, "/d", covAuditAdmin)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to build current access review", covAuditErr(t, rec))
		require.NoError(t, db.GormDB.Migrator().CreateTable(&db.Team{}))

		require.NoError(t, db.GormDB.Migrator().DropTable(&AccessReviewSnapshot{}))
		rec = call(handleGETAccessReviewSnapshots(), http.MethodGet, "/s", covAuditAdmin)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to list snapshots", covAuditErr(t, rec))
		rec = call(handlePOSTAccessReviewSnapshot(cli), http.MethodPost, "/s", covAuditAdmin)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to capture snapshot", covAuditErr(t, rec))
		rec = call(handleGETAccessReviewDiff(cli), http.MethodGet, "/d", covAuditAdmin)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "Failed to load baseline snapshot", covAuditErr(t, rec))
	})
}

func covAuditMustJSON(v interface{}) []byte {
	b, _ := json.Marshal(v)
	return b
}

func TestCovAuditWeeklySnapshotAndTimeParsing(t *testing.T) {
	covAuditEnv(t)
	cli := covAuditDocker(t, covAuditContainers)
	now := time.Now().UTC()
	count := func() int64 {
		var n int64
		require.NoError(t, db.GormDB.Model(&AccessReviewSnapshot{}).Count(&n).Error)
		return n
	}

	maybeCaptureWeeklyAccessReviewSnapshot(context.Background(), cli, now)
	require.EqualValues(t, 1, count(), "first run captures a baseline")
	maybeCaptureWeeklyAccessReviewSnapshot(context.Background(), cli, now.Add(24*time.Hour))
	assert.EqualValues(t, 1, count(), "a snapshot younger than a week suppresses the next one")
	maybeCaptureWeeklyAccessReviewSnapshot(context.Background(), cli, now.Add(accessReviewWeeklyPeriod+time.Hour))
	assert.EqualValues(t, 2, count(), "after a week another is captured")
	var latest AccessReviewSnapshot
	require.NoError(t, db.GormDB.Order("id DESC").First(&latest).Error)
	assert.Equal(t, "weekly", latest.Trigger)

	for raw, ok := range map[string]bool{
		"2026-12-01T10:00:00.123456789Z":   true,
		"2026-12-01 10:00:00.123456+00:00": true,
		"2026-12-01 10:00:00.5 +0000 UTC":  true,
		"2026-12-01 10:00:00.123456":       true,
		"2026-12-01 10:00:00":              true,
		"  2026-12-01 10:00:00  ":          true,
		"":                                 false,
		"   ":                              false,
		"yesterday":                        false,
		"2026-12-01":                       false,
		"2026-12-01 10:00:00.123456789 -0700 MST": true,
	} {
		_, got := parseAccessReviewTime(raw)
		assert.Equal(t, ok, got, "%q", raw)
	}
}
