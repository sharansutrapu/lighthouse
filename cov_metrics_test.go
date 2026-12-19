package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lighthouse/db"
	"lighthouse/eventbus"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func covMetricsBlockDNS(t *testing.T) {
	t.Helper()
	orig := metricsLookupIP
	t.Cleanup(func() { metricsLookupIP = orig })
	metricsLookupIP = func(context.Context, string) ([]net.IP, error) {
		return nil, fmt.Errorf("no such host")
	}
}

func covMetricsSeedCheck(t *testing.T, chk MetricsCheck) MetricsCheck {
	t.Helper()
	if chk.Kind == "" {
		chk.Kind = "http"
	}
	if chk.Source == "" {
		chk.Source = "ui"
	}
	chk.Enabled = true
	require.NoError(t, db.GormDB.Create(&chk).Error)
	return chk
}

func covMetricsEvent(scope, action, name string, attrs map[string]string) eventbus.Event {
	return eventbus.Event{Scope: scope, Action: action, Name: name, ActorID: "actor-" + name, Attributes: attrs}
}

// covMetricsWebDocker lists the containers web, db and the platform container, with inspect data.
func covMetricsWebDocker(t *testing.T) *covPlatDocker {
	return &covPlatDocker{routes: []covPlatRoute{
		{http.MethodGet, "/containers/json", 200, `[{"Id":"web-id","Names":["/web"],"Image":"nginx:alpine","State":"running"},{"Id":"db-id","Names":["/db"],"Image":"postgres:16","State":"running"},{"Id":"lh-id","Names":["/lighthouse"],"Image":"lighthouse:latest","State":"running"}]`},
		{http.MethodGet, "/containers/web-id/json", 200, `{"Id":"web-id","Name":"/web","State":{"Running":true},"Config":{"Image":"nginx:alpine"},"HostConfig":{"Memory":104857600,"NanoCpus":1000000000}}`},
		{http.MethodGet, "/containers/db-id/json", 200, `{"Id":"db-id","Name":"/db","State":{"Running":true,"OOMKilled":true},"Config":{"Image":"postgres:16"},"HostConfig":{"Memory":0}}`},
		{http.MethodGet, "/containers/lh-id/json", 200, `{"Id":"lh-id","Name":"/lighthouse","State":{"Running":true},"Config":{"Image":"lighthouse:latest"},"HostConfig":{"Memory":0}}`},
	}}
}

func TestCovMetricsChecks_ListVisibility(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	covMetricsSeedCheck(t, MetricsCheck{Name: "site", Target: "http://example.com"})
	web := covMetricsSeedCheck(t, MetricsCheck{Name: "web-health", Target: "http://web/h", ContainerName: "web"})
	covMetricsSeedCheck(t, MetricsCheck{Name: "db-health", Target: "http://db/h", ContainerName: "db"})
	covMetricsSeedCheck(t, MetricsCheck{Name: "self", Target: "http://lighthouse/h", ContainerName: "lighthouse"})

	now := time.Now().UTC()
	for i, ok := range []bool{true, true, false, true} {
		require.NoError(t, db.GormDB.Create(&MetricsCheckResult{CheckID: web.ID, CheckedAt: now.Add(-time.Duration(i+1) * time.Hour), Success: ok}).Error)
	}

	names := func(rec *httptest.ResponseRecorder) []string {
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out []string
		for _, c := range covPlatJSON(t, rec)["checks"].([]interface{}) {
			out = append(out, c.(map[string]interface{})["name"].(string))
		}
		return out
	}

	assert.Equal(t, []string{"site", "web-health", "db-health", "self"}, names(env.do("admin", "GET", "/api/checks", "")))
	assert.Equal(t, []string{"site", "web-health", "db-health"}, names(env.do("health", "GET", "/api/checks", "")), "system-health users also see system checks; the platform container is never listed to non-admins")
	assert.Equal(t, []string{"web-health"}, names(env.do("plain", "GET", "/api/checks", "")), "restricted users see only checks of visible containers")

	var first map[string]interface{}
	for _, c := range covPlatJSON(t, env.do("admin", "GET", "/api/checks", ""))["checks"].([]interface{}) {
		if c.(map[string]interface{})["id"].(float64) == float64(web.ID) {
			first = c.(map[string]interface{})
		}
	}
	require.NotNil(t, first)
	assert.InDelta(t, 75.0, first["uptime_24h"], 0.01)
	assert.InDelta(t, -1.0, covPlatJSON(t, env.do("admin", "GET", "/api/checks", ""))["checks"].([]interface{})[0].(map[string]interface{})["uptime_24h"], 0.01, "no samples -> -1")

	assert.Equal(t, http.StatusUnauthorized, env.do("", "GET", "/api/checks", "").Code)
	assert.Equal(t, http.StatusForbidden, env.do("ghost", "GET", "/api/checks", "").Code)
}

func TestCovMetricsChecks_EmptyListIsAnArray(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	rec := env.do("admin", "GET", "/api/checks", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"checks":[]}`, rec.Body.String())
}

func TestCovMetricsChecks_Create(t *testing.T) {
	covMetricsBlockDNS(t)
	docker := covMetricsWebDocker(t)
	env := covPlatNewEnv(t, docker.client(t))

	t.Run("positive: container name host, defaults, ui source, audit and listing", func(t *testing.T) {
		rec := env.do("admin", "POST", "/api/checks",
			`{"name":"  Web  ","kind":"HTTP","target":" http://web:8080/health ","container_name":"/web","interval_seconds":5,"timeout_seconds":99,"expect_status":42}`)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, "Web", body["name"])
		assert.Equal(t, "http", body["kind"])
		assert.Equal(t, "http://web:8080/health", body["target"])
		assert.Equal(t, "web", body["container_name"])
		assert.Equal(t, "ui", body["source"])
		assert.Equal(t, "unknown", body["last_status"])
		assert.EqualValues(t, 60, body["interval_seconds"], "out-of-range interval falls back to the default")
		assert.EqualValues(t, 5, body["timeout_seconds"])
		assert.EqualValues(t, 200, body["expect_status"])
		assert.Equal(t, true, body["enabled"])

		var row MetricsCheck
		require.NoError(t, db.GormDB.First(&row, uint(body["id"].(float64))).Error)
		assert.Equal(t, "Web", row.Name)

		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "METRICS_CHECK_CREATE").First(&audit).Error)
		assert.Equal(t, "Check:Web", audit.Resource)
		assert.Equal(t, "Success", audit.Status)
		assert.Equal(t, env.users["admin"].Username, audit.Username)

		list := covPlatJSON(t, env.do("admin", "GET", "/api/checks", ""))["checks"].([]interface{})
		require.Len(t, list, 1)
		assert.Equal(t, "Web", list[0].(map[string]interface{})["name"])
	})

	t.Run("positive: tcp check, explicit enabled=false and boundary values kept", func(t *testing.T) {
		rec := env.do("admin", "POST", "/api/checks",
			`{"name":"redis","kind":"tcp","target":"db:6379","interval_seconds":10,"timeout_seconds":30,"expect_status":599,"enabled":false}`)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, false, body["enabled"])
		assert.EqualValues(t, 10, body["interval_seconds"])
		assert.EqualValues(t, 30, body["timeout_seconds"])
		assert.EqualValues(t, 599, body["expect_status"])

		rec = env.do("admin", "POST", "/api/checks", `{"name":"max","kind":"http","target":"http://web/","interval_seconds":86400,"timeout_seconds":1,"expect_status":100}`)
		require.Equal(t, http.StatusCreated, rec.Code)
		body = covPlatJSON(t, rec)
		assert.EqualValues(t, 86400, body["interval_seconds"])
		assert.EqualValues(t, 1, body["timeout_seconds"])
		assert.EqualValues(t, 100, body["expect_status"])

		rec = env.do("admin", "POST", "/api/checks", `{"name":"over","kind":"http","target":"http://web/","interval_seconds":86401}`)
		require.Equal(t, http.StatusCreated, rec.Code)
		assert.EqualValues(t, 60, covPlatJSON(t, rec)["interval_seconds"])
	})

	t.Run("client cannot choose server-owned fields", func(t *testing.T) {
		rec := env.do("admin", "POST", "/api/checks",
			`{"id":999,"source":"label","last_status":"up","name":"forged","kind":"http","target":"http://web/"}`)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, "ui", body["source"])
		assert.Equal(t, "unknown", body["last_status"])
		assert.NotEqualValues(t, 999, body["id"])
	})

	before := func() int64 {
		var n int64
		db.GormDB.Model(&MetricsCheck{}).Count(&n)
		return n
	}
	long := strings.Repeat("a", 201)
	for _, tc := range []struct {
		name, who, body string
		want            int
		errContains     string
	}{
		{"unauthenticated", "", `{"name":"x","kind":"tcp","target":"web:80"}`, http.StatusUnauthorized, ""},
		{"deactivated account", "ghost", `{"name":"x","kind":"tcp","target":"web:80"}`, http.StatusForbidden, "deactivated"},
		{"system health user is not admin", "health", `{"name":"x","kind":"tcp","target":"web:80"}`, http.StatusForbidden, "Admin"},
		{"restricted user is not admin", "plain", `{"name":"x","kind":"tcp","target":"web:80"}`, http.StatusForbidden, "Admin"},
		{"malformed JSON", "admin", `{"name":`, http.StatusBadRequest, "Invalid request body"},
		{"wrong field type", "admin", `{"name":5}`, http.StatusBadRequest, "Invalid request body"},
		{"missing name", "admin", `{"kind":"tcp","target":"web:80"}`, http.StatusBadRequest, "name is required"},
		{"blank name", "admin", `{"name":"   ","kind":"tcp","target":"web:80"}`, http.StatusBadRequest, "name is required"},
		{"name too long", "admin", `{"name":"` + long + `","kind":"tcp","target":"web:80"}`, http.StatusBadRequest, "200"},
		{"target too long", "admin", `{"name":"x","kind":"http","target":"http://web/` + strings.Repeat("a", 2048) + `"}`, http.StatusBadRequest, "2048"},
		{"missing kind", "admin", `{"name":"x","target":"web:80"}`, http.StatusBadRequest, "kind must be"},
		{"unsupported kind", "admin", `{"name":"x","kind":"icmp","target":"web"}`, http.StatusBadRequest, "kind must be"},
		{"empty target", "admin", `{"name":"x","kind":"http","target":""}`, http.StatusBadRequest, "target is required"},
		{"non-http scheme", "admin", `{"name":"x","kind":"http","target":"ftp://web/"}`, http.StatusBadRequest, "scheme"},
		{"file scheme", "admin", `{"name":"x","kind":"http","target":"file:///etc/passwd"}`, http.StatusBadRequest, "scheme"},
		{"url without host", "admin", `{"name":"x","kind":"http","target":"http:///path"}`, http.StatusBadRequest, "host is required"},
		{"unparsable url", "admin", `{"name":"x","kind":"http","target":"http://[::1"}`, http.StatusBadRequest, "invalid URL"},
		{"tcp without port", "admin", `{"name":"x","kind":"tcp","target":"web"}`, http.StatusBadRequest, "host:port"},
		{"tcp empty host", "admin", `{"name":"x","kind":"tcp","target":":80"}`, http.StatusBadRequest, "host:port"},
		{"tcp port zero", "admin", `{"name":"x","kind":"tcp","target":"web:0"}`, http.StatusBadRequest, "port"},
		{"tcp port too large", "admin", `{"name":"x","kind":"tcp","target":"web:70000"}`, http.StatusBadRequest, "port"},
		{"tcp port not numeric", "admin", `{"name":"x","kind":"tcp","target":"web:http"}`, http.StatusBadRequest, "port"},
		{"loopback IP (SSRF)", "admin", `{"name":"x","kind":"http","target":"http://127.0.0.1:8080/"}`, http.StatusBadRequest, "SSRF"},
		{"cloud metadata IP (SSRF)", "admin", `{"name":"x","kind":"http","target":"http://169.254.169.254/latest"}`, http.StatusBadRequest, "SSRF"},
		{"private IP (SSRF)", "admin", `{"name":"x","kind":"tcp","target":"10.1.2.3:22"}`, http.StatusBadRequest, "SSRF"},
		{"CGNAT IP (SSRF)", "admin", `{"name":"x","kind":"tcp","target":"100.64.0.1:22"}`, http.StatusBadRequest, "SSRF"},
		{"IPv6 loopback (SSRF)", "admin", `{"name":"x","kind":"http","target":"http://[::1]/"}`, http.StatusBadRequest, "SSRF"},
		{"unresolvable host", "admin", `{"name":"x","kind":"http","target":"http://nope.invalid/"}`, http.StatusBadRequest, "could not resolve"},
	} {
		t.Run("negative: "+tc.name, func(t *testing.T) {
			n := before()
			rec := env.do(tc.who, "POST", "/api/checks", tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.errContains)
			assert.Equal(t, n, before(), "a rejected request must not create anything")
		})
	}

	t.Run("negative: hostname resolving to a private address", func(t *testing.T) {
		orig := metricsLookupIP
		defer func() { metricsLookupIP = orig }()
		metricsLookupIP = func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("10.0.0.5")}, nil
		}
		rec := env.do("admin", "POST", "/api/checks", `{"name":"rebind","kind":"http","target":"http://rebind.example/"}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "blocked IP 10.0.0.5")

		metricsLookupIP = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("93.184.216.34")}, nil }
		assert.Equal(t, http.StatusCreated, env.do("admin", "POST", "/api/checks", `{"name":"public","kind":"http","target":"https://public.example/"}`).Code)
	})

	t.Run("operator allow-list admits an internal host", func(t *testing.T) {
		assert.Equal(t, http.StatusBadRequest, env.do("admin", "POST", "/api/checks", `{"name":"i","kind":"tcp","target":"10.9.9.9:80"}`).Code)
		t.Setenv("METRICS_CHECK_ALLOWED_HOSTS", " 10.9.9.9 , ,Other.Internal")
		assert.Equal(t, http.StatusCreated, env.do("admin", "POST", "/api/checks", `{"name":"i","kind":"tcp","target":"10.9.9.9:80"}`).Code)
	})
}

func TestCovMetricsChecks_CreateWhenDockerIsDown(t *testing.T) {
	covMetricsBlockDNS(t)
	docker := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/containers/json", 500, `{"message":"daemon down"}`}}}
	env := covPlatNewEnv(t, docker.client(t))
	rec := env.do("admin", "POST", "/api/checks", `{"name":"x","kind":"http","target":"http://web:8080/"}`)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "without container names the host falls back to DNS, which fails")
	assert.Contains(t, rec.Body.String(), "could not resolve")
}

func TestCovMetricsChecks_Update(t *testing.T) {
	covMetricsBlockDNS(t)
	env := covPlatNewEnv(t, covMetricsWebDocker(t).client(t))
	chk := covMetricsSeedCheck(t, MetricsCheck{Name: "orig", Kind: "http", Target: "http://web/a", ContainerName: "web",
		IntervalSeconds: 120, TimeoutSeconds: 7, ExpectStatus: 204})
	url := fmt.Sprintf("/api/checks/%d", chk.ID)
	reload := func() MetricsCheck {
		var row MetricsCheck
		require.NoError(t, db.GormDB.First(&row, chk.ID).Error)
		return row
	}

	t.Run("positive: partial update keeps untouched fields", func(t *testing.T) {
		rec := env.do("admin", "PUT", url, `{"name":"  renamed ","target":"http://web/b","enabled":false}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, "renamed", body["name"])
		assert.Equal(t, false, body["enabled"])
		row := reload()
		assert.Equal(t, "renamed", row.Name)
		assert.Equal(t, "http://web/b", row.Target)
		assert.False(t, row.Enabled)
		assert.Equal(t, 120, row.IntervalSeconds)
		assert.Equal(t, 7, row.TimeoutSeconds)
		assert.Equal(t, 204, row.ExpectStatus)
		assert.Equal(t, "web", row.ContainerName)
		assert.Equal(t, int64(1), covPlatAuditCount(t, "METRICS_CHECK_UPDATE"))

		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "METRICS_CHECK_UPDATE").First(&audit).Error)
		assert.Equal(t, "Check:renamed", audit.Resource)

		listed := covPlatJSON(t, env.do("admin", "GET", "/api/checks", ""))["checks"].([]interface{})
		assert.Equal(t, "renamed", listed[0].(map[string]interface{})["name"])
	})

	t.Run("positive: every field, bounds enforced, kind lower-cased, container slash trimmed", func(t *testing.T) {
		rec := env.do("admin", "PUT", url, `{"kind":"TCP","target":"db:5432","interval_seconds":10,"timeout_seconds":30,"expect_status":301,"container_name":"/db","enabled":true}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		row := reload()
		assert.Equal(t, "tcp", row.Kind)
		assert.Equal(t, 10, row.IntervalSeconds)
		assert.Equal(t, 30, row.TimeoutSeconds)
		assert.Equal(t, 301, row.ExpectStatus)
		assert.Equal(t, "db", row.ContainerName)
		assert.True(t, row.Enabled)

		// Out-of-range numbers are ignored rather than rejected.
		require.Equal(t, http.StatusOK, env.do("admin", "PUT", url, `{"interval_seconds":9,"timeout_seconds":31,"expect_status":99}`).Code)
		row = reload()
		assert.Equal(t, 10, row.IntervalSeconds)
		assert.Equal(t, 30, row.TimeoutSeconds)
		assert.Equal(t, 301, row.ExpectStatus)
		require.Equal(t, http.StatusOK, env.do("admin", "PUT", url, `{"interval_seconds":86401,"timeout_seconds":0,"expect_status":600}`).Code)
		assert.Equal(t, 10, reload().IntervalSeconds)
	})

	t.Run("empty body is a no-op that still validates", func(t *testing.T) {
		before := reload()
		require.Equal(t, http.StatusOK, env.do("admin", "PUT", url, `{}`).Code)
		assert.Equal(t, before.Target, reload().Target)
	})

	t.Run("client cannot rewrite server-owned fields", func(t *testing.T) {
		require.Equal(t, http.StatusOK, env.do("admin", "PUT", url, `{"source":"label","last_status":"up","id":999}`).Code)
		row := reload()
		assert.Equal(t, "ui", row.Source)
		assert.Equal(t, chk.ID, row.ID)
		assert.NotEqual(t, "up", row.LastStatus)
	})

	for _, tc := range []struct {
		name, who, url, body string
		want                 int
		errContains          string
	}{
		{"unauthenticated", "", url, `{}`, http.StatusUnauthorized, ""},
		{"not admin", "health", url, `{}`, http.StatusForbidden, "Admin"},
		{"deactivated", "ghost", url, `{}`, http.StatusForbidden, "deactivated"},
		{"non numeric id", "admin", "/api/checks/abc", `{}`, http.StatusBadRequest, "Invalid check ID"},
		{"zero id", "admin", "/api/checks/0", `{}`, http.StatusBadRequest, "Invalid check ID"},
		{"negative id", "admin", "/api/checks/-3", `{}`, http.StatusBadRequest, "Invalid check ID"},
		{"sql-looking id", "admin", "/api/checks/1%20OR%201=1", `{}`, http.StatusBadRequest, "Invalid check ID"},
		{"unknown id", "admin", "/api/checks/987654", `{}`, http.StatusNotFound, "not found"},
		{"malformed body", "admin", url, `{"name":`, http.StatusBadRequest, "Invalid request body"},
		{"name too long", "admin", url, `{"name":"` + strings.Repeat("n", 201) + `"}`, http.StatusBadRequest, "200"},
		{"target too long", "admin", url, `{"target":"http://web/` + strings.Repeat("t", 2048) + `"}`, http.StatusBadRequest, "2048"},
		{"unsupported kind", "admin", url, `{"kind":"icmp"}`, http.StatusBadRequest, "kind must be"},
		{"kind switch without matching target", "admin", url, `{"kind":"http"}`, http.StatusBadRequest, "scheme"},
		{"SSRF target", "admin", url, `{"kind":"tcp","target":"127.0.0.1:22"}`, http.StatusBadRequest, "SSRF"},
		{"scheme", "admin", url, `{"kind":"http","target":"gopher://web/"}`, http.StatusBadRequest, "scheme"},
	} {
		t.Run("negative: "+tc.name, func(t *testing.T) {
			before := reload()
			rec := env.do(tc.who, "PUT", tc.url, tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.errContains)
			after := reload()
			assert.Equal(t, before.Name, after.Name)
			assert.Equal(t, before.Target, after.Target)
			assert.Equal(t, before.Kind, after.Kind)
		})
	}
}

func TestCovMetricsChecks_DeleteRemovesResultsAndAttention(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	chk := covMetricsSeedCheck(t, MetricsCheck{Name: "gone", Target: "http://web/"})
	other := covMetricsSeedCheck(t, MetricsCheck{Name: "kept", Target: "http://web/"})
	for _, id := range []uint{chk.ID, chk.ID, other.ID} {
		require.NoError(t, db.GormDB.Create(&MetricsCheckResult{CheckID: id, CheckedAt: time.Now().UTC()}).Error)
	}
	_, err := RaiseAttention(AttentionInput{Key: fmt.Sprintf("check:%d", chk.ID), Kind: "check", Source: "metrics", Severity: AttentionHigh, Title: "down", SubjectKind: "check", Subject: "system"})
	require.NoError(t, err)

	url := fmt.Sprintf("/api/checks/%d", chk.ID)
	for _, tc := range []struct {
		name, who, url string
		want           int
	}{
		{"unauthenticated", "", url, http.StatusUnauthorized},
		{"not admin", "plain", url, http.StatusForbidden},
		{"deactivated", "ghost", url, http.StatusForbidden},
		{"bad id", "admin", "/api/checks/x", http.StatusBadRequest},
		{"unknown id", "admin", "/api/checks/424242", http.StatusNotFound},
	} {
		assert.Equal(t, tc.want, env.do(tc.who, "DELETE", tc.url, "").Code, tc.name)
	}
	var n int64
	db.GormDB.Model(&MetricsCheck{}).Count(&n)
	assert.EqualValues(t, 2, n, "rejected deletes remove nothing")

	rec := env.do("admin", "DELETE", url, "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"status":"deleted"}`, rec.Body.String())

	db.GormDB.Model(&MetricsCheck{}).Count(&n)
	assert.EqualValues(t, 1, n)
	db.GormDB.Model(&MetricsCheckResult{}).Where("check_id = ?", chk.ID).Count(&n)
	assert.EqualValues(t, 0, n, "results are deleted with the check")
	db.GormDB.Model(&MetricsCheckResult{}).Where("check_id = ?", other.ID).Count(&n)
	assert.EqualValues(t, 1, n, "other checks' results are untouched")

	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", fmt.Sprintf("check:%d", chk.ID)).First(&item).Error)
	assert.NotNil(t, item.ResolvedAt, "the open attention item is resolved")
	assert.Equal(t, int64(1), covPlatAuditCount(t, "METRICS_CHECK_DELETE"))

	assert.Equal(t, http.StatusNotFound, env.do("admin", "DELETE", url, "").Code, "second delete: already gone")
	assert.Equal(t, http.StatusNotFound, env.do("admin", "GET", url+"/results", "").Code)
}

func TestCovMetricsChecks_Results(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	sys := covMetricsSeedCheck(t, MetricsCheck{Name: "sys", Target: "http://example.com"})
	web := covMetricsSeedCheck(t, MetricsCheck{Name: "web", Target: "http://web/", ContainerName: "web"})
	db1 := covMetricsSeedCheck(t, MetricsCheck{Name: "db", Target: "http://db/", ContainerName: "db"})
	covMetricsSeedCheck(t, MetricsCheck{Name: "self", Target: "http://lh/", ContainerName: "lighthouse"})

	base := time.Now().UTC().Add(-3 * time.Hour)
	var rows []MetricsCheckResult
	for i := 0; i < 105; i++ {
		rows = append(rows, MetricsCheckResult{CheckID: web.ID, CheckedAt: base.Add(time.Duration(i) * time.Second), Success: i%2 == 0, StatusCode: 200 + i, LatencyMs: int64(i)})
	}
	rows = append(rows, MetricsCheckResult{CheckID: sys.ID, CheckedAt: base, Success: true})
	require.NoError(t, db.GormDB.CreateInBatches(&rows, 50).Error)

	get := func(who string, id uint) *httptest.ResponseRecorder {
		return env.do(who, "GET", fmt.Sprintf("/api/checks/%d/results", id), "")
	}

	rec := get("admin", web.ID)
	require.Equal(t, http.StatusOK, rec.Code)
	results := covPlatJSON(t, rec)["results"].([]interface{})
	require.Len(t, results, 100, "capped at 100")
	assert.EqualValues(t, 304, results[0].(map[string]interface{})["status_code"], "newest first")
	assert.EqualValues(t, 104, results[0].(map[string]interface{})["latency_ms"])
	assert.EqualValues(t, 304-99, results[99].(map[string]interface{})["status_code"])
	assert.Equal(t, true, results[0].(map[string]interface{})["success"])

	assert.Equal(t, http.StatusOK, get("plain", web.ID).Code, "restricted user may see the check of a visible container")
	assert.Equal(t, http.StatusNotFound, get("plain", db1.ID).Code, "hidden container's check looks nonexistent")
	assert.Equal(t, http.StatusNotFound, get("plain", sys.ID).Code, "system checks need system-health access")
	assert.Equal(t, http.StatusOK, get("health", sys.ID).Code)
	assert.Equal(t, http.StatusOK, get("health", web.ID).Code)
	assert.Equal(t, http.StatusNotFound, get("plain", 424242).Code)

	for _, tc := range []struct {
		who, id string
		want    int
	}{{"", "1", 401}, {"ghost", "1", 403}, {"admin", "abc", 400}, {"admin", "0", 400}, {"admin", "99999999999", 400}} {
		assert.Equal(t, tc.want, env.do(tc.who, "GET", "/api/checks/"+tc.id+"/results", "").Code, tc.who+" "+tc.id)
	}

	empty := covMetricsSeedCheck(t, MetricsCheck{Name: "empty", Target: "http://x/"})
	rec = get("admin", empty.ID)
	assert.JSONEq(t, `{"results":[]}`, rec.Body.String())
}

func TestCovMetricsChecks_RunHTTPEndToEnd(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
		case "/teapot":
			w.WriteHeader(http.StatusTeapot)
		case "/boom":
			w.WriteHeader(http.StatusInternalServerError)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/metadata":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
		}
	}))
	defer srv.Close()
	host, _, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	require.NoError(t, err)
	t.Setenv("METRICS_CHECK_ALLOWED_HOSTS", host)
	covMetricsBlockDNS(t)

	env := covPlatNewEnv(t, nil)
	create := func(name, path string, expect int) uint {
		body := fmt.Sprintf(`{"name":%q,"kind":"http","target":%q,"expect_status":%d,"timeout_seconds":2}`, name, srv.URL+path, expect)
		rec := env.do("admin", "POST", "/api/checks", body)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		return uint(covPlatJSON(t, rec)["id"].(float64))
	}
	run := func(id uint) map[string]interface{} {
		rec := env.do("admin", "POST", fmt.Sprintf("/api/checks/%d/run", id), "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		return covPlatJSON(t, rec)
	}
	status := func(id uint) MetricsCheck {
		var row MetricsCheck
		require.NoError(t, db.GormDB.First(&row, id).Error)
		return row
	}

	okID := create("ok", "/ok", 0)
	res := run(okID)
	assert.Equal(t, true, res["success"])
	assert.EqualValues(t, 200, res["status_code"])
	assert.Equal(t, "", res["error"])
	row := status(okID)
	assert.Equal(t, "up", row.LastStatus)
	require.NotNil(t, row.LastCheckedAt)
	assert.Empty(t, row.LastError)

	results := covPlatJSON(t, env.do("admin", "GET", fmt.Sprintf("/api/checks/%d/results", okID), ""))["results"].([]interface{})
	require.Len(t, results, 1, "the run is persisted and visible in the history")
	list := covPlatJSON(t, env.do("admin", "GET", "/api/checks", ""))["checks"].([]interface{})
	assert.EqualValues(t, 100, list[0].(map[string]interface{})["uptime_24h"])

	// A custom expected status makes the teapot "up", and a 200 "down".
	teapot := create("teapot", "/teapot", 418)
	assert.Equal(t, true, run(teapot)["success"])
	wrongExpect := create("wrong-expect", "/ok", 418)
	res = run(wrongExpect)
	assert.Equal(t, false, res["success"])
	assert.Equal(t, "expected status 418, got 200", res["error"])

	boom := create("boom", "/boom", 0)
	res = run(boom)
	assert.Equal(t, false, res["success"])
	assert.Equal(t, "expected status 200, got 500", res["error"])
	row = status(boom)
	assert.Equal(t, "down", row.LastStatus)
	assert.Equal(t, "expected status 200, got 500", row.LastError)

	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", fmt.Sprintf("check:%d", boom)).First(&item).Error)
	assert.Nil(t, item.ResolvedAt)
	assert.Equal(t, "metrics", item.Source)
	var ev TimelineEvent
	require.NoError(t, db.GormDB.Where("kind = ? AND subject = ? AND title LIKE ?", "check", "system", "%boom%").First(&ev).Error)
	assert.Equal(t, "error", ev.Severity)
	assert.Contains(t, ev.Title, "boom")

	// Recovery resolves the attention item.
	require.NoError(t, db.GormDB.Model(&MetricsCheck{}).Where("id = ?", boom).Updates(map[string]interface{}{"target": srv.URL + "/ok"}).Error)
	assert.Equal(t, true, run(boom)["success"])
	require.NoError(t, db.GormDB.Where("item_key = ?", fmt.Sprintf("check:%d", boom)).First(&item).Error)
	assert.NotNil(t, item.ResolvedAt)

	loop := create("loop", "/loop", 0)
	res = run(loop)
	assert.Equal(t, false, res["success"])
	assert.Contains(t, res["error"], "too many redirects")

	meta := create("meta", "/metadata", 0)
	res = run(meta)
	assert.Equal(t, false, res["success"])
	assert.Contains(t, res["error"], "blocked by SSRF policy", "redirects into blocked space are refused")

	// A target stored directly in the DB (bypassing creation-time validation) is still guarded at run time.
	bad := covMetricsSeedCheck(t, MetricsCheck{Name: "bad", Kind: "http", Target: "http://10.0.0.1/", TimeoutSeconds: 1})
	res = run(bad.ID)
	assert.Equal(t, false, res["success"])
	assert.Contains(t, res["error"], "SSRF")
	unsupported := covMetricsSeedCheck(t, MetricsCheck{Name: "unsupported", Kind: "icmp", Target: "x"})
	assert.Contains(t, run(unsupported.ID)["error"], "kind must be")

	// Error paths of the endpoint itself.
	assert.Equal(t, http.StatusUnauthorized, env.do("", "POST", "/api/checks/1/run", "").Code)
	assert.Equal(t, http.StatusForbidden, env.do("plain", "POST", "/api/checks/1/run", "").Code)
	assert.Equal(t, http.StatusForbidden, env.do("ghost", "POST", "/api/checks/1/run", "").Code)
	assert.Equal(t, http.StatusBadRequest, env.do("admin", "POST", "/api/checks/nope/run", "").Code)
	assert.Equal(t, http.StatusNotFound, env.do("admin", "POST", "/api/checks/424242/run", "").Code)
	hitsBefore := hits.Load()
	env.do("plain", "POST", fmt.Sprintf("/api/checks/%d/run", okID), "")
	assert.Equal(t, hitsBefore, hits.Load(), "a refused run never touches the target")
}

func TestCovMetricsChecks_RunTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	addr := ln.Addr().String()
	t.Setenv("METRICS_CHECK_ALLOWED_HOSTS", "127.0.0.1")
	covMetricsBlockDNS(t)
	env := covPlatNewEnv(t, nil)

	rec := env.do("admin", "POST", "/api/checks", fmt.Sprintf(`{"name":"tcp","kind":"tcp","target":%q,"timeout_seconds":2}`, addr))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	id := uint(covPlatJSON(t, rec)["id"].(float64))
	rec = env.do("admin", "POST", fmt.Sprintf("/api/checks/%d/run", id), "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, true, covPlatJSON(t, rec)["success"])

	require.NoError(t, ln.Close())
	rec = env.do("admin", "POST", fmt.Sprintf("/api/checks/%d/run", id), "")
	require.Equal(t, http.StatusOK, rec.Code)
	body := covPlatJSON(t, rec)
	assert.Equal(t, false, body["success"])
	assert.NotEmpty(t, body["error"])
	var row MetricsCheck
	require.NoError(t, db.GormDB.First(&row, id).Error)
	assert.Equal(t, "down", row.LastStatus)
	var n int64
	db.GormDB.Model(&MetricsCheckResult{}).Where("check_id = ?", id).Count(&n)
	assert.EqualValues(t, 2, n)
}

func TestCovMetricsChecks_Worker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	t.Setenv("METRICS_CHECK_ALLOWED_HOSTS", host)
	setupMCPAuthzDB(t)

	docker := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/containers/json", 200,
		`[{"Id":"a","Names":["/api"],"Image":"api:1","State":"running","Labels":{"lighthouse.check.http":"` + srv.URL + `/","lighthouse.check.tcp":"` + strings.TrimPrefix(srv.URL, "http://") + `","lighthouse.check.interval":"30s","lighthouse.check.expect":"200"}},
		 {"Id":"b","Names":["/lighthouse"],"Image":"lighthouse:1","State":"running","Labels":{"lighthouse.check.http":"http://x/"}},
		 {"Id":"c","Names":["/nolabels"],"Image":"x","State":"running"}]`}}}
	cli := docker.client(t)

	// A stale label check whose container vanished gets disabled.
	covMetricsSeedCheck(t, MetricsCheck{Name: "stale", Kind: "http", Target: "http://old/", ContainerName: "old", Source: "label"})
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	orig := metricsCheckNow
	metricsCheckNow = func() time.Time { return fixed }
	defer func() { metricsCheckNow = orig }()

	metricsRunDueChecks(context.Background(), cli)
	var checks []MetricsCheck
	require.NoError(t, db.GormDB.Order("id").Find(&checks).Error)
	require.Len(t, checks, 3)
	assert.False(t, checks[0].Enabled, "stale label check disabled")
	assert.Equal(t, "api (http)", checks[1].Name)
	assert.Equal(t, 30, checks[1].IntervalSeconds)
	assert.Equal(t, "api (tcp)", checks[2].Name)
	for _, c := range checks[1:] {
		assert.Equal(t, "up", c.LastStatus, c.Name)
	}

	// Not due yet: a second run within the interval executes nothing new.
	metricsRunDueChecks(context.Background(), cli)
	var n int64
	db.GormDB.Model(&MetricsCheckResult{}).Count(&n)
	assert.EqualValues(t, 2, n)
	metricsCheckNow = func() time.Time { return fixed.Add(31 * time.Second) }
	metricsRunDueChecks(context.Background(), cli)
	db.GormDB.Model(&MetricsCheckResult{}).Count(&n)
	assert.EqualValues(t, 4, n)

	// Pruning keeps only 30 days of results.
	require.NoError(t, db.GormDB.Create(&MetricsCheckResult{CheckID: 1, CheckedAt: fixed.AddDate(0, 0, -31)}).Error)
	metricsPruneCheckResults(fixed)
	db.GormDB.Model(&MetricsCheckResult{}).Count(&n)
	assert.EqualValues(t, 4, n)

	// Certificate expiry raises a medium attention item and resolves when far away.
	chk := checks[1]
	soon := fixed.Add(48 * time.Hour)
	metricsRecordCheckOutcome(chk, MetricsCheckResult{CheckID: chk.ID, CheckedAt: fixed, Success: true, TLSCertExpiresAt: &soon})
	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", fmt.Sprintf("check:%d:cert", chk.ID)).First(&item).Error)
	assert.Nil(t, item.ResolvedAt)
	far := fixed.Add(90 * 24 * time.Hour)
	metricsRecordCheckOutcome(chk, MetricsCheckResult{CheckID: chk.ID, CheckedAt: fixed, Success: true, TLSCertExpiresAt: &far})
	require.NoError(t, db.GormDB.Where("item_key = ?", fmt.Sprintf("check:%d:cert", chk.ID)).First(&item).Error)
	assert.NotNil(t, item.ResolvedAt)
}

func covMetricsSeedStat(t *testing.T, container string, cpu float64, mem int64, ts time.Time) {
	t.Helper()
	require.NoError(t, db.GormDB.Create(&db.Stat{ContainerID: container, CPU: cpu, Memory: mem, Timestamp: ts}).Error)
}

func TestCovMetricsCapacity_Containers(t *testing.T) {
	env := covPlatNewEnv(t, covMetricsWebDocker(t).client(t))
	now := time.Now().UTC()
	for i := 0; i < 8; i++ {
		// web: limit 100 MiB, usage climbs steadily to 95 MiB: near-miss and leak suspect, CPU pegged at its 1-core limit.
		covMetricsSeedStat(t, "web-id", 100, int64(95-i*5)<<20, now.Add(-time.Duration(i+1)*time.Hour))
	}
	// Outside the 30-day window: must not be used.
	covMetricsSeedStat(t, "web-id", 1, 1, now.AddDate(0, 0, -45))
	covMetricsSeedStat(t, "db-id", 5, 200<<20, now.Add(-time.Hour))

	list := func(rec *httptest.ResponseRecorder) map[string]map[string]interface{} {
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		out := map[string]map[string]interface{}{}
		for _, c := range covPlatJSON(t, rec)["containers"].([]interface{}) {
			m := c.(map[string]interface{})
			out[m["name"].(string)] = m
		}
		return out
	}

	admin := list(env.do("admin", "GET", "/api/capacity/containers", ""))
	require.Len(t, admin, 3)
	web := admin["web"]
	assert.Equal(t, "underprovisioned", web["status"])
	assert.Equal(t, true, web["oom_near_miss"])
	assert.Equal(t, true, web["cpu_throttling_risk"])
	assert.Equal(t, true, web["memory_leak_suspect"])
	assert.EqualValues(t, 8, web["samples"], "old samples are excluded")
	assert.EqualValues(t, 104857600, web["mem_limit_bytes"])
	assert.Equal(t, "container.set_limits", web["apply_op_id"])
	assert.Equal(t, "underprovisioned", admin["db"]["status"], "an OOM-killed container is underprovisioned")
	assert.Equal(t, "optimal", admin["lighthouse"]["status"], "no samples -> optimal / insufficient data")

	plain := list(env.do("plain", "GET", "/api/capacity/containers", ""))
	assert.Len(t, plain, 1, "restricted users see only their container and never the platform one")
	assert.Contains(t, plain, "web")

	health := list(env.do("health", "GET", "/api/capacity/containers", ""))
	assert.NotContains(t, health, "lighthouse", "non-admins never see the platform container")

	assert.Equal(t, http.StatusUnauthorized, env.do("", "GET", "/api/capacity/containers", "").Code)
	assert.Equal(t, http.StatusForbidden, env.do("ghost", "GET", "/api/capacity/containers", "").Code)
}

func TestCovMetricsCapacity_DockerUnavailableAndNilClient(t *testing.T) {
	down := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/containers/json", 500, `{"message":"boom"}`}}}
	env := covPlatNewEnv(t, down.client(t))
	for _, p := range []string{"/api/capacity/containers", "/api/capacity/summary"} {
		rec := env.do("admin", "GET", p, "")
		assert.Equal(t, http.StatusInternalServerError, rec.Code, p)
		assert.Contains(t, rec.Body.String(), "Failed to compute")
	}
	assert.Equal(t, http.StatusOK, env.do("admin", "GET", "/api/capacity/forecast", "").Code, "forecast needs no Docker")

	nilEnv := covPlatNewEnv(t, nil)
	rec := nilEnv.do("admin", "GET", "/api/capacity/containers", "")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, covPlatJSON(t, rec)["containers"])
}

func TestCovMetricsCapacity_SummaryAndForecast(t *testing.T) {
	env := covPlatNewEnv(t, covMetricsWebDocker(t).client(t))
	now := time.Now().UTC()
	for i := 0; i < 6; i++ {
		covMetricsSeedStat(t, "db-id", 2, int64(100+i*30)<<20, now.Add(-time.Duration(6-i)*time.Hour))
		covMetricsSeedStat(t, "web-id", 1, 10<<20, now.Add(-time.Duration(6-i)*time.Hour))
	}

	rec := env.do("admin", "GET", "/api/capacity/forecast", "")
	require.Equal(t, http.StatusOK, rec.Code)
	body := covPlatJSON(t, rec)
	assert.Equal(t, "insufficient_data", body["forecast"].(map[string]interface{})["status"])
	assert.Empty(t, body["samples"], "no samples yet")

	for i := 0; i < 4; i++ {
		require.NoError(t, db.GormDB.Create(&HostSample{Time: now.Add(-time.Duration(4-i) * 24 * time.Hour), FsUsedBytes: int64(50+i*10) << 30, FsTotalBytes: 100 << 30}).Error)
	}
	// Older than the 30 day window.
	require.NoError(t, db.GormDB.Create(&HostSample{Time: now.AddDate(0, 0, -40), FsUsedBytes: 1, FsTotalBytes: 100 << 30}).Error)

	rec = env.do("health", "GET", "/api/capacity/forecast", "")
	require.Equal(t, http.StatusOK, rec.Code)
	body = covPlatJSON(t, rec)
	fc := body["forecast"].(map[string]interface{})
	assert.Equal(t, "critical", fc["status"])
	assert.EqualValues(t, 4, fc["samples"])
	assert.InDelta(t, 2.0, fc["days_until_full"], 0.3)
	assert.Len(t, body["samples"], 4)
	first := body["samples"].([]interface{})[0].(map[string]interface{})
	last := body["samples"].([]interface{})[3].(map[string]interface{})
	assert.Less(t, first["time"].(string), last["time"].(string), "samples are chronological")

	rec = env.do("admin", "GET", "/api/capacity/summary", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	sum := covPlatJSON(t, rec)
	assert.EqualValues(t, 3, sum["containers_analyzed"])
	assert.EqualValues(t, 1, sum["overprovisioned"], "web uses 10 MiB of a 100 MiB limit")
	assert.EqualValues(t, 1, sum["underprovisioned"], "db was OOM-killed")
	assert.EqualValues(t, 0, sum["unbounded"])
	assert.EqualValues(t, (100-64)<<20, sum["reclaimable_ram"])
	assert.Equal(t, "critical", sum["forecast"].(map[string]interface{})["status"])
	for _, k := range []string{"overprovisioned", "underprovisioned", "unbounded", "memory_leaks", "reclaimable_ram"} {
		assert.Contains(t, sum, k)
	}
	assert.EqualValues(t, 1, sum["memory_leaks"], "db memory grows steadily")

	assert.Equal(t, http.StatusOK, env.do("health", "GET", "/api/capacity/summary", "").Code)
	for _, who := range []string{"plain", "deleter"} {
		for _, p := range []string{"/api/capacity/summary", "/api/capacity/forecast"} {
			rec := env.do(who, "GET", p, "")
			assert.Equal(t, http.StatusForbidden, rec.Code, who+" "+p)
			assert.Contains(t, rec.Body.String(), "System health access required")
		}
	}
	assert.Equal(t, http.StatusUnauthorized, env.do("", "GET", "/api/capacity/summary", "").Code)
	assert.Equal(t, http.StatusUnauthorized, env.do("", "GET", "/api/capacity/forecast", "").Code)
	assert.Equal(t, http.StatusForbidden, env.do("ghost", "GET", "/api/capacity/forecast", "").Code)
}

func TestCovMetricsCapacity_Helpers(t *testing.T) {
	assert.EqualValues(t, 16, metricsRoundUpMB(1))
	assert.EqualValues(t, 96, metricsRoundUpMB(90<<20))
	assert.EqualValues(t, 224, metricsRoundUpMB(200<<20))
	assert.EqualValues(t, 1088, metricsRoundUpMB(1025<<20))
	assert.EqualValues(t, 2176, metricsRoundUpMB(2049<<20))
	assert.Equal(t, "1.5 GB", metricsFormatMBorGB(1536<<20))
	assert.Equal(t, 0.0, metricsPercentile(nil, 50))
	assert.Equal(t, 7.0, metricsPercentile([]float64{7}, 99))
	assert.Equal(t, 1.0, metricsPercentile([]float64{3, 1, 2}, 0))
	assert.Equal(t, 3.0, metricsPercentile([]float64{3, 1, 2}, 100))
	assert.Equal(t, 2.0, metricsPercentile([]float64{3, 1, 2}, 50))

	// "optimal" when the limit is near the suggested size.
	adv := metricsBuildContainerAdvice("i", "n", "img", 150<<20, 0, false, []float64{1, 2}, []int64{60 << 20, 62 << 20})
	assert.Equal(t, "optimal", adv.Status)
	assert.Equal(t, "unbounded", metricsBuildContainerAdvice("i", "n", "img", 0, 0, false, []float64{1}, []int64{60 << 20}).Status)

	// Forecast branches.
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	flat := []HostSample{{Time: t0, FsUsedBytes: 10 << 30, FsTotalBytes: 100 << 30}, {Time: t0.Add(24 * time.Hour), FsUsedBytes: 10 << 30, FsTotalBytes: 100 << 30}, {Time: t0.Add(48 * time.Hour), FsUsedBytes: 10 << 30, FsTotalBytes: 100 << 30}}
	assert.Equal(t, "Disk usage is stable", metricsComputeDiskForecast(flat).Message)
	full := []HostSample{{Time: t0, FsUsedBytes: 98 << 30, FsTotalBytes: 100 << 30}, {Time: t0.Add(24 * time.Hour), FsUsedBytes: 99 << 30, FsTotalBytes: 100 << 30}, {Time: t0.Add(48 * time.Hour), FsUsedBytes: 100 << 30, FsTotalBytes: 100 << 30}}
	assert.Equal(t, "Disk is full", metricsComputeDiskForecast(full).Message)
	warn := []HostSample{{Time: t0, FsUsedBytes: 10 << 30, FsTotalBytes: 100 << 30}, {Time: t0.Add(24 * time.Hour), FsUsedBytes: 15 << 30, FsTotalBytes: 100 << 30}, {Time: t0.Add(48 * time.Hour), FsUsedBytes: 20 << 30, FsTotalBytes: 100 << 30}}
	assert.Equal(t, "warning", metricsComputeDiskForecast(warn).Status)
	slow := []HostSample{{Time: t0, FsUsedBytes: 10 << 30, FsTotalBytes: 100 << 30}, {Time: t0.Add(24 * time.Hour), FsUsedBytes: 10<<30 + 100<<20, FsTotalBytes: 100 << 30}, {Time: t0.Add(48 * time.Hour), FsUsedBytes: 10<<30 + 200<<20, FsTotalBytes: 100 << 30}}
	assert.Equal(t, "ok", metricsComputeDiskForecast(slow).Status)
	short := []HostSample{{Time: t0}, {Time: t0.Add(time.Minute)}, {Time: t0.Add(2 * time.Minute)}}
	assert.Equal(t, "insufficient_data", metricsComputeDiskForecast(short).Status)
}

func TestCovMetricsTimeline(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	now := time.Now().UTC().Truncate(time.Second)
	mk := func(i int, kind, subject, sev string) TimelineEvent {
		return TimelineEvent{Time: now.Add(-time.Duration(i) * time.Minute), Kind: kind, Subject: subject, NodeID: "local", Title: fmt.Sprintf("%s-%d", subject, i), Severity: sev}
	}
	events := []TimelineEvent{
		mk(1, "docker", "web", "info"),
		mk(2, "docker", "db", "warning"),
		mk(3, "operation", "web", "info"),
		mk(4, "alert", "system", "critical"),
		mk(5, "capacity", "db", "warning"), // capacity events are host-level whatever the subject
		mk(6, "docker", "lighthouse", "info"),
		mk(7, "check", "", "error"),
		mk(8, "audit", "/web", "info"),
		mk(120, "docker", "web", "info"),
	}
	require.NoError(t, db.GormDB.Create(&events).Error)

	get := func(who, q string) (int, []map[string]interface{}) {
		rec := env.do(who, "GET", "/api/timeline"+q, "")
		if rec.Code != http.StatusOK {
			return rec.Code, nil
		}
		body := covPlatJSON(t, rec)
		var out []map[string]interface{}
		for _, e := range body["events"].([]interface{}) {
			out = append(out, e.(map[string]interface{}))
		}
		assert.EqualValues(t, len(out), body["count"])
		return rec.Code, out
	}
	titles := func(evs []map[string]interface{}) []string {
		var out []string
		for _, e := range evs {
			out = append(out, e["title"].(string))
		}
		return out
	}

	code, all := get("admin", "")
	require.Equal(t, http.StatusOK, code)
	assert.Len(t, all, 9)
	assert.Equal(t, "web-1", titles(all)[0], "newest first")
	assert.Equal(t, "web-120", titles(all)[8])
	assert.Contains(t, all[0], "detail_json")

	_, got := get("plain", "")
	assert.Equal(t, []string{"web-1", "web-3", "/web-8", "web-120"}, titles(got), "restricted user: only visible containers, no host-level or platform events")
	_, got = get("health", "")
	assert.ElementsMatch(t, []string{"web-1", "db-2", "web-3", "system-4", "db-5", "-7", "/web-8", "web-120"}, titles(got), "system-health users also see host-level events, but never the platform container")
	_, got = get("deleter", "")
	assert.ElementsMatch(t, []string{"web-1", "db-2", "web-3", "/web-8", "web-120"}, titles(got), "host-level events need system-health access")

	t.Run("filters", func(t *testing.T) {
		_, got := get("admin", "?kinds=docker")
		assert.Equal(t, []string{"web-1", "db-2", "lighthouse-6", "web-120"}, titles(got))
		_, got = get("admin", "?kinds=%20docker%20,,operation")
		assert.Len(t, got, 5)
		_, got = get("admin", "?kinds=unknown")
		assert.Empty(t, got)
		_, got = get("admin", "?subject=web")
		assert.Equal(t, []string{"web-1", "web-3", "web-120"}, titles(got))
		_, got = get("admin", "?subject=/web")
		assert.Equal(t, []string{"web-1", "web-3", "web-120"}, titles(got), "a leading slash is ignored")
		_, got = get("admin", "?subject=web&kinds=operation")
		assert.Equal(t, []string{"web-3"}, titles(got))
		_, got = get("plain", "?subject=db")
		assert.Empty(t, got, "filtering by a hidden subject reveals nothing")

		_, got = get("admin", "?since=30m")
		assert.Len(t, got, 8, "relative durations")
		_, got = get("admin", "?since="+now.Add(-150*time.Second).Format(time.RFC3339))
		assert.Len(t, got, 2, "absolute RFC3339 timestamps")
		_, got = get("admin", "?since=garbage")
		assert.Len(t, got, 9, "an unparsable since is ignored")
		_, got = get("admin", "?since=-5m")
		assert.Len(t, got, 9, "a negative duration is ignored")
		_, got = get("admin", "?until="+now.Add(-90*time.Minute).Format(time.RFC3339))
		assert.Equal(t, []string{"web-120"}, titles(got))
		_, got = get("admin", "?until=garbage")
		assert.Len(t, got, 9)
		_, got = get("admin", "?since=30m&until="+now.Add(-5*time.Minute).Format(time.RFC3339Nano))
		assert.Len(t, got, 4, "since and until combine (until is inclusive)")
	})

	t.Run("limit clamping", func(t *testing.T) {
		_, got := get("admin", "?limit=2")
		assert.Equal(t, []string{"web-1", "db-2"}, titles(got))
		_, got = get("admin", "?limit=1")
		assert.Len(t, got, 1)
		for _, q := range []string{"?limit=abc", "?limit=0", "?limit=-4", "?limit="} {
			_, got = get("admin", q)
			assert.Len(t, got, 9, q+" falls back to the default")
		}
		_, got = get("plain", "?limit=2")
		assert.Equal(t, []string{"web-1", "web-3"}, titles(got), "the limit applies after visibility filtering")
	})

	t.Run("negative", func(t *testing.T) {
		code, _ := get("", "")
		assert.Equal(t, http.StatusUnauthorized, code)
		code, _ = get("ghost", "")
		assert.Equal(t, http.StatusForbidden, code)
	})
}

func TestCovMetricsTimeline_MaxLimitIs500(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	now := time.Now().UTC()
	var rows []TimelineEvent
	for i := 0; i < 650; i++ {
		rows = append(rows, TimelineEvent{Time: now.Add(-time.Duration(i) * time.Second), Kind: "docker", Subject: "web", Title: fmt.Sprintf("e%d", i), Severity: "info"})
	}
	require.NoError(t, db.GormDB.CreateInBatches(&rows, 100).Error)

	for q, want := range map[string]int{"": 100, "?limit=500": 500, "?limit=100000": 500, "?limit=499": 499} {
		rec := env.do("admin", "GET", "/api/timeline"+q, "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.EqualValues(t, want, covPlatJSON(t, rec)["count"], "query %q", q)
	}
}

func TestCovMetricsTimeline_Recording(t *testing.T) {
	setupMCPAuthzDB(t)
	ts := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)

	metricsRecordTimelineEvent(TimelineEvent{Kind: "check", Subject: "x", Title: "defaults"})
	metricsRecordTimelineEvent(TimelineEvent{Time: ts, Kind: "operation", Subject: "y", Title: "dedup", SourceKey: "k1"})
	metricsRecordTimelineEvent(TimelineEvent{Time: ts, Kind: "operation", Subject: "y", Title: "dedup again", SourceKey: "k1"})
	var rows []TimelineEvent
	require.NoError(t, db.GormDB.Order("id").Find(&rows).Error)
	require.Len(t, rows, 2, "events with the same source key are stored once")
	assert.Equal(t, "info", rows[0].Severity)
	assert.Equal(t, "{}", rows[0].DetailJSON)
	assert.False(t, rows[0].Time.IsZero())

	// Docker events: noise is dropped, lifecycle events are classified.
	assert.False(t, metricsShouldCaptureDockerEvent(covMetricsEvent("container", "exec_start: sh", "a", nil)))
	assert.False(t, metricsShouldCaptureDockerEvent(covMetricsEvent("network", "create", "a", nil)))
	assert.False(t, metricsShouldCaptureDockerEvent(covMetricsEvent("container", "rename", "a", nil)))
	assert.True(t, metricsShouldCaptureDockerEvent(covMetricsEvent("daemon", "restart", "a", nil)))
	for action, want := range map[string]string{
		"oom": "critical", "die": "info", "health_status: unhealthy": "warning", "health_status: healthy": "info", "update": "info", "start": "info",
	} {
		metricsRecordDockerTimelineEvent(covMetricsEvent("container", action, "web", nil))
		var ev TimelineEvent
		require.NoError(t, db.GormDB.Where("kind = ? AND subject = ?", "docker", "web").Order("id DESC").First(&ev).Error, action)
		assert.Equal(t, want, ev.Severity, action)
	}
	metricsRecordDockerTimelineEvent(covMetricsEvent("container", "die", "crashy", map[string]string{"exitCode": "137"}))
	var died TimelineEvent
	require.NoError(t, db.GormDB.Where("subject = ?", "crashy").First(&died).Error)
	assert.Equal(t, "error", died.Severity)
	assert.Contains(t, died.Title, "137")
	metricsRecordDockerTimelineEvent(covMetricsEvent("network", "create", "n", nil))
	var n int64
	db.GormDB.Model(&TimelineEvent{}).Where("subject = ?", "n").Count(&n)
	assert.EqualValues(t, 0, n)
}
