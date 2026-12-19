package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type covMainStat struct {
	CPU                         float64
	Memory                      int64
	NetRx, NetTx, DiskR, DiskWr int64
}

// covMainSetStats fills the live stats cache and restores it afterwards.
func covMainSetStats(t *testing.T, stats map[string]covMainStat) {
	t.Helper()
	liveStatsMu.Lock()
	orig := liveStatsCache
	liveStatsCache = make(map[string]struct {
		CPU            float64
		Memory         int64
		NetRxBytes     int64
		NetTxBytes     int64
		DiskReadBytes  int64
		DiskWriteBytes int64
	})
	for id, s := range stats {
		liveStatsCache[id] = struct {
			CPU            float64
			Memory         int64
			NetRxBytes     int64
			NetTxBytes     int64
			DiskReadBytes  int64
			DiskWriteBytes int64
		}{s.CPU, s.Memory, s.NetRx, s.NetTx, s.DiskR, s.DiskWr}
	}
	liveStatsMu.Unlock()
	t.Cleanup(func() {
		liveStatsMu.Lock()
		liveStatsCache = orig
		liveStatsMu.Unlock()
	})
}

func covMainSetCounts(t *testing.T, total, running int) {
	t.Helper()
	globalContainerListMu.Lock()
	pt, pr := globalContainersCount, globalRunningCount
	globalContainersCount, globalRunningCount = total, running
	globalContainerListMu.Unlock()
	t.Cleanup(func() {
		globalContainerListMu.Lock()
		globalContainersCount, globalRunningCount = pt, pr
		globalContainerListMu.Unlock()
	})
}

func TestCovMain_Health(t *testing.T) {
	t.Run("no docker client: public, ok", func(t *testing.T) {
		env := covPlatNewEnv(t, nil)
		rec := env.do("", "GET", "/health", "")
		require.Equal(t, http.StatusOK, rec.Code)
		body := covPlatJSON(t, rec)
		assert.Equal(t, "ok", body["status"])
		assert.Equal(t, true, body["docker_healthy"])
		_, err := time.Parse(time.RFC3339, body["timestamp"].(string))
		assert.NoError(t, err)
		assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"), "security headers apply to the public routes too")
	})

	t.Run("daemon answers: ok, and the endpoint never needs a token", func(t *testing.T) {
		docker := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/_ping", 200, "OK"}}}
		env := covPlatNewEnv(t, docker.client(t))
		for _, who := range []string{"", "admin", "ghost"} {
			rec := env.do(who, "GET", "/health", "")
			assert.Equal(t, http.StatusOK, rec.Code, who)
			assert.Equal(t, "ok", covPlatJSON(t, rec)["status"], who)
		}
	})

	t.Run("daemon down: degraded but still 200 so orchestrators keep the process alive", func(t *testing.T) {
		docker := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/_ping", 500, "down"}}}
		env := covPlatNewEnv(t, docker.client(t))
		rec := env.do("", "GET", "/health", "")
		require.Equal(t, http.StatusOK, rec.Code)
		body := covPlatJSON(t, rec)
		assert.Equal(t, "degraded", body["status"])
		assert.Equal(t, false, body["docker_healthy"])
	})

	t.Run("health only answers GET", func(t *testing.T) {
		env := covPlatNewEnv(t, nil)
		assert.Equal(t, http.StatusMethodNotAllowed, env.do("", "POST", "/health", "").Code)
	})
}

var covMainPromLine = regexp.MustCompile(`^([a-z_]+)(\{.*\})? (-?[0-9.]+(e[+-]?[0-9]+)?)$`)

func TestCovMain_PrometheusMetrics(t *testing.T) {
	covMainSetCounts(t, 7, 5)
	atomic.AddInt64(&activeWSConnections, 3)
	t.Cleanup(func() { atomic.AddInt64(&activeWSConnections, -3) })
	covMainSetStats(t, map[string]covMainStat{"web-id": {CPU: 12.5, Memory: 2048, NetRx: 100, NetTx: 200, DiskR: 3, DiskWr: 4}})
	t.Setenv("METRICS_TOKEN", "")

	started := time.Now().Add(-90 * time.Second).UTC().Format(time.RFC3339Nano)
	docker := &covPlatDocker{routes: []covPlatRoute{
		{http.MethodGet, "/containers/json", 200, `[
			{"Id":"web-id","Names":["/web"],"Image":"nginx","State":"running","Labels":{"com.docker.compose.project":"shop"}},
			{"Id":"quo-id","Names":["/we\"ird\\name"],"Image":"img","State":"exited"},
			{"Id":"lh-id","Names":["/lighthouse"],"Image":"lighthouse:latest","State":"running"},
			{"Id":"0123456789abcdef0123","Names":[],"Image":"anon","State":"running"}]`},
		{http.MethodGet, "/containers/web-id/json", 200, `{"Id":"web-id","RestartCount":3,"State":{"Running":true,"StartedAt":"` + started + `","Health":{"Status":"unhealthy"}},"HostConfig":{"Memory":4096}}`},
	}}
	env := covPlatNewEnv(t, docker.client(t))

	rec := env.do("", "GET", "/metrics", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.True(t, strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain"), rec.Header().Get("Content-Type"))
	out := rec.Body.String()
	assert.True(t, strings.HasSuffix(out, "\n"))

	declared := map[string]string{}
	values := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "# HELP "):
			parts := strings.SplitN(strings.TrimPrefix(line, "# HELP "), " ", 2)
			require.Len(t, parts, 2, line)
			assert.NotEmpty(t, parts[1])
		case strings.HasPrefix(line, "# TYPE "):
			parts := strings.Fields(strings.TrimPrefix(line, "# TYPE "))
			require.Len(t, parts, 2, line)
			assert.Contains(t, []string{"gauge", "counter"}, parts[1])
			declared[parts[0]] = parts[1]
		default:
			m := covMainPromLine.FindStringSubmatch(line)
			require.NotNil(t, m, "malformed exposition line %q", line)
			_, err := strconv.ParseFloat(m[3], 64)
			assert.NoError(t, err, line)
			assert.Contains(t, declared, m[1], "a sample must follow its TYPE line: %q", line)
			values[m[1]] = append(values[m[1]], line)
		}
	}

	assert.Equal(t, []string{"lighthouse_containers_total 7"}, values["lighthouse_containers_total"])
	assert.Equal(t, []string{"lighthouse_containers_running 5"}, values["lighthouse_containers_running"])
	assert.Equal(t, []string{"lighthouse_active_websockets 3"}, values["lighthouse_active_websockets"])
	assert.Equal(t, "counter", declared["lighthouse_gc_pause_total_ns"])
	for _, name := range []string{"lighthouse_goroutines", "lighthouse_mem_alloc_bytes", "lighthouse_mem_sys_bytes"} {
		require.Len(t, values[name], 1, name)
		assert.NotContains(t, values[name][0], " 0", name)
	}

	t.Run("per-container series", func(t *testing.T) {
		assert.Len(t, values["lighthouse_container_cpu_percent"], 3, "web, the odd name and the unnamed container; never the platform container")
		assert.NotContains(t, out, "lighthouse:latest")
		assert.NotContains(t, out, `container="lighthouse"`)
		assert.Contains(t, out, `lighthouse_container_cpu_percent{container="web",image="nginx",project="shop",node="`)
		assert.Contains(t, out, `} 12.50`)
		assert.Contains(t, out, `lighthouse_container_memory_usage_bytes{container="web",image="nginx",project="shop",node="`)
		assert.Regexp(t, `lighthouse_container_memory_limit_bytes\{container="web"[^}]*\} 4096`, out)
		assert.Regexp(t, `lighthouse_container_restarts_total\{container="web"[^}]*\} 3`, out)
		assert.Regexp(t, `lighthouse_container_net_rx_bytes_total\{container="web"[^}]*\} 100`, out)
		assert.Regexp(t, `lighthouse_container_disk_write_bytes_total\{container="web"[^}]*\} 4`, out)
		assert.Regexp(t, `lighthouse_container_running\{container="web"[^}]*\} 1`, out)
		assert.Regexp(t, `lighthouse_container_healthy\{container="web"[^}]*\} 0`, out, "an unhealthy healthcheck reports 0")
		assert.Regexp(t, `lighthouse_container_uptime_seconds\{container="web"[^}]*\} (89|9\d)`, out)
		assert.Regexp(t, `lighthouse_container_running\{container="we\\"ird\\\\name"[^}]*\} 0`, out, "label values are escaped")
		assert.Regexp(t, `lighthouse_container_running\{container="0123456789ab"[^}]*\} 1`, out, "an unnamed container is shown by its short id")
		assert.NotContains(t, out, "\nlighthouse_container_cpu_percent{container=\"we\"ird", "an unescaped quote would break the exposition format")
	})

	t.Run("without a Docker client or when listing fails, only the process series are exposed", func(t *testing.T) {
		nilEnv := covPlatNewEnv(t, nil)
		rec := nilEnv.do("", "GET", "/metrics", "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "lighthouse_goroutines")
		assert.NotContains(t, rec.Body.String(), "lighthouse_container_cpu_percent")

		down := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/containers/json", 500, `{}`}}}
		downEnv := covPlatNewEnv(t, down.client(t))
		rec = downEnv.do("", "GET", "/metrics", "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.NotContains(t, rec.Body.String(), "lighthouse_container_cpu_percent")
	})

	t.Run("at most 250 containers are exported", func(t *testing.T) {
		var items []string
		for i := 0; i < 260; i++ {
			items = append(items, fmt.Sprintf(`{"Id":"id%03d","Names":["/c%03d"],"Image":"img","State":"running"}`, i, i))
		}
		many := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/containers/json", 200, "[" + strings.Join(items, ",") + "]"}}}
		manyEnv := covPlatNewEnv(t, many.client(t))
		rec := manyEnv.do("", "GET", "/metrics", "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 250, strings.Count(rec.Body.String(), "\nlighthouse_container_running{"))
		assert.Contains(t, rec.Body.String(), `container="c249"`)
		assert.NotContains(t, rec.Body.String(), `container="c250"`, "the cap keeps a stable, name-sorted set")
	})

	t.Run("METRICS_TOKEN protects the endpoint", func(t *testing.T) {
		t.Setenv("METRICS_TOKEN", "scrape-secret")
		get := func(auth string) *httptest.ResponseRecorder {
			return env.doWithHeader("GET", "/metrics", map[string]string{"Authorization": auth})
		}
		rec := env.do("", "GET", "/metrics", "")
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "Bearer")
		assert.NotContains(t, rec.Body.String(), "lighthouse_goroutines", "nothing leaks to an unauthenticated scraper")
		assert.Equal(t, http.StatusUnauthorized, get("Bearer wrong").Code)
		assert.Equal(t, http.StatusUnauthorized, get("scrape-secret").Code, "the Bearer scheme is required")
		assert.Equal(t, http.StatusUnauthorized, get("Bearer "+env.tokens["admin"]).Code, "a user's session token is not the metrics token")
		assert.Equal(t, http.StatusUnauthorized, get("Bearer scrape-secre").Code)
		assert.Equal(t, http.StatusUnauthorized, get("Bearer scrape-secret2").Code)
		ok := get("Bearer scrape-secret")
		assert.Equal(t, http.StatusOK, ok.Code)
		assert.Contains(t, ok.Body.String(), "lighthouse_containers_total 7")
	})

	t.Run("only GET", func(t *testing.T) {
		assert.Equal(t, http.StatusMethodNotAllowed, env.do("", "POST", "/metrics", "").Code)
	})
}

func TestCovMain_SystemDiagnostics(t *testing.T) {
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "lighthouse.db")
	require.NoError(t, os.WriteFile(dbFile, make([]byte, 3<<20), 0o600))
	t.Setenv("DB_PATH", dbFile)
	covMainSetCounts(t, 9, 4)
	covMainSetStats(t, map[string]covMainStat{"a": {}, "b": {}})
	env := covPlatNewEnv(t, nil)

	resetPoll := func(errTs, okTs int64) {
		prevErr, prevOK := atomic.LoadInt64(&lastPollErrorUnix), atomic.LoadInt64(&lastPollSuccessUnix)
		atomic.StoreInt64(&lastPollErrorUnix, errTs)
		atomic.StoreInt64(&lastPollSuccessUnix, okTs)
		t.Cleanup(func() {
			atomic.StoreInt64(&lastPollErrorUnix, prevErr)
			atomic.StoreInt64(&lastPollSuccessUnix, prevOK)
		})
	}
	resetPoll(0, 0)

	for _, who := range []string{"admin", "health"} {
		rec := env.do(who, "GET", "/api/system/diagnostics", "")
		require.Equal(t, http.StatusOK, rec.Code, who+": "+rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, runtime.Version(), body["go_version"])
		assert.Greater(t, body["goroutines"], float64(0))
		assert.Greater(t, body["num_cpu"], float64(0))
		assert.Greater(t, body["memory_alloc_mb"], float64(0))
		assert.Greater(t, body["memory_sys_mb"], float64(0))
		assert.GreaterOrEqual(t, body["gc_cycles"], float64(0))
		assert.EqualValues(t, 4, body["monitored_containers"])
		assert.EqualValues(t, 9, body["total_containers"])
		assert.EqualValues(t, 2, body["cached_container_stats"])
		assert.InDelta(t, 3.0, body["database_size_mb"], 0.001)
		assert.Equal(t, true, body["poll_healthy"])
		assert.Equal(t, "active (2s)", body["polling_mode"], "the request itself counts as API activity")
		assert.Greater(t, body["last_api_activity_unix"], float64(0))
	}

	t.Run("poll health reflects the collector", func(t *testing.T) {
		now := time.Now().Unix()
		resetPoll(now, now-100)
		assert.Equal(t, false, covPlatJSON(t, env.do("admin", "GET", "/api/system/diagnostics", ""))["poll_healthy"], "the last poll failed")
		resetPoll(now-100, now)
		assert.Equal(t, true, covPlatJSON(t, env.do("admin", "GET", "/api/system/diagnostics", ""))["poll_healthy"], "recovered")
	})

	t.Run("a missing database file reports size 0", func(t *testing.T) {
		t.Setenv("DB_PATH", filepath.Join(dir, "absent.db"))
		assert.EqualValues(t, 0, covPlatJSON(t, env.do("admin", "GET", "/api/system/diagnostics", ""))["database_size_mb"])
	})

	t.Run("an idle server polls slowly, an open WebSocket keeps it fast", func(t *testing.T) {
		prev := atomic.LoadInt64(&lastAPIActivityUnix)
		atomic.StoreInt64(&lastAPIActivityUnix, time.Now().Unix()-3600)
		defer atomic.StoreInt64(&lastAPIActivityUnix, prev)
		rec := callHandler(t, handleGETSystemDiagnostics(nil), "GET", "/x", "", int(env.users["admin"].ID))
		assert.Equal(t, "idle_adaptive (10s)", covPlatJSON(t, rec)["polling_mode"])
		atomic.AddInt64(&activeWSConnections, 1)
		defer atomic.AddInt64(&activeWSConnections, -1)
		rec = callHandler(t, handleGETSystemDiagnostics(nil), "GET", "/x", "", int(env.users["admin"].ID))
		assert.Equal(t, "active (2s)", covPlatJSON(t, rec)["polling_mode"])
		assert.EqualValues(t, 1, covPlatJSON(t, rec)["active_websockets"])
	})

	for _, tc := range []struct {
		who  string
		want int
	}{{"", 401}, {"ghost", 403}, {"plain", 403}, {"deleter", 403}} {
		rec := env.do(tc.who, "GET", "/api/system/diagnostics", "")
		assert.Equal(t, tc.want, rec.Code, tc.who)
		assert.NotContains(t, rec.Body.String(), "go_version", tc.who)
	}
	assert.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, env.do("admin", "POST", "/api/system/diagnostics", "").Code, "a read-only route has no write verbs")
}

func TestCovMain_SystemStorageAndInfo(t *testing.T) {
	docker := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/version", 200, `{"Version":"26.1.4","ApiVersion":"1.45"}`}}}
	env := covPlatNewEnv(t, docker.client(t))

	t.Run("storage", func(t *testing.T) {
		for _, who := range []string{"admin", "health"} {
			rec := env.do(who, "GET", "/api/system/storage", "")
			require.Equal(t, http.StatusOK, rec.Code, who)
			body := covPlatJSON(t, rec)
			assert.Greater(t, body["total_bytes"], float64(0))
			assert.LessOrEqual(t, body["used_bytes"], body["total_bytes"])
			assert.GreaterOrEqual(t, body["used_bytes"], float64(0))
		}
		for _, tc := range []struct {
			who  string
			want int
		}{{"", 401}, {"ghost", 403}, {"plain", 403}, {"deleter", 403}} {
			assert.Equal(t, tc.want, env.do(tc.who, "GET", "/api/system/storage", "").Code, tc.who)
		}
	})

	t.Run("info: engine and compose versions", func(t *testing.T) {
		fakeDockerOnPath(t, 0, "2.27.1\n")
		rec := env.do("health", "GET", "/api/system/info", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, "26.1.4", body["docker_version"])
		assert.Equal(t, "2.27.1", body["compose_version"])
	})

	t.Run("info: everything unavailable reports Unknown", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		down := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/version", 500, `{}`}}}
		downEnv := covPlatNewEnv(t, down.client(t))
		rec := downEnv.do("admin", "GET", "/api/system/info", "")
		require.Equal(t, http.StatusOK, rec.Code)
		body := covPlatJSON(t, rec)
		assert.Equal(t, "Unknown", body["docker_version"])
		assert.Equal(t, "Unknown", body["compose_version"])
	})

	t.Run("info: access", func(t *testing.T) {
		env := covPlatNewEnv(t, docker.client(t))
		for _, tc := range []struct {
			who  string
			want int
		}{{"", 401}, {"ghost", 403}, {"plain", 403}, {"deleter", 403}} {
			assert.Equal(t, tc.want, env.do(tc.who, "GET", "/api/system/info", "").Code, tc.who)
		}
	})
}
