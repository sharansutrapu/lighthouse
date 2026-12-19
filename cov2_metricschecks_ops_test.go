package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

func TestCov2OpsMetricsCheckIPPolicyAndLookup(t *testing.T) {
	assert.True(t, metricsIsDisallowedIP(nil))
	for _, ip := range []string{"100.64.0.1", "100.127.255.254", "0.1.2.3", "10.0.0.1", "127.0.0.1", "169.254.169.254", "224.0.0.1", "::1", "fe80::1"} {
		assert.True(t, metricsIsDisallowedIP(net.ParseIP(ip)), ip)
	}
	for _, ip := range []string{"100.63.255.255", "100.128.0.1", "8.8.8.8", "2606:4700::1111"} {
		assert.False(t, metricsIsDisallowedIP(net.ParseIP(ip)), ip)
	}

	// The default resolver: names Go cannot even form a query for fail at once,
	// localhost resolves to loopback addresses.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := metricsLookupIP(ctx, "bad host")
	assert.Error(t, err)
	ips, err := metricsLookupIP(ctx, "localhost")
	require.NoError(t, err)
	require.NotEmpty(t, ips)
	assert.True(t, metricsIsDisallowedIP(ips[0]), "localhost resolves to a blocked address")
}

func TestCov2OpsMetricsContainerNetworkHosts(t *testing.T) {
	ctx := context.Background()
	assert.Empty(t, metricsContainerNetworkHosts(ctx, nil))

	cli := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(http.StatusOK, `[
{"Id":"a","Names":["/Web","/alias"],"NetworkSettings":{"Networks":{"bridge":{"IPAddress":"172.18.0.5"},"none":{},"empty":{"IPAddress":""}}}},
{"Id":"b","Names":[],"NetworkSettings":{"Networks":{}}},
{"Id":"c","Names":["/"]}]`), nil
	})
	hosts := metricsContainerNetworkHosts(ctx, cli)
	assert.Equal(t, map[string]bool{"web": true, "alias": true, "172.18.0.5": true}, hosts, "names are lower-cased; unset addresses are skipped")

	down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(http.StatusInternalServerError, `{"message":"down"}`), nil
	})
	assert.Empty(t, metricsContainerNetworkHosts(ctx, down))
}

func TestCov2OpsMetricsGuardedDialFailures(t *testing.T) {
	prevLookup := metricsLookupIP
	t.Cleanup(func() { metricsLookupIP = prevLookup })
	t.Setenv("METRICS_CHECK_ALLOWED_HOSTS", "")
	dialer := &net.Dialer{Timeout: time.Second}
	ctx := context.Background()

	_, err := metricsGuardedDial(ctx, dialer, "tcp", "no-port", nil)
	assert.Error(t, err)

	metricsLookupIP = func(context.Context, string) ([]net.IP, error) { return nil, nil }
	_, err = metricsGuardedDial(ctx, dialer, "tcp", "empty.example:80", nil)
	assert.EqualError(t, err, "dns lookup failed for empty.example")

	_, err = metricsGuardedDial(ctx, dialer, "tcp", "10.0.0.1:80", nil)
	assert.EqualError(t, err, "blocked IP 10.0.0.1")

	// A public address that cannot be reached returns the dial error (the
	// context is already cancelled, so nothing leaves the machine).
	metricsLookupIP = func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("203.0.113.9"), net.ParseIP("203.0.113.10")}, nil
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = metricsGuardedDial(cancelled, dialer, "tcp", "far.example:80", nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "blocked")

	// Allowed hosts and known container hosts bypass the address policy.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	t.Setenv("METRICS_CHECK_ALLOWED_HOSTS", "127.0.0.1")
	conn, err := metricsGuardedDial(ctx, dialer, "tcp", ln.Addr().String(), nil)
	require.NoError(t, err)
	require.NoError(t, conn.Close())
}

func TestCov2OpsMetricsExecuteCheckOutcomes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/teapot" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	host, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	require.NoError(t, err)
	t.Setenv("METRICS_CHECK_ALLOWED_HOSTS", host)
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	prevNow := metricsCheckNow
	metricsCheckNow = func() time.Time { return fixed }
	t.Cleanup(func() { metricsCheckNow = prevNow })
	ctx := context.Background()

	// An unset expected status means 200.
	res := metricsExecuteCheck(ctx, MetricsCheck{ID: 1, Kind: "http", Target: srv.URL + "/"}, nil)
	assert.True(t, res.Success, res.Error)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.True(t, res.CheckedAt.Equal(fixed))

	res = metricsExecuteCheck(ctx, MetricsCheck{ID: 1, Kind: "http", Target: srv.URL + "/teapot"}, nil)
	assert.False(t, res.Success)
	assert.Equal(t, "expected status 200, got 418", res.Error)
	res = metricsExecuteCheck(ctx, MetricsCheck{ID: 1, Kind: "http", Target: srv.URL + "/teapot", ExpectStatus: http.StatusTeapot}, nil)
	assert.True(t, res.Success)

	// Nothing listens: the transport error is the check's error.
	closed, err := net.Listen("tcp", host+":0")
	require.NoError(t, err)
	deadAddr := closed.Addr().String()
	require.NoError(t, closed.Close())
	res = metricsExecuteCheck(ctx, MetricsCheck{ID: 1, Kind: "http", Target: "http://" + deadAddr + "/", TimeoutSeconds: 2}, nil)
	assert.False(t, res.Success)
	assert.NotEmpty(t, res.Error)
	res = metricsExecuteCheck(ctx, MetricsCheck{ID: 1, Kind: "tcp", Target: deadAddr, TimeoutSeconds: 2}, nil)
	assert.False(t, res.Success)
	assert.NotEmpty(t, res.Error)

	// Targets outside the policy are never contacted.
	res = metricsExecuteCheck(ctx, MetricsCheck{ID: 1, Kind: "http", Target: "http://10.1.2.3:" + port + "/"}, nil)
	assert.False(t, res.Success)
	assert.Contains(t, res.Error, "blocked by SSRF policy")
	res = metricsExecuteCheck(ctx, MetricsCheck{ID: 1, Kind: "ftp", Target: srv.URL}, nil)
	assert.Equal(t, "kind must be http or tcp", res.Error)
}

func TestCov2OpsMetricsLabelChecksAndDueRuns(t *testing.T) {
	setupMCPAuthzDB(t)
	ctx := context.Background()
	metricsSyncLabelChecks(ctx, nil)
	down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(http.StatusInternalServerError, `{"message":"down"}`), nil
	})
	require.NoError(t, db.GormDB.Create(&MetricsCheck{Name: "keep", Kind: "tcp", Target: "x:1", Source: "label", ContainerName: "api", Enabled: true}).Error)
	metricsSyncLabelChecks(ctx, down)
	var chk MetricsCheck
	require.NoError(t, db.GormDB.First(&chk).Error)
	assert.True(t, chk.Enabled, "when the daemon cannot be read, label checks are left alone")

	// Blank label targets create nothing; a repeated sync updates in place.
	cli := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(http.StatusOK, `[{"Id":"a","Names":["/api"],"Image":"api:1","State":"running","Labels":{"lighthouse.check.http":"   ","lighthouse.check.tcp":"api:8080","lighthouse.check.interval":"5s","lighthouse.check.expect":"700"}}]`), nil
	})
	metricsSyncLabelChecks(ctx, cli)
	metricsSyncLabelChecks(ctx, cli)
	var checks []MetricsCheck
	require.NoError(t, db.GormDB.Where("source = ? AND target = ?", "label", "api:8080").Find(&checks).Error)
	require.Len(t, checks, 1, "a second sync does not duplicate the check")
	assert.Equal(t, metricsCheckDefaultIntervalSec, checks[0].IntervalSeconds, "an out-of-range interval label is ignored")
	assert.Equal(t, http.StatusOK, checks[0].ExpectStatus, "an out-of-range expected status is ignored")
	require.NoError(t, db.GormDB.First(&chk, "target = ?", "x:1").Error)
	assert.False(t, chk.Enabled, "a label check whose container vanished is switched off")

	// A check with an interval below the minimum runs at the default interval.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	t.Setenv("METRICS_CHECK_ALLOWED_HOSTS", host)
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	prevNow := metricsCheckNow
	metricsCheckNow = func() time.Time { return fixed }
	t.Cleanup(func() { metricsCheckNow = prevNow })
	require.NoError(t, db.GormDB.Where("1 = 1").Delete(&MetricsCheck{}).Error)
	last := fixed.Add(-30 * time.Second)
	require.NoError(t, db.GormDB.Create(&MetricsCheck{Name: "fast", Kind: "http", Target: srv.URL + "/", Source: "ui", IntervalSeconds: 1, Enabled: true, LastCheckedAt: &last}).Error)
	metricsRunDueChecks(ctx, nil)
	var n int64
	db.GormDB.Model(&MetricsCheckResult{}).Count(&n)
	assert.Zero(t, n, "30s after the last run is inside the 60s default interval")
	metricsCheckNow = func() time.Time { return fixed.Add(31 * time.Second) }
	metricsRunDueChecks(ctx, nil)
	db.GormDB.Model(&MetricsCheckResult{}).Count(&n)
	assert.EqualValues(t, 1, n)

	// A table that cannot be read stops the pass quietly.
	require.NoError(t, db.GormDB.Migrator().DropTable(&MetricsCheck{}))
	metricsRunDueChecks(ctx, nil)
}

func TestCov2OpsMetricsRecordOutcomeForContainerChecks(t *testing.T) {
	setupMCPAuthzDB(t)
	cov2OpsAlertManager(t)
	chk := MetricsCheck{Name: "api http", Kind: "http", Target: "http://api/", ContainerName: "api", Source: "ui", Enabled: true}
	require.NoError(t, db.GormDB.Create(&chk).Error)
	now := time.Now().UTC()

	metricsRecordCheckOutcome(chk, MetricsCheckResult{CheckID: chk.ID, CheckedAt: now, Success: false, Error: "connection refused", StatusCode: 0})
	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", "check:"+strconv.Itoa(int(chk.ID))).First(&item).Error)
	assert.Equal(t, AttentionOpen, item.Status)
	assert.Equal(t, "api", item.Subject, "a container check is raised against its container")
	assert.Contains(t, item.Detail, "connection refused")
	var ev TimelineEvent
	require.NoError(t, db.GormDB.Where("kind = ? AND subject = ?", "check", "api").First(&ev).Error)
	assert.Equal(t, "error", ev.Severity)
	var stored MetricsCheck
	require.NoError(t, db.GormDB.First(&stored, chk.ID).Error)
	assert.Equal(t, "down", stored.LastStatus)

	metricsRecordCheckOutcome(chk, MetricsCheckResult{CheckID: chk.ID, CheckedAt: now.Add(time.Minute), Success: true, StatusCode: 200})
	require.NoError(t, db.GormDB.Where("item_key = ?", "check:"+strconv.Itoa(int(chk.ID))).First(&item).Error)
	assert.Equal(t, AttentionResolved, item.Status)
	require.NoError(t, db.GormDB.First(&stored, chk.ID).Error)
	assert.Equal(t, "up", stored.LastStatus)

	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })
	metricsRecordCheckOutcome(chk, MetricsCheckResult{})
	metricsRunDueChecks(context.Background(), nil)
	metricsPruneCheckResults(now)
}

func TestCov2OpsMetricsCheckWorkerAndVisibility(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { metricsChecksWorkerMain(ctx, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the checks worker ignored cancellation")
	}

	assert.False(t, metricsCheckVisible(nil, MetricsCheck{}))
	assert.False(t, metricsCheckVisible(nil, MetricsCheck{ContainerName: "web"}))
	assert.True(t, metricsCheckVisible(&UserClaims{IsAdmin: true}, MetricsCheck{}))
	assert.False(t, metricsCheckVisible(&UserClaims{}, MetricsCheck{}), "system checks need system health access")
	assert.True(t, metricsCheckVisible(&UserClaims{CanViewSystemHealth: true}, MetricsCheck{}))
}

func TestCov2OpsMetricsCheckAPIFailuresAndMCP(t *testing.T) {
	setupMCPAuthzDB(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	t.Setenv("METRICS_CHECK_ALLOWED_HOSTS", host)
	chk := MetricsCheck{Name: "svc", Kind: "http", Target: srv.URL + "/", Source: "ui", IntervalSeconds: 60, TimeoutSeconds: 5, ExpectStatus: 200, Enabled: true}
	require.NoError(t, db.GormDB.Create(&chk).Error)
	e := cov2OpsMetricsServer(t, nil)
	path := "/api/checks/" + strconv.Itoa(int(chk.ID))

	// A store that refuses the update turns into a 500 and no audit entry.
	require.NoError(t, db.GormDB.Exec("CREATE TRIGGER cov2_refuse_update BEFORE UPDATE ON metrics_checks BEGIN SELECT RAISE(ABORT, 'read-only'); END").Error)
	rec := fleetDo(e, mcpAdmin, http.MethodPut, path, `{"name":"renamed"}`)
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "Failed to update check")
	assert.Zero(t, fleetAuditCount(t, "METRICS_CHECK_UPDATE"))
	require.NoError(t, db.GormDB.Exec("DROP TRIGGER cov2_refuse_update").Error)
	rec = fleetDo(e, mcpAdmin, http.MethodPut, path, `{"name":"renamed"}`)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.EqualValues(t, 1, fleetAuditCount(t, "METRICS_CHECK_UPDATE"))

	// The MCP tool hides platform checks, refuses strangers and reports storage failures.
	require.NoError(t, db.GormDB.Create(&MetricsCheck{Name: "self", Kind: "tcp", Target: "x:1", ContainerName: "lighthouse", Source: "label", Enabled: true}).Error)
	h := mcpGetUptimeChecksHandler()
	res, err := h(mcpCtx(mcpAdmin), mockMCPRequestWithMap("get_uptime_checks", nil))
	require.NoError(t, err)
	var out struct {
		Checks []struct {
			Name string `json:"name"`
		} `json:"checks"`
	}
	require.NoError(t, json.Unmarshal([]byte(resultText(res)), &out))
	require.Len(t, out.Checks, 1)
	assert.Equal(t, "renamed", out.Checks[0].Name)
	res, _ = h(context.Background(), mockMCPRequestWithMap("get_uptime_checks", nil))
	assert.Equal(t, "Unauthorized", resultText(res))
	require.NoError(t, db.GormDB.Migrator().DropTable(&MetricsCheck{}))
	res, _ = h(mcpCtx(mcpAdmin), mockMCPRequestWithMap("get_uptime_checks", nil))
	assert.True(t, res.IsError)
	assert.Equal(t, "Failed to load uptime checks", resultText(res))
}
