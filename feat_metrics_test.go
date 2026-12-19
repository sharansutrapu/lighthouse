package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMetrics_RatesAndCounterReset(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	pts := []metricsSamplePoint{
		{Timestamp: t0, NetRxBytes: 1000, NetTxBytes: 500, DiskReadBytes: 200, DiskWriteBytes: 100},
		{Timestamp: t0.Add(10 * time.Second), NetRxBytes: 2000, NetTxBytes: 1500, DiskReadBytes: 1200, DiskWriteBytes: 600},
		// Counter reset on NetRxBytes (2000 -> 300) and irregular 30s interval.
		{Timestamp: t0.Add(40 * time.Second), NetRxBytes: 300, NetTxBytes: 4500, DiskReadBytes: 1200, DiskWriteBytes: 3600},
	}
	rates := metricsComputeRatesFromPoints(pts)
	require.Len(t, rates, 3)
	assert.InDelta(t, 1000.0/30.0, rates[0].NetRxRate, 0.01)
	assert.InDelta(t, 200.0, rates[1].NetRxRate, 0.01)
	assert.InDelta(t, 150.0, rates[1].NetTxRate, 0.01)
	assert.InDelta(t, 10.0, rates[2].NetRxRate, 0.01)
	assert.InDelta(t, 150.0, rates[2].NetTxRate, 0.01)
	assert.InDelta(t, 120.0, rates[2].DiskWriteRate, 0.01)
	// Negative (reset) deltas clamp to 0.
	assert.Equal(t, 0.0, metricsNonNegRate(-300, 10))
}

func TestMetrics_RollupResolutionAndAggregation(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	assert.Equal(t, "", metricsChooseResolution(now.Add(-2*time.Hour), now))
	assert.Equal(t, "5m", metricsChooseResolution(now.Add(-48*time.Hour), now))
	assert.Equal(t, "1h", metricsChooseResolution(now.Add(-30*24*time.Hour), now))

	base := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	rows := []metricsRawRow{
		{Subject: "web", NodeID: "local", Timestamp: base.Add(10 * time.Second), CPU: 10, Memory: 100},
		{Subject: "web", NodeID: "local", Timestamp: base.Add(70 * time.Second), CPU: 30, Memory: 200},
		{Subject: "web", NodeID: "local", Timestamp: base.Add(6 * time.Minute), CPU: 50, Memory: 400},
	}
	rollups := metricsAggregateRawToRollups("container", "5m", rows)
	require.Len(t, rollups, 2)
	assert.InDelta(t, 20.0, rollups[0].CPUAvg, 0.01)
	assert.InDelta(t, 30.0, rollups[0].CPUMax, 0.01)
	assert.Equal(t, int64(200), rollups[0].MemMax)
	assert.Equal(t, 2, rollups[0].Samples)
	assert.Equal(t, 1, rollups[1].Samples)
}

func TestMetrics_PrometheusFormatAndEscaping(t *testing.T) {
	var b strings.Builder
	metricsFormatPromContainerSeries(&b, []metricsPromContainerSample{
		{
			Container: `web"1`, Image: "nginx:1.25", Project: "prod", Node: "local",
			Running: true, Healthy: true, CPUPercent: 12.5, MemoryUsage: 1024, MemoryLimit: 2048,
			NetRxBytes: 100, NetTxBytes: 200, DiskReadBytes: 10, DiskWriteBytes: 20, RestartCount: 1, UptimeSeconds: 60,
		},
	})
	out := b.String()
	assert.Contains(t, out, `container="web\"1"`)
	assert.Contains(t, out, `lighthouse_container_cpu_percent{`)
	assert.Contains(t, out, `lighthouse_container_memory_limit_bytes{`)
	assert.Contains(t, out, `lighthouse_container_restarts_total{`)
}

func TestMetrics_CheckSSRFAndUptimeMath(t *testing.T) {
	setupMCPAuthzDB(t)
	require.NoError(t, db.GormDB.AutoMigrate(&MetricsCheckResult{}))
	containerHosts := map[string]bool{"web": true}
	assert.NoError(t, metricsValidateCheckTarget(context.Background(), "http", "http://web:8080/health", containerHosts))
	assert.Error(t, metricsValidateCheckTarget(context.Background(), "http", "http://127.0.0.1:8080/health", containerHosts))
	assert.Error(t, metricsValidateCheckTarget(context.Background(), "http", "http://169.254.169.254/latest/meta-data", containerHosts))
	assert.Error(t, metricsValidateCheckTarget(context.Background(), "tcp", "localhost:6379", containerHosts))

	now := time.Now().UTC()
	require.NoError(t, db.GormDB.Create(&MetricsCheckResult{CheckID: 7, CheckedAt: now.Add(-1 * time.Hour), Success: true}).Error)
	require.NoError(t, db.GormDB.Create(&MetricsCheckResult{CheckID: 7, CheckedAt: now.Add(-2 * time.Hour), Success: true}).Error)
	require.NoError(t, db.GormDB.Create(&MetricsCheckResult{CheckID: 7, CheckedAt: now.Add(-3 * time.Hour), Success: false}).Error)
	require.NoError(t, db.GormDB.Create(&MetricsCheckResult{CheckID: 7, CheckedAt: now.Add(-4 * time.Hour), Success: true}).Error)
	require.NoError(t, db.GormDB.Create(&MetricsCheckResult{CheckID: 7, CheckedAt: now.Add(-48 * time.Hour), Success: false}).Error)
	u24, u7, u30 := metricsCheckUptime(7, now)
	assert.InDelta(t, 75.0, u24, 0.01)
	assert.InDelta(t, 60.0, u7, 0.01)
	assert.InDelta(t, 60.0, u30, 0.01)
	u24, _, _ = metricsCheckUptime(999, now)
	assert.Equal(t, -1.0, u24)
}

func TestMetrics_CapacityAdviceForecastAndAuthz(t *testing.T) {
	setupMCPAuthzDB(t)
	assert.InDelta(t, 95.0, metricsPercentile([]float64{10, 20, 50, 80, 100}, 95), 5.0)
	assert.True(t, metricsDetectMemoryLeak([]int64{100 << 20, 130 << 20, 160 << 20, 190 << 20, 220 << 20, 250 << 20}))
	assert.False(t, metricsDetectMemoryLeak([]int64{100 << 20, 120 << 20, 90 << 20, 110 << 20, 95 << 20, 100 << 20}))

	adv := metricsBuildContainerAdvice("c1", "api", "node:20", 2<<30, 0, false,
		[]float64{5, 10, 15, 20}, []int64{150 << 20, 160 << 20, 170 << 20, 180 << 20})
	assert.Greater(t, adv.FreedRAMBytes, int64(0))
	assert.Equal(t, "overprovisioned", adv.Status)

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	samples := []HostSample{
		{Time: now, FsUsedBytes: 50 << 30, FsTotalBytes: 100 << 30},
		{Time: now.Add(24 * time.Hour), FsUsedBytes: 60 << 30, FsTotalBytes: 100 << 30},
		{Time: now.Add(48 * time.Hour), FsUsedBytes: 70 << 30, FsTotalBytes: 100 << 30},
	}
	fc := metricsComputeDiskForecast(samples)
	assert.Equal(t, "critical", fc.Status)
	require.NotNil(t, fc.DaysUntilFull)
	assert.InDelta(t, 3.0, *fc.DaysUntilFull, 0.5)

	// Non-admin without system health cannot view capacity summary.
	e := echo.New()
	g := e.Group("/api")
	g.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			mockClaimsContext(c, &UserClaims{ID: mcpStarter, Username: "starter"})
			return next(c)
		}
	})
	registerMetricsCapacityRoutes(g, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/capacity/summary", nil)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)
}

func TestMetrics_TimelineVisibility(t *testing.T) {
	setupMCPAuthzDB(t)
	now := time.Now().UTC()
	require.NoError(t, db.GormDB.Create(&TimelineEvent{
		Time: now, Kind: "docker", Subject: "web", NodeID: "local", Title: "Container started", Severity: "info",
	}).Error)
	require.NoError(t, db.GormDB.Create(&TimelineEvent{
		Time: now, Kind: "docker", Subject: "db", NodeID: "local", Title: "Container stopped", Severity: "warn",
	}).Error)

	events, err := metricsQueryTimeline(&UserClaims{ID: mcpStarter, Username: "starter"}, "", nil, time.Time{}, time.Time{}, 50, false)
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.Equal(t, "web", events[0].Subject)
}

func TestMetrics_RecentHostSamplesKeepsNewestAndForecastThins(t *testing.T) {
	setupMCPAuthzDB(t)
	base := time.Now().UTC().Add(-10 * time.Hour)
	for i := 0; i < 10; i++ {
		require.NoError(t, db.GormDB.Create(&HostSample{Time: base.Add(time.Duration(i) * time.Hour), FsUsedBytes: int64(i), FsTotalBytes: 100}).Error)
	}
	got, err := metricsRecentHostSamples(base.Add(-time.Hour), 4)
	require.NoError(t, err)
	require.Len(t, got, 4)
	assert.Equal(t, int64(6), got[0].FsUsedBytes, "the cap trims the oldest samples, not the newest")
	assert.Equal(t, int64(9), got[3].FsUsedBytes)

	var many []HostSample
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 2000; i++ {
		many = append(many, HostSample{Time: start.Add(time.Duration(i) * 5 * time.Minute), FsUsedBytes: int64(i) * (10 << 20), FsTotalBytes: 100 << 30})
	}
	fc := metricsComputeDiskForecast(many)
	require.NotNil(t, fc.DaysUntilFull)
	assert.InDelta(t, 2880.0, fc.DailyGrowthBytes/(1<<20), 1.0, "growth is 10 MiB per 5 minutes")
}

func TestMetrics_GuardedDialBlocksRebindingAndZeroNet(t *testing.T) {
	orig := metricsLookupIP
	t.Cleanup(func() { metricsLookupIP = orig })
	metricsLookupIP = func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("127.0.0.1")}, nil
	}
	_, err := metricsGuardedDial(context.Background(), &net.Dialer{Timeout: time.Second}, "tcp", "rebind.example:80", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blocked IP 127.0.0.1", "every resolved address must pass the policy")
	assert.True(t, metricsIsDisallowedIP(net.ParseIP("0.1.2.3")))
	assert.False(t, metricsIsDisallowedIP(net.ParseIP("93.184.216.34")))
}

func TestMetrics_RollupCycleDoesNotOverwriteHourWithPartialData(t *testing.T) {
	setupMCPAuthzDB(t)
	now := time.Date(2026, 3, 1, 10, 30, 0, 0, time.UTC)
	hour8 := time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC)
	require.NoError(t, db.GormDB.Create(&StatRollup{Scope: "container", Subject: "c1", Bucket: metricsRollupBucket1h, BucketStart: hour8, Samples: 99}).Error)
	for _, ts := range []time.Time{hour8.Add(10 * time.Minute), hour8.Add(40 * time.Minute), now.Add(-20 * time.Minute)} {
		require.NoError(t, db.GormDB.Create(&db.Stat{ContainerID: "c1", CPU: 5, Memory: 100, Timestamp: ts}).Error)
	}
	metricsRunRollupsCycle(now)

	var old StatRollup
	require.NoError(t, db.GormDB.Where("subject = ? AND bucket = ? AND bucket_start = ?", "c1", metricsRollupBucket1h, hour8).First(&old).Error)
	assert.Equal(t, 99, old.Samples, "a bucket only partly covered by the window is left alone")
	var cur StatRollup
	require.NoError(t, db.GormDB.Where("subject = ? AND bucket = ? AND bucket_start = ?", "c1", metricsRollupBucket1h, now.Truncate(time.Hour)).First(&cur).Error)
	assert.Equal(t, 1, cur.Samples)
}
