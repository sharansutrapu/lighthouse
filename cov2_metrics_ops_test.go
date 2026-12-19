package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
	"lighthouse/eventbus"
)

// ------------------------------------------------------------------ timeline

func TestCov2OpsMetricsTimelineSyncFromDB(t *testing.T) {
	setupMCPAuthzDB(t)
	now := time.Now().UTC()

	// Operation runs: dry runs and old runs are ignored; deploy/stack ops are
	// classified as deploys; failures are errors.
	runs := []OperationRun{
		{OpID: "stack.deploy", ActorName: "alice", Via: "api", Resource: "/shop", Status: "failed", StartedAt: now.Add(-time.Hour)},
		{OpID: "container.restart", ActorName: "bob", Via: "mcp", Resource: "", Status: "succeeded", StartedAt: now.Add(-2 * time.Hour)},
		{OpID: "container.stop", ActorName: "bob", Status: "denied", Resource: "web", StartedAt: now.Add(-3 * time.Hour)},
		{OpID: "container.dry", ActorName: "bob", Status: "succeeded", Resource: "web", DryRun: true, StartedAt: now.Add(-time.Hour)},
		{OpID: "container.ancient", ActorName: "bob", Status: "succeeded", Resource: "web", StartedAt: now.Add(-48 * time.Hour)},
	}
	for i := range runs {
		require.NoError(t, db.GormDB.Create(&runs[i]).Error)
	}
	// Alerts: critical keywords escalate, system/empty containers collapse to "system".
	alertRows := []db.AlertHistory{
		{ContainerName: "/web", AlertType: "container_oom", RuleName: "OOM", Details: "d", Timestamp: now.Add(-time.Hour)},
		{ContainerName: "", AlertType: "high_cpu", RuleName: "CPU", Timestamp: now.Add(-time.Hour)},
		{ContainerName: "SYSTEM", AlertType: "deploy_failed", RuleName: "Deploy", Timestamp: now.Add(-time.Hour)},
		{ContainerName: "web", AlertType: "restart", RuleName: "Old", Timestamp: now.Add(-72 * time.Hour)},
	}
	for i := range alertRows {
		require.NoError(t, db.GormDB.Create(&alertRows[i]).Error)
	}
	// Audit: only highlight categories; OP: entries are skipped as duplicates.
	audits := []db.AuditLog{
		{Category: "stack", Action: "STACK_UP", Resource: "/shop", Status: "Success", Username: "alice", Timestamp: now.Add(-time.Hour)},
		{Category: "settings", Action: "SETTING_CHANGE", Resource: "", Status: "Failed", Timestamp: now.Add(-time.Hour)},
		{Category: "stack", Action: "OP:stack.deploy", Resource: "shop", Status: "Success", Timestamp: now.Add(-time.Hour)},
		{Category: "auth", Action: "LOGIN", Resource: "user", Status: "Success", Timestamp: now.Add(-time.Hour)},
	}
	for i := range audits {
		require.NoError(t, db.GormDB.Create(&audits[i]).Error)
	}

	metricsSyncTimelineFromDB(now)

	var events []TimelineEvent
	require.NoError(t, db.GormDB.Order("id").Find(&events).Error)
	bySource := map[string]TimelineEvent{}
	for _, ev := range events {
		bySource[ev.SourceKey] = ev
	}
	assert.Len(t, events, 3+3+2, "3 runs, 3 recent alerts, 2 highlight audits")

	deploy := bySource["op:"+strconv.Itoa(int(runs[0].ID))]
	assert.Equal(t, "deploy", deploy.Kind)
	assert.Equal(t, "error", deploy.Severity)
	assert.Equal(t, "shop", deploy.Subject, "leading slash is trimmed")
	assert.Contains(t, deploy.Title, "stack.deploy (failed) by alice")
	assert.Contains(t, deploy.DetailJSON, `"via":"api"`)
	restart := bySource["op:"+strconv.Itoa(int(runs[1].ID))]
	assert.Equal(t, "operation", restart.Kind)
	assert.Equal(t, "info", restart.Severity)
	assert.Equal(t, "system", restart.Subject, "an empty resource becomes the system subject")
	assert.Equal(t, "error", bySource["op:"+strconv.Itoa(int(runs[2].ID))].Severity, "denied runs are errors")
	assert.NotContains(t, bySource, "op:"+strconv.Itoa(int(runs[3].ID)), "dry runs are not events")
	assert.NotContains(t, bySource, "op:"+strconv.Itoa(int(runs[4].ID)), "runs older than a day are not events")

	oom := bySource["alert:"+strconv.Itoa(int(alertRows[0].ID))]
	assert.Equal(t, "web", oom.Subject)
	assert.Equal(t, "critical", oom.Severity)
	assert.Equal(t, "Alert container_oom: OOM", oom.Title)
	cpu := bySource["alert:"+strconv.Itoa(int(alertRows[1].ID))]
	assert.Equal(t, "system", cpu.Subject)
	assert.Equal(t, "warning", cpu.Severity)
	sys := bySource["alert:"+strconv.Itoa(int(alertRows[2].ID))]
	assert.Equal(t, "system", sys.Subject)
	assert.Equal(t, "critical", sys.Severity)
	assert.NotContains(t, bySource, "alert:"+strconv.Itoa(int(alertRows[3].ID)))

	stack := bySource["audit:"+strconv.Itoa(int(audits[0].ID))]
	assert.Equal(t, "audit", stack.Kind)
	assert.Equal(t, "info", stack.Severity)
	assert.Equal(t, "shop", stack.Subject)
	failed := bySource["audit:"+strconv.Itoa(int(audits[1].ID))]
	assert.Equal(t, "warning", failed.Severity, "a non-successful audit entry is a warning")
	assert.Equal(t, "system", failed.Subject)
	assert.NotContains(t, bySource, "audit:"+strconv.Itoa(int(audits[2].ID)), "OP: entries are already covered by their run")
	assert.NotContains(t, bySource, "audit:"+strconv.Itoa(int(audits[3].ID)), "auth is not a highlight category")

	// Syncing again is idempotent.
	metricsSyncTimelineFromDB(now)
	var n int64
	db.GormDB.Model(&TimelineEvent{}).Count(&n)
	assert.EqualValues(t, len(events), n)
}

func TestCov2OpsMetricsTimelineNilDBAndDockerEdges(t *testing.T) {
	setupMCPAuthzDB(t)

	// Without a database every entry point is a safe no-op.
	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })
	metricsSyncTimelineFromDB(time.Now())
	metricsPruneTimeline(time.Now())
	metricsRecordTimelineEvent(TimelineEvent{Kind: "check", Subject: "x"})
	metricsRecordDockerTimelineEvent(covMetricsEvent("container", "start", "web", nil))
	db.GormDB = prev

	var n int64
	db.GormDB.Model(&TimelineEvent{}).Count(&n)
	assert.Zero(t, n)

	// Subject fallbacks: actor id (cut to 12 chars) then "system".
	ev := covMetricsEvent("container", "start", "", nil)
	ev.ActorID = "0123456789abcdef0123"
	metricsRecordDockerTimelineEvent(ev)
	ev = covMetricsEvent("daemon", "restart", "", nil)
	ev.ActorID = "short"
	metricsRecordDockerTimelineEvent(ev)
	ev = covMetricsEvent("daemon", "restart", "", nil)
	ev.ActorID = ""
	metricsRecordDockerTimelineEvent(ev)
	var subjects []string
	require.NoError(t, db.GormDB.Order("id").Model(&TimelineEvent{}).Pluck("subject", &subjects).Error)
	assert.Equal(t, []string{"0123456789ab", "short", "system"}, subjects)
}

func TestCov2OpsMetricsTimelinePrune(t *testing.T) {
	setupMCPAuthzDB(t)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	old := now.AddDate(0, 0, -metricsTimelineRetentionDays-1)
	fresh := now.AddDate(0, 0, -metricsTimelineRetentionDays+1)
	require.NoError(t, db.GormDB.Create(&TimelineEvent{Time: old, Kind: "docker", Subject: "old"}).Error)
	require.NoError(t, db.GormDB.Create(&TimelineEvent{Time: fresh, Kind: "docker", Subject: "fresh"}).Error)
	metricsPruneTimeline(now)
	var subjects []string
	require.NoError(t, db.GormDB.Model(&TimelineEvent{}).Pluck("subject", &subjects).Error)
	assert.Equal(t, []string{"fresh"}, subjects)

	// Over the row cap the oldest rows go first.
	require.NoError(t, db.GormDB.Where("1 = 1").Delete(&TimelineEvent{}).Error)
	require.NoError(t, db.GormDB.Exec(
		"WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < ?) "+
			"INSERT INTO timeline_events (time, kind, subject, title, severity) SELECT datetime(?, '+' || n || ' seconds'), 'docker', 's' || n, 't', 'info' FROM c",
		metricsTimelineMaxRows+3, now.Add(-24*time.Hour).Format("2006-01-02 15:04:05")).Error)
	metricsPruneTimeline(now)
	var total int64
	db.GormDB.Model(&TimelineEvent{}).Count(&total)
	assert.EqualValues(t, metricsTimelineMaxRows, total)
	var oldest TimelineEvent
	require.NoError(t, db.GormDB.Order("time ASC").First(&oldest).Error)
	assert.Equal(t, "s4", oldest.Subject, "the three oldest rows were removed")
}

func TestCov2OpsMetricsTimelineWorker(t *testing.T) {
	setupMCPAuthzDB(t)

	// A cancelled context ends the worker; the initial sync still runs.
	require.NoError(t, db.GormDB.Create(&OperationRun{OpID: "container.restart", ActorName: "a", Status: "succeeded", StartedAt: time.Now()}).Error)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	metricsTimelineWorkerMain(cancelled, nil)
	var n int64
	db.GormDB.Model(&TimelineEvent{}).Where("kind = ?", "operation").Count(&n)
	assert.EqualValues(t, 1, n)

	// Docker events published on the bus are recorded.
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan struct{})
	go func() { metricsTimelineWorkerMain(ctx, nil); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, ok := eventbus.Default.Stats()["metrics-timeline"]; ok {
			break
		}
		require.True(t, time.Now().Before(deadline), "worker never subscribed")
		time.Sleep(time.Millisecond)
	}
	eventbus.Default.Publish(covMetricsEvent("container", "die", "worker-web", map[string]string{"exitCode": "2"}))
	for {
		var ev TimelineEvent
		if db.GormDB.Where("subject = ?", "worker-web").First(&ev).Error == nil {
			assert.Equal(t, "error", ev.Severity)
			break
		}
		require.True(t, time.Now().Before(deadline), "event was not recorded")
		time.Sleep(time.Millisecond)
	}
	stop()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timeline worker did not stop")
	}
}

func TestCov2OpsMetricsTimelineQueryAndHandlers(t *testing.T) {
	setupMCPAuthzDB(t)
	now := time.Now().UTC()
	rows := []TimelineEvent{
		{Time: now.Add(-1 * time.Hour), Kind: "docker", Subject: "web", Title: "web started", Severity: "info"},
		{Time: now.Add(-2 * time.Hour), Kind: "docker", Subject: "db", Title: "db started", Severity: "info"},
		{Time: now.Add(-3 * time.Hour), Kind: "docker", Subject: "lighthouse", Title: "self", Severity: "info"},
		{Time: now.Add(-4 * time.Hour), Kind: "capacity", Subject: "web", Title: "disk", Severity: "warning"},
		{Time: now.Add(-5 * time.Hour), Kind: "docker", Subject: "", Title: "host event", Severity: "info"},
		{Time: now.Add(-6 * time.Hour), Kind: "check", Subject: "web", Title: "check down", Severity: "error"},
	}
	for i := range rows {
		require.NoError(t, db.GormDB.Create(&rows[i]).Error)
	}
	titles := func(evs []TimelineEvent) []string {
		var out []string
		for _, e := range evs {
			out = append(out, e.Title)
		}
		return out
	}

	// Visibility: system events need system-health access; platform container
	// events are hidden from MCP callers (even admins).
	admin := &UserClaims{ID: mcpAdmin, IsAdmin: true}
	evs, err := metricsQueryTimeline(admin, "", nil, time.Time{}, time.Time{}, 0, false)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"web started", "db started", "self", "disk", "host event", "check down"}, titles(evs))
	evs, _ = metricsQueryTimeline(admin, "", nil, time.Time{}, time.Time{}, 50, true)
	assert.NotContains(t, titles(evs), "self")
	evs, _ = metricsQueryTimeline(&UserClaims{ID: mcpHealth, CanViewSystemHealth: true}, "", nil, time.Time{}, time.Time{}, 50, false)
	assert.Contains(t, titles(evs), "host event", "system health access shows system events")
	assert.Contains(t, titles(evs), "disk")
	evs, _ = metricsQueryTimeline(&UserClaims{ID: mcpObserver}, "", nil, time.Time{}, time.Time{}, 50, false)
	assert.Equal(t, []string{"web started", "check down"}, titles(evs), "restricted users see only their containers, no system/capacity events")
	evs, _ = metricsQueryTimeline(nil, "", nil, time.Time{}, time.Time{}, 50, false)
	assert.Empty(t, evs, "no claims, no events")

	// Filters and limits.
	evs, _ = metricsQueryTimeline(admin, "/web", []string{"docker"}, time.Time{}, time.Time{}, 50, false)
	assert.Equal(t, []string{"web started"}, titles(evs))
	evs, _ = metricsQueryTimeline(admin, "", nil, now.Add(-150*time.Minute), now.Add(-90*time.Minute), 50, false)
	assert.Equal(t, []string{"db started"}, titles(evs))
	evs, _ = metricsQueryTimeline(admin, "", nil, time.Time{}, time.Time{}, 2, false)
	assert.Len(t, evs, 2)
	evs, _ = metricsQueryTimeline(admin, "", nil, time.Time{}, time.Time{}, 100000, false)
	assert.Len(t, evs, len(rows), "oversized limits are clamped, not rejected")

	// The REST handler.
	e := cov2OpsMetricsServer(t, nil)
	get := func(user int, q string) (int, map[string]interface{}) {
		rec := fleetDo(e, user, http.MethodGet, "/api/timeline"+q, "")
		var body map[string]interface{}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body
	}
	code, body := get(mcpAdmin, "?kinds=docker,,%20check&limit=abc&since=garbage&until=garbage")
	assert.Equal(t, http.StatusOK, code)
	assert.EqualValues(t, 5, body["count"], "unparseable limit/since/until fall back to defaults")
	code, body = get(mcpAdmin, "?since=3h30m&limit=1")
	assert.Equal(t, http.StatusOK, code)
	assert.EqualValues(t, 1, body["count"])
	code, body = get(mcpAdmin, "?until="+now.Add(-5*time.Hour-30*time.Minute).Format(time.RFC3339Nano))
	assert.Equal(t, http.StatusOK, code)
	assert.EqualValues(t, 1, body["count"])
	code, _ = get(mcpDeactivated, "")
	assert.Equal(t, http.StatusForbidden, code)
	code, _ = get(0, "")
	assert.Equal(t, http.StatusUnauthorized, code)

	// A failing query is a 500.
	require.NoError(t, db.GormDB.Migrator().DropTable(&TimelineEvent{}))
	code, _ = get(mcpAdmin, "")
	assert.Equal(t, http.StatusInternalServerError, code)
}

func TestCov2OpsMetricsTimelineMCP(t *testing.T) {
	setupMCPAuthzDB(t)
	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		require.NoError(t, db.GormDB.Create(&TimelineEvent{Time: now.Add(-time.Duration(i) * time.Minute), Kind: "docker", Subject: "web", Title: "e" + strconv.Itoa(i)}).Error)
	}
	h := mcpGetTimelineHandler()
	call := func(ctx context.Context, args map[string]interface{}) (map[string]interface{}, bool) {
		res, err := h(ctx, mockMCPRequestWithMap("get_timeline", args))
		require.NoError(t, err)
		if res.IsError {
			return nil, true
		}
		var out map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(resultText(res)), &out))
		return out, false
	}
	out, isErr := call(mcpCtx(mcpAdmin), map[string]interface{}{})
	require.False(t, isErr)
	assert.EqualValues(t, 5, out["count"])
	out, _ = call(mcpCtx(mcpAdmin), map[string]interface{}{"limit": "2", "kinds": "docker, ,check", "subject": "web"})
	assert.EqualValues(t, 2, out["count"])
	for _, bad := range []string{"0", "-1", "201", "abc"} {
		out, _ = call(mcpCtx(mcpAdmin), map[string]interface{}{"limit": bad})
		assert.EqualValues(t, 5, out["count"], "limit %q falls back to the default", bad)
	}
	_, isErr = call(context.Background(), nil)
	assert.True(t, isErr, "unauthenticated callers are refused")
	_, isErr = call(mcpCtx(mcpDeactivated), nil)
	assert.True(t, isErr)

	require.NoError(t, db.GormDB.Migrator().DropTable(&TimelineEvent{}))
	res, err := h(mcpCtx(mcpAdmin), mockMCPRequestWithMap("get_timeline", nil))
	require.NoError(t, err)
	assert.True(t, res.IsError)
	assert.Equal(t, "Failed to query timeline", resultText(res))
}

// ------------------------------------------------------------------ capacity

func TestCov2OpsMetricsHostSampleCollection(t *testing.T) {
	setupMCPAuthzDB(t)
	now := time.Now().UTC()

	// No client: a sample with filesystem figures only.
	metricsCollectHostSample(context.Background(), nil)
	var samples []HostSample
	require.NoError(t, db.GormDB.Find(&samples).Error)
	require.Len(t, samples, 1)
	assert.Positive(t, samples[0].FsTotalBytes)
	assert.Positive(t, samples[0].FsUsedBytes)
	assert.LessOrEqual(t, samples[0].FsUsedBytes, samples[0].FsTotalBytes)
	assert.Zero(t, samples[0].DockerImagesBytes)

	// With a daemon the docker categories are filled in; a daemon error
	// leaves them empty but still stores the sample.
	df := `{"LayersSize":1000,"Containers":[{"Id":"c1","SizeRw":50,"State":"running"},{"Id":"c2","SizeRw":25,"State":"exited"}],"Volumes":[{"Name":"v","UsageData":{"Size":400,"RefCount":1}}]}`
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/system/df") {
			return makeResponse(http.StatusOK, df), nil
		}
		return makeResponse(http.StatusNotFound, `{}`), nil
	})
	require.NoError(t, db.GormDB.Where("1 = 1").Delete(&HostSample{}).Error)
	metricsCollectHostSample(context.Background(), cli)
	require.NoError(t, db.GormDB.Find(&samples).Error)
	require.Len(t, samples, 1)
	assert.EqualValues(t, 1000, samples[0].DockerImagesBytes)
	assert.EqualValues(t, 400, samples[0].VolumesBytes)
	assert.EqualValues(t, 75, samples[0].ContainersBytes)
	assert.EqualValues(t, 75, samples[0].LogsBytes)

	broken := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(http.StatusInternalServerError, `{"message":"boom"}`), nil
	})
	require.NoError(t, db.GormDB.Where("1 = 1").Delete(&HostSample{}).Error)
	metricsCollectHostSample(context.Background(), broken)
	require.NoError(t, db.GormDB.Find(&samples).Error)
	require.Len(t, samples, 1)
	assert.Zero(t, samples[0].VolumesBytes)

	// A healthy forecast resolves the attention item raised earlier.
	_, err := RaiseAttention(AttentionInput{Key: "capacity:forecast:disk", Kind: "capacity", Title: "old"})
	require.NoError(t, err)
	metricsCollectHostSample(context.Background(), nil)
	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", "capacity:forecast:disk").First(&item).Error)
	assert.Equal(t, AttentionResolved, item.Status)

	// Rapid growth raises a high-severity attention item.
	require.NoError(t, db.GormDB.Where("1 = 1").Delete(&HostSample{}).Error)
	total, used, err := rootFilesystemUsage()
	require.NoError(t, err)
	step := (total - used) / 10
	for i := 10; i >= 1; i-- {
		require.NoError(t, db.GormDB.Create(&HostSample{
			Time: now.Add(-time.Duration(i) * time.Hour), FsUsedBytes: used - int64(i)*step, FsTotalBytes: total,
		}).Error)
	}
	metricsCollectHostSample(context.Background(), nil)
	require.NoError(t, db.GormDB.Where("item_key = ?", "capacity:forecast:disk").First(&item).Error)
	assert.Equal(t, AttentionOpen, item.Status)
	assert.Equal(t, AttentionHigh, item.Severity)
	assert.Equal(t, "capacity", item.Kind)
	assert.Contains(t, item.Title, "projected full")
}

func TestCov2OpsMetricsHostSamplePruneAndWorker(t *testing.T) {
	setupMCPAuthzDB(t)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, db.GormDB.Create(&HostSample{Time: now.AddDate(0, 0, -metricsHostSampleRetentionDays-1), FsUsedBytes: 1}).Error)
	require.NoError(t, db.GormDB.Create(&HostSample{Time: now.AddDate(0, 0, -1), FsUsedBytes: 2}).Error)
	metricsPruneHostSamples(now)
	var used []int64
	require.NoError(t, db.GormDB.Model(&HostSample{}).Pluck("fs_used_bytes", &used).Error)
	assert.Equal(t, []int64{2}, used)

	// The worker samples once immediately, then stops on cancellation.
	require.NoError(t, db.GormDB.Where("1 = 1").Delete(&HostSample{}).Error)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	metricsCapacityWorkerMain(ctx, nil)
	var n int64
	db.GormDB.Model(&HostSample{}).Count(&n)
	assert.EqualValues(t, 1, n)

	// A sample that cannot be stored is dropped without raising anything.
	require.NoError(t, db.GormDB.Migrator().DropTable(&HostSample{}))
	metricsCollectHostSample(context.Background(), nil)

	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })
	metricsPruneHostSamples(now)
	metricsCollectHostSample(context.Background(), nil)
}

func TestCov2OpsMetricsCapacityEdges(t *testing.T) {
	// Growth below 20% is not a leak even when monotonic.
	assert.False(t, metricsDetectMemoryLeak([]int64{100, 101, 102, 103, 104, 110}))
	assert.True(t, metricsDetectMemoryLeak([]int64{100, 110, 120, 130, 140, 150}))
	assert.False(t, metricsDetectMemoryLeak([]int64{100, 110, 120}))

	// Equal growth breaks ties by size; duplicate timestamps are skipped in
	// the slope computation.
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	samples := []HostSample{
		{Time: base, FsUsedBytes: 10 << 30, FsTotalBytes: 100 << 30, VolumesBytes: 10, LogsBytes: 20},
		{Time: base.Add(time.Hour), FsUsedBytes: 11 << 30, FsTotalBytes: 100 << 30},
		{Time: base.Add(time.Hour), FsUsedBytes: 11 << 30, FsTotalBytes: 100 << 30},
		{Time: base.Add(2 * time.Hour), FsUsedBytes: 12 << 30, FsTotalBytes: 100 << 30, VolumesBytes: 15, LogsBytes: 25},
	}
	fc := metricsComputeDiskForecast(samples)
	require.NotNil(t, fc.DaysUntilFull, "duplicate timestamps do not break the slope")
	assert.InDelta(t, 24.0, fc.DailyGrowthBytes/(1<<30), 1.0, "median slope is 1 GiB per hour")
	require.Len(t, fc.Growers, 4)
	assert.Equal(t, "logs", fc.Growers[0].Category, "with equal growth the larger category ranks first")
	assert.Equal(t, "volumes", fc.Growers[1].Category)
}

func TestCov2OpsMetricsCapacityMCPAndSummary(t *testing.T) {
	setupMCPAuthzDB(t)
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		p := req.URL.Path
		switch {
		case strings.HasSuffix(p, "/containers/json"):
			return makeResponse(http.StatusOK, `[{"Id":"c-web","Names":["/web"],"Image":"nginx","State":"running"},{"Id":"c-self","Names":["/lighthouse"],"Image":"lighthouse:1","State":"running"}]`), nil
		case strings.Contains(p, "/containers/") && strings.HasSuffix(p, "/json"):
			return makeResponse(http.StatusOK, `{"Id":"c-web","Name":"/web","State":{"Running":true},"HostConfig":{"Memory":0}}`), nil
		}
		return makeResponse(http.StatusNotFound, `{}`), nil
	})
	h := mcpGetCapacityAdviceHandler(cli)
	call := func(ctx context.Context) (map[string]interface{}, string) {
		res, err := h(ctx, mockMCPRequestWithMap("get_capacity_advice", nil))
		require.NoError(t, err)
		if res.IsError {
			return nil, resultText(res)
		}
		var out map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(resultText(res)), &out))
		return out, ""
	}
	out, _ := call(mcpCtx(mcpAdmin))
	conts := out["containers"].([]interface{})
	require.Len(t, conts, 1, "the platform container is never advised on over MCP")
	assert.Contains(t, out, "forecast", "administrators get the disk forecast")
	out, _ = call(mcpCtx(mcpObserver))
	assert.NotContains(t, out, "forecast", "callers without system health access get no forecast")
	_, msg := call(context.Background())
	assert.Equal(t, "Unauthorized", msg)

	// A daemon that cannot list containers is reported as an error.
	down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(http.StatusInternalServerError, `{"message":"down"}`), nil
	})
	res, err := mcpGetCapacityAdviceHandler(down)(mcpCtx(mcpAdmin), mockMCPRequestWithMap("get_capacity_advice", nil))
	require.NoError(t, err)
	assert.True(t, res.IsError)
	assert.Equal(t, "Failed to compute capacity advice", resultText(res))

	// Summary counts unbounded containers (those with samples but no limit).
	require.NoError(t, db.GormDB.Create(&db.Stat{ContainerID: "c-web", CPU: 5, Memory: 100 << 20, Timestamp: time.Now()}).Error)
	e := cov2OpsMetricsServer(t, cli)
	rec := fleetDo(e, mcpAdmin, http.MethodGet, "/api/capacity/summary", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var summary map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &summary))
	assert.EqualValues(t, 2, summary["containers_analyzed"])
	assert.EqualValues(t, 1, summary["unbounded"])
	assert.EqualValues(t, 0, summary["overprovisioned"])
	assert.Equal(t, http.StatusForbidden, fleetDo(e, mcpObserver, http.MethodGet, "/api/capacity/summary", "").Code, "system capacity needs system health access")
}

func cov2OpsMetricsServer(t *testing.T, cli *client.Client) *echo.Echo {
	t.Helper()
	e := echo.New()
	g := e.Group("/api")
	g.Use(fleetTestAuth)
	registerMetricsTimelineRoutes(g, cli)
	registerMetricsCapacityRoutes(g, cli)
	registerMetricsChecksRoutes(g, cli)
	return e
}
