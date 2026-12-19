package archival

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

func covSaveWindow(t *testing.T) {
	t.Helper()
	archivalMu.Lock()
	prev := lastArchivalTime
	archivalMu.Unlock()
	t.Cleanup(func() {
		archivalMu.Lock()
		lastArchivalTime = prev
		archivalMu.Unlock()
	})
}

func covWindow() time.Time {
	archivalMu.Lock()
	defer archivalMu.Unlock()
	return lastArchivalTime
}

func covSetWindow(ts time.Time) {
	archivalMu.Lock()
	lastArchivalTime = ts
	archivalMu.Unlock()
}

func covBreakTemp(t *testing.T) {
	t.Helper()
	missing := filepath.Join(t.TempDir(), "no", "such")
	t.Setenv("TMPDIR", missing)
	t.Setenv("TMP", missing)
	t.Setenv("TEMP", missing)
}

func TestCovInitScheduler(t *testing.T) {
	covSaveWindow(t)
	require.NoError(t, db.InitDB(":memory:"))
	last := time.Now().Add(-5 * time.Hour).Truncate(time.Second)
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = 1").
		Updates(map[string]interface{}{"archival_enabled": true, "archival_cron": "@hourly", "archival_last_run": last}).Error)
	resetSchedulerState()
	t.Cleanup(resetSchedulerState)
	covSetWindow(time.Time{})

	InitScheduler()
	require.NotNil(t, scheduler)
	assert.NotZero(t, currentEntryID)
	assert.Len(t, scheduler.Entries(), 1)
	assert.WithinDuration(t, last, covWindow(), time.Second, "a restart resumes from the persisted window")

	// A second init reuses the runner and replaces the job instead of stacking another.
	InitScheduler()
	assert.Len(t, scheduler.Entries(), 1)

	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = 1").Update("archival_enabled", false).Error)
	ReloadSchedule()
	assert.Zero(t, currentEntryID)
	assert.Empty(t, scheduler.Entries())
}

func TestCovReloadSchedule_WithoutSettingsKeepsTheSchedule(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = 1").
		Updates(map[string]interface{}{"archival_enabled": true, "archival_cron": "@hourly"}).Error)
	resetSchedulerState()
	t.Cleanup(resetSchedulerState)
	ReloadSchedule()
	before := currentEntryID
	require.NotZero(t, before)

	require.NoError(t, db.GormDB.Migrator().DropTable(&db.Setting{}))
	ReloadSchedule()
	assert.Equal(t, before, currentEntryID)
	assert.Len(t, scheduler.Entries(), 1)
}

func TestCovScheduledJob_RunsArchivalAndSurvivesFailures(t *testing.T) {
	covSaveWindow(t)
	require.NoError(t, db.InitDB(":memory:"))
	covSetWindow(time.Now().Add(-time.Hour))
	require.NoError(t, db.GormDB.Create(&db.Stat{ContainerID: "job", Timestamp: time.Now().Add(-time.Minute)}).Error)
	accepting, puts := s3Fixture(t, http.StatusOK)
	resetSchedulerState()
	t.Cleanup(resetSchedulerState)

	schedule := func(s map[string]interface{}) {
		s["archival_enabled"], s["archival_cron"] = true, "@hourly"
		require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = 1").Updates(s).Error)
		ReloadSchedule()
		require.NotZero(t, currentEntryID)
	}
	run := func() { scheduler.Entry(currentEntryID).Job.Run() }

	schedule(map[string]interface{}{"archival_provider": "bogus"})
	run() // fails inside the job: logged, not fatal
	assert.Zero(t, *puts)

	schedule(map[string]interface{}{"archival_provider": "s3", "archival_endpoint": accepting.URL, "archival_bucket": "test-bucket", "archival_region": "us-east-1", "archive_metrics": true})
	run()
	assert.Equal(t, 1, *puts, "the job reads the current settings and uploads")

	// When the settings cannot be re-read the job runs with the ones it was scheduled with; saving the
	// end of the window then fails, which is logged and does not fail the run.
	covSetWindow(time.Now().Add(-time.Hour))
	require.NoError(t, db.GormDB.Migrator().DropTable(&db.Setting{}))
	run()
	assert.Equal(t, 2, *puts)
}

func TestCovNewProvider(t *testing.T) {
	ctx := context.Background()
	p, err := newProvider(ctx, db.Setting{ArchivalProvider: "s3", ArchivalEndpoint: "http://localhost:9000", ArchivalAuth1: "a", ArchivalAuth2: "b"})
	require.NoError(t, err)
	assert.NotNil(t, p)
	_, err = newProvider(ctx, db.Setting{ArchivalProvider: "s3", ArchivalEndpoint: "https://host.example/with/path"})
	assert.Error(t, err)
	_, err = newProvider(ctx, db.Setting{ArchivalProvider: "gcs", ArchivalAuth1: "not json"})
	assert.ErrorContains(t, err, "valid JSON")
	_, err = newProvider(ctx, db.Setting{ArchivalProvider: "gcs", ArchivalAuth1: `{"type":"external_account"}`})
	assert.ErrorContains(t, err, "service-account")
	p, err = newProvider(ctx, db.Setting{ArchivalProvider: "azure", ArchivalAuth1: "mystorage01", ArchivalAuth2: "dGVzdC1rZXk="})
	require.NoError(t, err)
	assert.NotNil(t, p)
	_, err = newProvider(ctx, db.Setting{ArchivalProvider: "azure", ArchivalAuth1: "Bad Name", ArchivalAuth2: "x"})
	assert.Error(t, err)
	_, err = newProvider(ctx, db.Setting{ArchivalProvider: "ftp"})
	assert.ErrorContains(t, err, "unknown archival provider: ftp")
	_, err = newProvider(ctx, db.Setting{})
	assert.Error(t, err)
}

func TestCovRunArchival_Stages(t *testing.T) {
	covSaveWindow(t)
	require.NoError(t, db.InitDB(":memory:"))
	accepting, puts := s3Fixture(t, http.StatusOK)
	base := db.Setting{ArchivalProvider: "s3", ArchivalEndpoint: accepting.URL, ArchivalBucket: "test-bucket", ArchivalRegion: "us-east-1"}

	// A zero window is initialised from the persisted state before use.
	last := time.Now().Add(-3 * time.Hour).Truncate(time.Second)
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = 1").Update("archival_last_run", last).Error)
	covSetWindow(time.Time{})
	require.NoError(t, RunArchival(base), "nothing is asked for: the window just advances")
	assert.Zero(t, *puts)
	assert.True(t, covWindow().After(last))

	// Logs only, with no bucket configured.
	noBucket := base
	noBucket.ArchivalBucket, noBucket.ArchiveLogs = "", true
	err := RunArchival(noBucket)
	require.ErrorContains(t, err, "no archival bucket")

	// A broken stats table fails the metrics stage and keeps the window.
	start := time.Now().Add(-time.Hour)
	covSetWindow(start)
	require.NoError(t, db.GormDB.Migrator().DropTable(&db.Stat{}))
	metrics := base
	metrics.ArchiveMetrics = true
	err = RunArchival(metrics)
	require.ErrorContains(t, err, "metrics archival failed")
	assert.Equal(t, start, covWindow())
	require.NoError(t, db.GormDB.AutoMigrate(&db.Stat{}))

	// An unreachable Docker daemon fails the logs stage and keeps the window.
	dockerHTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("daemon unreachable")
	})}
	t.Cleanup(func() { dockerHTTPClient = nil })
	t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:12345")
	logs := base
	logs.ArchiveLogs = true
	err = RunArchival(logs)
	require.ErrorContains(t, err, "logs archival failed")
	assert.Equal(t, start, covWindow())

	// Both stages together upload one object each and advance the window.
	require.NoError(t, db.GormDB.Create(&db.Stat{ContainerID: "both", Timestamp: time.Now().Add(-time.Minute)}).Error)
	dockerFake{
		containers: `[{"Id":"aaaaaaaaaaaaaaaa","Names":["/web"]}]`,
		logs:       map[string]func() *http.Response{"aaaaaaaaaaaaaaaa": logResponse(muxFrame(1, "hello\n"))},
	}.install(t)
	both := base
	both.ArchiveMetrics, both.ArchiveLogs = true, true
	require.NoError(t, RunArchival(both))
	assert.Equal(t, 2, *puts)
	assert.True(t, covWindow().After(start))
}

func TestCovArchiveMetrics_SystemStatsReadFailure(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	require.NoError(t, db.GormDB.Migrator().DropTable(&db.SystemStat{}))
	provider := &captureProvider{}
	err := archiveMetrics(context.Background(), provider, "b", "d", "t", time.Now().Add(-time.Hour), time.Now())
	require.ErrorContains(t, err, "reading system stats")
	assert.Empty(t, provider.uploads)
}

func TestCovArchiveMetrics_BatchesLargeWindows(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	now := time.Now()
	stats := make([]db.Stat, 0, metricBatchSize+50)
	for i := 0; i < metricBatchSize+50; i++ {
		stats = append(stats, db.Stat{ContainerID: "bulk", Timestamp: now.Add(-time.Minute)})
	}
	require.NoError(t, db.GormDB.CreateInBatches(stats, 200).Error)
	provider := &captureProvider{}
	require.NoError(t, archiveMetrics(context.Background(), provider, "b", "d", "t", now.Add(-time.Hour), now))
	require.Len(t, provider.uploads, 1)
	lines := strings.Split(strings.TrimSpace(string(gunzip(t, provider.uploads[0].Data))), "\n")
	assert.Len(t, lines, metricBatchSize+50, "every row is archived exactly once across batches")
}

type covFailingReader struct{}

func (covFailingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

func TestCovArchiveLogs_Failures(t *testing.T) {
	provider := &captureProvider{}
	start, end := time.Now().Add(-time.Hour), time.Now()

	t.Run("invalid DOCKER_HOST", func(t *testing.T) {
		t.Setenv("DOCKER_HOST", "notaproto://??")
		assert.Error(t, archiveLogs(context.Background(), provider, "b", "d", "t", start, end))
	})

	t.Run("a stream that dies mid-way fails the archive instead of losing data", func(t *testing.T) {
		dockerFake{
			containers: `[{"Id":"aaaaaaaaaaaaaaaa","Names":["/web"]}]`,
			logs: map[string]func() *http.Response{"aaaaaaaaaaaaaaaa": func() *http.Response {
				body := io.MultiReader(bytes.NewReader(muxFrame(1, "complete\n")), covFailingReader{})
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(body)}
			}},
		}.install(t)
		err := archiveLogs(context.Background(), provider, "b", "d", "t", start, end)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "archiving the logs of web.log")
		assert.Empty(t, provider.uploads)
	})

	t.Run("a cancelled context is reported as such", func(t *testing.T) {
		cctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		dockerHTTPClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch {
			case req.URL.Path == "/_ping":
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("OK"))}, nil
			case strings.HasSuffix(req.URL.Path, "/containers/json"):
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`[{"Id":"aaaaaaaaaaaaaaaa","Names":["/web"]}]`))}, nil
			}
			cancel()
			return nil, errors.New("connection lost")
		})}
		t.Cleanup(func() { dockerHTTPClient = nil })
		t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:12345")
		err := archiveLogs(cctx, provider, "b", "d", "t", start, end)
		assert.ErrorIs(t, err, context.Canceled)
	})
}

func covDockerClient(t *testing.T) *client.Client {
	t.Helper()
	cli, err := client.New(client.FromEnv, client.WithHTTPClient(dockerHTTPClient))
	require.NoError(t, err)
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

func TestCovAddContainerLogs_TempFileFailure(t *testing.T) {
	dockerFake{containers: `[]`, logs: map[string]func() *http.Response{"aaaaaaaaaaaaaaaa": logResponse(muxFrame(1, "x\n"))}}.install(t)
	cli := covDockerClient(t)
	covBreakTemp(t)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	added, err := addContainerLogs(context.Background(), cli, tw, "aaaaaaaaaaaaaaaa", "web.log", time.Now().Add(-time.Hour), time.Now())
	assert.Error(t, err)
	assert.False(t, added)
}

// covEndless produces size bytes of log text without holding them in memory.
type covEndless struct{ left int64 }

func (e *covEndless) Read(p []byte) (int, error) {
	if e.left <= 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > e.left {
		n = e.left
	}
	for i := int64(0); i < n; i++ {
		p[i] = "log line of a very chatty container\n"[i%36]
	}
	e.left -= n
	return int(n), nil
}

func TestCovAddContainerLogs_HugeLogsAreCapped(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a 256 MiB temporary file")
	}
	isolateTempDir(t)
	dockerFake{
		containers: `[{"Id":"aaaaaaaaaaaaaaaa","Names":["/chatty"]}]`,
		logs: map[string]func() *http.Response{"aaaaaaaaaaaaaaaa": func() *http.Response {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(&covEndless{left: maxContainerLogBytes + 4<<20})}
		}},
	}.install(t)

	provider := &captureProvider{}
	require.NoError(t, archiveLogs(context.Background(), provider, "b", "d", "t", time.Now().Add(-time.Hour), time.Now()))
	require.Len(t, provider.uploads, 1)

	gr, err := gzip.NewReader(bytes.NewReader(provider.uploads[0].Data))
	require.NoError(t, err)
	hdr, err := tar.NewReader(gr).Next()
	require.NoError(t, err)
	assert.Equal(t, "chatty.log", hdr.Name)
	assert.EqualValues(t, maxContainerLogBytes, hdr.Size, "the archive holds only the first part of an oversized log")
}
