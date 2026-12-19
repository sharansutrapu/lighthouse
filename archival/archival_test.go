package archival

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captureProvider implements backup.StorageProvider and keeps what was uploaded.
type captureProvider struct {
	err     error
	uploads []upload
}

type upload struct {
	Bucket, Object string
	Data           []byte
}

func (c *captureProvider) Upload(_ context.Context, bucket, objectName, filePath string) error {
	if c.err != nil {
		return c.err
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	c.uploads = append(c.uploads, upload{bucket, objectName, data})
	return nil
}

func gunzip(t *testing.T, data []byte) []byte {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(data))
	require.NoError(t, err)
	out, err := io.ReadAll(gr)
	require.NoError(t, err)
	return out
}

// isolateTempDir points os.TempDir at a fresh directory so a test can see
// whether the archiver leaves files behind.
func isolateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
	return dir
}

func TestArchiveMetrics_ArchivesExactlyTheWindow(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	tmp := isolateTempDir(t)
	start := time.Now().Add(-time.Hour).Truncate(time.Second)
	end := start.Add(30 * time.Minute)
	for _, s := range []db.Stat{
		{ContainerID: "before", Timestamp: start.Add(-time.Minute)},
		{ContainerID: "at-start", Timestamp: start},
		{ContainerID: "inside", Timestamp: start.Add(time.Minute), CPU: 50},
		{ContainerID: "at-end", Timestamp: end},
		{ContainerID: "after", Timestamp: end.Add(time.Minute)},
	} {
		require.NoError(t, db.GormDB.Create(&s).Error)
	}
	require.NoError(t, db.GormDB.Create(&db.SystemStat{Timestamp: start.Add(time.Minute), CPU: 7}).Error)
	require.NoError(t, db.GormDB.Create(&db.SystemStat{Timestamp: end.Add(time.Minute)}).Error)

	provider := &captureProvider{}
	require.NoError(t, archiveMetrics(context.Background(), provider, "test-bucket", "2026-01-01", "2026-01-01_00-00-00", start, end))

	require.Len(t, provider.uploads, 1)
	up := provider.uploads[0]
	assert.Equal(t, "test-bucket", up.Bucket)
	assert.Equal(t, "metrics/2026-01-01/metrics_2026-01-01_00-00-00.jsonl.gz", up.Object)

	var seen []string
	for _, line := range strings.Split(strings.TrimSpace(string(gunzip(t, up.Data))), "\n") {
		var rec struct {
			Type string `json:"type"`
			Data struct {
				ContainerID string  `json:"container_id"`
				CPU         float64 `json:"cpu"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal([]byte(line), &rec), line)
		seen = append(seen, rec.Type+":"+rec.Data.ContainerID)
	}
	assert.ElementsMatch(t, []string{"container:inside", "container:at-end", "system:"}, seen,
		"a row at the window start belongs to the previous window and is not archived twice")

	left, err := os.ReadDir(tmp)
	require.NoError(t, err)
	assert.Empty(t, left, "the temporary archive is removed")
}

func TestArchiveMetrics_AnEmptyWindowUploadsNothing(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	provider := &captureProvider{}
	require.NoError(t, archiveMetrics(context.Background(), provider, "b", "d", "t", time.Now().Add(-time.Hour), time.Now()))
	assert.Empty(t, provider.uploads)
}

func TestArchiveMetrics_ReportsFailures(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	now := time.Now()
	require.NoError(t, db.GormDB.Create(&db.Stat{ContainerID: "c", Timestamp: now.Add(-time.Minute)}).Error)

	uploadErr := errors.New("bucket unavailable")
	err := archiveMetrics(context.Background(), &captureProvider{err: uploadErr}, "b", "d", "t", now.Add(-time.Hour), now)
	assert.ErrorIs(t, err, uploadErr)

	t.Run("a temp directory that does not exist", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing")
		t.Setenv("TMPDIR", missing)
		t.Setenv("TMP", missing)
		t.Setenv("TEMP", missing)
		assert.Error(t, archiveMetrics(context.Background(), &captureProvider{}, "b", "d", "t", now.Add(-time.Hour), now))
	})

	t.Run("an unreadable stats table is an error, never an empty archive", func(t *testing.T) {
		require.NoError(t, db.GormDB.Migrator().DropTable(&db.Stat{}))
		provider := &captureProvider{}
		err := archiveMetrics(context.Background(), provider, "b", "d", "t", now.Add(-time.Hour), now)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "container stats")
		assert.Empty(t, provider.uploads)
	})
}

// muxFrame is one frame of Docker's multiplexed log stream.
func muxFrame(stream byte, text string) []byte {
	hdr := make([]byte, 8)
	hdr[0] = stream
	binary.BigEndian.PutUint32(hdr[4:], uint32(len(text)))
	return append(hdr, text...)
}

type dockerFake struct {
	containers string
	logs       map[string]func() *http.Response
}

func (d dockerFake) install(t *testing.T) {
	t.Helper()
	respond := func(status int, body []byte) *http.Response {
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(body))}
	}
	dockerHTTPClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case req.URL.Path == "/_ping":
			return respond(200, []byte("OK")), nil
		case strings.HasSuffix(req.URL.Path, "/containers/json"):
			return respond(200, []byte(d.containers)), nil
		}
		for id, respondWith := range d.logs {
			if strings.HasSuffix(req.URL.Path, "/containers/"+id+"/logs") {
				return respondWith(), nil
			}
		}
		return respond(404, []byte(`{"message":"no such container"}`)), nil
	})}
	t.Cleanup(func() { dockerHTTPClient = nil })
	t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:12345")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func logResponse(body []byte) func() *http.Response {
	return func() *http.Response {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body))}
	}
}

func readTar(t *testing.T, data []byte) map[string]string {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(gunzip(t, data)))
	out := map[string]string{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		require.NoError(t, err)
		body, err := io.ReadAll(tr)
		require.NoError(t, err)
		out[hdr.Name] = string(body)
	}
}

func TestArchiveLogs_DemultiplexesAndSkipsWhatHasNoLogs(t *testing.T) {
	tmp := isolateTempDir(t)
	dockerFake{
		containers: `[
			{"Id":"aaaaaaaaaaaaaaaa","Names":["/web"]},
			{"Id":"bbbbbbbbbbbbbbbb","Names":["/tty"]},
			{"Id":"cccccccccccccccc","Names":["/gone"]},
			{"Id":"dddddddddddddddd","Names":["/quiet"]},
			{"Id":"eeeeeeeeeeeeeeee","Names":["/proj/db"]},
			{"Id":"ffffffffffffffff"}
		]`,
		logs: map[string]func() *http.Response{
			"aaaaaaaaaaaaaaaa": logResponse(append(muxFrame(1, "out line\n"), muxFrame(2, "err line\n")...)),
			"bbbbbbbbbbbbbbbb": logResponse([]byte("raw tty line\n")),
			"cccccccccccccccc": func() *http.Response {
				return &http.Response{StatusCode: 500, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"message":"boom"}`))}
			},
			"dddddddddddddddd": logResponse(nil),
			"eeeeeeeeeeeeeeee": logResponse(muxFrame(1, "db line\n")),
			"ffffffffffffffff": logResponse(muxFrame(1, "unnamed\n")),
		},
	}.install(t)

	provider := &captureProvider{}
	require.NoError(t, archiveLogs(context.Background(), provider, "bucket", "2026-01-01", "stamp", time.Now().Add(-time.Hour), time.Now()))

	require.Len(t, provider.uploads, 1)
	assert.Equal(t, "logs/2026-01-01/logs_stamp.tar.gz", provider.uploads[0].Object)
	assert.Equal(t, map[string]string{
		"web.log":          "out line\nerr line\n",
		"tty.log":          "raw tty line\n",
		"proj_db.log":      "db line\n",
		"ffffffffffff.log": "unnamed\n",
	}, readTar(t, provider.uploads[0].Data), "frame headers are stripped, names are single path elements")

	left, err := os.ReadDir(tmp)
	require.NoError(t, err)
	assert.Empty(t, left, "no temporary files are left behind")
}

func TestArchiveLogs_NoLogsMeansNoUpload(t *testing.T) {
	dockerFake{containers: `[{"Id":"aaaaaaaaaaaaaaaa","Names":["/web"]}]`, logs: map[string]func() *http.Response{"aaaaaaaaaaaaaaaa": logResponse(nil)}}.install(t)
	provider := &captureProvider{}
	require.NoError(t, archiveLogs(context.Background(), provider, "b", "d", "t", time.Now().Add(-time.Hour), time.Now()))
	assert.Empty(t, provider.uploads)
}

func TestArchiveLogs_FailsWhenTheDaemonOrTheTempDirDoes(t *testing.T) {
	dockerHTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("daemon unreachable")
	})}
	t.Cleanup(func() { dockerHTTPClient = nil })
	t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:12345")
	assert.Error(t, archiveLogs(context.Background(), &captureProvider{}, "b", "d", "t", time.Now().Add(-time.Hour), time.Now()))

	dockerFake{containers: `[]`}.install(t)
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("TMPDIR", missing)
	t.Setenv("TMP", missing)
	t.Setenv("TEMP", missing)
	assert.Error(t, archiveLogs(context.Background(), &captureProvider{}, "b", "d", "t", time.Now().Add(-time.Hour), time.Now()))
}

func TestArchiveLogs_AFailedUploadIsAnError(t *testing.T) {
	dockerFake{containers: `[{"Id":"aaaaaaaaaaaaaaaa","Names":["/web"]}]`, logs: map[string]func() *http.Response{"aaaaaaaaaaaaaaaa": logResponse(muxFrame(1, "x\n"))}}.install(t)
	uploadErr := errors.New("bucket unavailable")
	assert.ErrorIs(t, archiveLogs(context.Background(), &captureProvider{err: uploadErr}, "b", "d", "t", time.Now().Add(-time.Hour), time.Now()), uploadErr)
}

func TestEntryName(t *testing.T) {
	used := map[string]bool{}
	assert.Equal(t, "web.log", entryName("0123456789abcdef", []string{"/web"}, used))
	assert.Equal(t, "web-0123456789ab.log", entryName("0123456789abcdef", []string{"/web"}, used), "a duplicate is told apart by id")
	assert.Equal(t, "a_b_c.log", entryName("x", []string{`/a/b\c`}, used))
	assert.Equal(t, "short.log", entryName("short", nil, used))
	assert.Equal(t, "short-short.log", entryName("short", []string{"/"}, map[string]bool{"short": true}))
}

func TestIsMultiplexed(t *testing.T) {
	assert.True(t, isMultiplexed(muxFrame(1, "x")))
	assert.True(t, isMultiplexed(muxFrame(2, "x")))
	assert.False(t, isMultiplexed([]byte("2026-01-01T00:00:00Z plain text")))
	assert.False(t, isMultiplexed([]byte{1, 0, 0}))
}

func s3Fixture(t *testing.T, status int) (*httptest.Server, *int) {
	t.Helper()
	puts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Method == http.MethodPut {
			puts++
		}
		if status != http.StatusOK {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code><Message>denied</Message></Error>`))
			return
		}
		w.Header().Set("ETag", `"fixture"`)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	return server, &puts
}

func TestRunArchival_RejectsBadConfiguration(t *testing.T) {
	assert.Error(t, RunArchival(db.Setting{ArchivalProvider: "unknown"}))
	assert.Error(t, RunArchival(db.Setting{ArchivalProvider: "azure", ArchivalAuth1: "account", ArchivalAuth2: "invalidbase64!@#"}))
	assert.Error(t, RunArchival(db.Setting{ArchivalProvider: "gcs", ArchivalAuth1: `{"type":"authorized_user"}`}))

	err := RunArchival(db.Setting{ArchivalProvider: "s3", ArchivalEndpoint: "http://127.0.0.1:1", ArchiveMetrics: true})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bucket")
}

func TestRunArchival_TheWindowOnlyAdvancesAfterASuccessfulUpload(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	archivalMu.Lock()
	original := lastArchivalTime
	start := time.Now().Add(-time.Hour)
	lastArchivalTime = start
	archivalMu.Unlock()
	t.Cleanup(func() {
		archivalMu.Lock()
		lastArchivalTime = original
		archivalMu.Unlock()
	})
	require.NoError(t, db.GormDB.Create(&db.Stat{ContainerID: "archive-window", Timestamp: time.Now().Add(-time.Minute), CPU: 12.5}).Error)

	denied, _ := s3Fixture(t, http.StatusForbidden)
	settings := db.Setting{ArchivalProvider: "s3", ArchivalEndpoint: denied.URL, ArchivalBucket: "test-bucket", ArchivalRegion: "us-east-1", ArchiveMetrics: true}
	assert.Error(t, RunArchival(settings), "a failed upload must not report success")
	archivalMu.Lock()
	assert.Equal(t, start, lastArchivalTime)
	archivalMu.Unlock()

	accepting, puts := s3Fixture(t, http.StatusOK)
	settings.ArchivalEndpoint = accepting.URL
	before := time.Now()
	require.NoError(t, RunArchival(settings))
	assert.Equal(t, 1, *puts)
	archivalMu.Lock()
	assert.False(t, lastArchivalTime.Before(before))
	assert.False(t, lastArchivalTime.After(time.Now()))
	persisted := lastArchivalTime
	archivalMu.Unlock()

	var s db.Setting
	require.NoError(t, db.GormDB.First(&s, 1).Error)
	require.NotNil(t, s.ArchivalLastRun)
	assert.WithinDuration(t, persisted, *s.ArchivalLastRun, time.Second, "a restart resumes from where this run ended")

	// The next window starts where this one ended, so the same row is not archived again.
	require.NoError(t, RunArchival(settings))
	assert.Equal(t, 1, *puts)
}
