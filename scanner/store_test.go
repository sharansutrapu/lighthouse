package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"lighthouse/db"
)

func digestOf(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func seedRow(t *testing.T, image, digest string, age time.Duration, dbUpdated *time.Time) db.ImageScanResult {
	t.Helper()
	row := db.ImageScanResult{
		Image: image, ImageDigest: digest, Result: `{"Results":[]}`,
		CreatedAt: time.Now().Add(-age), DBUpdatedAt: dbUpdated,
	}
	require.NoError(t, db.GormDB.Create(&row).Error)
	return row
}

func countRows(t *testing.T, where string, args ...interface{}) int64 {
	t.Helper()
	var n int64
	q := db.GormDB.Model(&db.ImageScanResult{})
	if where != "" {
		q = q.Where(where, args...)
	}
	require.NoError(t, q.Count(&n).Error)
	return n
}

func TestPruneScanHistory_KeepsTheNewestTenPerDigest(t *testing.T) {
	setupTestDB(t)
	var newest []int
	for i := 0; i < 14; i++ {
		row := seedRow(t, "nginx:1.27", digestOf("a"), time.Duration(14-i)*time.Hour, nil)
		if i >= 4 {
			newest = append(newest, row.ID)
		}
	}
	other := seedRow(t, "redis:7", digestOf("b"), time.Hour, nil)

	removed, err := PruneScanHistory(time.Now())
	require.NoError(t, err)
	assert.EqualValues(t, 4, removed)

	var kept []db.ImageScanResult
	require.NoError(t, db.GormDB.Where("image_digest = ?", digestOf("a")).Find(&kept).Error)
	require.Len(t, kept, 10)
	for _, k := range kept {
		assert.Contains(t, newest, k.ID, "the ten newest survive")
	}
	assert.EqualValues(t, 1, countRows(t, "id = ?", other.ID), "another digest is untouched")
}

func TestPruneScanHistory_DropsOldResultsButKeepsTheLatestPerImage(t *testing.T) {
	setupTestDB(t)
	day := 24 * time.Hour
	keepOld := seedRow(t, "old:1", digestOf("1"), 200*day, nil) // only result, still recent enough to keep
	keepMid := seedRow(t, "mid:1", digestOf("2"), 100*day, nil) // newest of its image
	dropMid := seedRow(t, "mid:1", digestOf("2"), 120*day, nil) // older than 90 days and not the newest
	dropAncient := seedRow(t, "ancient:1", digestOf("3"), 400*day, nil)
	keepFresh := seedRow(t, "fresh:1", digestOf("4"), day, nil)

	removed, err := PruneScanHistory(time.Now())
	require.NoError(t, err)
	assert.EqualValues(t, 2, removed)
	for _, id := range []int{keepOld.ID, keepMid.ID, keepFresh.ID} {
		assert.EqualValues(t, 1, countRows(t, "id = ?", id))
	}
	for _, id := range []int{dropMid.ID, dropAncient.ID} {
		assert.EqualValues(t, 0, countRows(t, "id = ?", id))
	}
}

func TestPruneScanHistory_GroupsByImageWhenTheDigestIsUnknown(t *testing.T) {
	setupTestDB(t)
	for i := 0; i < 12; i++ {
		seedRow(t, "legacy:1", "", time.Duration(12-i)*time.Hour, nil)
	}
	seedRow(t, "legacy:2", "", time.Hour, nil)

	removed, err := PruneScanHistory(time.Now())
	require.NoError(t, err)
	assert.EqualValues(t, 2, removed)
	assert.EqualValues(t, 10, countRows(t, "image = ?", "legacy:1"))
	assert.EqualValues(t, 1, countRows(t, "image = ?", "legacy:2"))
}

func TestPruneScanHistory_NeverEvictsAnotherTagsLatestResult(t *testing.T) {
	setupTestDB(t)
	// One digest shared by two tags: the second tag's only result is older than
	// ten newer rows of the first, yet it must survive as that tag's latest.
	lone := seedRow(t, "app:stable", digestOf("c"), 30*time.Hour, nil)
	for i := 0; i < 11; i++ {
		seedRow(t, "app:latest", digestOf("c"), time.Duration(i+1)*time.Hour, nil)
	}
	_, err := PruneScanHistory(time.Now())
	require.NoError(t, err)
	assert.EqualValues(t, 1, countRows(t, "id = ?", lone.ID))
}

func TestRecordScan_TrimsAsHistoryGrows(t *testing.T) {
	setupTestDB(t)
	for i := 0; i < 13; i++ {
		_, err := recordScan("nginx:1.27", `{"Results":[]}`, digestOf("a"), nil)
		require.NoError(t, err)
	}
	assert.EqualValues(t, historyPerDigest, countRows(t, "image_digest = ?", digestOf("a")))
}

func TestLatestScanAndHistory_ResolveEveryFormOfTheReference(t *testing.T) {
	setupTestDB(t)
	seedRow(t, "nginx", digestOf("a"), 3*time.Hour, nil)
	seedRow(t, "docker.io/library/nginx:latest", digestOf("a"), 2*time.Hour, nil)
	newest := seedRow(t, "nginx:latest", digestOf("a"), time.Hour, nil)
	seedRow(t, "nginx:1.27", digestOf("b"), 0, nil)

	got, err := LatestScan("nginx:latest")
	require.NoError(t, err)
	assert.Equal(t, newest.ID, got.ID)

	hist, err := ScanHistory("nginx", 10)
	require.NoError(t, err)
	require.Len(t, hist, 3, "all spellings of the same image form one history; other tags are separate")
	assert.Equal(t, newest.ID, hist[0].ID)
	assert.Empty(t, hist[0].Result, "history rows do not carry the report body")

	_, err = LatestScan("never-scanned:1")
	assert.Error(t, err)
}

func TestScanByID(t *testing.T) {
	setupTestDB(t)
	row := seedRow(t, "nginx:1", "", 0, nil)
	got, err := ScanByID(uint(row.ID))
	require.NoError(t, err)
	assert.Equal(t, "nginx:1", got.Image)
	_, err = ScanByID(9999)
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestFreshScanFor(t *testing.T) {
	setupTestDB(t)
	t1 := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	t2 := t1.Add(6 * time.Hour)
	seedRow(t, "nginx:1", digestOf("a"), time.Hour, &t1)
	seedRow(t, "nginx:1", digestOf("a"), 2*time.Hour, nil) // a failure marker: no database version

	assert.NotNil(t, freshScanFor(digestOf("a"), &TrivyDBInfo{UpdatedAt: t1}), "scanned with this database")
	assert.NotNil(t, freshScanFor(digestOf("a"), &TrivyDBInfo{UpdatedAt: t1.Add(-time.Hour)}), "scanned with a newer one")
	assert.Nil(t, freshScanFor(digestOf("a"), &TrivyDBInfo{UpdatedAt: t2}), "the database moved on")
	assert.Nil(t, freshScanFor(digestOf("a"), nil), "unknown database: never claim freshness")
	assert.Nil(t, freshScanFor(digestOf("a"), &TrivyDBInfo{}), "unknown database: never claim freshness")
	assert.Nil(t, freshScanFor("", &TrivyDBInfo{UpdatedAt: t1}), "no digest, no sharing")
	assert.Nil(t, freshScanFor(digestOf("b"), &TrivyDBInfo{UpdatedAt: t1}))
}

func TestEnsureAlias(t *testing.T) {
	setupTestDB(t)
	t1 := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	src := seedRow(t, "nginx:1.27", digestOf("a"), time.Hour, &t1)
	src.Result = `{"Results":[{"Target":"x"}]}`
	require.NoError(t, db.GormDB.Save(&src).Error)

	ensureAlias("nginx:latest", &src)
	var alias db.ImageScanResult
	require.NoError(t, db.GormDB.Where("image = ?", "nginx:latest").First(&alias).Error)
	assert.Equal(t, src.Result, alias.Result)
	assert.Equal(t, digestOf("a"), alias.ImageDigest)
	assert.True(t, alias.CreatedAt.Equal(src.CreatedAt), "the copy keeps the time of the scan: nothing new was scanned")
	assert.True(t, alias.DBUpdatedAt.Equal(t1))

	ensureAlias("nginx:latest", &src)
	assert.EqualValues(t, 1, countRows(t, "image = ?", "nginx:latest"), "an up-to-date alias is not copied again")

	ensureAlias("nginx:1.27", &src)
	ensureAlias("docker.io/library/nginx:1.27", &src)
	assert.EqualValues(t, 1, countRows(t, "image_digest = ? AND image <> ?", digestOf("a"), "nginx:latest"), "the same image needs no alias")

	ensureAlias("redis:7", nil)
}

// ─── ExecuteAndSaveScan ──────────────────────────────────────────────────

func TestExecuteAndSaveScan_StoresDigestAndDatabaseVersionButNotTheMetadata(t *testing.T) {
	setupTestDB(t)
	orig := ScanImageFunc
	defer func() { ScanImageFunc = orig }()
	t1 := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	ScanImageFunc = func(context.Context, *client.Client, string) (map[string]interface{}, error) {
		return map[string]interface{}{
			"Results": []interface{}{},
			metaKey:   scanMeta{ImageDigest: digestOf("a"), DBUpdatedAt: &t1},
		}, nil
	}
	var callbackBody string
	AlertCallback = func(_ string, b []byte) { callbackBody = string(b) }
	defer func() { AlertCallback = nil }()

	res, err := ExecuteAndSaveScan(context.Background(), nil, "nginx:1.27")
	require.NoError(t, err)
	assert.NotContains(t, res, metaKey, "callers never see the reserved key")

	var row db.ImageScanResult
	require.NoError(t, db.GormDB.First(&row).Error)
	assert.Equal(t, digestOf("a"), row.ImageDigest)
	require.NotNil(t, row.DBUpdatedAt)
	assert.True(t, row.DBUpdatedAt.Equal(t1))
	assert.NotContains(t, row.Result, "LightHouseMeta", "the stored report stays pure Trivy output")
	assert.NotContains(t, callbackBody, "LightHouseMeta")
}

func TestExecuteAndSaveScan_AcceptsMetadataThatCrossedAJSONBoundary(t *testing.T) {
	setupTestDB(t)
	orig := ScanImageFunc
	defer func() { ScanImageFunc = orig }()
	ScanImageFunc = func(context.Context, *client.Client, string) (map[string]interface{}, error) {
		var res map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(`{"Results":[],"LightHouseMeta":{"ImageDigest":"`+digestOf("c")+`","DBUpdatedAt":"2026-12-07T06:00:00Z"}}`), &res))
		return res, nil
	}
	_, err := ExecuteAndSaveScan(context.Background(), nil, "nginx:1.27")
	require.NoError(t, err)
	var row db.ImageScanResult
	require.NoError(t, db.GormDB.First(&row).Error)
	assert.Equal(t, digestOf("c"), row.ImageDigest)
	require.NotNil(t, row.DBUpdatedAt)
}

func TestExecuteAndSaveScan_ResolvesTheDigestWhenTheScannerDidNot(t *testing.T) {
	setupTestDB(t)
	origScan, origDigest := ScanImageFunc, ImageDigestFunc
	defer func() { ScanImageFunc, ImageDigestFunc = origScan, origDigest }()
	ScanImageFunc = func(context.Context, *client.Client, string) (map[string]interface{}, error) {
		return map[string]interface{}{"Results": []interface{}{}}, nil
	}
	ImageDigestFunc = func(context.Context, *client.Client, string) string { return digestOf("d") }

	_, err := ExecuteAndSaveScan(context.Background(), nil, "nginx:1.27")
	require.NoError(t, err)
	var row db.ImageScanResult
	require.NoError(t, db.GormDB.First(&row).Error)
	assert.Equal(t, digestOf("d"), row.ImageDigest)
	assert.Nil(t, row.DBUpdatedAt, "no database version, no claim")
}

func TestExecuteAndSaveScan_FailureMarkerIsNeverFresh(t *testing.T) {
	setupTestDB(t)
	origScan, origDigest := ScanImageFunc, ImageDigestFunc
	defer func() { ScanImageFunc, ImageDigestFunc = origScan, origDigest }()
	ScanImageFunc = func(context.Context, *client.Client, string) (map[string]interface{}, error) {
		return nil, errors.New("trivy scan failed: boom")
	}
	ImageDigestFunc = func(context.Context, *client.Client, string) string { return digestOf("e") }

	_, err := ExecuteAndSaveScan(context.Background(), nil, "nginx:1.27")
	require.Error(t, err)

	var row db.ImageScanResult
	require.NoError(t, db.GormDB.First(&row).Error)
	assert.Contains(t, row.Result, `"Error"`)
	assert.Equal(t, digestOf("e"), row.ImageDigest)
	assert.Nil(t, freshScanFor(digestOf("e"), &TrivyDBInfo{UpdatedAt: time.Now().Add(-100 * time.Hour)}),
		"a failed scan must never suppress the next attempt")
}

// ─── SweepRunning: de-duplication by digest ──────────────────────────────

type sweepFixture struct {
	cli     *client.Client
	scanned []string
	dbAt    time.Time
	mu      sync.Mutex
}

func newSweepFixture(t *testing.T, containers []container.Summary) *sweepFixture {
	t.Helper()
	setupTestDB(t)
	f := &sweepFixture{dbAt: time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)}
	f.cli = mockDockerClient(&mockTransport{roundTripFunc: func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/v1.41/containers/json" {
			b, _ := json.Marshal(containers)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b))}, nil
		}
		return nil, errors.New("not found")
	}})

	digests := map[string]string{}
	for _, c := range containers {
		digests[c.Image] = c.ImageID
	}
	origScan, origEnsure := ScanImageFunc, EnsureTrivyDBFunc
	t.Cleanup(func() { ScanImageFunc, EnsureTrivyDBFunc = origScan, origEnsure })
	ScanImageFunc = func(_ context.Context, _ *client.Client, image string) (map[string]interface{}, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.scanned = append(f.scanned, image)
		at := f.dbAt
		return map[string]interface{}{"Results": []interface{}{}, metaKey: scanMeta{ImageDigest: digests[image], DBUpdatedAt: &at}}, nil
	}
	EnsureTrivyDBFunc = func(context.Context) (*TrivyDBInfo, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return &TrivyDBInfo{UpdatedAt: f.dbAt}, nil
	}
	return f
}

func (f *sweepFixture) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.scanned
	f.scanned = nil
	return out
}

func TestSweepRunning_ScansEachDigestOnceAndOnlyWhenTheDatabaseMovedOn(t *testing.T) {
	f := newSweepFixture(t, []container.Summary{
		{ID: "c1", Image: "nginx:1.27", ImageID: digestOf("a")},
		{ID: "c2", Image: "nginx:latest", ImageID: digestOf("a")}, // same content, another tag
		{ID: "c3", Image: "nginx:1.27", ImageID: digestOf("a")},   // second container on the same tag
		{ID: "c4", Image: "redis:7", ImageID: digestOf("b")},
		{ID: "c5", Image: "", ImageID: digestOf("c")}, // no image name: skipped
	})
	ctx := context.Background()

	stats, err := SweepRunning(ctx, f.cli, 0)
	require.NoError(t, err)
	assert.Equal(t, SweepStats{Scanned: 2, UpToDate: 1}, stats)
	assert.ElementsMatch(t, []string{"nginx:1.27", "redis:7"}, f.take(), "two digests, two scans")
	assert.EqualValues(t, 1, countRows(t, "image = ?", "nginx:latest"), "the other tag gets the shared result without a scan")

	stats, err = SweepRunning(ctx, f.cli, 0)
	require.NoError(t, err)
	assert.Equal(t, SweepStats{UpToDate: 3}, stats, "same database: nothing to do")
	assert.Empty(t, f.take())
	assert.EqualValues(t, 3, countRows(t, ""), "and no rows were added")

	f.dbAt = f.dbAt.Add(6 * time.Hour)
	stats, err = SweepRunning(ctx, f.cli, 0)
	require.NoError(t, err)
	assert.Equal(t, SweepStats{Scanned: 2, UpToDate: 1}, stats, "a newer database means every digest is stale")
	assert.ElementsMatch(t, []string{"nginx:1.27", "redis:7"}, f.take())

	latest, err := LatestScan("nginx:latest")
	require.NoError(t, err)
	assert.True(t, latest.DBUpdatedAt.Equal(f.dbAt), "the shared tag follows the new scan")
}

func TestSweepRunning_WithoutADatabaseVersionItAlwaysScans(t *testing.T) {
	f := newSweepFixture(t, []container.Summary{{ID: "c1", Image: "nginx:1.27", ImageID: digestOf("a")}})
	EnsureTrivyDBFunc = func(context.Context) (*TrivyDBInfo, error) { return nil, errors.New("offline") }

	for i := 0; i < 2; i++ {
		stats, err := SweepRunning(context.Background(), f.cli, 0)
		require.NoError(t, err)
		assert.Equal(t, SweepStats{Scanned: 1}, stats)
	}
	assert.Len(t, f.take(), 2, "an unknown database version is never treated as current")
}

func TestSweepRunning_LimitSpreadsTheWorkAcrossPasses(t *testing.T) {
	f := newSweepFixture(t, []container.Summary{
		{ID: "c1", Image: "a:1", ImageID: digestOf("a")},
		{ID: "c2", Image: "b:1", ImageID: digestOf("b")},
		{ID: "c3", Image: "c:1", ImageID: digestOf("c")},
	})
	ctx := context.Background()
	var total int
	for pass := 0; pass < 3; pass++ {
		stats, err := SweepRunning(ctx, f.cli, 2)
		require.NoError(t, err)
		assert.LessOrEqual(t, stats.Scanned, 2)
		total += stats.Scanned
	}
	assert.Equal(t, 3, total, "everything is scanned eventually, never more than the limit per pass")
	assert.Len(t, f.take(), 3)
}

func TestSweepRunning_FailedScansAreRetriedNextPass(t *testing.T) {
	f := newSweepFixture(t, []container.Summary{{ID: "c1", Image: "a:1", ImageID: digestOf("a")}})
	good := ScanImageFunc
	ScanImageFunc = func(context.Context, *client.Client, string) (map[string]interface{}, error) {
		return nil, errors.New("registry unreachable")
	}
	stats, err := SweepRunning(context.Background(), f.cli, 0)
	require.NoError(t, err)
	assert.Equal(t, SweepStats{Failed: 1}, stats)

	ScanImageFunc = good
	stats, err = SweepRunning(context.Background(), f.cli, 0)
	require.NoError(t, err)
	assert.Equal(t, SweepStats{Scanned: 1}, stats)
}

func TestSweepRunning_DockerErrorIsReported(t *testing.T) {
	setupTestDB(t)
	cli := mockDockerClient(&mockTransport{roundTripFunc: func(*http.Request) (*http.Response, error) {
		return nil, errors.New("daemon down")
	}})
	_, err := SweepRunning(context.Background(), cli, 0)
	assert.Error(t, err)
}

func TestSweepRunning_ResolvesTheDigestWhenTheListOmitsIt(t *testing.T) {
	f := newSweepFixture(t, []container.Summary{
		{ID: "c1", Image: "a:1"}, {ID: "c2", Image: "a:latest"},
	})
	origDigest := ImageDigestFunc
	t.Cleanup(func() { ImageDigestFunc = origDigest })
	ImageDigestFunc = func(context.Context, *client.Client, string) string { return digestOf("a") }
	ScanImageFunc = func(_ context.Context, _ *client.Client, image string) (map[string]interface{}, error) {
		f.mu.Lock()
		f.scanned = append(f.scanned, image)
		f.mu.Unlock()
		at := f.dbAt
		return map[string]interface{}{metaKey: scanMeta{ImageDigest: digestOf("a"), DBUpdatedAt: &at}}, nil
	}

	stats, err := SweepRunning(context.Background(), f.cli, 0)
	require.NoError(t, err)
	assert.Equal(t, SweepStats{Scanned: 1, UpToDate: 1}, stats)
}
