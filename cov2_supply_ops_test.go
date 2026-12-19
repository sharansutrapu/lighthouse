package main

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
	"lighthouse/scanner"
)

// cov2OpsSafeBuf is a log sink that the worker goroutine and the test can share.
type cov2OpsSafeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *cov2OpsSafeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *cov2OpsSafeBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *cov2OpsSafeBuf) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.Reset()
}

func cov2OpsSupplyLog(t *testing.T) *cov2OpsSafeBuf {
	t.Helper()
	buf := &cov2OpsSafeBuf{}
	prev := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return buf
}

func TestCov2OpsSupplyBaselineRunsOnce(t *testing.T) {
	f := newBackgroundFixture(t)
	ctx := context.Background()
	assert.Empty(t, GetFeatureSetting(supplyBaselinedKey, ""))

	// Without a daemon the existing findings cannot be listed, so the baseline
	// is not recorded and will be retried.
	supplyBaseline(ctx, nil)
	assert.Empty(t, GetFeatureSetting(supplyBaselinedKey, ""))

	supplyBaseline(ctx, f.cli)
	assert.Equal(t, "1", GetFeatureSetting(supplyBaselinedKey, ""))

	// Once recorded it is never evaluated again.
	calls := 0
	counting := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		calls++
		return makeResponse(http.StatusInternalServerError, `{}`), nil
	})
	supplyBaseline(ctx, counting)
	assert.Zero(t, calls)
}

func TestCov2OpsSupplySeedAndMaintenanceFailures(t *testing.T) {
	supplyTestSetup(t)
	logs := cov2OpsSupplyLog(t)
	now := time.Now()

	// The suppression cannot be stored: logged, and not marked as seeded so the
	// next start tries again.
	require.NoError(t, db.GormDB.Migrator().DropTable(&scanner.VulnSuppression{}))
	supplySeedDefaults(now)
	assert.Contains(t, logs.String(), "Failed to seed the default suppression")
	assert.Empty(t, GetFeatureSetting(supplyDefaultsSeededKey, ""))
	require.NoError(t, db.GormDB.AutoMigrate(&scanner.VulnSuppression{}))

	// The marker cannot be stored: the suppression exists, the failure is logged.
	logs.Reset()
	require.NoError(t, db.GormDB.Migrator().DropTable(&FeatureSetting{}))
	supplySeedDefaults(now)
	assert.Contains(t, logs.String(), "Failed to record the default suppression")
	var n int64
	db.GormDB.Model(&scanner.VulnSuppression{}).Where("vuln_id = ?", supplyDefaultSuppressionVuln).Count(&n)
	assert.EqualValues(t, 1, n)

	// Retention failures are logged and the pass carries on.
	logs.Reset()
	require.NoError(t, db.GormDB.Migrator().DropTable(&db.ImageScanResult{}))
	supplyMaintenance(now)
	assert.Contains(t, logs.String(), "Failed to prune scan history")
}

func TestCov2OpsSupplyScanningFlagNeedsSettings(t *testing.T) {
	supplyTestSetup(t)
	require.NoError(t, db.GormDB.Where("1 = 1").Delete(&db.Setting{}).Error)
	assert.False(t, supplyScanningEnabled(), "without a settings row nothing is switched on")
	require.NoError(t, db.GormDB.Create(&db.Setting{ID: 1}).Error)
	assert.False(t, supplyScanningEnabled())
	setScanning(t, false, true)
	assert.True(t, supplyScanningEnabled(), "scans on container start count too")
	setScanning(t, true, false)
	assert.True(t, supplyScanningEnabled())
}

func TestCov2OpsSupplyWorkerRunsItsPasses(t *testing.T) {
	f := newBackgroundFixture(t)
	logs := cov2OpsSupplyLog(t)
	prevDelay := supplyStartDelay
	supplyStartDelay = time.Millisecond
	t.Cleanup(func() { supplyStartDelay = prevDelay })

	// The first pass panics inside the intelligence refresh: the worker logs it
	// and keeps its loop alive.
	scanner.RefreshIntelFunc = func(context.Context) scanner.IntelRefresh {
		f.intelFetches.Add(1)
		panic("feed exploded")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { supplyWorker(ctx, f.cli); close(done) }()

	require.Eventually(t, func() bool { return f.intelFetches.Load() >= 1 }, 5*time.Second, 5*time.Millisecond, "the first pass ran")
	require.Eventually(t, func() bool {
		return GetFeatureSetting(supplyBaselinedKey, "") == "1"
	}, 5*time.Second, 5*time.Millisecond, "the baseline is recorded before the first pass")
	require.Eventually(t, func() bool { return strings.Contains(logs.String(), "worker pass failed: feed exploded") }, 5*time.Second, 5*time.Millisecond)
	assert.Same(t, f.cli, supplyClient())

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the supply worker did not stop")
	}
}
