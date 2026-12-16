package main

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSupplySeedDefaults(t *testing.T) {
	supplyTestSetup(t)
	now := time.Now()

	supplySeedDefaults(now)
	var s scanner.VulnSuppression
	require.NoError(t, db.GormDB.Where("vuln_id = ?", "GO-2026-5932").First(&s).Error)
	assert.Equal(t, scanner.ScopeGlobal, s.Scope)
	assert.Equal(t, "system", s.CreatedBy)
	assert.Equal(t, "LightHouse", s.Owner)
	assert.Contains(t, s.Reason, "false positive", "the old hard-coded filter becomes a suppression with a reason")
	assert.WithinDuration(t, now.Add(365*24*time.Hour), s.ExpiresAt, time.Minute, "like every suppression it expires")

	supplySeedDefaults(now)
	var n int64
	require.NoError(t, db.GormDB.Model(&scanner.VulnSuppression{}).Count(&n).Error)
	assert.EqualValues(t, 1, n, "seeding is idempotent")

	require.NoError(t, db.GormDB.Delete(&s).Error)
	supplySeedDefaults(now)
	require.NoError(t, db.GormDB.Model(&scanner.VulnSuppression{}).Count(&n).Error)
	assert.EqualValues(t, 0, n, "an administrator who removed it is not overruled")
}

func TestSupplySeedDefaults_DoesNotDuplicateAnAdministratorsOwn(t *testing.T) {
	supplyTestSetup(t)
	suppress(t, "GO-2026-5932", scanner.ScopeGlobal, "", 30*24*time.Hour)
	supplySeedDefaults(time.Now())
	var n int64
	require.NoError(t, db.GormDB.Model(&scanner.VulnSuppression{}).Count(&n).Error)
	assert.EqualValues(t, 1, n)
	assert.Equal(t, "1", GetFeatureSetting(supplyDefaultsSeededKey, ""))
}

func TestDefaultSuppressionReplacesTheHardCodedScannerFilter(t *testing.T) {
	cli := supplyTestSetup(t)
	supplySeedDefaults(time.Now())
	supplySeedScan(t, "nginx:alpine", digA, time.Hour, trivyJSON(
		tv{"GO-2026-5932", "golang.org/x/crypto", "v0.17.0", "v0.18.0", "CRITICAL"},
		tv{"CVE-2024-0001", "openssl", "1", "2", "HIGH"},
	))

	rec := callHandlerAs(t, handleGETImagesScans(cli), http.MethodGet, "/images/scans?image=nginx:alpine", mcpAdmin)
	var out map[string]interface{}
	decodeBody(t, rec, &out)
	assert.NotContains(t, out["result"], "GO-2026-5932", "hidden by default, as before")
	assert.EqualValues(t, 1, out["suppressed_count"], "but no longer invisibly: it is counted")
	suppressed := out["suppressed"].([]interface{})
	require.Len(t, suppressed, 1)
	assert.Contains(t, suppressed[0].(map[string]interface{})["suppression"].(map[string]interface{})["reason"], "false positive")

	rec = callHandlerAs(t, handleGETImagesScans(cli), http.MethodGet, "/images/scans?image=nginx:alpine&include_suppressed=1", mcpAdmin)
	decodeBody(t, rec, &out)
	assert.Contains(t, out["result"], "GO-2026-5932", "and anyone can look at it")

	require.NoError(t, db.GormDB.Model(&scanner.VulnSuppression{}).Where("vuln_id = ?", "GO-2026-5932").
		Update("expires_at", time.Now().Add(-time.Second)).Error)
	rec = callHandlerAs(t, handleGETImagesScans(cli), http.MethodGet, "/images/scans?image=nginx:alpine", mcpAdmin)
	decodeBody(t, rec, &out)
	assert.Contains(t, out["result"], "GO-2026-5932", "once it expires the finding is back, nobody has to remember to remove it")
}

func TestSupplyIntelDue(t *testing.T) {
	supplyTestSetup(t)
	now := time.Now()

	assert.True(t, supplyIntelDue(now), "nothing cached yet")

	require.NoError(t, db.GormDB.Create(&scanner.VulnIntel{CVE: "CVE-2024-0001", EPSS: 0.1, UpdatedAt: now.Add(-time.Hour)}).Error)
	assert.False(t, supplyIntelDue(now), "fresh and nothing new to look up")

	supplySeedScan(t, "app:1", digA, time.Hour, trivyJSON(
		tv{"CVE-2024-0001", "p", "1", "", "LOW"}, tv{"CVE-2024-0002", "q", "1", "", "LOW"}))
	assert.True(t, supplyIntelDue(now), "a stored scan mentions a CVE nobody has scores for")
	require.NoError(t, db.GormDB.Create(&scanner.VulnIntel{CVE: "CVE-2024-0002", EPSS: 0.1, UpdatedAt: now.Add(-time.Hour)}).Error)
	assert.False(t, supplyIntelDue(now))

	assert.True(t, supplyIntelDue(now.Add(25*time.Hour)), "and at least daily")
}

func TestSupplyMaintenance(t *testing.T) {
	supplyTestSetup(t)
	now := time.Now()
	day := 24 * time.Hour

	longGone := suppress(t, "CVE-2024-0001", scanner.ScopeGlobal, "", -200*day)
	recentlyExpired := suppress(t, "CVE-2024-0002", scanner.ScopeGlobal, "", -10*day)
	active := suppress(t, "CVE-2024-0003", scanner.ScopeGlobal, "", day)
	oldNote := VulnNotified{Image: "a:1", VulnID: "CVE-1", NotifiedAt: now.Add(-400 * day)}
	newNote := VulnNotified{Image: "a:1", VulnID: "CVE-2", NotifiedAt: now.Add(-5 * day)}
	require.NoError(t, db.GormDB.Create(&oldNote).Error)
	require.NoError(t, db.GormDB.Create(&newNote).Error)
	for i := 0; i < 13; i++ {
		supplySeedScan(t, "nginx:alpine", digA, time.Duration(13-i)*time.Hour, `{}`)
	}

	assert.True(t, supplyMaintenanceDue(now), "never ran")
	supplyMaintenance(now)

	count := func(model interface{}, id uint) int64 {
		var n int64
		require.NoError(t, db.GormDB.Model(model).Where("id = ?", id).Count(&n).Error)
		return n
	}
	assert.EqualValues(t, 0, count(&scanner.VulnSuppression{}, longGone.ID), "expired for months: removed")
	assert.EqualValues(t, 1, count(&scanner.VulnSuppression{}, recentlyExpired.ID), "recently expired ones stay listed for a while")
	assert.EqualValues(t, 1, count(&scanner.VulnSuppression{}, active.ID))
	assert.EqualValues(t, 0, count(&VulnNotified{}, oldNote.ID), "a year-old notification record is dropped")
	assert.EqualValues(t, 1, count(&VulnNotified{}, newNote.ID))
	var scans int64
	require.NoError(t, db.GormDB.Model(&db.ImageScanResult{}).Count(&scans).Error)
	assert.EqualValues(t, 10, scans, "history is trimmed to ten per digest")

	assert.False(t, supplyMaintenanceDue(now.Add(time.Hour)))
	assert.True(t, supplyMaintenanceDue(now.Add(25*time.Hour)))
}

// backgroundFixture stubs everything a worker pass would reach out to.
type backgroundFixture struct {
	cli          *client.Client
	scans        atomic.Int32
	intelFetches atomic.Int32
}

func newBackgroundFixture(t *testing.T) *backgroundFixture {
	t.Helper()
	supplyTestSetup(t)
	f := &backgroundFixture{}
	f.cli = sbomDocker(t, []map[string]interface{}{
		ctr("c1", "web", "nginx:alpine", ""), ctr("c2", "web2", "nginx:alpine", ""), ctr("c3", "db", "postgres:16", ""),
	}, nil)
	origScan, origEnsure, origIntel, origSBOM := scanner.ScanImageFunc, scanner.EnsureTrivyDBFunc, scanner.RefreshIntelFunc, scanner.GenerateSBOMFunc
	t.Cleanup(func() {
		scanner.ScanImageFunc, scanner.EnsureTrivyDBFunc, scanner.RefreshIntelFunc, scanner.GenerateSBOMFunc = origScan, origEnsure, origIntel, origSBOM
	})
	scanner.ScanImageFunc = func(context.Context, *client.Client, string) (map[string]interface{}, error) {
		f.scans.Add(1)
		return map[string]interface{}{"Results": []interface{}{}}, nil
	}
	scanner.EnsureTrivyDBFunc = func(context.Context) (*scanner.TrivyDBInfo, error) { return nil, nil }
	scanner.RefreshIntelFunc = func(context.Context) scanner.IntelRefresh {
		f.intelFetches.Add(1)
		return scanner.IntelRefresh{EPSS: scanner.FeedResult{OK: true}, KEV: scanner.FeedResult{OK: true}}
	}
	scanner.GenerateSBOMFunc = func(context.Context, *client.Client, string) ([]byte, error) {
		t.Error("no SBOM should be generated for containers without an image ID")
		return nil, nil
	}
	return f
}

func setScanning(t *testing.T, scheduled, auto bool) {
	t.Helper()
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).
		Updates(map[string]interface{}{"scheduled_scan_enabled": scheduled, "auto_scan_enabled": auto}).Error)
}

func TestSupplyPass_BackgroundScanningOnlyWhenTheOperatorOptedIn(t *testing.T) {
	f := newBackgroundFixture(t)
	ctx := context.Background()

	supplyPass(ctx, f.cli, time.Now())
	assert.EqualValues(t, 1, f.intelFetches.Load(), "exploit intelligence is fetched regardless: it only reads public feeds")
	assert.Zero(t, f.scans.Load(), "no automatic scanning was enabled, so nothing is scanned in the background")

	setScanning(t, true, false)
	supplyPass(ctx, f.cli, time.Now())
	assert.EqualValues(t, 2, f.scans.Load(), "two distinct images are running")

	t.Run("auto-scan alone also counts as opting in", func(t *testing.T) {
		f.scans.Store(0)
		setScanning(t, false, true)
		supplyPass(ctx, f.cli, time.Now())
		assert.EqualValues(t, 2, f.scans.Load(), "no database version is known, so nothing can be called up to date")
	})
	t.Run("the rescan switch", func(t *testing.T) {
		f.scans.Store(0)
		require.NoError(t, SetFeatureSetting(supplyRescanOnDBKey, "false"))
		supplyPass(ctx, f.cli, time.Now())
		assert.Zero(t, f.scans.Load())
		require.NoError(t, SetFeatureSetting(supplyRescanOnDBKey, "true"))
	})
	t.Run("a pass is rate limited", func(t *testing.T) {
		f.scans.Store(0)
		require.NoError(t, SetFeatureSetting(supplyRescanPerRunKey, "1"))
		supplyPass(ctx, f.cli, time.Now())
		assert.EqualValues(t, 1, f.scans.Load(), "at most the configured number of images per pass")
		require.NoError(t, SetFeatureSetting(supplyRescanPerRunKey, "9999"))
		f.scans.Store(0)
		supplyPass(ctx, f.cli, time.Now())
		assert.LessOrEqual(t, f.scans.Load(), int32(50), "the setting is clamped")
	})
}

func TestSupplyPass_ToleratesAnUnreachableDaemon(t *testing.T) {
	f := newBackgroundFixture(t)
	setScanning(t, true, true)
	down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) { return nil, assert.AnError })
	assert.NotPanics(t, func() { supplyPass(context.Background(), down, time.Now()) })
	assert.NotPanics(t, func() { supplyPass(context.Background(), nil, time.Now()) })
	assert.Zero(t, f.scans.Load())
}

func TestSupplyPass_NewScoresReevaluateRunningImages(t *testing.T) {
	f := newBackgroundFixture(t)
	alertLog := captureAlerts(t)
	supplySeedScan(t, "nginx:alpine", digA, time.Hour, trivyJSON(tv{"CVE-2024-0003", "curl", "1", "", "MEDIUM"}))
	scanner.RefreshIntelFunc = func(context.Context) scanner.IntelRefresh {
		f.intelFetches.Add(1)
		// The refresh learns that the medium finding is being exploited.
		require.NoError(t, db.GormDB.Create(&scanner.VulnIntel{CVE: "CVE-2024-0003", EPSS: 0.9, KEV: true}).Error)
		return scanner.IntelRefresh{EPSS: scanner.FeedResult{OK: true}, KEV: scanner.FeedResult{OK: true}}
	}

	supplyPass(context.Background(), f.cli, time.Now())
	items := openAttention(t)
	require.Contains(t, items, attentionKey(nginxRef, "CVE-2024-0003"), "a finding that became known-exploited is now worth attention")
	assert.Equal(t, AttentionCritical, items[attentionKey(nginxRef, "CVE-2024-0003")].Severity)
	assert.Len(t, alertLog.calls, 1, "and it is announced, once")
}

func TestSupplyWorker_StopsWhenTheContextEnds(t *testing.T) {
	f := newBackgroundFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		supplyWorker(ctx, f.cli)
		close(done)
	}()

	require.Eventually(t, func() bool {
		var n int64
		db.GormDB.Model(&scanner.VulnSuppression{}).Where("vuln_id = ?", "GO-2026-5932").Count(&n)
		return n == 1
	}, 5*time.Second, 20*time.Millisecond, "the default suppression is in place before anything else happens")
	assert.Same(t, f.cli, supplyClient(), "the worker hands the daemon to the notification code")

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not stop when its context ended")
	}
}

func TestSupplySleep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	assert.True(t, supplySleep(ctx, time.Millisecond))
	cancel()
	assert.False(t, supplySleep(ctx, time.Hour))
}
