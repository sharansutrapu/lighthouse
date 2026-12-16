package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"lighthouse/cluster"
	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const nginxRef = "docker.io/library/nginx:alpine"

// evalSetup prepares a running web=nginx:alpine and db=postgres:16, points the
// feature at that daemon and captures the alerts it would send.
func evalSetup(t *testing.T) (*client.Client, *stubAlerts) {
	t.Helper()
	supplyTestSetup(t)
	cli := sbomDocker(t, []map[string]interface{}{
		ctr("c1", "web", "nginx:alpine", digA),
		ctr("c2", "web2", "nginx:alpine", digA),
		ctr("c3", "db", "postgres:16", digB),
	}, nil)
	supplyCLI.Store(cli)
	return cli, captureAlerts(t)
}

func openAttention(t *testing.T) map[string]AttentionItem {
	t.Helper()
	var items []AttentionItem
	require.NoError(t, db.GormDB.Where("source = ? AND status <> ?", supplyAttentionSource, AttentionResolved).Find(&items).Error)
	out := map[string]AttentionItem{}
	for _, it := range items {
		out[it.Key] = it
	}
	return out
}

func attentionKey(image, cve string) string { return "vuln:" + image + ":" + cve }

func notifiedCount(t *testing.T) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(&VulnNotified{}).Count(&n).Error)
	return n
}

// ─── gate ────────────────────────────────────────────────────────────────────

func TestVulnerabilityGate_Decisions(t *testing.T) {
	supplyTestSetup(t)
	ctx := context.Background()
	critFix := tv{"CVE-2024-0001", "openssl", "1", "2", "CRITICAL"}
	critNoFix := tv{"CVE-2024-0002", "zlib", "1", "", "CRITICAL"}
	low := tv{"CVE-2024-0003", "busybox", "1", "", "LOW"}
	supplySeedScan(t, "app:critfix", digA, time.Hour, trivyJSON(critFix, low))
	supplySeedScan(t, "app:critnofix", digA, time.Hour, trivyJSON(critNoFix, low))
	supplySeedScan(t, "app:clean", digA, time.Hour, trivyJSON(low))
	supplySeedScan(t, "app:kev", digA, time.Hour, trivyJSON(tv{"CVE-2024-0004", "curl", "1", "", "MEDIUM"}))
	supplySeedScan(t, "app:likely", digA, time.Hour, trivyJSON(tv{"CVE-2024-0005", "tar", "1", "", "LOW"}))
	require.NoError(t, db.GormDB.Create(&scanner.VulnIntel{CVE: "CVE-2024-0004", EPSS: 0.01, KEV: true}).Error)
	require.NoError(t, db.GormDB.Create(&scanner.VulnIntel{CVE: "CVE-2024-0005", EPSS: 0.7, Percentile: 0.95}).Error)

	codes := func(d GateDecision) []string {
		var out []string
		for _, r := range d.Reasons {
			out = append(out, r.Code)
		}
		return out
	}
	def := DefaultGatePolicy()

	t.Run("default policy", func(t *testing.T) {
		assert.Equal(t, GatePolicy{BlockCriticalFixable: true, BlockKEV: true, EPSSThreshold: 0.5}, def)

		d := VulnerabilityGate(ctx, "app:critfix", def)
		assert.False(t, d.Allowed)
		assert.Equal(t, []string{"critical_fixable"}, codes(d))
		assert.Contains(t, d.Reasons[0].Findings[0], "CVE-2024-0001")
		assert.True(t, d.Scanned)
		assert.Equal(t, digA, d.ImageDigest)
		assert.Equal(t, scanner.Counts{Critical: 1, Low: 1, Total: 2, Fixable: 1}, d.Counts)

		assert.True(t, VulnerabilityGate(ctx, "app:critnofix", def).Allowed, "a critical with no fix cannot be acted on, so it does not block")
		assert.True(t, VulnerabilityGate(ctx, "app:clean", def).Allowed)

		d = VulnerabilityGate(ctx, "app:kev", def)
		assert.False(t, d.Allowed)
		assert.Equal(t, []string{"known_exploited"}, codes(d), "known to be exploited blocks whatever the severity")

		d = VulnerabilityGate(ctx, "app:likely", def)
		assert.False(t, d.Allowed)
		assert.Equal(t, []string{"epss_high"}, codes(d))
		assert.Contains(t, d.Reasons[0].Message, "0.50")
	})
	t.Run("each rule can be switched off", func(t *testing.T) {
		assert.True(t, VulnerabilityGate(ctx, "app:critfix", GatePolicy{BlockKEV: true, EPSSThreshold: 0.5}).Allowed)
		assert.True(t, VulnerabilityGate(ctx, "app:kev", GatePolicy{BlockCriticalFixable: true, EPSSThreshold: 0.5}).Allowed)
		assert.True(t, VulnerabilityGate(ctx, "app:likely", GatePolicy{BlockCriticalFixable: true, BlockKEV: true}).Allowed)
		assert.True(t, VulnerabilityGate(ctx, "app:likely", GatePolicy{EPSSThreshold: 0.9}).Allowed, "below the threshold")
		for _, image := range []string{"app:critfix", "app:kev", "app:likely"} {
			assert.True(t, VulnerabilityGate(ctx, image, GatePolicy{}).Allowed, "a zero policy blocks nothing: "+image)
		}
	})
	t.Run("several reasons at once", func(t *testing.T) {
		supplySeedScan(t, "app:everything", digA, time.Hour, trivyJSON(
			critFix, tv{"CVE-2024-0004", "curl", "1", "", "MEDIUM"}, tv{"CVE-2024-0005", "tar", "1", "", "LOW"}))
		d := VulnerabilityGate(ctx, "app:everything", def)
		assert.Equal(t, []string{"critical_fixable", "known_exploited", "epss_high"}, codes(d))
	})
	t.Run("long lists are summarised", func(t *testing.T) {
		var many []tv
		for i := 0; i < 9; i++ {
			many = append(many, tv{fmt.Sprintf("CVE-2024-%04d", 100+i), "p", "1", "2", "CRITICAL"})
		}
		supplySeedScan(t, "app:many", digA, time.Hour, trivyJSON(many...))
		d := VulnerabilityGate(ctx, "app:many", def)
		require.Len(t, d.Reasons, 1)
		assert.Len(t, d.Reasons[0].Findings, gateListMax+1)
		assert.Equal(t, "and 4 more", d.Reasons[0].Findings[gateListMax])
		assert.Contains(t, d.Reasons[0].Message, "9 critical vulnerabilities")
	})
	t.Run("the tag may be spelled any way", func(t *testing.T) {
		supplySeedScan(t, "docker.io/library/spelled:1", digA, time.Hour, trivyJSON(critFix))
		assert.False(t, VulnerabilityGate(ctx, "spelled:1", def).Allowed)
	})
	t.Run("the newest scan decides", func(t *testing.T) {
		supplySeedScan(t, "app:fixed", digA, 2*time.Hour, trivyJSON(critFix))
		supplySeedScan(t, "app:fixed", digB, time.Hour, trivyJSON(low))
		assert.True(t, VulnerabilityGate(ctx, "app:fixed", def).Allowed)
	})
}

func TestVulnerabilityGate_Suppressions(t *testing.T) {
	supplyTestSetup(t)
	ctx := context.Background()
	crit := tv{"CVE-2024-0001", "openssl", "1", "2", "CRITICAL"}
	supplySeedScan(t, "app:one", digA, time.Hour, trivyJSON(crit))
	def := DefaultGatePolicy()
	require.False(t, VulnerabilityGate(ctx, "app:one", def).Allowed)

	t.Run("a global suppression is honoured and counted", func(t *testing.T) {
		s := suppress(t, "CVE-2024-0001", scanner.ScopeGlobal, "", time.Hour)
		d := VulnerabilityGate(ctx, "app:one", def)
		assert.True(t, d.Allowed)
		assert.Equal(t, 1, d.Suppressed)
		assert.Equal(t, 0, d.Counts.Total)
		require.NoError(t, db.GormDB.Delete(&s).Error)
	})
	t.Run("an image suppression only for that image", func(t *testing.T) {
		s := suppress(t, "CVE-2024-0001", scanner.ScopeImage, scanner.CanonicalRef("app:one"), time.Hour)
		assert.True(t, VulnerabilityGate(ctx, "app:one", def).Allowed)
		assert.True(t, VulnerabilityGate(ctx, "docker.io/library/app:one", def).Allowed, "spelling does not matter")
		supplySeedScan(t, "app:two", digA, time.Hour, trivyJSON(crit))
		assert.False(t, VulnerabilityGate(ctx, "app:two", def).Allowed)
		require.NoError(t, db.GormDB.Delete(&s).Error)
	})
	t.Run("an expired suppression does not apply", func(t *testing.T) {
		s := suppress(t, "CVE-2024-0001", scanner.ScopeGlobal, "", -time.Second)
		assert.False(t, VulnerabilityGate(ctx, "app:one", def).Allowed)
		require.NoError(t, db.GormDB.Delete(&s).Error)
	})
	t.Run("a team suppression never unblocks a deployment", func(t *testing.T) {
		s := suppress(t, "CVE-2024-0001", scanner.ScopeTeam, "", time.Hour)
		require.NoError(t, db.GormDB.Model(&scanner.VulnSuppression{}).Where("id = ?", s.ID).Update("team_id", 1).Error)
		assert.False(t, VulnerabilityGate(ctx, "app:one", def).Allowed, "it only changes what the team's members see")
	})
}

func TestVulnerabilityGate_NoUsableScan(t *testing.T) {
	supplyTestSetup(t)
	ctx := context.Background()
	supplySeedScan(t, "app:failed", digA, time.Hour, `{"Error":"trivy scan failed: registry unreachable"}`)
	supplySeedScan(t, "app:old", digA, 10*24*time.Hour, trivyJSON(tv{"CVE-2024-0001", "p", "1", "", "LOW"}))
	supplySeedScan(t, "app:garbage", digA, time.Hour, `not json`)

	for _, image := range []string{"app:never", "app:failed", "app:garbage"} {
		d := VulnerabilityGate(ctx, image, GatePolicy{BlockCriticalFixable: true})
		assert.True(t, d.Allowed, image)
		assert.False(t, d.Scanned, image)
		assert.NotEmpty(t, d.Warnings, "an unscanned image is allowed, with a warning: "+image)
		assert.Empty(t, d.Reasons)

		d = VulnerabilityGate(ctx, image, GatePolicy{RequireScan: true})
		assert.False(t, d.Allowed, image)
		require.Len(t, d.Reasons, 1)
		assert.Equal(t, "not_scanned", d.Reasons[0].Code)
	}
	d := VulnerabilityGate(ctx, "app:failed", GatePolicy{RequireScan: true})
	assert.Contains(t, d.Reasons[0].Message, "registry unreachable")

	t.Run("a scan that is too old counts as no scan", func(t *testing.T) {
		assert.True(t, VulnerabilityGate(ctx, "app:old", GatePolicy{RequireScan: true}).Allowed)
		d := VulnerabilityGate(ctx, "app:old", GatePolicy{RequireScan: true, MaxScanAge: 24 * time.Hour})
		assert.False(t, d.Allowed)
		assert.Contains(t, d.Reasons[0].Message, "older than 24h")
	})
	t.Run("invalid references are blocked without touching anything", func(t *testing.T) {
		for _, bad := range []string{"", "   ", "--server=http://evil", "a b", strings.Repeat("a", 600), "nginx;rm -rf /"} {
			d := VulnerabilityGate(ctx, bad, GatePolicy{})
			assert.False(t, d.Allowed, bad)
			require.Len(t, d.Reasons, 1)
			assert.Equal(t, "invalid_image", d.Reasons[0].Code)
		}
	})
}

func TestVulnerabilityGate_ScanIfMissing(t *testing.T) {
	supplyTestSetup(t)
	ctx := context.Background()
	orig := scanner.ScanImageFunc
	t.Cleanup(func() { scanner.ScanImageFunc = orig })
	scans := 0
	scanner.ScanImageFunc = func(_ context.Context, _ *client.Client, image string) (map[string]interface{}, error) {
		scans++
		return map[string]interface{}{"Results": []interface{}{map[string]interface{}{"Target": "t", "Vulnerabilities": []interface{}{
			map[string]interface{}{"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "CRITICAL"},
		}}}}, nil
	}
	policy := GatePolicy{BlockCriticalFixable: true, RequireScan: true, ScanIfMissing: true}

	t.Run("without a Docker client it cannot scan and says so", func(t *testing.T) {
		d := VulnerabilityGate(ctx, "app:new", policy)
		assert.False(t, d.Allowed)
		assert.Zero(t, scans)
		assert.NotEmpty(t, d.Warnings)
	})
	t.Run("it scans an unscanned image and decides on the result", func(t *testing.T) {
		supplyCLI.Store(mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
			return makeResponse(http.StatusNotFound, `{}`), nil
		}))
		d := VulnerabilityGate(ctx, "app:new", policy)
		assert.Equal(t, 1, scans)
		assert.False(t, d.Allowed)
		assert.True(t, d.Scanned)
		require.NotEmpty(t, d.Reasons)
		assert.Equal(t, "critical_fixable", d.Reasons[0].Code)

		VulnerabilityGate(ctx, "app:new", policy)
		assert.Equal(t, 1, scans, "an image that has a usable scan is not scanned again")
	})
	t.Run("a failing scan is reported and, when a scan is required, blocks", func(t *testing.T) {
		scanner.ScanImageFunc = func(context.Context, *client.Client, string) (map[string]interface{}, error) {
			return nil, fmt.Errorf("trivy scan failed: out of memory")
		}
		d := VulnerabilityGate(ctx, "app:other", policy)
		assert.False(t, d.Allowed)
		joined := strings.Join(d.Warnings, " ")
		assert.Contains(t, joined, "out of memory")
		assert.Equal(t, "not_scanned", d.Reasons[0].Code)

		d = VulnerabilityGate(ctx, "app:another", GatePolicy{ScanIfMissing: true})
		assert.True(t, d.Allowed, "not required: allowed with the warning")
	})
}

// ─── scan notifications ──────────────────────────────────────────────────────

func TestScanNotification_RaisesAttentionAndAlertsOncePerImageAndCVE(t *testing.T) {
	_, alertLog := evalSetup(t)
	first := trivyJSON(
		tv{"CVE-2024-0001", "openssl", "1.0", "1.1", "CRITICAL"},
		tv{"CVE-2024-0002", "zlib", "2.0", "", "HIGH"},
		tv{"CVE-2024-0003", "curl", "3.0", "3.1", "MEDIUM"},
		tv{"CVE-2024-0004", "tar", "4.0", "", "LOW"},
	)
	supplySeedScan(t, "nginx:alpine", digA, 3*time.Hour, first)

	supplyOnScanComplete("nginx:alpine", nil)

	items := openAttention(t)
	require.Len(t, items, 2, "only critical and high findings are worth an item")
	crit := items[attentionKey(nginxRef, "CVE-2024-0001")]
	require.NotZero(t, crit.ID)
	assert.Equal(t, "supply", crit.Source)
	assert.Equal(t, "vuln", crit.Kind)
	assert.Equal(t, "image", crit.SubjectKind)
	assert.Equal(t, nginxRef, crit.Subject, "items are grouped per image, under its canonical reference")
	assert.Equal(t, AttentionHigh, crit.Severity)
	assert.Contains(t, crit.Detail, "fixed in 1.1")
	assert.Contains(t, crit.EvidenceJSON, `"package":"openssl"`)
	assert.Equal(t, AttentionMedium, items[attentionKey(nginxRef, "CVE-2024-0002")].Severity)
	assert.Contains(t, items[attentionKey(nginxRef, "CVE-2024-0002")].Detail, "no fix yet")

	require.Len(t, alertLog.calls, 1, "one grouped alert for the image, not one per CVE")
	container, details, _ := strings.Cut(alertLog.calls[0], "|")
	assert.Equal(t, "web", container, "named after a container that runs the image, so rule patterns match")
	assert.Contains(t, details, "2 new critical/high vulnerabilities found in image "+nginxRef)
	assert.Contains(t, details, "CVE-2024-0001")
	assert.Contains(t, details, "CVE-2024-0002")
	assert.NotContains(t, details, "CVE-2024-0003")
	assert.EqualValues(t, 2, notifiedCount(t))

	t.Run("scanning again changes nothing", func(t *testing.T) {
		supplySeedScan(t, "nginx:alpine", digA, 2*time.Hour, first)
		supplyOnScanComplete("nginx:alpine", nil)
		assert.Len(t, alertLog.calls, 1, "each (image, CVE) alerts once")
		assert.Len(t, openAttention(t), 2, "and the items are refreshed, not duplicated")
	})
	t.Run("only what is new alerts", func(t *testing.T) {
		supplySeedScan(t, "nginx:alpine", digA, time.Hour, trivyJSON(
			tv{"CVE-2024-0001", "openssl", "1.0", "1.1", "CRITICAL"},
			tv{"CVE-2024-0002", "zlib", "2.0", "", "HIGH"},
			tv{"CVE-2024-0009", "busybox", "1", "2", "CRITICAL"},
		))
		supplyOnScanComplete("nginx:alpine", nil)
		require.Len(t, alertLog.calls, 2)
		assert.Contains(t, alertLog.calls[1], "1 new critical/high vulnerability found")
		assert.Contains(t, alertLog.calls[1], "CVE-2024-0009")
		assert.NotContains(t, alertLog.calls[1], "CVE-2024-0001")
		assert.Len(t, openAttention(t), 3)
	})
	t.Run("a finding that is fixed closes its item", func(t *testing.T) {
		supplySeedScan(t, "nginx:alpine", digB, 0, trivyJSON(tv{"CVE-2024-0002", "zlib", "2.0", "", "HIGH"}))
		supplyOnScanComplete("nginx:alpine", nil)
		items := openAttention(t)
		assert.Len(t, items, 1)
		assert.Contains(t, items, attentionKey(nginxRef, "CVE-2024-0002"))
		var closed AttentionItem
		require.NoError(t, db.GormDB.Where("item_key = ?", attentionKey(nginxRef, "CVE-2024-0001")).First(&closed).Error)
		assert.Equal(t, AttentionResolved, closed.Status)
		assert.Len(t, alertLog.calls, 2, "being fixed is not an alert")
	})
	t.Run("a CVE that comes back is alerted only if it was never alerted before", func(t *testing.T) {
		supplySeedScan(t, "nginx:alpine", digB, -time.Minute, trivyJSON(tv{"CVE-2024-0001", "openssl", "1.0", "1.1", "CRITICAL"}))
		supplyOnScanComplete("nginx:alpine", nil)
		assert.Len(t, alertLog.calls, 2, "it was announced once already")
		assert.Contains(t, openAttention(t), attentionKey(nginxRef, "CVE-2024-0001"), "but the item reopens: the problem is back")
	})
}

func TestScanNotification_OnlyRunningImages(t *testing.T) {
	_, alertLog := evalSetup(t)
	supplySeedScan(t, "redis:7", digC, time.Hour, trivyJSON(tv{"CVE-2024-0001", "openssl", "1", "2", "CRITICAL"}))
	supplyOnScanComplete("redis:7", nil)
	assert.Empty(t, openAttention(t))
	assert.Empty(t, alertLog.calls, "nothing runs this image, so nobody needs to be told")
	assert.Zero(t, notifiedCount(t))
}

func TestScanNotification_SuppressionsAndIntel(t *testing.T) {
	cli, alertLog := evalSetup(t)
	supplySeedScan(t, "nginx:alpine", digA, time.Hour, trivyJSON(
		tv{"CVE-2024-0001", "openssl", "1", "2", "CRITICAL"},
		tv{"CVE-2024-0002", "zlib", "1", "", "HIGH"},
		tv{"CVE-2024-0003", "curl", "1", "", "MEDIUM"},
	))
	require.NoError(t, db.GormDB.Create(&scanner.VulnIntel{CVE: "CVE-2024-0003", EPSS: 0.9, KEV: true}).Error)
	suppress(t, "CVE-2024-0002", scanner.ScopeGlobal, "", time.Hour)
	suppress(t, "CVE-2024-0001", scanner.ScopeImage, scanner.CanonicalRef("postgres:16"), time.Hour) // another image
	team := suppress(t, "CVE-2024-0001", scanner.ScopeTeam, "", time.Hour)
	require.NoError(t, db.GormDB.Model(&scanner.VulnSuppression{}).Where("id = ?", team.ID).Update("team_id", 1).Error)
	suppress(t, "CVE-2024-0001", scanner.ScopeGlobal, "", -time.Hour) // expired

	supplyOnScanComplete("nginx:alpine", nil)

	items := openAttention(t)
	assert.NotContains(t, items, attentionKey(nginxRef, "CVE-2024-0002"), "a suppressed finding raises nothing")
	assert.Contains(t, items, attentionKey(nginxRef, "CVE-2024-0001"), "other images' suppressions, team ones and expired ones do not hide it")
	kev := items[attentionKey(nginxRef, "CVE-2024-0003")]
	require.NotZero(t, kev.ID, "a known-exploited finding is notable whatever its severity")
	assert.Equal(t, AttentionCritical, kev.Severity)
	assert.Contains(t, kev.Detail, "known exploited")
	require.Len(t, alertLog.calls, 1)
	assert.NotContains(t, alertLog.calls[0], "CVE-2024-0002")

	t.Run("suppressing later closes the item without alerting", func(t *testing.T) {
		s := suppress(t, "CVE-2024-0001", scanner.ScopeImage, scanner.CanonicalRef("nginx:alpine"), time.Hour)
		supplyReevaluate(context.Background(), cli)
		assert.NotContains(t, openAttention(t), attentionKey(nginxRef, "CVE-2024-0001"))
		assert.Len(t, alertLog.calls, 1)

		require.NoError(t, db.GormDB.Delete(&s).Error)
		supplyReevaluate(context.Background(), cli)
		assert.Contains(t, openAttention(t), attentionKey(nginxRef, "CVE-2024-0001"), "removing it brings the item back")
		assert.Len(t, alertLog.calls, 1, "a re-evaluation never sends alerts")
	})
}

func TestScanNotification_BaselineStaysSilent(t *testing.T) {
	cli, alertLog := evalSetup(t)
	supplySeedScan(t, "nginx:alpine", digA, time.Hour, trivyJSON(
		tv{"CVE-2024-0001", "openssl", "1", "2", "CRITICAL"},
		tv{"CVE-2024-0002", "zlib", "1", "", "HIGH"},
	))

	require.True(t, supplyEvaluateAll(context.Background(), cli, supplyNotifyBaseline))
	assert.Empty(t, alertLog.calls, "findings that existed before alerting started are not announced")
	assert.Len(t, openAttention(t), 2, "but they are visible to the humans")
	assert.EqualValues(t, 2, notifiedCount(t))

	supplyOnScanComplete("nginx:alpine", nil)
	assert.Empty(t, alertLog.calls)

	supplySeedScan(t, "nginx:alpine", digA, 0, trivyJSON(
		tv{"CVE-2024-0001", "openssl", "1", "2", "CRITICAL"},
		tv{"CVE-2024-0002", "zlib", "1", "", "HIGH"},
		tv{"CVE-2024-0003", "curl", "1", "2", "CRITICAL"},
	))
	supplyOnScanComplete("nginx:alpine", nil)
	require.Len(t, alertLog.calls, 1)
	assert.Contains(t, alertLog.calls[0], "CVE-2024-0003")
	assert.NotContains(t, alertLog.calls[0], "CVE-2024-0001")
}

func TestScanNotification_ReevaluationNeverMarksNotified(t *testing.T) {
	cli, alertLog := evalSetup(t)
	supplySeedScan(t, "nginx:alpine", digA, time.Hour, trivyJSON(tv{"CVE-2024-0001", "openssl", "1", "2", "CRITICAL"}))

	supplyReevaluate(context.Background(), cli)
	assert.Len(t, openAttention(t), 1)
	assert.Zero(t, notifiedCount(t))
	assert.Empty(t, alertLog.calls)

	supplyOnScanComplete("nginx:alpine", nil)
	assert.Len(t, alertLog.calls, 1, "the alert is still owed and goes out with the next scan")
}

func TestScanNotification_NeverDrawsConclusionsFromMissingData(t *testing.T) {
	_, alertLog := evalSetup(t)
	supplySeedScan(t, "nginx:alpine", digA, 2*time.Hour, trivyJSON(tv{"CVE-2024-0001", "openssl", "1", "2", "CRITICAL"}))
	supplyOnScanComplete("nginx:alpine", nil)
	require.Len(t, openAttention(t), 1)
	require.Len(t, alertLog.calls, 1)

	t.Run("a failed scan leaves the open items alone", func(t *testing.T) {
		supplySeedScan(t, "nginx:alpine", digA, time.Hour, `{"Error":"trivy scan failed: boom"}`)
		supplyOnScanComplete("nginx:alpine", nil)
		assert.Len(t, openAttention(t), 1)
		cli := supplyClient()
		require.True(t, supplyEvaluateAll(context.Background(), cli, supplyNotifyNone))
		assert.Len(t, openAttention(t), 1, "nor does a full pass")
	})
	t.Run("an unreachable Docker daemon changes nothing", func(t *testing.T) {
		down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) { return nil, assert.AnError })
		supplyCLI.Store(down)
		supplySeedScan(t, "nginx:alpine", digA, 0, trivyJSON(tv{"CVE-2024-0007", "x", "1", "2", "CRITICAL"}))
		supplyOnScanComplete("nginx:alpine", nil)
		assert.False(t, supplyEvaluateAll(context.Background(), down, supplyNotifyAlert))
		assert.Len(t, openAttention(t), 1, "no item was closed because nothing could be seen running")
		assert.Len(t, alertLog.calls, 1)
	})
	t.Run("no Docker client at all", func(t *testing.T) {
		supplyCLI.Store(nil)
		supplyOnScanComplete("nginx:alpine", nil)
		assert.False(t, supplyEvaluateAll(context.Background(), nil, supplyNotifyAlert))
		assert.Len(t, openAttention(t), 1)
	})
}

func TestEvaluateAll_RetiresItemsOfImagesThatStoppedRunning(t *testing.T) {
	cli, _ := evalSetup(t)
	_, err := RaiseAttention(AttentionInput{Key: attentionKey("docker.io/library/old:1", "CVE-2024-0001"), Kind: "vuln", Source: "supply",
		Title: "old", SubjectKind: "image", Subject: "docker.io/library/old:1"})
	require.NoError(t, err)
	_, err = RaiseAttention(AttentionInput{Key: "crash:web", Kind: "crash", Source: "crash", Title: "someone else's item"})
	require.NoError(t, err)

	require.True(t, supplyEvaluateAll(context.Background(), cli, supplyNotifyNone))
	var old, other AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", attentionKey("docker.io/library/old:1", "CVE-2024-0001")).First(&old).Error)
	require.NoError(t, db.GormDB.Where("item_key = ?", "crash:web").First(&other).Error)
	assert.Equal(t, AttentionResolved, old.Status)
	assert.Equal(t, AttentionOpen, other.Status, "items of other features are never touched")
}

func TestScanNotification_Limits(t *testing.T) {
	_, alertLog := evalSetup(t)
	var many []tv
	for i := 0; i < 15; i++ {
		many = append(many, tv{fmt.Sprintf("CVE-2024-%04d", 500+i), "p", "1", "2", "CRITICAL"})
	}
	supplySeedScan(t, "nginx:alpine", digA, time.Hour, trivyJSON(many...))
	supplyOnScanComplete("nginx:alpine", nil)

	assert.Len(t, openAttention(t), supplyNotablePerImage, "an image with a hundred findings does not flood the inbox")
	require.Len(t, alertLog.calls, 1)
	assert.Equal(t, supplyAlertListMax, strings.Count(alertLog.calls[0], "\n- "), "the alert lists at most ten findings")
	assert.Contains(t, alertLog.calls[0], "10 new critical/high vulnerabilities")

	t.Run("attention keys stay within bounds", func(t *testing.T) {
		long := "registry.example.com/" + strings.Repeat("deeply/nested/", 30) + "app:1"
		key := supplyAttentionKey(long, "CVE-2024-0001")
		assert.LessOrEqual(t, len(key), supplyAttentionKeyMax)
		assert.True(t, strings.HasSuffix(key, ":CVE-2024-0001"))
		assert.Equal(t, "vuln:app:1:CVE-2024-0001", supplyAttentionKey("app:1", "CVE-2024-0001"))
	})
	t.Run("the notified marker is atomic", func(t *testing.T) {
		assert.True(t, supplyMarkNotified("img:1", "CVE-2024-1"))
		assert.False(t, supplyMarkNotified("img:1", "CVE-2024-1"), "a concurrent or replayed scan cannot alert twice")
		assert.True(t, supplyMarkNotified("img:2", "CVE-2024-1"))
	})
}

func TestScanNotification_HubSpokeContainers(t *testing.T) {
	supplyTestSetup(t)
	LighthouseMode = "hub"
	cluster.GlobalHub.Lock()
	prev := cluster.GlobalHub.SpokeContainers
	cluster.GlobalHub.SpokeContainers = map[string][]map[string]interface{}{
		"node-b": {{"ID": "s1", "Names": []interface{}{"/remote-web"}, "Image": "nginx:alpine", "State": "running"}},
	}
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		cluster.GlobalHub.SpokeContainers = prev
		cluster.GlobalHub.Unlock()
	})
	alertLog := captureAlerts(t)
	supplySeedScan(t, "nginx:alpine", digA, time.Hour, trivyJSON(tv{"CVE-2024-0001", "openssl", "1", "2", "CRITICAL"}))

	supplyOnScanComplete("nginx:alpine", nil)
	assert.Len(t, openAttention(t), 1, "an image that only runs on a spoke counts as running")
	require.Len(t, alertLog.calls, 1)
	assert.True(t, strings.HasPrefix(alertLog.calls[0], "remote-web|"))
}

func TestScanNotification_EndToEndThroughTheScanner(t *testing.T) {
	cli, alertLog := evalSetup(t)
	origScan, origCallback := scanner.ScanImageFunc, scanner.AlertCallback
	t.Cleanup(func() { scanner.ScanImageFunc, scanner.AlertCallback = origScan, origCallback })
	scanner.AlertCallback = supplyOnScanComplete
	scanner.ScanImageFunc = func(context.Context, *client.Client, string) (map[string]interface{}, error) {
		return map[string]interface{}{"Results": []interface{}{map[string]interface{}{"Target": "t", "Vulnerabilities": []interface{}{
			map[string]interface{}{"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "CRITICAL"},
		}}}}, nil
	}

	_, err := scanner.ExecuteAndSaveScan(context.Background(), cli, "nginx:alpine")
	require.NoError(t, err)
	_, err = scanner.ExecuteAndSaveScan(context.Background(), cli, "nginx:alpine")
	require.NoError(t, err)

	assert.Len(t, alertLog.calls, 1, "two scans of the same findings: one alert")
	assert.Len(t, openAttention(t), 1)
}

func TestSupplyRunning(t *testing.T) {
	supplyTestSetup(t)
	ctx := context.Background()

	cli := sbomDocker(t, []map[string]interface{}{
		ctr("c1", "web", "nginx:alpine", digA), ctr("c2", "web2", "docker.io/library/nginx:alpine", digA), ctr("c3", "noimage", "", digB),
	}, nil)
	running, ok := supplyRunning(ctx, cli)
	require.True(t, ok)
	assert.Equal(t, map[string][]string{nginxRef: {"web", "web2"}}, running)

	_, ok = supplyRunning(ctx, nil)
	assert.False(t, ok, "no daemon and no hub: unknown, not 'nothing runs'")

	LighthouseMode = "hub"
	_, ok = supplyRunning(ctx, nil)
	assert.True(t, ok, "a hub without a local daemon still knows its spokes")
}
