package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testVuln struct{ id, pkg, installed, fixed, severity string }

func trivyResult(vulns ...testVuln) string {
	list := make([]map[string]string, 0, len(vulns))
	for _, v := range vulns {
		list = append(list, map[string]string{
			"VulnerabilityID": v.id, "PkgName": v.pkg, "InstalledVersion": v.installed, "FixedVersion": v.fixed, "Severity": v.severity,
		})
	}
	b, _ := json.Marshal(map[string]interface{}{"Results": []map[string]interface{}{{"Target": "os", "Vulnerabilities": list}}})
	return string(b)
}

func seedScan(t *testing.T, image, result string, at time.Time) int {
	t.Helper()
	row := db.ImageScanResult{Image: image, Result: result, CreatedAt: at}
	require.NoError(t, db.GormDB.Create(&row).Error)
	return row.ID
}

func TestSummarizeScan(t *testing.T) {
	tests := []struct {
		name         string
		raw          string
		wantFailed   bool
		wantCritical int
		wantFixable  int
		wantExamples []string
	}{
		{"no findings", trivyResult(), false, 0, 0, nil},
		{"only lesser severities", trivyResult(testVuln{"CVE-1", "a", "1", "2", "HIGH"}, testVuln{"CVE-2", "b", "1", "", "LOW"}), false, 0, 0, nil},
		{"critical findings, fixable ones first", trivyResult(
			testVuln{"CVE-2024-0002", "zlib", "1.2", "", "CRITICAL"},
			testVuln{"CVE-2024-0001", "openssl", "3.0.1", "3.0.2", "CRITICAL"},
			testVuln{"CVE-2024-0003", "curl", "7.1", "7.2", "critical"},
			testVuln{"CVE-2024-0004", "bash", "5.0", "", "CRITICAL"},
			testVuln{"CVE-2024-9999", "ignored", "1", "2", "MEDIUM"},
		), false, 4, 2, []string{
			"CVE-2024-0001 (openssl 3.0.1 → 3.0.2)",
			"CVE-2024-0003 (curl 7.1 → 7.2)",
			"CVE-2024-0002 (zlib 1.2, no fix yet)",
		}},
		{"the same finding in two targets counts once", trivyResult(
			testVuln{"CVE-1", "pkg", "1", "2", "CRITICAL"}, testVuln{"CVE-1", "pkg", "1", "2", "CRITICAL"},
		), false, 1, 1, []string{"CVE-1 (pkg 1 → 2)"}},
		{"the scanner's error marker", `{"Error":"trivy scan failed: exit status 1, stderr: FATAL token=abc123"}`, true, 0, 0, nil},
		{"not json", `<html>502 bad gateway</html>`, true, 0, 0, nil},
		{"empty", ``, true, 0, 0, nil},
		{"json null", `null`, false, 0, 0, nil},
		{"an array instead of an object", `[1,2,3]`, true, 0, 0, nil},
		{"vulnerabilities null", `{"Results":[{"Vulnerabilities":null}]}`, false, 0, 0, nil},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got := summarizeScan(tc.raw)
			assert.Equal(t, tc.wantFailed, got.Failed)
			assert.Equal(t, tc.wantCritical, got.Critical)
			assert.Equal(t, tc.wantFixable, got.Fixable)
			assert.Equal(t, tc.wantExamples, got.Examples)
			if got.Failed {
				assert.NotEmpty(t, got.FailError)
				assert.NotContains(t, got.FailError, "abc123", "secrets in a scan error are scrubbed")
			}
		})
	}
}

func TestLoadLatestScans_PicksTheNewestResultPerImage(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	seedScan(t, "nginx:1", trivyResult(testVuln{"CVE-OLD", "a", "1", "2", "CRITICAL"}), inboxNow.Add(-10*24*time.Hour))
	newest := seedScan(t, "nginx:1", trivyResult(), inboxNow.Add(-2*time.Hour))
	seedScan(t, "redis:7", `{"Error":"pull failed"}`, inboxNow.Add(-time.Hour))
	seedScan(t, "docker.io/library/postgres:16", trivyResult(testVuln{"CVE-PG", "libpq", "1", "2", "CRITICAL"}), inboxNow.Add(-time.Hour))

	got, err := loadLatestScans(db.GormDB, []string{"nginx:1", "redis:7", "postgres:16", "never-scanned:1", "nginx:1"})
	require.NoError(t, err)
	require.Len(t, got, 3)
	assert.Equal(t, newest, got["nginx:1"].ID, "the newest scan wins, so the old critical finding is history")
	assert.Zero(t, got["nginx:1"].Critical)
	assert.True(t, got["nginx:1"].ScannedAt.Equal(inboxNow.Add(-2*time.Hour)))
	assert.True(t, got["redis:7"].Failed)
	assert.Equal(t, 1, got["postgres:16"].Critical, "a result stored under the canonical name matches the short reference")
	_, found := got["never-scanned:1"]
	assert.False(t, found)

	empty, err := loadLatestScans(db.GormDB, nil)
	require.NoError(t, err)
	assert.Empty(t, empty)
}

func TestLoadLatestScans_ParsesEachStoredResultOnce(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	id := seedScan(t, "nginx:1", trivyResult(testVuln{"CVE-1", "a", "1", "2", "CRITICAL"}), inboxNow)

	_, err := loadLatestScans(db.GormDB, []string{"nginx:1"})
	require.NoError(t, err)
	cached, ok := scanSummaries.get(id)
	require.True(t, ok)
	assert.Equal(t, 1, cached.Critical)

	// Scan rows are immutable, so a cached parse must be reused: corrupting the
	// stored JSON after the fact must not change the answer.
	require.NoError(t, db.GormDB.Model(&db.ImageScanResult{}).Where("id = ?", id).Update("result", "garbage").Error)
	got, err := loadLatestScans(db.GormDB, []string{"nginx:1"})
	require.NoError(t, err)
	assert.Equal(t, 1, got["nginx:1"].Critical)

	// A newer scan is a new row and is read fresh; the old entry is dropped.
	newer := seedScan(t, "nginx:1", trivyResult(), inboxNow.Add(time.Minute))
	got, err = loadLatestScans(db.GormDB, []string{"nginx:1"})
	require.NoError(t, err)
	assert.Equal(t, newer, got["nginx:1"].ID)
	_, stillCached := scanSummaries.get(id)
	assert.False(t, stillCached, "the cache holds only what the last run used")
}

func TestCriticalVulnerabilityItems(t *testing.T) {
	scans := map[string]scanSummary{
		"web:1":     {ID: 1, ScannedAt: inboxNow.Add(-3 * 24 * time.Hour), Critical: 4, Fixable: 3, Examples: []string{"CVE-1 (a 1 → 2)", "CVE-2 (b 1 → 2)"}},
		"api:1":     {ID: 2, ScannedAt: inboxNow.Add(-time.Hour), Critical: 1, Fixable: 1, Examples: []string{"CVE-3 (c 1 → 2)"}},
		"nofix:1":   {ID: 3, ScannedAt: inboxNow.Add(-time.Hour), Critical: 2, Examples: []string{"CVE-4 (d 1, no fix yet)"}},
		"clean:1":   {ID: 4, ScannedAt: inboxNow},
		"failed:1":  {ID: 5, ScannedAt: inboxNow, Failed: true, FailError: "boom"},
		"stopped:1": {ID: 6, ScannedAt: inboxNow, Critical: 9},
	}
	containers := []InboxContainer{
		testContainer("web", func(c *InboxContainer) { c.Image = "web:1" }),
		testContainer("api", func(c *InboxContainer) { c.Image = "api:1"; c.Remote, c.NodeID, c.Detailed = true, "spoke-1", false }),
		testContainer("nofix", func(c *InboxContainer) { c.Image = "nofix:1" }),
		testContainer("clean", func(c *InboxContainer) { c.Image = "clean:1" }),
		testContainer("failed", func(c *InboxContainer) { c.Image = "failed:1" }),
		testContainer("stopped", func(c *InboxContainer) { c.Image = "stopped:1"; c.State = stateExited }),
		testContainer("unscanned", func(c *InboxContainer) { c.Image = "unscanned:1" }),
		testContainer("web-twin", func(c *InboxContainer) { c.Image = "web:1" }),
	}
	items := criticalVulnerabilityItems(containers, scans, inboxNow)
	assert.Equal(t, []string{
		"risk:cve:node-a:web", "risk:cve:spoke-1:api", "risk:cve:node-a:nofix", "risk:cve:node-a:web-twin",
	}, keysOf(items), "one item per affected running container, remote ones included")

	web := itemWithKey(t, items, "risk:cve:node-a:web")
	assert.Equal(t, AttentionHigh, web.Severity)
	assert.Equal(t, "web runs an image with 4 critical vulnerabilities", web.Title)
	assert.Contains(t, web.Detail, "3 days ago")
	assert.Contains(t, web.Detail, "3 of them have a fixed version")
	assert.Equal(t, 4, web.Evidence["critical_vulnerabilities"])
	assert.Equal(t, 3, web.Evidence["with_a_fix"])
	assert.Equal(t, "CVE-1 (a 1 → 2); CVE-2 (b 1 → 2)", web.Evidence["examples"])
	assert.Equal(t, "web:1", web.Evidence["image"])
	assert.Equal(t, "container", web.SubjectKind)
	require.Len(t, web.Actions, 2)
	assert.Equal(t, "/scans", web.Actions[0].URL)

	assert.Equal(t, "api runs an image with 1 critical vulnerability", itemWithKey(t, items, "risk:cve:spoke-1:api").Title)
	assert.Contains(t, itemWithKey(t, items, "risk:cve:spoke-1:api").Detail, "All of them have a fixed version")
	assert.Contains(t, itemWithKey(t, items, "risk:cve:node-a:nofix").Detail, "None has a fixed version")
}

func TestScanFreshnessItems(t *testing.T) {
	day := 24 * time.Hour
	scans := map[string]scanSummary{
		"fresh:1":  {ID: 1, ScannedAt: inboxNow.Add(-13 * day)},
		"exact:1":  {ID: 7, ScannedAt: inboxNow.Add(-14 * day)},
		"edge:1":   {ID: 2, ScannedAt: inboxNow.Add(-14*day - time.Minute)},
		"old:1":    {ID: 3, ScannedAt: inboxNow.Add(-21 * day)},
		"failed:1": {ID: 4, ScannedAt: inboxNow.Add(-2 * day), Failed: true, FailError: "trivy exited 1"},
	}
	canScan := func(c InboxContainer) bool { return !c.Remote || c.NodeID == "scanning-spoke" }
	containers := []InboxContainer{
		testContainer("fresh", func(c *InboxContainer) { c.Image = "fresh:1" }),
		testContainer("exact", func(c *InboxContainer) { c.Image = "exact:1" }),
		testContainer("edge", func(c *InboxContainer) { c.Image = "edge:1" }),
		testContainer("old", func(c *InboxContainer) { c.Image = "old:1" }),
		testContainer("failed", func(c *InboxContainer) { c.Image = "failed:1" }),
		testContainer("never", func(c *InboxContainer) { c.Image = "never:1" }),
		testContainer("stopped", func(c *InboxContainer) { c.Image = "never:2"; c.State = stateExited }),
		testContainer("no-image", func(c *InboxContainer) { c.Image = "" }),
		testContainer("legacy-spoke", func(c *InboxContainer) {
			c.Image = "never:3"
			c.Remote, c.NodeID, c.Detailed = true, "old-spoke", false
		}),
		testContainer("modern-spoke", func(c *InboxContainer) {
			c.Image = "never:4"
			c.Remote, c.NodeID, c.Detailed = true, "scanning-spoke", false
		}),
	}
	items := scanFreshnessItems(containers, scans, inboxNow, canScan)
	assert.Equal(t, []string{
		"stale:scan:node-a:edge", "stale:scan:node-a:old", "stale:scan:node-a:failed", "stale:scan:node-a:never", "stale:scan:scanning-spoke:modern-spoke",
	}, keysOf(items), "a scan older than 14 days, a failed or missing one; spokes that cannot scan are not blamed")

	for _, it := range items {
		assert.Equal(t, AttentionLow, it.Severity, "stale things are low severity")
		assert.NotEmpty(t, it.Detail)
	}
	assert.Equal(t, "The image of old was last scanned 21 days ago", itemWithKey(t, items, "stale:scan:node-a:old").Title)
	assert.Equal(t, "never", itemWithKey(t, items, "stale:scan:node-a:never").Evidence["last_scan"])
	failed := itemWithKey(t, items, "stale:scan:node-a:failed")
	assert.Equal(t, "trivy exited 1", failed.Evidence["scan_error"])
	assert.Equal(t, "The last vulnerability scan of failed's image failed", failed.Title)
}

func TestScanDetectors_RunAgainstTheDatabase(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	seedScan(t, "web:1", trivyResult(testVuln{"CVE-1", "openssl", "1", "2", "CRITICAL"}), inboxNow.Add(-20*24*time.Hour))
	containers := []InboxContainer{
		testContainer("web", func(c *InboxContainer) { c.Image = "web:1" }),
		testContainer("db", func(c *InboxContainer) { c.Image = "db:1" }),
	}

	cves, err := runCriticalVulnerabilities(context.Background(), testEnv(containers, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{"risk:cve:node-a:web"}, keysOf(cves))

	stale, err := runScanFreshness(context.Background(), testEnv(containers, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{"stale:scan:node-a:web", "stale:scan:node-a:db"}, keysOf(stale), "an old scan and a missing one")

	// Remote containers only count when their spoke can scan.
	inboxSpokeSupports = func(node, capability string) bool { return false }
	remote := []InboxContainer{testContainer("api", func(c *InboxContainer) { c.Image = "api:1"; c.Remote, c.NodeID, c.Detailed = true, "spoke-1", false })}
	stale, err = runScanFreshness(context.Background(), testEnv(remote, nil))
	require.NoError(t, err)
	assert.Empty(t, stale)
	inboxSpokeSupports = func(node, capability string) bool { return capability == "scan" }
	stale, err = runScanFreshness(context.Background(), testEnv(remote, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{"stale:scan:spoke-1:api"}, keysOf(stale))

	// Docker trouble returns what could be seen, with the error.
	cves, err = runCriticalVulnerabilities(context.Background(), testEnv(containers, errDockerUnavailable))
	assert.ErrorIs(t, err, errDockerUnavailable)
	assert.Len(t, cves, 1)
}

func TestScanDetectors_ADatabaseErrorIsAFailedRun(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	require.NoError(t, db.GormDB.Migrator().DropTable(&db.ImageScanResult{}))
	containers := []InboxContainer{testContainer("web", func(c *InboxContainer) { c.Image = "web:1" })}

	items, err := runCriticalVulnerabilities(context.Background(), testEnv(containers, nil))
	require.Error(t, err)
	assert.Empty(t, items)
	items, err = runScanFreshness(context.Background(), testEnv(containers, nil))
	require.Error(t, err, "without scan data the detector must not claim every image is unscanned")
	assert.Empty(t, items)
}

func TestScanLifecycleThroughTheFramework(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	d := withDetectorDefaults(Detector{Name: "critical-vulnerabilities", Kind: "cve", Run: runCriticalVulnerabilities})
	containers := []InboxContainer{testContainer("web", func(c *InboxContainer) { c.Image = "web:1" })}

	seedScan(t, "web:1", trivyResult(testVuln{"CVE-1", "openssl", "1", "2", "CRITICAL"}), inboxNow.Add(-time.Hour))
	require.NoError(t, executeDetector(context.Background(), d, testEnv(containers, nil)))
	assert.Equal(t, AttentionOpen, itemStatus(t, "risk:cve:node-a:web"))

	// The image is patched and rescanned: the item closes by itself.
	seedScan(t, "web:1", trivyResult(), inboxNow)
	require.NoError(t, executeDetector(context.Background(), d, testEnv(containers, nil)))
	assert.Equal(t, AttentionResolved, itemStatus(t, "risk:cve:node-a:web"))
}
