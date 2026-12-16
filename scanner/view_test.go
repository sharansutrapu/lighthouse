package scanner

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"lighthouse/db"
)

const viewReport = `{
  "SchemaVersion": 2,
  "ArtifactName": "registry.example.com/shop/api:1.4.0",
  "Metadata": {"OS": {"Family": "debian", "Name": "12.2"}},
  "Results": [
    {
      "Target": "debian",
      "Class": "os-pkgs",
      "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2023-4911", "PkgName": "libc6", "InstalledVersion": "2.36-9", "FixedVersion": "2.36-9+deb12u3", "Severity": "HIGH",
         "Description": "x <b>&</b> y", "CVSS": {"nvd": {"V3Score": 7.8, "V2Score": 1e2}}, "Big": 12345678901234567890},
        {"VulnerabilityID": "CVE-2023-5678", "PkgName": "openssl", "InstalledVersion": "3.0.11", "Severity": "MEDIUM"},
        {"VulnerabilityID": "GO-2026-5932", "PkgName": "golang.org/x/crypto", "InstalledVersion": "v0.17.0", "FixedVersion": "v0.18.0", "Severity": "CRITICAL"}
      ]
    },
    {
      "Target": "app/package-lock.json",
      "Class": "lang-pkgs",
      "Vulnerabilities": [
        {"VulnerabilityID": "GO-2026-5932", "PkgName": "other", "InstalledVersion": "1", "Severity": "CRITICAL"}
      ]
    },
    {"Target": "no-vulns", "Class": "lang-pkgs"}
  ]
}`

func inForce(rows ...VulnSuppression) *SuppressionSet {
	return NewSuppressionSet(rows, time.Now())
}

func future(d time.Duration) time.Time { return time.Now().Add(d) }

func idsIn(t *testing.T, result string) []string {
	t.Helper()
	rep, err := ParseReport(result)
	require.NoError(t, err)
	var ids []string
	for _, f := range rep.Findings {
		ids = append(ids, f.VulnerabilityID+"/"+f.PkgName)
	}
	return ids
}

func TestBuildView_NothingToDoReturnsTheStoredTextUnchanged(t *testing.T) {
	v, err := BuildView(viewReport, ViewOptions{Image: "x"})
	require.NoError(t, err)
	assert.Equal(t, viewReport, v.Result)
	assert.Empty(t, v.Suppressed)

	v, err = BuildView(viewReport, ViewOptions{Image: "x", Suppressions: inForce(VulnSuppression{VulnID: "CVE-1999-0001", Scope: ScopeGlobal, ExpiresAt: future(time.Hour)})})
	require.NoError(t, err)
	assert.Equal(t, viewReport, v.Result, "a suppression that matches nothing changes nothing")
}

func TestBuildView_HidesSuppressedFindingsAndCountsThem(t *testing.T) {
	global := VulnSuppression{ID: 7, VulnID: "go-2026-5932", Scope: ScopeGlobal, Reason: "false positive", Owner: "sec", ExpiresAt: future(24 * time.Hour)}
	v, err := BuildView(viewReport, ViewOptions{Image: "registry.example.com/shop/api:1.4.0", Suppressions: inForce(global)})
	require.NoError(t, err)

	assert.Equal(t, []string{"CVE-2023-4911/libc6", "CVE-2023-5678/openssl"}, idsIn(t, v.Result))
	require.Len(t, v.Suppressed, 2, "the same ID in two targets: both are listed")
	assert.Equal(t, "GO-2026-5932", v.Suppressed[0].VulnerabilityID)
	assert.Equal(t, SuppressionInfo{ID: 7, Scope: ScopeGlobal, Reason: "false positive", Owner: "sec", ExpiresAt: global.ExpiresAt}, v.Suppressed[0].Suppression)
	assert.Equal(t, Counts{High: 1, Medium: 1, Total: 2, Fixable: 1}, v.Counts, "counts describe what is shown")

	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(v.Result), &doc))
	results := doc["Results"].([]interface{})
	assert.NotContains(t, results[1], "Vulnerabilities", "a target left without findings loses the key instead of showing an empty list")
	assert.Equal(t, "debian", doc["Metadata"].(map[string]interface{})["OS"].(map[string]interface{})["Family"], "unrelated fields survive")
}

func TestBuildView_KeepsTheOriginalFieldsExactly(t *testing.T) {
	g := VulnSuppression{VulnID: "GO-2026-5932", Scope: ScopeGlobal, ExpiresAt: future(time.Hour)}
	v, err := BuildView(viewReport, ViewOptions{Suppressions: inForce(g)})
	require.NoError(t, err)
	assert.Contains(t, v.Result, `"Big":12345678901234567890`, "numbers are not rounded through float64")
	assert.Contains(t, v.Result, `"V3Score":7.8`)
	assert.Contains(t, v.Result, `"Description":"x <b>&</b> y"`, "text is not HTML-escaped on the way out")
}

func TestBuildView_IncludeSuppressedFlagsInsteadOfHiding(t *testing.T) {
	g := VulnSuppression{ID: 3, VulnID: "GO-2026-5932", Scope: ScopeGlobal, Reason: "accepted", ExpiresAt: future(time.Hour)}
	v, err := BuildView(viewReport, ViewOptions{Suppressions: inForce(g), IncludeSuppressed: true})
	require.NoError(t, err)
	assert.Len(t, idsIn(t, v.Result), 4, "everything is still listed")
	assert.Len(t, v.Suppressed, 2)

	var doc struct {
		Results []struct {
			Vulnerabilities []map[string]interface{}
		}
	}
	require.NoError(t, json.Unmarshal([]byte(v.Result), &doc))
	flagged := 0
	for _, r := range doc.Results {
		for _, vuln := range r.Vulnerabilities {
			if vuln["suppressed"] == true {
				flagged++
				assert.Equal(t, "accepted", vuln["suppression"].(map[string]interface{})["reason"])
			} else {
				assert.NotContains(t, vuln, "suppressed")
			}
		}
	}
	assert.Equal(t, 2, flagged)
}

func TestSuppressionScopes(t *testing.T) {
	team := uint(5)
	image := VulnSuppression{ID: 1, VulnID: "CVE-1", Scope: ScopeImage, Image: CanonicalRef("nginx:1.27"), ExpiresAt: future(time.Hour)}
	teamS := VulnSuppression{ID: 2, VulnID: "CVE-2", Scope: ScopeTeam, TeamID: &team, ExpiresAt: future(time.Hour)}
	global := VulnSuppression{ID: 3, VulnID: "CVE-3", Scope: ScopeGlobal, ExpiresAt: future(time.Hour)}
	set := inForce(image, teamS, global)

	tests := []struct {
		name        string
		vuln, image string
		team        uint
		wantID      uint
	}{
		{"image scope matches that image", "CVE-1", "nginx:1.27", 0, 1},
		{"image scope matches every spelling of the reference", "CVE-1", "docker.io/library/nginx:1.27", 0, 1},
		{"image scope does not leak to another tag", "CVE-1", "nginx:1.28", 0, 0},
		{"image scope does not leak to another image", "CVE-1", "redis:7", 0, 0},
		{"team scope applies to its team", "CVE-2", "anything", 5, 2},
		{"team scope ignores other teams", "CVE-2", "anything", 6, 0},
		{"team scope ignores the no-viewer case (gates, alerts)", "CVE-2", "anything", 0, 0},
		{"global applies everywhere", "CVE-3", "anything", 0, 3},
		{"IDs compare case-insensitively", "cve-3", "anything", 0, 3},
		{"an ID with no suppression", "CVE-4", "nginx:1.27", 5, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := set.Match(tc.vuln, tc.image, tc.team)
			if tc.wantID == 0 {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tc.wantID, got.ID)
		})
	}

	t.Run("the most specific suppression wins", func(t *testing.T) {
		set := inForce(
			VulnSuppression{ID: 10, VulnID: "CVE-9", Scope: ScopeGlobal, ExpiresAt: future(time.Hour)},
			VulnSuppression{ID: 11, VulnID: "CVE-9", Scope: ScopeTeam, TeamID: &team, ExpiresAt: future(time.Hour)},
			VulnSuppression{ID: 12, VulnID: "CVE-9", Scope: ScopeImage, Image: CanonicalRef("nginx"), ExpiresAt: future(time.Hour)},
		)
		assert.EqualValues(t, 12, set.Match("CVE-9", "nginx", 5).ID)
		assert.EqualValues(t, 11, set.Match("CVE-9", "redis", 5).ID)
		assert.EqualValues(t, 10, set.Match("CVE-9", "redis", 0).ID)
	})
	t.Run("an unknown scope never matches", func(t *testing.T) {
		set := inForce(VulnSuppression{ID: 1, VulnID: "CVE-1", Scope: "everyone", ExpiresAt: future(time.Hour)})
		assert.Nil(t, set.Match("CVE-1", "x", 1))
	})
	t.Run("a nil set matches nothing", func(t *testing.T) {
		var s *SuppressionSet
		assert.Nil(t, s.Match("CVE-1", "x", 0))
		assert.False(t, s.Any())
	})
}

func TestSuppressionExpiryNeedsNoCleanup(t *testing.T) {
	setupTestDB(t)
	now := time.Now()
	require.NoError(t, db.GormDB.Create(&VulnSuppression{VulnID: "CVE-1", Scope: ScopeGlobal, Reason: "r", ExpiresAt: now.Add(time.Hour)}).Error)
	require.NoError(t, db.GormDB.Create(&VulnSuppression{VulnID: "CVE-2", Scope: ScopeGlobal, Reason: "r", ExpiresAt: now.Add(-time.Second)}).Error)
	require.NoError(t, db.GormDB.Create(&VulnSuppression{VulnID: "CVE-3", Scope: ScopeGlobal, Reason: "r", ExpiresAt: now}).Error)

	set, err := LoadSuppressions(now)
	require.NoError(t, err)
	assert.NotNil(t, set.Match("CVE-1", "x", 0))
	assert.Nil(t, set.Match("CVE-2", "x", 0), "expired a second ago")
	assert.Nil(t, set.Match("CVE-3", "x", 0), "expiring exactly now is expired")

	later, err := LoadSuppressions(now.Add(2 * time.Hour))
	require.NoError(t, err)
	assert.False(t, later.Any(), "two hours on, nothing is in force any more")

	view, err := BuildView(viewReport, ViewOptions{Suppressions: later})
	require.NoError(t, err)
	assert.Equal(t, viewReport, view.Result)
}

func TestBuildView_FixableOnly(t *testing.T) {
	v, err := BuildView(viewReport, ViewOptions{FixableOnly: true})
	require.NoError(t, err)
	assert.Equal(t, []string{"CVE-2023-4911/libc6", "GO-2026-5932/golang.org/x/crypto"}, idsIn(t, v.Result))
	assert.Equal(t, 2, v.Counts.Total)
	assert.Empty(t, v.Suppressed, "findings dropped by the filter are not 'suppressed'")
}

func TestBuildView_Enrichment(t *testing.T) {
	intel := map[string]Intel{
		"CVE-2023-4911": {EPSS: 0.84123, Percentile: 0.99, KEV: true},
	}
	v, err := BuildView(viewReport, ViewOptions{Enrich: true, Intel: intel})
	require.NoError(t, err)

	var doc struct {
		Results []struct {
			Vulnerabilities []map[string]interface{}
		}
	}
	require.NoError(t, json.Unmarshal([]byte(v.Result), &doc))
	byID := map[string]map[string]interface{}{}
	for _, r := range doc.Results {
		for _, vuln := range r.Vulnerabilities {
			byID[vuln["VulnerabilityID"].(string)+"/"+vuln["PkgName"].(string)] = vuln
		}
	}

	libc := byID["CVE-2023-4911/libc6"]
	assert.Equal(t, true, libc["kev"])
	assert.InDelta(t, 0.84123, libc["epss"], 1e-9)
	assert.InDelta(t, 0.99, libc["epss_percentile"], 1e-9)
	assert.Equal(t, true, libc["fix_available"])
	assert.EqualValues(t, Priority("HIGH", true, 0.84123, true), libc["priority"])
	assert.Equal(t, "urgent", libc["priority_band"])

	openssl := byID["CVE-2023-5678/openssl"]
	assert.Equal(t, false, openssl["kev"])
	assert.Nil(t, openssl["epss"], "no data is null, not zero")
	assert.Nil(t, openssl["epss_percentile"])
	assert.Equal(t, false, openssl["fix_available"])
	assert.EqualValues(t, 15, openssl["priority"])

	goVuln := byID["GO-2026-5932/golang.org/x/crypto"]
	assert.Nil(t, goVuln["epss"], "advisory IDs other than CVEs have no EPSS data")
	assert.EqualValues(t, 50, goVuln["priority"])
}

func TestBuildView_EnrichmentCombinesWithSuppression(t *testing.T) {
	g := VulnSuppression{ID: 1, VulnID: "CVE-2023-5678", Scope: ScopeGlobal, Reason: "r", ExpiresAt: future(time.Hour)}
	v, err := BuildView(viewReport, ViewOptions{Enrich: true, Suppressions: inForce(g), FixableOnly: true})
	require.NoError(t, err)
	assert.Equal(t, []string{"CVE-2023-4911/libc6", "GO-2026-5932/golang.org/x/crypto"}, idsIn(t, v.Result))
	assert.Contains(t, v.Result, `"fix_available":true`)
}

func TestBuildView_EdgeCases(t *testing.T) {
	t.Run("a failure marker passes through", func(t *testing.T) {
		raw := `{"Error":"trivy scan failed: boom"}`
		v, err := BuildView(raw, ViewOptions{Enrich: true})
		require.NoError(t, err)
		assert.Equal(t, raw, v.Result)
		assert.Equal(t, "trivy scan failed: boom", v.Error)
	})
	t.Run("empty and minimal results", func(t *testing.T) {
		for _, raw := range []string{"", "  ", "{}", `{"Results":[]}`, `{"Results":null}`} {
			v, err := BuildView(raw, ViewOptions{Enrich: true, FixableOnly: true})
			require.NoError(t, err, raw)
			assert.Empty(t, v.Suppressed)
			assert.Zero(t, v.Counts.Total)
		}
	})
	t.Run("malformed JSON is an error", func(t *testing.T) {
		_, err := BuildView(`{ nope`, ViewOptions{Count: true})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unreadable scan result")

		v, err := BuildView(`{ nope`, ViewOptions{})
		require.NoError(t, err, "a report nothing applies to is returned as stored, unparsed")
		assert.Equal(t, `{ nope`, v.Result)
	})
	t.Run("entries that are not objects are kept as they are", func(t *testing.T) {
		raw := `{"Results":[{"Target":"t","Vulnerabilities":["odd",{"VulnerabilityID":"CVE-1","Severity":"LOW"}]}]}`
		v, err := BuildView(raw, ViewOptions{Enrich: true})
		require.NoError(t, err)
		assert.Contains(t, v.Result, `"odd"`)
		assert.Equal(t, 1, v.Counts.Total)
	})
	t.Run("the server's enrichment overrides fields the report already carries", func(t *testing.T) {
		raw := `{"Results":[{"Target":"t","Vulnerabilities":[{"VulnerabilityID":"CVE-1","Severity":"LOW","suppressed":false,"kev":"x"}]}]}`
		v, err := BuildView(raw, ViewOptions{Enrich: true})
		require.NoError(t, err)
		assert.Contains(t, v.Result, `"kev":false`, "the server's enrichment overrides whatever the report claimed")
		assert.False(t, strings.Contains(v.Result, `"kev":"x"`))
	})
}
