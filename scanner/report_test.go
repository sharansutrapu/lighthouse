package scanner

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return string(b)
}

func TestParseReport(t *testing.T) {
	t.Run("trivy report", func(t *testing.T) {
		rep, err := ParseReport(loadFixture(t, "report_before.json"))
		require.NoError(t, err)
		assert.Empty(t, rep.Error)
		require.Len(t, rep.Findings, 6, "every listed finding, a target without any is fine")
		f := rep.Findings[0]
		assert.Equal(t, "CVE-2023-4911", f.VulnerabilityID)
		assert.Equal(t, "libc6", f.PkgName)
		assert.Equal(t, "HIGH", f.Severity)
		assert.True(t, f.FixAvailable())
		assert.Equal(t, "registry.example.com/shop/api:1.4.0 (debian 12.2)", f.Target)
		assert.False(t, rep.Findings[1].FixAvailable(), "no fixed version means no fix")
		assert.Equal(t, "UNKNOWN", rep.Findings[3].Severity, "unrecognised severities are normalised, like Trivy does")
	})
	t.Run("failure marker", func(t *testing.T) {
		rep, err := ParseReport(`{"Error":"trivy scan failed: boom"}`)
		require.NoError(t, err)
		assert.Equal(t, "trivy scan failed: boom", rep.Error)
		assert.Empty(t, rep.Findings)
	})
	t.Run("empty and minimal results", func(t *testing.T) {
		for _, in := range []string{"", "  ", "{}", `{"Results":[]}`, `{"Results":[{"Target":"x"}]}`} {
			rep, err := ParseReport(in)
			require.NoError(t, err, in)
			assert.Empty(t, rep.Findings)
			assert.Empty(t, rep.Error)
		}
	})
	t.Run("malformed", func(t *testing.T) {
		for _, in := range []string{"{ bad", "[1,2]", `{"Results":"x"}`} {
			_, err := ParseReport(in)
			assert.Error(t, err, in)
		}
	})
}

func TestDiffFindings_Golden(t *testing.T) {
	before, err := ParseReport(loadFixture(t, "report_before.json"))
	require.NoError(t, err)
	after, err := ParseReport(loadFixture(t, "report_after.json"))
	require.NoError(t, err)

	got, err := json.Marshal(DiffFindings(before.Findings, after.Findings))
	require.NoError(t, err)
	assert.JSONEq(t, loadFixture(t, "diff_before_after.golden.json"), string(got))
}

func TestDiffFindings_Properties(t *testing.T) {
	a := Finding{VulnerabilityID: "CVE-1", PkgName: "p", InstalledVersion: "1", Severity: "HIGH"}
	b := Finding{VulnerabilityID: "CVE-2", PkgName: "p", InstalledVersion: "1", Severity: "LOW"}
	bNewVersion := Finding{VulnerabilityID: "CVE-2", PkgName: "p", InstalledVersion: "2", Severity: "LOW"}

	t.Run("identical scans have nothing new or fixed", func(t *testing.T) {
		d := DiffFindings([]Finding{a, b}, []Finding{b, a})
		assert.Empty(t, d.New)
		assert.Empty(t, d.Fixed)
		assert.Len(t, d.Unchanged, 2)
	})
	t.Run("a different installed version is a different finding", func(t *testing.T) {
		d := DiffFindings([]Finding{b}, []Finding{bNewVersion})
		assert.Equal(t, []Finding{bNewVersion}, d.New)
		assert.Equal(t, []Finding{b}, d.Fixed)
		assert.Empty(t, d.Unchanged)
	})
	t.Run("empty sides", func(t *testing.T) {
		d := DiffFindings(nil, []Finding{a})
		assert.Equal(t, []Finding{a}, d.New)
		d = DiffFindings([]Finding{a}, nil)
		assert.Equal(t, []Finding{a}, d.Fixed)
		d = DiffFindings(nil, nil)
		assert.NotNil(t, d.New, "empty lists marshal as [] rather than null")
		assert.NotNil(t, d.Fixed)
		assert.NotNil(t, d.Unchanged)
	})
	t.Run("a finding repeated across targets counts once", func(t *testing.T) {
		dup := a
		dup.Target = "other"
		d := DiffFindings(nil, []Finding{a, dup})
		assert.Len(t, d.New, 1)
	})
}

func TestCountFindings(t *testing.T) {
	c := CountFindings([]Finding{
		{Severity: "CRITICAL", FixedVersion: "1"},
		{Severity: "high"},
		{Severity: "HIGH", FixedVersion: "2"},
		{Severity: "MEDIUM"},
		{Severity: "LOW"},
		{Severity: "nonsense"},
	})
	assert.Equal(t, Counts{Critical: 1, High: 2, Medium: 1, Low: 1, Unknown: 1, Total: 6, Fixable: 2}, c)
}

func TestSeverityRankAndSort(t *testing.T) {
	assert.Greater(t, SeverityRank("CRITICAL"), SeverityRank("high"))
	assert.Greater(t, SeverityRank("HIGH"), SeverityRank("MEDIUM"))
	assert.Greater(t, SeverityRank("MEDIUM"), SeverityRank("LOW"))
	assert.Greater(t, SeverityRank("LOW"), SeverityRank("UNKNOWN"))
	assert.Equal(t, SeverityRank("UNKNOWN"), SeverityRank("garbage"))

	fs := []Finding{
		{VulnerabilityID: "B", Severity: "LOW"},
		{VulnerabilityID: "A", Severity: "LOW"},
		{VulnerabilityID: "Z", Severity: "CRITICAL"},
	}
	SortFindings(fs)
	assert.Equal(t, []string{"Z", "A", "B"}, []string{fs[0].VulnerabilityID, fs[1].VulnerabilityID, fs[2].VulnerabilityID})
}

func TestImageReferenceHelpers(t *testing.T) {
	assert.Equal(t, "docker.io/library/alpine:latest", CanonicalRef("alpine"))
	assert.Equal(t, "docker.io/library/alpine:latest", CanonicalRef("docker.io/library/alpine:latest"))
	assert.Equal(t, "ghcr.io/org/app:1.0", CanonicalRef("ghcr.io/org/app:1.0"))
	assert.Equal(t, "Not A Ref", CanonicalRef(" Not A Ref "), "values that are not references are only trimmed")

	assert.True(t, SameImage("alpine", "alpine:latest"))
	assert.True(t, SameImage("alpine:latest", "docker.io/library/alpine:latest"))
	assert.False(t, SameImage("alpine:3.19", "alpine:latest"))
	assert.False(t, SameImage("", ""))

	variants := RefVariants("alpine")
	assert.Contains(t, variants, "alpine")
	assert.Contains(t, variants, "docker.io/library/alpine:latest")
	assert.Contains(t, variants, "alpine:latest")
	assert.Nil(t, RefVariants("  "))
}
