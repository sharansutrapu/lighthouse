package scanner

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildOpenVEX(t *testing.T) {
	team := uint(4)
	created := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	rows := []VulnSuppression{
		{VulnID: "CVE-2023-4911", Scope: ScopeImage, Image: CanonicalRef("nginx:1.27"), Reason: "not reachable", Owner: "alice", CreatedAt: created},
		{VulnID: "GO-2026-5932", Scope: ScopeGlobal, Reason: "false positive", CreatedAt: created},
		{VulnID: "CVE-2024-1", Scope: ScopeTeam, TeamID: &team, Reason: "team accepted", CreatedAt: created},
	}
	now := time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC)
	doc := BuildOpenVEX(rows, "LightHouse", now)

	assert.Equal(t, "https://openvex.dev/ns/v0.2.0", doc.Context)
	assert.True(t, strings.HasPrefix(doc.ID, "urn:lighthouse:vex:"))
	assert.Equal(t, "LightHouse", doc.Author)
	assert.Equal(t, "2026-12-07T08:00:00Z", doc.Timestamp)
	assert.Equal(t, 1, doc.Version)
	require.Len(t, doc.Statements, 3)

	s := doc.Statements[0]
	assert.Equal(t, "CVE-2023-4911", s.VEXVulnID())
	assert.Equal(t, "not_affected", s.Status)
	assert.Equal(t, "not reachable (owner: alice)", s.ImpactStatement, "not_affected needs a justification or an impact statement")
	assert.Equal(t, "2026-12-01T10:00:00Z", s.Timestamp)
	require.Len(t, s.Products, 1)
	assert.Equal(t, "pkg:oci/nginx?repository_url=docker.io%2Flibrary%2Fnginx&tag=1.27", s.Products[0].ID)
	assert.Equal(t, "urn:lighthouse:scope:global", doc.Statements[1].Products[0].ID)
	assert.Equal(t, "urn:lighthouse:scope:team:4", doc.Statements[2].Products[0].ID)

	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	parsed, err := ParseOpenVEX(raw)
	require.NoError(t, err, "what is exported can be read back")
	assert.Len(t, parsed.Statements, 3)

	empty := BuildOpenVEX(nil, "LightHouse", now)
	b, _ := json.Marshal(empty)
	assert.Contains(t, string(b), `"statements":[]`, "an empty list is [] not null")
}

func TestImagePURLAndBack(t *testing.T) {
	for _, ref := range []string{
		"nginx:1.27",
		"ghcr.io/org/app:2.0",
		"registry.local:5000/team/app:latest",
		"alpine@sha256:" + strings.Repeat("a", 64),
	} {
		purl := ImagePURL(CanonicalRef(ref))
		assert.True(t, strings.HasPrefix(purl, "pkg:oci/"), purl)
		back, ok := ImageRefFromProduct(purl)
		require.True(t, ok, purl)
		assert.Equal(t, CanonicalRef(ref), back, "round trip for %s via %s", ref, purl)
	}
}

func TestImageRefFromProduct(t *testing.T) {
	tests := []struct {
		id   string
		want string
		ok   bool
	}{
		{"nginx:1.27", "docker.io/library/nginx:1.27", true},
		{"nginx", "docker.io/library/nginx:latest", true},
		{"ghcr.io/org/app:2.0", "ghcr.io/org/app:2.0", true},
		{"pkg:oci/nginx?repository_url=docker.io%2Flibrary%2Fnginx&tag=1.27", "docker.io/library/nginx:1.27", true},
		{"pkg:oci/nginx?repository_url=docker.io%2Flibrary%2Fnginx", "docker.io/library/nginx:latest", true},
		{"pkg:oci/nginx@sha256%3A" + strings.Repeat("b", 64), "docker.io/library/nginx@sha256:" + strings.Repeat("b", 64), true},
		{"pkg:oci/redis", "docker.io/library/redis:latest", true},
		{"pkg:npm/lodash@4.17.21", "", false},
		{"urn:lighthouse:scope:global", "", false},
		{"", "", false},
		{"--server=http://evil", "", false},
		{"nginx; rm -rf /", "", false},
		{"pkg:oci/x?repository_url=--privileged", "", false},
		{"pkg:oci/%zz", "", false},
		{"pkg:oci/x?%zz", "", false},
	}
	for _, tc := range tests {
		got, ok := ImageRefFromProduct(tc.id)
		assert.Equal(t, tc.ok, ok, tc.id)
		assert.Equal(t, tc.want, got, tc.id)
	}
}

func TestParseOpenVEX(t *testing.T) {
	t.Run("object and string vulnerability forms", func(t *testing.T) {
		doc, err := ParseOpenVEX([]byte(`{
		  "@context": "https://openvex.dev/ns/v0.2.0", "@id": "x", "author": "a", "timestamp": "2026-12-01T00:00:00Z", "version": 1,
		  "statements": [
		    {"vulnerability": {"name": "CVE-2023-1"}, "products": [{"@id": "nginx:1.27"}], "status": "not_affected", "justification": "component_not_present"},
		    {"vulnerability": "CVE-2023-2", "products": [{"@id": "nginx:1.27"}], "status": "fixed"},
		    {"vulnerability": {"@id": "https://nvd.nist.gov/vuln/detail/CVE-2023-3"}, "products": [], "status": "affected"},
		    {"vulnerability": {"name": "CVE-2023-4"}, "products": [], "status": "under_investigation"}
		  ]}`))
		require.NoError(t, err)
		require.Len(t, doc.Statements, 4)
		assert.Equal(t, "CVE-2023-1", doc.Statements[0].VEXVulnID())
		assert.Equal(t, "CVE-2023-2", doc.Statements[1].VEXVulnID())
		assert.Equal(t, "https://nvd.nist.gov/vuln/detail/CVE-2023-3", doc.Statements[2].VEXVulnID())
		assert.True(t, doc.Statements[0].SuppressesVulnerability())
		assert.True(t, doc.Statements[1].SuppressesVulnerability())
		assert.False(t, doc.Statements[2].SuppressesVulnerability(), "affected is not a suppression")
		assert.False(t, doc.Statements[3].SuppressesVulnerability())
	})
	t.Run("rejects what is not OpenVEX", func(t *testing.T) {
		for name, in := range map[string]string{
			"not json":        "{ nope",
			"no context":      `{"statements":[]}`,
			"other context":   `{"@context":"https://example.com/other","statements":[]}`,
			"vuln wrong type": `{"@context":"https://openvex.dev/ns/v0.2.0","statements":[{"vulnerability":5}]}`,
			"empty":           ``,
		} {
			_, err := ParseOpenVEX([]byte(in))
			assert.Error(t, err, name)
		}
	})
	t.Run("size limits", func(t *testing.T) {
		stmts := strings.Repeat(`{"vulnerability":{"name":"CVE-2023-1"},"products":[],"status":"fixed"},`, maxVEXStatements+1)
		_, err := ParseOpenVEX([]byte(`{"@context":"https://openvex.dev/ns/v0.2.0","statements":[` + strings.TrimSuffix(stmts, ",") + `]}`))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "at most")

		products := strings.TrimSuffix(strings.Repeat(`{"@id":"a"},`, maxVEXProducts+1), ",")
		_, err = ParseOpenVEX([]byte(`{"@context":"https://openvex.dev/ns/v0.2.0","statements":[{"vulnerability":{"name":"CVE-1"},"products":[` + products + `],"status":"fixed"}]}`))
		require.Error(t, err)
	})
}
