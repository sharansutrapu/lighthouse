package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"lighthouse/db"
)

func TestClip_NeverSplitsAMultiByteCharacter(t *testing.T) {
	assert.Equal(t, "abc", clip("abc", 5))
	assert.Equal(t, "ab", clip("abcd", 2))
	got := clip("aé", 2) // é is two bytes; cutting at 2 would split it
	assert.Equal(t, "a", got)
	assert.True(t, utf8.ValidString(got))
	assert.Equal(t, "aé…", truncateText("aéz", 3))
}

func TestParseCycloneDX_Fixture(t *testing.T) {
	pkgs, truncated, err := ParseCycloneDX([]byte(loadFixture(t, "cyclonedx_sample.json")))
	require.NoError(t, err)
	assert.False(t, truncated)

	got := map[string]PackageInfo{}
	for _, p := range pkgs {
		got[p.Name+"@"+p.Version] = p
	}
	assert.Len(t, pkgs, 9, "duplicates, file entries, lock-file placeholders and nameless components are not packages")

	assert.Equal(t, "operating-system", got["debian@12.2"].Type)
	assert.Equal(t, "deb", got["libc6@2.36-9"].Type)
	assert.Equal(t, "npm", got["@babel/core@7.23.0"].Type, "scoped npm names keep their scope")
	assert.Equal(t, "pkg:npm/%40babel/core@7.23.0", got["@babel/core@7.23.0"].PURL)
	assert.Contains(t, got, "org.apache.logging.log4j:log4j-core@2.14.1", "Maven packages are group:artifact")
	assert.Contains(t, got, "golang.org/x/crypto@v0.17.0", "Go modules carry their full path")
	assert.Contains(t, got, "openssl@3.0.11-1~deb12u2", "a Debian name is the plain package name")
	assert.Contains(t, got, "child@2.0", "nested components are included")
	assert.NotContains(t, got, "app/package-lock.json@")
}

func TestParseCycloneDX_Errors(t *testing.T) {
	for name, in := range map[string]string{
		"not json":     "{ nope",
		"other format": `{"bomFormat":"SPDX","components":[]}`,
		"no bomFormat": `{"components":[]}`,
		"empty":        ``,
		"wrong shape":  `{"bomFormat":"CycloneDX","components":"x"}`,
		"array":        `[]`,
	} {
		_, _, err := ParseCycloneDX([]byte(in))
		assert.Error(t, err, name)
	}
	pkgs, _, err := ParseCycloneDX([]byte(`{"bomFormat":"CycloneDX"}`))
	require.NoError(t, err)
	assert.Empty(t, pkgs, "an image without packages is a valid SBOM")
}

func TestParseCycloneDX_IsBounded(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"bomFormat":"CycloneDX","components":[`)
	for i := 0; i < maxSBOMPackagesPerImage+25; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"type":"library","name":"pkg%d","version":"1"}`, i)
	}
	sb.WriteString(`]}`)
	pkgs, truncated, err := ParseCycloneDX([]byte(sb.String()))
	require.NoError(t, err)
	assert.True(t, truncated)
	assert.Len(t, pkgs, maxSBOMPackagesPerImage)

	// A pathologically deep nesting is cut off instead of recursing forever.
	var nest func(i int) string
	nest = func(i int) string {
		if i == 50 {
			return ""
		}
		return fmt.Sprintf(`{"type":"library","name":"n%d","version":"1","components":[%s]}`, i, nest(i+1))
	}
	pkgs, _, err = ParseCycloneDX([]byte(`{"bomFormat":"CycloneDX","components":[` + nest(0) + `]}`))
	require.NoError(t, err)
	assert.Len(t, pkgs, maxCycloneDXDepth+1)
}

func TestParsePURL(t *testing.T) {
	tests := []struct {
		purl                   string
		typ, ns, name, version string
		ok                     bool
		wantName               string
	}{
		{"pkg:deb/debian/libc6@2.36-9?arch=amd64#sub", "deb", "debian", "libc6", "2.36-9", true, "libc6"},
		{"pkg:npm/%40babel/core@7.23.0", "npm", "@babel", "core", "7.23.0", true, "@babel/core"},
		{"pkg:maven/org.apache/commons-lang3@3.12.0", "maven", "org.apache", "commons-lang3", "3.12.0", true, "org.apache:commons-lang3"},
		{"pkg:golang/github.com/gin-gonic/gin@v1.9.1", "golang", "github.com/gin-gonic", "gin", "v1.9.1", true, "github.com/gin-gonic/gin"},
		{"pkg:pypi/requests@2.31.0", "pypi", "", "requests", "2.31.0", true, "requests"},
		{"pkg:PyPI/Requests", "pypi", "", "Requests", "", true, "Requests"},
		{"pkg:apk/alpine/musl@1.2.4-r2?arch=x86_64", "apk", "alpine", "musl", "1.2.4-r2", true, "musl"},
		{"pkg:cargo/serde", "cargo", "", "serde", "", true, "serde"},
		{"pkg:oci/image@sha256%3Aabc", "oci", "", "image", "sha256:abc", true, "image"},
		{"not-a-purl", "", "", "", "", false, ""},
		{"pkg:", "", "", "", "", false, ""},
		{"pkg:deb", "", "", "", "", false, ""},
		{"", "", "", "", "", false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.purl, func(t *testing.T) {
			typ, ns, name, version, ok := parsePURL(tc.purl)
			assert.Equal(t, tc.ok, ok)
			if !tc.ok {
				return
			}
			assert.Equal(t, tc.typ, typ)
			assert.Equal(t, tc.ns, ns)
			assert.Equal(t, tc.name, name)
			assert.Equal(t, tc.version, version)
			assert.Equal(t, tc.wantName, purlPackageName(typ, ns, name))
		})
	}
	assert.Equal(t, "%zz", unescape("%zz"), "an invalid escape is left alone")
}

func storeFixtureSBOM(t *testing.T, ref, digest string) {
	t.Helper()
	pkgs, _, err := ParseCycloneDX([]byte(loadFixture(t, "cyclonedx_sample.json")))
	require.NoError(t, err)
	require.NoError(t, StoreSBOM(ref, digest, pkgs, false, time.Now()))
}

func TestStoreAndSearchSBOM(t *testing.T) {
	setupTestDB(t)
	storeFixtureSBOM(t, "registry.example.com/shop/api:1.4.0", digestOf("a"))
	require.NoError(t, StoreSBOM("redis:7", digestOf("b"), []PackageInfo{
		{Name: "openssl", Version: "3.1.0-r1", Type: "apk", PURL: "pkg:apk/alpine/openssl@3.1.0-r1"},
		{Name: "100%_sure", Version: "1.0", Type: "npm"},
		{Name: "OpenSSL-Legacy", Version: "9", Type: "deb"},
	}, false, time.Now()))
	require.NoError(t, db.GormDB.Create(&db.ImageScanResult{Image: "registry.example.com/shop/api:1.4.0", ImageDigest: digestOf("a"), Result: "{}"}).Error)
	require.NoError(t, db.GormDB.Create(&db.ImageScanResult{Image: "redis:7", ImageDigest: digestOf("b"), Result: "{}"}).Error)

	names := func(rows []SBOMPackage) []string {
		var out []string
		for _, r := range rows {
			out = append(out, r.ImageDigest[7:8]+":"+r.Name+"@"+r.Version)
		}
		return out
	}

	t.Run("substring, case-insensitive, across images", func(t *testing.T) {
		rows, err := SearchPackages("OPENSSL", "", false, 100)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"a:openssl@3.0.11-1~deb12u2", "b:openssl@3.1.0-r1", "b:OpenSSL-Legacy@9"}, names(rows))
	})
	t.Run("exact name", func(t *testing.T) {
		rows, err := SearchPackages("openssl", "", true, 100)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"a:openssl@3.0.11-1~deb12u2", "b:openssl@3.1.0-r1"}, names(rows))
	})
	t.Run("exact version and version prefix", func(t *testing.T) {
		rows, _ := SearchPackages("openssl", "3.1.0-r1", true, 100)
		assert.Equal(t, []string{"b:openssl@3.1.0-r1"}, names(rows))
		rows, _ = SearchPackages("openssl", "3.0.*", true, 100)
		assert.Equal(t, []string{"a:openssl@3.0.11-1~deb12u2"}, names(rows))
		rows, _ = SearchPackages("openssl", "4", true, 100)
		assert.Empty(t, rows)
	})
	t.Run("Maven and scoped names are searchable by the part people know", func(t *testing.T) {
		rows, _ := SearchPackages("log4j-core", "", false, 100)
		assert.Equal(t, []string{"a:org.apache.logging.log4j:log4j-core@2.14.1"}, names(rows))
		rows, _ = SearchPackages("@babel/core", "", true, 100)
		assert.Len(t, rows, 1)
	})
	t.Run("LIKE wildcards in the query are literals", func(t *testing.T) {
		rows, _ := SearchPackages("%", "", false, 100)
		assert.Equal(t, []string{"b:100%_sure@1.0"}, names(rows), "only a name that really contains a percent sign")
		rows, _ = SearchPackages("_", "", false, 100)
		assert.Equal(t, []string{"b:100%_sure@1.0"}, names(rows))
		rows, _ = SearchPackages("100%_sure", "1.*", true, 100)
		assert.Len(t, rows, 1)
		rows, _ = SearchPackages("openssl", `3.0.%`, true, 100)
		assert.Empty(t, rows, "a version with a wildcard does not match as a pattern")
	})
	t.Run("injection attempts find nothing", func(t *testing.T) {
		for _, q := range []string{`' OR '1'='1`, `x'; DROP TABLE sbom_packages;--`, `openssl" OR "1"="1`, `\`, `%' ESCAPE '`} {
			rows, err := SearchPackages(q, "", false, 100)
			require.NoError(t, err, q)
			assert.Empty(t, rows, q)
		}
		rows, _ := SearchPackages("openssl", "' OR '1'='1", true, 100)
		assert.Empty(t, rows)
		var n int64
		require.NoError(t, db.GormDB.Model(&SBOMPackage{}).Count(&n).Error)
		assert.Greater(t, n, int64(0), "the table is intact")
	})
	t.Run("limit and empty query", func(t *testing.T) {
		rows, _ := SearchPackages("o", "", false, 2)
		assert.Len(t, rows, 2)
		_, err := SearchPackages("   ", "", false, 10)
		assert.Error(t, err)
	})
	t.Run("storing again replaces the previous SBOM of the digest", func(t *testing.T) {
		require.NoError(t, StoreSBOM("redis:7", digestOf("b"), []PackageInfo{{Name: "only-this", Version: "1"}}, true, time.Now()))
		rows, _ := SearchPackages("openssl", "", false, 100)
		assert.Len(t, rows, 1, "redis's old packages are gone, the other image's remain")
		img, pkgs, err := SBOMForImage("redis:7", digestOf("b"))
		require.NoError(t, err)
		assert.True(t, img.Truncated)
		assert.Equal(t, 1, img.PackageCount)
		assert.Len(t, pkgs, 1)
	})
	t.Run("an SBOM needs a digest", func(t *testing.T) {
		assert.Error(t, StoreSBOM("x", "", nil, false, time.Now()))
	})
}

func TestSBOMLookups(t *testing.T) {
	setupTestDB(t)
	storeFixtureSBOM(t, "nginx:1.27", digestOf("a"))

	t.Run("by digest and by reference spelling", func(t *testing.T) {
		img, pkgs, err := SBOMForImage("anything", digestOf("a"))
		require.NoError(t, err)
		assert.Equal(t, "nginx:1.27", img.Image)
		assert.Len(t, pkgs, 9)

		img, _, err = SBOMForImage("docker.io/library/nginx:1.27", "")
		require.NoError(t, err)
		assert.Equal(t, digestOf("a"), img.ImageDigest)

		img, _, err = SBOMForImage("nginx:1.27", digestOf("zz"))
		require.NoError(t, err, "an unknown digest falls back to the reference")
		assert.Equal(t, digestOf("a"), img.ImageDigest)
	})
	t.Run("not found", func(t *testing.T) {
		_, _, err := SBOMForImage("redis:7", digestOf("c"))
		assert.ErrorIs(t, err, ErrNotFound)
		_, _, err = SBOMForImage("redis:7", "")
		assert.ErrorIs(t, err, ErrNotFound)
	})
	t.Run("SBOMImagesFor matches digests and references", func(t *testing.T) {
		imgs, err := SBOMImagesFor([]string{digestOf("a")}, nil)
		require.NoError(t, err)
		assert.Len(t, imgs, 1)
		imgs, err = SBOMImagesFor(nil, []string{"docker.io/library/nginx:1.27"})
		require.NoError(t, err)
		assert.Len(t, imgs, 1)
		imgs, err = SBOMImagesFor([]string{digestOf("b")}, []string{"redis:7"})
		require.NoError(t, err)
		assert.Empty(t, imgs)
		imgs, err = SBOMImagesFor(nil, nil)
		require.NoError(t, err)
		assert.Empty(t, imgs)
	})
}

func TestPruneSBOMs(t *testing.T) {
	setupTestDB(t)
	old := maxSBOMImages
	maxSBOMImages = 3
	t.Cleanup(func() { maxSBOMImages = old })

	now := time.Now()
	pkg := []PackageInfo{{Name: "p", Version: "1"}}
	require.NoError(t, StoreSBOM("old-unreferenced:1", digestOf("1"), pkg, false, now))
	require.NoError(t, StoreSBOM("old-referenced:1", digestOf("2"), pkg, false, now))
	require.NoError(t, db.GormDB.Create(&db.ImageScanResult{Image: "old-referenced:1", ImageDigest: digestOf("2"), Result: "{}"}).Error)
	require.NoError(t, db.GormDB.Model(&SBOMImage{}).Where("image_digest IN ?", []string{digestOf("1"), digestOf("2")}).
		Update("generated_at", now.Add(-30*24*time.Hour)).Error)

	require.NoError(t, pruneSBOMs(now))
	assert.False(t, HasSBOM(digestOf("1")), "an unreferenced SBOM past the grace period is dropped")
	assert.True(t, HasSBOM(digestOf("2")), "one that a stored scan still refers to stays")

	require.NoError(t, StoreSBOM("fresh-unreferenced:1", digestOf("3"), pkg, false, now))
	assert.True(t, HasSBOM(digestOf("3")), "a fresh SBOM gets a grace period")

	for i := 0; i < 4; i++ {
		require.NoError(t, StoreSBOM(fmt.Sprintf("n%d:1", i), digestOf(fmt.Sprintf("%d", 4+i)), pkg, false, now.Add(time.Duration(i+1)*time.Minute)))
	}
	var n int64
	require.NoError(t, db.GormDB.Model(&SBOMImage{}).Count(&n).Error)
	assert.EqualValues(t, 3, n, "the store never holds more than the limit")
	require.NoError(t, db.GormDB.Model(&SBOMPackage{}).Count(&n).Error)
	assert.EqualValues(t, 3, n, "packages of dropped SBOMs go with them")
	assert.True(t, HasSBOM(digestOf("7")), "the newest survive")
	assert.False(t, HasSBOM(digestOf("4")))
}

func TestBuildCycloneDX(t *testing.T) {
	setupTestDB(t)
	storeFixtureSBOM(t, "registry.example.com/shop/api:1.4.0", digestOf("a"))
	require.NoError(t, StoreSBOM("dups:1", digestOf("d"), []PackageInfo{
		{Name: "same", Version: "1", Type: "deb", PURL: "pkg:deb/debian/same@1"},
		{Name: "same", Version: "1", Type: "deb", PURL: "pkg:deb/debian/same@1"},
		{Name: "no-purl", Version: "2", Type: "gem"},
	}, false, time.Now()))

	img, pkgs, err := SBOMForImage("", digestOf("a"))
	require.NoError(t, err)
	raw, err := BuildCycloneDX(*img, pkgs)
	require.NoError(t, err)

	var doc struct {
		BomFormat    string `json:"bomFormat"`
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Version      int    `json:"version"`
		Metadata     struct {
			Timestamp string `json:"timestamp"`
			Component struct {
				Type string `json:"type"`
				Name string `json:"name"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			BomRef  string `json:"bom-ref"`
			Type    string `json:"type"`
			Name    string `json:"name"`
			Version string `json:"version"`
			PURL    string `json:"purl"`
		} `json:"components"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	assert.Equal(t, "CycloneDX", doc.BomFormat)
	assert.Equal(t, "1.5", doc.SpecVersion)
	assert.Regexp(t, `^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, doc.SerialNumber)
	assert.Equal(t, 1, doc.Version)
	assert.Equal(t, "container", doc.Metadata.Component.Type)
	assert.Equal(t, "registry.example.com/shop/api:1.4.0", doc.Metadata.Component.Name)
	_, err = time.Parse(time.RFC3339, doc.Metadata.Timestamp)
	assert.NoError(t, err)
	require.Len(t, doc.Components, 9)

	byName := map[string]string{}
	for _, c := range doc.Components {
		byName[c.Name] = c.Type
	}
	assert.Equal(t, "operating-system", byName["debian"])
	assert.Equal(t, "library", byName["libc6"], "package ecosystems map to the library type")

	// Round trip: what is exported parses back to the same packages.
	again, _, err := ParseCycloneDX(raw)
	require.NoError(t, err)
	assert.Len(t, again, 9)

	// The serial number is stable for an image, and bom-refs are unique.
	raw2, _ := BuildCycloneDX(*img, pkgs)
	var doc2 struct {
		SerialNumber string `json:"serialNumber"`
	}
	require.NoError(t, json.Unmarshal(raw2, &doc2))
	assert.Equal(t, doc.SerialNumber, doc2.SerialNumber)

	dimg, dpkgs, err := SBOMForImage("", digestOf("d"))
	require.NoError(t, err)
	draw, _ := BuildCycloneDX(*dimg, dpkgs)
	var ddoc struct {
		Components []struct {
			BomRef string `json:"bom-ref"`
		} `json:"components"`
	}
	require.NoError(t, json.Unmarshal(draw, &ddoc))
	refs := map[string]bool{}
	for _, c := range ddoc.Components {
		assert.False(t, refs[c.BomRef], "bom-ref %q is not unique", c.BomRef)
		refs[c.BomRef] = true
	}
}

// ─── generation ──────────────────────────────────────────────────────────────

func stubSBOMGenerator(t *testing.T, body string, err error) *int {
	t.Helper()
	orig := GenerateSBOMFunc
	t.Cleanup(func() { GenerateSBOMFunc = orig })
	calls := 0
	GenerateSBOMFunc = func(context.Context, *client.Client, string) ([]byte, error) {
		calls++
		return []byte(body), err
	}
	return &calls
}

func TestEnsureSBOM(t *testing.T) {
	setupTestDB(t)
	fixture := loadFixture(t, "cyclonedx_sample.json")
	calls := stubSBOMGenerator(t, fixture, nil)

	require.NoError(t, EnsureSBOM(context.Background(), nil, "nginx:1.27", digestOf("a")))
	assert.Equal(t, 1, *calls)
	assert.True(t, HasSBOM(digestOf("a")))

	require.NoError(t, EnsureSBOM(context.Background(), nil, "nginx:latest", digestOf("a")))
	assert.Equal(t, 1, *calls, "one SBOM per digest, whatever the tag")

	require.NoError(t, EnsureSBOM(context.Background(), nil, "nginx:1.27", ""))
	assert.Equal(t, 1, *calls, "no digest, no SBOM")

	t.Run("generator failure is reported", func(t *testing.T) {
		stubSBOMGenerator(t, "", errors.New("trivy sbom failed"))
		err := EnsureSBOM(context.Background(), nil, "redis:7", digestOf("b"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "SBOM generation for redis:7 failed")
		assert.False(t, HasSBOM(digestOf("b")))
	})
	t.Run("unparseable output is reported and stores nothing", func(t *testing.T) {
		stubSBOMGenerator(t, `<html>`, nil)
		err := EnsureSBOM(context.Background(), nil, "redis:7", digestOf("b"))
		require.Error(t, err)
		assert.False(t, HasSBOM(digestOf("b")))
	})
}

func TestBackfillSBOMs(t *testing.T) {
	setupTestDB(t)
	cli := mockDockerClient(&mockTransport{roundTripFunc: func(req *http.Request) (*http.Response, error) {
		list := []container.Summary{
			{ID: "1", Image: "a:1", ImageID: digestOf("a")},
			{ID: "2", Image: "a:latest", ImageID: digestOf("a")},
			{ID: "3", Image: "b:1", ImageID: digestOf("b")},
			{ID: "4", Image: "c:1", ImageID: digestOf("c")},
			{ID: "5", Image: "d:1"},
			{ID: "6", Image: "", ImageID: digestOf("e")},
		}
		b, _ := json.Marshal(list)
		return respond(200, b), nil
	}})
	calls := stubSBOMGenerator(t, loadFixture(t, "cyclonedx_sample.json"), nil)
	storeFixtureSBOM(t, "c:1", digestOf("c"))

	assert.Equal(t, 2, BackfillSBOMs(context.Background(), cli, 10), "a and b; c has one, d has no digest, the unnamed one is skipped")
	assert.Equal(t, 2, *calls)
	assert.Equal(t, 0, BackfillSBOMs(context.Background(), cli, 10), "nothing left to do")

	assert.Equal(t, 0, BackfillSBOMs(context.Background(), nil, 10))
	assert.Equal(t, 0, BackfillSBOMs(context.Background(), cli, 0))
}

func TestBackfillSBOMs_LimitAndFailures(t *testing.T) {
	setupTestDB(t)
	cli := mockDockerClient(&mockTransport{roundTripFunc: func(req *http.Request) (*http.Response, error) {
		b, _ := json.Marshal([]container.Summary{
			{ID: "1", Image: "a:1", ImageID: digestOf("a")},
			{ID: "2", Image: "b:1", ImageID: digestOf("b")},
			{ID: "3", Image: "c:1", ImageID: digestOf("c")},
		})
		return respond(200, b), nil
	}})
	calls := stubSBOMGenerator(t, loadFixture(t, "cyclonedx_sample.json"), nil)
	assert.Equal(t, 2, BackfillSBOMs(context.Background(), cli, 2))
	assert.Equal(t, 2, *calls, "never more than the limit per pass")

	stubSBOMGenerator(t, "", errors.New("boom"))
	assert.Equal(t, 0, BackfillSBOMs(context.Background(), cli, 5), "failures are logged and skipped")

	errCli := mockDockerClient(&mockTransport{roundTripFunc: func(*http.Request) (*http.Response, error) {
		return nil, errors.New("daemon down")
	}})
	assert.Equal(t, 0, BackfillSBOMs(context.Background(), errCli, 5))
}

func TestExecuteAndSaveScan_GeneratesTheSBOMOncePerDigest(t *testing.T) {
	setupTestDB(t)
	origScan := ScanImageFunc
	t.Cleanup(func() { ScanImageFunc = origScan })
	ScanImageFunc = func(context.Context, *client.Client, string) (map[string]interface{}, error) {
		return map[string]interface{}{"Results": []interface{}{}, metaKey: scanMeta{ImageDigest: digestOf("a")}}, nil
	}
	cli := mockDockerClient(&mockTransport{roundTripFunc: func(*http.Request) (*http.Response, error) {
		return nil, errors.New("not needed")
	}})
	calls := stubSBOMGenerator(t, loadFixture(t, "cyclonedx_sample.json"), nil)

	_, err := ExecuteAndSaveScan(context.Background(), cli, "nginx:1.27")
	require.NoError(t, err)
	_, err = ExecuteAndSaveScan(context.Background(), cli, "nginx:1.27")
	require.NoError(t, err)
	assert.Equal(t, 1, *calls)
	assert.True(t, HasSBOM(digestOf("a")))

	t.Run("without a Docker client nothing is generated", func(t *testing.T) {
		setupTestDB(t)
		calls := stubSBOMGenerator(t, loadFixture(t, "cyclonedx_sample.json"), nil)
		_, err := ExecuteAndSaveScan(context.Background(), nil, "nginx:1.27")
		require.NoError(t, err)
		assert.Zero(t, *calls)
	})
	t.Run("an SBOM failure never fails the scan", func(t *testing.T) {
		setupTestDB(t)
		stubSBOMGenerator(t, "", errors.New("boom"))
		res, err := ExecuteAndSaveScan(context.Background(), cli, "nginx:1.27")
		require.NoError(t, err)
		assert.NotNil(t, res)
		var n int64
		require.NoError(t, db.GormDB.Model(&db.ImageScanResult{}).Count(&n).Error)
		assert.EqualValues(t, 1, n)
	})
}
