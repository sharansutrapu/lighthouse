package main

import (
	"encoding/json"
	"net/http"
	"net/url"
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

// sbomDocker is a daemon whose containers carry image IDs, as a real one does.
func sbomDocker(t *testing.T, containers []map[string]interface{}, digests map[string]string) *client.Client {
	t.Helper()
	return mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		p := req.URL.Path
		switch {
		case strings.HasSuffix(p, "/containers/json"):
			b, _ := json.Marshal(containers)
			return makeResponse(http.StatusOK, string(b)), nil
		case strings.Contains(p, "/images/") && strings.HasSuffix(p, "/json"):
			ref := strings.TrimSuffix(p[strings.Index(p, "/images/")+len("/images/"):], "/json")
			if d, ok := digests[ref]; ok {
				return makeResponse(http.StatusOK, `{"Id":"`+d+`"}`), nil
			}
		}
		return makeResponse(http.StatusNotFound, `{"message":"no such object"}`), nil
	})
}

func ctr(id, name, image, imageID string) map[string]interface{} {
	return map[string]interface{}{"Id": id, "Names": []string{"/" + name}, "Image": image, "ImageID": imageID, "State": "running"}
}

type searchOut struct {
	Package string `json:"package"`
	Results []struct {
		Container string `json:"container"`
		NodeID    string `json:"node_id"`
		Image     string `json:"image"`
		Match     string `json:"match"`
		Packages  []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
	} `json:"results"`
	Truncated bool `json:"truncated"`
	Coverage  struct {
		Containers  int  `json:"containers"`
		WithSBOM    int  `json:"with_sbom"`
		WithoutSBOM int  `json:"without_sbom"`
		ByReference int  `json:"by_reference"`
		Complete    bool `json:"complete"`
	} `json:"coverage"`
}

func storeSBOMFor(t *testing.T, image, digest string, pkgs ...scanner.PackageInfo) {
	t.Helper()
	require.NoError(t, scanner.StoreSBOM(image, digest, pkgs, false, time.Now()))
	// A stored scan keeps the SBOM from being pruned as unreferenced.
	require.NoError(t, db.GormDB.Create(&db.ImageScanResult{Image: image, ImageDigest: digest, Result: "{}"}).Error)
}

func containerNames(o searchOut) []string {
	var names []string
	for _, r := range o.Results {
		names = append(names, r.Container)
	}
	return names
}

func TestSBOMSearch(t *testing.T) {
	supplyTestSetup(t)
	cli := sbomDocker(t, []map[string]interface{}{
		ctr("c1", "web", "nginx:alpine", digA),
		ctr("c2", "web2", "nginx:alpine", digA),
		ctr("c3", "db", "postgres:16", digB),
		ctr("c4", "lighthouse", "lighthouse:latest", digC),
	}, nil)
	storeSBOMFor(t, "nginx:alpine", digA,
		scanner.PackageInfo{Name: "openssl", Version: "3.0.11", Type: "apk"},
		scanner.PackageInfo{Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", Type: "maven"})
	storeSBOMFor(t, "postgres:16", digB,
		scanner.PackageInfo{Name: "openssl", Version: "3.1.0", Type: "deb"},
		scanner.PackageInfo{Name: "secret-lib", Version: "9.9", Type: "deb"})
	h := handleSupplySBOMSearch(cli)

	search := func(user int, query string) searchOut {
		rec := callHandler(t, h, http.MethodGet, "/sbom/search?"+query, "", user)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out searchOut
		decodeBody(t, rec, &out)
		return out
	}

	t.Run("an administrator finds every running container with the package", func(t *testing.T) {
		out := search(mcpAdmin, "package=openssl")
		assert.Equal(t, []string{"db", "web", "web2"}, containerNames(out))
		for _, r := range out.Results {
			assert.Equal(t, "digest", r.Match)
		}
		assert.Equal(t, 4, out.Coverage.Containers)
		assert.Equal(t, 3, out.Coverage.WithSBOM)
		assert.Equal(t, 1, out.Coverage.WithoutSBOM, "the platform container has no SBOM: an honest 'not covered', not 'clean'")
		assert.True(t, out.Coverage.Complete)
	})
	t.Run("versions, exact names and Maven coordinates", func(t *testing.T) {
		out := search(mcpAdmin, "package=openssl&version=3.0.*")
		assert.Equal(t, []string{"web", "web2"}, containerNames(out))
		out = search(mcpAdmin, "package=openssl&version=3.1.0&exact=1")
		assert.Equal(t, []string{"db"}, containerNames(out))
		out = search(mcpAdmin, "package=log4j")
		require.Len(t, out.Results, 2)
		assert.Equal(t, "org.apache.logging.log4j:log4j-core", out.Results[0].Packages[0].Name)
		out = search(mcpAdmin, "package=log4j&exact=1")
		assert.Empty(t, out.Results, "exact needs the whole name")
	})
	t.Run("a restricted user cannot learn what hidden containers contain or that they exist", func(t *testing.T) {
		out := search(mcpObserver, "package=openssl")
		assert.Equal(t, []string{"web"}, containerNames(out), "their container only; web2 and db do not match ^web$")
		assert.Equal(t, 1, out.Coverage.Containers, "even the counts only describe what they can see")
		assert.Equal(t, 1, out.Coverage.WithSBOM)
		assert.Equal(t, 0, out.Coverage.WithoutSBOM)

		hidden := search(mcpObserver, "package=secret-lib")
		assert.Empty(t, hidden.Results)

		rec := callHandler(t, h, http.MethodGet, "/sbom/search?package=openssl", "", mcpObserver)
		for _, leak := range []string{"db", "postgres", "secret-lib", "3.1.0", "web2", "lighthouse"} {
			assert.NotContains(t, rec.Body.String(), leak)
		}
		other := search(mcpStarter, "package=secret-lib")
		assert.Empty(t, other.Results)
	})
	t.Run("a user's own live permissions decide, not the token", func(t *testing.T) {
		// callHandler sends admin claims; the observer must still be restricted.
		out := search(mcpObserver, "package=openssl")
		assert.NotContains(t, containerNames(out), "db")
	})
	t.Run("input is validated", func(t *testing.T) {
		for _, bad := range []string{
			"", "package=", "package=%20%20", "package=" + url.QueryEscape("openssl'; DROP TABLE sbom_packages;--"),
			"package=" + url.QueryEscape("%"), "package=" + url.QueryEscape("a b"), "package=" + strings.Repeat("a", 129),
			"package=..%2F..%2Fetc", "package=openssl&version=" + url.QueryEscape("3.0' OR '1'='1"),
			"package=openssl&version=%25", "package=openssl&version=" + strings.Repeat("1", 65), "package=-openssl",
		} {
			rec := callHandler(t, h, http.MethodGet, "/sbom/search?"+bad, "", mcpAdmin)
			assert.Equal(t, http.StatusBadRequest, rec.Code, bad)
		}
		var n int64
		require.NoError(t, db.GormDB.Model(&scanner.SBOMPackage{}).Count(&n).Error)
		assert.EqualValues(t, 4, n, "nothing was damaged")
	})
	t.Run("authentication", func(t *testing.T) {
		assert.Equal(t, http.StatusUnauthorized, callHandler(t, h, http.MethodGet, "/sbom/search?package=openssl", "", 0).Code)
		assert.Equal(t, http.StatusForbidden, callHandler(t, h, http.MethodGet, "/sbom/search?package=openssl", "", mcpDeactivated).Code)
	})
	t.Run("the result list is capped and says so", func(t *testing.T) {
		out := search(mcpAdmin, "package=openssl&limit=2")
		assert.Len(t, out.Results, 2)
		assert.True(t, out.Truncated)
	})
}

func TestSBOMSearch_MatchingRules(t *testing.T) {
	supplyTestSetup(t)

	t.Run("a container whose image has a different build of the tag is not matched by the tag", func(t *testing.T) {
		cli := sbomDocker(t, []map[string]interface{}{ctr("c1", "web", "nginx:alpine", digB)}, nil)
		storeSBOMFor(t, "nginx:alpine", digA, scanner.PackageInfo{Name: "openssl", Version: "1"})
		rec := callHandler(t, handleSupplySBOMSearch(cli), http.MethodGet, "/sbom/search?package=openssl", "", mcpAdmin)
		var out searchOut
		decodeBody(t, rec, &out)
		assert.Empty(t, out.Results, "the local container runs digB; the SBOM is of digA")
		assert.Equal(t, 1, out.Coverage.WithoutSBOM)
	})
	t.Run("without an image ID the reference is all there is, and the answer says so", func(t *testing.T) {
		require.NoError(t, db.GormDB.Where("1 = 1").Delete(&scanner.SBOMPackage{}).Error)
		require.NoError(t, db.GormDB.Where("1 = 1").Delete(&scanner.SBOMImage{}).Error)
		cli := sbomDocker(t, []map[string]interface{}{ctr("c1", "web", "nginx:alpine", "")}, nil)
		storeSBOMFor(t, "docker.io/library/nginx:alpine", digA, scanner.PackageInfo{Name: "openssl", Version: "1"})
		rec := callHandler(t, handleSupplySBOMSearch(cli), http.MethodGet, "/sbom/search?package=openssl", "", mcpAdmin)
		var out searchOut
		decodeBody(t, rec, &out)
		require.Len(t, out.Results, 1)
		assert.Equal(t, "reference", out.Results[0].Match)
	})
	t.Run("an unreachable daemon is reported as incomplete", func(t *testing.T) {
		cli := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
			return nil, assert.AnError
		})
		rec := callHandler(t, handleSupplySBOMSearch(cli), http.MethodGet, "/sbom/search?package=openssl", "", mcpAdmin)
		require.Equal(t, http.StatusOK, rec.Code)
		var out searchOut
		decodeBody(t, rec, &out)
		assert.False(t, out.Coverage.Complete, "a partial answer is never presented as complete")
	})
}

func TestSBOMSearch_HubSpokes(t *testing.T) {
	supplyTestSetup(t)
	LighthouseMode = "hub"
	cluster.GlobalHub.Lock()
	prev := cluster.GlobalHub.SpokeContainers
	cluster.GlobalHub.SpokeContainers = map[string][]map[string]interface{}{
		"node-b": {
			{"ID": "s1", "Names": []interface{}{"/web"}, "Image": "nginx:alpine", "State": "running"},
			{"ID": "s2", "Names": []interface{}{"/spoke-db"}, "Image": "postgres:16", "State": "running"},
			{"ID": "s3", "Names": []interface{}{"/stopped"}, "Image": "nginx:alpine", "State": "exited"},
		},
	}
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		cluster.GlobalHub.SpokeContainers = prev
		cluster.GlobalHub.Unlock()
	})
	cli := sbomDocker(t, []map[string]interface{}{ctr("c1", "web", "nginx:alpine", digA)}, nil)
	storeSBOMFor(t, "nginx:alpine", digA, scanner.PackageInfo{Name: "openssl", Version: "3.0.11"})
	h := handleSupplySBOMSearch(cli)

	rec := callHandler(t, h, http.MethodGet, "/sbom/search?package=openssl", "", mcpAdmin)
	var out searchOut
	decodeBody(t, rec, &out)
	require.Len(t, out.Results, 2, "the local container and the spoke's running one; the stopped one is not running")
	byNode := map[string]string{}
	for _, r := range out.Results {
		byNode[r.NodeID] = r.Match
	}
	assert.Equal(t, "digest", byNode[""])
	assert.Equal(t, "reference", byNode["node-b"], "a spoke container is matched by its image reference only, and flagged as such")
	assert.Equal(t, 1, out.Coverage.ByReference)
	assert.Equal(t, 3, out.Coverage.Containers)
	assert.Equal(t, 1, out.Coverage.WithoutSBOM, "the spoke's postgres has no SBOM here")

	rec = callHandler(t, h, http.MethodGet, "/sbom/search?package=openssl", "", mcpObserver)
	decodeBody(t, rec, &out)
	require.Len(t, out.Results, 2, "a spoke container named web matches the restricted user's pattern, as it does everywhere else")
	assert.NotContains(t, rec.Body.String(), "spoke-db", "but not the one that does not")
}

func TestSBOMImage(t *testing.T) {
	supplyTestSetup(t)
	cli := sbomDocker(t, []map[string]interface{}{
		ctr("c1", "web", "nginx:alpine", digA),
		ctr("c3", "db", "postgres:16", digB),
	}, map[string]string{"nginx:alpine": digA, "postgres:16": digB})
	storeSBOMFor(t, "nginx:alpine", digA,
		scanner.PackageInfo{Name: "openssl", Version: "3.0.11", Type: "apk", PURL: "pkg:apk/alpine/openssl@3.0.11"},
		scanner.PackageInfo{Name: "musl", Version: "1.2", Type: "apk"})
	storeSBOMFor(t, "postgres:16", digB, scanner.PackageInfo{Name: "secret-lib", Version: "9.9", Type: "deb"})
	h := handleSupplySBOMImage(cli)

	t.Run("package list", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/sbom/image?image=nginx:alpine", "", mcpObserver)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out struct {
			Image        string `json:"image"`
			ImageDigest  string `json:"image_digest"`
			PackageCount int    `json:"package_count"`
			Packages     []struct {
				Name string `json:"name"`
			} `json:"packages"`
		}
		decodeBody(t, rec, &out)
		assert.Equal(t, digA, out.ImageDigest)
		assert.Equal(t, 2, out.PackageCount)
		assert.Len(t, out.Packages, 2)
	})
	t.Run("a hidden image has no SBOM as far as a restricted user can tell", func(t *testing.T) {
		hidden := callHandler(t, h, http.MethodGet, "/sbom/image?image=postgres:16", "", mcpObserver)
		never := callHandler(t, h, http.MethodGet, "/sbom/image?image=never-scanned:1", "", mcpObserver)
		assert.Equal(t, http.StatusNotFound, hidden.Code)
		assert.Equal(t, never.Code, hidden.Code)
		assert.Equal(t, never.Body.String(), hidden.Body.String(), "indistinguishable")
		assert.NotContains(t, hidden.Body.String(), "secret-lib")
		hidden = callHandler(t, h, http.MethodGet, "/sbom/image?image=postgres:16&format=cyclonedx", "", mcpObserver)
		assert.Equal(t, http.StatusNotFound, hidden.Code)
		assert.Equal(t, http.StatusOK, callHandler(t, h, http.MethodGet, "/sbom/image?image=postgres:16", "", mcpAdmin).Code)
	})
	t.Run("CycloneDX export", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/sbom/image?image=nginx:alpine&format=cyclonedx", "", mcpObserver)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "application/vnd.cyclonedx+json", rec.Header().Get("Content-Type"))
		assert.Contains(t, rec.Header().Get("Content-Disposition"), "attachment")
		pkgs, _, err := scanner.ParseCycloneDX(rec.Body.Bytes())
		require.NoError(t, err)
		assert.Len(t, pkgs, 2)
	})
	t.Run("an image without an SBOM", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/sbom/image?image=redis:7", "", mcpAdmin)
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Contains(t, rec.Body.String(), "generated when the image is scanned")
	})
	t.Run("input and authentication", func(t *testing.T) {
		for _, bad := range []string{"", "--evil", "a b"} {
			assert.Equal(t, http.StatusBadRequest, callHandler(t, h, http.MethodGet, "/sbom/image?image="+url.QueryEscape(bad), "", mcpAdmin).Code, bad)
		}
		assert.Equal(t, http.StatusBadRequest, callHandler(t, h, http.MethodGet, "/sbom/image?image=nginx:alpine&format=spdx", "", mcpAdmin).Code)
		assert.Equal(t, http.StatusUnauthorized, callHandler(t, h, http.MethodGet, "/sbom/image?image=nginx:alpine", "", 0).Code)
	})
}
