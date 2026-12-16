package main

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	"lighthouse/scanner"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

const (
	supplySBOMMaxHits         = 5000
	supplySBOMDefaultResults  = 200
	supplySBOMMaxResults      = 500
	supplySBOMPackagesPerHit  = 25
	supplySBOMMaxListedPkgs   = 5000
	supplySBOMSpokeReferenced = "reference"
	supplySBOMDigestMatched   = "digest"
)

var (
	supplyPackageQueryRe = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9._+:@/~-]{0,127}$`)
	supplyVersionQueryRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+:~*-]{0,63}$`)
)

type supplyPackageHit struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Type    string `json:"type,omitempty"`
	PURL    string `json:"purl,omitempty"`
}

type supplySBOMResult struct {
	Container   string             `json:"container"`
	NodeID      string             `json:"node_id,omitempty"`
	Image       string             `json:"image"`
	ImageDigest string             `json:"image_digest,omitempty"`
	Match       string             `json:"match"`
	Packages    []supplyPackageHit `json:"packages"`
}

// supplyCoverage says how much of the fleet the answer covers, so a search that
// finds nothing is never mistaken for "nothing is affected".
type supplyCoverage struct {
	Containers  int `json:"containers"`
	WithSBOM    int `json:"with_sbom"`
	WithoutSBOM int `json:"without_sbom"`
	// ByReference counts containers on spokes: the hub only knows their image
	// reference, so they match an SBOM generated here for the same reference,
	// which may be a different build of that tag.
	ByReference int  `json:"by_reference"`
	Complete    bool `json:"complete"`
}

type supplySBOMSearchResponse struct {
	Package   string             `json:"package"`
	Version   string             `json:"version,omitempty"`
	Exact     bool               `json:"exact"`
	Results   []supplySBOMResult `json:"results"`
	Truncated bool               `json:"truncated"`
	Coverage  supplyCoverage     `json:"coverage"`
}

// supplySBOMSearch answers "which running containers contain this package?".
// Only containers the caller may see are considered, so the answer never
// reveals that a hidden container exists or what it contains.
func supplySBOMSearch(ctx context.Context, cli *client.Client, claims *UserClaims, pkg, version string, exact bool, limit int) (*supplySBOMSearchResponse, error) {
	containers, complete := supplyContainers(ctx, cli, claims, true)
	resp := &supplySBOMSearchResponse{Package: pkg, Version: version, Exact: exact, Results: []supplySBOMResult{}}
	resp.Coverage = supplyCoverage{Containers: len(containers), Complete: complete}

	var digests, refs []string
	for _, ctr := range containers {
		if ctr.ImageID != "" {
			digests = append(digests, ctr.ImageID)
		}
		if ctr.Image != "" && (ctr.NodeID != "" || ctr.ImageID == "") {
			refs = append(refs, ctr.Image)
		}
	}
	images, err := scanner.SBOMImagesFor(digests, refs)
	if err != nil {
		return nil, err
	}
	byDigest := map[string]scanner.SBOMImage{}
	byRef := map[string]scanner.SBOMImage{}
	for _, img := range images {
		byDigest[img.ImageDigest] = img
		key := scanner.CanonicalRef(img.Image)
		if cur, ok := byRef[key]; !ok || img.GeneratedAt.After(cur.GeneratedAt) {
			byRef[key] = img
		}
	}

	hits, err := scanner.SearchPackages(pkg, version, exact, supplySBOMMaxHits)
	if err != nil {
		return nil, err
	}
	hitsByDigest := map[string][]supplyPackageHit{}
	for _, h := range hits {
		hitsByDigest[h.ImageDigest] = append(hitsByDigest[h.ImageDigest], supplyPackageHit{Name: h.Name, Version: h.Version, Type: h.Type, PURL: h.PURL})
	}

	for _, ctr := range containers {
		var img scanner.SBOMImage
		var found bool
		match := supplySBOMDigestMatched
		if ctr.ImageID != "" && ctr.NodeID == "" {
			img, found = byDigest[ctr.ImageID]
		} else {
			img, found = byRef[scanner.CanonicalRef(ctr.Image)]
			match = supplySBOMSpokeReferenced
			if ctr.NodeID != "" && found {
				resp.Coverage.ByReference++
			}
		}
		if !found {
			resp.Coverage.WithoutSBOM++
			continue
		}
		resp.Coverage.WithSBOM++
		pkgs := hitsByDigest[img.ImageDigest]
		if len(pkgs) == 0 {
			continue
		}
		if len(resp.Results) >= limit {
			resp.Truncated = true
			continue
		}
		if len(pkgs) > supplySBOMPackagesPerHit {
			pkgs = pkgs[:supplySBOMPackagesPerHit]
		}
		resp.Results = append(resp.Results, supplySBOMResult{
			Container: ctr.Name, NodeID: ctr.NodeID, Image: ctr.Image, ImageDigest: img.ImageDigest, Match: match, Packages: pkgs,
		})
	}
	return resp, nil
}

// supplySearchParams validates the package search inputs.
func supplySearchParams(pkg, version string) (string, string, string) {
	pkg, version = strings.TrimSpace(pkg), strings.TrimSpace(version)
	if !supplyPackageQueryRe.MatchString(pkg) {
		return "", "", "package must be 1-128 characters: letters, digits and . _ + : @ / ~ -"
	}
	if version != "" && !supplyVersionQueryRe.MatchString(version) {
		return "", "", "version must be at most 64 characters: letters, digits and . _ + : ~ - (a trailing * matches any suffix)"
	}
	return pkg, version, ""
}

// handleSupplySBOMSearch finds the running containers whose image contains a
// package: GET /api/sbom/search?package=openssl&version=3.0.*&exact=1.
func handleSupplySBOMSearch(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := supplyClaims(c)
		if !ok {
			return nil
		}
		pkg, version, msg := supplySearchParams(c.QueryParam("package"), c.QueryParam("version"))
		if msg != "" {
			return supplyError(c, http.StatusBadRequest, msg)
		}
		limit := supplyBoundedInt(c.QueryParam("limit"), 1, supplySBOMMaxResults, supplySBOMDefaultResults)
		ctx, cancel := context.WithTimeout(c.Request().Context(), 30*time.Second)
		defer cancel()
		resp, err := supplySBOMSearch(ctx, cli, claims, pkg, version, supplyQueryFlag(c, "exact"), limit)
		if err != nil {
			return supplyError(c, http.StatusInternalServerError, "Failed to search the SBOM inventory")
		}
		return c.JSON(http.StatusOK, resp)
	}
}

// handleSupplySBOMImage returns the SBOM of one image: its package list, or with
// ?format=cyclonedx a CycloneDX JSON document. An image the caller cannot see
// has no SBOM as far as they can tell.
func handleSupplySBOMImage(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := supplyClaims(c)
		if !ok {
			return nil
		}
		image, ok := supplyImageParam(c)
		if !ok {
			return nil
		}
		format := strings.ToLower(strings.TrimSpace(c.QueryParam("format")))
		if format != "" && format != "json" && format != "cyclonedx" {
			return supplyError(c, http.StatusBadRequest, "format must be json or cyclonedx")
		}
		ctx := c.Request().Context()
		noSBOM := func() error {
			return supplyError(c, http.StatusNotFound, "No SBOM is stored for this image yet. It is generated when the image is scanned.")
		}
		if !imageVisibleToUser(ctx, cli, claims, image) {
			return noSBOM()
		}
		digest := scanner.ImageDigestFunc(ctx, cli, image)
		img, pkgs, err := scanner.SBOMForImage(image, digest)
		if err != nil {
			if err == scanner.ErrNotFound {
				return noSBOM()
			}
			return supplyError(c, http.StatusInternalServerError, "Failed to load the SBOM")
		}

		if format == "cyclonedx" {
			doc, err := scanner.BuildCycloneDX(*img, pkgs)
			if err != nil {
				return supplyError(c, http.StatusInternalServerError, "Failed to build the SBOM")
			}
			c.Response().Header().Set(echo.HeaderContentDisposition, `attachment; filename="lighthouse-sbom.cdx.json"`)
			return c.Blob(http.StatusOK, "application/vnd.cyclonedx+json", doc)
		}

		listed := make([]supplyPackageHit, 0, min(len(pkgs), supplySBOMMaxListedPkgs))
		for i, p := range pkgs {
			if i >= supplySBOMMaxListedPkgs {
				break
			}
			listed = append(listed, supplyPackageHit{Name: p.Name, Version: p.Version, Type: p.Type, PURL: p.PURL})
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"image":              img.Image,
			"image_digest":       img.ImageDigest,
			"generated_at":       img.GeneratedAt,
			"package_count":      img.PackageCount,
			"truncated":          img.Truncated,
			"packages":           listed,
			"packages_truncated": len(pkgs) > len(listed),
		})
	}
}
