package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/moby/moby/client"
	"gorm.io/gorm"
	"lighthouse/db"
)

const (
	maxSBOMPackagesPerImage = 30000
	sbomBatch               = 500
	sbomUnreferencedGrace   = 7 * 24 * time.Hour
	maxCycloneDXDepth       = 5
)

// maxSBOMImages is a variable only so tests can lower it.
var maxSBOMImages = 300

// GenerateSBOMFunc produces the CycloneDX JSON SBOM of an image through the
// same socket-less path as scanning (the SBOM does not depend on the
// vulnerability database, so no refresh is needed). It is a variable so tests
// can replace it.
var GenerateSBOMFunc = func(ctx context.Context, cli *client.Client, imageName string) ([]byte, error) {
	if err := ValidateImageName(imageName); err != nil {
		return nil, err
	}
	release, err := acquireScanSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	var out []byte
	err = withStagedImage(ctx, cli, imageName, func(hostTar string) error {
		var runErr error
		out, runErr = scanStaged(ctx, hostTar, "cyclonedx")
		return runErr
	})
	return out, err
}

// PackageInfo is one package of an image's SBOM.
type PackageInfo struct {
	Name    string
	Version string
	Type    string
	PURL    string
}

type cdxComponent struct {
	Type       string         `json:"type"`
	Group      string         `json:"group"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	PURL       string         `json:"purl"`
	Components []cdxComponent `json:"components"`
}

// ParseCycloneDX extracts the packages of a CycloneDX JSON document. Nested
// components are flattened, duplicates collapsed, and at most
// maxSBOMPackagesPerImage kept (truncated tells whether there were more).
func ParseCycloneDX(raw []byte) (pkgs []PackageInfo, truncated bool, err error) {
	var bom struct {
		BomFormat  string         `json:"bomFormat"`
		Components []cdxComponent `json:"components"`
	}
	if err := json.Unmarshal(raw, &bom); err != nil {
		return nil, false, fmt.Errorf("unreadable SBOM: %w", err)
	}
	if bom.BomFormat != "CycloneDX" {
		return nil, false, errors.New("not a CycloneDX document")
	}

	seen := map[string]struct{}{}
	var walk func(cs []cdxComponent, depth int)
	walk = func(cs []cdxComponent, depth int) {
		for _, c := range cs {
			if len(pkgs) >= maxSBOMPackagesPerImage {
				truncated = true
				return
			}
			if p, ok := packageOf(c); ok {
				key := p.Name + "\x00" + p.Version + "\x00" + p.PURL
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					pkgs = append(pkgs, p)
				}
			}
			if depth < maxCycloneDXDepth {
				walk(c.Components, depth+1)
			}
		}
	}
	walk(bom.Components, 0)
	return pkgs, truncated, nil
}

func packageOf(c cdxComponent) (PackageInfo, bool) {
	// Trivy lists lock files and other source files as bare components; they are
	// not packages.
	if c.Type == "file" || (c.Type == "application" && c.PURL == "" && c.Version == "") {
		return PackageInfo{}, false
	}
	typ, ns, name, purlVersion, hasPURL := parsePURL(c.PURL)
	p := PackageInfo{Name: strings.TrimSpace(c.Name), Version: strings.TrimSpace(c.Version), PURL: strings.TrimSpace(c.PURL), Type: c.Type}
	if hasPURL {
		p.Type = typ
		if n := purlPackageName(typ, ns, name); n != "" {
			p.Name = n
		}
		if p.Version == "" {
			p.Version = purlVersion
		}
	} else if c.Group != "" && p.Name != "" {
		p.Name = c.Group + "/" + p.Name
	}
	if p.Name == "" {
		return PackageInfo{}, false
	}
	return p, true
}

// parsePURL splits pkg:type/namespace/name@version?qualifiers#subpath.
func parsePURL(purl string) (typ, namespace, name, version string, ok bool) {
	rest, found := strings.CutPrefix(strings.TrimSpace(purl), "pkg:")
	if !found {
		return
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	typ, rest, found = strings.Cut(rest, "/")
	if !found || typ == "" {
		return "", "", "", "", false
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		version = unescape(rest[i+1:])
		rest = rest[:i]
	}
	segments := strings.Split(rest, "/")
	name = unescape(segments[len(segments)-1])
	namespace = unescape(strings.Join(segments[:len(segments)-1], "/"))
	return strings.ToLower(typ), namespace, name, version, name != ""
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// purlPackageName is the name users search for: for most ecosystems the plain
// package name; for Maven group:artifact; for npm and Go the scoped path.
func purlPackageName(typ, namespace, name string) string {
	switch typ {
	case "maven":
		if namespace != "" {
			return namespace + ":" + name
		}
	case "npm", "golang", "composer", "github", "swift", "cocoapods":
		if namespace != "" {
			return namespace + "/" + name
		}
	}
	return name
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// StoreSBOM replaces the stored SBOM of a digest.
func StoreSBOM(imageName, digest string, pkgs []PackageInfo, truncated bool, now time.Time) error {
	if digest == "" {
		return errors.New("an SBOM needs an image digest")
	}
	rows := make([]SBOMPackage, 0, len(pkgs))
	for _, p := range pkgs {
		rows = append(rows, SBOMPackage{
			ImageDigest: digest,
			Name:        clip(p.Name, 256),
			NameKey:     clip(strings.ToLower(p.Name), 256),
			Version:     clip(p.Version, 128),
			Type:        clip(p.Type, 32),
			PURL:        clip(p.PURL, 1024),
		})
	}
	err := db.GormDB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("image_digest = ?", digest).Delete(&SBOMPackage{}).Error; err != nil {
			return err
		}
		if err := tx.Where("image_digest = ?", digest).Delete(&SBOMImage{}).Error; err != nil {
			return err
		}
		if err := tx.Create(&SBOMImage{
			ImageDigest: digest, Image: clip(imageName, 512), PackageCount: len(rows), Truncated: truncated, GeneratedAt: now.UTC(),
		}).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		return tx.CreateInBatches(rows, sbomBatch).Error
	})
	if err != nil {
		return err
	}
	return pruneSBOMs(now)
}

// HasSBOM reports whether an SBOM is stored for the digest.
func HasSBOM(digest string) bool {
	var n int64
	db.GormDB.Model(&SBOMImage{}).Where("image_digest = ?", digest).Count(&n)
	return n > 0
}

// EnsureSBOM generates and stores the SBOM of an image unless one is stored
// for its digest. The SBOM only depends on the image content, so it is made
// once per digest.
func EnsureSBOM(ctx context.Context, cli *client.Client, imageName, digest string) error {
	if digest == "" || HasSBOM(digest) {
		return nil
	}
	raw, err := GenerateSBOMFunc(ctx, cli, imageName)
	if err != nil {
		return fmt.Errorf("SBOM generation for %s failed: %w", imageName, err)
	}
	pkgs, truncated, err := ParseCycloneDX(raw)
	if err != nil {
		return fmt.Errorf("SBOM for %s: %w", imageName, err)
	}
	return StoreSBOM(imageName, digest, pkgs, truncated, time.Now())
}

// BackfillSBOMs generates SBOMs for up to limit running images that do not have
// one yet, so installations that scanned before SBOMs existed fill in over
// time. It returns how many it generated.
func BackfillSBOMs(ctx context.Context, cli *client.Client, limit int) int {
	if cli == nil || limit <= 0 {
		return 0
	}
	list, err := cli.ContainerList(ctx, client.ContainerListOptions{All: false})
	if err != nil {
		return 0
	}
	done := 0
	seen := map[string]bool{}
	for _, c := range list.Items {
		digest := NormalizeDigest(c.ImageID)
		if c.Image == "" || digest == "" || seen[digest] || HasSBOM(digest) {
			continue
		}
		seen[digest] = true
		if done >= limit || ctx.Err() != nil {
			break
		}
		if err := EnsureSBOM(ctx, cli, c.Image, digest); err != nil {
			log.Printf("[Scanner] %v", err)
			continue
		}
		done++
	}
	return done
}

// pruneSBOMs keeps the SBOM store bounded: at most maxSBOMImages images, and
// none that no stored scan refers to any more (after a grace period).
func pruneSBOMs(now time.Time) error {
	var images []SBOMImage
	if err := db.GormDB.Select("image_digest", "generated_at").Order("generated_at desc").Find(&images).Error; err != nil {
		return err
	}
	var scanned []string
	if err := db.GormDB.Model(&db.ImageScanResult{}).Where("image_digest <> ''").Distinct().Pluck("image_digest", &scanned).Error; err != nil {
		return err
	}
	referenced := make(map[string]struct{}, len(scanned))
	for _, d := range scanned {
		referenced[d] = struct{}{}
	}

	var doomed []string
	for i, img := range images {
		_, used := referenced[img.ImageDigest]
		if i >= maxSBOMImages || (!used && now.Sub(img.GeneratedAt) > sbomUnreferencedGrace) {
			doomed = append(doomed, img.ImageDigest)
		}
	}
	for start := 0; start < len(doomed); start += intelBatch {
		end := min(start+intelBatch, len(doomed))
		chunk := doomed[start:end]
		if err := db.GormDB.Where("image_digest IN ?", chunk).Delete(&SBOMPackage{}).Error; err != nil {
			return err
		}
		if err := db.GormDB.Where("image_digest IN ?", chunk).Delete(&SBOMImage{}).Error; err != nil {
			return err
		}
	}
	return nil
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// SearchPackages finds stored packages by name (case-insensitive substring, or
// the whole name when exact) and optionally version (exact, or a prefix when
// the value ends in *).
func SearchPackages(name, version string, exact bool, limit int) ([]SBOMPackage, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return nil, errors.New("a package name is required")
	}
	q := db.GormDB.Model(&SBOMPackage{})
	if exact {
		q = q.Where("name_key = ?", key)
	} else {
		q = q.Where(`name_key LIKE ? ESCAPE '\'`, "%"+escapeLike(key)+"%")
	}
	if v := strings.TrimSpace(version); v != "" {
		if prefix, ok := strings.CutSuffix(v, "*"); ok {
			q = q.Where(`version LIKE ? ESCAPE '\'`, escapeLike(prefix)+"%")
		} else {
			q = q.Where("version = ?", v)
		}
	}
	var rows []SBOMPackage
	err := q.Order("name_key, version, image_digest").Limit(limit).Find(&rows).Error
	return rows, err
}

// SBOMImagesFor returns the SBOM records matching any of the digests or, for
// images whose digest is not known, any of the references.
func SBOMImagesFor(digests, refs []string) ([]SBOMImage, error) {
	var out []SBOMImage
	if len(digests) > 0 {
		var rows []SBOMImage
		if err := db.GormDB.Where("image_digest IN ?", digests).Find(&rows).Error; err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	var variants []string
	for _, r := range refs {
		variants = append(variants, RefVariants(r)...)
	}
	if len(variants) > 0 {
		var rows []SBOMImage
		if err := db.GormDB.Where("image IN ?", variants).Find(&rows).Error; err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// SBOMForImage returns the SBOM record and packages of an image, looked up by
// digest when it is known and by reference otherwise.
func SBOMForImage(ref, digest string) (*SBOMImage, []SBOMPackage, error) {
	var img SBOMImage
	found := false
	if digest != "" {
		err := db.GormDB.Where("image_digest = ?", digest).First(&img).Error
		switch {
		case err == nil:
			found = true
		case !errors.Is(err, gorm.ErrRecordNotFound):
			return nil, nil, err
		}
	}
	if !found {
		err := db.GormDB.Where("image IN ?", RefVariants(ref)).Order("generated_at desc").First(&img).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, ErrNotFound
		}
		if err != nil {
			return nil, nil, err
		}
	}
	var pkgs []SBOMPackage
	if err := db.GormDB.Where("image_digest = ?", img.ImageDigest).Order("name_key, version").
		Limit(maxSBOMPackagesPerImage).Find(&pkgs).Error; err != nil {
		return nil, nil, err
	}
	return &img, pkgs, nil
}

// BuildCycloneDX renders a stored SBOM as a CycloneDX 1.5 JSON document. It is
// rebuilt from the stored package list, so it carries names, versions, types and
// purls, but no dependency graph or licences.
func BuildCycloneDX(img SBOMImage, pkgs []SBOMPackage) ([]byte, error) {
	sum := sha256.Sum256([]byte(img.ImageDigest))
	id := hex.EncodeToString(sum[:16])
	serial := fmt.Sprintf("urn:uuid:%s-%s-%s-%s-%s", id[0:8], id[8:12], id[12:16], id[16:20], id[20:32])

	used := map[string]int{}
	components := make([]map[string]interface{}, 0, len(pkgs))
	for _, p := range pkgs {
		ref := p.PURL
		if ref == "" {
			ref = fmt.Sprintf("pkg:%s/%s@%s", p.Type, p.Name, p.Version)
		}
		if n := used[ref]; n > 0 {
			ref = fmt.Sprintf("%s#%d", ref, n)
		}
		used[ref]++
		c := map[string]interface{}{"bom-ref": ref, "type": cycloneDXType(p.Type), "name": p.Name}
		if p.Version != "" {
			c["version"] = p.Version
		}
		if p.PURL != "" {
			c["purl"] = p.PURL
		}
		components = append(components, c)
	}

	doc := map[string]interface{}{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.5",
		"serialNumber": serial,
		"version":      1,
		"metadata": map[string]interface{}{
			"timestamp": img.GeneratedAt.UTC().Format(time.RFC3339),
			"tools": map[string]interface{}{"components": []map[string]interface{}{
				{"type": "application", "name": "LightHouse"},
				{"type": "application", "author": "Aqua Security", "name": "trivy"},
			}},
			"component": map[string]interface{}{"type": "container", "name": img.Image, "bom-ref": img.ImageDigest},
		},
		"components": components,
	}
	return json.MarshalIndent(doc, "", "  ")
}

func cycloneDXType(t string) string {
	switch t {
	case "operating-system", "application", "framework", "library":
		return t
	}
	return "library"
}
