package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/distribution/reference"
)

// OpenVEX (https://openvex.dev) interchange for suppressions. Suppressions are
// exported as "not_affected" statements carrying the reason as the impact
// statement; imported statements with status not_affected or fixed become
// image-scoped suppressions.

const (
	vexContext         = "https://openvex.dev/ns/v0.2.0"
	maxVEXStatements   = 500
	maxVEXProducts     = 50
	vexStatusNotAffect = "not_affected"
	vexStatusFixed     = "fixed"
)

// VEXVulnerability accepts both the object form {"name": "CVE-..."} and the
// bare string used by early OpenVEX documents.
type VEXVulnerability struct {
	Name string `json:"name,omitempty"`
	ID   string `json:"@id,omitempty"`
}

func (v *VEXVulnerability) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		v.Name = s
		return nil
	}
	type plain VEXVulnerability
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*v = VEXVulnerability(p)
	return nil
}

// VEXProduct identifies what a statement is about.
type VEXProduct struct {
	ID string `json:"@id"`
}

// VEXStatement is one OpenVEX statement.
type VEXStatement struct {
	Vulnerability   VEXVulnerability `json:"vulnerability"`
	Products        []VEXProduct     `json:"products"`
	Status          string           `json:"status"`
	Justification   string           `json:"justification,omitempty"`
	ImpactStatement string           `json:"impact_statement,omitempty"`
	Timestamp       string           `json:"timestamp,omitempty"`
}

// VEXDocument is an OpenVEX document.
type VEXDocument struct {
	Context    string         `json:"@context"`
	ID         string         `json:"@id"`
	Author     string         `json:"author"`
	Role       string         `json:"role,omitempty"`
	Timestamp  string         `json:"timestamp"`
	Version    int            `json:"version"`
	Statements []VEXStatement `json:"statements"`
}

// BuildOpenVEX renders suppressions as an OpenVEX document. Global and team
// suppressions are not about one image, so their statements name a
// LightHouse scope as the product.
func BuildOpenVEX(rows []VulnSuppression, author string, now time.Time) VEXDocument {
	doc := VEXDocument{
		Context:    vexContext,
		Author:     author,
		Role:       "Document Creator",
		Timestamp:  now.UTC().Format(time.RFC3339),
		Version:    1,
		Statements: []VEXStatement{},
	}
	for _, r := range rows {
		product := "urn:lighthouse:scope:global"
		switch r.Scope {
		case ScopeImage:
			product = ImagePURL(r.Image)
		case ScopeTeam:
			product = "urn:lighthouse:scope:team"
			if r.TeamID != nil {
				product = fmt.Sprintf("urn:lighthouse:scope:team:%d", *r.TeamID)
			}
		}
		impact := r.Reason
		if r.Owner != "" {
			impact += " (owner: " + r.Owner + ")"
		}
		doc.Statements = append(doc.Statements, VEXStatement{
			Vulnerability:   VEXVulnerability{Name: r.VulnID},
			Products:        []VEXProduct{{ID: product}},
			Status:          vexStatusNotAffect,
			ImpactStatement: impact,
			Timestamp:       r.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	sum := sha256.Sum256([]byte(doc.Timestamp + fmt.Sprint(len(doc.Statements)) + author))
	doc.ID = "urn:lighthouse:vex:" + hex.EncodeToString(sum[:8])
	return doc
}

// ImagePURL renders an image reference as an OCI package URL.
func ImagePURL(ref string) string {
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return "pkg:oci/" + url.PathEscape(ref)
	}
	purl := "pkg:oci/" + url.PathEscape(path.Base(reference.Path(named)))
	if d, ok := named.(reference.Digested); ok {
		purl += "@" + url.PathEscape(d.Digest().String())
	}
	q := url.Values{}
	q.Set("repository_url", reference.TrimNamed(named).Name())
	if t, ok := named.(reference.Tagged); ok {
		q.Set("tag", t.Tag())
	}
	return purl + "?" + q.Encode()
}

// ParseOpenVEX reads an OpenVEX document, enforcing the size limits.
func ParseOpenVEX(raw []byte) (*VEXDocument, error) {
	var doc VEXDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("unreadable OpenVEX document: %w", err)
	}
	if !strings.HasPrefix(doc.Context, "https://openvex.dev/ns") {
		return nil, errors.New("not an OpenVEX document")
	}
	if len(doc.Statements) > maxVEXStatements {
		return nil, fmt.Errorf("an OpenVEX document may hold at most %d statements", maxVEXStatements)
	}
	for _, s := range doc.Statements {
		if len(s.Products) > maxVEXProducts {
			return nil, fmt.Errorf("a statement may name at most %d products", maxVEXProducts)
		}
	}
	return &doc, nil
}

// VEXVulnID returns the vulnerability identifier a statement is about.
func (s VEXStatement) VEXVulnID() string {
	if n := strings.TrimSpace(s.Vulnerability.Name); n != "" {
		return n
	}
	return strings.TrimSpace(s.Vulnerability.ID)
}

// SuppressesVulnerability reports whether the status means "no action needed":
// not_affected and fixed do; affected and under_investigation do not.
func (s VEXStatement) SuppressesVulnerability() bool {
	return s.Status == vexStatusNotAffect || s.Status == vexStatusFixed
}

// ImageRefFromProduct resolves a product identifier to an image reference: an
// OCI package URL (using its repository_url and tag, or the digest) or a plain
// image reference.
func ImageRefFromProduct(id string) (string, bool) {
	id = strings.TrimSpace(id)
	if rest, ok := strings.CutPrefix(id, "pkg:oci/"); ok {
		base, query, _ := strings.Cut(rest, "?")
		q, err := url.ParseQuery(query)
		if err != nil {
			return "", false
		}
		repo := q.Get("repository_url")
		if repo == "" {
			name, digest, _ := strings.Cut(base, "@")
			unescaped, err := url.PathUnescape(name)
			if err != nil {
				return "", false
			}
			repo = unescaped
			if digest != "" {
				if d, err := url.PathUnescape(digest); err == nil {
					repo += "@" + d
				}
			}
		} else if tag := q.Get("tag"); tag != "" {
			repo += ":" + tag
		} else if _, digest, found := strings.Cut(base, "@"); found {
			if d, err := url.PathUnescape(digest); err == nil {
				repo += "@" + d
			}
		}
		if ValidateImageName(repo) != nil {
			return "", false
		}
		return CanonicalRef(repo), true
	}
	if strings.HasPrefix(id, "pkg:") || strings.HasPrefix(id, "urn:") || ValidateImageName(id) != nil {
		return "", false
	}
	return CanonicalRef(id), true
}
