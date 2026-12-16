package scanner

import (
	"time"

	"lighthouse/db"
)

// Suppression scopes.
const (
	ScopeGlobal = "global"
	ScopeImage  = "image"
	ScopeTeam   = "team"
)

// MaxSuppressionDays is the longest a suppression may last. Accepted risk has
// to be re-decided at least yearly, so there is no way to suppress for good.
const MaxSuppressionDays = 365

// VulnSuppression hides one vulnerability ID from scan results until it
// expires, with a recorded reason and owner.
//
//   - global: hidden everywhere (scans, gates, alerts)
//   - image:  hidden for one image reference (Image holds its canonical form)
//   - team:   hidden only in the views of one team's members; gates, alerts and
//     attention items ignore team suppressions
type VulnSuppression struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	VulnID      string    `gorm:"index;size:64;not null" json:"vuln_id"`
	Scope       string    `gorm:"index;size:16;not null" json:"scope"`
	Image       string    `gorm:"index;size:512" json:"image,omitempty"`
	TeamID      *uint     `gorm:"index" json:"team_id,omitempty"`
	Reason      string    `gorm:"size:1000;not null" json:"reason"`
	Owner       string    `gorm:"size:128" json:"owner"`
	ExpiresAt   time.Time `gorm:"index;not null" json:"expires_at"`
	CreatedBy   string    `gorm:"size:128" json:"created_by"`
	CreatedByID uint      `json:"created_by_id"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// VulnIntel is the exploit-likelihood data cached for one CVE: its EPSS score
// and percentile (FIRST) and whether CISA lists it as known exploited.
type VulnIntel struct {
	CVE        string    `gorm:"primaryKey;size:32" json:"cve"`
	EPSS       float64   `json:"epss"`
	Percentile float64   `json:"percentile"`
	KEV        bool      `json:"kev"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// SBOMImage records that an SBOM exists for one image content digest.
type SBOMImage struct {
	ImageDigest  string    `gorm:"primaryKey;size:80" json:"image_digest"`
	Image        string    `gorm:"index;size:512" json:"image"` // reference used when it was generated
	PackageCount int       `json:"package_count"`
	Truncated    bool      `json:"truncated"`
	GeneratedAt  time.Time `gorm:"index" json:"generated_at"`
}

// SBOMPackage is one package found in an image. NameKey is the lower-cased name
// that searches compare against (so matching is case-insensitive on every
// database).
type SBOMPackage struct {
	ID          uint   `gorm:"primaryKey" json:"-"`
	ImageDigest string `gorm:"index;size:80;not null" json:"image_digest"`
	Name        string `gorm:"size:256;not null" json:"name"`
	NameKey     string `gorm:"index;size:256;not null" json:"-"`
	Version     string `gorm:"size:128" json:"version"`
	Type        string `gorm:"size:32" json:"type"`
	PURL        string `gorm:"size:1024" json:"purl,omitempty"`
}

func init() {
	db.RegisterModels(&VulnSuppression{}, &VulnIntel{}, &SBOMImage{}, &SBOMPackage{})
}
