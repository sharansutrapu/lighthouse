package scanner

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/distribution/reference"
)

// Finding is one vulnerability reported for an image.
type Finding struct {
	VulnerabilityID  string `json:"vulnerability_id"`
	PkgName          string `json:"package"`
	InstalledVersion string `json:"installed_version"`
	FixedVersion     string `json:"fixed_version,omitempty"`
	Severity         string `json:"severity"`
	Title            string `json:"title,omitempty"`
	PrimaryURL       string `json:"primary_url,omitempty"`
	Target           string `json:"target,omitempty"`
}

// Key identifies a finding for comparison between scans.
func (f Finding) Key() string {
	return f.VulnerabilityID + "\x00" + f.PkgName + "\x00" + f.InstalledVersion
}

// FixAvailable reports whether a fixed version is known.
func (f Finding) FixAvailable() bool {
	return strings.TrimSpace(f.FixedVersion) != ""
}

// SeverityRank orders severities, worst first being highest.
func SeverityRank(severity string) int {
	switch NormalizeSeverity(severity) {
	case "CRITICAL":
		return 5
	case "HIGH":
		return 4
	case "MEDIUM":
		return 3
	case "LOW":
		return 2
	}
	return 1
}

// NormalizeSeverity upper-cases a severity and maps anything unrecognised to
// UNKNOWN, as Trivy does.
func NormalizeSeverity(severity string) string {
	switch s := strings.ToUpper(strings.TrimSpace(severity)); s {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return s
	}
	return "UNKNOWN"
}

// Report is the parsed content of a stored scan result.
type Report struct {
	// Error is set when the stored result is a failure marker rather than a
	// report (the scan itself failed).
	Error    string
	Findings []Finding
}

type trivyReport struct {
	Error   string `json:"Error"`
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
			PrimaryURL       string `json:"PrimaryURL"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

// ParseReport extracts the findings from a stored Trivy JSON result.
func ParseReport(raw string) (*Report, error) {
	var tr trivyReport
	if strings.TrimSpace(raw) == "" {
		return &Report{}, nil
	}
	if err := json.Unmarshal([]byte(raw), &tr); err != nil {
		return nil, fmt.Errorf("unreadable scan result: %w", err)
	}
	rep := &Report{Error: tr.Error}
	for _, r := range tr.Results {
		for _, v := range r.Vulnerabilities {
			rep.Findings = append(rep.Findings, Finding{
				VulnerabilityID:  v.VulnerabilityID,
				PkgName:          v.PkgName,
				InstalledVersion: v.InstalledVersion,
				FixedVersion:     v.FixedVersion,
				Severity:         NormalizeSeverity(v.Severity),
				Title:            v.Title,
				PrimaryURL:       v.PrimaryURL,
				Target:           r.Target,
			})
		}
	}
	return rep, nil
}

// SortFindings orders findings worst first, then by ID, package and version, so
// output is deterministic.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.VulnerabilityID != b.VulnerabilityID {
			return a.VulnerabilityID < b.VulnerabilityID
		}
		if a.PkgName != b.PkgName {
			return a.PkgName < b.PkgName
		}
		if a.InstalledVersion != b.InstalledVersion {
			return a.InstalledVersion < b.InstalledVersion
		}
		return a.Target < b.Target
	})
}

// Diff is the comparison of two scans of an image.
type Diff struct {
	New       []Finding `json:"new"`
	Fixed     []Finding `json:"fixed"`
	Unchanged []Finding `json:"unchanged"`
}

// DiffFindings compares two scans by VulnerabilityID, package and installed
// version. A finding listed under several targets counts once.
func DiffFindings(from, to []Finding) Diff {
	index := func(fs []Finding) map[string]Finding {
		m := make(map[string]Finding, len(fs))
		for _, f := range fs {
			if _, dup := m[f.Key()]; !dup {
				m[f.Key()] = f
			}
		}
		return m
	}
	before, after := index(from), index(to)
	d := Diff{New: []Finding{}, Fixed: []Finding{}, Unchanged: []Finding{}}
	for k, f := range after {
		if _, ok := before[k]; ok {
			d.Unchanged = append(d.Unchanged, f)
		} else {
			d.New = append(d.New, f)
		}
	}
	for k, f := range before {
		if _, ok := after[k]; !ok {
			d.Fixed = append(d.Fixed, f)
		}
	}
	SortFindings(d.New)
	SortFindings(d.Fixed)
	SortFindings(d.Unchanged)
	return d
}

// Counts tallies findings by severity.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
	Total    int `json:"total"`
	Fixable  int `json:"fixable"`
}

// CountFindings tallies findings.
func CountFindings(fs []Finding) Counts {
	var c Counts
	for _, f := range fs {
		c.Total++
		if f.FixAvailable() {
			c.Fixable++
		}
		switch NormalizeSeverity(f.Severity) {
		case "CRITICAL":
			c.Critical++
		case "HIGH":
			c.High++
		case "MEDIUM":
			c.Medium++
		case "LOW":
			c.Low++
		default:
			c.Unknown++
		}
	}
	return c
}

// CanonicalRef normalises an image reference so that "alpine", "alpine:latest"
// and "docker.io/library/alpine:latest" compare equal. Values that are not
// valid references (image IDs, junk) are returned trimmed.
func CanonicalRef(ref string) string {
	ref = strings.TrimSpace(ref)
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return ref
	}
	return reference.TagNameOnly(named).String()
}

// SameImage reports whether two references name the same image.
func SameImage(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return a == b || CanonicalRef(a) == CanonicalRef(b)
}

// RefVariants lists the forms under which scans of ref may have been stored:
// as given, canonical, and the short form Docker displays.
func RefVariants(ref string) []string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil
	}
	out := []string{ref}
	add := func(s string) {
		for _, v := range out {
			if v == s {
				return
			}
		}
		out = append(out, s)
	}
	if named, err := reference.ParseNormalizedNamed(ref); err == nil {
		tagged := reference.TagNameOnly(named)
		add(tagged.String())
		add(reference.FamiliarString(tagged))
		add(reference.FamiliarString(named))
	}
	return out
}
