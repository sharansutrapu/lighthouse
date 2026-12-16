package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"lighthouse/db"
)

// SuppressionInfo is what a view shows about why a finding is hidden.
type SuppressionInfo struct {
	ID        uint      `json:"id"`
	Scope     string    `json:"scope"`
	Reason    string    `json:"reason"`
	Owner     string    `json:"owner"`
	ExpiresAt time.Time `json:"expires_at"`
}

func infoOf(s *VulnSuppression) SuppressionInfo {
	return SuppressionInfo{ID: s.ID, Scope: s.Scope, Reason: s.Reason, Owner: s.Owner, ExpiresAt: s.ExpiresAt}
}

// SuppressionSet is the set of suppressions in force at one moment. A
// suppression that has expired is simply not part of it, so expiry needs no
// clean-up job to take effect.
type SuppressionSet struct {
	byVuln map[string][]VulnSuppression
}

// NewSuppressionSet builds the set from rows, leaving out the expired ones.
func NewSuppressionSet(rows []VulnSuppression, now time.Time) *SuppressionSet {
	s := &SuppressionSet{byVuln: map[string][]VulnSuppression{}}
	for _, r := range rows {
		if !r.ExpiresAt.After(now) {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(r.VulnID))
		s.byVuln[key] = append(s.byVuln[key], r)
	}
	return s
}

// LoadSuppressions reads the suppressions in force at now. The table is small,
// so expiry is judged here rather than in SQL, where time comparison depends on
// how the database stores timestamps.
func LoadSuppressions(now time.Time) (*SuppressionSet, error) {
	var rows []VulnSuppression
	if err := db.GormDB.Find(&rows).Error; err != nil {
		return nil, err
	}
	return NewSuppressionSet(rows, now), nil
}

// Any reports whether any suppression is in force.
func (s *SuppressionSet) Any() bool {
	return s != nil && len(s.byVuln) > 0
}

// Match returns the suppression that hides vulnID for an image, or nil. Image
// suppressions win over team ones, which win over global ones. teamID is the
// viewer's team; pass 0 where there is no viewer (gates, alerts), because team
// suppressions only change what that team's members see.
func (s *SuppressionSet) Match(vulnID, image string, teamID uint) *VulnSuppression {
	if s == nil {
		return nil
	}
	candidates := s.byVuln[strings.ToUpper(strings.TrimSpace(vulnID))]
	var best *VulnSuppression
	bestRank := 0
	for i := range candidates {
		c := &candidates[i]
		rank := 0
		switch c.Scope {
		case ScopeImage:
			if SameImage(c.Image, image) {
				rank = 3
			}
		case ScopeTeam:
			if teamID != 0 && c.TeamID != nil && *c.TeamID == teamID {
				rank = 2
			}
		case ScopeGlobal:
			rank = 1
		}
		if rank > bestRank {
			best, bestRank = c, rank
		}
	}
	return best
}

// SuppressedFinding is a hidden finding together with the reason.
type SuppressedFinding struct {
	Finding
	Suppression SuppressionInfo `json:"suppression"`
}

// Intel is the exploit-likelihood data known for one CVE.
type Intel struct {
	EPSS       float64
	Percentile float64
	KEV        bool
}

// ViewOptions say how a stored report is presented.
type ViewOptions struct {
	// Image is the reference the report belongs to (for image suppressions).
	Image string
	// TeamID is the viewer's team, or 0.
	TeamID uint
	// Suppressions are the suppressions in force; nil shows everything.
	Suppressions *SuppressionSet
	// IncludeSuppressed keeps suppressed findings in the report, flagged,
	// instead of removing them.
	IncludeSuppressed bool
	// FixableOnly drops findings without a fixed version.
	FixableOnly bool
	// Enrich adds epss, epss_percentile, kev, fix_available and priority to
	// every finding, using Intel.
	Enrich bool
	Intel  map[string]Intel
	// Count asks for the counts even when nothing else applies.
	Count bool
}

// View is a stored report as presented to one viewer.
type View struct {
	// Result is the Trivy JSON with suppressed findings removed (or flagged) and
	// the enrichment added. It is the stored text itself when nothing changed.
	Result string
	// Suppressed lists the findings the viewer's suppressions hide.
	Suppressed []SuppressedFinding
	// Counts tallies the findings in Result; it is only filled in (Counted) when
	// the report was actually examined.
	Counts  Counts
	Counted bool
	// Error is set when the stored result is a failure marker.
	Error string
}

// mentionedIn reports whether any suppressed ID occurs in the raw report, so a
// report no suppression touches never has to be parsed.
func (s *SuppressionSet) mentionedIn(raw string) bool {
	if !s.Any() {
		return false
	}
	lower := strings.ToLower(raw)
	for id := range s.byVuln {
		if strings.Contains(lower, strings.ToLower(id)) {
			return true
		}
	}
	return false
}

// BuildView applies suppressions, the fixable filter and enrichment to a stored
// result. All other fields of the Trivy report are preserved. A report that
// nothing applies to is returned as stored, without being parsed, unless
// opts.Count asks for the counts.
func BuildView(raw string, opts ViewOptions) (View, error) {
	var view View
	if strings.TrimSpace(raw) == "" {
		return View{Result: raw}, nil
	}
	if !opts.Count && !opts.Enrich && !opts.FixableOnly && !opts.Suppressions.mentionedIn(raw) {
		return View{Result: raw}, nil
	}
	view.Counted = true
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var doc map[string]interface{}
	if err := dec.Decode(&doc); err != nil {
		return view, fmt.Errorf("unreadable scan result: %w", err)
	}
	if msg, ok := doc["Error"].(string); ok && msg != "" {
		return View{Result: raw, Error: msg}, nil
	}

	changed := false
	results, _ := doc["Results"].([]interface{})
	for _, r := range results {
		target, ok := r.(map[string]interface{})
		if !ok {
			continue
		}
		targetName, _ := target["Target"].(string)
		vulns, ok := target["Vulnerabilities"].([]interface{})
		if !ok {
			continue
		}
		kept := make([]interface{}, 0, len(vulns))
		for _, item := range vulns {
			vuln, ok := item.(map[string]interface{})
			if !ok {
				kept = append(kept, item)
				continue
			}
			f := findingFromMap(vuln, targetName)
			if opts.FixableOnly && !f.FixAvailable() {
				changed = true
				continue
			}
			if hit := opts.Suppressions.Match(f.VulnerabilityID, opts.Image, opts.TeamID); hit != nil {
				view.Suppressed = append(view.Suppressed, SuppressedFinding{Finding: f, Suppression: infoOf(hit)})
				if !opts.IncludeSuppressed {
					changed = true
					continue
				}
				vuln["suppressed"] = true
				vuln["suppression"] = infoOf(hit)
				changed = true
			}
			if opts.Enrich {
				annotate(vuln, f, opts.Intel)
				changed = true
			}
			view.Counts = addCount(view.Counts, f)
			kept = append(kept, vuln)
		}
		if len(kept) == 0 {
			delete(target, "Vulnerabilities")
		} else {
			target["Vulnerabilities"] = kept
		}
	}

	if !changed {
		view.Result = raw
		return view, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return View{}, err
	}
	view.Result = strings.TrimRight(buf.String(), "\n")
	return view, nil
}

func addCount(c Counts, f Finding) Counts {
	n := CountFindings([]Finding{f})
	c.Critical += n.Critical
	c.High += n.High
	c.Medium += n.Medium
	c.Low += n.Low
	c.Unknown += n.Unknown
	c.Total += n.Total
	c.Fixable += n.Fixable
	return c
}

func findingFromMap(v map[string]interface{}, target string) Finding {
	str := func(key string) string {
		s, _ := v[key].(string)
		return s
	}
	return Finding{
		VulnerabilityID:  str("VulnerabilityID"),
		PkgName:          str("PkgName"),
		InstalledVersion: str("InstalledVersion"),
		FixedVersion:     str("FixedVersion"),
		Severity:         NormalizeSeverity(str("Severity")),
		Title:            str("Title"),
		PrimaryURL:       str("PrimaryURL"),
		Target:           target,
	}
}

func annotate(vuln map[string]interface{}, f Finding, intel map[string]Intel) {
	vuln["fix_available"] = f.FixAvailable()
	in, known := intel[strings.ToUpper(f.VulnerabilityID)]
	if known {
		vuln["epss"] = in.EPSS
		vuln["epss_percentile"] = in.Percentile
	} else {
		vuln["epss"] = nil
		vuln["epss_percentile"] = nil
	}
	vuln["kev"] = known && in.KEV
	p := Priority(f.Severity, known && in.KEV, in.EPSS, f.FixAvailable())
	vuln["priority"] = p
	vuln["priority_band"] = PriorityBand(p)
}
