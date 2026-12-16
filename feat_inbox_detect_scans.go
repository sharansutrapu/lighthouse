package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

	"lighthouse/cluster"
	"lighthouse/db"
)

// Built-in detectors that read stored Trivy scan results: critical
// vulnerabilities in a running image (At risk) and images that were never
// scanned or not scanned recently (Stale).
//
// Both work per container, not per image. Visibility follows containers, so an
// item about an image shared by several containers must never reveal the ones a
// user cannot see. Remote containers are covered too: results of scans run
// through the hub are stored here by image name.

const scanMaxAge = 14 * 24 * time.Hour

func init() {
	RegisterDetector(Detector{Name: "critical-vulnerabilities", Kind: "cve", Interval: 10 * time.Minute, Run: runCriticalVulnerabilities})
	RegisterDetector(Detector{Name: "scan-freshness", Kind: "scan_age", Interval: 10 * time.Minute, Run: runScanFreshness})
}

// scanSummary is what the inbox needs from one stored scan.
type scanSummary struct {
	ID        int
	ScannedAt time.Time
	Failed    bool // the scanner stored an error marker instead of a result
	FailError string
	Critical  int
	Fixable   int // critical findings that have a fixed version
	Examples  []string
}

// scanCache keeps parsed results by row id. Scan rows are never updated, only
// added, so a row id identifies its content forever, and the (large) JSON is
// parsed once instead of on every run.
type scanCache struct {
	mu   sync.Mutex
	byID map[int]scanSummary
}

var scanSummaries = &scanCache{byID: map[int]scanSummary{}}

func (c *scanCache) get(id int) (scanSummary, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.byID[id]
	return s, ok
}

func (c *scanCache) put(s scanSummary) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.byID[s.ID] = s
}

func (c *scanCache) retain(ids map[int]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id := range c.byID {
		if !ids[id] {
			delete(c.byID, id)
		}
	}
}

// summarizeScan reads one stored result. Anything that is not a readable scan,
// including the {"Error": "..."} marker the scanner stores for failed scans,
// counts as a failed scan.
func summarizeScan(raw string) scanSummary {
	var doc struct {
		Error   string `json:"Error"`
		Results []struct {
			Vulnerabilities []struct {
				ID        string `json:"VulnerabilityID"`
				Package   string `json:"PkgName"`
				Installed string `json:"InstalledVersion"`
				Fixed     string `json:"FixedVersion"`
				Severity  string `json:"Severity"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return scanSummary{Failed: true, FailError: "the stored scan result could not be read"}
	}
	if strings.TrimSpace(doc.Error) != "" {
		return scanSummary{Failed: true, FailError: safeText(doc.Error, 200)}
	}

	type finding struct {
		text, id string
		fixed    bool
	}
	seen := map[string]bool{}
	var found []finding
	for _, r := range doc.Results {
		for _, v := range r.Vulnerabilities {
			if !strings.EqualFold(v.Severity, "CRITICAL") {
				continue
			}
			key := v.ID + "|" + v.Package + "|" + v.Installed
			if seen[key] {
				continue
			}
			seen[key] = true
			text := fmt.Sprintf("%s (%s %s, no fix yet)", v.ID, v.Package, v.Installed)
			if v.Fixed != "" {
				text = fmt.Sprintf("%s (%s %s → %s)", v.ID, v.Package, v.Installed, v.Fixed)
			}
			found = append(found, finding{text: text, id: v.ID, fixed: v.Fixed != ""})
		}
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].fixed != found[j].fixed {
			return found[i].fixed
		}
		return found[i].id < found[j].id
	})
	sum := scanSummary{Critical: len(found)}
	for i, f := range found {
		if f.fixed {
			sum.Fixable++
		}
		if i < 3 {
			sum.Examples = append(sum.Examples, f.text)
		}
	}
	return sum
}

// loadLatestScans returns the most recent stored scan for each image, keyed by
// the image string as the container reports it. Images that were never scanned
// are absent.
func loadLatestScans(gdb *gorm.DB, images []string) (map[string]scanSummary, error) {
	out := make(map[string]scanSummary, len(images))
	used := map[int]bool{}
	for _, img := range images {
		if _, done := out[img]; done {
			continue
		}
		candidates := []string{img}
		if canon := canonicalImageRef(img); canon != img {
			candidates = append(candidates, canon)
		}
		var meta db.ImageScanResult
		if err := gdb.Select("id", "image", "created_at").Where("image IN ?", candidates).
			Order("created_at DESC, id DESC").Limit(1).Find(&meta).Error; err != nil {
			return out, err
		}
		if meta.ID == 0 {
			continue
		}
		sum, ok := scanSummaries.get(meta.ID)
		if !ok {
			var row db.ImageScanResult
			if err := gdb.Select("id", "result").Where("id = ?", meta.ID).Limit(1).Find(&row).Error; err != nil {
				return out, err
			}
			sum = summarizeScan(row.Result)
			sum.ID, sum.ScannedAt = meta.ID, meta.CreatedAt
			scanSummaries.put(sum)
		}
		used[meta.ID] = true
		out[img] = sum
	}
	scanSummaries.retain(used)
	return out, nil
}

func runningImages(containers []InboxContainer) []string {
	seen := map[string]bool{}
	var images []string
	for _, c := range containers {
		if c.State == stateRunning && c.Image != "" && !seen[c.Image] {
			seen[c.Image] = true
			images = append(images, c.Image)
		}
	}
	sort.Strings(images)
	return images
}

func scanAction() AttentionAction {
	return AttentionAction{Label: "Open vulnerability scans", URL: "/scans"}
}

// ─── critical vulnerabilities ────────────────────────────────────────────────

func runCriticalVulnerabilities(ctx context.Context, env DetectorEnv) ([]AttentionInput, error) {
	containers, err := env.Containers(ctx)
	scans, scanErr := loadLatestScans(env.DB, runningImages(containers))
	if scanErr != nil {
		return nil, scanErr
	}
	return criticalVulnerabilityItems(containers, scans, env.Now), err
}

func criticalVulnerabilityItems(containers []InboxContainer, scans map[string]scanSummary, now time.Time) []AttentionInput {
	var items []AttentionInput
	for _, c := range containers {
		sum, ok := scans[c.Image]
		if c.State != stateRunning || !ok || sum.Failed || sum.Critical == 0 {
			continue
		}
		vulns := countOf(sum.Critical, "critical vulnerability", "critical vulnerabilities")
		detail := fmt.Sprintf("The last scan of %s (%s ago) found %s, and %s runs that image right now.",
			c.Image, humanDuration(now.Sub(sum.ScannedAt)), vulns, c.Name)
		switch {
		case sum.Fixable == sum.Critical:
			detail += " All of them have a fixed version, so updating the image resolves them."
		case sum.Fixable > 0:
			detail += fmt.Sprintf(" %d of them have a fixed version, so updating the image resolves those.", sum.Fixable)
		default:
			detail += " None has a fixed version yet; consider limiting what the container can reach until one is released."
		}
		ev := containerEvidence(c)
		ev["critical_vulnerabilities"] = sum.Critical
		ev["with_a_fix"] = sum.Fixable
		ev["scanned_at"] = sum.ScannedAt.UTC().Format(time.RFC3339)
		ev["examples"] = strings.Join(sum.Examples, "; ")
		items = append(items, containerItem(c, "risk:cve", AttentionHigh,
			fmt.Sprintf("%s runs an image with %s", c.Name, vulns), detail, ev,
			scanAction(), openContainerAction(c)))
	}
	return items
}

// ─── scan freshness ──────────────────────────────────────────────────────────

// inboxSpokeSupports tells whether a spoke can run scans; tests replace it.
var inboxSpokeSupports = cluster.SpokeSupports

func runScanFreshness(ctx context.Context, env DetectorEnv) ([]AttentionInput, error) {
	containers, err := env.Containers(ctx)
	scans, scanErr := loadLatestScans(env.DB, runningImages(containers))
	if scanErr != nil {
		return nil, scanErr
	}
	canScan := func(c InboxContainer) bool { return !c.Remote || inboxSpokeSupports(c.NodeID, "scan") }
	return scanFreshnessItems(containers, scans, env.Now, canScan), err
}

func scanFreshnessItems(containers []InboxContainer, scans map[string]scanSummary, now time.Time, canScan func(InboxContainer) bool) []AttentionInput {
	var items []AttentionInput
	for _, c := range containers {
		if c.State != stateRunning || c.Image == "" || !canScan(c) {
			continue
		}
		ev := containerEvidence(c)
		var title, detail string
		sum, scanned := scans[c.Image]
		switch {
		case !scanned:
			ev["last_scan"] = "never"
			title = fmt.Sprintf("The image of %s has never been scanned", c.Name)
			detail = fmt.Sprintf("%s has no vulnerability scan on record, so nothing is known about security problems in the image %s runs. Run a scan to find out.", c.Image, c.Name)
		case sum.Failed:
			ev["last_scan"] = sum.ScannedAt.UTC().Format(time.RFC3339)
			ev["scan_error"] = sum.FailError
			title = fmt.Sprintf("The last vulnerability scan of %s's image failed", c.Name)
			detail = fmt.Sprintf("The most recent scan of %s (%s ago) did not produce a result: %s. Nothing is known about security problems in the image until a scan succeeds.",
				c.Image, humanDuration(now.Sub(sum.ScannedAt)), sum.FailError)
		case now.Sub(sum.ScannedAt) > scanMaxAge:
			age := now.Sub(sum.ScannedAt)
			ev["last_scan"] = sum.ScannedAt.UTC().Format(time.RFC3339)
			title = fmt.Sprintf("The image of %s was last scanned %s ago", c.Name, humanDuration(age))
			detail = fmt.Sprintf("%s was last scanned %s ago. New vulnerabilities are published every day, so a result this old says little about the image %s runs today.",
				c.Image, humanDuration(age), c.Name)
		default:
			continue
		}
		items = append(items, containerItem(c, "stale:scan", AttentionLow, title, detail, ev, scanAction(), openContainerAction(c)))
	}
	return items
}
