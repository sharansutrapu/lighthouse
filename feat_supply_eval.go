package main

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"lighthouse/alerts"
	"lighthouse/cluster"
	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/moby/moby/client"
	"gorm.io/gorm/clause"
)

func init() {
	db.RegisterModels(&VulnNotified{})
}

// VulnNotified records that an alert was sent for an (image, vulnerability)
// pair, so each pair raises the alert once however often the image is scanned.
type VulnNotified struct {
	ID         uint      `gorm:"primaryKey"`
	Image      string    `gorm:"size:512;not null;uniqueIndex:idx_vuln_notified"`
	VulnID     string    `gorm:"size:64;not null;uniqueIndex:idx_vuln_notified"`
	NotifiedAt time.Time `gorm:"index"`
}

// ─── gate ────────────────────────────────────────────────────────────────────

// GatePolicy says what makes an image unacceptable for the update, GitOps and
// catalog features that gate on vulnerabilities. A zero policy blocks nothing;
// DefaultGatePolicy is the recommended starting point.
type GatePolicy struct {
	// BlockCriticalFixable blocks an image with a critical vulnerability that has
	// a fix available.
	BlockCriticalFixable bool
	// BlockKEV blocks an image with a vulnerability CISA lists as known exploited.
	BlockKEV bool
	// EPSSThreshold blocks an image with a vulnerability whose EPSS score is at
	// least this value (0 disables the check).
	EPSSThreshold float64
	// RequireScan blocks an image that has no usable scan; otherwise such an
	// image is allowed with a warning.
	RequireScan bool
	// MaxScanAge treats a scan older than this as no scan (0 = any age).
	MaxScanAge time.Duration
	// ScanIfMissing scans the image first when it has no usable scan, using the
	// server's Docker client. This can take minutes.
	ScanIfMissing bool
}

// DefaultGatePolicy blocks critical vulnerabilities that can be fixed, known
// exploited ones, and anything with a very high exploit probability.
func DefaultGatePolicy() GatePolicy {
	return GatePolicy{BlockCriticalFixable: true, BlockKEV: true, EPSSThreshold: 0.5}
}

// GateReason is one reason an image was blocked.
type GateReason struct {
	Code     string   `json:"code"`
	Message  string   `json:"message"`
	Findings []string `json:"findings,omitempty"`
}

// GateDecision is the verdict on one image.
type GateDecision struct {
	Allowed     bool           `json:"allowed"`
	Image       string         `json:"image"`
	Reasons     []GateReason   `json:"reasons"`
	Warnings    []string       `json:"warnings"`
	Scanned     bool           `json:"scanned"`
	ScanID      int            `json:"scan_id,omitempty"`
	ScannedAt   *time.Time     `json:"scanned_at,omitempty"`
	ImageDigest string         `json:"image_digest,omitempty"`
	Counts      scanner.Counts `json:"counts"`
	Suppressed  int            `json:"suppressed"`
}

const gateListMax = 5

func gateIDs(fs []supplyFinding) []string {
	var out []string
	for _, f := range fs {
		if len(out) == gateListMax {
			out = append(out, fmt.Sprintf("and %d more", len(fs)-gateListMax))
			break
		}
		out = append(out, f.VulnerabilityID+" ("+f.PkgName+")")
	}
	return out
}

// VulnerabilityGate decides whether an image may be deployed, from its stored
// scan: findings hidden by a global or image suppression do not count. Team
// suppressions only change what a team's members see and never unblock an
// image. The update, GitOps and catalog features call it before applying a
// change; with policy.ScanIfMissing it scans an unscanned image first.
func VulnerabilityGate(ctx context.Context, image string, policy GatePolicy) GateDecision {
	image = strings.TrimSpace(image)
	d := GateDecision{Allowed: true, Image: image, Reasons: []GateReason{}, Warnings: []string{}}
	if image == "" || len(image) > 512 || scanner.ValidateImageName(image) != nil {
		d.Allowed = false
		d.Reasons = append(d.Reasons, GateReason{Code: "invalid_image", Message: "The image reference is not valid."})
		return d
	}

	row, err := scanner.LatestScan(image)
	problem := gateScanProblem(row, err, policy)
	if problem != "" && policy.ScanIfMissing {
		if cli := supplyClient(); cli != nil {
			if _, scanErr := scanner.ExecuteAndSaveScan(ctx, cli, image); scanErr != nil {
				d.Warnings = append(d.Warnings, "Scanning the image failed: "+supplyTruncate(scanErr.Error(), 300))
			}
			row, err = scanner.LatestScan(image)
			problem = gateScanProblem(row, err, policy)
		} else {
			d.Warnings = append(d.Warnings, "The image could not be scanned: no Docker client is available.")
		}
	}
	if problem != "" {
		if policy.RequireScan {
			d.Allowed = false
			d.Reasons = append(d.Reasons, GateReason{Code: "not_scanned", Message: problem})
		} else {
			d.Warnings = append(d.Warnings, problem)
		}
		return d
	}

	rep, _ := scanner.ParseReport(row.Result)
	set, _ := scanner.LoadSuppressions(time.Now())
	var findings []scanner.Finding
	for _, f := range rep.Findings {
		if set.Match(f.VulnerabilityID, row.Image, 0) != nil {
			d.Suppressed++
			continue
		}
		findings = append(findings, f)
	}
	enriched := supplyEnrichAll(findings, supplyIntelFor(findings))
	scannedAt := row.CreatedAt
	d.Scanned, d.ScanID, d.ScannedAt, d.ImageDigest = true, row.ID, &scannedAt, row.ImageDigest
	d.Counts = scanner.CountFindings(findings)

	var critical, kev, likely []supplyFinding
	for _, f := range enriched {
		if f.Severity == "CRITICAL" && f.FixAvailable {
			critical = append(critical, f)
		}
		if f.KEV {
			kev = append(kev, f)
		}
		if policy.EPSSThreshold > 0 && f.EPSS != nil && *f.EPSS >= policy.EPSSThreshold {
			likely = append(likely, f)
		}
	}
	block := func(code, msg string, fs []supplyFinding) {
		d.Allowed = false
		d.Reasons = append(d.Reasons, GateReason{Code: code, Message: msg, Findings: gateIDs(fs)})
	}
	if policy.BlockCriticalFixable && len(critical) > 0 {
		block("critical_fixable", fmt.Sprintf("%d critical vulnerabilit%s with a fix available.", len(critical), supplyPlural(len(critical))), critical)
	}
	if policy.BlockKEV && len(kev) > 0 {
		block("known_exploited", fmt.Sprintf("%d vulnerabilit%s listed by CISA as known to be exploited.", len(kev), supplyPlural(len(kev))), kev)
	}
	if len(likely) > 0 {
		block("epss_high", fmt.Sprintf("%d vulnerabilit%s with an EPSS score of %.2f or more.", len(likely), supplyPlural(len(likely)), policy.EPSSThreshold), likely)
	}
	return d
}

func supplyPlural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// gateScanProblem explains why a stored scan cannot be used for a decision, or
// returns "" when it can.
func gateScanProblem(row *db.ImageScanResult, err error, policy GatePolicy) string {
	if err != nil || row == nil {
		return "The image has not been scanned."
	}
	rep, perr := scanner.ParseReport(row.Result)
	switch {
	case perr != nil:
		return "The latest scan of this image is unreadable."
	case rep.Error != "":
		return "The latest scan of this image failed: " + supplyTruncate(rep.Error, 200)
	case policy.MaxScanAge > 0 && time.Since(row.CreatedAt) > policy.MaxScanAge:
		return fmt.Sprintf("The latest scan of this image is older than %s.", policy.MaxScanAge)
	}
	return ""
}

// ─── scan notifications ─────────────────────────────────────────────────────

// supplyNotifyMode says what an evaluation may do about the (image, CVE) pairs
// that were never alerted before.
type supplyNotifyMode int

const (
	// supplyNotifyNone raises and retires attention items only.
	supplyNotifyNone supplyNotifyMode = iota
	// supplyNotifyBaseline also records the pairs as notified without alerting,
	// for findings that existed before alerting started.
	supplyNotifyBaseline
	// supplyNotifyAlert records the pairs and sends one grouped alert per image.
	supplyNotifyAlert
)

// supplyEmitAlert sends the vulnerability_found alert; tests replace it.
var supplyEmitAlert = func(container, details string) {
	alerts.Global.TriggerContainerEvent("vulnerability_found", container, details)
}

const (
	supplyAttentionSource = "supply"
	supplyAttentionKind   = "vuln"
	supplyNotablePerImage = 10
	supplyAlertListMax    = 10
	supplyAttentionKeyMax = 240
)

// supplyRunning maps the canonical reference of every running image to the
// names of the containers using it, on this host and on spokes. ok is false
// when it could not be determined, in which case nothing may be concluded from
// it (an unreachable Docker daemon must not close attention items).
func supplyRunning(ctx context.Context, cli *client.Client) (map[string][]string, bool) {
	out := map[string][]string{}
	if cli == nil && LighthouseMode != "hub" {
		return out, false
	}
	ok := true
	if cli != nil {
		listCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		res, err := cli.ContainerList(listCtx, client.ContainerListOptions{All: false})
		cancel()
		if err != nil {
			ok = false
		} else {
			for _, ctr := range res.Items {
				name := ""
				if len(ctr.Names) > 0 {
					name = strings.TrimPrefix(ctr.Names[0], "/")
				}
				if ctr.Image != "" {
					key := scanner.CanonicalRef(ctr.Image)
					out[key] = append(out[key], name)
				}
			}
		}
	}
	if LighthouseMode == "hub" {
		for _, ctr := range cluster.ListSpokeContainers() {
			if ctr.State == "running" && ctr.Image != "" {
				key := scanner.CanonicalRef(ctr.Image)
				out[key] = append(out[key], ctr.Name)
			}
		}
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out, ok
}

func supplyAttentionKey(image, cve string) string {
	key := "vuln:" + image + ":" + cve
	if len(key) > supplyAttentionKeyMax {
		key = "vuln:" + image[:min(len(image), 120)] + "…:" + cve
	}
	return key
}

func supplyAttentionSeverity(band string) string {
	switch band {
	case "urgent":
		return AttentionCritical
	case "high":
		return AttentionHigh
	}
	return AttentionMedium
}

// supplyNotable picks the findings worth a human's attention: critical and high
// ones and anything known to be exploited, worst first, at most
// supplyNotablePerImage.
func supplyNotable(findings []supplyFinding) []supplyFinding {
	var out []supplyFinding
	for _, f := range findings {
		if f.Severity == "CRITICAL" || f.Severity == "HIGH" || f.KEV {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].VulnerabilityID < out[j].VulnerabilityID
	})
	if len(out) > supplyNotablePerImage {
		out = out[:supplyNotablePerImage]
	}
	return out
}

func supplyFindingLine(f supplyFinding) string {
	fix := "no fix yet"
	if f.FixAvailable {
		fix = "fixed in " + f.FixedVersion
	}
	line := fmt.Sprintf("%s (%s) in %s %s, %s", f.VulnerabilityID, f.Severity, f.PkgName, f.InstalledVersion, fix)
	if f.KEV {
		line += " [known exploited]"
	}
	return line
}

// supplyEvaluateImage raises attention items for one running image's notable
// findings and, depending on mode, records and alerts the (image, CVE) pairs
// that were never alerted before as one grouped vulnerability_found alert. It
// returns the attention keys of the image's notable findings, and false when
// the image has no usable scan (in which case existing items must be left
// alone).
func supplyEvaluateImage(image string, containers []string, set *scanner.SuppressionSet, mode supplyNotifyMode) ([]string, bool) {
	row, err := scanner.LatestScan(image)
	if err != nil {
		return nil, false
	}
	rep, err := scanner.ParseReport(row.Result)
	if err != nil || rep.Error != "" {
		return nil, false
	}
	var visible []scanner.Finding
	for _, f := range rep.Findings {
		if set.Match(f.VulnerabilityID, row.Image, 0) == nil {
			visible = append(visible, f)
		}
	}
	notable := supplyNotable(supplyEnrichAll(visible, supplyIntelFor(visible)))

	keys := make([]string, 0, len(notable))
	var fresh []supplyFinding
	for _, f := range notable {
		key := supplyAttentionKey(image, f.VulnerabilityID)
		keys = append(keys, key)
		epss := 0.0
		if f.EPSS != nil {
			epss = *f.EPSS
		}
		_, err := RaiseAttention(AttentionInput{
			Key:      key,
			Kind:     supplyAttentionKind,
			Source:   supplyAttentionSource,
			Severity: supplyAttentionSeverity(f.PriorityBand),
			Title:    fmt.Sprintf("%s in %s (%s)", f.VulnerabilityID, f.PkgName, image),
			Detail:   supplyFindingLine(f),
			Evidence: map[string]interface{}{
				"image": image, "image_digest": row.ImageDigest, "scan_id": row.ID, "vulnerability_id": f.VulnerabilityID,
				"package": f.PkgName, "installed_version": f.InstalledVersion, "fixed_version": f.FixedVersion,
				"severity": f.Severity, "kev": f.KEV, "epss": epss, "priority": f.Priority,
			},
			Actions:     []AttentionAction{{Label: "Open scan results", URL: "/scans"}},
			SubjectKind: "image",
			Subject:     image,
		})
		if err != nil {
			log.Printf("[Supply] Failed to raise attention for %s: %v", key, err)
			continue
		}
		if mode != supplyNotifyNone && supplyMarkNotified(image, f.VulnerabilityID) {
			fresh = append(fresh, f)
		}
	}
	if mode == supplyNotifyAlert && len(fresh) > 0 {
		lines := make([]string, 0, supplyAlertListMax+1)
		for i, f := range fresh {
			if i == supplyAlertListMax {
				lines = append(lines, fmt.Sprintf("...and %d more", len(fresh)-supplyAlertListMax))
				break
			}
			lines = append(lines, "- "+supplyFindingLine(f))
		}
		container := "auto-scanner"
		if len(containers) > 0 {
			container = containers[0]
		}
		supplyEmitAlert(container, fmt.Sprintf("%d new critical/high vulnerabilit%s found in image %s:\n%s",
			len(fresh), supplyPlural(len(fresh)), image, strings.Join(lines, "\n")))
	}
	return keys, true
}

// supplyMarkNotified records the pair and reports whether it was new. The
// unique index makes this atomic, so two concurrent scans cannot both alert.
func supplyMarkNotified(image, vulnID string) bool {
	res := db.GormDB.Clauses(clause.OnConflict{DoNothing: true}).Create(&VulnNotified{
		Image: supplyTruncate(image, 512), VulnID: supplyTruncate(vulnID, 64), NotifiedAt: time.Now(),
	})
	return res.Error == nil && res.RowsAffected == 1
}

// supplyOpenItemKeys returns the keys of the open attention items of a subject.
func supplyOpenItemKeys(image string) []string {
	var items []AttentionItem
	if err := db.GormDB.Where("source = ? AND kind = ? AND subject = ? AND status <> ?",
		supplyAttentionSource, supplyAttentionKind, image, AttentionResolved).Find(&items).Error; err != nil {
		return nil
	}
	keys := make([]string, 0, len(items))
	for _, it := range items {
		keys = append(keys, it.Key)
	}
	return keys
}

func supplyResolveMissing(image string, keep []string, note string) {
	kept := map[string]bool{}
	for _, k := range keep {
		kept[k] = true
	}
	for _, k := range supplyOpenItemKeys(image) {
		if !kept[k] {
			if _, err := ResolveAttention(k, note); err != nil {
				log.Printf("[Supply] Failed to resolve %s: %v", k, err)
			}
		}
	}
}

// supplyOnScanComplete is called whenever a scan has been stored. If the image is
// running it refreshes the image's attention items and alerts once per new
// critical/high vulnerability.
func supplyOnScanComplete(image string, _ []byte) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[Supply] scan notification failed: %v", r)
		}
	}()
	running, ok := supplyRunning(context.Background(), supplyClient())
	if !ok {
		return
	}
	set, _ := scanner.LoadSuppressions(time.Now())
	image = scanner.CanonicalRef(image)
	containers, isRunning := running[image]
	if !isRunning {
		return
	}
	if keys, evaluated := supplyEvaluateImage(image, containers, set, supplyNotifyAlert); evaluated {
		supplyResolveMissing(image, keys, "No longer a critical/high finding in the latest scan")
	}
}

// supplyEvaluateAll re-evaluates every running image against the current
// suppressions and intel and retires attention items that no longer apply
// (fixed, suppressed, or the image is not running any more). It reports whether
// the running images could be determined; when they could not, nothing changed.
func supplyEvaluateAll(ctx context.Context, cli *client.Client, mode supplyNotifyMode) (done bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[Supply] evaluation failed: %v", r)
			done = false
		}
	}()
	running, ok := supplyRunning(ctx, cli)
	if !ok {
		return false
	}
	set, _ := scanner.LoadSuppressions(time.Now())
	var keep []string
	for image, containers := range running {
		keys, evaluated := supplyEvaluateImage(image, containers, set, mode)
		if !evaluated {
			keys = supplyOpenItemKeys(image)
		}
		keep = append(keep, keys...)
	}
	if _, err := ResolveAttentionExcept(supplyAttentionSource, supplyAttentionKind, keep, "No longer applicable"); err != nil {
		log.Printf("[Supply] Failed to retire attention items: %v", err)
	}
	return true
}

// supplyReevaluate refreshes attention items after a suppression or intel
// change. It never alerts.
func supplyReevaluate(ctx context.Context, cli *client.Client) {
	supplyEvaluateAll(ctx, cli, supplyNotifyNone)
}
