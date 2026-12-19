package main

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/moby/moby/client"
)

const updatesGateMaxDiffItems = 20

type updatesGateDiff struct {
	Available      bool              `json:"available"`
	NewCount       int               `json:"new_count"`
	FixedCount     int               `json:"fixed_count"`
	UnchangedCount int               `json:"unchanged_count"`
	New            []scanner.Finding `json:"new,omitempty"`
	Fixed          []scanner.Finding `json:"fixed,omitempty"`
}

type updatesGateSummary struct {
	Allowed  bool             `json:"allowed"`
	Image    string           `json:"image"`
	Decision GateDecision     `json:"decision"`
	Diff     *updatesGateDiff `json:"diff,omitempty"`
}

// updatesFindScanByDigest finds the newest stored scan whose ImageDigest
// matches digest, if any.
func updatesFindScanByDigest(digest string) *db.ImageScanResult {
	if db.GormDB == nil || digest == "" {
		return nil
	}
	var rows []db.ImageScanResult
	if err := db.GormDB.Where("image_digest = ?", digest).Order("created_at desc, id desc").Limit(1).Find(&rows).Error; err != nil || len(rows) == 0 {
		return nil
	}
	return &rows[0]
}

// updatesEvaluateGate runs VulnerabilityGate from the supply-chain feature on
// the candidate image/digest and, when scans for both the running and target
// images are available, computes the new/fixed/unchanged diff.
func updatesEvaluateGate(ctx context.Context, newImage, currentImage, newDigest string, requireScan, scanIfMissing bool) updatesGateSummary {
	policy := DefaultGatePolicy()
	policy.RequireScan = requireScan
	policy.ScanIfMissing = scanIfMissing

	targetImage := newImage
	var newScanRow *db.ImageScanResult
	if newDigest != "" {
		if byDig := updatesFindScanByDigest(newDigest); byDig != nil {
			newScanRow = byDig
			targetImage = byDig.Image
		}
	}

	decision := VulnerabilityGate(ctx, targetImage, policy)
	summary := updatesGateSummary{
		Allowed:  decision.Allowed,
		Image:    newImage,
		Decision: decision,
	}

	if !decision.Scanned {
		return summary
	}
	if newScanRow == nil {
		newScanRow, _ = scanner.LatestScan(targetImage)
	}
	if newScanRow == nil || currentImage == "" {
		return summary
	}

	curScanRow, err := scanner.LatestScan(currentImage)
	if err != nil || curScanRow == nil {
		return summary
	}

	set, _ := scanner.LoadSuppressions(time.Now())
	curFindings, err1 := supplyEffectiveFindings(curScanRow, set, 0)
	newFindings, err2 := supplyEffectiveFindings(newScanRow, set, 0)
	if err1 != nil || err2 != nil {
		return summary
	}

	diff := scanner.DiffFindings(curFindings, newFindings)
	capFindings := func(fs []scanner.Finding) []scanner.Finding {
		if len(fs) > updatesGateMaxDiffItems {
			return fs[:updatesGateMaxDiffItems]
		}
		return fs
	}
	summary.Diff = &updatesGateDiff{
		Available:      true,
		NewCount:       len(diff.New),
		FixedCount:     len(diff.Fixed),
		UnchangedCount: len(diff.Unchanged),
		New:            capFindings(diff.New),
		Fixed:          capFindings(diff.Fixed),
	}
	return summary
}

func marshalGateSummary(gs updatesGateSummary) string {
	b, err := json.Marshal(gs)
	if err != nil {
		return ""
	}
	return string(b)
}

// updatesScanUsable reports whether a stored scan can decide a gate; a failure
// marker (stored when a scan errors out) cannot.
func updatesScanUsable(row *db.ImageScanResult) bool {
	if row == nil {
		return false
	}
	rep, err := scanner.ParseReport(row.Result)
	return err == nil && rep.Error == ""
}

// updatesGateForPulled evaluates the gate on the image that was just pulled
// under imageName. The newest scan stored for a tag describes the build that
// ran before the pull, so the pulled image (identified by its image ID, which
// is what scans are keyed by) is scanned first when it has no scan of its own.
// A failed earlier scan of that image is retried rather than trusted.
func updatesGateForPulled(ctx context.Context, cli *client.Client, imageName, newImageID string) updatesGateSummary {
	id := scanner.NormalizeDigest(newImageID)
	if cli != nil && id != "" && !updatesScanUsable(updatesFindScanByDigest(id)) {
		if _, err := scanner.ExecuteAndSaveScan(ctx, cli, imageName); err != nil {
			log.Printf("[Updates] scan of pulled image %s failed: %v", imageName, err)
		}
	}
	return updatesEvaluateGate(ctx, imageName, imageName, id, true, true)
}
