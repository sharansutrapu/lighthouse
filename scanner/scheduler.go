// Package scanner wraps the Trivy CLI to provide on-demand and scheduled
// container image vulnerability scanning, storing results for display in the
// dashboard and feeding critical findings into the alerting engine.
package scanner

import (
	"context"
	"encoding/json"
	"log"
	"sync"

	"github.com/moby/moby/client"
	"github.com/robfig/cron/v3"
	"lighthouse/db"
)

var (
	scheduler      *cron.Cron
	scheduleMu     sync.Mutex // guards currentEntryID across concurrent settings changes
	currentEntryID cron.EntryID
)

// AlertCallback allows higher levels to inject alerting logic to avoid import cycles
var AlertCallback func(imageName string, resultBytes []byte)

// init starts the package-wide cron scheduler immediately at process start;
// ReloadSchedule then adds/removes the actual scan job based on settings. A
// sweep that is still running when the next tick fires is skipped rather than
// stacked up behind it.
func init() {
	scheduler = cron.New(cron.WithChain(
		cron.Recover(cron.DefaultLogger),
		cron.SkipIfStillRunning(cron.DefaultLogger),
	))
	scheduler.Start()
}

// ReloadSchedule fetches the current settings and schedules the cron job
func ReloadSchedule(cli *client.Client) {
	var settings db.Setting
	if err := db.GormDB.First(&settings, 1).Error; err != nil {
		log.Println("[Scanner] Failed to fetch settings for scheduled scans:", err)
		return
	}

	scheduleMu.Lock()
	defer scheduleMu.Unlock()

	// Remove existing schedule if any
	if currentEntryID != 0 {
		scheduler.Remove(currentEntryID)
		currentEntryID = 0
	}

	if settings.ScheduledScanEnabled && settings.ScheduledScanCron != "" {
		id, err := scheduler.AddFunc(settings.ScheduledScanCron, func() {
			RunScheduledScans(cli)
		})
		if err == nil {
			currentEntryID = id
			log.Printf("[Scanner] Scheduled cron job: %s", settings.ScheduledScanCron)
		} else {
			log.Printf("[Scanner] Invalid cron expression: %v", err)
		}
	} else {
		log.Println("[Scanner] Scheduled scans are disabled or no cron provided.")
	}
}

// RunScheduledScans scans the images of all currently running containers. An
// image whose content was already scanned with the current vulnerability
// database is not scanned again, and an image shared by several containers is
// scanned once.
func RunScheduledScans(cli *client.Client) {
	log.Println("[Scanner] Starting scheduled vulnerability scan sweep...")
	stats, err := SweepRunning(context.Background(), cli, 0)
	if err != nil {
		log.Printf("[Scanner] Failed to list containers for scheduled scan: %v", err)
		return
	}
	log.Printf("[Scanner] Scheduled vulnerability scan sweep complete: %d scanned, %d up to date, %d failed.", stats.Scanned, stats.UpToDate, stats.Failed)
}

// SweepStats summarises one pass over the running containers' images.
type SweepStats struct {
	Scanned  int
	UpToDate int
	Failed   int
}

// SweepRunning scans the images of running containers that are not covered by
// a scan with the current vulnerability database, at most limit of them when
// limit is positive (the rest are picked up by the next pass).
func SweepRunning(ctx context.Context, cli *client.Client, limit int) (SweepStats, error) {
	var stats SweepStats
	containers, err := cli.ContainerList(ctx, client.ContainerListOptions{All: false})
	if err != nil {
		return stats, err
	}

	dbInfo, dbErr := EnsureTrivyDBFunc(ctx)
	if dbErr != nil {
		log.Printf("[Scanner] Vulnerability database refresh: %v", dbErr)
	}

	seenRef := map[string]bool{}
	scannedNow := map[string]*db.ImageScanResult{} // digest -> result produced in this pass
	for _, c := range containers.Items {
		imageName := c.Image
		if imageName == "" || seenRef[imageName] {
			continue
		}
		seenRef[imageName] = true
		if ctx.Err() != nil {
			break
		}

		digest := NormalizeDigest(c.ImageID)
		if digest == "" {
			digest = ImageDigestFunc(ctx, cli, imageName)
		}
		if src := scannedNow[digest]; digest != "" && src != nil {
			ensureAlias(imageName, src)
			stats.UpToDate++
			continue
		}
		if src := freshScanFor(digest, dbInfo); src != nil {
			ensureAlias(imageName, src)
			stats.UpToDate++
			continue
		}
		if limit > 0 && stats.Scanned+stats.Failed >= limit {
			break
		}

		if _, err := ExecuteAndSaveScan(ctx, cli, imageName); err != nil {
			stats.Failed++
			continue
		}
		stats.Scanned++
		if digest != "" {
			if rec, err := LatestScan(imageName); err == nil {
				scannedNow[digest] = rec
			}
		}
	}
	return stats, nil
}

// ExecuteAndSaveScan scans the image and saves the result to the DB. An
// explicit scan always runs; skipping work that is already up to date is the
// sweep's job (SweepRunning). On failure it still persists an error marker
// (rather than nothing at all) so the UI can show "scan failed" instead of
// indistinguishable-from-never-run.
func ExecuteAndSaveScan(ctx context.Context, cli *client.Client, imageName string) (map[string]interface{}, error) {
	res, err := ScanImageFunc(ctx, cli, imageName)
	if err != nil {
		recordFailure(imageName, ImageDigestFunc(ctx, cli, imageName), err)
		return nil, err
	}

	meta := popMeta(res)
	if meta.ImageDigest == "" {
		meta.ImageDigest = ImageDigestFunc(ctx, cli, imageName)
	}
	b, _ := json.Marshal(res)

	if _, err := recordScan(imageName, string(b), meta.ImageDigest, meta.DBUpdatedAt); err != nil {
		log.Printf("[Scanner] Failed to save scan result for %s: %v", imageName, err)
	}

	if AlertCallback != nil {
		AlertCallback(imageName, b)
	}

	// The SBOM only depends on the image content: one per digest, made after
	// the scan result is safely stored, and never a reason to fail the scan.
	if cli != nil && meta.ImageDigest != "" {
		if err := EnsureSBOM(ctx, cli, imageName, meta.ImageDigest); err != nil {
			log.Printf("[Scanner] %v", err)
		}
	}

	return res, nil
}
