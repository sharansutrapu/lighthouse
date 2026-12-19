package main

import (
	"context"
	"log"
	"time"

	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureWorker("supply", supplyWorker)
}

const (
	supplyTickInterval = 20 * time.Minute
	supplyIntelEvery   = 24 * time.Hour
	supplyIntelRetry   = 6 * time.Hour
	supplyMaintEvery   = 24 * time.Hour
	supplyRescanPerRun = 5
	supplyBackfillRun  = 2

	supplyDefaultsSeededKey = "supply.default_suppressions_seeded"
	supplyBaselinedKey      = "supply.alerts_baselined"
	supplyMaintenanceKey    = "supply.maintenance_last"
	supplyRescanOnDBKey     = "supply.rescan_on_db_change"
	supplyRescanPerRunKey   = "supply.rescan_per_run"

	supplyExpiredKeepDays  = 180
	supplyNotifiedKeepDays = 365

	// supplyDefaultSuppressionReason replaces the scanner's old hard-coded filter
	// for this one advisory, which hid it for everybody without any record.
	supplyDefaultSuppressionVuln   = "GO-2026-5932"
	supplyDefaultSuppressionReason = "Known false positive: Trivy flags golang.org/x/crypto for this advisory in images where the vulnerable code is not reachable. Carried over from the scanner's former built-in filter; review it before it expires."
)

// supplyStartDelay is the pause before the worker's first pass; tests shorten it.
var supplyStartDelay = 45 * time.Second

// supplyWorker keeps the supply-chain data current: exploit intelligence, scans
// that a newer vulnerability database makes stale, missing SBOMs and retention.
// Everything it does is rate limited and every step tolerates failure.
func supplyWorker(ctx context.Context, cli *client.Client) {
	setSupplyCLI(cli)
	supplySeedDefaults(time.Now())
	if !supplySleep(ctx, supplyStartDelay) {
		return
	}
	supplyBaseline(ctx, cli)

	ticker := time.NewTicker(supplyTickInterval)
	defer ticker.Stop()
	for {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[Supply] worker pass failed: %v", r)
				}
			}()
			supplyPass(ctx, cli, time.Now())
		}()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func supplySleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// supplySeedDefaults creates the default global suppression once. An
// administrator who removes it is not overruled afterwards.
func supplySeedDefaults(now time.Time) {
	if GetFeatureSetting(supplyDefaultsSeededKey, "") != "" {
		return
	}
	if !supplyActiveDuplicate(supplyDefaultSuppressionVuln, scanner.ScopeGlobal, "", nil, now) {
		sup := scanner.VulnSuppression{
			VulnID: supplyDefaultSuppressionVuln, Scope: scanner.ScopeGlobal, Reason: supplyDefaultSuppressionReason,
			Owner: "LightHouse", CreatedBy: "system",
			ExpiresAt: now.Add(time.Duration(scanner.MaxSuppressionDays) * 24 * time.Hour).UTC(),
		}
		if err := db.GormDB.Create(&sup).Error; err != nil {
			log.Printf("[Supply] Failed to seed the default suppression: %v", err)
			return
		}
	}
	if err := SetFeatureSetting(supplyDefaultsSeededKey, "1"); err != nil {
		log.Printf("[Supply] Failed to record the default suppression: %v", err)
	}
}

// supplyBaseline records the critical/high findings that already exist as
// notified, once, so enabling alerting does not announce the whole backlog.
func supplyBaseline(ctx context.Context, cli *client.Client) {
	if GetFeatureSetting(supplyBaselinedKey, "") != "" {
		return
	}
	if supplyEvaluateAll(ctx, cli, supplyNotifyBaseline) {
		_ = SetFeatureSetting(supplyBaselinedKey, "1")
	}
}

// supplyScanningEnabled reports whether the operator turned on automatic
// scanning (scheduled sweeps or scans on container start); background rescans
// and SBOM backfill only run then.
func supplyScanningEnabled() bool {
	var s db.Setting
	if err := db.GormDB.First(&s, 1).Error; err != nil {
		return false
	}
	return s.ScheduledScanEnabled || s.AutoScanEnabled
}

// supplyPass is one tick of the worker.
func supplyPass(ctx context.Context, cli *client.Client, now time.Time) {
	if supplyIntelDue(now) {
		res := scanner.RefreshIntelFunc(ctx)
		if res.EPSS.OK || res.KEV.OK {
			supplyEvaluateAll(ctx, cli, supplyNotifyAlert)
		}
	}

	if cli != nil && supplyScanningEnabled() {
		if GetFeatureSettingBool(supplyRescanOnDBKey, true) {
			limit := min(max(GetFeatureSettingInt(supplyRescanPerRunKey, supplyRescanPerRun), 1), 50)
			if stats, err := scanner.SweepRunning(ctx, cli, limit); err != nil {
				log.Printf("[Supply] Rescan pass skipped: %v", err)
			} else if stats.Scanned+stats.Failed > 0 {
				log.Printf("[Supply] Rescanned %d image(s) after a vulnerability database update (%d failed).", stats.Scanned, stats.Failed)
			}
		}
		scanner.BackfillSBOMs(ctx, cli, supplyBackfillRun)
	}

	if supplyMaintenanceDue(now) {
		supplyMaintenance(now)
	}
}

// supplyIntelDue decides whether the feeds should be fetched: daily, or sooner
// (but not more often than every few hours) when stored scans mention CVEs that
// have no cached intel yet.
func supplyIntelDue(now time.Time) bool {
	st, err := scanner.CurrentIntelState()
	if err != nil {
		return false
	}
	if now.Sub(st.LastAttempt) < time.Hour {
		return false
	}
	if st.UpdatedAt.IsZero() || now.Sub(st.UpdatedAt) >= supplyIntelEvery {
		return true
	}
	if now.Sub(st.LastAttempt) < supplyIntelRetry {
		return false
	}
	wanted, err := scanner.WantedCVEs()
	if err != nil || len(wanted) == 0 {
		return false
	}
	ids := make([]string, 0, len(wanted))
	for id := range wanted {
		ids = append(ids, id)
	}
	known, err := scanner.LoadIntel(ids)
	return err == nil && len(known) < len(wanted)
}

func supplyMaintenanceDue(now time.Time) bool {
	last, err := time.Parse(time.RFC3339, GetFeatureSetting(supplyMaintenanceKey, ""))
	return err != nil || now.Sub(last) >= supplyMaintEvery
}

// supplyMaintenance enforces the retention of everything the feature stores:
// scan history, expired suppressions and old notification records (SBOMs and
// cached intel prune themselves when they are written).
func supplyMaintenance(now time.Time) {
	if _, err := scanner.PruneScanHistory(now); err != nil {
		log.Printf("[Supply] Failed to prune scan history: %v", err)
	}

	var sups []scanner.VulnSuppression
	if err := db.GormDB.Select("id", "expires_at").Find(&sups).Error; err == nil {
		cutoff := now.AddDate(0, 0, -supplyExpiredKeepDays)
		var stale []uint
		for _, s := range sups {
			if s.ExpiresAt.Before(cutoff) {
				stale = append(stale, s.ID)
			}
		}
		if len(stale) > 0 {
			db.GormDB.Where("id IN ?", stale).Delete(&scanner.VulnSuppression{})
		}
	}

	var notified []VulnNotified
	if err := db.GormDB.Select("id", "notified_at").Find(&notified).Error; err == nil {
		cutoff := now.AddDate(0, 0, -supplyNotifiedKeepDays)
		var old []uint
		for _, n := range notified {
			if n.NotifiedAt.Before(cutoff) {
				old = append(old, n.ID)
			}
		}
		if len(old) > 0 {
			db.GormDB.Where("id IN ?", old).Delete(&VulnNotified{})
		}
	}
	_ = SetFeatureSetting(supplyMaintenanceKey, now.UTC().Format(time.RFC3339))
}
