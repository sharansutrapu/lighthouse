package main

import (
	"log"
	"time"

	"lighthouse/db"
)

// Retention keeps the crash_reports table bounded three ways: by age (30 days
// by default), per container (50 by default) and in total (5000). The age and
// per-container limits are feature settings (crash.retention_days,
// crash.max_per_container). The worker prunes at start and then hourly, and a
// new report trims its own container straight away.

// pruneCrashReports applies all three limits and returns how many reports it
// deleted.
func pruneCrashReports(now time.Time) int64 {
	if db.GormDB == nil {
		return 0
	}
	days, perContainer := crashRetention()
	var deleted int64

	res := db.GormDB.Where("created_at < ?", now.AddDate(0, 0, -days)).Delete(&CrashReport{})
	if res.Error != nil {
		log.Printf("[Crash] age pruning failed: %v", res.Error)
	}
	deleted += res.RowsAffected

	type group struct {
		ContainerName string
		NodeID        string
	}
	var groups []group
	err := db.GormDB.Model(&CrashReport{}).
		Select("container_name, node_id").
		Group("container_name, node_id").
		Having("COUNT(*) > ?", perContainer).
		Scan(&groups).Error
	if err != nil {
		log.Printf("[Crash] per-container pruning failed: %v", err)
	}
	for _, g := range groups {
		deleted += pruneCrashContainer(g.NodeID, g.ContainerName, perContainer)
	}

	deleted += pruneCrashTotal(crashMaxTotalReports)
	return deleted
}

// pruneCrashContainer keeps only the newest keep reports of one container.
func pruneCrashContainer(nodeID, name string, keep int) int64 {
	var cutoff CrashReport
	err := db.GormDB.Select("id").
		Where("container_name = ? AND node_id = ?", name, nodeID).
		Order("id desc").Offset(keep - 1).Limit(1).Take(&cutoff).Error
	if err != nil {
		return 0 // fewer than keep reports
	}
	res := db.GormDB.Where("container_name = ? AND node_id = ? AND id < ?", name, nodeID, cutoff.ID).Delete(&CrashReport{})
	return res.RowsAffected
}

// pruneCrashTotal keeps only the newest keep reports overall.
func pruneCrashTotal(keep int) int64 {
	var total int64
	if err := db.GormDB.Model(&CrashReport{}).Count(&total).Error; err != nil || total <= int64(keep) {
		return 0
	}
	var cutoff CrashReport
	if err := db.GormDB.Select("id").Order("id desc").Offset(keep - 1).Limit(1).Take(&cutoff).Error; err != nil {
		return 0
	}
	return db.GormDB.Where("id < ?", cutoff.ID).Delete(&CrashReport{}).RowsAffected
}

// crashEnforceRetention trims one container (and the table) right after a new
// report was stored, so the limits hold between the hourly passes.
func crashEnforceRetention(nodeID, name string) {
	_, perContainer := crashRetention()
	pruneCrashContainer(nodeID, name, perContainer)
	pruneCrashTotal(crashMaxTotalReports)
}

// prune runs the retention pass at the worker's clock.
func (w *crashWorker) prune() {
	pruneCrashReports(w.now())
}
