package alerts

import (
	"log"
	"time"

	"lighthouse/db"
)

const (
	defaultRetentionDays = 30
	// historyRetentionFactor mirrors how long the server keeps alert history:
	// three times the metrics retention.
	historyRetentionFactor = 3
	silenceKeepDays        = 7
	pruneBatch             = 500
	maxPruneBatches        = 20
	// pruneInterval spaces the retention sweeps: they scan whole tables, and
	// nothing needs them more often than hourly.
	pruneInterval = time.Hour
)

// pruneAlertTables enforces retention on the tables this package owns: delivery
// rows follow the history they belong to, resolved incidents and their timelines
// are kept as long as the history, and expired silences for a week.
func pruneAlertTables(now time.Time) {
	if db.GormDB == nil {
		return
	}
	days := defaultRetentionDays
	var settings []db.Setting
	if err := db.GormDB.Select("id", "metrics_retention_days").Limit(1).Find(&settings).Error; err == nil &&
		len(settings) == 1 && settings[0].MetricsRetentionDays > 0 {
		days = settings[0].MetricsRetentionDays
	}
	cutoff := now.UTC().AddDate(0, 0, -historyRetentionFactor*days)

	logPruneErr := func(what string, err error) {
		if err != nil {
			log.Printf("[Alerts] retention: pruning %s failed: %v", what, err)
		}
	}
	logPruneErr("alert deliveries", db.GormDB.Where("created_at < ?", cutoff).Delete(&AlertDelivery{}).Error)
	// Deliveries of alerts that no longer exist (history cleared or pruned).
	logPruneErr("orphaned alert deliveries", db.GormDB.Where("history_id NOT IN (?)", db.GormDB.Model(&db.AlertHistory{}).Select("id")).Delete(&AlertDelivery{}).Error)

	// Resolved incidents go in batches so one sweep never holds the database
	// for long; a backlog is worked off over the next sweeps.
	for batch := 0; batch < maxPruneBatches; batch++ {
		var old []uint
		if err := db.GormDB.Model(&AlertIncident{}).Where("status = ? AND last_at < ?", IncidentResolved, cutoff).
			Limit(pruneBatch).Pluck("id", &old).Error; err != nil {
			logPruneErr("resolved incidents", err)
			break
		}
		if len(old) == 0 {
			break
		}
		if err := db.GormDB.Where("incident_id IN ?", old).Delete(&AlertIncidentEvent{}).Error; err != nil {
			logPruneErr("incident timelines", err)
			break
		}
		if err := db.GormDB.Where("id IN ?", old).Delete(&AlertIncident{}).Error; err != nil {
			logPruneErr("resolved incidents", err)
			break
		}
		if len(old) < pruneBatch {
			break
		}
	}

	pruneSilences(now.AddDate(0, 0, -silenceKeepDays))
}
