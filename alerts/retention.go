package alerts

import (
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

	db.GormDB.Where("created_at < ?", cutoff).Delete(&AlertDelivery{})
	// Deliveries of alerts that no longer exist (history cleared or pruned).
	db.GormDB.Where("history_id NOT IN (?)", db.GormDB.Model(&db.AlertHistory{}).Select("id")).Delete(&AlertDelivery{})

	// Resolved incidents go in batches so one sweep never holds the database
	// for long; a backlog is worked off over the next sweeps.
	for batch := 0; batch < maxPruneBatches; batch++ {
		var old []uint
		db.GormDB.Model(&AlertIncident{}).Where("status = ? AND last_at < ?", IncidentResolved, cutoff).
			Limit(pruneBatch).Pluck("id", &old)
		if len(old) == 0 {
			break
		}
		db.GormDB.Where("incident_id IN ?", old).Delete(&AlertIncidentEvent{})
		db.GormDB.Where("id IN ?", old).Delete(&AlertIncident{})
		if len(old) < pruneBatch {
			break
		}
	}

	pruneSilences(now.AddDate(0, 0, -silenceKeepDays))
}
