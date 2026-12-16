package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
	"gorm.io/gorm"

	"lighthouse/db"
)

// Built-in "At risk" detector for LightHouse's own database backup.
//
// Evidence comes from the settings and from the alert history the backup
// scheduler writes ("Scheduled backup to s3 failed: ..." / "... completed
// successfully."). A history row only exists when an enabled alert rule listens
// for the event: "Backup Failed" is on by default, so failures are always
// visible, but successes are only recorded when a rule for backup_success is
// enabled. Staleness is therefore judged only when successes are being
// recorded, so a missing success never turns into a false "backup is stale".

const (
	backupSuccessEvent = "backup_success"
	backupMinStale     = time.Hour
	backupHistoryAlert = "system"
	backupHistoryStart = "Scheduled backup to %"
)

func init() {
	RegisterDetector(Detector{Name: "backup", Kind: "backup", Interval: 5 * time.Minute, Run: runBackupHealth})
}

// backupSnapshot is everything the backup rules need, gathered from the database.
type backupSnapshot struct {
	Enabled        bool
	Provider       string
	Bucket         string
	Cron           string
	LastSuccess    time.Time
	LastFailure    time.Time
	FailureMessage string
	SuccessTracked bool
}

func runBackupHealth(_ context.Context, env DetectorEnv) ([]AttentionInput, error) {
	snap, err := loadBackupSnapshot(env.DB)
	if err != nil {
		return nil, err
	}
	return backupItems(snap, env.Now), nil
}

func loadBackupSnapshot(gdb *gorm.DB) (backupSnapshot, error) {
	var snap backupSnapshot
	var s db.Setting
	if err := gdb.Where("id = ?", 1).First(&s).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return snap, err
	}
	snap.Enabled, snap.Provider, snap.Bucket, snap.Cron = s.BackupEnabled, s.BackupProvider, s.BackupBucket, s.BackupCron

	latest := func(outcomeLike string) (db.AlertHistory, error) {
		var row db.AlertHistory
		err := gdb.Where("alert_type = ? AND details LIKE ? AND details LIKE ?", backupHistoryAlert, backupHistoryStart, outcomeLike).
			Order("timestamp DESC, id DESC").Limit(1).Find(&row).Error
		return row, err
	}
	ok, err := latest("%completed successfully%")
	if err != nil {
		return snap, err
	}
	snap.LastSuccess = ok.Timestamp
	failed, err := latest("% failed:%")
	if err != nil {
		return snap, err
	}
	snap.LastFailure = failed.Timestamp
	if _, msg, found := strings.Cut(failed.Details, " failed:"); found {
		snap.FailureMessage = safeText(msg, 200)
	}

	var rules []db.AlertRule
	if err := gdb.Where("enabled = ? AND event_types LIKE ?", true, "%"+backupSuccessEvent+"%").Find(&rules).Error; err != nil {
		return snap, err
	}
	for _, r := range rules {
		for _, ev := range strings.Split(r.EventTypes, ",") {
			if strings.TrimSpace(ev) == backupSuccessEvent {
				snap.SuccessTracked = true
			}
		}
	}
	return snap, nil
}

// scheduleGap returns the longest gap between consecutive runs over the next
// few weeks, so a weekdays-only schedule is not judged by its daily gaps. It
// returns 0 for a schedule that never fires.
func scheduleGap(sched cron.Schedule, from time.Time) time.Duration {
	var longest time.Duration
	t := sched.Next(from)
	for i := 0; i < 40 && !t.IsZero(); i++ {
		next := sched.Next(t)
		if next.IsZero() {
			break
		}
		longest = max(longest, next.Sub(t))
		t = next
	}
	return longest
}

// backupItems applies the rules, most fundamental problem first: nothing is
// configured, the configuration cannot work, the last run failed, no run
// succeeded for too long.
func backupItems(s backupSnapshot, now time.Time) []AttentionInput {
	if !s.Enabled {
		return []AttentionInput{backupNotConfiguredItem()}
	}

	var problems []string
	if p := strings.ToLower(strings.TrimSpace(s.Provider)); p != "s3" && p != "gcs" && p != "azure" {
		problems = append(problems, "no storage provider is selected")
	}
	if strings.TrimSpace(s.Bucket) == "" {
		problems = append(problems, "no bucket or container name is set")
	}
	var interval time.Duration
	if sched, err := cron.ParseStandard(strings.TrimSpace(s.Cron)); err != nil {
		problems = append(problems, "the schedule is missing or invalid")
	} else if interval = scheduleGap(sched, now); interval <= 0 {
		problems = append(problems, "the schedule never fires")
	}
	if len(problems) > 0 {
		return []AttentionInput{backupConfigItem(s, problems)}
	}

	failureWindow := interval + time.Hour
	failed := !s.LastFailure.IsZero() && (s.LastSuccess.IsZero() || s.LastFailure.After(s.LastSuccess))
	if failed && !s.SuccessTracked && now.Sub(s.LastFailure) > failureWindow {
		failed = false // nothing newer is on record, but a fix would not be recorded either
	}
	if failed {
		return []AttentionInput{backupFailedItem(s, now)}
	}
	staleAfter := max(2*interval, backupMinStale)
	if s.SuccessTracked && !s.LastSuccess.IsZero() && now.Sub(s.LastSuccess) > staleAfter {
		return []AttentionInput{backupStaleItem(s, interval, now)}
	}
	return nil
}

func backupAction() AttentionAction {
	return AttentionAction{Label: "Open backup settings", URL: "/admin"}
}

func backupItem(key, severity, title, detail string, ev map[string]interface{}) AttentionInput {
	return AttentionInput{
		Key: key, Severity: severity, Title: title, Detail: detail, Evidence: ev,
		Actions: []AttentionAction{backupAction()}, SubjectKind: "system", Subject: "backup",
	}
}

func backupNotConfiguredItem() AttentionInput {
	return backupItem("risk:backup:none", AttentionMedium, "No backup is configured",
		"LightHouse's database (users, settings, alert rules and history) is not being backed up. If its disk fails you would have to set everything up again. Turn on automated backups to S3, Google Cloud Storage or Azure.",
		map[string]interface{}{"backups_enabled": false})
}

func backupConfigItem(s backupSnapshot, problems []string) AttentionInput {
	return backupItem("risk:backup:config", AttentionHigh, "Backups are turned on but cannot run",
		"Automated backups are enabled, but "+strings.Join(problems, " and ")+". No backup will be made until this is fixed.",
		map[string]interface{}{"provider": s.Provider, "schedule": s.Cron, "problems": strings.Join(problems, "; ")})
}

func backupFailedItem(s backupSnapshot, now time.Time) AttentionInput {
	ev := map[string]interface{}{
		"provider":  s.Provider,
		"failed_at": s.LastFailure.UTC().Format(time.RFC3339),
	}
	detail := fmt.Sprintf("The scheduled backup to %s failed %s ago. Until one succeeds there is no recent copy of LightHouse's database to restore from.",
		s.Provider, humanDuration(now.Sub(s.LastFailure)))
	if s.FailureMessage != "" {
		ev["error"] = s.FailureMessage
		detail += " Reason: " + s.FailureMessage
	}
	if s.LastSuccess.IsZero() {
		ev["last_success"] = "none recorded"
	} else {
		ev["last_success"] = s.LastSuccess.UTC().Format(time.RFC3339)
	}
	return backupItem("risk:backup:failed", AttentionHigh, "The last database backup failed", detail, ev)
}

func backupStaleItem(s backupSnapshot, interval time.Duration, now time.Time) AttentionInput {
	age := now.Sub(s.LastSuccess)
	return backupItem("risk:backup:stale", AttentionHigh, "No successful backup for "+humanDuration(age),
		fmt.Sprintf("The last successful backup to %s was %s ago, but one is scheduled at least every %s. The backup job may not be running.",
			s.Provider, humanDuration(age), humanDuration(interval)),
		map[string]interface{}{
			"provider":       s.Provider,
			"schedule":       s.Cron,
			"last_success":   s.LastSuccess.UTC().Format(time.RFC3339),
			"expected_every": humanDuration(interval),
		})
}
