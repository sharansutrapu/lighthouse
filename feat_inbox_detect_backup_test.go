package main

import (
	"context"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func dailyBackup(mutate ...func(*backupSnapshot)) backupSnapshot {
	s := backupSnapshot{Enabled: true, Provider: "s3", Bucket: "lighthouse-backups", Cron: "0 3 * * *"}
	for _, m := range mutate {
		m(&s)
	}
	return s
}

func TestBackupItems(t *testing.T) {
	now := inboxNow
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	hour, day := time.Hour, 24*time.Hour

	tests := []struct {
		name         string
		snap         backupSnapshot
		wantKey      string // empty: nothing raised
		wantSeverity string
	}{
		{"backups are off", backupSnapshot{}, "risk:backup:none", AttentionMedium},
		{"off, with leftover settings", dailyBackup(func(s *backupSnapshot) { s.Enabled = false }), "risk:backup:none", AttentionMedium},
		{"on but no provider", dailyBackup(func(s *backupSnapshot) { s.Provider = "" }), "risk:backup:config", AttentionHigh},
		{"on but an unknown provider", dailyBackup(func(s *backupSnapshot) { s.Provider = "ftp" }), "risk:backup:config", AttentionHigh},
		{"on but no bucket", dailyBackup(func(s *backupSnapshot) { s.Bucket = "  " }), "risk:backup:config", AttentionHigh},
		{"on but no schedule", dailyBackup(func(s *backupSnapshot) { s.Cron = "" }), "risk:backup:config", AttentionHigh},
		{"on but an invalid schedule", dailyBackup(func(s *backupSnapshot) { s.Cron = "every tuesday" }), "risk:backup:config", AttentionHigh},
		{"on but a six field schedule the scheduler rejects", dailyBackup(func(s *backupSnapshot) { s.Cron = "0 0 3 * * *" }), "risk:backup:config", AttentionHigh},
		{"on but a schedule that never fires", dailyBackup(func(s *backupSnapshot) { s.Cron = "0 0 30 2 *" }), "risk:backup:config", AttentionHigh},
		{"healthy and nothing on record yet", dailyBackup(), "", ""},
		{"the last run failed", dailyBackup(func(s *backupSnapshot) {
			s.LastSuccess, s.LastFailure, s.FailureMessage = ago(30*hour), ago(2*hour), "upload failed: access denied"
		}), "risk:backup:failed", AttentionHigh},
		{"failed with no success ever", dailyBackup(func(s *backupSnapshot) { s.LastFailure = ago(2 * hour) }), "risk:backup:failed", AttentionHigh},
		{"the failure was followed by a success", dailyBackup(func(s *backupSnapshot) { s.LastFailure, s.LastSuccess = ago(30*hour), ago(5*hour) }), "", ""},
		{"an old failure when successes are not recorded cannot be told from a fix", dailyBackup(func(s *backupSnapshot) { s.LastFailure = ago(26 * hour) }), "", ""},
		{"an old failure stays when successes are recorded", dailyBackup(func(s *backupSnapshot) { s.LastFailure, s.SuccessTracked = ago(10*day), true }), "risk:backup:failed", AttentionHigh},
		{"stale: no success for three days", dailyBackup(func(s *backupSnapshot) { s.LastSuccess, s.SuccessTracked = ago(3*day), true }), "risk:backup:stale", AttentionHigh},
		{"not stale yet: under twice the interval", dailyBackup(func(s *backupSnapshot) { s.LastSuccess, s.SuccessTracked = ago(47*hour), true }), "", ""},
		{"an old success proves nothing when successes are not recorded", dailyBackup(func(s *backupSnapshot) { s.LastSuccess = ago(30 * day) }), "", ""},
		{"recorded successes but none yet: cannot judge", dailyBackup(func(s *backupSnapshot) { s.SuccessTracked = true }), "", ""},
		{"failure takes precedence over staleness", dailyBackup(func(s *backupSnapshot) {
			s.LastSuccess, s.LastFailure, s.SuccessTracked = ago(10*day), ago(hour), true
		}), "risk:backup:failed", AttentionHigh},
		{"weekday schedule: the weekend gap is not staleness", dailyBackup(func(s *backupSnapshot) {
			s.Cron, s.LastSuccess, s.SuccessTracked = "0 3 * * 1-5", ago(5*day), true
		}), "", ""},
		{"weekday schedule: a week without a backup is", dailyBackup(func(s *backupSnapshot) {
			s.Cron, s.LastSuccess, s.SuccessTracked = "0 3 * * 1-5", ago(7*day), true
		}), "risk:backup:stale", AttentionHigh},
		{"very frequent schedule still allows an hour", dailyBackup(func(s *backupSnapshot) {
			s.Cron, s.LastSuccess, s.SuccessTracked = "*/5 * * * *", ago(50*time.Minute), true
		}), "", ""},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			items := backupItems(tc.snap, now)
			if tc.wantKey == "" {
				assert.Empty(t, items)
				return
			}
			require.Len(t, items, 1, "one situation at a time")
			it := items[0]
			assert.Equal(t, tc.wantKey, it.Key)
			assert.Equal(t, tc.wantSeverity, it.Severity)
			assert.Equal(t, "system", it.SubjectKind)
			assert.Equal(t, "backup", it.Subject)
			assert.NotEmpty(t, it.Title)
			assert.NotEmpty(t, it.Detail)
			assert.Equal(t, []AttentionAction{{Label: "Open backup settings", URL: "/admin"}}, it.Actions)
		})
	}
}

func TestBackupItems_Evidence(t *testing.T) {
	failed := backupItems(dailyBackup(func(s *backupSnapshot) {
		s.LastFailure, s.FailureMessage = inboxNow.Add(-2*time.Hour), "upload failed: access denied"
	}), inboxNow)[0]
	assert.Equal(t, "s3", failed.Evidence["provider"])
	assert.Equal(t, "2026-11-28T10:00:00Z", failed.Evidence["failed_at"])
	assert.Equal(t, "upload failed: access denied", failed.Evidence["error"])
	assert.Equal(t, "none recorded", failed.Evidence["last_success"])
	assert.Contains(t, failed.Detail, "2 hours ago")
	assert.Contains(t, failed.Detail, "access denied")

	stale := backupItems(dailyBackup(func(s *backupSnapshot) {
		s.Cron, s.LastSuccess, s.SuccessTracked = "CRON_TZ=UTC 0 3 * * *", inboxNow.Add(-4*24*time.Hour), true
	}), inboxNow)[0]
	assert.Equal(t, "No successful backup for 4 days", stale.Title)
	assert.Equal(t, "24 hours", stale.Evidence["expected_every"])
	assert.Equal(t, "CRON_TZ=UTC 0 3 * * *", stale.Evidence["schedule"])
	assert.Equal(t, "2026-11-24T12:00:00Z", stale.Evidence["last_success"])

	cfg := backupItems(dailyBackup(func(s *backupSnapshot) { s.Provider, s.Bucket = "", "" }), inboxNow)[0]
	assert.Contains(t, cfg.Detail, "no storage provider is selected and no bucket or container name is set")
}

func TestBackupItems_TheLongestGapDecidesWhatIsOverdue(t *testing.T) {
	// Specs are pinned to UTC so daylight saving cannot change a gap.
	for spec, want := range map[string]string{
		"CRON_TZ=UTC 0 3 * * *":    "24 hours",
		"CRON_TZ=UTC @hourly":      "1 hour",
		"CRON_TZ=UTC */15 * * * *": "15 minutes",
		"CRON_TZ=UTC 0 3 * * 1-5":  "3 days",
		"CRON_TZ=UTC 0 3 * * 0":    "7 days",
		"@every 2h":                "2 hours",
	} {
		items := backupItems(dailyBackup(func(s *backupSnapshot) {
			s.Cron, s.LastSuccess, s.SuccessTracked = spec, inboxNow.Add(-1000*24*time.Hour), true
		}), inboxNow)
		require.Len(t, items, 1, spec)
		assert.Equal(t, "risk:backup:stale", items[0].Key, spec)
		assert.Equal(t, want, items[0].Evidence["expected_every"], spec)
	}
}

func seedBackupSettings(t *testing.T, enabled bool, provider, bucket, cron string) {
	t.Helper()
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(map[string]interface{}{
		"backup_enabled": enabled, "backup_provider": provider, "backup_bucket": bucket, "backup_cron": cron,
	}).Error)
}

func seedBackupHistory(t *testing.T, alertType, details string, at time.Time) {
	t.Helper()
	require.NoError(t, db.GormDB.Create(&db.AlertHistory{RuleName: "Backup", ContainerName: "System", AlertType: alertType, Details: details, Timestamp: at}).Error)
}

func seedAlertRule(t *testing.T, name, events string, enabled bool) {
	t.Helper()
	rule := db.AlertRule{Name: name, ContainerPattern: "system", EventTypes: events}
	require.NoError(t, db.GormDB.Create(&rule).Error)
	// Create replaces a false bool with the column default, so switch it off afterwards.
	require.NoError(t, db.GormDB.Model(&db.AlertRule{}).Where("id = ?", rule.ID).Update("enabled", enabled).Error)
}

func TestLoadBackupSnapshot_ReadsSettingsAndTheAlertHistory(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	seedBackupSettings(t, true, "s3", "bucket", "0 3 * * *")
	seedBackupHistory(t, "system", "Scheduled backup to s3 completed successfully.", inboxNow.Add(-50*time.Hour))
	seedBackupHistory(t, "system", "Scheduled backup to s3 completed successfully.", inboxNow.Add(-26*time.Hour))
	seedBackupHistory(t, "system", `Scheduled backup to s3 failed: upload failed: Put "https://user:hunter2@bucket.s3.example/obj?X-Amz-Signature=abcdef123": no such host`, inboxNow.Add(-2*time.Hour))
	// Look-alikes that must not count.
	seedBackupHistory(t, "system", "GitOps Project shop sync failed: clone failed", inboxNow.Add(-time.Minute))
	seedBackupHistory(t, "event", "Scheduled backup to s3 completed successfully.", inboxNow.Add(-time.Minute))
	seedBackupHistory(t, "system", "Docker event: die", inboxNow.Add(-time.Minute))
	seedAlertRule(t, "Backup Succeeded", "backup_success", true)

	snap, err := loadBackupSnapshot(db.GormDB)
	require.NoError(t, err)
	assert.True(t, snap.Enabled)
	assert.Equal(t, "s3", snap.Provider)
	assert.Equal(t, "bucket", snap.Bucket)
	assert.Equal(t, "0 3 * * *", snap.Cron)
	assert.True(t, snap.LastSuccess.Equal(inboxNow.Add(-26*time.Hour)), "the newest success, ignoring look-alikes")
	assert.True(t, snap.LastFailure.Equal(inboxNow.Add(-2*time.Hour)))
	assert.True(t, snap.SuccessTracked)
	assert.Contains(t, snap.FailureMessage, "upload failed")
	assert.NotContains(t, snap.FailureMessage, "hunter2", "credentials in the error never reach an item")
	assert.NotContains(t, snap.FailureMessage, "abcdef123")
}

func TestLoadBackupSnapshot_OnlyAnEnabledMatchingRuleMakesSuccessesObservable(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	snap, err := loadBackupSnapshot(db.GormDB)
	require.NoError(t, err)
	assert.False(t, snap.SuccessTracked, "no rule: successes are not recorded")
	assert.False(t, snap.Enabled)

	seedAlertRule(t, "Disabled", "backup_success", false)
	seedAlertRule(t, "Look-alike", "backup_success_extra,other", true)
	seedAlertRule(t, "Unrelated", "backup_failed", true)
	snap, err = loadBackupSnapshot(db.GormDB)
	require.NoError(t, err)
	assert.False(t, snap.SuccessTracked)

	seedAlertRule(t, "Heartbeat", "die, backup_success", true)
	snap, err = loadBackupSnapshot(db.GormDB)
	require.NoError(t, err)
	assert.True(t, snap.SuccessTracked, "the event may sit anywhere in a rule's list")
}

func TestRunBackupHealth_EndToEndThroughTheFramework(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	d := withDetectorDefaults(Detector{Name: "backup", Kind: "backup", Run: runBackupHealth})
	env := testEnv(nil, nil)

	// A fresh install has no backup at all.
	require.NoError(t, executeDetector(context.Background(), d, env))
	assert.Equal(t, AttentionOpen, itemStatus(t, "risk:backup:none"))

	// Backups get switched on: the "none" item goes away by itself.
	seedBackupSettings(t, true, "s3", "bucket", "0 3 * * *")
	require.NoError(t, executeDetector(context.Background(), d, env))
	assert.Equal(t, AttentionResolved, itemStatus(t, "risk:backup:none"))

	// A scheduled run fails.
	seedBackupHistory(t, "system", "Scheduled backup to s3 failed: access denied", inboxNow.Add(-time.Hour))
	require.NoError(t, executeDetector(context.Background(), d, env))
	assert.Equal(t, AttentionOpen, itemStatus(t, "risk:backup:failed"))
	assert.Contains(t, loadItem(t, "risk:backup:failed").Detail, "access denied")

	// The next run succeeds (and successes are recorded): the item closes.
	seedAlertRule(t, "Backup Succeeded", "backup_success", true)
	seedBackupHistory(t, "system", "Scheduled backup to s3 completed successfully.", inboxNow.Add(-10*time.Minute))
	require.NoError(t, executeDetector(context.Background(), d, env))
	assert.Equal(t, AttentionResolved, itemStatus(t, "risk:backup:failed"))
}

func TestRunBackupHealth_DatabaseErrorIsAFailedRun(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	d := withDetectorDefaults(Detector{Name: "backup", Kind: "backup", Run: runBackupHealth})
	require.NoError(t, executeDetector(context.Background(), d, testEnv(nil, nil)))
	require.Equal(t, AttentionOpen, itemStatus(t, "risk:backup:none"))

	require.NoError(t, db.GormDB.Migrator().DropTable(&db.AlertHistory{}))
	err := executeDetector(context.Background(), d, testEnv(nil, nil))
	require.Error(t, err)
	assert.Equal(t, AttentionOpen, itemStatus(t, "risk:backup:none"), "an unreadable history is not a reason to close anything")
}
