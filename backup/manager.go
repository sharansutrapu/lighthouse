// Package backup schedules, performs, verifies and restores full database
// backups: a tar.gz of a consistent snapshot (SQLite VACUUM INTO, or pg_dump for
// PostgreSQL) plus a manifest, optionally encrypted with the vault key, kept in
// a local directory or S3, GCS or Azure storage under a retention policy. A
// backup is only worth what a restore of it proves, so the package also
// downloads, decrypts and inspects backups on demand (see verify.go) and stages
// a verified restore for the next start (see restore.go).
package backup

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/robfig/cron/v3"
)

var scheduler *cron.Cron
var currentEntryID cron.EntryID
var schedMu sync.Mutex

// ensureScheduler lazily creates and starts the cron runner. Callers must hold
// schedMu.
func ensureScheduler() {
	if scheduler == nil {
		scheduler = cron.New()
		scheduler.Start()
	}
}

// InitScheduler starts the backup background process
func InitScheduler() {
	schedMu.Lock()
	ensureScheduler()
	schedMu.Unlock()
	ReloadSchedule()
}

// ReloadSchedule fetches the current backup config and schedules the cron job
func ReloadSchedule() {
	var settings db.Setting
	if err := db.GormDB.First(&settings, 1).Error; err != nil {
		log.Printf("[Backup] Could not load the backup settings, schedule unchanged: %v", err)
		return
	}

	schedMu.Lock()
	defer schedMu.Unlock()
	ensureScheduler()

	if currentEntryID != 0 {
		scheduler.Remove(currentEntryID)
		currentEntryID = 0
	}

	if settings.BackupEnabled && settings.BackupCron != "" {
		id, err := scheduler.AddFunc(settings.BackupCron, func() {
			log.Println("[Backup] Starting scheduled backup...")
			current := settings
			// Settings may have changed since the job was scheduled.
			if err := db.GormDB.First(&current, 1).Error; err != nil {
				current = settings
			}
			err := RunBackup(current)
			if err != nil {
				log.Printf("[Backup] Failed: %v", err)
				alerts.Global.TriggerSystemAlert("backup_failed", fmt.Sprintf("Scheduled backup to %s failed: %v", current.BackupProvider, err))
			} else {
				log.Println("[Backup] Successfully completed scheduled backup")
				alerts.Global.TriggerSystemAlert("backup_success", fmt.Sprintf("Scheduled backup to %s completed successfully.", current.BackupProvider))
			}
		})
		if err == nil {
			currentEntryID = id
			log.Printf("[Backup] Scheduled cron job: %s", settings.BackupCron)
		} else {
			log.Printf("[Backup] Invalid cron expression: %v", err)
		}
	}
}

// RunBackup takes one backup to the provider named in the settings, with the
// encryption and retention configured in ConfigSource. It is what the cron job
// and the "test backup" button call.
func RunBackup(s db.Setting) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	cfg := ConfigSource()
	store, bucket, err := StoreFromSettings(ctx, s, cfg.LocalDir)
	if err != nil {
		return err
	}
	_, err = Run(ctx, RunOptions{
		Store:     store,
		Bucket:    bucket,
		Kind:      KindBackup,
		Reason:    "scheduled",
		Encrypt:   cfg.Encrypt,
		Retention: cfg.Retention,
	})
	return err
}
