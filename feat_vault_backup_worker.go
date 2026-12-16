package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/moby/moby/client"

	"lighthouse/alerts"
	"lighthouse/backup"
	"lighthouse/db"
)

const (
	// attentionKeyRestoreTest is the attention item that stays open while the
	// latest backup fails its restore test.
	attentionKeyRestoreTest = "backup:restore-test"

	backupVerifyFirstCheck = 2 * time.Minute
	backupVerifyPoll       = 15 * time.Minute
	// A failed restore test is repeated sooner than the normal interval, so a
	// fixed problem clears the alert without waiting a week.
	backupRetestAfterFailure = 6 * time.Hour
	// Repeated failures raise the alert at most once a day; the attention item
	// stays open throughout.
	backupAlertRepeat = 24 * time.Hour

	verificationRecordsKept = 500
	verificationMaxAge      = 365 * 24 * time.Hour
)

func init() {
	RegisterFeatureWorker("backup-restore-test", runBackupRestoreTestWorker)
}

// backupVerifier is one pass of the scheduled restore test, with its inputs
// injectable: tests drive it with a fake clock, an in-memory store and a canned
// verifier.
type backupVerifier struct {
	now       func() time.Time
	cfg       func() backup.Config
	locations func(ctx context.Context) ([]backupLocation, error)
	verify    func(ctx context.Context, o backup.VerifyOptions) *backup.VerifyReport
	record    func(rep *backup.VerifyReport, at time.Time)
}

func newBackupVerifier() *backupVerifier {
	return &backupVerifier{
		now:       time.Now,
		cfg:       backupV2Config,
		locations: backupLocations,
		verify:    backup.VerifyBackup,
		record:    recordBackupVerification,
	}
}

// runBackupRestoreTestWorker restores the newest backup into a scratch
// directory on a schedule (weekly by default) and records how long that took.
// A backup nobody has restored is a hope, not a backup.
func runBackupRestoreTestWorker(ctx context.Context, _ *client.Client) {
	w := newBackupVerifier()
	timer := time.NewTimer(backupVerifyFirstCheck)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		w.safeTick(ctx)
		timer.Reset(backupVerifyPoll)
	}
}

func (w *backupVerifier) safeTick(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[Backup] The restore-test pass crashed: %v", r)
		}
	}()
	w.tick(ctx)
}

// tick runs the restore test if one is due and reports whether it did.
func (w *backupVerifier) tick(ctx context.Context) bool {
	cfg := w.cfg()
	if !cfg.VerifyEnabled {
		return false
	}
	now := w.now()
	if last := backup.LastVerification(); last != nil {
		wait := cfg.VerifyInterval
		if last.Result != backup.ResultOK && wait > backupRetestAfterFailure {
			wait = backupRetestAfterFailure
		}
		if now.Sub(last.CheckedAt) < wait {
			return false
		}
	}

	listCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	locs, problem := w.locations(listCtx)
	loc, ok := findBackupLocation(locs, locationPrimary)
	if !ok {
		cancel()
		if problem != nil && configuredBackupProvider() != "" {
			w.record(&backup.VerifyReport{Result: backup.ResultFailed, Detail: "The backup location cannot be used: " + backupSafeError(problem)}, now)
			return true
		}
		return false
	}
	entries, err := backup.ListBackups(listCtx, loc.Store, loc.Bucket)
	cancel()
	if err != nil {
		w.record(&backup.VerifyReport{Result: backup.ResultFailed, Detail: "Could not list the backups in " + loc.Label + ": " + backupSafeError(err)}, now)
		return true
	}
	var newest *backup.Entry
	for i := range entries {
		if entries[i].Kind == backup.KindBackup {
			newest = &entries[i]
			break
		}
	}
	if newest == nil {
		return false
	}

	verifyCtx, cancelVerify := context.WithTimeout(ctx, 45*time.Minute)
	defer cancelVerify()
	rep := w.verify(verifyCtx, backup.VerifyOptions{Store: loc.Store, Bucket: loc.Bucket, Key: newest.Key})
	if rep.Busy {
		return false
	}
	w.record(rep, now)
	if err := backup.PruneVerifications(verificationRecordsKept, verificationMaxAge, now); err != nil {
		log.Printf("[Backup] Could not prune old restore-test records: %v", err)
	}
	return true
}

func configuredBackupProvider() string {
	var s db.Setting
	if err := db.GormDB.Select("backup_provider").First(&s, 1).Error; err != nil {
		return ""
	}
	return s.BackupProvider
}

// recordBackupVerification stores a restore-test result and keeps the people
// side in step: a failure raises an alert and an attention item, a success
// closes the item.
func recordBackupVerification(rep *backup.VerifyReport, at time.Time) {
	previous := backup.LastVerification()
	record := backup.BackupVerification{
		BackupKey: rep.Key, Result: rep.Result, DurationSeconds: rep.DurationSeconds, Detail: rep.Detail, CheckedAt: at,
	}
	if err := backup.RecordVerification(&record); err != nil {
		log.Printf("[Backup] Could not record the restore-test result: %v", err)
	}

	if rep.Result == backup.ResultOK {
		note := fmt.Sprintf("Restore test of %s passed in %.1fs", rep.Key, rep.DurationSeconds)
		if _, err := ResolveAttention(attentionKeyRestoreTest, note); err != nil {
			log.Printf("[Backup] Could not close the restore-test attention item: %v", err)
		}
		return
	}

	title := "The latest backup failed its restore test"
	if rep.Key == "" {
		title = "Backups could not be checked"
	}
	if _, err := RaiseAttention(AttentionInput{
		Key: attentionKeyRestoreTest, Kind: "backup", Source: "backup", Severity: AttentionHigh,
		Title: title, Detail: rep.Detail,
		Evidence:    map[string]interface{}{"backup": rep.Key, "duration_seconds": rep.DurationSeconds},
		Actions:     []AttentionAction{{Label: "Open backups", URL: "/admin/backups"}},
		SubjectKind: "system", Subject: "backups", NodeID: NodeID,
	}); err != nil {
		log.Printf("[Backup] Could not raise the restore-test attention item: %v", err)
	}

	alreadyAlerted := previous != nil && previous.Result != backup.ResultOK && at.Sub(previous.CheckedAt) < backupAlertRepeat
	if !alreadyAlerted {
		backupFailureAlert(fmt.Sprintf("%s: %s", title, rep.Detail))
	}
}

// backupFailureAlert raises the "backup_failed" system alert; tests replace it.
var backupFailureAlert = func(details string) {
	if alerts.Global != nil {
		alerts.Global.TriggerSystemAlert("backup_failed", details)
	}
}
