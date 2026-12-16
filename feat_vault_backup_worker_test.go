package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/backup"
	"lighthouse/db"
)

type verifierFixture struct {
	w        *backupVerifier
	now      time.Time
	store    *backup.MemoryProvider
	verified []string
	alerts   []string
	cfg      backup.Config
	report   func(key string) *backup.VerifyReport
}

// newVerifierFixture builds a restore-test pass whose clock, backups and
// verifier are all under the test's control; recording, attention items and
// pruning use the real database.
func newVerifierFixture(t *testing.T) *verifierFixture {
	t.Helper()
	setupBackupAPI(t)
	f := &verifierFixture{
		now:   time.Date(2026, 6, 1, 3, 0, 0, 0, time.UTC),
		store: backup.NewMemoryProvider(),
		cfg:   backup.DefaultConfig(),
	}
	f.report = func(key string) *backup.VerifyReport {
		return &backup.VerifyReport{Key: key, Result: backup.ResultOK, DurationSeconds: 4.5, Checks: []string{"fake"}}
	}
	f.w = &backupVerifier{
		now: func() time.Time { return f.now },
		cfg: func() backup.Config { return f.cfg },
		locations: func(context.Context) ([]backupLocation, error) {
			return []backupLocation{{ID: locationPrimary, Label: "memory", Store: f.store, Bucket: "b"}}, nil
		},
		verify: func(_ context.Context, o backup.VerifyOptions) *backup.VerifyReport {
			f.verified = append(f.verified, o.Key)
			return f.report(o.Key)
		},
		record: recordBackupVerification,
	}
	original := backupFailureAlert
	t.Cleanup(func() { backupFailureAlert = original })
	backupFailureAlert = func(details string) { f.alerts = append(f.alerts, details) }
	return f
}

func (f *verifierFixture) putBackup(kind string, at time.Time) string {
	key := backup.ObjectName(kind, at, false)
	f.store.Put(key, []byte("archive"), at)
	return key
}

func restoreTestItem(t *testing.T) AttentionItem {
	t.Helper()
	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", attentionKeyRestoreTest).First(&item).Error)
	return item
}

func TestRestoreTestWorker_NothingToDoWhenDisabledOrThereAreNoBackups(t *testing.T) {
	t.Run("no backups yet", func(t *testing.T) {
		f := newVerifierFixture(t)
		assert.False(t, f.w.tick(t.Context()), "no backups, nothing to test")
	})
	t.Run("switched off in the settings", func(t *testing.T) {
		f := newVerifierFixture(t)
		f.putBackup(backup.KindBackup, f.now.Add(-time.Hour))
		f.cfg.VerifyEnabled = false
		assert.False(t, f.w.tick(t.Context()))
		assert.Empty(t, f.verified)
		assert.Nil(t, backup.LastVerification())
	})
	t.Run("only safety copies exist", func(t *testing.T) {
		f := newVerifierFixture(t)
		f.putBackup(backup.KindPreChange, f.now.Add(-time.Hour))
		f.putBackup(backup.KindPreRestore, f.now.Add(-time.Hour))
		assert.False(t, f.w.tick(t.Context()), "safety copies are not what the schedule protects")
		assert.Empty(t, f.verified)
	})
}

func TestRestoreTestWorker_TestsTheNewestScheduledBackupAndRecordsTheRTO(t *testing.T) {
	f := newVerifierFixture(t)
	f.putBackup(backup.KindBackup, f.now.Add(-48*time.Hour))
	newest := f.putBackup(backup.KindBackup, f.now.Add(-2*time.Hour))
	f.putBackup(backup.KindPreChange, f.now.Add(-time.Hour)) // newer, but not a scheduled backup

	require.True(t, f.w.tick(t.Context()))
	assert.Equal(t, []string{newest}, f.verified)

	last := backup.LastVerification()
	require.NotNil(t, last)
	assert.Equal(t, newest, last.BackupKey)
	assert.Equal(t, backup.ResultOK, last.Result)
	assert.EqualValues(t, 4.5, last.DurationSeconds, "the measured recovery time is stored")
	assert.True(t, last.CheckedAt.Equal(f.now))
	assert.Equal(t, newest, backup.NewestVerifiedKey())
	assert.Empty(t, f.alerts)
}

func TestRestoreTestWorker_RunsWeeklyByDefaultAndSoonerAfterAFailure(t *testing.T) {
	f := newVerifierFixture(t)
	key := f.putBackup(backup.KindBackup, f.now.Add(-time.Hour))

	require.True(t, f.w.tick(t.Context()))
	f.now = f.now.Add(6*24*time.Hour + 23*time.Hour)
	assert.False(t, f.w.tick(t.Context()), "not due a minute before a week")
	f.now = f.now.Add(2 * time.Hour)
	require.True(t, f.w.tick(t.Context()), "due after a week")
	assert.Equal(t, []string{key, key}, f.verified)

	f.cfg.VerifyInterval = 24 * time.Hour
	f.now = f.now.Add(23 * time.Hour)
	assert.False(t, f.w.tick(t.Context()), "a shorter configured interval is honoured")
	f.now = f.now.Add(2 * time.Hour)
	assert.True(t, f.w.tick(t.Context()))

	// After a failure the next test comes after 6 hours, not after a day.
	f.report = func(k string) *backup.VerifyReport {
		return &backup.VerifyReport{Key: k, Result: backup.ResultFailed, Detail: "checksum mismatch"}
	}
	f.now = f.now.Add(25 * time.Hour)
	require.True(t, f.w.tick(t.Context()))
	f.now = f.now.Add(5 * time.Hour)
	assert.False(t, f.w.tick(t.Context()))
	f.now = f.now.Add(2 * time.Hour)
	assert.True(t, f.w.tick(t.Context()), "retested 6h after a failure")
}

func TestRestoreTestWorker_FailureRaisesTheAttentionItemAndOneAlertADay(t *testing.T) {
	f := newVerifierFixture(t)
	key := f.putBackup(backup.KindBackup, f.now.Add(-time.Hour))
	f.report = func(k string) *backup.VerifyReport {
		return &backup.VerifyReport{Key: k, Result: backup.ResultFailed, Detail: "the restored database failed PRAGMA integrity_check"}
	}

	require.True(t, f.w.tick(t.Context()))
	item := restoreTestItem(t)
	assert.Equal(t, AttentionOpen, item.Status)
	assert.Equal(t, AttentionHigh, item.Severity)
	assert.Equal(t, "backup", item.Kind)
	assert.Equal(t, "backup", item.Source)
	assert.Contains(t, item.Detail, "integrity_check")
	assert.Contains(t, item.EvidenceJSON, key)
	require.Len(t, f.alerts, 1)
	assert.Contains(t, f.alerts[0], "integrity_check")

	f.now = f.now.Add(7 * time.Hour)
	require.True(t, f.w.tick(t.Context()))
	assert.Len(t, f.alerts, 1, "the same failure does not page again within a day")
	assert.Equal(t, 2, restoreTestItem(t).Occurrences)

	f.now = f.now.Add(25 * time.Hour)
	require.True(t, f.w.tick(t.Context()))
	assert.Len(t, f.alerts, 2, "but it is repeated after a day")

	// The fix: the next successful test closes the item.
	f.report = func(k string) *backup.VerifyReport {
		return &backup.VerifyReport{Key: k, Result: backup.ResultOK, DurationSeconds: 2}
	}
	f.now = f.now.Add(7 * time.Hour)
	require.True(t, f.w.tick(t.Context()))
	item = restoreTestItem(t)
	assert.Equal(t, AttentionResolved, item.Status)
	assert.Contains(t, item.ResolveNote, "passed")
	assert.Len(t, f.alerts, 2)
}

func TestRestoreTestWorker_AnUnreadableStoreIsAFailureToo(t *testing.T) {
	f := newVerifierFixture(t)
	f.putBackup(backup.KindBackup, f.now.Add(-time.Hour))
	f.store.ListErr = errors.New(`Get "https://key:secret@bucket.example.com/?prefix=lighthouse_": connection refused`)

	require.True(t, f.w.tick(t.Context()))
	assert.Empty(t, f.verified)
	last := backup.LastVerification()
	require.NotNil(t, last)
	assert.Equal(t, backup.ResultFailed, last.Result)
	assert.Equal(t, "", last.BackupKey)
	assert.Contains(t, last.Detail, "Could not list the backups")
	assert.NotContains(t, last.Detail, "secret", "credentials in provider errors never reach the record")
	item := restoreTestItem(t)
	assert.Equal(t, AttentionOpen, item.Status)
	assert.Equal(t, "Backups could not be checked", item.Title)
	assert.Len(t, f.alerts, 1)
}

func TestRestoreTestWorker_AnUnusableLocationOnlyMattersWhenAProviderIsConfigured(t *testing.T) {
	f := newVerifierFixture(t)
	f.w.locations = func(context.Context) ([]backupLocation, error) {
		return nil, errors.New("no directory for local backups")
	}
	assert.False(t, f.w.tick(t.Context()), "nothing configured, nothing to complain about")
	assert.Nil(t, backup.LastVerification())

	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Update("backup_provider", "s3").Error)
	f.w.locations = func(context.Context) ([]backupLocation, error) { return nil, errors.New("unknown backup provider: s3") }
	require.True(t, f.w.tick(t.Context()))
	last := backup.LastVerification()
	require.NotNil(t, last)
	assert.Equal(t, backup.ResultFailed, last.Result)
	assert.Contains(t, last.Detail, "cannot be used")
}

func TestRestoreTestWorker_ABusyVerifierIsNotAFailure(t *testing.T) {
	f := newVerifierFixture(t)
	f.putBackup(backup.KindBackup, f.now.Add(-time.Hour))
	f.report = func(k string) *backup.VerifyReport {
		return &backup.VerifyReport{Key: k, Result: backup.ResultFailed, Detail: backup.ErrBusy.Error(), Busy: true}
	}
	assert.False(t, f.w.tick(t.Context()))
	assert.Nil(t, backup.LastVerification(), "nothing was learned about the backup, so nothing is recorded")
	assert.Empty(t, f.alerts)
}

func TestRestoreTestWorker_APanicingPassDoesNotTakeTheWorkerDown(t *testing.T) {
	f := newVerifierFixture(t)
	f.putBackup(backup.KindBackup, f.now.Add(-time.Hour))
	f.report = func(string) *backup.VerifyReport { panic("provider SDK blew up") }
	assert.NotPanics(t, func() { f.w.safeTick(t.Context()) })
}

func TestRestoreTestWorker_PrunesOldRecords(t *testing.T) {
	f := newVerifierFixture(t)
	f.putBackup(backup.KindBackup, f.now.Add(-time.Hour))
	require.NoError(t, backup.RecordVerification(&backup.BackupVerification{BackupKey: "ancient", Result: backup.ResultOK, CheckedAt: f.now.Add(-2 * verificationMaxAge)}))
	require.True(t, f.w.tick(t.Context()))
	var n int64
	require.NoError(t, db.GormDB.Model(&backup.BackupVerification{}).Where("backup_key = ?", "ancient").Count(&n).Error)
	assert.Zero(t, n)
}

func TestRestoreTestWorker_EndToEndWithRealBackupsAnInjectedClockAndProvider(t *testing.T) {
	f := newVerifierFixture(t)
	res, err := backup.Run(t.Context(), backup.RunOptions{Store: f.store, Bucket: "b", Reason: "scheduled", Now: func() time.Time { return f.now.Add(-time.Hour) }})
	require.NoError(t, err)

	tick := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f.w.verify = func(ctx context.Context, o backup.VerifyOptions) *backup.VerifyReport {
		o.Now = func() time.Time { tick = tick.Add(7 * time.Second); return tick } // every reading is 7s later: the restore "takes" 7s
		return backup.VerifyBackup(ctx, o)
	}
	require.True(t, f.w.tick(t.Context()))
	last := backup.LastVerification()
	require.NotNil(t, last)
	assert.Equal(t, res.Key, last.BackupKey)
	assert.Equal(t, backup.ResultOK, last.Result, last.Detail)
	assert.EqualValues(t, 7, last.DurationSeconds)
	assert.Contains(t, last.Detail, "PRAGMA integrity_check ok")

	// Damage the backup, advance a week: the next pass fails and raises the item.
	data, _ := f.store.Get(res.Key)
	data[len(data)/2] ^= 0xff
	f.store.Put(res.Key, data, f.now)
	f.now = f.now.Add(8 * 24 * time.Hour)
	require.True(t, f.w.tick(t.Context()))
	assert.Equal(t, backup.ResultFailed, backup.LastVerification().Result)
	assert.Equal(t, AttentionOpen, restoreTestItem(t).Status)
	assert.Equal(t, res.Key, backup.NewestVerifiedKey(), "retention still protects the last backup that passed")
}

// --- backup before a change ---

func newGate(now *time.Time, window time.Duration, take func(context.Context, string) (string, error)) *beforeChangeGate {
	return &beforeChangeGate{
		now:     func() time.Time { return *now },
		enabled: func() bool { return true },
		window:  func() time.Duration { return window },
		take:    take,
	}
}

func TestBackupBeforeChange_IsDebouncedAndRetriesAfterAFailure(t *testing.T) {
	setupBackupAPI(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var taken []string
	fail := false
	g := newGate(&now, 10*time.Minute, func(_ context.Context, reason string) (string, error) {
		if fail {
			return "", errors.New("disk full")
		}
		taken = append(taken, reason)
		return "lighthouse_prechange_x.tar.gz", nil
	})

	require.NoError(t, g.run(t.Context(), "update web"))
	require.NoError(t, g.run(t.Context(), "update db"))
	assert.Equal(t, []string{"update web"}, taken, "the second request is covered by the first backup")

	now = now.Add(9 * time.Minute)
	require.NoError(t, g.run(t.Context(), "update cache"))
	assert.Len(t, taken, 1)
	now = now.Add(2 * time.Minute)
	require.NoError(t, g.run(t.Context(), "deploy"))
	assert.Equal(t, []string{"update web", "deploy"}, taken, "taken again once the window has passed")

	now = now.Add(time.Hour)
	fail = true
	err := g.run(t.Context(), "update api")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "disk full")
	fail = false
	require.NoError(t, g.run(t.Context(), "update api"), "a failure does not start a window: the next request tries again")
	assert.Len(t, taken, 3)

	var failed db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "BACKUP_BEFORE_CHANGE", "Failed").First(&failed).Error)
	assert.Equal(t, "system", failed.Username)
}

func TestBackupBeforeChange_ConcurrentRequestsShareOneBackup(t *testing.T) {
	setupBackupAPI(t)
	now := time.Now()
	var calls atomic.Int32
	release := make(chan struct{})
	g := newGate(&now, time.Hour, func(context.Context, string) (string, error) {
		calls.Add(1)
		<-release
		return "k", nil
	})

	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- g.run(t.Context(), "update")
		}()
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		assert.NoError(t, err)
	}
	assert.EqualValues(t, 1, calls.Load(), "twelve callers, one backup")
}

func TestBackupBeforeChange_AWaitingCallerCanBeCancelledAndASwitchedOffHookDoesNothing(t *testing.T) {
	setupBackupAPI(t)
	now := time.Now()
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	finished := make(chan struct{})
	g := newGate(&now, time.Hour, func(context.Context, string) (string, error) {
		started <- struct{}{}
		<-release
		return "k", nil
	})
	go func() {
		defer close(finished)
		_ = g.run(context.Background(), "first")
	}()
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := g.run(ctx, "second")
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	close(release)
	<-finished

	var took int
	off := &beforeChangeGate{now: time.Now, enabled: func() bool { return false }, window: func() time.Duration { return time.Hour },
		take: func(context.Context, string) (string, error) { took++; return "k", nil }}
	require.NoError(t, off.run(t.Context(), "x"))
	assert.Zero(t, took)
}

func TestTakeBeforeChangeBackup_FallsBackToTheNextTargetAndAppliesItsOwnRetention(t *testing.T) {
	setupBackupAPI(t)
	require.NoError(t, SetFeatureSetting(backupSettingPreChangeKeep, "2"))
	remote, local := backup.NewMemoryProvider(), backup.NewMemoryProvider()
	remote.UploadErr = errors.New(`PUT "https://key:secret@bucket.example.com/obj?sig=zzz": 503`)
	original := beforeChangeTargets
	t.Cleanup(func() { beforeChangeTargets = original })
	beforeChangeTargets = func(context.Context, backup.Config) ([]beforeChangeTarget, []string) {
		return []beforeChangeTarget{{label: "s3", store: remote, bucket: "b"}, {label: "local directory", store: local}}, nil
	}

	key, err := takeBeforeChangeBackup(t.Context(), "update web\nto 2.0")
	require.NoError(t, err)
	assert.Empty(t, remote.Keys())
	assert.Equal(t, []string{key}, local.Keys())
	entry, ok := backup.ParseObjectName(key)
	require.True(t, ok)
	assert.Equal(t, backup.KindPreChange, entry.Kind)

	data, _ := local.Get(key)
	require.NotEmpty(t, data)
	rep := backup.VerifyBackup(t.Context(), backup.VerifyOptions{Store: local, Key: key})
	require.Equal(t, backup.ResultOK, rep.Result, rep.Detail)
	assert.Equal(t, "update web to 2.0", rep.Manifest.Reason, "control characters in the reason are neutralised")

	time.Sleep(5 * time.Millisecond)
	for i := 0; i < 3; i++ {
		_, err = takeBeforeChangeBackup(t.Context(), "again")
		require.NoError(t, err)
		time.Sleep(5 * time.Millisecond)
	}
	assert.Len(t, local.Keys(), 2, "pre-change backups keep only prechange_keep copies")

	// Everything failing is an error that names every attempt, without secrets.
	local.UploadErr = errors.New("read-only file system")
	_, err = takeBeforeChangeBackup(t.Context(), "x")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "s3:")
	assert.Contains(t, err.Error(), "local directory: ")
	assert.Contains(t, err.Error(), "read-only file system")
	assert.NotContains(t, err.Error(), "secret")
	assert.NotContains(t, err.Error(), "zzz")
}

func TestBeforeChangeTargets_ProductionResolution(t *testing.T) {
	setupBackupAPI(t)
	cfg := backupV2Config()

	targets, problems := beforeChangeTargets(t.Context(), cfg)
	assert.Empty(t, problems)
	require.Len(t, targets, 1, "no remote provider: the local directory only")
	assert.Equal(t, "local directory", targets[0].label)

	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(map[string]interface{}{"backup_enabled": true, "backup_provider": "s3", "backup_endpoint": "http://localhost:9000", "backup_bucket": "bkt", "backup_auth1": "a", "backup_auth2": "b"}).Error)
	targets, problems = beforeChangeTargets(t.Context(), cfg)
	assert.Empty(t, problems)
	require.Len(t, targets, 2)
	assert.Equal(t, "s3", targets[0].label, "the remote provider is tried first")
	assert.Equal(t, "bkt", targets[0].bucket)
	assert.Equal(t, "local directory", targets[1].label, "and the local directory is the fallback")

	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Update("backup_provider", "ftp").Error)
	targets, problems = beforeChangeTargets(t.Context(), cfg)
	require.Len(t, targets, 1)
	require.Len(t, problems, 1)
	assert.Contains(t, problems[0], "unknown backup provider")

	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(map[string]interface{}{"backup_enabled": false, "backup_provider": "s3"}).Error)
	targets, _ = beforeChangeTargets(t.Context(), cfg)
	assert.Len(t, targets, 1, "a provider that is configured but not enabled is not used for safety copies")
}

func TestBackupBeforeChange_EndToEndToTheLocalDirectory(t *testing.T) {
	_, backupDir := setupBackupAPI(t)
	beforeChange.mu.Lock()
	beforeChange.last = time.Time{}
	beforeChange.mu.Unlock()
	t.Cleanup(func() {
		beforeChange.mu.Lock()
		beforeChange.last = time.Time{}
		beforeChange.mu.Unlock()
	})

	require.NoError(t, BackupBeforeChange(t.Context(), "update nginx"))
	require.NoError(t, BackupBeforeChange(t.Context(), "update postgres"))
	entries, err := os.ReadDir(backupDir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "the second call within the window is covered by the first backup")
	assert.True(t, strings.HasPrefix(entries[0].Name(), "lighthouse_prechange_"))

	local, _ := backup.NewLocalProvider(backupDir)
	rep := backup.VerifyBackup(t.Context(), backup.VerifyOptions{Store: local, Key: entries[0].Name()})
	require.Equal(t, backup.ResultOK, rep.Result, rep.Detail)
	assert.Equal(t, "update nginx", rep.Manifest.Reason)

	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "BACKUP_BEFORE_CHANGE").First(&audit).Error)
	assert.Equal(t, "Success", audit.Status)
	assert.Equal(t, "update nginx", audit.Message)

	require.NoError(t, SetFeatureSetting(backupSettingBeforeChange, "false"))
	beforeChange.mu.Lock()
	beforeChange.last = time.Time{}
	beforeChange.mu.Unlock()
	require.NoError(t, BackupBeforeChange(t.Context(), "update again"))
	entries, _ = os.ReadDir(backupDir)
	assert.Len(t, entries, 1, "switched off in the settings")
}

func TestCleanBackupReason(t *testing.T) {
	assert.Equal(t, "before a change", cleanBackupReason("   "))
	assert.Equal(t, "a b c", cleanBackupReason("a\nb\tc"))
	assert.Len(t, cleanBackupReason(strings.Repeat("x", 500)), 200)
	assert.Equal(t, "ok", cleanBackupReason("  ok  "))
}

// --- staged restores are applied at start-up ---

func TestApplyPendingRestoreAtStart(t *testing.T) {
	dataDir, backupDir := setupBackupAPI(t)
	livePath := filepath.Join(dataDir, "lighthouse.db")
	local, err := backup.NewLocalProvider(backupDir)
	require.NoError(t, err)
	res, err := backup.Run(t.Context(), backup.RunOptions{Store: local})
	require.NoError(t, err)

	require.NoError(t, db.GormDB.Where("id = ?", backupUserID).Delete(&db.User{}).Error)
	rr, err := backup.Restore(t.Context(), backup.RestoreOptions{Store: local, Key: res.Key, LivePath: livePath, SafetyStore: local})
	require.NoError(t, err)
	require.True(t, rr.Staged)

	t.Run("an in-memory or PostgreSQL deployment never swaps files", func(t *testing.T) {
		applyPendingRestoreAtStart(":memory:")
		t.Setenv("DB_TYPE", "postgres")
		applyPendingRestoreAtStart(livePath)
		pending, err := backup.ReadPending(livePath)
		require.NoError(t, err)
		assert.NotNil(t, pending, "still staged")
	})

	require.NoError(t, db.DB.Close())
	applyPendingRestoreAtStart(livePath)
	pending, err := backup.ReadPending(livePath)
	require.NoError(t, err)
	assert.Nil(t, pending, "consumed")
	rep, err := backup.InspectSQLite(livePath)
	require.NoError(t, err)
	assert.EqualValues(t, 3, rep.Tables["users"], "the restored database has all three users again")
	moved, _ := filepath.Glob(livePath + ".pre-restore-*")
	assert.Len(t, moved, 1)

	applyPendingRestoreAtStart(livePath) // nothing staged any more: a no-op
	require.NoError(t, db.InitDB(livePath))
}

func TestApplyPendingRestoreAtStart_ABrokenStagedRestoreNeverBlocksStartUp(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "lighthouse.db")
	require.NoError(t, os.WriteFile(live, []byte("current database"), 0o600))
	require.NoError(t, os.WriteFile(live+".restore-pending", []byte("not a database"), 0o600))
	require.NoError(t, os.WriteFile(live+".restore-pending.json", []byte(`{"backup_key":"x","sha256":"deadbeef"}`), 0o600))

	assert.NotPanics(t, func() { applyPendingRestoreAtStart(live) })
	data, err := os.ReadFile(live)
	require.NoError(t, err)
	assert.Equal(t, "current database", string(data), "the server starts on the database it had")
}
