package backup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

// stagedRestore takes a backup of the live database, then stages a restore of
// it, and returns what the tests need to tamper with or apply it.
type stagedRestoreFixture struct {
	live    string
	store   *MemoryProvider
	key     string
	staged  string
	marker  string
	pending *PendingRestore
}

func stageFixture(t *testing.T) stagedRestoreFixture {
	t.Helper()
	live := liveDatabase(t)
	store := NewMemoryProvider()
	res, err := Run(ctx, RunOptions{Store: store})
	require.NoError(t, err)
	rr, err := Restore(ctx, RestoreOptions{Store: store, Key: res.Key, LivePath: live})
	require.NoError(t, err)
	require.True(t, rr.Staged)
	staged, marker := pendingPaths(live)
	return stagedRestoreFixture{live: live, store: store, key: res.Key, staged: staged, marker: marker, pending: rr.Pending}
}

func TestApplyPending_NothingStagedIsANoOp(t *testing.T) {
	live := filepath.Join(t.TempDir(), "lighthouse.db")
	require.NoError(t, os.WriteFile(live, []byte("current"), 0o600))
	p, err := ApplyPending(live, time.Now())
	require.NoError(t, err)
	assert.Nil(t, p)
	data, _ := os.ReadFile(live)
	assert.Equal(t, "current", string(data))

	staged, _ := pendingPaths(live)
	require.NoError(t, os.WriteFile(staged, []byte("stray file without a marker"), 0o600))
	p, err = ApplyPending(live, time.Now())
	require.NoError(t, err)
	assert.Nil(t, p, "a file without a marker was never verified and is never applied")
	data, _ = os.ReadFile(live)
	assert.Equal(t, "current", string(data))
}

func TestApplyPending_RefusesAStagedFileThatNoLongerMatchesItsChecksum(t *testing.T) {
	f := stageFixture(t)
	require.NoError(t, db.DB.Close())
	liveBefore, _ := os.ReadFile(f.live)

	staged, err := os.ReadFile(f.staged)
	require.NoError(t, err)
	staged[len(staged)-1] ^= 0xff
	require.NoError(t, os.WriteFile(f.staged, staged, 0o600))

	p, err := ApplyPending(f.live, time.Now())
	require.Error(t, err)
	assert.Nil(t, p)
	assert.Contains(t, err.Error(), "checksum")
	liveAfter, _ := os.ReadFile(f.live)
	assert.Equal(t, liveBefore, liveAfter, "the live database is untouched")
	_, statErr := os.Stat(f.staged)
	assert.NoError(t, statErr, "the staged file is kept so the operator can look at it")
}

func TestApplyPending_RefusesAStagedFileThatIsNotADatabase(t *testing.T) {
	live := filepath.Join(t.TempDir(), "lighthouse.db")
	require.NoError(t, os.WriteFile(live, []byte("current"), 0o600))
	staged, marker := pendingPaths(live)
	junk := "definitely not sqlite"
	require.NoError(t, os.WriteFile(staged, []byte(junk), 0o600))
	require.NoError(t, os.WriteFile(marker, []byte(`{"backup_key":"x","sha256":"`+sha(junk)+`"}`), 0o600))

	_, err := ApplyPending(live, time.Now())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "integrity")
	data, _ := os.ReadFile(live)
	assert.Equal(t, "current", string(data))
}

func TestApplyPending_MovesTheOldDatabaseAndItsWALAside(t *testing.T) {
	f := stageFixture(t)
	require.NoError(t, db.DB.Close())
	require.NoError(t, os.WriteFile(f.live+"-wal", []byte("stale wal"), 0o600))
	require.NoError(t, os.WriteFile(f.live+"-shm", []byte("stale shm"), 0o600))
	old, _ := os.ReadFile(f.live)

	at := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	p, err := ApplyPending(f.live, at)
	require.NoError(t, err)
	require.NotNil(t, p)

	prev := f.live + preRestoreInfix + "20260701T120000"
	kept, err := os.ReadFile(prev)
	require.NoError(t, err)
	assert.Equal(t, old, kept)
	for _, ext := range []string{"-wal", "-shm"} {
		_, err := os.Stat(prev + ext)
		assert.NoError(t, err, "the old %s travels with the old database", ext)
		_, err = os.Stat(f.live + ext)
		assert.True(t, os.IsNotExist(err), "a stale %s must never be applied to the restored database", ext)
	}
	rep, err := InspectSQLite(f.live)
	require.NoError(t, err)
	assert.True(t, rep.IntegrityOK)
}

func TestApplyPending_WorksWhenThereIsNoCurrentDatabase(t *testing.T) {
	f := stageFixture(t)
	require.NoError(t, db.DB.Close())
	require.NoError(t, os.Remove(f.live))

	p, err := ApplyPending(f.live, time.Now())
	require.NoError(t, err)
	require.NotNil(t, p)
	rep, err := InspectSQLite(f.live)
	require.NoError(t, err)
	assert.EqualValues(t, 2, rep.Tables["users"])
	moved, _ := filepath.Glob(f.live + preRestoreInfix + "*")
	assert.Empty(t, moved)
}

func TestApplyPending_KeepsOnlyTheNewestPreRestoreCopies(t *testing.T) {
	live := filepath.Join(t.TempDir(), "lighthouse.db")
	for _, ts := range []string{"20260101T000000", "20260102T000000", "20260103T000000", "20260104T000000", "20260105T000000"} {
		require.NoError(t, os.WriteFile(live+preRestoreInfix+ts, []byte(ts), 0o600))
		require.NoError(t, os.WriteFile(live+preRestoreInfix+ts+"-wal", []byte("w"), 0o600))
	}
	prunePreRestore(live, 3)
	matches, err := filepath.Glob(live + preRestoreInfix + "*")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		live + preRestoreInfix + "20260103T000000", live + preRestoreInfix + "20260103T000000-wal",
		live + preRestoreInfix + "20260104T000000", live + preRestoreInfix + "20260104T000000-wal",
		live + preRestoreInfix + "20260105T000000", live + preRestoreInfix + "20260105T000000-wal",
	}, matches)
}

func TestCancelPending_RemovesTheStagedRestore(t *testing.T) {
	f := stageFixture(t)
	require.NoError(t, CancelPending(f.live))
	for _, p := range []string{f.staged, f.marker} {
		_, err := os.Stat(p)
		assert.True(t, os.IsNotExist(err), p)
	}
	p, err := ReadPending(f.live)
	require.NoError(t, err)
	assert.Nil(t, p)
	assert.NoError(t, CancelPending(f.live), "cancelling when nothing is staged is fine")
}

func TestReadPending_DamagedMarkerAndOrphanedMarker(t *testing.T) {
	live := filepath.Join(t.TempDir(), "lighthouse.db")
	staged, marker := pendingPaths(live)
	require.NoError(t, os.WriteFile(marker, []byte("{broken"), 0o600))

	p, err := ReadPending(live)
	require.NoError(t, err)
	assert.Nil(t, p, "a marker without the staged file means nothing is pending")

	require.NoError(t, os.WriteFile(staged, []byte("x"), 0o600))
	_, err = ReadPending(live)
	assert.Error(t, err, "a damaged marker is reported, not guessed at")
}

func TestRestore_DryRunVerifiesButChangesNothing(t *testing.T) {
	live := liveDatabase(t)
	store := NewMemoryProvider()
	res, err := Run(ctx, RunOptions{Store: store})
	require.NoError(t, err)
	safety := NewMemoryProvider()

	rr, err := Restore(ctx, RestoreOptions{Store: store, Key: res.Key, LivePath: live, DryRun: true, SafetyStore: safety})
	require.NoError(t, err)
	assert.True(t, rr.DryRun)
	assert.False(t, rr.Staged)
	assert.Equal(t, ResultOK, rr.Report.Result)
	assert.Empty(t, safety.Keys(), "a dry run takes no safety backup")
	staged, marker := pendingPaths(live)
	for _, p := range []string{staged, marker} {
		_, statErr := os.Stat(p)
		assert.True(t, os.IsNotExist(statErr), p)
	}
}

func TestRestore_ABackupThatFailsVerificationStagesNothing(t *testing.T) {
	live := liveDatabase(t)
	store := NewMemoryProvider()
	res, err := Run(ctx, RunOptions{Store: store})
	require.NoError(t, err)
	data, _ := store.Get(res.Key)
	data[len(data)/2] ^= 0xff
	store.Put(res.Key, data, time.Now())
	safety := NewMemoryProvider()

	rr, err := Restore(ctx, RestoreOptions{Store: store, Key: res.Key, LivePath: live, SafetyStore: safety})
	require.Error(t, err)
	require.NotNil(t, rr)
	assert.Equal(t, ResultFailed, rr.Report.Result)
	assert.False(t, rr.Staged)
	assert.Empty(t, safety.Keys(), "no point backing up the current database for a restore that cannot happen")
	staged, _ := pendingPaths(live)
	_, statErr := os.Stat(staged)
	assert.True(t, os.IsNotExist(statErr))
	assert.EqualValues(t, 2, userCount(t), "the live database is intact")
}

func TestRestore_AFailedSafetyBackupAbortsBeforeStaging(t *testing.T) {
	live := liveDatabase(t)
	store := NewMemoryProvider()
	res, err := Run(ctx, RunOptions{Store: store})
	require.NoError(t, err)
	safety := NewMemoryProvider()
	safety.UploadErr = errors.New("safety store unreachable")

	rr, err := Restore(ctx, RestoreOptions{Store: store, Key: res.Key, LivePath: live, SafetyStore: safety})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "safety backup")
	assert.Contains(t, err.Error(), "nothing was staged")
	assert.False(t, rr.Staged)
	staged, marker := pendingPaths(live)
	for _, p := range []string{staged, marker} {
		_, statErr := os.Stat(p)
		assert.True(t, os.IsNotExist(statErr), p)
	}
}

func TestRestore_NeedsAFileBackedSQLiteDatabase(t *testing.T) {
	liveDatabase(t)
	store := NewMemoryProvider()
	res, err := Run(ctx, RunOptions{Store: store})
	require.NoError(t, err)

	require.NoError(t, db.DB.Close())
	require.NoError(t, db.InitDB(":memory:"))
	rr, err := Restore(ctx, RestoreOptions{Store: store, Key: res.Key})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "file-backed SQLite")
	assert.False(t, rr.Staged)
	assert.Equal(t, ResultOK, rr.Report.Result, "the backup itself verified fine")
}

func TestRestore_StagesBesideTheLiveFileNeverOverIt(t *testing.T) {
	f := stageFixture(t)
	assert.Equal(t, f.live+".restore-pending", f.staged)
	assert.Equal(t, filepath.Dir(f.live), filepath.Dir(f.staged), "same directory, so the swap is an atomic rename on one filesystem")
	assert.Equal(t, f.key, f.pending.BackupKey)
	assert.EqualValues(t, 2, userCount(t), "the open database still serves the old data")
	entries, err := os.ReadDir(filepath.Dir(f.live))
	require.NoError(t, err)
	for _, e := range entries {
		assert.False(t, strings.HasPrefix(e.Name(), ".restore-"), "no temporary copy is left in the data directory: %s", e.Name())
	}
}

func TestRestore_PostgresBackupsAreExportedNotStaged(t *testing.T) {
	store := NewMemoryProvider()
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	dump := "PGDMP\x01\x0e\x00 pretend custom format dump"
	m := Manifest{Format: 1, DBType: "postgres", DBFile: PostgresEntry, DBSHA256: sha(dump), DBBytes: int64(len(dump)), CreatedAt: now}
	key := ObjectName(KindBackup, now, false)
	store.Put(key, rawArchive(t, rawEntry{name: ManifestName, body: manifestJSON(t, m)}, rawEntry{name: PostgresEntry, body: dump}), now)

	_, err := Restore(ctx, RestoreOptions{Store: store, Key: key})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pg_restore")

	out := filepath.Join(t.TempDir(), "restore.pgdump")
	rr, err := Restore(ctx, RestoreOptions{Store: store, Key: key, ExportPath: out})
	require.NoError(t, err)
	assert.Equal(t, out, rr.ExportedTo)
	data, _ := os.ReadFile(out)
	assert.Equal(t, dump, string(data))
	assert.False(t, rr.Staged)
}

func TestVerificationRecords_LatestPerKeyAndNewestVerified(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	assert.Equal(t, "", NewestVerifiedKey())
	assert.Nil(t, LastVerification())

	base := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for i, v := range []BackupVerification{
		{BackupKey: "a", Result: ResultOK, DurationSeconds: 3, CheckedAt: base},
		{BackupKey: "a", Result: ResultFailed, Detail: "later failure", CheckedAt: base.Add(time.Hour)},
		{BackupKey: "b", Result: ResultOK, DurationSeconds: 5, CheckedAt: base.Add(2 * time.Hour)},
		{BackupKey: "c", Result: ResultFailed, CheckedAt: base.Add(3 * time.Hour)},
	} {
		v := v
		require.NoError(t, RecordVerification(&v), i)
	}

	latest, err := LatestVerifications()
	require.NoError(t, err)
	assert.Equal(t, ResultFailed, latest["a"].Result, "the most recent record of a key wins")
	assert.Equal(t, ResultOK, latest["b"].Result)
	assert.EqualValues(t, 5, latest["b"].DurationSeconds)
	assert.Len(t, latest, 3)
	assert.Equal(t, "b", NewestVerifiedKey(), "the newest successful test, even though newer failures exist")
	last := LastVerification()
	require.NotNil(t, last)
	assert.Equal(t, "c", last.BackupKey)
}

func TestVerificationRecords_DetailIsBoundedAndPrunedByCountAndAge(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	long := make([]byte, maxDetailLen*3)
	for i := range long {
		long[i] = 'x'
	}
	v := BackupVerification{BackupKey: "k", Result: ResultFailed, Detail: string(long), CheckedAt: time.Now()}
	require.NoError(t, RecordVerification(&v))
	var stored BackupVerification
	require.NoError(t, db.GormDB.First(&stored, v.ID).Error)
	assert.Len(t, stored.Detail, maxDetailLen)

	require.NoError(t, db.GormDB.Where("1 = 1").Delete(&BackupVerification{}).Error)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 10; i++ {
		rec := BackupVerification{BackupKey: "k", Result: ResultOK, CheckedAt: now.Add(-time.Duration(i) * 24 * time.Hour)}
		require.NoError(t, RecordVerification(&rec))
	}
	require.NoError(t, PruneVerifications(100, 5*24*time.Hour, now))
	var left int64
	require.NoError(t, db.GormDB.Model(&BackupVerification{}).Count(&left).Error)
	assert.EqualValues(t, 6, left, "records older than 5 days are removed")

	require.NoError(t, PruneVerifications(3, 365*24*time.Hour, now))
	require.NoError(t, db.GormDB.Model(&BackupVerification{}).Count(&left).Error)
	assert.EqualValues(t, 3, left, "and the table never holds more than the cap")
	var newest BackupVerification
	require.NoError(t, db.GormDB.Order("checked_at desc").First(&newest).Error)
	assert.True(t, newest.CheckedAt.Equal(now), "the newest records are the ones kept")
}
