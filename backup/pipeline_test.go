package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
	"lighthouse/vault"
)

var ctx = context.Background()

func newVault(t *testing.T) *vault.Vault {
	t.Helper()
	key, err := vault.GenerateKey()
	require.NoError(t, err)
	v, err := vault.New(key)
	require.NoError(t, err)
	return v
}

// stepClock returns a clock that moves forward by step on every call.
func stepClock(start time.Time, step time.Duration) func() time.Time {
	var mu sync.Mutex
	cur := start
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		t := cur
		cur = cur.Add(step)
		return t
	}
}

func userCount(t *testing.T) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(&db.User{}).Count(&n).Error)
	return n
}

func TestRun_EndToEndUnencrypted_BackupVerifyRestoreApply(t *testing.T) {
	livePath := liveDatabase(t)
	store := NewMemoryProvider()
	start := time.Date(2026, 6, 1, 3, 0, 0, 0, time.UTC)

	res, err := Run(ctx, RunOptions{Store: store, Bucket: "bkt", Reason: "manual", Now: stepClock(start, time.Hour)})
	require.NoError(t, err)
	assert.Equal(t, "lighthouse_backup_20260601T030000.000Z.tar.gz", res.Key)
	assert.False(t, res.Encrypted)
	assert.Equal(t, []string{res.Key}, store.Keys())

	data, _ := store.Get(res.Key)
	assert.Equal(t, sha(string(data)), res.SHA256, "the checksum is of the object that was uploaded")
	assert.EqualValues(t, len(data), res.Size)

	m := res.Manifest
	assert.Equal(t, 1, m.Format)
	assert.Equal(t, "lighthouse", m.App)
	assert.Equal(t, "manual", m.Reason)
	assert.Equal(t, "sqlite", m.DBType)
	assert.Equal(t, DatabaseEntry, m.DBFile)
	assert.True(t, m.Consistent, "VACUUM INTO produces a consistent snapshot")
	assert.True(t, m.CreatedAt.Equal(start))
	assert.EqualValues(t, 2, m.Tables["users"])
	assert.EqualValues(t, 1, m.Tables["registries"])
	assert.Len(t, m.DBSHA256, 64)
	assert.Len(t, m.SchemaMarker, 64)

	listed, err := ListBackups(ctx, store, "bkt")
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, res.Key, listed[0].Key)
	assert.Equal(t, KindBackup, listed[0].Kind)
	assert.EqualValues(t, len(data), listed[0].Size)

	// The restore test records a measured recovery time.
	rep := VerifyBackup(ctx, VerifyOptions{Store: store, Bucket: "bkt", Key: res.Key, Now: stepClock(start, 2*time.Second)})
	require.Equal(t, ResultOK, rep.Result, rep.Detail)
	assert.EqualValues(t, 2, rep.DurationSeconds)
	assert.False(t, rep.Encrypted)
	for _, want := range []string{"downloaded", "checksum matches the manifest", "PRAGMA integrity_check ok", "schema check ok", "row counts of"} {
		assert.Contains(t, rep.Detail, want)
	}

	// The live database changes after the backup, then the backup is restored.
	require.NoError(t, db.GormDB.Where("username = ?", "ops").Delete(&db.User{}).Error)
	require.EqualValues(t, 1, userCount(t))

	safety := NewMemoryProvider()
	rr, err := Restore(ctx, RestoreOptions{Store: store, Bucket: "bkt", Key: res.Key, LivePath: livePath, SafetyStore: safety, Now: stepClock(start.Add(time.Hour), time.Second)})
	require.NoError(t, err)
	require.True(t, rr.Staged)
	require.NotEmpty(t, rr.SafetyKey)
	e, ok := ParseObjectName(rr.SafetyKey)
	require.True(t, ok)
	assert.Equal(t, KindPreRestore, e.Kind)
	assert.Equal(t, []string{rr.SafetyKey}, safety.Keys())
	assert.EqualValues(t, 1, userCount(t), "the live database is not touched by staging")

	staged, marker := pendingPaths(livePath)
	for _, p := range []string{staged, marker} {
		_, statErr := os.Stat(p)
		require.NoError(t, statErr, p)
	}
	pending, err := ReadPending(livePath)
	require.NoError(t, err)
	require.NotNil(t, pending)
	assert.Equal(t, res.Key, pending.BackupKey)
	assert.Equal(t, rr.SafetyKey, pending.SafetyKey)
	assert.Equal(t, m.DBSHA256, pending.SHA256)

	// "Restart": the database is closed, the swap happens before it is reopened.
	require.NoError(t, db.DB.Close())
	applied, err := ApplyPending(livePath, start.Add(2*time.Hour))
	require.NoError(t, err)
	require.NotNil(t, applied)
	assert.Equal(t, res.Key, applied.BackupKey)
	for _, p := range []string{staged, marker} {
		_, statErr := os.Stat(p)
		assert.True(t, os.IsNotExist(statErr), "%s is consumed", p)
	}
	moved, err := filepath.Glob(livePath + preRestoreInfix + "*")
	require.NoError(t, err)
	require.Len(t, moved, 1, "the replaced database is kept")

	require.NoError(t, db.InitDB(livePath))
	assert.EqualValues(t, 2, userCount(t), "the restored database has both users again")
	var reg db.Registry
	require.NoError(t, db.GormDB.First(&reg).Error)
	assert.Equal(t, "hub", reg.Name)
}

func TestRun_EncryptedBackupsAreOpaqueAndNeedTheKey(t *testing.T) {
	liveDatabase(t)
	v := newVault(t)
	store := NewMemoryProvider()

	res, err := Run(ctx, RunOptions{Store: store, Encrypt: true, Vault: v, Reason: "manual"})
	require.NoError(t, err)
	assert.True(t, strings.HasSuffix(res.Key, ".tar.gz.enc"))
	assert.True(t, res.Encrypted)
	assert.Equal(t, v.KeyID(), res.KeyID)
	assert.True(t, res.Manifest.Encrypted)

	data, _ := store.Get(res.Key)
	assert.True(t, vault.HasStreamMagic(data))
	assert.False(t, bytes.Contains(data, []byte("SQLite format 3")), "no SQLite header in the clear")
	assert.False(t, bytes.Contains(data, []byte("registry-password-marker")), "the contents of the database are not readable")
	assert.False(t, bytes.HasPrefix(data, []byte{0x1f, 0x8b}), "not even the gzip framing shows")
	entry, ok := ParseObjectName(res.Key)
	require.True(t, ok)
	assert.True(t, entry.Encrypted)

	rep := VerifyBackup(ctx, VerifyOptions{Store: store, Key: res.Key, Vault: v})
	require.Equal(t, ResultOK, rep.Result, rep.Detail)
	assert.True(t, rep.Encrypted)
	assert.Equal(t, v.KeyID(), rep.KeyID)
	assert.Contains(t, rep.Detail, "decrypted with key id "+v.KeyID())

	t.Run("the wrong key says which key is missing", func(t *testing.T) {
		rep := VerifyBackup(ctx, VerifyOptions{Store: store, Key: res.Key, Vault: newVault(t)})
		assert.Equal(t, ResultFailed, rep.Result)
		assert.Contains(t, rep.Detail, v.KeyID())
		assert.Contains(t, rep.Detail, "not in the key ring")
	})
	t.Run("no key at all", func(t *testing.T) {
		vault.Activate(nil)
		rep := VerifyBackup(ctx, VerifyOptions{Store: store, Key: res.Key})
		assert.Equal(t, ResultFailed, rep.Result)
		assert.Contains(t, rep.Detail, "no master key")
	})
	t.Run("a previous key in the ring still opens it", func(t *testing.T) {
		newer, err := vault.GenerateKey()
		require.NoError(t, err)
		ring, err := vault.New(append([][]byte{newer}, v.Keys()...)...)
		require.NoError(t, err)
		rep := VerifyBackup(ctx, VerifyOptions{Store: store, Key: res.Key, Vault: ring})
		assert.Equal(t, ResultOK, rep.Result, rep.Detail)
	})
	t.Run("an altered object is rejected", func(t *testing.T) {
		damaged := append([]byte(nil), data...)
		damaged[len(damaged)/2] ^= 0x01
		store.Put(res.Key, damaged, time.Now())
		rep := VerifyBackup(ctx, VerifyOptions{Store: store, Key: res.Key, Vault: v})
		assert.Equal(t, ResultFailed, rep.Result)
		assert.Contains(t, rep.Detail, "damaged")
	})
	t.Run("a cut-short object is rejected", func(t *testing.T) {
		store.Put(res.Key, data[:len(data)-40], time.Now())
		rep := VerifyBackup(ctx, VerifyOptions{Store: store, Key: res.Key, Vault: v})
		assert.Equal(t, ResultFailed, rep.Result)
	})
	t.Run("a plain archive under an encrypted name is rejected", func(t *testing.T) {
		plain := NewMemoryProvider()
		plainRes, err := Run(ctx, RunOptions{Store: plain, Reason: "plain"})
		require.NoError(t, err)
		plainData, _ := plain.Get(plainRes.Key)
		store.Put(res.Key, plainData, time.Now())
		rep := VerifyBackup(ctx, VerifyOptions{Store: store, Key: res.Key, Vault: v})
		assert.Equal(t, ResultFailed, rep.Result)
		assert.Contains(t, rep.Detail, "named as encrypted")
	})
	store.Put(res.Key, data, time.Now())
}

func TestRun_EncryptionWithoutAKeyIsAnErrorNotASilentPlaintextBackup(t *testing.T) {
	liveDatabase(t)
	vault.Activate(nil)
	store := NewMemoryProvider()
	_, err := Run(ctx, RunOptions{Store: store, Encrypt: true})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no master key")
	assert.Empty(t, store.Keys(), "nothing is uploaded")
}

func TestRun_RetentionPrunesAfterUploadButNeverTheVerifiedOrNewestBackup(t *testing.T) {
	liveDatabase(t)
	store := NewMemoryProvider()
	clock := stepClock(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), 24*time.Hour)
	var keys []string
	for i := 0; i < 5; i++ {
		res, err := Run(ctx, RunOptions{Store: store, Now: clock, Retention: Policy{KeepLast: 2}})
		require.NoError(t, err)
		keys = append(keys, res.Key)
	}
	assert.Equal(t, keys[3:], store.Keys(), "only the 2 newest remain")

	require.NoError(t, RecordVerification(&BackupVerification{BackupKey: keys[3], Result: ResultOK, CheckedAt: time.Now()}))
	var last *Result
	for i := 0; i < 3; i++ {
		var err error
		last, err = Run(ctx, RunOptions{Store: store, Now: clock, Retention: Policy{KeepLast: 1}})
		require.NoError(t, err)
	}
	assert.ElementsMatch(t, []string{keys[3], last.Key}, store.Keys(), "the newest backup and the one a restore test proved good survive KeepLast=1")
}

func TestRun_RetentionIsPerKindAndIgnoresForeignObjects(t *testing.T) {
	liveDatabase(t)
	store := NewMemoryProvider()
	old := time.Now().Add(-100 * 24 * time.Hour)
	store.Put("notes/readme.txt", []byte("not ours"), old)
	store.Put("lighthouse_backup_hand-made.tar.gz", []byte("not ours either"), old)
	store.Put("somebody-elses.tar.gz", []byte("x"), old)
	clock := stepClock(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), time.Hour)

	var scheduled []string
	for i := 0; i < 3; i++ {
		res, err := Run(ctx, RunOptions{Store: store, Now: clock})
		require.NoError(t, err)
		scheduled = append(scheduled, res.Key)
	}
	var preChange []string
	for i := 0; i < 4; i++ {
		res, err := Run(ctx, RunOptions{Store: store, Kind: KindPreChange, Reason: "before update", Now: clock, Retention: Policy{KeepLast: 1}})
		require.NoError(t, err)
		preChange = append(preChange, res.Key)
	}

	want := append([]string{"lighthouse_backup_hand-made.tar.gz", "notes/readme.txt", "somebody-elses.tar.gz", preChange[3]}, scheduled...)
	assert.ElementsMatch(t, want, store.Keys(), "pruning pre-change backups never touches scheduled ones or objects that are not LightHouse backups")
}

func TestRun_AFailedDeleteDoesNotFailTheBackup(t *testing.T) {
	liveDatabase(t)
	store := NewMemoryProvider()
	clock := stepClock(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), time.Hour)
	for i := 0; i < 3; i++ {
		_, err := Run(ctx, RunOptions{Store: store, Now: clock})
		require.NoError(t, err)
	}
	store.DeleteErr = errors.New("access denied")
	res, err := Run(ctx, RunOptions{Store: store, Now: clock, Retention: Policy{KeepLast: 1}})
	require.NoError(t, err, "the backup itself succeeded")
	assert.Empty(t, res.Pruned)
	assert.Contains(t, res.PruneError, "access denied")
	assert.Len(t, store.Keys(), 4)
}

func TestRun_AFailedListingDeletesNothing(t *testing.T) {
	liveDatabase(t)
	store := NewMemoryProvider()
	clock := stepClock(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), time.Hour)
	for i := 0; i < 3; i++ {
		_, err := Run(ctx, RunOptions{Store: store, Now: clock})
		require.NoError(t, err)
	}
	store.ListErr = errors.New("throttled")
	res, err := Run(ctx, RunOptions{Store: store, Now: clock, Retention: Policy{KeepLast: 1}})
	require.NoError(t, err)
	assert.Contains(t, res.PruneError, "throttled")
	store.ListErr = nil
	assert.Len(t, store.Keys(), 4)
}

func TestRun_OnlyOneBackupOrRestoreAtATime(t *testing.T) {
	liveDatabase(t)
	store := NewMemoryProvider()
	entered, release := make(chan struct{}), make(chan struct{})
	store.OnUpload = func(string) {
		close(entered)
		<-release
	}
	done := make(chan error, 1)
	go func() {
		_, err := Run(ctx, RunOptions{Store: store})
		done <- err
	}()
	<-entered

	_, err := Run(ctx, RunOptions{Store: NewMemoryProvider()})
	assert.ErrorIs(t, err, ErrBusy, "a second backup does not queue up behind the first")
	_, err = Restore(ctx, RestoreOptions{Store: store, Key: "lighthouse_backup_20260601T000000.000Z.tar.gz", DryRun: true})
	assert.ErrorIs(t, err, ErrBusy, "nor does a restore overlap a backup")

	close(release)
	require.NoError(t, <-done)
	store.OnUpload = nil
	_, err = Run(ctx, RunOptions{Store: store})
	assert.NoError(t, err, "the lock is released afterwards")
}

func TestRun_LeavesNothingBehindInTheTempDirectory(t *testing.T) {
	liveDatabase(t)
	v := newVault(t)
	good, failing := NewMemoryProvider(), NewMemoryProvider()
	failing.UploadErr = errors.New("boom")

	scratch := t.TempDir()
	t.Setenv("TEMP", scratch)
	t.Setenv("TMP", scratch)
	t.Setenv("TMPDIR", scratch)

	_, err := Run(ctx, RunOptions{Store: good})
	require.NoError(t, err)
	_, err = Run(ctx, RunOptions{Store: good, Encrypt: true, Vault: v})
	require.NoError(t, err)
	_, err = Run(ctx, RunOptions{Store: failing})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "upload failed")
	for _, key := range good.Keys() {
		rep := VerifyBackup(ctx, VerifyOptions{Store: good, Key: key, Vault: v})
		assert.Equal(t, ResultOK, rep.Result, rep.Detail)
	}

	entries, err := os.ReadDir(scratch)
	require.NoError(t, err)
	assert.Empty(t, entries, "snapshots, archives and downloads (which hold the whole database) are removed on every exit path")
}

func TestRun_SkipUploadNeedsNoStoreAndUploadsNothing(t *testing.T) {
	liveDatabase(t)
	res, err := Run(ctx, RunOptions{SkipUpload: true})
	require.NoError(t, err)
	assert.NotEmpty(t, res.Key)

	_, err = Run(ctx, RunOptions{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no backup destination")
}

func TestRun_AnEmptyOrUnreadableDatabaseIsReportedNotArchived(t *testing.T) {
	t.Setenv("DB_PATH", "")
	cwd := t.TempDir()
	prev, _ := os.Getwd()
	require.NoError(t, os.Chdir(cwd))
	t.Cleanup(func() { _ = os.Chdir(prev) })
	require.NoError(t, db.InitDB(":memory:"))

	store := NewMemoryProvider()
	_, err := Run(ctx, RunOptions{Store: store})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
	assert.Empty(t, store.Keys())
}

func TestStoreFromSettings(t *testing.T) {
	dir := t.TempDir()
	store, bucket, err := StoreFromSettings(ctx, db.Setting{BackupProvider: "local", BackupBucket: "ignored"}, dir)
	require.NoError(t, err)
	assert.Equal(t, "", bucket)
	local, ok := store.(*LocalProvider)
	require.True(t, ok)
	assert.Equal(t, dir, local.Dir)

	_, _, err = StoreFromSettings(ctx, db.Setting{BackupProvider: "local"}, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to initialize provider local")

	_, _, err = StoreFromSettings(ctx, db.Setting{BackupProvider: "ftp"}, dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown backup provider: ftp")

	_, _, err = StoreFromSettings(ctx, db.Setting{BackupProvider: ""}, dir)
	assert.Error(t, err)

	s3, bucket, err := StoreFromSettings(ctx, db.Setting{BackupProvider: "s3", BackupEndpoint: "http://localhost:9000", BackupBucket: "b", BackupAuth1: "a", BackupAuth2: "s"}, dir)
	require.NoError(t, err)
	assert.Equal(t, "b", bucket)
	assert.IsType(t, &S3Provider{}, s3)
}

func TestRunBackup_LocalProviderWritesToTheConfiguredDirectoryAndIsRestorable(t *testing.T) {
	liveDatabase(t)
	dir := filepath.Join(t.TempDir(), "backups")
	original := ConfigSource
	t.Cleanup(func() { ConfigSource = original })
	ConfigSource = func() Config {
		c := DefaultConfig()
		c.LocalDir = dir
		return c
	}

	require.NoError(t, RunBackup(db.Setting{BackupProvider: "local", BackupBucket: "ignored"}))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	_, ok := ParseObjectName(entries[0].Name())
	require.True(t, ok, entries[0].Name())

	local, err := NewLocalProvider(dir)
	require.NoError(t, err)
	rep := VerifyBackup(ctx, VerifyOptions{Store: local, Key: entries[0].Name()})
	assert.Equal(t, ResultOK, rep.Result, rep.Detail)

	err = RunBackup(db.Setting{BackupProvider: "local"})
	require.NoError(t, err)
	again, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, again, 2, "the second backup is added, nothing is overwritten or pruned under the default retention")
}

func TestRunBackup_EncryptsWhenConfigured(t *testing.T) {
	liveDatabase(t)
	dir := filepath.Join(t.TempDir(), "backups")
	v := newVault(t)
	vault.Activate(v)
	original := ConfigSource
	t.Cleanup(func() { ConfigSource = original; vault.Activate(nil) })
	ConfigSource = func() Config {
		c := DefaultConfig()
		c.LocalDir, c.Encrypt = dir, true
		return c
	}
	require.NoError(t, RunBackup(db.Setting{BackupProvider: "local"}))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.True(t, strings.HasSuffix(entries[0].Name(), ".enc"))

	vault.Activate(nil)
	err = RunBackup(db.Setting{BackupProvider: "local"})
	require.Error(t, err, "encryption on and no key: the backup fails loudly")
	assert.Contains(t, err.Error(), "no master key")
}

func TestPgEnvFromDSN(t *testing.T) {
	env, err := pgEnvFromDSN("postgres://app:s3cr%40t@db.internal:5433/lighthouse?sslmode=require")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"PGHOST=db.internal", "PGPORT=5433", "PGDATABASE=lighthouse", "PGUSER=app", "PGPASSWORD=s3cr@t", "PGSSLMODE=require"}, env)

	env, err = pgEnvFromDSN("host=db user='app user' password='p w' dbname=lh port=5432 sslmode=disable")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"PGHOST=db", "PGUSER=app user", "PGPASSWORD=p w", "PGDATABASE=lh", "PGPORT=5432", "PGSSLMODE=disable"}, env)

	for _, bad := range []string{"", "   ", "nonsense", "postgres://%zz"} {
		_, err := pgEnvFromDSN(bad)
		assert.Error(t, err, "%q", bad)
	}
}

func TestDumpPostgres_UsesTheInjectedCommandAndKeepsThePasswordOffTheCommandLine(t *testing.T) {
	original := PGDump
	t.Cleanup(func() { PGDump = original })
	t.Setenv("DB_DSN", "postgres://app:topsecret@db/lh")
	dst := filepath.Join(t.TempDir(), "lighthouse.pgdump")

	var gotEnv []string
	var gotDst string
	PGDump = func(_ context.Context, env []string, out string) error {
		gotEnv, gotDst = env, out
		return os.WriteFile(out, []byte("PGDMP\x01\x0e\x00 pretend dump"), 0o600)
	}
	require.NoError(t, dumpPostgres(ctx, dst))
	assert.Equal(t, dst, gotDst)
	assert.Contains(t, gotEnv, "PGPASSWORD=topsecret", "credentials travel in the environment of the child process")

	PGDump = func(_ context.Context, _ []string, out string) error {
		_ = os.WriteFile(out, []byte("partial"), 0o600)
		return errors.New("pg_dump failed: connection refused")
	}
	err := dumpPostgres(ctx, dst)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "topsecret")
	_, statErr := os.Stat(dst)
	assert.True(t, os.IsNotExist(statErr), "a failed dump leaves no partial file")

	PGDump = func(_ context.Context, _ []string, out string) error { return os.WriteFile(out, nil, 0o600) }
	err = dumpPostgres(ctx, dst)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no output")

	t.Setenv("DB_DSN", "")
	assert.Error(t, dumpPostgres(ctx, dst))
}

func TestVerifyBackup_PostgresDumpArchives(t *testing.T) {
	store := NewMemoryProvider()
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	put := func(dump string) string {
		m := Manifest{Format: 1, DBType: "postgres", DBFile: PostgresEntry, DBSHA256: sha(dump), DBBytes: int64(len(dump)), CreatedAt: now}
		key := ObjectName(KindBackup, now, false)
		store.Put(key, rawArchive(t, rawEntry{name: ManifestName, body: manifestJSON(t, m)}, rawEntry{name: PostgresEntry, body: dump}), now)
		return key
	}

	key := put("PGDMP\x01\x0e\x00 pretend custom format dump")
	rep := VerifyBackup(ctx, VerifyOptions{Store: store, Key: key})
	assert.Equal(t, ResultOK, rep.Result, rep.Detail)
	assert.Contains(t, rep.Detail, "pg_restore")

	key = put("this is plain SQL, not a custom-format dump")
	rep = VerifyBackup(ctx, VerifyOptions{Store: store, Key: key})
	assert.Equal(t, ResultFailed, rep.Result)
	assert.Contains(t, rep.Detail, "pg_dump custom-format header")
}

func TestVerifyBackup_RefusesKeysThatAreNotBackupsAndMissingObjects(t *testing.T) {
	store := NewMemoryProvider()
	rep := VerifyBackup(ctx, VerifyOptions{Store: store, Key: "../../etc/passwd"})
	assert.Equal(t, ResultFailed, rep.Result)
	assert.Contains(t, rep.Detail, "not a LightHouse backup")

	rep = VerifyBackup(ctx, VerifyOptions{Store: store, Key: "lighthouse_backup_20260601T000000.000Z.tar.gz"})
	assert.Equal(t, ResultFailed, rep.Result)
	assert.Contains(t, rep.Detail, "download failed")

	rep = VerifyBackup(ctx, VerifyOptions{Key: "lighthouse_backup_20260601T000000.000Z.tar.gz"})
	assert.Equal(t, ResultFailed, rep.Result)
}

func TestVerifyBackup_DetectsAnArchiveWhoseDatabaseWasSwapped(t *testing.T) {
	liveDatabase(t)
	store := NewMemoryProvider()
	res, err := Run(ctx, RunOptions{Store: store})
	require.NoError(t, err)

	// Rebuild the archive with the manifest of the real backup but another database.
	m := res.Manifest
	forged := rawArchive(t, rawEntry{name: ManifestName, body: manifestJSON(t, m)}, rawEntry{name: DatabaseEntry, body: "SQLite format 3\x00 forged"})
	store.Put(res.Key, forged, time.Now())
	rep := VerifyBackup(ctx, VerifyOptions{Store: store, Key: res.Key})
	assert.Equal(t, ResultFailed, rep.Result)
	assert.Contains(t, rep.Detail, "checksum")
}

func TestVerifyBackup_RowCountsMustMatchTheManifest(t *testing.T) {
	liveDatabase(t)
	store := NewMemoryProvider()
	res, err := Run(ctx, RunOptions{Store: store})
	require.NoError(t, err)

	// A manifest that claims more users than the database holds, with a
	// correct checksum, is a backup that lost data.
	data, _ := store.Get(res.Key)
	work := t.TempDir()
	ex, err := readArchive(bytes.NewReader(data), work)
	require.NoError(t, err)
	m := *ex.Manifest
	m.Tables = map[string]int64{"users": 50, "registries": 1}
	dbBytes, err := os.ReadFile(ex.DBPath)
	require.NoError(t, err)
	store.Put(res.Key, rawArchive(t, rawEntry{name: ManifestName, body: manifestJSON(t, m)}, rawEntry{name: DatabaseEntry, body: string(dbBytes)}), time.Now())

	rep := VerifyBackup(ctx, VerifyOptions{Store: store, Key: res.Key})
	assert.Equal(t, ResultFailed, rep.Result)
	assert.Contains(t, rep.Detail, "users: 2 rows, expected 50")
}
