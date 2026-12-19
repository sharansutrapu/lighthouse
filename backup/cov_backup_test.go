package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"lighthouse/alerts"
	"lighthouse/db"
	"lighthouse/vault"
)

// covBreakTemp points the temp dir at a directory that does not exist.
func covBreakTemp(t *testing.T) {
	t.Helper()
	missing := filepath.Join(t.TempDir(), "no", "such", "dir")
	t.Setenv("TMPDIR", missing)
	t.Setenv("TMP", missing)
	t.Setenv("TEMP", missing)
}

// covIsolateTemp gives the test its own temp dir and returns it.
func covIsolateTemp(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "tmp")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	t.Setenv("TMPDIR", dir)
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
	return dir
}

func covKey(t time.Time) string { return ObjectName(KindBackup, t, false) }

var covWhen = time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)

// covSnapshotBytes returns the bytes of a consistent copy of a live database.
func covSnapshotBytes(t *testing.T) []byte {
	t.Helper()
	liveDatabase(t)
	path, consistent, err := snapshotSQLite(ctx, t.TempDir())
	require.NoError(t, err)
	require.True(t, consistent)
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return b
}

// covPutArchive stores a hand-built archive and returns its key.
func covPutArchive(store *MemoryProvider, data []byte) string {
	key := covKey(covWhen)
	store.Put(key, data, covWhen)
	return key
}

func covVerify(t *testing.T, store ObjectStore, key string) *VerifyReport {
	t.Helper()
	return VerifyBackup(ctx, VerifyOptions{Store: store, Key: key})
}

// ---------------------------------------------------------------- stores

func TestCovWriteDownloadLimit(t *testing.T) {
	dir := t.TempDir()
	assert.Error(t, writeDownloadLimit(filepath.Join(dir, "missing", "x"), strings.NewReader("x"), 10))

	exact := filepath.Join(dir, "exact")
	require.NoError(t, writeDownloadLimit(exact, strings.NewReader("12345"), 5))
	b, _ := os.ReadFile(exact)
	assert.Equal(t, "12345", string(b))

	over := filepath.Join(dir, "over")
	err := writeDownloadLimit(over, strings.NewReader("123456"), 5)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "download limit")
	_, statErr := os.Stat(over)
	assert.True(t, os.IsNotExist(statErr), "an oversized download leaves no file")

	broken := filepath.Join(dir, "broken")
	err = writeDownloadLimit(broken, io.MultiReader(strings.NewReader("abc"), covErrReader{}), 100)
	require.ErrorContains(t, err, "read boom")
	_, statErr = os.Stat(broken)
	assert.True(t, os.IsNotExist(statErr), "a failed download leaves no file")
}

type covErrReader struct{}

func (covErrReader) Read([]byte) (int, error) { return 0, errors.New("read boom") }

func TestCovLocalProvider_FailureModes(t *testing.T) {
	_, err := NewLocalProvider("   ")
	require.ErrorContains(t, err, "no directory for local backups")

	dir := t.TempDir()
	p, err := NewLocalProvider(dir)
	require.NoError(t, err)
	src := covWriteFile(t, "data")

	// Upload: bad keys, missing source, a file in the way of the directory.
	for _, bad := range []string{"", "/abs", "../x", "a/../b", "a//b", "./a", "a\\b", "c:x", "a\x00b", strings.Repeat("k", 513)} {
		assert.Error(t, p.Upload(ctx, "", bad, src), "key %q", bad)
	}
	assert.Error(t, p.Upload(ctx, "", "lighthouse_backup_x", filepath.Join(dir, "absent")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "blocker"), []byte("f"), 0o600))
	assert.Error(t, p.Upload(ctx, "", "blocker/child", src))

	// A cancelled upload leaves neither the object nor a temp file.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	assert.ErrorIs(t, p.Upload(cctx, "", "lighthouse_backup_cancel", src), context.Canceled)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		assert.False(t, strings.HasPrefix(e.Name(), ".upload-") || e.Name() == "lighthouse_backup_cancel", e.Name())
	}

	// Delete rejects traversal; Download: not found, directory, bad key, bad destination.
	assert.Error(t, p.Delete(ctx, "", "../escape"))
	assert.Error(t, p.Download(ctx, "", "../escape", filepath.Join(t.TempDir(), "o")))
	assert.Error(t, p.Download(ctx, "", "lighthouse_backup_absent", filepath.Join(t.TempDir(), "o")))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "lighthouse_backup_dir"), 0o700))
	assert.ErrorContains(t, p.Download(ctx, "", "lighthouse_backup_dir", filepath.Join(t.TempDir(), "o")), "not a regular file")
	require.NoError(t, p.Upload(ctx, "", "lighthouse_backup_ok", src))
	assert.Error(t, p.Download(ctx, "", "lighthouse_backup_ok", filepath.Join(t.TempDir(), "missing", "o")))
	assert.ErrorIs(t, p.Download(cctx, "", "lighthouse_backup_ok", filepath.Join(t.TempDir(), "o")), context.Canceled)
}

func TestCovLocalProvider_ListFiltersTempFilesAndHonoursContext(t *testing.T) {
	dir := t.TempDir()
	p, _ := NewLocalProvider(dir)
	require.NoError(t, p.Upload(ctx, "", "lighthouse_backup_a", covWriteFile(t, "a")))
	require.NoError(t, p.Upload(ctx, "", "sub/lighthouse_backup_b", covWriteFile(t, "bb")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".upload-leftover"), []byte("partial"), 0o600))

	got, err := p.List(ctx, "", "")
	require.NoError(t, err)
	var keys []string
	for _, o := range got {
		keys = append(keys, o.Key)
	}
	assert.Equal(t, []string{"lighthouse_backup_a", "sub/lighthouse_backup_b"}, keys, "in-progress uploads are invisible")
	only, err := p.List(ctx, "", "sub/")
	require.NoError(t, err)
	require.Len(t, only, 1)
	assert.EqualValues(t, 2, only[0].Size)

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_, err = p.List(cctx, "", "")
	assert.ErrorIs(t, err, context.Canceled)
}

func TestCovMemoryProvider_FailureModes(t *testing.T) {
	m := NewMemoryProvider()
	assert.Error(t, m.Upload(ctx, "", "k", filepath.Join(t.TempDir(), "absent")))
	assert.Error(t, m.Download(ctx, "", "absent", filepath.Join(t.TempDir(), "o")))
	m.Put("k", []byte("v"), time.Now())
	assert.Error(t, m.Download(ctx, "", "k", filepath.Join(t.TempDir(), "no", "dir", "o")))
	m.UploadErr, m.ListErr, m.DeleteErr, m.DownloadErr = errors.New("u"), errors.New("l"), errors.New("d"), errors.New("dl")
	assert.EqualError(t, m.Upload(ctx, "", "k", "x"), "u")
	_, err := m.List(ctx, "", "")
	assert.EqualError(t, err, "l")
	assert.EqualError(t, m.Delete(ctx, "", "k"), "d")
	assert.EqualError(t, m.Download(ctx, "", "k", "x"), "dl")
	_, ok := m.Get("nope")
	assert.False(t, ok)
}

// ---------------------------------------------------------------- archives

func TestCovWriteArchive_Failures(t *testing.T) {
	assert.Error(t, writeArchive(filepath.Join(t.TempDir(), "no", "dir", "a.tgz"), nil))
	err := writeArchive(filepath.Join(t.TempDir(), "a.tgz"), []archiveEntry{{name: "x", src: filepath.Join(t.TempDir(), "absent")}})
	assert.Error(t, err)
	// An entry name longer than the ustar limit still round-trips through PAX headers.
	long := strings.Repeat("n", 150)
	dst := filepath.Join(t.TempDir(), "long.tgz")
	require.NoError(t, writeArchive(dst, []archiveEntry{{name: long, data: []byte("d")}}))
	f, _ := os.Open(dst)
	defer f.Close()
	gr, err := gzip.NewReader(f)
	require.NoError(t, err)
	hdr, err := tar.NewReader(gr).Next()
	require.NoError(t, err)
	assert.Equal(t, long, hdr.Name)
}

// covTarGz builds an archive from entries. A negative declared size writes the
// header only (so the reader sees a size the body never delivers).
type covTarEntry struct {
	name     string
	body     []byte
	declared int64
	typeflag byte
}

func covTarGz(t *testing.T, entries ...covTarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		flag := e.typeflag
		if flag == 0 {
			flag = tar.TypeReg
		}
		size := int64(len(e.body))
		if e.declared != 0 {
			size = e.declared
		}
		hdr := &tar.Header{Name: e.name, Typeflag: flag, Mode: 0o600, Size: size}
		if flag == tar.TypeSymlink || flag == tar.TypeLink {
			hdr.Size, hdr.Linkname = 0, "/etc/passwd"
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if e.declared != 0 {
			// Deliver the header only: the tar stream is never completed.
			require.NoError(t, gw.Close())
			return buf.Bytes()
		}
		if flag == tar.TypeReg {
			_, err := tw.Write(e.body)
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	return buf.Bytes()
}

func TestCovReadArchive_SizeAndTruncationLimits(t *testing.T) {
	dir := t.TempDir()
	_, err := readArchive(bytes.NewReader(covTarGz(t, covTarEntry{name: DatabaseEntry, declared: maxDownloadBytes + 1})), dir)
	require.ErrorContains(t, err, "too large")

	_, err = readArchive(bytes.NewReader(covTarGz(t, covTarEntry{name: DatabaseEntry, declared: -1 + 1000})), dir)
	require.Error(t, err, "an entry shorter than its header claims is an error")
	_, statErr := os.Stat(filepath.Join(dir, DatabaseEntry))
	assert.True(t, os.IsNotExist(statErr), "the partial database is removed")

	_, err = readArchive(bytes.NewReader(rawArchive(t, rawEntry{name: DatabaseEntry, body: "x"})), filepath.Join(dir, "missing"))
	assert.Error(t, err, "unwritable destination")

	big := strings.Repeat("m", maxManifestBytes+10)
	_, err = readArchive(bytes.NewReader(rawArchive(t, rawEntry{name: ManifestName, body: big}, rawEntry{name: DatabaseEntry, body: "x"})), t.TempDir())
	require.ErrorContains(t, err, "unreasonably large")
	_, err = readArchive(bytes.NewReader(rawArchive(t, rawEntry{name: ManifestName, body: "{not json"}, rawEntry{name: DatabaseEntry, body: "x"})), t.TempDir())
	require.ErrorContains(t, err, "manifest is not valid")
	_, err = readArchive(bytes.NewReader([]byte("not gzip at all")), t.TempDir())
	require.ErrorContains(t, err, "not a LightHouse backup archive")
}

func TestCovCopyToFile(t *testing.T) {
	dir := t.TempDir()
	sum, n, err := copyToFile(filepath.Join(dir, "ok"), strings.NewReader("abcdef"), 6)
	require.NoError(t, err)
	assert.EqualValues(t, 6, n)
	assert.Equal(t, sha("abcdef"), sum)

	_, _, err = copyToFile(filepath.Join(dir, "short"), strings.NewReader("abc"), 6)
	require.Error(t, err)
	_, statErr := os.Stat(filepath.Join(dir, "short"))
	assert.True(t, os.IsNotExist(statErr))
	_, _, err = copyToFile(filepath.Join(dir, "no", "dir"), strings.NewReader("abc"), 3)
	assert.Error(t, err)
}

func TestCovArchiveSlipAndHostileNamesNeverEscape(t *testing.T) {
	tmp := covIsolateTemp(t)
	base := filepath.Dir(tmp)
	snap := covSnapshotBytes(t)

	store := NewMemoryProvider()
	hostile := covTarGz(t,
		covTarEntry{name: "../escape.txt", body: []byte("pwned")},
		covTarEntry{name: "..\\escape2.txt", body: []byte("pwned")},
		covTarEntry{name: "/abs-escape.txt", body: []byte("pwned")},
		covTarEntry{name: "nested/../../escape3.txt", body: []byte("pwned")},
		covTarEntry{name: "link", typeflag: tar.TypeSymlink},
		covTarEntry{name: "hard", typeflag: tar.TypeLink},
		covTarEntry{name: "dir/", typeflag: tar.TypeDir},
		covTarEntry{name: DatabaseEntry, body: snap},
	)
	rep := covVerify(t, store, covPutArchive(store, hostile))
	assert.Equal(t, ResultOK, rep.Result, rep.Detail)

	for _, p := range []string{
		filepath.Join(base, "escape.txt"), filepath.Join(base, "escape2.txt"), filepath.Join(base, "escape3.txt"),
		filepath.Join(tmp, "escape.txt"), filepath.Join(tmp, "abs-escape.txt"), filepath.Join(filepath.VolumeName(base)+string(filepath.Separator), "abs-escape.txt"),
	} {
		_, err := os.Stat(p)
		assert.True(t, os.IsNotExist(err), "%s must not exist", p)
	}
	left, _ := os.ReadDir(tmp)
	assert.Empty(t, left, "the verification workspace is removed")

	// An entry whose only database is hidden behind a path is "no database".
	onlyEvil := covTarGz(t, covTarEntry{name: "../lighthouse.db", body: snap})
	rep = covVerify(t, store, covPutArchive(store, onlyEvil))
	assert.Equal(t, ResultFailed, rep.Result)
	assert.Contains(t, rep.Detail, ErrNoDatabase.Error())
}

func TestCovDecompressionBombIsRefused(t *testing.T) {
	prev := maxUnpackedBytes
	maxUnpackedBytes = 4096
	t.Cleanup(func() { maxUnpackedBytes = prev })
	store := NewMemoryProvider()
	bomb := covTarGz(t, covTarEntry{name: "padding.bin", body: bytes.Repeat([]byte{0}, 1<<20)}, covTarEntry{name: DatabaseEntry, body: []byte("x")})
	rep := covVerify(t, store, covPutArchive(store, bomb))
	assert.Equal(t, ResultFailed, rep.Result)
	assert.Contains(t, rep.Detail, errArchiveTooLarge.Error())
}

// ---------------------------------------------------------------- verification

func TestCovVerify_RejectsDamagedAndInconsistentBackups(t *testing.T) {
	snap := covSnapshotBytes(t)
	rep0, err := InspectSQLite(func() string {
		p := filepath.Join(t.TempDir(), "s.db")
		require.NoError(t, os.WriteFile(p, snap, 0o600))
		return p
	}())
	require.NoError(t, err)
	validManifest := Manifest{Format: 1, DBType: "sqlite", DBFile: DatabaseEntry, DBSHA256: sha(string(snap)), DBBytes: int64(len(snap)), Tables: rep0.Tables, SchemaMarker: rep0.SchemaMarker}

	good := rawArchive(t, rawEntry{name: ManifestName, body: manifestJSON(t, validManifest)}, rawEntry{name: DatabaseEntry, body: string(snap)})
	store := NewMemoryProvider()
	assert.Equal(t, ResultOK, covVerify(t, store, covPutArchive(store, good)).Result)

	tampered := append([]byte(nil), good...)
	tampered[len(tampered)/2] ^= 0xFF
	truncated := good[:len(good)/2]

	badSchema := validManifest
	badSchema.SchemaMarker = "deadbeef"
	badRows := validManifest
	badRows.Tables = map[string]int64{"users": 999}

	noTables := func() []byte {
		path := filepath.Join(t.TempDir(), "empty.db")
		g, err := gorm.Open(sqlite.Open(path), &gorm.Config{})
		require.NoError(t, err)
		require.NoError(t, g.Exec("CREATE TABLE unrelated (id integer)").Error)
		sqlDB, _ := g.DB()
		require.NoError(t, sqlDB.Close())
		b, err := os.ReadFile(path)
		require.NoError(t, err)
		return b
	}()

	corrupted := append([]byte(nil), snap...)
	for i := 4096; i < len(corrupted) && i < 4096*3; i++ {
		corrupted[i] = 0xAB
	}

	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"not gzip", []byte("this is not an archive"), "not a LightHouse backup archive"},
		{"empty object", nil, "not a LightHouse backup archive"},
		{"flipped byte", tampered, ""},
		{"cut in half", truncated, ""},
		{"schema marker differs", rawArchive(t, rawEntry{name: ManifestName, body: manifestJSON(t, badSchema)}, rawEntry{name: DatabaseEntry, body: string(snap)}), "table definitions differ"},
		{"row counts differ", rawArchive(t, rawEntry{name: ManifestName, body: manifestJSON(t, badRows)}, rawEntry{name: DatabaseEntry, body: string(snap)}), "row counts differ"},
		{"garbage database", rawArchive(t, rawEntry{name: DatabaseEntry, body: "this is not sqlite"}), "cannot be opened"},
		{"required tables missing", rawArchive(t, rawEntry{name: DatabaseEntry, body: string(noTables)}), "lacks required tables"},
		{"corrupted pages", rawArchive(t, rawEntry{name: DatabaseEntry, body: string(corrupted)}), ""},
		{"bad postgres header", rawArchive(t, rawEntry{name: PostgresEntry, body: "NOTPG-dump"}), "custom-format header"},
		{"no database at all", rawArchive(t, rawEntry{name: ManifestName, body: "{}"}), ErrNoDatabase.Error()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewMemoryProvider()
			rep := covVerify(t, s, covPutArchive(s, tc.data))
			assert.Equal(t, ResultFailed, rep.Result, rep.Detail)
			assert.Contains(t, rep.Detail, tc.want)
			assert.NotEmpty(t, rep.Detail)
		})
	}
}

type covOddStore struct {
	*MemoryProvider
	download func(dst string) error
}

func (s covOddStore) Download(_ context.Context, _, _, dst string) error { return s.download(dst) }

func TestCovVerify_StoreMisbehaviour(t *testing.T) {
	key := covKey(covWhen)

	rep := VerifyBackup(ctx, VerifyOptions{Store: covOddStore{NewMemoryProvider(), func(string) error { return errors.New("boom") }}, Key: key})
	assert.Equal(t, ResultFailed, rep.Result)
	assert.Contains(t, rep.Detail, "download failed: boom")

	rep = VerifyBackup(ctx, VerifyOptions{Store: covOddStore{NewMemoryProvider(), func(string) error { return nil }}, Key: key})
	assert.Equal(t, ResultFailed, rep.Result, "a download that produced no file is a failure")

	rep = VerifyBackup(ctx, VerifyOptions{Store: covOddStore{NewMemoryProvider(), func(dst string) error { return os.Mkdir(dst, 0o700) }}, Key: key})
	assert.Equal(t, ResultFailed, rep.Result, "a download that produced a directory is a failure")

	rep = VerifyBackup(ctx, VerifyOptions{Key: key})
	assert.Contains(t, rep.Detail, "no backup destination")
}

func TestCovVerify_BusyAndTempFailures(t *testing.T) {
	store := NewMemoryProvider()
	key := covPutArchive(store, []byte("x"))

	verifyMu.Lock()
	rep := covVerify(t, store, key)
	verifyMu.Unlock()
	assert.True(t, rep.Busy)
	assert.Equal(t, ResultFailed, rep.Result)
	assert.Contains(t, rep.Detail, ErrBusy.Error())

	covBreakTemp(t)
	rep = covVerify(t, store, key)
	assert.Equal(t, ResultFailed, rep.Result)
	assert.False(t, rep.Busy)
}

func TestCovVerify_EncryptedBackupFailureModes(t *testing.T) {
	liveDatabase(t)
	v := newVault(t)
	store := NewMemoryProvider()
	res, err := Run(ctx, RunOptions{Store: store, Encrypt: true, Vault: v})
	require.NoError(t, err)
	data, _ := store.Get(res.Key)

	for name, damaged := range map[string][]byte{
		"header cut after the magic": data[:12],
		"corrupted header":           append(append([]byte(nil), data[:10]...), bytes.Repeat([]byte{0xEE}, 40)...),
		"flipped first chunk byte":   func() []byte { d := append([]byte(nil), data...); d[len(d)-1] ^= 0x80; return d }(),
	} {
		t.Run(name, func(t *testing.T) {
			store.Put(res.Key, damaged, time.Now())
			rep := VerifyBackup(ctx, VerifyOptions{Store: store, Key: res.Key, Vault: v})
			assert.Equal(t, ResultFailed, rep.Result, rep.Detail)
		})
	}
	store.Put(res.Key, data, time.Now())
	assert.Equal(t, ResultOK, VerifyBackup(ctx, VerifyOptions{Store: store, Key: res.Key, Vault: v}).Result)
}

func TestCovVerificationRecords_ErrorPaths(t *testing.T) {
	liveDatabase(t)
	now := time.Now()
	for i := 0; i < 5; i++ {
		require.NoError(t, RecordVerification(&BackupVerification{BackupKey: "k", Result: ResultOK, CheckedAt: now.Add(time.Duration(i) * time.Minute)}))
	}
	require.NoError(t, PruneVerifications(0, 24*time.Hour, now), "keep <= 0 only applies the age limit")
	assert.NoError(t, PruneVerifications(10, 24*time.Hour, now), "fewer rows than keep: nothing to prune")
	require.NoError(t, PruneVerifications(2, 24*time.Hour, now))
	var n int64
	db.GormDB.Model(&BackupVerification{}).Count(&n)
	assert.EqualValues(t, 2, n)
	require.NoError(t, PruneVerifications(5, time.Minute, now.Add(time.Hour)))
	db.GormDB.Model(&BackupVerification{}).Count(&n)
	assert.Zero(t, n, "everything older than maxAge goes")

	require.NoError(t, db.GormDB.Migrator().DropTable(&BackupVerification{}))
	assert.Error(t, PruneVerifications(1, time.Hour, now))
	_, err := LatestVerifications()
	assert.Error(t, err)
	assert.Nil(t, LastVerification())
	assert.Equal(t, "", NewestVerifiedKey())
	assert.Error(t, RecordVerification(&BackupVerification{BackupKey: "x"}))

	saved := db.GormDB
	db.GormDB = nil
	assert.Equal(t, "", NewestVerifiedKey(), "no database means nothing is protected")
	db.GormDB = saved
	assert.Equal(t, []string{"a", "b"}, firstN([]string{"a", "b"}, 5))
	assert.Equal(t, []string{"a", "b"}, firstN([]string{"a", "b", "c"}, 2))
}

// ---------------------------------------------------------------- pipeline

func TestCovRun_FailureModes(t *testing.T) {
	liveDatabase(t)
	store := NewMemoryProvider()

	_, err := Run(ctx, RunOptions{})
	require.ErrorContains(t, err, "no backup destination")

	store.UploadErr = errors.New("bucket full")
	_, err = Run(ctx, RunOptions{Store: store})
	require.ErrorContains(t, err, "upload failed: bucket full")
	store.UploadErr = nil

	res, err := Run(ctx, RunOptions{Store: store, Kind: "bogus-kind", Reason: "kind falls back"})
	require.NoError(t, err)
	e, ok := ParseObjectName(res.Key)
	require.True(t, ok)
	assert.Equal(t, KindBackup, e.Kind, "an unknown kind is named like a plain backup")

	covBreakTemp(t)
	_, err = Run(ctx, RunOptions{Store: store})
	assert.Error(t, err)
}

func TestCovRun_SnapshotFallsBackToACopyWhenVacuumCannotRun(t *testing.T) {
	path := liveDatabase(t)
	require.NoError(t, db.DB.Close()) // VACUUM INTO now fails: the file copy is used instead
	store := NewMemoryProvider()

	res, err := Run(ctx, RunOptions{Store: store})
	require.NoError(t, err)
	assert.False(t, res.Manifest.Consistent, "a plain copy is flagged as not consistent")
	assert.EqualValues(t, 2, res.Manifest.Tables["users"])
	assert.Equal(t, ResultOK, covVerify(t, store, res.Key).Result)

	// A copy that is not a database is archived as is, with a warning, not rejected.
	require.NoError(t, os.WriteFile(path, []byte("definitely not a database"), 0o600))
	res, err = Run(ctx, RunOptions{Store: store, Now: func() time.Time { return time.Now().Add(time.Minute) }})
	require.NoError(t, err)
	assert.False(t, res.Manifest.Consistent)
	assert.Empty(t, res.Manifest.Tables)
	assert.Equal(t, ResultFailed, covVerify(t, store, res.Key).Result, "and the restore test then flags it")
}

func TestCovSnapshotHelpers(t *testing.T) {
	_, err := copyIntoDir(filepath.Join(t.TempDir(), "absent"), t.TempDir())
	assert.Error(t, err)
	src := covWriteFile(t, "payload")
	_, err = copyIntoDir(src, filepath.Join(t.TempDir(), "missing"))
	assert.Error(t, err)
	dst, err := copyIntoDir(src, t.TempDir())
	require.NoError(t, err)
	b, _ := os.ReadFile(dst)
	assert.Equal(t, "payload", string(b))
	assert.Equal(t, DatabaseEntry, filepath.Base(dst))

	// Legacy layout: no known database path, lighthouse.db in the working directory.
	require.NoError(t, db.InitDB(":memory:"))
	cwd := t.TempDir()
	prev, _ := os.Getwd()
	require.NoError(t, os.Chdir(cwd))
	t.Cleanup(func() { _ = os.Chdir(prev) })
	require.NoError(t, os.WriteFile(filepath.Join(cwd, legacyDBPath), []byte("legacy bytes"), 0o600))
	path, consistent, err := snapshotSQLite(ctx, t.TempDir())
	require.NoError(t, err)
	assert.False(t, consistent)
	b, _ = os.ReadFile(path)
	assert.Equal(t, "legacy bytes", string(b))
}

func TestCovEncryptFileAndHashFileFailures(t *testing.T) {
	v := newVault(t)
	assert.Error(t, encryptFile(v, filepath.Join(t.TempDir(), "absent"), filepath.Join(t.TempDir(), "out")))
	assert.Error(t, encryptFile(v, covWriteFile(t, "x"), filepath.Join(t.TempDir(), "no", "dir", "out")))
	out := filepath.Join(t.TempDir(), "out.enc")
	require.NoError(t, encryptFile(v, covWriteFile(t, "x"), out))
	enc, _ := os.ReadFile(out)
	assert.True(t, vault.HasStreamMagic(enc))

	_, _, err := hashFile(filepath.Join(t.TempDir(), "absent"))
	assert.Error(t, err)
	sum, n, err := hashFile(covWriteFile(t, "abc"))
	require.NoError(t, err)
	assert.Equal(t, sha("abc"), sum)
	assert.EqualValues(t, 3, n)
}

func TestCovPrune(t *testing.T) {
	liveDatabase(t)
	store := NewMemoryProvider()
	var keys []string
	for i := 0; i < 5; i++ {
		k := ObjectName(KindBackup, covWhen.Add(time.Duration(i)*24*time.Hour), false)
		store.Put(k, []byte("x"), covWhen)
		keys = append(keys, k)
	}
	foreign := "unrelated/notes.txt"
	store.Put(foreign, []byte("keep me"), covWhen)
	other := ObjectName(KindPreChange, covWhen, false)
	store.Put(other, []byte("x"), covWhen)

	deleted, err := Prune(ctx, store, "", KindBackup, Policy{})
	require.NoError(t, err)
	assert.Empty(t, deleted, "no limits means nothing is deleted")

	// The newest verified backup survives even when the policy would delete it.
	require.NoError(t, RecordVerification(&BackupVerification{BackupKey: keys[1], Result: ResultOK, CheckedAt: time.Now()}))
	deleted, err = Prune(ctx, store, "", KindBackup, Policy{KeepLast: 1})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{keys[0], keys[2], keys[3]}, deleted)
	got := store.Keys()
	assert.Contains(t, got, keys[4])
	assert.Contains(t, got, keys[1])
	assert.Contains(t, got, foreign)
	assert.Contains(t, got, other, "other kinds are not touched")

	store.DeleteErr = errors.New("locked")
	deleted, err = Prune(ctx, store, "", KindBackup, Policy{KeepLast: 1})
	require.NoError(t, err, "nothing is left to delete")
	assert.Empty(t, deleted)

	store.ListErr = errors.New("list down")
	_, err = Prune(ctx, store, "", KindBackup, Policy{KeepLast: 1})
	require.ErrorContains(t, err, "listing backups")
}

func TestCovPrune_PartialDeleteFailuresAreReported(t *testing.T) {
	liveDatabase(t)
	store := NewMemoryProvider()
	for i := 0; i < 4; i++ {
		store.Put(ObjectName(KindBackup, covWhen.Add(time.Duration(i)*time.Hour), false), []byte("x"), covWhen)
	}
	store.DeleteErr = errors.New("locked")
	deleted, err := Prune(ctx, store, "", KindBackup, Policy{KeepLast: 1})
	require.Error(t, err)
	assert.Empty(t, deleted)
	assert.Contains(t, err.Error(), "locked")
	assert.Len(t, store.Keys(), 4, "nothing is lost when deletes fail")
}

func TestCovDefaultLocalDirAndConfig(t *testing.T) {
	t.Setenv("LIGHTHOUSE_BACKUP_DIR", "  /custom/dir  ")
	assert.Equal(t, "/custom/dir", DefaultLocalDir())
	t.Setenv("LIGHTHOUSE_BACKUP_DIR", "")

	live := liveDatabase(t)
	assert.Equal(t, filepath.Join(filepath.Dir(live), "backups"), DefaultLocalDir(), "beside the open database")

	require.NoError(t, db.DB.Close())
	require.NoError(t, db.InitDB(":memory:"))
	t.Setenv("DB_PATH", filepath.Join("data", "lh.db"))
	assert.Equal(t, filepath.Join("data", "backups"), DefaultLocalDir())
	t.Setenv("DB_PATH", ":memory:")
	got := DefaultLocalDir()
	if st, err := os.Stat("/app/data"); err == nil && st.IsDir() {
		assert.Equal(t, "/app/data/backups", got)
	} else {
		assert.Equal(t, "", got)
	}

	cfg := DefaultConfig()
	assert.Equal(t, 30, cfg.Retention.KeepLast)
	assert.Equal(t, 5, cfg.PreChangeKeep)
	assert.True(t, cfg.VerifyEnabled)
	assert.False(t, cfg.Encrypt, "encryption is an explicit choice")
	assert.Equal(t, 7*24*time.Hour, cfg.VerifyInterval)
}

func TestCovStoreFromSettings_ProviderErrors(t *testing.T) {
	_, _, err := StoreFromSettings(ctx, db.Setting{BackupProvider: "gcs", BackupAuth1: "not json"}, "")
	require.ErrorContains(t, err, "failed to initialize provider gcs")
	_, _, err = StoreFromSettings(ctx, db.Setting{BackupProvider: "azure", BackupAuth1: "Bad Name", BackupAuth2: "x"}, "")
	require.ErrorContains(t, err, "failed to initialize provider azure")
	st, bucket, err := StoreFromSettings(ctx, db.Setting{BackupProvider: "azure", BackupAuth1: "mystorage01", BackupAuth2: "dGVzdA==", BackupBucket: "ctr"}, "")
	require.NoError(t, err)
	assert.Equal(t, "ctr", bucket)
	assert.IsType(t, &AzureProvider{}, st)
}

// ---------------------------------------------------------------- restore

func TestCovRestore_Failures(t *testing.T) {
	f := stageFixture(t)
	require.NoError(t, CancelPending(f.live))

	t.Run("busy", func(t *testing.T) {
		opMu.Lock()
		defer opMu.Unlock()
		_, err := Restore(ctx, RestoreOptions{Store: f.store, Key: f.key, LivePath: f.live})
		assert.ErrorIs(t, err, ErrBusy)
	})
	t.Run("no temp dir", func(t *testing.T) {
		covBreakTemp(t)
		res, err := Restore(ctx, RestoreOptions{Store: f.store, Key: f.key, LivePath: f.live})
		assert.Error(t, err)
		assert.Nil(t, res)
	})
	t.Run("unknown key", func(t *testing.T) {
		res, err := Restore(ctx, RestoreOptions{Store: f.store, Key: covKey(covWhen.Add(-1000 * time.Hour)), LivePath: f.live})
		require.Error(t, err)
		require.NotNil(t, res)
		assert.Equal(t, ResultFailed, res.Report.Result)
		assert.False(t, res.Staged)
	})
	t.Run("staging directory cannot be created", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "iamafile")
		require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
		res, err := Restore(ctx, RestoreOptions{Store: f.store, Key: f.key, LivePath: filepath.Join(file, "lighthouse.db")})
		require.ErrorContains(t, err, "staging the restore")
		assert.False(t, res.Staged)
	})
	t.Run("postgres export to an unwritable path", func(t *testing.T) {
		store := NewMemoryProvider()
		dump := "PGDMP" + strings.Repeat("x", 20)
		m := Manifest{Format: 1, DBType: "postgres", DBFile: PostgresEntry, DBSHA256: sha(dump), DBBytes: int64(len(dump))}
		key := covPutArchive(store, rawArchive(t, rawEntry{name: ManifestName, body: manifestJSON(t, m)}, rawEntry{name: PostgresEntry, body: dump}))
		res, err := Restore(ctx, RestoreOptions{Store: store, Key: key, ExportPath: filepath.Join(t.TempDir(), "no", "dir", "out.dump")})
		require.ErrorContains(t, err, "writing the dump")
		assert.Empty(t, res.ExportedTo)
	})
}

func TestCovCopyFileTo_Failures(t *testing.T) {
	assert.Error(t, copyFileTo(filepath.Join(t.TempDir(), "absent"), filepath.Join(t.TempDir(), "out")))
	assert.Error(t, copyFileTo(covWriteFile(t, "x"), filepath.Join(t.TempDir(), "no", "dir", "out")))
	dst := filepath.Join(t.TempDir(), "out")
	require.NoError(t, copyFileTo(covWriteFile(t, "payload"), dst))
	b, _ := os.ReadFile(dst)
	assert.Equal(t, "payload", string(b))
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(dst), ".restore-*"))
	assert.Empty(t, left, "no temporary file is left behind")
}

func TestCovPending_FailureModes(t *testing.T) {
	live := filepath.Join(t.TempDir(), "lighthouse.db")
	staged, marker := pendingPaths(live)

	// A marker that cannot be read (a directory) is an error, not "nothing staged".
	require.NoError(t, os.Mkdir(marker, 0o700))
	_, err := ReadPending(live)
	assert.Error(t, err)
	// ... and so is one that cannot be removed.
	require.NoError(t, os.WriteFile(filepath.Join(marker, "child"), []byte("x"), 0o600))
	assert.Error(t, CancelPending(live))
	require.NoError(t, os.RemoveAll(marker))

	// A staged "file" that cannot be hashed is reported, not applied.
	require.NoError(t, os.Mkdir(staged, 0o700))
	require.NoError(t, os.WriteFile(marker, []byte(`{"backup_key":"k","sha256":"abc"}`), 0o600))
	p, err := ApplyPending(live, time.Now())
	require.Error(t, err)
	assert.Nil(t, p)
	require.NoError(t, os.RemoveAll(staged))

	// Nothing to cancel is fine.
	require.NoError(t, os.Remove(marker))
	assert.NoError(t, CancelPending(live))
}

func TestCovApplyPending_RollsBackWhenTheJournalCannotBeMovedAside(t *testing.T) {
	f := stageFixture(t)
	require.NoError(t, db.DB.Close())
	original, err := os.ReadFile(f.live)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.live+"-wal", []byte("wal"), 0o600))

	at := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	previous := f.live + preRestoreInfix + "20260801T100000"
	blocker := previous + "-wal"
	require.NoError(t, os.MkdirAll(filepath.Join(blocker, "child"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(blocker, "child", "x"), []byte("x"), 0o600))

	p, err := ApplyPending(f.live, at)
	require.Error(t, err)
	assert.Nil(t, p)
	assert.Contains(t, err.Error(), "moving")
	got, readErr := os.ReadFile(f.live)
	require.NoError(t, readErr, "the current database is put back")
	assert.Equal(t, original, got)
	pending, err := ReadPending(f.live)
	require.NoError(t, err)
	assert.NotNil(t, pending, "the staged restore stays staged for another attempt")
}

// ---------------------------------------------------------------- scheduler

func TestCovScheduledJobRunsBackupsAndRaisesAlerts(t *testing.T) {
	live := liveDatabase(t)
	_ = live
	alerts.Global = alerts.NewAlertManager(nil)
	t.Cleanup(alerts.Global.Stop)
	dir := filepath.Join(t.TempDir(), "backups")
	prevSource := ConfigSource
	ConfigSource = func() Config { c := DefaultConfig(); c.LocalDir = dir; return c }
	t.Cleanup(func() { ConfigSource = prevSource })
	resetSchedulerState()
	t.Cleanup(resetSchedulerState)

	setCron := func(provider string) {
		require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = 1").
			Updates(map[string]interface{}{"backup_enabled": true, "backup_cron": "@hourly", "backup_provider": provider}).Error)
		ReloadSchedule()
		require.NotZero(t, currentEntryID)
	}
	runJob := func() { scheduler.Entry(currentEntryID).Job.Run() }

	setCron("local")
	runJob()
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, files, 1, "the scheduled job took a backup")

	setCron("nonsense")
	runJob() // fails: unknown provider; only an alert is raised
	files, _ = os.ReadDir(dir)
	assert.Len(t, files, 1)

	// If the settings cannot be re-read the job runs with the ones it was scheduled with.
	setCron("local")
	require.NoError(t, db.GormDB.Migrator().DropTable(&db.Setting{}))
	runJob()
	files, _ = os.ReadDir(dir)
	assert.Len(t, files, 2)

	// Without settings a reload keeps the schedule it has.
	before := currentEntryID
	ReloadSchedule()
	assert.Equal(t, before, currentEntryID)
}
