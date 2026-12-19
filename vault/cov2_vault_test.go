package vault

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

func TestCov2SourcesFromEnv(t *testing.T) {
	t.Setenv("LIGHTHOUSE_MASTER_KEY", "  abc  ")
	t.Setenv("LIGHTHOUSE_MASTER_KEY_PREVIOUS", "k1,k2")
	t.Setenv("MASTER_KEY_FILE", "  /keys/ring  ")
	s := SourcesFromEnv("/data/default.key")
	assert.Equal(t, Sources{EnvKey: "abc", EnvPrevious: "k1,k2", File: "/keys/ring", Default: "/data/default.key"}, s)
	assert.Equal(t, "/keys/ring", s.KeyFile(), "an explicit file wins over the default")
	assert.Equal(t, "/data/default.key", Sources{Default: "/data/default.key"}.KeyFile())
	assert.Equal(t, "", Sources{}.KeyFile())
}

func TestCov2Load_EnvironmentKeyMergesFileAndRejectsBadPrevious(t *testing.T) {
	fileKey, envKey, prev := testKey(t), testKey(t), testKey(t)
	path := filepath.Join(t.TempDir(), "ring")
	require.NoError(t, WriteKeyFile(path, [][]byte{fileKey}))

	ring, err := Sources{EnvKey: EncodeKey(envKey), EnvPrevious: EncodeKey(prev) + ";" + EncodeKey(envKey), File: path}.Load()
	require.NoError(t, err)
	assert.Equal(t, "environment", ring.Source)
	assert.Equal(t, path, ring.File, "the file in use is reported when it contributed keys")
	require.Len(t, ring.Keys, 3, "duplicates are dropped")
	assert.Equal(t, envKey, ring.Keys[0])

	_, err = Sources{EnvKey: EncodeKey(envKey), EnvPrevious: EncodeKey(prev) + ",not-a-key"}.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "LIGHTHOUSE_MASTER_KEY_PREVIOUS entry 2")

	// A damaged file that the operator pointed at explicitly is never ignored.
	require.NoError(t, os.WriteFile(path, []byte("garbage\n"), 0o600))
	_, err = Sources{EnvKey: EncodeKey(envKey), File: path}.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a valid key")

	ring, err = Sources{File: filepath.Join(t.TempDir(), "absent"), EnvKey: EncodeKey(envKey)}.Load()
	require.NoError(t, err)
	assert.Empty(t, ring.File, "a missing file contributes nothing")
}

func TestCov2ReadKeyFile_Errors(t *testing.T) {
	dir := t.TempDir()
	_, err := ReadKeyFile(filepath.Join(dir, "absent"))
	assert.ErrorIs(t, err, os.ErrNotExist)

	long := filepath.Join(dir, "long")
	require.NoError(t, os.WriteFile(long, []byte(strings.Repeat("A", 70<<10)), 0o600))
	_, err = ReadKeyFile(long)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reading key file")

	empty := filepath.Join(dir, "empty")
	require.NoError(t, os.WriteFile(empty, []byte("# only a comment\n\n"), 0o600))
	_, err = ReadKeyFile(empty)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "contains no key")
}

func TestCov2KeyFile_FilesystemFailures(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))

	_, err := CreateKeyFile(filepath.Join(blocker, "sub", "master.key"))
	assert.Error(t, err, "the parent cannot be created below a regular file")
	assert.Error(t, WriteKeyFile(filepath.Join(blocker, "sub", "master.key"), [][]byte{testKey(t)}))
	assert.Error(t, WriteKeyFile(filepath.Join(dir, "x"), nil), "an empty ring is refused")

	// A racing creator's corrupt file is reported, not replaced.
	corrupt := filepath.Join(dir, "corrupt")
	require.NoError(t, os.WriteFile(corrupt, []byte("junk\n"), 0o600))
	_, err = CreateKeyFile(corrupt)
	require.Error(t, err)
	data, _ := os.ReadFile(corrupt)
	assert.Equal(t, "junk\n", string(data))

	// Renaming onto a directory fails; the temporary file must not linger.
	target := filepath.Join(dir, "target")
	require.NoError(t, os.Mkdir(target, 0o700))
	require.Error(t, WriteKeyFile(target, [][]byte{testKey(t)}))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		assert.False(t, strings.HasPrefix(e.Name(), ".master-key-"), "leftover temp file %s", e.Name())
	}
}

func TestCov2Init_FailureModes(t *testing.T) {
	g := openTestDB(t)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	_, _, err := Init(cancelled, g, Sources{}, InitOptions{})
	assert.Error(t, err, "counting sealed values failed, so no key may be invented")

	_, _, err = Init(cancelled, g, Sources{EnvKey: EncodeKey(testKey(t))}, InitOptions{})
	assert.Error(t, err, "inspection failure aborts startup")

	_, _, err = Init(context.Background(), g, Sources{EnvKey: "bogus"}, InitOptions{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "LIGHTHOUSE_MASTER_KEY")

	blocker := filepath.Join(t.TempDir(), "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	_, _, err = Init(context.Background(), g, Sources{Default: filepath.Join(blocker, "master.key")}, InitOptions{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "master")
}

func TestCov2Init_SealedDataWithoutKeyOrHint(t *testing.T) {
	g := openTestDB(t)
	old := testVault(t)
	require.NoError(t, g.Exec("INSERT INTO registries (name, url, password) VALUES ('r', 'u', ?)", mustSeal(t, old, "pw", "registries.password")).Error)

	v, _, err := Init(context.Background(), g, Sources{}, InitOptions{Ephemeral: true})
	require.ErrorIs(t, err, ErrKeyUnavailable)
	assert.Nil(t, v)
	assert.Contains(t, err.Error(), "1 encrypted values")
}

func TestCov2Init_ExplicitKeyFileIsCreatedAndReloadsRotatedKeys(t *testing.T) {
	g := openTestDB(t)
	path := filepath.Join(t.TempDir(), "keys", "ring")
	src := Sources{File: path}

	v, report, err := Init(context.Background(), g, src, InitOptions{})
	require.NoError(t, err)
	assert.True(t, report.KeyCreated)
	assert.Equal(t, "MASTER_KEY_FILE", report.Source)

	// Another process rotates the key file and seals a value with the new key.
	newKey := testKey(t)
	oldKeys := v.Keys()
	require.NoError(t, WriteKeyFile(path, append([][]byte{newKey}, oldKeys...)))
	foreign := mustSeal(t, testVault(t, newKey), "from-peer", "settings.smtp_pass")

	assert.False(t, v.HasKey(KeyID(newKey)))
	got, err := v.Open(foreign, "settings.smtp_pass")
	require.NoError(t, err, "the reloader picks the new key up from the file")
	assert.Equal(t, "from-peer", got)
	assert.True(t, v.HasKey(KeyID(newKey)))
	assert.Equal(t, KeyID(newKey), v.KeyID())

	// A broken file leaves the ring as it was.
	third := mustSeal(t, testVault(t, testKey(t)), "x", "settings.smtp_pass")
	require.NoError(t, os.WriteFile(path, []byte("junk\n"), 0o600))
	v.lastReload = time.Time{}
	_, err = v.Open(third, "settings.smtp_pass")
	assert.ErrorIs(t, err, ErrUnknownKey)
	assert.Len(t, v.KeyIDs(), 2)
}

func TestCov2Reloader_Throttling(t *testing.T) {
	k1, k2 := testKey(t), testKey(t)
	v := testVault(t, k1)
	calls := 0
	var keys [][]byte
	var rerr error
	v.SetReloader(func() ([][]byte, error) { calls++; return keys, rerr })
	foreign := mustSeal(t, testVault(t, k2), "s", "a.b")

	_, err := v.Open(foreign, "a.b")
	assert.ErrorIs(t, err, ErrUnknownKey, "an empty key list changes nothing")
	_, err = v.Open(foreign, "a.b")
	assert.ErrorIs(t, err, ErrUnknownKey)
	assert.Equal(t, 1, calls, "reloads are rate limited")

	v.lastReload = time.Time{}
	rerr = errors.New("disk gone")
	_, err = v.Open(foreign, "a.b")
	assert.ErrorIs(t, err, ErrUnknownKey)
	assert.Equal(t, 2, calls)

	v.lastReload = time.Time{}
	rerr, keys = nil, [][]byte{[]byte("short")}
	_, err = v.Open(foreign, "a.b")
	assert.ErrorIs(t, err, ErrUnknownKey, "an invalid ring is rejected")
	assert.Equal(t, []string{KeyID(k1)}, v.KeyIDs(), "the old ring survives a bad reload")

	v.lastReload = time.Time{}
	keys = [][]byte{k1, k2}
	got, err := v.Open(foreign, "a.b")
	require.NoError(t, err)
	assert.Equal(t, "s", got)
}

func TestCov2Envelope_Malformed(t *testing.T) {
	v := testVault(t)
	for _, bad := range []string{
		db.SealedPrefix,
		db.SealedPrefix + "short",
		db.SealedPrefix + "zzzzzzzz:AAAA",
		db.SealedPrefix + "00000000;AAAA",
		db.SealedPrefix + v.KeyID() + ":***not-base64***",
	} {
		_, ok := SealedKeyID(bad)
		assert.False(t, ok, bad)
		_, err := v.Open(bad, "a.b")
		assert.ErrorIs(t, err, ErrMalformed, bad)
	}
	// A well formed envelope whose payload is shorter than nonce+tag.
	_, err := v.Open(db.SealedPrefix+v.KeyID()+":AAAA", "a.b")
	assert.ErrorIs(t, err, ErrMalformed)
}

func cov2Table(t *testing.T, ddl string) {
	t.Helper()
	require.NoError(t, db.GormDB.Exec(ddl).Error)
}

func TestCov2Store_InvalidIdentifiersAndBrokenFilters(t *testing.T) {
	g := openTestDB(t)
	ctx := context.Background()
	v := testVault(t)
	cov2Table(t, `CREATE TABLE "bad-table" (id INTEGER PRIMARY KEY, secret TEXT)`)
	cov2Table(t, `CREATE TABLE good (id INTEGER PRIMARY KEY, "bad-col" TEXT, secret TEXT)`)
	cov2Table(t, `INSERT INTO good (id, secret) VALUES (1, 'x')`)

	badTable := db.ProtectedColumn{Table: "bad-table", Column: "secret", PrimaryKey: "id"}
	badCol := db.ProtectedColumn{Table: "good", Column: "bad-col", PrimaryKey: "id"}
	badPK := db.ProtectedColumn{Table: "good", Column: "secret", PrimaryKey: "id; --"}
	badFilter := db.ProtectedColumn{Table: "good", Column: "secret", PrimaryKey: "id", Filter: "(("}

	for _, col := range []db.ProtectedColumn{badTable, badCol, badPK, badFilter} {
		cols := []db.ProtectedColumn{col}
		_, err := Inspect(ctx, g, v, cols)
		assert.Error(t, err, "Inspect %+v", col)
		_, err = Migrate(ctx, g, v, cols)
		assert.Error(t, err, "Migrate %+v", col)
		_, err = Rotate(ctx, g, v, cols)
		assert.Error(t, err, "Rotate %+v", col)
		_, err = CountSealed(ctx, g, cols)
		if col.PrimaryKey == "id" { // CountSealed never reads the primary key
			assert.Error(t, err, "CountSealed %+v", col)
		}
	}
	var plain string
	require.NoError(t, g.Raw(`SELECT secret FROM good WHERE id = 1`).Scan(&plain).Error)
	assert.Equal(t, "x", plain, "failed passes must not touch data")
}

func TestCov2Inspect_SkipsMissingTablesAndFlagsMalformedEnvelopes(t *testing.T) {
	g := openTestDB(t)
	ctx := context.Background()
	cov2Table(t, `CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)`)
	cov2Table(t, `INSERT INTO t (id, v) VALUES (1, 'enc:v1:garbage'), (2, 'plain'), (3, ''), (4, NULL)`)

	cols := []db.ProtectedColumn{
		{Table: "nope", Column: "v", PrimaryKey: "id"},
		{Table: "t", Column: "missing", PrimaryKey: "id"},
		{Table: "t", Column: "v", PrimaryKey: "id"},
	}
	st, err := Inspect(ctx, g, nil, cols)
	require.NoError(t, err)
	require.Len(t, st.Columns, 1)
	assert.Equal(t, 1, st.Sealed)
	assert.Equal(t, 1, st.Plain)
	assert.Equal(t, 2, st.Empty)
	assert.Equal(t, 1, st.Unreadable, "a sealed value with an unparsable envelope is unreadable")
	assert.Empty(t, st.ByKey)
}

func TestCov2Rewrite_AbortedUpdateIsReportedAndLeavesDataIntact(t *testing.T) {
	g := openTestDB(t)
	ctx := context.Background()
	v := testVault(t)
	cov2Table(t, `CREATE TABLE guarded (id INTEGER PRIMARY KEY, v TEXT)`)
	cov2Table(t, `INSERT INTO guarded (id, v) VALUES (1, 'legacy')`)
	cov2Table(t, `CREATE TRIGGER guarded_block BEFORE UPDATE ON guarded BEGIN SELECT RAISE(ABORT, 'read only'); END`)

	cols := []db.ProtectedColumn{{Table: "guarded", Column: "v", PrimaryKey: "id"}}
	_, err := Migrate(ctx, g, v, cols)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "guarded.v")
	var stored string
	require.NoError(t, g.Raw(`SELECT v FROM guarded`).Scan(&stored).Error)
	assert.Equal(t, "legacy", stored)
}

func TestCov2Rewrite_ValueChangedUnderneathIsNotOverwritten(t *testing.T) {
	g := openTestDB(t)
	ctx := context.Background()
	v := testVault(t)
	// A BLOB-affinity column keeps the blob as is; the compare-and-swap on its
	// text form never matches, which models a row rewritten by someone else.
	cov2Table(t, `CREATE TABLE racy (id INTEGER PRIMARY KEY, v)`)
	cov2Table(t, `INSERT INTO racy (id, v) VALUES (1, X'6C6567616379')`)

	cols := []db.ProtectedColumn{{Table: "racy", Column: "v", PrimaryKey: "id"}}
	rep, err := Migrate(ctx, g, v, cols)
	require.NoError(t, err, "the passes are bounded and a miss is not an error")
	assert.Equal(t, 0, rep.Sealed)
	var n int
	require.NoError(t, g.Raw(`SELECT count(*) FROM racy WHERE v = X'6C6567616379'`).Scan(&n).Error)
	assert.Equal(t, 1, n, "the concurrently stored value is untouched")
}

func TestCov2Store_CancelledContext(t *testing.T) {
	g := openTestDB(t)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	cols := db.ProtectedColumns()
	_, err := Inspect(cancelled, g, nil, cols)
	assert.Error(t, err)
	_, err = CountSealed(cancelled, g, cols)
	assert.Error(t, err)
	_, err = Migrate(cancelled, g, testVault(t), cols)
	assert.Error(t, err)
}

// cov2Stream hand-builds an encrypted stream so tests can choose the chunk size.
func cov2Stream(t *testing.T, v *Vault, chunkSize uint32, chunks ...[]byte) []byte {
	t.Helper()
	entry := v.currentEntry()
	salt := bytes.Repeat([]byte{7}, streamSaltLen)
	aead, err := streamAEAD(entry.key, salt)
	require.NoError(t, err)
	header := append([]byte(streamMagic), entry.id...)
	header = append(header, salt...)
	header = binary.BigEndian.AppendUint32(header, chunkSize)
	out := append([]byte(nil), header...)
	for i, c := range chunks {
		out = append(out, aead.Seal(nil, chunkNonce(uint64(i), i == len(chunks)-1), c, header)...)
	}
	return out
}

func TestCov2Stream_HandBuiltStreamsAndHeaderValidation(t *testing.T) {
	v := testVault(t)
	full := bytes.Repeat([]byte{'a'}, minChunkSize)
	enc := cov2Stream(t, v, minChunkSize, full, []byte("tail"))
	got, id, err := decryptBytes(v, enc)
	require.NoError(t, err)
	assert.Equal(t, v.KeyID(), id)
	assert.Equal(t, append(append([]byte(nil), full...), "tail"...), got)

	// A final chunk that is exactly one full chunk long.
	got, _, err = decryptBytes(v, cov2Stream(t, v, minChunkSize, full))
	require.NoError(t, err)
	assert.Equal(t, full, got)

	for name, bad := range map[string][]byte{
		"chunk too small": cov2Stream(t, v, minChunkSize-1, []byte("x")),
		"chunk too large": cov2Stream(t, v, maxChunkSize+1, []byte("x")),
	} {
		_, _, err := decryptBytes(v, bad)
		assert.ErrorIs(t, err, ErrNotEncrypted, name)
	}

	badID := append([]byte(nil), enc...)
	copy(badID[len(streamMagic):], "ZZZZZZZZ")
	_, _, err = decryptBytes(v, badID)
	assert.ErrorIs(t, err, ErrNotEncrypted, "a non-hex key id is not a stream")

	_, id, err = decryptBytes(testVault(t), enc)
	assert.ErrorIs(t, err, ErrUnknownKey)
	assert.Equal(t, v.KeyID(), id, "the id is reported so operators know which key to find")

	short := enc[:streamHeaderLen+5]
	_, _, err = decryptBytes(v, short)
	assert.ErrorIs(t, err, ErrStreamCorrupt, "a final chunk shorter than a tag")
	_, _, err = decryptBytes(v, enc[:streamHeaderLen])
	assert.ErrorIs(t, err, ErrStreamCorrupt, "a header with no chunks")
}

func TestCov2Stream_ReaderErrorsAreSticky(t *testing.T) {
	v := testVault(t)
	boom := errors.New("network down")

	_, _, err := v.NewDecryptReader(iotest.ErrReader(boom))
	assert.ErrorIs(t, err, boom, "a failing source is not reported as 'not encrypted'")
	_, _, err = v.NewDecryptReader(bytes.NewReader([]byte("LHBK")))
	assert.ErrorIs(t, err, ErrNotEncrypted)

	full := bytes.Repeat([]byte{'a'}, minChunkSize)
	enc := cov2Stream(t, v, minChunkSize, full, []byte("tail"))

	r, _, err := v.NewDecryptReader(io.MultiReader(bytes.NewReader(enc[:streamHeaderLen]), iotest.ErrReader(boom)))
	require.NoError(t, err)
	_, err = io.ReadAll(r)
	assert.ErrorIs(t, err, boom)
	_, err = r.Read(make([]byte, 8))
	assert.ErrorIs(t, err, boom, "the error stays after it first happened")

	// The source fails right after a complete chunk, so it cannot be told whether it was the last.
	oneChunk := cov2Stream(t, v, minChunkSize, full)
	r, _, err = v.NewDecryptReader(io.MultiReader(bytes.NewReader(oneChunk), iotest.ErrReader(boom)))
	require.NoError(t, err)
	_, err = io.ReadAll(r)
	assert.ErrorIs(t, err, boom)

	// A corrupt chunk keeps failing and never yields partial plaintext.
	bad := append([]byte(nil), enc...)
	bad[len(bad)-1] ^= 0xff
	r, _, err = v.NewDecryptReader(bytes.NewReader(bad))
	require.NoError(t, err)
	buf := make([]byte, minChunkSize)
	n, err := io.ReadFull(r, buf)
	require.NoError(t, err, "the first chunk is intact")
	assert.Equal(t, minChunkSize, n)
	_, err = r.Read(buf)
	assert.ErrorIs(t, err, ErrStreamCorrupt)
	_, err = r.Read(buf)
	assert.ErrorIs(t, err, ErrStreamCorrupt)
}

func TestCov2Stream_WriterLifecycle(t *testing.T) {
	v := testVault(t)
	var out bytes.Buffer
	w, err := v.NewEncryptWriter(&out)
	require.NoError(t, err)
	n, err := w.Write(nil)
	require.NoError(t, err)
	assert.Zero(t, n)
	require.NoError(t, w.Close())
	require.NoError(t, w.Close(), "closing twice is harmless")
	_, err = w.Write([]byte("late"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "closed")
	got, _, err := decryptBytes(v, out.Bytes())
	require.NoError(t, err)
	assert.Empty(t, got)

	// After a failed write the writer keeps reporting the failure.
	w, err = v.NewEncryptWriter(&failingWriter{after: 1})
	require.NoError(t, err)
	_, err = w.Write(randomBytes(t, 2*streamChunkSize+1))
	require.Error(t, err)
	_, err = w.Write([]byte("more"))
	assert.Error(t, err)
	assert.Error(t, w.Close())
	assert.Error(t, w.Close())
}
