package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sha(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

type rawEntry struct {
	name     string
	body     string
	typeflag byte
}

// rawArchive builds a gzipped tar from arbitrary entries, including hostile ones.
func rawArchive(t *testing.T, entries ...rawEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		flag := e.typeflag
		if flag == 0 {
			flag = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Typeflag: flag, Mode: 0o600, Size: int64(len(e.body))}
		if flag != tar.TypeReg {
			hdr.Size = 0
			hdr.Linkname = "/etc/passwd"
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if flag == tar.TypeReg {
			_, err := tw.Write([]byte(e.body))
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	return buf.Bytes()
}

func manifestJSON(t *testing.T, m Manifest) string {
	t.Helper()
	b, err := json.Marshal(m)
	require.NoError(t, err)
	return string(b)
}

func TestWriteArchiveReadArchive_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "snapshot.db")
	require.NoError(t, os.WriteFile(dbFile, []byte("SQLite pretend database"), 0o600))
	m := Manifest{Format: 1, App: "lighthouse", AppVersion: "9.9.9", CreatedAt: time.Now().UTC(), DBType: "sqlite", DBFile: DatabaseEntry,
		DBSHA256: sha("SQLite pretend database"), DBBytes: int64(len("SQLite pretend database")), Tables: map[string]int64{"users": 2}}
	archive := filepath.Join(dir, "out.tar.gz")
	require.NoError(t, writeArchive(archive, []archiveEntry{{name: ManifestName, data: []byte(manifestJSON(t, m))}, {name: DatabaseEntry, src: dbFile}}))

	f, err := os.Open(archive)
	require.NoError(t, err)
	defer f.Close()
	dest := t.TempDir()
	ex, err := readArchive(f, dest)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(dest, DatabaseEntry), ex.DBPath)
	assert.Equal(t, "sqlite", ex.DBType)
	assert.Equal(t, sha("SQLite pretend database"), ex.SHA256)
	require.NotNil(t, ex.Manifest)
	assert.Equal(t, "9.9.9", ex.Manifest.AppVersion)
	assert.EqualValues(t, 2, ex.Manifest.Tables["users"])
	data, _ := os.ReadFile(ex.DBPath)
	assert.Equal(t, "SQLite pretend database", string(data))
}

func TestReadArchive_ChecksumMismatchIsDetected(t *testing.T) {
	good := Manifest{DBType: "sqlite", DBFile: DatabaseEntry, DBSHA256: sha("the real database"), DBBytes: int64(len("the real database"))}
	cases := map[string]rawEntry{
		"content changed after the manifest was written": {name: DatabaseEntry, body: "the fake database"},
		"same length, different bytes":                   {name: DatabaseEntry, body: "the REAL database"},
	}
	for name, db := range cases {
		data := rawArchive(t, rawEntry{name: ManifestName, body: manifestJSON(t, good)}, db)
		_, err := readArchive(bytes.NewReader(data), t.TempDir())
		assert.ErrorIs(t, err, ErrChecksum, name)
	}

	wrongSize := good
	wrongSize.DBBytes = 3
	_, err := readArchive(bytes.NewReader(rawArchive(t, rawEntry{name: ManifestName, body: manifestJSON(t, wrongSize)}, rawEntry{name: DatabaseEntry, body: "the real database"})), t.TempDir())
	assert.ErrorIs(t, err, ErrChecksum)
}

func TestReadArchive_AcceptsLegacyArchivesWithoutAManifest(t *testing.T) {
	for _, name := range []string{DatabaseEntry, "app.db"} {
		dest := t.TempDir()
		ex, err := readArchive(bytes.NewReader(rawArchive(t, rawEntry{name: name, body: "legacy bytes"})), dest)
		require.NoError(t, err, name)
		assert.Nil(t, ex.Manifest)
		assert.Equal(t, filepath.Join(dest, DatabaseEntry), ex.DBPath, "the database is always written to the fixed name, whatever the entry was called")
	}
}

func TestReadArchive_HostileEntriesCannotEscapeOrConfuse(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "dest")
	require.NoError(t, os.MkdirAll(dest, 0o700))

	data := rawArchive(t,
		rawEntry{name: "../escape.db", body: "evil"},
		rawEntry{name: "/abs/evil.db", body: "evil"},
		rawEntry{name: `..\evil.db`, body: "evil"},
		rawEntry{name: "sub/lighthouse.db", body: "evil"},
		rawEntry{name: "link.db", typeflag: tar.TypeSymlink},
		rawEntry{name: "notes.txt", body: "ignored"},
		rawEntry{name: DatabaseEntry, body: "the real database"},
	)
	ex, err := readArchive(bytes.NewReader(data), dest)
	require.NoError(t, err)
	got, _ := os.ReadFile(ex.DBPath)
	assert.Equal(t, "the real database", string(got))

	var found []string
	require.NoError(t, filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			rel, _ := filepath.Rel(root, p)
			found = append(found, filepath.ToSlash(rel))
		}
		return nil
	}))
	assert.Equal(t, []string{"dest/lighthouse.db"}, found, "nothing is written outside the destination or under an entry's own name")

	_, err = readArchive(bytes.NewReader(rawArchive(t, rawEntry{name: "../x.db", body: "evil"})), t.TempDir())
	assert.ErrorIs(t, err, ErrNoDatabase)
}

func TestReadArchive_RejectsAmbiguousOrBrokenArchives(t *testing.T) {
	_, err := readArchive(bytes.NewReader(rawArchive(t, rawEntry{name: DatabaseEntry, body: "a"}, rawEntry{name: PostgresEntry, body: "b"})), t.TempDir())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "more than one database")

	_, err = readArchive(bytes.NewReader(rawArchive(t, rawEntry{name: ManifestName, body: "{not json"}, rawEntry{name: DatabaseEntry, body: "a"})), t.TempDir())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "manifest")

	_, err = readArchive(bytes.NewReader(rawArchive(t, rawEntry{name: ManifestName, body: strings.Repeat("x", maxManifestBytes+10)}, rawEntry{name: DatabaseEntry, body: "a"})), t.TempDir())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unreasonably large")

	_, err = readArchive(strings.NewReader("this is not gzip data at all"), t.TempDir())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a LightHouse backup archive")

	_, err = readArchive(bytes.NewReader(rawArchive(t, rawEntry{name: "readme.txt", body: "no database here"})), t.TempDir())
	assert.ErrorIs(t, err, ErrNoDatabase)
}

func TestReadArchive_RejectsADuplicateManifest(t *testing.T) {
	m := manifestJSON(t, Manifest{DBType: "sqlite"})
	_, err := readArchive(bytes.NewReader(rawArchive(t,
		rawEntry{name: ManifestName, body: m}, rawEntry{name: ManifestName, body: m}, rawEntry{name: DatabaseEntry, body: "a"})), t.TempDir())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "more than one manifest")
}

// A decompression bomb: a tiny archive whose skipped entries and trailing data
// expand far beyond what a backup can hold.
func TestReadArchive_CapsWhatItDecompresses(t *testing.T) {
	old := maxUnpackedBytes
	maxUnpackedBytes = 64 << 10
	t.Cleanup(func() { maxUnpackedBytes = old })

	bomb := rawArchive(t,
		rawEntry{name: "padding.txt", body: strings.Repeat("A", 256<<10)},
		rawEntry{name: DatabaseEntry, body: "database"})
	require.Less(t, len(bomb), 4<<10, "the test archive must be small compressed")
	_, err := readArchive(bytes.NewReader(bomb), t.TempDir())
	assert.ErrorIs(t, err, errArchiveTooLarge)

	_, err = readArchive(bytes.NewReader(rawArchive(t, rawEntry{name: DatabaseEntry, body: strings.Repeat("B", 32<<10)})), t.TempDir())
	assert.NoError(t, err, "an archive within the cap is unaffected")
}

func TestReadArchive_DamagedOrTruncatedGzipIsAnError(t *testing.T) {

	data := rawArchive(t, rawEntry{name: ManifestName, body: manifestJSON(t, Manifest{DBType: "sqlite"})}, rawEntry{name: DatabaseEntry, body: strings.Repeat("database page ", 4000)})

	_, err := readArchive(bytes.NewReader(data[:len(data)/2]), t.TempDir())
	assert.Error(t, err, "truncated")
	_, err = readArchive(bytes.NewReader(data[:len(data)-4]), t.TempDir())
	assert.Error(t, err, "the gzip footer is missing")

	flipped := append([]byte(nil), data...)
	flipped[len(flipped)-6] ^= 0xff // inside the CRC/size footer
	_, err = readArchive(bytes.NewReader(flipped), t.TempDir())
	assert.Error(t, err, "a damaged footer must not pass just because the tar part was readable")
}

// limitedWriter fails once more than limit bytes were written.
type limitedWriter struct {
	limit, written int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.written+len(p) > l.limit {
		n := l.limit - l.written
		l.written = l.limit
		return n, errors.New("no space left on device")
	}
	l.written += len(p)
	return len(p), nil
}

// The archive footers are written by Close; a failure there (a full disk) used
// to be dropped by deferred Close calls, so a truncated archive was reported as
// a good backup.
func TestWriteArchiveTo_EveryWriteFailureIsReported(t *testing.T) {
	dbFile := filepath.Join(t.TempDir(), "db")
	require.NoError(t, os.WriteFile(dbFile, bytes.Repeat([]byte("0123456789abcdef"), 1024), 0o600))
	entries := []archiveEntry{{name: ManifestName, data: []byte(`{"format":1}`)}, {name: DatabaseEntry, src: dbFile}}

	var full bytes.Buffer
	require.NoError(t, writeArchiveTo(&full, entries))
	total := full.Len()

	for _, limit := range []int{0, 1, 10, total / 2, total - 20, total - 8, total - 1} {
		err := writeArchiveTo(&limitedWriter{limit: limit}, entries)
		assert.Error(t, err, "a writer that stops after %d of %d bytes must make the archive fail", limit, total)
	}
	assert.NoError(t, writeArchiveTo(&limitedWriter{limit: total}, entries))
}

func TestWriteArchive_FileModeAndEntryMetadata(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "x.db")
	require.NoError(t, os.WriteFile(src, []byte("hello"), 0o666))
	dst := filepath.Join(dir, "a.tar.gz")
	require.NoError(t, writeArchive(dst, []archiveEntry{{name: DatabaseEntry, src: src}}))

	f, err := os.Open(dst)
	require.NoError(t, err)
	defer f.Close()
	gr, err := gzip.NewReader(f)
	require.NoError(t, err)
	hdr, err := tar.NewReader(gr).Next()
	require.NoError(t, err)
	assert.Equal(t, DatabaseEntry, hdr.Name)
	assert.Equal(t, 0, hdr.Uid)
	assert.Equal(t, "", hdr.Uname, "no local user names leak into the archive")
}
