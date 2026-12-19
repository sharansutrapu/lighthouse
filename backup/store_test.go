package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "payload")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	return p
}

// storeContract is what every ObjectStore must do; it runs against the local
// directory provider and the in-memory fake alike.
func storeContract(t *testing.T, store ObjectStore, bucket string) {
	t.Helper()
	ctx := context.Background()

	require.NoError(t, store.Upload(ctx, bucket, "lighthouse_backup_a.tar.gz", writeTemp(t, "alpha")))
	require.NoError(t, store.Upload(ctx, bucket, "lighthouse_backup_b.tar.gz", writeTemp(t, "bravo!")))
	require.NoError(t, store.Upload(ctx, bucket, "other/unrelated.txt", writeTemp(t, "x")))

	all, err := store.List(ctx, bucket, "")
	require.NoError(t, err)
	var names []string
	for _, o := range all {
		names = append(names, o.Key)
	}
	assert.Equal(t, []string{"lighthouse_backup_a.tar.gz", "lighthouse_backup_b.tar.gz", "other/unrelated.txt"}, names)

	only, err := store.List(ctx, bucket, "lighthouse_")
	require.NoError(t, err)
	require.Len(t, only, 2)
	assert.EqualValues(t, 5, only[0].Size)
	assert.EqualValues(t, 6, only[1].Size)
	assert.WithinDuration(t, time.Now(), only[0].ModTime, time.Minute)

	dst := filepath.Join(t.TempDir(), "out")
	require.NoError(t, store.Download(ctx, bucket, "lighthouse_backup_b.tar.gz", dst))
	got, err := os.ReadFile(dst)
	require.NoError(t, err)
	assert.Equal(t, "bravo!", string(got))

	missing := filepath.Join(t.TempDir(), "missing")
	assert.Error(t, store.Download(ctx, bucket, "lighthouse_backup_zzz.tar.gz", missing))
	_, statErr := os.Stat(missing)
	assert.True(t, os.IsNotExist(statErr), "a failed download leaves no file behind")

	require.NoError(t, store.Delete(ctx, bucket, "lighthouse_backup_a.tar.gz"))
	require.NoError(t, store.Delete(ctx, bucket, "lighthouse_backup_a.tar.gz"), "deleting twice is not an error")
	left, err := store.List(ctx, bucket, "lighthouse_")
	require.NoError(t, err)
	assert.Len(t, left, 1)

	// An upload under an existing key replaces it.
	require.NoError(t, store.Upload(ctx, bucket, "lighthouse_backup_b.tar.gz", writeTemp(t, "bravo, replaced")))
	require.NoError(t, store.Download(ctx, bucket, "lighthouse_backup_b.tar.gz", dst))
	got, _ = os.ReadFile(dst)
	assert.Equal(t, "bravo, replaced", string(got))
}

func TestLocalProvider_ObjectStoreContract(t *testing.T) {
	p, err := NewLocalProvider(filepath.Join(t.TempDir(), "backups"))
	require.NoError(t, err)
	storeContract(t, p, "")
	storeContract(t, p, "ignored-bucket")
}

func TestMemoryProvider_ObjectStoreContract(t *testing.T) {
	storeContract(t, NewMemoryProvider(), "bucket")
}

func TestLocalProvider_CreatesAPrivateDirectoryAndFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "backups")
	p, err := NewLocalProvider(dir)
	require.NoError(t, err)
	require.NoError(t, p.Upload(context.Background(), "", "lighthouse_backup_a.tar.gz", writeTemp(t, "data")))
	if runtime.GOOS != "windows" {
		st, err := os.Stat(dir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), st.Mode().Perm(), "the backup directory is private")
	}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "no temporary upload file is left behind")
	assert.Equal(t, "lighthouse_backup_a.tar.gz", entries[0].Name())
}

func TestLocalProvider_RejectsKeysThatEscapeTheDirectory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "backups")
	p, err := NewLocalProvider(dir)
	require.NoError(t, err)
	outside := filepath.Join(root, "outside.txt")
	require.NoError(t, os.WriteFile(outside, []byte("do not touch"), 0o600))

	ctx := context.Background()
	for _, key := range []string{
		"../outside.txt", "a/../../outside.txt", "/etc/passwd", "..", ".", "", "a//b", `..\outside.txt`, `C:\Windows\win.ini`,
		"c:/x", "a/\x00b", strings.Repeat("a", 600), "a/./b",
	} {
		assert.Error(t, p.Upload(ctx, "", key, writeTemp(t, "x")), "upload %q", key)
		assert.Error(t, p.Delete(ctx, "", key), "delete %q", key)
		assert.Error(t, p.Download(ctx, "", key, filepath.Join(t.TempDir(), "d")), "download %q", key)
	}
	data, err := os.ReadFile(outside)
	require.NoError(t, err)
	assert.Equal(t, "do not touch", string(data))
}

func TestLocalProvider_DownloadRefusesSymlinks(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "backups")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	secret := filepath.Join(root, "secret.txt")
	require.NoError(t, os.WriteFile(secret, []byte("secret"), 0o600))
	if err := os.Symlink(secret, filepath.Join(dir, "lighthouse_backup_link.tar.gz")); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	p, err := NewLocalProvider(dir)
	require.NoError(t, err)
	dst := filepath.Join(t.TempDir(), "out")
	assert.Error(t, p.Download(context.Background(), "", "lighthouse_backup_link.tar.gz", dst))
	_, statErr := os.Stat(dst)
	assert.True(t, os.IsNotExist(statErr))
}

func TestLocalProvider_ListOfAMissingDirectoryIsEmptyAndNeedsADirectory(t *testing.T) {
	p, err := NewLocalProvider(filepath.Join(t.TempDir(), "never-created"))
	require.NoError(t, err)
	objs, err := p.List(context.Background(), "", "")
	require.NoError(t, err)
	assert.Empty(t, objs)

	_, err = NewLocalProvider("   ")
	assert.Error(t, err)
}

func TestLocalProvider_StopsWhenTheContextEnds(t *testing.T) {
	p, err := NewLocalProvider(t.TempDir())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.Error(t, p.Upload(ctx, "", "lighthouse_backup_a.tar.gz", writeTemp(t, "data")))
	objs, _ := p.List(context.Background(), "", "")
	assert.Empty(t, objs, "a cancelled upload leaves nothing behind")
	_, err = p.List(ctx, "", "")
	assert.Error(t, err)
}

func TestMemoryProvider_InjectedFailuresAndClock(t *testing.T) {
	m := NewMemoryProvider()
	at := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	m.Now = func() time.Time { return at }
	require.NoError(t, m.Upload(context.Background(), "", "k", writeTemp(t, "v")))
	objs, _ := m.List(context.Background(), "", "")
	require.Len(t, objs, 1)
	assert.True(t, objs[0].ModTime.Equal(at))

	boom := errors.New("boom")
	m.UploadErr, m.ListErr, m.DeleteErr, m.DownloadErr = boom, boom, boom, boom
	assert.ErrorIs(t, m.Upload(context.Background(), "", "k2", writeTemp(t, "v")), boom)
	_, err := m.List(context.Background(), "", "")
	assert.ErrorIs(t, err, boom)
	assert.ErrorIs(t, m.Delete(context.Background(), "", "k"), boom)
	assert.ErrorIs(t, m.Download(context.Background(), "", "k", filepath.Join(t.TempDir(), "d")), boom)
}

func TestWriteDownload_RefusesOversizedObjects(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "big")
	r := &endlessReader{}
	err := writeDownloadLimit(dst, r, 1<<20)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "download limit")
	_, statErr := os.Stat(dst)
	assert.True(t, os.IsNotExist(statErr), "an oversized download leaves no file behind")
}

type endlessReader struct{}

func (endlessReader) Read(p []byte) (int, error) { return len(p), nil }
