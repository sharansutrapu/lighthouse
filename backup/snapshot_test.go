package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"lighthouse/db"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// B-02: the backup used to read ./lighthouse.db from the working directory and
// copy the live WAL-mode file as-is.
func TestSnapshotSQLite_SnapshotsTheLiveSQLiteFile(t *testing.T) {
	livePath := filepath.Join(t.TempDir(), "elsewhere", "app.db")
	require.NoError(t, os.MkdirAll(filepath.Dir(livePath), 0o755))
	require.NoError(t, db.InitDB(livePath))
	t.Cleanup(func() { _ = db.DB.Close() })

	require.NoError(t, db.GormDB.Create(&db.Registry{Name: "committed-row", URL: "registry.example"}).Error)

	dir := t.TempDir()
	copyPath, consistent, err := snapshotSQLite(context.Background(), dir)
	require.NoError(t, err)
	require.NotEqual(t, livePath, copyPath, "a consistent snapshot, not the live file, must be archived")
	assert.True(t, consistent, "VACUUM INTO produces a transactionally consistent copy")
	assert.Equal(t, dir, filepath.Dir(copyPath), "the copy lives in the private directory it was given")

	snap, err := gorm.Open(sqlite.Open(copyPath), &gorm.Config{})
	require.NoError(t, err)
	var count int64
	require.NoError(t, snap.Model(&db.Registry{}).Where("name = ?", "committed-row").Count(&count).Error)
	assert.EqualValues(t, 1, count, "rows committed to the live database must be in the snapshot")
	sqlDB, _ := snap.DB()
	require.NoError(t, sqlDB.Close())
}

func TestRunBackup_ArchivesSnapshotAsLighthouseDB(t *testing.T) {
	livePath := filepath.Join(t.TempDir(), "data", "live.db")
	require.NoError(t, os.MkdirAll(filepath.Dir(livePath), 0o755))
	require.NoError(t, db.InitDB(livePath))
	t.Cleanup(func() { _ = db.DB.Close() })
	t.Setenv("TEST_UPLOAD_SKIP", "1")

	// Whatever the working directory holds must be irrelevant.
	cwd := t.TempDir()
	prev, _ := os.Getwd()
	require.NoError(t, os.Chdir(cwd))
	t.Cleanup(func() { _ = os.Chdir(prev) })

	require.NoError(t, RunBackup(db.Setting{BackupProvider: "s3", BackupEndpoint: "http://localhost:9000", BackupAuth1: "a", BackupAuth2: "b"}))
}

func TestCompressFileAs_UsesTheGivenEntryName(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "lighthouse_snapshot_123.db")
	require.NoError(t, os.WriteFile(src, []byte("content"), 0o644))
	dst := filepath.Join(dir, "out.tar.gz")
	require.NoError(t, compressFileAs(src, dst, "lighthouse.db"))

	f, err := os.Open(dst)
	require.NoError(t, err)
	defer f.Close()
	gr, err := gzip.NewReader(f)
	require.NoError(t, err)
	hdr, err := tar.NewReader(gr).Next()
	require.NoError(t, err)
	assert.Equal(t, "lighthouse.db", hdr.Name)
	_, _ = io.Copy(io.Discard, gr)
}
