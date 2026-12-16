package backup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"lighthouse/db"
)

// liveDatabase opens a real on-disk LightHouse database with a little data in
// it and returns its path. The connection is closed when the test ends.
func liveDatabase(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	path := filepath.Join(dir, "lighthouse.db")
	require.NoError(t, db.InitDB(path))
	t.Cleanup(func() { _ = db.DB.Close() })

	require.NoError(t, db.GormDB.Create(&db.User{Username: "admin", Email: "admin@example.com", IsAdmin: true, IsActive: true}).Error)
	require.NoError(t, db.GormDB.Create(&db.User{Username: "ops", Email: "ops@example.com", IsActive: true}).Error)
	require.NoError(t, db.GormDB.Create(&db.Registry{Name: "hub", URL: "registry.example", Username: "bot", Password: "registry-password-marker"}).Error)
	require.NoError(t, db.GormDB.Create(&db.Team{Name: "team-a"}).Error)
	return path
}

func countUsers(t *testing.T, path string) int64 {
	t.Helper()
	rep, err := InspectSQLite(path)
	require.NoError(t, err)
	return rep.Tables["users"]
}

func TestInspectSQLite_ReportsIntegrityTablesAndCounts(t *testing.T) {
	path := liveDatabase(t)
	snapshotDir := t.TempDir()
	copyPath, consistent, err := snapshotSQLite(t.Context(), snapshotDir)
	require.NoError(t, err)
	require.True(t, consistent)

	before, err := os.ReadDir(snapshotDir)
	require.NoError(t, err)

	rep, err := InspectSQLite(copyPath)
	require.NoError(t, err)
	assert.True(t, rep.IntegrityOK)
	assert.Equal(t, "ok", rep.Integrity)
	assert.Empty(t, rep.Missing)
	assert.EqualValues(t, 2, rep.Tables["users"])
	assert.EqualValues(t, 1, rep.Tables["registries"])
	assert.EqualValues(t, 1, rep.Tables["teams"])
	assert.EqualValues(t, 1, rep.Tables["settings"], "the seeded settings row")
	assert.Len(t, rep.SchemaMarker, 64)

	again, err := InspectSQLite(copyPath)
	require.NoError(t, err)
	assert.Equal(t, rep.SchemaMarker, again.SchemaMarker, "the marker is stable")

	after, err := os.ReadDir(snapshotDir)
	require.NoError(t, err)
	assert.Len(t, after, len(before), "inspecting a backup creates no -wal or -shm files beside it")
	assert.NotEqual(t, path, copyPath)
}

func TestInspectSQLite_SchemaMarkerChangesWhenTheSchemaDoes(t *testing.T) {
	liveDatabase(t)
	first, _, err := snapshotSQLite(t.Context(), t.TempDir())
	require.NoError(t, err)
	markerBefore, err := InspectSQLite(first)
	require.NoError(t, err)

	require.NoError(t, db.GormDB.Exec("ALTER TABLE teams ADD COLUMN extra_marker_column TEXT").Error)
	second, _, err := snapshotSQLite(t.Context(), t.TempDir())
	require.NoError(t, err)
	markerAfter, err := InspectSQLite(second)
	require.NoError(t, err)
	assert.NotEqual(t, markerBefore.SchemaMarker, markerAfter.SchemaMarker)
}

func TestInspectSQLite_RejectsGarbageAndFlagsDamage(t *testing.T) {
	dir := t.TempDir()
	garbage := filepath.Join(dir, "garbage.db")
	require.NoError(t, os.WriteFile(garbage, []byte("dummy"), 0o600))
	_, err := InspectSQLite(garbage)
	assert.Error(t, err, "a file that is not a database cannot be inspected")

	_, err = InspectSQLite(filepath.Join(dir, "missing.db"))
	assert.Error(t, err)

	// A real database with enough rows to span many pages, whose page headers
	// are then overwritten.
	liveDatabase(t)
	for i := 0; i < 600; i++ {
		require.NoError(t, db.GormDB.Create(&db.AuditLog{Username: "u", Action: "A", Resource: "r", Message: "padding padding padding padding padding padding"}).Error)
	}
	copyPath, _, err := snapshotSQLite(t.Context(), t.TempDir())
	require.NoError(t, err)
	data, err := os.ReadFile(copyPath)
	require.NoError(t, err)
	require.Greater(t, len(data), 8*4096)
	for page := 1; page <= 6; page++ {
		for i := 0; i < 8; i++ {
			data[page*4096+i] = 0xFF
		}
	}
	require.NoError(t, os.WriteFile(copyPath, data, 0o600))

	rep, err := InspectSQLite(copyPath)
	if err == nil {
		assert.False(t, rep.IntegrityOK, "damage inside the file must not pass the integrity check")
		assert.NotEqual(t, "ok", rep.Integrity)
	}
}

func TestInspectSQLite_ReportsMissingRequiredTables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "foreign.db")
	g, err := gorm.Open(sqlite.Open(path), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, g.Exec("CREATE TABLE unrelated (x INTEGER)").Error)
	sqlDB, _ := g.DB()
	require.NoError(t, sqlDB.Close())

	rep, err := InspectSQLite(path)
	require.NoError(t, err)
	assert.True(t, rep.IntegrityOK)
	assert.Equal(t, []string{"settings", "users"}, rep.Missing)
	assert.Empty(t, rep.Tables)
}

func TestCompareTables(t *testing.T) {
	assert.Empty(t, compareTables(map[string]int64{"users": 2, "teams": 1}, map[string]int64{"users": 2, "teams": 1, "stacks": 9}), "extra tables are ignored")
	diffs := compareTables(map[string]int64{"users": 2, "teams": 1, "stacks": 4}, map[string]int64{"users": 3, "teams": 1})
	assert.Equal(t, []string{"stacks: table is missing (expected 4 rows)", "users: 3 rows, expected 2"}, diffs)
}
