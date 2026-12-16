package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/backup"
	"lighthouse/db"
	"lighthouse/vault"
)

// restoreCLIEnv points the CLI at a throwaway data directory and backup
// directory, clears every key source and credential variable, and pretends no
// terminal is attached.
func restoreCLIEnv(t *testing.T) (dbPath, backupDir string) {
	t.Helper()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	backupDir = filepath.Join(root, "backups")
	require.NoError(t, os.MkdirAll(dataDir, 0o755))
	dbPath = filepath.Join(dataDir, "lighthouse.db")
	for key, value := range map[string]string{
		"DB_PATH": dbPath, "DB_TYPE": "", "LIGHTHOUSE_BACKUP_DIR": backupDir,
		"LIGHTHOUSE_MASTER_KEY": "", "LIGHTHOUSE_MASTER_KEY_PREVIOUS": "", "MASTER_KEY_FILE": "",
		"LIGHTHOUSE_BACKUP_AUTH1": "", "LIGHTHOUSE_BACKUP_AUTH2": "",
	} {
		t.Setenv(key, value)
	}
	vault.Activate(nil)
	t.Cleanup(func() { vault.Activate(nil) })
	original := stdinIsTerminal
	t.Cleanup(func() { stdinIsTerminal = original })
	stdinIsTerminal = func() bool { return false }
	return dbPath, backupDir
}

// seedBackup creates the live database (two users), takes one backup of it
// into backupDir and closes the database again, as the CLI expects to open it.
func seedBackup(t *testing.T, dbPath, backupDir string, v *vault.Vault) (key string) {
	t.Helper()
	require.NoError(t, db.InitDB(dbPath))
	require.NoError(t, db.GormDB.Create(&db.User{Username: "admin", Email: "admin@t", IsAdmin: true, IsActive: true}).Error)
	require.NoError(t, db.GormDB.Create(&db.User{Username: "ops", Email: "ops@t", IsActive: true}).Error)
	local, err := backup.NewLocalProvider(backupDir)
	require.NoError(t, err)
	res, err := backup.Run(t.Context(), backup.RunOptions{Store: local, Encrypt: v != nil, Vault: v})
	require.NoError(t, err)
	require.NoError(t, db.DB.Close())
	return res.Key
}

func runRestore(t *testing.T, args ...string) (stdout string, err error) {
	t.Helper()
	captureStderr(func() {
		stdout = captureOutput(func() { err = runRestoreCLI(args) })
	})
	return stdout, err
}

func stagedFiles(dbPath string) (staged, marker bool) {
	_, e1 := os.Stat(dbPath + ".restore-pending")
	_, e2 := os.Stat(dbPath + ".restore-pending.json")
	return e1 == nil, e2 == nil
}

func TestRestoreCLI_DryRunVerifiesAndChangesNothing(t *testing.T) {
	dbPath, backupDir := restoreCLIEnv(t)
	key := seedBackup(t, dbPath, backupDir, nil)

	out, err := runRestore(t, "latest", "--dry-run")
	require.NoError(t, err, out)
	assert.Contains(t, out, key)
	for _, want := range []string{"✓ downloaded", "✓ checksum matches the manifest", "✓ PRAGMA integrity_check ok", "✓ schema check ok", "Verified in", "Dry run: nothing was changed"} {
		assert.Contains(t, out, want)
	}
	staged, marker := stagedFiles(dbPath)
	assert.False(t, staged || marker)
	entries, _ := os.ReadDir(backupDir)
	assert.Len(t, entries, 1, "no safety backup for a dry run")
}

func TestRestoreCLI_StagesAfterASafetyBackupAndTheNextStartAppliesIt(t *testing.T) {
	dbPath, backupDir := restoreCLIEnv(t)
	key := seedBackup(t, dbPath, backupDir, nil)

	// Change the live database after the backup so the swap is visible.
	require.NoError(t, db.InitDB(dbPath))
	require.NoError(t, db.GormDB.Where("username = ?", "ops").Delete(&db.User{}).Error)
	require.NoError(t, db.DB.Close())

	for _, args := range [][]string{{"latest", "--yes"}, {"--yes", key}} {
		out, err := runRestore(t, args...)
		require.NoError(t, err, out)
		assert.Contains(t, out, "Safety backup of the current database: lighthouse_prerestore_")
		assert.Contains(t, out, "Restore staged")
		assert.Contains(t, out, "restart")
		staged, marker := stagedFiles(dbPath)
		assert.True(t, staged && marker, args)
	}
	entries, err := os.ReadDir(backupDir)
	require.NoError(t, err)
	var preRestore int
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "lighthouse_prerestore_") {
			preRestore++
		}
	}
	assert.Equal(t, 2, preRestore, "each staging took its own safety backup")
	require.NoError(t, db.InitDB(dbPath))
	var n int64
	require.NoError(t, db.GormDB.Model(&db.User{}).Count(&n).Error)
	assert.EqualValues(t, 1, n, "the live database still has the change: nothing was swapped yet")
	require.NoError(t, db.DB.Close())

	applyPendingRestoreAtStart(dbPath)
	require.NoError(t, db.InitDB(dbPath))
	t.Cleanup(func() { _ = db.DB.Close() })
	require.NoError(t, db.GormDB.Model(&db.User{}).Count(&n).Error)
	assert.EqualValues(t, 2, n, "the restored database has both users")
}

func TestRestoreCLI_NeedsConfirmationBeforeStaging(t *testing.T) {
	dbPath, backupDir := restoreCLIEnv(t)
	seedBackup(t, dbPath, backupDir, nil)

	out, err := runRestore(t, "latest")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--yes")
	staged, _ := stagedFiles(dbPath)
	assert.False(t, staged, out)

	// At a terminal it asks.
	stdinIsTerminal = func() bool { return true }
	original := os.Stdin
	t.Cleanup(func() { os.Stdin = original })
	answer := func(text string) {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		_, _ = w.WriteString(text)
		w.Close()
		os.Stdin = r
	}
	answer("no\n")
	out, err = runRestore(t, "latest")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cancelled")
	assert.Contains(t, out, "Type yes to continue")
	staged, _ = stagedFiles(dbPath)
	assert.False(t, staged)

	answer("yes\n")
	_, err = runRestore(t, "latest")
	require.NoError(t, err)
	staged, marker := stagedFiles(dbPath)
	assert.True(t, staged && marker)
}

func TestRestoreCLI_RejectsBadArgumentsAndNames(t *testing.T) {
	dbPath, backupDir := restoreCLIEnv(t)
	seedBackup(t, dbPath, backupDir, nil)

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no target", nil, "usage: lighthouse restore"},
		{"two targets", []string{"latest", "other"}, "usage: lighthouse restore"},
		{"unknown flag", []string{"latest", "--bogus"}, "flag provided but not defined"},
		{"path traversal", []string{"../../etc/passwd", "--dry-run"}, "not a LightHouse backup name"},
		{"a database file", []string{"lighthouse.db", "--dry-run"}, "not a LightHouse backup name"},
		{"well formed but missing", []string{"lighthouse_backup_20200101T000000.000Z.tar.gz", "--dry-run"}, "download failed"},
		{"unknown provider", []string{"latest", "--provider", "ftp", "--dry-run"}, "unknown backup provider"},
		{"s3 without an endpoint", []string{"latest", "--provider", "s3", "--dry-run"}, "failed to initialize provider s3"},
	} {
		out, err := runRestore(t, tc.args...)
		require.Error(t, err, tc.name)
		assert.Contains(t, err.Error()+out, tc.want, tc.name)
	}
	staged, _ := stagedFiles(dbPath)
	assert.False(t, staged)
}

func TestRestoreCLI_NoBackupsAndInMemoryDatabases(t *testing.T) {
	dbPath, _ := restoreCLIEnv(t)
	require.NoError(t, db.InitDB(dbPath))
	require.NoError(t, db.DB.Close())
	_, err := runRestore(t, "latest", "--dry-run")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no backup to restore")

	t.Setenv("DB_PATH", ":memory:")
	_, err = runRestore(t, "latest", "--dry-run")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "in-memory")
}

func TestRestoreCLI_RecoversAnEncryptedBackupOnAFreshVolume(t *testing.T) {
	dbPath, backupDir := restoreCLIEnv(t)
	key, err := vault.GenerateKey()
	require.NoError(t, err)
	v, err := vault.New(key)
	require.NoError(t, err)
	backupName := seedBackup(t, dbPath, backupDir, v)
	assert.True(t, strings.HasSuffix(backupName, ".enc"))

	// The data volume is gone; only the backups directory and the key survive.
	require.NoError(t, os.RemoveAll(filepath.Dir(dbPath)))
	require.NoError(t, os.MkdirAll(filepath.Dir(dbPath), 0o755))

	_, err = runRestore(t, "latest", "--provider", "local", "--yes")
	require.Error(t, err, "without the key the encrypted backup cannot be opened")
	assert.Contains(t, err.Error(), "no master key")
	staged, _ := stagedFiles(dbPath)
	assert.False(t, staged)

	other, _ := vault.GenerateKey()
	t.Setenv("LIGHTHOUSE_MASTER_KEY", vault.EncodeKey(other))
	_, err = runRestore(t, "latest", "--provider", "local", "--yes")
	require.Error(t, err)
	assert.Contains(t, err.Error(), v.KeyID(), "the error names the key that is needed")

	t.Setenv("LIGHTHOUSE_MASTER_KEY", vault.EncodeKey(key))
	out, err := runRestore(t, "latest", "--provider", "local", "--yes")
	require.NoError(t, err, out)
	assert.Contains(t, out, "✓ decrypted with key id "+v.KeyID())
	assert.NotContains(t, out, "Safety backup", "there was no database to protect")
	assert.NotContains(t, out, vault.EncodeKey(key), "the key is never printed")
	staged, marker := stagedFiles(dbPath)
	assert.True(t, staged && marker)

	applyPendingRestoreAtStart(dbPath)
	rep, err := backup.InspectSQLite(dbPath)
	require.NoError(t, err)
	assert.EqualValues(t, 2, rep.Tables["users"])
}

func TestRestoreCLI_ReadsTheProviderFromTheSettingsAndNeedsTheKeyForSealedCredentials(t *testing.T) {
	dbPath, backupDir := restoreCLIEnv(t)
	key, err := vault.GenerateKey()
	require.NoError(t, err)
	v, err := vault.New(key)
	require.NoError(t, err)
	seedBackup(t, dbPath, backupDir, nil)

	// Credentials sealed by the server (the provider itself is local here).
	require.NoError(t, db.InitDB(dbPath))
	vault.Activate(v)
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(&db.Setting{BackupProvider: "local", BackupAuth1: "AKIA-sealed", BackupAuth2: "sealed-secret"}).Error)
	vault.Activate(nil)
	require.NoError(t, db.DB.Close())

	_, err = runRestore(t, "latest", "--dry-run")
	require.Error(t, err, "the settings hold sealed credentials and no key is available")
	assert.Contains(t, err.Error(), "could not read the backup settings")
	assert.NotContains(t, err.Error(), "AKIA-sealed")

	t.Setenv("LIGHTHOUSE_MASTER_KEY", vault.EncodeKey(key))
	out, err := runRestore(t, "latest", "--dry-run")
	require.NoError(t, err, out)
	assert.Contains(t, out, "Dry run")
}

func TestRestoreCLI_PostgresBackupsAreExported(t *testing.T) {
	restoreCLIEnv(t)
	t.Setenv("DB_TYPE", "postgres")
	_, err := runRestore(t, "latest")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pg_restore")
}

func TestDispatchCLI_RestoreCommand(t *testing.T) {
	restoreCLIEnv(t)
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"lighthouse", "restore"}, 1},
		{[]string{"lighthouse", "restore", "nonsense"}, 1},
	} {
		var exit bool
		var code int
		captureStderr(func() {
			captureOutput(func() { exit, code = dispatchCLI(tc.args) })
		})
		assert.True(t, exit, "%v", tc.args)
		assert.Equal(t, tc.code, code, "%v", tc.args)
	}
	out := captureOutput(func() { printCLIHelp([]string{"restore"}) })
	assert.Contains(t, out, "--dry-run")
	out = captureOutput(func() { printCLIHelp(nil) })
	assert.Contains(t, out, "restore")
}
