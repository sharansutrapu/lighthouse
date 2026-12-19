package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/backup"
	"lighthouse/db"
	"lighthouse/vault"
)

// cov2CoreDeniedS3 is an S3 endpoint that refuses every request without
// triggering the client's retry logic.
func cov2CoreDeniedS3(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestCov2Core_BackupLocationLabels(t *testing.T) {
	assert.Equal(t, "S3 bucket b1", backupLocationLabel(db.Setting{BackupProvider: "s3", BackupBucket: "b1"}, "/x"))
	assert.Equal(t, "Google Cloud Storage bucket b2", backupLocationLabel(db.Setting{BackupProvider: "gcs", BackupBucket: "b2"}, "/x"))
	assert.Equal(t, "Azure container b3", backupLocationLabel(db.Setting{BackupProvider: "azure", BackupBucket: "b3"}, "/x"))
	assert.Equal(t, "Local directory /x", backupLocationLabel(db.Setting{BackupProvider: "local"}, "/x"))
}

func TestCov2Core_BackupListReportsUnusableLocations(t *testing.T) {
	_, backupDir := setupBackupAPI(t)
	admin := vaultAdminClaims()
	list := func() map[string]interface{} {
		rec := apiCall{http.MethodGet, "/admin/backups", "", handleVaultBackupsList, admin}.do(t)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		return decode(t, rec)
	}
	problemsOf := func(m map[string]interface{}) string {
		var parts []string
		for _, p := range m["problems"].([]interface{}) {
			parts = append(parts, p.(string))
		}
		return strings.Join(parts, " | ")
	}

	t.Run("a settings read failure is a reported problem, not a crash", func(t *testing.T) {
		cov2CoreFailDB(t, "query", &db.Setting{})
		got := list()
		assert.Contains(t, problemsOf(got), "could not read the backup settings")
		assert.Empty(t, got["backups"])
	})

	t.Run("a remote location that refuses the listing is reported next to the local one", func(t *testing.T) {
		require.NoError(t, os.MkdirAll(backupDir, 0o755))
		require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(map[string]interface{}{
			"backup_provider": "s3", "backup_endpoint": cov2CoreDeniedS3(t), "backup_bucket": "bkt",
			"backup_auth1": "key", "backup_auth2": "secret", "backup_region": "us-east-1"}).Error)
		require.NoError(t, os.WriteFile(filepath.Join(backupDir, backup.ObjectName(backup.KindBackup, time.Now(), false)), []byte("x"), 0o600))
		got := list()
		assert.Contains(t, problemsOf(got), "S3 bucket bkt")
		assert.Len(t, got["backups"], 1, "the local copy is still listed")
		assert.Len(t, got["locations"], 2)

		rec := apiCall{http.MethodPost, "/admin/backups/verify", `{}`, handleVaultBackupsVerify, admin}.do(t)
		assert.Equal(t, http.StatusBadGateway, rec.Code, "naming the primary store whose listing fails")
		assert.Contains(t, rec.Body.String(), "Could not list backups")
		assert.NotContains(t, rec.Body.String(), "secret", "credentials never appear in an error")
	})

	t.Run("a long list is truncated", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(map[string]interface{}{
			"backup_provider": "local", "backup_endpoint": "", "backup_bucket": ""}).Error)
		base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		for i := 0; i < maxBackupsListed+5; i++ {
			name := backup.ObjectName(backup.KindBackup, base.Add(time.Duration(i)*time.Minute), false)
			require.NoError(t, os.WriteFile(filepath.Join(backupDir, name), []byte("x"), 0o600))
		}
		got := list()
		assert.Equal(t, true, got["truncated"])
		assert.Len(t, got["backups"], maxBackupsListed)
	})
}

func TestCov2Core_BackupRestoreEdges(t *testing.T) {
	dataDir, backupDir := setupBackupAPI(t)
	admin := vaultAdminClaims()
	run := apiCall{http.MethodPost, "/admin/backups/run", "{}", handleVaultBackupsRun, admin}.do(t)
	require.Equal(t, http.StatusOK, run.Code)
	good := decode(t, run)["key"].(string)

	t.Run("a backup that fails verification is a 422 with the checks that ran", func(t *testing.T) {
		name := backup.ObjectName(backup.KindBackup, time.Now().Add(time.Hour), false)
		require.NoError(t, os.WriteFile(filepath.Join(backupDir, name), []byte("this is not an archive"), 0o600))
		rec := apiCall{http.MethodPost, "/admin/backups/restore", `{"name":"` + name + `","dry_run":true}`, handleVaultBackupsRestore, admin}.do(t)
		require.Contains(t, []int{http.StatusUnprocessableEntity, http.StatusInternalServerError}, rec.Code, rec.Body.String())
		_, staged := stagedFiles(filepath.Join(dataDir, "lighthouse.db"))
		assert.False(t, staged, "a failed verification stages nothing")
		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "BACKUP_RESTORE_DRYRUN", "Failed").First(&audit).Error)
		assert.NotContains(t, audit.Message, backupDir, "the audit entry does not leak server paths")
		if rec.Code == http.StatusUnprocessableEntity {
			assert.Contains(t, rec.Body.String(), "failed verification")
			assert.Contains(t, rec.Body.String(), `"report"`)
		}
	})

	t.Run("a pending-restore marker that cannot be read is a 500", func(t *testing.T) {
		staged := filepath.Join(dataDir, "lighthouse.db.restore-pending")
		marker := filepath.Join(dataDir, "lighthouse.db.restore-pending.json")
		require.NoError(t, os.WriteFile(staged, []byte("staged"), 0o600))
		require.NoError(t, os.WriteFile(marker, []byte("{not json"), 0o600))
		t.Cleanup(func() { _ = os.Remove(marker); _ = os.Remove(staged) })
		rec := apiCall{http.MethodDelete, "/admin/backups/restore", "", handleVaultBackupsCancelRestore, admin}.do(t)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Could not read the pending restore")
		_, err := os.Stat(marker)
		assert.NoError(t, err, "an unreadable marker is left for the operator")
	})

	t.Run("a staged restore that cannot be removed is reported and kept", func(t *testing.T) {
		staged := filepath.Join(dataDir, "lighthouse.db.restore-pending")
		marker := filepath.Join(dataDir, "lighthouse.db.restore-pending.json")
		require.NoError(t, os.MkdirAll(filepath.Join(staged, "inner"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(staged, "inner", "f"), []byte("x"), 0o600))
		require.NoError(t, os.WriteFile(marker, []byte(`{"backup_key":"`+good+`"}`), 0o600))
		t.Cleanup(func() { _ = os.Remove(marker); _ = os.RemoveAll(staged) })
		rec := apiCall{http.MethodDelete, "/admin/backups/restore", "", handleVaultBackupsCancelRestore, admin}.do(t)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Could not cancel the restore")
		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "BACKUP_RESTORE_CANCEL", "Failed").First(&audit).Error)
	})

	t.Run("an in-memory database cannot be restored into", func(t *testing.T) {
		_ = db.DB.Close() // release the file before switching to the in-memory database
		require.NoError(t, db.InitDB(":memory:"))
		require.NoError(t, db.GormDB.Create(&db.User{ID: backupAdminID, Username: "admin", Email: "admin@t", IsAdmin: true, IsActive: true}).Error)
		rec := apiCall{http.MethodPost, "/admin/backups/restore", `{"name":"` + good + `","confirm":"RESTORE"}`, handleVaultBackupsRestore, admin}.do(t)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "file-backed SQLite")
		rec = apiCall{http.MethodDelete, "/admin/backups/restore", "", handleVaultBackupsCancelRestore, admin}.do(t)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})
}

func TestCov2Core_BackupConfigAndVaultFailures(t *testing.T) {
	setupBackupAPI(t)
	admin := vaultAdminClaims()

	t.Run("settings that cannot be saved are a 500 and unaudited", func(t *testing.T) {
		cov2CoreFailDB(t, "create", &FeatureSetting{})
		cov2CoreFailDB(t, "update", &FeatureSetting{})
		rec := apiCall{http.MethodPut, "/admin/backups/config", `{"keep_last":7}`, handleVaultBackupsConfigPut, admin}.do(t)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Failed to save the backup settings")
		assert.Zero(t, identityAuditCount(t, "UPDATE_BACKUP_SETTINGS"))
	})

	t.Run("vault status failure is opaque", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		_, c, rec := newJSONRequestG(http.MethodGet, "/admin/vault", "")
		c.SetRequest(c.Request().WithContext(cancelled))
		mockClaimsContext(c, admin)
		require.NoError(t, handleVaultStatus(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Could not read the vault status")
		assert.NotContains(t, rec.Body.String(), "canceled")
	})

	t.Run("a migration that fails is audited as failed and leaves plaintext untouched", func(t *testing.T) {
		require.NoError(t, db.GormDB.Create(&db.Registry{Name: "r", URL: "r.example", Username: "u", Password: "plain-password"}).Error)
		key, err := vault.GenerateKey()
		require.NoError(t, err)
		v, err := vault.New(key)
		require.NoError(t, err)
		vault.Activate(v)
		t.Cleanup(func() { vault.Activate(nil) })
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		_, c, rec := newJSONRequestG(http.MethodPost, "/admin/vault/migrate", "{}")
		c.SetRequest(c.Request().WithContext(cancelled))
		mockClaimsContext(c, admin)
		require.NoError(t, handleVaultMigrate(c))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Encrypting the stored secrets failed")
		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "VAULT_MIGRATE").First(&audit).Error)
		assert.Equal(t, "Failed", audit.Status)
		var raw string
		require.NoError(t, db.GormDB.Raw("SELECT password FROM registries").Row().Scan(&raw))
		assert.False(t, vault.IsSealed(raw))
	})
}

// ---- restore-test worker ----

func TestCov2Core_RestoreTestWorkerLifecycle(t *testing.T) {
	w := newBackupVerifier()
	require.NotNil(t, w.now)
	require.NotNil(t, w.cfg)
	require.NotNil(t, w.locations)
	require.NotNil(t, w.verify)
	require.NotNil(t, w.record)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { runBackupRestoreTestWorker(ctx, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not stop when its context was cancelled")
	}
}

func TestCov2Core_RestoreTestBookkeepingFailuresAreNonFatal(t *testing.T) {
	t.Run("pruning old records fails after a good verification", func(t *testing.T) {
		f := newVerifierFixture(t)
		key := f.putBackup(backup.KindBackup, f.now.Add(-time.Hour))
		cov2CoreFailDB(t, "delete", &backup.BackupVerification{})
		require.True(t, f.w.tick(t.Context()), "the verification still counts")
		last := backup.LastVerification()
		require.NotNil(t, last)
		assert.Equal(t, key, last.BackupKey)
	})

	t.Run("a result that cannot be stored does not stop the attention item", func(t *testing.T) {
		setupBackupAPI(t)
		original := backupFailureAlert
		var alerts []string
		t.Cleanup(func() { backupFailureAlert = original })
		backupFailureAlert = func(d string) { alerts = append(alerts, d) }
		cov2CoreFailDB(t, "create", &backup.BackupVerification{})
		recordBackupVerification(&backup.VerifyReport{Key: "k", Result: backup.ResultFailed, Detail: "boom"}, time.Now())
		assert.Nil(t, backup.LastVerification(), "nothing was stored")
		assert.Len(t, alerts, 1, "the failure is still raised")
		assert.Equal(t, AttentionOpen, restoreTestItem(t).Status)
	})

	t.Run("an attention item that cannot be raised or closed is logged, not fatal", func(t *testing.T) {
		setupBackupAPI(t)
		original := backupFailureAlert
		var alerts []string
		t.Cleanup(func() { backupFailureAlert = original })
		backupFailureAlert = func(d string) { alerts = append(alerts, d) }
		cov2CoreFailDB(t, "create", &AttentionItem{})
		cov2CoreFailDB(t, "update", &AttentionItem{})
		recordBackupVerification(&backup.VerifyReport{Result: backup.ResultFailed, Detail: "no backups"}, time.Now())
		assert.Len(t, alerts, 1)
		recordBackupVerification(&backup.VerifyReport{Key: "k", Result: backup.ResultOK, DurationSeconds: 1}, time.Now().Add(time.Hour))
		assert.Equal(t, backup.ResultOK, backup.LastVerification().Result)
	})

	t.Run("the provider lookup returns empty when settings cannot be read", func(t *testing.T) {
		setupBackupAPI(t)
		require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Update("backup_provider", "s3").Error)
		assert.Equal(t, "s3", configuredBackupProvider())
		cov2CoreFailDB(t, "query", &db.Setting{})
		assert.Empty(t, configuredBackupProvider())
	})
}

func TestCov2Core_BeforeChangeWithNoLocation(t *testing.T) {
	setupBackupAPI(t)
	original := beforeChangeTargets
	t.Cleanup(func() { beforeChangeTargets = original })
	beforeChangeTargets = func(context.Context, backup.Config) ([]beforeChangeTarget, []string) { return nil, nil }
	_, err := takeBeforeChangeBackup(t.Context(), "nothing to write to")
	assert.EqualError(t, err, "no backup location is available")

	beforeChangeTargets = func(context.Context, backup.Config) ([]beforeChangeTarget, []string) {
		return nil, []string{"local directory: not writable"}
	}
	_, err = takeBeforeChangeBackup(t.Context(), "still nothing")
	assert.EqualError(t, err, "local directory: not writable")
}

// ---- secrets CLI ----

func TestCov2Core_SecretsCLIFlagAndDatabaseErrors(t *testing.T) {
	cliVaultEnv(t)
	for _, args := range [][]string{
		{"status", "--bogus"}, {"migrate", "--bogus"}, {"export-key", "--bogus"}, {"rotate", "--bogus"},
	} {
		_, _, err := runSecrets(t, args...)
		assert.Error(t, err, "%v", args)
	}

	t.Setenv("DB_PATH", ":memory:")
	for _, args := range [][]string{{"status"}, {"migrate"}, {"rotate", "--new-key-file", "k.key"}} {
		_, _, err := runSecrets(t, args...)
		require.Error(t, err, "%v", args)
		assert.Contains(t, err.Error(), "in-memory", "%v", args)
	}
}

func TestCov2Core_SecretsCLIProblemsAreReportedAndFail(t *testing.T) {
	dbPath, keyFile := cliVaultEnv(t)
	seedRegistry(t, dbPath)
	_, _, err := runSecrets(t, "migrate")
	require.NoError(t, err)
	keys, err := vault.ReadKeyFile(keyFile)
	require.NoError(t, err)
	current, err := vault.New(keys[0])
	require.NoError(t, err)

	setPassword := func(value string) {
		require.NoError(t, db.InitDB(dbPath))
		require.NoError(t, db.GormDB.Exec("UPDATE registries SET password = ?", value).Error)
		require.NoError(t, db.DB.Close())
	}

	t.Run("a value sealed with a key that is not in the ring", func(t *testing.T) {
		otherKey, err := vault.GenerateKey()
		require.NoError(t, err)
		other, err := vault.New(otherKey)
		require.NoError(t, err)
		sealed, err := other.Seal("x", "registries.password")
		require.NoError(t, err)
		setPassword(sealed)
		out, _, err := runSecrets(t, "status")
		assert.ErrorContains(t, err, "cannot be opened")
		assert.Contains(t, out, "not in the key ring")
		assert.NotContains(t, out, sealed)
	})

	t.Run("a value that was altered or moved between fields", func(t *testing.T) {
		sealed, err := current.Seal("x", "some.other.field")
		require.NoError(t, err)
		setPassword(sealed)
		out, _, err := runSecrets(t, "status")
		assert.ErrorContains(t, err, "cannot be opened")
		assert.Contains(t, out, "cannot be opened (altered, corrupt or moved between fields)")

		newKeyFile := filepath.Join(filepath.Dir(dbPath), "rotated.key")
		out, _, err = runSecrets(t, "rotate", "--new-key-file", newKeyFile)
		assert.ErrorContains(t, err, "could not be re-encrypted", "a rotation that left something unreadable must not report success")
		assert.Contains(t, out, "left untouched, cannot be opened")
	})
}

func TestCov2Core_SecretsRotateAndExportKeyEdges(t *testing.T) {
	dbPath, keyFile := cliVaultEnv(t)

	t.Run("rotating before any key exists", func(t *testing.T) {
		seedRegistry(t, dbPath)
		_, _, err := runSecrets(t, "rotate", "--new-key-file", filepath.Join(filepath.Dir(dbPath), "n.key"))
		assert.ErrorContains(t, err, "nothing to rotate")
	})

	_, _, err := runSecrets(t, "migrate")
	require.NoError(t, err)
	oldKeys, err := vault.ReadKeyFile(keyFile)
	require.NoError(t, err)

	t.Run("a new-key file that cannot be read is an error", func(t *testing.T) {
		bad := filepath.Join(filepath.Dir(dbPath), "garbage.key")
		require.NoError(t, os.WriteFile(bad, []byte("not a key\n"), 0o600))
		_, _, err := runSecrets(t, "rotate", "--new-key-file", bad)
		assert.Error(t, err)
	})

	t.Run("an old key cannot be passed off as the new one", func(t *testing.T) {
		first := filepath.Join(filepath.Dir(dbPath), "first.key")
		_, _, err := runSecrets(t, "rotate", "--new-key-file", first)
		require.NoError(t, err)
		// The ring is now [new, old]; asking to rotate to the OLD key must be refused.
		oldFile := filepath.Join(filepath.Dir(dbPath), "old.key")
		require.NoError(t, vault.WriteKeyFile(oldFile, [][]byte{oldKeys[0]}))
		_, _, err = runSecrets(t, "rotate", "--new-key-file", oldFile)
		assert.ErrorContains(t, err, "older key")
	})

	t.Run("re-running a rotation with the key that is already current resumes it", func(t *testing.T) {
		ring, err := vault.ReadKeyFile(keyFile)
		require.NoError(t, err)
		sameFile := filepath.Join(filepath.Dir(dbPath), "same.key")
		require.NoError(t, vault.WriteKeyFile(sameFile, [][]byte{ring[0]}))
		out, _, err := runSecrets(t, "rotate", "--new-key-file", sameFile)
		require.NoError(t, err)
		assert.Contains(t, out, "Re-encrypted 0 value(s)")
		assert.Contains(t, out, "already current")
	})

	t.Run("export-key --all prints every key in the ring", func(t *testing.T) {
		out, _, err := runSecrets(t, "export-key", "--all")
		require.NoError(t, err)
		assert.Equal(t, 2, len(strings.Fields(out)), "the new key and the old one")
		one, _, err := runSecrets(t, "export-key")
		require.NoError(t, err)
		assert.Equal(t, 1, len(strings.Fields(one)))
	})
}

func TestCov2Core_CLIPathHelpers(t *testing.T) {
	t.Setenv("DB_PATH", "  /data/custom.db ")
	assert.Equal(t, "/data/custom.db", cliDatabasePath())
	t.Setenv("DB_PATH", "")
	got := cliDatabasePath()
	assert.True(t, got == "lighthouse.db" || got == "/app/data/lighthouse.db", got)

	assert.Empty(t, masterKeyFilePath(""))
	assert.Empty(t, masterKeyFilePath(":memory:"))
	assert.Equal(t, filepath.Join("data", "master.key"), masterKeyFilePath(filepath.Join("data", "lh.db")))
	_ = stdinIsTerminal() // reads the real stdin mode; either answer is valid
}

// ---- vault bootstrap ----

func TestCov2Core_InitVault(t *testing.T) {
	clean := func(t *testing.T) string {
		t.Helper()
		t.Setenv("LIGHTHOUSE_MASTER_KEY", "")
		t.Setenv("LIGHTHOUSE_MASTER_KEY_PREVIOUS", "")
		t.Setenv("MASTER_KEY_FILE", "")
		vault.Activate(nil)
		t.Cleanup(func() { vault.Activate(nil) })
		return t.TempDir()
	}

	t.Run("an on-disk database gets a generated master key and encrypts legacy plaintext", func(t *testing.T) {
		dir := clean(t)
		path := filepath.Join(dir, "lh.db")
		require.NoError(t, db.InitDB(path))
		t.Cleanup(func() { _ = db.DB.Close() })
		require.NoError(t, db.GormDB.Create(&db.Registry{Name: "r", URL: "r.example", Username: "u", Password: "legacy-plaintext"}).Error)

		require.NoError(t, initVault(path))
		require.NotNil(t, vault.Active())
		_, err := os.Stat(filepath.Join(dir, "master.key"))
		require.NoError(t, err, "the key file is created beside the database")
		var raw string
		require.NoError(t, db.DB.QueryRow("SELECT password FROM registries").Scan(&raw))
		assert.True(t, vault.IsSealed(raw), "the plaintext was encrypted at start")
		assert.NotContains(t, raw, "legacy-plaintext")

		vault.Activate(nil)
		require.NoError(t, initVault(path), "a second start reuses the key")
		var again string
		require.NoError(t, db.DB.QueryRow("SELECT password FROM registries").Scan(&again))
		assert.Equal(t, raw, again, "the ciphertext is left alone")
	})

	t.Run("a damaged key file stops start-up instead of being replaced", func(t *testing.T) {
		dir := clean(t)
		path := filepath.Join(dir, "lh.db")
		require.NoError(t, db.InitDB(path))
		t.Cleanup(func() { _ = db.DB.Close() })
		keyFile := filepath.Join(dir, "master.key")
		require.NoError(t, os.WriteFile(keyFile, []byte("garbage\n"), 0o600))
		require.Error(t, initVault(path))
		assert.Nil(t, vault.Active())
		data, _ := os.ReadFile(keyFile)
		assert.Equal(t, "garbage\n", string(data), "never overwritten")
	})

	t.Run("an in-memory database may use a throwaway key", func(t *testing.T) {
		clean(t)
		require.NoError(t, db.InitDB(":memory:"))
		require.NoError(t, initVault(":memory:"))
		assert.NotNil(t, vault.Active())
	})

	t.Run("without any place to keep a key the vault stays off", func(t *testing.T) {
		clean(t)
		require.NoError(t, db.InitDB(":memory:"))
		require.NoError(t, initVault(""))
		assert.Nil(t, vault.Active(), "secrets stay readable rather than being sealed with a key that would be lost")
	})
}

// ---- restore CLI ----

func TestCov2Core_RestoreCLIOptionsAndFailures(t *testing.T) {
	dbPath, backupDir := restoreCLIEnv(t)
	key := seedBackup(t, dbPath, backupDir, nil)

	t.Run("--dir overrides the backup directory", func(t *testing.T) {
		t.Setenv("LIGHTHOUSE_BACKUP_DIR", filepath.Join(t.TempDir(), "empty"))
		out, err := runRestore(t, "latest", "--dry-run", "--dir", backupDir)
		require.NoError(t, err, out)
		assert.Contains(t, out, key)
		assert.Contains(t, out, "Dry run: nothing was changed")
	})

	t.Run("bucket, endpoint and region flags are accepted for an explicit provider", func(t *testing.T) {
		out, err := runRestore(t, "latest", "--dry-run", "--provider", "local", "--dir", backupDir, "--bucket", "b", "--endpoint", "e", "--region", "r")
		require.NoError(t, err, out)
		assert.Contains(t, out, key)
	})

	t.Run("a database file that is not a database stops the restore before anything is staged", func(t *testing.T) {
		garbage := filepath.Join(filepath.Dir(dbPath), "garbage.db")
		require.NoError(t, os.WriteFile(garbage, []byte("definitely not sqlite, just text that is long enough to look odd"), 0o600))
		t.Setenv("DB_PATH", garbage)
		t.Cleanup(func() { _ = db.InitDB(":memory:") })
		_, err := runRestore(t, "latest", "--dry-run")
		require.Error(t, err)
		staged, marker := stagedFiles(garbage)
		assert.False(t, staged || marker)
	})
}
