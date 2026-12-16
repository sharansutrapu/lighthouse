package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/backup"
	"lighthouse/db"
	"lighthouse/vault"
)

const (
	backupAdminID       = 1
	backupUserID        = 2
	backupDeactivatedID = 3
)

// setupBackupAPI opens an on-disk database (backups snapshot a real file),
// points the local backup directory into the test directory, and creates an
// administrator, an ordinary user and a deactivated administrator.
func setupBackupAPI(t *testing.T) (dataDir, backupDir string) {
	t.Helper()
	root := t.TempDir()
	dataDir = filepath.Join(root, "data")
	backupDir = filepath.Join(root, "backups")
	require.NoError(t, os.MkdirAll(dataDir, 0o755))
	require.NoError(t, db.InitDB(filepath.Join(dataDir, "lighthouse.db")))
	t.Cleanup(func() { _ = db.DB.Close() })
	t.Setenv("LIGHTHOUSE_BACKUP_DIR", backupDir)
	vault.Activate(nil)
	t.Cleanup(func() { vault.Activate(nil) })

	require.NoError(t, db.GormDB.Create(&db.User{ID: backupAdminID, Username: "admin", Email: "admin@t", IsAdmin: true, IsActive: true}).Error)
	require.NoError(t, db.GormDB.Create(&db.User{ID: backupUserID, Username: "user", Email: "user@t", IsActive: true}).Error)
	require.NoError(t, db.GormDB.Create(&db.User{ID: backupDeactivatedID, Username: "gone", Email: "gone@t", IsAdmin: true, IsActive: true}).Error)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", backupDeactivatedID).Update("is_active", false).Error)
	return dataDir, backupDir
}

type apiCall struct {
	method, target, body string
	handler              echo.HandlerFunc
	claims               *UserClaims
}

func (a apiCall) do(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	_, c, rec := newJSONRequestG(a.method, a.target, a.body)
	if a.claims != nil {
		mockClaimsContext(c, a.claims)
	}
	require.NoError(t, a.handler(c))
	return rec
}

func vaultAdminClaims() *UserClaims {
	return &UserClaims{ID: backupAdminID, Username: "admin", IsAdmin: true}
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	return out
}

func listBackupsAPI(t *testing.T) map[string]interface{} {
	t.Helper()
	rec := apiCall{http.MethodGet, "/admin/backups", "", handleVaultBackupsList, vaultAdminClaims()}.do(t)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return decode(t, rec)
}

func backupKeys(list map[string]interface{}) []string {
	var keys []string
	for _, b := range list["backups"].([]interface{}) {
		keys = append(keys, b.(map[string]interface{})["key"].(string))
	}
	return keys
}

func TestBackupAPI_EveryEndpointRequiresALiveAdministrator(t *testing.T) {
	setupBackupAPI(t)
	endpoints := []struct {
		name, method, target, body string
		handler                    echo.HandlerFunc
		adminStatus                int
	}{
		{"list", http.MethodGet, "/admin/backups", "", handleVaultBackupsList, http.StatusOK},
		{"run", http.MethodPost, "/admin/backups/run", "{}", handleVaultBackupsRun, http.StatusOK},
		{"verify", http.MethodPost, "/admin/backups/verify", "{}", handleVaultBackupsVerify, http.StatusOK},
		{"restore", http.MethodPost, "/admin/backups/restore", "{}", handleVaultBackupsRestore, http.StatusBadRequest},
		{"cancel restore", http.MethodDelete, "/admin/backups/restore", "", handleVaultBackupsCancelRestore, http.StatusNotFound},
		{"config get", http.MethodGet, "/admin/backups/config", "", handleVaultBackupsConfigGet, http.StatusOK},
		{"config put", http.MethodPut, "/admin/backups/config", "{}", handleVaultBackupsConfigPut, http.StatusOK},
		{"vault status", http.MethodGet, "/admin/vault", "", handleVaultStatus, http.StatusOK},
		{"vault migrate", http.MethodPost, "/admin/vault/migrate", "{}", handleVaultMigrate, http.StatusConflict},
	}
	callers := []struct {
		name   string
		claims *UserClaims
		want   int // 0 means the endpoint's own admin status
	}{
		{"no claims", nil, http.StatusUnauthorized},
		{"an ordinary user", &UserClaims{ID: backupUserID, Username: "user"}, http.StatusForbidden},
		{"a token that says admin for a user the database says is not", &UserClaims{ID: backupUserID, Username: "user", IsAdmin: true}, http.StatusForbidden},
		{"a deactivated administrator with a still-valid token", &UserClaims{ID: backupDeactivatedID, Username: "gone", IsAdmin: true}, http.StatusForbidden},
		{"a user that no longer exists", &UserClaims{ID: 9999, IsAdmin: true}, http.StatusForbidden},
		{"the administrator", vaultAdminClaims(), 0},
	}
	for _, ep := range endpoints {
		for _, caller := range callers {
			want := caller.want
			if want == 0 {
				want = ep.adminStatus
			}
			rec := apiCall{ep.method, ep.target, ep.body, ep.handler, caller.claims}.do(t)
			assert.Equal(t, want, rec.Code, "%s as %s: %s", ep.name, caller.name, rec.Body.String())
		}
	}
}

func TestBackupAPI_RunListVerifyRestoreCancel(t *testing.T) {
	dataDir, backupDir := setupBackupAPI(t)
	admin := vaultAdminClaims()

	list := listBackupsAPI(t)
	assert.Empty(t, list["backups"])
	assert.Equal(t, true, list["restore_supported"])
	assert.Equal(t, false, list["vault"].(map[string]interface{})["enabled"])
	assert.Nil(t, list["pending_restore"])
	assert.Nil(t, list["last_verification"])
	assert.Equal(t, backupDir, list["local_directory"])

	// Backup now.
	rec := apiCall{http.MethodPost, "/admin/backups/run", "{}", handleVaultBackupsRun, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	run := decode(t, rec)
	key := run["key"].(string)
	assert.Equal(t, backup.KindBackup, run["kind"])
	assert.Equal(t, false, run["encrypted"])
	tables := run["manifest"].(map[string]interface{})["tables"].(map[string]interface{})
	assert.EqualValues(t, 3, tables["users"], "the manifest lists the key-table row counts")
	_, err := os.Stat(filepath.Join(backupDir, key))
	require.NoError(t, err, "the backup is in the local directory")
	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "BACKUP_RUN").First(&audit).Error)
	assert.Equal(t, "Success", audit.Status)
	assert.Equal(t, "admin", audit.Username)

	list = listBackupsAPI(t)
	require.Equal(t, []string{key}, backupKeys(list))
	entry := list["backups"].([]interface{})[0].(map[string]interface{})
	assert.Equal(t, "primary", entry["store"])
	assert.Equal(t, "backup", entry["kind"])
	assert.Nil(t, entry["verification"])

	// Restore test of the newest backup.
	rec = apiCall{http.MethodPost, "/admin/backups/verify", "{}", handleVaultBackupsVerify, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rep := decode(t, rec)
	assert.Equal(t, "ok", rep["result"], rep["detail"])
	assert.Equal(t, key, rep["key"])
	list = listBackupsAPI(t)
	verification := list["backups"].([]interface{})[0].(map[string]interface{})["verification"].(map[string]interface{})
	assert.Equal(t, "ok", verification["result"])
	assert.NotNil(t, verification["duration_seconds"])
	assert.NotNil(t, list["last_verification"])

	// A dry run changes nothing.
	body := `{"name":"` + key + `","dry_run":true}`
	rec = apiCall{http.MethodPost, "/admin/backups/restore", body, handleVaultBackupsRestore, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	dry := decode(t, rec)
	assert.Equal(t, true, dry["dry_run"])
	assert.Equal(t, false, dry["staged"])
	_, err = os.Stat(filepath.Join(dataDir, "lighthouse.db.restore-pending"))
	assert.True(t, os.IsNotExist(err))

	// A real restore needs the confirmation word.
	rec = apiCall{http.MethodPost, "/admin/backups/restore", `{"name":"` + key + `"}`, handleVaultBackupsRestore, admin}.do(t)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "RESTORE")
	rec = apiCall{http.MethodPost, "/admin/backups/restore", `{"name":"` + key + `","confirm":"restore"}`, handleVaultBackupsRestore, admin}.do(t)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "the confirmation is exact")

	rec = apiCall{http.MethodPost, "/admin/backups/restore", `{"name":"` + key + `","confirm":"RESTORE"}`, handleVaultBackupsRestore, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	staged := decode(t, rec)
	assert.Equal(t, true, staged["staged"])
	safetyKey := staged["safety_key"].(string)
	entryInfo, ok := backup.ParseObjectName(safetyKey)
	require.True(t, ok)
	assert.Equal(t, backup.KindPreRestore, entryInfo.Kind)
	_, err = os.Stat(filepath.Join(backupDir, safetyKey))
	require.NoError(t, err, "the safety backup of the current database exists before anything is replaced")
	for _, name := range []string{"lighthouse.db.restore-pending", "lighthouse.db.restore-pending.json"} {
		_, err := os.Stat(filepath.Join(dataDir, name))
		require.NoError(t, err, name)
	}
	list = listBackupsAPI(t)
	require.NotNil(t, list["pending_restore"])
	assert.Equal(t, key, list["pending_restore"].(map[string]interface{})["backup_key"])
	assert.Contains(t, backupKeys(list), safetyKey, "safety copies are listed too")

	// Cancel it.
	rec = apiCall{http.MethodDelete, "/admin/backups/restore", "", handleVaultBackupsCancelRestore, admin}.do(t)
	assert.Equal(t, http.StatusNoContent, rec.Code)
	assert.Nil(t, listBackupsAPI(t)["pending_restore"])
	rec = apiCall{http.MethodDelete, "/admin/backups/restore", "", handleVaultBackupsCancelRestore, admin}.do(t)
	assert.Equal(t, http.StatusNotFound, rec.Code)

	for _, action := range []string{"BACKUP_VERIFY", "BACKUP_RESTORE_DRYRUN", "BACKUP_RESTORE_STAGE", "BACKUP_RESTORE_CANCEL"} {
		var n int64
		require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("action = ? AND status = ?", action, "Success").Count(&n).Error)
		assert.EqualValues(t, 1, n, "%s is audited", action)
	}
}

func TestBackupAPI_HostileNamesAndBodiesAreRejected(t *testing.T) {
	setupBackupAPI(t)
	admin := vaultAdminClaims()
	rec := apiCall{http.MethodPost, "/admin/backups/run", "{}", handleVaultBackupsRun, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code)

	for _, name := range []string{
		"../../etc/passwd", `..\..\windows\win.ini`, "/etc/passwd", "lighthouse_backup_20260101T000000.000Z.tar.gz/../../x",
		"lighthouse_backup_20260101T000000.000Z.tar.gz\x00.sh", strings.Repeat("a", 300), "lighthouse.db", "latest",
		"lighthouse_backup_20260101T000000.000Z.tar.gz.enc.bak",
	} {
		for _, ep := range []struct {
			target  string
			handler echo.HandlerFunc
		}{{"/admin/backups/verify", handleVaultBackupsVerify}, {"/admin/backups/restore", handleVaultBackupsRestore}} {
			b, _ := json.Marshal(map[string]interface{}{"name": name, "confirm": "RESTORE"})
			rec := apiCall{http.MethodPost, ep.target, string(b), ep.handler, admin}.do(t)
			assert.Equal(t, http.StatusBadRequest, rec.Code, "%s with name %q: %s", ep.target, name, rec.Body.String())
		}
	}

	b, _ := json.Marshal(map[string]interface{}{"name": "lighthouse_backup_20200101T000000.000Z.tar.gz", "confirm": "RESTORE"})
	rec = apiCall{http.MethodPost, "/admin/backups/restore", string(b), handleVaultBackupsRestore, admin}.do(t)
	assert.Equal(t, http.StatusNotFound, rec.Code, "a well-formed name that is not in the store")

	b, _ = json.Marshal(map[string]interface{}{"store": "s3://attacker", "name": ""})
	rec = apiCall{http.MethodPost, "/admin/backups/verify", string(b), handleVaultBackupsVerify, admin}.do(t)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "only the primary and local locations exist")

	for _, ep := range []struct {
		target  string
		handler echo.HandlerFunc
	}{{"/admin/backups/verify", handleVaultBackupsVerify}, {"/admin/backups/restore", handleVaultBackupsRestore}, {"/admin/backups/config", handleVaultBackupsConfigPut}} {
		rec := apiCall{http.MethodPost, ep.target, "{not json", ep.handler, admin}.do(t)
		assert.Equal(t, http.StatusBadRequest, rec.Code, ep.target)
	}

	assert.Equal(t, 1, len(backupKeys(listBackupsAPI(t))), "none of that created or deleted a backup")
}

func TestBackupAPI_VerifyFailureIsRecordedAndRaisesTheAttentionItem(t *testing.T) {
	_, backupDir := setupBackupAPI(t)
	admin := vaultAdminClaims()
	var alerted []string
	original := backupFailureAlert
	t.Cleanup(func() { backupFailureAlert = original })
	backupFailureAlert = func(details string) { alerted = append(alerted, details) }

	rec := apiCall{http.MethodPost, "/admin/backups/run", "{}", handleVaultBackupsRun, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code)
	key := decode(t, rec)["key"].(string)

	// Damage the stored backup.
	path := filepath.Join(backupDir, key)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	data[len(data)/2] ^= 0xff
	require.NoError(t, os.WriteFile(path, data, 0o600))

	rec = apiCall{http.MethodPost, "/admin/backups/verify", `{"name":"` + key + `"}`, handleVaultBackupsVerify, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code, "a failed restore test is a result, not a server error")
	assert.Equal(t, "failed", decode(t, rec)["result"])

	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", attentionKeyRestoreTest).First(&item).Error)
	assert.Equal(t, AttentionOpen, item.Status)
	assert.Equal(t, AttentionHigh, item.Severity)
	assert.Equal(t, "backup", item.Source)
	assert.Contains(t, item.ActionsJSON, "/admin/backups")
	require.Len(t, alerted, 1)
	assert.Contains(t, alerted[0], "failed its restore test")

	list := listBackupsAPI(t)
	verification := list["backups"].([]interface{})[0].(map[string]interface{})["verification"].(map[string]interface{})
	assert.Equal(t, "failed", verification["result"])

	// A second failure within a day does not alert again, but the item stays open.
	rec = apiCall{http.MethodPost, "/admin/backups/verify", `{"name":"` + key + `"}`, handleVaultBackupsVerify, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Len(t, alerted, 1)

	// Repair the backup and test again: the item closes.
	data[len(data)/2] ^= 0xff
	require.NoError(t, os.WriteFile(path, data, 0o600))
	rec = apiCall{http.MethodPost, "/admin/backups/verify", `{"name":"` + key + `"}`, handleVaultBackupsVerify, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "ok", decode(t, rec)["result"])
	require.NoError(t, db.GormDB.Where("item_key = ?", attentionKeyRestoreTest).First(&item).Error)
	assert.Equal(t, AttentionResolved, item.Status)
}

func TestBackupAPI_VerifyWithNoBackupsIsNotFound(t *testing.T) {
	setupBackupAPI(t)
	rec := apiCall{http.MethodPost, "/admin/backups/verify", "{}", handleVaultBackupsVerify, vaultAdminClaims()}.do(t)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Contains(t, rec.Body.String(), "no backup")
}

func TestBackupAPI_ConfigValidationAndPersistence(t *testing.T) {
	setupBackupAPI(t)
	admin := vaultAdminClaims()

	rec := apiCall{http.MethodGet, "/admin/backups/config", "", handleVaultBackupsConfigGet, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code)
	cfg := decode(t, rec)["config"].(map[string]interface{})
	assert.EqualValues(t, 30, cfg["keep_last"])
	assert.Equal(t, false, cfg["encrypt"], "encryption is an explicit choice")
	assert.Equal(t, true, cfg["verify_enabled"])
	assert.EqualValues(t, 168, cfg["verify_interval_hours"])

	for _, bad := range []string{
		`{"keep_last":-1}`, `{"keep_last":100000}`, `{"keep_daily":99999}`, `{"keep_weekly":-5}`, `{"keep_monthly":1000}`,
		`{"prechange_keep":0}`, `{"verify_interval_hours":0}`, `{"verify_interval_hours":99999}`, `{"before_change_debounce_minutes":-1}`,
		`{"keep_last":"many"}`,
	} {
		rec := apiCall{http.MethodPut, "/admin/backups/config", bad, handleVaultBackupsConfigPut, admin}.do(t)
		assert.Equal(t, http.StatusBadRequest, rec.Code, bad)
	}
	assert.Equal(t, 30, backupV2Config().Retention.KeepLast, "nothing invalid was saved")

	rec = apiCall{http.MethodPut, "/admin/backups/config", `{"keep_last":7,"keep_daily":7,"keep_weekly":4,"keep_monthly":12,"verify_interval_hours":24,"verify_enabled":false,"prechange_keep":3}`, handleVaultBackupsConfigPut, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got := backupV2Config()
	assert.Equal(t, backup.Policy{KeepLast: 7, KeepDaily: 7, KeepWeekly: 4, KeepMonthly: 12}, got.Retention)
	assert.Equal(t, 3, got.PreChangeKeep)
	assert.False(t, got.VerifyEnabled)
	assert.Equal(t, "24h0m0s", got.VerifyInterval.String())

	rec = apiCall{http.MethodPut, "/admin/backups/config", `{"keep_last":5}`, handleVaultBackupsConfigPut, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, 7, backupV2Config().Retention.KeepDaily, "a partial update keeps the other settings")
	assert.Equal(t, 5, backupV2Config().Retention.KeepLast)

	var n int64
	require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("action = ?", "UPDATE_BACKUP_SETTINGS").Count(&n).Error)
	assert.EqualValues(t, 2, n)
}

func TestBackupAPI_EncryptionNeedsAKeyAndProducesEncryptedBackups(t *testing.T) {
	_, backupDir := setupBackupAPI(t)
	admin := vaultAdminClaims()

	rec := apiCall{http.MethodPut, "/admin/backups/config", `{"encrypt":true}`, handleVaultBackupsConfigPut, admin}.do(t)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "without a master key encryption cannot be switched on")
	assert.False(t, backupV2Config().Encrypt)

	key, err := vault.GenerateKey()
	require.NoError(t, err)
	v, err := vault.New(key)
	require.NoError(t, err)
	vault.Activate(v)

	rec = apiCall{http.MethodPut, "/admin/backups/config", `{"encrypt":true}`, handleVaultBackupsConfigPut, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, v.KeyID(), decode(t, rec)["vault"].(map[string]interface{})["key_id"])
	assert.NotContains(t, rec.Body.String(), vault.EncodeKey(key), "the key itself is never returned")

	rec = apiCall{http.MethodPost, "/admin/backups/run", "{}", handleVaultBackupsRun, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	run := decode(t, rec)
	assert.True(t, strings.HasSuffix(run["key"].(string), ".tar.gz.enc"))
	assert.Equal(t, true, run["encrypted"])
	raw, err := os.ReadFile(filepath.Join(backupDir, run["key"].(string)))
	require.NoError(t, err)
	assert.True(t, vault.HasStreamMagic(raw))

	rec = apiCall{http.MethodPost, "/admin/backups/verify", "{}", handleVaultBackupsVerify, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code)
	rep := decode(t, rec)
	assert.Equal(t, "ok", rep["result"], rep["detail"])
	assert.Equal(t, true, rep["encrypted"])

	// Lose the key: the encrypted backup cannot be tested, and says why.
	vault.Activate(nil)
	rec = apiCall{http.MethodPost, "/admin/backups/verify", "{}", handleVaultBackupsVerify, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code)
	rep = decode(t, rec)
	assert.Equal(t, "failed", rep["result"])
	assert.Contains(t, rep["detail"], "no master key")

	rec = apiCall{http.MethodPost, "/admin/backups/run", "{}", handleVaultBackupsRun, admin}.do(t)
	assert.Equal(t, http.StatusInternalServerError, rec.Code, "with encryption on and no key a backup fails loudly instead of silently going out in the clear")
	assert.Contains(t, rec.Body.String(), "no master key")
}

func TestBackupAPI_ProviderProblemsAreReportedWithoutLeakingCredentials(t *testing.T) {
	_, backupDir := setupBackupAPI(t)
	admin := vaultAdminClaims()
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(map[string]interface{}{
		"backup_provider": "ftp", "backup_bucket": "bkt", "backup_auth1": "AKIA-SECRET-ACCESS-KEY", "backup_auth2": "super-secret-key-material",
	}).Error)

	rec := apiCall{http.MethodGet, "/admin/backups", "", handleVaultBackupsList, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code)
	list := decode(t, rec)
	assert.NotEmpty(t, list["problems"])
	assert.Contains(t, rec.Body.String(), "unknown backup provider")
	for _, secret := range []string{"AKIA-SECRET-ACCESS-KEY", "super-secret-key-material"} {
		assert.NotContains(t, rec.Body.String(), secret)
	}
	locations := list["locations"].([]interface{})
	require.Len(t, locations, 1)
	assert.Equal(t, "local", locations[0].(map[string]interface{})["id"], "the local directory is still shown")
	assert.Equal(t, "ftp", list["provider"])

	rec = apiCall{http.MethodPost, "/admin/backups/run", "{}", handleVaultBackupsRun, admin}.do(t)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.NotContains(t, rec.Body.String(), "AKIA-SECRET-ACCESS-KEY")
	entries, _ := os.ReadDir(backupDir)
	assert.Empty(t, entries, "no backup went anywhere")
}

func TestBackupAPI_ResponsesNeverContainStoredSecrets(t *testing.T) {
	setupBackupAPI(t)
	admin := vaultAdminClaims()
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(map[string]interface{}{
		"backup_provider": "local", "smtp_pass": "smtp-secret-aaa", "google_client_secret": "google-secret-bbb", "backup_auth2": "cloud-secret-ccc",
	}).Error)
	for _, call := range []apiCall{
		{http.MethodGet, "/admin/backups", "", handleVaultBackupsList, admin},
		{http.MethodGet, "/admin/backups/config", "", handleVaultBackupsConfigGet, admin},
		{http.MethodGet, "/admin/vault", "", handleVaultStatus, admin},
		{http.MethodPost, "/admin/backups/run", "{}", handleVaultBackupsRun, admin},
	} {
		rec := call.do(t)
		for _, secret := range []string{"smtp-secret-aaa", "google-secret-bbb", "cloud-secret-ccc"} {
			assert.NotContains(t, rec.Body.String(), secret, call.target)
		}
	}
}

func TestBackupAPI_ConcurrentOperationsAreRejectedNotQueued(t *testing.T) {
	setupBackupAPI(t)
	admin := vaultAdminClaims()
	// Hold the same lock a running backup holds by starting one that blocks.
	store := backup.NewMemoryProvider()
	entered, release := make(chan struct{}), make(chan struct{})
	store.OnUpload = func(string) {
		close(entered)
		<-release
	}
	done := make(chan error, 1)
	go func() {
		_, err := backup.Run(t.Context(), backup.RunOptions{Store: store})
		done <- err
	}()
	<-entered

	rec := apiCall{http.MethodPost, "/admin/backups/run", "{}", handleVaultBackupsRun, admin}.do(t)
	assert.Equal(t, http.StatusConflict, rec.Code)
	close(release)
	require.NoError(t, <-done)
	rec = apiCall{http.MethodPost, "/admin/backups/run", "{}", handleVaultBackupsRun, admin}.do(t)
	assert.Equal(t, http.StatusOK, rec.Code, "and it works again once the first one is done")
}

func TestVaultAPI_StatusAndMigrate(t *testing.T) {
	setupBackupAPI(t)
	admin := vaultAdminClaims()
	require.NoError(t, db.GormDB.Create(&db.Registry{Name: "hub", URL: "registry.example", Password: "plain-registry-secret"}).Error)

	rec := apiCall{http.MethodGet, "/admin/vault", "", handleVaultStatus, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code)
	body := decode(t, rec)
	assert.Equal(t, false, body["vault"].(map[string]interface{})["enabled"])
	assert.EqualValues(t, 1, body["status"].(map[string]interface{})["plain"])
	assert.NotContains(t, rec.Body.String(), "plain-registry-secret")

	rec = apiCall{http.MethodPost, "/admin/vault/migrate", "{}", handleVaultMigrate, admin}.do(t)
	assert.Equal(t, http.StatusConflict, rec.Code, "nothing can be encrypted without a key")

	key, _ := vault.GenerateKey()
	v, _ := vault.New(key)
	vault.Activate(v)
	rec = apiCall{http.MethodPost, "/admin/vault/migrate", "{}", handleVaultMigrate, admin}.do(t)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.EqualValues(t, 1, decode(t, rec)["sealed"])

	rec = apiCall{http.MethodGet, "/admin/vault", "", handleVaultStatus, admin}.do(t)
	body = decode(t, rec)
	status := body["status"].(map[string]interface{})
	assert.EqualValues(t, 1, status["sealed"])
	assert.EqualValues(t, 0, status["plain"])
	assert.Equal(t, v.KeyID(), body["vault"].(map[string]interface{})["key_id"])
	assert.NotContains(t, rec.Body.String(), vault.EncodeKey(key))

	var raw string
	require.NoError(t, db.GormDB.Raw("SELECT password FROM registries").Row().Scan(&raw))
	assert.True(t, vault.IsSealed(raw))
}

func TestBackupRoutes_AreMountedOnTheAuthenticatedGroup(t *testing.T) {
	e := echo.New()
	registerBackupRoutes(e.Group("/api"), nil)
	routes := map[string]bool{}
	for _, r := range e.Routes() {
		routes[r.Method+" "+r.Path] = true
	}
	for _, want := range []string{
		"GET /api/admin/backups", "POST /api/admin/backups/run", "POST /api/admin/backups/verify", "POST /api/admin/backups/restore",
		"DELETE /api/admin/backups/restore", "GET /api/admin/backups/config", "PUT /api/admin/backups/config",
		"GET /api/admin/vault", "POST /api/admin/vault/migrate",
	} {
		assert.True(t, routes[want], want)
	}
}

func TestBackupSafeError_StripsCredentialsPathsAndQueries(t *testing.T) {
	err := errors.New(`Get "https://user:pa55w0rd@s3.example.com/private-bucket/lighthouse_backup_x.tar.gz?X-Amz-Signature=abc123&X-Amz-Credential=AKIAXXXX": dial tcp 10.0.0.1:443: i/o timeout`)
	msg := backupSafeError(err)
	for _, leak := range []string{"pa55w0rd", "user:", "private-bucket", "lighthouse_backup_x", "abc123", "AKIAXXXX", "X-Amz"} {
		assert.NotContains(t, msg, leak)
	}
	assert.Contains(t, msg, "https://s3.example.com")
	assert.Contains(t, msg, "i/o timeout")

	assert.Equal(t, "", backupSafeError(nil))
	long := backupSafeError(errors.New(strings.Repeat("x", 2000)))
	assert.LessOrEqual(t, len(long), 410)
	assert.NotContains(t, backupSafeError(errors.New("line one\nline two\x00")), "\n")
}
