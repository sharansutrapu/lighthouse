package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

func covOpenMem(t *testing.T) {
	t.Helper()
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_DSN", "")
	require.NoError(t, InitDB(":memory:"))
	t.Cleanup(func() { SetCipher(nil) })
}

func covOpenFile(t *testing.T, path string) {
	t.Helper()
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_DSN", "")
	require.NoError(t, InitDB(path))
	t.Cleanup(func() {
		SetCipher(nil)
		if DB != nil {
			_ = DB.Close()
		}
	})
}

func covCaptureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
}

func covRuleByName(t *testing.T, name string) AlertRule {
	t.Helper()
	var r AlertRule
	require.NoError(t, GormDB.Where("name = ?", name).First(&r).Error)
	return r
}

func TestCovInitDB_SeedingIsIdempotentAndPreservesUserChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lh.db")
	covOpenFile(t, path)

	var rules, roles, settings int64
	GormDB.Model(&AlertRule{}).Count(&rules)
	GormDB.Model(&RoleTemplate{}).Count(&roles)
	GormDB.Model(&Setting{}).Count(&settings)
	require.Greater(t, rules, int64(15))
	assert.Equal(t, int64(2), roles)
	assert.Equal(t, int64(1), settings)

	// Operator customisations must survive a restart.
	require.NoError(t, GormDB.Model(&AlertRule{}).Where("name = ?", "OOM Killed").Updates(map[string]interface{}{"enabled": false, "cooldown_seconds": 999}).Error)
	require.NoError(t, GormDB.Model(&AlertRule{}).Where("name = ?", "Container High CPU").Update("enabled", true).Error)
	require.NoError(t, GormDB.Model(&Setting{}).Where("id = 1").Update("metrics_retention_days", 7).Error)
	require.NoError(t, GormDB.Model(&RoleTemplate{}).Where("name = ?", "Full Admin").Update("allowed_containers", "web.*").Error)
	require.NoError(t, DB.Close())

	for i := 0; i < 2; i++ {
		covOpenFile(t, path)
		var r2, ro2, s2 int64
		GormDB.Model(&AlertRule{}).Count(&r2)
		GormDB.Model(&RoleTemplate{}).Count(&ro2)
		GormDB.Model(&Setting{}).Count(&s2)
		assert.Equal(t, []int64{rules, roles, settings}, []int64{r2, ro2, s2}, "re-running InitDB must not duplicate seed rows")

		oom := covRuleByName(t, "OOM Killed")
		assert.False(t, oom.Enabled)
		assert.Equal(t, 999, oom.CooldownSeconds)
		assert.True(t, covRuleByName(t, "Container High CPU").Enabled)
		var s Setting
		require.NoError(t, GormDB.First(&s, 1).Error)
		assert.Equal(t, 7, s.MetricsRetentionDays)
		var admin, observer RoleTemplate
		require.NoError(t, GormDB.Where("name = ?", "Full Admin").First(&admin).Error)
		require.NoError(t, GormDB.Where("name = ?", "Read-Only Observer").First(&observer).Error)
		assert.Equal(t, "web.*", admin.AllowedContainers)
		assert.False(t, admin.IsRestrictedAccess)
		assert.False(t, observer.IsRestrictedAccess)
		assert.True(t, admin.CanDelete && admin.CanShell)
		assert.False(t, observer.CanStart)
		require.NoError(t, DB.Close())
	}
}

func TestCovSeedDefaults_Hotfixes(t *testing.T) {
	covOpenMem(t)
	require.NoError(t, GormDB.Model(&AlertRule{}).Where("name = ?", "High Vulnerability Detected").Update("event_types", "vulnerability_high").Error)
	require.NoError(t, GormDB.Model(&AlertRule{}).Where("name = ?", "Container Restart Loop").Updates(map[string]interface{}{"event_types": "restart", "cooldown_seconds": 300}).Error)
	require.NoError(t, GormDB.Model(&AlertRule{}).Where("name = ?", "Container High Memory").Updates(map[string]interface{}{"metric_mem_threshold": 85, "metric_mem_unit": ""}).Error)
	seedDefaults()
	assert.Equal(t, "vulnerability_found", covRuleByName(t, "High Vulnerability Detected").EventTypes)
	loop := covRuleByName(t, "Container Restart Loop")
	assert.Equal(t, "die", loop.EventTypes)
	assert.Equal(t, 60, loop.CooldownSeconds)
	mem := covRuleByName(t, "Container High Memory")
	assert.EqualValues(t, 1024, mem.MetricMemThreshold)
	assert.Equal(t, MemUnitMB, mem.MetricMemUnit, "the unit migration runs after the threshold hotfix")

	// A threshold an operator chose themselves is left alone.
	require.NoError(t, GormDB.Model(&AlertRule{}).Where("name = ?", "Container High Memory").Update("metric_mem_threshold", 2048).Error)
	seedDefaults()
	assert.EqualValues(t, 2048, covRuleByName(t, "Container High Memory").MetricMemThreshold)
}

func TestCovSeedDefaults_FailuresAreLoggedNotFatal(t *testing.T) {
	covOpenMem(t)
	buf := covCaptureLog(t)

	require.NoError(t, GormDB.Exec("DELETE FROM settings").Error)
	require.NoError(t, GormDB.Exec(`CREATE TRIGGER cov_no_settings BEFORE INSERT ON settings BEGIN SELECT RAISE(ABORT, 'no settings'); END`).Error)
	require.NoError(t, GormDB.Exec("DELETE FROM role_templates").Error)
	require.NoError(t, GormDB.Exec(`CREATE TRIGGER cov_no_roles BEFORE INSERT ON role_templates BEGIN SELECT RAISE(ABORT, 'no roles'); END`).Error)
	require.NoError(t, GormDB.Exec("DELETE FROM alert_rules WHERE name = 'OOM Killed'").Error)
	require.NoError(t, GormDB.Exec(`CREATE TRIGGER cov_no_rules BEFORE INSERT ON alert_rules BEGIN SELECT RAISE(ABORT, 'no rules'); END`).Error)
	seedDefaults()
	out := buf.String()
	assert.Contains(t, out, "could not seed the default settings")
	assert.Contains(t, out, `could not seed role template "Full Admin"`)
	assert.Contains(t, out, `could not seed alert rule "OOM Killed"`)

	buf.Reset()
	require.NoError(t, GormDB.Exec("DROP TABLE role_templates").Error)
	seedDefaults()
	assert.Contains(t, buf.String(), `could not look up role template "Full Admin"`)
}

func TestCovMigrateAlertRules_Failures(t *testing.T) {
	covOpenMem(t)
	buf := covCaptureLog(t)
	require.NoError(t, GormDB.Model(&AlertRule{}).Where("name = ?", "OOM Killed").Update("metric_mem_unit", "").Error)
	require.NoError(t, GormDB.Exec(`CREATE TRIGGER cov_no_unit BEFORE UPDATE OF metric_mem_unit ON alert_rules BEGIN SELECT RAISE(ABORT, 'frozen'); END`).Error)
	migrateAlertRules()
	assert.Contains(t, buf.String(), "unit migration")

	buf.Reset()
	require.NoError(t, GormDB.Exec("DROP TABLE alert_histories").Error)
	require.NoError(t, GormDB.Exec("DROP TABLE alert_rules").Error)
	migrateAlertRules()
	assert.Contains(t, buf.String(), "alert rule unit migration")
}

func TestCovScrubLegacyNodeCredentials(t *testing.T) {
	covOpenMem(t)
	buf := covCaptureLog(t)
	scrubLegacyNodeCredentials() // no legacy column: no-op
	assert.Empty(t, buf.String())

	require.NoError(t, GormDB.Exec("ALTER TABLE nodes ADD COLUMN token text").Error)
	require.NoError(t, GormDB.Exec("INSERT INTO nodes (name, token) VALUES ('a', 'secret-a'), ('b', ''), ('c', NULL)").Error)
	scrubLegacyNodeCredentials()
	var leftover int64
	GormDB.Raw("SELECT COUNT(*) FROM nodes WHERE token IS NOT NULL AND token <> ''").Scan(&leftover)
	assert.Zero(t, leftover)

	require.NoError(t, GormDB.Exec("UPDATE nodes SET token = 'again'").Error)
	require.NoError(t, GormDB.Exec(`CREATE TRIGGER cov_keep_token BEFORE UPDATE ON nodes BEGIN SELECT RAISE(ABORT, 'frozen'); END`).Error)
	scrubLegacyNodeCredentials()
	assert.Contains(t, buf.String(), "could not clear legacy node tokens")
}

func TestCovInitDB_PostgresUnreachableAndBadFile(t *testing.T) {
	t.Setenv("DB_TYPE", "postgres")
	t.Setenv("DB_DSN", "host=127.0.0.1 port=1 user=x password=x dbname=x sslmode=disable connect_timeout=1")
	require.Error(t, InitDB(""))

	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_DSN", "")
	err := InitDB(t.TempDir()) // a directory is not a database file
	require.Error(t, err)
	assert.Contains(t, err.Error(), "opening the database file")

	require.NoError(t, InitDB(":memory:")) // leave a usable DB for later tests
}

func TestCovPrepareSQLiteFile(t *testing.T) {
	dir := t.TempDir()
	assert.NoError(t, prepareSQLiteFile(":memory:"))
	assert.NoError(t, prepareSQLiteFile(""))
	assert.NoError(t, prepareSQLiteFile("file::memory:?mode=memory&cache=shared"))

	missing := filepath.Join(dir, "no-such-dir", "x.db")
	assert.NoError(t, prepareSQLiteFile(missing), "missing directory is left for the driver to report")
	_, err := os.Stat(missing)
	assert.True(t, os.IsNotExist(err))

	ro := filepath.Join(dir, "ro.db")
	assert.NoError(t, prepareSQLiteFile("file:"+ro+"?mode=ro"))
	_, err = os.Stat(ro)
	assert.True(t, os.IsNotExist(err), "read-only DSNs must not create the file")

	p := filepath.Join(dir, "new.db")
	require.NoError(t, prepareSQLiteFile("file:"+p+"?_pragma=busy_timeout(1000)"))
	_, err = os.Stat(p)
	require.NoError(t, err)

	if runtime.GOOS != "windows" {
		require.NoError(t, os.Chmod(p, 0o644))
		require.NoError(t, prepareSQLiteFile(p))
		st, _ := os.Stat(p)
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm(), "group/world access must be removed")
		assert.Equal(t, os.FileMode(0o600), func() os.FileMode {
			fresh := filepath.Join(dir, "fresh.db")
			_ = prepareSQLiteFile(fresh)
			s, _ := os.Stat(fresh)
			return s.Mode().Perm()
		}())
	}
	assert.Error(t, prepareSQLiteFile(dir), "a directory cannot be opened as a database file")
}

func TestCovConnectionInfo(t *testing.T) {
	prevFile, prevPG := SQLitePath(), IsPostgres()
	t.Cleanup(func() {
		sqliteFile.Store(prevFile)
		usingPG.Store(prevPG)
	})
	tests := map[string]string{
		"":                                    "",
		"  ":                                  "",
		":memory:":                            "",
		"file::memory:?cache=shared":          "",
		"file:foo?mode=memory&cache=shared":   "",
		"/data/lh.db":                         "/data/lh.db",
		" /data/lh.db ":                       "/data/lh.db",
		"file:/data/lh.db?_pragma=x(1)":       "/data/lh.db",
		"file:lh.db":                          "lh.db",
		"lh.db?cache=shared":                  "lh.db",
		"file::memory:":                       "",
		"file:?_pragma=busy_timeout(5)":       "",
		"C:\\data\\lh.db":                     "C:\\data\\lh.db",
		"file:relative/path.db?mode=rwc&x=1":  "relative/path.db",
		"file::memory:?mode=ro":               "",
		"file:memdb1?mode=memory&cache=share": "",
	}
	for dsn, want := range tests {
		if got := sqliteFilePath(dsn); got != want {
			t.Errorf("sqliteFilePath(%q) = %q, want %q", dsn, got, want)
		}
	}
	recordConnection("sqlite", "file:/x/y.db?mode=rwc")
	assert.Equal(t, "/x/y.db", SQLitePath())
	assert.False(t, IsPostgres())
	recordConnection("postgres", "host=db")
	assert.Equal(t, "", SQLitePath())
	assert.True(t, IsPostgres())
	recordConnection("sqlite", ":memory:")
	assert.Equal(t, "", SQLitePath())
	assert.False(t, IsPostgres())
}

func TestCovRegisterModelsAreMigrated(t *testing.T) {
	type CovExtra struct {
		ID   uint   `gorm:"primaryKey"`
		Name string `gorm:"uniqueIndex"`
	}
	extraModelsMu.Lock()
	saved := extraModels
	extraModelsMu.Unlock()
	t.Cleanup(func() {
		extraModelsMu.Lock()
		extraModels = saved
		extraModelsMu.Unlock()
	})
	RegisterModels(&CovExtra{})
	assert.Contains(t, registeredModels(), interface{}(&CovExtra{}))
	covOpenMem(t)
	assert.True(t, GormDB.Migrator().HasTable("cov_extras"))
	require.NoError(t, GormDB.Create(&CovExtra{Name: "x"}).Error)
	assert.Error(t, GormDB.Create(&CovExtra{Name: "x"}).Error, "unique index of a registered model is created")

	// The returned slice is a copy.
	got := registeredModels()
	got[len(got)-1] = nil
	assert.NotNil(t, registeredModels()[len(registeredModels())-1])
}

func TestCovProtectedColumns_RegisteredModelsAndManualColumns(t *testing.T) {
	type CovSecretModel struct {
		ID    uint   `gorm:"primaryKey"`
		Token string `gorm:"serializer:vault"`
		Plain string
	}
	type CovNoPK struct {
		Name string `gorm:"serializer:vault"`
	}
	extraModelsMu.Lock()
	savedModels := extraModels
	extraModelsMu.Unlock()
	protectedMu.Lock()
	savedProtected := extraProtected
	protectedMu.Unlock()
	t.Cleanup(func() {
		extraModelsMu.Lock()
		extraModels = savedModels
		extraModelsMu.Unlock()
		protectedMu.Lock()
		extraProtected = savedProtected
		protectedMu.Unlock()
	})
	RegisterModels(&CovSecretModel{}, &CovNoPK{}, "not a model")
	RegisterProtectedColumn(ProtectedColumn{Table: "z_manual", Column: "blob", PrimaryKey: "id", Filter: "kind = ?", FilterArgs: []interface{}{"secret"}})

	var aads []string
	var manual ProtectedColumn
	for _, c := range ProtectedColumns() {
		aads = append(aads, c.AAD())
		if c.Table == "z_manual" {
			manual = c
		}
	}
	assert.Contains(t, aads, "cov_secret_models.token")
	assert.NotContains(t, aads, "cov_secret_models.plain")
	assert.NotContains(t, aads, "cov_no_pks.name", "columns of models without a primary key cannot be rotated")
	assert.Equal(t, "z_manual.blob", manual.AAD())
	assert.Equal(t, "kind = ?", manual.Filter)
	assert.Equal(t, "z_manual.blob", aads[len(aads)-1], "result is sorted by table then column")
	assert.True(t, sortedStrings(aads))
}

func sortedStrings(s []string) bool {
	for i := 1; i < len(s); i++ {
		if s[i-1] > s[i] {
			return false
		}
	}
	return true
}

type covFailingCipher struct {
	sealErr, openErr error
}

func (c covFailingCipher) Seal(p, aad string) (string, error) {
	if c.sealErr != nil {
		return "", c.sealErr
	}
	return SealedPrefix + "k:" + aad + ":" + p, nil
}

func (c covFailingCipher) Open(s, aad string) (string, error) {
	if c.openErr != nil {
		return "", c.openErr
	}
	return strings.TrimPrefix(s, SealedPrefix+"k:"+aad+":"), nil
}

func covRegistryField(t *testing.T) (*schema.Field, reflect.Value, *Registry) {
	t.Helper()
	s, err := schema.Parse(&Registry{}, &sync.Map{}, schema.NamingStrategy{})
	require.NoError(t, err)
	f := s.LookUpField("Password")
	require.NotNil(t, f)
	reg := &Registry{}
	return f, reflect.ValueOf(reg).Elem(), reg
}

func TestCovVaultSerializer_ValueAndScanTypes(t *testing.T) {
	SetCipher(nil)
	t.Cleanup(func() { SetCipher(nil) })
	f, dst, reg := covRegistryField(t)
	ctx := context.Background()
	ser := vaultSerializer{}

	str := "ptr-secret"
	var nilStr *string
	for _, tc := range []struct{ in, want interface{} }{{nil, ""}, {"plain", "plain"}, {&str, "ptr-secret"}, {nilStr, ""}, {[]byte("bytes"), "bytes"}} {
		got, err := ser.Value(ctx, f, dst, tc.in)
		require.NoError(t, err)
		assert.Equal(t, tc.want, got, "%#v", tc.in)
	}
	_, err := ser.Value(ctx, f, dst, 42)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expected text but got int")

	// Scan accepts string, *string, []byte and nil.
	for _, in := range []interface{}{"a", []byte("a"), func() interface{} { s := "a"; return &s }()} {
		require.NoError(t, ser.Scan(ctx, f, dst, in))
		assert.Equal(t, "a", reg.Password)
	}
	require.NoError(t, ser.Scan(ctx, f, dst, nil))
	assert.Equal(t, "", reg.Password)
	assert.Error(t, ser.Scan(ctx, f, dst, 3.14))

	// With a cipher: seal on write, open on read, errors propagate.
	SetCipher(covFailingCipher{})
	sealed, err := ser.Value(ctx, f, dst, "pw")
	require.NoError(t, err)
	assert.Equal(t, SealedPrefix+"k:registries.password:pw", sealed)
	require.NoError(t, ser.Scan(ctx, f, dst, sealed))
	assert.Equal(t, "pw", reg.Password)

	SetCipher(covFailingCipher{sealErr: errors.New("seal boom")})
	_, err = ser.Value(ctx, f, dst, "pw")
	assert.EqualError(t, err, "seal boom")
	empty, err := ser.Value(ctx, f, dst, "")
	assert.NoError(t, err)
	assert.Equal(t, "", empty, "empty never reaches the cipher")

	SetCipher(covFailingCipher{openErr: errors.New("bad key")})
	err = ser.Scan(ctx, f, dst, SealedPrefix+"k:x")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "opening registries.password")
	assert.Contains(t, err.Error(), "bad key")
}

func TestCovVault_CipherFailuresSurfaceOnWritesAndReads(t *testing.T) {
	covOpenMem(t)
	SetCipher(covFailingCipher{sealErr: errors.New("seal boom")})
	assert.Error(t, GormDB.Create(&Registry{Name: "r", URL: "u", Password: "pw"}).Error)
	assert.Error(t, GormDB.Model(&Setting{}).Where("id = 1").Update("smtp_pass", "x").Error, "map updates fail closed instead of storing plaintext")
	assert.Error(t, GormDB.Model(&Setting{}).Where("id = 1").Updates(map[string]interface{}{"smtp_pass": "x"}).Error)
	assert.Error(t, GormDB.Model(&Registry{}).Create([]map[string]interface{}{{"name": "m", "url": "u", "password": "pw"}}).Error)
	var plain int64
	GormDB.Raw("SELECT COUNT(*) FROM registries WHERE password = 'pw' OR name = 'r' OR name = 'm'").Scan(&plain)
	assert.Zero(t, plain, "no plaintext may leak when sealing fails")

	SetCipher(covFailingCipher{})
	require.NoError(t, GormDB.Create(&Registry{Name: "ok", URL: "u", Password: "pw"}).Error)
	SetCipher(covFailingCipher{openErr: errors.New("wrong key")})
	var got Registry
	err := GormDB.Where("name = ?", "ok").First(&got).Error
	require.Error(t, err)
	assert.Contains(t, err.Error(), "wrong key")
	assert.Empty(t, got.Password, "a failed open must never hand out ciphertext")
}

func TestCovVault_EverySecretColumnIsSealedOnEveryWritePath(t *testing.T) {
	covOpenMem(t)
	c := newFakeCipher()
	SetCipher(c)

	require.NoError(t, GormDB.Create(&Registry{Name: "a", URL: "u", Password: "pw-struct"}).Error)
	var reg Registry
	require.NoError(t, GormDB.Where("name = ?", "a").First(&reg).Error)
	assert.True(t, strings.HasPrefix(rawValue(t, "registries", "password", reg.ID), SealedPrefix))

	reg.Password = "pw-save"
	require.NoError(t, GormDB.Save(&reg).Error)
	assert.True(t, strings.HasPrefix(rawValue(t, "registries", "password", reg.ID), SealedPrefix))
	var back Registry
	require.NoError(t, GormDB.First(&back, reg.ID).Error)
	assert.Equal(t, "pw-save", back.Password)

	require.NoError(t, GormDB.Model(&Registry{}).Where("id = ?", reg.ID).Updates(&Registry{Password: "pw-structupd"}).Error)
	raw := rawValue(t, "registries", "password", reg.ID)
	assert.True(t, strings.HasPrefix(raw, SealedPrefix))
	assert.NotContains(t, raw, "pw-structupd")

	require.NoError(t, GormDB.Model(&Registry{}).Where("id = ?", reg.ID).Update("password", "pw-mapupd").Error)
	raw = rawValue(t, "registries", "password", reg.ID)
	assert.True(t, strings.HasPrefix(raw, SealedPrefix))
	require.NoError(t, GormDB.First(&back, reg.ID).Error)
	assert.Equal(t, "pw-mapupd", back.Password)

	// GORM cannot scan RETURNING into maps on SQLite, so skip the transaction
	// (otherwise the insert is rolled back) and only look at what was stored.
	_ = GormDB.Session(&gorm.Session{SkipDefaultTransaction: true}).Model(&Registry{}).Create([]map[string]interface{}{
		{"name": "m1", "url": "u", "password": "pw-m1"},
		{"name": "m2", "url": "u", "password": ""},
		{"name": "m3", "url": "u", "password": 123, "username": "someone"},
	}).Error
	var m1, m2 Registry
	require.NoError(t, GormDB.Where("name = ?", "m1").First(&m1).Error)
	require.NoError(t, GormDB.Where("name = ?", "m2").First(&m2).Error)
	assert.True(t, strings.HasPrefix(rawValue(t, "registries", "password", m1.ID), SealedPrefix))
	assert.Equal(t, "pw-m1", m1.Password)
	assert.Equal(t, "", rawValue(t, "registries", "password", m2.ID), "empty secrets stay empty, not sealed")

	// Whole-struct coverage: every protected field of every model lands sealed.
	team := Team{Name: "t", SlackWebhookUrl: "s", MSTeamsWebhookUrl: "m", GChatWebhookUrl: "g", GenericWebhookUrl: "w"}
	require.NoError(t, GormDB.Create(&team).Error)
	for _, col := range []string{"slack_webhook_url", "ms_teams_webhook_url", "g_chat_webhook_url", "generic_webhook_url"} {
		assert.True(t, strings.HasPrefix(rawValue(t, "teams", col, team.ID), SealedPrefix), col)
	}
	st := Stack{Name: "st", EnvContent: "A=1"}
	require.NoError(t, GormDB.Create(&st).Error)
	assert.True(t, strings.HasPrefix(rawValue(t, "stacks", "env_content", st.ID), SealedPrefix))
	gp := GitProject{Name: "g", AuthToken: "tok"}
	require.NoError(t, GormDB.Create(&gp).Error)
	assert.True(t, strings.HasPrefix(rawValue(t, "git_projects", "auth_token", gp.ID), SealedPrefix))
	require.NoError(t, GormDB.Model(&Setting{}).Where("id = 1").Updates(map[string]interface{}{
		"smtp_pass": "a", "google_client_secret": "b", "backup_auth1": "c", "backup_auth2": "d", "archival_auth1": "e", "archival_auth2": "f",
		"slack_webhook_url": "g", "ms_teams_webhook_url": "h", "g_chat_webhook_url": "i", "generic_webhook_url": "j", "smtp_host": "plain-host",
	}).Error)
	for _, col := range []string{"smtp_pass", "google_client_secret", "backup_auth1", "backup_auth2", "archival_auth1", "archival_auth2", "slack_webhook_url", "ms_teams_webhook_url", "g_chat_webhook_url", "generic_webhook_url"} {
		assert.True(t, strings.HasPrefix(rawValue(t, "settings", col, 1), SealedPrefix), col)
	}
	assert.Equal(t, "plain-host", rawValue(t, "settings", "smtp_host", 1), "non-secret columns stay plain")
	var s Setting
	require.NoError(t, GormDB.First(&s, 1).Error)
	assert.Equal(t, "a", s.SmtpPass)
	assert.Equal(t, "f", s.ArchivalAuth2)
}

func TestCovVault_ReadingASealedValueWithoutACipherFailsClosed(t *testing.T) {
	covOpenMem(t)
	SetCipher(newFakeCipher())
	require.NoError(t, GormDB.Create(&Registry{Name: "a", URL: "u", Password: "pw"}).Error)
	SetCipher(nil)
	var reg Registry
	err := GormDB.Where("name = ?", "a").First(&reg).Error
	require.Error(t, err)
	assert.Contains(t, err.Error(), "secrets vault is not initialised")
	assert.Empty(t, reg.Password)
}

func TestCovVaultPlugin_SkipsWhenNothingToSeal(t *testing.T) {
	covOpenMem(t)
	SetCipher(newFakeCipher())
	// Struct writes, errors and schema-less statements pass through untouched.
	require.NoError(t, GormDB.Exec("UPDATE registries SET url = 'x'").Error)
	require.NoError(t, GormDB.Create(&Registry{Name: "n", URL: "u"}).Error)
	require.NoError(t, GormDB.Model(&Registry{}).Where("name = ?", "n").Updates(map[string]interface{}{"url": "v"}).Error)
	err := vaultPlugin{}.Initialize(GormDB)
	require.NoError(t, err)
	assert.Equal(t, "lighthouse:vault", vaultPlugin{}.Name())

	in := map[string]interface{}{"password": "x", "name": "n"}
	s, _ := schema.Parse(&Registry{}, &sync.Map{}, schema.NamingStrategy{})
	out, err := sealMap(s, newFakeCipher(), in)
	require.NoError(t, err)
	assert.Equal(t, "x", in["password"], "caller's map is not modified")
	assert.NotEqual(t, "x", out["password"])
	same, err := sealMap(s, newFakeCipher(), map[string]interface{}{"name": "n", "nope": 1})
	require.NoError(t, err)
	assert.Equal(t, "n", same["name"])
}

func TestCovModelsEnforceUniquenessAndRequiredFields(t *testing.T) {
	covOpenMem(t)
	check := func(name string, first, dup interface{}) {
		t.Helper()
		require.NoError(t, GormDB.Create(first).Error, name)
		assert.Error(t, GormDB.Create(dup).Error, "%s: duplicate must be rejected", name)
	}
	check("user username", &User{Username: "alice", Email: "a@x"}, &User{Username: "alice", Email: "b@x"})
	check("user email", &User{Username: "bob", Email: "bob@x"}, &User{Username: "bob2", Email: "bob@x"})
	check("team", &Team{Name: "t"}, &Team{Name: "t"})
	check("role template", &RoleTemplate{Name: "r"}, &RoleTemplate{Name: "r"})
	check("alert rule", &AlertRule{Name: "ar"}, &AlertRule{Name: "ar"})
	check("node", &Node{Name: "n1"}, &Node{Name: "n1"})
	check("api token", &ApiToken{Token: "hash1", UserID: 1}, &ApiToken{Token: "hash1", UserID: 2})
	check("stack", &Stack{Name: "s"}, &Stack{Name: "s"})
	check("registry", &Registry{Name: "reg", URL: "u"}, &Registry{Name: "reg", URL: "u2"})

	// NOT NULL columns reject explicit NULLs.
	assert.Error(t, GormDB.Exec("INSERT INTO teams (name) VALUES (NULL)").Error)
	assert.Error(t, GormDB.Exec("INSERT INTO registries (name, url) VALUES ('nu', NULL)").Error)
	assert.Error(t, GormDB.Exec("INSERT INTO alert_rules (name, container_pattern) VALUES ('nn', NULL)").Error)
	assert.Error(t, GormDB.Exec("INSERT INTO stacks (name) VALUES (NULL)").Error)

	// Distinct values still insert fine.
	assert.NoError(t, GormDB.Create(&User{Username: "carol", Email: "c@x"}).Error)
}

func TestCovModelDefaults(t *testing.T) {
	covOpenMem(t)
	u := User{Username: "d", Email: "d@x"}
	require.NoError(t, GormDB.Create(&u).Error)
	var got User
	require.NoError(t, GormDB.First(&got, u.ID).Error)
	assert.True(t, got.IsRestrictedAccess)
	assert.True(t, got.IsActive)
	assert.False(t, got.IsAdmin)
	assert.False(t, got.CanDelete)
	assert.Equal(t, ".*", got.AllowedContainers)
	assert.Equal(t, 1, got.PasswordVersion)

	st := Stack{Name: "d"}
	require.NoError(t, GormDB.Create(&st).Error)
	require.NoError(t, GormDB.First(&st, st.ID).Error)
	assert.Equal(t, "stopped", st.Status)

	ar := AlertRule{Name: "d"}
	require.NoError(t, GormDB.Create(&ar).Error)
	require.NoError(t, GormDB.First(&ar, ar.ID).Error)
	assert.Equal(t, 300, ar.CooldownSeconds)
	assert.Equal(t, ".*", ar.ContainerPattern)
	assert.True(t, ar.Enabled)
	assert.True(t, ar.EnableGenericWebhook)
	assert.False(t, ar.EnableSlack)

	var s Setting
	require.NoError(t, GormDB.First(&s, 1).Error)
	assert.Equal(t, 587, s.SmtpPort)
	assert.Equal(t, 30, s.MetricsRetentionDays)
	assert.Nil(t, s.ArchivalLastRun)

	team := Team{Name: "dt"}
	require.NoError(t, GormDB.Create(&team).Error)
	require.NoError(t, GormDB.First(&team, team.ID).Error)
	assert.Equal(t, ".*", team.AllowedContainers)
	assert.False(t, team.CreatedAt.IsZero())
}

func TestCovUserTeamRelationAndAlertHistoryForeignKey(t *testing.T) {
	covOpenMem(t)
	team := Team{Name: "ops"}
	require.NoError(t, GormDB.Create(&team).Error)
	u := User{Username: "m", Email: "m@x", TeamID: &team.ID}
	require.NoError(t, GormDB.Create(&u).Error)
	var loaded User
	require.NoError(t, GormDB.Preload("Team").First(&loaded, u.ID).Error)
	require.NotNil(t, loaded.Team)
	assert.Equal(t, "ops", loaded.Team.Name)

	rule := AlertRule{Name: "fk-rule"}
	require.NoError(t, GormDB.Create(&rule).Error)
	h := AlertHistory{RuleID: &rule.ID, RuleName: "fk-rule"}
	require.NoError(t, GormDB.Create(&h).Error)
	var fk int
	GormDB.Raw("PRAGMA foreign_keys").Scan(&fk)
	require.NoError(t, GormDB.Delete(&rule).Error)
	var after AlertHistory
	require.NoError(t, GormDB.First(&after, h.ID).Error)
	if fk == 1 {
		assert.Nil(t, after.RuleID, "history survives rule deletion with a NULL rule")
	}
	assert.Equal(t, "fk-rule", after.RuleName, "history keeps the rule name either way")
}

func TestCovIndexesExist(t *testing.T) {
	covOpenMem(t)
	m := GormDB.Migrator()
	for _, c := range []struct {
		model interface{}
		index string
	}{
		{&Stat{}, "idx_stats_container_time"}, {&Stat{}, "idx_stats_timestamp"}, {&Stat{}, "NodeID"},
		{&SystemStat{}, "Timestamp"}, {&AuditLog{}, "Action"}, {&AuditLog{}, "Hash"}, {&AuditLog{}, "Timestamp"},
		{&AuditLog{}, "UserID"}, {&AlertRule{}, "Enabled"}, {&AlertHistory{}, "RuleID"}, {&AlertHistory{}, "Timestamp"},
		{&GitDeployment{}, "ProjectID"}, {&ImageScanResult{}, "Image"}, {&ImageScanResult{}, "ImageDigest"},
		{&User{}, "Username"}, {&User{}, "Email"}, {&Team{}, "Name"}, {&ApiToken{}, "Token"}, {&Node{}, "Name"},
	} {
		assert.True(t, m.HasIndex(c.model, c.index), "%T missing index %s", c.model, c.index)
	}
	unique := map[string][]string{
		"users": {"username", "email"}, "teams": {"name"}, "role_templates": {"name"}, "alert_rules": {"name"},
		"nodes": {"name"}, "api_tokens": {"token"}, "stacks": {"name"}, "registries": {"name"},
	}
	for table, cols := range unique {
		type idx struct {
			Seq     int
			Name    string
			Unique  int
			Origin  string
			Partial int
		}
		var idxs []idx
		require.NoError(t, GormDB.Raw("PRAGMA index_list("+table+")").Scan(&idxs).Error)
		for _, col := range cols {
			found := false
			for _, i := range idxs {
				if i.Unique != 1 {
					continue
				}
				var info []struct{ Name string }
				require.NoError(t, GormDB.Raw("PRAGMA index_info("+i.Name+")").Scan(&info).Error)
				if len(info) == 1 && info[0].Name == col {
					found = true
				}
			}
			assert.True(t, found, "%s.%s must have a unique index", table, col)
		}
	}
}

func TestCovSecretsAreHiddenFromJSON(t *testing.T) {
	now := time.Now()
	rule := AlertRule{Name: "r"}
	cases := []struct {
		name   string
		v      interface{}
		hidden []string
		shown  []string
	}{
		{"user", User{Username: "u", Password: "HASHVALUE", InviteToken: "INVITETOKEN"}, []string{"HASHVALUE", "INVITETOKEN", "Password", "InviteToken"}, []string{`"username":"u"`}},
		{"api token", ApiToken{Name: "n", Token: "TOKENHASH", Prefix: "lh_pat_ab"}, []string{"TOKENHASH"}, []string{"lh_pat_ab"}},
		{"registry", Registry{Name: "n", Username: "usr", Password: "REGPW"}, []string{"REGPW"}, []string{`"username":"usr"`}},
		{"git project", GitProject{Name: "g", AuthToken: "GHTOKEN", SSHPublicKey: "ssh-ed25519 PUB"}, []string{"GHTOKEN"}, []string{"ssh-ed25519 PUB"}},
		{"git deployment", GitDeployment{CommitSHA: "abc", ComposeSnapshot: "SNAPSHOTSECRET=1"}, []string{"SNAPSHOTSECRET"}, []string{`"commit_sha":"abc"`}},
		{"setting last run", Setting{ArchivalLastRun: &now}, []string{"ArchivalLastRun", "archival_last_run"}, []string{"archival_enabled"}},
		{"alert history rule", AlertHistory{RuleName: "x", AlertRule: &rule}, []string{"AlertRule"}, []string{`"rule_name":"x"`}},
	}
	for _, tc := range cases {
		raw, err := json.Marshal(tc.v)
		require.NoError(t, err, tc.name)
		for _, h := range tc.hidden {
			assert.NotContains(t, string(raw), h, "%s: %s must not be serialised", tc.name, h)
		}
		for _, s := range tc.shown {
			assert.Contains(t, string(raw), s, tc.name)
		}
	}
}

func TestCovAlertMigrationHelpers(t *testing.T) {
	for in, want := range map[string]bool{"system": true, " system ": true, "^system$": true, "^system": true, "system$": true, "systems": false, ".*": false, "": false, "sys": false} {
		assert.Equal(t, want, IsSystemPattern(in), "IsSystemPattern(%q)", in)
	}
	assert.Equal(t, MemUnitPercent, ClassifyMemUnit("system", 4096))
	assert.Equal(t, MemUnitPercent, ClassifyMemUnit("^system$", 101))
	assert.Equal(t, MemUnitMB, ClassifyMemUnit(".*", 101))
	assert.Equal(t, MemUnitPercent, ClassifyMemUnit(".*", 100))
	assert.Equal(t, MemUnitPercent, ClassifyMemUnit(".*", 0))
	assert.Equal(t, MemUnitPercent, ClassifyMemUnit("web", -5))
}

func TestCovSetCipherNilIsPassThrough(t *testing.T) {
	covOpenMem(t)
	SetCipher(nil)
	require.NoError(t, GormDB.Create(&Registry{Name: "plain", URL: "u", Password: "pw"}).Error)
	var r Registry
	require.NoError(t, GormDB.Where("name = ?", "plain").First(&r).Error)
	assert.Equal(t, "pw", rawValue(t, "registries", "password", r.ID))
	assert.Nil(t, currentCipher())
	SetCipher(newFakeCipher())
	assert.NotNil(t, currentCipher())
}
