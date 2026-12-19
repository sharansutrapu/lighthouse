package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
	"lighthouse/vault"
)

func cov2OpsDoctorRun(t *testing.T, id string, cli *client.Client) DoctorResult {
	t.Helper()
	doctorChecksMu.RLock()
	defer doctorChecksMu.RUnlock()
	for _, c := range doctorChecks {
		if c.ID == id {
			return c.Run(context.Background(), cli)
		}
	}
	t.Fatalf("doctor check %q is not registered", id)
	return DoctorResult{}
}

// cov2OpsDoctorDB gives the test a fresh database and restores the previous
// global handles afterwards, so a closed or replaced database cannot leak.
func cov2OpsDoctorDB(t *testing.T) {
	t.Helper()
	prevGorm, prevDB := db.GormDB, db.DB
	setupMCPAuthzDB(t)
	t.Cleanup(func() { db.GormDB, db.DB = prevGorm, prevDB })
}

func TestCov2OpsDoctorSecretKeyAndVault(t *testing.T) {
	prev := SECRET_KEY
	t.Cleanup(func() { SECRET_KEY = prev })

	for _, tc := range []struct {
		name   string
		key    []byte
		status DoctorStatus
		detail string
	}{
		{"missing", nil, DoctorFail, "missing or uses a known placeholder"},
		{"placeholder is case and space insensitive", []byte("  Change-Me "), DoctorFail, "known placeholder"},
		{"short", []byte("0123456789abcdef"), DoctorWarn, "(16 bytes"},
		{"one byte short of the minimum", []byte(strings.Repeat("k", minSecretKeyLen-1)), DoctorWarn, "short"},
		{"exactly the minimum", []byte(strings.Repeat("k", minSecretKeyLen)), DoctorPass, "Configured (32 bytes)"},
	} {
		SECRET_KEY = tc.key
		res := cov2OpsDoctorRun(t, "secret_key", nil)
		assert.Equal(t, tc.status, res.Status, tc.name)
		assert.Contains(t, res.Detail, tc.detail, tc.name)
		if tc.status != DoctorPass {
			assert.NotEmpty(t, res.FixHint, tc.name)
		}
	}

	prevVault := vault.Active()
	t.Cleanup(func() { vault.Activate(prevVault) })
	vault.Activate(nil)
	res := cov2OpsDoctorRun(t, "vault_key", nil)
	assert.Equal(t, DoctorWarn, res.Status)
	assert.Contains(t, res.Detail, "not initialized")
	assert.NotEmpty(t, res.FixHint)

	key, err := vault.GenerateKey()
	require.NoError(t, err)
	v, err := vault.New(key)
	require.NoError(t, err)
	vault.Activate(v)
	res = cov2OpsDoctorRun(t, "vault_key", nil)
	assert.Equal(t, DoctorPass, res.Status, "an active vault is reported as initialized: %s", res.Detail)
	assert.Contains(t, res.Detail, "Vault initialized")
	assert.NotContains(t, res.Detail, vault.EncodeKey(key))
}

func TestCov2OpsDoctorDatabaseChecks(t *testing.T) {
	cov2OpsDoctorDB(t)

	res := cov2OpsDoctorRun(t, "sqlite_db", nil)
	assert.Equal(t, DoctorPass, res.Status, res.Detail)
	assert.Contains(t, res.Detail, "journal_mode=")

	// A journal mode that is not WAL (or memory) is a warning with a fix hint.
	require.NoError(t, db.GormDB.Exec("PRAGMA journal_mode=OFF").Error)
	res = cov2OpsDoctorRun(t, "sqlite_db", nil)
	assert.Equal(t, DoctorWarn, res.Status, res.Detail)
	assert.Contains(t, res.Detail, "recommend WAL")
	assert.NotEmpty(t, res.FixHint)
	require.NoError(t, db.GormDB.Exec("PRAGMA journal_mode=MEMORY").Error)

	// Backup configuration: empty settings warn, any destination passes.
	require.NoError(t, db.GormDB.Where("1 = 1").Delete(&db.Setting{}).Error)
	res = cov2OpsDoctorRun(t, "backup_config", nil)
	assert.Equal(t, DoctorWarn, res.Status)
	assert.Equal(t, "No settings row found", res.Detail)
	require.NoError(t, db.GormDB.Create(&db.Setting{ID: 1}).Error)
	res = cov2OpsDoctorRun(t, "backup_config", nil)
	assert.Equal(t, DoctorWarn, res.Status)
	assert.Contains(t, res.Detail, "No off-host backup destination")
	assert.NotEmpty(t, res.FixHint)
	for _, set := range []map[string]interface{}{{"backup_enabled": true}, {"backup_bucket": "b"}, {"backup_endpoint": "https://s3"}, {"backup_provider": "local"}} {
		require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = 1").Updates(map[string]interface{}{
			"backup_enabled": false, "backup_bucket": "", "backup_endpoint": "", "backup_provider": "",
		}).Error)
		require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = 1").Updates(set).Error)
		res = cov2OpsDoctorRun(t, "backup_config", nil)
		assert.Equal(t, DoctorPass, res.Status, "%v", set)
	}
	assert.NotEmpty(t, res.Detail)

	// Notification channels.
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = 1").Update("slack_webhook_url", "").Error)
	res = cov2OpsDoctorRun(t, "notification_channels", nil)
	assert.Equal(t, DoctorWarn, res.Status)
	assert.Contains(t, res.Detail, "No alert notification channels")
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = 1").Update("slack_webhook_url", "https://hooks.example/x").Error)
	res = cov2OpsDoctorRun(t, "notification_channels", nil)
	assert.Equal(t, DoctorPass, res.Status)

	// A closed database fails the health check with the cause.
	sqlDB, err := db.GormDB.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())
	res = cov2OpsDoctorRun(t, "sqlite_db", nil)
	assert.Equal(t, DoctorFail, res.Status)
	assert.Contains(t, res.Detail, "Database query failed")

	// No database at all.
	db.GormDB = nil
	res = cov2OpsDoctorRun(t, "sqlite_db", nil)
	assert.Equal(t, DoctorFail, res.Status)
	assert.Equal(t, "Database is not initialized", res.Detail)
	for _, id := range []string{"backup_config", "notification_channels"} {
		res = cov2OpsDoctorRun(t, id, nil)
		assert.Equal(t, DoctorWarn, res.Status, id)
		assert.Equal(t, "Database unavailable", res.Detail, id)
	}
}

func TestCov2OpsDoctorDiskProxyDemoAndDocker(t *testing.T) {
	prevFree := onboardingFreeBytesFn
	t.Cleanup(func() { onboardingFreeBytesFn = prevFree })
	dir := t.TempDir()
	t.Setenv("DB_PATH", filepath.Join(dir, "lighthouse.db"))
	assert.Equal(t, dir, onboardingDataDir())

	const mb = 1024 * 1024
	for _, tc := range []struct {
		free   uint64
		status DoctorStatus
		detail string
	}{
		{499 * mb, DoctorFail, "Critically low disk space"},
		{500 * mb, DoctorWarn, "Low disk space"},
		{2047 * mb, DoctorWarn, "2047 MB free"},
		{2048 * mb, DoctorPass, "2.0 GB free"},
	} {
		free := tc.free
		onboardingFreeBytesFn = func(string) (uint64, error) { return free, nil }
		res := cov2OpsDoctorRun(t, "disk_space", nil)
		assert.Equal(t, tc.status, res.Status, "%d MB", tc.free/mb)
		assert.Contains(t, res.Detail, tc.detail)
		assert.Contains(t, res.Detail, dir)
		if tc.status != DoctorPass {
			assert.NotEmpty(t, res.FixHint)
		}
	}
	onboardingFreeBytesFn = func(string) (uint64, error) { return 0, errors.New("statfs failed") }
	res := cov2OpsDoctorRun(t, "disk_space", nil)
	assert.Equal(t, DoctorWarn, res.Status)
	assert.Contains(t, res.Detail, "statfs failed")

	// An in-memory database keeps data next to the working directory (or the
	// container data volume), never in a path derived from ":memory:".
	t.Setenv("DB_PATH", ":memory:")
	assert.NotEqual(t, ".", onboardingDataDir())
	assert.NotEmpty(t, onboardingDataDir())

	// Reverse proxy consistency.
	prevTrust := TrustProxy
	t.Cleanup(func() { TrustProxy = prevTrust })
	TrustProxy = true
	t.Setenv("ALLOWED_ORIGINS", "  ")
	res = cov2OpsDoctorRun(t, "proxy_origins", nil)
	assert.Equal(t, DoctorWarn, res.Status)
	assert.Contains(t, res.Detail, "without ALLOWED_ORIGINS")
	t.Setenv("ALLOWED_ORIGINS", "https://lh.example")
	res = cov2OpsDoctorRun(t, "proxy_origins", nil)
	assert.Equal(t, DoctorPass, res.Status)
	assert.Contains(t, res.Detail, "configured=true")
	TrustProxy = false
	t.Setenv("ALLOWED_ORIGINS", "")
	assert.Equal(t, DoctorPass, cov2OpsDoctorRun(t, "proxy_origins", nil).Status)

	// Demo mode is informational, standard mode passes.
	t.Setenv("DEMO_MODE", "TRUE")
	res = cov2OpsDoctorRun(t, "demo_mode", nil)
	assert.Equal(t, DoctorInfo, res.Status)
	assert.Contains(t, res.Detail, "mutating API endpoints are disabled")
	t.Setenv("DEMO_MODE", "false")
	res = cov2OpsDoctorRun(t, "demo_mode", nil)
	assert.Equal(t, DoctorPass, res.Status)
	assert.Contains(t, res.Detail, "Standard mode")

	// Docker reachability.
	res = cov2OpsDoctorRun(t, "docker_socket", nil)
	assert.Equal(t, DoctorFail, res.Status)
	assert.Equal(t, "Docker client is not initialized", res.Detail)
	down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(http.StatusInternalServerError, `down`), nil
	})
	res = cov2OpsDoctorRun(t, "docker_socket", down)
	assert.Equal(t, DoctorFail, res.Status)
	assert.Contains(t, res.Detail, "Docker ping failed")
	up := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		resp := makeResponse(http.StatusOK, "OK")
		resp.Header.Set("Api-Version", "1.45")
		return resp, nil
	})
	res = cov2OpsDoctorRun(t, "docker_socket", up)
	assert.Equal(t, DoctorPass, res.Status, res.Detail)
	assert.Contains(t, res.Detail, "API v1.45")
}

func cov2OpsDoctorCapture(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	prev := os.Stdout
	os.Stdout = w
	runErr := fn()
	os.Stdout = prev
	require.NoError(t, w.Close())
	out, readErr := io.ReadAll(r)
	require.NoError(t, readErr)
	require.NoError(t, r.Close())
	return string(out), runErr
}

func TestCov2OpsDoctorCLI(t *testing.T) {
	doctorChecksMu.Lock()
	saved := append([]DoctorCheck(nil), doctorChecks...)
	doctorChecks = nil
	doctorChecksMu.Unlock()
	t.Cleanup(func() {
		doctorChecksMu.Lock()
		doctorChecks = saved
		doctorChecksMu.Unlock()
	})
	stub := func(id, category string, status DoctorStatus, hint string) {
		RegisterDoctorCheck(DoctorCheck{ID: id, Category: category, Title: "Title " + id, Run: func(context.Context, *client.Client) DoctorResult {
			return DoctorResult{ID: id, Category: category, Title: "Title " + id, Status: status, Detail: "detail " + id, FixHint: hint}
		}})
	}
	t.Setenv("DB_PATH", ":memory:")
	t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:1")
	prevGorm, prevDB := db.GormDB, db.DB
	t.Cleanup(func() { db.GormDB, db.DB = prevGorm, prevDB })

	stub("z", "storage", DoctorWarn, "free some space")
	stub("a", "alerts", DoctorPass, "")
	stub("i", "mode", DoctorInfo, "")
	out, err := cov2OpsDoctorCapture(t, func() error { return runDoctorCLI(nil) })
	require.NoError(t, err, "warnings and info do not fail the run")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	require.Len(t, lines, 4)
	assert.Equal(t, "[PASS] (alerts) Title a: detail a", lines[0], "results are ordered by category")
	assert.Equal(t, "[INFO] (mode) Title i: detail i", lines[1])
	assert.Equal(t, "[WARN] (storage) Title z: detail z", lines[2])
	assert.Equal(t, "       fix: free some space", lines[3])

	stub("f1", "security", DoctorFail, "fix one")
	stub("f2", "runtime", DoctorFail, "")
	out, err = cov2OpsDoctorCapture(t, func() error { return runDoctorCLI(nil) })
	require.Error(t, err)
	assert.EqualError(t, err, "2 doctor check(s) failed")
	assert.Contains(t, out, "[FAIL] (security) Title f1: detail f1")
	assert.Contains(t, out, "       fix: fix one")
	assert.Equal(t, 1, strings.Count(out, "fix: free some space"))

	// An existing database file is opened for the checks (and replaced global
	// handles are put back afterwards).
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "lh.db")
	require.NoError(t, db.InitDB(dbFile))
	require.NoError(t, db.DB.Close())
	db.GormDB = prevGorm
	t.Setenv("DB_PATH", dbFile)
	t.Cleanup(func() {
		if db.GormDB != nil && db.GormDB != prevGorm {
			if sqlDB, err := db.GormDB.DB(); err == nil {
				_ = sqlDB.Close()
			}
		}
	})
	_, err = cov2OpsDoctorCapture(t, func() error { return runDoctorCLI(nil) })
	require.Error(t, err)
	assert.NotSame(t, prevGorm, db.GormDB, "the database named by DB_PATH was opened")

	t.Setenv("DB_PATH", "")
	assert.Contains(t, []string{"./lighthouse.db", "/app/data/lighthouse.db"}, resolveDBPathForCLI())
	t.Setenv("DB_PATH", " /data/x.db ")
	assert.Equal(t, "/data/x.db", resolveDBPathForCLI())
}
