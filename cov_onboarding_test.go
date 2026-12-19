package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// covOnboardingDataDir points the data directory (snapshots live under it) at
// a temp dir; the database itself stays in memory.
func covOnboardingDataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("DB_PATH", filepath.Join(dir, "lighthouse.db"))
	return dir
}

func covOnboardingStep(t *testing.T, body map[string]interface{}, id string) map[string]interface{} {
	t.Helper()
	for _, s := range body["steps"].([]interface{}) {
		if m := s.(map[string]interface{}); m["id"] == id {
			return m
		}
	}
	t.Fatalf("setup step %q not found in %v", id, body["steps"])
	return nil
}

func TestCovOnboardingSetupStatus(t *testing.T) {
	docker := &covPlatDocker{routes: []covPlatRoute{
		{http.MethodGet, "/_ping", 200, "OK"},
		{http.MethodGet, "/containers/json", 200, `[{"Id":"c1","Names":["/web"]}]`},
	}}
	env := covPlatNewEnv(t, docker.client(t))

	t.Run("fresh install: shape and required steps", func(t *testing.T) {
		rec := env.do("plain", "GET", "/api/setup/status", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.EqualValues(t, 6, body["total"])
		assert.Equal(t, false, body["dismissed"])
		assert.Equal(t, false, body["demo_mode"])
		assert.Len(t, body["steps"], 6)
		assert.Equal(t, true, covOnboardingStep(t, body, "docker_connected")["done"])
		assert.Equal(t, true, covOnboardingStep(t, body, "first_workload")["done"])
		assert.Equal(t, false, covOnboardingStep(t, body, "alert_channel")["done"])
		assert.Equal(t, false, covOnboardingStep(t, body, "backup_configured")["done"])
		assert.Equal(t, true, covOnboardingStep(t, body, "admin_account")["done"], "the seeded admin has changed its password")
		assert.Equal(t, true, covOnboardingStep(t, body, "secret_key")["required"])
		assert.Equal(t, false, covOnboardingStep(t, body, "backup_configured")["required"])
		done := 0
		for _, s := range body["steps"].([]interface{}) {
			if s.(map[string]interface{})["done"] == true {
				done++
			}
		}
		assert.EqualValues(t, done, body["completed"])
	})

	t.Run("steps follow the live configuration", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("is_admin = ?", true).Update("password_changed", false).Error)
		var s db.Setting
		if db.GormDB.First(&s).Error != nil {
			require.NoError(t, db.GormDB.Create(&db.Setting{}).Error)
			require.NoError(t, db.GormDB.First(&s).Error)
		}
		require.NoError(t, db.GormDB.Model(&s).Updates(map[string]interface{}{"backup_bucket": "my-bucket", "smtp_host": "smtp.example.test"}).Error)
		require.NoError(t, db.GormDB.Create(&db.Stack{Name: "covstack"}).Error)

		body := covPlatJSON(t, env.do("health", "GET", "/api/setup/status", ""))
		assert.Equal(t, false, covOnboardingStep(t, body, "admin_account")["done"], "an admin still on the default password is not 'secured'")
		assert.Equal(t, true, covOnboardingStep(t, body, "backup_configured")["done"])
		assert.Equal(t, true, covOnboardingStep(t, body, "alert_channel")["done"])
		assert.Equal(t, true, covOnboardingStep(t, body, "first_workload")["done"])
	})

	t.Run("docker down: connection and workload steps are not done", func(t *testing.T) {
		down := &covPlatDocker{routes: []covPlatRoute{
			{http.MethodGet, "/_ping", 500, "no"},
			{http.MethodGet, "/containers/json", 500, `{"message":"x"}`},
		}}
		require.NoError(t, db.GormDB.Where("1 = 1").Delete(&db.Stack{}).Error)
		downEnv := covPlatNewEnv(t, down.client(t))
		body := covPlatJSON(t, downEnv.do("admin", "GET", "/api/setup/status", ""))
		assert.Equal(t, false, covOnboardingStep(t, body, "docker_connected")["done"])
		assert.Equal(t, false, covOnboardingStep(t, body, "first_workload")["done"])

		nilEnv := covPlatNewEnv(t, nil)
		body = covPlatJSON(t, nilEnv.do("admin", "GET", "/api/setup/status", ""))
		assert.Equal(t, false, covOnboardingStep(t, body, "docker_connected")["done"])
	})

	t.Run("access control", func(t *testing.T) {
		nilEnv := covPlatNewEnv(t, nil)
		assert.Equal(t, http.StatusUnauthorized, nilEnv.do("", "GET", "/api/setup/status", "").Code)
		assert.Equal(t, http.StatusForbidden, nilEnv.do("ghost", "GET", "/api/setup/status", "").Code)
	})
}

func TestCovOnboardingSetupDismissAndReopen(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	state := func() string {
		var st OnboardingState
		if err := db.GormDB.Where("key = ?", setupWizardDismissedKey).First(&st).Error; err != nil {
			return "<none>"
		}
		return st.Value
	}
	status := func() interface{} {
		return covPlatJSON(t, env.do("admin", "GET", "/api/setup/status", ""))["dismissed"]
	}
	assert.Equal(t, "<none>", state())

	for _, who := range []string{"", "ghost", "plain", "health", "deleter"} {
		for _, p := range []string{"/api/setup/dismiss", "/api/setup/reopen"} {
			rec := env.do(who, "POST", p, "")
			want := http.StatusForbidden
			if who == "" {
				want = http.StatusUnauthorized
			}
			assert.Equal(t, want, rec.Code, who+" "+p)
		}
	}
	assert.Equal(t, "<none>", state(), "refused requests change nothing")
	assert.Equal(t, int64(0), covPlatAuditCount(t, "SETUP_WIZARD_UPDATED"))

	rec := env.do("admin", "POST", "/api/setup/dismiss", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"dismissed":true}`, rec.Body.String())
	assert.Equal(t, "true", state())
	assert.Equal(t, true, status(), "the dismissal shows up in the next status call")

	rec = env.do("admin", "POST", "/api/setup/dismiss", "")
	assert.Equal(t, http.StatusOK, rec.Code, "dismissing twice is idempotent")

	rec = env.do("admin", "POST", "/api/setup/reopen", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"dismissed":false}`, rec.Body.String())
	assert.Equal(t, "false", state())
	assert.Equal(t, false, status())
	assert.Equal(t, int64(3), covPlatAuditCount(t, "SETUP_WIZARD_UPDATED"))

	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "SETUP_WIZARD_UPDATED").Order("id DESC").First(&audit).Error)
	assert.Equal(t, "Updated setup wizard dismissed=false", audit.Message)
	assert.Equal(t, env.users["admin"].Username, audit.Username)
}

func TestCovOnboardingDemoModeIsReadOnly(t *testing.T) {
	t.Setenv("DEMO_MODE", "true")
	env := covPlatNewEnv(t, nil)
	rec := env.do("admin", "POST", "/api/setup/dismiss", "")
	assert.Equal(t, http.StatusForbidden, rec.Code)
	body := covPlatJSON(t, rec)
	assert.Equal(t, "Demo mode is read-only", body["error"])
	assert.Equal(t, true, body["demo_mode"])
	assert.Equal(t, "<none>", func() string {
		var st OnboardingState
		if db.GormDB.Where("key = ?", setupWizardDismissedKey).First(&st).Error != nil {
			return "<none>"
		}
		return st.Value
	}(), "nothing was written")

	rec = env.do("admin", "GET", "/api/setup/status", "")
	require.Equal(t, http.StatusOK, rec.Code, "reads stay allowed")
	assert.Equal(t, true, covPlatJSON(t, rec)["demo_mode"])
	assert.Equal(t, http.StatusForbidden, env.do("admin", "POST", "/api/admin/upgrade/snapshot", "").Code)

	seedDemoData()
	seedDemoData()
	var n int64
	db.GormDB.Model(&db.User{}).Where("username = ?", "demo").Count(&n)
	assert.EqualValues(t, 1, n, "seeding is idempotent")
}

func TestCovOnboardingDoctor(t *testing.T) {
	docker := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/_ping", 200, "OK"}}}
	env := covPlatNewEnv(t, docker.client(t))

	doctorChecksMu.Lock()
	saved := append([]DoctorCheck(nil), doctorChecks...)
	doctorChecksMu.Unlock()
	t.Cleanup(func() {
		doctorChecksMu.Lock()
		doctorChecks = saved
		doctorChecksMu.Unlock()
	})
	RegisterDoctorCheck(DoctorCheck{ID: "cov_panic", Category: "test", Title: "Panics", Run: func(context.Context, *client.Client) DoctorResult { panic("kaboom") }})
	RegisterDoctorCheck(DoctorCheck{ID: "cov_info", Category: "test", Title: "Informational", Run: func(context.Context, *client.Client) DoctorResult {
		return DoctorResult{ID: "cov_info", Category: "test", Title: "Informational", Status: DoctorInfo, Detail: "v1"}
	}})
	RegisterDoctorCheck(DoctorCheck{ID: "cov_info", Category: "test", Title: "Informational", Run: func(context.Context, *client.Client) DoctorResult {
		return DoctorResult{ID: "cov_info", Category: "test", Title: "Informational", Status: DoctorInfo, Detail: "v2"}
	}})

	rec := env.do("admin", "GET", "/api/admin/doctor", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	body := covPlatJSON(t, rec)
	checks := body["checks"].([]interface{})
	byID := map[string]map[string]interface{}{}
	for _, c := range checks {
		m := c.(map[string]interface{})
		byID[m["id"].(string)] = m
	}
	for _, id := range []string{"docker_socket", "secret_key", "vault_key", "sqlite_db", "disk_space", "backup_config", "notification_channels", "proxy_origins", "demo_mode"} {
		require.Contains(t, byID, id)
		assert.NotEmpty(t, byID[id]["title"], id)
		assert.NotEmpty(t, byID[id]["category"], id)
		assert.Contains(t, []string{"pass", "warn", "fail", "info"}, byID[id]["status"], id)
	}
	assert.Equal(t, "pass", byID["docker_socket"]["status"])
	assert.Equal(t, "pass", byID["secret_key"]["status"])
	assert.Equal(t, "pass", byID["sqlite_db"]["status"])
	assert.Equal(t, "warn", byID["backup_config"]["status"])
	assert.Equal(t, "warn", byID["notification_channels"]["status"])
	assert.Equal(t, "fail", byID["cov_panic"]["status"], "a panicking probe fails alone")
	assert.Contains(t, byID["cov_panic"]["detail"], "kaboom")
	assert.Equal(t, "v2", byID["cov_info"]["detail"], "re-registering an ID replaces the check")

	summary := body["summary"].(map[string]interface{})
	assert.EqualValues(t, len(checks), summary["total"])
	counted := 0.0
	for _, k := range []string{"pass", "warn", "fail", "info"} {
		counted += summary[k].(float64)
	}
	assert.EqualValues(t, len(checks), counted)
	assert.GreaterOrEqual(t, summary["fail"], float64(1))
	_, err := time.Parse(time.RFC3339, body["checked_at"].(string))
	assert.NoError(t, err)

	for _, tc := range []struct {
		who  string
		want int
	}{{"", 401}, {"ghost", 403}, {"plain", 403}, {"health", 403}, {"deleter", 403}} {
		assert.Equal(t, tc.want, env.do(tc.who, "GET", "/api/admin/doctor", "").Code, tc.who)
	}

	t.Run("environment-dependent checks", func(t *testing.T) {
		origProxy := TrustProxy
		defer func() { TrustProxy = origProxy }()
		TrustProxy = true
		t.Setenv("ALLOWED_ORIGINS", "")
		t.Setenv("DEMO_MODE", "true")
		require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("1 = 1").Update("backup_enabled", true).Error)
		res := runDoctorChecks(context.Background(), nil)
		got := map[string]DoctorResult{}
		for _, r := range res {
			got[r.ID] = r
		}
		assert.Equal(t, DoctorWarn, got["proxy_origins"].Status)
		assert.Equal(t, DoctorInfo, got["demo_mode"].Status)
		assert.Equal(t, DoctorFail, got["docker_socket"].Status, "no Docker client")
		assert.NotEmpty(t, got["docker_socket"].FixHint)

		t.Setenv("ALLOWED_ORIGINS", "https://lh.example.test")
		TrustProxy = false
		got = map[string]DoctorResult{}
		for _, r := range runDoctorChecks(context.Background(), nil) {
			got[r.ID] = r
		}
		assert.Equal(t, DoctorPass, got["proxy_origins"].Status)
	})

	t.Run("docker ping failure is reported", func(t *testing.T) {
		down := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/_ping", 500, "no"}}}
		got := runDoctorChecks(context.Background(), down.client(t))
		for _, r := range got {
			if r.ID == "docker_socket" {
				assert.Equal(t, DoctorFail, r.Status)
				assert.Contains(t, r.Detail, "ping failed")
			}
		}
	})
}

func TestCovOnboardingUpgradeSnapshots(t *testing.T) {
	dir := covOnboardingDataDir(t)
	env := covPlatNewEnv(t, nil)
	snapDir := filepath.Join(dir, "snapshots")

	t.Run("no snapshots yet: empty array and the retention", func(t *testing.T) {
		rec := env.do("admin", "GET", "/api/admin/upgrade/snapshots", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, []interface{}{}, body["snapshots"])
		assert.EqualValues(t, onboardingRetainSnapshots, body["retained"])
	})

	t.Run("create: a real SQLite snapshot, 0600, audited, then listed", func(t *testing.T) {
		rec := env.do("admin", "POST", "/api/admin/upgrade/snapshot", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		snap := covPlatJSON(t, rec)
		name := snap["filename"].(string)
		assert.True(t, strings.HasPrefix(name, "lighthouse-snapshot-") && strings.HasSuffix(name, ".db"), name)
		assert.Equal(t, filepath.Join(snapDir, name), snap["path"])
		assert.Greater(t, snap["size_bytes"], float64(0))
		_, err := time.Parse(time.RFC3339, snap["created_at"].(string))
		assert.NoError(t, err)

		data, err := os.ReadFile(snap["path"].(string))
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(data), 16)
		assert.Equal(t, "SQLite format 3\x00", string(data[:16]))
		if st, err := os.Stat(snap["path"].(string)); err == nil && os.PathSeparator == '/' {
			assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
		}

		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "UPGRADE_SNAPSHOT").First(&audit).Error)
		assert.Equal(t, name, audit.Resource)
		assert.Equal(t, env.users["admin"].Username, audit.Username)

		list := covPlatJSON(t, env.do("admin", "GET", "/api/admin/upgrade/snapshots", ""))["snapshots"].([]interface{})
		require.Len(t, list, 1)
		assert.Equal(t, name, list[0].(map[string]interface{})["filename"])
	})

	t.Run("only the newest snapshots are retained; non-db files are ignored", func(t *testing.T) {
		require.NoError(t, os.WriteFile(filepath.Join(snapDir, "notes.txt"), []byte("x"), 0o600))
		require.NoError(t, os.Mkdir(filepath.Join(snapDir, "dir.db"), 0o700))
		for i := 0; i < onboardingRetainSnapshots+2; i++ {
			require.Equal(t, http.StatusOK, env.do("admin", "POST", "/api/admin/upgrade/snapshot", "").Code)
		}
		list := covPlatJSON(t, env.do("admin", "GET", "/api/admin/upgrade/snapshots", ""))["snapshots"].([]interface{})
		assert.Len(t, list, onboardingRetainSnapshots)
		for _, s := range list {
			assert.NotEqual(t, "notes.txt", s.(map[string]interface{})["filename"])
			assert.NotEqual(t, "dir.db", s.(map[string]interface{})["filename"])
		}
		for i := 1; i < len(list); i++ {
			assert.GreaterOrEqual(t, list[i-1].(map[string]interface{})["created_at"], list[i].(map[string]interface{})["created_at"], "newest first")
		}
	})

	t.Run("failure to create the snapshot directory is a 500", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
		t.Setenv("DB_PATH", filepath.Join(blocker, "lighthouse.db"))
		rec := env.do("admin", "POST", "/api/admin/upgrade/snapshot", "")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Failed to create snapshot")
	})

	t.Run("access control", func(t *testing.T) {
		for _, who := range []string{"", "ghost", "plain", "health", "deleter"} {
			want := http.StatusForbidden
			if who == "" {
				want = http.StatusUnauthorized
			}
			assert.Equal(t, want, env.do(who, "GET", "/api/admin/upgrade/snapshots", "").Code, who)
			before, _ := os.ReadDir(snapDir)
			assert.Equal(t, want, env.do(who, "POST", "/api/admin/upgrade/snapshot", "").Code, who)
			after, _ := os.ReadDir(snapDir)
			assert.Len(t, after, len(before), "a refused request creates no file")
		}
	})
}

func TestCovOnboardingSnapshotCLIHelpers(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DB_PATH", filepath.Join(dir, "live.db"))

	src := filepath.Join(dir, "src.db")
	require.NoError(t, os.WriteFile(src, []byte("SQLite format 3\x00 payload"), 0o600))
	dst := filepath.Join(dir, "copy.db")
	require.NoError(t, copyFileAtomic(src, dst))
	got, err := os.ReadFile(dst)
	require.NoError(t, err)
	assert.Equal(t, "SQLite format 3\x00 payload", string(got))
	assert.NoFileExists(t, dst+".tmp")
	assert.Error(t, copyFileAtomic(filepath.Join(dir, "missing.db"), dst))
	assert.Error(t, copyFileAtomic(src, filepath.Join(dir, "no-such-dir", "x.db")))

	// Rollback keeps a copy of the current database and restores the snapshot.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "live.db"), []byte("current"), 0o600))
	require.NoError(t, runRollbackDBCLI([]string{src}))
	restored, _ := os.ReadFile(filepath.Join(dir, "live.db"))
	assert.Equal(t, "SQLite format 3\x00 payload", string(restored))
	backups, _ := filepath.Glob(filepath.Join(dir, "live.db.pre-rollback-*"))
	require.Len(t, backups, 1)
	kept, _ := os.ReadFile(backups[0])
	assert.Equal(t, "current", string(kept))

	assert.ErrorContains(t, runRollbackDBCLI(nil), "usage")
	assert.ErrorContains(t, runRollbackDBCLI([]string{"  "}), "usage")
	assert.ErrorContains(t, runRollbackDBCLI([]string{filepath.Join(dir, "nope.db")}), "open snapshot")
	bad := filepath.Join(dir, "bad.db")
	require.NoError(t, os.WriteFile(bad, []byte("this is not sqlite at all"), 0o600))
	assert.ErrorContains(t, runRollbackDBCLI([]string{bad}), "not a valid SQLite 3")
	short := filepath.Join(dir, "short.db")
	require.NoError(t, os.WriteFile(short, []byte("tiny"), 0o600))
	assert.ErrorContains(t, runRollbackDBCLI([]string{short}), "not a valid SQLite 3")

	t.Setenv("DB_PATH", ":memory:")
	assert.ErrorContains(t, runRollbackDBCLI([]string{src}), "on-disk")
	assert.ErrorContains(t, runSnapshotCLI(nil), "on-disk")

	list, err := listUpgradeSnapshots(filepath.Join(dir, "does-not-exist"))
	require.NoError(t, err)
	assert.Empty(t, list)
	assert.NotNil(t, list)

	t.Run("snapshot without a database", func(t *testing.T) {
		orig := db.GormDB
		db.GormDB = nil
		defer func() { db.GormDB = orig }()
		_, err := createUpgradeSnapshot()
		assert.ErrorContains(t, err, "not initialized")
	})
}
