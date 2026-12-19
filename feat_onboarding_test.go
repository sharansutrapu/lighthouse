package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

func TestOnboardingDoctor_PanicSafeAndRedactedBundle(t *testing.T) {
	setupTestDB()
	RegisterDoctorCheck(DoctorCheck{
		ID:       "test_panic_probe",
		Category: "test",
		Title:    "Panic Probe",
		Run: func(ctx context.Context, cli *client.Client) DoctorResult {
			panic("boom")
		},
	})
	defer func() {
		doctorChecksMu.Lock()
		var kept []DoctorCheck
		for _, c := range doctorChecks {
			if c.ID != "test_panic_probe" {
				kept = append(kept, c)
			}
		}
		doctorChecks = kept
		doctorChecksMu.Unlock()
	}()

	results := runDoctorChecks(context.Background(), nil)
	foundPanic := false
	for _, r := range results {
		if r.ID == "test_panic_probe" {
			foundPanic = true
			if r.Status != DoctorFail {
				t.Fatalf("expected DoctorFail on panic, got %s", r.Status)
			}
		}
	}
	if !foundPanic {
		t.Fatalf("expected test_panic_probe in doctor results")
	}

	// Verify support bundle returns valid zip with redacted secrets.
	t.Setenv("SECRET_KEY", "super-secret-value-that-must-not-leak-123456")
	e := echo.New()
	admin := db.User{Username: "docadmin", IsAdmin: true, IsActive: true}
	_ = db.GormDB.Create(&admin).Error
	req := httptest.NewRequest(http.MethodGet, "/api/admin/support-bundle", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	mockUserContext(c, admin.ID, true)

	if err := handleGETAdminSupportBundle(nil)(c); err != nil {
		t.Fatalf("support bundle handler error: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "super-secret-value-that-must-not-leak-123456") {
		t.Fatalf("support bundle leaked SECRET_KEY!")
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("invalid zip: %v", err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	for _, want := range []string{"doctor.json", "version.json", "config_redacted.json", "recent_audit.json"} {
		if !names[want] {
			t.Fatalf("missing %s in support bundle", want)
		}
	}
}

func TestOnboardingUpgrade_SnapshotAndPrune(t *testing.T) {
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "lighthouse.db")
	t.Setenv("DB_PATH", dbFile)
	if err := db.InitDB(dbFile); err != nil {
		t.Fatalf("init db: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.GormDB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})

	for i := 0; i < 7; i++ {
		if _, err := createUpgradeSnapshot(); err != nil {
			t.Fatalf("snapshot %d: %v", i, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	snaps, err := listUpgradeSnapshots(onboardingSnapshotDir())
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(snaps) != onboardingRetainSnapshots {
		t.Fatalf("expected %d retained snapshots, got %d", onboardingRetainSnapshots, len(snaps))
	}

	// Verify rollback-db rejects invalid SQLite file.
	bad := filepath.Join(dir, "bad.db")
	_ = os.WriteFile(bad, []byte("not sqlite"), 0o600)
	if err := runRollbackDBCLI([]string{bad}); err == nil {
		t.Fatalf("expected rollback-db to reject non-sqlite file")
	}
}

func TestOnboardingSetupAndDemoMode(t *testing.T) {
	setupTestDB()
	e := echo.New()
	admin := db.User{Username: "setupadmin", IsAdmin: true, IsActive: true}
	_ = db.GormDB.Create(&admin).Error

	req := httptest.NewRequest(http.MethodPost, "/api/setup/dismiss", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	mockUserContext(c, admin.ID, true)
	if err := handlePOSTSetupDismiss(true)(c); err != nil {
		t.Fatalf("dismiss err: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/setup/status", nil)
	rec2 := httptest.NewRecorder()
	c2 := e.NewContext(req2, rec2)
	mockUserContext(c2, admin.ID, true)
	if err := handleGETSetupStatus(nil)(c2); err != nil {
		t.Fatalf("status err: %v", err)
	}
	var body map[string]interface{}
	_ = json.Unmarshal(rec2.Body.Bytes(), &body)
	if body["dismissed"] != true {
		t.Fatalf("expected dismissed=true, got %v", body["dismissed"])
	}

	// Demo mode blocks POSTs except auth routes.
	t.Setenv("DEMO_MODE", "true")
	mw := demoReadOnlyMiddleware()(func(c echo.Context) error {
		return c.String(http.StatusOK, "ok")
	})

	mutReq := httptest.NewRequest(http.MethodPost, "/api/stacks/1/deploy", nil)
	mutRec := httptest.NewRecorder()
	if err := mw(e.NewContext(mutReq, mutRec)); err != nil {
		t.Fatalf("mw err: %v", err)
	}
	if mutRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 in demo mode, got %d", mutRec.Code)
	}

	loginReq := httptest.NewRequest(http.MethodPost, "/api/token", nil)
	loginRec := httptest.NewRecorder()
	if err := mw(e.NewContext(loginReq, loginRec)); err != nil {
		t.Fatalf("mw login err: %v", err)
	}
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected /api/token allowed in demo mode, got %d", loginRec.Code)
	}
}

func TestOnboardingSetupStepRoutesExistInFrontend(t *testing.T) {
	setupTestDB()
	// Routes registered in frontend/src/router and frontend/src/features/*.
	known := map[string]bool{"/account": true, "/admin": true, "/doctor": true, "/catalog": true, "/setup": true}
	status := computeSetupStatus(context.Background(), nil)
	steps, ok := status["steps"].([]SetupStep)
	if !ok || len(steps) == 0 {
		t.Fatalf("expected setup steps, got %v", status["steps"])
	}
	for _, st := range steps {
		if !known[st.Route] {
			t.Errorf("step %s links to %q, which is not a frontend route", st.ID, st.Route)
		}
		if st.Route == "/settings" {
			t.Errorf("step %s still points at /settings", st.ID)
		}
	}
	for _, st := range steps {
		if st.ID == "admin_account" && st.Route != "/account" {
			t.Errorf("admin password step must open /account, got %q", st.Route)
		}
	}
}

func TestOnboardingAlertChannelConfigured_CountsNativeChannels(t *testing.T) {
	if alertChannelConfigured(db.Setting{}) {
		t.Fatalf("no channel is configured on a fresh install")
	}
	if !alertChannelConfigured(db.Setting{SlackWebhookUrl: "https://hooks.example/x"}) {
		t.Fatalf("a global webhook counts as a channel")
	}

	oldSecret := alerts.SecretGetter
	t.Cleanup(func() { alerts.SecretGetter = oldSecret })
	alerts.SecretGetter = func(key string) string {
		if key == alerts.ChannelSettingKey(alerts.ChannelDiscord, "webhook_url") {
			return "https://discord.com/api/webhooks/1/abc"
		}
		return ""
	}
	if !alertChannelConfigured(db.Setting{}) {
		t.Fatalf("a configured native channel (Discord) counts as a channel")
	}
}
