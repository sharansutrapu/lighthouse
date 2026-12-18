package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lighthouse/db"
)

func TestApicli_RouteAnnotationsAndMCPCoverage(t *testing.T) {
	setupTestDB()
	anns := AllRouteAnnotations()
	if len(anns) < 40 {
		t.Fatalf("expected >= 40 annotated routes, got %d", len(anns))
	}

	// Verify every MCP tool in agentopsToolRegistry has a valid scope classification.
	for name := range agentopsToolRegistry {
		cls := agentopsClassifyTool(name)
		if cls.Scope != "mcp:read" && cls.Scope != "mcp:write" && cls.Scope != "mcp:admin" {
			t.Fatalf("MCP tool %s has invalid scope %q", name, cls.Scope)
		}
	}

	// Verify unauthenticated request to /api/openapi.json is rejected by router JWT middleware.
	e := buildRouter(nil, nil, false)
	req := httptest.NewRequest(http.MethodGet, "/api/openapi.json", nil)
	req.Header.Set(headerLightHouseClient, "web")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
		t.Fatalf("expected 401/403 on anonymous /api/openapi.json, got %d", rec.Code)
	}

	// Verify non-admin viewer gets 403 on admin-annotated Wave 3 route.
	viewer := db.User{Username: "apiviewer", IsAdmin: false, IsActive: true}
	_ = db.GormDB.Create(&viewer).Error
	req2 := httptest.NewRequest(http.MethodGet, "/api/admin/doctor", nil)
	rec2 := httptest.NewRecorder()
	c2 := e.NewContext(req2, rec2)
	mockUserContext(c2, viewer.ID, false)
	if err := handleGETAdminDoctor(nil)(c2); err != nil {
		t.Fatalf("doctor handler err: %v", err)
	}
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin on /api/admin/doctor, got %d", rec2.Code)
	}
}

func TestApicli_OpenAPI31Structure(t *testing.T) {
	doc := buildOpenAPIDocument()
	if doc["openapi"] != "3.1.0" {
		t.Fatalf("expected openapi 3.1.0, got %v", doc["openapi"])
	}
	paths, ok := doc["paths"].(map[string]map[string]interface{})
	if !ok || len(paths) < 30 {
		t.Fatalf("expected >= 30 documented /api paths, got %d", len(paths))
	}
	seenIDs := map[string]bool{}
	for p, methods := range paths {
		for m, rawOp := range methods {
			op := rawOp.(map[string]interface{})
			id := op["operationId"].(string)
			if seenIDs[id] {
				t.Fatalf("duplicate operationId %q on %s %s", id, m, p)
			}
			seenIDs[id] = true
		}
	}
}

func TestApicli_EventWebhooksAndSSRF(t *testing.T) {
	setupTestDB()
	if err := validateEventWebhookURL("http://example.com/hook"); err == nil {
		t.Fatalf("expected http:// webhook URL to be rejected")
	}
	if err := validateEventWebhookURL("https://127.0.0.1/hook"); err == nil {
		t.Fatalf("expected loopback webhook URL to be rejected")
	}

	var gotSig string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-LightHouse-Signature")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	secret := "webhook-secret-123"
	payload, _ := json.Marshal(map[string]string{"event": "attention.opened", "id": "att-1", "title": "OOM"})
	if err := postSignedWebhook(t.Context(), srv.Client(), srv.URL, secret, payload); err != nil {
		t.Fatalf("postSignedWebhook err: %v", err)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(gotBody)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !strings.EqualFold(gotSig, want) {
		t.Fatalf("signature mismatch: got %q want %q", gotSig, want)
	}
}
