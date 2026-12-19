package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/golang-jwt/jwt/v5"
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

	e := buildRouter(nil, nil, false)
	var missing []string
	for _, rt := range e.Routes() {
		if rt.Method == "echo_route_not_found" || strings.HasPrefix(rt.Path, "/assets") || rt.Path == "/*" {
			continue
		}
		if _, ok := LookupRouteAnnotation(rt.Method, rt.Path); !ok {
			missing = append(missing, rt.Method+" "+rt.Path)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("unannotated routes (%d):\n%s", len(missing), strings.Join(missing, "\n"))
	}

	// Verify EVERY non-public/non-health/non-metrics route denies anonymous callers (401/403).
	for i, rt := range e.Routes() {
		if rt.Method == "echo_route_not_found" || strings.HasPrefix(rt.Path, "/assets") || rt.Path == "/*" {
			continue
		}
		ann, _ := LookupRouteAnnotation(rt.Method, rt.Path)
		if ann.Class == RoutePublic || ann.Class == RouteHealth || ann.Class == RouteMetrics {
			continue
		}
		p := strings.NewReplacer(":id", "1", ":name", "test", ":slug", "nginx", ":token", "tok", ":teamId", "1", ":channel", "slack").Replace(rt.Path)
		req := httptest.NewRequest(rt.Method, p, nil)
		req.RemoteAddr = fmt.Sprintf("10.1.%d.%d:1234", i/250, (i%250)+1)
		req.Header.Set(headerLightHouseClient, "web")
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
			t.Fatalf("anonymous %s %s expected 401/403, got %d", rt.Method, rt.Path, rec.Code)
		}
	}

	// Issue a real signed JWT for a non-admin viewer and verify admin-only middleware routes return 403.
	viewer := db.User{Username: "apiviewer", IsAdmin: false, IsActive: true, PasswordChanged: true, PasswordVersion: 1}
	_ = db.GormDB.Create(&viewer).Error
	claims := &UserClaims{
		ID:              int(viewer.ID),
		Username:        viewer.Username,
		IsAdmin:         false,
		IsActive:        true,
		PasswordChanged: true,
		PasswordVersion: 1,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
		},
	}
	tokStr, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(SECRET_KEY)
	if err != nil {
		t.Fatalf("sign viewer jwt: %v", err)
	}
	for i, rt := range e.Routes() {
		if rt.Method == "echo_route_not_found" || !strings.HasPrefix(rt.Path, "/api/admin/") {
			continue
		}
		p := strings.NewReplacer(":id", "1", ":name", "test", ":slug", "nginx", ":token", "tok", ":teamId", "1", ":channel", "slack").Replace(rt.Path)
		req := httptest.NewRequest(rt.Method, p, nil)
		req.RemoteAddr = fmt.Sprintf("10.2.%d.%d:1234", i/250, (i%250)+1)
		req.Header.Set(headerLightHouseClient, "web")
		req.Header.Set("Authorization", "Bearer "+tokStr)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest {
			t.Fatalf("non-admin %s %s expected 403, got %d", rt.Method, rt.Path, rec.Code)
		}
	}
}

func TestApicli_NoStaleAnnotationsAndAdminClassEnforced(t *testing.T) {
	setupTestDB()
	e := buildRouter(nil, nil, false)
	routed := map[string]bool{}
	for _, rt := range e.Routes() {
		routed[routeAnnKey(rt.Method, rt.Path)] = true
	}
	var stale []string
	for k := range AllRouteAnnotations() {
		if !routed[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Fatalf("annotations for routes that are not registered (%d):\n%s", len(stale), strings.Join(stale, "\n"))
	}

	viewer := db.User{Username: "apiviewer2", IsAdmin: false, IsActive: true, PasswordChanged: true, PasswordVersion: 1}
	if err := db.GormDB.Create(&viewer).Error; err != nil {
		t.Fatalf("create viewer: %v", err)
	}
	claims := &UserClaims{
		ID: int(viewer.ID), Username: viewer.Username, IsActive: true, PasswordChanged: true, PasswordVersion: 1,
		RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))},
	}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(SECRET_KEY)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	i := 0
	for k, ann := range AllRouteAnnotations() {
		if ann.Class != RouteAdmin && ann.Permission != "admin" {
			continue
		}
		parts := strings.SplitN(k, " ", 2)
		p := strings.NewReplacer(":id", "1", ":name", "test", ":slug", "nginx", ":token", "tok", ":teamId", "1", ":channel", "slack", ":rev", "1").Replace(parts[1])
		req := httptest.NewRequest(parts[0], p, nil)
		req.RemoteAddr = fmt.Sprintf("10.3.%d.%d:1234", i/250, (i%250)+1)
		i++
		req.Header.Set(headerLightHouseClient, "web")
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest {
			t.Errorf("non-admin %s expected 403, got %d", k, rec.Code)
		}
	}
}

func TestApicli_EventWebhookClientRefusesNonPublicAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()
	if err := postSignedWebhook(t.Context(), newPublicHTTPClient(2*time.Second), srv.URL, "", []byte(`{}`)); err == nil {
		t.Fatalf("expected the loopback test server to be refused")
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.5", "169.254.169.254", "100.64.0.1", "::1"} {
		if eventWebhookPublicIP(net.ParseIP(ip)) {
			t.Fatalf("%s must not be a public address", ip)
		}
	}
	if !eventWebhookPublicIP(net.ParseIP("8.8.8.8")) {
		t.Fatalf("8.8.8.8 should be public")
	}
	if err := validateEventWebhookEvents("attention.opened, *"); err != nil {
		t.Fatalf("known events rejected: %v", err)
	}
	if err := validateEventWebhookEvents("nope"); err == nil {
		t.Fatalf("unknown event accepted")
	}
}

func TestApicli_AttentionChangesBecomeWebhookEvents(t *testing.T) {
	setupTestDB()
	for len(eventWebhookQueue) > 0 {
		<-eventWebhookQueue
	}
	since := time.Now().Add(-time.Second)
	if _, err := RaiseAttention(AttentionInput{Key: "apicli:test", Title: "Disk full", Severity: AttentionHigh}); err != nil {
		t.Fatalf("raise: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	cursor := emitAttentionEvents(since)
	if !cursor.After(since) || len(eventWebhookQueue) != 1 {
		t.Fatalf("expected one attention.opened event, queue=%d", len(eventWebhookQueue))
	}
	if job := <-eventWebhookQueue; job.EventKind != eventAttentionOpened || job.EntityID != "apicli:test" {
		t.Fatalf("unexpected job %+v", job)
	}
	if _, err := ResolveAttention("apicli:test", "fixed"); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	emitAttentionEvents(cursor)
	select {
	case job := <-eventWebhookQueue:
		if job.EventKind != eventAttentionResolved {
			t.Fatalf("unexpected job %+v", job)
		}
	default:
		t.Fatalf("expected an attention.resolved event")
	}
	if len(eventWebhookQueue) != 0 {
		t.Fatalf("the opened event must not be repeated")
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
