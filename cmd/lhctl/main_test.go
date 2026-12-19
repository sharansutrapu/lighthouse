package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLhctl_CommandsAndAuth(t *testing.T) {
	var gotPath, gotMethod, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotMethod = r.Method
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/api/fail" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"ok": true})
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	code := runCLI([]string{"--url", srv.URL, "--token", "lh_pat_secret_123", "--json", "containers", "ls"}, &out, &errBuf)
	if code != 0 || gotPath != "/api/containers" || gotMethod != http.MethodGet {
		t.Fatalf("containers ls failed: code=%d path=%s method=%s err=%s", code, gotPath, gotMethod, errBuf.String())
	}
	if gotAuth != "Bearer lh_pat_secret_123" {
		t.Fatalf("expected bearer token header, got %q", gotAuth)
	}
	if strings.Contains(out.String(), "lh_pat_secret_123") || strings.Contains(errBuf.String(), "lh_pat_secret_123") {
		t.Fatalf("token leaked to output!")
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"--url", srv.URL, "--token", "pat", "ops", "run", "container.restart", "id=c1", "--dry-run"}, &out, &errBuf)
	if code != 0 || gotPath != "/api/ops/container.restart/run" || gotMethod != http.MethodPost {
		t.Fatalf("ops run failed: code=%d path=%s method=%s", code, gotPath, gotMethod)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"--url", srv.URL, "--token", "pat", "doctor"}, &out, &errBuf)
	if code != 0 || gotPath != "/api/admin/doctor" {
		t.Fatalf("doctor failed: code=%d path=%s", code, gotPath)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"version"}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "lhctl") {
		t.Fatalf("version failed: code=%d out=%s", code, out.String())
	}
}

func TestLhctl_InsecureSkipVerifyIsOptInAndLoud(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"ok": true})
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"--url", srv.URL, "doctor"}, &out, &errBuf); code != 0 {
		t.Fatalf("doctor failed: %s", errBuf.String())
	}
	if strings.Contains(errBuf.String(), "DISABLED") {
		t.Fatalf("TLS verification must be on by default: %s", errBuf.String())
	}

	errBuf.Reset()
	t.Setenv("LH_INSECURE_SKIP_VERIFY", "true")
	if code := runCLI([]string{"--url", srv.URL, "doctor"}, &out, &errBuf); code != 0 {
		t.Fatalf("doctor failed: %s", errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "DISABLED") {
		t.Fatalf("expected a loud warning when verification is skipped, got %q", errBuf.String())
	}
}

func TestLhctl_RefusesRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/steal", http.StatusFound)
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"--url", srv.URL, "--token", "pat", "doctor"}, &out, &errBuf); code == 0 {
		t.Fatal("a redirect must fail the command")
	}
	if !strings.Contains(errBuf.String(), "redirect") {
		t.Fatalf("expected a redirect error, got %q", errBuf.String())
	}
}

func TestPlaintextRemote(t *testing.T) {
	for url, want := range map[string]bool{
		"http://lighthouse.example.com":  true,
		"http://10.0.0.5:8080":           true,
		"http://localhost:8080":          false,
		"http://127.0.0.1:8080":          false,
		"http://[::1]:8080":              false,
		"https://lighthouse.example.com": false,
	} {
		if got := plaintextRemote(url); got != want {
			t.Errorf("plaintextRemote(%q) = %v, want %v", url, got, want)
		}
	}
}

func TestCell_NestedValuesAreCompactJSON(t *testing.T) {
	if got := cell(map[string]interface{}{"a": []interface{}{1.0, "x"}}); got != `{"a":[1,"x"]}` {
		t.Fatalf("unexpected cell: %s", got)
	}
	if got := cell("plain"); got != "plain" {
		t.Fatalf("unexpected cell: %s", got)
	}
}
