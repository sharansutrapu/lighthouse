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
