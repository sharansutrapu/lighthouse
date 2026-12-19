package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateBaseURL_SSRF(t *testing.T) {
	if err := ValidateBaseURL("http://169.254.169.254/latest/meta-data"); err == nil {
		t.Fatalf("expected metadata IP to be blocked")
	}
	if err := ValidateBaseURL("http://localhost:11434/v1"); err == nil {
		t.Fatalf("expected localhost to be blocked without ALLOW_LOCAL_AI")
	}
	t.Setenv("ALLOW_LOCAL_AI", "true")
	if err := ValidateBaseURL("http://localhost:11434/v1"); err != nil {
		t.Fatalf("expected localhost allowed when ALLOW_LOCAL_AI=true: %v", err)
	}
}

func TestValidateBaseURL_RejectsCredentialsAndOtherMetadataAddresses(t *testing.T) {
	for _, raw := range []string{
		"https://user:pass@api.example.com/v1",
		"http://[fd00:ec2::254]/latest",
		"http://100.100.100.200/latest",
		"http://0.0.0.0:11434/v1",
	} {
		if err := ValidateBaseURL(raw); err == nil {
			t.Errorf("expected %q to be rejected", raw)
		}
	}
}

func TestClientComplete_RefusesRedirectsAndOversizedResponses(t *testing.T) {
	t.Setenv("ALLOW_LOCAL_AI", "true")
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest", http.StatusFound)
	}))
	defer redirector.Close()
	cli, err := NewClient(Config{Enabled: true, BaseURL: redirector.URL, APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Complete(context.Background(), "s", "u"); err == nil {
		t.Fatal("a redirect must not be followed")
	}

	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, maxResponseBytes+10))
	}))
	defer big.Close()
	cli, err = NewClient(Config{Enabled: true, BaseURL: big.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Complete(context.Background(), "s", "u"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected a too-large error, got %v", err)
	}
}

func TestClientComplete_BlocksLoopbackAtConnectionTime(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the request must never reach a loopback server")
	}))
	defer srv.Close()

	t.Setenv("ALLOW_LOCAL_AI", "true")
	cli, err := NewClient(Config{Enabled: true, BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ALLOW_LOCAL_AI", "false")
	if _, err := cli.Complete(context.Background(), "s", "u"); err == nil {
		t.Fatal("expected the dial guard to refuse a loopback address")
	}
}

func TestClientComplete(t *testing.T) {
	t.Setenv("ALLOW_LOCAL_AI", "true")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"choices": []map[string]interface{}{
				{"message": map[string]string{"content": "OOMKilled due to 512Mi limit"}},
			},
		})
	}))
	defer srv.Close()

	cli, err := NewClient(Config{Enabled: true, BaseURL: srv.URL, Model: "test-model"})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	out, err := cli.Complete(context.Background(), "sys", "user")
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if out != "OOMKilled due to 512Mi limit" {
		t.Fatalf("unexpected output: %s", out)
	}
}
