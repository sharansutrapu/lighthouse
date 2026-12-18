package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
