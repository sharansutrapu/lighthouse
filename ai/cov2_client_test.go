package ai

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCov2ValidateBaseURL_Invalid(t *testing.T) {
	for _, raw := range []string{
		"http://%zz",
		"ftp://api.example.com",
		"http:///path",
		"http://metadata.google.internal/computeMetadata",
		"http://foo.localhost:8080/v1",
		"http://127.0.0.1:11434/v1",
		"http://[fe80::1]/v1",
		"http://224.0.0.1/v1",
	} {
		if err := ValidateBaseURL(raw); err == nil {
			t.Errorf("expected %q to be rejected", raw)
		}
	}
	for _, raw := range []string{"https://api.openai.com/v1", "  https://api.example.com  ", "http://8.8.8.8/v1"} {
		if err := ValidateBaseURL(raw); err != nil {
			t.Errorf("expected %q to be accepted: %v", raw, err)
		}
	}
	t.Setenv("ALLOW_LOCAL_AI", "TRUE")
	if err := ValidateBaseURL("http://127.0.0.1:11434/v1"); err != nil {
		t.Errorf("loopback IP must be allowed with ALLOW_LOCAL_AI: %v", err)
	}
	if err := ValidateBaseURL("http://169.254.169.254/"); err == nil {
		t.Error("metadata IP must stay blocked even when local AI is allowed")
	}
}

func TestCov2GuardDial(t *testing.T) {
	if err := guardDial("tcp", "not-an-address", nil); err == nil {
		t.Error("address without port must be rejected")
	}
	if err := guardDial("tcp", "example.com:443", nil); err == nil || !strings.Contains(err.Error(), "unexpected dial address") {
		t.Errorf("hostnames must be rejected at dial time, got %v", err)
	}
	if err := guardDial("tcp", "169.254.169.254:80", nil); err == nil {
		t.Error("metadata address must be blocked")
	}
	if err := guardDial("tcp", "127.0.0.1:80", nil); err == nil {
		t.Error("loopback must be blocked by default")
	}
	if err := guardDial("tcp", "8.8.8.8:443", nil); err != nil {
		t.Errorf("public address must be allowed: %v", err)
	}
	t.Setenv("ALLOW_LOCAL_AI", "true")
	if err := guardDial("tcp", "127.0.0.1:80", nil); err != nil {
		t.Errorf("loopback allowed with ALLOW_LOCAL_AI: %v", err)
	}
	if err := checkIP(net.ParseIP("100.100.100.200"), true); err == nil {
		t.Error("alibaba metadata IP must be blocked")
	}
}

func TestCov2NewClient(t *testing.T) {
	cli, err := NewClient(Config{Enabled: false, BaseURL: "ftp://ignored"})
	if err != nil || cli.Enabled() {
		t.Fatalf("disabled client must not validate or enable: %v", err)
	}
	if _, err := cli.Complete(context.Background(), "s", "u"); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled client must refuse Complete, got %v", err)
	}
	var nilClient *Client
	if nilClient.Enabled() {
		t.Fatal("nil client must report disabled")
	}
	if _, err := NewClient(Config{Enabled: true, BaseURL: "http://169.254.169.254"}); err == nil {
		t.Fatal("enabled client with blocked URL must fail")
	}
	cli, err = NewClient(Config{Enabled: true, BaseURL: "https://api.example.com/v1"})
	if err != nil {
		t.Fatal(err)
	}
	if cli.cfg.Timeout != 15*time.Second || cli.cfg.Model != "gpt-4o-mini" || cli.http.Timeout != 15*time.Second {
		t.Fatalf("defaults not applied: %+v", cli.cfg)
	}
	cli, _ = NewClient(Config{Enabled: true, BaseURL: "https://api.example.com/v1", Model: "m", Timeout: time.Second})
	if cli.cfg.Model != "m" || cli.cfg.Timeout != time.Second {
		t.Fatalf("explicit settings overwritten: %+v", cli.cfg)
	}
}

func TestCov2Complete_RequestShapeAndErrors(t *testing.T) {
	t.Setenv("ALLOW_LOCAL_AI", "true")
	var gotAuth, gotPath, gotCT string
	var gotBody map[string]interface{}
	mode := "ok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath, gotCT = r.Header.Get("Authorization"), r.URL.Path, r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		switch mode {
		case "500":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "badjson":
			_, _ = w.Write([]byte("{not json"))
		case "empty":
			_, _ = w.Write([]byte(`{"choices":[]}`))
		default:
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"hi"}}]}`))
		}
	}))
	defer srv.Close()

	cli, err := NewClient(Config{Enabled: true, BaseURL: srv.URL + "/v1/", APIKey: "secret", Model: "m1"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := cli.Complete(context.Background(), "SYS", "USR")
	if err != nil || out != "hi" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if gotAuth != "Bearer secret" || gotPath != "/v1/chat/completions" || gotCT != "application/json" {
		t.Fatalf("unexpected request headers/path: %q %q %q", gotAuth, gotPath, gotCT)
	}
	msgs, _ := gotBody["messages"].([]interface{})
	if gotBody["model"] != "m1" || len(msgs) != 2 || !strings.Contains(cov2JSON(msgs), "SYS") || !strings.Contains(cov2JSON(msgs), "USR") {
		t.Fatalf("unexpected payload: %v", gotBody)
	}

	cli.cfg.APIKey = ""
	for _, tc := range []struct{ mode, want string }{{"500", "HTTP 500"}, {"badjson", "invalid character"}, {"empty", "empty AI response"}} {
		mode = tc.mode
		if _, err := cli.Complete(context.Background(), "s", "u"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("mode %s: expected %q, got %v", tc.mode, tc.want, err)
		}
	}

	mode = "ok"
	gotAuth = "unset"
	if _, err := cli.Complete(context.Background(), "s", "u"); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "" {
		t.Fatalf("no Authorization header expected without API key, got %q", gotAuth)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cli.Complete(ctx, "s", "u"); err == nil {
		t.Fatal("cancelled context must fail")
	}
	cli.cfg.BaseURL = "http://%zz"
	if _, err := cli.Complete(context.Background(), "s", "u"); err == nil {
		t.Fatal("unparseable endpoint must fail")
	}
}

func cov2JSON(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}
