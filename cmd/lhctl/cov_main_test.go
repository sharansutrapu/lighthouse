package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type covReq struct {
	Method      string
	Path        string
	Query       string
	Auth        string
	ContentType string
	Body        string
}

type covRecorder struct {
	mu   sync.Mutex
	reqs []covReq
}

func (r *covRecorder) last(t *testing.T) covReq {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reqs) == 0 {
		t.Fatal("server saw no request")
	}
	return r.reqs[len(r.reqs)-1]
}

func (r *covRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reqs)
}

func covServer(t *testing.T, status int, body string) (*httptest.Server, *covRecorder) {
	t.Helper()
	rec := &covRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, covReq{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(b)})
		rec.mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

func covRun(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv("LH_URL", "")
	t.Setenv("LH_TOKEN", "")
	t.Setenv("LH_INSECURE_SKIP_VERIFY", "")
	var out, errBuf bytes.Buffer
	code := runCLI(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestCovCommandsRouting(t *testing.T) {
	srv, rec := covServer(t, 200, `{"ok":true}`)
	tests := []struct {
		name        string
		args        []string
		method      string
		path        string
		query       string
		body        string // compared as JSON when non-empty
		wantErr     string // non-empty => expect exit 1 with this stderr substring and no request
		wantRequest bool
	}{
		{"containers default", []string{"containers"}, "GET", "/api/containers", "", "", "", true},
		{"containers ls", []string{"containers", "ls"}, "GET", "/api/containers", "", "", "", true},
		{"logs default tail", []string{"containers", "logs", "c1"}, "GET", "/api/containers/c1/logs", "tail=100", "", "", true},
		{"logs tail before id", []string{"containers", "logs", "--tail", "50", "c1"}, "GET", "/api/containers/c1/logs", "tail=50", "", "", true},
		{"logs tail after id", []string{"containers", "logs", "c1", "--tail", "7"}, "GET", "/api/containers/c1/logs", "tail=7", "", "", true},
		{"logs tail value is escaped", []string{"containers", "logs", "c1", "--tail", "5&x=1"}, "GET", "/api/containers/c1/logs", "tail=5%26x%3D1", "", "", true},
		{"logs id escaped", []string{"containers", "logs", "a/b c"}, "GET", "/api/containers/a%2Fb%20c/logs", "tail=100", "", "", true},
		{"logs dangling --tail", []string{"containers", "logs", "c1", "--tail"}, "GET", "/api/containers/c1/logs", "tail=100", "", "", true},
		{"logs without id", []string{"containers", "logs"}, "", "", "", "", "container id required", false},
		{"logs only flags", []string{"containers", "logs", "--tail", "5"}, "", "", "", "", "container id required", false},
		{"start", []string{"containers", "start", "c1"}, "POST", "/api/containers/c1/action", "", `{"action":"start"}`, "", true},
		{"stop", []string{"containers", "stop", "c1"}, "POST", "/api/containers/c1/action", "", `{"action":"stop"}`, "", true},
		{"restart", []string{"containers", "restart", "c1"}, "POST", "/api/containers/c1/action", "", `{"action":"restart"}`, "", true},
		{"start without id", []string{"containers", "start"}, "", "", "", "", "container id required", false},
		{"unknown container sub", []string{"containers", "kill", "c1"}, "", "", "", "", `unknown containers subcommand "kill"`, false},
		{"ops default", []string{"ops"}, "GET", "/api/ops", "", "", "", true},
		{"ops ls", []string{"ops", "ls"}, "GET", "/api/ops", "", "", "", true},
		{"ops run plain", []string{"ops", "run", "x.y"}, "POST", "/api/ops/x.y/run", "", `{"params":{},"dry_run":false}`, "", true},
		{"ops run params dry", []string{"ops", "run", "x.y", "a=1", "b=c=d", "novalue", "--dry-run"}, "POST", "/api/ops/x.y/run", "", `{"params":{"a":"1","b":"c=d"},"dry_run":true}`, "", true},
		{"ops run no id", []string{"ops", "run"}, "", "", "", "", "usage: ops ls", false},
		{"ops unknown", []string{"ops", "nuke"}, "", "", "", "", "usage: ops ls", false},
		{"attention default", []string{"attention"}, "GET", "/api/attention", "", "", "", true},
		{"attention ls", []string{"attention", "ls"}, "GET", "/api/attention", "", "", "", true},
		{"attention ack", []string{"attention", "ack", "9"}, "POST", "/api/attention/9/ack", "", `{}`, "", true},
		{"attention snooze default", []string{"attention", "snooze", "9"}, "POST", "/api/attention/9/snooze", "", `{"duration":"1h"}`, "", true},
		{"attention snooze custom", []string{"attention", "snooze", "9", "30m"}, "POST", "/api/attention/9/snooze", "", `{"duration":"30m"}`, "", true},
		{"attention ack no id", []string{"attention", "ack"}, "", "", "", "", "attention id required", false},
		{"attention unknown", []string{"attention", "delete", "1"}, "", "", "", "", `unknown attention subcommand "delete"`, false},
		{"stacks default", []string{"stacks"}, "GET", "/api/stacks", "", "", "", true},
		{"stacks deploy", []string{"stacks", "deploy", "s1"}, "POST", "/api/stacks/s1/deploy", "", `{}`, "", true},
		{"stacks stop", []string{"stacks", "stop", "s1"}, "POST", "/api/stacks/s1/stop", "", `{}`, "", true},
		{"stacks no id", []string{"stacks", "deploy"}, "", "", "", "", "stack id required", false},
		{"stacks unknown", []string{"stacks", "rm", "s1"}, "", "", "", "", `unknown stacks subcommand "rm"`, false},
		{"gitops default", []string{"gitops"}, "GET", "/api/gitops/projects", "", "", "", true},
		{"gitops sync", []string{"gitops", "sync", "3"}, "POST", "/api/gitops/projects/3/sync", "", `{}`, "", true},
		{"gitops sync no id", []string{"gitops", "sync"}, "", "", "", "", "usage: gitops ls", false},
		{"gitops unknown", []string{"gitops", "x"}, "", "", "", "", "usage: gitops ls", false},
		{"backup default", []string{"backup"}, "GET", "/api/backup/list", "", "", "", true},
		{"backup ls", []string{"backup", "ls"}, "GET", "/api/backup/list", "", "", "", true},
		{"backup run", []string{"backup", "run"}, "POST", "/api/backup/run", "", `{}`, "", true},
		{"backup unknown", []string{"backup", "wipe"}, "", "", "", "", "usage: backup ls", false},
		{"users", []string{"users", "ls"}, "GET", "/api/users", "", "", "", true},
		{"audit", []string{"audit", "tail"}, "GET", "/api/audit", "limit=50", "", "", true},
		{"doctor", []string{"doctor"}, "GET", "/api/admin/doctor", "", "", "", true},
		{"unknown command", []string{"frobnicate"}, "", "", "", "", `unknown command "frobnicate"`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := rec.count()
			code, _, stderr := covRun(t, append([]string{"--url", srv.URL, "--token", "tok"}, tc.args...)...)
			if tc.wantErr != "" {
				if code != 1 || !strings.Contains(stderr, tc.wantErr) {
					t.Fatalf("code=%d stderr=%q, want exit 1 with %q", code, stderr, tc.wantErr)
				}
				if rec.count() != before {
					t.Fatal("no request may be sent on usage errors")
				}
				return
			}
			if code != 0 {
				t.Fatalf("code=%d stderr=%q", code, stderr)
			}
			got := rec.last(t)
			if got.Method != tc.method || got.Path != tc.path || got.Query != tc.query {
				t.Fatalf("got %s %s?%s, want %s %s?%s", got.Method, got.Path, got.Query, tc.method, tc.path, tc.query)
			}
			if got.Auth != "Bearer tok" {
				t.Errorf("auth header %q", got.Auth)
			}
			if tc.body == "" {
				if got.Body != "" || got.ContentType != "" {
					t.Errorf("GET must not carry a body/content-type: %+v", got)
				}
				return
			}
			if got.ContentType != "application/json" {
				t.Errorf("content-type %q", got.ContentType)
			}
			var a, b interface{}
			if json.Unmarshal([]byte(got.Body), &a) != nil || json.Unmarshal([]byte(tc.body), &b) != nil {
				t.Fatalf("bad json: %q / %q", got.Body, tc.body)
			}
			ab, _ := json.Marshal(a)
			bb, _ := json.Marshal(b)
			if string(ab) != string(bb) {
				t.Errorf("body %s, want %s", ab, bb)
			}
		})
	}
}

func TestCovRunCLI_FlagsAndExitCodes(t *testing.T) {
	code, out, _ := covRun(t)
	if code != 0 || !strings.Contains(out, "Usage:") || !strings.Contains(out, "containers ls|start") {
		t.Errorf("no args: code=%d out=%q", code, out)
	}
	code, out, _ = covRun(t, "--url", "http://x", "--json")
	if code != 0 || !strings.Contains(out, "Commands:") {
		t.Errorf("flags only prints usage: code=%d", code)
	}
	if code, _, stderr := covRun(t, "--bogus-flag", "doctor"); code != 2 || !strings.Contains(stderr, "bogus-flag") {
		t.Errorf("bad flag: code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := covRun(t, "doctor"); code != 2 || !strings.Contains(stderr, "--url or LH_URL is required") {
		t.Errorf("missing url: code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := covRun(t, "--url", "   /  ", "doctor"); code != 2 {
		t.Errorf("blank url: code=%d stderr=%q", code, stderr)
	}
	// version works without a URL and is never blocked by a missing token.
	if code, out, _ := covRun(t, "version"); code != 0 || out != "lhctl "+lhctlVersion+"\n" {
		t.Errorf("version: %d %q", code, out)
	}
	if code, out, _ := covRun(t, "--json", "version"); code != 0 || !strings.HasPrefix(out, "lhctl ") {
		t.Errorf("version with flags: %d %q", code, out)
	}
	if code, _, _ := covRun(t, "-h"); code != 2 {
		t.Errorf("-h exits 2 (flag.ErrHelp), got %d", code)
	}
}

func TestCovRunCLI_EnvAndTokenHandling(t *testing.T) {
	srv, rec := covServer(t, 200, `[]`)

	t.Setenv("LH_URL", srv.URL+"///")
	t.Setenv("LH_TOKEN", "  env-token \n")
	t.Setenv("LH_INSECURE_SKIP_VERIFY", "")
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"doctor"}, &out, &errBuf); code != 0 {
		t.Fatalf("env config: %d %s", code, errBuf.String())
	}
	if got := rec.last(t); got.Auth != "Bearer env-token" || got.Path != "/api/admin/doctor" {
		t.Errorf("env config not applied/trimmed: %+v", got)
	}

	// Flags override the environment.
	out.Reset()
	if code := runCLI([]string{"--token", "flag-token", "--url", srv.URL, "doctor"}, &out, &errBuf); code != 0 {
		t.Fatal(errBuf.String())
	}
	if got := rec.last(t); got.Auth != "Bearer flag-token" {
		t.Errorf("flag must override env: %+v", got)
	}

	// No token => no Authorization header at all.
	t.Setenv("LH_TOKEN", "")
	if code := runCLI([]string{"doctor"}, &out, &errBuf); code != 0 {
		t.Fatal(errBuf.String())
	}
	if got := rec.last(t); got.Auth != "" {
		t.Errorf("unexpected auth header %q", got.Auth)
	}
}

func TestCovEnvTrue(t *testing.T) {
	for v, want := range map[string]bool{
		"1": true, "true": true, "TRUE": true, " Yes ": true, "on": true,
		"": false, "0": false, "false": false, "no": false, "off": false, "2": false, "truee": false,
	} {
		t.Setenv("COV_ENV_TRUE", v)
		if got := envTrue("COV_ENV_TRUE"); got != want {
			t.Errorf("envTrue(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestCovPlaintextRemote_Extra(t *testing.T) {
	for raw, want := range map[string]bool{
		"HTTP://example.com":         true,
		"http://LOCALHOST:1":         false,
		"http://[::ffff:127.0.0.1]":  false,
		"http://127.9.9.9":           false,
		"http://0.0.0.0":             true,
		"ftp://example.com":          false,
		"://bad":                     false,
		"example.com":                false,
		"http://192.168.1.1":         true,
		"https://[2001:db8::1]:8443": false,
	} {
		if got := plaintextRemote(raw); got != want {
			t.Errorf("plaintextRemote(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestCovPlaintextWarning(t *testing.T) {
	srv, _ := covServer(t, 200, `{}`)
	port := strings.TrimPrefix(srv.URL, "http://127.0.0.1")
	_, _, stderr := covRun(t, "--url", "http://0.0.0.0"+port, "--token", "tok", "doctor")
	if !strings.Contains(stderr, "token is sent over plain HTTP") {
		t.Errorf("expected plain-HTTP warning, got %q", stderr)
	}
	_, _, stderr = covRun(t, "--url", "http://0.0.0.0"+port, "doctor")
	if strings.Contains(stderr, "plain HTTP") {
		t.Errorf("no token => no warning, got %q", stderr)
	}
	_, _, stderr = covRun(t, "--url", srv.URL, "--token", "tok", "doctor")
	if strings.Contains(stderr, "plain HTTP") {
		t.Errorf("loopback must not warn, got %q", stderr)
	}
}

func TestCovTLS(t *testing.T) {
	var hits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`{"secure":true}`))
	}))
	defer srv.Close()

	code, _, stderr := covRun(t, "--url", srv.URL, "--token", "tok", "doctor")
	if code != 1 || hits != 0 || !strings.Contains(strings.ToLower(stderr), "certificate") {
		t.Fatalf("self-signed cert must be rejected by default: code=%d hits=%d stderr=%q", code, hits, stderr)
	}
	code, out, stderr := covRun(t, "--url", srv.URL, "--token", "tok", "--insecure-skip-verify", "doctor")
	if code != 0 || hits != 1 || !strings.Contains(stderr, "WARNING: TLS certificate verification is DISABLED") || !strings.Contains(out, "secure") {
		t.Fatalf("opt-in flag: code=%d hits=%d stderr=%q out=%q", code, hits, stderr, out)
	}
	t.Setenv("LH_INSECURE_SKIP_VERIFY", "1")
	var o, e bytes.Buffer
	if code := runCLI([]string{"--url", srv.URL, "doctor"}, &o, &e); code != 0 || !strings.Contains(e.String(), "DISABLED") {
		t.Fatalf("env opt-in: code=%d stderr=%q", code, e.String())
	}
	// The explicit flag can turn the env opt-in back off.
	o.Reset()
	e.Reset()
	if code := runCLI([]string{"--insecure-skip-verify=false", "--url", srv.URL, "doctor"}, &o, &e); code != 1 {
		t.Fatalf("flag=false must win over env: code=%d stderr=%q", code, e.String())
	}
}

func TestCovRedirectsRefusedAndNotFollowed(t *testing.T) {
	var targetHits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		if r.Header.Get("Authorization") != "" {
			t.Error("token replayed to redirect target")
		}
	}))
	defer target.Close()
	for _, status := range []int{301, 302, 303, 307, 308} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/steal", status)
		}))
		code, out, stderr := covRun(t, "--url", srv.URL, "--token", "secret", "backup", "run")
		srv.Close()
		if code != 1 || !strings.Contains(stderr, "refusing to follow a redirect") || out != "" {
			t.Errorf("status %d: code=%d out=%q stderr=%q", status, code, out, stderr)
		}
		if strings.Contains(stderr, "secret") {
			t.Errorf("token leaked in error: %q", stderr)
		}
	}
	if targetHits != 0 {
		t.Errorf("redirect target was contacted %d times", targetHits)
	}
}

func TestCovHTTPErrors(t *testing.T) {
	for _, status := range []int{400, 401, 403, 404, 409, 500, 502} {
		srv, _ := covServer(t, status, `  {"error":"nope"}  `)
		code, out, stderr := covRun(t, "--url", srv.URL, "doctor")
		if code != 1 || out != "" || stderr != "error: HTTP "+covItoa(status)+": {\"error\":\"nope\"}\n" {
			t.Errorf("status %d: code=%d out=%q stderr=%q", status, code, out, stderr)
		}
	}
	// 3xx without Location is surfaced as success (nothing to follow).
	srv, _ := covServer(t, 304, "")
	if code, _, _ := covRun(t, "--url", srv.URL, "doctor"); code != 0 {
		t.Errorf("304 code=%d", code)
	}
}

func covItoa(i int) string { return strconv.Itoa(i) }

func TestCovErrorBodyTruncated(t *testing.T) {
	srv, _ := covServer(t, 500, strings.Repeat("x", 5000)+"SECRETTAIL")
	_, _, stderr := covRun(t, "--url", srv.URL, "doctor")
	if strings.Contains(stderr, "SECRETTAIL") || len(stderr) > 512+len("error: HTTP 500: ...\n") || !strings.HasSuffix(stderr, "...\n") {
		t.Errorf("error body not truncated: len=%d", len(stderr))
	}
	srv2, _ := covServer(t, 500, strings.Repeat("y", 512))
	_, _, stderr = covRun(t, "--url", srv2.URL, "doctor")
	if strings.Contains(stderr, "...") {
		t.Errorf("512-byte body must not be truncated: %q", stderr)
	}
	srv3, _ := covServer(t, 500, "")
	if _, _, stderr = covRun(t, "--url", srv3.URL, "doctor"); stderr != "error: HTTP 500: \n" {
		t.Errorf("empty body: %q", stderr)
	}
}

func TestCovTransportErrors(t *testing.T) {
	srv, _ := covServer(t, 200, `{}`)
	closedURL := srv.URL
	srv.Close()
	if code, _, stderr := covRun(t, "--url", closedURL, "--token", "tok", "doctor"); code != 1 || !strings.HasPrefix(stderr, "error: ") || strings.Contains(stderr, "tok\n") {
		t.Errorf("connection refused: code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := covRun(t, "--url", "http://[::1", "doctor"); code != 1 || stderr == "" {
		t.Errorf("malformed url: code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := covRun(t, "--url", "gopher://x", "doctor"); code != 1 || !strings.Contains(stderr, "unsupported protocol scheme") {
		t.Errorf("unsupported scheme: code=%d stderr=%q", code, stderr)
	}

	// Server dies mid-body.
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
		_ = buf.Flush()
		_ = conn.Close()
	}))
	defer broken.Close()
	if code, _, stderr := covRun(t, "--url", broken.URL, "doctor"); code != 1 || !strings.Contains(stderr, "unexpected EOF") {
		t.Errorf("truncated body: code=%d stderr=%q", code, stderr)
	}
}

func TestCovOutputFormats(t *testing.T) {
	run := func(body string, extra ...string) (int, string) {
		srv, _ := covServer(t, 200, body)
		code, out, stderr := covRun(t, append(append([]string{"--url", srv.URL}, extra...), "doctor")...)
		if code != 0 {
			t.Fatalf("body %q: code=%d stderr=%q", body, code, stderr)
		}
		return code, out
	}
	_, out := run(`{"b":2,"a":"x","c":{"n":[1,2]},"d":[true]}`)
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "a ") || !strings.HasPrefix(lines[1], "b ") || !strings.Contains(lines[2], `{"n":[1,2]}`) || !strings.Contains(lines[3], "[true]") {
		t.Errorf("object output (keys sorted, nested compact):\n%s", out)
	}
	_, out = run(`[{"id":1},"two",3]`)
	if out != "{\"id\":1}\ntwo\n3\n" {
		t.Errorf("array output: %q", out)
	}
	if _, out = run(`[]`); out != "" {
		t.Errorf("empty array: %q", out)
	}
	if _, out = run(`"just text"`); out != "just text\n" {
		t.Errorf("string scalar: %q", out)
	}
	if _, out = run(`42`); out != "42\n" {
		t.Errorf("number scalar: %q", out)
	}
	if _, out = run(`not json at all`); out != "not json at all\n" {
		t.Errorf("non-JSON passes through: %q", out)
	}
	if _, out = run(``); out != "\n" {
		t.Errorf("empty body: %q", out)
	}
	if _, out = run(`null`); out == "" {
		t.Errorf("null must still print something")
	}
	// --json prints the raw body untouched (no sorting/reformatting).
	raw := `{"z":1,  "a":[1,2]}`
	if _, out = run(raw, "--json"); out != raw+"\n" {
		t.Errorf("json mode: %q", out)
	}
	if _, out = run(`not json`, "--json"); out != "not json\n" {
		t.Errorf("json mode non-JSON: %q", out)
	}
}

func TestCovResponseSizeCap(t *testing.T) {
	srv, _ := covServer(t, 200, strings.Repeat("a", 5<<20))
	code, out, _ := covRun(t, "--url", srv.URL, "--json", "doctor")
	if code != 0 || len(out) != 4<<20+1 {
		t.Errorf("response must be capped at 4 MiB: code=%d len=%d", code, len(out))
	}
}

type covFailWriter struct{}

func (covFailWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestCovDoAndPrint_Direct(t *testing.T) {
	srv, _ := covServer(t, 200, `{"a":1}`)
	hc := srv.Client()
	cfg := cliConfig{URL: srv.URL, Out: io.Discard, Err: io.Discard}

	if err := doAndPrint(cfg, hc, "GET", "/x", make(chan int)); err == nil {
		t.Error("unmarshalable body must error")
	}
	if err := doAndPrint(cfg, hc, "BAD METHOD", "/x", nil); err == nil {
		t.Error("invalid method must error")
	}
	cfg.URL = "http://" + url.PathEscape("bad host")
	if err := doAndPrint(cfg, hc, "GET", "/x", nil); err == nil {
		t.Error("bad url must error")
	}
	cfg.URL = srv.URL
	cfg.Out = covFailWriter{}
	if err := doAndPrint(cfg, hc, "GET", "/x", nil); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("table output write failure must surface: %v", err)
	}
	// Dispatch never panics on empty args slices for subcommands.
	cfg.Out = io.Discard
	for _, fn := range []func(cliConfig, *http.Client, []string) error{cmdContainers, cmdOps, cmdAttention, cmdStacks, cmdGitops, cmdBackup} {
		if err := fn(cfg, hc, nil); err != nil {
			t.Errorf("default subcommand: %v", err)
		}
	}
}

func TestCovCell(t *testing.T) {
	for in, want := range map[string]string{
		`1.5`: "1.5", `true`: "true", `null`: "<nil>", `"s"`: "s", `{"k":[]}`: `{"k":[]}`, `[{"a":1},null]`: `[{"a":1},null]`,
	} {
		var v interface{}
		if err := json.Unmarshal([]byte(in), &v); err != nil {
			t.Fatal(err)
		}
		if got := cell(v); got != want {
			t.Errorf("cell(%s) = %q want %q", in, got, want)
		}
	}
	if got := cell(map[string]interface{}{"c": make(chan int)}); !strings.HasPrefix(got, "map[c:0x") {
		t.Errorf("unmarshalable falls back to Sprint: %q", got)
	}
}
