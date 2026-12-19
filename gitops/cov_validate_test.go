package gitops

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"lighthouse/db"
)

func TestCovScrubCredentials(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		extras []string
		want   string
	}{
		{"empty", "", []string{"x"}, ""},
		{"no creds", "plain text", nil, "plain text"},
		{"url creds", "fatal: https://bob:hunter2@example.com/r.git", nil, "fatal: https://***@example.com/r.git"},
		{"multiple urls", "a ssh://u:p@h1/x b http://v:w@h2/y", nil, "a ssh://***@h1/x b http://***@h2/y"},
		{"extra secret everywhere", "tok and tok again", []string{"tok"}, "[REDACTED] and [REDACTED] again"},
		{"empty extra ignored", "keep", []string{"", ""}, "keep"},
		{"user only is not scrubbed", "https://bob@example.com/", nil, "https://bob@example.com/"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ScrubCredentials(tc.in, tc.extras...); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestCovCapOutput(t *testing.T) {
	if got := CapOutput("hello", 0); got != "hello" {
		t.Errorf("maxBytes 0 must be a no-op, got %q", got)
	}
	if got := CapOutput("hello", -5); got != "hello" {
		t.Errorf("negative cap must be a no-op, got %q", got)
	}
	if got := CapOutput("hello", 5); got != "hello" {
		t.Errorf("exact fit must not truncate, got %q", got)
	}
	if got := CapOutput("hello world", 5); got != "hello" {
		t.Errorf("cap smaller than marker must hard cut, got %q", got)
	}
	long := strings.Repeat("a", 100)
	got := CapOutput(long, 40)
	if len(got) != 40 || !strings.HasSuffix(got, "...[truncated]") {
		t.Errorf("unexpected truncation %q (len %d)", got, len(got))
	}
}

func TestCovBackoffDuration(t *testing.T) {
	tests := []struct {
		n    int
		want time.Duration
	}{
		{-3, 0}, {0, 0}, {1, time.Minute}, {2, 2 * time.Minute}, {3, 4 * time.Minute},
		{4, 8 * time.Minute}, {5, 16 * time.Minute}, {6, MaxBackoffDuration}, {11, MaxBackoffDuration},
		{500, MaxBackoffDuration},
	}
	for _, tc := range tests {
		if got := BackoffDuration(tc.n); got != tc.want {
			t.Errorf("BackoffDuration(%d) = %s, want %s", tc.n, got, tc.want)
		}
	}
}

func TestCovValidateHost(t *testing.T) {
	bad := []string{
		"", "   ", ".", "-oProxyCommand=x", "localhost", "LOCALHOST", "localhost.", "foo.localhost",
		"svc.internal", "metadata.internal.", "127.0.0.1", "127.1.2.3", "::1", "0.0.0.0", "::", "169.254.169.254",
		"224.0.0.1", "ff02::1", "fe80::1", "0:0:0:0:0:ffff:7f00:1",
		"2130706433", "0x7f000001", "0x7f.1", "0177.0.0.1", "127.1", "0", "017700000001",
	}
	for _, h := range bad {
		if err := ValidateHost(h); err == nil {
			t.Errorf("ValidateHost(%q) = nil, want error", h)
		}
	}
	good := []string{"github.com", " GitHub.com ", "git.example.org.", "10.1.2.3", "192.168.0.5", "8.8.8.8", "0x1.example.com", "2001:db8::1", "my-host_1.example"}
	for _, h := range good {
		if err := ValidateHost(h); err != nil {
			t.Errorf("ValidateHost(%q) = %v, want nil", h, err)
		}
	}
}

func TestCovValidateRepoURL_Extra(t *testing.T) {
	bad := []string{
		"https://", "https:///repo.git", "http://[::1", "https://[0:0:0:0:0:0:0:1]/r", "https://127.0.0.1:8080/r",
		"https://user:pw@localhost/r.git", "git://0x7f.0.0.1/r", "ssh://git@[fe80::1]/r", "http://%zz/",
		"ext::sh -c id", "http://example.com/r::x",
	}
	for _, u := range bad {
		if err := ValidateRepoURL(u); err == nil {
			t.Errorf("ValidateRepoURL(%q) = nil, want error", u)
		}
	}
	if err := ValidateRepoURL("https://user:pw@github.com/o/r.git"); err != nil {
		t.Errorf("credentialed public URL should validate: %v", err)
	}
}

func TestCovValidateRepoURLForAuth(t *testing.T) {
	type tc struct {
		raw, auth string
		ok        bool
	}
	tests := []tc{
		{"", "ssh", false},
		{"git@github.com:org/repo.git", "ssh", true},
		{"git@github.com:org/repo.git", "token", false},
		{"git@github.com:org/repo.git", "", false},
		{"git@localhost:org/repo.git", "ssh", false},
		{"git@127.0.0.1:org/repo.git", "ssh", false},
		{"git@2130706433:org/repo.git", "ssh", false},
		{"git@host.internal:org/repo.git", "ssh", false},
		{"git@-oProxyCommand=evil:org/repo", "ssh", false},
		{"-oProxyCommand=evil@host:r", "ssh", false},
		{"--upload-pack=evil", "ssh", false},
		{"git@host:org/repo name", "ssh", false},
		{"git@host:org/repo\nname", "ssh", false},
		{"https://github.com/o/r.git x", "token", false},
		{"https://github.com/o/r.git\t", "token", false},
		{"ext::sh -c id", "ssh", false},
		{"git@host::x", "ssh", false},
		{"ssh://git@github.com/o/r.git", "ssh", true},
		{"https://github.com/o/r.git", "token", true},
		{"https://github.com/o/r.git", "none", true},
		{"file:///etc/passwd", "ssh", false},
		{"/local/path/repo", "ssh", false},
	}
	for _, c := range tests {
		err := ValidateRepoURLForAuth(c.raw, c.auth)
		if (err == nil) != c.ok {
			t.Errorf("ValidateRepoURLForAuth(%q,%q) err=%v want ok=%v", c.raw, c.auth, err, c.ok)
		}
	}
}

func TestCovValidateComposePath(t *testing.T) {
	good := map[string]string{
		"":                         "docker-compose.yml",
		"   ":                      "docker-compose.yml",
		"compose.yml":              "compose.yml",
		" compose.yml ":            "compose.yml",
		"./compose.yml":            "compose.yml",
		"deploy/prod/compose.yml":  filepath.Clean("deploy/prod/compose.yml"),
		"deploy//prod/compose.yml": filepath.Clean("deploy/prod/compose.yml"),
		"a/./b.yml":                filepath.Clean("a/b.yml"),
	}
	for in, want := range good {
		got, err := ValidateComposePath(in)
		if err != nil || got != want {
			t.Errorf("ValidateComposePath(%q) = %q,%v want %q", in, got, err, want)
		}
	}
	bad := []string{
		"-f", "--evil", "a\x00b", "/etc/passwd", "\\windows\\x", "C:\\x.yml", "c:foo.yml", "../x.yml",
		"a/../../x.yml", "a\\..\\..\\x.yml", "..", "a/..", "../", "foo..bar.yml",
	}
	for _, in := range bad {
		if got, err := ValidateComposePath(in); err == nil {
			t.Errorf("ValidateComposePath(%q) = %q, want error", in, got)
		}
	}
}

func TestCovValidateComposePaths(t *testing.T) {
	if got, err := ValidateComposePaths(nil); got != nil || err != nil {
		t.Errorf("nil input: %v %v", got, err)
	}
	got, err := ValidateComposePaths([]string{"a.yml", "  ", "b/c.yml"})
	if err != nil || len(got) != 2 || got[0] != "a.yml" || got[1] != filepath.Clean("b/c.yml") {
		t.Errorf("got %v %v", got, err)
	}
	if got, err := ValidateComposePaths([]string{"", " "}); err != nil || len(got) != 0 {
		t.Errorf("blank-only: %v %v", got, err)
	}
	if _, err := ValidateComposePaths([]string{"a.yml", "../b.yml"}); err == nil {
		t.Error("traversal in list must be rejected")
	}
	many := make([]string, 17)
	for i := range many {
		many[i] = "a.yml"
	}
	if _, err := ValidateComposePaths(many); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("17 paths: %v", err)
	}
	if _, err := ValidateComposePaths(many[:16]); err != nil {
		t.Errorf("16 paths must be allowed: %v", err)
	}
}

func TestCovValidateProfiles(t *testing.T) {
	if got, err := ValidateProfiles(nil); got != nil || err != nil {
		t.Errorf("nil: %v %v", got, err)
	}
	got, err := ValidateProfiles([]string{" dev ", "", "a.b_c-d", "0"})
	if err != nil || strings.Join(got, ",") != "dev,a.b_c-d,0" {
		t.Errorf("got %v %v", got, err)
	}
	for _, bad := range []string{"-x", "a b", "a;b", "$(id)", ".hidden", "a/b", strings.Repeat("a", 65)} {
		if _, err := ValidateProfiles([]string{bad}); err == nil {
			t.Errorf("profile %q should be rejected", bad)
		}
	}
	if _, err := ValidateProfiles([]string{strings.Repeat("a", 64)}); err != nil {
		t.Errorf("64-char profile must be accepted: %v", err)
	}
	many := make([]string, 33)
	for i := range many {
		many[i] = "p"
	}
	if _, err := ValidateProfiles(many); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("33 profiles: %v", err)
	}
	if _, err := ValidateProfiles(many[:32]); err != nil {
		t.Errorf("32 profiles must be accepted: %v", err)
	}
}

func TestCovValidateBranch(t *testing.T) {
	for _, ok := range []string{"main", "feature/x", "release-1.2", "a.b"} {
		if err := ValidateBranch(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-main", "--upload-pack=x", "a..b", "a b", "a\tb", "a\nb", "a\rb"} {
		if err := ValidateBranch(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestCovSanitizeRepoURL(t *testing.T) {
	tests := map[string]string{
		"https://bob:pw@example.com/r.git": "https://example.com/r.git",
		"https://tok@example.com/r.git":    "https://example.com/r.git",
		"https://example.com/r.git":        "https://example.com/r.git",
		"git@github.com:org/repo.git":      "git@github.com:org/repo.git",
		"http://[::1":                      "<invalid-url>",
	}
	for in, want := range tests {
		if got := SanitizeRepoURL(in); got != want {
			t.Errorf("SanitizeRepoURL(%q) = %q want %q", in, got, want)
		}
	}
}

func TestCovParseComposeServices(t *testing.T) {
	got, err := ParseComposeServices([]byte("services:\n  web:\n    image: ' nginx:1 '\n  db:\n    image: postgres\n  build-only:\n    build: .\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got["web"] != "nginx:1" || got["db"] != "postgres" || got["build-only"] != "" || len(got) != 3 {
		t.Errorf("unexpected services: %v", got)
	}
	got, err = ParseComposeServices(nil)
	if err != nil || len(got) != 0 {
		t.Errorf("empty yaml: %v %v", got, err)
	}
	if _, err := ParseComposeServices([]byte("services: [unterminated")); err == nil {
		t.Error("invalid yaml must error")
	}
}

func TestCovComposeProjectName(t *testing.T) {
	if got := ComposeProjectName(42); got != "proj_42" {
		t.Errorf("got %q", got)
	}
}

func TestCovPreApplyHooks(t *testing.T) {
	preApplyMu.Lock()
	saved := preApplyHooks
	preApplyHooks = nil
	preApplyMu.Unlock()
	t.Cleanup(func() {
		preApplyMu.Lock()
		preApplyHooks = saved
		preApplyMu.Unlock()
	})

	if got := EvaluatePreApplyHooks(db.GitProject{}, "x"); len(got) != 0 {
		t.Fatalf("no hooks => no findings, got %v", got)
	}
	RegisterPreApplyHook(nil)
	if len(preApplyHooks) != 0 {
		t.Fatal("nil hook must be ignored")
	}
	var seen string
	RegisterPreApplyHook(func(p db.GitProject, c string) []PreApplyFinding {
		seen = p.Name + ":" + c
		return []PreApplyFinding{{Rule: "r1", Blocking: false}}
	})
	RegisterPreApplyHook(func(db.GitProject, string) []PreApplyFinding {
		return []PreApplyFinding{{Rule: "r2", Blocking: true}, {Rule: "r3"}}
	})
	got := EvaluatePreApplyHooks(db.GitProject{Name: "p"}, "content")
	if len(got) != 3 || got[0].Rule != "r1" || got[1].Rule != "r2" || !got[1].Blocking {
		t.Fatalf("findings: %+v", got)
	}
	if seen != "p:content" {
		t.Errorf("hook got %q", seen)
	}
}

type covRunner struct {
	out  string
	err  error
	node string
	proj string
	body string
}

func (r *covRunner) ComposeUp(_ context.Context, nodeID, projectName, composeContent, _ string) (string, error) {
	r.node, r.proj, r.body = nodeID, projectName, composeContent
	return r.out, r.err
}

func TestCovSetComposeRunner(t *testing.T) {
	t.Cleanup(func() { SetComposeRunner(nil) })
	if getComposeRunner() != nil {
		t.Fatal("expected nil runner by default")
	}
	r := &covRunner{}
	SetComposeRunner(r)
	if getComposeRunner() != r {
		t.Fatal("runner not registered")
	}
	SetComposeRunner(nil)
	if getComposeRunner() != nil {
		t.Fatal("runner not cleared")
	}
}

func TestCovGenerateDeployKeyPair(t *testing.T) {
	pub, priv, err := GenerateDeployKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pub, "ssh-ed25519 ") || strings.ContainsAny(pub, "\r\n") {
		t.Errorf("unexpected public key %q", pub)
	}
	if !strings.HasPrefix(priv, "-----BEGIN OPENSSH PRIVATE KEY-----") {
		t.Errorf("unexpected private key header")
	}
	raw, err := ssh.ParseRawPrivateKey([]byte(priv))
	if err != nil {
		t.Fatalf("private key does not parse: %v", err)
	}
	ek, ok := raw.(*ed25519.PrivateKey)
	if !ok {
		t.Fatalf("unexpected key type %T", raw)
	}
	sp, err := ssh.NewPublicKey(ek.Public())
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) != pub {
		t.Error("public key does not match private key")
	}
	pub2, priv2, _ := GenerateDeployKeyPair()
	if pub2 == pub || priv2 == priv {
		t.Error("keys must be unique per call")
	}
}

func TestCovWriteSSHWorkspace(t *testing.T) {
	key, kh, cleanup, err := WriteSSHWorkspace("PRIVATE", "host ssh-ed25519 AAA\n")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(key) != filepath.Dir(kh) {
		t.Error("key and known_hosts must share a directory")
	}
	if b, _ := os.ReadFile(key); string(b) != "PRIVATE" {
		t.Errorf("key content %q", b)
	}
	if b, _ := os.ReadFile(kh); string(b) != "host ssh-ed25519 AAA\n" {
		t.Errorf("known_hosts content %q", b)
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{key, kh} {
			st, _ := os.Stat(p)
			if st.Mode().Perm() != 0o600 {
				t.Errorf("%s mode %v, want 0600", p, st.Mode().Perm())
			}
		}
		st, _ := os.Stat(filepath.Dir(key))
		if st.Mode().Perm() != 0o700 {
			t.Errorf("dir mode %v, want 0700", st.Mode().Perm())
		}
	}
	cleanup()
	if _, err := os.Stat(filepath.Dir(key)); !os.IsNotExist(err) {
		t.Errorf("workspace must be removed, stat err=%v", err)
	}
	cleanup() // idempotent
}

func TestCovTempDirFailures(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does", "not", "exist")
	t.Setenv("TMP", missing)
	t.Setenv("TEMP", missing)
	t.Setenv("TMPDIR", missing)

	_, _, cleanup, err := WriteSSHWorkspace("k", "h")
	if err == nil {
		t.Fatal("expected error when temp dir is missing")
	}
	cleanup()
	p, cleanup2, err := writeAskPassHelper()
	if err == nil || p != "" {
		t.Fatalf("expected askpass error, got %q %v", p, err)
	}
	cleanup2()
}

func TestCovWriteAskPassHelper(t *testing.T) {
	p, cleanup, err := writeAskPassHelper()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil || string(b) != askPassScript {
		t.Fatalf("script content mismatch: %v", err)
	}
	if strings.Contains(string(b), "hunter2") {
		t.Fatal("script must not embed any credential")
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(p)
		if st.Mode().Perm()&0o077 != 0 {
			t.Errorf("askpass helper readable by others: %v", st.Mode().Perm())
		}
	}
	cleanup()
	if _, err := os.Stat(filepath.Dir(p)); !os.IsNotExist(err) {
		t.Errorf("askpass dir not removed: %v", err)
	}
}

func TestCovBuildSSHCommand(t *testing.T) {
	cmd := BuildSSHCommand("/k/id", "/k/known")
	for _, want := range []string{"-i '/k/id'", "IdentitiesOnly=yes", "BatchMode=yes", "StrictHostKeyChecking=accept-new", "UserKnownHostsFile='/k/known'"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("missing %q in %q", want, cmd)
		}
	}
	evil := BuildSSHCommand("/k/it's", "/k/a'; rm -rf / #")
	if !strings.Contains(evil, `'/k/it'\''s'`) || !strings.Contains(evil, `'/k/a'\''; rm -rf / #'`) {
		t.Errorf("single quotes must be escaped: %s", evil)
	}
}

func TestCovIsHostKeyChangedError(t *testing.T) {
	yes := []string{
		"@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@",
		"Host key verification failed.",
		"Offending ECDSA key in /tmp/known_hosts:1",
	}
	for _, s := range yes {
		if !IsHostKeyChangedError(s) {
			t.Errorf("%q should match", s)
		}
	}
	for _, s := range []string{"", "permission denied (publickey)", "offending file", "known_hosts missing"} {
		if IsHostKeyChangedError(s) {
			t.Errorf("%q should not match", s)
		}
	}
}

func TestCovEffectiveAuthType(t *testing.T) {
	tests := []struct {
		p    db.GitProject
		want string
	}{
		{db.GitProject{AuthType: "ssh", AuthToken: "t"}, "ssh"},
		{db.GitProject{AuthToken: "t"}, "token"},
		{db.GitProject{SSHPublicKey: "ssh-ed25519 AAA"}, "ssh"},
		{db.GitProject{}, "none"},
	}
	for _, tc := range tests {
		if got := effectiveAuthType(tc.p); got != tc.want {
			t.Errorf("effectiveAuthType(%+v) = %q want %q", tc.p, got, tc.want)
		}
	}
}

func TestCovShouldAutoProcess(t *testing.T) {
	now := time.Now()
	future, past := now.Add(time.Hour), now.Add(-time.Hour)
	tests := []struct {
		name string
		p    db.GitProject
		want bool
	}{
		{"pending always runs", db.GitProject{Status: "pending", Pinned: true}, true},
		{"empty status runs", db.GitProject{Status: ""}, true},
		{"pinned skipped", db.GitProject{Status: "synced", Pinned: true, AutoSync: true}, false},
		{"auto sync off", db.GitProject{Status: "synced"}, false},
		{"awaiting approval", db.GitProject{Status: "awaiting_approval", AutoSync: true}, false},
		{"spoke upgrade", db.GitProject{Status: "spoke_upgrade_required", AutoSync: true}, false},
		{"backoff active", db.GitProject{Status: "failed", AutoSync: true, NextRetryAt: &future}, false},
		{"backoff elapsed", db.GitProject{Status: "failed", AutoSync: true, NextRetryAt: &past}, true},
		{"synced auto", db.GitProject{Status: "synced", AutoSync: true}, true},
	}
	for _, tc := range tests {
		if got := shouldAutoProcess(tc.p, now); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}
