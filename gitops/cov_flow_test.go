package gitops

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"
)

const covRepoURL = "https://example.com/org/repo.git"

func covGit(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-c", "user.name=cov", "-c", "user.email=cov@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = covCleanGitEnv(false)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out)), nil
}

func covRunGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := covGit(dir, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type covHarness struct {
	t           *testing.T
	log         string
	bare        string
	work        string
	head        string
	remoteFixed bool
	nextID      int
	tmpRoot     string
}

// covNewHarness wires a fake git/docker, an isolated temp dir, and a DB.
func covNewHarness(t *testing.T, withRepo bool) *covHarness {
	t.Helper()
	if withRepo {
		if testing.Short() {
			t.Skip("spawns real git processes")
		}
		if _, err := exec.LookPath("git"); err != nil {
			t.Skip("git CLI not available")
		}
	}
	covProxyPathValue = covProxyPath(t)
	base := t.TempDir()
	h := &covHarness{t: t, log: filepath.Join(base, "calls.jsonl"), nextID: 7000 + int(time.Now().UnixNano()%1000)*10, tmpRoot: filepath.Join(base, "tmp")}
	if err := os.MkdirAll(h.tmpRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMP", h.tmpRoot)
	t.Setenv("TEMP", h.tmpRoot)
	t.Setenv("TMPDIR", h.tmpRoot)
	for _, v := range []string{"FAIL_CLONE", "FAIL_FETCH", "FAIL_RESET", "FAIL_REVPARSE", "FAIL_DOCKER", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_TERMINAL_PROMPT"} {
		t.Setenv(v, "")
	}
	t.Setenv("COV_LOG", h.log)
	t.Setenv("COV_REPO_URL", covRepoURL)

	setupTestDB(t)
	t.Cleanup(alerts.Global.Stop)
	origExec, origGit, origCompose := execCommand, gitTimeout, composeTimeout
	execCommand = covExec
	t.Cleanup(func() {
		execCommand, gitTimeout, composeTimeout = origExec, origGit, origCompose
		SetSSHSecretProvider(nil)
		SetComposeRunner(nil)
	})

	if withRepo {
		h.bare = filepath.Join(base, "origin.git")
		h.work = filepath.Join(base, "seed")
		tplBare, tplWork, tplSHA := covTemplateRepo(t)
		covCopyDir(t, tplBare, h.bare)
		covCopyDir(t, tplWork, h.work)
		h.head = tplSHA
		t.Setenv("COV_BARE", h.bare)
	}
	return h
}

// commit writes files, commits and pushes them to the bare repo; returns the
// SHA. Files that already hold the given content change nothing, so a call
// that only restates the seed commit costs no git process.
func (h *covHarness) commit(msg string, files map[string]string) string {
	h.t.Helper()
	changed := false
	for name, body := range files {
		full := filepath.Join(h.work, filepath.FromSlash(name))
		if old, err := os.ReadFile(full); err == nil && string(old) == body {
			continue
		}
		changed = true
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			h.t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			h.t.Fatal(err)
		}
	}
	if !changed {
		return h.head
	}
	if !h.remoteFixed {
		covRunGit(h.t, h.work, "remote", "set-url", "origin", h.bare)
		h.remoteFixed = true
	}
	covRunGit(h.t, h.work, "add", "-A")
	covRunGit(h.t, h.work, "commit", "-m", msg)
	covRunGit(h.t, h.work, "push", "origin", "main")
	h.head = covRunGit(h.t, h.work, "rev-parse", "HEAD")
	return h.head
}

func (h *covHarness) project(mut func(*db.GitProject)) db.GitProject {
	h.t.Helper()
	p := db.GitProject{
		Name: "cov-" + strconv.Itoa(h.nextID), SourceType: "git", RepoURL: covRepoURL, Branch: "main",
		ComposePath: "docker-compose.yml", Status: "pending",
	}
	h.nextID++
	if mut != nil {
		mut(&p)
	}
	if err := db.GormDB.Create(&p).Error; err != nil {
		h.t.Fatal(err)
	}
	return p
}

func (h *covHarness) reload(id int) db.GitProject {
	h.t.Helper()
	var p db.GitProject
	if err := db.GormDB.First(&p, id).Error; err != nil {
		h.t.Fatal(err)
	}
	return p
}

func (h *covHarness) calls(name string) []covCall {
	h.t.Helper()
	f, err := os.Open(h.log)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []covCall
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var c covCall
		if json.Unmarshal(sc.Bytes(), &c) == nil && (name == "" || c.Name == name) {
			out = append(out, c)
		}
	}
	return out
}

func (h *covHarness) gitSubcommands() []string {
	var subs []string
	for _, c := range h.calls("git") {
		if len(c.Args) > 0 {
			subs = append(subs, c.Args[0])
		}
	}
	return subs
}

func (h *covHarness) workDir(id int) string {
	return filepath.Join(os.TempDir(), "lighthouse-gitops", fmt.Sprintf("proj_%d", id))
}

func (h *covHarness) deployments(id int, status string) []db.GitDeployment {
	var ds []db.GitDeployment
	db.GormDB.Where("project_id = ? AND status = ?", id, status).Order("id").Find(&ds)
	return ds
}

func TestCovFlow_CloneDeployFetchRedeploy(t *testing.T) {
	h := covNewHarness(t, true)
	sha1 := h.commit("one", map[string]string{"docker-compose.yml": "services:\n  web:\n    image: nginx\n"})
	p := h.project(func(p *db.GitProject) { p.PullPolicy = "always"; p.Profiles = `["dev"," "]` })

	if err := ProcessProject(p); err != nil {
		t.Fatalf("first sync: %v", err)
	}
	got := h.reload(p.ID)
	if got.Status != "synced" || got.LastCommit != sha1 || got.ConsecutiveFailures != 0 || got.NextRetryAt != nil {
		t.Fatalf("unexpected state: %+v", got)
	}
	if subs := h.gitSubcommands(); strings.Join(subs, ",") != "clone,rev-parse" {
		t.Fatalf("git calls: %v", subs)
	}
	dc := h.calls("docker")
	if len(dc) != 1 {
		t.Fatalf("docker calls: %d", len(dc))
	}
	wantArgs := "compose -p " + ComposeProjectName(p.ID) + " -f docker-compose.yml --profile dev up -d --remove-orphans --pull always"
	if strings.Join(dc[0].Args, " ") != wantArgs {
		t.Errorf("docker args = %q\nwant %q", strings.Join(dc[0].Args, " "), wantArgs)
	}
	if ds := h.deployments(p.ID, "success"); len(ds) != 1 || ds[0].CommitSHA != sha1 || !strings.Contains(ds[0].ComposeSnapshot, "nginx") {
		t.Fatalf("deployments: %+v", ds)
	}

	// Same commit + synced is a no-op: fetch/reset happen, docker does not.
	if err := ProcessProject(got); err != nil {
		t.Fatal(err)
	}
	if n := len(h.calls("docker")); n != 1 {
		t.Fatalf("no-op sync must not redeploy, docker calls=%d", n)
	}
	if subs := strings.Join(h.gitSubcommands(), ","); !strings.Contains(subs, "fetch") || !strings.Contains(subs, "reset") {
		t.Errorf("second sync must fetch+reset: %s", subs)
	}

	// New upstream commit is picked up and redeployed.
	sha2 := h.commit("two", map[string]string{"docker-compose.yml": "services:\n  web:\n    image: nginx:2\n"})
	if err := ProcessProject(h.reload(p.ID)); err != nil {
		t.Fatal(err)
	}
	got = h.reload(p.ID)
	if got.LastCommit != sha2 || got.Status != "synced" {
		t.Fatalf("after update: %+v", got)
	}
	if len(h.deployments(p.ID, "success")) != 2 {
		t.Error("expected two successful deployments")
	}
	body, err := ReadPrimaryComposeContent(got)
	if err != nil || !strings.Contains(body, "nginx:2") {
		t.Errorf("ReadPrimaryComposeContent = %q, %v", body, err)
	}
}

func TestCovFlow_PinnedProjectDoesNotAdvance(t *testing.T) {
	h := covNewHarness(t, true)
	sha1 := h.commit("one", map[string]string{"docker-compose.yml": "services: {}\n"})
	p := h.project(nil)
	if err := ProcessProject(p); err != nil {
		t.Fatal(err)
	}
	db.GormDB.Model(&db.GitProject{}).Where("id = ?", p.ID).Update("pinned", true)
	h.commit("two", map[string]string{"docker-compose.yml": "services: {}\n# changed\n"})
	if err := ProcessProject(h.reload(p.ID)); err != nil {
		t.Fatal(err)
	}
	got := h.reload(p.ID)
	if got.LastCommit != sha1 || len(h.deployments(p.ID, "success")) != 1 {
		t.Fatalf("pinned project advanced: %+v", got)
	}
	subs := strings.Join(h.gitSubcommands(), ",")
	if strings.Count(subs, "reset") != 0 {
		t.Errorf("pinned project must not hard-reset: %s", subs)
	}
}

func TestCovFlow_ApprovalGate(t *testing.T) {
	h := covNewHarness(t, true)
	sha1 := h.commit("one", map[string]string{"docker-compose.yml": "services: {}\n"})
	p := h.project(func(p *db.GitProject) { p.RequireApproval = true; p.LastError = "stale" })

	if err := ProcessProject(p); err != nil {
		t.Fatal(err)
	}
	got := h.reload(p.ID)
	if got.Status != "awaiting_approval" || got.PendingCommit != sha1 || got.LastError != "" {
		t.Fatalf("approval gate: %+v", got)
	}
	if len(h.calls("docker")) != 0 {
		t.Fatal("docker must not run before approval")
	}

	db.GormDB.Model(&db.GitProject{}).Where("id = ?", p.ID).Update("approved_commit", sha1)
	if err := ProcessProject(h.reload(p.ID)); err != nil {
		t.Fatal(err)
	}
	got = h.reload(p.ID)
	if got.Status != "synced" || got.PendingCommit != "" {
		t.Fatalf("after approval: %+v", got)
	}

	// pending_approved bypasses the gate for an unapproved commit.
	h.commit("two", map[string]string{"docker-compose.yml": "services: {}\n# x\n"})
	got.Status = "pending_approved"
	if err := ProcessProject(got); err != nil {
		t.Fatal(err)
	}
	if len(h.deployments(p.ID, "success")) != 2 {
		t.Error("pending_approved must deploy")
	}
}

func TestCovFlow_ComposePathsProfilesAndPolicy(t *testing.T) {
	h := covNewHarness(t, true)
	h.commit("one", map[string]string{"deploy/a.yml": "services: {}\n", "deploy/b.yml": "services: {}\n"})
	p := h.project(func(p *db.GitProject) {
		p.ComposePaths = `["deploy/a.yml","deploy/b.yml"]`
		p.Profiles = `["x","y"]`
		p.PullPolicy = "missing"
	})
	if err := ProcessProject(p); err != nil {
		t.Fatal(err)
	}
	dc := h.calls("docker")
	want := "compose -p " + ComposeProjectName(p.ID) + " -f " + filepath.Clean("deploy/a.yml") + " -f " + filepath.Clean("deploy/b.yml") + " --profile x --profile y up -d --remove-orphans --pull missing"
	if len(dc) != 1 || strings.Join(dc[0].Args, " ") != want {
		t.Fatalf("docker args: %+v\nwant %s", dc, want)
	}

	// Unknown pull policy adds no --pull flag.
	p2 := h.project(func(p *db.GitProject) {
		p.PullPolicy = "bogus"
		p.ComposePath = "deploy/a.yml"
		p.ComposePaths = "not-json"
	})
	if err := ProcessProject(p2); err != nil {
		t.Fatal(err)
	}
	dc = h.calls("docker")
	if strings.Contains(strings.Join(dc[len(dc)-1].Args, " "), "--pull") {
		t.Errorf("unexpected --pull: %v", dc[len(dc)-1].Args)
	}
}

func TestCovFlow_DeployRejections(t *testing.T) {
	h := covNewHarness(t, true)
	h.commit("one", map[string]string{"docker-compose.yml": "services: {}\n"})

	cases := []struct {
		name string
		mut  func(*db.GitProject)
		want string
	}{
		{"traversal path", func(p *db.GitProject) { p.ComposePath = "../evil.yml" }, "traversal"},
		{"absolute path", func(p *db.GitProject) { p.ComposePath = "/etc/passwd" }, "relative"},
		{"flag path", func(p *db.GitProject) { p.ComposePath = "-f" }, "invalid compose path"},
		{"traversal in list", func(p *db.GitProject) { p.ComposePaths = `["ok.yml","a/../../b.yml"]` }, "traversal"},
		{"missing subdir", func(p *db.GitProject) { p.ComposePath = "nope/compose.yml" }, "escapes"},
		{"bad profile", func(p *db.GitProject) { p.Profiles = `["--evil"]` }, "invalid compose profile"},
		{"bad branch", func(p *db.GitProject) { p.Branch = "-x" }, "invalid git branch"},
		{"bad url scheme", func(p *db.GitProject) { p.RepoURL = "file:///etc" }, "must use"},
		{"ext transport", func(p *db.GitProject) { p.RepoURL = "ext::sh -c id" }, "transport"},
		{"leading dash url", func(p *db.GitProject) { p.RepoURL = "--upload-pack=x" }, "invalid repo_url"},
		{"localhost url", func(p *db.GitProject) { p.RepoURL = "http://localhost/x.git" }, "not permitted"},
		{"decimal ip url", func(p *db.GitProject) { p.RepoURL = "http://2130706433/x.git" }, "dotted-decimal"},
		{"ssh scp w/o ssh auth", func(p *db.GitProject) { p.RepoURL = "git@github.com:o/r.git" }, "must use"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := h.project(tc.mut)
			err := ProcessProject(p)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
			got := h.reload(p.ID)
			if got.Status != "failed" || got.ConsecutiveFailures != 1 || got.NextRetryAt == nil || got.LastError == "" {
				t.Errorf("failure not recorded: %+v", got)
			}
		})
	}
	if n := len(h.calls("docker")); n != 0 {
		t.Errorf("rejected projects must never reach docker, got %d calls", n)
	}
}

func TestCovFlow_FailureBackoffGrowsAndSuccessResets(t *testing.T) {
	h := covNewHarness(t, false)
	t.Setenv("COV_DOCKER_FAIL", "1")
	p := h.project(func(p *db.GitProject) { p.SourceType = "inline"; p.ComposeContent = "services: {}\n" })
	for i := 1; i <= 3; i++ {
		if err := ProcessProject(h.reload(p.ID)); err == nil || !strings.Contains(err.Error(), "docker compose up failed") {
			t.Fatalf("attempt %d err = %v", i, err)
		}
		got := h.reload(p.ID)
		if got.ConsecutiveFailures != i || got.Status != "failed" || got.NextRetryAt == nil {
			t.Fatalf("attempt %d: %+v", i, got)
		}
		wantGap := BackoffDuration(i)
		gap := got.NextRetryAt.Sub(*got.LastAttemptAt)
		if gap < wantGap-time.Second || gap > wantGap+time.Second {
			t.Errorf("attempt %d: backoff gap %s want ~%s", i, gap, wantGap)
		}
	}
	if len(h.deployments(p.ID, "failed")) != 3 {
		t.Error("expected three failed deployment rows")
	}
	t.Setenv("COV_DOCKER_FAIL", "0")
	if err := ProcessProject(h.reload(p.ID)); err != nil {
		t.Fatal(err)
	}
	got := h.reload(p.ID)
	if got.Status != "synced" || got.ConsecutiveFailures != 0 || got.NextRetryAt != nil || got.LastError != "" {
		t.Fatalf("recovery: %+v", got)
	}
}

func TestCovFlow_DockerOutputIsScrubbedAndCapped(t *testing.T) {
	h := covNewHarness(t, false)
	t.Setenv("COV_DOCKER_OUT", "pull https://bob:hunter2@registry.example.com/x with tok-SECRET\n"+strings.Repeat("z", MaxDeploymentLogBytes+1024))
	t.Setenv("COV_DOCKER_FAIL", "1")
	p := h.project(func(p *db.GitProject) {
		p.AuthToken = "tok-SECRET"
		p.SourceType = "inline"
		p.ComposeContent = "services: {}\n"
	})
	err := ProcessProject(p)
	if err == nil {
		t.Fatal("expected failure")
	}
	for _, leak := range []string{"hunter2", "tok-SECRET"} {
		if strings.Contains(err.Error(), leak) || strings.Contains(h.reload(p.ID).LastError, leak) {
			t.Errorf("credential %q leaked into error/last_error", leak)
		}
		for _, d := range h.deployments(p.ID, "failed") {
			if strings.Contains(d.Logs, leak) {
				t.Errorf("credential %q leaked into deployment logs", leak)
			}
		}
	}
	ds := h.deployments(p.ID, "failed")
	if len(ds) != 1 || len(ds[0].Logs) > MaxDeploymentLogBytes || !strings.HasSuffix(ds[0].Logs, "...[truncated]") {
		t.Fatalf("logs not capped: %d deployments, len=%d", len(ds), len(ds[0].Logs))
	}
	if len(h.reload(p.ID).LastError) > 4096 {
		t.Error("last_error must be capped at 4096")
	}
}

func TestCovFlow_CloneErrorsAreScrubbed(t *testing.T) {
	h := covNewHarness(t, true)
	t.Setenv("COV_GIT_FAIL_MSG", "fatal: unable to access 'https://bob:hunter2@example.com/org/repo.git/': 403 tok123")
	p := h.project(func(p *db.GitProject) {
		p.AuthToken = "tok123"
		p.RepoURL = "https://bob:hunter2@example.com/org/repo.git"
	})
	t.Setenv("COV_REPO_URL", p.RepoURL)
	err := ProcessProject(p)
	if err == nil {
		t.Fatal("expected clone failure")
	}
	for _, s := range []string{err.Error(), h.reload(p.ID).LastError} {
		if strings.Contains(s, "hunter2") || strings.Contains(s, "tok123") {
			t.Errorf("secret leaked: %s", s)
		}
	}
	if !strings.Contains(err.Error(), "clone failed for https://example.com/org/repo.git") {
		t.Errorf("error should name the sanitized URL: %v", err)
	}
	if _, statErr := os.Stat(h.workDir(p.ID)); !os.IsNotExist(statErr) {
		t.Error("failed clone must wipe the workspace")
	}
}

func TestCovFlow_HostKeyChangedIsActionable(t *testing.T) {
	h := covNewHarness(t, true)
	t.Setenv("COV_GIT_FAIL_MSG", "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@")
	p := h.project(nil)
	err := ProcessProject(p)
	if err == nil || !strings.Contains(err.Error(), "SSH host key changed for https://example.com/org/repo.git") {
		t.Fatalf("err = %v", err)
	}
}

func TestCovFlow_UnknownBranchLeavesNoWorkspace(t *testing.T) {
	h := covNewHarness(t, true)
	h.commit("one", map[string]string{"docker-compose.yml": "services: {}\n"})
	p := h.project(func(p *db.GitProject) { p.Branch = "no-such-branch" })
	err := ProcessProject(p)
	if err == nil || !strings.Contains(err.Error(), "clone failed") {
		t.Fatalf("err = %v", err)
	}
	if _, statErr := os.Stat(h.workDir(p.ID)); !os.IsNotExist(statErr) {
		t.Error("workspace must be wiped after failed clone")
	}
	if len(h.calls("docker")) != 0 {
		t.Error("docker must not run")
	}
}

func TestCovFlow_InlineProjectReplacesPreviousGitWorkspaceFiles(t *testing.T) {
	h := covNewHarness(t, true)
	h.commit("one", map[string]string{"docker-compose.yml": "services: {}\n"})
	p := h.project(nil)
	if err := ProcessProject(p); err != nil {
		t.Fatal(err)
	}
	// Switch to inline, then back to git: the stale inline file must not break the re-clone.
	inline := h.project(func(q *db.GitProject) { q.SourceType = "inline"; q.ComposeContent = "services: {}\n" })
	if err := ProcessProject(inline); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(h.workDir(p.ID), ".git")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.workDir(p.ID), "stale.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	db.GormDB.Model(&db.GitProject{}).Where("id = ?", p.ID).Update("status", "pending")
	if err := ProcessProject(h.reload(p.ID)); err != nil {
		t.Fatalf("re-clone into a dirty workspace failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.workDir(p.ID), "stale.txt")); !os.IsNotExist(err) {
		t.Error("stale files must be wiped before cloning")
	}
}

func TestCovFlow_AskPassCredentialHandling(t *testing.T) {
	h := covNewHarness(t, true)
	h.commit("one", map[string]string{"docker-compose.yml": "services: {}\n"})
	p := h.project(func(p *db.GitProject) { p.AuthToken = "tok-ABC" })
	if err := ProcessProject(p); err != nil {
		t.Fatal(err)
	}
	var askpassPaths []string
	for _, c := range h.calls("git") {
		if c.Token != "tok-ABC" || c.User != "oauth2" || c.Askpass == "" || !c.AskpassExists {
			t.Errorf("git %v missing credential plumbing: %+v", c.Args, c)
		}
		askpassPaths = append(askpassPaths, c.Askpass)
		for _, a := range c.Args {
			if strings.Contains(a, "tok-ABC") {
				t.Errorf("token leaked in argv: %v", c.Args)
			}
		}
		if strings.HasPrefix(c.Askpass, filepath.Join(h.workDir(p.ID))) {
			t.Error("askpass helper must live outside the checkout")
		}
	}
	if len(askpassPaths) == 0 {
		t.Fatal("no git calls observed")
	}
	if _, err := os.Stat(askpassPaths[0]); !os.IsNotExist(err) {
		t.Errorf("askpass helper must be removed after the sync: %v", err)
	}
	// docker must not receive git credentials.
	for _, c := range h.calls("docker") {
		if c.Token != "tok-ABC" && c.Askpass != "" {
			t.Errorf("unexpected askpass for docker")
		}
	}

	// Failed sync cleans up too.
	t.Setenv("COV_GIT_FAIL_MSG", "fatal: nope")
	p2 := h.project(func(p *db.GitProject) { p.AuthToken = "tok-DEF" })
	if err := ProcessProject(p2); err == nil {
		t.Fatal("expected failure")
	}
	calls := h.calls("git")
	last := calls[len(calls)-1]
	if last.Askpass == "" {
		t.Fatal("askpass not configured on failing call")
	}
	if _, err := os.Stat(last.Askpass); !os.IsNotExist(err) {
		t.Error("askpass helper must be removed after a failed sync")
	}

	// No token / ssh auth => no askpass at all.
	t.Setenv("COV_GIT_FAIL_MSG", "")
	p3 := h.project(nil)
	if err := ProcessProject(p3); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.calls("git")[len(calls):] {
		if c.Askpass != "" {
			t.Errorf("tokenless project must not get askpass: %+v", c)
		}
	}
}

type covSSHProvider struct {
	mu   sync.Mutex
	priv string
	kh   string
	sets []string
}

func (s *covSSHProvider) GetSSHPrivateKey(int) string { return s.priv }
func (s *covSSHProvider) SetSSHPrivateKey(_ int, k string) error {
	s.priv = k
	return nil
}
func (s *covSSHProvider) GetKnownHosts(int) string { s.mu.Lock(); defer s.mu.Unlock(); return s.kh }
func (s *covSSHProvider) SetKnownHosts(_ int, kh string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kh = kh
	s.sets = append(s.sets, kh)
	return nil
}

func TestCovFlow_SSHKeyAndHostKeyPinning(t *testing.T) {
	h := covNewHarness(t, true)
	h.commit("one", map[string]string{"docker-compose.yml": "services: {}\n"})
	t.Setenv("COV_APPEND_KH", "1")
	prov := &covSSHProvider{priv: "-----PRIVATE-----"}
	SetSSHSecretProvider(prov)
	scp := "git@example.com:org/repo.git"
	t.Setenv("COV_REPO_URL", scp)

	p := h.project(func(p *db.GitProject) { p.AuthType = "ssh"; p.RepoURL = scp; p.AuthToken = "must-not-be-used" })
	if err := ProcessProject(p); err != nil {
		t.Fatal(err)
	}
	calls := h.calls("git")
	if len(calls) == 0 {
		t.Fatal("no git calls")
	}
	for _, c := range calls {
		if c.SSHKeyBody != "-----PRIVATE-----" || !strings.Contains(c.SSH, "StrictHostKeyChecking=accept-new") || !strings.Contains(c.SSH, "IdentitiesOnly=yes") {
			t.Errorf("ssh plumbing missing: %+v", c)
		}
		if c.Askpass != "" || c.Token != "" {
			t.Errorf("ssh auth must not use askpass/token: %+v", c)
		}
	}
	if _, err := os.Stat(filepath.Dir(calls[0].SSHKey)); !os.IsNotExist(err) {
		t.Error("ssh key workspace must be removed after sync")
	}
	if len(prov.sets) != 1 || !strings.Contains(prov.sets[0], "example.com ssh-ed25519") {
		t.Fatalf("host key not pinned: %v", prov.sets)
	}

	// A later sync that learns nothing new must not rewrite known_hosts, and must replay the pinned key.
	if err := ProcessProject(h.reload(p.ID)); err != nil {
		t.Fatal(err)
	}
	if len(prov.sets) != 1 {
		t.Errorf("known_hosts rewritten without change: %v", prov.sets)
	}
	all := h.calls("git")
	if all[len(all)-1].KnownHosts == "" {
		t.Error("known_hosts path missing")
	}
}

func TestCovFlow_SSHWithoutStoredKeyFails(t *testing.T) {
	h := covNewHarness(t, true)
	SetSSHSecretProvider(&covSSHProvider{})
	p := h.project(func(p *db.GitProject) {
		p.AuthType = "ssh"
		p.RepoURL = "git@example.com:org/repo.git"
		p.Name = "sshproj"
	})
	err := ProcessProject(p)
	if err == nil || !strings.Contains(err.Error(), "no deploy key is stored for project sshproj") {
		t.Fatalf("err = %v", err)
	}
	if len(h.calls("git")) != 0 {
		t.Error("git must not run without a key")
	}
}

func TestCovFlow_SSHScpURLRejectsInternalHosts(t *testing.T) {
	h := covNewHarness(t, false)
	SetSSHSecretProvider(&covSSHProvider{priv: "k"})
	p := h.project(func(p *db.GitProject) { p.AuthType = "ssh"; p.RepoURL = "git@localhost:org/repo.git" })
	if err := ProcessProject(p); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("err = %v", err)
	}
}

func TestCovFlow_GitTimeout(t *testing.T) {
	h := covNewHarness(t, true)
	h.commit("one", map[string]string{"docker-compose.yml": "services: {}\n"})
	t.Setenv("COV_GIT_SLEEP_MS", "5000")
	gitTimeout = 200 * time.Millisecond
	p := h.project(nil)
	start := time.Now()
	err := ProcessProject(p)
	if err == nil || !strings.Contains(err.Error(), "timed out after 200ms") {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 4*time.Second {
		t.Error("timeout did not abort the command")
	}
	if got := h.reload(p.ID); got.Status != "failed" || got.ConsecutiveFailures != 1 {
		t.Errorf("state: %+v", got)
	}
}

func TestCovFlow_ComposeTimeout(t *testing.T) {
	h := covNewHarness(t, false)
	t.Setenv("COV_DOCKER_SLEEP_MS", "5000")
	composeTimeout = 200 * time.Millisecond
	p := h.project(func(p *db.GitProject) { p.SourceType = "inline"; p.ComposeContent = "services: {}\n" })
	err := ProcessProject(p)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v", err)
	}
	if got := h.reload(p.ID); got.Status != "failed" || !strings.Contains(got.LastError, "timed out") {
		t.Errorf("state: %+v", got)
	}
}

func TestCovRunCmdWithTimeout(t *testing.T) {
	orig := execCommand
	t.Cleanup(func() { execCommand = orig })
	execCommand = exec.Command

	if _, err := runCmdWithTimeout(time.Second, "", nil, "cov-definitely-missing-binary-xyz"); err == nil {
		t.Error("missing binary must fail")
	}
	out, err := runCmdWithTimeout(10*time.Second, t.TempDir(), []string{"COV_X=1", "PATH=" + os.Getenv("PATH"), "SystemRoot=" + os.Getenv("SystemRoot")}, "git", "--version")
	if err != nil || !strings.Contains(string(out), "git version") {
		if _, lerr := exec.LookPath("git"); lerr == nil {
			t.Errorf("git --version: %q %v", out, err)
		}
	}

	covProxyPathValue = covProxyPath(t)
	t.Setenv("COV_DOCKER_SLEEP_MS", "5000")
	execCommand = covExec
	start := time.Now()
	out, err = runCmdWithTimeout(150*time.Millisecond, "", nil, "docker", "ps")
	if err == nil || !strings.Contains(err.Error(), "docker timed out after 150ms") || out != nil {
		t.Errorf("timeout result: %q %v", out, err)
	}
	if time.Since(start) > 4*time.Second {
		t.Error("did not return promptly")
	}
}

func TestCovGitOpError(t *testing.T) {
	err := gitOpError("clone", "https://h/r", []byte("boom tok\n"), errors.New("exit 1"), "tok")
	if err.Error() != "clone failed for https://h/r: boom [REDACTED]" {
		t.Errorf("got %q", err)
	}
	err = gitOpError("fetch", "https://h/r", []byte("Host key verification failed."), errors.New("x"), "")
	if !strings.HasPrefix(err.Error(), "SSH host key changed for https://h/r") {
		t.Errorf("got %q", err)
	}
	err = gitOpError("fetch", "u", nil, errors.New("timed out"), "")
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("got %q", err)
	}
}

func TestCovRecordFailure(t *testing.T) {
	h := covNewHarness(t, false)
	// No-ops: unsaved project / no database.
	recordFailure(db.GitProject{}, errors.New("x"), "", "")
	saved := db.GormDB
	db.GormDB = nil
	recordFailure(db.GitProject{ID: 5}, errors.New("x"), "", "")
	db.GormDB = saved

	p := h.project(func(p *db.GitProject) { p.AuthToken = "sekret"; p.ConsecutiveFailures = 2 })
	recordFailure(p, errors.New("failed https://u:pw@h/x with sekret "+strings.Repeat("e", 6000)), "abc123", "log sekret "+strings.Repeat("l", MaxDeploymentLogBytes+10))
	got := h.reload(p.ID)
	if got.Status != "failed" || got.ConsecutiveFailures != 3 || got.LastCommit != "abc123" || got.NextRetryAt == nil {
		t.Fatalf("state: %+v", got)
	}
	if strings.Contains(got.LastError, "sekret") || strings.Contains(got.LastError, "pw@") || len(got.LastError) > 4096 {
		t.Errorf("last_error not scrubbed/capped: len=%d", len(got.LastError))
	}
	ds := h.deployments(p.ID, "failed")
	if len(ds) != 1 || strings.Contains(ds[0].Logs, "sekret") || len(ds[0].Logs) > MaxDeploymentLogBytes {
		t.Errorf("deploy log not scrubbed/capped")
	}
	// Without commit and logs: last_commit untouched and no deployment row.
	recordFailure(got, errors.New("again"), "", "")
	if got2 := h.reload(p.ID); got2.LastCommit != "abc123" || got2.ConsecutiveFailures != 4 || len(h.deployments(p.ID, "failed")) != 1 {
		t.Errorf("state: %+v", got2)
	}
}

func TestCovSpokeDeployments(t *testing.T) {
	h := covNewHarness(t, false)
	runner := &covRunner{out: "spoke ok https://u:pw@h/x"}
	SetComposeRunner(runner)

	p := h.project(func(p *db.GitProject) {
		p.SourceType = "inline"
		p.ComposeContent = "services:\n  a:\n    image: x\n"
		p.TargetNode = "node-1"
	})
	if err := ProcessProject(p); err != nil {
		t.Fatal(err)
	}
	if runner.node != "node-1" || runner.proj != ComposeProjectName(p.ID) || !strings.Contains(runner.body, "image: x") {
		t.Errorf("runner args: %+v", runner)
	}
	ds := h.deployments(p.ID, "success")
	if len(ds) != 1 || strings.Contains(ds[0].Logs, "pw@") {
		t.Fatalf("deployments: %+v", ds)
	}
	if len(h.calls("docker")) != 0 {
		t.Error("spoke deploys must not run local docker")
	}

	// Capability error pins the status and is not retried automatically.
	runner.err = fmt.Errorf("wrapped: %w", ErrSpokeUpgradeRequired)
	p2 := h.project(func(q *db.GitProject) {
		q.SourceType = "inline"
		q.ComposeContent = "services: {}"
		q.TargetNode = "node-1"
	})
	if err := ProcessProject(p2); !errors.Is(err, ErrSpokeUpgradeRequired) {
		t.Fatalf("err = %v", err)
	}
	got := h.reload(p2.ID)
	if got.Status != "spoke_upgrade_required" || got.LastError == "" || shouldAutoProcess(got, time.Now()) {
		t.Errorf("state: %+v", got)
	}

	// Generic runner error is a retryable failure.
	runner.err = errors.New("link down")
	runner.out = ""
	p3 := h.project(func(q *db.GitProject) {
		q.SourceType = "inline"
		q.ComposeContent = "services: {}"
		q.TargetNode = "node-1"
	})
	if err := ProcessProject(p3); err == nil || !strings.Contains(err.Error(), "docker compose up failed: link down") {
		t.Fatalf("err = %v", err)
	}
	if got := h.reload(p3.ID); got.Status != "failed" || got.ConsecutiveFailures != 1 {
		t.Errorf("state: %+v", got)
	}

	// deployWorkspace itself guards against a vanished runner.
	SetComposeRunner(nil)
	p4 := h.project(func(q *db.GitProject) {
		q.SourceType = "inline"
		q.ComposeContent = "services: {}"
		q.TargetNode = "node-1"
	})
	if err := deployWorkspace(p4, t.TempDir(), "sha"); !errors.Is(err, errNoComposeRunner) && (err == nil || !strings.Contains(err.Error(), "remote deployment unavailable")) {
		t.Fatalf("err = %v", err)
	}
}

func TestCovPreApplyGateBlocksDeploy(t *testing.T) {
	h := covNewHarness(t, false)
	preApplyMu.Lock()
	saved := preApplyHooks
	preApplyHooks = nil
	preApplyMu.Unlock()
	t.Cleanup(func() {
		preApplyMu.Lock()
		preApplyHooks = saved
		preApplyMu.Unlock()
	})
	var seenCompose string
	RegisterPreApplyHook(func(_ db.GitProject, c string) []PreApplyFinding {
		seenCompose = c
		return []PreApplyFinding{{Rule: "warn", Message: "just a warning"}}
	})
	p := h.project(func(p *db.GitProject) { p.SourceType = "inline"; p.ComposeContent = "services: {}" })
	if err := ProcessProject(p); err != nil {
		t.Fatalf("non-blocking finding must not block: %v", err)
	}
	if seenCompose != "services: {}" {
		t.Errorf("hook saw %q", seenCompose)
	}

	RegisterPreApplyHook(func(db.GitProject, string) []PreApplyFinding {
		return []PreApplyFinding{{Rule: "no-priv", Message: "privileged", Blocking: true}}
	})
	p2 := h.project(func(p *db.GitProject) { p.SourceType = "inline"; p.ComposeContent = "services: {x: 1}" })
	err := ProcessProject(p2)
	if err == nil || !strings.Contains(err.Error(), "blocked by pre-apply gate: [no-priv] privileged") {
		t.Fatalf("err = %v", err)
	}
	if got := h.reload(p2.ID); got.Status != "failed" || !strings.Contains(got.LastError, "no-priv") {
		t.Errorf("state: %+v", got)
	}
	if n := len(h.calls("docker")); n != 1 {
		t.Errorf("blocked deploy must not run docker (calls=%d, want 1 from first project)", n)
	}
}

func TestCovResolveComposeFiles_SymlinkEscapes(t *testing.T) {
	work := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "evil.yml"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(work, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "sub", "ok.yml"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := resolveComposeFiles(db.GitProject{ComposePath: "sub/ok.yml"}, work)
	if err != nil || len(got) != 1 {
		t.Fatalf("legit file rejected: %v %v", got, err)
	}
	if got, err := resolveComposeFiles(db.GitProject{}, work); err == nil && len(got) == 1 && got[0] != "docker-compose.yml" {
		t.Errorf("default compose name: %v", got)
	}
	// A not-yet-existing workspace skips the symlink checks entirely.
	if got, err := resolveComposeFiles(db.GitProject{ComposePath: "a.yml"}, filepath.Join(work, "missing")); err != nil || len(got) != 1 {
		t.Errorf("missing workdir: %v %v", got, err)
	}

	if err := os.Symlink(outside, filepath.Join(work, "linkdir")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := resolveComposeFiles(db.GitProject{ComposePath: "linkdir/evil.yml"}, work); err == nil || !strings.Contains(err.Error(), "directory escapes") {
		t.Errorf("dir symlink escape: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "evil.yml"), filepath.Join(work, "evil.yml")); err != nil {
		t.Skipf("file symlinks unavailable: %v", err)
	}
	if _, err := resolveComposeFiles(db.GitProject{ComposePath: "evil.yml"}, work); err == nil || !strings.Contains(err.Error(), "file escapes") {
		t.Errorf("file symlink escape: %v", err)
	}
	// ReadPrimaryComposeContent applies the same guard.
	p := db.GitProject{ID: 1, ComposePath: "evil.yml"}
	t.Setenv("TMP", t.TempDir())
	t.Setenv("TEMP", os.TempDir())
	t.Setenv("TMPDIR", os.TempDir())
	wd := filepath.Join(os.TempDir(), "lighthouse-gitops", "proj_1")
	if err := os.MkdirAll(wd, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "evil.yml"), filepath.Join(wd, "evil.yml")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if _, err := ReadPrimaryComposeContent(p); err == nil {
		t.Error("ReadPrimaryComposeContent must refuse symlink escapes")
	}
}

func TestCovReadPrimaryComposeContent(t *testing.T) {
	covNewHarness(t, false)
	if got, err := ReadPrimaryComposeContent(db.GitProject{SourceType: "inline", ComposeContent: "inline!"}); err != nil || got != "inline!" {
		t.Errorf("inline: %q %v", got, err)
	}
	if _, err := ReadPrimaryComposeContent(db.GitProject{ID: 31, ComposePath: "../x"}); err == nil {
		t.Error("traversal must be rejected")
	}
	if _, err := ReadPrimaryComposeContent(db.GitProject{ID: 31, ComposePath: "docker-compose.yml"}); err == nil {
		t.Error("missing file must error")
	}
}

func TestCovRollbackProject(t *testing.T) {
	h := covNewHarness(t, true)
	sha1 := h.commit("one", map[string]string{"docker-compose.yml": "services:\n  w:\n    image: v1\n"})
	p := h.project(nil)
	if err := ProcessProject(p); err != nil {
		t.Fatal(err)
	}
	sha2 := h.commit("two", map[string]string{"docker-compose.yml": "services:\n  w:\n    image: v2\n"})
	if err := ProcessProject(h.reload(p.ID)); err != nil {
		t.Fatal(err)
	}

	if err := RollbackProject(h.reload(p.ID), "--force"); err == nil || !strings.Contains(err.Error(), "invalid commit SHA") {
		t.Errorf("bad sha: %v", err)
	}
	if err := RollbackProject(h.reload(p.ID), "deadbeef"); err == nil || !strings.Contains(err.Error(), "not found in successful deployment history") {
		t.Errorf("unknown sha: %v", err)
	}

	// Default target = most recent successful deployment other than the current one.
	if err := RollbackProject(h.reload(p.ID), ""); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	got := h.reload(p.ID)
	if !got.Pinned || got.LastCommit != sha1 || got.Status != "synced" {
		t.Fatalf("after rollback: %+v", got)
	}
	if body, _ := ReadPrimaryComposeContent(got); !strings.Contains(body, "v1") {
		t.Errorf("workspace not at v1: %q", body)
	}
	// Auto-sync must not move a pinned project forward again.
	if err := ProcessProject(got); err != nil {
		t.Fatal(err)
	}
	if h.reload(p.ID).LastCommit != sha1 {
		t.Error("pinned project advanced after rollback")
	}
	// Explicit target.
	if err := RollbackProject(h.reload(p.ID), sha2); err != nil {
		t.Fatalf("explicit rollback: %v", err)
	}
	if h.reload(p.ID).LastCommit != sha2 {
		t.Error("explicit rollback did not deploy requested commit")
	}
}

func TestCovRollbackProject_Fallbacks(t *testing.T) {
	h := covNewHarness(t, true)
	h.commit("one", map[string]string{"docker-compose.yml": "services: {}\n"})
	p := h.project(nil)
	if err := RollbackProject(p, ""); err == nil || !strings.Contains(err.Error(), "no successful deployment found") {
		t.Fatalf("no history: %v", err)
	}
	if err := ProcessProject(p); err != nil {
		t.Fatal(err)
	}
	// Only one successful deployment (the current one): fallback re-deploys it.
	cur := h.reload(p.ID)
	if err := RollbackProject(cur, ""); err != nil {
		t.Fatalf("fallback rollback: %v", err)
	}
	if !h.reload(p.ID).Pinned {
		t.Error("project must be pinned after rollback")
	}

	// A corrupt stored SHA is refused instead of passed to git.
	db.GormDB.Create(&db.GitDeployment{ProjectID: p.ID, CommitSHA: "not a sha", Status: "success"})
	if err := RollbackProject(h.reload(p.ID), ""); err == nil || !strings.Contains(err.Error(), "invalid stored commit SHA") {
		t.Fatalf("corrupt sha: %v", err)
	}
	// Checkout of a commit absent from the workspace surfaces git's error.
	db.GormDB.Create(&db.GitDeployment{ProjectID: p.ID, CommitSHA: "0123456789abcdef0123456789abcdef01234567", Status: "success"})
	err := RollbackProject(h.reload(p.ID), "")
	if err == nil || !strings.Contains(err.Error(), "git checkout 0123456789abcdef") {
		t.Fatalf("missing commit: %v", err)
	}
}

func TestCovRollbackProject_Inline(t *testing.T) {
	h := covNewHarness(t, false)
	p := h.project(func(p *db.GitProject) { p.SourceType = "inline"; p.ComposeContent = "services:\n  a:\n    image: v1\n" })
	if err := ProcessProject(p); err != nil {
		t.Fatal(err)
	}
	db.GormDB.Model(&db.GitProject{}).Where("id = ?", p.ID).Update("compose_content", "services:\n  a:\n    image: v2\n")
	if err := ProcessProject(h.reload(p.ID)); err != nil {
		t.Fatal(err)
	}
	if err := RollbackProject(h.reload(p.ID), ""); err != nil {
		t.Fatal(err)
	}
	got := h.reload(p.ID)
	if !strings.Contains(got.ComposeContent, "v1") || !got.Pinned {
		t.Fatalf("inline rollback state: %+v", got)
	}
	b, _ := os.ReadFile(filepath.Join(h.workDir(p.ID), "docker-compose.yml"))
	if !strings.Contains(string(b), "v1") {
		t.Errorf("compose file not restored: %q", b)
	}

	// A deployment without snapshot cannot be restored.
	p2 := h.project(func(p *db.GitProject) { p.SourceType = "inline" })
	db.GormDB.Create(&db.GitDeployment{ProjectID: p2.ID, CommitSHA: "abcdef123456", Status: "success"})
	if err := RollbackProject(p2, "abcdef123456"); err == nil || !strings.Contains(err.Error(), "no compose snapshot") {
		t.Fatalf("err = %v", err)
	}
}

func TestCovSyncProjectByID_AndAlerts(t *testing.T) {
	h := covNewHarness(t, false)
	if err := SyncProjectByID(987654); err == nil {
		t.Error("unknown project must error")
	}
	ok := h.project(func(p *db.GitProject) { p.SourceType = "inline"; p.ComposeContent = "services: {}" })
	if err := SyncProjectByID(ok.ID); err != nil {
		t.Fatal(err)
	}
	if h.reload(ok.ID).Status != "synced" {
		t.Error("not synced")
	}

	// Failure streak: alert flag set once, then recovery clears it.
	bad := h.project(func(p *db.GitProject) { p.SourceType = "inline"; p.TargetNode = "n" })
	for i := 0; i < 2; i++ {
		if err := SyncProjectByID(bad.ID); !errors.Is(err, errNoComposeRunner) {
			t.Fatalf("err = %v", err)
		}
		if !h.reload(bad.ID).AlertedFailure {
			t.Fatal("alerted_failure must be set after a failure")
		}
	}
	SetComposeRunner(&covRunner{})
	if err := SyncProjectByID(bad.ID); err != nil {
		t.Fatal(err)
	}
	if got := h.reload(bad.ID); got.AlertedFailure || got.Status != "synced" {
		t.Errorf("recovery: %+v", got)
	}

	// Project missing from DB: still returns the error and does not panic.
	ghost := db.GitProject{ID: 424242, Name: "ghost", SourceType: "inline", TargetNode: "n"}
	SetComposeRunner(nil)
	if err := syncAndAlertProject(ghost); err == nil {
		t.Error("expected error")
	}
}

func TestCovProcessProjects_SkipsBackoffAndPinned(t *testing.T) {
	h := covNewHarness(t, false)
	future := time.Now().Add(time.Hour)
	skipped := []db.GitProject{
		h.project(func(p *db.GitProject) {
			p.SourceType = "inline"
			p.ComposeContent = "x"
			p.Status = "failed"
			p.AutoSync = true
			p.NextRetryAt = &future
		}),
		h.project(func(p *db.GitProject) {
			p.SourceType = "inline"
			p.ComposeContent = "x"
			p.Status = "synced"
			p.AutoSync = true
			p.Pinned = true
		}),
		h.project(func(p *db.GitProject) {
			p.SourceType = "inline"
			p.ComposeContent = "x"
			p.Status = "awaiting_approval"
			p.AutoSync = true
		}),
	}
	run := h.project(func(p *db.GitProject) { p.SourceType = "inline"; p.ComposeContent = "services: {}" })
	processProjects()
	for _, s := range skipped {
		if got := h.reload(s.ID); got.Status == "synced" && s.Status != "synced" || got.LastAttemptAt != nil {
			t.Errorf("project %d should have been skipped: %+v", s.ID, got)
		}
	}
	if h.reload(run.ID).Status != "synced" {
		t.Error("pending project should have been processed")
	}
}

func TestCovTriggerProjectSync(t *testing.T) {
	h := covNewHarness(t, false)
	TriggerProjectSync(0)
	TriggerProjectSync(-4)

	t.Setenv("COV_DOCKER_FAIL", "1")
	t.Setenv("COV_DOCKER_SLEEP_MS", "400")
	p := h.project(func(p *db.GitProject) { p.SourceType = "inline"; p.ComposeContent = "services: {}" })
	for i := 0; i < 5; i++ {
		TriggerProjectSync(p.ID)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		syncQueueMu.Lock()
		e := syncQueue[p.ID]
		running := e != nil && e.running
		syncQueueMu.Unlock()
		if !running {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	// One in-flight run plus exactly one coalesced follow-up.
	if n := len(h.deployments(p.ID, "failed")); n != 2 {
		t.Fatalf("expected 2 coalesced runs, got %d", n)
	}
}

func TestCovStartManager(t *testing.T) {
	prev := syncInterval
	syncInterval = time.Hour
	t.Cleanup(func() { syncInterval = prev })
	StartManager() // goroutine ticks hourly; only checks it starts without panicking
}

func TestCovProcessProject_DefensiveWorkspaceErrors(t *testing.T) {
	h := covNewHarness(t, false)
	// workDir is a file => MkdirAll fails inside processProject and RollbackProject.
	p := h.project(func(p *db.GitProject) { p.SourceType = "inline"; p.ComposeContent = "x" })
	wd := h.workDir(p.ID)
	if err := os.MkdirAll(filepath.Dir(wd), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wd, []byte("f"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ProcessProject(p); err == nil {
		t.Error("ProcessProject: expected mkdir error")
	}
	db.GormDB.Create(&db.GitDeployment{ProjectID: p.ID, CommitSHA: "abcdef", Status: "success", ComposeSnapshot: "x"})
	if err := RollbackProject(p, ""); err == nil {
		t.Error("RollbackProject: expected mkdir error")
	}
}
