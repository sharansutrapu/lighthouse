package gitops

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"lighthouse/db"
)

// B-03: the askpass helper used to be written into the clone directory, so
// `git clone <url> .` failed for every project that carried a token.
func TestProcessProject_AskPassHelperDoesNotPolluteTheCloneDirectory(t *testing.T) {
	setupTestDB(t)
	origExec := execCommand
	defer func() { execCommand = origExec }()
	for _, v := range []string{"FAIL_CLONE", "FAIL_FETCH", "FAIL_RESET", "FAIL_REVPARSE", "FAIL_DOCKER"} {
		os.Unsetenv(v)
	}

	p := db.GitProject{
		ID:          9301,
		Name:        "private",
		RepoURL:     "https://example.com/private.git",
		Branch:      "main",
		ComposePath: "docker-compose.yml",
		AuthToken:   "tok-123",
		Status:      "pending",
	}
	workDir := filepath.Join(os.TempDir(), "lighthouse-gitops", fmt.Sprintf("proj_%d", p.ID))
	os.RemoveAll(workDir)
	defer os.RemoveAll(workDir)

	cloneChecked := false
	execCommand = func(name string, args ...string) *exec.Cmd {
		if name == "git" && len(args) > 0 && args[0] == "clone" {
			cloneChecked = true
			entries, err := os.ReadDir(workDir)
			if err != nil {
				t.Errorf("work dir missing before clone: %v", err)
			}
			if len(entries) != 0 {
				var names []string
				for _, e := range entries {
					names = append(names, e.Name())
				}
				t.Errorf("clone target must be empty, found %v", names)
			}
		}
		return mockExecCommand(name, args...)
	}

	if err := processProject(p); err != nil {
		t.Fatalf("processProject = %v", err)
	}
	if !cloneChecked {
		t.Fatal("git clone was never invoked")
	}
}

func TestWriteAskPassHelper_LivesOutsideAndIsCleanedUp(t *testing.T) {
	path, cleanup, err := writeAskPassHelper()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(path, "lighthouse-gitops") {
		t.Errorf("helper %s must not live under the gitops work tree", path)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("helper missing: %v", err)
	}
	cleanup()
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Errorf("cleanup must remove the helper's directory, stat err = %v", err)
	}
}

func TestAskPassScript_AnswersUsernameAndPasswordPrompts(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no POSIX sh available")
	}
	path, cleanup, err := writeAskPassHelper()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	run := func(prompt string) string {
		cmd := exec.Command(sh, path, prompt)
		cmd.Env = append(os.Environ(), "GIT_AUTH_TOKEN=s3cret", "GIT_USERNAME=oauth2")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("askpass failed: %v", err)
		}
		return strings.TrimSpace(string(out))
	}
	if got := run("Username for 'https://example.com': "); got != "oauth2" {
		t.Errorf("username prompt answered %q, want oauth2", got)
	}
	if got := run("Password for 'https://oauth2@example.com': "); got != "s3cret" {
		t.Errorf("password prompt answered %q, want the token", got)
	}
}
