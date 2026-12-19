package gitops

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// covCall is one command observed by the proxy executable.
type covCall struct {
	Name          string   `json:"name"`
	Args          []string `json:"args"`
	Askpass       string   `json:"askpass"`
	AskpassExists bool     `json:"askpass_exists"`
	Token         string   `json:"token"`
	User          string   `json:"user"`
	SSH           string   `json:"ssh"`
	SSHKey        string   `json:"ssh_key"`
	SSHKeyBody    string   `json:"ssh_key_body"`
	KnownHosts    string   `json:"known_hosts"`
}

// covProxySource is a small stdlib-only program standing in for git and
// docker. For git it rewrites the (validated, hence non-local) repo URL to a
// local bare repository, lifts the protocol allow-list and delegates to the
// real git CLI; for docker it only records the call. Building it once is much
// cheaper than re-executing the large test binary for every command.
const covProxySource = `package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type call struct {
	Name          string   ` + "`json:\"name\"`" + `
	Args          []string ` + "`json:\"args\"`" + `
	Askpass       string   ` + "`json:\"askpass\"`" + `
	AskpassExists bool     ` + "`json:\"askpass_exists\"`" + `
	Token         string   ` + "`json:\"token\"`" + `
	User          string   ` + "`json:\"user\"`" + `
	SSH           string   ` + "`json:\"ssh\"`" + `
	SSHKey        string   ` + "`json:\"ssh_key\"`" + `
	SSHKeyBody    string   ` + "`json:\"ssh_key_body\"`" + `
	KnownHosts    string   ` + "`json:\"known_hosts\"`" + `
}

var sshOpt = regexp.MustCompile("-i '([^']*)'.*UserKnownHostsFile='([^']*)'")

func main() {
	name, args := os.Args[1], os.Args[2:]
	c := call{Name: name, Args: args, Askpass: os.Getenv("GIT_ASKPASS"), Token: os.Getenv("GIT_AUTH_TOKEN"),
		User: os.Getenv("GIT_USERNAME"), SSH: os.Getenv("GIT_SSH_COMMAND")}
	if c.Askpass != "" {
		_, err := os.Stat(c.Askpass)
		c.AskpassExists = err == nil
	}
	if m := sshOpt.FindStringSubmatch(c.SSH); m != nil {
		c.SSHKey, c.KnownHosts = m[1], m[2]
		if b, err := os.ReadFile(m[1]); err == nil {
			c.SSHKeyBody = string(b)
		}
		if os.Getenv("COV_APPEND_KH") == "1" {
			if b, _ := os.ReadFile(m[2]); !strings.Contains(string(b), "example.com") {
				_ = os.WriteFile(m[2], append(b, []byte("example.com ssh-ed25519 AAAAFAKE\n")...), 0o600)
			}
		}
	}
	if lp := os.Getenv("COV_LOG"); lp != "" {
		if f, err := os.OpenFile(lp, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			b, _ := json.Marshal(c)
			_, _ = f.Write(append(b, '\n'))
			_ = f.Close()
		}
	}
	key := "COV_DOCKER_SLEEP_MS"
	if name == "git" {
		key = "COV_GIT_SLEEP_MS"
	}
	if ms, _ := strconv.Atoi(os.Getenv(key)); ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}

	switch name {
	case "docker":
		fmt.Print(os.Getenv("COV_DOCKER_OUT"))
		if os.Getenv("COV_DOCKER_FAIL") == "1" {
			fmt.Fprint(os.Stderr, "docker exploded")
			os.Exit(1)
		}
	case "git":
		if msg := os.Getenv("COV_GIT_FAIL_MSG"); msg != "" && len(args) > 0 {
			fmt.Fprint(os.Stderr, msg)
			os.Exit(128)
		}
		out := []string{"-c", "protocol.file.allow=always"}
		for _, a := range args {
			if a == os.Getenv("COV_REPO_URL") && os.Getenv("COV_BARE") != "" {
				a = os.Getenv("COV_BARE")
			}
			out = append(out, a)
		}
		cmd := exec.Command("git", out...)
		for _, e := range os.Environ() {
			if !strings.HasPrefix(e, "GIT_ALLOW_PROTOCOL=") {
				cmd.Env = append(cmd.Env, e)
			}
		}
		cmd.Env = append(cmd.Env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				os.Exit(ee.ExitCode())
			}
			fmt.Fprint(os.Stderr, err)
			os.Exit(127)
		}
	}
}
`

var (
	covProxyOnce sync.Once
	covProxyDir  string
	covProxyBin  string
	covProxyErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if covProxyDir != "" {
		_ = os.RemoveAll(covProxyDir)
	}
	os.Exit(code)
}

func covProxyPath(t *testing.T) string {
	t.Helper()
	covProxyOnce.Do(func() {
		dir, err := os.MkdirTemp("", "lh-covproxy-*")
		if err != nil {
			covProxyErr = err
			return
		}
		covProxyDir = dir
		src := filepath.Join(dir, "proxy.go")
		if covProxyErr = os.WriteFile(src, []byte(covProxySource), 0o600); covProxyErr != nil {
			return
		}
		bin := filepath.Join(dir, "covproxy")
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		goBin, lerr := exec.LookPath("go")
		if lerr != nil {
			covProxyErr = lerr
			return
		}
		cmd := exec.Command(goBin, "build", "-o", bin, src)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GO111MODULE=off", "GOFLAGS=")
		if out, err := cmd.CombinedOutput(); err != nil {
			covProxyErr = &covBuildError{err: err, out: string(out)}
			return
		}
		covProxyBin = bin
	})
	if covProxyErr != nil {
		t.Skipf("cannot build git/docker proxy (go toolchain unavailable?): %v", covProxyErr)
	}
	return covProxyBin
}

type covBuildError struct {
	err error
	out string
}

func (e *covBuildError) Error() string { return e.err.Error() + ": " + e.out }

var (
	covRepoOnce                       sync.Once
	covRepoErr                        error
	covTplBare, covTplWork, covTplSHA string
)

// covTemplateRepo builds (once per test run) a bare repository with one commit
// holding the compose files the flow tests deploy; harnesses copy it instead of
// paying for several git processes each.
func covTemplateRepo(t *testing.T) (bare, work, sha string) {
	t.Helper()
	covProxyPath(t) // creates covProxyDir
	covRepoOnce.Do(func() {
		covTplBare, covTplWork = filepath.Join(covProxyDir, "tpl-origin.git"), filepath.Join(covProxyDir, "tpl-seed")
		steps := [][]string{
			{covProxyDir, "init", "--bare", "-b", "main", covTplBare},
			{covProxyDir, "init", "-b", "main", covTplWork},
			{covTplWork, "remote", "add", "origin", covTplBare},
		}
		for _, files := range []string{"docker-compose.yml", "deploy/a.yml", "deploy/b.yml"} {
			full := filepath.Join(covTplWork, filepath.FromSlash(files))
			if covRepoErr = os.MkdirAll(filepath.Dir(full), 0o755); covRepoErr != nil {
				return
			}
			if covRepoErr = os.WriteFile(full, []byte("services: {}\n"), 0o644); covRepoErr != nil {
				return
			}
		}
		steps = append(steps,
			[]string{covTplWork, "add", "-A"},
			[]string{covTplWork, "commit", "-m", "seed"},
			[]string{covTplWork, "push", "origin", "main"},
		)
		for _, s := range steps {
			if _, covRepoErr = covGit(s[0], s[1:]...); covRepoErr != nil {
				return
			}
		}
		covTplSHA, covRepoErr = covGit(covTplWork, "rev-parse", "HEAD")
	})
	if covRepoErr != nil {
		t.Fatalf("cannot build the template repository: %v", covRepoErr)
	}
	return covTplBare, covTplWork, covTplSHA
}

func covCopyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

var covProxyPathValue string

// covExec is installed as execCommand; covNewHarness resolves the proxy first.
func covExec(name string, args ...string) *exec.Cmd {
	return exec.Command(covProxyPathValue, append([]string{name}, args...)...)
}

func covCleanGitEnv(dropProtocol bool) []string {
	var env []string
	for _, e := range os.Environ() {
		if dropProtocol && strings.HasPrefix(e, "GIT_ALLOW_PROTOCOL=") {
			continue
		}
		env = append(env, e)
	}
	return append(env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
}
