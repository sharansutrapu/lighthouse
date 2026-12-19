package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// compose_up: run docker compose for a project on a spoke. The hub sends the
// compose file (and optionally an env file) over the existing connection; the
// spoke writes them to a private temporary directory, runs docker compose there
// and removes the directory afterwards, so secrets in the env file never
// outlive the call. The GitOps feature uses it to deploy to remote nodes.
//
// Compose files are resolved relative to that temporary directory, so a project
// deployed this way should use images, named volumes and absolute paths rather
// than relative bind mounts.

const (
	composeTimeout     = 15 * time.Minute
	maxComposeBytes    = 512 << 10
	maxComposeEnvBytes = 64 << 10
	maxComposeOutput   = 64 << 10
)

var composeProjectPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ComposeRequest is the compose_up RPC payload.
type ComposeRequest struct {
	Project string `json:"project"`
	Compose string `json:"compose"`
	Env     string `json:"env,omitempty"`
	Down    bool   `json:"down,omitempty"`
}

// ComposeResult is the compose_up RPC answer.
type ComposeResult struct {
	Project string `json:"project"`
	Action  string `json:"action"` // "up" or "down"
	Output  string `json:"output"`
}

// ErrComposeUnsupported is returned for a spoke that does not offer compose_up.
var ErrComposeUnsupported = errors.New("this node does not support compose deployments (upgrade the spoke and make sure the docker CLI with the compose plugin is installed)")

var (
	composeLookPath = exec.LookPath
	// composeExec runs one docker invocation in dir. Tests replace it.
	composeExec = func(ctx context.Context, dir string, args []string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "docker", args...) // #nosec G204 -- fixed binary; project name is validated and the rest of args is built by the caller
		cmd.Dir = dir
		return cmd.CombinedOutput()
	}
)

func composeAvailable() bool {
	_, err := composeLookPath("docker")
	return err == nil
}

func validateCompose(req ComposeRequest) error {
	switch {
	case !composeProjectPattern.MatchString(req.Project):
		return errors.New("invalid project name: use lowercase letters, digits, '-' and '_' (at most 63 characters)")
	case strings.TrimSpace(req.Compose) == "":
		return errors.New("the compose file is empty")
	case len(req.Compose) > maxComposeBytes:
		return fmt.Errorf("the compose file is larger than %d bytes", maxComposeBytes)
	case len(req.Env) > maxComposeEnvBytes:
		return fmt.Errorf("the env file is larger than %d bytes", maxComposeEnvBytes)
	}
	return nil
}

// ComposeUp deploys (or, with req.Down, removes) a compose project on a
// connected spoke. It fails clearly when the spoke does not support it.
func ComposeUp(ctx context.Context, nodeID string, req ComposeRequest) (ComposeResult, error) {
	if err := validateCompose(req); err != nil {
		return ComposeResult{}, err
	}
	if !SpokeSupports(nodeID, "compose_up") {
		return ComposeResult{}, ErrComposeUnsupported
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, composeTimeout+30*time.Second)
		defer cancel()
	}
	raw, err := CallSpoke(ctx, nodeID, "compose_up", req)
	if err != nil {
		return ComposeResult{}, err
	}
	var result ComposeResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return ComposeResult{}, fmt.Errorf("invalid response from spoke: %w", err)
	}
	return result, nil
}

// serveComposeUp is the spoke side of the compose_up RPC.
func serveComposeUp(ctx context.Context, data json.RawMessage) (interface{}, error) {
	var req ComposeRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, err
	}
	if err := validateCompose(req); err != nil {
		return nil, err
	}
	action, policyAction, args := "up", "compose_up", []string{"up", "-d", "--remove-orphans"}
	if req.Down {
		action, policyAction, args = "down", "compose_down", []string{"down"}
	}
	resource := "Compose:" + req.Project
	if err := checkSpokePolicy(PolicyRequest{Action: policyAction}); err != nil {
		recordSpokeAudit("compose_"+action, resource, "Forbidden", err.Error())
		return nil, err
	}

	dir, err := os.MkdirTemp("", "lh-compose-*")
	if err != nil {
		return nil, fmt.Errorf("could not create a working directory: %w", err)
	}
	defer os.RemoveAll(dir)
	composeFile := filepath.Join(dir, "docker-compose.yml")
	if err := os.WriteFile(composeFile, []byte(req.Compose), 0o600); err != nil {
		return nil, fmt.Errorf("could not write the compose file: %w", err)
	}
	if req.Env != "" {
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(req.Env), 0o600); err != nil {
			return nil, fmt.Errorf("could not write the env file: %w", err)
		}
	}

	out, runErr := composeExec(ctx, dir, append([]string{"compose", "-p", req.Project, "-f", composeFile}, args...))
	output := redactEnvValues(tailString(string(out), maxComposeOutput), req.Env)
	status, message := "Success", "docker compose "+action+" completed"
	if runErr != nil {
		status, message = "Failed", logSafe("docker compose "+action+" failed: "+runErr.Error(), 300)
	}
	recordSpokeAudit("compose_"+action, resource, status, message)
	if runErr != nil {
		return nil, fmt.Errorf("docker compose %s failed: %s", action, strings.TrimSpace(output))
	}
	return ComposeResult{Project: req.Project, Action: action, Output: output}, nil
}

func tailString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return "...\n" + s[len(s)-max:]
}

// redactEnvValues removes the values of an env file from command output, so a
// compose error that echoes an interpolated value cannot leak a secret back to
// the hub's logs.
func redactEnvValues(output, env string) string {
	for _, line := range strings.Split(env, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, value, ok := strings.Cut(line, "="); ok {
			value = strings.Trim(strings.TrimSpace(value), `"'`)
			if len(value) >= 4 {
				output = strings.ReplaceAll(output, value, "****")
			}
		}
	}
	return output
}
