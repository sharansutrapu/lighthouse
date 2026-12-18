package gitops

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"lighthouse/db"

	"go.yaml.in/yaml/v3"
)

// ComposeRunner abstracts deploying a rendered compose bundle to a remote spoke.
// When nil, spoke deployments are unavailable.
type ComposeRunner interface {
	ComposeUp(ctx context.Context, nodeID, projectName, composeContent, envContent string) (string, error)
}

// ErrSpokeUpgradeRequired indicates the target spoke does not advertise the
// compose_up capability.
var ErrSpokeUpgradeRequired = errors.New("spoke upgrade required: target node does not support compose_up")

var (
	composeRunnerMu sync.RWMutex
	composeRunner   ComposeRunner
)

// SetComposeRunner wires the remote spoke compose runner (typically from main init).
func SetComposeRunner(r ComposeRunner) {
	composeRunnerMu.Lock()
	defer composeRunnerMu.Unlock()
	composeRunner = r
}

func getComposeRunner() ComposeRunner {
	composeRunnerMu.RLock()
	defer composeRunnerMu.RUnlock()
	return composeRunner
}

// PreApplyFinding represents a policy/scan gate finding evaluated before
// applying a compose deployment.
type PreApplyFinding struct {
	Severity string `json:"severity"`
	Rule     string `json:"rule"`
	Message  string `json:"message"`
	Blocking bool   `json:"blocking"`
}

// PreApplyHook is a gate function evaluated before deploying compose content.
type PreApplyHook func(project db.GitProject, composeContent string) []PreApplyFinding

var (
	preApplyMu    sync.RWMutex
	preApplyHooks []PreApplyHook
)

// RegisterPreApplyHook adds a pre-apply policy/scan gate.
func RegisterPreApplyHook(fn PreApplyHook) {
	if fn == nil {
		return
	}
	preApplyMu.Lock()
	defer preApplyMu.Unlock()
	preApplyHooks = append(preApplyHooks, fn)
}

// EvaluatePreApplyHooks runs all registered pre-apply hooks and returns all findings.
func EvaluatePreApplyHooks(project db.GitProject, composeContent string) []PreApplyFinding {
	preApplyMu.RLock()
	hooks := append([]PreApplyHook(nil), preApplyHooks...)
	preApplyMu.RUnlock()
	var findings []PreApplyFinding
	for _, h := range hooks {
		findings = append(findings, h(project, composeContent)...)
	}
	return findings
}

// ComposeProjectName returns the stable, valid Docker Compose project name for
// a GitOps project.
func ComposeProjectName(projectID int) string {
	return fmt.Sprintf("proj_%d", projectID)
}

type composeFileYAML struct {
	Services map[string]struct {
		Image string `yaml:"image"`
	} `yaml:"services"`
}

// ParseComposeServices extracts service -> image mappings from compose YAML.
func ParseComposeServices(yamlBytes []byte) (map[string]string, error) {
	var parsed composeFileYAML
	if err := yaml.Unmarshal(yamlBytes, &parsed); err != nil {
		return nil, fmt.Errorf("parse compose yaml: %w", err)
	}
	out := make(map[string]string, len(parsed.Services))
	for name, svc := range parsed.Services {
		out[name] = strings.TrimSpace(svc.Image)
	}
	return out, nil
}
