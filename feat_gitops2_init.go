package main

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"lighthouse/cluster"
	"lighthouse/db"
	"lighthouse/gitops"
)

const (
	auditActionGitOpsRollback        = "GITOPS_ROLLBACK"
	auditActionGitOpsPin             = "GITOPS_PIN"
	auditActionGitOpsUnpin           = "GITOPS_UNPIN"
	auditActionGitOpsApprove         = "GITOPS_APPROVE"
	auditActionGitOpsWebhookRotate   = "GITOPS_WEBHOOK_ROTATE"
	auditActionGitOpsDeployKeyRotate = "GITOPS_DEPLOY_KEY_ROTATE"
	auditActionGitOpsAutoHeal        = "GITOPS_AUTO_HEAL"
)

// GitOpsPreApply is the hook point for policy/scan gates to inspect compose
// content before a GitOps project is deployed. Returning any finding with
// Blocking=true aborts the deployment.
var GitOpsPreApply []func(project db.GitProject, composeContent string) []gitops.PreApplyFinding

var gitops2PreApplyMu sync.RWMutex

func init() {
	db.RegisterModels(&GitOps2DriftReport{})
	db.RegisterAlertRuleSeeds(db.AlertRule{
		Name:             "GitOps Drift Detected",
		ContainerPattern: ".*",
		EventTypes:       "gitops_drift",
		Enabled:          false,
	})

	RegisterFeatureRoutes(registerGitOps2Routes)
	RegisterFeaturePublicRoutes(registerGitOps2PublicRoutes)
	RegisterFeatureWorker("gitops2-drift", runGitOps2DriftWorker)
	RegisterFeatureMCP(registerGitOps2MCP)

	gitops.SetSSHSecretProvider(gitops2SSHProvider{})
	gitops.SetComposeRunner(gitops2ClusterComposeRunner{})
	gitops.RegisterPreApplyHook(func(project db.GitProject, composeContent string) []gitops.PreApplyFinding {
		gitops2PreApplyMu.RLock()
		hooks := append([]func(db.GitProject, string) []gitops.PreApplyFinding(nil), GitOpsPreApply...)
		gitops2PreApplyMu.RUnlock()
		var out []gitops.PreApplyFinding
		for _, fn := range hooks {
			if fn != nil {
				out = append(out, fn(project, composeContent)...)
			}
		}
		return out
	})
}

type gitops2SSHProvider struct{}

func (gitops2SSHProvider) GetSSHPrivateKey(projectID int) string {
	return GetFeatureSecret(fmt.Sprintf("gitops.ssh_priv.%d", projectID))
}

func (gitops2SSHProvider) SetSSHPrivateKey(projectID int, privPEM string) error {
	return SetFeatureSecret(fmt.Sprintf("gitops.ssh_priv.%d", projectID), privPEM)
}

func (gitops2SSHProvider) GetKnownHosts(projectID int) string {
	return GetFeatureSetting(fmt.Sprintf("gitops.ssh_known_hosts.%d", projectID), "")
}

func (gitops2SSHProvider) SetKnownHosts(projectID int, knownHosts string) error {
	return SetFeatureSetting(fmt.Sprintf("gitops.ssh_known_hosts.%d", projectID), knownHosts)
}

type gitops2ClusterComposeRunner struct{}

func (gitops2ClusterComposeRunner) ComposeUp(ctx context.Context, nodeID, projectName, composeContent, envContent string) (string, error) {
	res, err := cluster.ComposeUp(ctx, nodeID, cluster.ComposeRequest{
		Project: projectName,
		Compose: composeContent,
		Env:     envContent,
	})
	if err != nil {
		if errors.Is(err, cluster.ErrComposeUnsupported) {
			return "", fmt.Errorf("%w: %s", gitops.ErrSpokeUpgradeRequired, err.Error())
		}
		return "", err
	}
	return res.Output, nil
}
