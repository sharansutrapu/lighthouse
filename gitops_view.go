package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"time"

	"lighthouse/db"
)

// gitProjectView is the API representation of a GitOps project. It exposes
// whether credentials/secrets are stored (has_auth_token, has_webhook_secret,
// has_deploy_key) but never the secret values themselves.
type gitProjectView struct {
	ID                  int        `json:"id"`
	Name                string     `json:"name"`
	SourceType          string     `json:"source_type"`
	ComposeContent      string     `json:"compose_content"`
	RepoURL             string     `json:"repo_url"`
	Branch              string     `json:"branch"`
	ComposePath         string     `json:"compose_path"`
	ComposePaths        []string   `json:"compose_paths"`
	Profiles            []string   `json:"profiles"`
	AuthType            string     `json:"auth_type"`
	HasAuthToken        bool       `json:"has_auth_token"`
	HasDeployKey        bool       `json:"has_deploy_key"`
	SSHPublicKey        string     `json:"ssh_public_key,omitempty"`
	HasWebhookSecret    bool       `json:"has_webhook_secret"`
	WebhookSecret       string     `json:"webhook_secret,omitempty"` // Only populated once on create/rotate
	PullPolicy          string     `json:"pull_policy"`
	AutoSync            bool       `json:"auto_sync"`
	AutoHeal            bool       `json:"auto_heal"`
	AutoHealDelayMin    int        `json:"auto_heal_delay_min"`
	RequireApproval     bool       `json:"require_approval"`
	Pinned              bool       `json:"pinned"`
	PendingCommit       string     `json:"pending_commit,omitempty"`
	OwnerID             uint       `json:"owner_id"`
	LastEditorID        uint       `json:"last_editor_id"`
	TargetNode          string     `json:"target_node"`
	LastCommit          string     `json:"last_commit"`
	Status              string     `json:"status"`
	LastError           string     `json:"last_error,omitempty"`
	LastAttemptAt       *time.Time `json:"last_attempt_at,omitempty"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	NextRetryAt         *time.Time `json:"next_retry_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

func parseStringSliceJSON(raw string, fallback string) []string {
	var out []string
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if len(out) == 0 && fallback != "" {
		out = []string{fallback}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

var urlCredentialPattern = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)[^@\s/]+@`)

// redactCredentialsInText masks passwords embedded in URLs inside free text
// such as a git error message.
func redactCredentialsInText(s string) string {
	return urlCredentialPattern.ReplaceAllString(s, "${1}xxxxx@")
}

// redactRepoURL hides a password embedded in a repository URL
// (https://user:token@host/repo); credentials belong in the auth fields.
func redactRepoURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	if _, hasPassword := u.User.Password(); !hasPassword {
		return raw
	}
	u.User = url.UserPassword(u.User.Username(), "xxxxx")
	return u.String()
}

func toGitProjectView(p db.GitProject) gitProjectView {
	authType := p.AuthType
	if authType == "" {
		if p.AuthToken != "" {
			authType = "token"
		} else if p.SSHPublicKey != "" {
			authType = "ssh"
		} else {
			authType = "none"
		}
	}
	composePaths := parseStringSliceJSON(p.ComposePaths, p.ComposePath)
	profiles := parseStringSliceJSON(p.Profiles, "")
	return gitProjectView{
		ID:                  p.ID,
		Name:                p.Name,
		SourceType:          p.SourceType,
		ComposeContent:      p.ComposeContent,
		RepoURL:             redactRepoURL(p.RepoURL),
		Branch:              p.Branch,
		ComposePath:         p.ComposePath,
		ComposePaths:        composePaths,
		Profiles:            profiles,
		AuthType:            authType,
		HasAuthToken:        p.AuthToken != "",
		HasDeployKey:        p.SSHPublicKey != "" || HasFeatureSecret(fmt.Sprintf("gitops.ssh_priv.%d", p.ID)),
		SSHPublicKey:        p.SSHPublicKey,
		HasWebhookSecret:    HasFeatureSecret(fmt.Sprintf("gitops.webhook_secret.%d", p.ID)),
		PullPolicy:          p.PullPolicy,
		AutoSync:            p.AutoSync,
		AutoHeal:            p.AutoHeal,
		AutoHealDelayMin:    p.AutoHealDelayMin,
		RequireApproval:     p.RequireApproval,
		Pinned:              p.Pinned,
		PendingCommit:       p.PendingCommit,
		OwnerID:             p.OwnerID,
		LastEditorID:        p.LastEditorID,
		TargetNode:          p.TargetNode,
		LastCommit:          p.LastCommit,
		Status:              p.Status,
		LastError:           redactCredentialsInText(p.LastError),
		LastAttemptAt:       p.LastAttemptAt,
		ConsecutiveFailures: p.ConsecutiveFailures,
		NextRetryAt:         p.NextRetryAt,
		CreatedAt:           p.CreatedAt,
		UpdatedAt:           p.UpdatedAt,
	}
}

func toGitProjectViews(projects []db.GitProject) []gitProjectView {
	views := make([]gitProjectView, 0, len(projects))
	for _, p := range projects {
		views = append(views, toGitProjectView(p))
	}
	return views
}
