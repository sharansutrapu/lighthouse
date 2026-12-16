package main

import (
	"time"

	"lighthouse/db"
)

// gitProjectView is the API representation of a GitOps project. It exposes
// whether an access token is stored (has_auth_token) but never the token, so
// credentials cannot leak through list/create/update responses.
type gitProjectView struct {
	ID             int       `json:"id"`
	Name           string    `json:"name"`
	SourceType     string    `json:"source_type"`
	ComposeContent string    `json:"compose_content"`
	RepoURL        string    `json:"repo_url"`
	Branch         string    `json:"branch"`
	ComposePath    string    `json:"compose_path"`
	HasAuthToken   bool      `json:"has_auth_token"`
	TargetNode     string    `json:"target_node"`
	LastCommit     string    `json:"last_commit"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func toGitProjectView(p db.GitProject) gitProjectView {
	return gitProjectView{
		ID:             p.ID,
		Name:           p.Name,
		SourceType:     p.SourceType,
		ComposeContent: p.ComposeContent,
		RepoURL:        p.RepoURL,
		Branch:         p.Branch,
		ComposePath:    p.ComposePath,
		HasAuthToken:   p.AuthToken != "",
		TargetNode:     p.TargetNode,
		LastCommit:     p.LastCommit,
		Status:         p.Status,
		CreatedAt:      p.CreatedAt,
		UpdatedAt:      p.UpdatedAt,
	}
}

func toGitProjectViews(projects []db.GitProject) []gitProjectView {
	views := make([]gitProjectView, 0, len(projects))
	for _, p := range projects {
		views = append(views, toGitProjectView(p))
	}
	return views
}
