package main

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"lighthouse/db"
)

// Built-in "At risk" detector for GitOps projects whose last deployment failed.

func init() {
	RegisterDetector(Detector{Name: "failed-deployments", Kind: "gitops", Interval: 2 * time.Minute, Run: runFailedDeployments})
}

// gitopsFailure is a failed project together with its latest failed deployment.
type gitopsFailure struct {
	Project    db.GitProject
	Deployment db.GitDeployment // zero when no failed deployment is on record
}

func runFailedDeployments(_ context.Context, env DetectorEnv) ([]AttentionInput, error) {
	var projects []db.GitProject
	if err := env.DB.Select("id", "name", "status", "last_commit").Where("status = ?", "failed").Order("id").Find(&projects).Error; err != nil {
		return nil, err
	}
	failures := make([]gitopsFailure, 0, len(projects))
	for _, p := range projects {
		var dep db.GitDeployment
		if err := env.DB.Where("project_id = ? AND status = ?", p.ID, "failed").
			Order("created_at DESC, id DESC").Limit(1).Find(&dep).Error; err != nil {
			return nil, err
		}
		failures = append(failures, gitopsFailure{Project: p, Deployment: dep})
	}
	return failedDeploymentItems(failures, env.Now), nil
}

func shortCommit(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

func failedDeploymentItems(failures []gitopsFailure, now time.Time) []AttentionInput {
	var items []AttentionInput
	for _, f := range failures {
		p := f.Project
		ev := map[string]interface{}{"project": p.Name}
		detail := fmt.Sprintf("The last deployment of the GitOps project %s failed, so the containers that are running may not match what is in Git.", p.Name)
		commit := f.Deployment.CommitSHA
		if commit == "" {
			commit = p.LastCommit
		}
		if commit != "" {
			ev["commit"] = shortCommit(commit)
		}
		if !f.Deployment.CreatedAt.IsZero() {
			ev["failed_at"] = f.Deployment.CreatedAt.UTC().Format(time.RFC3339)
			detail += fmt.Sprintf(" It failed %s ago.", humanDuration(now.Sub(f.Deployment.CreatedAt)))
		}
		if msg := safeText(lastLine(f.Deployment.Logs), 200); msg != "" {
			ev["last_message"] = msg
			detail += " Last message: " + msg
		}
		items = append(items, AttentionInput{
			Key:         "risk:gitops:" + strconv.Itoa(p.ID),
			Severity:    AttentionHigh,
			Title:       fmt.Sprintf("Deployment of %s failed", p.Name),
			Detail:      detail,
			Evidence:    ev,
			Actions:     []AttentionAction{{Label: "Open deployments", URL: "/gitops"}},
			SubjectKind: "system",
			Subject:     p.Name,
		})
	}
	return items
}
