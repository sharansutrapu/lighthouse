package main

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seedGitProject(t *testing.T, name, status, lastCommit string) db.GitProject {
	t.Helper()
	p := db.GitProject{Name: name, SourceType: "git", RepoURL: "https://example.com/" + name + ".git", Branch: "main", AuthToken: "super-secret-token", Status: status, LastCommit: lastCommit}
	require.NoError(t, db.GormDB.Create(&p).Error)
	return p
}

func seedGitDeployment(t *testing.T, projectID int, status, commit, logs string, at time.Time) {
	t.Helper()
	require.NoError(t, db.GormDB.Create(&db.GitDeployment{ProjectID: projectID, Status: status, CommitSHA: commit, Logs: logs, CreatedAt: at}).Error)
}

func TestRunFailedDeployments(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	shop := seedGitProject(t, "shop", "failed", "0123456789abcdef0123")
	seedGitDeployment(t, shop.ID, "failed", "aaaaaaaaaaaa1111", "old failure", inboxNow.Add(-5*time.Hour))
	seedGitDeployment(t, shop.ID, "failed", "0123456789abcdef0123", "Pulling db...\nError response from daemon: pull access denied for https://deploy:tok3n@registry.example/shop/api\n\n", inboxNow.Add(-2*time.Hour))
	seedGitDeployment(t, shop.ID, "success", "bbbbbbbbbbbb2222", "ok", inboxNow.Add(-30*time.Minute)) // a success does not erase the project's failed status
	blog := seedGitProject(t, "blog", "synced", "feedface")
	seedGitDeployment(t, blog.ID, "failed", "feedface", "an old failure that was fixed", inboxNow.Add(-time.Hour))
	seedGitProject(t, "wiki", "pending", "")
	docs := seedGitProject(t, "docs", "failed", "")

	items, err := runFailedDeployments(context.Background(), testEnv(nil, nil))
	require.NoError(t, err)
	require.Len(t, items, 2, "only projects whose status is failed")
	assert.ElementsMatch(t, []string{"risk:gitops:" + strconv.Itoa(shop.ID), "risk:gitops:" + strconv.Itoa(docs.ID)}, keysOf(items))

	it := itemWithKey(t, items, "risk:gitops:"+strconv.Itoa(shop.ID))
	assert.Equal(t, AttentionHigh, it.Severity)
	assert.Equal(t, "Deployment of shop failed", it.Title)
	assert.Equal(t, "system", it.SubjectKind)
	assert.Equal(t, "shop", it.Subject)
	assert.Equal(t, "0123456789ab", it.Evidence["commit"])
	assert.Equal(t, "2026-11-28T10:00:00Z", it.Evidence["failed_at"], "the latest failed deployment, not the latest deployment")
	assert.Contains(t, it.Detail, "2 hours ago")
	assert.Contains(t, it.Evidence["last_message"], "pull access denied")
	assert.NotContains(t, it.Evidence["last_message"], "tok3n", "credentials in deployment logs are scrubbed")
	assert.Equal(t, []AttentionAction{{Label: "Open deployments", URL: "/gitops"}}, it.Actions)

	b, _ := json.Marshal(items)
	assert.NotContains(t, string(b), "super-secret-token", "a project's access token never appears in an item")
	assert.NotContains(t, string(b), "tok3n")

	docsItem := itemWithKey(t, items, "risk:gitops:"+strconv.Itoa(docs.ID))
	assert.NotContains(t, docsItem.Evidence, "failed_at", "without a deployment record there is no time to show")
	assert.NotContains(t, docsItem.Evidence, "commit")
}

func TestFailedDeploymentsLifecycleThroughTheFramework(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	d := withDetectorDefaults(Detector{Name: "failed-deployments", Kind: "gitops", Run: runFailedDeployments})
	p := seedGitProject(t, "shop", "failed", "abc")
	key := "risk:gitops:" + strconv.Itoa(p.ID)

	require.NoError(t, executeDetector(context.Background(), d, testEnv(nil, nil)))
	assert.Equal(t, AttentionOpen, itemStatus(t, key))

	require.NoError(t, db.GormDB.Model(&db.GitProject{}).Where("id = ?", p.ID).Update("status", "synced").Error)
	require.NoError(t, executeDetector(context.Background(), d, testEnv(nil, nil)))
	assert.Equal(t, AttentionResolved, itemStatus(t, key), "the next successful deployment closes the item")

	require.NoError(t, db.GormDB.Migrator().DropTable(&db.GitProject{}))
	require.Error(t, executeDetector(context.Background(), d, testEnv(nil, nil)), "an unreadable table is a failed run")
}

func TestFailedDeploymentItems_BoundTheirText(t *testing.T) {
	long := ""
	for i := 0; i < 50; i++ {
		long += "a very long and chatty log line "
	}
	items := failedDeploymentItems([]gitopsFailure{{
		Project:    db.GitProject{ID: 7, Name: "p"},
		Deployment: db.GitDeployment{Logs: long, CommitSHA: "x"},
	}}, inboxNow)
	require.Len(t, items, 1)
	assert.LessOrEqual(t, len([]rune(items[0].Evidence["last_message"].(string))), 200)
}
