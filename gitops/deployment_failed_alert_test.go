package gitops

import (
	"strings"
	"testing"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"
)

// A project that cannot be deployed raises deployment_failed (as well as
// gitops_failed), under the project's name so rules and teams can route it.
func TestProcessProjects_AFailedProjectRaisesDeploymentFailed(t *testing.T) {
	setupTestDB(t)
	t.Cleanup(alerts.Global.Stop)
	prev := alerts.SetGroupingWindow(10 * time.Millisecond)
	t.Cleanup(func() { alerts.SetGroupingWindow(prev) })

	rule := db.AlertRule{Name: "Project deploy failures", ContainerPattern: ".*", EventTypes: "deployment_failed", Enabled: true}
	if err := db.GormDB.Create(&rule).Error; err != nil {
		t.Fatal(err)
	}
	alerts.Global.ReloadRules()
	// Deploying to a spoke needs a compose runner, so this project always fails.
	if err := db.GormDB.Create(&db.GitProject{Name: "shop-gitops", SourceType: "inline", TargetNode: "spoke-1"}).Error; err != nil {
		t.Fatal(err)
	}

	processProjects()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var rows []db.AlertHistory
		db.GormDB.Where("container_name = ?", "shop-gitops").Find(&rows)
		if len(rows) > 0 {
			if !strings.Contains(rows[0].Details, "GitOps project shop-gitops failed to deploy") {
				t.Fatalf("unexpected details: %q", rows[0].Details)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no deployment_failed alert was recorded for the failed project")
}
