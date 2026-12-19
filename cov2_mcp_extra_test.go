package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"lighthouse/db"
	"lighthouse/scanner"
)

func TestCov2McpContainerAuthorizationHidesExcludedAndPlatformNames(t *testing.T) {
	cov2McpEnv(t)
	excludedContainerNames = []string{"secret"}
	assert.True(t, isMCPContainerAuthorized(mcpStarter, false, "/web", "nginx"), "a leading slash is ignored")
	assert.False(t, isMCPContainerAuthorized(mcpStarter, false, "db", "postgres"), "outside the pattern")
	assert.False(t, isMCPContainerAuthorized(mcpAdmin, true, "lighthouse", "x"), "never the platform container")
	assert.False(t, isMCPContainerAuthorized(mcpAdmin, true, "web", "ghcr.io/me/lighthouse:1"), "nor its image under another name")
	assert.True(t, isMCPContainerAuthorized(mcpAdmin, true, "secret", "x"), "admins still see operator-excluded names")
	assert.False(t, isMCPContainerAuthorized(mcpAdmin, false, "secret", "x"), "a non-admin never does, whatever pattern they hold")
}

func TestCov2McpStatsWithoutDockerAndMemoryAccounting(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	text, isErr := cov2McpRun(t, mcpGetContainerStatsHandler(nil), mcpCtx(mcpAdmin), map[string]interface{}{"container_id": "web"})
	assert.True(t, isErr)
	assert.Equal(t, "Docker client unavailable", text)

	for name, tc := range map[string]struct {
		stats string
		want  float64
	}{
		"total_inactive_file is deducted when it is smaller than usage": {`"stats":{"total_inactive_file":300}`, 700},
		"cache is the last resort":                                      {`"stats":{"cache":250}`, 750},
		"no breakdown means raw usage":                                  {`"stats":{}`, 1000},
	} {
		d.statsBody = `{"memory_stats":{"usage":1000,"limit":2000,` + tc.stats + `}}`
		text, isErr := cov2McpRun(t, mcpGetContainerStatsHandler(cli), mcpCtx(mcpAdmin), map[string]interface{}{"container_id": "web"})
		require.False(t, isErr, name)
		var out map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(text), &out))
		assert.EqualValues(t, tc.want, out["memory_usage_bytes"], name)
	}
}

func TestCov2McpExecSurvivesABrokenOutputStream(t *testing.T) {
	cov2McpEnv(t)
	d, _ := cov2McpNewDocker(t)
	// A frame with an unknown stream type: the copy fails after the command ran.
	broken := []byte{9, 0, 0, 0, 0, 0, 0, 2, 'h', 'i'}
	cli := cov2McpHijackClient(t, d, broken, false)
	text, isErr := cov2McpRun(t, mcpExecuteContainerCommandHandler(cli), mcpCtx(mcpAdmin), map[string]interface{}{"container_id": "web", "command": "echo hi"})
	require.False(t, isErr, "the command ran; a damaged stream only shortens the output: %s", text)
	assert.Contains(t, text, `"exit_code": 0`)
	assert.Equal(t, int64(1), cov2McpAuditCount(t, "EXEC", "Success"))
}

func TestCov2McpScanImagesIncludeContainersOnSpokes(t *testing.T) {
	cov2McpEnv(t)
	_, cli := cov2McpNewDocker(t)
	cov2McpHub(t)
	cov2McpSeedSpoke("node-a", map[string]bool{"scan": true}, &cov2McpSpokeConn{},
		fleetInventoryItem(fleetContainerID('a'), "web", "registry.example/spoke-app:1", "running", nil),
		fleetInventoryItem(fleetContainerID('b'), "db", "registry.example/spoke-db:1", "running", nil))
	imgs, err := getMCPUserAuthorizedImages(context.Background(), cli, mcpStarter, false)
	require.NoError(t, err)
	assert.True(t, mcpImageAuthorized(imgs, "registry.example/spoke-app:1"), "the image of a visible container on a spoke")
	assert.False(t, mcpImageAuthorized(imgs, "registry.example/spoke-db:1"), "a spoke container outside the pattern")
	assert.True(t, mcpImageAuthorized(imgs, "nginx:alpine"), "the local container's image still counts")
}

func TestCov2McpScanOfAContainerWithoutAnImage(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	cov2McpScanHooks(t)
	d.body["GET /containers/web/json"] = `{"Id":"id-web","Name":"/web","State":{"Running":true}}`
	text, isErr := cov2McpRun(t, mcpTriggerVulnerabilityScanHandler(cli), mcpCtx(mcpAdmin), map[string]interface{}{"container_id": "web"})
	assert.True(t, isErr)
	assert.Equal(t, "Could not resolve image name to scan", text)
}

func TestCov2McpBackgroundScan(t *testing.T) {
	cov2McpEnv(t)
	_, cli := cov2McpNewDocker(t)
	run := mcpRunBackgroundScan
	prevScan, prevDigest, prevCb := scanner.ScanImageFunc, scanner.ImageDigestFunc, scanner.AlertCallback
	t.Cleanup(func() {
		scanner.ScanImageFunc, scanner.ImageDigestFunc, scanner.AlertCallback = prevScan, prevDigest, prevCb
	})
	scanner.ImageDigestFunc = func(context.Context, *client.Client, string) string { return "" }

	t.Run("a successful scan is stored", func(t *testing.T) {
		done := make(chan string, 1)
		scanner.ScanImageFunc = func(context.Context, *client.Client, string) (map[string]interface{}, error) {
			return map[string]interface{}{"Results": []interface{}{}}, nil
		}
		scanner.AlertCallback = func(image string, _ []byte) { done <- image }
		run(cli, "alpine:3")
		select {
		case image := <-done:
			assert.Equal(t, "alpine:3", image)
		case <-time.After(5 * time.Second):
			t.Fatal("the background scan never finished")
		}
		var n int64
		require.NoError(t, db.GormDB.Model(&db.ImageScanResult{}).Where("image = ?", "alpine:3").Count(&n).Error)
		assert.Equal(t, int64(1), n)
	})

	t.Run("a failing scan is recorded as a failed scan", func(t *testing.T) {
		scanner.AlertCallback = nil
		scanner.ScanImageFunc = func(context.Context, *client.Client, string) (map[string]interface{}, error) {
			return nil, errors.New("trivy unavailable")
		}
		run(cli, "broken:1")
		assert.Eventually(t, func() bool {
			var rec db.ImageScanResult
			return db.GormDB.Where("image = ?", "broken:1").First(&rec).Error == nil && strings.Contains(rec.Result, "trivy unavailable")
		}, 5*time.Second, 10*time.Millisecond)
	})
}

func TestCov2McpTriggerGitopsReportsADatabaseFailure(t *testing.T) {
	cov2McpEnv(t)
	project := db.GitProject{Name: "web", SourceType: "inline", Status: "synced"}
	require.NoError(t, db.GormDB.Create(&project).Error)
	gdb := db.GormDB
	require.NoError(t, gdb.Callback().Update().Before("gorm:update").Register("cov2mcp:fail", func(tx *gorm.DB) {
		if tx.Statement.Table == "git_projects" {
			_ = tx.AddError(errors.New("disk full"))
		}
	}))
	t.Cleanup(func() { _ = gdb.Callback().Update().Remove("cov2mcp:fail") })

	text, isErr := cov2McpRun(t, mcpTriggerGitopsDeployHandler(), mcpCtx(mcpAdmin), map[string]interface{}{"pipeline_id": project.ID})
	assert.True(t, isErr)
	assert.Contains(t, text, "Failed to trigger sync")
	assert.Zero(t, cov2McpAuditCount(t, "DEPLOY", "Success"), "a failed trigger is not audited as a success")
}

// ─── policy: warnings and approvals reach MCP and REST callers ───────────────

func TestCov2McpPolicyWarningsAndApprovals(t *testing.T) {
	cov2McpEnv(t)
	_, cli := cov2McpNewDocker(t)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "web", ComposeContent: "services:\n  web:\n    image: nginx:latest\n", Status: "stopped"}).Error)
	cov2McpStubCompose(t, "started", nil)

	t.Run("warnings are appended to a successful deploy", func(t *testing.T) {
		text, isErr := cov2McpRun(t, mcpDeployStackHandler(cli), mcpCtx(mcpAdmin), map[string]interface{}{"stack_name": "web"})
		require.False(t, isErr, text)
		assert.Contains(t, text, "Policy warnings (")
	})

	enabled := true
	require.NoError(t, db.GormDB.Create(&PolicyOverride{ScopeType: "team", ScopeValue: "deployers", RuleID: "policy.require_memory_limit", Enabled: &enabled, Effect: policyEffectRequireApproval}).Error)

	t.Run("a rule that needs approval returns the approval id over MCP", func(t *testing.T) {
		text, isErr := cov2McpRun(t, mcpCreateContainerHandler(cli), mcpCtx(mcpTeamDeploy), map[string]interface{}{"name": "n1", "image": "alpine:3"})
		assert.True(t, isErr)
		assert.Contains(t, text, "(approval_id=")

		text, isErr = cov2McpRun(t, mcpDeployStackHandler(cli), mcpCtx(mcpTeamDeploy), map[string]interface{}{"stack_name": "web"})
		assert.True(t, isErr)
		assert.Contains(t, text, "(approval_id=")
		var n int64
		require.NoError(t, db.GormDB.Model(&ApprovalRequest{}).Count(&n).Error)
		assert.Equal(t, int64(2), n, "each blocked request is queued for a decision")
	})

	t.Run("and over REST", func(t *testing.T) {
		rec := cov2McpRest(t, handlePOSTContainersCreate(cli), http.MethodPost, "/containers/create", `{"image":"alpine:3","name":"n2"}`, cov2McpUser(mcpTeamDeploy))
		assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		var resp struct {
			Error      string `json:"error"`
			ApprovalID uint   `json:"approval_id"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.NotZero(t, resp.ApprovalID)
		assert.NotEmpty(t, resp.Error)
	})
}
