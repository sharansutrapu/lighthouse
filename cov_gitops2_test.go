package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- legacy HMAC-SHA1 webhook signature test vector
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"
	"lighthouse/gitops"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const covGitops2Anon = -1

// covGitops2Do serves one request against the authenticated gitops routes.
// The claims are deliberately over-privileged: the live DB record must win.
func covGitops2Do(t *testing.T, userID int, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	e := echo.New()
	g := e.Group("/api")
	g.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if userID != covGitops2Anon {
				mockClaimsContext(c, &UserClaims{ID: userID, IsAdmin: true, CanEditDeployments: true})
			}
			return next(c)
		}
	})
	registerGitOps2Routes(g, nil)
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func covGitops2Decode(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	return out
}

func covGitops2Audit(t *testing.T, action, resource, status string) []db.AuditLog {
	t.Helper()
	var rows []db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ? AND resource = ? AND status = ?", action, resource, status).Find(&rows).Error)
	return rows
}

func covGitops2Project(t *testing.T, p db.GitProject) db.GitProject {
	t.Helper()
	require.NoError(t, db.GormDB.Create(&p).Error)
	t.Cleanup(func() {
		_ = os.RemoveAll(filepath.Join(os.TempDir(), "lighthouse-gitops", fmt.Sprintf("proj_%d", p.ID)))
	})
	return p
}

func covGitops2Reload(t *testing.T, id int) db.GitProject {
	t.Helper()
	var p db.GitProject
	require.NoError(t, db.GormDB.First(&p, id).Error)
	return p
}

type covGitops2ComposeRunner struct {
	mu    sync.Mutex
	calls []string
	last  string
	err   error
}

func (r *covGitops2ComposeRunner) ComposeUp(_ context.Context, nodeID, projectName, compose, _ string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, nodeID+"/"+projectName)
	r.last = compose
	if r.err != nil {
		return "runner output", r.err
	}
	return "up ok", nil
}

func covGitops2InstallRunner(t *testing.T) *covGitops2ComposeRunner {
	t.Helper()
	r := &covGitops2ComposeRunner{}
	gitops.SetComposeRunner(r)
	t.Cleanup(func() { gitops.SetComposeRunner(gitops2ClusterComposeRunner{}) })
	return r
}

func covGitops2SetPreApply(t *testing.T, hook func(db.GitProject, string) []gitops.PreApplyFinding) {
	t.Helper()
	gitops2PreApplyMu.Lock()
	prev := GitOpsPreApply
	GitOpsPreApply = []func(db.GitProject, string) []gitops.PreApplyFinding{hook}
	gitops2PreApplyMu.Unlock()
	t.Cleanup(func() {
		gitops2PreApplyMu.Lock()
		GitOpsPreApply = prev
		gitops2PreApplyMu.Unlock()
	})
}

// covGitops2FailUpdates makes every GORM update fail while the returned flag is set.
func covGitops2FailUpdates(t *testing.T) *bool {
	t.Helper()
	fail := false
	name := "cov:fail-updates-" + t.Name()
	require.NoError(t, db.GormDB.Callback().Update().Before("gorm:update").Register(name, func(tx *gorm.DB) {
		if fail {
			_ = tx.AddError(errors.New("forced update failure"))
		}
	}))
	return &fail
}

func TestCovGitops2_Authorization(t *testing.T) {
	setupMCPAuthzDB(t)
	covGitops2Project(t, db.GitProject{ID: 7001, Name: "web", SourceType: "inline", ComposeContent: "services: {}"})
	covGitops2Project(t, db.GitProject{ID: 7002, Name: "db", SourceType: "inline", ComposeContent: "services: {}"})
	covGitops2Project(t, db.GitProject{ID: 7003, Name: "lighthouse", SourceType: "inline", ComposeContent: "services: {}"})

	routes := []struct {
		method, suffix string
		write          bool
	}{
		{http.MethodPost, "webhook/rotate", true},
		{http.MethodGet, "deploy-key", false},
		{http.MethodPost, "deploy-key/rotate", true},
		{http.MethodGet, "drift", false},
		{http.MethodPost, "rollback", true},
		{http.MethodPost, "pin", true},
		{http.MethodPost, "unpin", true},
		{http.MethodPost, "approve", true},
	}
	cases := []struct {
		name      string
		user      int
		project   string
		writeOnly bool // expectation only applies to write routes
		readOnly  bool // expectation only applies to read routes
		want      int
	}{
		{name: "no claims", user: covGitops2Anon, project: "7001", want: http.StatusUnauthorized},
		{name: "deactivated admin", user: mcpDeactivated, project: "7001", want: http.StatusUnauthorized},
		{name: "observer cannot write", user: mcpObserver, project: "7001", writeOnly: true, want: http.StatusForbidden},
		{name: "starter cannot write", user: mcpStarter, project: "7001", writeOnly: true, want: http.StatusForbidden},
		{name: "deployer without edit cannot write", user: mcpDeployer, project: "7001", writeOnly: true, want: http.StatusForbidden},
		{name: "observer reads in-scope project", user: mcpObserver, project: "7001", readOnly: true, want: http.StatusOK},
		{name: "observer cannot read out-of-scope project", user: mcpObserver, project: "7002", readOnly: true, want: http.StatusForbidden},
		{name: "editor cannot write out-of-scope project", user: mcpEditor, project: "7002", writeOnly: true, want: http.StatusForbidden},
		{name: "non-admin gets 404 for platform project", user: mcpEditor, project: "7003", want: http.StatusNotFound},
		{name: "unknown project", user: mcpAdmin, project: "999999", want: http.StatusNotFound},
		{name: "non numeric id", user: mcpAdmin, project: "abc", want: http.StatusNotFound},
		{name: "zero id", user: mcpAdmin, project: "0", want: http.StatusNotFound},
		{name: "negative id", user: mcpAdmin, project: "-1", want: http.StatusNotFound},
		{name: "overflowing id", user: mcpAdmin, project: "99999999999999999999", want: http.StatusNotFound},
		{name: "traversal id", user: mcpAdmin, project: "a..b", want: http.StatusBadRequest},
		{name: "sql-ish id", user: mcpAdmin, project: "1%20OR%201=1", want: http.StatusNotFound},
	}
	for _, rt := range routes {
		for _, tc := range cases {
			if (tc.writeOnly && !rt.write) || (tc.readOnly && rt.write) {
				continue
			}
			t.Run(rt.method+" "+rt.suffix+"/"+tc.name, func(t *testing.T) {
				rec := covGitops2Do(t, tc.user, rt.method, "/api/gitops/projects/"+tc.project+"/"+rt.suffix, `{}`)
				if tc.want == http.StatusOK {
					assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
					return
				}
				assert.Equal(t, tc.want, rec.Code, rec.Body.String())
				assert.Contains(t, rec.Body.String(), `"error"`)
			})
		}
	}
	assert.Zero(t, len(covGitops2Audit(t, auditActionGitOpsPin, "GitOps:web", "Success")), "denied requests must not write success audit rows")
	assert.False(t, HasFeatureSecret("gitops.webhook_secret.7002"))
}

func TestCovGitops2_WebhookRotate(t *testing.T) {
	setupMCPAuthzDB(t)
	p := covGitops2Project(t, db.GitProject{ID: 7010, Name: "web", SourceType: "inline"})
	path := "/api/gitops/projects/7010/webhook/rotate"

	assert.False(t, HasFeatureSecret("gitops.webhook_secret.7010"))
	rec := covGitops2Do(t, mcpEditor, http.MethodPost, path, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	body := covGitops2Decode(t, rec)
	secret, _ := body["webhook_secret"].(string)
	assert.Len(t, secret, 64)
	_, decodeErr := hex.DecodeString(secret)
	assert.NoError(t, decodeErr)
	assert.Equal(t, float64(p.ID), body["project_id"])
	assert.Equal(t, true, body["has_webhook_secret"])
	assert.Equal(t, "/hooks/gitops/7010", body["webhook_url"])
	assert.Equal(t, secret, GetFeatureSecret("gitops.webhook_secret.7010"))
	assert.True(t, toGitProjectView(covGitops2Reload(t, 7010)).HasWebhookSecret)

	rows := covGitops2Audit(t, auditActionGitOpsWebhookRotate, "GitOps:web", "Success")
	require.Len(t, rows, 1)
	assert.Equal(t, uint(mcpEditor), rows[0].UserID)
	assert.NotContains(t, rows[0].Message, secret, "the secret must not be written to the audit log")

	rec2 := covGitops2Do(t, mcpAdmin, http.MethodPost, path, "")
	require.Equal(t, http.StatusOK, rec2.Code)
	secret2, _ := covGitops2Decode(t, rec2)["webhook_secret"].(string)
	assert.NotEqual(t, secret, secret2)
	assert.Equal(t, secret2, GetFeatureSecret("gitops.webhook_secret.7010"))
	assert.Len(t, covGitops2Audit(t, auditActionGitOpsWebhookRotate, "GitOps:web", "Success"), 2)

	t.Run("secret store failure", func(t *testing.T) {
		require.NoError(t, db.GormDB.Migrator().DropTable(&FeatureSetting{}))
		rec := covGitops2Do(t, mcpAdmin, http.MethodPost, path, "")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Failed to store webhook secret")
	})
}

func TestCovGitops2_DeployKey(t *testing.T) {
	setupMCPAuthzDB(t)
	covGitops2Project(t, db.GitProject{ID: 7020, Name: "web", SourceType: "git", RepoURL: "git@example.com:o/r.git", Branch: "main"})
	covGitops2Project(t, db.GitProject{ID: 7021, Name: "db", SourceType: "git", SSHPublicKey: "ssh-ed25519 AAAAkey existing"})

	get := func(user int, id string) *httptest.ResponseRecorder {
		return covGitops2Do(t, user, http.MethodGet, "/api/gitops/projects/"+id+"/deploy-key", "")
	}

	rec := get(mcpObserver, "7020")
	require.Equal(t, http.StatusOK, rec.Code)
	body := covGitops2Decode(t, rec)
	assert.Equal(t, false, body["has_deploy_key"])
	assert.Equal(t, "", body["public_key"])

	rec = get(mcpAdmin, "7021")
	require.Equal(t, http.StatusOK, rec.Code)
	body = covGitops2Decode(t, rec)
	assert.Equal(t, true, body["has_deploy_key"])
	assert.Equal(t, "ssh-ed25519 AAAAkey existing", body["public_key"])

	rot := covGitops2Do(t, mcpEditor, http.MethodPost, "/api/gitops/projects/7020/deploy-key/rotate", "")
	require.Equal(t, http.StatusOK, rot.Code, rot.Body.String())
	rotBody := covGitops2Decode(t, rot)
	pub, _ := rotBody["public_key"].(string)
	assert.True(t, strings.HasPrefix(pub, "ssh-ed25519 "), pub)
	assert.Equal(t, true, rotBody["has_deploy_key"])
	assert.NotContains(t, rot.Body.String(), "PRIVATE KEY")

	stored := covGitops2Reload(t, 7020)
	assert.Equal(t, pub, stored.SSHPublicKey)
	assert.Equal(t, "ssh", stored.AuthType)
	assert.Equal(t, uint(mcpEditor), stored.LastEditorID)
	priv := GetFeatureSecret("gitops.ssh_priv.7020")
	assert.Contains(t, priv, "PRIVATE KEY")
	rows := covGitops2Audit(t, auditActionGitOpsDeployKeyRotate, "GitOps:web", "Success")
	require.Len(t, rows, 1)
	assert.NotContains(t, rows[0].Message, "PRIVATE KEY")

	// Data flow: the rotated key is what a subsequent GET reports.
	rec = get(mcpObserver, "7020")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, pub, covGitops2Decode(t, rec)["public_key"])

	again := covGitops2Do(t, mcpAdmin, http.MethodPost, "/api/gitops/projects/7020/deploy-key/rotate", "")
	require.Equal(t, http.StatusOK, again.Code)
	assert.NotEqual(t, pub, covGitops2Decode(t, again)["public_key"])
	assert.NotEqual(t, priv, GetFeatureSecret("gitops.ssh_priv.7020"))

	t.Run("project update failure", func(t *testing.T) {
		fail := covGitops2FailUpdates(t)
		*fail = true
		rec := covGitops2Do(t, mcpAdmin, http.MethodPost, "/api/gitops/projects/7021/deploy-key/rotate", "")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Failed to update project deploy key")
		assert.Empty(t, covGitops2Audit(t, auditActionGitOpsDeployKeyRotate, "GitOps:db", "Success"))
	})
	t.Run("secret store failure", func(t *testing.T) {
		require.NoError(t, db.GormDB.Migrator().DropTable(&FeatureSetting{}))
		rec := covGitops2Do(t, mcpAdmin, http.MethodPost, "/api/gitops/projects/7020/deploy-key/rotate", "")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Failed to store SSH deploy key")
	})
}

func TestCovGitops2_Drift(t *testing.T) {
	setupMCPAuthzDB(t)
	covGitops2Project(t, db.GitProject{ID: 7030, Name: "web", SourceType: "inline"})
	covGitops2Project(t, db.GitProject{ID: 7031, Name: "db", SourceType: "inline"})
	get := func(user int, id string) *httptest.ResponseRecorder {
		return covGitops2Do(t, user, http.MethodGet, "/api/gitops/projects/"+id+"/drift", "")
	}

	t.Run("no report means in sync with an empty array", func(t *testing.T) {
		rec := get(mcpObserver, "7030")
		require.Equal(t, http.StatusOK, rec.Code)
		body := covGitops2Decode(t, rec)
		assert.Equal(t, true, body["in_sync"])
		assert.Equal(t, float64(0), body["drifted_count"])
		assert.Equal(t, []interface{}{}, body["items"])
	})

	t.Run("stored report is returned", func(t *testing.T) {
		items, _ := json.Marshal([]GitOps2DriftItem{
			{Service: "web", Kind: "wrong_image", DesiredImage: "nginx:1.25", ActualImage: "nginx:1.24"},
			{Service: "cache", Kind: "missing", DesiredImage: "redis:7"},
		})
		first := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
		require.NoError(t, db.GormDB.Create(&GitOps2DriftReport{
			ProjectID: 7030, InSync: false, DriftedCount: 2, ItemsJSON: string(items),
			CheckedAt: time.Now(), FirstDriftedAt: &first, HealAttempts: 3,
		}).Error)
		rec := get(mcpAdmin, "7030")
		require.Equal(t, http.StatusOK, rec.Code)
		body := covGitops2Decode(t, rec)
		assert.Equal(t, false, body["in_sync"])
		assert.Equal(t, float64(2), body["drifted_count"])
		assert.Equal(t, float64(3), body["heal_attempts"])
		assert.NotEmpty(t, body["checked_at"])
		assert.NotEmpty(t, body["first_drifted_at"])
		got, _ := body["items"].([]interface{})
		require.Len(t, got, 2)
		assert.Equal(t, "wrong_image", got[0].(map[string]interface{})["kind"])
	})

	t.Run("report with corrupt or empty items yields an empty array", func(t *testing.T) {
		require.NoError(t, db.GormDB.Create(&GitOps2DriftReport{ProjectID: 7031, InSync: false, DriftedCount: 1, ItemsJSON: "{not json"}).Error)
		body := covGitops2Decode(t, get(mcpAdmin, "7031"))
		assert.Equal(t, []interface{}{}, body["items"])
		require.NoError(t, db.GormDB.Model(&GitOps2DriftReport{}).Where("project_id = ?", 7031).Update("items_json", "").Error)
		body = covGitops2Decode(t, get(mcpAdmin, "7031"))
		assert.Equal(t, []interface{}{}, body["items"])
	})
}

func TestCovGitops2_PinAndUnpin(t *testing.T) {
	setupMCPAuthzDB(t)
	retry := time.Now().Add(time.Hour)
	covGitops2Project(t, db.GitProject{ID: 7040, Name: "web", SourceType: "inline", AutoSync: true, NextRetryAt: &retry, Status: "failed"})
	base := "/api/gitops/projects/7040/"

	rec := covGitops2Do(t, mcpEditor, http.MethodPost, base+"pin", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	body := covGitops2Decode(t, rec)
	assert.Equal(t, true, body["pinned"])
	assert.Equal(t, "web", body["name"])
	assert.Equal(t, float64(mcpEditor), body["last_editor_id"])
	stored := covGitops2Reload(t, 7040)
	assert.True(t, stored.Pinned)
	assert.NotNil(t, stored.NextRetryAt, "pinning keeps the retry schedule")
	assert.Equal(t, uint(mcpEditor), stored.LastEditorID)
	require.Len(t, covGitops2Audit(t, auditActionGitOpsPin, "GitOps:web", "Success"), 1)

	// Pinning is idempotent.
	require.Equal(t, http.StatusOK, covGitops2Do(t, mcpAdmin, http.MethodPost, base+"pin", "").Code)
	assert.True(t, covGitops2Reload(t, 7040).Pinned)
	assert.Len(t, covGitops2Audit(t, auditActionGitOpsPin, "GitOps:web", "Success"), 2)

	rec = covGitops2Do(t, mcpAdmin, http.MethodPost, base+"unpin", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, false, covGitops2Decode(t, rec)["pinned"])
	stored = covGitops2Reload(t, 7040)
	assert.False(t, stored.Pinned)
	assert.Nil(t, stored.NextRetryAt, "unpinning clears the backoff so auto-sync resumes")
	assert.Equal(t, uint(mcpAdmin), stored.LastEditorID)
	rows := covGitops2Audit(t, auditActionGitOpsUnpin, "GitOps:web", "Success")
	require.Len(t, rows, 1)
	assert.Contains(t, rows[0].Message, "auto-sync resumed")

	t.Run("update failure", func(t *testing.T) {
		fail := covGitops2FailUpdates(t)
		*fail = true
		for _, action := range []string{"pin", "unpin"} {
			rec := covGitops2Do(t, mcpAdmin, http.MethodPost, base+action, "")
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			assert.Contains(t, rec.Body.String(), "Failed to update pin state")
		}
	})
}

func TestCovGitops2_Rollback(t *testing.T) {
	setupMCPAuthzDB(t)
	runner := covGitops2InstallRunner(t)
	composeA := "services:\n  web:\n    image: nginx:1.24\n"
	composeB := "services:\n  web:\n    image: nginx:1.25\n"
	covGitops2Project(t, db.GitProject{
		ID: 7050, Name: "web", SourceType: "inline", TargetNode: "node-1",
		ComposeContent: composeB, LastCommit: "bbbb2222", Status: "synced",
	})
	covGitops2Project(t, db.GitProject{ID: 7051, Name: "db", SourceType: "inline", TargetNode: "node-1", ComposeContent: composeB})
	base := "/api/gitops/projects/7050/rollback"
	now := time.Now()
	for i, d := range []db.GitDeployment{
		{ProjectID: 7050, CommitSHA: "aaaa1111", Status: "success", ComposeSnapshot: composeA, CreatedAt: now.Add(-2 * time.Hour)},
		{ProjectID: 7050, CommitSHA: "bbbb2222", Status: "success", ComposeSnapshot: composeB, CreatedAt: now.Add(-time.Hour)},
		{ProjectID: 7050, CommitSHA: "cccc3333", Status: "failed", ComposeSnapshot: composeB, CreatedAt: now},
		{ProjectID: 7050, CommitSHA: "dddd4444", Status: "success", ComposeSnapshot: "", CreatedAt: now.Add(-3 * time.Hour)},
	} {
		d := d
		require.NoError(t, db.GormDB.Create(&d).Error, i)
	}

	t.Run("rejects invalid, unknown and failed commits", func(t *testing.T) {
		for _, commit := range []string{"not-a-sha!", "xyz", "abc", "a1b2c3d4e5f6'; DROP TABLE git_projects;--", "cccc3333", "eeee5555"} {
			rec := covGitops2Do(t, mcpAdmin, http.MethodPost, base, fmt.Sprintf(`{"commit":%q}`, commit))
			assert.Equal(t, http.StatusBadRequest, rec.Code, commit)
		}
		assert.Empty(t, runner.calls)
		assert.False(t, covGitops2Reload(t, 7050).Pinned)
		assert.Len(t, covGitops2Audit(t, auditActionGitOpsRollback, "GitOps:web", "Failed"), 6)
	})

	t.Run("snapshotless deployment cannot be restored", func(t *testing.T) {
		rec := covGitops2Do(t, mcpAdmin, http.MethodPost, base, `{"commit":"dddd4444"}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "no compose snapshot")
	})

	t.Run("default target is the latest other successful commit", func(t *testing.T) {
		rec := covGitops2Do(t, mcpEditor, http.MethodPost, base, `{"unknown_field":true}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covGitops2Decode(t, rec)
		assert.Equal(t, true, body["pinned"])
		assert.Equal(t, composeA, body["compose_content"])
		assert.Equal(t, "synced", body["status"])
		assert.Equal(t, "aaaa1111", body["last_commit"])
		assert.Equal(t, []string{"node-1/proj_7050"}, runner.calls)
		assert.Equal(t, composeA, runner.last)

		stored := covGitops2Reload(t, 7050)
		assert.True(t, stored.Pinned)
		assert.Equal(t, composeA, stored.ComposeContent)
		var n int64
		require.NoError(t, db.GormDB.Model(&db.GitDeployment{}).Where("project_id = ? AND commit_sha = ? AND status = ?", 7050, "aaaa1111", "success").Count(&n).Error)
		assert.Equal(t, int64(2), n, "a new deployment record is written")
		rows := covGitops2Audit(t, auditActionGitOpsRollback, "GitOps:web", "Success")
		require.Len(t, rows, 1)
		assert.Equal(t, uint(mcpEditor), rows[0].UserID)
	})

	t.Run("explicit commit with whitespace", func(t *testing.T) {
		rec := covGitops2Do(t, mcpAdmin, http.MethodPost, base, `{"commit":"  bbbb2222 "}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, composeB, covGitops2Decode(t, rec)["compose_content"])
		assert.Equal(t, composeB, runner.last)
	})

	t.Run("malformed body falls back to the default target", func(t *testing.T) {
		rec := covGitops2Do(t, mcpAdmin, http.MethodPost, base, `{not json`)
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})

	t.Run("no deployment history", func(t *testing.T) {
		rec := covGitops2Do(t, mcpAdmin, http.MethodPost, "/api/gitops/projects/7051/rollback", `{}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "no successful deployment found")
		assert.False(t, covGitops2Reload(t, 7051).Pinned)
	})

	t.Run("deploy failure is reported and audited", func(t *testing.T) {
		runner.mu.Lock()
		runner.err = errors.New("spoke offline")
		runner.mu.Unlock()
		rec := covGitops2Do(t, mcpAdmin, http.MethodPost, base, `{"commit":"aaaa1111"}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "docker compose up failed")
		assert.Equal(t, "failed", covGitops2Reload(t, 7050).Status)
	})

	t.Run("git project cannot roll back without a clone", func(t *testing.T) {
		covGitops2Project(t, db.GitProject{ID: 7052, Name: "web", SourceType: "git", RepoURL: "https://example.com/o/r.git", Branch: "main"})
		require.NoError(t, db.GormDB.Create(&db.GitDeployment{ProjectID: 7052, CommitSHA: "abcdef12", Status: "success"}).Error)
		rec := covGitops2Do(t, mcpAdmin, http.MethodPost, "/api/gitops/projects/7052/rollback", `{"commit":"abcdef12"}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.False(t, covGitops2Reload(t, 7052).Pinned)
	})
}

func TestCovGitops2_Approve(t *testing.T) {
	setupMCPAuthzDB(t)
	runner := covGitops2InstallRunner(t)
	compose := "services:\n  web:\n    image: nginx:1.25\n"
	awaiting := func(id int, name string, mod func(*db.GitProject)) {
		p := db.GitProject{
			ID: id, Name: name, SourceType: "inline", TargetNode: "node-1", ComposeContent: compose,
			Status: "awaiting_approval", PendingCommit: "abc1234", RequireApproval: true,
			OwnerID: uint(mcpDeployer), LastEditorID: uint(mcpObserver),
		}
		if mod != nil {
			mod(&p)
		}
		covGitops2Project(t, p)
	}
	url := func(id int) string { return fmt.Sprintf("/api/gitops/projects/%d/approve", id) }

	t.Run("project not awaiting approval", func(t *testing.T) {
		covGitops2Project(t, db.GitProject{ID: 7060, Name: "web", SourceType: "inline", Status: "synced"})
		rec := covGitops2Do(t, mcpAdmin, http.MethodPost, url(7060), "")
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "not awaiting approval")
	})

	t.Run("awaiting without a pending commit", func(t *testing.T) {
		awaiting(7061, "web", func(p *db.GitProject) { p.PendingCommit = "" })
		assert.Equal(t, http.StatusBadRequest, covGitops2Do(t, mcpAdmin, http.MethodPost, url(7061), "").Code)
	})

	t.Run("owner and last editor cannot self-approve", func(t *testing.T) {
		awaiting(7062, "web", func(p *db.GitProject) { p.OwnerID = uint(mcpEditor) })
		rec := covGitops2Do(t, mcpEditor, http.MethodPost, url(7062), "")
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, rec.Body.String(), "Self-approval")
		awaiting(7063, "web", func(p *db.GitProject) { p.LastEditorID = uint(mcpAdmin) })
		assert.Equal(t, http.StatusForbidden, covGitops2Do(t, mcpAdmin, http.MethodPost, url(7063), "").Code)
		for _, id := range []int{7062, 7063} {
			stored := covGitops2Reload(t, id)
			assert.Equal(t, "awaiting_approval", stored.Status)
			assert.Empty(t, stored.ApprovedCommit)
		}
		assert.Empty(t, runner.calls)
	})

	t.Run("blocking pre-apply finding yields 422 and leaves the project untouched", func(t *testing.T) {
		covGitops2SetPreApply(t, func(_ db.GitProject, _ string) []gitops.PreApplyFinding {
			return []gitops.PreApplyFinding{
				{Severity: "critical", Rule: "no-latest", Message: "blocked", Blocking: true},
				{Severity: "info", Rule: "advisory", Message: "ignored", Blocking: false},
			}
		})
		awaiting(7064, "web", nil)
		rec := covGitops2Do(t, mcpAdmin, http.MethodPost, url(7064), "")
		require.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
		body := covGitops2Decode(t, rec)
		assert.Equal(t, "Deployment blocked by pre-apply policy gate", body["error"])
		findings, _ := body["findings"].([]interface{})
		require.Len(t, findings, 1)
		assert.Equal(t, "no-latest", findings[0].(map[string]interface{})["rule"])
		stored := covGitops2Reload(t, 7064)
		assert.Equal(t, "awaiting_approval", stored.Status)
		assert.Empty(t, stored.ApprovedCommit)
		assert.Empty(t, runner.calls)
	})

	t.Run("approval deploys the project", func(t *testing.T) {
		awaiting(7065, "web", nil)
		rec := covGitops2Do(t, mcpEditor, http.MethodPost, url(7065), "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covGitops2Decode(t, rec)
		assert.Equal(t, "synced", body["status"])
		assert.Empty(t, body["pending_commit"])
		stored := covGitops2Reload(t, 7065)
		assert.Equal(t, "abc1234", stored.ApprovedCommit)
		assert.Equal(t, "synced", stored.Status)
		assert.Equal(t, []string{"node-1/proj_7065"}, runner.calls)
		rows := covGitops2Audit(t, auditActionGitOpsApprove, "GitOps:web", "Success")
		require.Len(t, rows, 1)
		assert.Equal(t, uint(mcpEditor), rows[0].UserID)
		assert.Contains(t, rows[0].Message, "abc1234")
		var dep db.GitDeployment
		require.NoError(t, db.GormDB.Where("project_id = ?", 7065).First(&dep).Error)
		assert.Equal(t, "success", dep.Status)

		// A second approval is refused because the project is no longer awaiting.
		assert.Equal(t, http.StatusBadRequest, covGitops2Do(t, mcpAdmin, http.MethodPost, url(7065), "").Code)
	})

	t.Run("deploy failure after approval", func(t *testing.T) {
		runner.mu.Lock()
		runner.err = errors.New("boom")
		runner.mu.Unlock()
		awaiting(7066, "web", nil)
		rec := covGitops2Do(t, mcpAdmin, http.MethodPost, url(7066), "")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "docker compose up failed")
		assert.Equal(t, "abc1234", covGitops2Reload(t, 7066).ApprovedCommit, "the approval itself is recorded")
	})

	t.Run("approval update failure", func(t *testing.T) {
		awaiting(7067, "web", nil)
		fail := covGitops2FailUpdates(t)
		*fail = true
		rec := covGitops2Do(t, mcpAdmin, http.MethodPost, url(7067), "")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Failed to approve deployment")
		assert.Empty(t, covGitops2Reload(t, 7067).ApprovedCommit)
	})
}

// ───────────────────────── webhook receiver ─────────────────────────

func covGitops2Sha256(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func covGitops2Sha1(secret string, body []byte) string {
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func covGitops2HookEcho() *echo.Echo {
	e := echo.New()
	registerGitOps2PublicRoutes(e, nil)
	return e
}

func covGitops2ResetReplay(t *testing.T) {
	t.Helper()
	gitops2WebhookReplay.mu.Lock()
	gitops2WebhookReplay.entries = map[string]time.Time{}
	gitops2WebhookReplay.mu.Unlock()
}

// covGitops2WaitSyncFailure waits for the triggered background sync of a git
// project with an empty repo URL to finish; it always ends by recording a failure.
func covGitops2WaitSyncFailure(t *testing.T, id int) bool {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var p db.GitProject
		if err := db.GormDB.First(&p, id).Error; err == nil && p.AlertedFailure {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

func TestCovGitops2_WebhookReceiver(t *testing.T) {
	setupMCPAuthzDB(t)
	covGitops2ResetReplay(t)
	e := covGitops2HookEcho()
	pushBody := []byte(`{"ref":"refs/heads/main","commits":[]}`)

	type hookCase struct {
		name    string
		body    []byte
		headers func(secret string, body []byte) map[string]string
		project func(p *db.GitProject)
		secret  string // overrides the stored secret; "-" stores none
		noRow   bool   // store a secret but no project row
		idPath  string // overrides the :id segment
		trigger bool
	}
	sig256 := func(secret string, body []byte) string { return "sha256=" + covGitops2Sha256(secret, body) }
	cases := []hookCase{
		{name: "github sha256", trigger: true, headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, b), "X-GitHub-Delivery": "gh-1"}
		}},
		{name: "github sha256 without delivery id", trigger: true, headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, b)}
		}},
		{name: "gitea raw hex signature", trigger: true, headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Gitea-Signature": covGitops2Sha256(s, b), "X-Gitea-Delivery": "gt-1"}
		}},
		{name: "gitea via hub signature header", trigger: true, headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, b), "X-Gitea-Event": "push", "X-Gitea-Delivery": "gt-2"}
		}},
		{name: "gitlab token", trigger: true, headers: func(s string, _ []byte) map[string]string {
			return map[string]string{"X-Gitlab-Token": s, "X-Gitlab-Event-UUID": "gl-1"}
		}},
		{name: "bitbucket sha256", trigger: true, headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature": sig256(s, b), "X-Request-UUID": "bb-1"}
		}},
		{name: "legacy sha1 signature", trigger: true, headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature": "sha1=" + covGitops2Sha1(s, b), "X-Request-UUID": "bb-2"}
		}},
		{name: "bitbucket push change on matching branch", trigger: true,
			body: []byte(`{"push":{"changes":[{"new":{"name":"main"}}]}}`),
			headers: func(s string, b []byte) map[string]string {
				return map[string]string{"X-Hub-Signature": sig256(s, b)}
			}},
		{name: "non-JSON body skips branch filtering", trigger: true, body: []byte("ping"),
			headers: func(s string, b []byte) map[string]string {
				return map[string]string{"X-Hub-Signature-256": sig256(s, b)}
			}},
		{name: "branch comparison skipped when project has no branch", trigger: true,
			project: func(p *db.GitProject) { p.Branch = "" },
			body:    []byte(`{"ref":"refs/heads/anything"}`),
			headers: func(s string, b []byte) map[string]string {
				return map[string]string{"X-Hub-Signature-256": sig256(s, b)}
			}},
		{name: "body of exactly 1 MiB is accepted", trigger: true,
			body: append([]byte(`{"ref":"refs/heads/main","pad":"`), append(bytes.Repeat([]byte("x"), (1<<20)-len(`{"ref":"refs/heads/main","pad":""}`)), []byte(`"}`)...)...),
			headers: func(s string, b []byte) map[string]string {
				return map[string]string{"X-Hub-Signature-256": sig256(s, b)}
			}},

		{name: "tampered signature", headers: func(s string, b []byte) map[string]string {
			sig := covGitops2Sha256(s, b)
			return map[string]string{"X-Hub-Signature-256": "sha256=" + sig[:len(sig)-1] + "0"}
		}},
		{name: "signature for a different body", headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, []byte("other"))}
		}},
		{name: "signature made with another secret", headers: func(_ string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256("not-the-secret", b)}
		}},
		{name: "github signature missing sha256 prefix", headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": covGitops2Sha256(s, b)}
		}},
		{name: "non-hex signature", headers: func(string, []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": "sha256=zzzz"}
		}},
		{name: "truncated signature", headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, b)[:20]}
		}},
		{name: "bad sha256 is not rescued by a valid sha1", headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": "sha256=deadbeef", "X-Hub-Signature": "sha1=" + covGitops2Sha1(s, b)}
		}},
		{name: "wrong sha1 signature", headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature": "sha1=" + covGitops2Sha1(s, []byte("other"))}
		}},
		{name: "unsupported hub signature algorithm", headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature": "md5=" + covGitops2Sha1(s, b)}
		}},
		{name: "gitlab wrong token", headers: func(string, []byte) map[string]string {
			return map[string]string{"X-Gitlab-Token": "wrong-token-of-another-length"}
		}},
		{name: "gitlab token with same length", headers: func(s string, _ []byte) map[string]string {
			return map[string]string{"X-Gitlab-Token": strings.Repeat("z", len(s))}
		}},
		{name: "no signature headers", headers: func(string, []byte) map[string]string { return nil }},
		{name: "project has no webhook secret", secret: "-", headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, b)}
		}},
		{name: "empty-secret signature is not accepted", secret: "-", headers: func(_ string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256("", b)}
		}},
		{name: "unknown project with a stored secret", noRow: true, headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, b)}
		}},
		{name: "non numeric project id", idPath: "abc", headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, b)}
		}},
		{name: "zero project id", idPath: "0", headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, b)}
		}},
		{name: "pinned project", project: func(p *db.GitProject) { p.Pinned = true }, headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, b)}
		}},
		{name: "auto sync disabled", project: func(p *db.GitProject) { p.AutoSync = false }, headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, b)}
		}},
		{name: "inline project", project: func(p *db.GitProject) { p.SourceType = "inline" }, headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, b)}
		}},
		{name: "push to a different branch", body: []byte(`{"ref":"refs/heads/feature"}`), headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, b)}
		}},
		{name: "bitbucket push to a different branch", body: []byte(`{"push":{"changes":[{"new":{"name":"dev"}}]}}`), headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature": sig256(s, b)}
		}},
		{name: "body over 1 MiB", body: bytes.Repeat([]byte("a"), (1<<20)+1), headers: func(s string, b []byte) map[string]string {
			return map[string]string{"X-Hub-Signature-256": sig256(s, b)}
		}},
	}

	var untriggered []int
	for i, tc := range cases {
		id := 7100 + i
		t.Run(tc.name, func(t *testing.T) {
			secret := fmt.Sprintf("whsec-%d", id)
			if !tc.noRow {
				p := db.GitProject{ID: id, Name: "web", SourceType: "git", Branch: "main", AutoSync: true}
				if tc.project != nil {
					tc.project(&p)
				}
				covGitops2Project(t, p)
			}
			if tc.secret != "-" {
				require.NoError(t, SetFeatureSecret(fmt.Sprintf("gitops.webhook_secret.%d", id), secret))
			}
			body := tc.body
			if body == nil {
				body = pushBody
			}
			idPath := tc.idPath
			if idPath == "" {
				idPath = strconv.Itoa(id)
			}
			req := httptest.NewRequest(http.MethodPost, "/hooks/gitops/"+idPath, bytes.NewReader(body))
			for k, v := range tc.headers(secret, body) {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)

			// Every outcome answers identically so callers cannot probe.
			assert.Equal(t, http.StatusAccepted, rec.Code)
			assert.JSONEq(t, `{"status":"accepted"}`, rec.Body.String())
			if tc.trigger {
				assert.True(t, covGitops2WaitSyncFailure(t, id), "expected a background sync to run")
				stored := covGitops2Reload(t, id)
				assert.Equal(t, "failed", stored.Status)
				assert.Equal(t, 1, stored.ConsecutiveFailures)
			} else if !tc.noRow {
				untriggered = append(untriggered, id)
			}
		})
	}
	time.Sleep(80 * time.Millisecond) // give any wrongly started sync time to record a failure
	for _, id := range untriggered {
		stored := covGitops2Reload(t, id)
		assert.Zero(t, stored.ConsecutiveFailures, "project %d must not have been synced", id)
		assert.Empty(t, stored.Status, "project %d must not have been synced", id)
	}
}

func TestCovGitops2_WebhookReplayProtection(t *testing.T) {
	setupMCPAuthzDB(t)
	covGitops2ResetReplay(t)
	e := covGitops2HookEcho()
	covGitops2Project(t, db.GitProject{ID: 7200, Name: "web", SourceType: "git", Branch: "main", AutoSync: true})
	require.NoError(t, SetFeatureSecret("gitops.webhook_secret.7200", "replay-secret"))
	body := []byte(`{"ref":"refs/heads/main"}`)

	send := func(delivery string) {
		req := httptest.NewRequest(http.MethodPost, "/hooks/gitops/7200", bytes.NewReader(body))
		req.Header.Set("X-Hub-Signature-256", "sha256="+covGitops2Sha256("replay-secret", body))
		req.Header.Set("X-GitHub-Delivery", delivery)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		require.Equal(t, http.StatusAccepted, rec.Code)
	}
	resetObservation := func() {
		require.True(t, covGitops2WaitSyncFailure(t, 7200))
		require.NoError(t, db.GormDB.Model(&db.GitProject{}).Where("id = ?", 7200).
			Updates(map[string]interface{}{"alerted_failure": false, "consecutive_failures": 0, "status": ""}).Error)
	}

	send("delivery-A")
	resetObservation()

	send("delivery-A") // replay: must not start another sync
	time.Sleep(80 * time.Millisecond)
	stored := covGitops2Reload(t, 7200)
	assert.Zero(t, stored.ConsecutiveFailures, "a replayed delivery must not trigger a sync")

	send("delivery-B") // a fresh delivery id is processed
	assert.True(t, covGitops2WaitSyncFailure(t, 7200))
}

func TestCovGitops2_ReplayCacheBounds(t *testing.T) {
	now := time.Now()
	rc := &gitops2ReplayCache{entries: make(map[string]time.Time)}
	assert.False(t, rc.seenOrRecord("", now), "an empty key is never recorded")
	assert.Empty(t, rc.entries)

	for i := 0; i < gitops2MaxReplayEntries; i++ {
		rc.entries[fmt.Sprintf("k%d", i)] = now.Add(time.Hour)
	}
	assert.False(t, rc.seenOrRecord("fresh-1", now))
	assert.LessOrEqual(t, len(rc.entries), gitops2MaxReplayEntries, "a full cache evicts to stay bounded")
	assert.True(t, rc.seenOrRecord("fresh-1", now))

	for k := range rc.entries {
		rc.entries[k] = now.Add(-time.Second)
	}
	assert.False(t, rc.seenOrRecord("fresh-2", now))
	assert.Equal(t, 1, len(rc.entries), "expired entries are purged first")
}

func TestCovGitops2_ExtractWebhookBranch(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"github ref", `{"ref":"refs/heads/release/1.0"}`, "release/1.0"},
		{"ref without prefix", `{"ref":"main"}`, "main"},
		{"tag ref is passed through", `{"ref":"refs/tags/v1"}`, "refs/tags/v1"},
		{"bitbucket change", `{"push":{"changes":[{"new":{"name":"dev"}}]}}`, "dev"},
		{"ref wins over bitbucket", `{"ref":"refs/heads/a","push":{"changes":[{"new":{"name":"b"}}]}}`, "a"},
		{"bitbucket deleted branch", `{"push":{"changes":[{"new":{}}]}}`, ""},
		{"no changes", `{"push":{"changes":[]}}`, ""},
		{"empty object", `{}`, ""},
		{"not json", `ping`, ""},
		{"empty body", ``, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, extractGitOps2WebhookBranch([]byte(tc.body)))
		})
	}
}
