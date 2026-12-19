package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func covGitopsCRUDEnv(t *testing.T) *covPlatEnv {
	t.Helper()
	env := covPlatNewEnv(t, nil)
	env.addUser("deployer", false, map[string]interface{}{"can_create_deployments": true})
	env.addUser("editor", false, map[string]interface{}{"can_edit_deployments": true})
	env.addUser("projdel", false, map[string]interface{}{"can_delete_deployments": true})
	env.addUser("webeditor", false, map[string]interface{}{"can_create_deployments": true, "can_edit_deployments": true, "can_delete_deployments": true, "allowed_containers": "^web.*$"})
	patternGeneration.Add(1)
	return env
}

func covGitopsCRUDCreate(t *testing.T, env *covPlatEnv, who, body string) map[string]interface{} {
	t.Helper()
	rec := env.do(who, "POST", "/api/gitops/projects", body)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return covPlatJSON(t, rec)
}

// covGitopsSlashList decodes a stored JSON path list; paths are cleaned with the host's separator.
func covGitopsSlashList(t *testing.T, raw string) []string {
	t.Helper()
	var out []string
	require.NoError(t, json.Unmarshal([]byte(raw), &out))
	for i := range out {
		out[i] = filepath.ToSlash(out[i])
	}
	return out
}

func covGitopsCRUDProject(t *testing.T, id interface{}) db.GitProject {
	t.Helper()
	var p db.GitProject
	require.NoError(t, db.GormDB.First(&p, fmt.Sprint(id)).Error)
	return p
}

func TestCovGitopsCRUD_CreateAndList(t *testing.T) {
	env := covGitopsCRUDEnv(t)

	t.Run("inline project: stored, secret shown once, audited, listed", func(t *testing.T) {
		body := covGitopsCRUDCreate(t, env, "deployer", `{"name":"  inline1  ","source_type":"inline","compose_content":"services: {}\n","auth_token":"ignored-for-inline"}`)
		assert.Equal(t, "inline1", body["name"])
		assert.Equal(t, "pending", body["status"])
		assert.NotEmpty(t, body["webhook_secret"], "the webhook secret is returned at creation")
		assert.Len(t, body["webhook_secret"], 64)
		assert.Equal(t, "token", body["auth_type"], "an auth token implies token auth when no type is given")
		assert.NotContains(t, fmt.Sprint(body), "ignored-for-inline", "tokens are never echoed")
		p := covGitopsCRUDProject(t, body["id"])
		assert.EqualValues(t, env.users["deployer"].ID, p.OwnerID)
		assert.EqualValues(t, env.users["deployer"].ID, p.LastEditorID)
		assert.True(t, p.AutoSync, "auto sync defaults on")
		assert.Equal(t, int64(1), covPlatAuditCount(t, "GITOPS_CREATE"))

		list := env.do("admin", "GET", "/api/gitops/projects", "")
		require.Equal(t, http.StatusOK, list.Code)
		assert.NotContains(t, list.Body.String(), body["webhook_secret"], "the secret is not shown again")
		assert.NotContains(t, list.Body.String(), "ignored-for-inline")
		assert.Len(t, identityList(t, list.Body.String()), 1)
	})

	t.Run("git project: validated paths, profiles and explicit settings", func(t *testing.T) {
		body := covGitopsCRUDCreate(t, env, "admin", `{"name":"gitproj","source_type":"git","repo_url":"https://github.com/acme/app.git","branch":"main",
			"compose_paths":["deploy/a.yml"," ","deploy/b.yml"],"profiles":["web","debug"],"pull_policy":"ALWAYS","auto_sync":false,"auto_heal":true,
			"auto_heal_delay_min":15,"require_approval":true,"target_node":"node-1","auth_type":"none","auth_token":"must-be-dropped"}`)
		p := covGitopsCRUDProject(t, body["id"])
		assert.Equal(t, "deploy/a.yml", filepath.ToSlash(p.ComposePath))
		assert.Equal(t, []string{"deploy/a.yml", "deploy/b.yml"}, covGitopsSlashList(t, p.ComposePaths))
		assert.Equal(t, `["web","debug"]`, p.Profiles)
		assert.Equal(t, "always", p.PullPolicy)
		assert.False(t, p.AutoSync)
		assert.True(t, p.AutoHeal && p.RequireApproval)
		assert.Equal(t, 15, p.AutoHealDelayMin)
		assert.Equal(t, "node-1", p.TargetNode)
		assert.Empty(t, p.AuthToken, "a token is only kept for token auth")
		assert.Equal(t, "none", p.AuthType)

		single := covGitopsCRUDCreate(t, env, "admin", `{"name":"single","source_type":"git","repo_url":"https://github.com/acme/app.git","compose_path":"./stack/compose.yaml","auth_type":"token","auth_token":"ghp_secret"}`)
		sp := covGitopsCRUDProject(t, single["id"])
		assert.Equal(t, "stack/compose.yaml", filepath.ToSlash(sp.ComposePath))
		assert.Equal(t, "ghp_secret", sp.AuthToken)
		assert.Equal(t, true, single["has_auth_token"])
		assert.NotContains(t, fmt.Sprint(single), "ghp_secret")
	})

	t.Run("ssh projects get a deploy key; only the public half is returned", func(t *testing.T) {
		body := covGitopsCRUDCreate(t, env, "admin", `{"name":"sshproj","source_type":"git","repo_url":"git@github.com:acme/app.git","auth_type":"ssh"}`)
		assert.Contains(t, body["ssh_public_key"], "ssh-ed25519")
		assert.NotContains(t, fmt.Sprint(body), "PRIVATE KEY")
		assert.Equal(t, true, body["has_deploy_key"])
		assert.True(t, HasFeatureSecret(fmt.Sprintf("gitops.ssh_priv.%v", int(body["id"].(float64)))))
	})

	for _, tc := range []struct {
		name, who, body string
		want            int
		contains        string
	}{
		{"unauthenticated", "", `{"name":"x"}`, http.StatusUnauthorized, ""},
		{"deactivated", "ghost", `{"name":"x"}`, http.StatusForbidden, "deactivated"},
		{"viewer", "plain", `{"name":"x","source_type":"inline"}`, http.StatusForbidden, "Access Denied"},
		{"editor may not create", "editor", `{"name":"x","source_type":"inline"}`, http.StatusForbidden, "Access Denied"},
		{"malformed JSON", "admin", `{"name":`, http.StatusBadRequest, "Invalid payload"},
		{"missing name", "admin", `{"source_type":"inline"}`, http.StatusBadRequest, "Project name is required"},
		{"name too long", "admin", `{"name":"` + strings.Repeat("n", 101) + `","source_type":"inline"}`, http.StatusBadRequest, "Project name is required"},
		{"negative heal delay", "admin", `{"name":"x","source_type":"inline","auto_heal_delay_min":-1}`, http.StatusBadRequest, "must not be negative"},
		{"unknown auth type", "admin", `{"name":"x","source_type":"inline","auth_type":"password"}`, http.StatusBadRequest, "Invalid auth_type"},
		{"unknown pull policy", "admin", `{"name":"x","source_type":"inline","pull_policy":"sometimes"}`, http.StatusBadRequest, "Invalid pull_policy"},
		{"branch starting with a dash", "admin", `{"name":"x","source_type":"inline","branch":"--upload-pack=evil"}`, http.StatusBadRequest, "Invalid branch or repo URL"},
		{"branch with whitespace", "admin", `{"name":"x","source_type":"inline","branch":"a b"}`, http.StatusBadRequest, "Invalid branch or repo URL"},
		{"repo url starting with a dash", "admin", `{"name":"x","source_type":"inline","repo_url":"-oProxyCommand=evil"}`, http.StatusBadRequest, "Invalid branch or repo URL"},
		{"git project without a repo", "admin", `{"name":"x","source_type":"git"}`, http.StatusBadRequest, "repo_url is required"},
		{"file transport", "admin", `{"name":"x","source_type":"git","repo_url":"file:///etc"}`, http.StatusBadRequest, "must use"},
		{"ext transport", "admin", `{"name":"x","source_type":"git","repo_url":"ext::sh -c id"}`, http.StatusBadRequest, "unsupported git transport"},
		{"loopback host", "admin", `{"name":"x","source_type":"git","repo_url":"http://127.0.0.1/x.git"}`, http.StatusBadRequest, "not permitted"},
		{"localhost", "admin", `{"name":"x","source_type":"git","repo_url":"https://localhost/x.git"}`, http.StatusBadRequest, "not permitted"},
		{"scp syntax without ssh auth", "admin", `{"name":"x","source_type":"git","repo_url":"git@github.com:a/b.git"}`, http.StatusBadRequest, "must use"},
		{"traversal in compose paths", "admin", `{"name":"x","source_type":"inline","compose_paths":["../../etc/passwd"]}`, http.StatusBadRequest, "traversal"},
		{"absolute compose path", "admin", `{"name":"x","source_type":"inline","compose_path":"/etc/passwd"}`, http.StatusBadRequest, "must be relative"},
		{"too many compose paths", "admin", `{"name":"x","source_type":"inline","compose_paths":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q"]}`, http.StatusBadRequest, "too many compose paths"},
		{"bad profile", "admin", `{"name":"x","source_type":"inline","profiles":["bad profile!"]}`, http.StatusBadRequest, "invalid compose profile"},
	} {
		t.Run("negative: "+tc.name, func(t *testing.T) {
			var before int64
			db.GormDB.Model(&db.GitProject{}).Count(&before)
			rec := env.do(tc.who, "POST", "/api/gitops/projects", tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.contains)
			var after int64
			db.GormDB.Model(&db.GitProject{}).Count(&after)
			assert.Equal(t, before, after, "nothing is stored for a refused request")
		})
	}

	t.Run("a restricted user may only create projects matching their patterns", func(t *testing.T) {
		rec := env.do("webeditor", "POST", "/api/gitops/projects", `{"name":"prod-db","source_type":"inline"}`)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, rec.Body.String(), "not authorized to create a project with this name")
		assert.Equal(t, http.StatusOK, env.do("webeditor", "POST", "/api/gitops/projects", `{"name":"web-shop","source_type":"inline"}`).Code)
		orig := excludedContainerNames
		excludedContainerNames = []string{"web-hidden"}
		defer func() { excludedContainerNames = orig }()
		assert.Equal(t, http.StatusForbidden, env.do("webeditor", "POST", "/api/gitops/projects", `{"name":"web-hidden","source_type":"inline"}`).Code)
	})

	t.Run("list: restricted users see matching projects only", func(t *testing.T) {
		names := func(who string) []string {
			rec := env.do(who, "GET", "/api/gitops/projects", "")
			require.Equal(t, http.StatusOK, rec.Code, who)
			var out []string
			for _, p := range identityList(t, rec.Body.String()) {
				out = append(out, p["name"].(string))
			}
			return out
		}
		assert.Contains(t, names("admin"), "inline1")
		assert.Contains(t, names("admin"), "web-shop")
		assert.Equal(t, []string{"web-shop"}, names("webeditor"))
		assert.Empty(t, names("plain"))
		assert.Equal(t, http.StatusUnauthorized, env.do("", "GET", "/api/gitops/projects", "").Code)
	})
}

func TestCovGitopsCRUD_UpdateSyncDeleteAndDeployments(t *testing.T) {
	env := covGitopsCRUDEnv(t)
	inline := covGitopsCRUDCreate(t, env, "admin", `{"name":"web-inline","source_type":"inline","compose_content":"services: {}\n"}`)
	git := covGitopsCRUDCreate(t, env, "admin", `{"name":"web-git","source_type":"git","repo_url":"https://github.com/acme/app.git","branch":"main","auth_type":"token","auth_token":"tok-1"}`)
	other := covGitopsCRUDCreate(t, env, "admin", `{"name":"prod-other","source_type":"inline"}`)
	inlineURL := fmt.Sprintf("/api/gitops/projects/%v", inline["id"])
	gitURL := fmt.Sprintf("/api/gitops/projects/%v", git["id"])
	otherURL := fmt.Sprintf("/api/gitops/projects/%v", other["id"])
	reload := func(v map[string]interface{}) db.GitProject { return covGitopsCRUDProject(t, v["id"]) }

	t.Run("update: inline content, flags and a cleared target", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&db.GitProject{}).Where("id = ?", fmt.Sprint(inline["id"])).Updates(map[string]interface{}{"status": "synced", "target_node": "n1"}).Error)
		rec := env.do("editor", "PUT", inlineURL, `{"compose_content":"services:\n  a: {}\n","auto_sync":false,"auto_heal":true,"auto_heal_delay_min":5,"require_approval":true,"pull_policy":"missing","profiles":["x"]}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		p := reload(inline)
		assert.Contains(t, p.ComposeContent, "a: {}")
		assert.False(t, p.AutoSync)
		assert.True(t, p.AutoHeal && p.RequireApproval)
		assert.Equal(t, 5, p.AutoHealDelayMin)
		assert.Equal(t, "missing", p.PullPolicy)
		assert.Equal(t, `["x"]`, p.Profiles)
		assert.Equal(t, "pending", p.Status, "an edit queues a redeploy")
		assert.Empty(t, p.TargetNode, "an omitted target clears it")
		assert.EqualValues(t, env.users["editor"].ID, p.LastEditorID)
		assert.Equal(t, int64(1), covPlatAuditCount(t, "GITOPS_UPDATE"))
		assert.Equal(t, "web-inline", covPlatJSON(t, rec)["name"])
	})

	t.Run("update: git settings, rename, token handling", func(t *testing.T) {
		rec := env.do("admin", "PUT", gitURL, `{"name":"web-git2","repo_url":"https://github.com/acme/other.git","branch":"release","compose_paths":["a/b.yml"],"auth_token":"tok-2"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		p := reload(git)
		assert.Equal(t, "web-git2", p.Name)
		assert.Equal(t, "https://github.com/acme/other.git", p.RepoURL)
		assert.Equal(t, "release", p.Branch)
		assert.Equal(t, "a/b.yml", filepath.ToSlash(p.ComposePath))
		assert.Equal(t, []string{"a/b.yml"}, covGitopsSlashList(t, p.ComposePaths))
		assert.Equal(t, "tok-2", p.AuthToken)
		assert.NotContains(t, rec.Body.String(), "tok-2")

		rec = env.do("admin", "PUT", gitURL, `{"compose_path":"single.yml","branch":"main"}`)
		require.Equal(t, http.StatusOK, rec.Code)
		p = reload(git)
		assert.Equal(t, "single.yml", p.ComposePath)
		assert.Equal(t, "tok-2", p.AuthToken, "an omitted token keeps the stored one")

		require.Equal(t, http.StatusOK, env.do("admin", "PUT", gitURL, `{"branch":"main","clear_auth_token":true}`).Code)
		assert.Empty(t, reload(git).AuthToken)

		require.Equal(t, http.StatusOK, env.do("admin", "PUT", gitURL, `{"branch":"main","auth_type":"ssh"}`).Code)
		p = reload(git)
		assert.Equal(t, "ssh", p.AuthType)
		assert.Contains(t, p.SSHPublicKey, "ssh-ed25519", "switching to ssh provisions a deploy key")
		assert.Empty(t, p.AuthToken)
	})

	t.Run("update: negative", func(t *testing.T) {
		before := reload(git)
		for _, tc := range []struct {
			name, who, url, body string
			want                 int
			contains             string
		}{
			{"unauthenticated", "", gitURL, `{}`, http.StatusUnauthorized, ""},
			{"deactivated", "ghost", gitURL, `{}`, http.StatusForbidden, "deactivated"},
			{"viewer", "plain", gitURL, `{}`, http.StatusForbidden, "Access Denied"},
			{"deployer may not edit", "deployer", gitURL, `{}`, http.StatusForbidden, "Access Denied"},
			{"bad id", "admin", "/api/gitops/projects/abc", `{}`, http.StatusNotFound, "Project not found"},
			{"dotted id", "admin", "/api/gitops/projects/a..b", `{}`, http.StatusBadRequest, "Invalid project ID"},
			{"unknown id", "admin", "/api/gitops/projects/987654", `{}`, http.StatusNotFound, "Project not found"},
			{"outside the user's patterns", "webeditor", otherURL, `{}`, http.StatusForbidden, "not authorized to interact"},
			{"malformed JSON", "admin", gitURL, `{"name":`, http.StatusBadRequest, "Invalid payload"},
			{"branch with a dash", "admin", gitURL, `{"branch":"-x"}`, http.StatusBadRequest, "Invalid branch"},
			{"branch with whitespace", "admin", gitURL, `{"branch":"a b"}`, http.StatusBadRequest, "Invalid branch"},
			{"unknown auth type", "admin", gitURL, `{"auth_type":"basic"}`, http.StatusBadRequest, "Invalid auth_type"},
			{"bad repo url", "admin", gitURL, `{"repo_url":"http://127.0.0.1/x.git"}`, http.StatusBadRequest, "not permitted"},
			{"traversal path", "admin", gitURL, `{"compose_paths":["../x"]}`, http.StatusBadRequest, "traversal"},
			{"absolute path", "admin", gitURL, `{"compose_path":"/x"}`, http.StatusBadRequest, "must be relative"},
			{"bad profile", "admin", gitURL, `{"profiles":["no spaces allowed"]}`, http.StatusBadRequest, "invalid compose profile"},
			{"bad pull policy", "admin", gitURL, `{"pull_policy":"weekly"}`, http.StatusBadRequest, "Invalid pull_policy"},
			{"negative heal delay", "admin", gitURL, `{"auto_heal_delay_min":-3}`, http.StatusBadRequest, "must not be negative"},
			{"rename outside the patterns", "webeditor", gitURL, `{"name":"prod-renamed"}`, http.StatusForbidden, "not authorized to rename"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := env.do(tc.who, "PUT", tc.url, tc.body)
				assert.Equal(t, tc.want, rec.Code, rec.Body.String())
				assert.Contains(t, rec.Body.String(), tc.contains)
				after := reload(git)
				assert.Equal(t, before.Name, after.Name)
				assert.Equal(t, before.RepoURL, after.RepoURL)
				assert.Equal(t, before.Branch, after.Branch)
			})
		}
	})

	t.Run("sync: queues a redeploy", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&db.GitProject{}).Where("id = ?", fmt.Sprint(git["id"])).Update("status", "failed").Error)
		rec := env.do("editor", "POST", gitURL+"/sync", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.JSONEq(t, `{"message":"Sync triggered"}`, rec.Body.String())
		assert.Equal(t, "pending", reload(git).Status)
		assert.Equal(t, int64(1), covPlatAuditCount(t, "GITOPS_SYNC"))
		for _, tc := range []struct {
			who, url string
			want     int
		}{
			{"", gitURL, 401}, {"plain", gitURL, 403}, {"deployer", gitURL, 403}, {"webeditor", otherURL, 403},
			{"admin", "/api/gitops/projects/abc", 404}, {"admin", "/api/gitops/projects/424242", 404},
		} {
			assert.Equal(t, tc.want, env.do(tc.who, "POST", tc.url+"/sync", "").Code, tc.who+" "+tc.url)
		}
	})

	t.Run("deployments: newest first, authorised like the project", func(t *testing.T) {
		id := int(git["id"].(float64))
		base := time.Now().Add(-time.Hour)
		for i, st := range []string{"failed", "success", "success"} {
			require.NoError(t, db.GormDB.Create(&db.GitDeployment{ProjectID: id, CommitSHA: fmt.Sprintf("sha%d", i), Status: st, Logs: "log-" + st, CreatedAt: base.Add(time.Duration(i) * time.Minute)}).Error)
		}
		require.NoError(t, db.GormDB.Create(&db.GitDeployment{ProjectID: id + 1000, CommitSHA: "elsewhere", Status: "success", CreatedAt: base}).Error)
		rec := env.do("webeditor", "GET", gitURL+"/deployments", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		list := identityList(t, rec.Body.String())
		require.Len(t, list, 3)
		assert.Equal(t, "sha2", list[0]["commit_sha"])
		assert.Equal(t, "sha0", list[2]["commit_sha"])
		assert.NotContains(t, rec.Body.String(), "elsewhere")
		assert.NotContains(t, rec.Body.String(), "compose_snapshot")

		empty := env.do("admin", "GET", inlineURL+"/deployments", "")
		assert.JSONEq(t, `[]`, empty.Body.String())
		assert.Equal(t, http.StatusForbidden, env.do("webeditor", "GET", otherURL+"/deployments", "").Code)
		assert.Equal(t, http.StatusUnauthorized, env.do("", "GET", gitURL+"/deployments", "").Code)
		assert.Equal(t, http.StatusNotFound, env.do("admin", "GET", "/api/gitops/projects/424242/deployments", "").Code)
		assert.Equal(t, http.StatusNotFound, env.do("admin", "GET", "/api/gitops/projects/0/deployments", "").Code)
	})

	t.Run("delete: removes the project, its secrets and drift reports", func(t *testing.T) {
		id := int(inline["id"].(float64))
		require.NoError(t, db.GormDB.Create(&GitOps2DriftReport{ProjectID: id}).Error)
		assert.True(t, HasFeatureSecret(fmt.Sprintf("gitops.webhook_secret.%d", id)))
		for _, tc := range []struct {
			who, url string
			want     int
		}{
			{"", inlineURL, 401}, {"ghost", inlineURL, 403}, {"plain", inlineURL, 403}, {"editor", inlineURL, 403}, {"deployer", inlineURL, 403},
			{"webeditor", otherURL, 403},
			{"admin", "/api/gitops/projects/abc", 404}, {"admin", "/api/gitops/projects/0", 404}, {"admin", "/api/gitops/projects/a..b", 400},
			{"admin", "/api/gitops/projects/424242", 404},
		} {
			assert.Equal(t, tc.want, env.do(tc.who, "DELETE", tc.url, "").Code, tc.who+" "+tc.url)
		}
		var n int64
		db.GormDB.Model(&db.GitProject{}).Count(&n)
		assert.EqualValues(t, 3, n, "refused deletes remove nothing")

		rec := env.do("projdel", "DELETE", inlineURL, "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.JSONEq(t, `{"status":"deleted"}`, rec.Body.String())
		db.GormDB.Model(&db.GitProject{}).Where("id = ?", id).Count(&n)
		assert.EqualValues(t, 0, n)
		db.GormDB.Model(&GitOps2DriftReport{}).Where("project_id = ?", id).Count(&n)
		assert.EqualValues(t, 0, n)
		assert.False(t, HasFeatureSecret(fmt.Sprintf("gitops.webhook_secret.%d", id)))
		assert.Equal(t, int64(1), covPlatAuditCount(t, "GITOPS_DELETE"))
		assert.Equal(t, http.StatusNotFound, env.do("admin", "DELETE", inlineURL, "").Code)

		assert.Equal(t, http.StatusOK, env.do("webeditor", "DELETE", gitURL, "").Code, "a restricted user deletes within their patterns")
	})
}
