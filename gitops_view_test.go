package main

import (
	"encoding/json"
	"net/http"
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGitopsAPI_NeverReturnsAuthToken(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	admin := &UserClaims{ID: 1, IsAdmin: true}
	const secret = "ghp_supersecrettoken"

	t.Run("list reports has_auth_token only", func(t *testing.T) {
		require.NoError(t, db.GormDB.Create(&db.GitProject{Name: "with-token", SourceType: "git", AuthToken: secret}).Error)
		require.NoError(t, db.GormDB.Create(&db.GitProject{Name: "no-token", SourceType: "git"}).Error)

		_, c, rec := newFormRequest(http.MethodGet, "/gitops/projects", nil)
		mockClaimsContext(c, admin)
		require.NoError(t, handleGETGitopsProjects()(c))
		require.Equal(t, http.StatusOK, rec.Code)
		assert.NotContains(t, rec.Body.String(), secret)
		assert.NotContains(t, rec.Body.String(), `"auth_token"`)

		var views []map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &views))
		require.Len(t, views, 2)
		byName := map[string]bool{}
		for _, v := range views {
			byName[v["name"].(string)] = v["has_auth_token"].(bool)
		}
		assert.True(t, byName["with-token"])
		assert.False(t, byName["no-token"])
	})

	t.Run("create stores the token but never echoes it", func(t *testing.T) {
		body := `{"name":"created","source_type":"git","repo_url":"https://example.com/r.git","branch":"main","auth_token":"` + secret + `"}`
		_, c, rec := newJSONRequestG(http.MethodPost, "/gitops/projects", body)
		mockClaimsContext(c, admin)
		require.NoError(t, handlePOSTGitopsProjects()(c))
		require.Equal(t, http.StatusOK, rec.Code)
		assert.NotContains(t, rec.Body.String(), secret)
		assert.Contains(t, rec.Body.String(), `"has_auth_token":true`)

		var stored db.GitProject
		require.NoError(t, db.GormDB.Where("name = ?", "created").First(&stored).Error)
		assert.Equal(t, secret, stored.AuthToken)
	})
}

func TestGitopsUpdate_AuthTokenSemantics(t *testing.T) {
	const old = "old-token"

	tests := []struct {
		name       string
		source     string
		body       string
		wantToken  string
		wantHasTok bool
	}{
		{"blank token keeps the stored one", "git", `{"name":"p","repo_url":"https://example.com/r.git","branch":"main","compose_path":"c.yml"}`, old, true},
		{"new token replaces it", "git", `{"name":"p","repo_url":"https://example.com/r.git","branch":"main","compose_path":"c.yml","auth_token":"new-token"}`, "new-token", true},
		{"clear_auth_token removes it", "git", `{"name":"p","repo_url":"https://example.com/r.git","branch":"main","compose_path":"c.yml","clear_auth_token":true}`, "", false},
		{"inline projects never keep a token", "inline", `{"name":"p","compose_content":"version: '3'"}`, "", false},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, db.InitDB(":memory:"))
			require.NoError(t, db.GormDB.Create(&db.GitProject{Name: "p", SourceType: tc.source, AuthToken: old}).Error)

			_, c, rec := newJSONRequestG(http.MethodPut, "/gitops/projects/1", tc.body)
			c.SetParamNames("id")
			c.SetParamValues("1")
			mockClaimsContext(c, &UserClaims{ID: 1, IsAdmin: true})
			require.NoError(t, handlePUTGitopsProjectsId()(c))
			require.Equal(t, http.StatusOK, rec.Code)

			assert.NotContains(t, rec.Body.String(), old)
			assert.NotContains(t, rec.Body.String(), "new-token")
			assert.NotContains(t, rec.Body.String(), `"auth_token"`)

			var view map[string]interface{}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &view))
			assert.Equal(t, tc.wantHasTok, view["has_auth_token"])

			var stored db.GitProject
			require.NoError(t, db.GormDB.First(&stored, 1).Error)
			assert.Equal(t, tc.wantToken, stored.AuthToken)
		})
	}
}
