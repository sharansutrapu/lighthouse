package main

import (
	"net/http"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistries_NeverReturnPasswordsAndKeepOneDefault(t *testing.T) {
	useVaultForTest(t)
	call := func(method, target, body, id string) (int, string) {
		_, c, rec := newJSONRequestG(method, target, body)
		if id != "" {
			c.SetParamNames("id")
			c.SetParamValues(id)
		}
		mockClaimsContext(c, &UserClaims{ID: 1, Username: "admin", IsAdmin: true})
		switch {
		case method == http.MethodPost:
			require.NoError(t, handlePOSTRegistries()(c))
		case method == http.MethodPut:
			require.NoError(t, handlePUTRegistries()(c))
		default:
			require.NoError(t, handleGETRegistries()(c))
		}
		return rec.Code, rec.Body.String()
	}

	code, body := call(http.MethodPost, "/registries", `{"name":"a","url":"ghcr.io","username":"bot","password":"s3cret-pass","is_default":true}`, "")
	require.Equal(t, http.StatusCreated, code, body)
	assert.NotContains(t, body, "s3cret-pass")
	assert.Contains(t, body, `"has_password":true`)

	code, body = call(http.MethodPost, "/registries", `{"name":"b","url":"https://registry.example.com","is_default":true}`, "")
	require.Equal(t, http.StatusCreated, code, body)

	code, body = call(http.MethodGet, "/registries", "", "")
	require.Equal(t, http.StatusOK, code)
	assert.NotContains(t, body, "s3cret-pass")
	var defaults int64
	db.GormDB.Model(&db.Registry{}).Where("is_default = ?", true).Count(&defaults)
	assert.Equal(t, int64(1), defaults, "marking another registry as default clears the previous one")

	var first db.Registry
	require.NoError(t, db.GormDB.Where("name = ?", "a").First(&first).Error)
	assert.False(t, first.IsDefault)

	code, _ = call(http.MethodPut, "/registries/1", `{"name":"a2"}`, "1")
	require.Equal(t, http.StatusOK, code)
	require.NoError(t, db.GormDB.First(&first, first.ID).Error)
	assert.Equal(t, "bot", first.Username, "an update that omits the username keeps it")
	assert.Equal(t, "s3cret-pass", first.Password)
}

func TestRegistries_RejectUnusableURLs(t *testing.T) {
	useVaultForTest(t)
	for name, payload := range map[string]string{
		"credentials in the URL": `{"name":"x","url":"https://bot:pw@ghcr.io"}`,
		"not http(s)":            `{"name":"x","url":"ftp://ghcr.io"}`,
		"whitespace":             `{"name":"x","url":"ghcr.io evil.net"}`,
		"missing url":            `{"name":"x","url":""}`,
	} {
		_, c, rec := newJSONRequestG(http.MethodPost, "/registries", payload)
		mockClaimsContext(c, &UserClaims{ID: 1, IsAdmin: true})
		require.NoError(t, handlePOSTRegistries()(c), name)
		assert.Equal(t, http.StatusBadRequest, rec.Code, name)
	}
}

func TestImagePull_RegistryCredentialsStayWithTheirRegistry(t *testing.T) {
	setupMCPAuthzDB(t)
	require.NoError(t, db.GormDB.Create(&db.Registry{Name: "ghcr", URL: "ghcr.io", Username: "bot", Password: "pull-secret"}).Error)

	var auth []string
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/images/create") {
			auth = append(auth, req.Header.Get("X-Registry-Auth"))
			return makeResponse(http.StatusOK, `{"status":"Pulling from org/app","id":"latest"}`+"\n"+`{"status":"Downloading","progress":"[=>  ]","id":"abc"}`+"\n"+`{"status":"Status: Downloaded newer image"}`), nil
		}
		return makeResponse(http.StatusNotFound, `{"message":"not mocked"}`), nil
	})

	rec := alertCall(t, handlePOSTImagePull(cli), http.MethodPost, "/x", `{"image":"attacker.example/org/app:1","registry_id":1}`, mcpAdmin)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "credentials must not be sent to a registry they do not belong to")
	assert.Empty(t, auth)

	rec = alertCall(t, handlePOSTImagePull(cli), http.MethodPost, "/x", `{"image":"ghcr.io/org/app:1","registry_id":99}`, mcpAdmin)
	assert.Equal(t, http.StatusNotFound, rec.Code)

	rec = alertCall(t, handlePOSTImagePull(cli), http.MethodPost, "/x", `{"image":"ghcr.io/org/app:1","registry_id":1}`, mcpAdmin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Len(t, auth, 1)
	assert.NotEmpty(t, auth[0])
	assert.NotContains(t, rec.Body.String(), "pull-secret")
	assert.Contains(t, rec.Body.String(), `"output":"latest: Pulling from org/app\nStatus: Downloaded newer image"`, "progress ticks are left out")
}

func TestImagePull_ErrorInsideTheStreamIsAFailure(t *testing.T) {
	setupMCPAuthzDB(t)
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		return makeResponse(http.StatusOK, `{"status":"Pulling from library/nope"}`+"\n"+`{"error":"pull access denied for nope","errorDetail":{"message":"pull access denied for nope"}}`), nil
	})

	rec := alertCall(t, handlePOSTImagePull(cli), http.MethodPost, "/x", `{"image":"nope:latest"}`, mcpAdmin)
	assert.Equal(t, http.StatusInternalServerError, rec.Code, "Docker reports a failed pull with HTTP 200 and an error line")
	assert.Contains(t, rec.Body.String(), "pull access denied for nope")
	assert.NotContains(t, rec.Body.String(), "successfully")
}
