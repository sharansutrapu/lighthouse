package main

import (
	"net/http"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func covRegistriesID(t *testing.T, body map[string]interface{}) string {
	t.Helper()
	return covLogsID(t, body)
}

func TestCovRegistries_CreateListUpdateDelete(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	env.addUser("starter", false, map[string]interface{}{"can_start": true})
	env.addUser("deployer", false, map[string]interface{}{"can_create_deployments": true})

	t.Run("empty list is an array for every permitted audience", func(t *testing.T) {
		for _, who := range []string{"admin", "starter", "deployer"} {
			rec := env.do(who, "GET", "/api/registries", "")
			require.Equal(t, http.StatusOK, rec.Code, who)
			assert.JSONEq(t, `[]`, rec.Body.String(), who)
		}
	})

	var ghcrID, hubID string
	t.Run("create: stored, never echoes the password, audited", func(t *testing.T) {
		rec := env.do("admin", "POST", "/api/registries", `{"name":"  ghcr  ","url":" ghcr.io ","username":"bot","password":"s3cret-token","is_default":true}`)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		assert.NotContains(t, rec.Body.String(), "s3cret-token")
		body := covPlatJSON(t, rec)
		ghcrID = covRegistriesID(t, body)
		assert.Equal(t, "ghcr", body["name"])
		assert.Equal(t, "ghcr.io", body["url"])
		assert.Equal(t, "bot", body["username"])
		assert.Equal(t, true, body["has_password"])
		assert.Equal(t, true, body["is_default"])
		assert.NotContains(t, body, "password")

		var row db.Registry
		require.NoError(t, db.GormDB.First(&row, ghcrID).Error)
		assert.Equal(t, "s3cret-token", row.Password, "the handler stores what the client sent (the vault encrypts it at rest)")

		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ? AND resource = ?", "CREATE", "Registry:ghcr").First(&audit).Error)
		assert.NotContains(t, audit.Message, "s3cret-token")

		rec = env.do("admin", "POST", "/api/registries", `{"name":"hub","url":"https://registry-1.docker.io","username":"u"}`)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		hubID = covRegistriesID(t, covPlatJSON(t, rec))
		assert.Equal(t, false, covPlatJSON(t, rec)["has_password"])
	})

	t.Run("a new default demotes the old one", func(t *testing.T) {
		rec := env.do("admin", "POST", "/api/registries", `{"name":"harbor","url":"harbor.example.com:8443","is_default":true}`)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var defaults []db.Registry
		require.NoError(t, db.GormDB.Where("is_default = ?", true).Find(&defaults).Error)
		require.Len(t, defaults, 1)
		assert.Equal(t, "harbor", defaults[0].Name)
	})

	t.Run("list: shape, order, audience", func(t *testing.T) {
		for _, who := range []string{"admin", "starter", "deployer"} {
			rec := env.do(who, "GET", "/api/registries", "")
			require.Equal(t, http.StatusOK, rec.Code)
			assert.NotContains(t, rec.Body.String(), "s3cret-token", who)
			list := identityList(t, rec.Body.String())
			require.Len(t, list, 3, who)
			assert.Equal(t, "ghcr", list[0]["name"], "oldest first")
			assert.Equal(t, "harbor", list[2]["name"])
		}
		for _, who := range []string{"plain", "health", "deleter"} {
			rec := env.do(who, "GET", "/api/registries", "")
			assert.Equal(t, http.StatusForbidden, rec.Code, who)
			assert.NotContains(t, rec.Body.String(), "ghcr")
		}
		assert.Equal(t, http.StatusUnauthorized, env.do("", "GET", "/api/registries", "").Code)
		assert.Equal(t, http.StatusForbidden, env.do("ghost", "GET", "/api/registries", "").Code)
	})

	t.Run("update: omitted fields keep their stored value", func(t *testing.T) {
		rec := env.do("admin", "PUT", "/api/registries/"+ghcrID, `{"url":"https://ghcr.io/","is_default":false}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, "ghcr", body["name"])
		assert.Equal(t, "bot", body["username"])
		assert.Equal(t, true, body["has_password"], "a blank password keeps the stored one")
		assert.Equal(t, false, body["is_default"])
		var row db.Registry
		require.NoError(t, db.GormDB.First(&row, ghcrID).Error)
		assert.Equal(t, "s3cret-token", row.Password)
		assert.Equal(t, "https://ghcr.io/", row.URL)
		assert.Equal(t, int64(1), covPlatAuditCount(t, "UPDATE"))
	})

	t.Run("update: new password, rename, username cleared with an explicit empty string", func(t *testing.T) {
		rec := env.do("admin", "PUT", "/api/registries/"+ghcrID, `{"name":"ghcr-renamed","username":"","password":"new-pass"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var row db.Registry
		require.NoError(t, db.GormDB.First(&row, ghcrID).Error)
		assert.Equal(t, "ghcr-renamed", row.Name)
		assert.Equal(t, "", row.Username)
		assert.Equal(t, "new-pass", row.Password)
		assert.NotContains(t, rec.Body.String(), "new-pass")
	})

	t.Run("update: clear_password removes the credential", func(t *testing.T) {
		rec := env.do("admin", "PUT", "/api/registries/"+ghcrID, `{"clear_password":true}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, false, covPlatJSON(t, rec)["has_password"])
		var row db.Registry
		require.NoError(t, db.GormDB.First(&row, ghcrID).Error)
		assert.Empty(t, row.Password)
	})

	t.Run("update: promoting a default demotes the others", func(t *testing.T) {
		require.Equal(t, http.StatusOK, env.do("admin", "PUT", "/api/registries/"+hubID, `{"is_default":true}`).Code)
		var defaults []db.Registry
		require.NoError(t, db.GormDB.Where("is_default = ?", true).Find(&defaults).Error)
		require.Len(t, defaults, 1)
		assert.Equal(t, "hub", defaults[0].Name)
	})

	t.Run("delete: removed, audited, second delete is 404", func(t *testing.T) {
		rec := env.do("admin", "DELETE", "/api/registries/"+ghcrID, "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "Registry deleted successfully")
		var n int64
		db.GormDB.Model(&db.Registry{}).Count(&n)
		assert.EqualValues(t, 2, n)
		assert.Equal(t, int64(1), covPlatAuditCount(t, "DELETE"))
		assert.Equal(t, http.StatusNotFound, env.do("admin", "DELETE", "/api/registries/"+ghcrID, "").Code)
		list := identityList(t, env.do("admin", "GET", "/api/registries", "").Body.String())
		assert.Len(t, list, 2)
	})
}

func TestCovRegistries_Negative(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	env.addUser("starter", false, map[string]interface{}{"can_start": true})
	rec := env.do("admin", "POST", "/api/registries", `{"name":"existing","url":"ghcr.io","password":"p"}`)
	require.Equal(t, http.StatusCreated, rec.Code)
	id := covRegistriesID(t, covPlatJSON(t, rec))
	require.Equal(t, http.StatusCreated, env.do("admin", "POST", "/api/registries", `{"name":"other","url":"quay.io"}`).Code)

	long := strings.Repeat("a", 256)
	cases := []struct {
		name, body string
		want       int
		contains   string
	}{
		{"malformed JSON", `{"name":`, http.StatusBadRequest, "Invalid payload"},
		{"wrong type", `{"name":5,"url":"x"}`, http.StatusBadRequest, "Invalid payload"},
		{"missing name", `{"url":"ghcr.io"}`, http.StatusBadRequest, "required"},
		{"missing url", `{"name":"x"}`, http.StatusBadRequest, "required"},
		{"blank name", `{"name":"   ","url":"ghcr.io"}`, http.StatusBadRequest, "required"},
		{"name too long", `{"name":"` + long + `","url":"ghcr.io"}`, http.StatusBadRequest, "255"},
		{"url too long", `{"name":"x","url":"` + long + `.io"}`, http.StatusBadRequest, "255"},
		{"username too long", `{"name":"x","url":"ghcr.io","username":"` + long + `"}`, http.StatusBadRequest, "255"},
		{"password too long", `{"name":"x","url":"ghcr.io","password":"` + strings.Repeat("p", 4097) + `"}`, http.StatusBadRequest, "Password is too long"},
		{"url with spaces", `{"name":"x","url":"ghcr .io"}`, http.StatusBadRequest, "valid host"},
		{"url with embedded credentials", `{"name":"x","url":"https://user:pw@ghcr.io"}`, http.StatusBadRequest, "without embedded credentials"},
		{"url with a non-http scheme", `{"name":"x","url":"ftp://ghcr.io"}`, http.StatusBadRequest, "http(s)"},
		{"duplicate name", `{"name":"existing","url":"quay.io"}`, http.StatusConflict, "already exists"},
	}
	for _, tc := range cases {
		t.Run("create: "+tc.name, func(t *testing.T) {
			var before int64
			db.GormDB.Model(&db.Registry{}).Count(&before)
			rec := env.do("admin", "POST", "/api/registries", tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.contains)
			var after int64
			db.GormDB.Model(&db.Registry{}).Count(&after)
			assert.Equal(t, before, after)
		})
	}

	for _, who := range []string{"", "ghost", "plain", "health", "deleter", "starter"} {
		want := http.StatusForbidden
		if who == "" {
			want = http.StatusUnauthorized
		}
		body := `{"name":"hijack","url":"evil.example"}`
		assert.Equal(t, want, env.do(who, "POST", "/api/registries", body).Code, "create as "+who)
		assert.Equal(t, want, env.do(who, "PUT", "/api/registries/"+id, body).Code, "update as "+who)
		assert.Equal(t, want, env.do(who, "DELETE", "/api/registries/"+id, "").Code, "delete as "+who)
	}
	var row db.Registry
	require.NoError(t, db.GormDB.First(&row, id).Error)
	assert.Equal(t, "existing", row.Name, "refused writes changed nothing")

	for _, bad := range []string{"abc", "0", "-1", "99999999999999"} {
		assert.Equal(t, http.StatusNotFound, env.do("admin", "PUT", "/api/registries/"+bad, `{}`).Code, "PUT "+bad)
		assert.Equal(t, http.StatusNotFound, env.do("admin", "DELETE", "/api/registries/"+bad, "").Code, "DELETE "+bad)
	}
	assert.Equal(t, http.StatusNotFound, env.do("admin", "PUT", "/api/registries/424242", `{}`).Code)
	assert.Equal(t, http.StatusNotFound, env.do("admin", "DELETE", "/api/registries/424242", "").Code)

	updates := []struct {
		name, body string
		want       int
		contains   string
	}{
		{"malformed JSON", `{"name":`, http.StatusBadRequest, "Invalid payload"},
		{"blank name", `{"name":"   "}`, http.StatusBadRequest, "required"},
		{"name too long", `{"name":"` + long + `"}`, http.StatusBadRequest, "255"},
		{"password too long", `{"password":"` + strings.Repeat("p", 4097) + `"}`, http.StatusBadRequest, "Password is too long"},
		{"url with credentials", `{"url":"https://a:b@ghcr.io"}`, http.StatusBadRequest, "embedded credentials"},
		{"bad scheme", `{"url":"gopher://ghcr.io"}`, http.StatusBadRequest, "http(s)"},
		{"username too long", `{"username":"` + long + `"}`, http.StatusBadRequest, "255"},
		{"rename onto an existing name", `{"name":"other"}`, http.StatusConflict, "already exists"},
	}
	for _, tc := range updates {
		t.Run("update: "+tc.name, func(t *testing.T) {
			rec := env.do("admin", "PUT", "/api/registries/"+id, tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.contains)
			var row db.Registry
			require.NoError(t, db.GormDB.First(&row, id).Error)
			assert.Equal(t, "existing", row.Name)
			assert.Equal(t, "ghcr.io", row.URL)
		})
	}
}

func TestCovRegistries_ImagePull(t *testing.T) {
	var pulled []string
	docker := &covPlatDocker{fallback: func(req *http.Request) (int, string, bool) {
		if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/images/create") {
			ref := req.URL.Query().Get("fromImage") + ":" + req.URL.Query().Get("tag")
			pulled = append(pulled, ref+"|auth="+req.Header.Get("X-Registry-Auth"))
			switch {
			case strings.Contains(ref, "fail-stream"):
				return 200, `{"status":"Pulling from x","id":"l1"}` + "\n" + `{"error":"manifest unknown"}` + "\n", true
			case strings.Contains(ref, "daemon-error"):
				return 500, `{"message":"daemon exploded"}`, true
			}
			return 200, `{"status":"Pulling from library/nginx","id":"1.25"}` + "\n" + `{"status":"Downloading","progress":"[=>]","id":"l1"}` + "\n" + `{"status":"Pull complete","id":"l1"}` + "\n", true
		}
		return 0, "", false
	}}
	env := covPlatNewEnv(t, docker.client(t))
	env.addUser("starter", false, map[string]interface{}{"can_start": true})
	rec := env.do("admin", "POST", "/api/registries", `{"name":"ghcr","url":"ghcr.io","username":"bot","password":"tok"}`)
	require.Equal(t, http.StatusCreated, rec.Code)
	ghcrID := covRegistriesID(t, covPlatJSON(t, rec))

	t.Run("positive: progress is summarised, credentials of the matching registry are used", func(t *testing.T) {
		rec := env.do("starter", "POST", "/api/images/pull", `{"image":"ghcr.io/acme/app:1.0"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, "Image pulled successfully", body["message"])
		assert.Equal(t, "ghcr.io/acme/app:1.0", body["image"])
		assert.Contains(t, body["output"], "1.25: Pulling from library/nginx")
		assert.NotContains(t, body["output"], "Downloading", "progress lines are dropped")
		require.NotEmpty(t, pulled)
		assert.False(t, strings.HasSuffix(pulled[len(pulled)-1], "|auth="), "registry credentials were sent")
		assert.Equal(t, int64(1), covPlatAuditCount(t, "PULL"))
	})

	t.Run("an image on another host never receives the credentials", func(t *testing.T) {
		rec := env.do("admin", "POST", "/api/images/pull", `{"image":"quay.io/acme/app:1.0"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.True(t, strings.HasSuffix(pulled[len(pulled)-1], "|auth="), pulled[len(pulled)-1])
	})

	t.Run("an explicit registry must host the image", func(t *testing.T) {
		rec := env.do("admin", "POST", "/api/images/pull", `{"image":"quay.io/acme/app:1.0","registry_id":`+ghcrID+`}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "not hosted on the selected registry")
		rec = env.do("admin", "POST", "/api/images/pull", `{"image":"ghcr.io/acme/app:1.0","registry_id":424242}`)
		assert.Equal(t, http.StatusNotFound, rec.Code)
		rec = env.do("admin", "POST", "/api/images/pull", `{"image":"ghcr.io/acme/app:1.0","registry_id":`+ghcrID+`}`)
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})

	t.Run("failures", func(t *testing.T) {
		rec := env.do("admin", "POST", "/api/images/pull", `{"image":"docker.io/library/fail-stream:1"}`)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		body := covPlatJSON(t, rec)
		assert.Contains(t, body["error"], "manifest unknown")
		assert.Contains(t, body["output"], "Error: manifest unknown")
		assert.Equal(t, int64(1), covPlatAuditCount(t, "PULL_FAILED"))

		rec = env.do("admin", "POST", "/api/images/pull", `{"image":"docker.io/library/daemon-error:1"}`)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Failed to pull image")
		assert.Equal(t, int64(2), covPlatAuditCount(t, "PULL_FAILED"))
	})

	for _, tc := range []struct {
		name, who, body string
		want            int
	}{
		{"unauthenticated", "", `{"image":"nginx"}`, http.StatusUnauthorized},
		{"no permission", "plain", `{"image":"nginx"}`, http.StatusForbidden},
		{"deactivated", "ghost", `{"image":"nginx"}`, http.StatusForbidden},
		{"malformed JSON", "admin", `{"image":`, http.StatusBadRequest},
		{"missing image", "admin", `{}`, http.StatusBadRequest},
		{"blank image", "admin", `{"image":"   "}`, http.StatusBadRequest},
		{"image with whitespace", "admin", `{"image":"nginx --privileged"}`, http.StatusBadRequest},
		{"image too long", "admin", `{"image":"` + strings.Repeat("a", 513) + `"}`, http.StatusBadRequest},
	} {
		t.Run("negative: "+tc.name, func(t *testing.T) {
			n := len(pulled)
			rec := env.do(tc.who, "POST", "/api/images/pull", tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Len(t, pulled, n, "nothing reached the daemon")
		})
	}
}
