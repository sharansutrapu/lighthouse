package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAccessSettings_EnvironmentGuessingIsAdminControlled(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	d, cli := newAccessDocker(t)
	d.containersJSON = simContainers("shop-api-prod", "shop_db.staging", "plain")
	e := newAccessEcho(cli, registerAccessRoutes)

	environmentOf := func(name string) (string, string) {
		rec := accessCall(e, accAdmin, http.MethodGet, "/api/resources/ownership?kind=container&name="+name, "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var answer ownershipAnswer
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer))
		return answer.Ownership.Environment, answer.Ownership.Sources["environment"]
	}
	setting := func() bool {
		rec := accessCall(e, accAdmin, http.MethodGet, "/api/admin/access/settings", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var s accessSettings
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &s))
		return s.EnvFromNameSuffix
	}

	assert.False(t, setting(), "guessing from names is off until an administrator turns it on")
	env, _ := environmentOf("shop-api-prod")
	assert.Empty(t, env)

	rec := accessCall(e, accAdmin, http.MethodPut, "/api/admin/access/settings", `{"env_from_name_suffix":true}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"env_from_name_suffix":true}`, rec.Body.String())
	assert.Equal(t, http.StatusOK, accessCall(e, accAdmin, http.MethodPut, "/api/admin/access/settings", `{"env_from_name_suffix":true}`).Code, "a repeated request is harmless")
	assert.True(t, setting())

	env, source := environmentOf("shop-api-prod")
	assert.Equal(t, "prod", env, "the change applies at once, not after the cache expires")
	assert.Equal(t, "name", source)
	env, _ = environmentOf("shop_db.staging")
	assert.Equal(t, "staging", env)
	env, _ = environmentOf("plain")
	assert.Empty(t, env)

	require.Equal(t, http.StatusOK, accessCall(e, accAdmin, http.MethodPut, "/api/admin/access/settings", `{"env_from_name_suffix":false}`).Code)
	env, _ = environmentOf("shop-api-prod")
	assert.Empty(t, env)

	var audited int64
	db.GormDB.Model(&db.AuditLog{}).Where("action = ?", "ACCESS_SETTINGS_UPDATE").Count(&audited)
	assert.EqualValues(t, 3, audited)
}

func TestAccessSettings_RejectHostileRequestsAndNonAdministrators(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	_, cli := newAccessDocker(t)
	e := newAccessEcho(cli, registerAccessRoutes)

	for name, body := range map[string]string{
		"missing field":  `{}`,
		"not a boolean":  `{"env_from_name_suffix":"yes"}`,
		"null":           `{"env_from_name_suffix":null}`,
		"unknown field":  `{"env_from_name_suffix":true,"is_admin":true}`,
		"trailing data":  `{"env_from_name_suffix":true}{}`,
		"not JSON":       `env_from_name_suffix=true`,
		"empty":          ``,
		"oversized body": `{"env_from_name_suffix":true,"x":"` + strings.Repeat("a", settingsBodyLimit) + `"}`,
	} {
		rec := accessCall(e, accAdmin, http.MethodPut, "/api/admin/access/settings", body)
		assert.Contains(t, []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge}, rec.Code, "%s: %d %s", name, rec.Code, rec.Body.String())
	}
	assert.False(t, GetFeatureSettingBool(settingEnvFromName, false), "a rejected request must not change the setting")

	for _, user := range []int{accWebOnly, accUnbounded, accHealth, accTeamDB} {
		assert.Equal(t, http.StatusForbidden, accessCall(e, user, http.MethodGet, "/api/admin/access/settings", "").Code, "user %d", user)
		assert.Equal(t, http.StatusForbidden, accessCall(e, user, http.MethodPut, "/api/admin/access/settings", `{"env_from_name_suffix":true}`).Code, "user %d", user)
	}
	assert.Equal(t, http.StatusUnauthorized, accessCall(e, 0, http.MethodPut, "/api/admin/access/settings", `{"env_from_name_suffix":true}`).Code)
	assert.False(t, GetFeatureSettingBool(settingEnvFromName, false), "a refused request must not change the setting")
}
