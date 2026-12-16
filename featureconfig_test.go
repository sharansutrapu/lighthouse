package main

import (
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFeatureSettings_RoundTripAndTypedReads(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))

	assert.Equal(t, "fallback", GetFeatureSetting("x.missing", "fallback"))
	require.NoError(t, SetFeatureSetting("x.name", "alpha"))
	require.NoError(t, SetFeatureSetting("x.name", "beta"), "writing twice updates in place")
	assert.Equal(t, "beta", GetFeatureSetting("x.name", ""))

	require.NoError(t, SetFeatureSetting("x.on", "Yes"))
	require.NoError(t, SetFeatureSetting("x.off", "0"))
	assert.True(t, GetFeatureSettingBool("x.on", false))
	assert.False(t, GetFeatureSettingBool("x.off", true))
	assert.True(t, GetFeatureSettingBool("x.unset", true))
	require.NoError(t, SetFeatureSetting("x.bad", "maybe"))
	assert.True(t, GetFeatureSettingBool("x.bad", true), "garbage falls back to the default")

	require.NoError(t, SetFeatureSetting("x.n", " 42 "))
	assert.Equal(t, 42, GetFeatureSettingInt("x.n", 0))
	assert.Equal(t, 7, GetFeatureSettingInt("x.unset", 7))

	type cfg struct {
		Hours []int `json:"hours"`
	}
	require.NoError(t, SetFeatureSettingJSON("x.json", cfg{Hours: []int{1, 2}}))
	var out cfg
	assert.True(t, GetFeatureSettingJSON("x.json", &out))
	assert.Equal(t, []int{1, 2}, out.Hours)
	assert.False(t, GetFeatureSettingJSON("x.unset", &out))

	var n int64
	db.GormDB.Model(&FeatureSetting{}).Where("setting_key = ?", "x.name").Count(&n)
	assert.EqualValues(t, 1, n)

	require.Error(t, SetFeatureSetting("  ", "v"))
	require.NoError(t, DeleteFeatureSetting("x.name"))
	assert.Equal(t, "gone", GetFeatureSetting("x.name", "gone"))
}

func TestFeatureSecrets_AreSeparatedFromPlainSettings(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))

	require.NoError(t, SetFeatureSecret("ai.api_key", "sk-123"))
	assert.Equal(t, "sk-123", GetFeatureSecret("ai.api_key"))
	assert.True(t, HasFeatureSecret("ai.api_key"))
	assert.Equal(t, "", GetFeatureSetting("ai.api_key", ""), "a secret is invisible to the plain getter")

	require.NoError(t, SetFeatureSetting("ai.model", "gpt"))
	assert.Equal(t, "", GetFeatureSecret("ai.model"), "a plain setting is invisible to the secret getter")
	assert.False(t, HasFeatureSecret("ai.model"))
}

func TestFeatureSecrets_UseTheSealer(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	prevSeal, prevOpen := sealSecret, openSecret
	t.Cleanup(func() { sealSecret, openSecret = prevSeal, prevOpen })
	sealSecret = func(p string) (string, error) { return "sealed:" + p, nil }
	openSecret = func(s string) (string, error) { return s[len("sealed:"):], nil }

	require.NoError(t, SetFeatureSecret("k", "plain"))
	var raw FeatureSetting
	require.NoError(t, db.GormDB.Where("setting_key = ?", "k").First(&raw).Error)
	assert.Equal(t, "sealed:plain", raw.Value, "only the sealed form is stored")
	assert.Equal(t, "plain", GetFeatureSecret("k"))
}
