package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
	"lighthouse/vault"
)

// useVaultForTest opens an in-memory database and activates a fresh vault, so
// every protected column is sealed exactly as it is in production.
func useVaultForTest(t *testing.T) *vault.Vault {
	t.Helper()
	require.NoError(t, db.InitDB(":memory:"))
	key, err := vault.GenerateKey()
	require.NoError(t, err)
	v, err := vault.New(key)
	require.NoError(t, err)
	vault.Activate(v)
	t.Cleanup(func() { vault.Activate(nil) })
	return v
}

func rawSetting(t *testing.T, column string) string {
	t.Helper()
	var v *string
	require.NoError(t, db.GormDB.Raw("SELECT "+column+" FROM settings WHERE id = 1").Row().Scan(&v))
	if v == nil {
		return ""
	}
	return *v
}

func putSettings(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	e := echo.New()
	req := httptest.NewRequest(http.MethodPut, "/settings", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	mockUserContext(c, 1, true)
	require.NoError(t, handlePUTSettings(newSettingsClient(t))(c))
	return rec
}

func getSettings(t *testing.T) map[string]interface{} {
	t.Helper()
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/settings", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	mockUserContext(c, 1, true)
	require.NoError(t, handleGETSettings()(c))
	require.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

var settingsSecretFields = []string{
	"smtp_pass", "google_client_secret", "slack_webhook_url", "msteams_webhook_url", "gchat_webhook_url",
	"generic_webhook_url", "backup_auth1", "backup_auth2", "archival_auth1", "archival_auth2",
}

func TestSettingsAPI_NeverReturnsASecretOnlyHasFlags(t *testing.T) {
	useVaultForTest(t)
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(&db.Setting{
		SmtpPass: "smtp-secret-value", GoogleClientSecret: "google-secret-value",
		SlackWebhookUrl: "https://hooks.slack.com/services/T/B/slackkey", MSTeamsWebhookUrl: "https://x.webhook.office.com/teamskey",
		GChatWebhookUrl: "https://chat.googleapis.com/v1/spaces/gchatkey", GenericWebhookUrl: "https://api.example.com/hook/genkey",
		BackupAuth1: `{"type":"service_account","private_key":"gcs-private"}`, BackupAuth2: "backup-secret-2",
		ArchivalAuth1: "archival-key-1", ArchivalAuth2: "archival-secret-2",
	}).Error)

	e := echo.New()
	rec := httptest.NewRecorder()
	c := e.NewContext(httptest.NewRequest(http.MethodGet, "/settings", nil), rec)
	mockUserContext(c, 1, true)
	require.NoError(t, handleGETSettings()(c))
	body := rec.Body.String()
	for _, secret := range []string{"smtp-secret-value", "google-secret-value", "slackkey", "teamskey", "gchatkey", "genkey", "gcs-private", "backup-secret-2", "archival-key-1", "archival-secret-2", "enc:v1:", "********"} {
		assert.NotContains(t, body, secret)
	}

	resp := getSettings(t)
	for _, field := range settingsSecretFields {
		assert.Equal(t, "", resp[field], "%s stays in the payload, empty, for compatibility", field)
		assert.Equal(t, true, resp["has_"+field], "has_%s", field)
	}
}

func TestSettingsAPI_HasFlagsAreFalseWhenNothingIsStored(t *testing.T) {
	useVaultForTest(t)
	resp := getSettings(t)
	for _, field := range settingsSecretFields {
		assert.Equal(t, false, resp["has_"+field], field)
	}
}

func TestSettingsAPI_PUTKeepsReplacesAndClearsSecrets(t *testing.T) {
	useVaultForTest(t)
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(&db.Setting{
		SmtpPass: "old-smtp", GoogleClientSecret: "old-google", SlackWebhookUrl: "https://hooks.slack.com/old",
		BackupAuth1: "old-backup-1", BackupAuth2: "old-backup-2",
	}).Error)

	t.Run("absent, blank and legacy-mask secrets are unchanged", func(t *testing.T) {
		rec := putSettings(t, `{"smtp_host":"mail.example.com","smtp_pass":"","google_client_secret":"   ","slack_webhook_url":"********"}`)
		require.Equal(t, http.StatusOK, rec.Code)
		var s db.Setting
		require.NoError(t, db.GormDB.First(&s, 1).Error)
		assert.Equal(t, "mail.example.com", s.SmtpHost, "non-secret fields still update")
		assert.Equal(t, "old-smtp", s.SmtpPass)
		assert.Equal(t, "old-google", s.GoogleClientSecret)
		assert.Equal(t, "https://hooks.slack.com/old", s.SlackWebhookUrl)
		assert.Equal(t, "old-backup-1", s.BackupAuth1)
		assert.Equal(t, "old-backup-2", s.BackupAuth2)
	})

	t.Run("a new value replaces only that secret", func(t *testing.T) {
		rec := putSettings(t, `{"smtp_pass":"new-smtp","backup_auth1":"{\"type\":\"service_account\"}"}`)
		require.Equal(t, http.StatusOK, rec.Code)
		var s db.Setting
		require.NoError(t, db.GormDB.First(&s, 1).Error)
		assert.Equal(t, "new-smtp", s.SmtpPass)
		assert.Equal(t, `{"type":"service_account"}`, s.BackupAuth1)
		assert.Equal(t, "old-google", s.GoogleClientSecret)
		assert.Equal(t, "old-backup-2", s.BackupAuth2)
	})

	t.Run("clear_<field> removes the secret and nothing else", func(t *testing.T) {
		rec := putSettings(t, `{"clear_google_client_secret":true,"clear_slack_webhook_url":true,"backup_auth2":""}`)
		require.Equal(t, http.StatusOK, rec.Code)
		var s db.Setting
		require.NoError(t, db.GormDB.First(&s, 1).Error)
		assert.Equal(t, "", s.GoogleClientSecret)
		assert.Equal(t, "", s.SlackWebhookUrl)
		assert.Equal(t, "new-smtp", s.SmtpPass)
		assert.Equal(t, "old-backup-2", s.BackupAuth2)

		resp := getSettings(t)
		assert.Equal(t, false, resp["has_google_client_secret"])
		assert.Equal(t, false, resp["has_slack_webhook_url"])
		assert.Equal(t, true, resp["has_smtp_pass"])
	})

	t.Run("clear wins over a value sent in the same request", func(t *testing.T) {
		require.Equal(t, http.StatusOK, putSettings(t, `{"smtp_pass":"ignored","clear_smtp_pass":true}`).Code)
		assert.Equal(t, "", rawSetting(t, "smtp_pass"))
	})
}

func TestSettingsAPI_PUTStoresSecretsEncryptedAtRest(t *testing.T) {
	useVaultForTest(t)
	body := map[string]interface{}{}
	for _, f := range settingsSecretFields {
		body[f] = "plain-" + f
	}
	b, _ := json.Marshal(body)
	require.Equal(t, http.StatusOK, putSettings(t, string(b)).Code)

	columns := map[string]string{
		"smtp_pass": "smtp_pass", "google_client_secret": "google_client_secret", "slack_webhook_url": "slack_webhook_url",
		"msteams_webhook_url": "ms_teams_webhook_url", "gchat_webhook_url": "g_chat_webhook_url", "generic_webhook_url": "generic_webhook_url",
		"backup_auth1": "backup_auth1", "backup_auth2": "backup_auth2", "archival_auth1": "archival_auth1", "archival_auth2": "archival_auth2",
	}
	for field, column := range columns {
		raw := rawSetting(t, column)
		assert.True(t, vault.IsSealed(raw), "%s must be encrypted on disk, got %q", column, raw)
		assert.NotContains(t, raw, "plain-"+field)
	}

	// Outbound uses read the decrypted value at the point of use.
	var s db.Setting
	require.NoError(t, db.GormDB.First(&s, 1).Error)
	assert.Equal(t, "plain-smtp_pass", s.SmtpPass)
	assert.Equal(t, "plain-generic_webhook_url", s.GenericWebhookUrl)
	assert.Equal(t, "plain-archival_auth2", s.ArchivalAuth2)
}

func TestSettingsAPI_AnUnchangedSecretIsNotRewritten(t *testing.T) {
	useVaultForTest(t)
	require.Equal(t, http.StatusOK, putSettings(t, `{"smtp_pass":"keep-me"}`).Code)
	before := rawSetting(t, "smtp_pass")
	require.True(t, vault.IsSealed(before))

	require.Equal(t, http.StatusOK, putSettings(t, `{"smtp_host":"other.example.com","smtp_pass":""}`).Code)
	assert.Equal(t, before, rawSetting(t, "smtp_pass"), "the stored ciphertext is untouched when the secret is not submitted")
}

func newTeamFormRequest(method, target string, form url.Values) (echo.Context, *httptest.ResponseRecorder) {
	_, c, rec := newFormRequest(method, target, form)
	c.SetParamNames("id")
	c.SetParamValues("1")
	return c, rec
}

func TestTeamsAPI_WebhooksKeepReplaceClearAndAreEncrypted(t *testing.T) {
	useVaultForTest(t)
	require.NoError(t, db.GormDB.Create(&db.Team{
		Name: "ops", SlackWebhookUrl: "https://hooks.slack.com/old", MSTeamsWebhookUrl: "https://teams.example/old",
		GChatWebhookUrl: "https://chat.example/old", GenericWebhookUrl: "https://generic.example/old",
	}).Error)

	put := func(form url.Values) {
		c, rec := newTeamFormRequest(http.MethodPut, "/teams/1", form)
		require.NoError(t, handlePUTTeamsId()(c))
		require.Equal(t, http.StatusOK, rec.Code)
	}
	load := func() db.Team {
		var team db.Team
		require.NoError(t, db.GormDB.First(&team, 1).Error)
		return team
	}

	put(url.Values{"name": {"ops"}, "slack_webhook_url": {""}, "msteams_webhook_url": {"********"}})
	team := load()
	assert.Equal(t, "https://hooks.slack.com/old", team.SlackWebhookUrl, "blank keeps the stored URL")
	assert.Equal(t, "https://teams.example/old", team.MSTeamsWebhookUrl, "the legacy mask keeps it too")

	put(url.Values{"name": {"ops"}, "gchat_webhook_url": {"https://chat.example/new"}})
	team = load()
	assert.Equal(t, "https://chat.example/new", team.GChatWebhookUrl)
	assert.Equal(t, "https://generic.example/old", team.GenericWebhookUrl)

	put(url.Values{"name": {"ops"}, "clear_generic_webhook_url": {"true"}, "clear_slack_webhook_url": {"true"}})
	team = load()
	assert.Equal(t, "", team.GenericWebhookUrl)
	assert.Equal(t, "", team.SlackWebhookUrl)
	assert.Equal(t, "https://chat.example/new", team.GChatWebhookUrl)

	for _, column := range []string{"ms_teams_webhook_url", "g_chat_webhook_url"} {
		var raw string
		require.NoError(t, db.GormDB.Raw("SELECT "+column+" FROM teams WHERE id = 1").Row().Scan(&raw))
		assert.True(t, vault.IsSealed(raw), "teams.%s must be encrypted on disk", column)
	}
}

func TestTeamsAPI_CreateEncryptsWebhooks(t *testing.T) {
	useVaultForTest(t)
	_, c, rec := newFormRequest(http.MethodPost, "/teams", url.Values{"name": {"ops"}, "slack_webhook_url": {"https://hooks.slack.com/created"}})
	require.NoError(t, handlePOSTTeams()(c))
	require.Equal(t, http.StatusCreated, rec.Code)
	var raw string
	require.NoError(t, db.GormDB.Raw("SELECT slack_webhook_url FROM teams").Row().Scan(&raw))
	assert.True(t, vault.IsSealed(raw))
	assert.NotContains(t, raw, "hooks.slack.com")
}

func TestRegistriesAPI_PasswordKeepReplaceClearAndEncryption(t *testing.T) {
	useVaultForTest(t)
	reg := db.Registry{Name: "ghcr", URL: "ghcr.io", Username: "bot", Password: "token-1"}
	require.NoError(t, db.GormDB.Create(&reg).Error)

	put := func(body string) RegistryView {
		_, c, rec := newJSONRequestG(http.MethodPut, "/registries/1", body)
		c.SetParamNames("id")
		c.SetParamValues("1")
		mockClaimsContext(c, &UserClaims{ID: 1, IsAdmin: true})
		require.NoError(t, handlePUTRegistries()(c))
		require.Equal(t, http.StatusOK, rec.Code)
		assert.NotContains(t, rec.Body.String(), "token-")
		var view RegistryView
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &view))
		return view
	}
	stored := func() string {
		var r db.Registry
		require.NoError(t, db.GormDB.First(&r, 1).Error)
		return r.Password
	}

	assert.True(t, put(`{"username":"bot","password":""}`).HasPassword)
	assert.Equal(t, "token-1", stored(), "blank keeps the password")

	assert.True(t, put(`{"username":"bot","password":"token-2"}`).HasPassword)
	assert.Equal(t, "token-2", stored())
	var raw string
	require.NoError(t, db.GormDB.Raw("SELECT password FROM registries WHERE id = 1").Row().Scan(&raw))
	assert.True(t, vault.IsSealed(raw))

	assert.False(t, put(`{"username":"bot","clear_password":true}`).HasPassword)
	assert.Equal(t, "", stored())
}

func TestGitopsAPI_TokenIsEncryptedAtRest(t *testing.T) {
	useVaultForTest(t)
	body := `{"name":"app","source_type":"git","repo_url":"https://example.com/r.git","branch":"main","auth_token":"ghp_topsecret"}`
	_, c, rec := newJSONRequestG(http.MethodPost, "/gitops/projects", body)
	mockClaimsContext(c, &UserClaims{ID: 1, IsAdmin: true})
	require.NoError(t, handlePOSTGitopsProjects()(c))
	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), "ghp_topsecret")

	var raw string
	require.NoError(t, db.GormDB.Raw("SELECT auth_token FROM git_projects").Row().Scan(&raw))
	assert.True(t, vault.IsSealed(raw))

	_, c, rec = newJSONRequestG(http.MethodPut, "/gitops/projects/1", `{"name":"app","repo_url":"https://example.com/r.git","branch":"main","compose_path":"c.yml","auth_token":"ghp_rotated"}`)
	c.SetParamNames("id")
	c.SetParamValues("1")
	mockClaimsContext(c, &UserClaims{ID: 1, IsAdmin: true})
	require.NoError(t, handlePUTGitopsProjectsId()(c))
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, db.GormDB.Raw("SELECT auth_token FROM git_projects").Row().Scan(&raw))
	assert.True(t, vault.IsSealed(raw), "a token written through a map update is sealed as well")
	var project db.GitProject
	require.NoError(t, db.GormDB.First(&project, 1).Error)
	assert.Equal(t, "ghp_rotated", project.AuthToken)
}

func TestStacksAreEncryptedAtRestAndStillEditable(t *testing.T) {
	useVaultForTest(t)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "web", ComposeContent: "services: {}", EnvContent: "DB_PASSWORD=hunter2"}).Error)
	var raw string
	require.NoError(t, db.GormDB.Raw("SELECT env_content FROM stacks").Row().Scan(&raw))
	assert.True(t, vault.IsSealed(raw))
	assert.NotContains(t, raw, "hunter2")

	var stack db.Stack
	require.NoError(t, db.GormDB.First(&stack, 1).Error)
	assert.Equal(t, "DB_PASSWORD=hunter2", stack.EnvContent)
	assert.Equal(t, "services: {}", stack.ComposeContent, "only the env content is sealed")
}

func TestFeatureSecretsAreSealedByTheVault(t *testing.T) {
	useVaultForTest(t)
	require.NoError(t, SetFeatureSecret("demo.api_key", "sk-live-123"))
	require.NoError(t, SetFeatureSetting("demo.mode", "fast"))

	var raw string
	require.NoError(t, db.GormDB.Raw("SELECT value FROM feature_settings WHERE setting_key = 'demo.api_key'").Row().Scan(&raw))
	assert.True(t, vault.IsSealed(raw))
	assert.NotContains(t, raw, "sk-live-123")
	assert.Equal(t, "sk-live-123", GetFeatureSecret("demo.api_key"))
	assert.True(t, HasFeatureSecret("demo.api_key"))

	require.NoError(t, db.GormDB.Raw("SELECT value FROM feature_settings WHERE setting_key = 'demo.mode'").Row().Scan(&raw))
	assert.Equal(t, "fast", raw, "plain feature settings are not encrypted")

	// A secret moved to another setting key still opens (same column) but one
	// moved to another column does not; the AAD binds to feature_settings.value.
	v := vault.Active()
	_, err := v.Open(mustSealFor(t, v, "x", "feature_settings.value"), "teams.slack_webhook_url")
	assert.Error(t, err)
}

func mustSealFor(t *testing.T, v *vault.Vault, plain, aad string) string {
	t.Helper()
	s, err := v.Seal(plain, aad)
	require.NoError(t, err)
	return s
}

func TestFeatureSecrets_LegacyPlaintextStillReadsAndSealedValuesNeedTheVault(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	vault.Activate(nil)
	require.NoError(t, SetFeatureSecret("demo.token", "legacy-plain"))
	assert.Equal(t, "legacy-plain", GetFeatureSecret("demo.token"))

	v := useVaultForTest(t)
	require.NoError(t, db.GormDB.Create(&FeatureSetting{Key: "demo.token", Value: "legacy-plain", Secret: true}).Error)
	assert.Equal(t, "legacy-plain", GetFeatureSecret("demo.token"), "a plaintext row from before the vault is still readable")

	sealed := mustSealFor(t, v, "sealed-value", featureSecretAAD)
	require.NoError(t, db.GormDB.Create(&FeatureSetting{Key: "demo.sealed", Value: sealed, Secret: true}).Error)
	assert.Equal(t, "sealed-value", GetFeatureSecret("demo.sealed"))

	vault.Activate(nil)
	assert.Equal(t, "", GetFeatureSecret("demo.sealed"), "without the vault a sealed value is never returned as if it were the secret")
}

func TestSecretChange_Semantics(t *testing.T) {
	cases := []struct {
		in      vaultSecretInput
		want    string
		changed bool
	}{
		{vaultSecretInput{}, "", false},
		{vaultSecretInput{Value: "   \n"}, "", false},
		{vaultSecretInput{Value: "********"}, "", false},
		{vaultSecretInput{Value: "new"}, "new", true},
		{vaultSecretInput{Value: " keeps surrounding spaces "}, " keeps surrounding spaces ", true},
		{vaultSecretInput{Clear: true}, "", true},
		{vaultSecretInput{Value: "ignored", Clear: true}, "", true},
	}
	for _, tc := range cases {
		got, changed := vaultSecretChange(tc.in)
		assert.Equal(t, tc.want, got, "%+v", tc.in)
		assert.Equal(t, tc.changed, changed, "%+v", tc.in)
	}
}
