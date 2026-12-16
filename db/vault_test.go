package db

import (
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeCipher seals reversibly and binds the value to its AAD, which is all the
// serializer layer needs from a Cipher.
type fakeCipher struct {
	mu   sync.Mutex
	aads map[string]bool
}

func newFakeCipher() *fakeCipher { return &fakeCipher{aads: map[string]bool{}} }

func (f *fakeCipher) Seal(plain, aad string) (string, error) {
	f.mu.Lock()
	f.aads[aad] = true
	f.mu.Unlock()
	return SealedPrefix + "k1:" + base64.StdEncoding.EncodeToString([]byte(aad+"|"+plain)), nil
}

func (f *fakeCipher) Open(stored, aad string) (string, error) {
	if !strings.HasPrefix(stored, SealedPrefix) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, SealedPrefix+"k1:"))
	if err != nil {
		return "", err
	}
	gotAAD, plain, _ := strings.Cut(string(raw), "|")
	if gotAAD != aad {
		return "", errors.New("aad mismatch")
	}
	return plain, nil
}

func useFakeCipher(t *testing.T) *fakeCipher {
	t.Helper()
	require.NoError(t, InitDB(":memory:"))
	c := newFakeCipher()
	SetCipher(c)
	t.Cleanup(func() { SetCipher(nil) })
	return c
}

func rawValue(t *testing.T, table, column string, id interface{}) string {
	t.Helper()
	var v string
	require.NoError(t, GormDB.Raw("SELECT "+column+" FROM "+table+" WHERE id = ?", id).Row().Scan(&v))
	return v
}

func TestProtectedColumns_CoverEverySecretField(t *testing.T) {
	var got []string
	for _, c := range ProtectedColumns() {
		got = append(got, c.AAD())
	}
	assert.ElementsMatch(t, []string{
		"settings.smtp_pass", "settings.google_client_secret",
		"settings.slack_webhook_url", "settings.ms_teams_webhook_url", "settings.g_chat_webhook_url", "settings.generic_webhook_url",
		"settings.backup_auth1", "settings.backup_auth2", "settings.archival_auth1", "settings.archival_auth2",
		"teams.slack_webhook_url", "teams.ms_teams_webhook_url", "teams.g_chat_webhook_url", "teams.generic_webhook_url",
		"registries.password", "git_projects.auth_token", "stacks.env_content",
	}, got)
	for _, c := range ProtectedColumns() {
		assert.Equal(t, "id", c.PrimaryKey, c.AAD())
	}
}

func TestVaultSerializer_StoresCiphertextAndReadsPlaintext(t *testing.T) {
	cipher := useFakeCipher(t)

	reg := Registry{Name: "r1", URL: "registry.example", Username: "u", Password: "hunter2"}
	require.NoError(t, GormDB.Create(&reg).Error)
	stack := Stack{Name: "s1", ComposeContent: "services: {}", EnvContent: "DB_PASSWORD=hunter2"}
	require.NoError(t, GormDB.Create(&stack).Error)
	proj := GitProject{Name: "p1", SourceType: "git", AuthToken: "ghp_secret"}
	require.NoError(t, GormDB.Create(&proj).Error)
	team := Team{Name: "t1", SlackWebhookUrl: "https://hooks.slack.com/services/T/B/X", GenericWebhookUrl: "https://example.test/hook"}
	require.NoError(t, GormDB.Create(&team).Error)
	require.NoError(t, GormDB.Model(&Setting{}).Where("id = ?", 1).Updates(&Setting{SmtpPass: "smtp-secret", BackupAuth2: "cloud-secret"}).Error)

	for table, tc := range map[string]struct {
		column, plain string
		id            uint
	}{
		"registries":   {"password", "hunter2", reg.ID},
		"stacks":       {"env_content", "DB_PASSWORD=hunter2", stack.ID},
		"git_projects": {"auth_token", "ghp_secret", uint(proj.ID)},
		"teams":        {"slack_webhook_url", "https://hooks.slack.com/services/T/B/X", team.ID},
		"settings":     {"smtp_pass", "smtp-secret", 1},
	} {
		raw := rawValue(t, table, tc.column, tc.id)
		assert.True(t, strings.HasPrefix(raw, SealedPrefix), "%s.%s must be sealed, got %q", table, tc.column, raw)
		assert.NotContains(t, raw, tc.plain, "%s.%s leaks plaintext", table, tc.column)
	}

	var gotReg Registry
	require.NoError(t, GormDB.First(&gotReg, reg.ID).Error)
	assert.Equal(t, "hunter2", gotReg.Password)
	var gotSettings Setting
	require.NoError(t, GormDB.First(&gotSettings, 1).Error)
	assert.Equal(t, "smtp-secret", gotSettings.SmtpPass)
	assert.Equal(t, "cloud-secret", gotSettings.BackupAuth2)

	assert.True(t, cipher.aads["registries.password"])
	assert.True(t, cipher.aads["settings.smtp_pass"])
	assert.True(t, cipher.aads["teams.slack_webhook_url"])
}

func TestVaultSerializer_EmptyStaysEmptyAndLegacyPlaintextIsReadable(t *testing.T) {
	useFakeCipher(t)
	reg := Registry{Name: "r1", URL: "registry.example"}
	require.NoError(t, GormDB.Create(&reg).Error)
	assert.Equal(t, "", rawValue(t, "registries", "password", reg.ID), "an empty secret must not become a ciphertext")

	require.NoError(t, GormDB.Exec("UPDATE registries SET password = ? WHERE id = ?", "legacy-plaintext", reg.ID).Error)
	var got Registry
	require.NoError(t, GormDB.First(&got, reg.ID).Error)
	assert.Equal(t, "legacy-plaintext", got.Password)

	require.NoError(t, GormDB.Exec("UPDATE registries SET password = NULL WHERE id = ?", reg.ID).Error)
	require.NoError(t, GormDB.First(&got, reg.ID).Error)
	assert.Equal(t, "", got.Password)
}

func TestVaultSerializer_MapUpdatesAreSealedWithoutMutatingTheCallersMap(t *testing.T) {
	useFakeCipher(t)
	team := Team{Name: "t1"}
	require.NoError(t, GormDB.Create(&team).Error)

	updates := map[string]interface{}{"slack_webhook_url": "https://hooks.slack.com/a", "ms_teams_webhook_url": "https://teams.example/b", "description": "plain text"}
	require.NoError(t, GormDB.Model(&Team{}).Where("id = ?", team.ID).Updates(updates).Error)
	assert.Equal(t, "https://hooks.slack.com/a", updates["slack_webhook_url"], "the caller's map must keep the plaintext")

	assert.True(t, strings.HasPrefix(rawValue(t, "teams", "slack_webhook_url", team.ID), SealedPrefix))
	assert.True(t, strings.HasPrefix(rawValue(t, "teams", "ms_teams_webhook_url", team.ID), SealedPrefix), "the Go field name and column name differ for MSTeamsWebhookUrl")
	assert.Equal(t, "plain text", rawValue(t, "teams", "description", team.ID), "non-secret columns are untouched")

	reg := Registry{Name: "r1", URL: "u"}
	require.NoError(t, GormDB.Create(&reg).Error)
	require.NoError(t, GormDB.Model(&Registry{}).Where("id = ?", reg.ID).Update("password", "single-column").Error)
	assert.True(t, strings.HasPrefix(rawValue(t, "registries", "password", reg.ID), SealedPrefix))

	var got Team
	require.NoError(t, GormDB.First(&got, team.ID).Error)
	assert.Equal(t, "https://hooks.slack.com/a", got.SlackWebhookUrl)
	assert.Equal(t, "https://teams.example/b", got.MSTeamsWebhookUrl)
}

func TestVaultSerializer_BlankMapValuesStayBlank(t *testing.T) {
	useFakeCipher(t)
	team := Team{Name: "t1", SlackWebhookUrl: "https://hooks.slack.com/a"}
	require.NoError(t, GormDB.Create(&team).Error)
	require.NoError(t, GormDB.Model(&Team{}).Where("id = ?", team.ID).Updates(map[string]interface{}{"slack_webhook_url": ""}).Error)
	assert.Equal(t, "", rawValue(t, "teams", "slack_webhook_url", team.ID))
}

func TestVaultSerializer_AValueMovedToAnotherColumnIsRejected(t *testing.T) {
	useFakeCipher(t)
	reg := Registry{Name: "r1", URL: "u", Password: "pw"}
	require.NoError(t, GormDB.Create(&reg).Error)
	sealed := rawValue(t, "registries", "password", reg.ID)
	require.NoError(t, GormDB.Exec("UPDATE registries SET username = ? WHERE id = ?", "x", reg.ID).Error)

	team := Team{Name: "t1"}
	require.NoError(t, GormDB.Create(&team).Error)
	require.NoError(t, GormDB.Exec("UPDATE teams SET slack_webhook_url = ? WHERE id = ?", sealed, team.ID).Error)

	var got Team
	err := GormDB.First(&got, team.ID).Error
	require.Error(t, err)
	assert.Contains(t, err.Error(), "teams.slack_webhook_url")
	assert.NotContains(t, err.Error(), "pw")
}

func TestVaultSerializer_WithoutACipherValuesPassThroughButSealedOnesAreRefused(t *testing.T) {
	require.NoError(t, InitDB(":memory:"))
	SetCipher(nil)
	reg := Registry{Name: "r1", URL: "u", Password: "plain"}
	require.NoError(t, GormDB.Create(&reg).Error)
	assert.Equal(t, "plain", rawValue(t, "registries", "password", reg.ID))

	require.NoError(t, GormDB.Exec("UPDATE registries SET password = ? WHERE id = ?", SealedPrefix+"k1:abc", reg.ID).Error)
	var got Registry
	err := GormDB.First(&got, reg.ID).Error
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not initialised")
}
