package main

import (
	"strings"

	"lighthouse/db"
)

// legacyMask is what clients written before the vault echoed back for a stored
// secret. It is still understood as "unchanged" so an old client or script
// cannot overwrite a credential with eight asterisks.
const legacyMask = "********"

// vaultSecretInput is one secret field of a settings-style PUT.
type vaultSecretInput struct {
	Value string
	Clear bool
}

// vaultSecretChange resolves a submitted secret: an explicit clear removes the
// stored value, a blank (or the legacy mask) keeps it, anything else replaces
// it. changed is false when the stored value must not be touched.
func vaultSecretChange(in vaultSecretInput) (value string, changed bool) {
	switch {
	case in.Clear:
		return "", true
	case strings.TrimSpace(in.Value) == "" || in.Value == legacyMask:
		return "", false
	}
	return in.Value, true
}

// vaultSecretUpdates returns the column updates for the secret fields that
// actually change, keyed by column name.
func vaultSecretUpdates(inputs map[string]vaultSecretInput) map[string]interface{} {
	updates := map[string]interface{}{}
	for column, in := range inputs {
		if value, changed := vaultSecretChange(in); changed {
			updates[column] = value
		}
	}
	return updates
}

// vaultSettingsHasFlags reports, for every secret in the global settings,
// whether one is stored. Responses carry these flags instead of the secrets.
func vaultSettingsHasFlags(s db.Setting) map[string]interface{} {
	return map[string]interface{}{
		"has_smtp_pass":            s.SmtpPass != "",
		"has_google_client_secret": s.GoogleClientSecret != "",
		"has_slack_webhook_url":    s.SlackWebhookUrl != "",
		"has_msteams_webhook_url":  s.MSTeamsWebhookUrl != "",
		"has_gchat_webhook_url":    s.GChatWebhookUrl != "",
		"has_generic_webhook_url":  s.GenericWebhookUrl != "",
		"has_backup_auth1":         s.BackupAuth1 != "",
		"has_backup_auth2":         s.BackupAuth2 != "",
		"has_archival_auth1":       s.ArchivalAuth1 != "",
		"has_archival_auth2":       s.ArchivalAuth2 != "",
	}
}

// vaultTeamHasFlags is vaultSettingsHasFlags for a team's four webhook URLs.
func vaultTeamHasFlags(t db.Team) map[string]interface{} {
	return map[string]interface{}{
		"has_slack_webhook_url":   t.SlackWebhookUrl != "",
		"has_msteams_webhook_url": t.MSTeamsWebhookUrl != "",
		"has_gchat_webhook_url":   t.GChatWebhookUrl != "",
		"has_generic_webhook_url": t.GenericWebhookUrl != "",
	}
}
