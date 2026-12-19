package backup

import (
	"context"
	"os"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func resetSchedulerState() {
	schedMu.Lock()
	defer schedMu.Unlock()
	if scheduler != nil {
		scheduler.Stop()
	}
	scheduler = nil
	currentEntryID = 0
}

func TestReloadSchedule_SchedulesOnlyEnabledValidCron(t *testing.T) {
	for _, tc := range []struct {
		name      string
		enabled   bool
		cron      string
		scheduled bool
	}{
		{"valid cron", true, "0 3 * * *", true},
		{"disabled", false, "0 3 * * *", false},
		{"empty cron", true, "", false},
		{"six fields are not accepted", true, "* * * * * *", false},
		{"garbage", true, "not a cron", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, db.InitDB(":memory:"))
			require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).
				Updates(map[string]interface{}{"backup_enabled": tc.enabled, "backup_cron": tc.cron}).Error)
			resetSchedulerState()
			t.Cleanup(resetSchedulerState)

			InitScheduler()
			assert.Equal(t, tc.scheduled, currentEntryID != 0)

			// Reloading replaces the job instead of adding a second one.
			first := currentEntryID
			ReloadSchedule()
			if tc.scheduled {
				assert.NotEqual(t, first, currentEntryID)
				assert.Len(t, scheduler.Entries(), 1)
			} else {
				assert.Empty(t, scheduler.Entries())
			}
		})
	}
}

func TestRunBackup_FailsClearly(t *testing.T) {
	cwd := t.TempDir()
	prev, _ := os.Getwd()
	require.NoError(t, os.Chdir(cwd))
	t.Cleanup(func() { _ = os.Chdir(prev) })
	require.NoError(t, db.InitDB(":memory:"))

	err := RunBackup(db.Setting{BackupProvider: "unknown"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown backup provider")

	err = RunBackup(db.Setting{BackupProvider: "s3", BackupEndpoint: "!"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to initialize provider s3")

	prevSource := ConfigSource
	ConfigSource = func() Config { cfg := DefaultConfig(); cfg.LocalDir = t.TempDir(); return cfg }
	t.Cleanup(func() { ConfigSource = prevSource })
	err = RunBackup(db.Setting{BackupProvider: "local"})
	require.Error(t, err, "there is no database file to back up")
	assert.Contains(t, err.Error(), "not found")
}

func TestNewS3Provider_EndpointForms(t *testing.T) {
	for _, endpoint := range []string{
		"s3.amazonaws.com", "https://s3.amazonaws.com", "HTTPS://s3.amazonaws.com/", "http://localhost:9000", " minio.internal:9000 ",
	} {
		_, err := NewS3Provider(endpoint, "access", "secret", "us-east-1")
		assert.NoError(t, err, endpoint)
	}
	_, err := NewS3Provider("!", "access", "secret", "us-east-1")
	assert.Error(t, err)
}

func TestNewAzureProvider_ValidatesTheAccount(t *testing.T) {
	_, err := NewAzureProvider("mystorage01", "dGVzdGtleQ==")
	assert.NoError(t, err)

	for _, name := range []string{"", "ab", "UPPER", "evil.example.com/x?", "https://account.blob.core.windows.net/", strings.Repeat("a", 25)} {
		_, err := NewAzureProvider(name, "dGVzdGtleQ==")
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "account name")
	}
	_, err = NewAzureProvider("mystorage01", "invalid-base64-!@#$")
	assert.Error(t, err)
}

func TestNewGCSProvider_OnlyAcceptsServiceAccountKeys(t *testing.T) {
	_, err := NewGCSProvider(context.Background(), "invalid-json")
	assert.Error(t, err)
	_, err = NewGCSProvider(context.Background(), `{"type": "service_account"}`)
	assert.Error(t, err, "an incomplete key is rejected")
	_, err = NewGCSProvider(context.Background(), `{"type": "external_account", "audience": "x", "subject_token_type": "y", "token_url": "http://169.254.169.254/token", "credential_source": {"url": "http://169.254.169.254/"}}`)
	require.Error(t, err, "credential types that make the client fetch URLs are refused")
	assert.Contains(t, err.Error(), "service-account")
}

func TestUploads_FailOnAMissingFile(t *testing.T) {
	missing := "nonexistent_file"
	az := &AzureProvider{}
	assert.Error(t, az.Upload(context.Background(), "bucket", "obj", missing))
	gcs := &GCSProvider{}
	assert.Error(t, gcs.Upload(context.Background(), "bucket", "obj", missing))
}
