package vault

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

func TestInit_GeneratesAKeyFileOnFirstStartAndReusesItAfterwards(t *testing.T) {
	g := openTestDB(t)
	keyFile := filepath.Join(t.TempDir(), "data", "master.key")
	src := Sources{Default: keyFile}

	v, report, err := Init(context.Background(), g, src, InitOptions{})
	require.NoError(t, err)
	assert.True(t, report.Enabled)
	assert.True(t, report.KeyCreated)
	assert.Equal(t, keyFile, report.KeyFile)
	assert.Equal(t, "generated key file", report.Source)
	assert.Equal(t, v.KeyID(), report.KeyID)
	_, statErr := os.Stat(keyFile)
	require.NoError(t, statErr)

	Activate(v)
	require.NoError(t, g.Create(&db.Registry{Name: "r", URL: "u", Password: "pw"}).Error)

	again, report2, err := Init(context.Background(), g, src, InitOptions{})
	require.NoError(t, err)
	assert.False(t, report2.KeyCreated)
	assert.Equal(t, v.KeyID(), again.KeyID(), "a restart keeps the key")
	var reg db.Registry
	Activate(again)
	require.NoError(t, g.First(&reg).Error)
	assert.Equal(t, "pw", reg.Password)
}

func TestInit_RefusesToGenerateAKeyWhenEncryptedDataExists(t *testing.T) {
	g := openTestDB(t)
	old := testVault(t)
	require.NoError(t, g.Exec("INSERT INTO registries (name, url, password) VALUES ('r', 'u', ?)", mustSeal(t, old, "pw", "registries.password")).Error)

	keyFile := filepath.Join(t.TempDir(), "master.key")
	v, report, err := Init(context.Background(), g, Sources{Default: keyFile}, InitOptions{})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKeyUnavailable)
	assert.Nil(t, v)
	assert.Nil(t, report)
	assert.Contains(t, err.Error(), "1 encrypted values")
	assert.Contains(t, err.Error(), keyFile)
	_, statErr := os.Stat(keyFile)
	assert.True(t, os.IsNotExist(statErr), "no replacement key may be written")
}

func TestInit_RefusesWhenTheKeyRingLacksAKeyTheDataUses(t *testing.T) {
	g := openTestDB(t)
	old, wrong := testVault(t), testKey(t)
	stored := mustSeal(t, old, "pw", "registries.password")
	require.NoError(t, g.Exec("INSERT INTO registries (name, url, password) VALUES ('r', 'u', ?)", stored).Error)

	_, _, err := Init(context.Background(), g, Sources{EnvKey: EncodeKey(wrong)}, InitOptions{})
	require.ErrorIs(t, err, ErrKeyUnavailable)
	assert.Contains(t, err.Error(), old.KeyID())
	assert.Contains(t, err.Error(), KeyID(wrong))

	var after string
	require.NoError(t, g.Raw("SELECT password FROM registries").Row().Scan(&after))
	assert.Equal(t, stored, after, "nothing is rewritten when the key is wrong")

	// With the old key available as a previous key everything starts.
	v, _, err := Init(context.Background(), g, Sources{EnvKey: EncodeKey(wrong), EnvPrevious: EncodeKey(old.Keys()[0])}, InitOptions{})
	require.NoError(t, err)
	got, err := v.Open(stored, "registries.password")
	require.NoError(t, err)
	assert.Equal(t, "pw", got)
}

func TestInit_NeverOverwritesACorruptKeyFile(t *testing.T) {
	g := openTestDB(t)
	keyFile := filepath.Join(t.TempDir(), "master.key")
	require.NoError(t, os.WriteFile(keyFile, []byte("corrupt"), 0o600))

	_, _, err := Init(context.Background(), g, Sources{Default: keyFile}, InitOptions{})
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNoKey)
	data, _ := os.ReadFile(keyFile)
	assert.Equal(t, "corrupt", string(data))
}

func TestInit_EncryptsLegacyPlaintextAtStartAndLeavesTheRestAlone(t *testing.T) {
	g := openTestDB(t)
	seedSecrets(t, g)
	cols := db.ProtectedColumns()

	v, report, err := Init(context.Background(), g, Sources{EnvKey: EncodeKey(testKey(t))}, InitOptions{})
	require.NoError(t, err)
	assert.Equal(t, 17, report.Migrated.Sealed)
	assert.Equal(t, 17, report.Status.Sealed)
	assert.Zero(t, report.Status.Plain)
	assert.Equal(t, "environment", v.Source())
	for _, col := range cols {
		for _, raw := range rawColumn(t, g, col) {
			assert.NotContains(t, raw, "PLAINTEXT-SECRET", col.AAD())
		}
	}

	_, report2, err := Init(context.Background(), g, Sources{EnvKey: EncodeKey(v.Keys()[0])}, InitOptions{})
	require.NoError(t, err)
	assert.Zero(t, report2.Migrated.Sealed, "the next start has nothing left to migrate")
}

func TestInit_WithoutAPlaceToKeepAKeyTheVaultStaysOffInsteadOfLosingData(t *testing.T) {
	g := openTestDB(t)
	require.NoError(t, g.Create(&db.Registry{Name: "r", URL: "u", Password: "pw"}).Error)

	v, report, err := Init(context.Background(), g, Sources{}, InitOptions{})
	require.NoError(t, err)
	assert.Nil(t, v)
	assert.False(t, report.Enabled)

	var stored string
	require.NoError(t, g.Raw("SELECT password FROM registries").Row().Scan(&stored))
	assert.Equal(t, "pw", stored)
}

func TestInit_AnInMemoryDatabaseMayUseAThrowawayKey(t *testing.T) {
	g := openTestDB(t)
	v, report, err := Init(context.Background(), g, Sources{}, InitOptions{Ephemeral: true})
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.True(t, report.Enabled)
	assert.Equal(t, "in-memory (ephemeral)", report.Source)
}

func TestActivate_InstallsTheCipherForDatabaseColumns(t *testing.T) {
	g := openTestDB(t)
	assert.Nil(t, Active())
	v := testVault(t)
	Activate(v)
	assert.Same(t, v, Active())

	require.NoError(t, g.Create(&db.Registry{Name: "r", URL: "u", Password: "pw"}).Error)
	var stored string
	require.NoError(t, g.Raw("SELECT password FROM registries").Row().Scan(&stored))
	assert.True(t, IsSealed(stored))

	Activate(nil)
	assert.Nil(t, Active())
	require.NoError(t, g.Create(&db.Registry{Name: "r2", URL: "u", Password: "pw2"}).Error)
	require.NoError(t, g.Raw("SELECT password FROM registries WHERE name = 'r2'").Row().Scan(&stored))
	assert.Equal(t, "pw2", stored)
}
