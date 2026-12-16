package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
	"lighthouse/vault"
)

// cliVaultEnv points the CLI at a throwaway database and clears every key
// source, so a developer's real environment can never leak into a test.
func cliVaultEnv(t *testing.T) (dbPath, keyFile string) {
	t.Helper()
	dir := t.TempDir()
	dbPath = filepath.Join(dir, "lighthouse.db")
	t.Setenv("DB_PATH", dbPath)
	t.Setenv("LIGHTHOUSE_MASTER_KEY", "")
	t.Setenv("LIGHTHOUSE_MASTER_KEY_PREVIOUS", "")
	t.Setenv("MASTER_KEY_FILE", "")
	vault.Activate(nil)
	t.Cleanup(func() { vault.Activate(nil) })
	return dbPath, filepath.Join(dir, "master.key")
}

// seedRegistry writes a plaintext registry password into the database file,
// the way a deployment from before the vault would hold it.
func seedRegistry(t *testing.T, dbPath string) {
	t.Helper()
	require.NoError(t, db.InitDB(dbPath))
	require.NoError(t, db.GormDB.Create(&db.Registry{Name: "ghcr", URL: "ghcr.io", Username: "bot", Password: "registry-secret-pw"}).Error)
	require.NoError(t, db.DB.Close())
}

func rawRegistryPassword(t *testing.T, dbPath string) string {
	t.Helper()
	require.NoError(t, db.InitDB(dbPath))
	defer db.DB.Close()
	var raw string
	require.NoError(t, db.GormDB.Raw("SELECT password FROM registries").Row().Scan(&raw))
	return raw
}

func runSecrets(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	stderr = captureStderr(func() {
		stdout = captureOutput(func() { err = runSecretsCLI(args) })
	})
	return stdout, stderr, err
}

func TestSecretsCLI_StatusWithoutAKeyReportsPlaintext(t *testing.T) {
	dbPath, keyFile := cliVaultEnv(t)
	seedRegistry(t, dbPath)

	out, _, err := runSecrets(t, "status")
	require.NoError(t, err)
	assert.Contains(t, out, "none found")
	assert.Contains(t, out, "plaintext values   1")
	assert.NotContains(t, out, "registry-secret-pw")
	_, statErr := os.Stat(keyFile)
	assert.True(t, os.IsNotExist(statErr), "status must never create a key")
}

func TestSecretsCLI_MigrateEncryptsExistingSecretsAndIsIdempotent(t *testing.T) {
	dbPath, keyFile := cliVaultEnv(t)
	seedRegistry(t, dbPath)
	require.Equal(t, "registry-secret-pw", rawRegistryPassword(t, dbPath))

	out, _, err := runSecrets(t, "migrate")
	require.NoError(t, err)
	assert.Contains(t, out, "Created a master key at "+keyFile)
	assert.Contains(t, out, "Encrypted 1 plaintext value(s)")
	assert.NotContains(t, out, "registry-secret-pw")

	sealed := rawRegistryPassword(t, dbPath)
	assert.True(t, vault.IsSealed(sealed))
	assert.NotContains(t, sealed, "registry-secret-pw")

	out, _, err = runSecrets(t, "migrate")
	require.NoError(t, err)
	assert.NotContains(t, out, "Created a master key")
	assert.Contains(t, out, "Encrypted 0 plaintext value(s)")
	assert.Equal(t, sealed, rawRegistryPassword(t, dbPath), "a second run leaves the ciphertext alone")

	keys, err := vault.ReadKeyFile(keyFile)
	require.NoError(t, err)
	out, _, err = runSecrets(t, "status")
	require.NoError(t, err)
	assert.Contains(t, out, "key id "+vault.KeyID(keys[0]))
	assert.Contains(t, out, "encrypted values   1")
	assert.Contains(t, out, "plaintext values   0")
	assert.NotContains(t, out, vault.EncodeKey(keys[0]), "status never prints the key")
}

func TestSecretsCLI_ExportKeyPrintsTheKeyToStdoutOnly(t *testing.T) {
	dbPath, keyFile := cliVaultEnv(t)
	seedRegistry(t, dbPath)
	_, _, err := runSecrets(t, "export-key")
	require.Error(t, err, "nothing to export before a key exists")

	_, _, err = runSecrets(t, "migrate")
	require.NoError(t, err)
	keys, err := vault.ReadKeyFile(keyFile)
	require.NoError(t, err)

	out, errOut, err := runSecrets(t, "export-key")
	require.NoError(t, err)
	assert.Equal(t, vault.EncodeKey(keys[0])+"\n", out)
	assert.NotContains(t, errOut, vault.EncodeKey(keys[0]), "the warning on stderr must not repeat the key")
	assert.Contains(t, errOut, vault.KeyID(keys[0]))
}

func TestSecretsCLI_RotateReencryptsAndKeepsTheOldKeyReadable(t *testing.T) {
	dbPath, keyFile := cliVaultEnv(t)
	seedRegistry(t, dbPath)
	_, _, err := runSecrets(t, "migrate")
	require.NoError(t, err)
	oldKeys, err := vault.ReadKeyFile(keyFile)
	require.NoError(t, err)
	before := rawRegistryPassword(t, dbPath)

	newKeyFile := filepath.Join(filepath.Dir(dbPath), "next.key")
	out, _, err := runSecrets(t, "rotate", "--new-key-file", newKeyFile)
	require.NoError(t, err)
	assert.Contains(t, out, "Generated a new master key")
	assert.Contains(t, out, "Re-encrypted 1 value(s)")

	newKeys, err := vault.ReadKeyFile(newKeyFile)
	require.NoError(t, err)
	ring, err := vault.ReadKeyFile(keyFile)
	require.NoError(t, err)
	assert.Equal(t, [][]byte{newKeys[0], oldKeys[0]}, ring, "the key file lists the new key first and keeps the old one")

	after := rawRegistryPassword(t, dbPath)
	assert.NotEqual(t, before, after)
	id, ok := vault.SealedKeyID(after)
	require.True(t, ok)
	assert.Equal(t, vault.KeyID(newKeys[0]), id)

	// The value still opens, with the rotated ring and with the new key alone.
	for _, keys := range [][][]byte{ring, {newKeys[0]}} {
		v, err := vault.New(keys...)
		require.NoError(t, err)
		plain, err := v.Open(after, "registries.password")
		require.NoError(t, err)
		assert.Equal(t, "registry-secret-pw", plain)
	}

	out, _, err = runSecrets(t, "status")
	require.NoError(t, err)
	assert.Contains(t, out, vault.KeyID(newKeys[0])+" (current)")

	// Running it again is the resume path: nothing is left to re-encrypt.
	out, _, err = runSecrets(t, "rotate", "--new-key-file", newKeyFile)
	require.NoError(t, err)
	assert.Contains(t, out, "Re-encrypted 0 value(s)")
	again, err := vault.ReadKeyFile(keyFile)
	require.NoError(t, err)
	assert.Equal(t, ring, again, "the key file is not rewritten a second time")

	// An old key is not a new key.
	oldFile := filepath.Join(filepath.Dir(dbPath), "old.key")
	require.NoError(t, os.WriteFile(oldFile, []byte(vault.EncodeKey(oldKeys[0])+"\n"), 0o600))
	_, _, err = runSecrets(t, "rotate", "--new-key-file", oldFile)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "older key")
}

func TestSecretsCLI_RotateResumesAfterAnInterruptedRun(t *testing.T) {
	dbPath, keyFile := cliVaultEnv(t)
	seedRegistry(t, dbPath)
	_, _, err := runSecrets(t, "migrate")
	require.NoError(t, err)
	oldKeys, _ := vault.ReadKeyFile(keyFile)

	// The state a crash leaves right after the first step of a rotation: the key
	// file already lists the new key first, but no value was re-encrypted yet.
	newKey, err := vault.GenerateKey()
	require.NoError(t, err)
	require.NoError(t, vault.WriteKeyFile(keyFile, [][]byte{newKey, oldKeys[0]}))
	oldID, _ := vault.SealedKeyID(rawRegistryPassword(t, dbPath))
	require.Equal(t, vault.KeyID(oldKeys[0]), oldID)

	out, _, err := runSecrets(t, "status")
	require.NoError(t, err, "the rewritten ring still opens everything: %s", out)

	newKeyFile := filepath.Join(t.TempDir(), "new.key")
	require.NoError(t, os.WriteFile(newKeyFile, []byte(vault.EncodeKey(newKey)+"\n"), 0o600))
	out, _, err = runSecrets(t, "rotate", "--new-key-file", newKeyFile)
	require.NoError(t, err)
	assert.Contains(t, out, "Re-encrypted 1 value(s)")
	id, _ := vault.SealedKeyID(rawRegistryPassword(t, dbPath))
	assert.Equal(t, vault.KeyID(newKey), id)
	ring, _ := vault.ReadKeyFile(keyFile)
	assert.Equal(t, [][]byte{newKey, oldKeys[0]}, ring)
}

func TestSecretsCLI_RotateReportsWhenTheKeyComesFromTheEnvironment(t *testing.T) {
	dbPath, _ := cliVaultEnv(t)
	seedRegistry(t, dbPath)
	oldKey, err := vault.GenerateKey()
	require.NoError(t, err)
	t.Setenv("LIGHTHOUSE_MASTER_KEY", vault.EncodeKey(oldKey))
	_, _, err = runSecrets(t, "migrate")
	require.NoError(t, err)

	newKeyFile := filepath.Join(t.TempDir(), "new.key")
	out, _, err := runSecrets(t, "rotate", "--new-key-file", newKeyFile)
	require.NoError(t, err)
	assert.Contains(t, out, "LIGHTHOUSE_MASTER_KEY_PREVIOUS")
	newKeys, _ := vault.ReadKeyFile(newKeyFile)
	id, _ := vault.SealedKeyID(rawRegistryPassword(t, dbPath))
	assert.Equal(t, vault.KeyID(newKeys[0]), id)

	// After the operator switches the environment over, everything opens.
	t.Setenv("LIGHTHOUSE_MASTER_KEY", vault.EncodeKey(newKeys[0]))
	t.Setenv("LIGHTHOUSE_MASTER_KEY_PREVIOUS", vault.EncodeKey(oldKey))
	_, _, err = runSecrets(t, "status")
	require.NoError(t, err)
}

func TestSecretsCLI_RefusesToStartFromAnUnreadableDatabase(t *testing.T) {
	dbPath, keyFile := cliVaultEnv(t)
	seedRegistry(t, dbPath)
	_, _, err := runSecrets(t, "migrate")
	require.NoError(t, err)
	require.NoError(t, os.Remove(keyFile))

	out, _, err := runSecrets(t, "status")
	require.Error(t, err, "encrypted data without a key is an error, not a clean bill of health")
	assert.Contains(t, out, "none found")

	_, _, err = runSecrets(t, "migrate")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "will not generate a new key")
	_, statErr := os.Stat(keyFile)
	assert.True(t, os.IsNotExist(statErr), "no replacement key is created over encrypted data")
}

func TestSecretsCLI_UsageAndHostileArguments(t *testing.T) {
	cliVaultEnv(t)
	_, _, err := runSecrets(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "usage: lighthouse secrets")
	_, _, err = runSecrets(t, "bogus")
	require.Error(t, err)
	_, _, err = runSecrets(t, "rotate")
	require.Error(t, err, "rotate needs --new-key-file")
	_, _, err = runSecrets(t, "rotate", "--new-key-file", "")
	require.Error(t, err)
	_, _, err = runSecrets(t, "status", "--bogus")
	require.Error(t, err)

	t.Setenv("DB_PATH", ":memory:")
	_, _, err = runSecrets(t, "status")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "in-memory")

	out, _, err := runSecrets(t, "help")
	require.NoError(t, err)
	assert.Contains(t, out, "rotate --new-key-file")
}

func TestDispatchCLI_SecretsCommand(t *testing.T) {
	cliVaultEnv(t)
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"lighthouse", "secrets", "status"}, 0},
		{[]string{"lighthouse", "secrets", "nonsense"}, 1},
		{[]string{"lighthouse", "secrets"}, 1},
	} {
		var exit bool
		var code int
		captureStderr(func() {
			captureOutput(func() { exit, code = dispatchCLI(tc.args) })
		})
		assert.True(t, exit, "%v", tc.args)
		assert.Equal(t, tc.code, code, "%v", tc.args)
	}

	out := captureOutput(func() { printCLIHelp([]string{"secrets"}) })
	assert.True(t, strings.Contains(out, "LIGHTHOUSE_MASTER_KEY"))
}
