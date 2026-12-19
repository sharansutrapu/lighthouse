package vault

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad_PrefersTheEnvironmentKeyAndKeepsPreviousOnesReadable(t *testing.T) {
	cur, prev1, prev2 := testKey(t), testKey(t), testKey(t)
	ring, err := Sources{
		EnvKey:      EncodeKey(cur),
		EnvPrevious: EncodeKey(prev1) + ", " + EncodeKey(prev2),
	}.Load()
	require.NoError(t, err)
	assert.Equal(t, "environment", ring.Source)
	assert.Equal(t, [][]byte{cur, prev1, prev2}, ring.Keys)
	assert.Empty(t, ring.File)
}

func TestLoad_RejectsAMalformedEnvironmentKeyInsteadOfFallingBack(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "master.key")
	_, err := CreateKeyFile(good)
	require.NoError(t, err)

	_, err = Sources{EnvKey: "definitely-not-a-key", Default: good}.Load()
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNoKey)
	assert.Contains(t, err.Error(), "LIGHTHOUSE_MASTER_KEY")
	assert.NotContains(t, err.Error(), "definitely-not-a-key")

	_, err = Sources{EnvKey: EncodeKey(testKey(t)), EnvPrevious: "garbage"}.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "LIGHTHOUSE_MASTER_KEY_PREVIOUS")
}

func TestLoad_ReadsAKeyRingFileCurrentKeyFirst(t *testing.T) {
	k1, k2 := testKey(t), testKey(t)
	path := filepath.Join(t.TempDir(), "ring.key")
	require.NoError(t, WriteKeyFile(path, [][]byte{k2, k1}))

	for name, src := range map[string]Sources{
		"explicit file": {File: path},
		"default file":  {Default: path},
	} {
		ring, err := src.Load()
		require.NoError(t, err, name)
		assert.Equal(t, [][]byte{k2, k1}, ring.Keys, name)
		assert.Equal(t, path, ring.File)
	}
	ring, _ := Sources{File: path}.Load()
	assert.Equal(t, "MASTER_KEY_FILE", ring.Source)
	ring, _ = Sources{Default: path}.Load()
	assert.Equal(t, "generated key file", ring.Source)
}

func TestLoad_NoKeyAnywhere(t *testing.T) {
	_, err := Sources{Default: filepath.Join(t.TempDir(), "absent.key")}.Load()
	assert.ErrorIs(t, err, ErrNoKey)
	_, err = Sources{}.Load()
	assert.ErrorIs(t, err, ErrNoKey)
}

func TestLoad_ACorruptKeyFileIsAnErrorAndIsNeverOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "master.key")
	require.NoError(t, os.WriteFile(path, []byte("this is not a key\n"), 0o600))

	_, err := Sources{Default: path}.Load()
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNoKey, "a corrupt file must not look like a missing one")

	_, err = CreateKeyFile(path)
	require.Error(t, err, "CreateKeyFile must not replace a file it cannot read")
	data, _ := os.ReadFile(path)
	assert.Equal(t, "this is not a key\n", string(data), "the corrupt file is left exactly as it was")

	empty := filepath.Join(t.TempDir(), "empty.key")
	require.NoError(t, os.WriteFile(empty, []byte("# only a comment\n\n"), 0o600))
	_, err = Sources{File: empty}.Load()
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNoKey)
}

func TestLoad_AGeneratedFileThatIsDamagedDoesNotBlockAnEnvironmentKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "master.key")
	require.NoError(t, os.WriteFile(path, []byte("garbage"), 0o600))
	key := testKey(t)
	ring, err := Sources{EnvKey: EncodeKey(key), Default: path}.Load()
	require.NoError(t, err)
	assert.Equal(t, [][]byte{key}, ring.Keys)

	_, err = Sources{EnvKey: EncodeKey(key), File: path}.Load()
	assert.Error(t, err, "but an explicitly configured MASTER_KEY_FILE must be valid")
}

func TestCreateKeyFile_WritesAPrivateFileAndNeverReplacesAnExistingOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "dir", "master.key")
	key, err := CreateKeyFile(path)
	require.NoError(t, err)
	assert.Len(t, key, KeySize)

	if runtime.GOOS != "windows" {
		st, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	}
	keys, err := ReadKeyFile(path)
	require.NoError(t, err)
	assert.Equal(t, [][]byte{key}, keys)

	again, err := CreateKeyFile(path)
	require.NoError(t, err)
	assert.Equal(t, key, again, "a second call returns the existing key")
}

func TestWriteKeyFile_ReplacesAtomicallyAndKeepsOrder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "master.key")
	k1, k2, k3 := testKey(t), testKey(t), testKey(t)
	require.NoError(t, WriteKeyFile(path, [][]byte{k1}))
	require.NoError(t, WriteKeyFile(path, [][]byte{k2, k1, k3}))

	keys, err := ReadKeyFile(path)
	require.NoError(t, err)
	assert.Equal(t, [][]byte{k2, k1, k3}, keys)
	entries, _ := os.ReadDir(dir)
	assert.Len(t, entries, 1, "no temporary file is left behind")

	assert.Error(t, WriteKeyFile(path, nil), "an empty ring would destroy the keys")
	keys, _ = ReadKeyFile(path)
	assert.Len(t, keys, 3)
}

func TestLoad_WarnsOnceAboutAKeyFileOtherUsersCanRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
	path := filepath.Join(t.TempDir(), "master.key")
	require.NoError(t, WriteKeyFile(path, [][]byte{testKey(t)}))
	require.NoError(t, os.Chmod(path, 0o644))

	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	for i := 0; i < 2; i++ {
		_, err := Sources{File: path}.Load()
		require.NoError(t, err)
	}
	assert.Equal(t, 1, strings.Count(logged.String(), "accessible to other users"))
}
