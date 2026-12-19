package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeComposeBinaries puts a "docker" that prints output and exits with
// dockerExit, and a "docker-compose" that records that it ran, on PATH. It
// returns the path of the file the legacy binary creates.
func fakeComposeBinaries(t *testing.T, dockerExit int, dockerOutput string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "out.txt"), []byte(dockerOutput), 0o600))
	marker := filepath.Join(dir, "legacy-ran.txt")

	dockerName, dockerScript := "docker", "#!/bin/sh\ncat \"$(dirname \"$0\")/out.txt\"\nexit "+strconv.Itoa(dockerExit)+"\n"
	legacyName, legacyScript := "docker-compose", "#!/bin/sh\necho ran > \"$(dirname \"$0\")/legacy-ran.txt\"\necho legacy-ok\n"
	if runtime.GOOS == "windows" {
		dockerName, dockerScript = "docker.cmd", "@echo off\r\ntype \"%~dp0out.txt\"\r\nexit /b "+strconv.Itoa(dockerExit)+"\r\n"
		legacyName, legacyScript = "docker-compose.cmd", "@echo off\r\necho ran> \"%~dp0legacy-ran.txt\"\r\necho legacy-ok\r\n"
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, dockerName), []byte(dockerScript), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, legacyName), []byte(legacyScript), 0o755))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return marker
}

func TestComposeEnvironment_ExcludesServerSecrets(t *testing.T) {
	t.Setenv("SECRET_KEY", "jwt-signing-key")
	t.Setenv("HUB_TOKEN", "hub-secret")
	t.Setenv("DOCKER_HOST", "tcp://docker.example:2375")
	t.Setenv("COMPOSE_PROFILES", "web")

	env := strings.Join(composeEnvironment(), "\n")
	assert.NotContains(t, env, "jwt-signing-key", "compose interpolates ${VAR} from its environment")
	assert.NotContains(t, env, "hub-secret")
	assert.Contains(t, env, "DOCKER_HOST=tcp://docker.example:2375")
	assert.Contains(t, env, "COMPOSE_PROFILES=web")
	assert.Contains(t, strings.ToUpper(env), "PATH=")
}

func TestRunComposeCLI_FallsBackOnlyWhenThePluginIsMissing(t *testing.T) {
	t.Run("a failed compose run is not repeated with another binary", func(t *testing.T) {
		marker := fakeComposeBinaries(t, 1, "Error response from daemon: port is already allocated\n")
		out, err := runComposeCLI(t.Context(), t.TempDir(), "up", "-d")
		require.Error(t, err)
		assert.Contains(t, string(out), "port is already allocated")
		assert.NoFileExists(t, marker)
	})

	t.Run("a missing compose plugin uses the legacy binary", func(t *testing.T) {
		marker := fakeComposeBinaries(t, 1, "docker: 'compose' is not a docker command.\n")
		out, err := runComposeCLI(t.Context(), t.TempDir(), "up", "-d")
		require.NoError(t, err)
		assert.Contains(t, string(out), "legacy-ok")
		assert.FileExists(t, marker)
	})
}

func TestRunComposeCommand_RemovesTheEnvFileAndKeepsFilesPrivate(t *testing.T) {
	fakeDockerOnPath(t, 0, "done\n")
	const project = "lhtest-envcleanup"
	dir := filepath.Join(os.TempDir(), "lighthouse-stacks", project)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	out, err := runComposeCommand(project, "services: {}\n", "DB_PASSWORD=hunter2\n", "up", "-d")
	require.NoError(t, err)
	assert.Contains(t, string(out), "done")
	assert.NoFileExists(t, filepath.Join(dir, ".env"), "credentials must not stay on disk after the run")
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(filepath.Join(dir, "docker-compose.yml"))
		require.NoError(t, statErr)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}

	_, err = runComposeCommand("../escape", "services: {}\n", "", "up")
	assert.Error(t, err, "a project name can never leave the workspace")
}

func TestStackHandlers_RejectEmptyOrOversizedContent(t *testing.T) {
	revisionTestEnv(t)
	stack := createStackAs(t, mcpAdmin, "limits", "services: {}\n", "")

	assert.Equal(t, http.StatusBadRequest, saveStackAs(t, mcpAdmin, stack.ID, " \n", "", ""), "an empty compose file would wipe the stack")
	assert.Equal(t, http.StatusRequestEntityTooLarge, saveStackAs(t, mcpAdmin, stack.ID, "services: {}\n", strings.Repeat("A", maxStackContentBytes+1), ""))

	var stored db.Stack
	require.NoError(t, db.GormDB.First(&stored, stack.ID).Error)
	assert.Equal(t, "services: {}\n", stored.ComposeContent, "a refused save changes nothing")
}

func TestDeleteStack_DownFailureKeepsTheStack(t *testing.T) {
	revisionTestEnv(t)
	stack := createStackAs(t, mcpAdmin, "keepme", "services: {}\n", "")
	fakeDockerOnPath(t, 1, "Error response from daemon: boom\n")

	code, body := safetyREST(t, handleDELETEStack(nil), http.MethodDelete, "/stacks/x?down=true", "", jwtClaimsFor(t, mcpAdmin),
		map[string]string{"id": fmt.Sprint(stack.ID)})
	require.Equal(t, http.StatusInternalServerError, code, string(body))
	assert.Contains(t, string(body), "boom")

	var n int64
	db.GormDB.Model(&db.Stack{}).Where("id = ?", stack.ID).Count(&n)
	assert.Equal(t, int64(1), n, "containers are still running, so the definition must not disappear")
}
