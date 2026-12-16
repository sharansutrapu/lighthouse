package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

// safetyREST calls a handler the way the router would: JSON body, path
// parameters and (optionally) the caller's claims. It returns the status code
// and raw body.
func safetyREST(t *testing.T, h echo.HandlerFunc, method, target, body string, claims *UserClaims, params map[string]string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	if len(params) > 0 {
		names := make([]string, 0, len(params))
		for k := range params {
			names = append(names, k)
		}
		sort.Strings(names)
		values := make([]string, len(names))
		for i, n := range names {
			values[i] = params[n]
		}
		c.SetParamNames(names...)
		c.SetParamValues(values...)
	}
	if claims != nil {
		mockClaimsContext(c, claims)
	}
	require.NoError(t, h(c))
	return rec.Code, rec.Body.Bytes()
}

// fakeDockerOnPath installs a stub "docker" executable that prints output and
// exits with exitCode, so the code paths that shell out to docker compose can
// be exercised without a Docker installation.
func fakeDockerOnPath(t *testing.T, exitCode int, output string) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "out.txt"), []byte(output), 0o600))

	name, script := "docker", "#!/bin/sh\ncat \"$(dirname \"$0\")/out.txt\"\nexit "+strconv.Itoa(exitCode)+"\n"
	if runtime.GOOS == "windows" {
		name, script = "docker.cmd", "@echo off\r\ntype \"%~dp0out.txt\"\r\nexit /b "+strconv.Itoa(exitCode)+"\r\n"
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}
