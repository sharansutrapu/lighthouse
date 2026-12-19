package main

import (
	"archive/tar"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/api/types/network"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseContainerPorts(t *testing.T) {
	exposed, bindings, err := parseContainerPorts([]string{"8080:80/tcp", "127.0.0.1:5353:53/udp", "[::1]:9000:9000", "3000", ""})
	require.NoError(t, err)

	tcp80, _ := network.ParsePort("80/tcp")
	udp53, _ := network.ParsePort("53/udp")
	tcp9000, _ := network.ParsePort("9000/tcp")
	tcp3000, _ := network.ParsePort("3000/tcp")

	assert.Len(t, exposed, 4)
	assert.Equal(t, []network.PortBinding{{HostPort: "8080"}}, bindings[tcp80])
	assert.Equal(t, []network.PortBinding{{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: "5353"}}, bindings[udp53], "a host IP must not be dropped")
	assert.Equal(t, netip.MustParseAddr("::1"), bindings[tcp9000][0].HostIP)
	assert.NotContains(t, bindings, tcp3000, "a bare container port is exposed but not published")

	for _, bad := range []string{"80:80:80:80", "abc:80", "8080:0", "8080:99999", "8080:80/icmp", "nope:8080:80", "[::1:80:80", "80/"} {
		_, _, err := parseContainerPorts([]string{bad})
		assert.Error(t, err, "%q must be rejected rather than silently dropped", bad)
	}
}

// archiveDocker serves one existing file with a non-default mode and owner and
// records the archive a client uploads over it.
type archiveDocker struct {
	putHeader  *tar.Header
	putCopyIDs string
}

func (a *archiveDocker) handler(t *testing.T, existingMode int64, existingUID, existingGID int) func(*http.Request) (*http.Response, error) {
	return func(req *http.Request) (*http.Response, error) {
		p := req.URL.Path
		switch {
		case strings.HasSuffix(p, "/json") && strings.Contains(p, "/containers/"):
			body, _ := json.Marshal(map[string]interface{}{
				"Id": "abc123def4567890", "Name": "/web",
				"State": map[string]interface{}{"Running": true}, "Config": map[string]interface{}{"Image": "nginx:alpine"},
			})
			return makeResponse(http.StatusOK, string(body)), nil
		case strings.HasSuffix(p, "/archive") && req.Method == http.MethodGet:
			var buf strings.Builder
			tw := tar.NewWriter(&buf)
			require.NoError(t, tw.WriteHeader(&tar.Header{Name: "run.sh", Mode: existingMode, Uid: existingUID, Gid: existingGID, Size: 3}))
			_, _ = tw.Write([]byte("old"))
			require.NoError(t, tw.Close())
			stat, _ := json.Marshal(map[string]interface{}{"name": "run.sh", "size": 3, "mode": existingMode, "mtime": "2026-01-01T00:00:00Z"})
			resp := makeResponse(http.StatusOK, buf.String())
			resp.Header.Set("X-Docker-Container-Path-Stat", base64.StdEncoding.EncodeToString(stat))
			return resp, nil
		case strings.HasSuffix(p, "/archive") && req.Method == http.MethodPut:
			a.putCopyIDs = req.URL.Query().Get("copyUIDGID")
			if hdr, err := tar.NewReader(req.Body).Next(); err == nil {
				a.putHeader = hdr
			}
			return makeResponse(http.StatusOK, ``), nil
		}
		return makeResponse(http.StatusNotFound, `{"message":"not mocked"}`), nil
	}
}

func TestFileExplorer_Write_KeepsTheModeAndOwnerOfAnExistingFile(t *testing.T) {
	setupFileExplorerTest(t)
	a := &archiveDocker{}
	cli := mockDockerClientWithRoundTripper(t, a.handler(t, 0o755, 1000, 1001))

	c, rec := fileRequestContext(http.MethodPut, "/files/content",
		strings.NewReader(`{"path":"/app/run.sh","content":"#!/bin/sh\n"}`), echo.MIMEApplicationJSON, &UserClaims{ID: 1, Username: "admin"})
	require.NoError(t, handlePUTContainerFileContent(cli)(c))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	require.NotNil(t, a.putHeader)
	assert.Equal(t, int64(0o755), a.putHeader.Mode, "an executable script must stay executable")
	assert.Equal(t, 1000, a.putHeader.Uid)
	assert.Equal(t, 1001, a.putHeader.Gid)
	assert.Equal(t, "true", a.putCopyIDs, "the daemon must be told to honour the owner")
}

func TestFileExplorer_Write_CreatesNewFilesAsRootWithDefaultMode(t *testing.T) {
	setupFileExplorerTest(t)
	a := &archiveDocker{}
	inner := a.handler(t, 0o755, 1000, 1001)
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/archive") {
			return makeResponse(http.StatusNotFound, `{"message":"no such file"}`), nil
		}
		return inner(req)
	})

	c, rec := fileRequestContext(http.MethodPut, "/files/content",
		strings.NewReader(`{"path":"/app/new.txt","content":"x"}`), echo.MIMEApplicationJSON, &UserClaims{ID: 1, Username: "admin"})
	require.NoError(t, handlePUTContainerFileContent(cli)(c))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	require.NotNil(t, a.putHeader)
	assert.Equal(t, int64(0o644), a.putHeader.Mode)
	assert.Zero(t, a.putHeader.Uid)
	assert.NotEqual(t, "true", a.putCopyIDs)
}

func TestContainerCreateRejectsInvalidSettings(t *testing.T) {
	setupMCPAuthzDB(t)
	setMCPGlobals(t, true, true, true, true)
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		t.Errorf("no docker call is expected for an invalid request: %s %s", req.Method, req.URL.Path)
		return makeResponse(http.StatusInternalServerError, `{}`), nil
	})

	for name, body := range map[string]string{
		"unreadable port":      `{"image":"nginx","ports":["80:80:80:80"]}`,
		"unknown restart":      `{"image":"nginx","restart_policy":"sometimes"}`,
		"negative memory":      `{"image":"nginx","memory_mb":-5}`,
		"overflowing memory":   `{"image":"nginx","memory_mb":9007199254740991}`,
		"unterminated command": `{"image":"nginx","command":"sh -c 'echo hi"}`,
	} {
		rec := alertCall(t, handlePOSTContainersCreate(cli), http.MethodPost, "/x", body, mcpAdmin)
		assert.Equal(t, http.StatusBadRequest, rec.Code, name)
	}
}

func TestContainerUpdateRejectsEmptyAndInvalidRequests(t *testing.T) {
	setupMCPAuthzDB(t)
	setMCPGlobals(t, true, true, true, true)
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		t.Errorf("no docker call is expected for an invalid request: %s %s", req.Method, req.URL.Path)
		return makeResponse(http.StatusInternalServerError, `{}`), nil
	})

	for name, body := range map[string]string{
		"nothing to change": `{}`,
		"negative cpu":      `{"cpu_shares":-1}`,
		"unknown restart":   `{"restart_policy":"sometimes"}`,
	} {
		_, c, rec := newJSONRequestG(http.MethodPost, "/containers/web/update", body)
		c.SetParamNames("id")
		c.SetParamValues("web")
		mockClaimsContext(c, &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true})
		require.NoError(t, handlePOSTContainersUpdate(cli)(c), name)
		assert.Equal(t, http.StatusBadRequest, rec.Code, name)
	}
}
