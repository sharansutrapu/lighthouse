package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

// ─── stacks ──────────────────────────────────────────────────────────────────

type cov2McpComposeCall struct {
	project string
	args    []string
}

// cov2McpStubCompose replaces the compose runner and restores it afterwards.
func cov2McpStubCompose(t *testing.T, out string, err error) *[]cov2McpComposeCall {
	t.Helper()
	prev := composeRunner
	var calls []cov2McpComposeCall
	composeRunner = func(project, _, _ string, args ...string) ([]byte, error) {
		calls = append(calls, cov2McpComposeCall{project, args})
		return []byte(out), err
	}
	t.Cleanup(func() { composeRunner = prev })
	return &calls
}

func TestCov2McpListStacksReportsLiveState(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	for _, s := range []db.Stack{
		{Name: "app", ComposeContent: "x", Status: "failed"},
		{Name: "part", ComposeContent: "x", Status: "running"},
		{Name: "idle", ComposeContent: "x", Status: "running"},
	} {
		require.NoError(t, db.GormDB.Create(&s).Error)
	}
	d.ctrs = append(d.ctrs,
		cov2McpCtr{ID: "a1", Name: "app-1", Image: "alpine", Running: true, Labels: map[string]string{"com.docker.compose.project": "app"}},
		cov2McpCtr{ID: "a2", Name: "app-2", Image: "alpine", Running: true, Labels: map[string]string{"com.docker.compose.project": "app"}},
		cov2McpCtr{ID: "p1", Name: "part-1", Image: "alpine", Running: true, Labels: map[string]string{"com.docker.compose.project": "part"}},
		cov2McpCtr{ID: "p2", Name: "part-2", Image: "alpine", Running: false, Labels: map[string]string{"com.docker.compose.project": "part"}},
	)
	excludedContainerNames = []string{"app-2"}
	h := mcpListStacksHandler(cli)
	byName := func(ctx context.Context, h func(context.Context) (string, bool)) map[string]StackResponse {
		text, isErr := h(ctx)
		require.False(t, isErr, text)
		var list []StackResponse
		require.NoError(t, json.Unmarshal([]byte(text), &list))
		out := map[string]StackResponse{}
		for _, s := range list {
			out[s.Name] = s
		}
		return out
	}
	call := func(ctx context.Context) (string, bool) { return cov2McpRun(t, h, ctx, nil) }

	admin := byName(mcpCtx(mcpAdmin), call)
	assert.Equal(t, "running", admin["app"].Status, "live state wins over the status recorded by the last deploy")
	assert.Equal(t, 2, admin["app"].ServiceCount)
	assert.Equal(t, 2, admin["app"].RunningCount)
	assert.Equal(t, "partial", admin["part"].Status)
	assert.Equal(t, "stopped", admin["idle"].Status, "a stack with no containers is stopped whatever was recorded")

	deployer := byName(mcpCtx(mcpDeployer), call)
	assert.Equal(t, 1, deployer["app"].ServiceCount, "containers excluded by the operator are not counted for non-admins")

	t.Run("an unreachable daemon leaves every stack stopped", func(t *testing.T) {
		d.fail["GET /containers/json"] = 500
		stopped := byName(mcpCtx(mcpAdmin), call)
		for name, s := range stopped {
			assert.Equal(t, "stopped", s.Status, name)
		}
		nocli := byName(mcpCtx(mcpAdmin), func(ctx context.Context) (string, bool) {
			return cov2McpRun(t, mcpListStacksHandler(nil), ctx, nil)
		})
		assert.Equal(t, "stopped", nocli["app"].Status)
	})

	t.Run("database failure", func(t *testing.T) {
		require.NoError(t, db.GormDB.Exec("DROP TABLE stacks").Error)
		text, isErr := call(mcpCtx(mcpAdmin))
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to fetch stacks")
	})
}

func TestCov2McpDeployAndStopStack(t *testing.T) {
	cov2McpEnv(t)
	_, cli := cov2McpNewDocker(t)
	web := db.Stack{Name: "web", ComposeContent: "services: {}", EnvContent: "A=1", Status: "stopped"}
	other := db.Stack{Name: "other", ComposeContent: "services: {}", Status: "stopped"}
	require.NoError(t, db.GormDB.Create(&web).Error)
	require.NoError(t, db.GormDB.Create(&other).Error)
	statusOf := func(name string) string {
		var s db.Stack
		require.NoError(t, db.GormDB.Where("name = ?", name).First(&s).Error)
		return s.Status
	}
	deploy, stop := mcpDeployStackHandler(cli), mcpStopStackHandler(cli)
	args := func(name string) map[string]interface{} { return map[string]interface{}{"stack_name": name} }

	t.Run("missing and unknown stacks", func(t *testing.T) {
		calls := cov2McpStubCompose(t, "ok", nil)
		for name, h := range map[string]func() (string, bool){
			"deploy": func() (string, bool) { return cov2McpRun(t, deploy, mcpCtx(mcpAdmin), nil) },
			"stop":   func() (string, bool) { return cov2McpRun(t, stop, mcpCtx(mcpAdmin), nil) },
		} {
			text, isErr := h()
			assert.True(t, isErr, name)
			assert.Equal(t, "stack_name is required", text, name)
		}
		text, isErr := cov2McpRun(t, deploy, mcpCtx(mcpAdmin), args("nope"))
		assert.True(t, isErr)
		assert.Equal(t, "Stack not found", text)
		text, isErr = cov2McpRun(t, stop, mcpCtx(mcpAdmin), args("nope"))
		assert.True(t, isErr)
		assert.Equal(t, "Stack not found", text)
		assert.Empty(t, *calls)
	})

	t.Run("the server switches are honoured even for admins", func(t *testing.T) {
		calls := cov2McpStubCompose(t, "ok", nil)
		CanStart = false
		text, isErr := cov2McpRun(t, deploy, mcpCtx(mcpAdmin), args("web"))
		assert.True(t, isErr)
		assert.Contains(t, text, "ALLOW_START=false")
		CanStart = true
		CanStop = false
		text, isErr = cov2McpRun(t, stop, mcpCtx(mcpAdmin), args("web"))
		assert.True(t, isErr)
		assert.Contains(t, text, "ALLOW_STOP=false")
		CanStop = true
		assert.Empty(t, *calls)
		assert.Equal(t, "stopped", statusOf("web"))
	})

	t.Run("deploy by name or id records the deployment", func(t *testing.T) {
		calls := cov2McpStubCompose(t, "service started", nil)
		text, isErr := cov2McpRun(t, deploy, mcpCtx(mcpDeployer), args("web"))
		require.False(t, isErr, text)
		assert.Contains(t, text, "Stack web successfully deployed")
		assert.Contains(t, text, "service started")
		require.Len(t, *calls, 1)
		assert.Equal(t, []string{"up", "-d", "--remove-orphans"}, (*calls)[0].args)
		assert.Equal(t, "running", statusOf("web"))
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "DEPLOY", "Success"))

		text, isErr = cov2McpRun(t, deploy, mcpCtx(mcpAdmin), args(fmt.Sprint(other.ID)))
		require.False(t, isErr, text)
		assert.Equal(t, "running", statusOf("other"))
	})

	t.Run("a failed deploy marks the stack failed and is audited", func(t *testing.T) {
		cov2McpStubCompose(t, "pull access denied", errors.New("exit 1"))
		text, isErr := cov2McpRun(t, deploy, mcpCtx(mcpAdmin), args("web"))
		assert.True(t, isErr)
		assert.Contains(t, text, "Deploy failed: pull access denied")
		assert.Equal(t, "failed", statusOf("web"))
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "DEPLOY_FAILED", "Failed"))
	})

	t.Run("stop is limited to the stacks a non-admin may see", func(t *testing.T) {
		calls := cov2McpStubCompose(t, "", nil)
		text, isErr := cov2McpRun(t, stop, mcpCtx(mcpDeployer), args("other"))
		assert.True(t, isErr)
		assert.Contains(t, text, "access to this stack is not permitted")
		assert.Empty(t, *calls)
		assert.Equal(t, "running", statusOf("other"))

		text, isErr = cov2McpRun(t, stop, mcpCtx(mcpDeployer), args("web"))
		require.False(t, isErr, text)
		assert.Equal(t, "Stack web stopped successfully", text)
		assert.Equal(t, []string{"stop"}, (*calls)[0].args)
		assert.Equal(t, "stopped", statusOf("web"))
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "STOP", "Success"))
	})

	t.Run("a failed stop leaves the recorded status alone", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&db.Stack{}).Where("name = ?", "web").Update("status", "running").Error)
		cov2McpStubCompose(t, "daemon unreachable", errors.New("exit 1"))
		text, isErr := cov2McpRun(t, stop, mcpCtx(mcpAdmin), args("web"))
		assert.True(t, isErr)
		assert.Contains(t, text, "Stop failed: daemon unreachable")
		assert.Equal(t, "running", statusOf("web"))
	})
}

// ─── create_container / update_container_resources ───────────────────────────

func TestCov2McpCreateContainer(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	h := mcpCreateContainerHandler(cli)
	starter, admin := mcpCtx(mcpStarter), mcpCtx(mcpAdmin)
	create := func(args map[string]interface{}) (string, bool) { return cov2McpRun(t, h, starter, args) }

	for name, tc := range map[string]struct {
		args map[string]interface{}
		want string
	}{
		"missing name":          {map[string]interface{}{"image": "alpine"}, "name and image are required"},
		"missing image":         {map[string]interface{}{"name": "n1"}, "name and image are required"},
		"memory out of range":   {map[string]interface{}{"name": "n1", "image": "alpine", "memory_mb": mcpMaxMemoryMB + 1}, "memory_mb is out of range"},
		"invalid name":          {map[string]interface{}{"name": "bad name", "image": "alpine"}, "Invalid container name"},
		"platform name":         {map[string]interface{}{"name": "lighthouse", "image": "alpine"}, "excluded or platform name"},
		"platform image":        {map[string]interface{}{"name": "n1", "image": "lighthouse:latest"}, "excluded or platform name"},
		"platform network join": {map[string]interface{}{"name": "n1", "image": "alpine", "network": "Container:lighthouse"}, "excluded or platform container network"},
		"host network (policy)": {map[string]interface{}{"name": "n1", "image": "alpine", "network": "host"}, "Policy blocked"},
	} {
		text, isErr := create(tc.args)
		assert.True(t, isErr, name)
		assert.Contains(t, text, tc.want, name)
	}
	assert.Zero(t, d.createCalls, "no refused request reaches Docker")

	text, isErr := cov2McpRun(t, h, mcpCtx(mcpObserver), map[string]interface{}{"name": "n1", "image": "alpine"})
	assert.True(t, isErr)
	assert.Contains(t, text, "Permission denied")
	CanStart = false
	text, isErr = create(map[string]interface{}{"name": "n1", "image": "alpine"})
	assert.True(t, isErr)
	assert.Contains(t, text, "ALLOW_START=false")
	CanStart = true
	text, isErr = cov2McpRun(t, mcpCreateContainerHandler(nil), starter, map[string]interface{}{"name": "n1", "image": "alpine"})
	assert.True(t, isErr)
	assert.Equal(t, "Docker client unavailable", text)

	t.Run("an admin may use names the platform reserves for others", func(t *testing.T) {
		excludedContainerNames = []string{"reserved"}
		_, isErr := cov2McpRun(t, h, admin, map[string]interface{}{"name": "reserved", "image": "alpine"})
		assert.False(t, isErr)
		text, isErr := create(map[string]interface{}{"name": "reserved", "image": "alpine"})
		assert.True(t, isErr)
		assert.Contains(t, text, "excluded or platform name")
		excludedContainerNames = nil
		d.createCalls = 0
		d.createBodies, d.createNames = nil, nil
	})

	t.Run("the container is created from the requested settings and started", func(t *testing.T) {
		startsBefore := d.called("/start")
		auditBefore := cov2McpAuditCount(t, "CREATE_CONTAINER", "Success")
		text, isErr := create(map[string]interface{}{"name": "n1", "image": "alpine:3", "command": "sleep 10", "network": "appnet", "memory_mb": 64})
		require.False(t, isErr, text)
		assert.Equal(t, "Container n1 created successfully with ID abcdef123456 (started: true)", text)
		require.Len(t, d.createBodies, 1)
		assert.Equal(t, "n1", d.createNames[0])
		var body struct {
			Image      string
			Cmd        []string
			HostConfig struct {
				Memory        int64
				NetworkMode   string
				RestartPolicy struct{ Name string }
			}
		}
		require.NoError(t, json.Unmarshal([]byte(d.createBodies[0]), &body))
		assert.Equal(t, "alpine:3", body.Image)
		assert.Equal(t, []string{"sleep", "10"}, body.Cmd)
		assert.EqualValues(t, 64*1024*1024, body.HostConfig.Memory)
		assert.Equal(t, "appnet", body.HostConfig.NetworkMode)
		assert.Equal(t, "unless-stopped", body.HostConfig.RestartPolicy.Name)
		assert.Equal(t, startsBefore+1, d.called("/start"))
		assert.Equal(t, auditBefore+1, cov2McpAuditCount(t, "CREATE_CONTAINER", "Success"))
	})

	t.Run("start=false only creates", func(t *testing.T) {
		before := d.called("/start")
		text, isErr := create(map[string]interface{}{"name": "n2", "image": "alpine", "start": false, "network": "default"})
		require.False(t, isErr, text)
		assert.Contains(t, text, "(started: false)")
		assert.Equal(t, before, d.called("/start"))
	})

	t.Run("a missing image is pulled and creation retried", func(t *testing.T) {
		d.pullAndRetr, d.createCalls = true, 0
		text, isErr := create(map[string]interface{}{"name": "n3", "image": "alpine"})
		require.False(t, isErr, text)
		assert.Equal(t, 1, d.called("POST /images/create"))
		assert.Equal(t, 2, d.createCalls)
		d.pullAndRetr = false
	})

	t.Run("failures are audited", func(t *testing.T) {
		d.fail["POST /containers/create"] = 500
		text, isErr := create(map[string]interface{}{"name": "n4", "image": "alpine"})
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to create container")
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "CREATE_FAILED", "Failed"))
		delete(d.fail, "POST /containers/create")

		d.fail["/start"] = 500
		text, isErr = create(map[string]interface{}{"name": "n5", "image": "alpine"})
		assert.True(t, isErr)
		assert.Contains(t, text, "was created with ID abcdef123456 but failed to start")
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "START_FAILED", "Failed"))
	})
}

func TestCov2McpUpdateContainerResources(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	h := mcpUpdateContainerResourcesHandler(cli)
	starter := mcpCtx(mcpStarter)

	text, isErr := cov2McpRun(t, h, mcpCtx(mcpObserver), map[string]interface{}{"container_id": "web", "memory_mb": 64})
	assert.True(t, isErr)
	assert.Contains(t, text, "Permission denied")
	text, isErr = cov2McpRun(t, h, starter, map[string]interface{}{"memory_mb": 64})
	assert.True(t, isErr)
	assert.Equal(t, "container_id is required", text)
	text, isErr = cov2McpRun(t, h, starter, map[string]interface{}{"container_id": "web", "memory_mb": mcpMaxMemoryMB + 1})
	assert.True(t, isErr)
	assert.Equal(t, "memory_mb is out of range", text)
	text, isErr = cov2McpRun(t, h, starter, map[string]interface{}{"container_id": "web", "memory_mb": 0, "cpu_shares": -5})
	assert.True(t, isErr)
	assert.Equal(t, "memory_mb or cpu_shares must be a positive number", text)
	text, isErr = cov2McpRun(t, h, starter, map[string]interface{}{"container_id": "ghost", "memory_mb": 64})
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized access to this container", text, "a missing container is indistinguishable from a forbidden one")
	assert.Empty(t, d.updateBodies)

	t.Run("limits are converted and the change is audited", func(t *testing.T) {
		text, isErr := cov2McpRun(t, h, starter, map[string]interface{}{"container_id": "web", "memory_mb": 64, "cpu_shares": 512})
		require.False(t, isErr, text)
		assert.Contains(t, text, "Container web resources updated")
		require.Len(t, d.updateBodies, 1)
		var body struct{ Memory, CpuShares int64 }
		require.NoError(t, json.Unmarshal([]byte(d.updateBodies[0]), &body))
		assert.EqualValues(t, 64*1024*1024, body.Memory)
		assert.EqualValues(t, 512, body.CpuShares)
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "RESOURCE_TUNING", "Success"))

		_, isErr = cov2McpRun(t, h, starter, map[string]interface{}{"container_id": "web", "cpu_shares": 256})
		assert.False(t, isErr, "cpu_shares alone is enough")
	})

	t.Run("daemon failure is reported without an audit entry", func(t *testing.T) {
		before := cov2McpAuditCount(t, "RESOURCE_TUNING", "Success")
		d.fail["/update"] = 500
		text, isErr := cov2McpRun(t, h, starter, map[string]interface{}{"container_id": "web", "memory_mb": 64})
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to update container resources")
		assert.Equal(t, before, cov2McpAuditCount(t, "RESOURCE_TUNING", "Success"))
	})
}

// ─── container files over MCP ────────────────────────────────────────────────

func cov2McpTarWith(t *testing.T, hdr *tar.Header, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	require.NoError(t, tw.WriteHeader(hdr))
	_, err := tw.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

func TestCov2McpReadContainerFile(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	h := mcpReadContainerFileHandler(cli)
	shell := mcpCtx(mcpShellUser)
	d.archive = makeTar(t, "hostname", "web-1\n")
	read := func(ctx context.Context, id, path string) (string, bool) {
		return cov2McpRun(t, h, ctx, map[string]interface{}{"container_id": id, "path": path})
	}

	text, isErr := cov2McpRun(t, h, context.Background(), map[string]interface{}{"container_id": "web", "path": "/etc/hostname"})
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized", text)
	text, isErr = cov2McpRun(t, h, shell, map[string]interface{}{"path": "/etc/hostname"})
	assert.True(t, isErr)
	assert.Equal(t, "container_id and path are required", text)
	text, isErr = read(shell, "web", "/etc/ho\x00stname")
	assert.True(t, isErr)
	assert.Equal(t, "Invalid path", text)
	assert.Zero(t, d.called("/archive"))

	t.Run("a denial for lack of shell permission is audited", func(t *testing.T) {
		text, isErr := read(mcpCtx(mcpObserver), "web", "/etc/hostname")
		assert.True(t, isErr)
		assert.Contains(t, text, "not permitted for this account")
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "FILE_READ", "Forbidden"))
		assert.Zero(t, d.called("/archive"))
	})

	t.Run("a missing container is not described", func(t *testing.T) {
		text, isErr := read(shell, "ghost", "/etc/hostname")
		assert.True(t, isErr)
		assert.Equal(t, "Container not found", text)
	})

	t.Run("content is returned and audited", func(t *testing.T) {
		text, isErr := read(shell, "web", "etc/hostname")
		require.False(t, isErr, text)
		assert.Equal(t, "web-1\n", text)
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "FILE_READ", "Success"))
	})

	t.Run("directories, missing files and broken archives", func(t *testing.T) {
		d.archiveDir = true
		text, isErr := read(shell, "web", "/etc")
		assert.True(t, isErr)
		assert.Equal(t, "Target path is a directory, not a file", text)
		d.archiveDir = false

		d.fail["/archive"] = 404
		text, isErr = read(shell, "web", "/nope")
		assert.True(t, isErr)
		assert.Equal(t, "File not found or unreadable", text)
		delete(d.fail, "/archive")

		d.archive = []byte(strings.Repeat("this is not a tar archive ", 40))
		text, isErr = read(shell, "web", "/etc/hostname")
		assert.True(t, isErr)
		assert.Equal(t, "Failed parsing archive", text)

		d.archive = cov2McpTarWith(t, &tar.Header{Name: "dir/", Typeflag: tar.TypeDir, Mode: 0755}, "")
		text, isErr = read(shell, "web", "/etc/hostname")
		assert.True(t, isErr)
		assert.Equal(t, "File not found in container", text)
	})

	t.Run("large files are cut at the edit limit and say so", func(t *testing.T) {
		big := strings.Repeat("a", maxFileEditBytes+100)
		d.archive = cov2McpTarWith(t, &tar.Header{Name: "big", Mode: 0644, Size: int64(len(big))}, big)
		text, isErr := read(shell, "web", "/var/big")
		require.False(t, isErr)
		assert.Contains(t, text, fmt.Sprintf("[truncated: showing the first %d of %d bytes]", maxFileEditBytes, maxFileEditBytes+100))
		assert.Equal(t, maxFileEditBytes+len(fmt.Sprintf("\n... [truncated: showing the first %d of %d bytes]", maxFileEditBytes, maxFileEditBytes+100)), len(text))
	})
}

func TestCov2McpWriteContainerFile(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	h := mcpWriteContainerFileHandler(cli)
	shell := mcpCtx(mcpShellUser)
	write := func(ctx context.Context, id, path, content string) (string, bool) {
		return cov2McpRun(t, h, ctx, map[string]interface{}{"container_id": id, "path": path, "content": content})
	}

	text, isErr := cov2McpRun(t, h, context.Background(), nil)
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized", text)
	text, isErr = cov2McpRun(t, h, shell, map[string]interface{}{"container_id": "web", "content": "x"})
	assert.True(t, isErr)
	assert.Equal(t, "container_id and path are required", text)
	text, isErr = write(shell, "web", "/etc/a\nb", "x")
	assert.True(t, isErr)
	assert.Equal(t, "Invalid path", text)
	text, isErr = write(mcpCtx(mcpObserver), "web", "/tmp/x", "x")
	assert.True(t, isErr)
	assert.Contains(t, text, "not permitted for this account")
	assert.Equal(t, int64(1), cov2McpAuditCount(t, "FILE_WRITE", "Forbidden"))
	text, isErr = write(shell, "db", "/tmp/x", "x")
	assert.True(t, isErr)
	assert.Contains(t, text, "not authorized", "outside the account's visibility pattern")
	AllowShell = false
	text, isErr = write(mcpCtx(mcpAdmin), "web", "/tmp/x", "x")
	assert.True(t, isErr)
	assert.Contains(t, text, "ALLOW_SHELL=false")
	AllowShell = true
	assert.Empty(t, d.putPath, "nothing was written")

	t.Run("daemon failure", func(t *testing.T) {
		d.fail["PUT /containers/id-web/archive"] = 500
		text, isErr := write(shell, "web", "/tmp/x", "x")
		assert.True(t, isErr)
		assert.Equal(t, "Failed to copy file to container", text)
		assert.Zero(t, cov2McpAuditCount(t, "FILE_WRITE", "Success"))
		delete(d.fail, "PUT /containers/id-web/archive")
	})

	t.Run("success is audited with the byte count", func(t *testing.T) {
		text, isErr := write(shell, "web", "/tmp/dir/../out.txt", "hello")
		require.False(t, isErr, text)
		assert.Equal(t, "Successfully wrote 5 bytes to /tmp/out.txt in container web", text)
		assert.Equal(t, "/tmp", d.putPath)
		assert.Equal(t, "out.txt", d.putTarName)
		assert.Equal(t, "hello", d.putTarBody)
		var entry db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "FILE_WRITE", "Success").First(&entry).Error)
		assert.Contains(t, entry.Message, "wrote 5 bytes")
	})
}

// ─── registries, disk usage, prune, efficiency ───────────────────────────────

func TestCov2McpListRegistriesNeverExposesPasswords(t *testing.T) {
	cov2McpEnv(t)
	require.NoError(t, db.GormDB.Create(&db.Registry{Name: "ghcr", URL: "ghcr.io", Username: "bot", Password: "tok-123", IsDefault: true}).Error)
	require.NoError(t, db.GormDB.Create(&db.Registry{Name: "anon", URL: "registry.example"}).Error)
	text, isErr := cov2McpRun(t, mcpListRegistriesHandler(), mcpCtx(mcpDeployer), nil)
	require.False(t, isErr, text)
	assert.NotContains(t, text, "tok-123")
	var views []RegistryView
	require.NoError(t, json.Unmarshal([]byte(text), &views))
	require.Len(t, views, 2)
	byName := map[string]RegistryView{}
	for _, v := range views {
		byName[v.Name] = v
	}
	assert.True(t, byName["ghcr"].HasPassword)
	assert.True(t, byName["ghcr"].IsDefault)
	assert.Equal(t, "bot", byName["ghcr"].Username)
	assert.False(t, byName["anon"].HasPassword)
}

func TestCov2McpDiskUsage(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	h := mcpGetDiskUsageHandler(cli)
	text, isErr := cov2McpRun(t, h, mcpCtx(mcpHealth), nil)
	require.False(t, isErr, text)
	var resp SystemDiskUsageResponse
	require.NoError(t, json.Unmarshal([]byte(text), &resp))
	assert.Equal(t, 2, resp.ImagesCount)
	assert.Equal(t, 100, int(resp.ImagesSize), "the legacy API reports the layers size as the images total")
	assert.Equal(t, 1, resp.VolumesCount)
	assert.EqualValues(t, 300, resp.VolumesSize)
	assert.Equal(t, 1, resp.BuildCacheCount)
	assert.Equal(t, resp.ImagesReclaimable+resp.VolumesReclaimable+resp.BuildCacheReclaimable, resp.TotalReclaimable)

	d.fail["GET /system/df"] = 500
	text, isErr = cov2McpRun(t, h, mcpCtx(mcpHealth), nil)
	assert.True(t, isErr)
	assert.Contains(t, text, "Failed getting disk usage")
}

func TestCov2McpPruneSystem(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	h := mcpPruneSystemHandler(cli)
	deleter := mcpCtx(mcpDeleter)
	all := map[string]interface{}{"prune_containers": true, "prune_images": true, "prune_volumes": true, "prune_build_cache": true}

	text, isErr := cov2McpRun(t, h, deleter, nil)
	assert.True(t, isErr)
	assert.Contains(t, text, "Select at least one")
	CanDelete = false
	text, isErr = cov2McpRun(t, h, mcpCtx(mcpAdmin), all)
	assert.True(t, isErr)
	assert.Contains(t, text, "ALLOW_DELETE=false", "the switch binds admins")
	CanDelete = true
	text, isErr = cov2McpRun(t, mcpPruneSystemHandler(nil), deleter, all)
	assert.True(t, isErr)
	assert.Equal(t, "Docker client unavailable", text)
	assert.Zero(t, d.called("/prune"), "nothing pruned for a refused call")

	t.Run("everything succeeds and the reclaimed space is summed", func(t *testing.T) {
		text, isErr := cov2McpRun(t, h, deleter, all)
		require.False(t, isErr, text)
		assert.Equal(t, "System prune complete. Reclaimed 100 bytes of disk space.", text)
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "SYSTEM_PRUNE", "Success"))
	})

	t.Run("each failing step is reported and the rest still run", func(t *testing.T) {
		for name, key := range map[string]string{
			"containers": "POST /containers/prune", "images": "POST /images/prune",
			"volumes": "POST /volumes/prune", "build cache": "POST /build/prune",
		} {
			d.fail = map[string]int{key: 500}
			text, isErr := cov2McpRun(t, h, deleter, all)
			assert.True(t, isErr, name)
			assert.Contains(t, text, name+": ", name)
			assert.Contains(t, text, "System prune finished with errors", name)
			assert.NotContains(t, text, "Reclaimed 100 bytes", name)
		}
		d.fail = map[string]int{}
		assert.Equal(t, int64(4), cov2McpAuditCount(t, "SYSTEM_PRUNE", "Partial"))
	})
}

func TestCov2McpContainerEfficiency(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	const mb = 1024 * 1024
	d.ctrs = []cov2McpCtr{
		{ID: "e-oom", Name: "web", Image: "nginx", Running: true, Mem: 100 * mb},
		{ID: "e-over", Name: "over", Image: "nginx", Running: true, Mem: 1024 * mb},
		{ID: "e-ok", Name: "ok", Image: "nginx", Running: true, Mem: 512 * mb},
		{ID: "e-free", Name: "free", Image: "nginx", Running: true},
		{ID: "e-cpu", Name: "cpu", Image: "nginx", Running: true, Mem: 2048 * mb, NanoCPUs: 1e9},
		{ID: "id-self", Name: "lighthouse", Image: "lighthouse:latest", Running: true},
	}
	covMainSetStats(t, map[string]covMainStat{
		"e-oom":  {Memory: 95 * mb},
		"e-over": {Memory: 10 * mb},
		"e-ok":   {Memory: 200 * mb},
		"e-free": {Memory: 50 * mb},
		"e-cpu":  {Memory: 1000 * mb, CPU: 95},
	})
	h := mcpGetContainerEfficiencyHandler(cli)

	text, isErr := cov2McpRun(t, h, mcpCtx(mcpAdmin), nil)
	require.False(t, isErr, text)
	var out struct {
		Score       int     `json:"efficiency_score"`
		Analyzed    int     `json:"containers_analyzed"`
		Unbounded   int     `json:"unbounded_containers"`
		Optimal     int     `json:"optimal_containers"`
		Reclaimable float64 `json:"reclaimable_memory_mb"`
		Containers  []struct {
			Name           string  `json:"name"`
			Flag           string  `json:"flag"`
			Recommendation string  `json:"recommendation"`
			UsagePercent   float64 `json:"memory_usage_percent"`
		} `json:"containers"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	flags := map[string]string{}
	for _, c := range out.Containers {
		flags[c.Name] = c.Flag
	}
	assert.Equal(t, map[string]string{
		"web": "near_oom_risk", "over": "over_provisioned", "ok": "optimal", "free": "unbounded", "cpu": "cpu_throttling_risk",
	}, flags, "the platform container is not analysed")
	assert.Equal(t, 5, out.Analyzed)
	assert.Equal(t, 1, out.Unbounded)
	assert.Equal(t, 1, out.Optimal)
	assert.Equal(t, 90, out.Score, "one unbounded container costs ten points")
	assert.InDelta(t, 1024-128, out.Reclaimable, 1, "a 1 GiB limit with 10 MiB used shrinks to the 128 MiB floor")

	t.Run("failures", func(t *testing.T) {
		text, isErr := cov2McpRun(t, mcpGetContainerEfficiencyHandler(nil), mcpCtx(mcpAdmin), nil)
		assert.True(t, isErr)
		assert.Equal(t, "Docker client unavailable", text)
		d.fail["GET /containers/json"] = 500
		text, isErr = cov2McpRun(t, h, mcpCtx(mcpAdmin), nil)
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to list containers")
	})
}

// ─── run_operation / list_operations over MCP ────────────────────────────────

func TestCov2McpOperationTools(t *testing.T) {
	cov2McpEnv(t)
	_, cli := cov2McpNewDocker(t)
	run, list := mcpRunOperationHandler(cli), mcpListOperationsHandler()

	text, isErr := cov2McpRun(t, list, context.Background(), nil)
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized", text)
	text, isErr = cov2McpRun(t, run, context.Background(), map[string]interface{}{"operation": "container.start"})
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized", text)

	text, isErr = cov2McpRun(t, list, mcpCtx(mcpStarter), nil)
	require.False(t, isErr, text)
	assert.Contains(t, text, "container.start")
	assert.NotContains(t, text, "container.stop", "only what the caller may run is listed")

	t.Run("an unknown operation is an error result", func(t *testing.T) {
		text, isErr := cov2McpRun(t, run, mcpCtx(mcpAdmin), map[string]interface{}{"operation": "no.such"})
		assert.True(t, isErr)
		assert.Contains(t, text, `unknown operation "no.such"`)
	})

	t.Run("a denied run is an error and not executed", func(t *testing.T) {
		text, isErr := cov2McpRun(t, run, mcpCtx(mcpObserver), map[string]interface{}{"operation": "container.stop", "params": map[string]interface{}{"container": "web"}})
		assert.True(t, isErr)
		assert.Contains(t, text, `"status": "denied"`)
		assert.Contains(t, text, `"actor_kind": "mcp"`)
	})

	t.Run("scalar params are stringified; invalid ones fail the run", func(t *testing.T) {
		text, isErr := cov2McpRun(t, run, mcpCtx(mcpAdmin), map[string]interface{}{
			"operation": "container.remove", "dry_run": "true",
			"params": map[string]interface{}{"container": "web", "force": true},
		})
		require.False(t, isErr, text)
		assert.Contains(t, text, `"status": "dry_run"`)
		assert.Contains(t, text, "Would remove container web")

		text, isErr = cov2McpRun(t, run, mcpCtx(mcpAdmin), map[string]interface{}{
			"operation": "container.remove", "dry_run": true,
			"params": map[string]interface{}{"container": "web", "force": float64(1)},
		})
		assert.True(t, isErr, "a numeric force flag is not a boolean")
		assert.Contains(t, text, "must be true or false")
	})
}
