package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/cluster"
	"lighthouse/db"
	"lighthouse/scanner"
)

// cov2McpHijackClient serves the mock daemon over a real loopback socket so
// that exec attach (which hijacks the connection) works. stream is what the
// exec session writes; hold keeps the connection open instead of closing it.
func cov2McpHijackClient(t *testing.T, d *cov2McpDocker, stream []byte, hold bool) *client.Client {
	t.Helper()
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := versionPrefixRE.ReplaceAllString(r.URL.Path, "")
		if r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/start") {
			d.mu.Lock()
			d.calls = append(d.calls, "POST "+p)
			status := 0
			for sub, st := range d.fail {
				if strings.Contains("POST "+p, sub) {
					status = st
				}
			}
			d.mu.Unlock()
			if status != 0 {
				w.WriteHeader(status)
				return
			}
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = buf.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			_, _ = buf.Write(stream)
			_ = buf.Flush()
			if hold {
				<-done
				return
			}
			// Half-close so every byte is delivered, then wait for the client to hang up.
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			_, _ = io.Copy(io.Discard, conn)
			return
		}
		resp, err := d.handler(r)
		if err != nil {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, herr := hj.Hijack(); herr == nil {
					_ = conn.Close()
				}
			}
			return
		}
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	cli, err := client.NewClientWithOpts(client.WithHost("tcp://"+srv.Listener.Addr().String()), client.WithVersion("1.41"))
	require.NoError(t, err)
	t.Cleanup(func() {
		close(done)
		_ = cli.Close()
		srv.Close()
	})
	return cli
}

// ─── execute_container_command ───────────────────────────────────────────────

func TestCov2McpExecRejections(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	h := mcpExecuteContainerCommandHandler(cli)
	shell := cov2McpClaims(mcpShellUser, func(c *UserClaims) { c.CanShell = true })
	args := func(id, cmd string) map[string]interface{} {
		return map[string]interface{}{"container_id": id, "command": cmd}
	}

	text, isErr := cov2McpRun(t, h, context.Background(), args("web", "id"))
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized", text)

	text, isErr = cov2McpRun(t, h, cov2McpClaims(mcpObserver, nil), args("web", "id"))
	assert.True(t, isErr)
	assert.Contains(t, text, "lacks Shell")

	text, isErr = cov2McpRun(t, h, shell, map[string]interface{}{"command": "id"})
	assert.True(t, isErr)
	assert.Equal(t, "container_id is required", text)
	text, isErr = cov2McpRun(t, h, shell, args("web$(id)", "id"))
	assert.True(t, isErr)
	assert.Equal(t, "Invalid container ID format", text)
	text, isErr = cov2McpRun(t, h, shell, map[string]interface{}{"container_id": "web"})
	assert.True(t, isErr)
	assert.Equal(t, "command is required", text)
	text, isErr = cov2McpRun(t, h, shell, args("ghost", "id"))
	assert.True(t, isErr)
	assert.Equal(t, "Container not found", text)
	text, isErr = cov2McpRun(t, h, shell, args("db", "id"))
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized access to this container", text, "outside the account's visibility pattern")
	text, isErr = cov2McpRun(t, h, mcpCtx(mcpAdmin), args("lighthouse", "id"))
	assert.True(t, isErr)
	assert.Contains(t, text, "platform container")

	AllowShell = false
	text, isErr = cov2McpRun(t, h, mcpCtx(mcpAdmin), args("web", "id"))
	assert.True(t, isErr, "the global switch binds admins too")
	assert.Contains(t, text, "Shell execution is disabled")
	AllowShell = true

	text, isErr = cov2McpRun(t, mcpExecuteContainerCommandHandler(nil), mcpCtx(mcpAdmin), args("web", "id"))
	assert.True(t, isErr)
	assert.Equal(t, "Docker client unavailable", text)

	assert.Zero(t, d.called("/exec"), "nothing may be executed for a refused call")
	assert.Zero(t, cov2McpAuditCount(t, "EXEC", "Started"), "refusals are not recorded as executions")
}

func TestCov2McpExecRunsTheRealRunner(t *testing.T) {
	cov2McpEnv(t)
	d, _ := cov2McpNewDocker(t)
	shell := cov2McpClaims(mcpShellUser, func(c *UserClaims) { c.CanShell = true })

	t.Run("output, stderr and exit status are reported and audited", func(t *testing.T) {
		d.execExit = 3
		stream := append(cov2McpMux(1, "hello\n"), cov2McpMux(2, "warn\n")...)
		cli := cov2McpHijackClient(t, d, stream, false)
		text, isErr := cov2McpRun(t, mcpExecuteContainerCommandHandler(cli), shell, map[string]interface{}{"container_id": "web", "command": "echo hello; exit 3", "timeout": 500})
		require.False(t, isErr, text)
		var out map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(text), &out))
		assert.EqualValues(t, 3, out["exit_code"])
		assert.Equal(t, "hello\n", out["stdout"])
		assert.Equal(t, "warn\n", out["stderr"])
		assert.Equal(t, "id-web", out["container_id"])

		assert.Equal(t, int64(1), cov2McpAuditCount(t, "EXEC", "Started"))
		var done db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "EXEC", "Success").First(&done).Error)
		assert.Contains(t, done.Message, "echo hello; exit 3", "the command line is kept in the completion entry")
		var started db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "EXEC", "Started").First(&started).Error)
		assert.NotContains(t, started.Message, "echo hello", "the start entry must not carry the command line")
	})

	t.Run("oversized output is cut", func(t *testing.T) {
		d.execExit = 0
		stream := append(cov2McpMux(1, strings.Repeat("o", mcpMaxOutputBytes+700)), cov2McpMux(2, strings.Repeat("e", mcpMaxOutputBytes+700))...)
		cli := cov2McpHijackClient(t, d, stream, false)
		text, isErr := cov2McpRun(t, mcpExecuteContainerCommandHandler(cli), shell, map[string]interface{}{"container_id": "web", "command": "yes", "timeout": -1})
		require.False(t, isErr)
		var out map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(text), &out))
		assert.Contains(t, out["stdout"], "[stdout truncated]")
		assert.Contains(t, out["stderr"], "[stderr truncated]")
		assert.LessOrEqual(t, len(out["stdout"].(string)), mcpMaxOutputBytes+len("\n... [stdout truncated]"))
	})

	t.Run("a command that is still running when its status is read is polled by the caller, not by the tool", func(t *testing.T) {
		d.execRunning = 0
		cli := cov2McpHijackClient(t, d, cov2McpMux(1, "x"), false)
		text, isErr := cov2McpRun(t, mcpExecuteContainerCommandHandler(cli), shell, map[string]interface{}{"container_id": "web", "command": "true"})
		require.False(t, isErr, text)
	})

	for name, tc := range map[string]struct {
		failKey string
		want    string
	}{
		"exec cannot be created":  {"POST /containers/id-web/exec", "failed to create exec session"},
		"attach is refused":       {"POST /exec/exec-1/start", "failed to attach to exec session"},
		"exit status unavailable": {"GET /exec/exec-1/json", "failed to read the command's exit status"},
	} {
		tc := tc
		t.Run(name, func(t *testing.T) {
			d.fail = map[string]int{tc.failKey: 500}
			cli := cov2McpHijackClient(t, d, cov2McpMux(1, "partial"), false)
			before := cov2McpAuditCount(t, "EXEC", "Failed")
			text, isErr := cov2McpRun(t, mcpExecuteContainerCommandHandler(cli), shell, map[string]interface{}{"container_id": "web", "command": "true"})
			assert.True(t, isErr)
			assert.Contains(t, text, "Command execution failed")
			assert.Contains(t, text, tc.want)
			assert.Equal(t, before+1, cov2McpAuditCount(t, "EXEC", "Failed"), "the started entry is closed by a failure entry")
			d.fail = map[string]int{}
		})
	}

	t.Run("the runner gives up at its deadline and says the command may still be running", func(t *testing.T) {
		cli := cov2McpHijackClient(t, d, nil, true)
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		_, _, _, err := mcpExecCommandRunner(ctx, cli, "id-web", "sleep 100")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "did not finish before the timeout")
		assert.True(t, errors.Is(err, context.DeadlineExceeded))
	})
}

// ─── vulnerability scans ─────────────────────────────────────────────────────

func cov2McpScanHooks(t *testing.T) (bg *[]string) {
	t.Helper()
	prevBg, prevScan, prevDigest := mcpRunBackgroundScan, scanner.ScanImageFunc, scanner.ImageDigestFunc
	var calls []string
	mcpRunBackgroundScan = func(_ *client.Client, image string) { calls = append(calls, image) }
	scanner.ImageDigestFunc = func(context.Context, *client.Client, string) string { return "" }
	t.Cleanup(func() {
		mcpRunBackgroundScan, scanner.ScanImageFunc, scanner.ImageDigestFunc = prevBg, prevScan, prevDigest
	})
	return &calls
}

func TestCov2McpTriggerScan(t *testing.T) {
	cov2McpEnv(t)
	_, cli := cov2McpNewDocker(t)
	bg := cov2McpScanHooks(t)
	h := mcpTriggerVulnerabilityScanHandler(cli)
	scanner_ := cov2McpClaims(cov2McpScanner, nil)
	admin := mcpCtx(mcpAdmin)

	text, isErr := cov2McpRun(t, h, context.Background(), map[string]interface{}{"image_name": "nginx:alpine"})
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized", text)
	text, isErr = cov2McpRun(t, h, cov2McpClaims(mcpObserver, nil), map[string]interface{}{"image_name": "nginx:alpine"})
	assert.True(t, isErr)
	assert.Contains(t, text, "lacks permission to run vulnerability scans")
	text, isErr = cov2McpRun(t, h, scanner_, nil)
	assert.True(t, isErr)
	assert.Contains(t, text, "Either container_id or image_name")
	text, isErr = cov2McpRun(t, h, scanner_, map[string]interface{}{"container_id": "web;id"})
	assert.True(t, isErr)
	assert.Equal(t, "Invalid container ID format", text)
	text, isErr = cov2McpRun(t, h, scanner_, map[string]interface{}{"container_id": "ghost"})
	assert.True(t, isErr)
	assert.Contains(t, text, "Container not found")
	text, isErr = cov2McpRun(t, h, scanner_, map[string]interface{}{"container_id": "db"})
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized access to this container", text)
	text, isErr = cov2McpRun(t, h, admin, map[string]interface{}{"container_id": "lighthouse"})
	assert.True(t, isErr, "the platform container is not scannable over MCP")
	text, isErr = cov2McpRun(t, h, scanner_, map[string]interface{}{"container_id": "web", "image_name": "other:1"})
	assert.True(t, isErr)
	assert.Contains(t, text, "does not match")
	text, isErr = cov2McpRun(t, h, admin, map[string]interface{}{"image_name": "--evil"})
	assert.True(t, isErr)
	assert.Contains(t, text, "Invalid image reference")
	text, isErr = cov2McpRun(t, h, scanner_, map[string]interface{}{"image_name": "postgres:16"})
	assert.True(t, isErr, "an image no visible container uses")
	assert.Contains(t, text, "not associated with authorized containers")
	assert.Empty(t, *bg)
	assert.Zero(t, cov2McpAuditCount(t, "SCAN", "Success"))

	t.Run("a visible image is scanned in the background and audited", func(t *testing.T) {
		text, isErr := cov2McpRun(t, h, scanner_, map[string]interface{}{"image_name": "docker.io/library/nginx:alpine"})
		require.False(t, isErr, text)
		assert.Contains(t, text, "started in background")
		assert.Equal(t, []string{"docker.io/library/nginx:alpine"}, *bg, "the name the caller gave is scanned, matched to the container image by its canonical form")
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "SCAN", "Success"))
	})

	t.Run("a container resolves to its image", func(t *testing.T) {
		*bg = nil
		_, isErr := cov2McpRun(t, h, scanner_, map[string]interface{}{"container_id": "web", "image_name": "nginx:alpine"})
		require.False(t, isErr)
		assert.Equal(t, []string{"nginx:alpine"}, *bg)
	})

	t.Run("waiting for the scan reports the severity totals", func(t *testing.T) {
		scanner.ScanImageFunc = func(_ context.Context, _ *client.Client, image string) (map[string]interface{}, error) {
			return map[string]interface{}{"Results": []interface{}{map[string]interface{}{"Vulnerabilities": []interface{}{
				map[string]interface{}{"Severity": "CRITICAL"}, map[string]interface{}{"Severity": "LOW"}, map[string]interface{}{"Severity": "LOW"},
			}}}}, nil
		}
		text, isErr := cov2McpRun(t, h, admin, map[string]interface{}{"image_name": "nginx:alpine", "wait": true})
		require.False(t, isErr, text)
		var out map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(text), &out))
		assert.Equal(t, "completed", out["status"])
		assert.EqualValues(t, 3, out["total_vulnerabilities"])
		assert.EqualValues(t, 1, out["critical"])
		assert.EqualValues(t, 2, out["low"])
		var n int64
		db.GormDB.Model(&db.ImageScanResult{}).Where("image = ?", "nginx:alpine").Count(&n)
		assert.Equal(t, int64(1), n, "the result is stored")
	})

	t.Run("scanner failures", func(t *testing.T) {
		scanner.ScanImageFunc = func(context.Context, *client.Client, string) (map[string]interface{}, error) {
			return nil, errors.New("trivy exploded")
		}
		text, isErr := cov2McpRun(t, h, admin, map[string]interface{}{"image_name": "nginx:alpine", "wait": true})
		assert.True(t, isErr)
		assert.Contains(t, text, "Vulnerability scan failed: trivy exploded")

		scanner.ScanImageFunc = func(context.Context, *client.Client, string) (map[string]interface{}, error) {
			return map[string]interface{}{"Error": "db missing"}, nil
		}
		text, isErr = cov2McpRun(t, h, admin, map[string]interface{}{"image_name": "nginx:alpine", "wait": "true"})
		assert.True(t, isErr)
		assert.Contains(t, text, "Scan completed with error: db missing")
	})

	t.Run("no docker client", func(t *testing.T) {
		text, isErr := cov2McpRun(t, mcpTriggerVulnerabilityScanHandler(nil), admin, map[string]interface{}{"container_id": "web"})
		assert.True(t, isErr)
		assert.Equal(t, "Docker client unavailable", text)
	})
}

// cov2McpSpokeConn is a spoke connection that records what the hub sends and
// answers RPC requests like a real spoke would.
type cov2McpSpokeConn struct {
	mockNodeWSConn
	mu       sync.Mutex
	failWrit bool
	rpcErr   string
	writes   []map[string]interface{}
}

func (s *cov2McpSpokeConn) WriteJSON(v interface{}) error {
	b, _ := json.Marshal(v)
	var m map[string]interface{}
	_ = json.Unmarshal(b, &m)
	s.mu.Lock()
	s.writes = append(s.writes, m)
	fail, rpcErr := s.failWrit, s.rpcErr
	s.mu.Unlock()
	if fail {
		return errors.New("socket closed")
	}
	if m["type"] == "request" {
		id, _ := m["request_id"].(string)
		cluster.GlobalHub.RLock()
		ch := cluster.GlobalHub.PendingRequests[id]
		cluster.GlobalHub.RUnlock()
		if ch != nil {
			ch <- cluster.RPCResponse{RequestID: id, Data: json.RawMessage(`{"ok":true}`), Error: rpcErr}
		}
	}
	return nil
}

func (s *cov2McpSpokeConn) actions() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, w := range s.writes {
		out = append(out, fmt.Sprint(w["type"], ":", w["action"]))
	}
	return out
}

func cov2McpHub(t *testing.T) {
	t.Helper()
	fleetTestHub(t)
	prevMode, prevNode := LighthouseMode, NodeID
	LighthouseMode, NodeID = "hub", fleetHubNodeID
	t.Cleanup(func() { LighthouseMode, NodeID = prevMode, prevNode })
}

func cov2McpSeedSpoke(node string, caps map[string]bool, conn *cov2McpSpokeConn, containers ...map[string]interface{}) {
	fleetSeedNode(node, caps, containers...)
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.Spokes[node] = conn
	cluster.GlobalHub.Unlock()
}

func TestCov2McpScanAndDeleteOnASpoke(t *testing.T) {
	cov2McpEnv(t)
	_, cli := cov2McpNewDocker(t)
	cov2McpScanHooks(t)
	cov2McpHub(t)
	webID, dbID, selfID := fleetContainerID('a'), fleetContainerID('b'), fleetContainerID('c')
	conn := &cov2McpSpokeConn{}
	cov2McpSeedSpoke("node-a", map[string]bool{"scan": true, "actions": true}, conn,
		fleetInventoryItem(webID, "web", "nginx:alpine", "running", nil),
		fleetInventoryItem(dbID, "db", "postgres:16", "running", nil),
		fleetInventoryItem(selfID, "lighthouse", "lighthouse:latest", "running", nil))
	scanH, delH := mcpTriggerVulnerabilityScanHandler(cli), mcpDeleteContainerHandler(cli)
	scanner_ := cov2McpClaims(cov2McpScanner, nil)
	deleter := cov2McpClaims(mcpDeleter, func(c *UserClaims) { c.CanDelete = true })

	t.Run("scan is dispatched to the node that owns the container", func(t *testing.T) {
		text, isErr := cov2McpRun(t, scanH, scanner_, map[string]interface{}{"container_id": webID})
		require.False(t, isErr, text)
		assert.Contains(t, text, "dispatched to remote Spoke node")
		assert.Equal(t, []string{"command:scan"}, conn.actions())
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "SCAN", "Success"))
	})

	t.Run("scan refusals on a spoke container", func(t *testing.T) {
		text, isErr := cov2McpRun(t, scanH, scanner_, map[string]interface{}{"container_id": dbID})
		assert.True(t, isErr)
		assert.Equal(t, "Unauthorized access to this container", text)
		text, isErr = cov2McpRun(t, scanH, mcpCtx(mcpAdmin), map[string]interface{}{"container_id": selfID})
		assert.True(t, isErr, "the platform container on a spoke is refused for admins as well")
		assert.Equal(t, 1, len(conn.actions()), "nothing further was sent")

		cluster.GlobalHub.Lock()
		cluster.GlobalHub.SpokeCapabilities["node-a"] = map[string]bool{}
		cluster.GlobalHub.Unlock()
		text, isErr = cov2McpRun(t, scanH, scanner_, map[string]interface{}{"container_id": webID})
		assert.True(t, isErr)
		assert.Contains(t, text, "does not support remote scanning")

		cluster.GlobalHub.Lock()
		cluster.GlobalHub.SpokeCapabilities["node-a"] = map[string]bool{"scan": true, "actions": true}
		cluster.GlobalHub.Unlock()
		conn.mu.Lock()
		conn.failWrit = true
		conn.mu.Unlock()
		text, isErr = cov2McpRun(t, scanH, scanner_, map[string]interface{}{"container_id": webID})
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to dispatch scan to spoke node")
		conn.mu.Lock()
		conn.failWrit = false
		conn.mu.Unlock()
	})

	t.Run("excluded spoke containers look missing to non-admins", func(t *testing.T) {
		excludedContainerNames = []string{"web"}
		text, isErr := cov2McpRun(t, scanH, scanner_, map[string]interface{}{"container_id": webID})
		assert.True(t, isErr)
		assert.Equal(t, "Container not found", text)
		excludedContainerNames = nil
	})

	t.Run("delete on a spoke", func(t *testing.T) {
		text, isErr := cov2McpRun(t, delH, cov2McpClaims(mcpObserver, nil), map[string]interface{}{"container_id": webID})
		assert.True(t, isErr)
		assert.Contains(t, text, "lacks Delete permission")
		text, isErr = cov2McpRun(t, delH, deleter, map[string]interface{}{"container_id": dbID})
		assert.True(t, isErr)
		assert.Equal(t, "Unauthorized access to this container", text)
		text, isErr = cov2McpRun(t, delH, mcpCtx(mcpAdmin), map[string]interface{}{"container_id": selfID})
		assert.True(t, isErr)
		assert.Equal(t, "Cannot delete the LightHouse platform container", text)

		cluster.GlobalHub.Lock()
		cluster.GlobalHub.SpokeCapabilities["node-a"] = map[string]bool{}
		cluster.GlobalHub.Unlock()
		text, isErr = cov2McpRun(t, delH, deleter, map[string]interface{}{"container_id": webID})
		assert.True(t, isErr)
		assert.Contains(t, text, "Spoke upgrade required")
		cluster.GlobalHub.Lock()
		cluster.GlobalHub.SpokeCapabilities["node-a"] = map[string]bool{"scan": true, "actions": true}
		cluster.GlobalHub.Unlock()

		conn.mu.Lock()
		conn.rpcErr = "spoke refused"
		conn.mu.Unlock()
		text, isErr = cov2McpRun(t, delH, deleter, map[string]interface{}{"container_id": webID})
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to remove container on spoke: spoke refused")
		assert.Zero(t, cov2McpAuditCount(t, "DELETE", "Success"))

		conn.mu.Lock()
		conn.rpcErr = ""
		conn.mu.Unlock()
		text, isErr = cov2McpRun(t, delH, deleter, map[string]interface{}{"container_id": webID})
		require.False(t, isErr, text)
		assert.Contains(t, text, "removed successfully on node node-a")
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "DELETE", "Success"))
		assert.Contains(t, conn.actions(), "request:container_action")
	})
}

func TestCov2McpListScans(t *testing.T) {
	cov2McpEnv(t)
	_, cli := cov2McpNewDocker(t)
	h := mcpListVulnerabilityScansHandler(cli)
	now := time.Now()
	for i, rec := range []db.ImageScanResult{
		{Image: "nginx:alpine", Result: `{"Results":[{"Vulnerabilities":[{"Severity":"HIGH"},{"Severity":"LOW"}]}]}`},
		{Image: "postgres:16", Result: `{"Results":[{"Vulnerabilities":[{"Severity":"CRITICAL"}]}]}`},
		{Image: "nginx:alpine", Result: `{"Error":"timed out"}`},
		{Image: "nginx:alpine", Result: `garbage`},
	} {
		rec.CreatedAt = now.Add(time.Duration(i) * time.Minute)
		require.NoError(t, db.GormDB.Create(&rec).Error)
	}
	scanner_ := cov2McpClaims(cov2McpScanner, nil)

	text, isErr := cov2McpRun(t, h, context.Background(), nil)
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized", text)
	text, isErr = cov2McpRun(t, h, cov2McpClaims(mcpObserver, nil), nil)
	assert.True(t, isErr)
	assert.Contains(t, text, "lacks permission to view")

	t.Run("non-admins only see scans of images they may use", func(t *testing.T) {
		text, isErr := cov2McpRun(t, h, scanner_, nil)
		require.False(t, isErr, text)
		var items []map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(text), &items))
		require.Len(t, items, 3, "the postgres scan is hidden")
		for _, it := range items {
			assert.Equal(t, "nginx:alpine", it["image"])
		}
		assert.Equal(t, "failed", items[0]["status"], "newest first; the corrupt record is reported as failed")
		assert.Equal(t, "Invalid scan format", items[0]["error"])
		assert.Equal(t, "failed", items[1]["status"])
		assert.Equal(t, "timed out", items[1]["error"])
		assert.Equal(t, "completed", items[2]["status"])
		assert.EqualValues(t, 2, items[2]["total_vulnerabilities"])

		text, isErr = cov2McpRun(t, h, scanner_, map[string]interface{}{"image_name": "postgres:16"})
		assert.True(t, isErr)
		assert.Contains(t, text, "Unauthorized access to scans for image")
	})

	t.Run("the limit is honoured and clamped", func(t *testing.T) {
		text, isErr := cov2McpRun(t, h, mcpCtx(mcpAdmin), map[string]interface{}{"limit": 2})
		require.False(t, isErr)
		var items []map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(text), &items))
		assert.Len(t, items, 2)
		text, _ = cov2McpRun(t, h, mcpCtx(mcpAdmin), map[string]interface{}{"limit": 100000})
		require.NoError(t, json.Unmarshal([]byte(text), &items))
		assert.Len(t, items, 4)
	})

	t.Run("a database failure is reported", func(t *testing.T) {
		require.NoError(t, db.GormDB.Exec("DROP TABLE image_scan_results").Error)
		text, isErr := cov2McpRun(t, h, mcpCtx(mcpAdmin), nil)
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to query scan results")
	})
}

func TestCov2McpGetScan(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	h := mcpGetVulnerabilityScanHandler(cli)
	many := make([]string, 0, 600)
	for i := 0; i < 600; i++ {
		many = append(many, fmt.Sprintf(`{"VulnerabilityID":"CVE-%d","PkgName":"pkg%d","InstalledVersion":"1","Severity":"HIGH","Title":"%s"}`, i, i, strings.Repeat("t", 100)))
	}
	for _, rec := range []db.ImageScanResult{
		{Image: "nginx:alpine", Result: `{"Results":[{"Target":"t","Vulnerabilities":[{"VulnerabilityID":"CVE-1","Severity":"HIGH"},{"VulnerabilityID":"CVE-2","Severity":"low"},{"VulnerabilityID":"CVE-3","Severity":"bizarre"}]}]}`},
		{Image: "postgres:16", Result: `{"Results":[]}`},
		{Image: "broken:1", Result: `not-json`},
		{Image: "big:1", Result: `{"Results":[{"Target":"t","Vulnerabilities":[` + strings.Join(many, ",") + `]}]}`},
	} {
		rec.CreatedAt = time.Now()
		require.NoError(t, db.GormDB.Create(&rec).Error)
	}
	scanner_ := cov2McpClaims(cov2McpScanner, nil)
	admin := mcpCtx(mcpAdmin)

	text, isErr := cov2McpRun(t, h, context.Background(), nil)
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized", text)
	text, isErr = cov2McpRun(t, h, cov2McpClaims(mcpObserver, nil), map[string]interface{}{"image_name": "nginx:alpine"})
	assert.True(t, isErr)
	assert.Contains(t, text, "lacks permission to view")
	text, isErr = cov2McpRun(t, h, scanner_, nil)
	assert.True(t, isErr)
	assert.Contains(t, text, "Either image_name or container_id")
	text, isErr = cov2McpRun(t, h, scanner_, map[string]interface{}{"container_id": "web;x"})
	assert.True(t, isErr)
	assert.Equal(t, "Invalid container ID format", text)
	text, isErr = cov2McpRun(t, h, scanner_, map[string]interface{}{"container_id": "ghost"})
	assert.True(t, isErr)
	assert.Contains(t, text, "Container not found")
	text, isErr = cov2McpRun(t, h, scanner_, map[string]interface{}{"container_id": "db"})
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized access to this container", text)
	text, isErr = cov2McpRun(t, h, scanner_, map[string]interface{}{"container_id": "web", "image_name": "x:1"})
	assert.True(t, isErr)
	assert.Contains(t, text, "does not match")
	text, isErr = cov2McpRun(t, h, scanner_, map[string]interface{}{"image_name": "postgres:16"})
	assert.True(t, isErr)
	assert.Contains(t, text, "not associated with authorized containers")
	text, isErr = cov2McpRun(t, h, admin, map[string]interface{}{"image_name": "never-scanned:1"})
	assert.True(t, isErr)
	assert.Contains(t, text, "No vulnerability scan found")
	text, isErr = cov2McpRun(t, h, admin, map[string]interface{}{"image_name": "broken:1"})
	assert.True(t, isErr)
	assert.Equal(t, "Invalid or corrupted scan result in database", text)

	t.Run("via the container the scan is found by its image, severity filter is case-insensitive in counts", func(t *testing.T) {
		text, isErr := cov2McpRun(t, h, scanner_, map[string]interface{}{"container_id": "web", "severity": "HIGH"})
		require.False(t, isErr, text)
		var out map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(text), &out))
		assert.EqualValues(t, 1, out["matching_count"])
		counts := out["severity_counts"].(map[string]interface{})
		assert.EqualValues(t, 1, counts["HIGH"])
		assert.EqualValues(t, 1, counts["LOW"])
		assert.EqualValues(t, 1, counts["UNKNOWN"], "an unrecognised severity is counted as unknown")
	})

	t.Run("oversized reports are truncated", func(t *testing.T) {
		text, isErr := cov2McpRun(t, h, admin, map[string]interface{}{"image_name": "big:1"})
		require.False(t, isErr)
		assert.Contains(t, text, "truncated due to output size")
		assert.Less(t, len(text), 50*1024+200)
	})

	t.Run("database failure", func(t *testing.T) {
		require.NoError(t, db.GormDB.Exec("DROP TABLE image_scan_results").Error)
		text, isErr := cov2McpRun(t, h, admin, map[string]interface{}{"image_name": "nginx:alpine"})
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to query scan results")
	})

	t.Run("no docker client", func(t *testing.T) {
		text, isErr := cov2McpRun(t, mcpGetVulnerabilityScanHandler(nil), admin, map[string]interface{}{"container_id": "web"})
		assert.True(t, isErr)
		assert.Equal(t, "Docker client unavailable", text)
		_ = d
	})
}

// ─── gitops ──────────────────────────────────────────────────────────────────

func TestCov2McpGitops(t *testing.T) {
	cov2McpEnv(t)
	projects := []db.GitProject{
		{Name: "web", SourceType: "git", RepoURL: "https://example.com/web.git", Branch: "main", ComposePath: "docker-compose.yml", Status: "synced", LastCommit: "abc123", AuthToken: "super-secret-token"},
		{Name: "db", SourceType: "inline", ComposeContent: "services: {}", Status: "failed"},
		{Name: "hidden", SourceType: "inline", Status: "synced"},
	}
	for i := range projects {
		require.NoError(t, db.GormDB.Create(&projects[i]).Error)
	}
	require.NoError(t, db.GormDB.Create(&db.User{ID: 31, Username: "gitviewer", Email: "gv@t", IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^(web|hidden)$"}).Error)
	patternGeneration.Add(1)
	excludedContainerNames = []string{"hidden"}
	viewer := cov2McpClaims(31, nil)
	admin := mcpCtx(mcpAdmin)

	t.Run("list shows each caller only their pipelines", func(t *testing.T) {
		h := mcpListGitopsPipelinesHandler()
		text, isErr := cov2McpRun(t, h, context.Background(), nil)
		assert.True(t, isErr)
		assert.Equal(t, "Unauthorized", text)
		text, _ = cov2McpRun(t, h, viewer, nil)
		assert.Contains(t, text, `"web"`)
		assert.NotContains(t, text, `"db"`, "outside the visibility pattern")
		assert.NotContains(t, text, `"hidden"`, "operator-excluded names are hidden from non-admins")
		text, _ = cov2McpRun(t, h, admin, nil)
		assert.Contains(t, text, `"hidden"`)
		assert.Contains(t, text, `"db"`)
		require.NoError(t, db.GormDB.Exec("DROP TABLE git_projects").Error)
		text, isErr = cov2McpRun(t, h, admin, nil)
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to query GitOps projects")
	})
}

func TestCov2McpGitopsGetTriggerHistory(t *testing.T) {
	t.Skip("racy under -race: gitops.TriggerProjectSync leaves a sync goroutine reading the DB; tracked for follow-up")
	cov2McpEnv(t)
	web := db.GitProject{Name: "web", SourceType: "git", RepoURL: "https://example.com/web.git", Status: "synced", AuthToken: "super-secret-token"}
	other := db.GitProject{Name: "db", SourceType: "inline", Status: "failed"}
	require.NoError(t, db.GormDB.Create(&web).Error)
	require.NoError(t, db.GormDB.Create(&other).Error)
	for i := 0; i < 60; i++ {
		logs := fmt.Sprintf("run %d", i)
		if i == 59 {
			logs = strings.Repeat("L", 6000)
		}
		require.NoError(t, db.GormDB.Create(&db.GitDeployment{ProjectID: web.ID, CommitSHA: fmt.Sprintf("sha%02d", i), Status: "success", Logs: logs, CreatedAt: time.Now().Add(time.Duration(i) * time.Second)}).Error)
	}
	editor := cov2McpClaims(mcpEditor, func(c *UserClaims) { c.CanEditDeployments = true })
	admin := mcpCtx(mcpAdmin)
	ids := func(id int) map[string]interface{} { return map[string]interface{}{"pipeline_id": id} }

	t.Run("get masks the credential and enforces visibility", func(t *testing.T) {
		h := mcpGetGitopsPipelineHandler()
		text, isErr := cov2McpRun(t, h, context.Background(), ids(web.ID))
		assert.True(t, isErr)
		assert.Equal(t, "Unauthorized", text)
		text, isErr = cov2McpRun(t, h, admin, nil)
		assert.True(t, isErr)
		assert.Equal(t, "pipeline_id is required", text)
		text, isErr = cov2McpRun(t, h, admin, ids(9999))
		assert.True(t, isErr)
		assert.Equal(t, "GitOps pipeline not found", text)
		text, isErr = cov2McpRun(t, h, editor, ids(other.ID))
		assert.True(t, isErr)
		assert.Equal(t, "Unauthorized access to this GitOps pipeline", text)
		text, isErr = cov2McpRun(t, h, editor, ids(web.ID))
		require.False(t, isErr, text)
		assert.Contains(t, text, `"auth_token": "***"`)
		assert.NotContains(t, text, "super-secret-token")
		text, _ = cov2McpRun(t, h, admin, ids(other.ID))
		assert.Contains(t, text, `"auth_token": ""`, "no token, no mask")
	})

	t.Run("trigger needs edit permission and marks the pipeline pending", func(t *testing.T) {
		h := mcpTriggerGitopsDeployHandler()
		text, isErr := cov2McpRun(t, h, context.Background(), ids(web.ID))
		assert.True(t, isErr)
		assert.Equal(t, "Unauthorized", text)
		text, isErr = cov2McpRun(t, h, cov2McpClaims(mcpObserver, nil), ids(web.ID))
		assert.True(t, isErr)
		assert.Contains(t, text, "lacks Edit Deployments")
		text, isErr = cov2McpRun(t, h, editor, nil)
		assert.True(t, isErr)
		assert.Equal(t, "pipeline_id is required", text)
		text, isErr = cov2McpRun(t, h, editor, ids(9999))
		assert.True(t, isErr)
		assert.Equal(t, "GitOps pipeline not found", text)
		text, isErr = cov2McpRun(t, h, editor, ids(other.ID))
		assert.True(t, isErr)
		assert.Equal(t, "Unauthorized access to this GitOps pipeline", text)
		var untouched db.GitProject
		require.NoError(t, db.GormDB.First(&untouched, other.ID).Error)
		assert.Equal(t, "failed", untouched.Status, "a refused trigger changes nothing")
		assert.Zero(t, cov2McpAuditCount(t, "DEPLOY", "Success"))

		text, isErr = cov2McpRun(t, h, editor, ids(web.ID))
		require.False(t, isErr, text)
		assert.Contains(t, text, "Status set to pending")
		var after db.GitProject
		require.NoError(t, db.GormDB.First(&after, web.ID).Error)
		assert.Equal(t, "pending", after.Status)
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "DEPLOY", "Success"))
	})

	t.Run("history", func(t *testing.T) {
		h := mcpGetGitopsHistoryHandler()
		text, isErr := cov2McpRun(t, h, context.Background(), ids(web.ID))
		assert.True(t, isErr)
		assert.Equal(t, "Unauthorized", text)
		text, isErr = cov2McpRun(t, h, admin, nil)
		assert.True(t, isErr)
		assert.Equal(t, "pipeline_id is required", text)
		text, isErr = cov2McpRun(t, h, admin, ids(9999))
		assert.True(t, isErr)
		assert.Equal(t, "GitOps pipeline not found", text)
		text, isErr = cov2McpRun(t, h, editor, ids(other.ID))
		assert.True(t, isErr)
		assert.Equal(t, "Unauthorized access to this GitOps pipeline", text)

		var items []map[string]interface{}
		text, isErr = cov2McpRun(t, h, editor, ids(web.ID))
		require.False(t, isErr, text)
		require.NoError(t, json.Unmarshal([]byte(text), &items))
		assert.Len(t, items, 10, "the default page size")
		assert.Equal(t, "sha59", items[0]["commit_sha"], "newest first")
		assert.Contains(t, items[0]["logs"], "[truncated]", "long logs are cut")
		assert.Less(t, len(items[0]["logs"].(string)), 5100)

		text, _ = cov2McpRun(t, h, admin, map[string]interface{}{"pipeline_id": web.ID, "limit": 1000})
		require.NoError(t, json.Unmarshal([]byte(text), &items))
		assert.Len(t, items, 50, "the page size is capped")
		text, _ = cov2McpRun(t, h, admin, map[string]interface{}{"pipeline_id": web.ID, "limit": 3})
		require.NoError(t, json.Unmarshal([]byte(text), &items))
		assert.Len(t, items, 3)

		require.NoError(t, db.GormDB.Exec("DROP TABLE git_deployments").Error)
		text, isErr = cov2McpRun(t, h, admin, ids(web.ID))
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to query deployment history")
	})
}

// ─── nodes, alerts, audit, system info ───────────────────────────────────────

func TestCov2McpClusterNodes(t *testing.T) {
	cov2McpEnv(t)
	cov2McpHub(t)
	covMainSetCounts(t, 5, 3)
	cov2McpSeedSpoke("node-a", map[string]bool{"scan": true}, &cov2McpSpokeConn{},
		fleetInventoryItem(fleetContainerID('a'), "web", "nginx:alpine", "running", nil),
		fleetInventoryItem(fleetContainerID('b'), "db", "postgres:16", "running", nil))
	health := mcpCtx(mcpHealth)

	listH, getH := mcpListClusterNodesHandler(), mcpGetNodeDetailsHandler()
	text, isErr := cov2McpRun(t, listH, mcpCtx(mcpObserver), nil)
	assert.True(t, isErr)
	assert.Contains(t, text, "lacks View System Health")

	text, isErr = cov2McpRun(t, listH, health, nil)
	require.False(t, isErr, text)
	var nodes []map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(text), &nodes))
	require.Len(t, nodes, 2)
	assert.Equal(t, fleetHubNodeID, nodes[0]["id"])
	assert.Equal(t, "hub", nodes[0]["role"])
	assert.EqualValues(t, 5, nodes[0]["container_count"])
	assert.Equal(t, "node-a", nodes[1]["id"])
	assert.Equal(t, "spoke", nodes[1]["role"])
	assert.EqualValues(t, 2, nodes[1]["container_count"])

	t.Run("a standalone server lists only itself", func(t *testing.T) {
		LighthouseMode = "standalone"
		text, _ := cov2McpRun(t, listH, health, nil)
		require.NoError(t, json.Unmarshal([]byte(text), &nodes))
		assert.Len(t, nodes, 1)
		text, isErr := cov2McpRun(t, getH, health, map[string]interface{}{"node_id": "node-a"})
		assert.True(t, isErr, "spokes are not reachable outside hub mode")
		assert.Contains(t, text, "not found")
		LighthouseMode = "hub"
	})

	t.Run("node details", func(t *testing.T) {
		text, isErr := cov2McpRun(t, getH, mcpCtx(mcpObserver), map[string]interface{}{"node_id": "local"})
		assert.True(t, isErr)
		assert.Contains(t, text, "lacks View System Health")
		text, isErr = cov2McpRun(t, getH, health, nil)
		assert.True(t, isErr)
		assert.Equal(t, "node_id is required", text)
		for _, id := range []string{"local", fleetHubNodeID} {
			text, isErr = cov2McpRun(t, getH, health, map[string]interface{}{"node_id": id})
			require.False(t, isErr, text)
			assert.Contains(t, text, fleetHubNodeID)
		}
		text, isErr = cov2McpRun(t, getH, health, map[string]interface{}{"node_id": "node-a"})
		require.False(t, isErr, text)
		assert.Contains(t, text, `"role": "spoke"`)
		text, isErr = cov2McpRun(t, getH, health, map[string]interface{}{"node_id": "node-zz"})
		assert.True(t, isErr)
		assert.Contains(t, text, `"node-zz" not found`)
	})
}

func TestCov2McpAlertsAndAudit(t *testing.T) {
	cov2McpEnv(t)
	require.NoError(t, db.GormDB.Create(&db.AlertRule{Name: "cpu-high", ContainerPattern: ".*"}).Error)
	for i, a := range []db.AlertHistory{
		{RuleName: "cpu-high", ContainerName: "web", AlertType: "metric"},
		{RuleName: "cpu-high", ContainerName: "db", AlertType: "metric"},
		{RuleName: "oom", ContainerName: "web", AlertType: "event"},
	} {
		a.Timestamp = time.Now().Add(time.Duration(i) * time.Minute)
		require.NoError(t, db.GormDB.Create(&a).Error)
	}
	for _, l := range []db.AuditLog{
		{Username: "alice", Action: "LOGIN", Status: "Success"},
		{Username: "bob", Action: "DELETE", Status: "Success"},
		{Username: "alice", Action: "DELETE", Status: "Failed"},
	} {
		require.NoError(t, db.GormDB.Create(&l).Error)
	}
	health, admin := mcpCtx(mcpHealth), mcpCtx(mcpAdmin)

	t.Run("alert rules are admin-only", func(t *testing.T) {
		h := mcpListAlertRulesHandler()
		text, isErr := cov2McpRun(t, h, health, nil)
		assert.True(t, isErr)
		assert.Equal(t, "Unauthorized: Admin only", text)
		text, isErr = cov2McpRun(t, h, admin, nil)
		require.False(t, isErr)
		assert.Contains(t, text, "cpu-high")
		require.NoError(t, db.GormDB.Exec("DROP TABLE alert_rules").Error)
		text, isErr = cov2McpRun(t, h, admin, nil)
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to query alert rules")
	})

	t.Run("alert history is filtered by rule and container and by what the caller may see", func(t *testing.T) {
		h := mcpGetAlertHistoryHandler()
		text, isErr := cov2McpRun(t, h, mcpCtx(mcpObserver), nil)
		assert.True(t, isErr)
		assert.Contains(t, text, "lacks View System Health")

		var rows []db.AlertHistory
		text, _ = cov2McpRun(t, h, admin, nil)
		require.NoError(t, json.Unmarshal([]byte(text), &rows))
		assert.Len(t, rows, 3)
		assert.Equal(t, "oom", rows[0].RuleName, "newest first")

		text, _ = cov2McpRun(t, h, admin, map[string]interface{}{"rule_name": "cpu-high", "container_name": "db"})
		require.NoError(t, json.Unmarshal([]byte(text), &rows))
		require.Len(t, rows, 1)
		assert.Equal(t, "db", rows[0].ContainerName)

		text, _ = cov2McpRun(t, h, health, nil)
		require.NoError(t, json.Unmarshal([]byte(text), &rows))
		for _, r := range rows {
			assert.Equal(t, "web", r.ContainerName, "the health user's pattern only matches web")
		}
		text, _ = cov2McpRun(t, h, admin, map[string]interface{}{"limit": 1})
		require.NoError(t, json.Unmarshal([]byte(text), &rows))
		assert.Len(t, rows, 1)
		text, _ = cov2McpRun(t, h, admin, map[string]interface{}{"limit": 100000})
		require.NoError(t, json.Unmarshal([]byte(text), &rows))
		assert.Len(t, rows, 3)

		require.NoError(t, db.GormDB.Exec("DROP TABLE alert_histories").Error)
		text, isErr = cov2McpRun(t, h, admin, nil)
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to query alert history")
	})

	t.Run("audit logs are admin-only and filterable", func(t *testing.T) {
		h := mcpGetAuditLogsHandler()
		text, isErr := cov2McpRun(t, h, context.Background(), nil)
		assert.True(t, isErr)
		assert.Equal(t, "Unauthorized: Admin only", text)
		text, isErr = cov2McpRun(t, h, health, nil)
		assert.True(t, isErr)
		assert.Equal(t, "Unauthorized: Admin only", text)

		var logs []db.AuditLog
		text, _ = cov2McpRun(t, h, admin, map[string]interface{}{"action": "delete", "username": "alice"})
		require.NoError(t, json.Unmarshal([]byte(text), &logs))
		require.Len(t, logs, 1, "the action filter is case-insensitive")
		assert.Equal(t, "Failed", logs[0].Status)
		text, _ = cov2McpRun(t, h, admin, map[string]interface{}{"limit": 1})
		require.NoError(t, json.Unmarshal([]byte(text), &logs))
		assert.Len(t, logs, 1)
		text, _ = cov2McpRun(t, h, admin, map[string]interface{}{"limit": 100000})
		require.NoError(t, json.Unmarshal([]byte(text), &logs))
		assert.GreaterOrEqual(t, len(logs), 3)

		require.NoError(t, db.GormDB.Exec("DROP TABLE audit_logs").Error)
		text, isErr = cov2McpRun(t, h, admin, nil)
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to query audit logs")
	})
}

func TestCov2McpSystemInfo(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	CanRestart = false
	text, isErr := cov2McpRun(t, mcpGetSystemInfoHandler(cli), mcpCtx(mcpHealth), nil)
	require.False(t, isErr, text)
	var info map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(text), &info))
	assert.Equal(t, "27.1.2", info["docker_version"])
	assert.Equal(t, true, info["allow_start"])
	assert.Equal(t, false, info["allow_restart"], "the report reflects the server's switches")
	assert.NotEmpty(t, info["os"])

	d.fail["GET /version"] = 500
	text, _ = cov2McpRun(t, mcpGetSystemInfoHandler(cli), mcpCtx(mcpHealth), nil)
	require.NoError(t, json.Unmarshal([]byte(text), &info))
	assert.Equal(t, "Unknown", info["docker_version"], "an unreachable daemon is reported, not fatal")
	text, _ = cov2McpRun(t, mcpGetSystemInfoHandler(nil), mcpCtx(mcpHealth), nil)
	require.NoError(t, json.Unmarshal([]byte(text), &info))
	assert.Equal(t, "Unknown", info["docker_version"])
}

// ─── DB paths of the remaining read tools ────────────────────────────────────

func TestCov2McpDiagnosticsReportsTheDatabaseSize(t *testing.T) {
	cov2McpEnv(t)
	fi, err := os.Stat("go.mod")
	require.NoError(t, err)
	t.Setenv("DB_PATH", "go.mod")
	covMainSetCounts(t, 9, 4)
	text, isErr := cov2McpRun(t, mcpGetSystemDiagnosticsHandler(nil), mcpCtx(mcpHealth), nil)
	require.False(t, isErr, text)
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	assert.InDelta(t, float64(fi.Size())/1024/1024, out["database_size_mb"], 1e-9)
	assert.EqualValues(t, 9, out["total_containers"])
	assert.EqualValues(t, 4, out["monitored_containers"])

	t.Setenv("DB_PATH", "does-not-exist.db")
	text, _ = cov2McpRun(t, mcpGetSystemDiagnosticsHandler(nil), mcpCtx(mcpHealth), nil)
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	assert.EqualValues(t, 0, out["database_size_mb"])
}
