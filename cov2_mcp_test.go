package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

// Extra users seeded on top of setupMCPAuthzDB. Both see only "web".
const (
	cov2McpScanner   = 21 // may run vulnerability scans
	cov2McpRestarter = 22 // may restart containers
)

type cov2McpCtr struct {
	ID, Name, Image string
	Running, Tty    bool
	Mem, NanoCPUs   int64
	Labels          map[string]string
}

// cov2McpDocker is a programmable Docker daemon. fail maps a substring of
// "METHOD /path" to an HTTP status (-1 drops the connection); body maps one to
// a canned 200 response.
type cov2McpDocker struct {
	mu    sync.Mutex
	ctrs  []cov2McpCtr
	fail  map[string]int
	body  map[string]string
	calls []string

	logs         []byte
	statsBody    string
	archive      []byte
	archiveDir   bool
	putPath      string
	putTarName   string
	putTarBody   string
	putTarMode   int64
	putCopyIDs   string
	pullAndRetr  bool
	createCalls  int
	createBodies []string
	createNames  []string
	updateBodies []string
	pullAuth     []string
	execExit     int
	execExitSeq  []int
	execRunning  int
}

func cov2McpMux(stream byte, s string) []byte {
	var buf bytes.Buffer
	hdr := []byte{stream, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(hdr[4:], uint32(len(s)))
	buf.Write(hdr)
	buf.WriteString(s)
	return buf.Bytes()
}

func cov2McpNewDocker(t *testing.T) (*cov2McpDocker, *client.Client) {
	t.Helper()
	d := &cov2McpDocker{
		ctrs: []cov2McpCtr{
			{ID: "id-web", Name: "web", Image: "nginx:alpine", Running: true},
			{ID: "id-db", Name: "db", Image: "postgres:16", Running: true},
			{ID: "id-self", Name: "lighthouse", Image: "lighthouse:latest", Running: true},
		},
		fail:      map[string]int{},
		body:      map[string]string{},
		statsBody: `{"read":"2026-01-01T00:00:00Z","cpu_stats":{"cpu_usage":{"total_usage":2000},"system_cpu_usage":4000,"online_cpus":2},"precpu_stats":{"cpu_usage":{"total_usage":1000},"system_cpu_usage":2000},"memory_stats":{"usage":3000,"limit":10000,"stats":{"inactive_file":1000}},"networks":{"eth0":{"rx_bytes":10,"tx_bytes":20},"eth1":{"rx_bytes":1,"tx_bytes":2}},"blkio_stats":{"io_service_bytes_recursive":[{"op":"Read","value":5},{"op":"write","value":7},{"op":"sync","value":9}]}}`,
		logs:      append(cov2McpMux(1, "out line\n"), cov2McpMux(2, "err line\n")...),
	}
	return d, mockDockerClientWithRoundTripper(t, d.handler)
}

func (d *cov2McpDocker) find(ref string) *cov2McpCtr {
	for i := range d.ctrs {
		if d.ctrs[i].ID == ref || d.ctrs[i].Name == ref {
			return &d.ctrs[i]
		}
	}
	return nil
}

func (d *cov2McpDocker) called(sub string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, c := range d.calls {
		if strings.Contains(c, sub) {
			n++
		}
	}
	return n
}

func (d *cov2McpDocker) handler(req *http.Request) (*http.Response, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := versionPrefixRE.ReplaceAllString(req.URL.Path, "")
	key := req.Method + " " + p
	d.calls = append(d.calls, key)
	for sub, st := range d.fail {
		if strings.Contains(key, sub) {
			if st < 0 {
				return nil, errors.New("connection reset by peer")
			}
			return errResponse(st, "injected failure: "+sub), nil
		}
	}
	for sub, b := range d.body {
		if strings.Contains(key, sub) {
			return makeResponse(http.StatusOK, b), nil
		}
	}

	switch {
	case req.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
		return editorJSONResponse(201, map[string]string{"Id": "exec-1"}), nil
	case req.Method == http.MethodGet && strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/json"):
		running := d.execRunning > 0
		if running {
			d.execRunning--
		}
		code := d.execExit
		if !running && len(d.execExitSeq) > 0 {
			code, d.execExitSeq = d.execExitSeq[0], d.execExitSeq[1:]
		}
		return editorJSONResponse(200, map[string]interface{}{"ExitCode": code, "Running": running}), nil
	case key == "GET /containers/json":
		items := []map[string]interface{}{}
		for _, c := range d.ctrs {
			state := "exited"
			if c.Running {
				state = "running"
			}
			items = append(items, map[string]interface{}{"Id": c.ID, "Names": []string{"/" + c.Name}, "Image": c.Image, "State": state, "Status": "Up", "Labels": c.Labels})
		}
		return editorJSONResponse(200, items), nil
	case req.Method == http.MethodGet && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/json"):
		ref := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/json")
		c := d.find(ref)
		if c == nil {
			return errResponse(404, "No such container: "+ref), nil
		}
		return editorJSONResponse(200, map[string]interface{}{
			"Id": c.ID, "Name": "/" + c.Name,
			"State":      map[string]interface{}{"Running": c.Running},
			"Config":     map[string]interface{}{"Image": c.Image, "Tty": c.Tty, "Env": []string{"DB_PASSWORD=hunter2", "MODE=prod"}},
			"HostConfig": map[string]interface{}{"Memory": c.Mem, "NanoCPUs": c.NanoCPUs},
		}), nil
	case req.Method == http.MethodGet && strings.HasSuffix(p, "/logs"):
		return makeResponse(http.StatusOK, string(d.logs)), nil
	case req.Method == http.MethodGet && strings.HasSuffix(p, "/stats"):
		return makeResponse(http.StatusOK, d.statsBody), nil
	case req.Method == http.MethodPost && strings.HasSuffix(p, "/containers/create"):
		d.createCalls++
		if req.Body != nil {
			b, _ := io.ReadAll(req.Body)
			d.createBodies = append(d.createBodies, string(b))
			d.createNames = append(d.createNames, req.URL.Query().Get("name"))
		}
		if d.pullAndRetr && d.createCalls == 1 {
			return errResponse(404, "No such image: "+"x"), nil
		}
		return editorJSONResponse(201, map[string]interface{}{"Id": "abcdef1234567890abcdef", "Warnings": []string{}}), nil
	case req.Method == http.MethodPost && p == "/images/create":
		d.pullAuth = append(d.pullAuth, req.Header.Get("X-Registry-Auth"))
		return makeResponse(http.StatusOK, `{"status":"pulled"}`), nil
	case req.Method == http.MethodPost && (strings.HasSuffix(p, "/start") || strings.HasSuffix(p, "/stop") || strings.HasSuffix(p, "/restart")):
		return makeResponse(http.StatusNoContent, ``), nil
	case req.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		return makeResponse(http.StatusNoContent, ``), nil
	case req.Method == http.MethodPost && strings.HasSuffix(p, "/update"):
		if req.Body != nil {
			b, _ := io.ReadAll(req.Body)
			d.updateBodies = append(d.updateBodies, string(b))
		}
		return editorJSONResponse(200, map[string]interface{}{"Warnings": []string{}}), nil
	case req.Method == http.MethodPost && p == "/containers/prune":
		return makeResponse(http.StatusOK, `{"ContainersDeleted":["old1"],"SpaceReclaimed":10}`), nil
	case req.Method == http.MethodPost && p == "/images/prune":
		return makeResponse(http.StatusOK, `{"ImagesDeleted":[{"Untagged":"old:1"}],"SpaceReclaimed":20}`), nil
	case req.Method == http.MethodPost && p == "/volumes/prune":
		return makeResponse(http.StatusOK, `{"VolumesDeleted":["oldvol"],"SpaceReclaimed":30}`), nil
	case req.Method == http.MethodPost && p == "/networks/prune":
		return makeResponse(http.StatusOK, `{"NetworksDeleted":["oldnet"]}`), nil
	case req.Method == http.MethodPost && p == "/build/prune":
		return makeResponse(http.StatusOK, `{"CachesDeleted":["c"],"SpaceReclaimed":40}`), nil
	case req.Method == http.MethodGet && p == "/system/df":
		return makeResponse(http.StatusOK, `{"LayersSize":100,"Images":[{"Id":"i1","Size":1000,"Containers":0},{"Id":"i2","Size":500,"Containers":1}],"Containers":[{"Id":"c1","SizeRw":10}],"Volumes":[{"Name":"v1","UsageData":{"Size":300,"RefCount":0}}],"BuildCache":[{"ID":"b","Size":50,"InUse":false}]}`), nil
	case req.Method == http.MethodGet && p == "/version":
		return makeResponse(http.StatusOK, `{"Version":"27.1.2","ApiVersion":"1.41"}`), nil
	case req.Method == http.MethodGet && p == "/images/json":
		return makeResponse(http.StatusOK, `[{"Id":"img1"}]`), nil
	case req.Method == http.MethodGet && p == "/volumes":
		return makeResponse(http.StatusOK, `{"Volumes":[{"Name":"v1"}]}`), nil
	case req.Method == http.MethodGet && p == "/networks":
		return makeResponse(http.StatusOK, `[{"Id":"n1"}]`), nil
	case req.Method == http.MethodGet && strings.HasPrefix(p, "/images/") && strings.HasSuffix(p, "/json"):
		return makeResponse(http.StatusOK, `{"Id":"sha256:img","RepoTags":["alpine:latest"]}`), nil
	case req.Method == http.MethodDelete && strings.HasPrefix(p, "/images/"):
		return makeResponse(http.StatusOK, `[{"Untagged":"alpine:latest"}]`), nil
	case req.Method == http.MethodGet && strings.HasPrefix(p, "/volumes/"):
		return makeResponse(http.StatusOK, `{"Name":"v1","Driver":"local"}`), nil
	case req.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		return makeResponse(http.StatusOK, `{"Id":"n1","Name":"bridge"}`), nil
	case req.Method == http.MethodGet && strings.HasSuffix(p, "/archive"):
		mode := 420
		if d.archiveDir {
			mode = 2147484141 // os.ModeDir | 0755
		}
		stat, _ := json.Marshal(map[string]interface{}{"name": "f", "size": 5, "mode": mode, "mtime": "2026-01-01T00:00:00Z"})
		resp := makeResponse(http.StatusOK, string(d.archive))
		resp.Header.Set("X-Docker-Container-Path-Stat", base64.StdEncoding.EncodeToString(stat))
		return resp, nil
	case req.Method == http.MethodPut && strings.HasSuffix(p, "/archive"):
		d.putPath = req.URL.Query().Get("path")
		tr := tar.NewReader(req.Body)
		if hdr, err := tr.Next(); err == nil {
			d.putTarName = hdr.Name
			d.putTarMode = hdr.Mode
			d.putCopyIDs = req.URL.Query().Get("copyUIDGID")
			b, _ := io.ReadAll(tr)
			d.putTarBody = string(b)
		}
		return makeResponse(http.StatusOK, ``), nil
	}
	return errResponse(404, "not mocked: "+key), nil
}

// cov2McpEnv resets the database (with the standard MCP users plus two more),
// opens every ALLOW_* switch and restores the globals it touches.
func cov2McpEnv(t *testing.T) {
	t.Helper()
	setMCPGlobals(t, true, true, true, true)
	prevRestart, prevMode := CanRestart, LighthouseMode
	CanRestart, LighthouseMode = true, "standalone"
	t.Cleanup(func() { CanRestart, LighthouseMode = prevRestart, prevMode })
	setupMCPAuthzDB(t)
	for _, u := range []db.User{
		{ID: cov2McpScanner, Username: "scanner", Email: "scanner@t", IsActive: true, CanRunScans: true, IsRestrictedAccess: true, AllowedContainers: "^web$"},
		{ID: cov2McpRestarter, Username: "restarter", Email: "restarter@t", IsActive: true, CanRestart: true, IsRestrictedAccess: true, AllowedContainers: "^web$"},
	} {
		u := u
		require.NoError(t, db.GormDB.Create(&u).Error)
	}
	patternGeneration.Add(1)
}

// cov2McpClaims builds the context claims the older tools read directly.
func cov2McpClaims(id int, mutate func(*UserClaims)) context.Context {
	c := &UserClaims{ID: id, Username: "u"}
	if mutate != nil {
		mutate(c)
	}
	return context.WithValue(context.Background(), "userClaims", c)
}

func cov2McpAdminCtx() context.Context {
	return cov2McpClaims(mcpAdmin, func(c *UserClaims) { c.IsAdmin = true })
}

func cov2McpRun(t *testing.T, h server.ToolHandlerFunc, ctx context.Context, args map[string]interface{}) (string, bool) {
	t.Helper()
	res, err := h(ctx, mockMCPRequestWithMap("tool", args))
	require.NoError(t, err)
	require.NotNil(t, res)
	return resultText(res), res.IsError
}

func cov2McpAuditCount(t *testing.T, action, status string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("action = ? AND status = ?", action, status).Count(&n).Error)
	return n
}

// ─── helpers: argument parsing ───────────────────────────────────────────────

func TestCov2McpArgumentParsers(t *testing.T) {
	req := func(args interface{}) mcp.CallToolRequest {
		r := mcp.CallToolRequest{}
		r.Params.Arguments = args
		return r
	}

	t.Run("strings are trimmed, raw strings are not", func(t *testing.T) {
		r := req(map[string]interface{}{"a": "  x  ", "n": 5})
		assert.Equal(t, "x", getMCPStringParam(r, "a"))
		assert.Equal(t, "", getMCPStringParam(r, "n"), "a non-string value is not a string")
		assert.Equal(t, "", getMCPStringParam(r, "missing"))
		assert.Equal(t, "  x  ", getMCPRawStringParam(r, "a"))
		assert.Equal(t, "", getMCPRawStringParam(r, "n"))
		assert.Equal(t, "", getMCPRawStringParam(req(nil), "a"))
	})

	t.Run("bools accept real booleans and the string true only", func(t *testing.T) {
		r := req(map[string]interface{}{"t": true, "s": " TRUE ", "f": "no", "n": 1})
		assert.True(t, getMCPBoolParam(r, "t"))
		assert.True(t, getMCPBoolParam(r, "s"))
		assert.False(t, getMCPBoolParam(r, "f"))
		assert.False(t, getMCPBoolParam(r, "missing"))
	})

	t.Run("ints accept numbers and numeric strings, never zero or negatives", func(t *testing.T) {
		r := req(map[string]interface{}{"f": float64(7), "i": 8, "i64": int64(9), "s": " 12 ", "bad": "abc", "neg": -3, "zero": 0, "fz": float64(0)})
		assert.Equal(t, 7, getMCPIntParam(r, "f", 1))
		assert.Equal(t, 8, getMCPIntParam(r, "i", 1))
		assert.Equal(t, 9, getMCPIntParam(r, "i64", 1))
		assert.Equal(t, 12, getMCPIntParam(r, "s", 1))
		for _, k := range []string{"bad", "neg", "zero", "fz", "missing"} {
			assert.Equal(t, 42, getMCPIntParam(r, k, 42), k)
		}
	})

	t.Run("argument maps of other types yield nothing", func(t *testing.T) {
		assert.Nil(t, getMCPArguments(req(nil)))
		assert.Nil(t, getMCPArguments(req([]string{"x"})))
		assert.Equal(t, 5, getMCPIntParam(req([]string{"x"}), "k", 5))
	})
}

func TestCov2McpSummarizeVulnerabilities(t *testing.T) {
	sum, msg := summarizeVulnerabilities(`{"Results":[{"Vulnerabilities":[{"Severity":"critical"},{"Severity":"HIGH"},{"Severity":"Medium"},{"Severity":"LOW"},{"Severity":"weird"},{"Severity":""}]},{"Vulnerabilities":[{"Severity":"HIGH"}]},{}]}`)
	assert.Empty(t, msg)
	assert.Equal(t, mcpVulnSummary{TotalCount: 7, Critical: 1, High: 2, Medium: 1, Low: 1, Unknown: 2}, sum)

	_, msg = summarizeVulnerabilities(`not json`)
	assert.Equal(t, "Invalid scan format", msg)
	_, msg = summarizeVulnerabilities(`{"Error":"trivy blew up"}`)
	assert.Equal(t, "trivy blew up", msg)

	sum, msg = summarizeVulnerabilitiesFromMap(map[string]interface{}{"Results": []interface{}{map[string]interface{}{"Vulnerabilities": []interface{}{map[string]interface{}{"Severity": "LOW"}}}}})
	assert.Empty(t, msg)
	assert.Equal(t, 1, sum.Low)
	_, msg = summarizeVulnerabilitiesFromMap(map[string]interface{}{"bad": make(chan int)})
	assert.Contains(t, msg, "unsupported type")
}

func TestCov2McpImageAuthorizedAndVisibleImages(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	d.ctrs = append(d.ctrs,
		cov2McpCtr{ID: "id-w2", Name: "web", Image: "redis", Running: true},
		cov2McpCtr{ID: "id-x", Name: "excl", Image: "secret-img", Running: true})
	excludedContainerNames = []string{"excl"}

	// The canonical reference makes "redis" and "redis:latest" the same image.
	imgs, err := getMCPUserAuthorizedImages(context.Background(), cli, mcpStarter, false)
	require.NoError(t, err)
	assert.True(t, mcpImageAuthorized(imgs, "nginx:alpine"))
	assert.True(t, mcpImageAuthorized(imgs, "redis:latest"))
	assert.True(t, mcpImageAuthorized(imgs, "docker.io/library/redis"))
	assert.False(t, mcpImageAuthorized(imgs, "postgres:16"), "image of a container the user cannot see")
	assert.False(t, mcpImageAuthorized(imgs, "secret-img"), "image of an excluded container")
	assert.False(t, mcpImageAuthorized(imgs, "lighthouse:latest"), "the platform image is never listed")

	// Admins and nil sets permit everything.
	all, err := getMCPUserAuthorizedImages(context.Background(), cli, mcpAdmin, true)
	require.NoError(t, err)
	assert.Nil(t, all)
	assert.True(t, mcpImageAuthorized(nil, "anything"))
	assert.False(t, mcpImageAuthorized(map[string]bool{}, "anything"), "an empty (non-nil) set permits nothing")

	// A Docker outage leaves the user with no images rather than all of them.
	d.fail["GET /containers/json"] = 500
	imgs, err = getMCPUserAuthorizedImages(context.Background(), cli, mcpStarter, false)
	require.NoError(t, err)
	assert.False(t, mcpImageAuthorized(imgs, "nginx:alpine"))
	imgs, _ = getMCPUserAuthorizedImages(context.Background(), nil, mcpStarter, false)
	assert.False(t, mcpImageAuthorized(imgs, "nginx:alpine"))
}

func TestCov2McpUserScanAuthorized(t *testing.T) {
	cov2McpEnv(t)
	teamID := uint(7)
	require.NoError(t, db.GormDB.Create(&db.Team{ID: teamID, Name: "scanteam", CanRunScans: true}).Error)
	require.NoError(t, db.GormDB.Create(&db.User{ID: 30, Username: "teamscan", Email: "ts@t", IsActive: true, TeamID: &teamID}).Error)

	assert.True(t, isUserScanAuthorized(&UserClaims{ID: mcpObserver}, true), "admin flag passed in")
	assert.True(t, isUserScanAuthorized(&UserClaims{ID: mcpObserver, IsAdmin: true}, false), "admin claim")
	assert.True(t, isUserScanAuthorized(&UserClaims{ID: mcpObserver, CanRunScans: true}, false), "scan claim")
	assert.True(t, isUserScanAuthorized(&UserClaims{ID: cov2McpScanner}, false), "scan permission recorded on the account")
	assert.True(t, isUserScanAuthorized(&UserClaims{ID: 30}, false), "scan permission inherited from the team")
	assert.True(t, isUserScanAuthorized(&UserClaims{ID: mcpAdmin}, false), "database admin")
	assert.False(t, isUserScanAuthorized(&UserClaims{ID: mcpObserver}, false))
	assert.False(t, isUserScanAuthorized(&UserClaims{ID: mcpUnknown}, false), "unknown account")
}

// ─── container reads ─────────────────────────────────────────────────────────

func TestCov2McpLogsAndInspect(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	d.ctrs = append(d.ctrs, cov2McpCtr{ID: "id-tty", Name: "tty", Image: "alpine", Running: true, Tty: true})
	logs, inspect := mcpGetContainerLogsHandler(cli), mcpInspectContainerHandler(cli)
	admin := cov2McpAdminCtx()
	observer := cov2McpClaims(mcpObserver, nil)

	for name, h := range map[string]server.ToolHandlerFunc{"logs": logs, "inspect": inspect} {
		t.Run(name+"/rejections", func(t *testing.T) {
			text, isErr := cov2McpRun(t, h, context.Background(), map[string]interface{}{"container_id": "web"})
			assert.True(t, isErr)
			assert.Equal(t, "Unauthorized", text)

			text, isErr = cov2McpRun(t, h, admin, nil)
			assert.True(t, isErr)
			assert.Equal(t, "container_id is required", text)

			text, isErr = cov2McpRun(t, h, admin, map[string]interface{}{"container_id": "web; rm -rf /"})
			assert.True(t, isErr)
			assert.Equal(t, "Invalid container_id", text)

			text, isErr = cov2McpRun(t, h, admin, map[string]interface{}{"container_id": "ghost"})
			assert.True(t, isErr)
			assert.Contains(t, text, "not found")

			text, isErr = cov2McpRun(t, h, admin, map[string]interface{}{"container_id": "lighthouse"})
			assert.True(t, isErr, "the platform container is never exposed, even to admins")
			assert.Contains(t, text, "Unauthorized access")

			text, isErr = cov2McpRun(t, h, observer, map[string]interface{}{"container_id": "db"})
			assert.True(t, isErr)
			assert.Contains(t, text, "Unauthorized access")
		})
	}

	t.Run("logs split stdout and stderr", func(t *testing.T) {
		text, isErr := cov2McpRun(t, logs, admin, map[string]interface{}{"container_id": "web"})
		require.False(t, isErr, text)
		assert.Equal(t, "=== STDOUT ===\nout line\n\n=== STDERR ===\nerr line\n", text)
	})

	t.Run("logs of a TTY container are raw", func(t *testing.T) {
		d.logs = []byte("raw tty output\n")
		text, isErr := cov2McpRun(t, logs, admin, map[string]interface{}{"container_id": "tty"})
		require.False(t, isErr, text)
		assert.Contains(t, text, "raw tty output")
	})

	t.Run("logs are capped", func(t *testing.T) {
		d.logs = cov2McpMux(1, strings.Repeat("a", mcpMaxOutputBytes+500))
		text, isErr := cov2McpRun(t, logs, admin, map[string]interface{}{"container_id": "web"})
		require.False(t, isErr)
		assert.Contains(t, text, "[truncated]")
		assert.Less(t, len(text), mcpMaxOutputBytes, "the result must stay below the cap")
	})

	t.Run("a corrupt log stream still yields the lines read so far", func(t *testing.T) {
		d.logs = []byte("not a multiplexed stream at all, longer than a header")
		text, isErr := cov2McpRun(t, logs, admin, map[string]interface{}{"container_id": "web"})
		assert.False(t, isErr)
		assert.Contains(t, text, "=== STDOUT ===")
	})

	t.Run("logs surface a Docker failure", func(t *testing.T) {
		d.fail["/logs"] = 500
		text, isErr := cov2McpRun(t, logs, admin, map[string]interface{}{"container_id": "web"})
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to get logs")
		delete(d.fail, "/logs")
	})

	t.Run("inspect redacts secret-looking environment values", func(t *testing.T) {
		text, isErr := cov2McpRun(t, inspect, observer, map[string]interface{}{"container_id": "web"})
		require.False(t, isErr, text)
		assert.Contains(t, text, "MODE=prod")
		assert.NotContains(t, text, "hunter2")
	})
}

func TestCov2McpStats(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	h := mcpGetContainerStatsHandler(cli)
	admin := cov2McpAdminCtx()

	text, isErr := cov2McpRun(t, h, context.Background(), map[string]interface{}{"container_id": "web"})
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized", text)
	text, isErr = cov2McpRun(t, h, admin, nil)
	assert.True(t, isErr)
	assert.Equal(t, "container_id is required", text)
	text, isErr = cov2McpRun(t, h, admin, map[string]interface{}{"container_id": "a b"})
	assert.True(t, isErr)
	assert.Equal(t, "Invalid container ID format", text)
	text, isErr = cov2McpRun(t, h, admin, map[string]interface{}{"container_id": "ghost"})
	assert.True(t, isErr)
	assert.Equal(t, "Container not found", text)
	text, isErr = cov2McpRun(t, h, cov2McpClaims(mcpObserver, nil), map[string]interface{}{"container_id": "db"})
	assert.True(t, isErr)
	assert.Contains(t, text, "Unauthorized access")

	t.Run("the numbers are computed from the sample", func(t *testing.T) {
		text, isErr := cov2McpRun(t, h, cov2McpClaims(mcpObserver, nil), map[string]interface{}{"container_id": "web"})
		require.False(t, isErr, text)
		var out map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(text), &out))
		assert.Equal(t, "100.00%", out["cpu_percent"], "(2000-1000)/(4000-2000) of 2 CPUs")
		assert.EqualValues(t, 2000, out["memory_usage_bytes"], "inactive file cache is deducted")
		assert.Equal(t, "20.00%", out["memory_percent"])
		assert.EqualValues(t, 11, out["network_rx_bytes"])
		assert.EqualValues(t, 22, out["network_tx_bytes"])
		assert.EqualValues(t, 5, out["block_read_bytes"])
		assert.EqualValues(t, 7, out["block_write_bytes"])
	})

	t.Run("cache and total_inactive_file fall back and usage below the cache is not deducted", func(t *testing.T) {
		d.statsBody = `{"cpu_stats":{"cpu_usage":{"total_usage":9000},"system_cpu_usage":3000,"online_cpus":0},"precpu_stats":{"cpu_usage":{"total_usage":1000},"system_cpu_usage":2000},"memory_stats":{"usage":500,"limit":0,"stats":{"total_inactive_file":9999,"cache":100}}}`
		text, isErr := cov2McpRun(t, h, admin, map[string]interface{}{"container_id": "web"})
		require.False(t, isErr, text)
		var out map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(text), &out))
		assert.EqualValues(t, 400, out["memory_usage_bytes"], "total_inactive_file exceeds usage so the cache value applies")
		assert.Equal(t, "0.00%", out["memory_percent"], "no limit, no percentage")
		assert.NotEqual(t, "0.00%", out["cpu_percent"])
	})

	t.Run("failures", func(t *testing.T) {
		d.statsBody = `{broken`
		text, isErr := cov2McpRun(t, h, admin, map[string]interface{}{"container_id": "web"})
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to decode container stats")
		d.fail["/stats"] = 500
		text, isErr = cov2McpRun(t, h, admin, map[string]interface{}{"container_id": "web"})
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to fetch container stats")
	})
}

// ─── lifecycle tools ─────────────────────────────────────────────────────────

func TestCov2McpLifecycleTools(t *testing.T) {
	type tool struct {
		name    string
		make    func(*client.Client) server.ToolHandlerFunc
		method  string
		suffix  string
		allowed int // a restricted user holding exactly this permission
		denied  int // a user without it
		okText  string
	}
	tools := []tool{
		{"start", mcpStartContainerHandler, "POST", "/start", mcpStarter, mcpObserver, "started successfully"},
		{"stop", mcpStopContainerHandler, "POST", "/stop", mcpDeployer, mcpObserver, "stopped successfully"},
		{"restart", mcpRestartContainerHandler, "POST", "/restart", cov2McpRestarter, mcpObserver, "restarted successfully"},
	}
	for _, tc := range tools {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cov2McpEnv(t)
			d, cli := cov2McpNewDocker(t)
			h := tc.make(cli)
			args := func(id string) map[string]interface{} { return map[string]interface{}{"container_id": id} }

			text, isErr := cov2McpRun(t, h, context.Background(), args("web"))
			assert.True(t, isErr)
			assert.Equal(t, "Unauthorized", text)

			text, isErr = cov2McpRun(t, h, mcpCtx(tc.denied), args("web"))
			assert.True(t, isErr)
			assert.Contains(t, text, "lacks")

			text, isErr = cov2McpRun(t, h, mcpCtx(tc.allowed), nil)
			assert.True(t, isErr)
			assert.Equal(t, "container_id is required", text)
			text, isErr = cov2McpRun(t, h, mcpCtx(tc.allowed), args("web;id"))
			assert.True(t, isErr)
			assert.Equal(t, "Invalid container_id", text)
			text, isErr = cov2McpRun(t, h, mcpCtx(tc.allowed), args("ghost"))
			assert.True(t, isErr)
			assert.Equal(t, "Container not found", text)
			text, isErr = cov2McpRun(t, h, mcpCtx(tc.allowed), args("db"))
			assert.True(t, isErr, "outside the account's visibility pattern")
			assert.Contains(t, text, "Unauthorized to")
			text, isErr = cov2McpRun(t, h, mcpCtx(mcpAdmin), args("lighthouse"))
			assert.True(t, isErr, "the platform container is off limits to admins too")
			assert.Zero(t, d.called(tc.suffix), "none of the refused calls may reach Docker")

			text, isErr = cov2McpRun(t, h, mcpCtx(tc.allowed), args("web"))
			require.False(t, isErr, text)
			assert.Contains(t, text, tc.okText)
			assert.Equal(t, 1, d.called("POST /containers/id-web"+tc.suffix), "the resolved ID is used")

			d.fail[tc.suffix] = 500
			text, isErr = cov2McpRun(t, h, mcpCtx(tc.allowed), args("web"))
			assert.True(t, isErr)
			assert.Contains(t, text, "Failed to "+tc.name)

			// The server-wide switch binds non-admins but not admins.
			delete(d.fail, tc.suffix)
			switch tc.name {
			case "start":
				CanStart = false
			case "stop":
				CanStop = false
			case "restart":
				CanRestart = false
			}
			text, isErr = cov2McpRun(t, h, mcpCtx(tc.allowed), args("web"))
			assert.True(t, isErr)
			assert.Contains(t, text, "disabled on this server")
			text, isErr = cov2McpRun(t, h, mcpCtx(mcpAdmin), args("web"))
			assert.False(t, isErr, "administrators are not bound by the toggle: %s", text)
		})
	}
}

func TestCov2McpDeleteContainer(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	h := mcpDeleteContainerHandler(cli)
	deleter := cov2McpClaims(mcpDeleter, func(c *UserClaims) { c.CanDelete = true })
	args := func(id string) map[string]interface{} { return map[string]interface{}{"container_id": id} }

	text, isErr := cov2McpRun(t, h, context.Background(), args("web"))
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized", text)
	text, isErr = cov2McpRun(t, h, cov2McpClaims(mcpObserver, nil), args("web"))
	assert.True(t, isErr)
	assert.Contains(t, text, "lacks Delete permission")

	text, isErr = cov2McpRun(t, h, deleter, nil)
	assert.True(t, isErr)
	assert.Equal(t, "container_id is required", text)
	text, isErr = cov2McpRun(t, h, deleter, args("web;id"))
	assert.True(t, isErr)
	assert.Equal(t, "Invalid container ID format", text)
	text, isErr = cov2McpRun(t, h, deleter, args("ghost"))
	assert.True(t, isErr)
	assert.Equal(t, "Container not found", text)
	text, isErr = cov2McpRun(t, h, deleter, args("db"))
	assert.True(t, isErr)
	assert.Equal(t, "Unauthorized to delete this container", text)
	text, isErr = cov2McpRun(t, h, mcpCtx(mcpAdmin), args("lighthouse"))
	assert.True(t, isErr)
	assert.Equal(t, "Cannot delete the LightHouse platform container", text)
	assert.Zero(t, d.called("DELETE"))

	t.Run("the server-wide switch binds non-admins only", func(t *testing.T) {
		CanDelete = false
		text, isErr := cov2McpRun(t, h, deleter, args("web"))
		assert.True(t, isErr)
		assert.Equal(t, "Delete action is disabled on this server", text)
		assert.Zero(t, d.called("DELETE"))
		CanDelete = true
	})

	t.Run("docker failure", func(t *testing.T) {
		d.fail["DELETE /containers"] = 500
		text, isErr := cov2McpRun(t, h, deleter, args("web"))
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to delete container")
		assert.Zero(t, cov2McpAuditCount(t, "DELETE", "Success"), "a failed delete is not audited as a success")
		delete(d.fail, "DELETE /containers")
	})

	t.Run("success audits and honours force", func(t *testing.T) {
		text, isErr := cov2McpRun(t, h, deleter, map[string]interface{}{"container_id": "web", "force": true})
		require.False(t, isErr, text)
		assert.Equal(t, "Container deleted successfully", text)
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "DELETE", "Success"))
		assert.Equal(t, 2, d.called("DELETE /containers/id-web"), "the failed attempt and this one, both on the resolved ID")
	})

	t.Run("no docker client", func(t *testing.T) {
		text, isErr := cov2McpRun(t, mcpDeleteContainerHandler(nil), mcpCtx(mcpAdmin), args("web"))
		assert.True(t, isErr)
		assert.Equal(t, "Docker client unavailable", text)
	})
}

// ─── images, volumes, networks ───────────────────────────────────────────────

func TestCov2McpResourceTools(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	admin := cov2McpAdminCtx()
	observer := cov2McpClaims(mcpObserver, nil)
	deleter := cov2McpClaims(mcpDeleter, func(c *UserClaims) { c.CanDelete = true })

	t.Run("inspect tools are admin-only and validate their argument", func(t *testing.T) {
		for _, tc := range []struct {
			name, arg, missing, notFound string
			h                            server.ToolHandlerFunc
			fail                         string
		}{
			{"image", "image_name", "image_name is required", "Image not found", mcpInspectImageHandler(cli), "GET /images/"},
			{"volume", "volume_name", "volume_name is required", "Volume not found", mcpInspectVolumeHandler(cli), "GET /volumes/"},
			{"network", "network_id", "network_id is required", "Network not found", mcpInspectNetworkHandler(cli), "GET /networks/"},
		} {
			text, isErr := cov2McpRun(t, tc.h, context.Background(), map[string]interface{}{tc.arg: "x"})
			assert.True(t, isErr, tc.name)
			assert.Equal(t, "Unauthorized: Admin only", text, tc.name)
			text, isErr = cov2McpRun(t, tc.h, deleter, map[string]interface{}{tc.arg: "x"})
			assert.True(t, isErr, tc.name+" a delete-capable non-admin is still refused")
			assert.Equal(t, "Unauthorized: Admin only", text, tc.name)
			text, isErr = cov2McpRun(t, tc.h, admin, nil)
			assert.True(t, isErr, tc.name)
			assert.Equal(t, tc.missing, text, tc.name)

			text, isErr = cov2McpRun(t, tc.h, admin, map[string]interface{}{tc.arg: "thing"})
			assert.False(t, isErr, tc.name+": "+text)
			assert.NotEmpty(t, text, tc.name)

			d.fail[tc.fail] = 404
			text, isErr = cov2McpRun(t, tc.h, admin, map[string]interface{}{tc.arg: "thing"})
			assert.True(t, isErr, tc.name)
			assert.Contains(t, text, tc.notFound, tc.name)
			delete(d.fail, tc.fail)

			text, isErr = cov2McpRun(t, cov2McpDeadHandler(tc.name), admin, map[string]interface{}{tc.arg: "thing"})
			assert.True(t, isErr, tc.name)
			assert.Equal(t, "Docker client unavailable", text, tc.name)
		}
	})

	t.Run("remove_image", func(t *testing.T) {
		h := mcpRemoveImageHandler(cli)
		text, isErr := cov2McpRun(t, h, context.Background(), map[string]interface{}{"image_name": "alpine"})
		assert.True(t, isErr)
		assert.Equal(t, "Unauthorized", text)
		text, isErr = cov2McpRun(t, h, observer, map[string]interface{}{"image_name": "alpine"})
		assert.True(t, isErr)
		assert.Contains(t, text, "lacks Delete permission")
		text, isErr = cov2McpRun(t, h, deleter, nil)
		assert.True(t, isErr)
		assert.Equal(t, "image_name is required", text)
		assert.Zero(t, d.called("DELETE /images"))

		d.fail["DELETE /images"] = 409
		text, isErr = cov2McpRun(t, h, deleter, map[string]interface{}{"image_name": "alpine"})
		assert.True(t, isErr)
		assert.Contains(t, text, "Failed to remove image")
		assert.Zero(t, cov2McpAuditCount(t, "DELETE", "Success"))
		delete(d.fail, "DELETE /images")

		text, isErr = cov2McpRun(t, h, deleter, map[string]interface{}{"image_name": "alpine", "force": "true"})
		require.False(t, isErr, text)
		assert.Contains(t, text, "Image alpine removed successfully")
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "DELETE", "Success"))

		text, isErr = cov2McpRun(t, mcpRemoveImageHandler(nil), deleter, map[string]interface{}{"image_name": "alpine"})
		assert.True(t, isErr)
		assert.Equal(t, "Docker client unavailable", text)
	})

	t.Run("prune tools", func(t *testing.T) {
		for _, tc := range []struct {
			name, path, audit string
			h                 server.ToolHandlerFunc
			nilH              server.ToolHandlerFunc
		}{
			{"images", "POST /images/prune", "Images", mcpPruneImagesHandler(cli), mcpPruneImagesHandler(nil)},
			{"volumes", "POST /volumes/prune", "Volumes", mcpPruneVolumesHandler(cli), mcpPruneVolumesHandler(nil)},
			{"networks", "POST /networks/prune", "Networks", mcpPruneNetworksHandler(cli), mcpPruneNetworksHandler(nil)},
		} {
			before := d.called(tc.path)
			text, isErr := cov2McpRun(t, tc.h, context.Background(), nil)
			assert.True(t, isErr, tc.name)
			assert.Equal(t, "Unauthorized", text, tc.name)
			text, isErr = cov2McpRun(t, tc.h, observer, nil)
			assert.True(t, isErr, tc.name)
			assert.Contains(t, text, "lacks Delete/Prune permission", tc.name)
			assert.Equal(t, before, d.called(tc.path), tc.name+": nothing reaches Docker when refused")

			d.fail[tc.path] = 500
			text, isErr = cov2McpRun(t, tc.h, deleter, nil)
			assert.True(t, isErr, tc.name)
			assert.Contains(t, text, "Failed to prune "+tc.name, tc.name)
			delete(d.fail, tc.path)
			var n int64
			db.GormDB.Model(&db.AuditLog{}).Where("action = ? AND resource = ?", "PRUNE", tc.audit).Count(&n)
			assert.Zero(t, n, tc.name+": a failed prune is not audited")

			text, isErr = cov2McpRun(t, tc.h, deleter, nil)
			require.False(t, isErr, tc.name+": "+text)
			db.GormDB.Model(&db.AuditLog{}).Where("action = ? AND resource = ? AND status = ?", "PRUNE", tc.audit, "Success").Count(&n)
			assert.Equal(t, int64(1), n, tc.name)

			text, isErr = cov2McpRun(t, tc.nilH, admin, nil)
			assert.True(t, isErr, tc.name)
			assert.Equal(t, "Docker client unavailable", text, tc.name)
		}

		// all_unused switches the dangling filter off.
		d.mu.Lock()
		d.calls = nil
		d.mu.Unlock()
		_, isErr := cov2McpRun(t, mcpPruneImagesHandler(cli), admin, map[string]interface{}{"all_unused": true})
		assert.False(t, isErr)
	})

	t.Run("list tools are admin-only and report Docker failures", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			h    server.ToolHandlerFunc
			path string
		}{
			{"images", mcpListImagesHandler(cli), "GET /images/json"},
			{"volumes", mcpListVolumesHandler(cli), "GET /volumes"},
			{"networks", mcpListNetworksHandler(cli), "GET /networks"},
		} {
			text, isErr := cov2McpRun(t, tc.h, deleter, nil)
			assert.True(t, isErr, tc.name)
			assert.Equal(t, "Unauthorized: Admin only", text, tc.name)
			_, isErr = cov2McpRun(t, tc.h, admin, nil)
			assert.False(t, isErr, tc.name)
			d.fail[tc.path] = 500
			text, isErr = cov2McpRun(t, tc.h, admin, nil)
			assert.True(t, isErr, tc.name)
			assert.Contains(t, text, "Failed to list "+tc.name, tc.name)
			delete(d.fail, tc.path)
		}
	})
}

// cov2McpDeadHandler returns the inspect handler for kind built without a Docker client.
func cov2McpDeadHandler(kind string) server.ToolHandlerFunc {
	switch kind {
	case "image":
		return mcpInspectImageHandler(nil)
	case "volume":
		return mcpInspectVolumeHandler(nil)
	}
	return mcpInspectNetworkHandler(nil)
}
