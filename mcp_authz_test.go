package main

import (
	"archive/tar"
	"context"
	"encoding/base64"
	"encoding/json"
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

// MCP user ids used by these tests (see setupMCPAuthzDB).
const (
	mcpAdmin       = 1
	mcpObserver    = 2
	mcpDeployer    = 3
	mcpEditor      = 4
	mcpStarter     = 5
	mcpHealth      = 6
	mcpDeleter     = 7
	mcpTeamDeploy  = 8
	mcpShellUser   = 9
	mcpDeactivated = 10
	mcpUnknown     = 424242
)

func setupMCPAuthzDB(t *testing.T) {
	t.Helper()
	require.NoError(t, db.InitDB(":memory:"))

	team := db.Team{ID: 1, Name: "deployers", CanCreateDeployments: true}
	require.NoError(t, db.GormDB.Create(&team).Error)
	teamID := team.ID

	users := []db.User{
		{ID: mcpAdmin, Username: "admin", Email: "admin@t", IsAdmin: true, IsActive: true},
		{ID: mcpObserver, Username: "observer", Email: "observer@t", IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^web$"},
		{ID: mcpDeployer, Username: "deployer", Email: "deployer@t", IsActive: true, CanCreateDeployments: true, CanStop: true, IsRestrictedAccess: true, AllowedContainers: "^web$"},
		{ID: mcpEditor, Username: "editor", Email: "editor@t", IsActive: true, CanEditDeployments: true, IsRestrictedAccess: true, AllowedContainers: "^web$"},
		{ID: mcpStarter, Username: "starter", Email: "starter@t", IsActive: true, CanStart: true, IsRestrictedAccess: true, AllowedContainers: "^web$"},
		{ID: mcpHealth, Username: "health", Email: "health@t", IsActive: true, CanViewSystemHealth: true, IsRestrictedAccess: true, AllowedContainers: "^web$"},
		{ID: mcpDeleter, Username: "deleter", Email: "deleter@t", IsActive: true, CanDelete: true, IsRestrictedAccess: true, AllowedContainers: "^web$"},
		{ID: mcpTeamDeploy, Username: "teamdeployer", Email: "teamdeployer@t", IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^web$", TeamID: &teamID},
		{ID: mcpShellUser, Username: "shelluser", Email: "shell@t", IsActive: true, CanShell: true, IsRestrictedAccess: true, AllowedContainers: "^web$"},
		{ID: mcpDeactivated, Username: "gone", Email: "gone@t", IsActive: true, IsAdmin: true},
	}
	for i := range users {
		require.NoError(t, db.GormDB.Create(&users[i]).Error)
	}
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpDeactivated).Update("is_active", false).Error)
	patternGeneration.Add(1)
}

// mcpCtx builds the context an MCP session would carry. The claims are
// deliberately over-privileged: the live database record must win.
func mcpCtx(userID int) context.Context {
	return context.WithValue(context.Background(), "userClaims", &UserClaims{
		ID: userID, Username: "u", IsAdmin: true, CanStart: true, CanStop: true, CanDelete: true, CanShell: true,
		CanViewSystemHealth: true, CanCreateDeployments: true, CanEditDeployments: true, CanDeleteDeployments: true,
	})
}

func resultText(res *mcp.CallToolResult) string {
	if res == nil || len(res.Content) == 0 {
		return ""
	}
	if tc, ok := res.Content[0].(mcp.TextContent); ok {
		return tc.Text
	}
	return ""
}

// mcpDocker is a small mocked Docker daemon with two ordinary containers and
// the LightHouse platform container.
type mcpDocker struct {
	mu          sync.Mutex
	archive     []byte
	putPath     string
	putTarName  string
	putTarBody  string
	created     int
	updatedIDs  []string
	archiveGets int
	failStart   bool
	failPrune   bool
	pruned      []string
}

var mcpDockerContainers = map[string][2]string{
	"web":        {"web", "nginx:alpine"},
	"c-web":      {"web", "nginx:alpine"},
	"db":         {"db", "postgres:16"},
	"c-db":       {"db", "postgres:16"},
	"lighthouse": {"lighthouse", "lighthouse:latest"},
}

func (m *mcpDocker) handler(t *testing.T) func(req *http.Request) (*http.Response, error) {
	return func(req *http.Request) (*http.Response, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		p := req.URL.Path
		switch {
		case req.Method == http.MethodGet && strings.HasSuffix(p, "/containers/json"):
			return makeResponse(http.StatusOK, `[{"Id":"c-web","Names":["/web"],"Image":"nginx:alpine","State":"running"},{"Id":"c-db","Names":["/db"],"Image":"postgres:16","State":"running"}]`), nil
		case req.Method == http.MethodGet && strings.Contains(p, "/containers/") && strings.HasSuffix(p, "/json"):
			id := strings.TrimSuffix(p[strings.Index(p, "/containers/")+len("/containers/"):], "/json")
			info, ok := mcpDockerContainers[id]
			if !ok {
				return makeResponse(http.StatusNotFound, `{"message":"no such container"}`), nil
			}
			body, _ := json.Marshal(map[string]interface{}{
				"Id":         "full-" + id,
				"Name":       "/" + info[0],
				"State":      map[string]interface{}{"Running": true},
				"Config":     map[string]interface{}{"Image": info[1]},
				"HostConfig": map[string]interface{}{"Memory": 0},
			})
			return makeResponse(http.StatusOK, string(body)), nil
		case req.Method == http.MethodPost && strings.HasSuffix(p, "/containers/create"):
			m.created++
			return makeResponse(http.StatusCreated, `{"Id":"abcdef1234567890abcdef","Warnings":[]}`), nil
		case req.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
			if m.failStart {
				return makeResponse(http.StatusInternalServerError, `{"message":"cannot start"}`), nil
			}
			return makeResponse(http.StatusNoContent, ``), nil
		case req.Method == http.MethodPost && strings.HasSuffix(p, "/prune"):
			m.pruned = append(m.pruned, p)
			if m.failPrune {
				return makeResponse(http.StatusInternalServerError, `{"message":"prune failed"}`), nil
			}
			return makeResponse(http.StatusOK, `{"ImagesDeleted":[],"SpaceReclaimed":0}`), nil
		case req.Method == http.MethodPost && strings.HasSuffix(p, "/update"):
			m.updatedIDs = append(m.updatedIDs, p)
			return makeResponse(http.StatusOK, `{"Warnings":[]}`), nil
		case strings.HasSuffix(p, "/archive") && req.Method == http.MethodGet:
			m.archiveGets++
			stat, _ := json.Marshal(map[string]interface{}{"name": "f", "size": 5, "mode": 420, "mtime": "2026-01-01T00:00:00Z"})
			resp := makeResponse(http.StatusOK, string(m.archive))
			resp.Header.Set("X-Docker-Container-Path-Stat", base64.StdEncoding.EncodeToString(stat))
			return resp, nil
		case strings.HasSuffix(p, "/archive") && req.Method == http.MethodPut:
			m.putPath = req.URL.Query().Get("path")
			tr := tar.NewReader(req.Body)
			if hdr, err := tr.Next(); err == nil {
				m.putTarName = hdr.Name
				b, _ := io.ReadAll(tr)
				m.putTarBody = string(b)
			}
			return makeResponse(http.StatusOK, ``), nil
		}
		return makeResponse(http.StatusNotFound, `{"message":"not mocked: `+req.Method+" "+p+`"}`), nil
	}
}

func newMCPDocker(t *testing.T) (*mcpDocker, *client.Client) {
	md := &mcpDocker{archive: makeTar(t, "hostname", "web-1\n")}
	return md, mockDockerClientWithRoundTripper(t, md.handler(t))
}

func setMCPGlobals(t *testing.T, start, stop, del, shell bool) {
	t.Helper()
	ps, pst, pd, psh := CanStart, CanStop, CanDelete, AllowShell
	CanStart, CanStop, CanDelete, AllowShell = start, stop, del, shell
	prevExcluded := excludedContainerNames
	excludedContainerNames = nil
	t.Cleanup(func() {
		CanStart, CanStop, CanDelete, AllowShell = ps, pst, pd, psh
		excludedContainerNames = prevExcluded
	})
}

func isDenied(res *mcp.CallToolResult) bool {
	if res == nil || !res.IsError {
		return false
	}
	txt := resultText(res)
	for _, marker := range []string{"Permission denied", "Unauthorized", "not permitted", "not authorized", "is disabled"} {
		if strings.Contains(txt, marker) {
			return true
		}
	}
	return false
}

type mcpToolCase struct {
	name    string
	handler func(cli *client.Client) server.ToolHandlerFunc
	args    map[string]interface{}
}

func allMCPToolCases() []mcpToolCase {
	return []mcpToolCase{
		{"list_stacks", mcpListStacksHandler, nil},
		{"deploy_stack", mcpDeployStackHandler, map[string]interface{}{"stack_name": "s1"}},
		{"stop_stack", mcpStopStackHandler, map[string]interface{}{"stack_name": "s1"}},
		{"create_container", mcpCreateContainerHandler, map[string]interface{}{"name": "n1", "image": "alpine"}},
		{"update_container_resources", mcpUpdateContainerResourcesHandler, map[string]interface{}{"container_id": "web", "memory_mb": 256}},
		{"read_container_file", mcpReadContainerFileHandler, map[string]interface{}{"container_id": "web", "path": "/etc/hostname"}},
		{"write_container_file", mcpWriteContainerFileHandler, map[string]interface{}{"container_id": "web", "path": "/tmp/x", "content": "x"}},
		{"list_registries", func(*client.Client) server.ToolHandlerFunc { return mcpListRegistriesHandler() }, nil},
		{"get_disk_usage", mcpGetDiskUsageHandler, nil},
		{"prune_system", mcpPruneSystemHandler, nil},
		{"get_container_efficiency", mcpGetContainerEfficiencyHandler, nil},
		{"get_system_diagnostics", mcpGetSystemDiagnosticsHandler, nil},
		{"list_cluster_nodes", func(*client.Client) server.ToolHandlerFunc { return mcpListClusterNodesHandler() }, nil},
		{"get_node_details", func(*client.Client) server.ToolHandlerFunc { return mcpGetNodeDetailsHandler() }, map[string]interface{}{"node_id": "local"}},
		{"get_alert_history", func(*client.Client) server.ToolHandlerFunc { return mcpGetAlertHistoryHandler() }, nil},
		{"get_system_info", mcpGetSystemInfoHandler, nil},
	}
}

// S-02: none of these tools used to look at who was calling.
func TestMCPPrivilegedTools_RequireAnActiveKnownCaller(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	for _, tc := range allMCPToolCases() {
		tc := tc
		for _, who := range []struct {
			label string
			ctx   context.Context
		}{
			{"no claims", context.Background()},
			{"unknown user", mcpCtx(mcpUnknown)},
			{"deactivated user", mcpCtx(mcpDeactivated)},
		} {
			who := who
			t.Run(tc.name+"/"+who.label, func(t *testing.T) {
				setupMCPAuthzDB(t)
				md, cli := newMCPDocker(t)
				res, err := tc.handler(cli)(who.ctx, mockMCPRequestWithMap(tc.name, tc.args))
				assert.NoError(t, err)
				require.NotNil(t, res)
				assert.True(t, res.IsError)
				assert.Contains(t, resultText(res), "Unauthorized")
				assert.Zero(t, md.created+len(md.updatedIDs)+md.archiveGets, "nothing may reach Docker")
				assert.Empty(t, md.putPath)
			})
		}
	}
}

func TestMCPPrivilegedTools_EnforcePermissions(t *testing.T) {
	type permCase struct {
		tool    string
		denied  []int
		allowed []int
	}
	cases := []permCase{
		{"list_stacks", []int{mcpObserver, mcpStarter, mcpHealth, mcpDeleter}, []int{mcpAdmin, mcpDeployer, mcpEditor, mcpTeamDeploy}},
		{"deploy_stack", []int{mcpObserver, mcpEditor, mcpStarter, mcpHealth}, []int{mcpAdmin, mcpDeployer, mcpTeamDeploy}},
		{"stop_stack", []int{mcpObserver, mcpEditor, mcpStarter}, []int{mcpAdmin, mcpDeployer}},
		{"create_container", []int{mcpObserver, mcpEditor, mcpHealth, mcpDeleter}, []int{mcpAdmin, mcpDeployer, mcpStarter, mcpTeamDeploy}},
		{"update_container_resources", []int{mcpObserver, mcpDeployer, mcpEditor, mcpHealth}, []int{mcpAdmin, mcpStarter}},
		{"read_container_file", []int{mcpObserver, mcpStarter, mcpDeployer, mcpHealth}, []int{mcpAdmin, mcpShellUser}},
		{"write_container_file", []int{mcpObserver, mcpStarter, mcpDeployer, mcpHealth}, []int{mcpAdmin, mcpShellUser}},
		{"list_registries", []int{mcpObserver, mcpEditor, mcpHealth, mcpDeleter}, []int{mcpAdmin, mcpDeployer, mcpStarter, mcpTeamDeploy}},
		{"get_disk_usage", []int{mcpObserver, mcpStarter, mcpDeployer}, []int{mcpAdmin, mcpHealth, mcpDeleter}},
		{"prune_system", []int{mcpObserver, mcpHealth, mcpStarter, mcpDeployer}, []int{mcpAdmin, mcpDeleter}},
		{"get_container_efficiency", []int{mcpObserver, mcpStarter, mcpDeleter}, []int{mcpAdmin, mcpHealth}},
		{"get_system_diagnostics", []int{mcpObserver, mcpStarter, mcpDeleter}, []int{mcpAdmin, mcpHealth}},
		{"list_cluster_nodes", []int{mcpObserver, mcpStarter}, []int{mcpAdmin, mcpHealth}},
		{"get_alert_history", []int{mcpObserver, mcpStarter}, []int{mcpAdmin, mcpHealth}},
		{"get_system_info", []int{mcpObserver, mcpStarter}, []int{mcpAdmin, mcpHealth}},
	}
	byName := map[string]mcpToolCase{}
	for _, tc := range allMCPToolCases() {
		byName[tc.name] = tc
	}

	for _, pc := range cases {
		tc := byName[pc.tool]
		for _, uid := range pc.denied {
			uid := uid
			t.Run(pc.tool+"/denied/"+string(rune('0'+uid%10)), func(t *testing.T) {
				setMCPGlobals(t, true, true, true, true)
				setupMCPAuthzDB(t)
				md, cli := newMCPDocker(t)
				res, err := tc.handler(cli)(mcpCtx(uid), mockMCPRequestWithMap(tc.name, tc.args))
				assert.NoError(t, err)
				require.NotNil(t, res)
				assert.True(t, isDenied(res), "user %d must be refused, got %q", uid, resultText(res))
				assert.Zero(t, md.created+len(md.updatedIDs)+md.archiveGets)
				assert.Empty(t, md.putPath)
			})
		}
		for _, uid := range pc.allowed {
			uid := uid
			t.Run(pc.tool+"/allowed/"+string(rune('0'+uid%10)), func(t *testing.T) {
				setMCPGlobals(t, true, true, true, true)
				setupMCPAuthzDB(t)
				_, cli := newMCPDocker(t)
				res, err := tc.handler(cli)(mcpCtx(uid), mockMCPRequestWithMap(tc.name, tc.args))
				assert.NoError(t, err)
				require.NotNil(t, res)
				assert.False(t, isDenied(res), "user %d must pass the permission check, got %q", uid, resultText(res))
			})
		}
	}
}

func TestMCPListStacks_RedactsSecretsForNonEditors(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "s1", ComposeContent: "services: {}", EnvContent: "DB_PASSWORD=hunter2"}).Error)
	_, cli := newMCPDocker(t)

	for uid, wantSecret := range map[int]bool{mcpAdmin: true, mcpEditor: true, mcpDeployer: false, mcpTeamDeploy: false} {
		res, err := mcpListStacksHandler(cli)(mcpCtx(uid), mockMCPRequestWithMap("list_stacks", nil))
		require.NoError(t, err)
		require.False(t, res.IsError, resultText(res))
		assert.Contains(t, resultText(res), "s1")
		assert.Equal(t, wantSecret, strings.Contains(resultText(res), "hunter2"), "user %d", uid)
	}
}

func TestMCPFileTools_ShareTheExplorerRules(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	md, cli := newMCPDocker(t)

	read := mcpReadContainerFileHandler(cli)
	write := mcpWriteContainerFileHandler(cli)

	// A shell-enabled, visible container works and is audited as an MCP action.
	res, _ := read(mcpCtx(mcpShellUser), mockMCPRequestWithMap("read_container_file", map[string]interface{}{"container_id": "web", "path": "etc/hostname"}))
	require.False(t, res.IsError, resultText(res))
	assert.Equal(t, "web-1\n", resultText(res))
	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "FILE_READ", "Success").First(&audit).Error)
	assert.True(t, strings.HasPrefix(audit.Message, "via MCP:"))

	// A container outside the caller's visibility pattern is refused.
	res, _ = read(mcpCtx(mcpShellUser), mockMCPRequestWithMap("read_container_file", map[string]interface{}{"container_id": "db", "path": "/etc/hostname"}))
	assert.True(t, res.IsError)
	assert.Contains(t, resultText(res), "not authorized")

	// MCP never exposes the platform container, not even to admins.
	for _, tool := range []server.ToolHandlerFunc{read, write} {
		res, _ = tool(mcpCtx(mcpAdmin), mockMCPRequestWithMap("t", map[string]interface{}{"container_id": "lighthouse", "path": "/app/data/lighthouse.db", "content": "x"}))
		assert.True(t, res.IsError)
		assert.Contains(t, resultText(res), "not found")
	}

	// The global shell switch applies to everyone.
	AllowShell = false
	res, _ = read(mcpCtx(mcpAdmin), mockMCPRequestWithMap("read_container_file", map[string]interface{}{"container_id": "web", "path": "/etc/hostname"}))
	assert.True(t, res.IsError)
	AllowShell = true

	// Writes normalise the path and cap the size.
	res, _ = write(mcpCtx(mcpShellUser), mockMCPRequestWithMap("write_container_file", map[string]interface{}{"container_id": "web", "path": "../../etc/./motd", "content": "hi"}))
	require.False(t, res.IsError, resultText(res))
	assert.Equal(t, "/etc", md.putPath)
	assert.Equal(t, "motd", md.putTarName)
	res, _ = write(mcpCtx(mcpShellUser), mockMCPRequestWithMap("write_container_file", map[string]interface{}{"container_id": "web", "path": "/etc/big", "content": strings.Repeat("a", maxFileEditBytes+1)}))
	assert.True(t, res.IsError)
	res, _ = write(mcpCtx(mcpShellUser), mockMCPRequestWithMap("write_container_file", map[string]interface{}{"container_id": "web", "path": "/", "content": "x"}))
	assert.True(t, res.IsError)
}

func TestMCPUpdateResources_EnforcesContainerVisibility(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	md, cli := newMCPDocker(t)
	h := mcpUpdateContainerResourcesHandler(cli)

	res, _ := h(mcpCtx(mcpStarter), mockMCPRequestWithMap("t", map[string]interface{}{"container_id": "db", "memory_mb": 64}))
	assert.True(t, res.IsError, "the starter may only touch containers matching ^web$")
	assert.Empty(t, md.updatedIDs)

	res, _ = h(mcpCtx(mcpAdmin), mockMCPRequestWithMap("t", map[string]interface{}{"container_id": "lighthouse", "memory_mb": 64}))
	assert.True(t, res.IsError, "the platform container is never exposed over MCP")
	assert.Empty(t, md.updatedIDs)

	res, _ = h(mcpCtx(mcpStarter), mockMCPRequestWithMap("t", map[string]interface{}{"container_id": "web", "memory_mb": 64}))
	require.False(t, res.IsError, resultText(res))
	require.Len(t, md.updatedIDs, 1)
	assert.Contains(t, md.updatedIDs[0], "full-web", "the resolved container ID is used, not the raw argument")
}

func TestMCPEfficiency_OnlyListsVisibleContainers(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	_, cli := newMCPDocker(t)
	h := mcpGetContainerEfficiencyHandler(cli)

	res, _ := h(mcpCtx(mcpHealth), mockMCPRequestWithMap("get_container_efficiency", nil))
	require.False(t, res.IsError, resultText(res))
	assert.Contains(t, resultText(res), "\"web\"")
	assert.NotContains(t, resultText(res), "\"db\"", "the health user's pattern only matches web")

	res, _ = h(mcpCtx(mcpAdmin), mockMCPRequestWithMap("get_container_efficiency", nil))
	require.False(t, res.IsError, resultText(res))
	assert.Contains(t, resultText(res), "\"db\"")
}

func TestMCPAgentActionsAreAudited(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	_, cli := newMCPDocker(t)

	res, _ := mcpCreateContainerHandler(cli)(mcpCtx(mcpStarter), mockMCPRequestWithMap("create_container", map[string]interface{}{"name": "n1", "image": "alpine"}))
	require.False(t, res.IsError, resultText(res))

	res, _ = mcpPruneSystemHandler(cli)(mcpCtx(mcpDeleter), mockMCPRequestWithMap("prune_system", map[string]interface{}{"prune_images": true}))
	require.False(t, res.IsError, resultText(res))

	for _, action := range []string{"CREATE_CONTAINER", "SYSTEM_PRUNE"} {
		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", action).First(&audit).Error, action)
		assert.Equal(t, "Success", audit.Status)
		assert.True(t, strings.HasPrefix(audit.Message, "via MCP:"), audit.Message)
	}
}

func TestMCPFileWrite_KeepsContentWhitespaceExactly(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	md, cli := newMCPDocker(t)

	content := "  key=value\n\n"
	res, _ := mcpWriteContainerFileHandler(cli)(mcpCtx(mcpShellUser), mockMCPRequestWithMap("write_container_file", map[string]interface{}{"container_id": "web", "path": "/etc/app.conf", "content": content}))
	require.False(t, res.IsError, resultText(res))
	assert.Equal(t, content, md.putTarBody, "surrounding whitespace is part of the file")
}

func TestMCPCreateContainer_AppliesTheRestNamingRulesAndReportsStartFailure(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	md, cli := newMCPDocker(t)
	h := mcpCreateContainerHandler(cli)

	for name, args := range map[string]map[string]interface{}{
		"platform name":       {"name": "lighthouse", "image": "alpine"},
		"platform image":      {"name": "sneaky", "image": "ghcr.io/x/lighthouse:latest"},
		"invalid name":        {"name": "bad name!", "image": "alpine"},
		"excluded net target": {"name": "n1", "image": "alpine", "network": "container:lighthouse"},
	} {
		res, _ := h(mcpCtx(mcpStarter), mockMCPRequestWithMap("create_container", args))
		assert.True(t, res.IsError, name)
	}
	assert.Zero(t, md.created, "nothing may reach Docker")

	md.failStart = true
	res, _ := h(mcpCtx(mcpStarter), mockMCPRequestWithMap("create_container", map[string]interface{}{"name": "n1", "image": "alpine"}))
	assert.True(t, res.IsError, "a container that did not start must not be reported as started")
	assert.Contains(t, resultText(res), "failed to start")
}

func TestMCPStopStack_RespectsContainerVisibilityPatterns(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "other", ComposeContent: "services: {}", Status: "running"}).Error)
	_, cli := newMCPDocker(t)

	res, _ := mcpStopStackHandler(cli)(mcpCtx(mcpDeployer), mockMCPRequestWithMap("stop_stack", map[string]interface{}{"stack_name": "other"}))
	assert.True(t, isDenied(res), resultText(res))

	var stack db.Stack
	require.NoError(t, db.GormDB.Where("name = ?", "other").First(&stack).Error)
	assert.Equal(t, "running", stack.Status)
}

func TestMCPGitopsTrigger_NeedsEditPermissionAndVisibility(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	require.NoError(t, db.GormDB.Create(&db.GitProject{ID: 7, Name: "db", SourceType: "git", Status: "synced"}).Error)

	trigger := mcpTriggerGitopsDeployHandler()
	call := func(uid int) *mcp.CallToolResult {
		res, err := trigger(mcpCtx(uid), mockMCPRequestWithMap("trigger_gitops_deploy", map[string]interface{}{"pipeline_id": 7}))
		require.NoError(t, err)
		return res
	}

	assert.True(t, isDenied(call(mcpDeployer)), "create-only users cannot sync, as in the REST API")
	assert.True(t, isDenied(call(mcpEditor)), "the editor's pattern does not match the project")

	var project db.GitProject
	require.NoError(t, db.GormDB.First(&project, 7).Error)
	assert.Equal(t, "synced", project.Status)

	excludedContainerNames = []string{"db"}
	res, err := mcpListGitopsPipelinesHandler()(mcpCtx(mcpDeleter), mockMCPRequestWithMap("list_gitops_pipelines", nil))
	require.NoError(t, err)
	assert.NotContains(t, resultText(res), "\"db\"")
}

func TestMCPPruneSystem_NeedsASelectionAndReportsFailures(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	md, cli := newMCPDocker(t)
	h := mcpPruneSystemHandler(cli)

	res, _ := h(mcpCtx(mcpDeleter), mockMCPRequestWithMap("prune_system", nil))
	assert.True(t, res.IsError)
	assert.Empty(t, md.pruned)

	md.failPrune = true
	res, _ = h(mcpCtx(mcpDeleter), mockMCPRequestWithMap("prune_system", map[string]interface{}{"prune_volumes": true}))
	assert.True(t, res.IsError, "a failed prune must not be reported as complete")
	assert.Contains(t, resultText(res), "volumes")
}

func TestMCPRunOperation_StringDryRunFlagStillDryRuns(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	_, cli := newMCPDocker(t)

	res, err := mcpRunOperationHandler(cli)(mcpCtx(mcpAdmin), mockMCPRequestWithMap("run_operation", map[string]interface{}{
		"operation": "container.stop",
		"params":    map[string]interface{}{"container": "web"},
		"dry_run":   "true",
	}))
	require.NoError(t, err)
	require.False(t, res.IsError, resultText(res))
	assert.Contains(t, resultText(res), RunDryRun)
}

func TestMCPStreamableTransportIsReadScoped(t *testing.T) {
	_, g, _, _ := setupEchoWithClaimsHelper(nil)
	registerMCPRoutes(g, nil)
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		assert.Equal(t, scopeRead, requiredRouteScope(method, "/api/mcp/stream"), method)
	}
}

// S-15: permission flags used to be refreshed from the database for only five
// of ten fields, so deployment/scan/health rights stayed at whatever the token
// said at login (and were never set for personal access tokens).
func TestRefreshClaimsFromDB_RefreshesEveryPermissionFlagIncludingTeamGrants(t *testing.T) {
	setupMCPAuthzDB(t)

	claims := &UserClaims{ID: mcpTeamDeploy, PasswordVersion: 1}
	require.NoError(t, refreshClaimsFromDB(claims))
	assert.True(t, claims.CanCreateDeployments, "granted through the team")
	assert.False(t, claims.CanEditDeployments)
	assert.False(t, claims.IsAdmin)

	stale := &UserClaims{ID: mcpObserver, PasswordVersion: 1, CanRunScans: true, CanViewSystemHealth: true,
		CanCreateDeployments: true, CanEditDeployments: true, CanDeleteDeployments: true}
	require.NoError(t, refreshClaimsFromDB(stale))
	assert.False(t, stale.CanRunScans)
	assert.False(t, stale.CanViewSystemHealth)
	assert.False(t, stale.CanCreateDeployments)
	assert.False(t, stale.CanEditDeployments)
	assert.False(t, stale.CanDeleteDeployments)

	assert.Error(t, refreshClaimsFromDB(&UserClaims{ID: mcpDeactivated, PasswordVersion: 1}))
	assert.Error(t, refreshClaimsFromDB(&UserClaims{ID: mcpObserver, PasswordVersion: 7}), "a stale password version still invalidates the session")
}
