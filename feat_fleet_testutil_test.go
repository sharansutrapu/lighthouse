package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"

	"lighthouse/cluster"
	"lighthouse/db"
)

const fleetHubNodeID = "hub-1"

// fleetTestHub swaps in an empty hub for the duration of a test, so nodes and
// registry state registered by one test never leak into another.
func fleetTestHub(t *testing.T) {
	t.Helper()
	previous := cluster.GlobalHub
	cluster.GlobalHub = &cluster.Hub{
		Spokes:              map[string]cluster.WSConn{},
		SpokeWriteLocks:     map[string]*sync.Mutex{},
		SpokeContainers:     map[string][]map[string]interface{}{},
		SpokeLastSeen:       map[string]time.Time{},
		SpokeCapabilities:   map[string]map[string]bool{},
		ExecStreams:         map[string]cluster.WSConn{},
		LogStreams:          map[string]cluster.WSConn{},
		ExecStreamNodes:     map[string]string{},
		LogStreamNodes:      map[string]string{},
		PendingRequests:     map[string]chan cluster.RPCResponse{},
		PendingRequestNodes: map[string]string{},
		CommandResults:      map[string]cluster.CommandResult{},
	}
	t.Cleanup(func() { cluster.GlobalHub = previous })
}

// fleetTestHubMode runs the test as a hub with a fresh database (the MCP test
// users: 1 admin, 2 observer, 5 starter, 10 deactivated admin) and an empty
// cluster.
func fleetTestHubMode(t *testing.T) {
	t.Helper()
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	fleetTestHub(t)
	previousMode, previousNode := LighthouseMode, NodeID
	LighthouseMode, NodeID = "hub", fleetHubNodeID
	t.Cleanup(func() { LighthouseMode, NodeID = previousMode, previousNode })
}

// fleetTestAuth authenticates a request as the user named in X-Test-User. The
// claims it issues are deliberately over-privileged: handlers must look the
// account up instead of trusting them.
func fleetTestAuth(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if raw := c.Request().Header.Get("X-Test-User"); raw != "" {
			id, _ := strconv.Atoi(raw)
			claims := &UserClaims{ID: id, IsAdmin: true, CanStart: true, CanStop: true, CanRestart: true, CanDelete: true}
			c.Set("user", jwt.NewWithClaims(jwt.SigningMethodHS256, claims))
		}
		return next(c)
	}
}

// fleetStockHandler stands in for the existing local container handlers, which
// main registers after the fleet routes.
func fleetStockHandler(c echo.Context) error {
	return c.String(http.StatusOK, "local handler")
}

// newFleetServer mounts the fleet routes the way main does and returns the
// router.
func newFleetServer(t *testing.T) *echo.Echo {
	t.Helper()
	fleetTestHubMode(t)
	e := echo.New()
	api := e.Group("/api")
	api.Use(fleetTestAuth)
	registerFleetRoutes(api, nil)
	for _, route := range []string{"logs", "logs/count", "logs/download", "stats", "stats-now", "history"} {
		api.GET("/containers/:id/"+route, fleetStockHandler)
	}
	api.POST("/containers/:id/update", fleetStockHandler)
	api.GET("/admin/nodes", handleGETNodes())
	return e
}

func fleetDo(e *echo.Echo, userID int, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	if userID != 0 {
		req.Header.Set("X-Test-User", strconv.Itoa(userID))
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func fleetJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	return out
}

// fleetContainerID returns a 64-character lowercase hex container id.
func fleetContainerID(c byte) string { return strings.Repeat(string(c), 64) }

func fleetInventoryItem(id, name, image, state string, labels map[string]interface{}) map[string]interface{} {
	item := map[string]interface{}{
		"ID": id, "Names": []interface{}{"/" + name}, "Image": image, "State": state,
	}
	if labels != nil {
		item["Labels"] = labels
	}
	return item
}

// fleetSeedNode makes a node known to the hub as connected, with the given
// capabilities and inventory.
func fleetSeedNode(node string, capabilities map[string]bool, containers ...map[string]interface{}) {
	cluster.GlobalHub.Lock()
	defer cluster.GlobalHub.Unlock()
	cluster.GlobalHub.Spokes[node] = &mockNodeWSConn{}
	cluster.GlobalHub.SpokeLastSeen[node] = time.Now()
	cluster.GlobalHub.SpokeCapabilities[node] = capabilities
	cluster.GlobalHub.SpokeContainers[node] = containers
}

// fleetSeedRegistryNode remembers a node the way the hub does across restarts:
// as a database row that is not connected.
func fleetSeedRegistryNode(t *testing.T, row db.Node) {
	t.Helper()
	if row.Labels == "" {
		row.Labels = "{}"
	}
	require.NoError(t, db.GormDB.Create(&row).Error)
	cluster.LoadRegistry()
}

func fleetAllCapabilities() map[string]bool {
	return map[string]bool{
		"list": true, "metrics": true, "logs": true, "inspect": true, "actions": true, "scan": true, "shell": true, "resources": true,
		"logs_history": true, "live_stats": true, "stats_stream": true, "container_update": true, "compose_up": true,
	}
}

func fleetAuditCount(t *testing.T, action string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("action = ?", action).Count(&n).Error)
	return n
}
