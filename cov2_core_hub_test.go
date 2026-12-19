package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/cluster"
	"lighthouse/db"
)

// cov2CoreSpokeConn is a spoke connection that answers the hub's requests like
// a real node would.
type cov2CoreSpokeConn struct {
	mockNodeWSConn
	mu         sync.Mutex
	failWrites bool
	reply      func(action string) (data string, errMsg string)
	actions    []string
}

func (s *cov2CoreSpokeConn) WriteJSON(v interface{}) error {
	if s.failWrites {
		return errors.New("spoke connection lost")
	}
	m, ok := v.(map[string]interface{})
	if !ok {
		return nil
	}
	if m["type"] != "request" || s.reply == nil {
		return nil
	}
	action, _ := m["action"].(string)
	id, _ := m["request_id"].(string)
	s.mu.Lock()
	s.actions = append(s.actions, action)
	s.mu.Unlock()
	data, errMsg := s.reply(action)
	go func() {
		cluster.GlobalHub.RLock()
		ch := cluster.GlobalHub.PendingRequests[id]
		cluster.GlobalHub.RUnlock()
		if ch != nil {
			ch <- cluster.RPCResponse{RequestID: id, Data: json.RawMessage(data), Error: errMsg}
		}
	}()
	return nil
}

const (
	cov2CoreEdgeNode = "edge-1"
	cov2CoreRestrict = 71
)

var (
	cov2CoreRemoteID = strings.Repeat("a1", 32)
	cov2CorePlatform = strings.Repeat("b2", 32)
	cov2CoreHidden   = strings.Repeat("c3", 32)
)

// cov2CoreHub runs the test as a hub with one remote node "edge-1" holding an
// ordinary, the platform and an operator-excluded container, plus a restricted
// user who may only see ^mine$.
func cov2CoreHub(t *testing.T, capabilities map[string]bool, conn *cov2CoreSpokeConn) {
	t.Helper()
	fleetTestHubMode(t)
	prevExcluded := excludedContainerNames
	prevStart, prevRestart := CanStart, CanRestart
	t.Cleanup(func() {
		excludedContainerNames, CanStart, CanRestart = prevExcluded, prevStart, prevRestart
		patternGeneration.Add(1)
	})
	excludedContainerNames = []string{"edge-hidden"}
	CanStart, CanRestart = true, true

	fleetSeedNode(cov2CoreEdgeNode, capabilities,
		fleetInventoryItem(cov2CoreRemoteID, "edge-app", "nginx:1", "running", nil),
		fleetInventoryItem(cov2CorePlatform, "lighthouse", "lighthouse:latest", "running", nil),
		fleetInventoryItem(cov2CoreHidden, "edge-hidden", "redis:7", "running", nil),
	)
	if conn != nil {
		cluster.GlobalHub.Lock()
		cluster.GlobalHub.Spokes[cov2CoreEdgeNode] = conn
		cluster.GlobalHub.Unlock()
	}
	require.NoError(t, db.GormDB.Create(&db.User{ID: cov2CoreRestrict, Username: "restricted-op", Email: "r@op.test", IsActive: true,
		IsRestrictedAccess: true, AllowedContainers: "^mine$", CanRestart: true, CanRunScans: true}).Error)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", cov2CoreRestrict).Updates(map[string]interface{}{
		"is_restricted_access": true, "allowed_containers": "^mine$", "can_restart": true, "can_run_scans": true, "password_changed": true}).Error)
	patternGeneration.Add(1)
}

func cov2CoreAdmin() *UserClaims { return &UserClaims{ID: 1, Username: "admin", IsAdmin: true} }
func cov2CoreLimited() *UserClaims {
	return &UserClaims{ID: cov2CoreRestrict, Username: "restricted-op", CanRestart: true, CanRunScans: true}
}

func TestCov2Core_HubRemoteInspect(t *testing.T) {
	caps := fleetAllCapabilities()
	conn := &cov2CoreSpokeConn{reply: func(string) (string, string) {
		return `{"Id":"x","Config":{"Env":["DB_PASSWORD=hunter2hunter2"]}}`, ""
	}}
	cov2CoreHub(t, caps, conn)
	inspect := func(id string, who *UserClaims) (int, string) {
		rec := cov2CoreIDCall(handleGETContainersIdInspect(nil), http.MethodGet, "/", "", who, "id", id)
		return rec.Code, rec.Body.String()
	}

	t.Run("an operator-excluded container looks absent to non-admins but not to admins", func(t *testing.T) {
		code, _ := inspect(cov2CoreHidden, cov2CoreLimited())
		assert.Equal(t, http.StatusNotFound, code)
		code, _ = inspect(cov2CoreHidden, cov2CoreAdmin())
		assert.Equal(t, http.StatusOK, code)
	})

	t.Run("a container outside the caller's patterns is forbidden and never reaches the node", func(t *testing.T) {
		before := len(conn.actions)
		code, body := inspect(cov2CoreRemoteID, cov2CoreLimited())
		assert.Equal(t, http.StatusForbidden, code)
		assert.Contains(t, body, "Access Denied")
		assert.Len(t, conn.actions, before)
	})

	t.Run("an admin gets the sanitised inspect document", func(t *testing.T) {
		code, body := inspect(cov2CoreRemoteID, cov2CoreAdmin())
		require.Equal(t, http.StatusOK, code, body)
		assert.NotContains(t, body, "hunter2hunter2", "environment secrets from a spoke are masked")
	})

	t.Run("an old spoke without inspect support is a 503", func(t *testing.T) {
		cluster.GlobalHub.Lock()
		cluster.GlobalHub.SpokeCapabilities[cov2CoreEdgeNode] = map[string]bool{"list": true}
		cluster.GlobalHub.Unlock()
		code, body := inspect(cov2CoreRemoteID, cov2CoreAdmin())
		assert.Equal(t, http.StatusServiceUnavailable, code)
		assert.Contains(t, body, "Spoke upgrade required")
		cluster.GlobalHub.Lock()
		cluster.GlobalHub.SpokeCapabilities[cov2CoreEdgeNode] = caps
		cluster.GlobalHub.Unlock()
	})

	t.Run("a spoke that answers with garbage or an error is a 502", func(t *testing.T) {
		conn.reply = func(string) (string, string) { return `"not an object"`, "" }
		code, body := inspect(cov2CoreRemoteID, cov2CoreAdmin())
		assert.Equal(t, http.StatusBadGateway, code)
		assert.Contains(t, body, "Invalid response from spoke")
		conn.reply = func(string) (string, string) { return "", "docker daemon unreachable" }
		code, body = inspect(cov2CoreRemoteID, cov2CoreAdmin())
		assert.Equal(t, http.StatusBadGateway, code)
		assert.Contains(t, body, "docker daemon unreachable")
	})
}

func TestCov2Core_HubRemoteActions(t *testing.T) {
	caps := fleetAllCapabilities()
	conn := &cov2CoreSpokeConn{reply: func(string) (string, string) { return `{}`, "" }}
	cov2CoreHub(t, caps, conn)
	do := func(id, action string, who *UserClaims) (int, string) {
		_, c, rec := newFormRequest(http.MethodPost, "/containers/"+id+"/action", url.Values{"action": {action}})
		mockClaimsContext(c, who)
		c.SetParamNames("id")
		c.SetParamValues(id)
		require.NoError(t, handlePOSTContainersIdAction(nil)(c))
		return rec.Code, rec.Body.String()
	}
	callsBefore := func() int { conn.mu.Lock(); defer conn.mu.Unlock(); return len(conn.actions) }

	t.Run("nobody may stop or remove the platform container", func(t *testing.T) {
		n := callsBefore()
		for _, action := range []string{"stop", "remove"} {
			code, body := do(cov2CorePlatform, action, cov2CoreAdmin())
			assert.Equal(t, http.StatusForbidden, code, action)
			assert.Contains(t, body, "Cannot stop or remove the LightHouse platform container")
		}
		assert.Equal(t, n, callsBefore(), "nothing was sent to the node")
	})

	t.Run("non-admins cannot even see the platform or excluded containers", func(t *testing.T) {
		n := callsBefore()
		code, _ := do(cov2CorePlatform, "restart", cov2CoreLimited())
		assert.Equal(t, http.StatusNotFound, code)
		code, _ = do(cov2CoreHidden, "restart", cov2CoreLimited())
		assert.Equal(t, http.StatusNotFound, code)
		assert.Equal(t, n, callsBefore())
	})

	t.Run("a container outside the patterns is forbidden and audited", func(t *testing.T) {
		n := callsBefore()
		code, body := do(cov2CoreRemoteID, "restart", cov2CoreLimited())
		assert.Equal(t, http.StatusForbidden, code)
		assert.Contains(t, body, "not authorized")
		assert.Equal(t, n, callsBefore())
		var row db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "restart", "Forbidden").First(&row).Error)
		assert.Equal(t, "restricted-op", row.Username)
	})

	t.Run("an old spoke without action support is a 503", func(t *testing.T) {
		cluster.GlobalHub.Lock()
		cluster.GlobalHub.SpokeCapabilities[cov2CoreEdgeNode] = map[string]bool{"list": true}
		cluster.GlobalHub.Unlock()
		code, _ := do(cov2CoreRemoteID, "restart", cov2CoreAdmin())
		assert.Equal(t, http.StatusServiceUnavailable, code)
		cluster.GlobalHub.Lock()
		cluster.GlobalHub.SpokeCapabilities[cov2CoreEdgeNode] = caps
		cluster.GlobalHub.Unlock()
	})

	t.Run("an admin's action is relayed and audited, a node error is a 502", func(t *testing.T) {
		code, _ := do(cov2CoreRemoteID, "restart", cov2CoreAdmin())
		assert.Equal(t, http.StatusOK, code)
		assert.Contains(t, conn.actions, "container_action")
		var ok db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "restart", "Success").First(&ok).Error)

		conn.reply = func(string) (string, string) { return "", "no such container" }
		code, body := do(cov2CoreRemoteID, "restart", cov2CoreAdmin())
		assert.Equal(t, http.StatusBadGateway, code)
		assert.Contains(t, body, "no such container")
		var failed db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "restart", "Error").First(&failed).Error)
	})
}

func TestCov2Core_HubRemoteScan(t *testing.T) {
	caps := fleetAllCapabilities()
	conn := &cov2CoreSpokeConn{}
	cov2CoreHub(t, caps, conn)
	scan := func(id string, who *UserClaims) (int, string) {
		rec := cov2CoreIDCall(handlePOSTContainersIdScan(nil), http.MethodPost, "/", "", who, "id", id)
		return rec.Code, rec.Body.String()
	}

	code, _ := scan(cov2CoreHidden, cov2CoreLimited())
	assert.Equal(t, http.StatusNotFound, code, "excluded containers look absent")
	code, body := scan(cov2CoreRemoteID, cov2CoreLimited())
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, "Access Denied")

	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeCapabilities[cov2CoreEdgeNode] = map[string]bool{"list": true}
	cluster.GlobalHub.Unlock()
	code, body = scan(cov2CoreRemoteID, cov2CoreAdmin())
	assert.Equal(t, http.StatusServiceUnavailable, code)
	assert.Contains(t, body, "remote scans")
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeCapabilities[cov2CoreEdgeNode] = caps
	cluster.GlobalHub.Unlock()

	conn.failWrites = true
	code, body = scan(cov2CoreRemoteID, cov2CoreAdmin())
	assert.Equal(t, http.StatusBadGateway, code, "a lost spoke connection is reported, not swallowed")
	assert.Contains(t, body, "spoke connection lost")
	assert.Zero(t, covPlatAuditCount(t, "SCAN"))

	cov2CoreHubReconnect(t, conn)
	code, body = scan(cov2CoreRemoteID, cov2CoreAdmin())
	assert.Equal(t, http.StatusOK, code, body)
	assert.Contains(t, body, "Scan dispatched to Spoke node")
	assert.EqualValues(t, 1, covPlatAuditCount(t, "SCAN"))
}

func cov2CoreHubReconnect(t *testing.T, conn *cov2CoreSpokeConn) {
	t.Helper()
	conn.failWrites = false
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.Spokes[cov2CoreEdgeNode] = conn
	cluster.GlobalHub.Unlock()
}

func TestCov2Core_HubContainerListMergesRemoteStatsAndSizes(t *testing.T) {
	cov2CoreHub(t, fleetAllCapabilities(), nil)
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers[cov2CoreEdgeNode][0]["SizeRw"] = float64(1234)
	cluster.GlobalHub.SpokeContainers[cov2CoreEdgeNode][0]["SizeRootFs"] = float64(5678)
	cluster.GlobalHub.Unlock()
	cluster.RecordLiveStat(cov2CoreEdgeNode, cov2CoreRemoteID, cluster.LiveStat{CPU: 12.5, Memory: 4096, CPULimit: 2, MemLimit: 8192})

	localID := "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4"
	docker := &covPlatDocker{routes: []covPlatRoute{
		{http.MethodGet, "/containers/json", 200, `[{"Id":"` + localID + `","Names":["/local-app"],"Image":"nginx","State":"running"}]`},
		{http.MethodGet, "/containers/" + localID + "/json", 200, `{"Id":"` + localID + `","Name":"/local-app","HostConfig":{"NanoCpus":1500000000,"Memory":2097152}}`},
	}}
	cli := docker.client(t)

	// The list is cached package-wide for a few seconds; start from a cold cache
	// and put back whatever was there.
	apiContainersCacheMu.Lock()
	prevCache, prevTS := apiContainersCache, apiContainersCacheTS
	apiContainersCache, apiContainersCacheTS = nil, apiContainersCacheTS.Add(-1<<40)
	apiContainersCacheMu.Unlock()
	containerLimitsMu.Lock()
	delete(containerLimitsCache, localID)
	containerLimitsMu.Unlock()
	t.Cleanup(func() {
		apiContainersCacheMu.Lock()
		apiContainersCache, apiContainersCacheTS = prevCache, prevTS
		apiContainersCacheMu.Unlock()
		containerLimitsMu.Lock()
		delete(containerLimitsCache, localID)
		containerLimitsMu.Unlock()
	})

	list := func() []map[string]interface{} {
		rec := cov2CoreIDCall(handleGETContainers(cli), http.MethodGet, "/api/containers", "", cov2CoreAdmin())
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out []map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out
	}
	byName := func(rows []map[string]interface{}) map[string]map[string]interface{} {
		m := map[string]map[string]interface{}{}
		for _, r := range rows {
			m[r["name"].(string)] = r
		}
		return m
	}

	first := byName(list())
	remote := first["edge-app"]
	require.NotNil(t, remote)
	assert.Equal(t, true, remote["is_remote"])
	assert.EqualValues(t, 12.5, remote["cpu"])
	assert.EqualValues(t, 4096, remote["memory"])
	assert.EqualValues(t, 2, remote["cpu_limit"], "limits fall back to what the spoke reports")
	assert.EqualValues(t, 8192, remote["mem_limit"])
	assert.EqualValues(t, 1234, remote["size_rw"])
	assert.EqualValues(t, 5678, remote["size_root_fs"])
	local := first["local-app"]
	require.NotNil(t, local)
	assert.EqualValues(t, 1.5, local["cpu_limit"], "NanoCPUs are converted to cores")
	assert.EqualValues(t, 2097152, local["mem_limit"])
	assert.NotContains(t, first, "edge-hidden", "excluded containers are not listed")

	n := len(docker.calls)
	second := byName(list())
	assert.Equal(t, len(first), len(second))
	assert.Equal(t, n, len(docker.calls), "a second request inside the cache window does not call Docker again")
}
