package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/cluster"
	"lighthouse/db"
)

func TestFleetTokenEndpoints_AuthzAndMode(t *testing.T) {
	e := newFleetServer(t)

	endpoints := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/admin/nodes/tokens", ""},
		{http.MethodPost, "/api/admin/nodes/tokens", `{"node_name":"edge-1"}`},
		{http.MethodDelete, "/api/admin/nodes/tokens/1", ""},
		{http.MethodGet, "/api/admin/nodes/posture", ""},
		{http.MethodPut, "/api/admin/nodes/edge-1", `{"maintenance":true}`},
		{http.MethodDelete, "/api/admin/nodes/edge-1", ""},
	}

	for _, ep := range endpoints {
		t.Run("unauthenticated/"+ep.method+" "+ep.path, func(t *testing.T) {
			rec := fleetDo(e, 0, ep.method, ep.path, ep.body)
			assert.Equal(t, http.StatusUnauthorized, rec.Code)
		})
		t.Run("non_admin/"+ep.method+" "+ep.path, func(t *testing.T) {
			rec := fleetDo(e, mcpObserver, ep.method, ep.path, ep.body)
			assert.Equal(t, http.StatusForbidden, rec.Code)
		})
		t.Run("deactivated_admin/"+ep.method+" "+ep.path, func(t *testing.T) {
			rec := fleetDo(e, mcpDeactivated, ep.method, ep.path, ep.body)
			assert.Equal(t, http.StatusForbidden, rec.Code)
		})
	}

	prevMode := LighthouseMode
	LighthouseMode = "standalone"
	t.Cleanup(func() { LighthouseMode = prevMode })

	for _, ep := range endpoints {
		t.Run("standalone_404/"+ep.method+" "+ep.path, func(t *testing.T) {
			rec := fleetDo(e, mcpAdmin, ep.method, ep.path, ep.body)
			assert.Equal(t, http.StatusNotFound, rec.Code)
		})
	}
}

func TestFleetNodeTokens_CreateListRevokeDelete(t *testing.T) {
	e := newFleetServer(t)

	// Valid creation returns the plaintext token once with Cache-Control: no-store.
	rec := fleetDo(e, mcpAdmin, http.MethodPost, "/api/admin/nodes/tokens", `{"node_name":"edge-1","note":"Rack A"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

	var created createdNodeToken
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	assert.Equal(t, "edge-1", created.NodeName)
	assert.Equal(t, "Rack A", created.Note)
	assert.Equal(t, "admin", created.CreatedBy)
	assert.Equal(t, "active", created.Status)
	assert.True(t, strings.HasPrefix(created.Token, "lhn_"))
	require.GreaterOrEqual(t, len(created.Token), 12)
	assert.Equal(t, created.Token[:12], created.Prefix)
	assert.EqualValues(t, 1, fleetAuditCount(t, "NODE_TOKEN_CREATE"))

	// Listing tokens never leaks the secret or hash.
	rec = fleetDo(e, mcpAdmin, http.MethodGet, "/api/admin/nodes/tokens", "")
	require.Equal(t, http.StatusOK, rec.Code)
	var listed []map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listed))
	require.Len(t, listed, 1)
	assert.Equal(t, "edge-1", listed[0]["node_name"])
	assert.Equal(t, created.Prefix, listed[0]["prefix"])
	_, hasToken := listed[0]["token"]
	_, hasHash := listed[0]["token_hash"]
	assert.False(t, hasToken, "GET must omit plaintext token")
	assert.False(t, hasHash, "GET must omit token hash")

	// Duplicate active token for the same node is rejected with 409.
	rec = fleetDo(e, mcpAdmin, http.MethodPost, "/api/admin/nodes/tokens", `{"node_name":"edge-1"}`)
	assert.Equal(t, http.StatusConflict, rec.Code)

	// Invalid / reserved node names and oversized notes return 400.
	badPayloads := []struct {
		name string
		body string
	}{
		{"empty_name", `{"node_name":""}`},
		{"leading_dash", `{"node_name":"-edge"}`},
		{"slash_in_name", `{"node_name":"edge/1"}`},
		{"too_long_name", fmt.Sprintf(`{"node_name":"%s"}`, strings.Repeat("a", 64))},
		{"reserved_local", `{"node_name":"local"}`},
		{"reserved_local_case", `{"node_name":"LOCAL"}`},
		{"reserved_hub", fmt.Sprintf(`{"node_name":%q}`, fleetHubNodeID)},
		{"note_too_long", fmt.Sprintf(`{"node_name":"edge-2","note":%q}`, strings.Repeat("n", 201))},
		{"unknown_field", `{"node_name":"edge-2","extra":true}`},
		{"trailing_json", `{"node_name":"edge-2"}{"node_name":"edge-3"}`},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			r := fleetDo(e, mcpAdmin, http.MethodPost, "/api/admin/nodes/tokens", tc.body)
			assert.Equal(t, http.StatusBadRequest, r.Code, r.Body.String())
		})
	}

	// Oversized JSON body returns 413.
	oversized := fmt.Sprintf(`{"node_name":"edge-2","note":%q}`, strings.Repeat("x", fleetMaxBody+128))
	rec = fleetDo(e, mcpAdmin, http.MethodPost, "/api/admin/nodes/tokens", oversized)
	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)

	// Invalid / unknown token id on DELETE.
	assert.Equal(t, http.StatusBadRequest, fleetDo(e, mcpAdmin, http.MethodDelete, "/api/admin/nodes/tokens/abc", "").Code)
	assert.Equal(t, http.StatusBadRequest, fleetDo(e, mcpAdmin, http.MethodDelete, "/api/admin/nodes/tokens/0", "").Code)
	assert.Equal(t, http.StatusNotFound, fleetDo(e, mcpAdmin, http.MethodDelete, "/api/admin/nodes/tokens/9999", "").Code)

	// First DELETE revokes the token and writes NODE_TOKEN_REVOKE.
	deletePath := fmt.Sprintf("/api/admin/nodes/tokens/%d", created.ID)
	rec = fleetDo(e, mcpAdmin, http.MethodDelete, deletePath, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	out := fleetJSON(t, rec)
	assert.Equal(t, "revoked", out["status"])
	assert.Equal(t, "edge-1", out["node_name"])
	assert.EqualValues(t, 1, fleetAuditCount(t, "NODE_TOKEN_REVOKE"))

	// Second DELETE permanently removes the revoked token and writes NODE_TOKEN_DELETE.
	rec = fleetDo(e, mcpAdmin, http.MethodDelete, deletePath, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	out = fleetJSON(t, rec)
	assert.Equal(t, "removed", out["status"])
	assert.Equal(t, "edge-1", out["node_name"])
	assert.EqualValues(t, 1, fleetAuditCount(t, "NODE_TOKEN_DELETE"))

	rec = fleetDo(e, mcpAdmin, http.MethodGet, "/api/admin/nodes/tokens", "")
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listed))
	assert.Empty(t, listed)
}

func TestFleetNodeUpdateAndDelete(t *testing.T) {
	e := newFleetServer(t)

	fleetSeedNode("edge-online", fleetAllCapabilities())
	fleetSeedRegistryNode(t, db.Node{Name: "edge-offline", Status: "offline"})

	// Reject hub's own node, invalid node ids, empty patches, and unknown nodes.
	assert.Equal(t, http.StatusBadRequest, fleetDo(e, mcpAdmin, http.MethodPut, "/api/admin/nodes/local", `{"maintenance":true}`).Code)
	assert.Equal(t, http.StatusBadRequest, fleetDo(e, mcpAdmin, http.MethodPut, "/api/admin/nodes/"+fleetHubNodeID, `{"maintenance":true}`).Code)
	assert.Equal(t, http.StatusBadRequest, fleetDo(e, mcpAdmin, http.MethodPut, "/api/admin/nodes/-bad", `{"maintenance":true}`).Code)
	assert.Equal(t, http.StatusBadRequest, fleetDo(e, mcpAdmin, http.MethodPut, "/api/admin/nodes/edge-online", `{}`).Code)
	assert.Equal(t, http.StatusBadRequest, fleetDo(e, mcpAdmin, http.MethodPut, "/api/admin/nodes/edge-online", `{"labels":{"bad key":"v"}}`).Code)
	assert.Equal(t, http.StatusNotFound, fleetDo(e, mcpAdmin, http.MethodPut, "/api/admin/nodes/ghost-node", `{"maintenance":true}`).Code)

	// Valid PUT updates labels, maintenance, and display_name and writes an audit row.
	rec := fleetDo(e, mcpAdmin, http.MethodPut, "/api/admin/nodes/edge-online", `{"labels":{"env":"prod","region":"eu"},"maintenance":true,"display_name":"EU Primary"}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var updated nodeResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &updated))
	assert.Equal(t, "edge-online", updated.ID)
	assert.True(t, updated.Maintenance)
	assert.Equal(t, "EU Primary", updated.DisplayName)
	assert.Equal(t, map[string]string{"env": "prod", "region": "eu"}, updated.Labels)
	assert.True(t, cluster.NodeInMaintenance("edge-online"))
	assert.Equal(t, map[string]string{"env": "prod", "region": "eu"}, cluster.NodeLabels("edge-online"))
	assert.EqualValues(t, 1, fleetAuditCount(t, "NODE_UPDATE"))

	// Partial update preserves existing labels and display_name.
	rec = fleetDo(e, mcpAdmin, http.MethodPut, "/api/admin/nodes/edge-online", `{"maintenance":false}`)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.False(t, cluster.NodeInMaintenance("edge-online"))
	assert.Equal(t, map[string]string{"env": "prod", "region": "eu"}, cluster.NodeLabels("edge-online"))

	// DELETE validation and conflict vs offline success.
	assert.Equal(t, http.StatusBadRequest, fleetDo(e, mcpAdmin, http.MethodDelete, "/api/admin/nodes/local", "").Code)
	assert.Equal(t, http.StatusBadRequest, fleetDo(e, mcpAdmin, http.MethodDelete, "/api/admin/nodes/"+fleetHubNodeID, "").Code)
	assert.Equal(t, http.StatusBadRequest, fleetDo(e, mcpAdmin, http.MethodDelete, "/api/admin/nodes/-bad", "").Code)
	assert.Equal(t, http.StatusNotFound, fleetDo(e, mcpAdmin, http.MethodDelete, "/api/admin/nodes/ghost-node", "").Code)
	assert.Equal(t, http.StatusConflict, fleetDo(e, mcpAdmin, http.MethodDelete, "/api/admin/nodes/edge-online", "").Code)

	rec = fleetDo(e, mcpAdmin, http.MethodDelete, "/api/admin/nodes/edge-offline", "")
	assert.Equal(t, http.StatusNoContent, rec.Code)
	assert.EqualValues(t, 1, fleetAuditCount(t, "NODE_FORGET"))
	assert.Equal(t, http.StatusNotFound, fleetDo(e, mcpAdmin, http.MethodDelete, "/api/admin/nodes/edge-offline", "").Code)
}

func TestFleetPosture_Findings(t *testing.T) {
	t.Run("shared_token_in_use_and_older_spoke", func(t *testing.T) {
		e := newFleetServer(t)
		t.Setenv("HUB_TOKEN", "legacy-shared")
		t.Setenv("HUB_REQUIRE_NODE_TOKENS", "false")

		fleetSeedRegistryNode(t, db.Node{Name: "edge-legacy", AuthMethod: cluster.AuthShared})
		fleetSeedNode("edge-legacy", map[string]bool{"list": true})

		rec := fleetDo(e, mcpAdmin, http.MethodGet, "/api/admin/nodes/posture", "")
		require.Equal(t, http.StatusOK, rec.Code)

		var posture fleetPosture
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &posture))
		assert.Equal(t, "hub", posture.Mode)
		assert.True(t, posture.SharedTokenConfigured)
		assert.False(t, posture.RequireNodeTokens)
		assert.Equal(t, 1, posture.NodeCount)
		assert.Equal(t, 1, posture.ConnectedCount)
		assert.Equal(t, []string{"edge-legacy"}, posture.SharedTokenNodes)

		codes := map[string]fleetFinding{}
		for _, f := range posture.Findings {
			codes[f.Code] = f
		}
		require.Contains(t, codes, "shared_token_in_use")
		assert.Equal(t, "warn", codes["shared_token_in_use"].Severity)
		assert.Equal(t, []string{"edge-legacy"}, codes["shared_token_in_use"].Nodes)

		require.Contains(t, codes, "older_spokes")
		assert.Equal(t, "info", codes["older_spokes"].Severity)
		assert.Equal(t, []string{"edge-legacy"}, codes["older_spokes"].Nodes)
	})

	t.Run("shared_token_still_accepted_when_all_nodes_enrolled", func(t *testing.T) {
		e := newFleetServer(t)
		t.Setenv("HUB_TOKEN", "legacy-shared")
		t.Setenv("HUB_REQUIRE_NODE_TOKENS", "false")

		fleetSeedRegistryNode(t, db.Node{Name: "edge-modern", AuthMethod: cluster.AuthNodeToken, Version: "2.0.0"})
		fleetSeedNode("edge-modern", fleetAllCapabilities())

		rec := fleetDo(e, mcpAdmin, http.MethodGet, "/api/admin/nodes/posture", "")
		require.Equal(t, http.StatusOK, rec.Code)

		var posture fleetPosture
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &posture))
		assert.Empty(t, posture.SharedTokenNodes)

		codes := map[string]fleetFinding{}
		for _, f := range posture.Findings {
			codes[f.Code] = f
		}
		require.Contains(t, codes, "shared_token_still_accepted")
		assert.Equal(t, "info", codes["shared_token_still_accepted"].Severity)
		assert.NotContains(t, codes, "older_spokes")

		// Requiring node tokens clears the shared_token_still_accepted finding.
		t.Setenv("HUB_REQUIRE_NODE_TOKENS", "true")
		rec = fleetDo(e, mcpAdmin, http.MethodGet, "/api/admin/nodes/posture", "")
		require.Equal(t, http.StatusOK, rec.Code)
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &posture))
		assert.True(t, posture.RequireNodeTokens)
		assert.Empty(t, posture.Findings)
	})
}

func TestFleetRemoteMiddleware_ParityAndAuthz(t *testing.T) {
	webID := fleetContainerID('a')
	dbID := fleetContainerID('b')
	selfID := fleetContainerID('c')

	t.Run("falls_through_when_local_standalone_or_ambiguous", func(t *testing.T) {
		e := newFleetServer(t)
		unknownID := fleetContainerID('f')

		// Unknown container goes to the local handler.
		rec := fleetDo(e, mcpAdmin, http.MethodGet, "/api/containers/"+unknownID+"/logs", "")
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "local handler", rec.Body.String())

		// Ambiguous 12-char prefix across two spokes falls through rather than misrouting.
		sharedPrefix := "abcdef012345"
		fleetSeedNode("edge-1", fleetAllCapabilities(), fleetInventoryItem(sharedPrefix+strings.Repeat("1", 52), "web", "nginx", "running", nil))
		fleetSeedNode("edge-2", fleetAllCapabilities(), fleetInventoryItem(sharedPrefix+strings.Repeat("2", 52), "web", "nginx", "running", nil))
		rec = fleetDo(e, mcpAdmin, http.MethodGet, "/api/containers/"+sharedPrefix+"/logs", "")
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "local handler", rec.Body.String())

		// Outside hub mode, remote containers are ignored by the middleware.
		prevMode := LighthouseMode
		LighthouseMode = "standalone"
		t.Cleanup(func() { LighthouseMode = prevMode })
		rec = fleetDo(e, mcpAdmin, http.MethodGet, "/api/containers/"+sharedPrefix+strings.Repeat("1", 52)+"/logs", "")
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "local handler", rec.Body.String())
	})

	t.Run("capability_unavailable_returns_503", func(t *testing.T) {
		e := newFleetServer(t)
		fleetSeedNode("edge-old", map[string]bool{"list": true, "logs": true},
			fleetInventoryItem(webID, "web", "nginx:latest", "running", nil))

		for _, tc := range []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodGet, "/api/containers/" + webID + "/logs", ""},
			{http.MethodGet, "/api/containers/" + webID + "/logs/count", ""},
			{http.MethodGet, "/api/containers/" + webID + "/logs/download", ""},
			{http.MethodGet, "/api/containers/" + webID + "/stats-now", ""},
			{http.MethodGet, "/api/containers/" + webID + "/stats", ""},
			{http.MethodPost, "/api/containers/" + webID + "/update", `{"memory_mb":128}`},
		} {
			rec := fleetDo(e, mcpAdmin, tc.method, tc.path, tc.body)
			assert.Equal(t, http.StatusServiceUnavailable, rec.Code, tc.path)
			assert.Contains(t, rec.Body.String(), "Spoke upgrade required")
		}
	})

	t.Run("visibility_and_permission_enforcement", func(t *testing.T) {
		e := newFleetServer(t)
		fleetSeedNode("edge-1", fleetAllCapabilities(),
			fleetInventoryItem(webID, "web", "nginx:latest", "running", nil),
			fleetInventoryItem(dbID, "db", "postgres:16", "running", nil),
			fleetInventoryItem(selfID, "lighthouse", "lighthouse:latest", "running", nil),
		)

		// Unauthenticated and deactivated callers cannot reach remote endpoints.
		assert.Equal(t, http.StatusUnauthorized, fleetDo(e, 0, http.MethodGet, "/api/containers/"+webID+"/stats-now", "").Code)
		assert.Equal(t, http.StatusForbidden, fleetDo(e, mcpDeactivated, http.MethodGet, "/api/containers/"+webID+"/stats-now", "").Code)

		// Restricted user (mcpObserver allows ^web$) gets 404 for db and lighthouse.
		assert.Equal(t, http.StatusNotFound, fleetDo(e, mcpObserver, http.MethodGet, "/api/containers/"+dbID+"/stats-now", "").Code)
		assert.Equal(t, http.StatusNotFound, fleetDo(e, mcpObserver, http.MethodGet, "/api/containers/"+selfID+"/stats-now", "").Code)

		// Update requires admin or CanStart even when the container is visible.
		rec := fleetDo(e, mcpObserver, http.MethodPost, "/api/containers/"+webID+"/update", `{"memory_mb":256}`)
		assert.Equal(t, http.StatusForbidden, rec.Code)

		// Non-admin with CanStart cannot update the platform container.
		rec = fleetDo(e, mcpStarter, http.MethodPost, "/api/containers/"+selfID+"/update", `{"memory_mb":256}`)
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("remote_rpc_cache_and_history_success", func(t *testing.T) {
		e := newFleetServer(t)
		fleetSeedNode("edge-1", fleetAllCapabilities(),
			fleetInventoryItem(webID, "web", "nginx:latest", "running", nil),
		)

		var calls []string
		origCall := fleetCallSpoke
		fleetCallSpoke = func(_ context.Context, nodeID, action string, data interface{}) (json.RawMessage, error) {
			calls = append(calls, nodeID+":"+action)
			payload, _ := json.Marshal(data)
			var m map[string]interface{}
			_ = json.Unmarshal(payload, &m)
			switch action {
			case "container_logs":
				switch m["mode"] {
				case "page":
					return json.RawMessage(`{"lines":["line 1","line 2"],"truncated":true}`), nil
				case "count":
					return json.RawMessage(`{"total":42,"truncated":false}`), nil
				case "download":
					return json.RawMessage(`{"data":"aGVsbG8K","truncated":true}`), nil
				}
			case "container_update":
				if m["memory_mb"].(float64) == 999 {
					return nil, errors.New("spoke update boom")
				}
				return json.RawMessage(`{"warnings":["swap limit ignored"]}`), nil
			}
			return nil, fmt.Errorf("unexpected action %s", action)
		}
		t.Cleanup(func() { fleetCallSpoke = origCall })

		// Logs page
		rec := fleetDo(e, mcpObserver, http.MethodGet, "/api/containers/"+webID+"/logs?tail=50", "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "true", rec.Header().Get(logTruncatedHeader))
		var lines []string
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &lines))
		assert.Equal(t, []string{"line 1", "line 2"}, lines)

		// Logs count
		rec = fleetDo(e, mcpObserver, http.MethodGet, "/api/containers/"+webID+"/logs/count", "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.EqualValues(t, 42, fleetJSON(t, rec)["total"])

		// Logs download
		rec = fleetDo(e, mcpObserver, http.MethodGet, "/api/containers/"+webID+"/logs/download", "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "true", rec.Header().Get(logTruncatedHeader))
		assert.Contains(t, rec.Body.String(), "older log output was omitted")
		assert.Contains(t, rec.Body.String(), "hello\n")
		assert.EqualValues(t, 1, fleetAuditCount(t, "DOWNLOAD_LOGS"))

		// Live stats from hub cache (absent -> available: false, then seeded -> available: true)
		rec = fleetDo(e, mcpObserver, http.MethodGet, "/api/containers/"+webID+"/stats-now", "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, false, fleetJSON(t, rec)["available"])

		cluster.RecordLiveStat("edge-1", webID, cluster.LiveStat{CPU: 17.5, Memory: 2048, NetRx: 100, NetTx: 200, DiskRead: 300, DiskWrite: 400})
		rec = fleetDo(e, mcpObserver, http.MethodGet, "/api/containers/"+webID+"/stats-now", "")
		require.Equal(t, http.StatusOK, rec.Code)
		statsNow := fleetJSON(t, rec)
		assert.Equal(t, true, statsNow["available"])
		assert.EqualValues(t, 17.5, statsNow["cpu"])
		assert.EqualValues(t, 2048, statsNow["memory"])

		// History from db.Stat
		require.NoError(t, db.GormDB.Create(&db.Stat{NodeID: "edge-1", ContainerID: webID, CPU: 12.25, Memory: 1024, Timestamp: time.Now()}).Error)
		rec = fleetDo(e, mcpObserver, http.MethodGet, "/api/containers/"+webID+"/history?duration=1h", "")
		require.Equal(t, http.StatusOK, rec.Code)
		var hist []map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &hist))
		require.Len(t, hist, 1)
		assert.EqualValues(t, 12.25, hist[0]["cpu"])

		// Resource update: validation, RPC failure, and success with starter permission
		assert.Equal(t, http.StatusBadRequest, fleetDo(e, mcpStarter, http.MethodPost, "/api/containers/"+webID+"/update", `{"memory_mb":-1}`).Code)
		assert.Equal(t, http.StatusBadGateway, fleetDo(e, mcpStarter, http.MethodPost, "/api/containers/"+webID+"/update", `{"memory_mb":999}`).Code)

		rec = fleetDo(e, mcpStarter, http.MethodPost, "/api/containers/"+webID+"/update", `{"memory_mb":512,"cpu_shares":256}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		upd := fleetJSON(t, rec)
		assert.Equal(t, "Container resources updated successfully", upd["message"])
		assert.Equal(t, []interface{}{"swap limit ignored"}, upd["warnings"])
		assert.EqualValues(t, 2, fleetAuditCount(t, "RESOURCE_TUNING"))
		assert.NotEmpty(t, calls)
	})
}
