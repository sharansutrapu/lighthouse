package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/cluster"
	"lighthouse/db"
)

// responderWSConn extends mockNodeWSConn so CallSpoke requests written to a
// spoke receive correlated RPC responses without needing a real WebSocket peer.
type responderWSConn struct {
	mockNodeWSConn
	mu     sync.Mutex
	calls  []string
	handle func(action string, data json.RawMessage) (json.RawMessage, string)
}

func (r *responderWSConn) WriteJSON(v interface{}) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var req struct {
		Type      string          `json:"type"`
		RequestID string          `json:"request_id"`
		Action    string          `json:"action"`
		Data      json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &req); err != nil || req.Type != "request" {
		return nil
	}
	r.mu.Lock()
	r.calls = append(r.calls, req.Action)
	r.mu.Unlock()

	var respData json.RawMessage
	var respErr string
	if r.handle != nil {
		respData, respErr = r.handle(req.Action, req.Data)
	}
	cluster.GlobalHub.RLock()
	ch := cluster.GlobalHub.PendingRequests[req.RequestID]
	cluster.GlobalHub.RUnlock()
	if ch != nil {
		ch <- cluster.RPCResponse{RequestID: req.RequestID, Data: respData, Error: respErr}
	}
	return nil
}

func (r *responderWSConn) recorded() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

func fleetOpsEnv(t *testing.T) {
	t.Helper()
	fleetTestHubMode(t)
	prevInterval := fleetPollInterval
	fleetPollInterval = 5 * time.Millisecond
	t.Cleanup(func() { fleetPollInterval = prevInterval })
}

func TestFleetRollingRestart_RegistrationAndAuthorization(t *testing.T) {
	op, ok := GetOperation(fleetOpRollingRestart)
	require.True(t, ok, "fleet.rolling_restart must be registered")
	assert.Equal(t, "fleet", op.Category)
	assert.Equal(t, OpRiskHigh, op.Risk)
	assert.True(t, op.Allowed(&UserClaims{IsAdmin: true}))
	assert.False(t, op.Allowed(&UserClaims{IsAdmin: false, CanRestart: true}))

	fleetOpsEnv(t)
	fleetSeedNode("edge-1", fleetAllCapabilities(), fleetInventoryItem(fleetContainerID('a'), "web-1", "nginx:latest", "running", nil))

	for _, uid := range []int{mcpObserver, mcpStarter, mcpDeactivated, mcpUnknown} {
		report, err := RunOperation(context.Background(), nil, userActor(uid), fleetOpRollingRestart, map[string]string{
			"nodes":     "edge-1",
			"container": "web-*",
		}, RunOptions{DryRun: true})
		require.NoError(t, err)
		require.NotNil(t, report)
		assert.Equal(t, RunDenied, report.Run.Status, "user %d must be denied", uid)
		assert.Equal(t, 403, statusForReport(report, nil))
	}
}

func TestFleetRollingRestart_ValidationAndDryRunPlan(t *testing.T) {
	fleetOpsEnv(t)

	// Parameter validation blockers.
	badCases := []struct {
		name   string
		params map[string]string
	}{
		{"missing_nodes", map[string]string{"container": "*"}},
		{"missing_containers", map[string]string{"nodes": "edge-1"}},
		{"invalid_pattern", map[string]string{"nodes": "edge-1", "container": "web;rm"}},
		{"batch_too_small", map[string]string{"nodes": "edge-1", "container": "*", "batch_size": "0"}},
		{"batch_too_large", map[string]string{"nodes": "edge-1", "container": "*", "batch_size": "21"}},
		{"timeout_too_small", map[string]string{"nodes": "edge-1", "container": "*", "health_timeout": "4"}},
		{"unknown_node", map[string]string{"nodes": "does-not-exist", "container": "*"}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			report, err := RunOperation(context.Background(), nil, userActor(mcpAdmin), fleetOpRollingRestart, tc.params, RunOptions{DryRun: true})
			require.NoError(t, err)
			assert.Equal(t, RunBlocked, report.Run.Status)
		})
	}

	// Re-initialize a fresh hub after badCases so KnownNodes/LoadRegistry reads all seeded nodes once.
	fleetOpsEnv(t)

	// Seed a fleet covering eligible, maintenance, offline, and legacy spokes.
	for _, row := range []db.Node{
		{Name: "edge-a", Labels: `{"env":"prod"}`, Status: "online"},
		{Name: "edge-maint", Labels: `{"env":"prod"}`, Maintenance: true, Status: "online"},
		{Name: "edge-offline", Labels: `{"env":"prod"}`, Status: "offline"},
		{Name: "edge-legacy", Labels: `{"env":"prod"}`, Status: "online"},
	} {
		require.NoError(t, db.GormDB.Create(&row).Error)
	}
	cluster.LoadRegistry()

	fleetSeedNode("edge-a", fleetAllCapabilities(),
		fleetInventoryItem(fleetContainerID('1'), "web-1", "nginx:latest", "running", map[string]interface{}{"tier": "frontend"}),
		fleetInventoryItem(fleetContainerID('2'), "web-2", "nginx:latest", "running", map[string]interface{}{"tier": "frontend"}),
		fleetInventoryItem(fleetContainerID('3'), "web-old", "nginx:latest", "exited", map[string]interface{}{"tier": "frontend"}),
		fleetInventoryItem(fleetContainerID('4'), "db-1", "postgres:16", "running", map[string]interface{}{"tier": "db"}),
		fleetInventoryItem(fleetContainerID('5'), "lighthouse", "lighthouse:latest", "running", nil),
	)
	fleetSeedNode("edge-maint", fleetAllCapabilities(),
		fleetInventoryItem(fleetContainerID('6'), "web-3", "nginx:latest", "running", nil),
	)
	fleetSeedNode("edge-legacy", map[string]bool{"list": true},
		fleetInventoryItem(fleetContainerID('7'), "web-4", "nginx:latest", "running", nil),
	)

	report, err := RunOperation(context.Background(), nil, userActor(mcpAdmin), fleetOpRollingRestart, map[string]string{
		"node_selector":   "env=prod",
		"container":       "web-*",
		"container_label": "tier=frontend",
		"batch_size":      "2",
		"health_timeout":  "30",
	}, RunOptions{DryRun: true})
	require.NoError(t, err)
	require.Equal(t, RunDryRun, report.Run.Status, report.Run.Message)
	assert.Contains(t, report.Plan, "Would restart 2 container(s) on 1 node(s), 2 at a time")
	assert.Contains(t, report.Plan, "edge-a: batch 1: web-1, web-2")
	assert.NotContains(t, report.Plan, "web-old")
	assert.NotContains(t, report.Plan, "db-1")
	assert.NotContains(t, report.Plan, "lighthouse")
	assert.Contains(t, report.Plan, "skipped edge-maint: the node is in maintenance mode")
	assert.Contains(t, report.Plan, "skipped edge-offline: the node is offline")
	assert.Contains(t, report.Plan, "skipped edge-legacy: the spoke is too old to take actions from the hub")

	findingCodes := map[string]bool{}
	for _, f := range report.Findings {
		findingCodes[f.Code] = true
	}
	assert.True(t, findingCodes["node_maintenance"])
	assert.True(t, findingCodes["node_offline"])
	assert.True(t, findingCodes["node_unsupported"])

	// When the hub node is explicitly included alongside spokes, hub runs last.
	_, cli := newOpsDocker(t)
	report, err = RunOperation(context.Background(), cli, userActor(mcpAdmin), fleetOpRollingRestart, map[string]string{
		"nodes":     fleetHubNodeID + ",edge-a",
		"container": "*",
	}, RunOptions{DryRun: true})
	require.NoError(t, err)
	require.Equal(t, RunDryRun, report.Run.Status)
	edgeIdx := strings.Index(report.Plan, "- edge-a:")
	hubIdx := strings.Index(report.Plan, "- "+fleetHubNodeID+" (hub):")
	require.NotEqual(t, -1, edgeIdx)
	require.NotEqual(t, -1, hubIdx)
	assert.Less(t, edgeIdx, hubIdx, "spokes must be rolled out before the hub")
}

func TestFleetMaintenanceGuard_WarnsOnMaintenanceNode(t *testing.T) {
	fleetOpsEnv(t)
	fleetSeedRegistryNode(t, db.Node{Name: "edge-maint", Maintenance: true, Status: "online"})
	cid := fleetContainerID('a')
	fleetSeedNode("edge-maint", fleetAllCapabilities(), fleetInventoryItem(cid, "web", "nginx:latest", "running", nil))

	report, err := RunOperation(context.Background(), nil, userActor(mcpAdmin), "container.restart", map[string]string{
		"container": cid,
	}, RunOptions{DryRun: true})
	require.NoError(t, err)
	assert.Equal(t, RunDryRun, report.Run.Status)

	hasWarn := false
	for _, f := range report.Findings {
		if f.Code == "node_maintenance" && f.Severity == SeverityWarn {
			hasWarn = true
		}
	}
	assert.True(t, hasWarn, "single-container operation on a maintenance node should emit a warning")
}

func TestFleetRollingRestart_BatchExecutionWithMockedSpoke(t *testing.T) {
	fleetOpsEnv(t)

	inspectCounts := map[string]int{}
	var mu sync.Mutex
	spokeConn := &responderWSConn{
		handle: func(action string, data json.RawMessage) (json.RawMessage, string) {
			var payload map[string]string
			_ = json.Unmarshal(data, &payload)
			cid := payload["container_id"]
			switch action {
			case "container_action":
				assert.Equal(t, "restart", payload["action"])
				return json.RawMessage(`{"status":"ok"}`), ""
			case "container_inspect":
				mu.Lock()
				inspectCounts[cid]++
				n := inspectCounts[cid]
				mu.Unlock()
				// First poll for the first container reports "starting", second reports "healthy".
				healthStatus := "healthy"
				if cid == fleetContainerID('1') && n == 1 {
					healthStatus = "starting"
				}
				return json.RawMessage(fmt.Sprintf(`{"Container":{"State":{"Running":true,"Status":"running","ExitCode":0,"Health":{"Status":%q}}}}`, healthStatus)), ""
			}
			return nil, "unexpected action"
		},
	}

	cluster.GlobalHub.Lock()
	cluster.GlobalHub.Spokes["edge-1"] = spokeConn
	cluster.GlobalHub.SpokeLastSeen["edge-1"] = time.Now()
	cluster.GlobalHub.SpokeCapabilities["edge-1"] = fleetAllCapabilities()
	cluster.GlobalHub.SpokeContainers["edge-1"] = []map[string]interface{}{
		fleetInventoryItem(fleetContainerID('1'), "app-1", "app:v1", "running", nil),
		fleetInventoryItem(fleetContainerID('2'), "app-2", "app:v1", "running", nil),
		fleetInventoryItem(fleetContainerID('3'), "app-3", "app:v1", "running", nil),
	}
	cluster.GlobalHub.Unlock()

	report, err := RunOperation(context.Background(), nil, userActor(mcpAdmin), fleetOpRollingRestart, map[string]string{
		"nodes":          "edge-1",
		"container":      "app-*",
		"batch_size":     "2",
		"health_timeout": "5",
	}, RunOptions{})
	require.NoError(t, err)
	require.Equal(t, RunSucceeded, report.Run.Status)
	assert.Equal(t, 3, report.Result.Data["restarted"])
	assert.Equal(t, 0, report.Result.Data["failed"])
	assert.Equal(t, false, report.Result.Data["aborted"])
	assert.EqualValues(t, 3, fleetAuditCount(t, "FLEET_RESTART"))

	recorded := spokeConn.recorded()
	assert.Contains(t, recorded, "container_action")
	assert.Contains(t, recorded, "container_inspect")
	assert.GreaterOrEqual(t, inspectCounts[fleetContainerID('1')], 2, "health gate polls until starting transitions to healthy")
}

func TestFleetRollingRestart_FailureHandlingAndMidRolloutMaintenance(t *testing.T) {
	t.Run("stop_on_failure_true_aborts_before_next_node", func(t *testing.T) {
		fleetOpsEnv(t)
		fleetSeedNode("edge-1", fleetAllCapabilities(),
			fleetInventoryItem(fleetContainerID('1'), "a-1", "img", "running", nil),
			fleetInventoryItem(fleetContainerID('2'), "a-2", "img", "running", nil),
		)
		fleetSeedNode("edge-2", fleetAllCapabilities(),
			fleetInventoryItem(fleetContainerID('3'), "b-1", "img", "running", nil),
		)

		var restarted []string
		var mu sync.Mutex
		origRestart := fleetRestart
		origHealth := fleetHealth
		t.Cleanup(func() { fleetRestart = origRestart; fleetHealth = origHealth })

		fleetRestart = func(_ context.Context, _ *client.Client, target *opContainerTarget) error {
			mu.Lock()
			restarted = append(restarted, target.NodeID+"/"+target.Name)
			mu.Unlock()
			if target.Name == "a-1" {
				return errors.New("docker restart error")
			}
			return nil
		}
		fleetHealth = func(_ context.Context, _ *client.Client, _ *opContainerTarget) (fleetHealthState, string) {
			return fleetHealthOK, "running"
		}

		report, err := RunOperation(context.Background(), nil, userActor(mcpAdmin), fleetOpRollingRestart, map[string]string{
			"nodes":           "edge-1,edge-2",
			"container":       "*",
			"batch_size":      "1",
			"stop_on_failure": "true",
		}, RunOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rolling restart stopped")
		require.NotNil(t, report)
		assert.Equal(t, RunFailed, report.Run.Status)
		assert.Equal(t, true, report.Result.Data["aborted"])
		assert.Equal(t, 0, report.Result.Data["restarted"])
		assert.Equal(t, 1, report.Result.Data["failed"])
		assert.Equal(t, []string{"edge-1/a-1"}, restarted)
	})

	t.Run("stop_on_failure_false_continues_after_unhealthy_batch", func(t *testing.T) {
		fleetOpsEnv(t)
		fleetSeedNode("edge-1", fleetAllCapabilities(),
			fleetInventoryItem(fleetContainerID('1'), "a-1", "img", "running", nil),
			fleetInventoryItem(fleetContainerID('2'), "a-2", "img", "running", nil),
		)
		fleetSeedNode("edge-2", fleetAllCapabilities(),
			fleetInventoryItem(fleetContainerID('3'), "b-1", "img", "running", nil),
		)

		var restarted []string
		var mu sync.Mutex
		origRestart := fleetRestart
		origHealth := fleetHealth
		t.Cleanup(func() { fleetRestart = origRestart; fleetHealth = origHealth })

		fleetRestart = func(_ context.Context, _ *client.Client, target *opContainerTarget) error {
			mu.Lock()
			restarted = append(restarted, target.NodeID+"/"+target.Name)
			mu.Unlock()
			return nil
		}
		fleetHealth = func(_ context.Context, _ *client.Client, target *opContainerTarget) (fleetHealthState, string) {
			if target.Name == "a-1" {
				return fleetHealthFailed, "the container is exited (exit code 1)"
			}
			return fleetHealthOK, "running"
		}

		report, err := RunOperation(context.Background(), nil, userActor(mcpAdmin), fleetOpRollingRestart, map[string]string{
			"nodes":           "edge-1,edge-2",
			"container":       "*",
			"batch_size":      "1",
			"stop_on_failure": "false",
		}, RunOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "finished with 1 failure")
		require.NotNil(t, report)
		assert.Equal(t, RunFailed, report.Run.Status)
		assert.Equal(t, false, report.Result.Data["aborted"])
		assert.Equal(t, 2, report.Result.Data["restarted"])
		assert.Equal(t, 1, report.Result.Data["failed"])
		assert.Equal(t, []string{"edge-1/a-1", "edge-1/a-2", "edge-2/b-1"}, restarted)
	})

	t.Run("skips_node_entering_maintenance_mid_rollout", func(t *testing.T) {
		fleetOpsEnv(t)
		fleetSeedNode("edge-1", fleetAllCapabilities(), fleetInventoryItem(fleetContainerID('1'), "a-1", "img", "running", nil))
		fleetSeedNode("edge-2", fleetAllCapabilities(), fleetInventoryItem(fleetContainerID('2'), "b-1", "img", "running", nil))

		var restarted []string
		origRestart := fleetRestart
		origHealth := fleetHealth
		t.Cleanup(func() { fleetRestart = origRestart; fleetHealth = origHealth })

		fleetRestart = func(_ context.Context, _ *client.Client, target *opContainerTarget) error {
			restarted = append(restarted, target.NodeID+"/"+target.Name)
			if target.NodeID == "edge-1" {
				maint := true
				_, err := cluster.UpdateNode("edge-2", cluster.NodePatch{Maintenance: &maint})
				return err
			}
			return nil
		}
		fleetHealth = func(_ context.Context, _ *client.Client, _ *opContainerTarget) (fleetHealthState, string) {
			return fleetHealthOK, "running"
		}

		report, err := RunOperation(context.Background(), nil, userActor(mcpAdmin), fleetOpRollingRestart, map[string]string{
			"nodes":     "edge-1,edge-2",
			"container": "*",
		}, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, report.Run.Status)
		assert.Equal(t, []string{"edge-1/a-1"}, restarted)
		skipped, _ := report.Result.Data["skipped"].([]string)
		require.Len(t, skipped, 1)
		assert.Contains(t, skipped[0], "edge-2: the node entered maintenance mode during the rollout")
	})
}

func TestParseFleetParams_RejectsMalformedNumbersAndDedupesTheHubNode(t *testing.T) {
	oldNode := NodeID
	NodeID = "hub-1"
	t.Cleanup(func() { NodeID = oldNode })

	params, findings := parseFleetParams(map[string]string{"nodes": "local, hub-1, edge-1", "container": "*", "batch_size": "2x", "health_timeout": "30s"})
	assert.Equal(t, []string{"hub-1", "edge-1"}, params.nodes, "the hub named twice (as local and by id) is one node")
	var codes []string
	for _, f := range findings {
		codes = append(codes, f.Code)
	}
	assert.ElementsMatch(t, []string{"invalid_batch", "invalid_timeout"}, codes, "trailing garbage must not be read as a number")

	params, findings = parseFleetParams(map[string]string{"nodes": "edge-1", "container": "*", "batch_size": " 3 ", "health_timeout": "45"})
	assert.Empty(t, findings)
	assert.Equal(t, 3, params.batchSize)
	assert.Equal(t, 45*time.Second, params.healthTimeout)
}