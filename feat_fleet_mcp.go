package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"

	"lighthouse/cluster"
)

// MCP tools for the fleet. Rolling restarts need no tool of their own: the
// generic run_operation tool runs fleet.rolling_restart with the same
// administrator-only authorisation, dry run and audit as the REST API.

func init() {
	RegisterFeatureMCP(registerFleetMCP)
}

func registerFleetMCP(s *server.MCPServer, _ *client.Client) {
	s.AddTool(mcp.NewTool("list_fleet_nodes",
		mcp.WithDescription("List the nodes (spokes) connected to this hub with their status, version, labels, maintenance mode and what each allows. Administrators only."),
		mcp.WithString("label_selector", mcp.Description("Optional label filter such as env=prod,region=eu.")),
	), mcpListFleetNodesHandler())

	s.AddTool(mcp.NewTool("set_node_maintenance",
		mcp.WithDescription("Turn maintenance mode on or off for a node. A node in maintenance is skipped by fleet operations and raises no hub-side alerts. Administrators only; audited."),
		mcp.WithString("node", mcp.Required(), mcp.Description("Node id as shown by list_fleet_nodes.")),
		mcp.WithBoolean("maintenance", mcp.Required(), mcp.Description("true to enter maintenance mode, false to leave it.")),
	), mcpSetNodeMaintenanceHandler())
}

// fleetMCPAdmin resolves the caller and requires an administrator, with the
// permission re-read from the database. A non-nil result is the response to
// return.
func fleetMCPAdmin(ctx context.Context, tool string) (*UserClaims, *mcp.CallToolResult) {
	caller, denied := mcpCaller(ctx)
	if denied != nil {
		return nil, denied
	}
	if !caller.IsAdmin {
		mcpAudit(caller, "FLEET_MCP", "Tool:"+tool, "Forbidden", "administrator access required")
		return nil, mcpPermissionDenied("only administrators can use fleet tools")
	}
	if LighthouseMode != "hub" {
		return nil, mcp.NewToolResultError("Fleet tools are only available when LightHouse runs in hub mode")
	}
	return caller, nil
}

func mcpListFleetNodesHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if _, denied := fleetMCPAdmin(ctx, "list_fleet_nodes"); denied != nil {
			return denied, nil
		}
		selector, err := cluster.ParseLabelSelector(getMCPStringParam(request, "label_selector"))
		if err != nil {
			return mcp.NewToolResultError("Invalid label_selector: " + err.Error()), nil
		}
		enrolled := enrolledNodeNames()
		nodes := []nodeResponse{}
		for _, spoke := range cluster.SnapshotSpokes() {
			if selector.Matches(spoke.Labels) {
				nodes = append(nodes, spokeNodeResponse(spoke, enrolled))
			}
		}
		out, _ := json.MarshalIndent(nodes, "", "  ")
		return mcp.NewToolResultText(string(out)), nil
	}
}

// mcpRequiredBool reads a boolean argument that must be present, so that a
// missing value is not mistaken for false.
func mcpRequiredBool(request mcp.CallToolRequest, key string) (bool, bool) {
	switch v := request.GetArguments()[key].(type) {
	case bool:
		return v, true
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

func mcpSetNodeMaintenanceHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := fleetMCPAdmin(ctx, "set_node_maintenance")
		if denied != nil {
			return denied, nil
		}
		node := getMCPStringParam(request, "node")
		if !cluster.ValidNodeID(node) || hubOwnNodeID(node) {
			return mcp.NewToolResultError("Invalid node id"), nil
		}
		enabled, present := mcpRequiredBool(request, "maintenance")
		if !present {
			return mcp.NewToolResultError("maintenance must be true or false"), nil
		}
		if _, err := cluster.UpdateNode(node, cluster.NodePatch{Maintenance: &enabled}); err != nil {
			if errors.Is(err, cluster.ErrNodeNotFound) {
				return mcp.NewToolResultError("Node not found"), nil
			}
			return mcp.NewToolResultError("Could not update the node: " + err.Error()), nil
		}
		mcpAudit(caller, "NODE_UPDATE", "Node:"+node, "Success", fmt.Sprintf("maintenance %t", enabled))
		view, _ := nodeViewByID(node)
		out, _ := json.MarshalIndent(view, "", "  ")
		return mcp.NewToolResultText(string(out)), nil
	}
}
