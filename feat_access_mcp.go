package main

import (
	"context"
	"encoding/json"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureMCP(registerAccessMCP)
}

// registerAccessMCP gives AI agents the same view of projects and ownership a
// person has: read-only, limited to what the agent's owner may see.
func registerAccessMCP(s *server.MCPServer, cli *client.Client) {
	s.AddTool(mcp.NewTool("list_projects",
		mcp.WithDescription("List the projects (services) the authenticated user can see: owner team, tier, runbook/repository/dashboard links and container counts per environment. Counts only include containers the user is allowed to see."),
	), mcpListProjectsHandler(cli))

	s.AddTool(mcp.NewTool("get_ownership",
		mcp.WithDescription("Find out who owns a container, stack, volume, network or image: its project, environment, owner team and where its runbook is. Only resources the user can see are answered."),
		mcp.WithString("name", mcp.Required(), mcp.Description("Name (or ID) of the resource.")),
		mcp.WithString("kind", mcp.Description("container (default), stack, volume, network or image.")),
		mcp.WithString("node_id", mcp.Description("The node the resource lives on (hub mode); optional.")),
	), mcpGetOwnershipHandler(cli))
}

func mcpListProjectsHandler(cli *client.Client) server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		claims, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		listing, aerr := listProjectsFor(callCtx, cli, claims)
		if aerr != nil {
			return mcp.NewToolResultError(aerr.Message), nil
		}
		b, _ := json.MarshalIndent(listing, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}

func mcpGetOwnershipHandler(cli *client.Client) server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		claims, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		kind := getMCPStringParam(request, "kind")
		if kind == "" {
			kind = kindContainer
		}
		callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		answer, aerr := lookupOwnership(callCtx, cli, claims, kind, getMCPStringParam(request, "name"), getMCPStringParam(request, "node_id"))
		if aerr != nil {
			return mcp.NewToolResultError(aerr.Message), nil
		}
		b, _ := json.MarshalIndent(answer, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}
