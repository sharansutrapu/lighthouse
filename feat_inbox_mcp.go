package main

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

const mcpAttentionMaxItems = 50

func init() {
	RegisterFeatureMCP(registerInboxMCP)
}

func registerInboxMCP(s *server.MCPServer, _ *client.Client) {
	s.AddTool(mcp.NewTool("get_attention_items",
		mcp.WithDescription("List what needs a human right now: crash-looping or unhealthy containers, nodes offline, containers near their memory limit, a filling disk, failed or stale backups, critical vulnerabilities in running images, failed deployments, stale scans and available updates. Each item has a plain-language reason, evidence and suggested next steps (operations to run with run_operation, dry_run first, or pages to open). Shows only what this account may see."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithString("status", mcp.Description("open (default), acked, snoozed or resolved."), mcp.Enum("open", "acked", "snoozed", "resolved")),
		mcp.WithString("severity", mcp.Description("Optional severity filter."), mcp.Enum("critical", "high", "medium", "low", "info")),
		mcp.WithNumber("limit", mcp.Description("Maximum number of items to return (default 20, max 50).")),
	), mcpGetAttentionItemsHandler())
}

// mcpGetAttentionItemsHandler implements the read-only "get_attention_items"
// tool with the same visibility rules as the REST API.
func mcpGetAttentionItemsHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}

		status := strings.ToLower(getMCPStringParam(request, "status"))
		statuses, valid := parseAttentionStatuses(status)
		if !valid || len(statuses) != 1 {
			return mcp.NewToolResultError("status must be one of: open, acked, snoozed, resolved"), nil
		}
		severity := strings.ToLower(getMCPStringParam(request, "severity"))
		if severity != "" && !validAttentionSeverity(severity) {
			return mcp.NewToolResultError("severity must be one of: critical, high, medium, low, info"), nil
		}
		limit := min(max(getMCPIntParam(request, "limit", 20), 1), mcpAttentionMaxItems)

		wakeExpiredSnoozes(time.Now())
		items, _, err := listVisibleAttention(caller, statuses, severity, limit, 0)
		if err != nil {
			return mcp.NewToolResultError("Failed to load attention items"), nil
		}
		b, _ := json.MarshalIndent(toAttentionViews(items, caller), "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}
