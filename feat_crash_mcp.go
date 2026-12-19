package main

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

const (
	crashMCPDefaultLimit = 20
	crashMCPMaxLimit     = 100
	// crashMCPMaxLogs keeps a report within what an agent's context can use.
	crashMCPMaxLogs = 40 << 10
)

// registerCrashMCP gives AI agents read access to crash reports. They get the
// same visibility as the account that owns their token, except that the
// platform container is never exposed to agents, not even to administrators.
func registerCrashMCP(s *server.MCPServer, _ *client.Client) {
	s.AddTool(mcp.NewTool("list_crash_reports",
		mcp.WithDescription("List recent crash reports: containers that died unexpectedly (out of memory, non-zero exit, stopped while unhealthy) with exit code, reason, headline explanation and crash-loop count. Newest first. Use get_crash_report for the logs and details."),
		mcp.WithString("container", mcp.Description("Optional container name or id to filter by.")),
		mcp.WithNumber("limit", mcp.Description("Maximum reports to return (default 20, max 100).")),
	), mcpListCrashReportsHandler())

	s.AddTool(mcp.NewTool("get_crash_report",
		mcp.WithDescription("Get one crash report: explanation with next steps, exit code and signal, the last log lines (secrets redacted), resource samples, health check results, environment variable names (never values) and what changed in the 30 minutes before the crash."),
		mcp.WithNumber("id", mcp.Required(), mcp.Description("Crash report id from list_crash_reports.")),
	), mcpGetCrashReportHandler())
}

func mcpListCrashReportsHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		container := getMCPStringParam(request, "container")
		if container != "" && !crashContainerRefRe.MatchString(container) {
			return mcp.NewToolResultError("Invalid container name"), nil
		}
		limit := min(getMCPIntParam(request, "limit", crashMCPDefaultLimit), crashMCPMaxLimit)
		if limit < 1 {
			limit = crashMCPDefaultLimit
		}

		rows, hasMore, err := listCrashReports(newCrashViewer(caller, false), crashListQuery{Container: container, Limit: limit})
		if err != nil {
			return mcp.NewToolResultError("Failed to load crash reports"), nil
		}
		b, _ := json.MarshalIndent(newCrashListResponse(rows, hasMore), "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}

func mcpGetCrashReportHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		id, ok := parseUintParam(strconv.Itoa(getMCPIntParam(request, "id", 0)))
		if !ok {
			return mcp.NewToolResultError("id is required and must be a positive integer"), nil
		}
		viewer := newCrashViewer(caller, false)
		report, found := loadCrashReport(viewer, id)
		if !found {
			return mcp.NewToolResultError("Crash report not found"), nil
		}
		view := crashDetail(*report, viewer)
		if text, cut := crashTailText(view.Logs, crashMCPMaxLogs); cut {
			view.Logs, view.LogsTruncated = text, true
		}
		b, _ := json.MarshalIndent(view, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}
