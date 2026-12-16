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
	RegisterFeatureMCP(registerPostureMCP)
}

// registerPostureMCP exposes posture and detections to AI agents, read-only.
// They see exactly what the same account sees in the UI, minus the LightHouse
// container, which no MCP tool ever reveals.
func registerPostureMCP(s *server.MCPServer, _ *client.Client) {
	s.AddTool(mcp.NewTool("get_posture_summary",
		mcp.WithDescription("Get the security posture of the Docker host: score (0-100, administrators and system-health accounts only), open findings by severity, per-project scores, and what changed since the previous evaluation."),
	), mcpPostureSummaryHandler())

	s.AddTool(mcp.NewTool("list_posture_findings",
		mcp.WithDescription("List posture findings (privileged containers, Docker socket mounts, missing limits, floating tags, vulnerable images, host settings ...) with remediation text, most serious first. Only containers the account may see are included."),
		mcp.WithString("status", mcp.Description("open (default), accepted, fixed or all.")),
		mcp.WithString("severity", mcp.Description("critical, high, medium, low or info.")),
		mcp.WithString("category", mcp.Description("container, image or host.")),
		mcp.WithString("subject", mcp.Description("Exact container name, image reference or host subject.")),
		mcp.WithNumber("limit", mcp.Description("Maximum findings to return (default 200, at most 100 for agents).")),
	), mcpPostureFindingsHandler())

	s.AddTool(mcp.NewTool("list_detections",
		mcp.WithDescription("List runtime detections from the Docker event stream (out-of-band docker exec, containers created outside LightHouse, privileged creates, new public ports, restart storms ...), newest first, each tagged with a MITRE ATT&CK technique."),
		mcp.WithString("severity", mcp.Description("critical, high, medium, low or info.")),
		mcp.WithString("status", mcp.Description("new, acked or all (default).")),
		mcp.WithString("since", mcp.Description("An RFC 3339 time or an age such as 90m, 24h or 7d.")),
		mcp.WithNumber("limit", mcp.Description("Maximum detections to return (default 100, at most 100).")),
	), mcpDetectionsHandler())
}

const mcpPostureListMax = 100

func mcpJSON(v interface{}) *mcp.CallToolResult {
	b, _ := json.MarshalIndent(v, "", "  ")
	return mcp.NewToolResultText(string(b))
}

// mcpPostureViewer builds the viewer for an MCP call from the account's live
// permissions.
func mcpPostureViewer(ctx context.Context) (*postureViewer, *mcp.CallToolResult) {
	caller, denied := mcpCaller(ctx)
	if denied != nil {
		return nil, denied
	}
	return &postureViewer{Claims: caller, Admin: caller.IsAdmin, Host: caller.IsAdmin || caller.CanViewSystemHealth, NoPlatform: true}, nil
}

func mcpPostureSummaryHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		v, denied := mcpPostureViewer(ctx)
		if denied != nil {
			return denied, nil
		}
		return mcpJSON(postureSummaryFor(v, false, time.Now())), nil
	}
}

func mcpPostureFindingsHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		v, denied := mcpPostureViewer(ctx)
		if denied != nil {
			return denied, nil
		}
		get := func(key string) string {
			if key == "limit" {
				return ""
			}
			return getMCPStringParam(request, key)
		}
		p, err := parsePostureListParams(get, mcpPostureListMax)
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		p.Limit = getMCPIntParam(request, "limit", mcpPostureListMax)
		if p.Limit > mcpPostureListMax || p.Limit < 1 {
			p.Limit = mcpPostureListMax
		}
		findings, total, err := listPostureFindings(v, p)
		if err != nil {
			return mcp.NewToolResultError("Failed to load findings"), nil
		}
		return mcpJSON(map[string]interface{}{"findings": v.views(findings), "total": total, "truncated": total > len(findings)}), nil
	}
}

func mcpDetectionsHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		v, denied := mcpPostureViewer(ctx)
		if denied != nil {
			return denied, nil
		}
		get := func(key string) string {
			if key == "limit" {
				return ""
			}
			return getMCPStringParam(request, key)
		}
		p, err := parseDetectionListParams(get, time.Now())
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		p.Limit = getMCPIntParam(request, "limit", mcpPostureListMax)
		if p.Limit > mcpPostureListMax || p.Limit < 1 {
			p.Limit = mcpPostureListMax
		}
		rows, total, err := listDetections(v, p)
		if err != nil {
			return mcp.NewToolResultError("Failed to load detections"), nil
		}
		views := make([]DetectionView, 0, len(rows))
		for _, d := range rows {
			views = append(views, detectionViewOf(d))
		}
		return mcpJSON(map[string]interface{}{"detections": views, "total": total, "truncated": total > len(rows)}), nil
	}
}
