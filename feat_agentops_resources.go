package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"lighthouse/db"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureMCP(func(s *server.MCPServer, cli *client.Client) {
		s.AddResource(
			mcp.NewResource("lighthouse://fleet/summary", "Fleet Summary", mcp.WithResourceDescription("Read-only container counts and host summary"), mcp.WithMIMEType("application/json")),
			func(ctx context.Context, req mcp.ReadResourceRequest) ([]mcp.ResourceContents, error) {
				caller, denied := mcpCaller(ctx)
				if denied != nil {
					return nil, errors.New("unauthorized")
				}
				running, stopped := 0, 0
				if cli != nil {
					if list, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true}); err == nil {
						for _, c := range list.Items {
							name := ""
							if len(c.Names) > 0 {
								name = strings.TrimPrefix(c.Names[0], "/")
							}
							if !caller.IsAdmin && (isExcludedContainer(name, c.Image) || !matchesAuthorizedContainer(caller.ID, name)) {
								continue
							}
							if c.State == "running" {
								running++
							} else {
								stopped++
							}
						}
					}
				}
				raw, _ := json.Marshal(map[string]int{"running": running, "stopped": stopped})
				return []mcp.ResourceContents{mcp.TextResourceContents{URI: req.Params.URI, MIMEType: "application/json", Text: string(raw)}}, nil
			},
		)

		s.AddResource(
			mcp.NewResource("lighthouse://alerts/recent", "Recent Alerts", mcp.WithResourceDescription("Last 20 alert events"), mcp.WithMIMEType("application/json")),
			func(ctx context.Context, req mcp.ReadResourceRequest) ([]mcp.ResourceContents, error) {
				caller, denied := mcpCaller(ctx)
				if denied != nil {
					return nil, errors.New("unauthorized")
				}
				rows, allowed := recentVisibleAlerts(caller, 20)
				if !allowed {
					return nil, errors.New("permission denied: system health access required")
				}
				if rows == nil {
					rows = []db.AlertHistory{}
				}
				raw, _ := json.Marshal(rows)
				return []mcp.ResourceContents{mcp.TextResourceContents{URI: req.Params.URI, MIMEType: "application/json", Text: agentopsSanitizeOutput(string(raw))}}, nil
			},
		)

		s.AddPrompt(
			mcp.NewPrompt("investigate-crash", mcp.WithPromptDescription("Structured workflow to diagnose a crashing container"),
				mcp.WithArgument("container_id", mcp.ArgumentDescription("Target container ID or name"), mcp.RequiredArgument()),
			),
			func(ctx context.Context, req mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
				cid := req.Params.Arguments["container_id"]
				return &mcp.GetPromptResult{
					Description: "Investigate container crash",
					Messages: []mcp.PromptMessage{{
						Role:    mcp.RoleUser,
						Content: mcp.TextContent{Type: "text", Text: "Inspect container " + cid + ", call explain_crash and list_error_signatures, and summarize the root cause without modifying state."},
					}},
				}, nil
			},
		)

		s.AddPrompt(
			mcp.NewPrompt("security-triage", mcp.WithPromptDescription("Prioritize image CVEs and container posture findings")),
			func(ctx context.Context, req mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
				return &mcp.GetPromptResult{
					Description: "Security triage workflow",
					Messages: []mcp.PromptMessage{{
						Role:    mcp.RoleUser,
						Content: mcp.TextContent{Type: "text", Text: "Review recent image scan results and container security posture, prioritizing Critical/High fixable CVEs."},
					}},
				}, nil
			},
		)
	})
}
