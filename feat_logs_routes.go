package main

import (
	"context"
	"encoding/json"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

func init() {
	db.RegisterModels(&LogView{})
	RegisterFeatureRoutes(registerLogsRoutes)
	RegisterFeatureMCP(registerLogsMCP)
}

func registerLogsRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/containers/:id/logs/search", handleGETContainersIdLogsSearch(cli))
	r.POST("/logs/search", handlePOSTLogsCrossSearch(cli))
	r.GET("/logs/views", handleGETLogsViews(cli))
	r.POST("/logs/views", handlePOSTLogsViews())
	r.GET("/logs/views/:id", handleGETLogsViewByID(cli))
	r.PUT("/logs/views/:id", handlePUTLogsViewByID())
	r.DELETE("/logs/views/:id", handleDELETELogsViewByID())
}

func registerLogsMCP(s *server.MCPServer, cli *client.Client) {
	s.AddTool(mcp.NewTool("search_container_logs",
		mcp.WithDescription("Search a container's logs with optional regex, case-sensitivity, whole-word matching, level filter, and context lines. Respects container visibility and never exposes the LightHouse platform container."),
		mcp.WithString("container_id", mcp.Required(), mcp.Description("Container ID or name.")),
		mcp.WithString("query", mcp.Required(), mcp.Description("Search text or RE2 regex pattern.")),
		mcp.WithBoolean("regex", mcp.Description("Interpret query as a regular expression.")),
		mcp.WithBoolean("case_sensitive", mcp.Description("Match case sensitively.")),
		mcp.WithBoolean("whole_word", mcp.Description("Match whole words only.")),
		mcp.WithString("level", mcp.Description("Filter by parsed log level: error, warn, info, or debug.")),
		mcp.WithNumber("limit", mcp.Description("Maximum matches to return (1-200, default 50).")),
		mcp.WithNumber("context", mcp.Description("Context lines before/after each match (0-10, default 0).")),
	), mcpSearchContainerLogsHandler(cli))
}

func mcpSearchContainerLogsHandler(cli *client.Client) server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		claims, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		containerID, _ := request.GetArguments()["container_id"].(string)
		query, _ := request.GetArguments()["query"].(string)
		isRegex, _ := request.GetArguments()["regex"].(bool)
		caseSens, _ := request.GetArguments()["case_sensitive"].(bool)
		wholeWord, _ := request.GetArguments()["whole_word"].(bool)
		levelRaw, _ := request.GetArguments()["level"].(string)

		limit := logsDefaultSearchLimit
		if v, ok := request.GetArguments()["limit"].(float64); ok && v > 0 {
			limit = int(v)
		}
		if limit > logsMaxSearchResults {
			limit = logsMaxSearchResults
		}
		ctxLines := 0
		if v, ok := request.GetArguments()["context"].(float64); ok && v >= 0 {
			ctxLines = int(v)
		}
		if ctxLines > logsMaxSearchContext {
			ctxLines = logsMaxSearchContext
		}

		callCtx, cancel := context.WithTimeout(ctx, logsSearchTimeout)
		defer cancel()

		// MCP never exposes the LightHouse platform container (adminMayUsePlatform=false).
		target, accessErr := resolveVisibleContainer(callCtx, cli, claims.ID, claims.IsAdmin, false, containerID)
		if accessErr != nil {
			return mcp.NewToolResultError(accessErr.Message), nil
		}
		matchFn, err := logsCompileMatcher(query, isRegex, caseSens, wholeWord)
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		isTTY, err := logsInspectIsTTY(callCtx, cli, target.ID)
		if err != nil {
			return mcp.NewToolResultError("Container not found"), nil
		}
		resp, err := logsSearchContainerStream(callCtx, cli, target.ID, isTTY, logsSearchParams{
			Query:   query,
			Regex:   isRegex,
			Case:    caseSens,
			Word:    wholeWord,
			Level:   logsNormalizeLevel(levelRaw),
			Limit:   limit,
			Context: ctxLines,
		}, matchFn)
		if err != nil {
			return mcp.NewToolResultError("Failed to search container logs"), nil
		}
		resp.ContainerName = target.Name
		b, _ := json.MarshalIndent(resp, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}
