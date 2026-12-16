package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"lighthouse/scanner"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureMCP(registerSupplyMCP)
}

// registerSupplyMCP gives AI agents the supply-chain questions people ask most:
// "where is package X running?" and "what changed in this image's scan?". Both
// see exactly what the account behind the token can see in the UI.
func registerSupplyMCP(s *server.MCPServer, cli *client.Client) {
	s.AddTool(mcp.NewTool("search_sbom_packages",
		mcp.WithDescription("Find the running containers whose image contains a package, from the SBOM inventory. Only containers this account may see are searched; the coverage block says how many running containers have no SBOM yet, so an empty result is not proof that nothing is affected."),
		mcp.WithString("package", mcp.Required(), mcp.Description("Package name such as openssl or log4j-core (substring match unless exact is set)")),
		mcp.WithString("version", mcp.Description("Exact version, or a prefix ending in * such as 3.0.*")),
		mcp.WithBoolean("exact", mcp.Description("Match the whole package name instead of a substring")),
	), mcpSupplySBOMSearchHandler(cli))

	s.AddTool(mcp.NewTool("get_scan_diff",
		mcp.WithDescription("Compare two stored vulnerability scans of an image: which findings are new, which were fixed and which are unchanged. Defaults to the two most recent successful scans."),
		mcp.WithString("image_name", mcp.Required(), mcp.Description("Image reference, e.g. nginx:1.27")),
		mcp.WithNumber("from_scan_id", mcp.Description("Id of the earlier scan (optional)")),
		mcp.WithNumber("to_scan_id", mcp.Description("Id of the later scan (optional)")),
	), mcpSupplyScanDiffHandler(cli))
}

func mcpSupplySBOMSearchHandler(cli *client.Client) server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		pkg, version, msg := supplySearchParams(getMCPStringParam(request, "package"), getMCPStringParam(request, "version"))
		if msg != "" {
			return mcp.NewToolResultError(msg), nil
		}
		exact := getMCPBoolParam(request, "exact")
		searchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		resp, err := supplySBOMSearch(searchCtx, cli, caller, pkg, version, exact, supplySBOMDefaultResults)
		if err != nil {
			return mcp.NewToolResultError("Failed to search the SBOM inventory"), nil
		}
		b, _ := json.MarshalIndent(resp, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}

func mcpSupplyScanDiffHandler(cli *client.Client) server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		image := strings.TrimSpace(getMCPStringParam(request, "image_name"))
		if image == "" || len(image) > 512 || scanner.ValidateImageName(image) != nil {
			return mcp.NewToolResultError("A valid image_name is required"), nil
		}
		from := getMCPIntParam(request, "from_scan_id", 0)
		to := getMCPIntParam(request, "to_scan_id", 0)
		resp, status, msg := supplyBuildDiff(ctx, cli, caller, image, uint(from), uint(to), false)
		if msg != "" {
			if status == http.StatusNotFound {
				return mcp.NewToolResultError(msg), nil
			}
			return mcp.NewToolResultError(fmt.Sprintf("%s (HTTP %d)", msg, status)), nil
		}
		b, _ := json.MarshalIndent(resp, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}
