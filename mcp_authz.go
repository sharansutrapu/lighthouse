package main

import (
	"context"

	"github.com/mark3labs/mcp-go/mcp"
)

// mcpCaller returns the calling user's claims with permissions re-read from
// the database. MCP sessions are long-lived and the claims captured when a
// session opened can be stale (or, for personal access tokens, incomplete), so
// every tool call re-checks the account instead of trusting the snapshot. The
// session's password version was already validated by the auth middleware when
// the request arrived, so only the live permissions and active state matter.
func mcpCaller(ctx context.Context) (*UserClaims, *mcp.CallToolResult) {
	claims, ok := ctx.Value("userClaims").(*UserClaims)
	if !ok || claims == nil {
		return nil, mcp.NewToolResultError("Unauthorized")
	}
	fresh := *claims
	if err := refreshClaimsFromDBOpts(&fresh, false); err != nil {
		return nil, mcp.NewToolResultError("Unauthorized")
	}
	return &fresh, nil
}

// mcpPermissionDenied is the tool result for a caller who lacks a permission
// that the equivalent REST endpoint also requires.
func mcpPermissionDenied(what string) *mcp.CallToolResult {
	return mcp.NewToolResultError("Permission denied: " + what)
}

// hasAnyDeploymentPermission reports whether the caller may work with compose
// stacks at all.
func hasAnyDeploymentPermission(c *UserClaims) bool {
	return c.IsAdmin || c.CanCreateDeployments || c.CanEditDeployments || c.CanDeleteDeployments
}

// mcpAudit records an agent-initiated action. Agents act with their owner's
// permissions, so the audit trail marks the channel to tell the two apart.
func mcpAudit(c *UserClaims, action, resource, status, details string) {
	logAudit(c.ID, c.Username, action, resource, status, "via MCP: "+details)
}
