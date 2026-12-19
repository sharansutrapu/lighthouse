package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

// Personal access token scopes.
//
// A token carries a set of scopes and every request is classified into exactly
// one class. read is always part of a token; write and exec are granted
// separately:
//
//	read   safe requests: GET, and MCP tools that only look
//	write  changes: start/stop/delete containers, deploy stacks, settings, ...
//	exec   running commands in containers and writing files into them
//
// A fourth class, session, is never grantable: identity management (tokens,
// MFA, passwords, sessions) needs an interactive login, not a token.
const (
	scopeRead        = "read"
	scopeWrite       = "write"
	scopeExec        = "exec"
	scopeSessionOnly = "session"
)

// patContext is attached to the claims of a request authenticated with a
// personal access token. It is never serialised into a JWT.
type patContext struct {
	TokenID uint
	Scopes  []string
	Legacy  bool
}

// allows reports whether the token carries scope. Unknown scopes grant nothing.
func (p *patContext) allows(scope string) bool {
	for _, s := range p.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// normalizePATScopes validates a requested scope list. An empty list means the
// default, read. read is always included; anything unknown is an error.
func normalizePATScopes(requested []string) ([]string, error) {
	want := map[string]bool{scopeRead: true}
	for _, s := range requested {
		s = strings.ToLower(strings.TrimSpace(s))
		switch s {
		case scopeRead, scopeWrite, scopeExec:
			want[s] = true
		default:
			return nil, fmt.Errorf("unknown scope %q (allowed: read, write, exec)", identitySanitize(s, 20))
		}
	}
	out := make([]string, 0, 3)
	for _, s := range []string{scopeRead, scopeWrite, scopeExec} {
		if want[s] {
			out = append(out, s)
		}
	}
	return out, nil
}

// effectivePATScopes returns the scopes a stored token carries. A token from
// before scopes existed (empty Scopes) acts as read+write and is reported as
// legacy; stored scope names that are not recognised grant nothing.
func effectivePATScopes(stored string) (scopes []string, legacy bool) {
	if strings.TrimSpace(stored) == "" {
		return []string{scopeRead, scopeWrite}, true
	}
	for _, s := range strings.Split(stored, ",") {
		switch s = strings.TrimSpace(s); s {
		case scopeRead, scopeWrite, scopeExec:
			scopes = append(scopes, s)
		}
	}
	return scopes, false
}

var (
	scopeMu     sync.RWMutex
	routeScopes = map[string]string{
		// MCP transport: the per-tool class is enforced on each tool call.
		"GET /api/mcp/sse":      scopeRead,
		"POST /api/mcp/message": scopeRead,

		// Running code or writing files inside a container.
		"PUT /api/containers/:id/files/content": scopeExec,
		"POST /api/containers/:id/files/upload": scopeExec,

		// Identity management is for interactive sessions only.
		"POST /api/tokens":                     scopeSessionOnly,
		"DELETE /api/tokens/:id":               scopeSessionOnly,
		"POST /api/user/change-password":       scopeSessionOnly,
		"POST /api/user/mfa/setup":             scopeSessionOnly,
		"POST /api/user/mfa/enable":            scopeSessionOnly,
		"POST /api/user/mfa/disable":           scopeSessionOnly,
		"DELETE /api/user/sessions":            scopeSessionOnly,
		"DELETE /api/user/sessions/:id":        scopeSessionOnly,
		"PUT /api/admin/users/:id/password":    scopeSessionOnly,
		"POST /api/admin/users/:id/mfa/reset":  scopeSessionOnly,
		"POST /api/admin/users/:id/unlock":     scopeSessionOnly,
		"DELETE /api/admin/users/:id/sessions": scopeSessionOnly,
		"PUT /api/admin/identity/settings":     scopeSessionOnly,
		"POST /api/admin/identity/oidc/test":   scopeSessionOnly,
	}

	toolScopes = map[string]string{
		"list_containers":            scopeRead,
		"get_container_logs":         scopeRead,
		"inspect_container":          scopeRead,
		"get_container_stats":        scopeRead,
		"list_images":                scopeRead,
		"inspect_image":              scopeRead,
		"list_volumes":               scopeRead,
		"inspect_volume":             scopeRead,
		"list_networks":              scopeRead,
		"inspect_network":            scopeRead,
		"list_vulnerability_scans":   scopeRead,
		"get_vulnerability_scan":     scopeRead,
		"list_gitops_pipelines":      scopeRead,
		"get_gitops_pipeline":        scopeRead,
		"get_gitops_history":         scopeRead,
		"list_cluster_nodes":         scopeRead,
		"get_node_details":           scopeRead,
		"list_alert_rules":           scopeRead,
		"get_alert_history":          scopeRead,
		"get_audit_logs":             scopeRead,
		"get_system_info":            scopeRead,
		"list_stacks":                scopeRead,
		"read_container_file":        scopeRead,
		"list_registries":            scopeRead,
		"get_disk_usage":             scopeRead,
		"get_container_efficiency":   scopeRead,
		"get_system_diagnostics":     scopeRead,
		"list_operations":            scopeRead,
		"get_attention_items":        scopeRead,
		"get_capacity_advice":        scopeRead,
		"get_crash_report":           scopeRead,
		"explain_crash":              scopeRead,
		"get_ownership":              scopeRead,
		"get_posture_summary":        scopeRead,
		"get_scan_diff":              scopeRead,
		"get_timeline":               scopeRead,
		"get_uptime_checks":          scopeRead,
		"gitops_get_drift":           scopeRead,
		"gitops_list_projects":       scopeRead,
		"list_alert_incidents":       scopeRead,
		"list_automation_rules":      scopeRead,
		"list_crash_reports":         scopeRead,
		"list_detections":            scopeRead,
		"list_error_signatures":      scopeRead,
		"list_fleet_nodes":           scopeRead,
		"list_maintenance_windows":   scopeRead,
		"list_posture_findings":      scopeRead,
		"list_projects":              scopeRead,
		"list_schedules":             scopeRead,
		"list_update_candidates":     scopeRead,
		"policy_simulate":            scopeRead,
		"search_container_logs":      scopeRead,
		"search_sbom_packages":       scopeRead,
		"acknowledge_alert_incident": scopeWrite,
		"gitops_trigger_sync":        scopeWrite,
		"set_node_maintenance":       scopeWrite,
		"start_container":            scopeWrite,
		"stop_container":             scopeWrite,
		"restart_container":          scopeWrite,
		"delete_container":           scopeWrite,
		"remove_image":               scopeWrite,
		"prune_images":               scopeWrite,
		"prune_volumes":              scopeWrite,
		"prune_networks":             scopeWrite,
		"prune_system":               scopeWrite,
		"trigger_vulnerability_scan": scopeWrite,
		"trigger_gitops_deploy":      scopeWrite,
		"deploy_stack":               scopeWrite,
		"stop_stack":                 scopeWrite,
		"create_container":           scopeWrite,
		"update_container_resources": scopeWrite,
		"run_operation":              scopeWrite,
		"execute_container_command":  scopeExec,
		"write_container_file":       scopeExec,
	}
)

// RegisterRouteScope classifies an authenticated REST route for personal access
// tokens. pattern is the registered route path ("/api/things/:id"). A route
// that is not registered here is classified by its HTTP method: GET/HEAD/OPTIONS
// are read, everything else is write.
func RegisterRouteScope(method, pattern, scope string) {
	scopeMu.Lock()
	defer scopeMu.Unlock()
	routeScopes[strings.ToUpper(method)+" "+pattern] = scope
}

// RegisterMCPToolScope classifies an MCP tool for personal access tokens. A
// tool that is not registered here needs write: an unclassified tool is never
// reachable with a read-only token.
func RegisterMCPToolScope(tool, scope string) {
	scopeMu.Lock()
	defer scopeMu.Unlock()
	toolScopes[tool] = scope
}

// requiredRouteScope returns the class of a REST request.
func requiredRouteScope(method, pattern string) string {
	scopeMu.RLock()
	scope, ok := routeScopes[method+" "+pattern]
	scopeMu.RUnlock()
	if ok {
		return scope
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return scopeRead
	}
	return scopeWrite
}

// requiredToolScope returns the class of an MCP tool.
func requiredToolScope(tool string) string {
	scopeMu.RLock()
	defer scopeMu.RUnlock()
	if scope, ok := toolScopes[tool]; ok {
		return scope
	}
	return scopeWrite
}

// identityScopeGate enforces token scopes on REST requests. Requests that did
// not authenticate with a personal access token are not affected.
func identityScopeGate() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			claims := claimsFromContext(c)
			if claims == nil || claims.PAT == nil {
				return next(c)
			}
			need := requiredRouteScope(c.Request().Method, c.Path())
			switch {
			case need == scopeSessionOnly:
				auditPATDenied(claims, "session_required", c.Request().Method+" "+c.Path(), c.RealIP())
				return identityError(c, http.StatusForbidden, "This action requires an interactive session; personal access tokens cannot perform it.", "PAT_SESSION_REQUIRED")
			case !claims.PAT.allows(need):
				auditPATDenied(claims, "scope", "needs "+need+": "+c.Request().Method+" "+c.Path(), c.RealIP())
				return c.JSON(http.StatusForbidden, map[string]string{
					"error":          "This token does not have the '" + need + "' scope.",
					"code":           "PAT_SCOPE_DENIED",
					"required_scope": need,
				})
			}
			return next(c)
		}
	}
}

// identityMCPScopeMiddleware enforces token scopes on MCP tool calls. The MCP
// transport routes are classed read, so this is where a token's write and exec
// limits are applied to tools.
func identityMCPScopeMiddleware(next server.ToolHandlerFunc) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		claims, _ := ctx.Value("userClaims").(*UserClaims)
		if claims != nil && claims.PAT != nil {
			if need := requiredToolScope(req.Params.Name); !claims.PAT.allows(need) {
				auditPATDenied(claims, "scope", "needs "+need+": MCP tool "+identitySanitize(req.Params.Name, 64), "")
				return mcp.NewToolResultError("Permission denied: this token does not have the '" + need + "' scope required by this tool."), nil
			}
		}
		return next(ctx, req)
	}
}

func init() {
	RegisterFeatureMCP(func(s *server.MCPServer, _ *client.Client) {
		s.Use(identityMCPScopeMiddleware)
	})
}
