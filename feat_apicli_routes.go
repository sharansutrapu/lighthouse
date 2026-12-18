package main

import (
	"net/http"
	"strings"
	"sync"
)

// RouteClass defines the authentication/authorization tier of an HTTP route.
type RouteClass string

const (
	RoutePublic        RouteClass = "public"
	RouteHealth        RouteClass = "health"
	RouteMetrics       RouteClass = "metrics"
	RouteAuthenticated RouteClass = "authenticated"
	RouteAdmin         RouteClass = "admin"
	RouteHub           RouteClass = "hub"
)

// RouteRisk classifies the side-effect level of an endpoint.
type RouteRisk string

const (
	RiskRead        RouteRisk = "read"
	RiskWrite       RouteRisk = "write"
	RiskDestructive RouteRisk = "destructive"
	RiskExec        RouteRisk = "exec"
)

// RouteAnnotation describes the security & OpenAPI metadata for a single route.
type RouteAnnotation struct {
	Class      RouteClass `json:"class"`
	Permission string     `json:"permission,omitempty"`
	Risk       RouteRisk  `json:"risk"`
	Summary    string     `json:"summary,omitempty"`
}

var (
	routeAnnMu sync.RWMutex
	routeAnn   = map[string]RouteAnnotation{}
)

func routeAnnKey(method, path string) string {
	return strings.ToUpper(strings.TrimSpace(method)) + " " + strings.TrimSpace(path)
}

// AnnotateRoute registers an explicit security & OpenAPI annotation for a route.
// Features may call AnnotateRoute from init().
func AnnotateRoute(method, path string, ann RouteAnnotation) {
	routeAnnMu.Lock()
	defer routeAnnMu.Unlock()
	routeAnn[routeAnnKey(method, path)] = ann
}

// LookupRouteAnnotation returns the registered annotation for method+path.
func LookupRouteAnnotation(method, path string) (RouteAnnotation, bool) {
	routeAnnMu.RLock()
	defer routeAnnMu.RUnlock()
	ann, ok := routeAnn[routeAnnKey(method, path)]
	return ann, ok
}

// AllRouteAnnotations returns a copy of all registered route annotations.
func AllRouteAnnotations() map[string]RouteAnnotation {
	routeAnnMu.RLock()
	defer routeAnnMu.RUnlock()
	out := make(map[string]RouteAnnotation, len(routeAnn))
	for k, v := range routeAnn {
		out[k] = v
	}
	return out
}

func init() {
	reg := func(method, path string, class RouteClass, perm string, risk RouteRisk, summary string) {
		AnnotateRoute(method, path, RouteAnnotation{Class: class, Permission: perm, Risk: risk, Summary: summary})
	}

	// Public, Auth, Health, Metrics, WebSockets
	reg(http.MethodGet, "/health", RouteHealth, "", RiskRead, "Health check")
	reg(http.MethodGet, "/metrics", RouteMetrics, "", RiskRead, "Prometheus metrics")
	reg(http.MethodGet, "/api/config", RoutePublic, "", RiskRead, "Public UI/runtime configuration")
	reg(http.MethodGet, "/auth/google", RoutePublic, "", RiskRead, "Start OAuth login")
	reg(http.MethodGet, "/auth/google/callback", RoutePublic, "", RiskRead, "OAuth callback")
	reg(http.MethodPost, "/api/token", RoutePublic, "", RiskWrite, "Password login")
	reg(http.MethodPost, "/api/token/exchange", RoutePublic, "", RiskWrite, "OAuth token exchange")
	reg(http.MethodPost, "/api/token/refresh", RoutePublic, "", RiskWrite, "Refresh access token")
	reg(http.MethodPost, "/api/token/mfa", RoutePublic, "", RiskWrite, "Complete MFA login")
	reg(http.MethodPost, "/api/logout", RoutePublic, "", RiskWrite, "Logout session")
	reg(http.MethodPost, "/hooks/gitops/:id", RoutePublic, "", RiskWrite, "GitOps webhook receiver")
	reg(http.MethodGet, "/ack/oncall/:token", RoutePublic, "", RiskWrite, "Signed on-call alert acknowledgement")
	reg(http.MethodGet, "/ws/system-stats", RoutePublic, "", RiskRead, "System stats WebSocket")
	reg(http.MethodGet, "/ws/events", RoutePublic, "", RiskRead, "Docker events WebSocket")
	reg(http.MethodGet, "/ws/logs/:id", RoutePublic, "", RiskRead, "Container logs WebSocket")
	reg(http.MethodGet, "/ws/shell/:id", RoutePublic, "", RiskExec, "Container shell WebSocket")

	// Core Authenticated Container / Image / Volume / Network / Stack / GitOps / Alerts
	reg(http.MethodGet, "/api/openapi.json", RouteAuthenticated, "", RiskRead, "OpenAPI 3.1 specification")
	reg(http.MethodGet, "/api/containers", RouteAuthenticated, "", RiskRead, "List visible containers")
	reg(http.MethodGet, "/api/containers/:id/inspect", RouteAuthenticated, "", RiskRead, "Inspect container")
	reg(http.MethodPost, "/api/containers/:id/action", RouteAuthenticated, "container.action", RiskWrite, "Container lifecycle action")
	reg(http.MethodPost, "/api/containers/:id/scan", RouteAuthenticated, "can_run_scans", RiskWrite, "Scan container image")
	reg(http.MethodGet, "/api/images/scans", RouteAuthenticated, "", RiskRead, "List image scan results")
	reg(http.MethodGet, "/api/containers/:id/logs/download", RouteAuthenticated, "", RiskRead, "Download container logs")
	reg(http.MethodGet, "/api/containers/:id/logs", RouteAuthenticated, "", RiskRead, "Fetch container logs")
	reg(http.MethodGet, "/api/containers/:id/logs/count", RouteAuthenticated, "", RiskRead, "Count container logs")
	reg(http.MethodGet, "/api/containers/:id/stats", RouteAuthenticated, "", RiskRead, "Container historical stats")
	reg(http.MethodGet, "/api/containers/:id/stats-now", RouteAuthenticated, "", RiskRead, "Container live stats")
	reg(http.MethodGet, "/api/system/stats", RouteAuthenticated, "", RiskRead, "System stats")
	reg(http.MethodGet, "/api/system/info", RouteAuthenticated, "", RiskRead, "System info")
	reg(http.MethodGet, "/api/events", RouteAuthenticated, "", RiskRead, "Docker events")
	reg(http.MethodGet, "/api/users/me", RouteAuthenticated, "", RiskRead, "Current user profile")
	reg(http.MethodPost, "/api/users/me/password", RouteAuthenticated, "", RiskWrite, "Change own password")
	reg(http.MethodGet, "/api/images", RouteAuthenticated, "", RiskRead, "List images")
	reg(http.MethodPost, "/api/images/pull", RouteAuthenticated, "can_create_deployments", RiskWrite, "Pull image")
	reg(http.MethodDelete, "/api/images/:id", RouteAuthenticated, "can_delete", RiskDestructive, "Delete image")
	reg(http.MethodGet, "/api/volumes", RouteAuthenticated, "", RiskRead, "List volumes")
	reg(http.MethodPost, "/api/volumes", RouteAuthenticated, "can_create_deployments", RiskWrite, "Create volume")
	reg(http.MethodDelete, "/api/volumes/:name", RouteAuthenticated, "can_delete", RiskDestructive, "Delete volume")
	reg(http.MethodGet, "/api/networks", RouteAuthenticated, "", RiskRead, "List networks")
	reg(http.MethodPost, "/api/networks", RouteAuthenticated, "can_create_deployments", RiskWrite, "Create network")
	reg(http.MethodDelete, "/api/networks/:id", RouteAuthenticated, "can_delete", RiskDestructive, "Delete network")
	reg(http.MethodGet, "/api/stacks", RouteAuthenticated, "", RiskRead, "List stacks")
	reg(http.MethodPost, "/api/stacks", RouteAuthenticated, "can_create_deployments", RiskWrite, "Create stack")
	reg(http.MethodPost, "/api/stacks/validate", RouteAuthenticated, "", RiskRead, "Validate compose YAML")
	reg(http.MethodPost, "/api/stacks/:id/deploy", RouteAuthenticated, "can_create_deployments", RiskWrite, "Deploy stack")
	reg(http.MethodPost, "/api/stacks/:id/stop", RouteAuthenticated, "can_stop", RiskWrite, "Stop stack")
	reg(http.MethodDelete, "/api/stacks/:id", RouteAuthenticated, "can_delete_deployments", RiskDestructive, "Delete stack")
	reg(http.MethodGet, "/api/gitops/projects", RouteAuthenticated, "", RiskRead, "List GitOps projects")
	reg(http.MethodPost, "/api/gitops/projects", RouteAuthenticated, "can_create_deployments", RiskWrite, "Create GitOps project")
	reg(http.MethodPut, "/api/gitops/projects/:id", RouteAuthenticated, "can_edit_deployments", RiskWrite, "Update GitOps project")
	reg(http.MethodPost, "/api/gitops/projects/:id/sync", RouteAuthenticated, "can_edit_deployments", RiskWrite, "Sync GitOps project")
	reg(http.MethodDelete, "/api/gitops/projects/:id", RouteAuthenticated, "can_delete_deployments", RiskDestructive, "Delete GitOps project")
	reg(http.MethodGet, "/api/gitops/projects/:id/deployments", RouteAuthenticated, "", RiskRead, "List GitOps deployments")

	// Wave 3 Authenticated Routes
	reg(http.MethodGet, "/api/setup/status", RouteAuthenticated, "", RiskRead, "Setup wizard checklist")
	reg(http.MethodPost, "/api/setup/dismiss", RouteAuthenticated, "admin", RiskWrite, "Dismiss setup wizard")
	reg(http.MethodPost, "/api/setup/reopen", RouteAuthenticated, "admin", RiskWrite, "Reopen setup wizard")
	reg(http.MethodGet, "/api/catalog", RouteAuthenticated, "", RiskRead, "List catalog templates")
	reg(http.MethodGet, "/api/catalog/:slug", RouteAuthenticated, "", RiskRead, "Get catalog template")
	reg(http.MethodPost, "/api/catalog/:slug/plan", RouteAuthenticated, "", RiskRead, "Preview catalog template plan")
	reg(http.MethodPost, "/api/catalog/:slug/deploy", RouteAuthenticated, "can_create_deployments", RiskWrite, "Deploy catalog template")
	reg(http.MethodPost, "/api/stacks/:id/save-as-template", RouteAuthenticated, "can_create_deployments", RiskWrite, "Save stack as template")
	reg(http.MethodPost, "/api/stacks/:id/clone", RouteAuthenticated, "can_create_deployments", RiskWrite, "Clone stack")
	reg(http.MethodPost, "/api/stacks/:id/move-plan", RouteAuthenticated, "", RiskRead, "Generate read-only move plan")
	reg(http.MethodGet, "/api/topology", RouteAuthenticated, "", RiskRead, "Container topology graph")
	reg(http.MethodGet, "/api/topology/impact", RouteAuthenticated, "", RiskRead, "Container blast radius")
	reg(http.MethodPost, "/api/diagnostics/network", RouteAuthenticated, "", RiskRead, "Network diagnostic probe")
	reg(http.MethodGet, "/api/oncall/rotations", RouteAuthenticated, "", RiskRead, "List on-call rotations")
	reg(http.MethodPost, "/api/oncall/rotations", RouteAuthenticated, "admin", RiskWrite, "Create on-call rotation")
	reg(http.MethodDelete, "/api/oncall/rotations/:id", RouteAuthenticated, "admin", RiskDestructive, "Delete on-call rotation")
	reg(http.MethodPost, "/api/oncall/ack-link", RouteAuthenticated, "admin", RiskWrite, "Generate signed ack link")
	reg(http.MethodPost, "/api/ai/explain-crash", RouteAuthenticated, "", RiskRead, "Explain container crash")
	reg(http.MethodPost, "/api/ai/error-signatures", RouteAuthenticated, "", RiskRead, "Cluster error signatures")
	reg(http.MethodGet, "/api/ai/summarize-incident", RouteAuthenticated, "", RiskRead, "Summarize recent alerts")
	reg(http.MethodGet, "/api/ai/triage-scan", RouteAuthenticated, "", RiskRead, "Prioritize image CVEs")
	reg(http.MethodGet, "/api/ai/recommend-limits", RouteAuthenticated, "", RiskRead, "Recommend resource limits")

	// Wave 3 Admin-only Routes (registered on /api with liveAdmin check)
	reg(http.MethodGet, "/api/admin/doctor", RouteAuthenticated, "admin", RiskRead, "Run system doctor checks")
	reg(http.MethodGet, "/api/admin/support-bundle", RouteAuthenticated, "admin", RiskRead, "Download redacted support bundle")
	reg(http.MethodGet, "/api/admin/upgrade/snapshots", RouteAuthenticated, "admin", RiskRead, "List DB snapshots")
	reg(http.MethodPost, "/api/admin/upgrade/snapshot", RouteAuthenticated, "admin", RiskWrite, "Create pre-upgrade DB snapshot")
	reg(http.MethodPost, "/api/admin/catalog", RouteAuthenticated, "admin", RiskWrite, "Create catalog template")
	reg(http.MethodDelete, "/api/admin/catalog/:slug", RouteAuthenticated, "admin", RiskDestructive, "Delete catalog template")
	reg(http.MethodPost, "/api/admin/catalog/import", RouteAuthenticated, "admin", RiskWrite, "Import Portainer templates")
	reg(http.MethodGet, "/api/admin/volumes/browse", RouteAuthenticated, "admin", RiskRead, "Read-only volume browser")
	reg(http.MethodPost, "/api/admin/containers/:id/debug-sidecar", RouteAuthenticated, "admin", RiskExec, "Start ephemeral debug sidecar")
	reg(http.MethodDelete, "/api/admin/containers/:id/debug-sidecar", RouteAuthenticated, "admin", RiskWrite, "Stop debug sidecar")
	reg(http.MethodGet, "/api/reports/preview", RouteAuthenticated, "admin", RiskRead, "Preview ops report")
	reg(http.MethodGet, "/api/reports/subscriptions", RouteAuthenticated, "admin", RiskRead, "List report subscriptions")
	reg(http.MethodPost, "/api/reports/subscriptions", RouteAuthenticated, "admin", RiskWrite, "Create report subscription")
	reg(http.MethodDelete, "/api/reports/subscriptions/:id", RouteAuthenticated, "admin", RiskDestructive, "Delete report subscription")
	reg(http.MethodPost, "/api/reports/send", RouteAuthenticated, "admin", RiskWrite, "Trigger ops report run")
	reg(http.MethodGet, "/api/reports/runs", RouteAuthenticated, "admin", RiskRead, "List report runs")
	reg(http.MethodGet, "/api/msp/summary", RouteAuthenticated, "admin", RiskRead, "MSP tenant summary")
	reg(http.MethodGet, "/api/msp/tenants", RouteAuthenticated, "admin", RiskRead, "List MSP tenants")
	reg(http.MethodPost, "/api/msp/tenants", RouteAuthenticated, "admin", RiskWrite, "Create MSP tenant")
	reg(http.MethodDelete, "/api/msp/tenants/:id", RouteAuthenticated, "admin", RiskDestructive, "Delete MSP tenant")
	reg(http.MethodGet, "/api/msp/tenants/:id/report", RouteAuthenticated, "admin", RiskRead, "MSP tenant report")
	reg(http.MethodGet, "/api/admin/agents/activity", RouteAuthenticated, "admin", RiskRead, "MCP agent invocation log")
	reg(http.MethodGet, "/api/admin/agents/tools", RouteAuthenticated, "admin", RiskRead, "MCP tool classifications")
	reg(http.MethodGet, "/api/admin/ai/history", RouteAuthenticated, "admin", RiskRead, "AI assist interaction history")
	reg(http.MethodGet, "/api/admin/ai/config", RouteAuthenticated, "admin", RiskRead, "AI assist configuration")
	reg(http.MethodGet, "/api/admin/event-webhooks", RouteAuthenticated, "admin", RiskRead, "List outbound event webhooks")
	reg(http.MethodPost, "/api/admin/event-webhooks", RouteAuthenticated, "admin", RiskWrite, "Create outbound event webhook")
	reg(http.MethodDelete, "/api/admin/event-webhooks/:id", RouteAuthenticated, "admin", RiskDestructive, "Delete outbound event webhook")
}

// inferRouteAnnotation provides fallback classification only for routes not yet
// explicitly registered in init(), while keeping explicit annotations authoritative.
func routeIsAnnotatedOrClassify(method, path string) (RouteAnnotation, bool) {
	if ann, ok := LookupRouteAnnotation(method, path); ok {
		return ann, true
	}
	return RouteAnnotation{}, false
}
