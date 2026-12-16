package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
	"gorm.io/gorm"
)

// registerAlertingMCP gives AI agents read access to alert incidents and the
// ability to acknowledge them, with the same permission and visibility rules as
// the REST API.
func registerAlertingMCP(s *server.MCPServer, _ *client.Client) {
	s.AddTool(mcp.NewTool("list_alert_incidents",
		mcp.WithDescription("List alert incidents (alerts grouped per container) with their status and alert counts. Requires View System Health permission; only containers the account may see are included."),
		mcp.WithString("status", mcp.Description("active (default), open, acknowledged, resolved or all.")),
		mcp.WithNumber("limit", mcp.Description("Maximum incidents to return (default 20, max 100).")),
	), mcpListAlertIncidentsHandler())

	s.AddTool(mcp.NewTool("acknowledge_alert_incident",
		mcp.WithDescription("Acknowledge an open alert incident, recording who is looking at it. Requires View System Health permission and visibility of the incident's container."),
		mcp.WithNumber("incident_id", mcp.Required(), mcp.Description("The incident's ID from list_alert_incidents.")),
	), mcpAckAlertIncidentHandler())
}

func mcpAlertViewer(ctx context.Context) (*UserClaims, *mcp.CallToolResult) {
	claims, denied := mcpCaller(ctx)
	if denied != nil {
		return nil, denied
	}
	if !claims.IsAdmin && !claims.CanViewSystemHealth {
		return nil, mcpPermissionDenied("alert incidents need the View System Health permission")
	}
	return claims, nil
}

// Bounds of the visibility scan over the alert history.
const (
	alertHistoryScanPage = 200
	alertHistoryScanCap  = 5000
)

// alertHistoryVisibleTo returns up to limit rows of q, in q's order, that the
// caller may see: everything for an administrator, otherwise only alerts about
// containers their account is authorised for (never the platform container, and
// not the host's own alerts unless their access is unrestricted). The filter
// runs before the limit, so a restricted caller cannot tell that hidden alerts
// exist.
func alertHistoryVisibleTo(q *gorm.DB, claims *UserClaims, limit int) ([]db.AlertHistory, error) {
	visible := incidentVisibility(claims)
	if visible == nil {
		var rows []db.AlertHistory
		err := q.Limit(limit).Find(&rows).Error
		return rows, err
	}
	out := make([]db.AlertHistory, 0, limit)
	for offset := 0; offset < alertHistoryScanCap && len(out) < limit; offset += alertHistoryScanPage {
		var page []db.AlertHistory
		if err := q.Session(&gorm.Session{}).Offset(offset).Limit(alertHistoryScanPage).Find(&page).Error; err != nil {
			return nil, err
		}
		for _, h := range page {
			if visible(h.ContainerName) {
				out = append(out, h)
				if len(out) == limit {
					break
				}
			}
		}
		if len(page) < alertHistoryScanPage {
			break
		}
	}
	return out, nil
}

func mcpListAlertIncidentsHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		claims, denied := mcpAlertViewer(ctx)
		if denied != nil {
			return denied, nil
		}
		status := getMCPStringParam(request, "status")
		switch status {
		case "":
			status = "active"
		case "all":
			status = ""
		case "active", alerts.IncidentOpen, alerts.IncidentAcknowledged, alerts.IncidentResolved:
		default:
			return mcp.NewToolResultError("status must be active, open, acknowledged, resolved or all"), nil
		}
		limit := getMCPIntParam(request, "limit", 20)
		if limit <= 0 {
			limit = 20
		} else if limit > 100 {
			limit = 100
		}
		incidents, err := alerts.ListIncidents(alerts.IncidentQuery{Status: status, Limit: limit, Visible: incidentVisibility(claims)})
		if err != nil {
			return mcp.NewToolResultError("Failed to query alert incidents"), nil
		}
		b, _ := json.MarshalIndent(incidents, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}

func mcpAckAlertIncidentHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		claims, denied := mcpAlertViewer(ctx)
		if denied != nil {
			return denied, nil
		}
		raw := getMCPIntParam(request, "incident_id", 0)
		id, valid := parseUintParam(fmt.Sprint(raw))
		if !valid {
			return mcp.NewToolResultError("Incident not found"), nil
		}
		inc, _, err := alerts.GetIncident(id)
		if err != nil {
			return mcp.NewToolResultError("Incident not found"), nil
		}
		if visible := incidentVisibility(claims); visible != nil && !visible(inc.ContainerName) {
			return mcp.NewToolResultError("Incident not found"), nil
		}
		updated, err := alerts.AckIncident(id, claims.Username+" (MCP)", time.Now())
		switch {
		case errors.Is(err, alerts.ErrIncidentClosed):
			return mcp.NewToolResultError("Incident is already resolved"), nil
		case err != nil:
			return mcp.NewToolResultError("Failed to acknowledge the incident"), nil
		}
		if updated.Status != inc.Status {
			mcpAudit(claims, "ACK_ALERT_INCIDENT", fmt.Sprintf("Incident:%d", id), "Success", "acknowledged incident "+updated.Title)
		}
		b, _ := json.MarshalIndent(updated, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}
