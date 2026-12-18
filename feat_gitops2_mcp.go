package main

import (
	"context"
	"encoding/json"
	"fmt"

	"lighthouse/db"
	"lighthouse/gitops"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

func registerGitOps2MCP(s *server.MCPServer, _ *client.Client) {
	s.AddTool(
		mcp.NewTool("gitops_list_projects",
			mcp.WithDescription("List visible GitOps deployment projects with status, drift, and pin state."),
		),
		handleMCPGitOps2ListProjects,
	)

	s.AddTool(
		mcp.NewTool("gitops_get_drift",
			mcp.WithDescription("Get the latest drift report for a GitOps project by numeric project_id."),
			mcp.WithNumber("project_id", mcp.Required(), mcp.Description("Numeric GitOps project ID")),
		),
		handleMCPGitOps2GetDrift,
	)

	s.AddTool(
		mcp.NewTool("gitops_trigger_sync",
			mcp.WithDescription("Trigger a coalesced sync for a GitOps project by numeric project_id."),
			mcp.WithNumber("project_id", mcp.Required(), mcp.Description("Numeric GitOps project ID")),
		),
		handleMCPGitOps2TriggerSync,
	)
}

func handleMCPGitOps2ListProjects(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	caller, denied := mcpCaller(ctx)
	if denied != nil {
		return denied, nil
	}
	var projects []db.GitProject
	if err := db.GormDB.Find(&projects).Error; err != nil {
		return mcp.NewToolResultError("Failed to list GitOps projects"), nil
	}
	var visible []db.GitProject
	for _, p := range projects {
		if !caller.IsAdmin && (isExcludedContainer(p.Name, "") || !matchesAuthorizedContainer(caller.ID, p.Name)) {
			continue
		}
		visible = append(visible, p)
	}
	b, _ := json.MarshalIndent(toGitProjectViews(visible), "", "  ")
	return mcp.NewToolResultText(string(b)), nil
}

func handleMCPGitOps2GetDrift(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	caller, denied := mcpCaller(ctx)
	if denied != nil {
		return denied, nil
	}
	rawPID, _ := req.GetArguments()["project_id"].(float64)
	pid := int(rawPID)
	if pid <= 0 {
		return mcp.NewToolResultError("project_id must be a positive integer"), nil
	}
	var project db.GitProject
	if err := db.GormDB.First(&project, pid).Error; err != nil {
		return mcp.NewToolResultError("Project not found"), nil
	}
	if !caller.IsAdmin && (isExcludedContainer(project.Name, "") || !matchesAuthorizedContainer(caller.ID, project.Name)) {
		return mcp.NewToolResultError("Project not found"), nil
	}
	var report GitOps2DriftReport
	if err := db.GormDB.Where("project_id = ?", project.ID).First(&report).Error; err != nil {
		return mcp.NewToolResultText(`{"in_sync":true,"drifted_count":0,"items":[]}`), nil
	}
	b, _ := json.MarshalIndent(report, "", "  ")
	return mcp.NewToolResultText(string(b)), nil
}

func handleMCPGitOps2TriggerSync(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	caller, denied := mcpCaller(ctx)
	if denied != nil {
		return denied, nil
	}
	if !caller.IsAdmin && !caller.CanEditDeployments {
		return mcpPermissionDenied("edit deployments"), nil
	}
	rawPID, _ := req.GetArguments()["project_id"].(float64)
	pid := int(rawPID)
	if pid <= 0 {
		return mcp.NewToolResultError("project_id must be a positive integer"), nil
	}
	var project db.GitProject
	if err := db.GormDB.First(&project, pid).Error; err != nil {
		return mcp.NewToolResultError("Project not found"), nil
	}
	if !caller.IsAdmin && (isExcludedContainer(project.Name, "") || !matchesAuthorizedContainer(caller.ID, project.Name)) {
		return mcp.NewToolResultError("Project not found"), nil
	}
	_ = db.GormDB.Model(&project).Updates(map[string]interface{}{
		"status":        "pending",
		"next_retry_at": nil,
	}).Error
	gitops.TriggerProjectSync(project.ID)
	mcpAudit(caller, auditActionGitOpsSync, "GitOps:"+project.Name, "Success", fmt.Sprintf("Triggered sync for project %d", project.ID))
	return mcp.NewToolResultText(fmt.Sprintf("Sync triggered for project %s", project.Name)), nil
}
