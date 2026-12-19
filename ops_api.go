package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureRoutes(registerOperationRoutes)
	RegisterFeatureMCP(registerOperationMCP)
}

type opParamView struct {
	Name     string   `json:"name"`
	Label    string   `json:"label"`
	Type     string   `json:"type"`
	Required bool     `json:"required"`
	Enum     []string `json:"enum,omitempty"`
	Help     string   `json:"help,omitempty"`
}

type opView struct {
	ID          string        `json:"id"`
	Title       string        `json:"title"`
	Description string        `json:"description"`
	Category    string        `json:"category"`
	Risk        OpRisk        `json:"risk"`
	Params      []opParamView `json:"params"`
	CanRun      bool          `json:"can_run"`
}

func toOpView(op Operation, claims *UserClaims) opView {
	v := opView{ID: op.ID, Title: op.Title, Description: op.Description, Category: op.Category, Risk: op.Risk, Params: []opParamView{}}
	for _, p := range op.Params {
		v.Params = append(v.Params, opParamView(p))
	}
	v.CanRun = op.Allowed == nil || op.Allowed(claims)
	return v
}

func registerOperationRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/operations", handleGETOperations())
	r.GET("/operations/runs", handleGETOperationRuns())
	r.POST("/operations/:id/run", handlePOSTOperationRun(cli))
}

// handleGETOperations lists the operation catalog with a per-caller can_run
// flag, so the UI can grey out what a user may not do.
func handleGETOperations() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		fresh := *claims
		if err := refreshClaimsFromDBOpts(&fresh, false); err != nil {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Account is not active"})
		}
		views := []opView{}
		for _, op := range ListOperations() {
			views = append(views, toOpView(op, &fresh))
		}
		return c.JSON(http.StatusOK, views)
	}
}

type opRunRequest struct {
	Params     map[string]string `json:"params"`
	DryRun     bool              `json:"dry_run"`
	Force      bool              `json:"force"`
	ApprovalID uint              `json:"approval_id,omitempty"`
}

// handlePOSTOperationRun executes (or dry-runs) one operation as the caller.
func handlePOSTOperationRun(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		if _, ok := GetOperation(c.Param("id")); !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Unknown operation"})
		}
		var req opRunRequest
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}

		report, err := RunOperation(c.Request().Context(), cli, ActorFromClaims(claims), c.Param("id"), req.Params, RunOptions{DryRun: req.DryRun, Force: req.Force, ApprovalID: req.ApprovalID})
		if report == nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		return c.JSON(statusForReport(report, err), report)
	}
}

// statusForReport maps the outcome of a run to an HTTP status.
func statusForReport(report *RunReport, err error) int {
	switch report.Run.Status {
	case RunSucceeded, RunDryRun:
		return http.StatusOK
	case RunDenied:
		if report.Denial != nil && report.Denial.Status != 0 {
			return report.Denial.Status
		}
		return http.StatusForbidden
	case RunBlocked:
		return http.StatusConflict
	}
	if errors.Is(err, ErrInvalidParams) {
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

// handleGETOperationRuns returns recent operation runs. Admins see every run;
// everyone else sees only their own.
func handleGETOperationRuns() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		var user db.User
		if err := db.GormDB.Select("id", "is_admin", "is_active").First(&user, claims.ID).Error; err != nil || !user.IsActive {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Account is not active"})
		}

		limit := 50
		if v, err := strconv.Atoi(c.QueryParam("limit")); err == nil && v > 0 && v <= 200 {
			limit = v
		}
		q := db.GormDB.Model(&OperationRun{}).Order("started_at desc").Limit(limit)
		if !user.IsAdmin {
			q = q.Where("actor_user_id = ?", claims.ID)
		}
		if op := c.QueryParam("op"); op != "" {
			q = q.Where("op_id = ?", op)
		}
		if st := c.QueryParam("status"); st != "" {
			q = q.Where("status = ?", st)
		}
		runs := []OperationRun{}
		if err := q.Find(&runs).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load runs"})
		}
		return c.JSON(http.StatusOK, runs)
	}
}

// registerOperationMCP exposes the operation catalog to AI agents. Agents get
// the same authorisation, preflight, policy and audit as people, and are
// encouraged to dry-run first.
func registerOperationMCP(s *server.MCPServer, cli *client.Client) {
	s.AddTool(mcp.NewTool("list_operations",
		mcp.WithDescription("List the audited operations (start/stop/restart containers, deploy stacks, ...) this account may run, with their parameters and risk."),
	), mcpListOperationsHandler())

	s.AddTool(mcp.NewTool("run_operation",
		mcp.WithDescription("Run an audited operation. Always call with dry_run=true first to see the plan and any preflight findings. Same permissions, policy and audit as the UI."),
		mcp.WithString("operation", mcp.Required(), mcp.Description("Operation ID, e.g. container.restart")),
		mcp.WithObject("params", mcp.Description("Operation parameters as a string map, e.g. {\"container\": \"web\"}")),
		mcp.WithBoolean("dry_run", mcp.Description("Only report what would happen.")),
		mcp.WithNumber("approval_id", mcp.Description("Optional approved ApprovalRequest ID for policy-gated operations.")),
	), mcpRunOperationHandler(cli))
}

func mcpListOperationsHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		views := []opView{}
		for _, op := range ListOperations() {
			v := toOpView(op, caller)
			if v.CanRun {
				views = append(views, v)
			}
		}
		b, _ := json.MarshalIndent(views, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}

func mcpRunOperationHandler(cli *client.Client) server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		opID := getMCPStringParam(request, "operation")
		params := map[string]string{}
		if raw, ok := request.GetArguments()["params"].(map[string]interface{}); ok {
			for k, v := range raw {
				switch sv := v.(type) {
				case string:
					params[k] = sv
				case bool:
					params[k] = strconv.FormatBool(sv)
				case float64:
					params[k] = strconv.FormatFloat(sv, 'f', -1, 64)
				}
			}
		}
		// getMCPBoolParam also accepts "true": a dry run must never be missed
		// because an agent sent the flag as a string.
		dry := getMCPBoolParam(request, "dry_run")
		approvalID := uint(getMCPIntParam(request, "approval_id", 0))

		report, err := RunOperation(ctx, cli, Actor{Kind: ActorMCP, UserID: caller.ID, Username: caller.Username}, opID, params, RunOptions{DryRun: dry, ApprovalID: approvalID})
		if report == nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		b, _ := json.MarshalIndent(report, "", "  ")
		if report.Run.Status == RunDenied || report.Run.Status == RunBlocked || report.Run.Status == RunFailed {
			return mcp.NewToolResultError(string(b)), nil
		}
		return mcp.NewToolResultText(string(b)), nil
	}
}
