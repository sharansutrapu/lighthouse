package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

type AgentToolClass struct {
	Name        string `json:"name"`
	Scope       string `json:"scope"` // mcp:read, mcp:write, mcp:admin
	Destructive bool   `json:"destructive"`
}

type AgentInvocationLog struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Username  string    `gorm:"size:128;index" json:"username"`
	ToolName  string    `gorm:"size:128;index" json:"tool_name"`
	Scope     string    `gorm:"size:32" json:"scope"`
	ArgsHash  string    `gorm:"size:64" json:"args_hash"`
	Decision  string    `gorm:"size:32" json:"decision"` // allowed, denied, rate_limited
	Detail    string    `gorm:"size:256" json:"detail"`
	CreatedAt time.Time `gorm:"autoCreateTime;index" json:"created_at"`
}

var (
	agentopsToolRegistry = map[string]AgentToolClass{
		"list_containers":       {Name: "list_containers", Scope: "mcp:read", Destructive: false},
		"inspect_container":     {Name: "inspect_container", Scope: "mcp:read", Destructive: false},
		"get_container_logs":    {Name: "get_container_logs", Scope: "mcp:read", Destructive: false},
		"explain_crash":         {Name: "explain_crash", Scope: "mcp:read", Destructive: false},
		"list_error_signatures": {Name: "list_error_signatures", Scope: "mcp:read", Destructive: false},
		"restart_container":     {Name: "restart_container", Scope: "mcp:write", Destructive: false},
		"start_container":       {Name: "start_container", Scope: "mcp:write", Destructive: false},
		"stop_container":        {Name: "stop_container", Scope: "mcp:write", Destructive: true},
		"remove_container":      {Name: "remove_container", Scope: "mcp:admin", Destructive: true},
		"prune_system":          {Name: "prune_system", Scope: "mcp:admin", Destructive: true},
	}

	agentBudgetMu   sync.Mutex
	agentCallWindow = make(map[string][]time.Time)
	agentDestWindow = make(map[string][]time.Time)
)

const (
	agentMaxCallsPerMin       = 60
	agentMaxDestructivePerMin = 5
)

func init() {
	db.RegisterModels(&AgentInvocationLog{})

	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.GET("/admin/agents/activity", handleGETAdminAgentActivity())
		r.GET("/admin/agents/tools", handleGETAdminAgentTools())
	})
}

func agentopsClassifyTool(name string) AgentToolClass {
	if c, ok := agentopsToolRegistry[name]; ok {
		return c
	}
	lower := strings.ToLower(name)
	if strings.Contains(lower, "delete") || strings.Contains(lower, "remove") || strings.Contains(lower, "prune") || strings.Contains(lower, "destroy") {
		return AgentToolClass{Name: name, Scope: "mcp:admin", Destructive: true}
	}
	if strings.HasPrefix(lower, "get_") || strings.HasPrefix(lower, "list_") || strings.HasPrefix(lower, "inspect_") || strings.HasPrefix(lower, "explain_") {
		return AgentToolClass{Name: name, Scope: "mcp:read", Destructive: false}
	}
	return AgentToolClass{Name: name, Scope: "mcp:write", Destructive: false}
}

func agentopsCheckBudget(actorKey string, destructive bool, now time.Time) bool {
	agentBudgetMu.Lock()
	defer agentBudgetMu.Unlock()
	cutoff := now.Add(-1 * time.Minute)

	prune := func(list []time.Time) []time.Time {
		var out []time.Time
		for _, t := range list {
			if t.After(cutoff) {
				out = append(out, t)
			}
		}
		return out
	}

	calls := prune(agentCallWindow[actorKey])
	if len(calls) >= agentMaxCallsPerMin {
		agentCallWindow[actorKey] = calls
		return false
	}
	if destructive {
		dest := prune(agentDestWindow[actorKey])
		if len(dest) >= agentMaxDestructivePerMin {
			agentDestWindow[actorKey] = dest
			return false
		}
		agentDestWindow[actorKey] = append(dest, now)
	}
	agentCallWindow[actorKey] = append(calls, now)
	return true
}

func agentopsHashArgs(args interface{}) string {
	b, _ := json.Marshal(args)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func agentopsRecordInvocation(username, toolName, decision, detail string, args interface{}) {
	if db.GormDB == nil {
		return
	}
	cls := agentopsClassifyTool(toolName)
	_ = db.GormDB.Create(&AgentInvocationLog{
		Username: username,
		ToolName: toolName,
		Scope:    cls.Scope,
		ArgsHash: agentopsHashArgs(args),
		Decision: decision,
		Detail:   detail,
	}).Error
}

var (
	secretPatternBearer = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-]{12,}`)
	secretPatternOpenAI = regexp.MustCompile(`sk-[A-Za-z0-9]{16,}`)
	secretPatternGitHub = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`)
	secretPatternAWS    = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	secretPatternPEM    = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)
)

// agentopsSanitizeOutput redacts common secret patterns and wraps untrusted text.
func agentopsSanitizeOutput(text string) string {
	out := secretPatternPEM.ReplaceAllString(text, "[REDACTED_PRIVATE_KEY]")
	out = secretPatternBearer.ReplaceAllString(out, "${1}[REDACTED]")
	out = secretPatternOpenAI.ReplaceAllString(out, "[REDACTED_API_KEY]")
	out = secretPatternGitHub.ReplaceAllString(out, "[REDACTED_GH_TOKEN]")
	out = secretPatternAWS.ReplaceAllString(out, "[REDACTED_AWS_KEY]")
	if len(SECRET_KEY) >= 8 {
		out = strings.ReplaceAll(out, string(SECRET_KEY), "[REDACTED_SECRET_KEY]")
	}
	return out
}

func agentopsWrapUntrusted(source, text string) string {
	clean := agentopsSanitizeOutput(text)
	return "<<<UNTRUSTED_DATA source=\"" + strings.ReplaceAll(source, `"`, "") + "\">>>\n" + clean + "\n<<<END_UNTRUSTED_DATA>>>"
}

// agentopsToolMiddleware enforces per-actor rate/destructive budgets, records
// argument-hashed invocation logs, and sanitizes text responses for secrets.
func agentopsToolMiddleware() server.ToolHandlerMiddleware {
	return func(next server.ToolHandlerFunc) server.ToolHandlerFunc {
		return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			toolName := req.Params.Name
			cls := agentopsClassifyTool(toolName)
			actor := "anonymous"
			if claims, ok := ctx.Value("userClaims").(*UserClaims); ok && claims != nil {
				actor = claims.Username
				if claims.PAT != nil && !claims.PAT.allows(cls.Scope) {
					agentopsRecordInvocation(actor, toolName, "denied", "PAT missing scope "+cls.Scope, req.Params.Arguments)
					return mcp.NewToolResultError("PAT lacks required scope: " + cls.Scope), nil
				}
			}
			if !agentopsCheckBudget(actor, cls.Destructive, time.Now().UTC()) {
				agentopsRecordInvocation(actor, toolName, "rate_limited", "budget exceeded", req.Params.Arguments)
				return mcp.NewToolResultError("Agent rate/destructive budget exceeded"), nil
			}
			res, err := next(ctx, req)
			if err != nil {
				agentopsRecordInvocation(actor, toolName, "error", err.Error(), req.Params.Arguments)
				return res, err
			}
			agentopsRecordInvocation(actor, toolName, "allowed", "ok", req.Params.Arguments)
			if res != nil {
				for i := range res.Content {
					if tc, ok := res.Content[i].(mcp.TextContent); ok {
						tc.Text = agentopsSanitizeOutput(tc.Text)
						res.Content[i] = tc
					}
				}
			}
			return res, nil
		}
	}
}

func handleGETAdminAgentActivity() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var rows []AgentInvocationLog
		if db.GormDB != nil {
			_ = db.GormDB.Order("created_at DESC").Limit(100).Find(&rows).Error
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"activity":               rows,
			"max_calls_per_min":      agentMaxCallsPerMin,
			"max_destructive_per_min": agentMaxDestructivePerMin,
		})
	}
}

func handleGETAdminAgentTools() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		list := make([]AgentToolClass, 0, len(agentopsToolRegistry))
		for _, v := range agentopsToolRegistry {
			list = append(list, v)
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"tools": list})
	}
}
