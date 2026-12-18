package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"lighthouse/ai"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

// AIInteraction logs AI-assisted diagnostics with 30-day retention.
type AIInteraction struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Username  string    `gorm:"size:128;index" json:"username"`
	Assist    string    `gorm:"size:64;index" json:"assist"`
	Target    string    `gorm:"size:128" json:"target"`
	UsedLLM   bool      `json:"used_llm"`
	Summary   string    `gorm:"type:text" json:"summary"`
	CreatedAt time.Time `gorm:"autoCreateTime;index" json:"created_at"`
}

func init() {
	db.RegisterModels(&AIInteraction{})

	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.POST("/ai/explain-crash", handlePOSTAiExplainCrash(cli))
		r.POST("/ai/error-signatures", handlePOSTAiErrorSignatures())
		r.GET("/ai/summarize-incident", handleGETAiSummarizeIncident())
		r.GET("/ai/triage-scan", handleGETAiTriageScan())
		r.GET("/ai/recommend-limits", handleGETAiRecommendLimits())
		r.GET("/admin/ai/history", handleGETAdminAiHistory())
		r.GET("/admin/ai/config", handleGETAdminAiConfig())
	})

	RegisterFeatureWorker("agentops-ai-retention", func(ctx context.Context, cli *client.Client) {
		t := time.NewTicker(6 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if db.GormDB != nil {
					cutoff := time.Now().UTC().Add(-30 * 24 * time.Hour)
					_ = db.GormDB.Where("created_at < ?", cutoff).Delete(&AIInteraction{}).Error
				}
			}
		}
	})

	RegisterFeatureMCP(func(s *server.MCPServer, cli *client.Client) {
		s.AddTool(mcp.NewTool("explain_crash",
			mcp.WithDescription("Rule-first crash root-cause analysis for a container's exit code, OOM status, and logs."),
			mcp.WithString("container_id", mcp.Required(), mcp.Description("Container ID or name")),
			mcp.WithString("logs", mcp.Description("Optional recent log snippet")),
		), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			caller, errRes := mcpCaller(ctx)
			if errRes != nil {
				return errRes, nil
			}
			cid := req.GetString("container_id", "")
			if !agentopsCheckBudget(caller.Username, false, time.Now().UTC()) {
				agentopsRecordInvocation(caller.Username, "explain_crash", "rate_limited", "budget exceeded", map[string]string{"container_id": cid})
				return mcp.NewToolResultError("Agent rate budget exceeded"), nil
			}
			res := explainCrashRuleFirst(ctx, cli, cid, req.GetString("logs", ""))
			agentopsRecordInvocation(caller.Username, "explain_crash", "allowed", "ok", map[string]string{"container_id": cid})
			raw, _ := json.Marshal(res)
			return mcp.NewToolResultText(string(raw)), nil
		})

		s.AddTool(mcp.NewTool("list_error_signatures",
			mcp.WithDescription("Extract normalized error signatures and counts from log lines."),
			mcp.WithString("logs", mcp.Required(), mcp.Description("Log lines to cluster")),
		), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			caller, errRes := mcpCaller(ctx)
			if errRes != nil {
				return errRes, nil
			}
			sigs := extractErrorSignatures(req.GetString("logs", ""))
			agentopsRecordInvocation(caller.Username, "list_error_signatures", "allowed", "ok", nil)
			raw, _ := json.Marshal(sigs)
			return mcp.NewToolResultText(string(raw)), nil
		})
	})
}

func currentAIClient() *ai.Client {
	cfg := ai.Config{
		Enabled: strings.EqualFold(strings.TrimSpace(os.Getenv("AI_ENABLED")), "true"),
		BaseURL: strings.TrimSpace(os.Getenv("AI_BASE_URL")),
		APIKey:  strings.TrimSpace(os.Getenv("AI_API_KEY")),
		Model:   strings.TrimSpace(os.Getenv("AI_MODEL")),
	}
	cli, err := ai.NewClient(cfg)
	if err != nil {
		return nil
	}
	return cli
}

func explainCrashRuleFirst(ctx context.Context, cli *client.Client, cid string, logs string) map[string]interface{} {
	oomKilled := false
	exitCode := 0
	if cli != nil && isValidContainerID(cid) {
		if insp, err := cli.ContainerInspect(ctx, cid, client.ContainerInspectOptions{}); err == nil && insp.Container.State != nil {
			oomKilled = insp.Container.State.OOMKilled
			exitCode = insp.Container.State.ExitCode
		}
	}
	cleanLogs := agentopsSanitizeOutput(logs)
	lower := strings.ToLower(cleanLogs)

	cause := "Unknown exit; inspect container stderr logs."
	confidence := "low"
	switch {
	case oomKilled || exitCode == 137 || strings.Contains(lower, "out of memory"):
		cause = "Container hit memory limit (OOMKilled / SIGKILL 137). Increase memory limit or profile heap usage."
		confidence = "high"
	case exitCode == 139 || strings.Contains(lower, "segmentation fault"):
		cause = "Segmentation fault (SIGSEGV 139) in native binary or runtime."
		confidence = "high"
	case strings.Contains(lower, "panic:") || strings.Contains(lower, "fatal error:"):
		cause = "Unhandled runtime panic / fatal error in application process."
		confidence = "high"
	case strings.Contains(lower, "econnrefused") || strings.Contains(lower, "connection refused"):
		cause = "Upstream dependency connection refused at startup."
		confidence = "medium"
	case strings.Contains(lower, "permission denied") || strings.Contains(lower, "eacces"):
		cause = "Filesystem or socket permission denied (check UID/GID and volume ownership)."
		confidence = "medium"
	}

	usedLLM := false
	llmSummary := ""
	if aiCli := currentAIClient(); aiCli != nil && aiCli.Enabled() {
		prompt := agentopsWrapUntrusted("container-logs", cleanLogs)
		if out, err := aiCli.Complete(ctx, "Summarize root cause concisely citing only observed evidence.", prompt); err == nil {
			usedLLM = true
			llmSummary = agentopsSanitizeOutput(out)
		}
	}

	return map[string]interface{}{
		"container_id": cid,
		"oom_killed":   oomKilled,
		"exit_code":    exitCode,
		"cause":        cause,
		"confidence":   confidence,
		"used_llm":     usedLLM,
		"llm_summary":  llmSummary,
	}
}

var (
	sigHexRe = regexp.MustCompile(`0x[0-9a-fA-F]+`)
	sigNumRe = regexp.MustCompile(`\b\d+\b`)
)

type ErrorSignature struct {
	Signature string `json:"signature"`
	Count     int    `json:"count"`
}

func extractErrorSignatures(logs string) []ErrorSignature {
	clean := agentopsSanitizeOutput(logs)
	counts := make(map[string]int)
	for _, line := range strings.Split(clean, "\n") {
		l := strings.TrimSpace(line)
		if l == "" {
			continue
		}
		lower := strings.ToLower(l)
		if !strings.Contains(lower, "err") && !strings.Contains(lower, "fail") && !strings.Contains(lower, "panic") && !strings.Contains(lower, "fatal") {
			continue
		}
		norm := sigHexRe.ReplaceAllString(l, "<hex>")
		norm = sigNumRe.ReplaceAllString(norm, "<n>")
		if len(norm) > 160 {
			norm = norm[:160]
		}
		counts[norm]++
	}
	out := make([]ErrorSignature, 0, len(counts))
	for k, v := range counts {
		out = append(out, ErrorSignature{Signature: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Signature < out[j].Signature
	})
	if len(out) > 25 {
		out = out[:25]
	}
	return out
}

func recordAIInteraction(username, assist, target, summary string, usedLLM bool) {
	if db.GormDB == nil {
		return
	}
	_ = db.GormDB.Create(&AIInteraction{
		Username: username, Assist: assist, Target: target, UsedLLM: usedLLM, Summary: summary,
	}).Error
}

func handlePOSTAiExplainCrash(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		var req struct {
			ContainerID string `json:"container_id"`
			Logs        string `json:"logs"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		res := explainCrashRuleFirst(c.Request().Context(), cli, req.ContainerID, req.Logs)
		recordAIInteraction(user.Username, "explain_crash", req.ContainerID, fmt.Sprint(res["cause"]), res["used_llm"] == true)
		logAuditCtx(c, user.ID, user.Username, "AI_ASSIST_RUN", "explain_crash", "success", "Ran explain_crash assist")
		return c.JSON(http.StatusOK, res)
	}
}

func handlePOSTAiErrorSignatures() echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		var req struct {
			Logs string `json:"logs"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		sigs := extractErrorSignatures(req.Logs)
		recordAIInteraction(user.Username, "error_signatures", "", fmt.Sprintf("%d signatures", len(sigs)), false)
		return c.JSON(http.StatusOK, map[string]interface{}{"signatures": sigs})
	}
}

func handleGETAiSummarizeIncident() echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		var recent []db.AlertHistory
		if db.GormDB != nil {
			_ = db.GormDB.Order("created_at DESC").Limit(10).Find(&recent).Error
		}
		summary := fmt.Sprintf("Observed %d recent alert events.", len(recent))
		recordAIInteraction(user.Username, "summarize_incident", "alerts", summary, false)
		return c.JSON(http.StatusOK, map[string]interface{}{"summary": summary, "recent_alerts": recent})
	}
}

func handleGETAiTriageScan() echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		var scans []db.ImageScanResult
		if db.GormDB != nil {
			_ = db.GormDB.Order("critical_count DESC, high_count DESC").Limit(10).Find(&scans).Error
		}
		recordAIInteraction(user.Username, "triage_scan", "images", fmt.Sprintf("Top %d scanned images", len(scans)), false)
		return c.JSON(http.StatusOK, map[string]interface{}{"prioritized_scans": scans})
	}
}

func handleGETAiRecommendLimits() echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		var stat db.SystemStat
		if db.GormDB != nil {
			_ = db.GormDB.Order("timestamp DESC").First(&stat).Error
		}
		rec := "Host utilization healthy; set conservative 512Mi memory / 0.5 CPU defaults for stateless web services."
		if stat.CPU > 80 {
			rec = "Host CPU > 80%; enforce CPU and memory limits on all non-critical containers."
		}
		recordAIInteraction(user.Username, "recommend_limits", "host", rec, false)
		return c.JSON(http.StatusOK, map[string]interface{}{"recommendation": rec, "memory_bytes": stat.Memory, "cpu_percent": stat.CPU})
	}
}

func handleGETAdminAiHistory() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var rows []AIInteraction
		if db.GormDB != nil {
			_ = db.GormDB.Order("created_at DESC").Limit(100).Find(&rows).Error
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"history": rows})
	}
}

func handleGETAdminAiConfig() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"enabled":       strings.EqualFold(strings.TrimSpace(os.Getenv("AI_ENABLED")), "true"),
			"model":         os.Getenv("AI_MODEL"),
			"base_url_set":  strings.TrimSpace(os.Getenv("AI_BASE_URL")) != "",
			"api_key_set":   strings.TrimSpace(os.Getenv("AI_API_KEY")) != "",
			"retention_days": 30,
		})
	}
}
