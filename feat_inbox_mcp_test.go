package main

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"

	"lighthouse/db"

	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func callAttentionTool(t *testing.T, ctx context.Context, args map[string]interface{}) (string, bool) {
	t.Helper()
	res, err := mcpGetAttentionItemsHandler()(ctx, mockMCPRequestWithMap("get_attention_items", args))
	require.NoError(t, err)
	require.NotNil(t, res)
	return resultText(res), res.IsError
}

func toolItems(t *testing.T, ctx context.Context, args map[string]interface{}) []attentionView {
	t.Helper()
	text, isErr := callAttentionTool(t, ctx, args)
	require.False(t, isErr, text)
	var views []attentionView
	require.NoError(t, json.Unmarshal([]byte(text), &views), text)
	return views
}

func TestMCPGetAttentionItems_IsRegisteredAsAReadOnlyTool(t *testing.T) {
	s := server.NewMCPServer("test", "1")
	registerInboxMCP(s, nil)
	tool := s.GetTool("get_attention_items")
	require.NotNil(t, tool, "the tool must be offered to agents")
	require.NotNil(t, tool.Tool.Annotations.ReadOnlyHint)
	assert.True(t, *tool.Tool.Annotations.ReadOnlyHint, "listing items changes nothing, and the tool says so")
	assert.Contains(t, tool.Tool.InputSchema.Properties, "status")
	assert.Contains(t, tool.Tool.InputSchema.Properties, "severity")
	assert.Contains(t, tool.Tool.InputSchema.Properties, "limit")
}

func TestMCPGetAttentionItems_RequiresAnActiveKnownCaller(t *testing.T) {
	inboxAPISetup(t)
	seedInbox(t)
	for name, ctx := range map[string]context.Context{
		"no claims":        context.Background(),
		"unknown user":     mcpCtx(mcpUnknown),
		"deactivated user": mcpCtx(mcpDeactivated),
	} {
		text, isErr := callAttentionTool(t, ctx, nil)
		assert.True(t, isErr, name)
		assert.Contains(t, text, "Unauthorized", name)
		assert.NotContains(t, text, "Title of", name, "nothing may leak to an anonymous caller")
	}
}

func TestMCPGetAttentionItems_SameVisibilityAsTheRESTAPI(t *testing.T) {
	inboxAPISetup(t)
	seedInbox(t)

	keysFor := func(uid int) []string {
		// mcpCtx's claims are deliberately over-privileged: the database must win.
		return viewKeys(toolItems(t, mcpCtx(uid), nil))
	}
	assert.ElementsMatch(t, []string{"web", "db", "platform-by-name", "node", "platform-by-image", "system", "excluded", "stack"}, keysFor(mcpAdmin))
	assert.Equal(t, []string{"web"}, keysFor(mcpObserver), "a restricted user sees only their own containers, whatever the session claims")
	assert.ElementsMatch(t, []string{"web", "node", "system", "stack"}, keysFor(mcpHealth))
	assert.ElementsMatch(t, []string{"web", "db"}, keysFor(mcpUnrestricted))
}

func TestMCPGetAttentionItems_FiltersAndBoundsTheResult(t *testing.T) {
	inboxAPISetup(t)
	for i := 0; i < mcpAttentionMaxItems+10; i++ {
		raiseItem(t, "bulk-"+strconv.Itoa(i), AttentionLow, "system", "s")
	}
	raiseItem(t, "urgent", AttentionCritical, "system", "s")
	raiseItem(t, "done", AttentionHigh, "system", "s")
	_, err := ResolveAttention("done", "fixed")
	require.NoError(t, err)
	admin := mcpCtx(mcpAdmin)

	assert.Len(t, toolItems(t, admin, nil), 20, "the default is twenty")
	assert.Len(t, toolItems(t, admin, map[string]interface{}{"limit": float64(5)}), 5)
	assert.Len(t, toolItems(t, admin, map[string]interface{}{"limit": float64(1000)}), mcpAttentionMaxItems, "never more than fifty, however many are asked for")
	assert.Len(t, toolItems(t, admin, map[string]interface{}{"limit": float64(-3)}), 20, "a nonsense limit falls back to the default")
	assert.Len(t, toolItems(t, admin, map[string]interface{}{"limit": "7"}), 7, "a numeric string works too")

	critical := toolItems(t, admin, map[string]interface{}{"severity": "critical"})
	require.Len(t, critical, 1)
	assert.Equal(t, "urgent", critical[0].Key)
	assert.Equal(t, "urgent", toolItems(t, admin, nil)[0].Key, "most urgent first")
	resolved := toolItems(t, admin, map[string]interface{}{"status": "resolved"})
	require.Len(t, resolved, 1)
	assert.Equal(t, "done", resolved[0].Key)
	assert.Equal(t, "fixed", resolved[0].ResolveNote)
	assert.Equal(t, "done", toolItems(t, admin, map[string]interface{}{"status": "RESOLVED"})[0].Key, "case does not matter")
}

func TestMCPGetAttentionItems_RejectsBadArguments(t *testing.T) {
	inboxAPISetup(t)
	seedInbox(t)
	admin := mcpCtx(mcpAdmin)
	for name, args := range map[string]map[string]interface{}{
		"unknown status":   {"status": "done"},
		"status list":      {"status": "open,acked"},
		"status injection": {"status": "open' OR 1=1 --"},
		"unknown severity": {"severity": "urgent"},
		"severity sql":     {"severity": "high' OR '1'='1"},
	} {
		text, isErr := callAttentionTool(t, admin, args)
		assert.True(t, isErr, name)
		assert.NotContains(t, text, "Title of", name)
	}
}

func TestMCPGetAttentionItems_ReturnsStructuredItemsWithSafeActions(t *testing.T) {
	inboxAPISetup(t)
	raiseItem(t, "web", AttentionHigh, "container", "web", func(in *AttentionInput) {
		in.Detail = "The pool failed with password=hunter2"
		in.Evidence = map[string]interface{}{"container": "web", "api_key": "k-123"}
		in.Actions = []AttentionAction{
			{Label: "Restart", OpID: "container.restart", Params: map[string]string{"container": "web"}},
			{Label: "Settings", URL: "/admin"},
		}
	})
	views := toolItems(t, mcpCtx(mcpObserver), nil)
	require.Len(t, views, 1)
	v := views[0]
	assert.Equal(t, "web", v.Evidence["container"])
	assert.Equal(t, "[redacted]", v.Evidence["api_key"])
	assert.NotContains(t, v.Detail, "hunter2", "agents get the same scrubbed text as people")
	require.Len(t, v.Actions, 1, "the admin-only link is not offered to a restricted account")
	assert.Equal(t, "container.restart", v.Actions[0].OpID)
	assert.False(t, *v.Actions[0].CanRun, "the observer may not restart, and the agent is told so")
}

func TestMCPGetAttentionItems_ChangesNothing(t *testing.T) {
	inboxAPISetup(t)
	items := seedInbox(t)
	before := map[string]string{}
	for key := range items {
		before[key] = itemStatus(t, key)
	}
	_ = toolItems(t, mcpCtx(mcpAdmin), nil)
	_ = toolItems(t, mcpCtx(mcpObserver), map[string]interface{}{"status": "snoozed"})
	for key, status := range before {
		assert.Equal(t, status, itemStatus(t, key), key)
	}
	var audits int64
	db.GormDB.Model(&db.AuditLog{}).Count(&audits)
	assert.Zero(t, audits, "a read leaves no audit entries")
}
