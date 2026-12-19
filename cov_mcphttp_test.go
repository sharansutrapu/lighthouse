package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const covMCPInit = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"cov","version":"1"}}}`

// covMCPPost sends one JSON-RPC message to the streamable HTTP endpoint.
func covMCPPost(env *covPlatEnv, bearer, session, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/mcp/stream", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	req.Header.Set("Accept", "application/json, text/event-stream")
	if bearer != "" {
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+bearer)
	}
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	rec := httptest.NewRecorder()
	env.e.ServeHTTP(rec, req)
	return rec
}

// covMCPResult extracts the JSON-RPC response from a JSON or SSE reply.
func covMCPResult(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	raw := rec.Body.String()
	if strings.HasPrefix(rec.Header().Get("Content-Type"), "text/event-stream") {
		for _, line := range strings.Split(raw, "\n") {
			if data, ok := strings.CutPrefix(strings.TrimSpace(line), "data:"); ok {
				raw = strings.TrimSpace(data)
				break
			}
		}
	}
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(raw), &out), "body: %q", rec.Body.String())
	return out
}

func covMCPSession(t *testing.T, env *covPlatEnv, bearer string) string {
	t.Helper()
	rec := covMCPPost(env, bearer, "", covMCPInit)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	session := rec.Header().Get("Mcp-Session-Id")
	require.NotEmpty(t, session)
	return session
}

func covMCPCall(t *testing.T, env *covPlatEnv, bearer, session, tool string, args map[string]interface{}) (text string, isError bool) {
	t.Helper()
	argJSON, _ := json.Marshal(args)
	rec := covMCPPost(env, bearer, session, fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tool, argJSON))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	res := covMCPResult(t, rec)
	require.Nil(t, res["error"], "JSON-RPC error: %v", res["error"])
	result := res["result"].(map[string]interface{})
	isError, _ = result["isError"].(bool)
	for _, c := range result["content"].([]interface{}) {
		if m, ok := c.(map[string]interface{}); ok {
			text += fmt.Sprint(m["text"])
		}
	}
	return text, isError
}

func TestCovMCPHTTP_AuthenticationIsRequiredOnEveryRoute(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/mcp/sse"},
		{"POST", "/api/mcp/message?sessionId=x"},
		{"GET", "/api/mcp/stream"},
		{"POST", "/api/mcp/stream"},
		{"DELETE", "/api/mcp/stream"},
	} {
		for who, want := range map[string]int{"": http.StatusUnauthorized, "ghost": http.StatusForbidden} {
			rec := env.do(who, tc.method, tc.path, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
			assert.Equal(t, want, rec.Code, tc.method+" "+tc.path+" as '"+who+"'")
			assert.NotContains(t, rec.Body.String(), "jsonrpc", "no protocol output before authentication")
		}
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set(echo.HeaderAuthorization, "Bearer not-a-token")
		rec := httptest.NewRecorder()
		env.e.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "garbage token on "+tc.method+" "+tc.path)
	}
}

func TestCovMCPHTTP_StreamableTransport(t *testing.T) {
	docker := covLogsDocker()
	env := covPlatNewEnv(t, docker.client(t))
	admin := env.tokens["admin"]

	t.Run("initialize hands out a session and advertises the tools capability", func(t *testing.T) {
		rec := covMCPPost(env, admin, "", covMCPInit)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.NotEmpty(t, rec.Header().Get("Mcp-Session-Id"))
		res := covMCPResult(t, rec)
		result := res["result"].(map[string]interface{})
		assert.Equal(t, "Lighthouse", result["serverInfo"].(map[string]interface{})["name"])
		assert.Contains(t, result["capabilities"], "tools")
		assert.Equal(t, "no", rec.Header().Get("X-Accel-Buffering"), "reverse proxies must not buffer the stream")
	})

	session := covMCPSession(t, env, admin)

	t.Run("tools/list includes the slice's tools", func(t *testing.T) {
		rec := covMCPPost(env, admin, session, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		tools := covMCPResult(t, rec)["result"].(map[string]interface{})["tools"].([]interface{})
		names := map[string]bool{}
		for _, tool := range tools {
			names[tool.(map[string]interface{})["name"].(string)] = true
		}
		for _, want := range []string{"get_uptime_checks", "get_capacity_advice", "get_timeline", "search_container_logs", "list_containers"} {
			assert.True(t, names[want], want)
		}
	})

	t.Run("data flows from the database through MCP", func(t *testing.T) {
		now := time.Now().UTC()
		require.NoError(t, db.GormDB.Create(&MetricsCheck{Name: "web-up", Kind: "http", Target: "http://web/", ContainerName: "web", Enabled: true, Source: "ui"}).Error)
		require.NoError(t, db.GormDB.Create(&MetricsCheck{Name: "self", Kind: "http", Target: "http://lh/", ContainerName: "lighthouse", Enabled: true, Source: "ui"}).Error)
		require.NoError(t, db.GormDB.Create(&TimelineEvent{Time: now, Kind: "docker", Subject: "web", Title: "web started", Severity: "info"}).Error)
		require.NoError(t, db.GormDB.Create(&TimelineEvent{Time: now.Add(-time.Minute), Kind: "check", Subject: "lighthouse", Title: "self flapped", Severity: "warn"}).Error)

		text, isErr := covMCPCall(t, env, admin, session, "get_uptime_checks", nil)
		require.False(t, isErr, text)
		assert.Contains(t, text, "web-up")
		assert.NotContains(t, text, "self", "the platform container's checks are never exposed through MCP")

		text, isErr = covMCPCall(t, env, admin, session, "get_timeline", map[string]interface{}{"limit": 10, "kinds": "docker, check"})
		require.False(t, isErr, text)
		assert.Contains(t, text, "web started")
		assert.NotContains(t, text, "self flapped")

		text, isErr = covMCPCall(t, env, admin, session, "get_capacity_advice", nil)
		require.False(t, isErr, text)
		assert.Contains(t, text, `"forecast"`, "an administrator also receives the host forecast")

		text, isErr = covMCPCall(t, env, admin, session, "search_container_logs", map[string]interface{}{"container_id": "web-id", "query": "error"})
		require.False(t, isErr, text)
		assert.Contains(t, text, "database timeout")
	})

	t.Run("a restricted user sees only what their account may see", func(t *testing.T) {
		plain := env.tokens["plain"]
		ps := covMCPSession(t, env, plain)
		text, isErr := covMCPCall(t, env, plain, ps, "get_uptime_checks", nil)
		require.False(t, isErr, text)
		assert.Contains(t, text, "web-up")
		require.NoError(t, db.GormDB.Create(&MetricsCheck{Name: "db-up", Kind: "http", Target: "http://db/", ContainerName: "db", Enabled: true, Source: "ui"}).Error)
		text, _ = covMCPCall(t, env, plain, ps, "get_uptime_checks", nil)
		assert.NotContains(t, text, "db-up")

		text, isErr = covMCPCall(t, env, plain, ps, "get_capacity_advice", nil)
		require.False(t, isErr, text)
		assert.NotContains(t, text, `"forecast"`, "host capacity needs system-health access")

		text, isErr = covMCPCall(t, env, plain, ps, "search_container_logs", map[string]interface{}{"container_id": "db-id", "query": "x"})
		assert.True(t, isErr)
		assert.Contains(t, text, "not authorized")
	})

	t.Run("malformed and hostile bodies", func(t *testing.T) {
		for name, body := range map[string]string{
			"not JSON":               `this is not json`,
			"truncated JSON":         `{"jsonrpc":"2.0","id":1,"method":`,
			"missing method":         `{"jsonrpc":"2.0","id":1}`,
			"unknown method":         `{"jsonrpc":"2.0","id":1,"method":"does/not/exist"}`,
			"tool call without name": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`,
			"unknown tool":           `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"drop_database","arguments":{}}}`,
			"batch of nonsense":      `[1,2,3]`,
		} {
			rec := covMCPPost(env, admin, session, body)
			assert.Less(t, rec.Code, 500, name+": "+rec.Body.String())
			assert.NotContains(t, rec.Body.String(), "panic", name)
			if rec.Code == http.StatusOK {
				res := covMCPResult(t, rec)
				if result, ok := res["result"].(map[string]interface{}); ok {
					assert.Equal(t, true, result["isError"], name+": a bad tool call must be reported as an error")
				}
			}
		}
	})

	t.Run("an oversized body is refused by the body limit", func(t *testing.T) {
		rec := covMCPPost(env, admin, session, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":"`+strings.Repeat("a", 5<<20)+`"}}}`)
		assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	})

	t.Run("requests with an unknown session are refused, and DELETE is accepted", func(t *testing.T) {
		rec := covMCPPost(env, admin, "no-such-session", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		assert.GreaterOrEqual(t, rec.Code, 400, rec.Body.String())
		assert.Less(t, rec.Code, 500)

		own := covMCPSession(t, env, admin)
		req := httptest.NewRequest(http.MethodDelete, "/api/mcp/stream", nil)
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+admin)
		req.Header.Set("Mcp-Session-Id", own)
		del := httptest.NewRecorder()
		env.e.ServeHTTP(del, req)
		assert.Less(t, del.Code, 500, del.Body.String())

		rec = covMCPPost(env, admin, own, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
		assert.Less(t, rec.Code, 500)

		req = httptest.NewRequest(http.MethodDelete, "/api/mcp/stream", nil)
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+admin)
		noSession := httptest.NewRecorder()
		env.e.ServeHTTP(noSession, req)
		assert.Less(t, noSession.Code, 500)
	})
}

func TestCovMCPHTTP_TokenScopesLimitTools(t *testing.T) {
	env := covPlatNewEnv(t, covLogsDocker().client(t))
	soon := identityPtr(time.Now().Add(time.Hour))
	readPAT, _ := identityCreatePAT(t, env.users["admin"].ID, []string{scopeRead}, soon, "")
	writePAT, _ := identityCreatePAT(t, env.users["admin"].ID, []string{scopeRead, scopeWrite}, soon, "")
	expiredPAT, _ := identityCreatePAT(t, env.users["admin"].ID, []string{scopeRead}, identityPtr(time.Now().Add(-time.Hour)), "")

	t.Run("the transport is open to a read token, the tools are classified", func(t *testing.T) {
		session := covMCPSession(t, env, readPAT)
		text, isErr := covMCPCall(t, env, readPAT, session, "get_uptime_checks", nil)
		assert.False(t, isErr, text)
		text, isErr = covMCPCall(t, env, readPAT, session, "list_containers", nil)
		assert.False(t, isErr, text)

		for _, tool := range []string{"start_container", "stop_container", "delete_container", "prune_system"} {
			text, isErr := covMCPCall(t, env, readPAT, session, tool, map[string]interface{}{"container_id": "web-id"})
			assert.True(t, isErr, tool)
			assert.Contains(t, text, "Permission denied", tool)
			assert.Contains(t, text, "'write' scope", tool)
		}
		text, isErr = covMCPCall(t, env, readPAT, session, "execute_container_command", map[string]interface{}{"container_id": "web-id", "command": "id"})
		assert.True(t, isErr)
		assert.Contains(t, text, "'exec' scope")
		assert.GreaterOrEqual(t, covPlatAuditCount(t, "PAT_DENIED"), int64(5))
	})

	t.Run("a write token gets past the scope check", func(t *testing.T) {
		session := covMCPSession(t, env, writePAT)
		text, _ := covMCPCall(t, env, writePAT, session, "start_container", map[string]interface{}{"container_id": "web-id"})
		assert.NotContains(t, text, "scope", "the scope gate did not stop it: %s", text)
	})

	t.Run("REST routes honour the same scopes", func(t *testing.T) {
		bearer := func(tok, method, path, body string) int {
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			req.Header.Set(echo.HeaderAuthorization, "Bearer "+tok)
			rec := httptest.NewRecorder()
			env.e.ServeHTTP(rec, req)
			return rec.Code
		}
		assert.Equal(t, http.StatusOK, bearer(readPAT, "GET", "/api/checks", ""))
		assert.Equal(t, http.StatusForbidden, bearer(readPAT, "POST", "/api/checks", `{"name":"x","kind":"tcp","target":"web:80"}`), "a read token cannot create checks")
		assert.Equal(t, http.StatusForbidden, bearer(readPAT, "POST", "/api/setup/dismiss", ""))
		assert.Equal(t, http.StatusUnauthorized, bearer(expiredPAT, "GET", "/api/checks", ""))
		assert.Equal(t, http.StatusUnauthorized, bearer(expiredPAT, "POST", "/api/mcp/stream", covMCPInit), "an expired token cannot even open a session")
		var n int64
		db.GormDB.Model(&MetricsCheck{}).Count(&n)
		assert.EqualValues(t, 0, n)
	})
}

func TestCovMCPHTTP_LegacySSETransport(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	srv := httptest.NewServer(env.e)
	defer srv.Close()
	token := env.tokens["admin"]

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/mcp/sse", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.True(t, strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream"), resp.Header.Get("Content-Type"))
	assert.Equal(t, "no", resp.Header.Get("X-Accel-Buffering"))

	reader := bufio.NewReader(resp.Body)
	var endpoint string
	for endpoint == "" {
		line, err := reader.ReadString('\n')
		require.NoError(t, err)
		if data, ok := strings.CutPrefix(strings.TrimSpace(line), "data:"); ok && strings.Contains(data, "sessionId=") {
			endpoint = strings.TrimSpace(data)
		}
	}
	assert.Contains(t, endpoint, "/api/mcp/message")
	if !strings.HasPrefix(endpoint, "http") {
		endpoint = srv.URL + endpoint
	}

	post := func(target, bearer, body string) *http.Response {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(body))
		require.NoError(t, err)
		r.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		out, err := http.DefaultClient.Do(r)
		require.NoError(t, err)
		return out
	}

	t.Run("a message for this session is accepted", func(t *testing.T) {
		out := post(endpoint, token, covMCPInit)
		defer out.Body.Close()
		assert.Equal(t, http.StatusAccepted, out.StatusCode)
	})
	t.Run("a message without credentials is refused", func(t *testing.T) {
		out := post(endpoint, "", covMCPInit)
		defer out.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, out.StatusCode)
	})
	t.Run("unknown, missing and malformed sessions and bodies", func(t *testing.T) {
		base := srv.URL + "/api/mcp/message"
		for name, tc := range map[string]struct{ url, body string }{
			"unknown session": {base + "?sessionId=nope", covMCPInit},
			"missing session": {base, covMCPInit},
			"bad body":        {endpoint, `not json`},
			"empty body":      {endpoint, ``},
		} {
			out := post(tc.url, token, tc.body)
			buf := make([]byte, 256)
			n, _ := out.Body.Read(buf)
			out.Body.Close()
			assert.GreaterOrEqual(t, out.StatusCode, 400, name)
			assert.Less(t, out.StatusCode, 500, name+": "+string(buf[:n]))
		}
	})
}
