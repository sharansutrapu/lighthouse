package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// covAgentEnv prepares the shared MCP-authz database (users 1..10) and a
// pristine AI configuration, restoring every touched global afterwards.
func covAgentEnv(t *testing.T) {
	t.Helper()
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	invalidateOwnership()
	for _, k := range []string{"AI_ENABLED", "AI_BASE_URL", "AI_API_KEY", "AI_MODEL", "ALLOW_LOCAL_AI"} {
		t.Setenv(k, "")
	}
	prevNode := NodeID
	NodeID = "local"
	t.Cleanup(func() { NodeID = prevNode })
}

type covAgentCtr struct {
	name, image string
	exit        int
	oom         bool
}

var covAgentContainers = map[string]covAgentCtr{
	"web":        {name: "web", image: "nginx:alpine", exit: 137, oom: true},
	"db":         {name: "db", image: "postgres:16", exit: 1},
	"lighthouse": {name: "lighthouse", image: "lighthouse:latest"},
	"segv":       {name: "segv", image: "app:1", exit: 139},
	"secret":     {name: "secret", image: "alpine:3"},
}

// covAgentDocker answers container list/inspect for covAgentContainers.
func covAgentDocker(t *testing.T) *client.Client {
	t.Helper()
	return mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		p := req.URL.Path
		if strings.HasSuffix(p, "/containers/json") {
			return makeResponse(http.StatusOK, `[{"Id":"web","Names":["/web"],"Image":"nginx:alpine"},{"Id":"db","Names":["/db"],"Image":"postgres:16"},{"Id":"lighthouse","Names":["/lighthouse"],"Image":"lighthouse:latest"}]`), nil
		}
		if i := strings.Index(p, "/containers/"); i >= 0 && strings.HasSuffix(p, "/json") {
			id := strings.TrimSuffix(p[i+len("/containers/"):], "/json")
			ctr, ok := covAgentContainers[id]
			if !ok {
				return makeResponse(http.StatusNotFound, `{"message":"no such container"}`), nil
			}
			body, _ := json.Marshal(map[string]interface{}{
				"Id": id, "Name": "/" + ctr.name,
				"State":  map[string]interface{}{"Running": false, "OOMKilled": ctr.oom, "ExitCode": ctr.exit},
				"Config": map[string]interface{}{"Image": ctr.image},
			})
			return makeResponse(http.StatusOK, string(body)), nil
		}
		return makeResponse(http.StatusNotFound, `{}`), nil
	})
}

func covAgentGet(t *testing.T, h echo.HandlerFunc, target string, user int) *httptest.ResponseRecorder {
	t.Helper()
	return covPolicyCall(t, h, http.MethodGet, target, "", user, nil)
}

func covAgentPost(t *testing.T, h echo.HandlerFunc, body string, user int) *httptest.ResponseRecorder {
	t.Helper()
	return covPolicyCall(t, h, http.MethodPost, "/x", body, user, nil)
}

func covAgentInteractions(t *testing.T, assist string) []AIInteraction {
	t.Helper()
	var rows []AIInteraction
	require.NoError(t, db.GormDB.Where("assist = ?", assist).Order("id").Find(&rows).Error)
	return rows
}

// covAgentLLM is a fake OpenAI-compatible backend that records what it receives.
type covAgentLLM struct {
	srv      *httptest.Server
	hits     atomic.Int32
	lastBody atomic.Value // string
	lastAuth atomic.Value // string
	lastPath atomic.Value // string
}

func covAgentStartLLM(t *testing.T, respond func(w http.ResponseWriter, r *http.Request)) *covAgentLLM {
	t.Helper()
	l := &covAgentLLM{}
	l.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.hits.Add(1)
		raw, _ := io.ReadAll(r.Body)
		l.lastBody.Store(string(raw))
		l.lastAuth.Store(r.Header.Get("Authorization"))
		l.lastPath.Store(r.URL.Path)
		respond(w, r)
	}))
	t.Cleanup(l.srv.Close)
	return l
}

func covAgentLLMReply(content string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"choices": []map[string]interface{}{{"message": map[string]string{"content": content}}},
		})
	}
}

func covAgentEnableAI(t *testing.T, baseURL string) {
	t.Helper()
	t.Setenv("ALLOW_LOCAL_AI", "true")
	t.Setenv("AI_ENABLED", "true")
	t.Setenv("AI_BASE_URL", baseURL)
	t.Setenv("AI_API_KEY", "testkey-123")
	t.Setenv("AI_MODEL", "model-x")
}

func TestCovAgentopsAuthMatrixAndRouting(t *testing.T) {
	covAgentEnv(t)
	e := covPolicyRouter(mountFeatureRoutes, covAgentDocker(t))

	routes := []struct {
		method, path, body string
		adminOnly          bool
		healthOnly         bool
	}{
		{http.MethodPost, "/api/ai/explain-crash", `{"logs":"x"}`, false, false},
		{http.MethodPost, "/api/ai/error-signatures", `{"logs":"x"}`, false, false},
		{http.MethodGet, "/api/ai/summarize-incident", "", false, true},
		{http.MethodGet, "/api/ai/triage-scan", "", false, false},
		{http.MethodGet, "/api/ai/recommend-limits", "", false, false},
		{http.MethodGet, "/api/admin/ai/history", "", true, false},
		{http.MethodGet, "/api/admin/ai/config", "", true, false},
		{http.MethodGet, "/api/admin/agents/activity", "", true, false},
		{http.MethodGet, "/api/admin/agents/tools", "", true, false},
	}
	registered := map[string]bool{}
	for _, r := range e.Routes() {
		registered[r.Method+" "+r.Path] = true
	}
	for _, r := range routes {
		assert.True(t, registered[r.method+" "+r.path], "%s %s is routed", r.method, r.path)

		rec := covPolicyServe(e, r.method, r.path, r.body, 0)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "%s anonymous", r.path)
		rec = covPolicyServe(e, r.method, r.path, r.body, mcpUnknown)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "%s unknown user", r.path)
		rec = covPolicyServe(e, r.method, r.path, r.body, mcpDeactivated)
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s deactivated admin", r.path)

		rec = covPolicyServe(e, r.method, r.path, r.body, mcpObserver)
		switch {
		case r.adminOnly:
			assert.Equal(t, http.StatusForbidden, rec.Code, "%s observer", r.path)
			assert.Equal(t, http.StatusOK, covPolicyServe(e, r.method, r.path, r.body, mcpAdmin).Code, "%s admin", r.path)
		case r.healthOnly:
			assert.Equal(t, http.StatusForbidden, rec.Code, "%s observer", r.path)
			assert.Equal(t, http.StatusOK, covPolicyServe(e, r.method, r.path, r.body, mcpHealth).Code, "%s health viewer", r.path)
		default:
			assert.Equal(t, http.StatusOK, rec.Code, "%s any authenticated user", r.path)
		}
	}

	// Nothing the rejected callers did may have been recorded as an AI interaction.
	var n int64
	db.GormDB.Model(&AIInteraction{}).Where("username IN ?", []string{"gone", "ghost"}).Count(&n)
	assert.Zero(t, n)
}

func TestCovAgentopsAdminConfig(t *testing.T) {
	covAgentEnv(t)
	cfg := func() map[string]interface{} {
		rec := covAgentGet(t, handleGETAdminAiConfig(), "/api/admin/ai/config", mcpAdmin)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.NotContains(t, rec.Body.String(), "sk-super-secret", "the API key is never returned")
		return covAuditJSON(t, rec)
	}

	got := cfg()
	assert.Equal(t, false, got["enabled"])
	assert.Equal(t, false, got["base_url_set"])
	assert.Equal(t, false, got["api_key_set"])
	assert.Equal(t, "", got["model"])
	assert.EqualValues(t, 30, got["retention_days"])

	t.Setenv("AI_ENABLED", " TRUE ")
	t.Setenv("AI_BASE_URL", "https://llm.example/v1")
	t.Setenv("AI_API_KEY", "sk-super-secret")
	t.Setenv("AI_MODEL", "gpt-x")
	got = cfg()
	assert.Equal(t, true, got["enabled"], "AI_ENABLED is trimmed and case-insensitive")
	assert.Equal(t, true, got["base_url_set"])
	assert.Equal(t, true, got["api_key_set"])
	assert.Equal(t, "gpt-x", got["model"])

	t.Setenv("AI_ENABLED", "yes")
	t.Setenv("AI_BASE_URL", "   ")
	assert.Equal(t, false, cfg()["enabled"], "only the literal 'true' enables AI")
	assert.Equal(t, false, cfg()["base_url_set"], "blank URL counts as unset")
}

func TestCovAgentopsExplainCrashRules(t *testing.T) {
	covAgentEnv(t)
	explain := func(body string) (*httptest.ResponseRecorder, map[string]interface{}) {
		rec := covAgentPost(t, handlePOSTAiExplainCrash(nil), body, mcpDeployer)
		var out map[string]interface{}
		if rec.Code == http.StatusOK {
			out = covAuditJSON(t, rec)
		}
		return rec, out
	}

	for name, tc := range map[string]struct {
		logs, wantCause, wantConfidence string
	}{
		"out of memory":       {"fatal error: runtime: Out Of Memory", "memory limit", "high"},
		"segfault":            {"Segmentation fault (core dumped)", "Segmentation fault", "high"},
		"go panic":            {"panic: runtime error: index out of range", "runtime panic", "high"},
		"fatal error":         {"fatal error: all goroutines are asleep", "runtime panic", "high"},
		"econnrefused":        {"dial tcp: ECONNREFUSED", "connection refused", "medium"},
		"connection refused":  {"Connection Refused by upstream", "connection refused", "medium"},
		"permission denied":   {"open /data: permission denied", "permission denied", "medium"},
		"eacces":              {"EACCES: cannot bind", "permission denied", "medium"},
		"unknown":             {"all good here", "Unknown exit", "low"},
		"empty":               {"", "Unknown exit", "low"},
		"oom outranks panic":  {"panic: x\nout of memory", "memory limit", "high"},
		"panic outranks perm": {"permission denied\npanic: x", "runtime panic", "high"},
	} {
		body, _ := json.Marshal(map[string]string{"logs": tc.logs})
		rec, out := explain(string(body))
		require.Equal(t, http.StatusOK, rec.Code, name)
		assert.Contains(t, out["cause"], tc.wantCause, name)
		assert.Equal(t, tc.wantConfidence, out["confidence"], name)
		assert.Equal(t, false, out["used_llm"], name)
		assert.Equal(t, "", out["llm_summary"], name)
		assert.Equal(t, "", out["container_id"], name)
		assert.Equal(t, false, out["oom_killed"], name)
	}

	t.Run("body handling", func(t *testing.T) {
		for name, body := range map[string]string{
			"malformed":  `{"logs":`,
			"wrong type": `{"logs":5}`,
			"array":      `[]`,
		} {
			rec, _ := explain(body)
			assert.Equal(t, http.StatusBadRequest, rec.Code, name)
			assert.Equal(t, "Invalid request", covAuditErr(t, rec), name)
		}
		rec, out := explain(``)
		assert.Equal(t, http.StatusOK, rec.Code, "empty body behaves like no logs")
		assert.Equal(t, "low", out["confidence"])
		rec, _ = explain(`{"logs":"x","ignored_extra":true}`)
		assert.Equal(t, http.StatusOK, rec.Code, "unknown fields are tolerated")
	})

	t.Run("audit and interaction trail", func(t *testing.T) {
		rows := covAgentInteractions(t, "explain_crash")
		require.NotEmpty(t, rows)
		last := rows[len(rows)-1]
		assert.Equal(t, "deployer", last.Username)
		assert.False(t, last.UsedLLM)
		assert.NotEmpty(t, last.Summary)
		audits := covAuditRows(t, "AI_ASSIST_RUN")
		assert.Len(t, audits, len(rows))
		assert.Equal(t, "explain_crash", audits[0].Resource)
		assert.Equal(t, "deployer", audits[0].Username)
	})
}

func TestCovAgentopsExplainCrashContainerAuthorisation(t *testing.T) {
	covAgentEnv(t)
	excludedContainerNames = []string{"secret"}
	cli := covAgentDocker(t)
	explain := func(h echo.HandlerFunc, cid string, user int) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"container_id": cid, "logs": "ok"})
		return covAgentPost(t, h, string(body), user)
	}

	t.Run("inspect data feeds the diagnosis", func(t *testing.T) {
		rec := explain(handlePOSTAiExplainCrash(cli), "web", mcpDeployer)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		out := covAuditJSON(t, rec)
		assert.Equal(t, "web", out["container_id"])
		assert.Equal(t, true, out["oom_killed"])
		assert.EqualValues(t, 137, out["exit_code"])
		assert.Equal(t, "high", out["confidence"])

		rec = explain(handlePOSTAiExplainCrash(cli), "segv", mcpAdmin)
		require.Equal(t, http.StatusOK, rec.Code)
		out = covAuditJSON(t, rec)
		assert.EqualValues(t, 139, out["exit_code"])
		assert.Contains(t, out["cause"], "Segmentation fault")

		rows := covAgentInteractions(t, "explain_crash")
		require.Len(t, rows, 2)
		assert.Equal(t, "segv", rows[1].Target)
	})

	t.Run("visibility rules", func(t *testing.T) {
		before := len(covAgentInteractions(t, "explain_crash"))
		for name, tc := range map[string]struct {
			cid  string
			user int
			want int
		}{
			"restricted user, other container":     {"db", mcpDeployer, http.StatusForbidden},
			"observer cannot see db":               {"db", mcpObserver, http.StatusForbidden},
			"platform container hidden":            {"lighthouse", mcpDeployer, http.StatusNotFound},
			"excluded container hidden":            {"secret", mcpDeployer, http.StatusNotFound},
			"admin may inspect platform container": {"lighthouse", mcpAdmin, http.StatusOK},
			"admin bypasses exclusion":             {"secret", mcpAdmin, http.StatusOK},
			"unknown container":                    {"missing", mcpAdmin, http.StatusNotFound},
			"path traversal":                       {"../etc/passwd", mcpAdmin, http.StatusBadRequest},
			"slash":                                {"a/b", mcpAdmin, http.StatusBadRequest},
			"space":                                {"web 1", mcpAdmin, http.StatusBadRequest},
		} {
			rec := explain(handlePOSTAiExplainCrash(cli), tc.cid, tc.user)
			assert.Equal(t, tc.want, rec.Code, name)
		}
		after := len(covAgentInteractions(t, "explain_crash"))
		assert.Equal(t, before+2, after, "only the two allowed admin calls are recorded; denials leave no interaction")

		rec := explain(handlePOSTAiExplainCrash(cli), "db", mcpDeployer)
		assert.Contains(t, covAuditErr(t, rec), "Security Restriction")
	})

	t.Run("docker unavailable", func(t *testing.T) {
		rec := explain(handlePOSTAiExplainCrash(nil), "web", mcpAdmin)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "Docker unavailable", covAuditErr(t, rec))

		down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) { return nil, fmt.Errorf("daemon down") })
		rec = explain(handlePOSTAiExplainCrash(down), "web", mcpAdmin)
		assert.Equal(t, http.StatusNotFound, rec.Code, "an unreachable daemon surfaces as an unknown container")

		// Log-only diagnosis never needs Docker.
		rec = covAgentPost(t, handlePOSTAiExplainCrash(nil), `{"logs":"panic: x"}`, mcpDeployer)
		assert.Equal(t, http.StatusOK, rec.Code)
	})
}

func TestCovAgentopsExplainCrashLLM(t *testing.T) {
	const logs = "panic: boom\nAuthorization: Bearer abcdefghijklmnopqrstu\nkey sk-abcdefghijklmnopqrstuv"
	body, _ := json.Marshal(map[string]string{"logs": logs})
	call := func() map[string]interface{} {
		rec := covAgentPost(t, handlePOSTAiExplainCrash(nil), string(body), mcpDeployer)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		return covAuditJSON(t, rec)
	}

	t.Run("enabled backend: prompt is sanitised, answer is sanitised", func(t *testing.T) {
		covAgentEnv(t)
		llm := covAgentStartLLM(t, covAgentLLMReply("Root cause: panic. token ghp_abcdefghijklmnopqrstuvwx leaked"))
		covAgentEnableAI(t, llm.srv.URL)

		out := call()
		assert.Equal(t, true, out["used_llm"])
		assert.Contains(t, out["llm_summary"], "Root cause: panic")
		assert.NotContains(t, out["llm_summary"], "ghp_abcdefghijklmnopqrstuvwx", "model output is scrubbed too")
		assert.Contains(t, out["llm_summary"], "[REDACTED_GH_TOKEN]")
		assert.Equal(t, "high", out["confidence"], "rule-based verdict is kept alongside the model's")

		assert.EqualValues(t, 1, llm.hits.Load())
		assert.Equal(t, "Bearer testkey-123", llm.lastAuth.Load())
		assert.Equal(t, "/chat/completions", llm.lastPath.Load())
		sent := llm.lastBody.Load().(string)
		assert.Contains(t, sent, "model-x")
		assert.Contains(t, sent, "UNTRUSTED_DATA")
		assert.Contains(t, sent, "container-logs")
		assert.NotContains(t, sent, "abcdefghijklmnopqrstu", "neither the bearer token nor the API key leaves the server")
		assert.Contains(t, sent, "[REDACTED_API_KEY]")

		rows := covAgentInteractions(t, "explain_crash")
		require.Len(t, rows, 1)
		assert.True(t, rows[0].UsedLLM)
	})

	t.Run("upstream failures fall back to rule-based output", func(t *testing.T) {
		for name, respond := range map[string]func(http.ResponseWriter, *http.Request){
			"http 500":        func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
			"malformed json":  func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{not json")) },
			"no choices":      func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"choices":[]}`)) },
			"oversized reply": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(strings.Repeat("x", 300*1024))) },
		} {
			covAgentEnv(t)
			llm := covAgentStartLLM(t, respond)
			covAgentEnableAI(t, llm.srv.URL)
			out := call()
			assert.Equal(t, false, out["used_llm"], name)
			assert.Equal(t, "", out["llm_summary"], name)
			assert.Equal(t, "high", out["confidence"], name)
			assert.EqualValues(t, 1, llm.hits.Load(), name)
		}
	})

	t.Run("redirects are not followed", func(t *testing.T) {
		covAgentEnv(t)
		target := covAgentStartLLM(t, covAgentLLMReply("pwned"))
		llm := covAgentStartLLM(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.srv.URL+"/chat/completions", http.StatusTemporaryRedirect)
		})
		covAgentEnableAI(t, llm.srv.URL)
		out := call()
		assert.Equal(t, false, out["used_llm"])
		assert.Zero(t, target.hits.Load(), "the redirect target (and the API key) is never contacted")
	})

	t.Run("disabled or misconfigured AI never contacts the backend", func(t *testing.T) {
		covAgentEnv(t)
		llm := covAgentStartLLM(t, covAgentLLMReply("should not be used"))

		covAgentEnableAI(t, llm.srv.URL)
		t.Setenv("AI_ENABLED", "false")
		assert.Equal(t, false, call()["used_llm"], "disabled")

		t.Setenv("AI_ENABLED", "true")
		t.Setenv("ALLOW_LOCAL_AI", "")
		assert.Equal(t, false, call()["used_llm"], "loopback endpoint without ALLOW_LOCAL_AI is an SSRF target")

		t.Setenv("ALLOW_LOCAL_AI", "true")
		for name, base := range map[string]string{
			"empty base url":    "",
			"metadata ip":       "http://169.254.169.254/latest",
			"metadata ipv6":     "http://[fd00:ec2::254]/",
			"metadata hostname": "http://metadata.google.internal/",
			"link local":        "http://169.254.10.10/",
			"unspecified":       "http://0.0.0.0:80/",
			"credentials":       "http://user:pw@127.0.0.1:1/",
			"file scheme":       "file:///etc/passwd",
			"ftp scheme":        "ftp://example.com/",
			"garbage":           "://no",
		} {
			t.Setenv("AI_BASE_URL", base)
			out := call()
			assert.Equal(t, false, out["used_llm"], name)
			assert.Equal(t, "high", out["confidence"], name)
		}
		assert.Zero(t, llm.hits.Load(), "no request ever reached the fake backend")

		t.Setenv("ALLOW_LOCAL_AI", "")
		t.Setenv("AI_BASE_URL", "http://localhost:1/")
		assert.Equal(t, false, call()["used_llm"], "localhost blocked unless explicitly allowed")
	})
}

func TestCovAgentopsErrorSignatures(t *testing.T) {
	covAgentEnv(t)
	sigs := func(logs string) []ErrorSignature {
		body, _ := json.Marshal(map[string]string{"logs": logs})
		rec := covAgentPost(t, handlePOSTAiErrorSignatures(), string(body), mcpObserver)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out struct {
			Signatures []ErrorSignature `json:"signatures"`
		}
		covPolicyDecode(t, rec, &out)
		require.NotNil(t, out.Signatures, "never null")
		return out.Signatures
	}

	assert.Empty(t, sigs(""))
	assert.Empty(t, sigs("INFO started\nDEBUG ok\n\n   \n"))

	got := sigs("ERROR connect to 10.0.0.1:5432 failed\nERROR connect to 10.0.0.2:5432 failed\nFATAL 0xdeadbeef at 0x1F\nFATAL 0xcafe at 0x2\nINFO fine\nexception in thread 7")
	assert.Equal(t, []ErrorSignature{
		{Signature: "ERROR connect to <n>.<n>.<n>.<n>:<n> failed", Count: 2},
		{Signature: "FATAL <hex> at <hex>", Count: 2},
		{Signature: "exception in thread <n>", Count: 1},
	}, got, "numbers and hex addresses are normalised; ties are ordered by signature")

	t.Run("bounded output", func(t *testing.T) {
		var lines []string
		for i := 0; i < 40; i++ {
			lines = append(lines, fmt.Sprintf("error kind-%c%c happened", 'a'+i/26, 'a'+i%26))
		}
		assert.Len(t, sigs(strings.Join(lines, "\n")), 25, "at most 25 signatures")

		long := sigs("error " + strings.Repeat("é", 400))
		require.Len(t, long, 1)
		assert.Len(t, []rune(long[0].Signature), 160, "signatures are truncated on rune boundaries")
	})

	t.Run("secrets are redacted before clustering", func(t *testing.T) {
		got := sigs("error token sk-abcdefghijklmnopqrstuvwx\nerror token sk-zzzzzzzzzzzzzzzzzzzzzzzz")
		require.Len(t, got, 1, "different secrets collapse into one redacted signature")
		assert.Equal(t, 2, got[0].Count)
		assert.NotContains(t, got[0].Signature, "sk-")
	})

	t.Run("bad bodies and trail", func(t *testing.T) {
		for _, body := range []string{`{"logs":`, `{"logs":[1]}`, `"x"`} {
			rec := covAgentPost(t, handlePOSTAiErrorSignatures(), body, mcpObserver)
			assert.Equal(t, http.StatusBadRequest, rec.Code, body)
			assert.Equal(t, "Invalid request", covAuditErr(t, rec))
		}
		rows := covAgentInteractions(t, "error_signatures")
		require.NotEmpty(t, rows)
		assert.Equal(t, "observer", rows[len(rows)-1].Username)
		assert.Equal(t, "1 signatures", rows[len(rows)-1].Summary)
		assert.Empty(t, covAuditRows(t, "AI_ASSIST_RUN"), "error-signatures is not an audited assist")
	})
}

func TestCovAgentopsSummarizeIncident(t *testing.T) {
	covAgentEnv(t)
	now := time.Now().UTC()
	for i := 0; i < 12; i++ {
		name := "web"
		if i%2 == 1 {
			name = "db"
		}
		require.NoError(t, db.GormDB.Create(&db.AlertHistory{
			ContainerName: name, AlertType: "cpu", RuleName: fmt.Sprintf("r%d", i),
			Details: fmt.Sprintf("event %d Bearer abcdefghijklmnopqrstu", i), Timestamp: now.Add(time.Duration(i) * time.Minute),
		}).Error)
	}
	require.NoError(t, db.GormDB.Create(&db.AlertHistory{ContainerName: "", AlertType: "host", Details: "host-level alert", Timestamp: now.Add(time.Hour)}).Error)
	require.NoError(t, db.GormDB.Create(&db.AlertHistory{ContainerName: "lighthouse", AlertType: "x", Details: "platform alert", Timestamp: now.Add(2 * time.Hour)}).Error)

	summarize := func(user int) (int, map[string]interface{}) {
		rec := covAgentGet(t, handleGETAiSummarizeIncident(), "/api/ai/summarize-incident", user)
		if rec.Code != http.StatusOK {
			return rec.Code, nil
		}
		return rec.Code, covAuditJSON(t, rec)
	}

	for _, user := range []int{mcpObserver, mcpDeployer, mcpStarter, mcpShellUser} {
		code, _ := summarize(user)
		assert.Equal(t, http.StatusForbidden, code, "user %d lacks system health access", user)
	}
	rec := covAgentGet(t, handleGETAiSummarizeIncident(), "/x", mcpObserver)
	assert.Equal(t, "System health access required", covAuditErr(t, rec))

	code, out := summarize(mcpAdmin)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, "Observed 10 recent alert events.", out["summary"])
	alertsOut, _ := out["recent_alerts"].([]interface{})
	require.Len(t, alertsOut, 10, "the newest ten across all containers")
	first := alertsOut[0].(map[string]interface{})
	assert.Equal(t, "platform alert", first["details"], "admins see platform and host alerts, newest first")
	for _, a := range alertsOut {
		assert.NotContains(t, a.(map[string]interface{})["details"], "abcdefghijklmnopqrstu", "bearer tokens are redacted")
	}

	code, out = summarize(mcpHealth)
	require.Equal(t, http.StatusOK, code)
	alertsOut, _ = out["recent_alerts"].([]interface{})
	require.Len(t, alertsOut, 6, "only alerts about visible containers (web), never host/platform/db alerts")
	for _, a := range alertsOut {
		assert.Equal(t, "web", a.(map[string]interface{})["container_name"])
	}
	assert.Equal(t, "Observed 6 recent alert events.", out["summary"])

	rows := covAgentInteractions(t, "summarize_incident")
	require.Len(t, rows, 2)
	assert.Equal(t, "admin", rows[0].Username)
	assert.Equal(t, "alerts", rows[0].Target)
	assert.False(t, rows[0].UsedLLM)

	t.Run("no alerts gives an empty list", func(t *testing.T) {
		require.NoError(t, db.GormDB.Exec("DELETE FROM alert_histories").Error)
		code, out := summarize(mcpAdmin)
		require.Equal(t, http.StatusOK, code)
		assert.Equal(t, "Observed 0 recent alert events.", out["summary"])
		assert.Equal(t, []interface{}{}, out["recent_alerts"])
	})

	t.Run("storage failure degrades to an empty summary", func(t *testing.T) {
		require.NoError(t, db.GormDB.Migrator().DropTable(&db.AlertHistory{}))
		code, out := summarize(mcpAdmin)
		require.Equal(t, http.StatusOK, code)
		assert.Equal(t, []interface{}{}, out["recent_alerts"])
	})
}

func covAgentTrivy(critical, high int) string {
	var vulns []string
	for i := 0; i < critical; i++ {
		vulns = append(vulns, `{"Severity":"CRITICAL"}`)
	}
	for i := 0; i < high; i++ {
		vulns = append(vulns, `{"Severity":"HIGH"}`)
	}
	return `{"Results":[{"Vulnerabilities":[` + strings.Join(vulns, ",") + `]}]}`
}

func TestCovAgentopsTriageScan(t *testing.T) {
	covAgentEnv(t)
	now := time.Now().UTC()
	scans := []db.ImageScanResult{
		{Image: "nginx:alpine", Result: covAgentTrivy(9, 0), CreatedAt: now.Add(-3 * time.Hour)},
		{Image: "nginx:alpine", Result: covAgentTrivy(1, 2), CreatedAt: now.Add(-1 * time.Hour)},
		{Image: "postgres:16", Result: covAgentTrivy(3, 0), CreatedAt: now.Add(-2 * time.Hour)},
		{Image: "ghost:1", Result: covAgentTrivy(0, 7), CreatedAt: now.Add(-30 * time.Minute)},
		{Image: "redis:7", Result: `{"Error":"scan failed"}`, CreatedAt: now},
		{Image: "bad:1", Result: "not json", CreatedAt: now},
	}
	for i := range scans {
		require.NoError(t, db.GormDB.Create(&scans[i]).Error)
	}
	cli := covAgentDocker(t)
	triage := func(h echo.HandlerFunc, user int) []aiScanTriage {
		rec := covAgentGet(t, h, "/api/ai/triage-scan", user)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out struct {
			Scans []aiScanTriage `json:"prioritized_scans"`
		}
		covPolicyDecode(t, rec, &out)
		require.NotNil(t, out.Scans, "never null")
		return out.Scans
	}
	images := func(s []aiScanTriage) []string {
		out := []string{}
		for _, x := range s {
			out = append(out, x.Image)
		}
		return out
	}

	admin := triage(handleGETAiTriageScan(cli), mcpAdmin)
	assert.Equal(t, []string{"postgres:16", "nginx:alpine", "ghost:1"}, images(admin), "critical first, then high; broken scans skipped")
	assert.Equal(t, 1, admin[1].Critical, "only the newest scan per image counts")
	assert.Equal(t, 2, admin[1].High)
	assert.WithinDuration(t, now.Add(-time.Hour), admin[1].ScannedAt, time.Second)

	for _, user := range []int{mcpDeployer, mcpObserver, mcpHealth} {
		got := triage(handleGETAiTriageScan(cli), user)
		assert.Equal(t, []string{"nginx:alpine"}, images(got), "user %d only sees images of containers they can see", user)
	}
	assert.Empty(t, triage(handleGETAiTriageScan(nil), mcpDeployer), "without Docker a restricted user sees nothing")
	down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) { return nil, fmt.Errorf("daemon down") })
	assert.Empty(t, triage(handleGETAiTriageScan(down), mcpDeployer))
	assert.Len(t, triage(handleGETAiTriageScan(nil), mcpAdmin), 3, "admins do not need Docker")

	t.Run("capped at ten, most severe first", func(t *testing.T) {
		for i := 0; i < 12; i++ {
			require.NoError(t, db.GormDB.Create(&db.ImageScanResult{Image: fmt.Sprintf("bulk-%02d:1", i), Result: covAgentTrivy(i%5, i), CreatedAt: now}).Error)
		}
		got := triage(handleGETAiTriageScan(cli), mcpAdmin)
		require.Len(t, got, 10)
		for i := 1; i < len(got); i++ {
			assert.True(t, got[i-1].Critical > got[i].Critical || (got[i-1].Critical == got[i].Critical && got[i-1].High >= got[i].High), "ordering at %d", i)
		}
	})

	rows := covAgentInteractions(t, "triage_scan")
	require.NotEmpty(t, rows)
	assert.Equal(t, "images", rows[0].Target)
	assert.Equal(t, "Top 3 scanned images", rows[0].Summary)

	t.Run("storage failure yields an empty list", func(t *testing.T) {
		require.NoError(t, db.GormDB.Migrator().DropTable(&db.ImageScanResult{}))
		assert.Empty(t, triage(handleGETAiTriageScan(cli), mcpAdmin))
	})
}

func TestCovAgentopsRecommendLimits(t *testing.T) {
	covAgentEnv(t)
	now := time.Now() // stats are stored with local-time timestamps (autoCreateTime)
	rec := func() map[string]interface{} {
		r := covAgentGet(t, handleGETAiRecommendLimits(), "/api/ai/recommend-limits", mcpObserver)
		require.Equal(t, http.StatusOK, r.Code, r.Body.String())
		return covAuditJSON(t, r)
	}
	add := func(node string, cpu float64, mem int64, age time.Duration) {
		require.NoError(t, db.GormDB.Create(&db.SystemStat{NodeID: node, CPU: cpu, Memory: mem, Timestamp: now.Add(-age)}).Error)
	}

	out := rec()
	assert.Contains(t, out["recommendation"], "No recent host statistics")
	assert.EqualValues(t, 0, out["memory_bytes"])
	assert.EqualValues(t, 0, out["cpu_percent"])

	// Stale samples and other nodes' samples are ignored.
	add("local", 99, 1, 10*time.Minute)
	add("other-node", 99, 1, time.Minute)
	assert.Contains(t, rec()["recommendation"], "No recent host statistics")

	add("local", 70, 2000, 2*time.Minute)
	add("local", 90, 4000, 1*time.Minute)
	out = rec()
	assert.Contains(t, out["recommendation"], "healthy", "an average of exactly 80% is not above the threshold")
	assert.InDelta(t, 80, out["cpu_percent"], 0.001)
	assert.EqualValues(t, 4000, out["memory_bytes"], "memory comes from the newest sample")

	add("local", 100, 8000, 30*time.Second)
	out = rec()
	assert.Contains(t, out["recommendation"], "above 80%")
	assert.InDelta(t, 86.667, out["cpu_percent"], 0.01)
	assert.EqualValues(t, 8000, out["memory_bytes"])

	rows := covAgentInteractions(t, "recommend_limits")
	require.Len(t, rows, 4)
	assert.Equal(t, "observer", rows[0].Username)
	assert.Equal(t, "host", rows[0].Target)
	assert.Contains(t, rows[3].Summary, "above 80%")

	t.Run("storage failure still answers", func(t *testing.T) {
		require.NoError(t, db.GormDB.Migrator().DropTable(&db.SystemStat{}))
		assert.Contains(t, rec()["recommendation"], "No recent host statistics")
	})
}

func TestCovAgentopsHistory(t *testing.T) {
	covAgentEnv(t)
	hist := func(user int) []AIInteraction {
		rec := covAgentGet(t, handleGETAdminAiHistory(), "/api/admin/ai/history", user)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out struct {
			History []AIInteraction `json:"history"`
		}
		covPolicyDecode(t, rec, &out)
		require.NotNil(t, out.History, "never null")
		return out.History
	}
	assert.Empty(t, hist(mcpAdmin))
	assert.Equal(t, http.StatusForbidden, covAgentGet(t, handleGETAdminAiHistory(), "/x", mcpDeployer).Code)

	// Data flow: every assist endpoint leaves a trail visible to admins only.
	covAgentPost(t, handlePOSTAiErrorSignatures(), `{"logs":"error a"}`, mcpDeployer)
	covAgentGet(t, handleGETAiRecommendLimits(), "/x", mcpObserver)
	covAgentGet(t, handleGETAiSummarizeIncident(), "/x", mcpHealth)
	trail := map[string]string{}
	for _, h := range hist(mcpAdmin) {
		trail[h.Assist] = h.Username
	}
	assert.Equal(t, map[string]string{"error_signatures": "deployer", "recommend_limits": "observer", "summarize_incident": "health"}, trail)

	// Listing is newest first and capped at 100 rows.
	require.NoError(t, db.GormDB.Exec("DELETE FROM ai_interactions").Error)
	base := time.Now().UTC().Add(-time.Hour)
	for i := 0; i < 110; i++ {
		require.NoError(t, db.GormDB.Create(&AIInteraction{Username: "bulk", Assist: "explain_crash", Target: fmt.Sprint(i), UsedLLM: i%2 == 0, CreatedAt: base.Add(time.Duration(i) * time.Second)}).Error)
	}
	got := hist(mcpAdmin)
	require.Len(t, got, 100)
	assert.Equal(t, "109", got[0].Target)
	assert.Equal(t, "10", got[99].Target)
	assert.True(t, got[1].UsedLLM == (108%2 == 0))

	t.Run("storage failure yields an empty list", func(t *testing.T) {
		require.NoError(t, db.GormDB.Migrator().DropTable(&AIInteraction{}))
		assert.Empty(t, hist(mcpAdmin))
	})
}

func TestCovAgentopsMCPTools(t *testing.T) {
	covAgentEnv(t)
	cli := covAgentDocker(t)
	s := server.NewMCPServer("t", "1")
	mountFeatureMCP(s, cli)
	explain, sigs := s.GetTool("explain_crash"), s.GetTool("list_error_signatures")
	require.NotNil(t, explain)
	require.NotNil(t, sigs)

	call := func(tool *server.ServerTool, ctx context.Context, args map[string]interface{}) *mcp.CallToolResult {
		res, err := tool.Handler(ctx, mockMCPRequestWithMap(tool.Tool.Name, args))
		require.NoError(t, err)
		return res
	}

	for _, tool := range []*server.ServerTool{explain, sigs} {
		for name, ctx := range map[string]context.Context{
			"anonymous":   context.Background(),
			"unknown":     mcpCtx(mcpUnknown),
			"deactivated": mcpCtx(mcpDeactivated),
		} {
			res := call(tool, ctx, map[string]interface{}{"container_id": "web", "logs": "error x"})
			assert.True(t, res.IsError, "%s %s", tool.Tool.Name, name)
			assert.Equal(t, "Unauthorized", resultText(res))
		}
	}

	res := call(explain, mcpCtx(mcpDeployer), map[string]interface{}{"container_id": "web", "logs": "all quiet"})
	require.False(t, res.IsError, resultText(res))
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(resultText(res)), &out))
	assert.Equal(t, true, out["oom_killed"])
	assert.Equal(t, "high", out["confidence"])

	for cid, want := range map[string]string{"db": "Security Restriction", "lighthouse": "Container not found", "nope": "Container not found", "../x": "Invalid container ID format"} {
		res = call(explain, mcpCtx(mcpDeployer), map[string]interface{}{"container_id": cid})
		assert.True(t, res.IsError, cid)
		assert.Contains(t, resultText(res), want, cid)
	}

	res = call(explain, mcpCtx(mcpDeployer), map[string]interface{}{"logs": "panic: boom"})
	require.False(t, res.IsError, "log-only analysis needs no container")
	assert.Contains(t, resultText(res), "runtime panic")

	rows := covAgentInteractions(t, "explain_crash")
	require.Len(t, rows, 2)
	assert.Equal(t, "web", rows[0].Target)

	res = call(sigs, mcpCtx(mcpObserver), map[string]interface{}{"logs": "error 1\nerror 2\nok"})
	require.False(t, res.IsError)
	var got []ErrorSignature
	require.NoError(t, json.Unmarshal([]byte(resultText(res)), &got))
	assert.Equal(t, []ErrorSignature{{Signature: "error <n>", Count: 2}}, got)
}

func covAgentResetBudgets(t *testing.T) {
	t.Helper()
	agentBudgetMu.Lock()
	prevCalls, prevDest := agentCallWindow, agentDestWindow
	agentCallWindow, agentDestWindow = map[string][]time.Time{}, map[string][]time.Time{}
	agentBudgetMu.Unlock()
	t.Cleanup(func() {
		agentBudgetMu.Lock()
		agentCallWindow, agentDestWindow = prevCalls, prevDest
		agentBudgetMu.Unlock()
	})
}

func TestCovAgentopsToolClassification(t *testing.T) {
	for name, want := range map[string]AgentToolClass{
		"stop_container":      {Name: "stop_container", Scope: "mcp:write", Destructive: true},
		"prune_system":        {Name: "prune_system", Scope: "mcp:admin", Destructive: true},
		"list_containers":     {Name: "list_containers", Scope: "mcp:read"},
		"remove_volume":       {Name: "remove_volume", Scope: "mcp:admin", Destructive: true},
		"Destroy_Cluster":     {Name: "Destroy_Cluster", Scope: "mcp:admin", Destructive: true},
		"delete_everything":   {Name: "delete_everything", Scope: "mcp:admin", Destructive: true},
		"get_something_new":   {Name: "get_something_new", Scope: "mcp:read"},
		"LIST_things":         {Name: "LIST_things", Scope: "mcp:read"},
		"inspect_widget":      {Name: "inspect_widget", Scope: "mcp:read"},
		"explain_widget":      {Name: "explain_widget", Scope: "mcp:read"},
		"deploy_stack":        {Name: "deploy_stack", Scope: "mcp:write"},
		"":                    {Name: "", Scope: "mcp:write"},
		"get_but_then_remove": {Name: "get_but_then_remove", Scope: "mcp:admin", Destructive: true},
	} {
		assert.Equal(t, want, agentopsClassifyTool(name), "tool %q", name)
	}
}

func TestCovAgentopsBudgetWindow(t *testing.T) {
	covAgentResetBudgets(t)
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	for i := 0; i < agentMaxDestructivePerMin; i++ {
		require.True(t, agentopsCheckBudget("a", true, t0.Add(time.Duration(i)*time.Second)))
	}
	assert.False(t, agentopsCheckBudget("a", true, t0.Add(10*time.Second)), "destructive budget exhausted")
	assert.True(t, agentopsCheckBudget("a", false, t0.Add(10*time.Second)), "reads are unaffected")
	assert.True(t, agentopsCheckBudget("b", true, t0.Add(10*time.Second)), "budgets are per actor")
	assert.False(t, agentopsCheckBudget("a", true, t0.Add(59*time.Second)), "still inside the window")
	assert.True(t, agentopsCheckBudget("a", true, t0.Add(61*time.Second)), "old calls age out after a minute")

	for i := 0; i < agentMaxCallsPerMin; i++ {
		require.True(t, agentopsCheckBudget("c", false, t0.Add(time.Duration(i)*time.Millisecond)))
	}
	assert.False(t, agentopsCheckBudget("c", false, t0.Add(time.Second)), "call budget exhausted")
	assert.False(t, agentopsCheckBudget("c", true, t0.Add(time.Second)))
	assert.True(t, agentopsCheckBudget("c", false, t0.Add(2*time.Minute)))
}

func TestCovAgentopsMiddlewareAndActivity(t *testing.T) {
	covAgentEnv(t)
	covAgentResetBudgets(t)

	var executed int
	text := func(s string) *mcp.CallToolResult { return mcp.NewToolResultText(s) }
	handler := agentopsToolMiddleware()(func(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		executed++
		switch req.Params.Name {
		case "boom_tool":
			return nil, fmt.Errorf("backend exploded")
		case "nil_tool":
			return nil, nil
		}
		return text("token sk-abcdefghijklmnopqrstuv and AKIA1234567890ABCDEF"), nil
	})
	req := func(name string, args map[string]interface{}) mcp.CallToolRequest {
		r := mcp.CallToolRequest{}
		r.Params.Name = name
		r.Params.Arguments = args
		return r
	}
	logs := func(tool string) []AgentInvocationLog {
		var rows []AgentInvocationLog
		require.NoError(t, db.GormDB.Where("tool_name = ?", tool).Order("id").Find(&rows).Error)
		return rows
	}
	asUser := func(name string) context.Context {
		//lint:ignore SA1029 the production code reads the claims under this untyped key
		return context.WithValue(context.Background(), "userClaims", &UserClaims{ID: 1, Username: name})
	}

	t.Run("allowed call is logged with an argument hash and the output is scrubbed", func(t *testing.T) {
		args := map[string]interface{}{"container_id": "web", "secret_arg": "hunter2"}
		res, err := handler(asUser("alice"), req("delete_container", args))
		require.NoError(t, err)
		assert.Equal(t, "token [REDACTED_API_KEY] and [REDACTED_AWS_KEY]", resultText(res))
		rows := logs("delete_container")
		require.Len(t, rows, 1)
		assert.Equal(t, "alice", rows[0].Username)
		assert.Equal(t, "mcp:admin", rows[0].Scope)
		assert.Equal(t, "allowed", rows[0].Decision)
		assert.Equal(t, "ok", rows[0].Detail)
		assert.Equal(t, agentopsHashArgs(args), rows[0].ArgsHash)
		assert.NotEqual(t, agentopsHashArgs(map[string]interface{}{"container_id": "db"}), rows[0].ArgsHash)
		assert.Len(t, rows[0].ArgsHash, 64)
		assert.NotContains(t, fmt.Sprint(rows[0]), "hunter2", "raw arguments are never stored")
	})

	t.Run("handler errors and nil results are passed through", func(t *testing.T) {
		res, err := handler(asUser("alice"), req("boom_tool", nil))
		assert.Nil(t, res)
		assert.EqualError(t, err, "backend exploded")
		rows := logs("boom_tool")
		require.Len(t, rows, 1)
		assert.Equal(t, "error", rows[0].Decision)
		assert.Equal(t, "backend exploded", rows[0].Detail)

		res, err = handler(asUser("alice"), req("nil_tool", nil))
		assert.NoError(t, err)
		assert.Nil(t, res)
		assert.Equal(t, "allowed", logs("nil_tool")[0].Decision)
	})

	t.Run("destructive budget blocks the sixth call before the tool runs", func(t *testing.T) {
		executed = 0
		for i := 0; i < agentMaxDestructivePerMin; i++ {
			res, err := handler(asUser("bob"), req("stop_container", map[string]interface{}{"i": i}))
			require.NoError(t, err)
			require.False(t, res.IsError)
		}
		res, err := handler(asUser("bob"), req("stop_container", map[string]interface{}{"i": 99}))
		require.NoError(t, err)
		assert.True(t, res.IsError)
		assert.Equal(t, "Agent rate/destructive budget exceeded", resultText(res))
		assert.Equal(t, agentMaxDestructivePerMin, executed, "the blocked call never reached the tool")
		rows := logs("stop_container")
		require.Len(t, rows, agentMaxDestructivePerMin+1)
		assert.Equal(t, "rate_limited", rows[len(rows)-1].Decision)
		assert.Equal(t, "budget exceeded", rows[len(rows)-1].Detail)

		// Other actors and non-destructive tools are not affected.
		res, _ = handler(asUser("carol"), req("stop_container", nil))
		assert.False(t, res.IsError)
		res, _ = handler(asUser("bob"), req("list_containers", nil))
		assert.False(t, res.IsError)
	})

	t.Run("anonymous callers share one budget key and long details are truncated", func(t *testing.T) {
		for i := 0; i < agentMaxCallsPerMin; i++ {
			res, err := handler(context.Background(), req("list_containers", nil))
			require.NoError(t, err)
			require.False(t, res.IsError, "call %d", i)
		}
		res, _ := handler(context.Background(), req("list_containers", nil))
		assert.True(t, res.IsError, "61st call within a minute is rate limited")
		var last AgentInvocationLog
		require.NoError(t, db.GormDB.Where("username = ?", "anonymous").Order("id DESC").First(&last).Error)
		assert.Equal(t, "rate_limited", last.Decision)

		agentopsRecordInvocation("dave", "get_x", "error", strings.Repeat("é", 400), nil)
		var long AgentInvocationLog
		require.NoError(t, db.GormDB.Where("username = ?", "dave").First(&long).Error)
		assert.Len(t, []rune(long.Detail), 256)
	})

	t.Run("activity and tool catalogue endpoints", func(t *testing.T) {
		for i := 0; i < 40; i++ {
			agentopsRecordInvocation("filler", "list_containers", "allowed", "ok", map[string]interface{}{"i": i})
		}
		rec := covAgentGet(t, handleGETAdminAgentActivity(), "/api/admin/agents/activity", mcpAdmin)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.NotContains(t, rec.Body.String(), "hunter2")
		body := covAuditJSON(t, rec)
		assert.EqualValues(t, agentMaxCallsPerMin, body["max_calls_per_min"])
		assert.EqualValues(t, agentMaxDestructivePerMin, body["max_destructive_per_min"])
		activity, _ := body["activity"].([]interface{})
		assert.Len(t, activity, 100, "listing is capped at 100 rows")
		first := activity[0].(map[string]interface{})
		assert.NotEmpty(t, first["tool_name"])
		assert.NotEmpty(t, first["args_hash"])

		rec = covAgentGet(t, handleGETAdminAgentTools(), "/api/admin/agents/tools", mcpAdmin)
		require.Equal(t, http.StatusOK, rec.Code)
		var tools struct {
			Tools []AgentToolClass `json:"tools"`
		}
		covPolicyDecode(t, rec, &tools)
		require.Len(t, tools.Tools, len(agentopsToolRegistry))
		for i := 1; i < len(tools.Tools); i++ {
			assert.Less(t, tools.Tools[i-1].Name, tools.Tools[i].Name, "sorted by name")
		}
		byName := map[string]AgentToolClass{}
		for _, tl := range tools.Tools {
			byName[tl.Name] = tl
		}
		assert.Equal(t, AgentToolClass{Name: "prune_system", Scope: "mcp:admin", Destructive: true}, byName["prune_system"])
		assert.Equal(t, AgentToolClass{Name: "list_containers", Scope: "mcp:read"}, byName["list_containers"])

		for _, user := range []int{mcpDeployer, mcpObserver} {
			assert.Equal(t, http.StatusForbidden, covAgentGet(t, handleGETAdminAgentActivity(), "/x", user).Code)
			assert.Equal(t, http.StatusForbidden, covAgentGet(t, handleGETAdminAgentTools(), "/x", user).Code)
		}
	})

	t.Run("empty activity is an empty array", func(t *testing.T) {
		require.NoError(t, db.GormDB.Exec("DELETE FROM agent_invocation_logs").Error)
		rec := covAgentGet(t, handleGETAdminAgentActivity(), "/x", mcpAdmin)
		var out struct {
			Activity json.RawMessage `json:"activity"`
		}
		covPolicyDecode(t, rec, &out)
		assert.JSONEq(t, `[]`, string(out.Activity))

		require.NoError(t, db.GormDB.Migrator().DropTable(&AgentInvocationLog{}))
		rec = covAgentGet(t, handleGETAdminAgentActivity(), "/x", mcpAdmin)
		assert.Equal(t, http.StatusOK, rec.Code, "a failing read degrades to an empty list")
		agentopsRecordInvocation("x", "y", "allowed", "ok", nil) // must not panic without the table
	})
}
