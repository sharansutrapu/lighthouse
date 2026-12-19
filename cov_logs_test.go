package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func covLogsFrames(lines ...string) string {
	var b bytes.Buffer
	for _, l := range lines {
		b.Write(dockerLogFrame(1, l+"\n"))
	}
	return b.String()
}

var covLogsWebLines = []string{
	"2026-01-01T00:00:01.000000000Z INFO server started",
	"2026-01-01T00:00:02.000000000Z ERROR database timeout",
	"2026-01-01T00:00:03.000000000Z WARN slow query",
	"2026-01-01T00:00:04.000000000Z error: connection reset",
	"2026-01-01T00:00:05.000000000Z INFO done",
}

// covLogsDocker serves three containers (web in compose project "shop", db in
// "data", and the platform container) with multiplexed (non-TTY) logs.
func covLogsDocker() *covPlatDocker {
	inspect := func(id, name, image string) covPlatRoute {
		return covPlatRoute{http.MethodGet, "/containers/" + id + "/json", 200,
			fmt.Sprintf(`{"Id":%q,"Name":"/%s","State":{"Running":true},"Config":{"Image":%q,"Tty":false}}`, id, name, image)}
	}
	return &covPlatDocker{routes: []covPlatRoute{
		{http.MethodGet, "/containers/json", 200, `[
			{"Id":"web-id","Names":["/web"],"Image":"nginx:alpine","State":"running","Labels":{"com.docker.compose.project":"shop","tier":"front"}},
			{"Id":"db-id","Names":["/db"],"Image":"postgres:16","State":"running","Labels":{"lighthouse.project":"data","tier":"back"}},
			{"Id":"lh-id","Names":["/lighthouse"],"Image":"lighthouse:latest","State":"running"}]`},
		inspect("web-id", "web", "nginx:alpine"),
		inspect("db-id", "db", "postgres:16"),
		inspect("lh-id", "lighthouse", "lighthouse:latest"),
		{http.MethodGet, "/containers/web-id/logs", 200, covLogsFrames(covLogsWebLines...)},
		{http.MethodGet, "/containers/db-id/logs", 200, covLogsFrames("2026-01-01T00:00:01.000000000Z ERROR disk full", "2026-01-01T00:00:02.000000000Z INFO ok")},
		{http.MethodGet, "/containers/lh-id/logs", 200, covLogsFrames("2026-01-01T00:00:01.000000000Z INFO self")},
	}}
}

func covLogsMatches(t *testing.T, body map[string]interface{}) []map[string]interface{} {
	t.Helper()
	var out []map[string]interface{}
	for _, m := range body["matches"].([]interface{}) {
		out = append(out, m.(map[string]interface{}))
	}
	return out
}

func TestCovLogsSearch_Container(t *testing.T) {
	env := covPlatNewEnv(t, covLogsDocker().client(t))
	search := func(who, id, query string) (int, map[string]interface{}) {
		rec := env.do(who, "GET", "/api/containers/"+id+"/logs/search"+query, "")
		var body map[string]interface{}
		if rec.Code == http.StatusOK || strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
			body = covPlatJSON(t, rec)
		}
		return rec.Code, body
	}

	t.Run("positive: shape, case-insensitive match, scan counters", func(t *testing.T) {
		code, body := search("admin", "web-id", "?q=error")
		require.Equal(t, http.StatusOK, code)
		assert.Equal(t, "web-id", body["container_id"])
		assert.Equal(t, "web", body["container_name"])
		assert.Equal(t, "error", body["query"])
		assert.EqualValues(t, 2, body["total_matches"])
		assert.EqualValues(t, 5, body["scanned_lines"])
		assert.Equal(t, false, body["truncated"])
		matches := covLogsMatches(t, body)
		require.Len(t, matches, 2)
		assert.EqualValues(t, 2, matches[0]["line"])
		assert.Equal(t, "error", matches[0]["level"])
		assert.Equal(t, "2026-01-01T00:00:02.000000000Z", matches[0]["timestamp"])
		assert.Contains(t, matches[0]["text"], "database timeout")
		assert.EqualValues(t, 4, matches[1]["line"])
	})

	t.Run("positive: no match returns an empty array, not null", func(t *testing.T) {
		code, body := search("admin", "web-id", "?q=zzz-not-there")
		require.Equal(t, http.StatusOK, code)
		assert.NotNil(t, body["matches"])
		assert.Empty(t, body["matches"])
		assert.EqualValues(t, 0, body["total_matches"])
	})

	for _, tc := range []struct {
		name, query string
		wantLines   []float64
	}{
		{"case sensitive", "?q=error&case=1", []float64{4}},
		{"case sensitive truthy words", "?q=ERROR&case=true", []float64{2}},
		{"level filter", "?q=o&level=warn", []float64{3}},
		{"level aliases normalise", "?q=a&level=WARNING", []float64{3}},
		{"unknown level means no level filter", "?q=timeout&level=bogus", []float64{2}},
		{"regex", "?q=timeout%7Creset&regex=yes", []float64{2, 4}},
		{"literal metacharacters without regex", "?q=error:", []float64{4}},
		{"whole word", "?q=slow&word=on", []float64{3}},
		{"whole word excludes substrings", "?q=erro&word=1", nil},
		{"since keeps later lines", "?q=error&since=2026-01-01T00:00:03Z", []float64{4}},
		{"until keeps earlier lines", "?q=error&until=2026-01-01T00:00:03Z", []float64{2}},
		{"since and until window", "?q=server&since=2026-01-01T00:00:01Z&until=2026-01-01T00:00:01Z", []float64{1}},
		{"limit caps matches", "?q=error&limit=1", []float64{2}},
		{"non numeric limit falls back to default", "?q=error&limit=abc", []float64{2, 4}},
		{"zero limit falls back to default", "?q=error&limit=0", []float64{2, 4}},
		{"huge limit is clamped but works", "?q=error&limit=999999", []float64{2, 4}},
	} {
		t.Run("filter: "+tc.name, func(t *testing.T) {
			code, body := search("admin", "web-id", tc.query)
			require.Equal(t, http.StatusOK, code, body)
			var got []float64
			for _, m := range covLogsMatches(t, body) {
				got = append(got, m["line"].(float64))
			}
			assert.Equal(t, tc.wantLines, got)
		})
	}

	t.Run("limit marks the result truncated", func(t *testing.T) {
		_, body := search("admin", "web-id", "?q=error&limit=1")
		assert.Equal(t, true, body["truncated"])
		assert.EqualValues(t, 1, body["total_matches"])
	})

	t.Run("context lines before and after, clamped to 10", func(t *testing.T) {
		_, body := search("admin", "web-id", "?q=timeout&context=1")
		m := covLogsMatches(t, body)[0]
		assert.Len(t, m["before"], 1)
		assert.Len(t, m["after"], 1)
		assert.Contains(t, m["before"].([]interface{})[0], "server started")
		assert.Contains(t, m["after"].([]interface{})[0], "slow query")

		_, body = search("admin", "web-id", "?q=timeout&context=500")
		m = covLogsMatches(t, body)[0]
		assert.Len(t, m["before"], 1, "only one line exists before the match")
		assert.Len(t, m["after"], 3)

		_, body = search("admin", "web-id", "?q=timeout&context=-3")
		assert.NotContains(t, covLogsMatches(t, body)[0], "before", "a negative context is ignored")
	})

	for _, tc := range []struct {
		name, who, id, query string
		want                 int
		errContains          string
	}{
		{"unauthenticated", "", "web-id", "?q=x", http.StatusUnauthorized, ""},
		{"deactivated", "ghost", "web-id", "?q=x", http.StatusForbidden, "deactivated"},
		{"missing query", "admin", "web-id", "", http.StatusBadRequest, "'q' is required"},
		{"query too long", "admin", "web-id", "?q=" + strings.Repeat("a", 513), http.StatusBadRequest, "maximum length"},
		{"invalid regex", "admin", "web-id", "?q=%28unclosed&regex=1", http.StatusBadRequest, "invalid regex"},
		{"invalid since", "admin", "web-id", "?q=x&since=yesterday", http.StatusBadRequest, "'since'"},
		{"invalid until", "admin", "web-id", "?q=x&until=tomorrow", http.StatusBadRequest, "'until'"},
		{"since after until", "admin", "web-id", "?q=x&since=2026-02-01T00:00:00Z&until=2026-01-01T00:00:00Z", http.StatusBadRequest, "must not be after"},
		{"malformed container id", "admin", "bad%20id", "?q=x", http.StatusBadRequest, "Invalid container ID"},
		{"path-like container id", "admin", "..%2F..%2Fetc", "?q=x", http.StatusBadRequest, "Invalid container ID"},
		{"unknown container", "admin", "ghost-id", "?q=x", http.StatusNotFound, "Container not found"},
		{"container outside the user's patterns", "plain", "db-id", "?q=x", http.StatusForbidden, "not authorized"},
		{"platform container is hidden from non-admins", "plain", "lh-id", "?q=x", http.StatusNotFound, "Container not found"},
		{"platform container is hidden from system-health users", "health", "lh-id", "?q=x", http.StatusNotFound, "Container not found"},
	} {
		t.Run("negative: "+tc.name, func(t *testing.T) {
			rec := env.do(tc.who, "GET", "/api/containers/"+tc.id+"/logs/search"+tc.query, "")
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.errContains)
		})
	}

	t.Run("a visible container works for a restricted user, an admin may search the platform container", func(t *testing.T) {
		code, body := search("plain", "web-id", "?q=error")
		require.Equal(t, http.StatusOK, code)
		assert.EqualValues(t, 2, body["total_matches"])
		code, body = search("admin", "lh-id", "?q=self")
		require.Equal(t, http.StatusOK, code)
		assert.EqualValues(t, 1, body["total_matches"])
	})

	t.Run("operator-excluded containers are hidden from non-admins only", func(t *testing.T) {
		orig := excludedContainerNames
		defer func() { excludedContainerNames = orig }()
		excludedContainerNames = []string{"web"}
		assert.Equal(t, http.StatusNotFound, env.do("health", "GET", "/api/containers/web-id/logs/search?q=error", "").Code)
		assert.Equal(t, http.StatusOK, env.do("admin", "GET", "/api/containers/web-id/logs/search?q=error", "").Code)
	})
}

func TestCovLogsSearch_DockerFailures(t *testing.T) {
	docker := covLogsDocker()
	// The log read fails, but the container resolves.
	for i, r := range docker.routes {
		if strings.HasSuffix(r.suffix, "/web-id/logs") {
			docker.routes[i].status = 500
			docker.routes[i].body = `{"message":"boom"}`
		}
	}
	env := covPlatNewEnv(t, docker.client(t))
	rec := env.do("admin", "GET", "/api/containers/web-id/logs/search?q=x", "")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "Failed to search container logs")

	nilEnv := covPlatNewEnv(t, nil)
	assert.Equal(t, http.StatusServiceUnavailable, nilEnv.do("admin", "GET", "/api/containers/web-id/logs/search?q=x", "").Code)
}

func TestCovLogsSearch_Cross(t *testing.T) {
	env := covPlatNewEnv(t, covLogsDocker().client(t))
	post := func(who, body string) (int, map[string]interface{}) {
		rec := env.do(who, "POST", "/api/logs/search", body)
		var out map[string]interface{}
		if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
			out = covPlatJSON(t, rec)
		}
		return rec.Code, out
	}
	names := func(body map[string]interface{}) []string {
		var out []string
		for _, r := range body["results"].([]interface{}) {
			out = append(out, r.(map[string]interface{})["container_name"].(string))
		}
		return out
	}

	t.Run("positive: all visible containers, sorted by name", func(t *testing.T) {
		code, body := post("admin", `{"q":"error"}`)
		require.Equal(t, http.StatusOK, code)
		assert.Equal(t, "error", body["query"])
		assert.Equal(t, []string{"db", "web"}, names(body), "the platform container has no match and is omitted")
		assert.Empty(t, body["unsearched"])
		assert.Equal(t, false, body["truncated"])
		web := body["results"].([]interface{})[1].(map[string]interface{})
		assert.Equal(t, "web-id", web["container_id"])
		assert.Len(t, web["matches"], 2)
	})

	t.Run("positive: a restricted user searches only what they can see", func(t *testing.T) {
		code, body := post("plain", `{"q":"error"}`)
		require.Equal(t, http.StatusOK, code)
		assert.Equal(t, []string{"web"}, names(body))
		code, body = post("health", `{"q":"self"}`)
		require.Equal(t, http.StatusOK, code)
		assert.Empty(t, body["results"], "non-admins never reach the platform container")
	})

	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"by container name", `{"q":"error","containers":["web"]}`, []string{"web"}},
		{"by container id", `{"q":"error","containers":["db-id"]}`, []string{"db"}},
		{"blank container entries are ignored", `{"q":"error","containers":["  ","db"]}`, []string{"db"}},
		{"unknown container matches nothing", `{"q":"error","containers":["nope"]}`, nil},
		{"compose project", `{"q":"error","project":"SHOP"}`, []string{"web"}},
		{"lighthouse.project label", `{"q":"error","project":"data"}`, []string{"db"}},
		{"unknown project", `{"q":"error","project":"zzz"}`, nil},
		{"label key=value", `{"q":"error","label":"tier=back"}`, []string{"db"}},
		{"label key only", `{"q":"error","label":"tier"}`, []string{"db", "web"}},
		{"label mismatch", `{"q":"error","label":"tier=middle"}`, nil},
		{"label missing", `{"q":"error","label":"nope"}`, nil},
		{"level", `{"q":"o","level":"warn"}`, []string{"web"}},
		{"regex and case", `{"q":"ERROR .*(timeout|full)","regex":true,"case":true}`, []string{"db", "web"}},
		{"whole word", `{"q":"disk","word":true}`, []string{"db"}},
		{"since", `{"q":"error","since":"2026-01-01T00:00:03Z"}`, []string{"web"}},
		{"until", `{"q":"error","until":"2026-01-01T00:00:00.5Z"}`, nil},
		{"negative context and limit are normalised", `{"q":"error","context":-1,"limit":-5}`, []string{"db", "web"}},
		{"huge context and limit are clamped", `{"q":"error","context":99,"limit":99999}`, []string{"db", "web"}},
	} {
		t.Run("filter: "+tc.name, func(t *testing.T) {
			code, body := post("admin", tc.body)
			require.Equal(t, http.StatusOK, code, body)
			assert.Equal(t, tc.want, names(body))
		})
	}

	t.Run("per-container limit marks the container truncated", func(t *testing.T) {
		_, body := post("admin", `{"q":"error","limit":1,"containers":["web"]}`)
		res := body["results"].([]interface{})[0].(map[string]interface{})
		assert.Len(t, res["matches"], 1)
		assert.Equal(t, true, res["truncated"])
	})

	for _, tc := range []struct {
		name, who, body string
		want            int
		errContains     string
	}{
		{"unauthenticated", "", `{"q":"x"}`, http.StatusUnauthorized, ""},
		{"deactivated", "ghost", `{"q":"x"}`, http.StatusForbidden, "deactivated"},
		{"malformed JSON", "admin", `{"q":`, http.StatusBadRequest, "Invalid request body"},
		{"unknown field", "admin", `{"q":"x","bogus":1}`, http.StatusBadRequest, "Invalid request body"},
		{"wrong type", "admin", `{"q":5}`, http.StatusBadRequest, "Invalid request body"},
		{"trailing data", "admin", `{"q":"x"}{"q":"y"}`, http.StatusBadRequest, "Invalid request body"},
		{"empty body", "admin", ``, http.StatusBadRequest, ""},
		{"missing query", "admin", `{}`, http.StatusBadRequest, "'q' is required"},
		{"query too long", "admin", `{"q":"` + strings.Repeat("a", 513) + `"}`, http.StatusBadRequest, "maximum length"},
		{"invalid regex", "admin", `{"q":"(","regex":true}`, http.StatusBadRequest, "invalid regex"},
		{"invalid since", "admin", `{"q":"x","since":"nope"}`, http.StatusBadRequest, "'since'"},
		{"invalid until", "admin", `{"q":"x","until":"nope"}`, http.StatusBadRequest, "'until'"},
		{"since after until", "admin", `{"q":"x","since":"2026-03-01T00:00:00Z","until":"2026-01-01T00:00:00Z"}`, http.StatusBadRequest, "must not be after"},
		{"oversized body", "admin", `{"q":"x","label":"` + strings.Repeat("l", 70<<10) + `"}`, http.StatusRequestEntityTooLarge, "too large"},
	} {
		t.Run("negative: "+tc.name, func(t *testing.T) {
			rec := env.do(tc.who, "POST", "/api/logs/search", tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.errContains)
		})
	}
}

func TestCovLogsSearch_CrossPartialFailuresAndLimits(t *testing.T) {
	docker := covLogsDocker()
	// db: inspect works but the log read fails; extra: can not be inspected at all.
	for i, r := range docker.routes {
		if strings.HasSuffix(r.suffix, "/db-id/logs") {
			docker.routes[i].status = 500
		}
		if r.suffix == "/containers/json" {
			docker.routes[i].body = strings.Replace(r.body, `{"Id":"lh-id"`, `{"Id":"extra-id","Names":["/extra"],"Image":"busybox","State":"running"},{"Id":"lh-id"`, 1)
		}
	}
	env := covPlatNewEnv(t, docker.client(t))
	rec := env.do("admin", "POST", "/api/logs/search", `{"q":"error"}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	body := covPlatJSON(t, rec)
	require.Len(t, body["results"], 1)
	reasons := map[string]string{}
	for _, u := range body["unsearched"].([]interface{}) {
		m := u.(map[string]interface{})
		reasons[m["container_name"].(string)] = m["reason"].(string)
	}
	assert.Equal(t, map[string]string{"db": "log read failed", "extra": "container inspect failed"}, reasons)

	t.Run("more than 25 containers are cut off and flagged", func(t *testing.T) {
		var items []string
		for i := 0; i < 30; i++ {
			items = append(items, fmt.Sprintf(`{"Id":"c%02d","Names":["/c%02d"],"Image":"img","State":"running"}`, i, i))
		}
		many := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/containers/json", 200, "[" + strings.Join(items, ",") + "]"}}}
		env := covPlatNewEnv(t, many.client(t))
		rec := env.do("admin", "POST", "/api/logs/search", `{"q":"x"}`)
		require.Equal(t, http.StatusOK, rec.Code)
		body := covPlatJSON(t, rec)
		assert.Equal(t, true, body["truncated"])
		assert.Len(t, body["unsearched"], 25)
	})

	t.Run("docker unavailable", func(t *testing.T) {
		down := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/containers/json", 500, `{"message":"down"}`}}}
		env := covPlatNewEnv(t, down.client(t))
		rec := env.do("admin", "POST", "/api/logs/search", `{"q":"x"}`)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Contains(t, rec.Body.String(), "Docker unavailable")
		nilEnv := covPlatNewEnv(t, nil)
		assert.Equal(t, http.StatusServiceUnavailable, nilEnv.do("admin", "POST", "/api/logs/search", `{"q":"x"}`).Code)
	})
}

func covLogsID(t *testing.T, body map[string]interface{}) string {
	t.Helper()
	return fmt.Sprintf("%d", int64(body["id"].(float64)))
}

func TestCovLogsViews_CreateAndValidation(t *testing.T) {
	env := covPlatNewEnv(t, covLogsDocker().client(t))

	t.Run("positive: normalised, persisted, returned with URLs, audited", func(t *testing.T) {
		rec := env.do("plain", "POST", "/api/logs/views",
			`{"name":"  Errors  ","containers":[" web ","web","","db"],"query":"time out","regex":false,"case_sensitive":true,"whole_word":true,"level":"WARNING","shared":true}`)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		id := covLogsID(t, body)
		assert.Equal(t, "Errors", body["name"])
		assert.Equal(t, []interface{}{"web", "db"}, body["containers"], "trimmed, de-duplicated, blanks dropped")
		assert.Equal(t, "warn", body["level"])
		assert.Equal(t, true, body["shared"])
		assert.EqualValues(t, env.users["plain"].ID, body["owner_user_id"], "the owner is the caller, never the body")
		assert.Equal(t, "/logs?view="+id, body["url"])
		q, err := url.ParseQuery(strings.TrimPrefix(body["inline_url"].(string), "/logs?"))
		require.NoError(t, err)
		assert.Equal(t, "web,db", q.Get("c"))
		assert.Equal(t, "time out", q.Get("q"))
		assert.Equal(t, "1", q.Get("case"))
		assert.Equal(t, "1", q.Get("word"))
		assert.Equal(t, "warn", q.Get("level"))
		assert.Empty(t, q.Get("regex"))

		var row LogView
		require.NoError(t, db.GormDB.First(&row, id).Error)
		assert.Equal(t, `["web","db"]`, row.ContainersJSON)
		assert.True(t, row.CaseSensitive)

		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "LOG_VIEW_CREATE").First(&audit).Error)
		assert.Equal(t, id, audit.Resource)
		assert.Equal(t, "Created log view Errors", audit.Message)
	})

	t.Run("positive: minimal view has the bare /logs URL and an empty container list", func(t *testing.T) {
		rec := env.do("admin", "POST", "/api/logs/views", `{"name":"all"}`)
		require.Equal(t, http.StatusCreated, rec.Code)
		body := covPlatJSON(t, rec)
		assert.Equal(t, "/logs", body["inline_url"])
		assert.Equal(t, []interface{}{}, body["containers"])
		assert.Equal(t, "", body["level"])
	})

	t.Run("boundaries: 120-character name and 512-character query are accepted", func(t *testing.T) {
		rec := env.do("admin", "POST", "/api/logs/views", `{"name":"`+strings.Repeat("n", 120)+`","query":"`+strings.Repeat("q", 512)+`"}`)
		assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var many []string
		for i := 0; i < 25; i++ {
			many = append(many, fmt.Sprintf(`"c%d"`, i))
		}
		rec = env.do("admin", "POST", "/api/logs/views", `{"name":"max","containers":[`+strings.Join(many, ",")+`]}`)
		assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		rec = env.do("admin", "POST", "/api/logs/views", `{"name":"id","containers":["`+strings.Repeat("c", 128)+`"]}`)
		assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	})

	var tooMany []string
	for i := 0; i < 26; i++ {
		tooMany = append(tooMany, fmt.Sprintf(`"c%d"`, i))
	}
	for _, tc := range []struct {
		name, who, body string
		want            int
		errContains     string
	}{
		{"unauthenticated", "", `{"name":"x"}`, http.StatusUnauthorized, ""},
		{"deactivated", "ghost", `{"name":"x"}`, http.StatusForbidden, "deactivated"},
		{"malformed JSON", "admin", `{"name":`, http.StatusBadRequest, "Invalid request body"},
		{"unknown field (cannot set the owner)", "admin", `{"name":"x","owner_user_id":1}`, http.StatusBadRequest, "Invalid request body"},
		{"wrong type", "admin", `{"name":"x","containers":"web"}`, http.StatusBadRequest, "Invalid request body"},
		{"trailing garbage", "admin", `{"name":"x"} extra`, http.StatusBadRequest, "Invalid request body"},
		{"oversized body", "admin", `{"name":"x","query":"` + strings.Repeat("q", 33<<10) + `"}`, http.StatusRequestEntityTooLarge, "too large"},
		{"missing name", "admin", `{}`, http.StatusBadRequest, "View name"},
		{"blank name", "admin", `{"name":"   "}`, http.StatusBadRequest, "View name"},
		{"name too long", "admin", `{"name":"` + strings.Repeat("n", 121) + `"}`, http.StatusBadRequest, "View name"},
		{"query too long", "admin", `{"name":"x","query":"` + strings.Repeat("q", 513) + `"}`, http.StatusBadRequest, "Query exceeds"},
		{"invalid regex", "admin", `{"name":"x","query":"(","regex":true}`, http.StatusBadRequest, "invalid regex"},
		{"too many containers", "admin", `{"name":"x","containers":[` + strings.Join(tooMany, ",") + `]}`, http.StatusBadRequest, "at most 25"},
		{"container identifier too long", "admin", `{"name":"x","containers":["` + strings.Repeat("c", 129) + `"]}`, http.StatusBadRequest, "too long"},
	} {
		t.Run("negative: "+tc.name, func(t *testing.T) {
			var before int64
			db.GormDB.Model(&LogView{}).Count(&before)
			rec := env.do(tc.who, "POST", "/api/logs/views", tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.errContains)
			var after int64
			db.GormDB.Model(&LogView{}).Count(&after)
			assert.Equal(t, before, after)
		})
	}

	t.Run("an invalid regex is accepted when regex mode is off", func(t *testing.T) {
		assert.Equal(t, http.StatusCreated, env.do("admin", "POST", "/api/logs/views", `{"name":"lit","query":"(","regex":false}`).Code)
	})
}

func TestCovLogsViews_VisibilityGetAndList(t *testing.T) {
	docker := covLogsDocker()
	env := covPlatNewEnv(t, docker.client(t))
	create := func(who, body string) string {
		rec := env.do(who, "POST", "/api/logs/views", body)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		return covLogsID(t, covPlatJSON(t, rec))
	}
	adminPrivate := create("admin", `{"name":"admin-private","containers":["web"]}`)
	adminSharedWeb := create("admin", `{"name":"admin-shared-web","containers":["web"],"shared":true}`)
	adminSharedDB := create("admin", `{"name":"admin-shared-db","containers":["db"],"shared":true}`)
	adminSharedMixed := create("admin", `{"name":"admin-shared-mixed","containers":["web","db"],"shared":true}`)
	adminSharedAll := create("admin", `{"name":"admin-shared-all","shared":true}`)
	plainOwn := create("plain", `{"name":"plain-own","containers":["db"]}`)

	listNames := func(who string) []string {
		rec := env.do(who, "GET", "/api/logs/views", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out []string
		for _, v := range identityList(t, rec.Body.String()) {
			out = append(out, v["name"].(string))
		}
		return out
	}

	assert.ElementsMatch(t, []string{"admin-private", "admin-shared-web", "admin-shared-db", "admin-shared-mixed", "admin-shared-all"}, listNames("admin"),
		"the admin sees their own views, but not another user's private view")
	assert.ElementsMatch(t, []string{"plain-own", "admin-shared-web", "admin-shared-all"}, listNames("plain"),
		"shared views are listed only when every container in them is visible to the caller")
	assert.ElementsMatch(t, []string{"admin-shared-web", "admin-shared-db", "admin-shared-mixed", "admin-shared-all"}, listNames("health"))
	assert.ElementsMatch(t, []string{"admin-shared-web", "admin-shared-db", "admin-shared-mixed", "admin-shared-all"}, listNames("deleter"))

	get := func(who, id string) int { return env.do(who, "GET", "/api/logs/views/"+id, "").Code }
	assert.Equal(t, http.StatusOK, get("admin", adminPrivate))
	assert.Equal(t, http.StatusNotFound, get("plain", adminPrivate), "another user's private view looks nonexistent")
	assert.Equal(t, http.StatusNotFound, get("admin", plainOwn), "views are personal even to admins")
	assert.Equal(t, http.StatusOK, get("plain", adminSharedWeb))
	assert.Equal(t, http.StatusNotFound, get("plain", adminSharedDB), "a shared view over a hidden container is not disclosed")
	assert.Equal(t, http.StatusNotFound, get("plain", adminSharedMixed))
	assert.Equal(t, http.StatusOK, get("plain", adminSharedAll))
	assert.Equal(t, http.StatusOK, get("health", adminSharedMixed))

	rec := env.do("plain", "GET", "/api/logs/views/"+adminSharedWeb, "")
	body := covPlatJSON(t, rec)
	assert.Equal(t, "admin-shared-web", body["name"])
	assert.EqualValues(t, env.users["admin"].ID, body["owner_user_id"])

	for _, tc := range []struct {
		who, id string
		want    int
	}{{"", "1", 401}, {"ghost", "1", 403}, {"admin", "abc", 400}, {"admin", "0", 400}, {"admin", "-1", 400}, {"admin", "99999", 404}} {
		assert.Equal(t, tc.want, get(tc.who, tc.id), tc.who+" "+tc.id)
	}

	t.Run("corrupt stored container list", func(t *testing.T) {
		bad := LogView{OwnerUserID: env.users["admin"].ID, Name: "corrupt", ContainersJSON: `not json`, Shared: true}
		require.NoError(t, db.GormDB.Create(&bad).Error)
		assert.Contains(t, listNames("admin"), "corrupt", "the owner still sees it, with an empty container list")
		assert.NotContains(t, listNames("plain"), "corrupt", "others never see a view whose scope can not be determined")
		assert.Equal(t, http.StatusNotFound, get("plain", fmt.Sprint(bad.ID)))
		rec := env.do("admin", "GET", fmt.Sprintf("/api/logs/views/%d", bad.ID), "")
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, []interface{}{}, covPlatJSON(t, rec)["containers"])
	})
}

func TestCovLogsViews_DockerUnavailableFailsClosed(t *testing.T) {
	down := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/containers/json", 500, `{}`}}}
	env := covPlatNewEnv(t, down.client(t))
	require.NoError(t, db.GormDB.Create(&LogView{OwnerUserID: env.users["admin"].ID, Name: "shared-web", ContainersJSON: `["web"]`, Shared: true}).Error)
	require.NoError(t, db.GormDB.Create(&LogView{OwnerUserID: env.users["admin"].ID, Name: "shared-any", ContainersJSON: `[]`, Shared: true}).Error)
	require.NoError(t, db.GormDB.Create(&LogView{OwnerUserID: env.users["plain"].ID, Name: "mine", ContainersJSON: `["web"]`}).Error)
	rec := env.do("plain", "GET", "/api/logs/views", "")
	require.Equal(t, http.StatusOK, rec.Code)
	var names []string
	for _, v := range identityList(t, rec.Body.String()) {
		names = append(names, v["name"].(string))
	}
	assert.ElementsMatch(t, []string{"mine", "shared-any"}, names, "own views still list; shared views over containers that can not be verified are hidden")
}

func TestCovLogsViews_UpdateAndDelete(t *testing.T) {
	env := covPlatNewEnv(t, covLogsDocker().client(t))
	create := func(who, body string) string {
		rec := env.do(who, "POST", "/api/logs/views", body)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		return covLogsID(t, covPlatJSON(t, rec))
	}
	mine := create("plain", `{"name":"mine","containers":["web"],"query":"old","level":"info"}`)
	shared := create("plain", `{"name":"shared","shared":true}`)
	reload := func(id string) LogView {
		var v LogView
		require.NoError(t, db.GormDB.First(&v, id).Error)
		return v
	}

	t.Run("owner update replaces every field and is visible on the next GET", func(t *testing.T) {
		rec := env.do("plain", "PUT", "/api/logs/views/"+mine,
			`{"name":" renamed ","containers":["db","db"," web"],"query":"(a|b)","regex":true,"case_sensitive":true,"whole_word":true,"level":"error","shared":true}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, "renamed", body["name"])
		assert.Equal(t, []interface{}{"db", "web"}, body["containers"])
		assert.Equal(t, true, body["regex"])
		assert.Equal(t, "error", body["level"])

		v := reload(mine)
		assert.Equal(t, "renamed", v.Name)
		assert.Equal(t, "(a|b)", v.Query)
		assert.True(t, v.Shared && v.Regex && v.CaseSensitive && v.WholeWord)
		assert.EqualValues(t, env.users["plain"].ID, v.OwnerUserID)

		got := covPlatJSON(t, env.do("plain", "GET", "/api/logs/views/"+mine, ""))
		assert.Equal(t, "renamed", got["name"])
		assert.Equal(t, int64(1), covPlatAuditCount(t, "LOG_VIEW_UPDATE"))
	})

	t.Run("a full replace clears fields that are omitted", func(t *testing.T) {
		require.Equal(t, http.StatusOK, env.do("plain", "PUT", "/api/logs/views/"+mine, `{"name":"bare"}`).Code)
		v := reload(mine)
		assert.Empty(t, v.Query)
		assert.False(t, v.Shared)
		assert.Equal(t, "[]", v.ContainersJSON)
	})

	t.Run("an administrator may edit and delete another user's view", func(t *testing.T) {
		rec := env.do("admin", "PUT", "/api/logs/views/"+shared, `{"name":"admin-edit","shared":true}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		v := reload(shared)
		assert.Equal(t, "admin-edit", v.Name)
		assert.EqualValues(t, env.users["plain"].ID, v.OwnerUserID, "editing does not transfer ownership")
	})

	t.Run("non-owners are refused even for shared views", func(t *testing.T) {
		before := reload(shared)
		for _, who := range []string{"health", "deleter"} {
			rec := env.do(who, "PUT", "/api/logs/views/"+shared, `{"name":"hijack"}`)
			assert.Equal(t, http.StatusForbidden, rec.Code, who)
			assert.Contains(t, rec.Body.String(), "owner or an admin")
			rec = env.do(who, "DELETE", "/api/logs/views/"+shared, "")
			assert.Equal(t, http.StatusForbidden, rec.Code, who)
		}
		assert.Equal(t, before.Name, reload(shared).Name)
	})

	var tooMany []string
	for i := 0; i < 26; i++ {
		tooMany = append(tooMany, fmt.Sprintf(`"c%d"`, i))
	}
	for _, tc := range []struct {
		name, who, id, body string
		want                int
		errContains         string
	}{
		{"unauthenticated", "", mine, `{"name":"x"}`, http.StatusUnauthorized, ""},
		{"deactivated", "ghost", mine, `{"name":"x"}`, http.StatusForbidden, "deactivated"},
		{"bad id", "plain", "abc", `{"name":"x"}`, http.StatusBadRequest, "Invalid view ID"},
		{"zero id", "plain", "0", `{"name":"x"}`, http.StatusBadRequest, "Invalid view ID"},
		{"unknown id", "plain", "98765", `{"name":"x"}`, http.StatusNotFound, "not found"},
		{"malformed JSON", "plain", mine, `{`, http.StatusBadRequest, "Invalid request body"},
		{"unknown field", "plain", mine, `{"name":"x","id":5}`, http.StatusBadRequest, "Invalid request body"},
		{"oversized", "plain", mine, `{"name":"x","query":"` + strings.Repeat("q", 33<<10) + `"}`, http.StatusRequestEntityTooLarge, "too large"},
		{"missing name", "plain", mine, `{}`, http.StatusBadRequest, "View name"},
		{"name too long", "plain", mine, `{"name":"` + strings.Repeat("n", 121) + `"}`, http.StatusBadRequest, "View name"},
		{"query too long", "plain", mine, `{"name":"x","query":"` + strings.Repeat("q", 513) + `"}`, http.StatusBadRequest, "Query exceeds"},
		{"invalid regex", "plain", mine, `{"name":"x","query":"[","regex":true}`, http.StatusBadRequest, "invalid regex"},
		{"too many containers", "plain", mine, `{"name":"x","containers":[` + strings.Join(tooMany, ",") + `]}`, http.StatusBadRequest, "at most 25"},
		{"container identifier too long", "plain", mine, `{"name":"x","containers":["` + strings.Repeat("c", 129) + `"]}`, http.StatusBadRequest, "too long"},
	} {
		t.Run("negative put: "+tc.name, func(t *testing.T) {
			before := reload(mine)
			rec := env.do(tc.who, "PUT", "/api/logs/views/"+tc.id, tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.errContains)
			assert.Equal(t, before.Name, reload(mine).Name)
		})
	}

	t.Run("delete", func(t *testing.T) {
		for _, tc := range []struct {
			who, id string
			want    int
		}{{"", mine, 401}, {"ghost", mine, 403}, {"plain", "abc", 400}, {"plain", "98765", 404}} {
			assert.Equal(t, tc.want, env.do(tc.who, "DELETE", "/api/logs/views/"+tc.id, "").Code, tc.who+" "+tc.id)
		}
		rec := env.do("plain", "DELETE", "/api/logs/views/"+mine, "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.JSONEq(t, `{"status":"deleted"}`, rec.Body.String())
		assert.Equal(t, http.StatusNotFound, env.do("plain", "GET", "/api/logs/views/"+mine, "").Code)
		assert.Equal(t, http.StatusNotFound, env.do("plain", "DELETE", "/api/logs/views/"+mine, "").Code, "second delete")

		rec = env.do("admin", "DELETE", "/api/logs/views/"+shared, "")
		require.Equal(t, http.StatusOK, rec.Code)
		var left int64
		db.GormDB.Model(&LogView{}).Count(&left)
		assert.EqualValues(t, 0, left)
		assert.Equal(t, int64(2), covPlatAuditCount(t, "LOG_VIEW_DELETE"))
	})
}

func TestCovLogsViews_ListIsCappedAndNewestFirst(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	now := time.Now().UTC()
	var rows []LogView
	for i := 0; i < 205; i++ {
		rows = append(rows, LogView{OwnerUserID: env.users["admin"].ID, Name: fmt.Sprintf("v%03d", i), ContainersJSON: `[]`, CreatedAt: now, UpdatedAt: now.Add(time.Duration(i) * time.Second)})
	}
	require.NoError(t, db.GormDB.CreateInBatches(&rows, 50).Error)
	rec := env.do("admin", "GET", "/api/logs/views", "")
	require.Equal(t, http.StatusOK, rec.Code)
	list := identityList(t, rec.Body.String())
	require.Len(t, list, 200)
	assert.Equal(t, "v204", list[0]["name"])
}

func TestCovLogsSearch_CrossRemoteSpokes(t *testing.T) {
	env := covPlatNewEnv(t, covLogsDocker().client(t))
	origMode := LighthouseMode
	LighthouseMode = "hub"
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers["spoke-old"] = []map[string]interface{}{{"Id": "r-old", "Names": []interface{}{"/remote-old"}, "Image": "img", "State": "running"}}
	cluster.GlobalHub.SpokeContainers["spoke-new"] = []map[string]interface{}{{"Id": "r-new", "Names": []interface{}{"/remote-new"}, "Image": "img", "State": "running"}}
	cluster.GlobalHub.SpokeCapabilities["spoke-new"] = map[string]bool{"logs_history": true}
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		LighthouseMode = origMode
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeContainers, "spoke-old")
		delete(cluster.GlobalHub.SpokeContainers, "spoke-new")
		delete(cluster.GlobalHub.SpokeCapabilities, "spoke-new")
		cluster.GlobalHub.Unlock()
	})

	rec := env.do("admin", "POST", "/api/logs/search", `{"q":"error","containers":["remote-old","remote-new"]}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	reasons := map[string]string{}
	for _, u := range covPlatJSON(t, rec)["unsearched"].([]interface{}) {
		m := u.(map[string]interface{})
		reasons[m["container_name"].(string)] = m["reason"].(string)
		assert.NotEmpty(t, m["node_id"])
	}
	assert.Equal(t, map[string]string{
		"remote-old": "remote spoke does not support log history",
		"remote-new": "spoke log history fetch failed",
	}, reasons, "remote containers are reported, never silently skipped")
}

func covLogsToolCall(t *testing.T, cli *covPlatDocker, who int, args map[string]interface{}) (string, bool) {
	t.Helper()
	ctx := mcpCtx(who)
	if who == 0 {
		ctx = context.Background()
	}
	res, err := mcpSearchContainerLogsHandler(cli.client(t))(ctx, mockMCPRequestWithMap("search_container_logs", args))
	require.NoError(t, err)
	return resultText(res), res.IsError
}

func TestCovLogsMCPSearchTool(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	docker := covLogsDocker()
	admin, plain := int(env.users["admin"].ID), int(env.users["plain"].ID)

	text, isErr := covLogsToolCall(t, docker, admin, map[string]interface{}{"container_id": "web-id", "query": "error", "context": 1.0})
	require.False(t, isErr, text)
	var out logsSearchResponse
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	assert.Equal(t, "web", out.ContainerName)
	assert.Equal(t, 2, out.TotalMatches)
	assert.Len(t, out.Matches[0].Before, 1)

	text, isErr = covLogsToolCall(t, docker, admin, map[string]interface{}{"container_id": "web-id", "query": "error", "level": "error", "limit": 1.0, "context": 99.0})
	require.False(t, isErr, text)
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	assert.Equal(t, 1, out.TotalMatches)
	assert.True(t, out.Truncated)

	text, isErr = covLogsToolCall(t, docker, admin, map[string]interface{}{"container_id": "web-id", "query": "tim.out", "regex": true, "whole_word": true, "limit": 5000.0})
	require.False(t, isErr, text)
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	assert.Equal(t, 1, out.TotalMatches)

	for _, tc := range []struct {
		name string
		who  int
		args map[string]interface{}
		want string
	}{
		{"no claims", 0, map[string]interface{}{"container_id": "web-id", "query": "x"}, "Unauthorized"},
		{"unknown user", mcpUnknown, map[string]interface{}{"container_id": "web-id", "query": "x"}, "Unauthorized"},
		{"platform container is never exposed, even to admins", admin, map[string]interface{}{"container_id": "lh-id", "query": "x"}, "Container not found"},
		{"container outside patterns", plain, map[string]interface{}{"container_id": "db-id", "query": "x"}, "not authorized"},
		{"unknown container", admin, map[string]interface{}{"container_id": "nope", "query": "x"}, "Container not found"},
		{"missing container id", admin, map[string]interface{}{"query": "x"}, "Invalid container ID"},
		{"malformed container id", admin, map[string]interface{}{"container_id": "a b", "query": "x"}, "Invalid container ID"},
		{"missing query", admin, map[string]interface{}{"container_id": "web-id"}, "'q' is required"},
		{"invalid regex", admin, map[string]interface{}{"container_id": "web-id", "query": "(", "regex": true}, "invalid regex"},
		{"query too long", admin, map[string]interface{}{"container_id": "web-id", "query": strings.Repeat("a", 513)}, "maximum length"},
	} {
		t.Run("negative: "+tc.name, func(t *testing.T) {
			text, isErr := covLogsToolCall(t, docker, tc.who, tc.args)
			assert.True(t, isErr)
			assert.Contains(t, text, tc.want)
		})
	}

	t.Run("log read failure", func(t *testing.T) {
		broken := covLogsDocker()
		for i, r := range broken.routes {
			if strings.HasSuffix(r.suffix, "/web-id/logs") {
				broken.routes[i].status = 500
			}
		}
		text, isErr := covLogsToolCall(t, broken, admin, map[string]interface{}{"container_id": "web-id", "query": "x"})
		assert.True(t, isErr)
		assert.Equal(t, "Failed to search container logs", text)
	})
}
