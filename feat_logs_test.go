package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

func logsTestBuildHugeLog(n int, ts string) string {
	var b strings.Builder
	b.Grow(n * 64)
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "%s line %05d payload=data\n", ts, i)
	}
	return b.String()
}

func TestLogs_BoundedStreamingAndCursors(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))

	t.Run("huge TTY log stays bounded and sets truncation & cursor headers", func(t *testing.T) {
		huge := logsTestBuildHugeLog(5000, "2026-01-01T00:00:01.000000000Z")
		cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
			if strings.Contains(req.URL.Path, "/logs") {
				return makeResponse(http.StatusOK, huge), nil
			}
			return makeResponse(http.StatusOK, `{"Id":"c1","Name":"/web","Config":{"Image":"nginx","Tty":true}}`), nil
		})

		e := echo.New()
		req := httptest.NewRequest(http.MethodGet, "/containers/c1/logs?limit=50", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues("c1")
		mockUserContext(c, 1, true)

		require.NoError(t, handleGETContainersIdLogs(cli)(c))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "true", rec.Header().Get(logsHeaderTruncated))
		assert.NotEmpty(t, rec.Header().Get(logsHeaderNextCursor))
		assert.NotEmpty(t, rec.Header().Get(logsHeaderPrevCursor))

		var lines []string
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &lines))
		require.Len(t, lines, 50)
		assert.Contains(t, lines[0], "line 04951")
		assert.Contains(t, lines[49], "line 05000")
	})

	t.Run("multiplexed non-TTY framing with identical timestamps pages via offset cursor", func(t *testing.T) {
		var framed bytes.Buffer
		ts := "2026-01-01T00:00:01.000000000Z"
		for i := 1; i <= 5; i++ {
			stream := byte(1)
			if i%2 == 0 {
				stream = 2
			}
			framed.Write(dockerLogFrame(stream, fmt.Sprintf("%s msg-%d\n", ts, i)))
		}
		cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
			if strings.Contains(req.URL.Path, "/logs") {
				return makeResponse(http.StatusOK, framed.String()), nil
			}
			return makeResponse(http.StatusOK, `{"Id":"c1","Name":"/web","Config":{"Image":"nginx","Tty":false}}`), nil
		})

		e := echo.New()
		req := httptest.NewRequest(http.MethodGet, "/containers/c1/logs?after="+ts+"|2&limit=2", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues("c1")
		mockUserContext(c, 1, true)

		require.NoError(t, handleGETContainersIdLogs(cli)(c))
		assert.Equal(t, http.StatusOK, rec.Code)

		var lines []string
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &lines))
		require.Len(t, lines, 2)
		assert.Contains(t, lines[0], "msg-3")
		assert.Contains(t, lines[1], "msg-4")
	})

	t.Run("since after until returns 400", func(t *testing.T) {
		cli := mockDockerClientWithRoundTripper(t, inspectHandler("web", "nginx", true))
		e := echo.New()
		req := httptest.NewRequest(http.MethodGet, "/containers/c1/logs?since=2026-01-02T00:00:00Z&until=2026-01-01T00:00:00Z", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues("c1")
		mockUserContext(c, 1, true)

		require.NoError(t, handleGETContainersIdLogs(cli)(c))
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})
}

func TestLogs_ParseLineAndStackGrouping(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		wantLevel string
		wantJSON  bool
		wantMsg   string
	}{
		{
			name:      "json log with level and msg",
			raw:       `2026-01-01T00:00:00Z {"level":"ERROR","msg":"db timeout","attempt":3}`,
			wantLevel: "error",
			wantJSON:  true,
			wantMsg:   "db timeout",
		},
		{
			name:      "json log with severity and message",
			raw:       `{"severity":"Warning","message":"disk 85%","path":"/var"}`,
			wantLevel: "warn",
			wantJSON:  true,
			wantMsg:   "disk 85%",
		},
		{
			name:      "key=value level marker",
			raw:       `2026-01-01T00:00:00Z ts=123 level=debug msg=connected`,
			wantLevel: "debug",
			wantJSON:  false,
			wantMsg:   "ts=123 level=debug msg=connected",
		},
		{
			name:      "syslog priority prefix",
			raw:       `<3>kernel: out of memory`,
			wantLevel: "error",
			wantJSON:  false,
			wantMsg:   "<3>kernel: out of memory",
		},
		{
			name:      "plain bracketed INFO",
			raw:       `[INFO] server listening on :8080`,
			wantLevel: "info",
			wantJSON:  false,
			wantMsg:   "[INFO] server listening on :8080",
		},
		{
			name:      "ANSI colored error",
			raw:       "\x1b[31mERROR\x1b[0m failed to bind",
			wantLevel: "error",
			wantJSON:  false,
			wantMsg:   "\x1b[31mERROR\x1b[0m failed to bind",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed := logsParseLine(tc.raw)
			assert.Equal(t, tc.wantLevel, parsed.Level)
			assert.Equal(t, tc.wantJSON, parsed.IsJSON)
			assert.Equal(t, tc.wantMsg, parsed.Message)
		})
	}

	t.Run("groups Java, Python, Go, and Node stack traces", func(t *testing.T) {
		lines := []string{
			"2026-01-01T00:00:01Z ERROR NullPointerException",
			"2026-01-01T00:00:01Z \tat com.example.App.run(App.java:42)",
			"2026-01-01T00:00:01Z Caused by: java.io.IOException: boom",
			"2026-01-01T00:00:02Z Traceback (most recent call last):",
			"2026-01-01T00:00:02Z   File \"app.py\", line 10, in main",
			"2026-01-01T00:00:03Z INFO recovered",
		}
		entries := logsGroupEntries(lines)
		require.Len(t, entries, 3)
		assert.Equal(t, 1, entries[0].LineStart)
		assert.Equal(t, 3, entries[0].LineEnd)
		assert.Equal(t, "error", entries[0].Level)
		assert.Equal(t, 4, entries[1].LineStart)
		assert.Equal(t, 5, entries[1].LineEnd)
		assert.Equal(t, 6, entries[2].LineStart)
		assert.Equal(t, "info", entries[2].Level)
	})
}

func TestLogs_ServerSideSearch(t *testing.T) {
	setupMCPAuthzDB(t)

	logBody := strings.Join([]string{
		"2026-01-01T00:00:01Z INFO booting service",
		`2026-01-01T00:00:02Z {"level":"error","msg":"Connection refused","host":"db-1"}`,
		"2026-01-01T00:00:03Z WARN retrying in 1s",
		"2026-01-01T00:00:04Z ERROR error_code=500 fail",
	}, "\n") + "\n"

	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Path, "/logs") {
			return makeResponse(http.StatusOK, logBody), nil
		}
		return makeResponse(http.StatusOK, `{"Id":"c1","Name":"/web","Config":{"Image":"nginx","Tty":true}}`), nil
	})

	t.Run("regex, case, word, and context", func(t *testing.T) {
		_, c, rec := newJSONRequestG(http.MethodGet, "/api/containers/c1/logs/search?q=Connection%20refused&case=1&context=1", "")
		c.SetParamNames("id")
		c.SetParamValues("c1")
		mockClaimsContext(c, &UserClaims{ID: mcpObserver, Username: "observer"})

		require.NoError(t, handleGETContainersIdLogsSearch(cli)(c))
		assert.Equal(t, http.StatusOK, rec.Code)

		var resp logsSearchResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.Len(t, resp.Matches, 1)
		assert.Equal(t, 2, resp.Matches[0].Line)
		assert.Equal(t, "error", resp.Matches[0].Level)
		assert.Equal(t, "db-1", resp.Matches[0].Fields["host"])
		assert.Equal(t, []string{"INFO booting service"}, resp.Matches[0].Before)
		assert.Equal(t, []string{"WARN retrying in 1s"}, resp.Matches[0].After)
	})

	t.Run("whole word rejects partial token", func(t *testing.T) {
		_, c, rec := newJSONRequestG(http.MethodGet, "/api/containers/c1/logs/search?q=error&word=1&case=1", "")
		c.SetParamNames("id")
		c.SetParamValues("c1")
		mockClaimsContext(c, &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true})

		require.NoError(t, handleGETContainersIdLogsSearch(cli)(c))
		assert.Equal(t, http.StatusOK, rec.Code)

		var resp logsSearchResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Len(t, resp.Matches, 1) // matches `"level":"error"` on line 2, not `error_code` on line 4
	})

	t.Run("rejects invalid or oversized regex", func(t *testing.T) {
		_, c1, rec1 := newJSONRequestG(http.MethodGet, "/api/containers/c1/logs/search?q=%5Bunclosed&regex=1", "")
		c1.SetParamNames("id")
		c1.SetParamValues("c1")
		mockClaimsContext(c1, &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true})
		require.NoError(t, handleGETContainersIdLogsSearch(cli)(c1))
		assert.Equal(t, http.StatusBadRequest, rec1.Code)

		tooLong := strings.Repeat("a", logsMaxSearchQueryLen+1)
		_, c2, rec2 := newJSONRequestG(http.MethodGet, "/api/containers/c1/logs/search?q="+tooLong, "")
		c2.SetParamNames("id")
		c2.SetParamValues("c1")
		mockClaimsContext(c2, &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true})
		require.NoError(t, handleGETContainersIdLogsSearch(cli)(c2))
		assert.Equal(t, http.StatusBadRequest, rec2.Code)
	})

	t.Run("platform container hidden from non-admin", func(t *testing.T) {
		platCli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
			return makeResponse(http.StatusOK, `{"Id":"lh1","Name":"/lighthouse","Config":{"Image":"lighthouse:latest","Tty":true}}`), nil
		})
		_, c, rec := newJSONRequestG(http.MethodGet, "/api/containers/lh1/logs/search?q=secret", "")
		c.SetParamNames("id")
		c.SetParamValues("lh1")
		mockClaimsContext(c, &UserClaims{ID: mcpObserver, Username: "observer"})

		require.NoError(t, handleGETContainersIdLogsSearch(platCli)(c))
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})
}

func TestLogs_CrossContainerSearchVisibility(t *testing.T) {
	setupMCPAuthzDB(t)

	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(req.URL.Path, "/containers/json"):
			return makeResponse(http.StatusOK, `[
				{"Id":"c111111111111","Names":["/web"],"Image":"nginx","State":"running","Labels":{"com.docker.compose.project":"shop"}},
				{"Id":"c222222222222","Names":["/secret-db"],"Image":"postgres","State":"running","Labels":{"com.docker.compose.project":"shop"}},
				{"Id":"c333333333333","Names":["/lighthouse"],"Image":"lighthouse:latest","State":"running"}
			]`), nil
		case strings.Contains(req.URL.Path, "/containers/c111111111111/json"):
			return makeResponse(http.StatusOK, `{"Id":"c111111111111","Name":"/web","Config":{"Image":"nginx","Tty":true}}`), nil
		case strings.Contains(req.URL.Path, "/containers/c111111111111/logs"):
			return makeResponse(http.StatusOK, "2026-01-01T00:00:01Z ERROR web failed\n"), nil
		default:
			return makeResponse(http.StatusOK, "2026-01-01T00:00:01Z ERROR secret leaked\n"), nil
		}
	})

	_, c, rec := newJSONRequestG(http.MethodPost, "/api/logs/search", `{"project":"shop","q":"ERROR"}`)
	mockClaimsContext(c, &UserClaims{ID: mcpObserver, Username: "observer"})

	require.NoError(t, handlePOSTLogsCrossSearch(cli)(c))
	assert.Equal(t, http.StatusOK, rec.Code)

	var resp logsCrossSearchResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Len(t, resp.Results, 1)
	assert.Equal(t, "web", resp.Results[0].ContainerName)
	assert.Empty(t, resp.Unsearched)
	assert.NotContains(t, rec.Body.String(), "secret-db")
	assert.NotContains(t, rec.Body.String(), "lighthouse")
}

func TestLogs_SavedViewsPermissionsAndURL(t *testing.T) {
	setupMCPAuthzDB(t)

	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Path, "/containers/json") {
			return makeResponse(http.StatusOK, `[
				{"Id":"c111111111111","Names":["/web"],"Image":"nginx","State":"running"},
				{"Id":"c222222222222","Names":["/payments"],"Image":"node","State":"running"}
			]`), nil
		}
		return makeResponse(http.StatusOK, `[]`), nil
	})

	// Admin creates a shared view referencing both web and payments.
	_, cCreate, recCreate := newJSONRequestG(http.MethodPost, "/api/logs/views", `{"name":"Payments Errors","containers":["web","payments"],"query":"timeout","regex":false,"level":"error","shared":true}`)
	mockClaimsContext(cCreate, &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true})
	require.NoError(t, handlePOSTLogsViews()(cCreate))
	assert.Equal(t, http.StatusCreated, recCreate.Code)

	var created logsViewDTO
	require.NoError(t, json.Unmarshal(recCreate.Body.Bytes(), &created))
	assert.Equal(t, fmt.Sprintf("/logs?view=%d", created.ID), created.URL)
	assert.Contains(t, created.InlineURL, "q=timeout")
	assert.True(t, created.Shared)

	// Observer can only see "web", NOT "payments" -> shared view must be hidden.
	_, cListObs, recListObs := newJSONRequestG(http.MethodGet, "/api/logs/views", "")
	mockClaimsContext(cListObs, &UserClaims{ID: mcpObserver, Username: "observer"})
	require.NoError(t, handleGETLogsViews(cli)(cListObs))
	assert.Equal(t, http.StatusOK, recListObs.Code)
	var obsViews []logsViewDTO
	require.NoError(t, json.Unmarshal(recListObs.Body.Bytes(), &obsViews))
	assert.Empty(t, obsViews)

	// Observer cannot update or delete admin's view.
	_, cPutObs, recPutObs := newJSONRequestG(http.MethodPut, fmt.Sprintf("/api/logs/views/%d", created.ID), `{"name":"Hijack","containers":["web"],"query":"x"}`)
	cPutObs.SetParamNames("id")
	cPutObs.SetParamValues(fmt.Sprintf("%d", created.ID))
	mockClaimsContext(cPutObs, &UserClaims{ID: mcpObserver, Username: "observer"})
	require.NoError(t, handlePUTLogsViewByID()(cPutObs))
	assert.Equal(t, http.StatusForbidden, recPutObs.Code)

	// Admin can delete it.
	_, cDel, recDel := newJSONRequestG(http.MethodDelete, fmt.Sprintf("/api/logs/views/%d", created.ID), "")
	cDel.SetParamNames("id")
	cDel.SetParamValues(fmt.Sprintf("%d", created.ID))
	mockClaimsContext(cDel, &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true})
	require.NoError(t, handleDELETELogsViewByID()(cDel))
	assert.Equal(t, http.StatusOK, recDel.Code)
}

func TestLogs_MCPNeverExposesPlatform(t *testing.T) {
	setupMCPAuthzDB(t)
	platCli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		return makeResponse(http.StatusOK, `{"Id":"lh1","Name":"/lighthouse","Config":{"Image":"lighthouse:latest","Tty":true}}`), nil
	})
	req := mcp.CallToolRequest{}
	req.Params.Arguments = map[string]interface{}{
		"container_id": "lh1",
		"query":        "token",
	}
	res, err := mcpSearchContainerLogsHandler(platCli)(mcpCtx(mcpAdmin), req)
	require.NoError(t, err)
	assert.True(t, res.IsError)
}

func TestLogs_DownloadDemultiplexesAndSanitizesFilename(t *testing.T) {
	var framed bytes.Buffer
	framed.Write(dockerLogFrame(1, "2026-01-01T00:00:01Z one\n"))
	framed.Write(dockerLogFrame(2, "2026-01-01T00:00:02Z two\n"))
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Path, "/logs") {
			return makeResponse(http.StatusOK, framed.String()), nil
		}
		return makeResponse(http.StatusOK, `{"Id":"c1","Name":"/web","Config":{"Image":"nginx","Tty":false}}`), nil
	})

	e := echo.New()
	rec := httptest.NewRecorder()
	c := e.NewContext(httptest.NewRequest(http.MethodGet, "/", nil), rec)
	require.NoError(t, logsHandleBoundedDownload(c, cli, `we"b`))

	assert.Equal(t, "2026-01-01T00:00:01Z one\n2026-01-01T00:00:02Z two\n", rec.Body.String(), "the Docker frame headers must not end up in the file")
	assert.Equal(t, `attachment; filename="we_b_full.log"`, rec.Header().Get(echo.HeaderContentDisposition))
}

func TestLogs_StreamReaderTreatsByteCapAsTruncation(t *testing.T) {
	var framed bytes.Buffer
	for i := 0; i < 5; i++ {
		framed.Write(dockerLogFrame(1, fmt.Sprintf("2026-01-01T00:00:0%dZ line %d\n", i, i)))
	}
	var lines []string
	n, err := logsStreamReader(bytes.NewReader(framed.Bytes()), false, 100, func(l string) bool {
		lines = append(lines, l)
		return true
	})
	require.NoError(t, err, "a cap that cuts a frame in half is truncation, not a failure")
	assert.EqualValues(t, 100, n)
	assert.NotEmpty(t, lines)
}

func TestLogs_FilterLinesByTime(t *testing.T) {
	lines := []string{
		"2026-01-01T00:00:01Z early",
		"  at stack.frame",
		"2026-01-01T00:00:05Z inside",
		"2026-01-01T00:00:09Z late",
	}
	since, err := logsParseCursor("2026-01-01T00:00:03Z")
	require.NoError(t, err)
	until, err := logsParseCursor("2026-01-01T00:00:06Z")
	require.NoError(t, err)

	got := logsFilterLinesByTime(lines, since, until)
	assert.Equal(t, []string{"  at stack.frame", "2026-01-01T00:00:05Z inside"}, got)
	assert.Equal(t, lines, logsFilterLinesByTime(lines, logsCursor{}, logsCursor{}))
}