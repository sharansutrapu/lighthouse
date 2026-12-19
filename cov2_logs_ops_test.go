package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/cluster"
)

// cov2OpsLogsBody serves a container-log body; err (when set) is returned
// after the data, so a stream can break half way.
type cov2OpsLogsBody struct {
	r   io.Reader
	err error
}

func (b *cov2OpsLogsBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err == io.EOF && b.err != nil {
		return n, b.err
	}
	return n, err
}

func (b *cov2OpsLogsBody) Close() error { return nil }

// cov2OpsLogsRepeat produces count copies of line without allocating them all.
type cov2OpsLogsRepeat struct {
	line      []byte
	remaining int
	off       int
}

func (r *cov2OpsLogsRepeat) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) && r.remaining > 0 {
		c := copy(p[n:], r.line[r.off:])
		n += c
		r.off += c
		if r.off == len(r.line) {
			r.off = 0
			r.remaining--
		}
	}
	return n, nil
}

// cov2OpsLogsClient answers container inspect (TTY, so logs are raw text) and
// container logs with whatever body() returns.
func cov2OpsLogsClient(t *testing.T, body func() io.ReadCloser) *client.Client {
	t.Helper()
	return mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(req.URL.Path, "/logs"):
			return &http.Response{StatusCode: http.StatusOK, Body: body(), Header: make(http.Header)}, nil
		case strings.HasSuffix(req.URL.Path, "/json"):
			return makeResponse(http.StatusOK, `{"Id":"x","Name":"/x","State":{"Running":true},"Config":{"Image":"i","Tty":true}}`), nil
		}
		return makeResponse(http.StatusNotFound, `{"message":"no"}`), nil
	})
}

func cov2OpsLogsText(text string) func() io.ReadCloser {
	return func() io.ReadCloser { return io.NopCloser(strings.NewReader(text)) }
}

func TestCov2OpsLogsCursors(t *testing.T) {
	c, err := logsParseCursor(" 2026-01-02T03:04:05.5Z|3 ")
	require.NoError(t, err)
	assert.True(t, c.set)
	assert.Equal(t, 3, c.offset)
	assert.Equal(t, 500000000, c.ts.Nanosecond())
	c, err = logsParseCursor("1700000000")
	require.NoError(t, err)
	assert.Equal(t, int64(1700000000), c.ts.Unix())
	c, err = logsParseCursor("")
	require.NoError(t, err)
	assert.False(t, c.set)
	for _, bad := range []string{"2026-01-02T03:04:05Z|-1", "2026-01-02T03:04:05Z|x", "yesterday", "|1"} {
		_, err = logsParseCursor(bad)
		assert.Error(t, err, bad)
	}
	assert.Equal(t, "", logsFormatCursor(time.Time{}, 4))
	assert.Equal(t, "2026-01-02T03:04:05Z|4", logsFormatCursor(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), 4))

	_, ok := logsParseTimestamp("")
	assert.False(t, ok)
	_, ok = logsParseTimestamp("not-a-time message")
	assert.False(t, ok)
	ts, ok := logsParseTimestamp("2026-01-02T03:04:05Z msg")
	assert.True(t, ok)
	assert.Equal(t, 3, ts.Hour())
}

func TestCov2OpsLogsParsePageQuery(t *testing.T) {
	parse := func(q string) (logsPageQuery, error) {
		e := echo.New()
		c := e.NewContext(httptest.NewRequest(http.MethodGet, "/?"+q, nil), httptest.NewRecorder())
		return logsParsePageQuery(c)
	}
	p, err := parse("")
	require.NoError(t, err)
	assert.Equal(t, logsDefaultPageLimit, p.limit)
	p, _ = parse("tail=7")
	assert.Equal(t, 7, p.limit)
	p, _ = parse("tail=0")
	assert.Equal(t, logsDefaultPageLimit, p.limit)
	p, _ = parse("limit=abc&tail=9")
	assert.Equal(t, logsDefaultPageLimit, p.limit, "an unusable limit is not replaced by tail")
	p, _ = parse("limit=100000")
	assert.Equal(t, logsMaxPageLimit, p.limit)
	p, _ = parse("tail=100000")
	assert.Equal(t, logsMaxPageLimit, p.limit)
	p, err = parse("until=2026-01-02T00:00:00Z&since=2026-01-01T00:00:00Z")
	require.NoError(t, err)
	assert.True(t, p.before.set && p.after.set)

	_, err = parse("since=garbage")
	assert.EqualError(t, err, "invalid 'since' timestamp format")
	_, err = parse("before=garbage")
	assert.EqualError(t, err, "invalid 'until' timestamp format")
	_, err = parse("after=2026-01-02T00:00:00Z&before=2026-01-01T00:00:00Z")
	assert.EqualError(t, err, "'since' must not be after 'until'")
}

func TestCov2OpsLogsLineWriter(t *testing.T) {
	var got []string
	collect := func(l string) bool { got = append(got, l); return true }

	w := &logsLineWriter{onLine: collect}
	_, err := w.Write([]byte("ab"))
	require.NoError(t, err)
	_, _ = w.Write([]byte("c\r\nde"))
	_, _ = w.Write([]byte("f\n\ntail"))
	w.Flush()
	assert.Equal(t, []string{"abc", "def", "", "tail"}, got, "lines are reassembled across writes, CR trimmed, blank lines preserved")
	w.Flush() // nothing left

	// A line longer than the cap is cut, whichever way it arrives.
	got = nil
	w = &logsLineWriter{onLine: collect}
	_, _ = w.Write([]byte(strings.Repeat("x", logsMaxLineBytes+500)))
	_, _ = w.Write([]byte("more\nnext\n"))
	require.Len(t, got, 2)
	assert.Len(t, got[0], logsMaxLineBytes)
	assert.Equal(t, "next", got[1])

	got = nil
	w = &logsLineWriter{onLine: collect}
	_, _ = w.Write([]byte(strings.Repeat("y", logsMaxLineBytes+10) + "\n"))
	require.Len(t, got, 1)
	assert.Len(t, got[0], logsMaxLineBytes)

	got = nil
	w = &logsLineWriter{onLine: collect}
	_, _ = w.Write([]byte(strings.Repeat("z", logsMaxLineBytes-5)))
	_, _ = w.Write([]byte(strings.Repeat("q", 50) + "\n"))
	require.Len(t, got, 1)
	assert.Len(t, got[0], logsMaxLineBytes, "a continued line stops at the cap")

	// A consumer that wants no more lines stops the copy, mid-chunk or after a continued line.
	got = nil
	stopAt := func(n int) func(string) bool {
		return func(l string) bool { got = append(got, l); return len(got) < n }
	}
	w = &logsLineWriter{onLine: stopAt(1)}
	_, err = w.Write([]byte("one\ntwo\n"))
	assert.ErrorIs(t, err, errLogsStop)
	_, err = w.Write([]byte("three\n"))
	assert.ErrorIs(t, err, errLogsStop, "a stopped writer refuses further input")
	w.Flush()
	assert.Equal(t, []string{"one"}, got)

	got = nil
	w = &logsLineWriter{onLine: stopAt(1)}
	_, _ = w.Write([]byte("par"))
	_, err = w.Write([]byte("tial\nnever\n"))
	assert.ErrorIs(t, err, errLogsStop)
	assert.Equal(t, []string{"partial"}, got)
}

func TestCov2OpsLogsStreamReader(t *testing.T) {
	// The byte cap can cut a multiplexed frame in half: truncation, not failure.
	frame := dockerLogFrame(1, strings.Repeat("a", 100)+"\n")
	var lines []string
	n, err := logsStreamReader(bytes.NewReader(frame), false, 50, func(l string) bool { lines = append(lines, l); return true })
	require.NoError(t, err)
	assert.EqualValues(t, 50, n)

	// Read errors are returned and what was read is still delivered.
	lines = nil
	broken := &cov2OpsLogsBody{r: strings.NewReader("first\npartial"), err: errors.New("connection reset")}
	_, err = logsStreamReader(broken, true, 1<<20, func(l string) bool { lines = append(lines, l); return true })
	assert.EqualError(t, err, "connection reset")
	assert.Equal(t, []string{"first", "partial"}, lines)
}

func TestCov2OpsLogsReadPage(t *testing.T) {
	ctx := context.Background()
	text := strings.Join([]string{
		"",
		"no timestamp here",
		"2026-01-01T00:00:01Z a",
		"2026-01-01T00:00:02Z b",
		"2026-01-01T00:00:03Z c",
		"2026-01-01T00:00:03Z d",
		"2026-01-01T00:00:04Z e",
	}, "\n") + "\n"
	cli := cov2OpsLogsClient(t, cov2OpsLogsText(text))

	after, _ := logsParseCursor("2026-01-01T00:00:02Z|0")
	before, _ := logsParseCursor("2026-01-01T00:00:03Z|1")
	lines, truncated, next, prev, err := logsReadPage(ctx, cli, "x", true, logsPageQuery{after: after, before: before, limit: 10})
	require.NoError(t, err)
	assert.Equal(t, []string{"2026-01-01T00:00:02Z b", "2026-01-01T00:00:03Z c"}, lines,
		"lines outside the window, without a timestamp, or past the cursor offset are dropped")
	assert.False(t, truncated)
	assert.Equal(t, "2026-01-01T00:00:02Z|0", next)
	assert.Equal(t, "2026-01-01T00:00:03Z|1", prev, "the next page resumes after the last line of its timestamp")

	// Tail mode: the newest lines win, older ones set the truncation flag.
	lines, truncated, _, _, err = logsReadPage(ctx, cli, "x", true, logsPageQuery{limit: 2})
	require.NoError(t, err)
	assert.True(t, truncated)
	assert.Len(t, lines, 2)
	assert.Equal(t, "2026-01-01T00:00:04Z e", lines[1])

	// Forward mode stops at the limit.
	lines, truncated, _, _, err = logsReadPage(ctx, cli, "x", true, logsPageQuery{after: after, limit: 2})
	require.NoError(t, err)
	assert.True(t, truncated)
	assert.Equal(t, []string{"2026-01-01T00:00:02Z b", "2026-01-01T00:00:03Z c"}, lines)

	// Pages are also bounded by bytes: huge lines push the oldest out.
	big := strings.Repeat("2026-01-01T00:00:00Z "+strings.Repeat("x", 60000)+"\n", 50)
	cli = cov2OpsLogsClient(t, cov2OpsLogsText(big))
	lines, truncated, _, _, err = logsReadPage(ctx, cli, "x", true, logsPageQuery{limit: 500})
	require.NoError(t, err)
	assert.True(t, truncated)
	assert.Less(t, len(lines), 50)
	total := 0
	for _, l := range lines {
		total += len(l) + 1
	}
	assert.LessOrEqual(t, total, logsMaxPageBytes)

	// A stream that breaks is an error, not a short page.
	cli = cov2OpsLogsClient(t, func() io.ReadCloser {
		return &cov2OpsLogsBody{r: strings.NewReader("2026-01-01T00:00:00Z a\n"), err: errors.New("reset")}
	})
	_, _, _, _, err = logsReadPage(ctx, cli, "x", true, logsPageQuery{limit: 5})
	assert.EqualError(t, err, "reset")

	// A failing daemon call too.
	down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(http.StatusInternalServerError, `{"message":"down"}`), nil
	})
	_, _, _, _, err = logsReadPage(ctx, down, "x", true, logsPageQuery{limit: 5})
	assert.Error(t, err)
	_, _, err = logsCountLines(ctx, down, "x", true)
	assert.Error(t, err)
}

func TestCov2OpsLogsCountersAndLimits(t *testing.T) {
	c := &logsByteLineCounter{limit: 10}
	n, err := c.Write([]byte("a\nb\nc\n"))
	require.NoError(t, err)
	assert.Equal(t, 6, n)
	_, err = c.Write([]byte("d\ne\nf\n"))
	assert.ErrorIs(t, err, errLogsStop)
	assert.True(t, c.truncated)
	assert.EqualValues(t, 5, c.lines, "only complete lines within the byte limit are counted")
	assert.EqualValues(t, 10, c.bytes)
	_, err = c.Write([]byte("g\n"))
	assert.ErrorIs(t, err, errLogsStop)
	assert.EqualValues(t, 5, c.lines)

	var buf bytes.Buffer
	lw := &logsLimitedWriter{w: &buf, max: 5}
	_, err = lw.Write([]byte("abc"))
	require.NoError(t, err)
	n, err = lw.Write([]byte("defg"))
	assert.ErrorIs(t, err, errLogsStop)
	assert.Equal(t, 2, n)
	_, err = lw.Write([]byte("h"))
	assert.ErrorIs(t, err, errLogsStop)
	assert.Equal(t, "abcde", buf.String())

	cli := cov2OpsLogsClient(t, cov2OpsLogsText("a\nb\nc\n"))
	lines, truncated, err := logsCountLines(context.Background(), cli, "x", true)
	require.NoError(t, err)
	assert.EqualValues(t, 3, lines)
	assert.False(t, truncated)
}

func TestCov2OpsLogsBoundedDownload(t *testing.T) {
	e := echo.New()
	run := func(cli *client.Client) (*httptest.ResponseRecorder, error) {
		rec := httptest.NewRecorder()
		c := e.NewContext(httptest.NewRequest(http.MethodGet, "/", nil), rec)
		return rec, logsHandleBoundedDownload(c, cli, "we/ird id")
	}
	rec, err := run(cov2OpsLogsClient(t, cov2OpsLogsText("hello\nworld\n")))
	require.NoError(t, err)
	assert.Equal(t, "hello\nworld\n", rec.Body.String())
	assert.Equal(t, `attachment; filename="we_ird_id_full.log"`, rec.Header().Get(echo.HeaderContentDisposition))
	assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))

	// The download is cut at the cap without an error.
	huge := &cov2OpsLogsRepeat{line: []byte(strings.Repeat("l", 1023) + "\n"), remaining: (logsMaxDownloadBytes / 1024) + 64}
	rec, err = run(cov2OpsLogsClient(t, func() io.ReadCloser { return io.NopCloser(huge) }))
	require.NoError(t, err)
	assert.Equal(t, logsMaxDownloadBytes, rec.Body.Len())

	// A broken stream is reported to the caller.
	_, err = run(cov2OpsLogsClient(t, func() io.ReadCloser {
		return &cov2OpsLogsBody{r: strings.NewReader("x\n"), err: errors.New("reset")}
	}))
	assert.EqualError(t, err, "reset")

	// Docker failures before anything was written.
	down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(http.StatusInternalServerError, `{"message":"down"}`), nil
	})
	rec, err = run(down)
	assert.Error(t, err)
	assert.Empty(t, rec.Header().Get(echo.HeaderContentDisposition))
	noLogs := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/json") {
			return makeResponse(http.StatusOK, `{"Id":"x","Config":{"Tty":true}}`), nil
		}
		return makeResponse(http.StatusInternalServerError, `{"message":"no logs"}`), nil
	})
	rec, err = run(noLogs)
	assert.Error(t, err)
	assert.Empty(t, rec.Body.String())
}

func TestCov2OpsLogsSearchLinesSlice(t *testing.T) {
	lines := []string{
		"2026-01-01T00:00:01Z INFO boot",
		"",
		"2026-01-01T00:00:02Z ERROR disk failed",
		"2026-01-01T00:00:03Z INFO ok",
		"2026-01-01T00:00:04Z ERROR net failed",
		"2026-01-01T00:00:05Z ERROR cpu failed",
	}
	match, err := logsCompileMatcher("failed", false, false, false)
	require.NoError(t, err)

	got, cut := logsSearchLinesSlice(lines, logsSearchParams{Limit: 10, Context: 1}, match)
	require.Len(t, got, 3)
	assert.False(t, cut)
	assert.Equal(t, 3, got[0].Line, "line numbers are 1-based positions in the input, blank lines included")
	assert.Equal(t, "error", got[0].Level)
	assert.Equal(t, []string{lines[1]}, got[0].Before)
	assert.Equal(t, []string{lines[3]}, got[0].After)
	assert.Equal(t, []string{lines[4]}, got[2].Before)
	assert.Empty(t, got[2].After, "no context past the end of the input")

	got, cut = logsSearchLinesSlice(lines, logsSearchParams{Limit: 10, Context: 50}, match)
	assert.Len(t, got[0].Before, 2, "context before is clamped at the start")
	assert.Len(t, got[0].After, 3)
	assert.False(t, cut)

	got, cut = logsSearchLinesSlice(lines, logsSearchParams{Limit: 2}, match)
	assert.Len(t, got, 2)
	assert.True(t, cut, "a third match beyond the limit marks the result truncated")
	assert.Empty(t, got[0].Before)

	got, cut = logsSearchLinesSlice(lines, logsSearchParams{Limit: 2}, func(string) bool { return false })
	assert.NotNil(t, got)
	assert.Empty(t, got)
	assert.False(t, cut)

	got, _ = logsSearchLinesSlice(lines, logsSearchParams{Limit: 10, Level: "info"}, func(string) bool { return true })
	require.Len(t, got, 2)
	assert.Equal(t, "INFO boot", got[0].Text)
}

func TestCov2OpsLogsSearchStreamLimits(t *testing.T) {
	ctx := context.Background()
	match, err := logsCompileMatcher("needle", false, false, false)
	require.NoError(t, err)
	params := logsSearchParams{Query: "needle", Limit: 5}

	// Blank lines are skipped and not counted.
	cli := cov2OpsLogsClient(t, cov2OpsLogsText("a\n\nneedle b\n\n"))
	resp, err := logsSearchContainerStream(ctx, cli, "x", true, params, match)
	require.NoError(t, err)
	assert.Equal(t, 2, resp.ScannedLines)
	assert.Equal(t, 1, resp.TotalMatches)
	assert.False(t, resp.Truncated)

	// Past the scan-line cap the search stops and says so.
	many := &cov2OpsLogsRepeat{line: []byte("x\n"), remaining: logsMaxSearchScanLines + 10}
	cli = cov2OpsLogsClient(t, func() io.ReadCloser { return io.NopCloser(many) })
	resp, err = logsSearchContainerStream(ctx, cli, "x", true, params, match)
	require.NoError(t, err)
	assert.True(t, resp.Truncated)
	assert.Equal(t, logsMaxSearchScanLines+1, resp.ScannedLines)

	// Past the byte cap too.
	wide := &cov2OpsLogsRepeat{line: []byte(strings.Repeat("w", 4095) + "\n"), remaining: (logsMaxSearchScanBytes / 4096) + 32}
	cli = cov2OpsLogsClient(t, func() io.ReadCloser { return io.NopCloser(wide) })
	resp, err = logsSearchContainerStream(ctx, cli, "x", true, params, match)
	require.NoError(t, err)
	assert.True(t, resp.Truncated)
	assert.GreaterOrEqual(t, resp.ScannedBytes, int64(logsMaxSearchScanBytes))

	// A stream that breaks is an error.
	cli = cov2OpsLogsClient(t, func() io.ReadCloser {
		return &cov2OpsLogsBody{r: strings.NewReader("needle\n"), err: errors.New("reset")}
	})
	_, err = logsSearchContainerStream(ctx, cli, "x", true, params, match)
	assert.EqualError(t, err, "reset")
}

func cov2OpsFleetSetSpoke(node string, conn *responderWSConn) {
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.Spokes[node] = conn
	cluster.GlobalHub.Unlock()
}

func cov2OpsLogsServer(t *testing.T, cli *client.Client) *echo.Echo {
	t.Helper()
	e := echo.New()
	g := e.Group("/api")
	g.Use(fleetTestAuth)
	g.GET("/containers/:id/logs/search", handleGETContainersIdLogsSearch(cli))
	g.POST("/logs/search", handlePOSTLogsCrossSearch(cli))
	return e
}

func TestCov2OpsLogsSearchHandlerInspectFailure(t *testing.T) {
	setupMCPAuthzDB(t)
	docker := covLogsDocker()
	// The container lists fine but cannot be inspected any more.
	var routes []covPlatRoute
	for _, r := range docker.routes {
		if !strings.HasSuffix(r.suffix, "/json") || r.suffix == "/containers/json" {
			routes = append(routes, r)
		}
	}
	docker.routes = routes
	e := cov2OpsLogsServer(t, docker.client(t))
	rec := fleetDo(e, mcpAdmin, http.MethodGet, "/api/containers/web-id/logs/search?q=error", "")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
}

func TestCov2OpsLogsCrossSearchRemoteSpokes(t *testing.T) {
	fleetTestHubMode(t)
	docker := covLogsDocker()
	e := cov2OpsLogsServer(t, docker.client(t))

	var mu sync.Mutex
	var until []interface{}
	reply := map[string]func() (json.RawMessage, string){}
	newSpoke := func() *responderWSConn {
		return &responderWSConn{handle: func(action string, data json.RawMessage) (json.RawMessage, string) {
			var payload map[string]interface{}
			_ = json.Unmarshal(data, &payload)
			mu.Lock()
			until = append(until, payload["until"])
			mu.Unlock()
			return reply[payload["container_id"].(string)]()
		}}
	}
	caps := fleetAllCapabilities()
	fleetSeedNode("edge-a", caps, fleetInventoryItem("ra", "remote-a", "img", "running", nil))
	fleetSeedNode("edge-b", caps, fleetInventoryItem("rb", "remote-b", "img", "running", nil))
	fleetSeedNode("edge-c", caps, fleetInventoryItem("rc", "remote-c", "img", "running", nil))
	fleetSeedNode("edge-d", caps, fleetInventoryItem("rd", "remote-d", "img", "running", nil))
	conn := newSpoke()
	for _, node := range []string{"edge-a", "edge-b", "edge-c", "edge-d"} {
		cov2OpsFleetSetSpoke(node, conn)
	}
	reply["ra"] = func() (json.RawMessage, string) {
		return json.RawMessage(`{"lines":["2026-01-01T00:00:01Z INFO ok","2026-01-01T00:00:02Z ERROR remote boom","2026-01-01T00:00:03Z ERROR late boom"],"truncated":true}`), ""
	}
	reply["rb"] = func() (json.RawMessage, string) { return json.RawMessage(`<garbage>`), "" }
	reply["rc"] = func() (json.RawMessage, string) { return nil, "spoke exploded" }
	reply["rd"] = func() (json.RawMessage, string) {
		return json.RawMessage(`{"lines":["2026-01-01T00:00:01Z INFO nothing here"]}`), ""
	}

	rec := fleetDo(e, mcpAdmin, http.MethodPost, "/api/logs/search",
		`{"q":"boom","containers":["remote-a","remote-b","remote-c","remote-d","web"],"until":"2026-01-01T00:00:02.5Z","context":1}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out logsCrossSearchResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))

	require.Len(t, out.Results, 1, "only containers with matches are listed; the web container has none")
	assert.Equal(t, "remote-a", out.Results[0].ContainerName)
	assert.Equal(t, "edge-a", out.Results[0].NodeID)
	assert.True(t, out.Results[0].Truncated, "the spoke's truncation flag is passed on")
	require.Len(t, out.Results[0].Matches, 1, "lines after 'until' are filtered out")
	assert.Equal(t, "ERROR remote boom", out.Results[0].Matches[0].Text)
	assert.Equal(t, []string{"2026-01-01T00:00:01Z INFO ok"}, out.Results[0].Matches[0].Before)

	reasons := map[string]string{}
	for _, u := range out.Unsearched {
		reasons[u.ContainerName] = u.Reason
	}
	assert.Equal(t, map[string]string{
		"remote-b": "invalid spoke log response",
		"remote-c": "spoke log history fetch failed",
	}, reasons)
	mu.Lock()
	assert.Contains(t, until, "2026-01-01T00:00:02.5Z", "the time bound is forwarded to the spoke")
	mu.Unlock()

	// Local and remote matches are both returned, ordered by node then name.
	rec = fleetDo(e, mcpAdmin, http.MethodPost, "/api/logs/search", `{"q":"error","containers":["remote-a","web"]}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.Len(t, out.Results, 2)
	assert.LessOrEqual(t, out.Results[0].NodeID, out.Results[1].NodeID)
	var names []string
	for _, r := range out.Results {
		names = append(names, r.ContainerName)
	}
	assert.ElementsMatch(t, []string{"web", "remote-a"}, names)
}

// TestCov2OpsLogsCrossSearchTimeBudget makes the concurrency slots busy and
// cancels the request: containers still waiting for a slot are reported as
// unsearched instead of being dropped.
func TestCov2OpsLogsCrossSearchTimeBudget(t *testing.T) {
	fleetTestHubMode(t)
	e := cov2OpsLogsServer(t, covLogsDocker().client(t))

	started := make(chan struct{}, 32)
	release := make(chan struct{})
	conn := &responderWSConn{handle: func(string, json.RawMessage) (json.RawMessage, string) {
		started <- struct{}{}
		<-release
		return json.RawMessage(`{"lines":[]}`), ""
	}}
	var names []string
	for i := 0; i < logsCrossConcurrency+2; i++ {
		node := "edge-" + strconv.Itoa(i)
		name := "remote-" + strconv.Itoa(i)
		fleetSeedNode(node, fleetAllCapabilities(), fleetInventoryItem("r"+strconv.Itoa(i), name, "img", "running", nil))
		cov2OpsFleetSetSpoke(node, conn)
		names = append(names, `"`+name+`"`)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodPost, "/api/logs/search", strings.NewReader(`{"q":"x","containers":[`+strings.Join(names, ",")+`]}`)).WithContext(ctx)
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	req.Header.Set("X-Test-User", strconv.Itoa(mcpAdmin))
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { e.ServeHTTP(rec, req); close(done) }()

	for i := 0; i < logsCrossConcurrency; i++ {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("remote searches did not start")
		}
	}
	time.Sleep(50 * time.Millisecond) // let the waiting searches reach their slot wait
	cancel()
	time.Sleep(20 * time.Millisecond)
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("search did not finish")
	}

	var out logsCrossSearchResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	budget := 0
	for _, u := range out.Unsearched {
		if u.Reason == "search time budget exceeded" {
			budget++
		}
	}
	assert.GreaterOrEqual(t, budget, 1, "containers that never got a slot are reported: %+v", out.Unsearched)
}
