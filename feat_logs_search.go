package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lighthouse/cluster"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

const (
	logsMaxSearchQueryLen  = 512
	logsDefaultSearchLimit = 50
	logsMaxSearchResults   = 200
	logsMaxSearchContext   = 10
	logsMaxSearchScanBytes = 32 << 20 // 32 MiB per container
	logsMaxSearchScanLines = 200000
	logsSearchTimeout      = 15 * time.Second
	logsCrossTimeout       = 20 * time.Second
	logsMaxCrossContainers = 25
	logsCrossConcurrency   = 4
	logsCrossPerContainer  = 50
)

type logsSearchMatch struct {
	Line      int                    `json:"line"`
	Timestamp string                 `json:"timestamp,omitempty"`
	Text      string                 `json:"text"`
	Level     string                 `json:"level,omitempty"`
	Fields    map[string]interface{} `json:"fields,omitempty"`
	Before    []string               `json:"before,omitempty"`
	After     []string               `json:"after,omitempty"`
}

type logsSearchResponse struct {
	ContainerID   string            `json:"container_id"`
	ContainerName string            `json:"container_name"`
	Query         string            `json:"query"`
	Matches       []logsSearchMatch `json:"matches"`
	TotalMatches  int               `json:"total_matches"`
	Truncated     bool              `json:"truncated"`
	ScannedLines  int               `json:"scanned_lines"`
	ScannedBytes  int64             `json:"scanned_bytes"`
}

type logsCrossSearchRequest struct {
	Containers []string `json:"containers"`
	Project    string   `json:"project"`
	Label      string   `json:"label"`
	Query      string   `json:"q"`
	Regex      bool     `json:"regex"`
	Case       bool     `json:"case"`
	Word       bool     `json:"word"`
	Level      string   `json:"level"`
	Since      string   `json:"since"`
	Until      string   `json:"until"`
	Limit      int      `json:"limit"`
	Context    int      `json:"context"`
}

type logsCrossContainerResult struct {
	ContainerID   string            `json:"container_id"`
	ContainerName string            `json:"container_name"`
	NodeID        string            `json:"node_id,omitempty"`
	Matches       []logsSearchMatch `json:"matches"`
	Truncated     bool              `json:"truncated"`
}

type logsUnsearchedContainer struct {
	ContainerID   string `json:"container_id"`
	ContainerName string `json:"container_name"`
	NodeID        string `json:"node_id,omitempty"`
	Reason        string `json:"reason"`
}

type logsCrossSearchResponse struct {
	Query      string                     `json:"query"`
	Results    []logsCrossContainerResult `json:"results"`
	Unsearched []logsUnsearchedContainer  `json:"unsearched"`
	Truncated  bool                       `json:"truncated"`
}

type logsSearchParams struct {
	Query   string
	Regex   bool
	Case    bool
	Word    bool
	Level   string
	Since   logsCursor
	Until   logsCursor
	Limit   int
	Context int
}

// logsCompileMatcher builds a bounded matcher function. RE2 guarantees linear-time
// matching, and we additionally cap pattern length to logsMaxSearchQueryLen.
func logsCompileMatcher(query string, isRegex, caseSensitive, wholeWord bool) (func(string) bool, error) {
	if len(query) == 0 {
		return nil, fmt.Errorf("query 'q' is required")
	}
	if len(query) > logsMaxSearchQueryLen {
		return nil, fmt.Errorf("query exceeds maximum length of %d characters", logsMaxSearchQueryLen)
	}
	pattern := query
	if !isRegex {
		pattern = regexp.QuoteMeta(query)
	}
	if wholeWord {
		pattern = `\b(?:` + pattern + `)\b`
	}
	if !caseSensitive {
		pattern = `(?i)` + pattern
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid regex pattern: %v", err)
	}
	return func(s string) bool {
		return re.MatchString(logsStripANSI(s))
	}, nil
}

func logsBoolParam(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// logsFilterLinesByTime drops timestamped lines outside [since, until]; lines
// without a parsable timestamp are kept so stack-trace context survives.
func logsFilterLinesByTime(lines []string, since, until logsCursor) []string {
	if !since.set && !until.set {
		return lines
	}
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if ts, ok := logsParseTimestamp(l); ok {
			if since.set && ts.Before(since.ts) {
				continue
			}
			if until.set && ts.After(until.ts) {
				continue
			}
		}
		out = append(out, l)
	}
	return out
}

func logsSearchLinesSlice(lines []string, p logsSearchParams, matchFn func(string) bool) ([]logsSearchMatch, bool) {
	matches := make([]logsSearchMatch, 0)
	truncated := false
	for i, line := range lines {
		if line == "" {
			continue
		}
		parsed := logsParseLine(line)
		if p.Level != "" && parsed.Level != p.Level {
			continue
		}
		if !matchFn(parsed.Body) {
			continue
		}
		if len(matches) >= p.Limit {
			truncated = true
			break
		}
		var before []string
		if p.Context > 0 && i > 0 {
			start := i - p.Context
			if start < 0 {
				start = 0
			}
			before = append([]string(nil), lines[start:i]...)
		}
		var after []string
		if p.Context > 0 && i+1 < len(lines) {
			end := i + 1 + p.Context
			if end > len(lines) {
				end = len(lines)
			}
			after = append([]string(nil), lines[i+1:end]...)
		}
		matches = append(matches, logsSearchMatch{
			Line:      i + 1,
			Timestamp: parsed.Timestamp,
			Text:      parsed.Body,
			Level:     parsed.Level,
			Fields:    parsed.Fields,
			Before:    before,
			After:     after,
		})
	}
	return matches, truncated
}

func logsSearchContainerStream(ctx context.Context, cli *client.Client, containerID string, isTTY bool, p logsSearchParams, matchFn func(string) bool) (logsSearchResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, logsSearchTimeout)
	defer cancel()

	opts := client.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Timestamps: true,
		Follow:     false,
	}
	if p.Since.set {
		opts.Since = p.Since.ts.UTC().Format(time.RFC3339Nano)
	}
	if p.Until.set {
		opts.Until = p.Until.ts.UTC().Format(time.RFC3339Nano)
	}

	out, err := cli.ContainerLogs(ctx, containerID, opts)
	if err != nil {
		return logsSearchResponse{}, err
	}
	defer out.Close()

	resp := logsSearchResponse{
		ContainerID: containerID,
		Query:       p.Query,
		Matches:     make([]logsSearchMatch, 0),
	}

	beforeBuf := make([]string, 0, p.Context)
	pendingAfter := make([]int, 0) // indices into resp.Matches needing trailing context lines
	limitReached := false

	bytesRead, readErr := logsStreamReader(out, isTTY, logsMaxSearchScanBytes, func(line string) bool {
		if line == "" {
			return true
		}
		resp.ScannedLines++
		if resp.ScannedLines > logsMaxSearchScanLines {
			resp.Truncated = true
			return false
		}

		if p.Since.set || p.Until.set {
			if ts, ok := logsParseTimestamp(line); ok {
				if p.Since.set && ts.Before(p.Since.ts) {
					return true
				}
				if p.Until.set && ts.After(p.Until.ts) {
					return true
				}
			}
		}

		parsed := logsParseLine(line)

		// Fill trailing context for prior matches.
		if p.Context > 0 && len(pendingAfter) > 0 {
			stillPending := pendingAfter[:0]
			for _, idx := range pendingAfter {
				m := &resp.Matches[idx]
				if len(m.After) < p.Context {
					m.After = append(m.After, parsed.Body)
				}
				if len(m.After) < p.Context {
					stillPending = append(stillPending, idx)
				}
			}
			pendingAfter = stillPending
		}

		if limitReached {
			return len(pendingAfter) > 0
		}

		matched := matchFn(parsed.Body)
		if matched && p.Level != "" && parsed.Level != p.Level {
			matched = false
		}

		if matched {
			if len(resp.Matches) >= p.Limit {
				resp.Truncated = true
				limitReached = true
				return len(pendingAfter) > 0
			}
			var before []string
			if p.Context > 0 && len(beforeBuf) > 0 {
				before = append([]string(nil), beforeBuf...)
			}
			resp.Matches = append(resp.Matches, logsSearchMatch{
				Line:      resp.ScannedLines,
				Timestamp: parsed.Timestamp,
				Text:      parsed.Body,
				Level:     parsed.Level,
				Fields:    parsed.Fields,
				Before:    before,
			})
			if p.Context > 0 {
				pendingAfter = append(pendingAfter, len(resp.Matches)-1)
			}
		}

		if p.Context > 0 {
			if len(beforeBuf) >= p.Context {
				copy(beforeBuf, beforeBuf[1:])
				beforeBuf[len(beforeBuf)-1] = parsed.Body
			} else {
				beforeBuf = append(beforeBuf, parsed.Body)
			}
		}
		return true
	})

	resp.ScannedBytes = bytesRead
	if bytesRead >= logsMaxSearchScanBytes {
		resp.Truncated = true
	}
	resp.TotalMatches = len(resp.Matches)
	if readErr != nil {
		return logsSearchResponse{}, readErr
	}
	return resp, nil
}

func handleGETContainersIdLogsSearch(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		id := c.Param("id")
		target, accessErr := resolveVisibleContainer(c.Request().Context(), cli, claims.ID, claims.IsAdmin, true, id)
		if accessErr != nil {
			return jsonError(c, accessErr.Status, accessErr.Message)
		}

		q := c.QueryParam("q")
		isRegex := logsBoolParam(c.QueryParam("regex"))
		caseSens := logsBoolParam(c.QueryParam("case"))
		wholeWord := logsBoolParam(c.QueryParam("word"))
		level := logsNormalizeLevel(c.QueryParam("level"))

		matchFn, err := logsCompileMatcher(q, isRegex, caseSens, wholeWord)
		if err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}

		since, err := logsParseCursor(c.QueryParam("since"))
		if err != nil {
			return jsonError(c, http.StatusBadRequest, "Invalid 'since' timestamp format")
		}
		until, err := logsParseCursor(c.QueryParam("until"))
		if err != nil {
			return jsonError(c, http.StatusBadRequest, "Invalid 'until' timestamp format")
		}
		if since.set && until.set && since.ts.After(until.ts) {
			return jsonError(c, http.StatusBadRequest, "'since' must not be after 'until'")
		}

		limit := logsDefaultSearchLimit
		if rawLimit := c.QueryParam("limit"); rawLimit != "" {
			if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 {
				limit = n
			}
		}
		if limit > logsMaxSearchResults {
			limit = logsMaxSearchResults
		}

		ctxLines := 0
		if rawCtx := c.QueryParam("context"); rawCtx != "" {
			if n, err := strconv.Atoi(rawCtx); err == nil && n >= 0 {
				ctxLines = n
			}
		}
		if ctxLines > logsMaxSearchContext {
			ctxLines = logsMaxSearchContext
		}

		isTTY, err := logsInspectIsTTY(c.Request().Context(), cli, id)
		if err != nil {
			return jsonError(c, http.StatusNotFound, "Container not found")
		}

		params := logsSearchParams{
			Query:   q,
			Regex:   isRegex,
			Case:    caseSens,
			Word:    wholeWord,
			Level:   level,
			Since:   since,
			Until:   until,
			Limit:   limit,
			Context: ctxLines,
		}
		resp, err := logsSearchContainerStream(c.Request().Context(), cli, target.ID, isTTY, params, matchFn)
		if err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to search container logs")
		}
		resp.ContainerName = target.Name
		return c.JSON(http.StatusOK, resp)
	}
}

func logsMatchesCrossFilter(c accessContainer, req logsCrossSearchRequest) bool {
	if len(req.Containers) > 0 {
		matched := false
		for _, want := range req.Containers {
			want = strings.TrimSpace(want)
			if want == "" {
				continue
			}
			if c.ID == want || c.Name == want || (len(c.ID) >= 12 && len(want) >= 12 && strings.HasPrefix(c.ID, want)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if req.Project != "" {
		proj := ""
		if c.Labels != nil {
			proj = c.Labels["com.docker.compose.project"]
			if proj == "" {
				proj = c.Labels["lighthouse.project"]
			}
		}
		if !strings.EqualFold(proj, req.Project) {
			return false
		}
	}
	if req.Label != "" {
		if c.Labels == nil {
			return false
		}
		if k, v, hasEq := strings.Cut(req.Label, "="); hasEq {
			if c.Labels[k] != v {
				return false
			}
		} else {
			if _, ok := c.Labels[req.Label]; !ok {
				return false
			}
		}
	}
	return true
}

func handlePOSTLogsCrossSearch(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		var req logsCrossSearchRequest
		if !decodeStrictJSON(c, &req, 64<<10) {
			return nil
		}

		matchFn, err := logsCompileMatcher(req.Query, req.Regex, req.Case, req.Word)
		if err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		since, err := logsParseCursor(req.Since)
		if err != nil {
			return jsonError(c, http.StatusBadRequest, "Invalid 'since' timestamp format")
		}
		until, err := logsParseCursor(req.Until)
		if err != nil {
			return jsonError(c, http.StatusBadRequest, "Invalid 'until' timestamp format")
		}
		if since.set && until.set && since.ts.After(until.ts) {
			return jsonError(c, http.StatusBadRequest, "'since' must not be after 'until'")
		}

		limit := req.Limit
		if limit <= 0 {
			limit = logsCrossPerContainer
		}
		if limit > logsMaxSearchResults {
			limit = logsMaxSearchResults
		}
		ctxLines := req.Context
		if ctxLines < 0 {
			ctxLines = 0
		}
		if ctxLines > logsMaxSearchContext {
			ctxLines = logsMaxSearchContext
		}
		level := logsNormalizeLevel(req.Level)

		ctx, cancel := context.WithTimeout(c.Request().Context(), logsCrossTimeout)
		defer cancel()

		all, _, err := collectContainers(ctx, cli)
		if err != nil {
			return jsonError(c, http.StatusServiceUnavailable, "Docker unavailable")
		}
		visible := visibleContainers(claims, all)

		selected := make([]accessContainer, 0)
		truncated := false
		for _, cont := range visible {
			if !logsMatchesCrossFilter(cont, req) {
				continue
			}
			if len(selected) >= logsMaxCrossContainers {
				truncated = true
				break
			}
			selected = append(selected, cont)
		}

		params := logsSearchParams{
			Query:   req.Query,
			Regex:   req.Regex,
			Case:    req.Case,
			Word:    req.Word,
			Level:   level,
			Since:   since,
			Until:   until,
			Limit:   limit,
			Context: ctxLines,
		}

		results := make([]logsCrossContainerResult, 0)
		unsearched := make([]logsUnsearchedContainer, 0)
		var mu sync.Mutex

		sem := make(chan struct{}, logsCrossConcurrency)
		var wg sync.WaitGroup

		for _, cont := range selected {
			cont := cont
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					mu.Lock()
					unsearched = append(unsearched, logsUnsearchedContainer{
						ContainerID:   cont.ID,
						ContainerName: cont.Name,
						NodeID:        cont.NodeID,
						Reason:        "search time budget exceeded",
					})
					mu.Unlock()
					return
				}

				if cont.Remote {
					if !cluster.SpokeSupports(cont.NodeID, "logs_history") {
						mu.Lock()
						unsearched = append(unsearched, logsUnsearchedContainer{
							ContainerID:   cont.ID,
							ContainerName: cont.Name,
							NodeID:        cont.NodeID,
							Reason:        "remote spoke does not support log history",
						})
						mu.Unlock()
						return
					}
					raw, err := cluster.CallSpoke(ctx, cont.NodeID, "container_logs", map[string]interface{}{
						"container_id": cont.ID,
						"mode":         "page",
						"tail":         500,
						"until":        req.Until,
					})
					if err != nil {
						mu.Lock()
						unsearched = append(unsearched, logsUnsearchedContainer{
							ContainerID:   cont.ID,
							ContainerName: cont.Name,
							NodeID:        cont.NodeID,
							Reason:        "spoke log history fetch failed",
						})
						mu.Unlock()
						return
					}
					var page struct {
						Lines     []string `json:"lines"`
						Truncated bool     `json:"truncated"`
					}
					if err := json.Unmarshal(raw, &page); err != nil {
						mu.Lock()
						unsearched = append(unsearched, logsUnsearchedContainer{
							ContainerID:   cont.ID,
							ContainerName: cont.Name,
							NodeID:        cont.NodeID,
							Reason:        "invalid spoke log response",
						})
						mu.Unlock()
						return
					}
					matches, cut := logsSearchLinesSlice(logsFilterLinesByTime(page.Lines, since, until), params, matchFn)
					if len(matches) > 0 {
						mu.Lock()
						results = append(results, logsCrossContainerResult{
							ContainerID:   cont.ID,
							ContainerName: cont.Name,
							NodeID:        cont.NodeID,
							Matches:       matches,
							Truncated:     cut || page.Truncated,
						})
						mu.Unlock()
					}
					return
				}

				isTTY, err := logsInspectIsTTY(ctx, cli, cont.ID)
				if err != nil {
					mu.Lock()
					unsearched = append(unsearched, logsUnsearchedContainer{
						ContainerID:   cont.ID,
						ContainerName: cont.Name,
						NodeID:        cont.NodeID,
						Reason:        "container inspect failed",
					})
					mu.Unlock()
					return
				}
				res, err := logsSearchContainerStream(ctx, cli, cont.ID, isTTY, params, matchFn)
				if err != nil {
					mu.Lock()
					unsearched = append(unsearched, logsUnsearchedContainer{
						ContainerID:   cont.ID,
						ContainerName: cont.Name,
						NodeID:        cont.NodeID,
						Reason:        "log read failed",
					})
					mu.Unlock()
					return
				}
				if len(res.Matches) > 0 {
					mu.Lock()
					results = append(results, logsCrossContainerResult{
						ContainerID:   cont.ID,
						ContainerName: cont.Name,
						NodeID:        cont.NodeID,
						Matches:       res.Matches,
						Truncated:     res.Truncated,
					})
					mu.Unlock()
				}
			}()
		}
		wg.Wait()

		sort.Slice(results, func(i, j int) bool {
			if results[i].NodeID != results[j].NodeID {
				return results[i].NodeID < results[j].NodeID
			}
			return results[i].ContainerName < results[j].ContainerName
		})
		sort.Slice(unsearched, func(i, j int) bool {
			if unsearched[i].NodeID != unsearched[j].NodeID {
				return unsearched[i].NodeID < unsearched[j].NodeID
			}
			return unsearched[i].ContainerName < unsearched[j].ContainerName
		})

		return c.JSON(http.StatusOK, logsCrossSearchResponse{
			Query:      req.Query,
			Results:    results,
			Unsearched: unsearched,
			Truncated:  truncated,
		})
	}
}
