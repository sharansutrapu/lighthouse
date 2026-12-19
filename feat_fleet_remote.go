package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v4"

	"lighthouse/cluster"
	"lighthouse/db"
)

// Remote parity: the container endpoints for logs, stats, history and resource
// limits answer for containers that live on a spoke as well as local ones.
//
// They are served by a middleware on the authenticated /api group: when the
// requested container resolves to exactly one remote container, the request is
// authorised against the caller's live permissions and answered here (through
// RPCs to the owning spoke, the hub's latest-stats cache, or stored history);
// everything else falls through to the existing local handlers unchanged. A
// spoke that does not announce the needed capability gets a clear 503 rather
// than a partial answer.

// fleetCallSpoke is cluster.CallSpoke, replaceable in tests.
var fleetCallSpoke = cluster.CallSpoke

type remoteHandler func(c echo.Context, claims *UserClaims, target cluster.SpokeContainer) error

var fleetRemoteRoutes = map[string]remoteHandler{
	http.MethodGet + " /api/containers/:id/logs":          remoteLogsPage,
	http.MethodGet + " /api/containers/:id/logs/count":    remoteLogsCount,
	http.MethodGet + " /api/containers/:id/logs/download": remoteLogsDownload,
	http.MethodGet + " /api/containers/:id/stats":         remoteStatsStream,
	http.MethodGet + " /api/containers/:id/stats-now":     remoteStatsNow,
	http.MethodGet + " /api/containers/:id/history":       remoteHistory,
	http.MethodPost + " /api/containers/:id/update":       remoteUpdate,
}

func fleetRemoteMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if LighthouseMode != "hub" {
				return next(c)
			}
			handler, ok := fleetRemoteRoutes[c.Request().Method+" "+c.Path()]
			if !ok {
				return next(c)
			}
			id := c.Param("id")
			if !isValidContainerID(id) {
				return next(c)
			}
			target, err := cluster.ResolveSpokeContainer(id)
			if err != nil {
				return next(c) // not a remote container (or an ambiguous reference): the local handlers decide
			}
			claims, ok := authorizeRemoteTarget(c, target)
			if !ok {
				return nil
			}
			return handler(c, claims, target)
		}
	}
}

// authorizeRemoteTarget applies the visibility model to a remote container the
// same way the local handlers do, re-reading the caller's permissions. A
// container the caller may not see is reported as not found, so its existence
// is not revealed. It writes the error response itself.
func authorizeRemoteTarget(c echo.Context, target cluster.SpokeContainer) (*UserClaims, bool) {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		return nil, false
	}
	fresh := *claims
	if err := refreshClaimsFromDBOpts(&fresh, false); err != nil {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Account is not active"})
		return nil, false
	}
	hidden := inspectContainerExcluded(fresh.IsAdmin, target.Name, target.Image) ||
		(!fresh.IsAdmin && (isLightHouseSelfContainer(target.Name, target.Image) || !matchesAuthorizedContainer(fresh.ID, target.Name)))
	if hidden {
		_ = c.JSON(http.StatusNotFound, map[string]string{"error": "Container not found"})
		return nil, false
	}
	return &fresh, true
}

func remoteUnsupported(c echo.Context, what string) error {
	return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Spoke upgrade required for " + what})
}

// remoteFailure reports an RPC failure without echoing arbitrary spoke text at
// length.
func remoteFailure(c echo.Context, err error) error {
	message := err.Error()
	if len(message) > 300 {
		message = message[:300]
	}
	return c.JSON(http.StatusBadGateway, map[string]string{"error": message})
}

func remoteCall(c echo.Context, node, action string, payload interface{}, timeout time.Duration) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(c.Request().Context(), timeout)
	defer cancel()
	return fleetCallSpoke(ctx, node, action, payload)
}

const logTruncatedHeader = "X-LightHouse-Log-Truncated"

func remoteLogsPage(c echo.Context, _ *UserClaims, target cluster.SpokeContainer) error {
	if !cluster.SpokeSupports(target.NodeID, "logs_history") {
		return remoteUnsupported(c, "remote log history")
	}
	until := c.QueryParam("until")
	if len(until) > 64 {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid 'until' timestamp format"})
	}
	tail, _ := strconv.Atoi(c.QueryParam("tail"))
	tail = min(max(tail, 0), logsMaxPageLimit)
	raw, err := remoteCall(c, target.NodeID, "container_logs", map[string]interface{}{
		"container_id": target.ID, "mode": "page", "until": until, "tail": tail,
	}, 30*time.Second)
	if err != nil {
		return remoteFailure(c, err)
	}
	var page struct {
		Lines     []string `json:"lines"`
		Truncated bool     `json:"truncated"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		return c.JSON(http.StatusBadGateway, map[string]string{"error": "Invalid response from spoke"})
	}
	if page.Lines == nil {
		page.Lines = []string{}
	}
	if page.Truncated {
		c.Response().Header().Set(logTruncatedHeader, "true")
	}
	return c.JSON(http.StatusOK, page.Lines)
}

func remoteLogsCount(c echo.Context, _ *UserClaims, target cluster.SpokeContainer) error {
	if !cluster.SpokeSupports(target.NodeID, "logs_history") {
		return remoteUnsupported(c, "remote log history")
	}
	raw, err := remoteCall(c, target.NodeID, "container_logs", map[string]interface{}{"container_id": target.ID, "mode": "count"}, 60*time.Second)
	if err != nil {
		return remoteFailure(c, err)
	}
	var count struct {
		Total     int64 `json:"total"`
		Truncated bool  `json:"truncated"`
	}
	if err := json.Unmarshal(raw, &count); err != nil {
		return c.JSON(http.StatusBadGateway, map[string]string{"error": "Invalid response from spoke"})
	}
	if count.Truncated {
		c.Response().Header().Set(logTruncatedHeader, "true")
	}
	return c.JSON(http.StatusOK, map[string]int64{"total": count.Total})
}

// remoteLogsDownload returns the newest part of a remote container's log. The
// spoke bounds what it sends; when the log is longer the response says so in a
// header and in its first line, so a truncated file is never mistaken for the
// whole history.
func remoteLogsDownload(c echo.Context, claims *UserClaims, target cluster.SpokeContainer) error {
	if !cluster.SpokeSupports(target.NodeID, "logs_history") {
		return remoteUnsupported(c, "remote log download")
	}
	raw, err := remoteCall(c, target.NodeID, "container_logs", map[string]interface{}{"container_id": target.ID, "mode": "download"}, 90*time.Second)
	if err != nil {
		return remoteFailure(c, err)
	}
	var download struct {
		Data      []byte `json:"data"`
		Truncated bool   `json:"truncated"`
	}
	if err := json.Unmarshal(raw, &download); err != nil {
		return c.JSON(http.StatusBadGateway, map[string]string{"error": "Invalid response from spoke"})
	}
	detail := fmt.Sprintf("Log export from %s", target.NodeID)
	body := download.Data
	if download.Truncated {
		detail += " (truncated: only the most recent output)"
		c.Response().Header().Set(logTruncatedHeader, "true")
		body = append([]byte("# LightHouse: older log output was omitted; this file holds only the most recent part.\n"), body...)
	}
	logAudit(claims.ID, claims.Username, "DOWNLOAD_LOGS", target.ID, "Success", detail)
	c.Response().Header().Set(echo.HeaderContentDisposition, "attachment; filename=\""+logsFilenameUnsafeRe.ReplaceAllString(target.ID, "_")+"_full.log\"")
	c.Response().Header().Set("X-Content-Type-Options", "nosniff")
	return c.Blob(http.StatusOK, "text/plain; charset=utf-8", body)
}

func remoteStatsNow(c echo.Context, _ *UserClaims, target cluster.SpokeContainer) error {
	if !cluster.SpokeSupports(target.NodeID, "live_stats") {
		return remoteUnsupported(c, "remote live stats")
	}
	live, ok := cluster.LatestStat(target.NodeID, target.ID)
	if !ok {
		return c.JSON(http.StatusOK, map[string]interface{}{
			"cpu": 0, "memory": 0, "net_rx": 0, "net_tx": 0, "disk_read": 0, "disk_write": 0, "pids": 0, "available": false,
		})
	}
	return c.JSON(http.StatusOK, map[string]interface{}{
		"cpu": live.CPU, "memory": live.Memory, "net_rx": live.NetRx, "net_tx": live.NetTx,
		"disk_read": live.DiskRead, "disk_write": live.DiskWrite, "pids": 0, "available": true,
	})
}

// httpStream lets a spoke's stream output flow into an HTTP response: it is the
// browser end of a stats stream, in place of a WebSocket.
type httpStream struct {
	mu      sync.Mutex
	w       http.ResponseWriter
	flusher http.Flusher
	closed  bool
	done    chan struct{}
}

func newHTTPStream(w http.ResponseWriter) *httpStream {
	flusher, _ := w.(http.Flusher)
	return &httpStream{w: w, flusher: flusher, done: make(chan struct{})}
}

var errStreamClosed = errors.New("stream closed")

func (s *httpStream) ReadMessage() (int, []byte, error) { return 0, nil, errStreamClosed }

func (s *httpStream) WriteJSON(v interface{}) error {
	encoded, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.WriteMessage(1, encoded)
}

func (s *httpStream) WriteMessage(_ int, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errStreamClosed
	}
	if _, err := s.w.Write(data); err != nil {
		return err
	}
	if s.flusher != nil {
		s.flusher.Flush()
	}
	return nil
}

func (s *httpStream) Close() error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.done)
	}
	s.mu.Unlock()
	return nil
}

// remoteStatsStream relays the owning spoke's live Docker stats as
// newline-delimited JSON, the format of the local stats endpoint.
func remoteStatsStream(c echo.Context, _ *UserClaims, target cluster.SpokeContainer) error {
	if !cluster.SpokeSupports(target.NodeID, "stats_stream") {
		return remoteUnsupported(c, "remote live stats")
	}
	stream := newHTTPStream(c.Response())
	streamID := generateSecureCode()
	cluster.RegisterLogStream(streamID, stream)
	defer cluster.UnregisterLogStream(streamID)
	defer stream.Close() // after the handler returns nothing may touch the response
	defer cluster.SendLogStop(target.NodeID, streamID)

	if err := cluster.SendStatsStart(target.NodeID, streamID, target.ID); err != nil {
		return c.JSON(http.StatusBadGateway, map[string]string{"error": "Remote spoke is not connected"})
	}
	c.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	c.Response().WriteHeader(http.StatusOK)

	ctx, cancel := context.WithTimeout(c.Request().Context(), 2*time.Hour)
	defer cancel()
	select {
	case <-ctx.Done():
	case <-stream.done:
	}
	return nil
}

// remoteHistory returns stored samples of a remote container, the same shape
// as the local history endpoint.
func remoteHistory(c echo.Context, _ *UserClaims, target cluster.SpokeContainer) error {
	query := db.GormDB.Where("container_id = ? AND node_id = ?", target.ID, target.NodeID)
	fromTime, fromErr := time.Parse(time.RFC3339Nano, c.QueryParam("from"))
	toTime, toErr := time.Parse(time.RFC3339Nano, c.QueryParam("to"))
	if fromErr == nil && toErr == nil {
		query = query.Where("timestamp BETWEEN ? AND ?", fromTime.UTC(), toTime.UTC())
	} else if window, err := time.ParseDuration(c.QueryParam("duration")); err == nil && window > 0 {
		query = query.Where("timestamp >= ?", time.Now().Add(-window))
	}
	var stats []db.Stat
	if err := query.Order("timestamp DESC").Limit(200).Find(&stats).Error; err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to query container history"})
	}
	results := make([]map[string]interface{}, 0, len(stats))
	for _, s := range stats {
		results = append(results, map[string]interface{}{
			"cpu": s.CPU, "memory": s.Memory, "net_rx": s.NetRxBytes, "net_tx": s.NetTxBytes,
			"disk_read": s.DiskReadBytes, "disk_write": s.DiskWriteBytes, "timestamp": s.Timestamp,
		})
	}
	return c.JSON(http.StatusOK, results)
}

// remoteUpdate retunes a remote container's resource limits (docker update on
// the spoke). The spoke applies its own policy as well; an administrator or an
// account with the start permission may ask, exactly as for local containers.
func remoteUpdate(c echo.Context, claims *UserClaims, target cluster.SpokeContainer) error {
	if !claims.IsAdmin && !claims.CanStart {
		return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
	}
	if !claims.IsAdmin && isLightHouseSelfContainer(target.Name, target.Image) {
		return c.JSON(http.StatusNotFound, map[string]string{"error": "Container not found"})
	}
	if !cluster.SpokeSupports(target.NodeID, "container_update") {
		return remoteUnsupported(c, "remote resource tuning")
	}
	var req ContainerUpdateRequest
	if !decodeFleetBody(c, &req) {
		return nil
	}
	if req.MemoryMB < 0 || req.MemorySwapMB < 0 || req.CPUShares < 0 || req.NanoCPUs < 0 {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid update payload"})
	}
	raw, err := remoteCall(c, target.NodeID, "container_update", map[string]interface{}{
		"container_id": target.ID, "memory_mb": req.MemoryMB, "memory_swap_mb": req.MemorySwapMB,
		"cpu_shares": req.CPUShares, "nano_cpus": req.NanoCPUs, "restart_policy": req.RestartPolicy,
	}, 30*time.Second)
	if err != nil {
		logAudit(claims.ID, claims.Username, "RESOURCE_TUNING", "Container:"+target.ID, "Error", "Spoke Error ("+target.NodeID+"): "+strings.TrimSpace(err.Error()))
		return remoteFailure(c, err)
	}
	var result struct {
		Warnings []string `json:"warnings"`
	}
	_ = json.Unmarshal(raw, &result)
	logAudit(claims.ID, claims.Username, "RESOURCE_TUNING", "Container:"+target.ID, "Success", fmt.Sprintf("Updated limits on %s: mem=%dMB, cpu_shares=%d", target.NodeID, req.MemoryMB, req.CPUShares))
	return c.JSON(http.StatusOK, map[string]interface{}{"message": "Container resources updated successfully", "warnings": result.Warnings})
}
