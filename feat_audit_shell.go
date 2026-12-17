package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
	"lighthouse/cluster"
	"lighthouse/db"
)

const (
	shellRecordingMaxBytes = 5 << 20 // 5 MiB uncompressed asciicast cap
	shellStatusActive      = "active"
	shellStatusEnded       = "ended"
	shellStatusTerminated  = "terminated"
)

// ShellSession records metadata for one interactive container shell session.
type ShellSession struct {
	ID            string     `gorm:"primaryKey;size:64" json:"id"`
	UserID        uint       `gorm:"index" json:"user_id"`
	Username      string     `gorm:"index" json:"username"`
	ContainerID   string     `gorm:"index" json:"container_id"`
	ContainerName string     `json:"container_name"`
	NodeID        string     `gorm:"index" json:"node_id"`
	Shell         string     `json:"shell"`
	StartedAt     time.Time  `gorm:"index" json:"started_at"`
	EndedAt       *time.Time `json:"ended_at"`
	DurationMs    int64      `json:"duration_ms"`
	Bytes         int64      `json:"bytes"`
	Truncated     bool       `json:"truncated"`
	Status        string     `gorm:"index;size:24" json:"status"` // active|ended|terminated
	RecordingSize int64      `json:"recording_size"`
	RecordInput   bool       `json:"record_input"`
}

// ShellRecording holds the gzip-compressed asciicast v2 stream for a session.
type ShellRecording struct {
	SessionID string    `gorm:"primaryKey;size:64"`
	Encoding  string    `gorm:"size:16"` // "gzip"
	Data      []byte    `gorm:"type:blob"`
	UpdatedAt time.Time `json:"updated_at"`
}

func init() {
	db.RegisterModels(&ShellSession{}, &ShellRecording{})
}

// activeShellHandle tracks a live WebSocket shell session for admin termination.
type activeShellHandle struct {
	id         string
	nodeID     string
	execID     string
	cancel     context.CancelFunc
	closeWS    func()
	terminated atomic.Bool
}

var activeShellRegistry = struct {
	sync.Mutex
	sessions map[string]*activeShellHandle
}{
	sessions: make(map[string]*activeShellHandle),
}

func registerActiveShellSession(h *activeShellHandle) {
	if h == nil || h.id == "" {
		return
	}
	activeShellRegistry.Lock()
	activeShellRegistry.sessions[h.id] = h
	activeShellRegistry.Unlock()
}

func unregisterActiveShellSession(id string) {
	activeShellRegistry.Lock()
	delete(activeShellRegistry.sessions, id)
	activeShellRegistry.Unlock()
}

func terminateActiveShellSession(id string) bool {
	activeShellRegistry.Lock()
	h := activeShellRegistry.sessions[id]
	activeShellRegistry.Unlock()
	if h == nil {
		return false
	}
	h.terminated.Store(true)
	if h.cancel != nil {
		h.cancel()
	}
	if h.nodeID != "" && h.execID != "" {
		_ = cluster.SendExecStop(h.nodeID, h.execID)
	}
	if h.closeWS != nil {
		h.closeWS()
	}
	return true
}

// auditSplitCompleteUTF8 buffers up to 3 trailing bytes of an incomplete UTF-8
// rune so 4 KiB reads never split multi-byte characters across frames.
func auditSplitCompleteUTF8(pending, chunk []byte) (string, []byte) {
	combined := make([]byte, 0, len(pending)+len(chunk))
	combined = append(combined, pending...)
	combined = append(combined, chunk...)
	if len(combined) == 0 {
		return "", nil
	}
	cut := len(combined)
	for back := 1; back <= 3 && back <= len(combined); back++ {
		tail := combined[len(combined)-back:]
		if utf8.RuneStart(tail[0]) {
			if !utf8.FullRune(tail) {
				cut = len(combined) - back
			}
			break
		}
	}
	rest := append([]byte(nil), combined[cut:]...)
	valid := strings.ToValidUTF8(string(combined[:cut]), "\uFFFD")
	return valid, rest
}

// auditAsciicastRecorder builds an asciicast v2 stream capped at 5 MiB.
type auditAsciicastRecorder struct {
	mu          sync.Mutex
	startedAt   time.Time
	recordInput bool
	buf         bytes.Buffer
	totalBytes  int64
	truncated   bool
	maxBytes    int
	outPending  []byte
	inPending   []byte
}

func newAuditAsciicastRecorder(containerName, shell string, width, height int, recordInput bool) *auditAsciicastRecorder {
	if width <= 0 {
		width = 80
	}
	if height <= 0 {
		height = 24
	}
	now := time.Now().UTC()
	rec := &auditAsciicastRecorder{
		startedAt:   now,
		recordInput: recordInput,
		maxBytes:    shellRecordingMaxBytes,
	}
	header := map[string]interface{}{
		"version":   2,
		"width":     width,
		"height":    height,
		"timestamp": now.Unix(),
		"title":     containerName,
		"env":       map[string]string{"SHELL": shell},
	}
	line, _ := json.Marshal(header)
	rec.buf.Write(line)
	rec.buf.WriteByte('\n')
	return rec
}

func (r *auditAsciicastRecorder) appendEventLocked(code, data string) {
	if r.truncated || data == "" {
		return
	}
	dt := time.Since(r.startedAt).Seconds()
	if dt < 0 {
		dt = 0
	}
	ev := [3]interface{}{dt, code, data}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	if r.buf.Len()+len(line)+1 > r.maxBytes {
		r.truncated = true
		return
	}
	r.buf.Write(line)
	r.buf.WriteByte('\n')
}

// RecordOutput appends terminal output bytes to the asciicast stream while
// preserving UTF-8 rune boundaries across chunks.
func (r *auditAsciicastRecorder) RecordOutput(data []byte) {
	if len(data) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.totalBytes += int64(len(data))
	valid, rest := auditSplitCompleteUTF8(r.outPending, data)
	r.outPending = rest
	if valid != "" {
		r.appendEventLocked("o", valid)
	}
}

// RecordInput appends terminal input bytes only if shell.record_input is true.
func (r *auditAsciicastRecorder) RecordInput(data []byte) {
	if len(data) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.recordInput {
		return
	}
	valid, rest := auditSplitCompleteUTF8(r.inPending, data)
	r.inPending = rest
	if valid != "" {
		r.appendEventLocked("i", valid)
	}
}

// RecordResize appends an asciicast v2 resize event ("r", "COLSxROWS").
func (r *auditAsciicastRecorder) RecordResize(cols, rows int) {
	if cols <= 0 || rows <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.appendEventLocked("r", fmt.Sprintf("%dx%d", cols, rows))
}

func (r *auditAsciicastRecorder) FlushAndCompress() (compressed []byte, rawBytes int64, truncated bool, err error) {
	r.mu.Lock()
	if len(r.outPending) > 0 {
		r.appendEventLocked("o", strings.ToValidUTF8(string(r.outPending), "\uFFFD"))
		r.outPending = nil
	}
	if len(r.inPending) > 0 && r.recordInput {
		r.appendEventLocked("i", strings.ToValidUTF8(string(r.inPending), "\uFFFD"))
		r.inPending = nil
	}
	raw := append([]byte(nil), r.buf.Bytes()...)
	rawBytes = r.totalBytes
	truncated = r.truncated
	r.mu.Unlock()

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(raw); err != nil {
		return nil, rawBytes, truncated, err
	}
	if err := gz.Close(); err != nil {
		return nil, rawBytes, truncated, err
	}
	return gzBuf.Bytes(), rawBytes, truncated, nil
}

// parseShellResizeControl parses a JSON terminal resize control frame:
// {"type":"resize","cols":120,"rows":40}.
func parseShellResizeControl(msg []byte) (cols, rows int, ok bool) {
	trimmed := bytes.TrimSpace(msg)
	if len(trimmed) < 2 || len(trimmed) > 256 || trimmed[0] != '{' {
		return 0, 0, false
	}
	var frame struct {
		Type string `json:"type"`
		Cols int    `json:"cols"`
		Rows int    `json:"rows"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&frame); err != nil {
		return 0, 0, false
	}
	if frame.Type != "resize" || frame.Cols < 1 || frame.Cols > 1000 || frame.Rows < 1 || frame.Rows > 500 {
		return 0, 0, false
	}
	return frame.Cols, frame.Rows, true
}

// shellRecorderSession binds a ShellSession DB row, active registry entry, and
// asciicast recorder for the lifetime of a shell WebSocket.
type shellRecorderSession struct {
	id          string
	userID      int
	username    string
	container   string
	containerID string
	nodeID      string
	shellCmd    string
	startedAt   time.Time
	recorder    *auditAsciicastRecorder
	handle      *activeShellHandle
	closeOnce   sync.Once
}

func beginShellSession(c echo.Context, userID int, username, containerID, containerName, nodeID, shellCmd, execID string, cancel context.CancelFunc, closeWS func()) *shellRecorderSession {
	sessionID := generateSecureCode()[:32]
	recordInput := false
	if db.GormDB != nil {
		recordInput = GetFeatureSettingBool(settingShellRecordInput, false)
	}
	now := time.Now().UTC()
	if nodeID == "" {
		nodeID = NodeID
		if nodeID == "" {
			nodeID = "local"
		}
	}

	row := ShellSession{
		ID:            sessionID,
		UserID:        uint(userID),
		Username:      username,
		ContainerID:   containerID,
		ContainerName: containerName,
		NodeID:        nodeID,
		Shell:         shellCmd,
		StartedAt:     now,
		Status:        shellStatusActive,
		RecordInput:   recordInput,
	}
	if db.GormDB != nil {
		_ = db.GormDB.Create(&row).Error
	}

	handle := &activeShellHandle{
		id:      sessionID,
		nodeID:  "",
		execID:  execID,
		cancel:  cancel,
		closeWS: closeWS,
	}
	if execID != "" {
		handle.nodeID = nodeID
	}
	registerActiveShellSession(handle)

	// Interactive shells are audited with "SHELL" so out-of-band exec detection
	// correlates them with docker exec events.
	logAuditDetailsCtx(c, userID, username, auditActionShellOpen, "Container:"+containerName, "Success",
		fmt.Sprintf("Opened an interactive shell (%s, session %s)", shellCmd, sessionID),
		fmt.Sprintf(`{"session_id":%q,"node_id":%q,"shell":%q,"record_input":%t}`, sessionID, nodeID, shellCmd, recordInput))

	return &shellRecorderSession{
		id:          sessionID,
		userID:      userID,
		username:    username,
		container:   containerName,
		containerID: containerID,
		nodeID:      nodeID,
		shellCmd:    shellCmd,
		startedAt:   now,
		recorder:    newAuditAsciicastRecorder(containerName, shellCmd, 80, 24, recordInput),
		handle:      handle,
	}
}

func (s *shellRecorderSession) Close(c echo.Context) {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		unregisterActiveShellSession(s.id)

		endedAt := time.Now().UTC()
		duration := endedAt.Sub(s.startedAt)
		if duration < 0 {
			duration = 0
		}
		compressed, totalBytes, truncated, err := s.recorder.FlushAndCompress()
		var recSize int64
		if err == nil && len(compressed) > 0 && db.GormDB != nil {
			recSize = int64(len(compressed))
			_ = db.GormDB.Save(&ShellRecording{
				SessionID: s.id,
				Encoding:  "gzip",
				Data:      compressed,
				UpdatedAt: endedAt,
			}).Error
		}

		finalStatus := shellStatusEnded
		if s.handle != nil && s.handle.terminated.Load() {
			finalStatus = shellStatusTerminated
		}

		if db.GormDB != nil {
			_ = db.GormDB.Model(&ShellSession{}).Where("id = ?", s.id).Updates(map[string]interface{}{
				"ended_at":       endedAt,
				"duration_ms":    duration.Milliseconds(),
				"bytes":          totalBytes,
				"truncated":      truncated,
				"recording_size": recSize,
				"status":         finalStatus,
			}).Error
		}

		logAuditDetailsCtx(c, s.userID, s.username, auditActionShellClose, "Container:"+s.container, "Success",
			fmt.Sprintf("Closed shell session %s (duration %dms, %d bytes, recording %d bytes)", s.id, duration.Milliseconds(), totalBytes, recSize),
			fmt.Sprintf(`{"session_id":%q,"duration_ms":%d,"bytes":%d,"recording_id":%q,"status":%q,"truncated":%t}`,
				s.id, duration.Milliseconds(), totalBytes, s.id, finalStatus, truncated))
	})
}

// shellRecordingWSConn wraps a browser WebSocket passed to cluster.RegisterExecStream
// so remote spoke shell output is captured into the asciicast recorder while
// keeping the underlying WSConn intact.
type shellRecordingWSConn struct {
	ws  *websocket.Conn
	rec *shellRecorderSession
}

func (w *shellRecordingWSConn) ReadMessage() (int, []byte, error) {
	return w.ws.ReadMessage()
}

func (w *shellRecordingWSConn) WriteJSON(v interface{}) error {
	return w.ws.WriteJSON(v)
}

func (w *shellRecordingWSConn) WriteMessage(messageType int, data []byte) error {
	if w.rec != nil && messageType == websocket.TextMessage {
		w.rec.recorder.RecordOutput(data)
	}
	return w.ws.WriteMessage(messageType, data)
}

func (w *shellRecordingWSConn) Close() error {
	return w.ws.Close()
}

// ─── Admin HTTP handlers ──────────────────────────────────────────────────────

func handleGETShellSessions() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := requireAuditAdmin(c); !ok {
			return nil
		}
		limit := 50
		if raw := strings.TrimSpace(c.QueryParam("limit")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "invalid limit"})
			}
			if n > 200 {
				n = 200
			}
			limit = n
		}

		q := db.GormDB.Model(&ShellSession{})
		if status := strings.TrimSpace(c.QueryParam("status")); status != "" {
			q = q.Where("LOWER(status) = LOWER(?)", status)
		}
		if user := strings.TrimSpace(c.QueryParam("user")); user != "" {
			q = q.Where("LOWER(username) = LOWER(?)", user)
		}
		if nodeID := strings.TrimSpace(c.QueryParam("node_id")); nodeID != "" {
			q = q.Where("node_id = ?", nodeID)
		}

		var sessions []ShellSession
		if err := q.Order("started_at DESC").Limit(limit).Find(&sessions).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch shell sessions"})
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"items":        sessions,
			"record_input": GetFeatureSettingBool(settingShellRecordInput, false),
		})
	}
}

func handlePOSTShellSessionTerminate() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := requireAuditAdmin(c)
		if !ok {
			return nil
		}
		id := strings.TrimSpace(c.Param("id"))
		if id == "" || len(id) > 64 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid session ID"})
		}

		var sess ShellSession
		if err := db.GormDB.Where("id = ?", id).First(&sess).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return c.JSON(http.StatusNotFound, map[string]string{"error": "Shell session not found"})
			}
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load shell session"})
		}

		liveTerminated := terminateActiveShellSession(id)
		if !liveTerminated && sess.Status != shellStatusActive {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Shell session is no longer active"})
		}

		now := time.Now().UTC()
		_ = db.GormDB.Model(&ShellSession{}).Where("id = ?", id).Updates(map[string]interface{}{
			"status":   shellStatusTerminated,
			"ended_at": now,
		}).Error

		logAuditCtx(c, admin.ID, admin.Username, auditActionShellTerminate,
			fmt.Sprintf("ShellSession:%s (%s)", id, sess.ContainerName), "Success",
			fmt.Sprintf("Administrator terminated shell session %s for user %s on %s", id, sess.Username, sess.ContainerName))

		return c.JSON(http.StatusOK, map[string]interface{}{
			"id":     id,
			"status": shellStatusTerminated,
		})
	}
}

func handleGETShellSessionCast() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := requireAuditAdmin(c)
		if !ok {
			return nil
		}
		id := strings.TrimSpace(c.Param("id"))
		if id == "" || len(id) > 64 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid session ID"})
		}

		var sess ShellSession
		if err := db.GormDB.Where("id = ?", id).First(&sess).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return c.JSON(http.StatusNotFound, map[string]string{"error": "Shell session not found"})
			}
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load shell session"})
		}

		var rec ShellRecording
		if err := db.GormDB.Where("session_id = ?", id).First(&rec).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return c.JSON(http.StatusNotFound, map[string]string{"error": "Recording not available for this session"})
			}
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load recording"})
		}

		var payload []byte
		if rec.Encoding == "gzip" {
			gz, err := gzip.NewReader(bytes.NewReader(rec.Data))
			if err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to decode recording"})
			}
			defer gz.Close()
			payload, err = io.ReadAll(io.LimitReader(gz, shellRecordingMaxBytes+64*1024))
			if err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to read recording"})
			}
		} else {
			payload = rec.Data
		}

		logAuditCtx(c, admin.ID, admin.Username, auditActionShellRecordingView,
			fmt.Sprintf("ShellSession:%s (%s)", id, sess.ContainerName), "Success",
			fmt.Sprintf("Viewed shell recording %s for user %s", id, sess.Username))

		c.Response().Header().Set("Cache-Control", "no-store")
		return c.Blob(http.StatusOK, "application/x-asciicast; charset=utf-8", payload)
	}
}
