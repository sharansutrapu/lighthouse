package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v4"
)

// WSConn is the subset of *websocket.Conn methods used by the hub/spoke
// protocol, extracted as an interface so tests can substitute a fake connection.
type WSConn interface {
	ReadMessage() (int, []byte, error)
	WriteJSON(v interface{}) error
	WriteMessage(messageType int, data []byte) error
	Close() error
}

var upgraderFunc = func(w http.ResponseWriter, r *http.Request) (WSConn, error) {
	// Spokes are not browsers and authenticate with a bearer credential before
	// the upgrade, so there is no ambient browser credential for an
	// origin check to protect.
	u := websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool { return true },
	}
	return u.Upgrade(w, r, nil)
}

// Hub maintains the state of connected Spokes
type Hub struct {
	sync.RWMutex
	Spokes              map[string]WSConn
	SpokeWriteLocks     map[string]*sync.Mutex
	SpokeContainers     map[string][]map[string]interface{}
	SpokeLastSeen       map[string]time.Time
	SpokeCapabilities   map[string]map[string]bool
	ExecStreams         map[string]WSConn // maps exec_id to UI websocket
	LogStreams          map[string]WSConn // maps stream_id to UI websocket
	ExecStreamNodes     map[string]string
	LogStreamNodes      map[string]string
	PendingRequests     map[string]chan RPCResponse
	PendingRequestNodes map[string]string
	CommandResults      map[string]CommandResult // container_id -> most recent dispatched command outcome

	reg     *nodeRegistry // what the hub remembers about its nodes; see registry.go
	regOnce sync.Once
}

var requestSequence uint64

// NodeStatus is the read-only topology snapshot exposed by the Hub API.
type NodeStatus struct {
	ID             string            `json:"id"`
	Connected      bool              `json:"connected"`
	LastSeen       time.Time         `json:"last_seen"`
	ContainerCount int               `json:"container_count"`
	Capabilities   []string          `json:"capabilities"`
	DisplayName    string            `json:"display_name,omitempty"`
	Labels         map[string]string `json:"labels"`
	Maintenance    bool              `json:"maintenance"`
	Version        string            `json:"version,omitempty"`
	LastIP         string            `json:"last_ip,omitempty"`
	AuthMethod     string            `json:"auth_method,omitempty"`
	Policy         map[string]bool   `json:"policy,omitempty"`
}

// CommandResult is the outcome of a command dispatched to a Spoke, reported
// back over the same WebSocket so a failure is never silently treated as success.
type CommandResult struct {
	Action string `json:"action"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// RPCResponse is one correlated response to a Hub request sent to a Spoke.
type RPCResponse struct {
	RequestID string          `json:"request_id"`
	Data      json.RawMessage `json:"data,omitempty"`
	Error     string          `json:"error,omitempty"`
}

var GlobalHub = &Hub{
	Spokes:              make(map[string]WSConn),
	SpokeWriteLocks:     make(map[string]*sync.Mutex),
	SpokeContainers:     make(map[string][]map[string]interface{}),
	SpokeLastSeen:       make(map[string]time.Time),
	SpokeCapabilities:   make(map[string]map[string]bool),
	ExecStreams:         make(map[string]WSConn),
	LogStreams:          make(map[string]WSConn),
	ExecStreamNodes:     make(map[string]string),
	LogStreamNodes:      make(map[string]string),
	PendingRequests:     make(map[string]chan RPCResponse),
	PendingRequestNodes: make(map[string]string),
	CommandResults:      make(map[string]CommandResult),
}

// RegisterHubRoutes attaches the spoke WebSocket endpoint. hubToken is the
// legacy shared credential; enrolled per-node tokens are checked against the
// database (see authenticateSpoke).
func RegisterHubRoutes(e *echo.Echo, hubToken string) {
	e.GET("/api/spoke/connect", spokeConnectHandler(hubToken))
}

// handleSpokeMessage processes multiplexed data from Spokes
func handleSpokeMessage(nodeID string, msg []byte) {
	var payload struct {
		Type        string          `json:"type"`
		ContainerID string          `json:"container_id,omitempty"`
		ExecID      string          `json:"exec_id,omitempty"`
		RequestID   string          `json:"request_id,omitempty"`
		Hash        string          `json:"hash,omitempty"`
		Data        json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(msg, &payload); err != nil {
		return
	}

	touchSpoke(nodeID)

	switch payload.Type {
	case "capabilities":
		handleCapabilities(nodeID, payload.Data)
	case "containers":
		handleInventory(nodeID, payload.Data, payload.Hash)
	case "containers_unchanged":
		handleInventoryUnchanged(nodeID, payload.Data)
	case "stat", "container_stat":
		handleContainerStat(nodeID, payload.Data)
	case "live_stats":
		handleLiveStats(nodeID, payload.Data)
	case "system_stat":
		handleSystemStat(nodeID, payload.Data)
	case "scan_result":
		handleScanResult(nodeID, payload.Data)
	case "audit":
		handleSpokeAudit(nodeID, payload.Data)
	case "exec_output", "exec_error", "exec_end":
		handleExecMessage(nodeID, payload.Type, payload.ExecID, payload.Data)
	case "log_output", "log_error", "log_end":
		handleLogMessage(nodeID, payload.Type, payload.Data)
	case "response":
		handleResponse(nodeID, payload.RequestID, payload.Data)
	case "command_result":
		handleCommandResult(nodeID, payload.Data)
	}
}

// touchSpoke records that a message just arrived from a spoke. The deferred
// unlock keeps a crash in here from leaving the hub locked.
func touchSpoke(nodeID string) {
	GlobalHub.Lock()
	defer GlobalHub.Unlock()
	GlobalHub.SpokeLastSeen[nodeID] = time.Now()
}

// SnapshotSpokes returns a stable, sorted copy of the Hub's known spoke state:
// every node seen by this process plus every node remembered by the registry,
// so a node that is offline (or the whole fleet after a hub restart) still
// appears with its last-seen time.
func SnapshotSpokes() []NodeStatus {
	known := KnownNodes()

	GlobalHub.RLock()
	defer GlobalHub.RUnlock()

	registered := make(map[string]NodeInfo, len(known))
	for _, info := range known {
		registered[info.ID] = info
	}
	nodes := make([]NodeStatus, 0, len(GlobalHub.SpokeLastSeen)+len(known))
	add := func(nodeID string, lastSeen time.Time) {
		_, connected := GlobalHub.Spokes[nodeID]
		info := registered[nodeID]
		delete(registered, nodeID)
		if info.Labels == nil {
			info.Labels = map[string]string{}
		}
		nodes = append(nodes, NodeStatus{
			ID:             nodeID,
			Connected:      connected,
			LastSeen:       lastSeen,
			ContainerCount: len(GlobalHub.SpokeContainers[nodeID]),
			Capabilities:   spokeCapabilitiesLocked(nodeID),
			DisplayName:    info.DisplayName,
			Labels:         info.Labels,
			Maintenance:    info.Maintenance,
			Version:        info.Version,
			LastIP:         info.LastIP,
			AuthMethod:     info.AuthMethod,
			Policy:         info.Policy,
		})
	}
	for nodeID, lastSeen := range GlobalHub.SpokeLastSeen {
		add(nodeID, lastSeen)
	}
	for nodeID, info := range registered {
		add(nodeID, info.LastSeenAt)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	return nodes
}

var legacySpokeCapabilities = []string{"list", "metrics", "logs"}

func spokeCapabilitiesLocked(nodeID string) []string {
	capabilityMap, announced := GlobalHub.SpokeCapabilities[nodeID]
	if !announced {
		return append([]string(nil), legacySpokeCapabilities...)
	}
	capabilities := make([]string, 0, len(capabilityMap))
	for capability := range capabilityMap {
		capabilities = append(capabilities, capability)
	}
	sort.Strings(capabilities)
	return capabilities
}

// SpokeSupports reports whether a spoke announced support for a protocol
// feature. Unannounced legacy spokes retain only the pre-RPC feature set.
func SpokeSupports(nodeID, capability string) bool {
	GlobalHub.RLock()
	defer GlobalHub.RUnlock()
	capabilityMap, announced := GlobalHub.SpokeCapabilities[nodeID]
	if announced {
		return capabilityMap[capability]
	}
	for _, legacyCapability := range legacySpokeCapabilities {
		if legacyCapability == capability {
			return true
		}
	}
	return false
}

// RegisterLogStream binds a browser WebSocket to one remote stream ID. The
// connection is wrapped in a bounded writer so a slow browser cannot stall the
// spoke's read loop (see streamSink).
func RegisterLogStream(streamID string, ws WSConn) {
	GlobalHub.Lock()
	GlobalHub.LogStreams[streamID] = wrapSink(ws)
	GlobalHub.Unlock()
}

// RegisterExecStream binds a browser terminal WebSocket to one remote exec ID.
func RegisterExecStream(execID string, ws WSConn) {
	GlobalHub.Lock()
	GlobalHub.ExecStreams[execID] = wrapSink(ws)
	GlobalHub.Unlock()
}

// UnregisterExecStream releases a browser terminal binding.
func UnregisterExecStream(execID string) {
	GlobalHub.Lock()
	stream := GlobalHub.ExecStreams[execID]
	delete(GlobalHub.ExecStreams, execID)
	delete(GlobalHub.ExecStreamNodes, execID)
	GlobalHub.Unlock()
	releaseStream(stream)
}

// UnregisterLogStream releases a browser WebSocket binding.
func UnregisterLogStream(streamID string) {
	GlobalHub.Lock()
	stream := GlobalHub.LogStreams[streamID]
	delete(GlobalHub.LogStreams, streamID)
	delete(GlobalHub.LogStreamNodes, streamID)
	GlobalHub.Unlock()
	releaseStream(stream)
}

func (hub *Hub) detachStreamsLocked(nodeID string) []WSConn {
	var streams []WSConn
	for execID, owner := range hub.ExecStreamNodes {
		if owner == nodeID {
			if stream := hub.ExecStreams[execID]; stream != nil {
				streams = append(streams, stream)
			}
			delete(hub.ExecStreams, execID)
			delete(hub.ExecStreamNodes, execID)
		}
	}
	for streamID, owner := range hub.LogStreamNodes {
		if owner == nodeID {
			if stream := hub.LogStreams[streamID]; stream != nil {
				streams = append(streams, stream)
			}
			delete(hub.LogStreams, streamID)
			delete(hub.LogStreamNodes, streamID)
		}
	}
	return streams
}

func sendStreamStart(nodeID, streamID string, execStream bool, payload interface{}) error {
	GlobalHub.Lock()
	ws, ok := GlobalHub.Spokes[nodeID]
	if !ok {
		GlobalHub.Unlock()
		return fmt.Errorf("spoke not connected")
	}
	if execStream && GlobalHub.ExecStreams[streamID] != nil {
		if GlobalHub.ExecStreamNodes == nil {
			GlobalHub.ExecStreamNodes = make(map[string]string)
		}
		GlobalHub.ExecStreamNodes[streamID] = nodeID
	} else if !execStream && GlobalHub.LogStreams[streamID] != nil {
		if GlobalHub.LogStreamNodes == nil {
			GlobalHub.LogStreamNodes = make(map[string]string)
		}
		GlobalHub.LogStreamNodes[streamID] = nodeID
	}
	writeLock := GlobalHub.spokeWriteLockLocked(nodeID)
	GlobalHub.Unlock()
	return writeSpokeMessage(ws, writeLock, payload)
}

func writeToSpoke(nodeID string, payload interface{}) error {
	GlobalHub.Lock()
	ws, ok := GlobalHub.Spokes[nodeID]
	if !ok {
		GlobalHub.Unlock()
		return fmt.Errorf("spoke not connected")
	}
	writeLock := GlobalHub.spokeWriteLockLocked(nodeID)
	GlobalHub.Unlock()
	return writeSpokeMessage(ws, writeLock, payload)
}

func (hub *Hub) spokeWriteLockLocked(nodeID string) *sync.Mutex {
	if hub.SpokeWriteLocks == nil {
		hub.SpokeWriteLocks = make(map[string]*sync.Mutex)
	}
	if hub.SpokeWriteLocks[nodeID] == nil {
		hub.SpokeWriteLocks[nodeID] = &sync.Mutex{}
	}
	return hub.SpokeWriteLocks[nodeID]
}

func setSocketWriteDeadline(ws WSConn) error {
	if connection, ok := ws.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return connection.SetWriteDeadline(time.Now().Add(10 * time.Second))
	}
	return nil
}

func writeSpokeMessage(ws WSConn, writeLock *sync.Mutex, payload interface{}) error {
	writeLock.Lock()
	defer writeLock.Unlock()
	err := setSocketWriteDeadline(ws)
	if err == nil {
		err = ws.WriteJSON(payload)
	}
	if err != nil {
		_ = ws.Close()
	}
	return err
}

// SendLogStart asks a spoke to start following one container's logs.
func SendLogStart(nodeID, streamID, containerID string) error {
	return sendStreamStart(nodeID, streamID, false, map[string]string{
		"type":         "log_start",
		"stream_id":    streamID,
		"container_id": containerID,
	})
}

// SendLogStop cancels a previously started spoke log stream.
func SendLogStop(nodeID, streamID string) error {
	return writeToSpoke(nodeID, map[string]string{
		"type":      "log_stop",
		"stream_id": streamID,
	})
}

// SendStatsStart asks a spoke to relay Docker's live stats for one container.
// Samples arrive as newline-delimited JSON on the stream, exactly like log
// output, and the stream is stopped with SendLogStop.
func SendStatsStart(nodeID, streamID, containerID string) error {
	return sendStreamStart(nodeID, streamID, false, map[string]string{
		"type":         "stats_start",
		"stream_id":    streamID,
		"container_id": containerID,
	})
}

// SendExecStart asks a spoke to create and attach a TTY session.
func SendExecStart(nodeID, execID, containerID, shell string) error {
	return sendStreamStart(nodeID, execID, true, map[string]string{
		"type":         "exec_start",
		"exec_id":      execID,
		"container_id": containerID,
		"shell":        shell,
	})
}

// SendExecStop closes a remote TTY session.
func SendExecStop(nodeID, execID string) error {
	return writeToSpoke(nodeID, map[string]string{
		"type":    "exec_stop",
		"exec_id": execID,
	})
}

// ConnectedSpokeIDs returns a stable list of currently connected spokes.
func ConnectedSpokeIDs() []string {
	GlobalHub.RLock()
	defer GlobalHub.RUnlock()
	nodeIDs := make([]string, 0, len(GlobalHub.Spokes))
	for nodeID := range GlobalHub.Spokes {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Strings(nodeIDs)
	return nodeIDs
}

// ConnectedSpokeIDsWithCapability returns connected spokes that explicitly
// support a feature introduced after the legacy inventory protocol.
func ConnectedSpokeIDsWithCapability(capability string) []string {
	GlobalHub.RLock()
	defer GlobalHub.RUnlock()
	nodeIDs := make([]string, 0, len(GlobalHub.Spokes))
	for nodeID := range GlobalHub.Spokes {
		capabilityMap, announced := GlobalHub.SpokeCapabilities[nodeID]
		if announced && capabilityMap[capability] {
			nodeIDs = append(nodeIDs, nodeID)
		}
	}
	sort.Strings(nodeIDs)
	return nodeIDs
}

// CallSpoke sends one request over the persistent connection and waits for
// the response with the same request ID or for the caller's context to end.
func CallSpoke(ctx context.Context, nodeID, action string, data interface{}) (json.RawMessage, error) {
	requestID := fmt.Sprintf("%d-%d", time.Now().UnixNano(), atomic.AddUint64(&requestSequence, 1))
	responseChan := make(chan RPCResponse, 1)
	GlobalHub.Lock()
	GlobalHub.PendingRequests[requestID] = responseChan
	GlobalHub.PendingRequestNodes[requestID] = nodeID
	GlobalHub.Unlock()
	defer func() {
		GlobalHub.Lock()
		delete(GlobalHub.PendingRequests, requestID)
		delete(GlobalHub.PendingRequestNodes, requestID)
		GlobalHub.Unlock()
	}()

	if err := writeToSpoke(nodeID, map[string]interface{}{
		"type":       "request",
		"request_id": requestID,
		"action":     action,
		"data":       data,
	}); err != nil {
		return nil, err
	}

	select {
	case response := <-responseChan:
		if response.Error != "" {
			return nil, fmt.Errorf("%s", response.Error)
		}
		return response.Data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SendCommandToSpoke sends an action like start/stop/restart
func SendCommandToSpoke(nodeID, action, containerID string) error {
	payload := map[string]string{
		"type":         "command",
		"action":       action,
		"container_id": containerID,
	}
	return writeToSpoke(nodeID, payload)
}

// SendExecInput sends terminal input to a Spoke container
func SendExecInput(nodeID, execID string, input []byte) error {
	payload := map[string]interface{}{
		"type":    "exec_input",
		"exec_id": execID,
		"data":    input,
	}
	return writeToSpoke(nodeID, payload)
}

// SendExecResize forwards a terminal resize (columns x rows) to a Spoke exec session.
func SendExecResize(nodeID, execID string, cols, rows int) error {
	payload := map[string]interface{}{
		"type":    "exec_resize",
		"exec_id": execID,
		"cols":    cols,
		"rows":    rows,
	}
	return writeToSpoke(nodeID, payload)
}
