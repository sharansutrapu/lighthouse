package cluster

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"lighthouse/db"
	"lighthouse/scanner"
)

var spokeWs WSConn
var dialFunc = func(url string, requestHeader http.Header) (WSConn, error) {
	ws, resp, err := websocket.DefaultDialer.Dial(url, requestHeader)
	if err != nil && resp != nil {
		// The handshake answer says why (401 bad token, 429 rate limited, 400
		// bad node id); the generic "bad handshake" error hides it.
		status := resp.StatusCode
		_ = resp.Body.Close()
		return nil, fmt.Errorf("the hub refused the connection (HTTP %d)", status)
	}
	return ws, err
}
var dockerClient *client.Client
var spokeWriteMu sync.Mutex

var activeLogStreams = struct {
	sync.Mutex
	cancels map[string]context.CancelFunc
}{cancels: make(map[string]context.CancelFunc)}

type execConnection interface {
	Write([]byte) (int, error)
	Close() error
}

type activeExecSession struct {
	execID string
	conn   execConnection
	cancel context.CancelFunc
}

var activeExecSessions = struct {
	sync.Mutex
	sessions map[string]activeExecSession
	pending  map[string][][]byte
}{
	sessions: make(map[string]activeExecSession),
	pending:  make(map[string][][]byte),
}

var syncInterval = 5 * time.Second
var reconnectInterval = 5 * time.Second

// commandTimeout bounds one hub-dispatched start/stop/restart/delete.
const commandTimeout = 60 * time.Second

var agentRunning atomic.Bool

func init() {
	agentRunning.Store(true)
}

// SpokeVersion is the build version a spoke reports to its hub.
var SpokeVersion string

// hubSession holds what the connected hub announced in its hello message. A
// spoke uses a newer message type only when the hub listed it; a hub that
// never says hello is an older one and gets the legacy protocol.
var hubSession = struct {
	sync.RWMutex
	caps map[string]bool
}{caps: map[string]bool{}}

func setHubCapabilities(capabilities []string) {
	caps := make(map[string]bool, len(capabilities))
	for _, capability := range capabilities {
		caps[capability] = true
	}
	hubSession.Lock()
	hubSession.caps = caps
	hubSession.Unlock()
}

func hubSupports(capability string) bool {
	hubSession.RLock()
	defer hubSession.RUnlock()
	return hubSession.caps[capability]
}

// inventoryState remembers the last full inventory the spoke sent so that an
// unchanged one can be acknowledged with its hash instead of resent.
var inventoryState struct {
	sync.Mutex
	hash   string
	sentAt time.Time
}

// inventoryPush lets the hub ask for the full inventory right now.
var inventoryPush = make(chan struct{}, 1)

// fullInventoryEvery bounds how long the hub may rely on an unchanged marker.
var fullInventoryEvery = 5 * time.Minute

func requestInventoryPush() {
	select {
	case inventoryPush <- struct{}{}:
	default:
	}
}

// pushInventory sends the container list: in full when it changed (in the
// legacy "containers" format, plus a hash a newer hub can use), or as a few
// bytes when the hub has announced it understands the unchanged marker.
func pushInventory(items interface{}, force bool) {
	encoded, err := json.Marshal(items)
	if err != nil {
		return
	}
	sum := sha256.Sum256(encoded)
	hash := hex.EncodeToString(sum[:])
	inventoryState.Lock()
	unchanged := !force && hubSupports(hubCapInventoryHash) && inventoryState.hash == hash && time.Since(inventoryState.sentAt) < fullInventoryEvery
	inventoryState.Unlock()
	if unchanged {
		_ = pushToHub("containers_unchanged", map[string]string{"hash": hash})
		return
	}
	// json.RawMessage embeds the already-encoded list verbatim (see pushEnvelope).
	if err := pushEnvelope(map[string]interface{}{"type": "containers", "hash": hash, "data": json.RawMessage(encoded)}); err == nil {
		inventoryState.Lock()
		inventoryState.hash, inventoryState.sentAt = hash, time.Now()
		inventoryState.Unlock()
	}
}

func resetInventoryState() {
	inventoryState.Lock()
	inventoryState.hash = ""
	inventoryState.Unlock()
}

// baseSpokeCapabilities are the features every spoke of this protocol
// generation has had since capability negotiation was introduced.
var baseSpokeCapabilities = []string{"list", "metrics", "logs", "inspect", "actions", "scan", "shell", "resources"}

func spokeCapabilityList() []string {
	capabilities := append([]string(nil), baseSpokeCapabilities...)
	capabilities = append(capabilities, "audit", "inventory_hash", "live_stats", "stats_stream", "logs_history", "container_update")
	if composeAvailable() {
		capabilities = append(capabilities, "compose_up")
	}
	return capabilities
}

func spokeAnnouncement() map[string]interface{} {
	return map[string]interface{}{
		"protocol_version": protocolVersion,
		"capabilities":     spokeCapabilityList(),
		"version":          SpokeVersion,
		"policy":           spokePolicyReport(),
	}
}

func spokeConnectURL(hubURL, nodeID string) (string, error) {
	endpoint, err := url.Parse(strings.TrimSpace(hubURL))
	if err != nil {
		return "", fmt.Errorf("invalid HUB_URL")
	}
	switch strings.ToLower(endpoint.Scheme) {
	case "http", "ws":
		endpoint.Scheme = "ws"
	case "https", "wss":
		endpoint.Scheme = "wss"
	default:
		return "", fmt.Errorf("HUB_URL must use http, https, ws, or wss")
	}
	if endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" {
		return "", fmt.Errorf("HUB_URL must have a host and no embedded credentials or fragment")
	}
	endpoint.Path = strings.TrimRight(endpoint.Path, "/")
	if !strings.HasSuffix(endpoint.Path, "/api/spoke/connect") {
		endpoint.Path += "/api/spoke/connect"
	}
	endpoint.RawPath = ""
	query := endpoint.Query()
	query.Del("token")
	query.Set("node_id", nodeID)
	endpoint.RawQuery = query.Encode()
	return endpoint.String(), nil
}

// StartSpokeAgent connects to the Hub and handles communication
func StartSpokeAgent(hubURL, hubToken, nodeID string, cli *client.Client) {
	dockerClient = cli

	connectURL, err := spokeConnectURL(hubURL, nodeID)
	if err != nil {
		log.Printf("[Spoke] %v", err)
		return
	}
	if insecureHubURL(hubURL) && !envBool("HUB_ALLOW_INSECURE_WS") {
		log.Printf("[Spoke] Refusing to connect: this HUB_URL would send the hub credential over an unencrypted WebSocket. Use an https:// (or wss://) HUB_URL, or set HUB_ALLOW_INSECURE_WS=true to accept that on a network you trust.")
		return
	}
	requestHeader := http.Header{}
	requestHeader.Set("Authorization", "Bearer "+hubToken)

	attempt := 0
	for agentRunning.Load() {
		log.Printf("[Spoke] Connecting to Hub as node %s", nodeID)
		ws, err := dialFunc(connectURL, requestHeader)
		if err != nil {
			delay := reconnectDelay(attempt)
			attempt++
			log.Printf("[Spoke] Dial error: %v. Retrying in %s...", err, delay.Round(100*time.Millisecond))
			time.Sleep(delay)
			continue
		}
		connectedAt := time.Now()
		applyReadLimit(ws, spokeReadLimit())
		extend, stopHeartbeat := startHeartbeat(ws)

		spokeWriteMu.Lock()
		spokeWs = ws
		spokeWriteMu.Unlock()
		log.Printf("[Spoke] Connected to Hub successfully")
		clearHubCapabilities()
		resetInventoryState()
		resetSpokeAuditInflight()
		PushToHub("capabilities", spokeAnnouncement())

		// Start background syncer for container list
		ctx, cancel := context.WithCancel(context.Background())
		syncDone := make(chan struct{})
		syncEvery := syncInterval
		go func() {
			defer close(syncDone)
			ticker := time.NewTicker(syncEvery)
			defer ticker.Stop()
			syncContainers := func(force bool) {
				requestCtx, requestCancel := context.WithTimeout(ctx, 10*time.Second)
				defer requestCancel()
				res, err := cli.ContainerList(requestCtx, client.ContainerListOptions{All: true})
				if err == nil && ctx.Err() == nil {
					pushInventory(res.Items, force)
				}
			}
			syncContainers(true)
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					syncContainers(false)
				case <-inventoryPush:
					syncContainers(true)
				}
			}
		}()
		liveDone := make(chan struct{})
		go func() {
			defer close(liveDone)
			runLiveStats(ctx)
		}()

		// Listen for commands
		for {
			_, msg, err := ws.ReadMessage()
			if err != nil {
				log.Printf("[Spoke] Hub connection lost: %v", err)
				break
			}
			extend()
			handleHubMessage(msg)
		}

		stopHeartbeat()
		cancel()
		_ = ws.Close()
		<-syncDone
		<-liveDone
		cancelAllLogStreams()
		cancelAllExecSessions()
		spokeWriteMu.Lock()
		if spokeWs == ws {
			spokeWs = nil
		}
		spokeWriteMu.Unlock()
		clearHubCapabilities()
		if time.Since(connectedAt) >= stableConnection {
			attempt = 0
		} else {
			attempt++
		}
		time.Sleep(reconnectDelay(attempt))
	}
}

func clearHubCapabilities() {
	setHubCapabilities(nil)
	setHubMaxMessageBytes(0)
}

// PushToHub allows other packages (like collectStats) to push JSON messages
func PushToHub(msgType string, data interface{}) {
	_ = pushToHub(msgType, data)
}

// pushToHub is PushToHub for callers that need to know whether the message
// went out.
func pushToHub(msgType string, data interface{}) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}

	// json.RawMessage (not a bare []byte) is required here: encoding/json
	// base64-encodes plain []byte values, which would silently turn the
	// already-JSON-encoded `b` into an opaque base64 string on the wire —
	// handleSpokeMessage's json.Unmarshal(payload.Data, &X) would then fail
	// (silently, since its error return isn't checked) for every message
	// type, every time. json.RawMessage implements json.Marshaler so it is
	// embedded verbatim instead.
	return pushEnvelope(map[string]interface{}{
		"type": msgType,
		"data": json.RawMessage(b),
	})
}

func pushEnvelope(payload map[string]interface{}) error {
	spokeWriteMu.Lock()
	defer spokeWriteMu.Unlock()
	if spokeWs == nil {
		return fmt.Errorf("not connected to the hub")
	}
	err := setSocketWriteDeadline(spokeWs)
	if err == nil {
		err = spokeWs.WriteJSON(payload)
	}
	if err != nil {
		log.Printf("[Spoke] Write error: %v", err)
		_ = spokeWs.Close()
		spokeWs = nil
	}
	return err
}

// handleHubMessage dispatches one multiplexed JSON message received from the
// Hub over the spoke's WebSocket connection to the appropriate handler based
// on its "type" field.
func handleHubMessage(msg []byte) {
	var payload struct {
		Type        string          `json:"type"`
		Action      string          `json:"action,omitempty"`
		ContainerID string          `json:"container_id,omitempty"`
		ExecID      string          `json:"exec_id,omitempty"`
		StreamID    string          `json:"stream_id,omitempty"`
		RequestID   string          `json:"request_id,omitempty"`
		Shell       string          `json:"shell,omitempty"`
		Cols        int             `json:"cols,omitempty"`
		Rows        int             `json:"rows,omitempty"`
		Data        json.RawMessage `json:"data,omitempty"`
	}
	if err := json.Unmarshal(msg, &payload); err != nil {
		return
	}

	switch payload.Type {
	case "command":
		handleCommand(payload.Action, payload.ContainerID)
	case "exec_start":
		go handleExecSession(payload.ExecID, payload.ContainerID, payload.Shell)
	case "exec_input":
		var input []byte
		if err := json.Unmarshal(payload.Data, &input); err == nil {
			writeExecInput(payload.ExecID, input)
		}
	case "exec_resize":
		cols, rows := payload.Cols, payload.Rows
		if cols <= 0 || rows <= 0 {
			var dims struct {
				Cols int `json:"cols"`
				Rows int `json:"rows"`
			}
			if err := json.Unmarshal(payload.Data, &dims); err == nil {
				cols, rows = dims.Cols, dims.Rows
			}
		}
		if cols > 0 && cols <= 1000 && rows > 0 && rows <= 500 {
			resizeExecSession(payload.ExecID, cols, rows)
		}
	case "exec_stop":
		stopExecSession(payload.ExecID)
	case "log_start":
		go handleLogStream(payload.StreamID, payload.ContainerID)
	case "stats_start":
		go handleStatsStream(payload.StreamID, payload.ContainerID)
	case "log_stop":
		stopLogStream(payload.StreamID)
	case "request":
		go handleRPCRequest(payload.RequestID, payload.Action, payload.Data)
	case "hello":
		var hello struct {
			Capabilities    []string `json:"capabilities"`
			MaxMessageBytes int64    `json:"max_message_bytes"`
		}
		if err := json.Unmarshal(payload.Data, &hello); err == nil {
			setHubCapabilities(hello.Capabilities)
			setHubMaxMessageBytes(hello.MaxMessageBytes)
			flushSpokeAudit()
		}
	case "resync":
		requestInventoryPush()
	case "audit_ack":
		var ack struct {
			IDs []string `json:"ids"`
		}
		if err := json.Unmarshal(payload.Data, &ack); err == nil {
			ackSpokeAudit(ack.IDs)
		}
	}
}

type rpcResponse struct {
	RequestID string          `json:"request_id"`
	Data      json.RawMessage `json:"data,omitempty"`
	Error     string          `json:"error,omitempty"`
}

func respondToHub(requestID string, data interface{}, responseErr error) {
	response := rpcResponse{RequestID: requestID}
	if responseErr != nil {
		response.Error = responseErr.Error()
	} else if data != nil {
		response.Data, _ = json.Marshal(data)
	}
	PushToHub("response", response)
}

func handleRPCRequest(requestID, action string, data json.RawMessage) {
	if requestID == "" || dockerClient == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout(action))
	defer cancel()

	switch action {
	case "container_inspect":
		var request struct {
			ContainerID string `json:"container_id"`
		}
		if err := json.Unmarshal(data, &request); err != nil {
			respondToHub(requestID, nil, err)
			return
		}
		if !validContainerRef(request.ContainerID) {
			respondToHub(requestID, nil, fmt.Errorf("invalid container id"))
			return
		}
		result, err := dockerClient.ContainerInspect(ctx, request.ContainerID, client.ContainerInspectOptions{Size: true})
		respondToHub(requestID, result, err)
	case "container_action":
		var request struct {
			ContainerID string `json:"container_id"`
			Action      string `json:"action"`
		}
		if err := json.Unmarshal(data, &request); err != nil {
			respondToHub(requestID, nil, err)
			return
		}
		if !validContainerRef(request.ContainerID) {
			respondToHub(requestID, nil, fmt.Errorf("invalid container id"))
			return
		}
		respondToHub(requestID, map[string]string{"status": "success"}, runContainerAction(ctx, "rpc", request.Action, request.ContainerID))
	case "list_images":
		result, err := dockerClient.ImageList(ctx, client.ImageListOptions{All: false})
		respondToHub(requestID, result, err)
	case "list_volumes":
		result, err := dockerClient.VolumeList(ctx, client.VolumeListOptions{})
		respondToHub(requestID, result, err)
	case "list_networks":
		result, err := dockerClient.NetworkList(ctx, client.NetworkListOptions{})
		respondToHub(requestID, result, err)
	case "image_remove":
		var request struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(data, &request); err != nil {
			respondToHub(requestID, nil, err)
			return
		}
		var result interface{}
		err := runResourceAction("image_remove", "Image:"+logSafe(request.ID, 80), "resource_remove", func() error {
			removed, err := dockerClient.ImageRemove(ctx, request.ID, client.ImageRemoveOptions{Force: true, PruneChildren: true})
			result = removed
			return err
		})
		respondToHub(requestID, result, err)
	case "volume_remove":
		var request struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(data, &request); err != nil {
			respondToHub(requestID, nil, err)
			return
		}
		err := runResourceAction("volume_remove", "Volume:"+logSafe(request.Name, 80), "resource_remove", func() error {
			_, err := dockerClient.VolumeRemove(ctx, request.Name, client.VolumeRemoveOptions{Force: true})
			return err
		})
		respondToHub(requestID, map[string]string{"message": "Volume deleted successfully"}, err)
	case "network_remove":
		var request struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(data, &request); err != nil {
			respondToHub(requestID, nil, err)
			return
		}
		err := runResourceAction("network_remove", "Network:"+logSafe(request.ID, 80), "resource_remove", func() error {
			_, err := dockerClient.NetworkRemove(ctx, request.ID, client.NetworkRemoveOptions{})
			return err
		})
		respondToHub(requestID, map[string]string{"message": "Network deleted successfully"}, err)
	case "image_prune":
		var request struct {
			AllUnused        bool `json:"all_unused"`
			RemoveContainers bool `json:"remove_containers"`
		}
		_ = json.Unmarshal(data, &request)
		var result interface{}
		var warning string
		err := runResourceAction("image_prune", "Images", "resource_prune", func() error {
			warning = pruneContainersIfRequested(ctx, request.RemoveContainers)
			filters := make(client.Filters)
			if request.AllUnused {
				filters.Add("dangling", "false")
			} else {
				filters.Add("dangling", "true")
			}
			pruned, err := dockerClient.ImagePrune(ctx, client.ImagePruneOptions{Filters: filters})
			result = pruned
			return err
		})
		respondToHub(requestID, map[string]interface{}{"Report": result, "Warning": warning}, err)
	case "volume_prune":
		var request struct {
			RemoveContainers bool `json:"remove_containers"`
		}
		_ = json.Unmarshal(data, &request)
		var result interface{}
		var warning string
		err := runResourceAction("volume_prune", "Volumes", "resource_prune", func() error {
			warning = pruneContainersIfRequested(ctx, request.RemoveContainers)
			pruned, err := dockerClient.VolumePrune(ctx, client.VolumePruneOptions{})
			result = pruned
			return err
		})
		respondToHub(requestID, map[string]interface{}{"Report": result, "Warning": warning}, err)
	case "network_prune":
		var request struct {
			RemoveContainers bool `json:"remove_containers"`
		}
		_ = json.Unmarshal(data, &request)
		var result interface{}
		var warning string
		err := runResourceAction("network_prune", "Networks", "resource_prune", func() error {
			warning = pruneContainersIfRequested(ctx, request.RemoveContainers)
			pruned, err := dockerClient.NetworkPrune(ctx, client.NetworkPruneOptions{})
			result = pruned
			return err
		})
		respondToHub(requestID, map[string]interface{}{"Report": result, "Warning": warning}, err)
	default:
		if !handleExtendedRPC(ctx, requestID, action, data) {
			respondToHub(requestID, nil, fmt.Errorf("unsupported remote action: %s", action))
		}
	}
}

// rpcTimeout bounds how long one hub request may run on the spoke.
func rpcTimeout(action string) time.Duration {
	if action == "compose_up" {
		return composeTimeout
	}
	return 90 * time.Second
}

// runContainerAction applies the spoke's policy to one container action, runs
// it and records the outcome in the spoke's audit buffer.
func runContainerAction(ctx context.Context, via, action, containerID string) error {
	name, err := authorizeContainerAction(ctx, action, containerID)
	if err != nil {
		return err
	}
	err = executeContainerAction(ctx, action, containerID)
	status, message := "Success", via+": "+action+" executed"
	if err != nil {
		status, message = "Failed", logSafe(err.Error(), 300)
	}
	recordSpokeAudit(normalizeAction(action), containerResource(containerID, name), status, message)
	return err
}

// runResourceAction does the same for destructive actions on images, volumes
// and networks, which are governed by the delete toggle.
func runResourceAction(action, resource, policyAction string, run func() error) error {
	if err := checkSpokePolicy(PolicyRequest{Action: policyAction}); err != nil {
		recordSpokeAudit(action, resource, "Forbidden", err.Error())
		return err
	}
	err := run()
	status, message := "Success", "completed"
	if err != nil {
		status, message = "Failed", logSafe(err.Error(), 300)
	}
	recordSpokeAudit(action, resource, status, message)
	return err
}

func pruneContainersIfRequested(ctx context.Context, removeContainers bool) string {
	if removeContainers {
		if _, err := dockerClient.ContainerPrune(ctx, client.ContainerPruneOptions{}); err != nil {
			return "Stopped containers could not be removed: " + logSafe(err.Error(), 200)
		}
		return ""
	}
	filters := make(client.Filters)
	filters.Add("status", "exited", "created")
	stopped, err := dockerClient.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: filters})
	if err == nil && len(stopped.Items) > 0 {
		return "Stopped containers detected. Some resources may not have been pruned."
	}
	return ""
}

func executeContainerAction(ctx context.Context, action, containerID string) error {
	switch action {
	case "start":
		_, err := dockerClient.ContainerStart(ctx, containerID, client.ContainerStartOptions{})
		return err
	case "stop":
		timeout := 60
		_, err := dockerClient.ContainerStop(ctx, containerID, client.ContainerStopOptions{Timeout: &timeout})
		return err
	case "restart":
		timeout := 60
		_, err := dockerClient.ContainerRestart(ctx, containerID, client.ContainerRestartOptions{Timeout: &timeout})
		return err
	case "remove":
		_, err := dockerClient.ContainerRemove(ctx, containerID, client.ContainerRemoveOptions{Force: true})
		return err
	default:
		return fmt.Errorf("unsupported container action: %s", action)
	}
}

type logStreamMessage struct {
	StreamID string `json:"stream_id"`
	Data     string `json:"data,omitempty"`
	Error    string `json:"error,omitempty"`
}

type hubLogWriter struct {
	streamID string
}

func (w *hubLogWriter) Write(p []byte) (int, error) {
	if len(p) > 0 {
		PushToHub("log_output", logStreamMessage{StreamID: w.streamID, Data: string(p)})
	}
	return len(p), nil
}

func handleLogStream(streamID, containerID string) {
	if streamID == "" || !validContainerRef(containerID) || dockerClient == nil {
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	activeLogStreams.Lock()
	if previous := activeLogStreams.cancels[streamID]; previous != nil {
		previous()
	}
	activeLogStreams.cancels[streamID] = cancel
	activeLogStreams.Unlock()
	defer func() {
		releaseLogStream(streamID, ctx)
		cancel()
		PushToHub("log_end", logStreamMessage{StreamID: streamID})
	}()

	inspect, err := dockerClient.ContainerInspect(ctx, containerID, client.ContainerInspectOptions{})
	if err != nil {
		PushToHub("log_error", logStreamMessage{StreamID: streamID, Error: "Container not found on spoke"})
		return
	}

	out, err := dockerClient.ContainerLogs(ctx, containerID, client.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Follow:     true,
		Tail:       "100",
		Timestamps: true,
	})
	if err != nil {
		PushToHub("log_error", logStreamMessage{StreamID: streamID, Error: "Failed to fetch container logs"})
		return
	}
	defer out.Close()

	writer := &hubLogWriter{streamID: streamID}
	if inspect.Container.Config != nil && inspect.Container.Config.Tty {
		_, err = io.Copy(writer, out)
	} else {
		_, err = stdcopy.StdCopy(writer, writer, out)
	}
	if err != nil && ctx.Err() == nil {
		PushToHub("log_error", logStreamMessage{StreamID: streamID, Error: "Remote log stream ended unexpectedly"})
	}
}

// releaseLogStream deregisters a finished stream. A stream whose context was
// already cancelled was stopped or replaced by a newer stream with the same id,
// so the registered entry is not its own any more and is left alone.
func releaseLogStream(streamID string, ctx context.Context) {
	activeLogStreams.Lock()
	if ctx.Err() == nil {
		delete(activeLogStreams.cancels, streamID)
	}
	activeLogStreams.Unlock()
}

func stopLogStream(streamID string) {
	activeLogStreams.Lock()
	cancel := activeLogStreams.cancels[streamID]
	delete(activeLogStreams.cancels, streamID)
	activeLogStreams.Unlock()
	if cancel != nil {
		cancel()
	}
}

func cancelAllLogStreams() {
	activeLogStreams.Lock()
	cancels := make([]context.CancelFunc, 0, len(activeLogStreams.cancels))
	for streamID, cancel := range activeLogStreams.cancels {
		cancels = append(cancels, cancel)
		delete(activeLogStreams.cancels, streamID)
	}
	activeLogStreams.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

// scanImageFunc is overridable in tests; in production it calls the real
// scanner package to run Trivy against an image.
var scanImageFunc = scanner.ScanImageFunc

// handleCommand executes one Hub-dispatched container action (start, stop,
// restart, delete, or scan) against this Spoke's local Docker daemon, and
// always reports the outcome back to the Hub via PushToHub so a failure is
// never silently swallowed.
func handleCommand(action, containerID string) {
	// The spoke's read loop runs this inline, so it must finish well inside the
	// heartbeat window (pongWait) or the hub would see a dead connection.
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	var err error
	if !validContainerRef(containerID) {
		log.Printf("[Spoke] command %q refused: invalid container id", action)
		PushToHub("command_result", commandResult{Action: action, ContainerID: containerID, Status: "failed", Error: "invalid container id"})
		return
	}
	switch action {
	case "start", "stop", "restart", "delete":
		name, policyErr := authorizeContainerAction(ctx, action, containerID)
		if policyErr != nil {
			log.Printf("[Spoke] command %q on container %s refused: %v", action, containerID, policyErr)
			PushToHub("command_result", commandResult{Action: action, ContainerID: containerID, Status: "failed", Error: policyErr.Error()})
			return
		}
		defer func() {
			status, message := "Success", "command: "+action+" executed"
			if err != nil {
				status, message = "Failed", logSafe(err.Error(), 300)
			}
			recordSpokeAudit(normalizeAction(action), containerResource(containerID, name), status, message)
		}()
	}
	switch action {
	case "start":
		_, err = dockerClient.ContainerStart(ctx, containerID, client.ContainerStartOptions{})
	case "stop":
		timeout := 10
		_, err = dockerClient.ContainerStop(ctx, containerID, client.ContainerStopOptions{Timeout: &timeout})
	case "restart":
		timeout := 10
		_, err = dockerClient.ContainerRestart(ctx, containerID, client.ContainerRestartOptions{Timeout: &timeout})
	case "delete":
		_, err = dockerClient.ContainerRemove(ctx, containerID, client.ContainerRemoveOptions{Force: true})
	case "scan":
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			c, inspectErr := dockerClient.ContainerInspect(ctx, containerID, client.ContainerInspectOptions{})
			if inspectErr != nil {
				log.Printf("[Spoke] scan error: container inspect failed: %v", inspectErr)
				recordSpokeAudit("scan", containerResource(containerID, ""), "Failed", logSafe(inspectErr.Error(), 300))
				PushToHub("command_result", commandResult{Action: "scan", ContainerID: containerID, Status: "failed", Error: inspectErr.Error()})
				return
			}
			if c.Container.Config == nil || c.Container.Config.Image == "" {
				PushToHub("command_result", commandResult{Action: "scan", ContainerID: containerID, Status: "failed", Error: "Container has no image to scan"})
				return
			}
			imageName := c.Container.Config.Image
			log.Printf("[Spoke] Scanning image %s...", imageName)
			res, scanErr := scanImageFunc(ctx, dockerClient, imageName)
			if scanErr != nil {
				log.Printf("[Spoke] scan error: %v", scanErr)
				res = map[string]interface{}{"Error": scanErr.Error()}
			}
			b, _ := json.Marshal(res)
			if db.GormDB != nil {
				if err := db.GormDB.Create(&db.ImageScanResult{
					Image:  imageName,
					Result: string(b),
				}).Error; err != nil {
					log.Printf("[Spoke] Failed to save scan result for %s: %v", imageName, err)
				}
			}
			containerName := strings.TrimPrefix(c.Container.Name, "/")
			PushToHub("scan_result", map[string]interface{}{
				"container_id":   containerID,
				"container_name": containerName,
				"image":          imageName,
				"result":         json.RawMessage(b),
			})
			if scanErr != nil {
				recordSpokeAudit("scan", containerResource(containerID, containerName), "Failed", logSafe(scanErr.Error(), 300))
				PushToHub("command_result", commandResult{Action: "scan", ContainerID: containerID, Status: "failed", Error: scanErr.Error()})
				return
			}
			log.Printf("[Spoke] Scan complete for %s", imageName)
			recordSpokeAudit("scan", containerResource(containerID, containerName), "Success", "scan of "+logSafe(imageName, 120)+" completed")
			PushToHub("command_result", commandResult{Action: "scan", ContainerID: containerID, Status: "success"})
		}()
		return
	default:
		log.Printf("[Spoke] unknown command action %q", action)
		return
	}

	if err != nil {
		log.Printf("[Spoke] command %q on container %s failed: %v", action, containerID, err)
		PushToHub("command_result", commandResult{Action: action, ContainerID: containerID, Status: "failed", Error: err.Error()})
		return
	}
	PushToHub("command_result", commandResult{Action: action, ContainerID: containerID, Status: "success"})
}

// commandResult reports the outcome of a Hub-dispatched command back to the
// Hub — without this, a failed start/stop/restart/delete on a Spoke is
// silently dropped and the Hub (and the UI) assumes it succeeded.
type commandResult struct {
	Action      string `json:"action"`
	ContainerID string `json:"container_id"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
}

type execStreamMessage struct {
	ExecID string `json:"exec_id"`
	Data   string `json:"data,omitempty"`
	Error  string `json:"error,omitempty"`
}

func handleExecSession(execID, containerID, shell string) {
	if execID == "" {
		return
	}
	if !validContainerRef(containerID) || dockerClient == nil {
		failExecSession(execID, "Remote terminal is unavailable")
		return
	}
	allowedShells := map[string]bool{"/bin/sh": true, "/bin/bash": true, "/bin/ash": true}
	if !allowedShells[shell] {
		failExecSession(execID, "Invalid shell")
		return
	}
	name, image, _ := containerIdentity(context.Background(), containerID)
	if err := checkSpokePolicy(PolicyRequest{Action: "shell", Name: name, Image: image}); err != nil {
		recordSpokeAudit("exec", containerResource(containerID, name), "Forbidden", err.Error())
		failExecSession(execID, err.Error())
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	execResult, err := dockerClient.ExecCreate(ctx, containerID, client.ExecCreateOptions{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		TTY:          true,
		Cmd:          []string{shell},
	})
	if err != nil {
		cancel()
		recordSpokeAudit("exec", containerResource(containerID, name), "Failed", "could not create the terminal session")
		failExecSession(execID, "Failed to create terminal session")
		return
	}
	attached, err := dockerClient.ExecAttach(ctx, execResult.ID, client.ExecAttachOptions{TTY: true})
	if err != nil {
		cancel()
		recordSpokeAudit("exec", containerResource(containerID, name), "Failed", "could not attach the terminal session")
		failExecSession(execID, "Failed to attach terminal session")
		return
	}
	recordSpokeAudit("exec", containerResource(containerID, name), "Success", "interactive shell "+shell+" opened")

	activeExecSessions.Lock()
	if previous, ok := activeExecSessions.sessions[execID]; ok {
		previous.cancel()
		_ = previous.conn.Close()
	}
	activeExecSessions.sessions[execID] = activeExecSession{execID: execResult.ID, conn: attached.Conn, cancel: cancel}
	for _, input := range activeExecSessions.pending[execID] {
		_, _ = attached.Conn.Write(input)
	}
	delete(activeExecSessions.pending, execID)
	activeExecSessions.Unlock()

	defer func() {
		cancel()
		attached.Close()
		activeExecSessions.Lock()
		// A newer session with the same id replaced this one; it is not ours to remove.
		if activeExecSessions.sessions[execID].execID == execResult.ID {
			delete(activeExecSessions.sessions, execID)
		}
		activeExecSessions.Unlock()
		PushToHub("exec_end", execStreamMessage{ExecID: execID})
	}()

	buffer := make([]byte, 4096)
	var utf8Pending []byte
	for {
		count, readErr := attached.Reader.Read(buffer)
		if count > 0 {
			out, rest := splitCompleteUTF8(utf8Pending, buffer[:count])
			utf8Pending = rest
			if len(out) > 0 {
				PushToHub("exec_output", execStreamMessage{ExecID: execID, Data: out})
			}
		}
		if readErr != nil {
			if len(utf8Pending) > 0 {
				PushToHub("exec_output", execStreamMessage{ExecID: execID, Data: strings.ToValidUTF8(string(utf8Pending), "\uFFFD")})
			}
			if readErr != io.EOF && ctx.Err() == nil {
				PushToHub("exec_error", execStreamMessage{ExecID: execID, Error: "Remote terminal session ended unexpectedly"})
			}
			return
		}
	}
}

func failExecSession(execID, message string) {
	activeExecSessions.Lock()
	delete(activeExecSessions.pending, execID)
	activeExecSessions.Unlock()
	PushToHub("exec_error", execStreamMessage{ExecID: execID, Error: message})
	PushToHub("exec_end", execStreamMessage{ExecID: execID})
}

func writeExecInput(execID string, input []byte) {
	activeExecSessions.Lock()
	session, ok := activeExecSessions.sessions[execID]
	if ok {
		_, _ = session.conn.Write(input)
	} else if buffered := pendingExecInputBytes(execID); buffered+len(input) <= maxPendingExecInput && (len(activeExecSessions.pending) < maxPendingExecSessions || activeExecSessions.pending[execID] != nil) {
		activeExecSessions.pending[execID] = append(activeExecSessions.pending[execID], append([]byte(nil), input...))
	}
	activeExecSessions.Unlock()
}

// Input that arrives before its terminal is attached is held, within bounds,
// so the first keystrokes are not lost; the caller holds activeExecSessions.
const (
	maxPendingExecInput    = 64 << 10
	maxPendingExecSessions = 64
)

func pendingExecInputBytes(execID string) int {
	total := 0
	for _, chunk := range activeExecSessions.pending[execID] {
		total += len(chunk)
	}
	return total
}

func stopExecSession(execID string) {
	activeExecSessions.Lock()
	session, ok := activeExecSessions.sessions[execID]
	delete(activeExecSessions.sessions, execID)
	delete(activeExecSessions.pending, execID)
	activeExecSessions.Unlock()
	if ok {
		session.cancel()
		_ = session.conn.Close()
	}
}

func resizeExecSession(execID string, cols, rows int) {
	if dockerClient == nil || cols <= 0 || rows <= 0 {
		return
	}
	activeExecSessions.Lock()
	session, ok := activeExecSessions.sessions[execID]
	activeExecSessions.Unlock()
	if !ok || session.execID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = dockerClient.ExecResize(ctx, session.execID, client.ExecResizeOptions{
		Height: uint(rows),
		Width:  uint(cols),
	})
}

// splitCompleteUTF8 separates complete UTF-8 runes from up to 3 trailing bytes
// of an incomplete multi-byte sequence so 4 KiB reads never split characters.
func splitCompleteUTF8(pending, chunk []byte) (string, []byte) {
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

func cancelAllExecSessions() {
	activeExecSessions.Lock()
	sessions := make([]activeExecSession, 0, len(activeExecSessions.sessions))
	for execID, session := range activeExecSessions.sessions {
		sessions = append(sessions, session)
		delete(activeExecSessions.sessions, execID)
	}
	clear(activeExecSessions.pending)
	activeExecSessions.Unlock()
	for _, session := range sessions {
		session.cancel()
		_ = session.conn.Close()
	}
}
