package cluster

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"lighthouse/alerts"
	"lighthouse/db"
)

// Message handlers for everything a spoke can send. Each one treats its input
// as hostile: sizes are bounded, identifiers validated, and anything that
// names a container is checked against what that node actually reports.

const (
	maxCapabilityEntries = 64
	maxPolicyEntries     = 32
	maxScanResultBytes   = 8 << 20
	maxLiveStatItems     = maxContainersPerNode
	maxCommandResults    = 10000 // CommandResults is keyed by spoke-supplied ids, so it is bounded
)

// Alerts raised from spoke messages go through these so tests can observe them
// and so a node in maintenance mode stays quiet.
var (
	triggerSystemAlert = func(eventType, details string) {
		if alerts.Global != nil {
			alerts.Global.TriggerSystemAlert(eventType, details)
		}
	}
	triggerContainerAlert = func(eventType, containerName, details string) {
		if alerts.Global != nil {
			alerts.Global.TriggerContainerEvent(eventType, containerName, details)
		}
	}
)

func handleCapabilities(nodeID string, data json.RawMessage) {
	var announcement struct {
		Capabilities []string        `json:"capabilities"`
		Version      string          `json:"version"`
		Policy       map[string]bool `json:"policy"`
	}
	if err := json.Unmarshal(data, &announcement); err != nil {
		return
	}
	capabilities := make(map[string]bool, len(announcement.Capabilities))
	for i, capability := range announcement.Capabilities {
		if i >= maxCapabilityEntries {
			break
		}
		if capability != "" && len(capability) <= 64 {
			capabilities[capability] = true
		}
	}
	GlobalHub.Lock()
	GlobalHub.SpokeCapabilities[nodeID] = capabilities
	GlobalHub.Unlock()

	var policy map[string]bool
	if len(announcement.Policy) > 0 {
		policy = make(map[string]bool, len(announcement.Policy))
		for key, allowed := range announcement.Policy {
			if len(policy) >= maxPolicyEntries {
				break
			}
			if len(key) <= 32 {
				policy[key] = allowed
			}
		}
	}
	registryNoteAnnounce(nodeID, announcement.Version, policy)
}

func handleInventory(nodeID string, data json.RawMessage, hash string) {
	var containers []map[string]interface{}
	if err := json.Unmarshal(data, &containers); err != nil {
		return
	}
	containers = sanitizeInventory(containers)
	GlobalHub.Lock()
	GlobalHub.SpokeContainers[nodeID] = containers
	GlobalHub.Unlock()
	setInventoryHash(nodeID, hash)
	keepNodeStats(nodeID, containers)
}

// handleInventoryUnchanged processes a spoke's "nothing changed" marker. If the
// hash does not match what the hub holds (a lost message, a restarted hub) the
// spoke is asked for the full inventory instead of trusting a stale one.
func handleInventoryUnchanged(nodeID string, data json.RawMessage) {
	var marker struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(data, &marker); err != nil {
		return
	}
	if !inventoryUpToDate(nodeID, marker.Hash) {
		requestResync(nodeID)
	}
}

func handleContainerStat(nodeID string, data json.RawMessage) {
	var stat db.Stat
	if err := json.Unmarshal(data, &stat); err != nil || string(data) == "null" {
		return
	}
	if stat.ContainerID != "" && !inventoryIDPattern.MatchString(stat.ContainerID) {
		return
	}
	stat.ID = 0
	stat.NodeID = nodeID
	stat.Timestamp = time.Now()
	ingest.addStat(stat)
	if stat.ContainerID != "" {
		mergeLiveStat(nodeID, stat.ContainerID, func(s *LiveStat) { s.CPU, s.Memory = stat.CPU, stat.Memory })
	}
}

func handleSystemStat(nodeID string, data json.RawMessage) {
	var stat db.SystemStat
	if err := json.Unmarshal(data, &stat); err != nil || string(data) == "null" {
		return
	}
	stat.ID = 0
	stat.NodeID = nodeID
	stat.Timestamp = time.Now()
	ingest.addSystem(stat)
}

// liveStatItem is one container in a "live_stats" batch. Field names are short
// because a batch carries every running container of a node every few seconds.
type liveStatItem struct {
	ID       string  `json:"id"`
	CPU      float64 `json:"cpu"`
	Mem      int64   `json:"mem"`
	Rx       int64   `json:"rx"`
	Tx       int64   `json:"tx"`
	Read     int64   `json:"dr"`
	Write    int64   `json:"dw"`
	CPULimit float64 `json:"cl"`
	MemLimit int64   `json:"ml"`
}

func handleLiveStats(nodeID string, data json.RawMessage) {
	var batch struct {
		Items []liveStatItem `json:"items"`
	}
	if err := json.Unmarshal(data, &batch); err != nil {
		return
	}
	if len(batch.Items) > maxLiveStatItems {
		batch.Items = batch.Items[:maxLiveStatItems]
	}
	for _, item := range batch.Items {
		if !inventoryIDPattern.MatchString(item.ID) {
			continue
		}
		item := item
		mergeLiveStat(nodeID, item.ID, func(s *LiveStat) {
			s.CPU, s.Memory = item.CPU, item.Mem
			s.NetRx, s.NetTx, s.DiskRead, s.DiskWrite = item.Rx, item.Tx, item.Read, item.Write
			s.CPULimit, s.MemLimit = item.CPULimit, item.MemLimit
		})
	}
}

// resolveNodeContainer resolves a container reference among the containers one
// node reports, and only those.
func resolveNodeContainer(nodeID, ref string) (SpokeContainer, bool) {
	GlobalHub.RLock()
	defer GlobalHub.RUnlock()
	match, err := resolveContainerLocked(ref, nodeID)
	return match, err == nil
}

// nodeRunsImage reports whether the node has a container running the image.
func nodeRunsImage(nodeID, image string) bool {
	GlobalHub.RLock()
	defer GlobalHub.RUnlock()
	for _, container := range GlobalHub.SpokeContainers[nodeID] {
		if img, _ := container["Image"].(string); img == image {
			return true
		}
	}
	return false
}

// handleScanResult stores a vulnerability scan a spoke ran. The result is
// accepted only for a container (and an image) the sending node itself
// reports: otherwise any spoke could overwrite the scan history of images it
// does not run, hiding findings or planting fake critical ones.
func handleScanResult(nodeID string, data json.RawMessage) {
	var result struct {
		ContainerID   string          `json:"container_id"`
		ContainerName string          `json:"container_name"`
		Image         string          `json:"image"`
		Result        json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(data, &result); err != nil || result.Image == "" {
		return
	}
	if len(result.Result) > maxScanResultBytes {
		log.Printf("[Hub] ignored an oversized scan result from spoke %s", nodeID)
		return
	}
	owned, ok := resolveNodeContainer(nodeID, result.ContainerID)
	if !ok || (owned.Image != result.Image && !nodeRunsImage(nodeID, result.Image)) {
		log.Printf("[Hub] ignored a scan result from spoke %s for a container or image it does not report", nodeID)
		return
	}
	if err := db.GormDB.Create(&db.ImageScanResult{Image: result.Image, Result: string(result.Result)}).Error; err != nil {
		log.Printf("[Hub] Failed to save scan result from %s: %v", nodeID, err)
	}
	if !NodeInMaintenance(nodeID) && strings.Contains(string(result.Result), `"Severity":"CRITICAL"`) {
		triggerContainerAlert("vulnerability_found", owned.Name, "CRITICAL vulnerabilities found during remote scan of image: "+result.Image)
	}
}

func handleExecMessage(nodeID, messageType, fallbackExecID string, data json.RawMessage) {
	var output struct {
		ExecID string `json:"exec_id"`
		Data   string `json:"data,omitempty"`
		Error  string `json:"error,omitempty"`
	}
	if err := json.Unmarshal(data, &output); err != nil {
		return
	}
	if output.ExecID == "" {
		output.ExecID = fallbackExecID
	}
	GlobalHub.RLock()
	uiWs, ok := GlobalHub.ExecStreams[output.ExecID]
	owner := GlobalHub.ExecStreamNodes[output.ExecID]
	GlobalHub.RUnlock()
	if !ok || (owner != "" && owner != nodeID) {
		return
	}
	switch messageType {
	case "exec_output":
		_ = uiWs.WriteMessage(websocket.TextMessage, []byte(output.Data))
	case "exec_error":
		_ = uiWs.WriteMessage(websocket.TextMessage, []byte("\r\n[LightHouse] "+output.Error+"\r\n"))
	default:
		closeStream(uiWs)
		UnregisterExecStream(output.ExecID)
	}
}

func handleLogMessage(nodeID, messageType string, data json.RawMessage) {
	var output struct {
		StreamID string `json:"stream_id"`
		Data     string `json:"data"`
		Error    string `json:"error,omitempty"`
	}
	if err := json.Unmarshal(data, &output); err != nil || output.StreamID == "" {
		return
	}
	GlobalHub.RLock()
	uiWs, ok := GlobalHub.LogStreams[output.StreamID]
	owner := GlobalHub.LogStreamNodes[output.StreamID]
	GlobalHub.RUnlock()
	if !ok || (owner != "" && owner != nodeID) {
		return
	}
	switch messageType {
	case "log_output":
		_ = uiWs.WriteMessage(websocket.TextMessage, []byte(output.Data))
	case "log_error":
		_ = uiWs.WriteMessage(websocket.TextMessage, []byte("\r\n[LightHouse] "+output.Error+"\r\n"))
	default:
		closeStream(uiWs)
		UnregisterLogStream(output.StreamID)
	}
}

func handleResponse(nodeID string, payloadRequestID string, data json.RawMessage) {
	var response RPCResponse
	if err := json.Unmarshal(data, &response); err != nil {
		return
	}
	if response.RequestID == "" {
		response.RequestID = payloadRequestID
	}
	GlobalHub.RLock()
	responseChan := GlobalHub.PendingRequests[response.RequestID]
	requestNodeID := GlobalHub.PendingRequestNodes[response.RequestID]
	GlobalHub.RUnlock()
	if responseChan != nil && requestNodeID == nodeID {
		select {
		case responseChan <- response:
		default:
		}
	}
}

func handleCommandResult(nodeID string, data json.RawMessage) {
	var result struct {
		Action      string `json:"action"`
		ContainerID string `json:"container_id"`
		Status      string `json:"status"`
		Error       string `json:"error,omitempty"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return
	}
	if !inventoryIDPattern.MatchString(result.ContainerID) {
		return
	}
	result.Action, result.Status, result.Error = logSafe(result.Action, 32), logSafe(result.Status, 32), logSafe(result.Error, 1000)
	if result.Status == "failed" {
		log.Printf("[Hub] Spoke %s reported command %q failed for container %s: %s", logSafe(nodeID, 64), result.Action, result.ContainerID, result.Error)
		if !NodeInMaintenance(nodeID) {
			triggerSystemAlert("spoke_command_failed", fmt.Sprintf("Spoke %s: %s on container %s failed: %s", nodeID, result.Action, result.ContainerID, result.Error))
		}
	}
	GlobalHub.Lock()
	if _, known := GlobalHub.CommandResults[result.ContainerID]; !known && len(GlobalHub.CommandResults) >= maxCommandResults {
		for evict := range GlobalHub.CommandResults {
			delete(GlobalHub.CommandResults, evict)
			break
		}
	}
	GlobalHub.CommandResults[result.ContainerID] = CommandResult{Action: result.Action, Status: result.Status, Error: result.Error}
	GlobalHub.Unlock()
}

// spokeAuditEvent is one thing a spoke did on its own host at the hub's
// request (or refused to do), forwarded so the hub's audit trail covers the
// side that actually touched Docker.
type spokeAuditEvent struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	Action   string    `json:"action"`
	Resource string    `json:"resource"`
	Status   string    `json:"status"`
	Message  string    `json:"message"`
}

const (
	maxAuditBatch        = 100
	auditEventsPerMinute = 600
	auditDedupeWindow    = 2048
)

// auditIntake remembers which events were already stored (a spoke resends
// anything not acknowledged) and caps how many one node may write per minute.
var auditIntake = struct {
	sync.Mutex
	seen   map[string]map[string]bool
	order  map[string][]string
	minute map[string]struct {
		start time.Time
		count int
	}
}{
	seen:  map[string]map[string]bool{},
	order: map[string][]string{},
	minute: map[string]struct {
		start time.Time
		count int
	}{},
}

func resetAuditIntake() {
	auditIntake.Lock()
	auditIntake.seen = map[string]map[string]bool{}
	auditIntake.order = map[string][]string{}
	auditIntake.minute = map[string]struct {
		start time.Time
		count int
	}{}
	auditIntake.Unlock()
}

func normalizeAuditStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "success":
		return "Success"
	case "forbidden", "refused":
		return "Forbidden"
	default:
		return "Failed"
	}
}

// handleSpokeAudit stores a batch of spoke-side audit events with the node id
// set and acknowledges it. Rows are attributed to the node, not to a user: the
// spoke does not know who asked, and the hub's own audit row for the user's
// request sits next to it.
func handleSpokeAudit(nodeID string, data json.RawMessage) {
	var batch struct {
		Events []spokeAuditEvent `json:"events"`
	}
	if err := json.Unmarshal(data, &batch); err != nil || len(batch.Events) == 0 {
		return
	}
	if len(batch.Events) > maxAuditBatch {
		batch.Events = batch.Events[:maxAuditBatch]
	}
	now := time.Now()
	rows := make([]db.AuditLog, 0, len(batch.Events))
	acked := make([]string, 0, len(batch.Events))

	auditIntake.Lock()
	seen := auditIntake.seen[nodeID]
	if seen == nil {
		seen = map[string]bool{}
		auditIntake.seen[nodeID] = seen
	}
	window := auditIntake.minute[nodeID]
	if now.Sub(window.start) >= time.Minute {
		window.start, window.count = now, 0
	}
	var fresh []string
	for _, ev := range batch.Events {
		id := logSafe(ev.ID, 64)
		if id == "" {
			continue
		}
		acked = append(acked, id)
		if seen[id] {
			continue
		}
		if window.count >= auditEventsPerMinute {
			continue
		}
		window.count++
		fresh = append(fresh, id)
		when := ev.Time
		if when.IsZero() || when.After(now.Add(time.Minute)) {
			when = now
		}
		rows = append(rows, db.AuditLog{
			NodeID:    nodeID,
			Username:  "spoke:" + nodeID,
			ActorType: "spoke",
			Action:    "SPOKE_" + strings.ToUpper(logSafe(strings.ReplaceAll(ev.Action, " ", "_"), 40)),
			Resource:  logSafe(ev.Resource, 200),
			Status:    normalizeAuditStatus(ev.Status),
			Message:   logSafe(ev.Message, 500),
			Timestamp: when,
		})
	}
	auditIntake.minute[nodeID] = window
	auditIntake.Unlock()

	if len(rows) > 0 {
		ensureFleetSchema()
		if db.AuditWriterHook != nil {
			for i := range rows {
				if err := db.AuditWriterHook(&rows[i]); err != nil {
					log.Printf("[Hub] failed to store audit events from spoke %s: %v", nodeID, err)
					return
				}
			}
		} else if err := db.GormDB.Create(&rows).Error; err != nil {
			log.Printf("[Hub] failed to store audit events from spoke %s: %v", nodeID, err)
			return
		}
		auditIntake.Lock()
		for _, id := range fresh {
			seen[id] = true
			auditIntake.order[nodeID] = append(auditIntake.order[nodeID], id)
		}
		for len(auditIntake.order[nodeID]) > auditDedupeWindow {
			delete(seen, auditIntake.order[nodeID][0])
			auditIntake.order[nodeID] = auditIntake.order[nodeID][1:]
		}
		auditIntake.Unlock()
		if db.OnAuditLogged != nil && !NodeInMaintenance(nodeID) {
			for _, row := range rows {
				db.OnAuditLogged(row.Action, row.Resource, row.Status, row.Message)
			}
		}
	}
	if len(acked) > 0 {
		_ = writeToSpoke(nodeID, map[string]interface{}{"type": "audit_ack", "data": map[string]interface{}{"ids": acked}})
	}
}
