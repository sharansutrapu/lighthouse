package cluster

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

	"lighthouse/db"
)

// The node registry keeps what the hub knows about each spoke across restarts:
// labels, maintenance mode, version, last address, last-seen time. Live
// connection state stays in GlobalHub; the registry is what makes an offline
// node (or a freshly restarted hub) still show the fleet it manages.

const (
	maxRegisteredNodes = 2000 // a hub never tracks more nodes than this
	maxNodeLabels      = 20
	maxDisplayNameLen  = 64
	lastSeenPersistGap = 30 * time.Second
)

var (
	// ErrNodeNotFound is returned for a node id the hub has never seen.
	ErrNodeNotFound = errors.New("node not found")
	// ErrNodeConnected is returned when an operation needs the node offline.
	ErrNodeConnected = errors.New("node is connected; disconnect it before removing it")
	// ErrRegistryFull is returned when a new node would exceed maxRegisteredNodes.
	ErrRegistryFull = errors.New("node registry is full")

	labelKeyPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$`)
	labelValuePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{0,63}$`)
)

// NodeInfo is the registry's view of one node.
type NodeInfo struct {
	ID          string
	DisplayName string
	Labels      map[string]string
	Maintenance bool
	LastSeenAt  time.Time
	Version     string
	LastIP      string
	AuthMethod  string
	Policy      map[string]bool
}

type connInfo struct {
	method  string
	tokenID uint
}

type nodeRegistry struct {
	mu        sync.RWMutex
	nodes     map[string]*NodeInfo
	persisted map[string]time.Time // last LastSeenAt written to the database
	conns     map[string]connInfo  // how each live connection authenticated
	loadedFor *gorm.DB
}

// reg returns the registry of the current hub. It belongs to the Hub so that
// whatever replaces GlobalHub (tests do) starts with an empty one.
func reg() *nodeRegistry { return GlobalHub.registry() }

func (hub *Hub) registry() *nodeRegistry {
	hub.regOnce.Do(func() { hub.reg = newNodeRegistry() })
	return hub.reg
}

func newNodeRegistry() *nodeRegistry {
	return &nodeRegistry{nodes: map[string]*NodeInfo{}, persisted: map[string]time.Time{}, conns: map[string]connInfo{}}
}

func copyLabels(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (info *NodeInfo) clone() NodeInfo {
	c := *info
	c.Labels = copyLabels(info.Labels)
	if info.Policy != nil {
		c.Policy = copyBools(info.Policy)
	}
	return c
}

func copyBools(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// load reads the persisted nodes once per database handle. It never holds the
// registry lock while talking to the database.
func (r *nodeRegistry) load() {
	handle := db.GormDB
	if handle == nil {
		return
	}
	r.mu.RLock()
	done := r.loadedFor == handle
	r.mu.RUnlock()
	if done {
		return
	}
	ensureFleetSchema()
	var rows []db.Node
	if err := handle.Limit(maxRegisteredNodes * 2).Find(&rows).Error; err != nil {
		log.Printf("[Hub] could not load the node registry: %v", err)
		return
	}
	nodes := make(map[string]*NodeInfo, len(rows))
	persisted := make(map[string]time.Time, len(rows))
	for _, row := range rows {
		if !ValidNodeID(row.Name) {
			continue
		}
		info := &NodeInfo{ID: row.Name, DisplayName: row.DisplayName, Maintenance: row.Maintenance, Version: row.Version, LastIP: row.LastIP, AuthMethod: row.AuthMethod, Labels: map[string]string{}}
		if row.LastSeenAt != nil {
			info.LastSeenAt = *row.LastSeenAt
			persisted[row.Name] = *row.LastSeenAt
		}
		if row.Labels != "" {
			_ = json.Unmarshal([]byte(row.Labels), &info.Labels)
			if info.Labels == nil {
				info.Labels = map[string]string{}
			}
		}
		nodes[row.Name] = info
	}
	r.mu.Lock()
	r.nodes, r.persisted, r.loadedFor = nodes, persisted, handle
	r.mu.Unlock()
}

func (r *nodeRegistry) reset() {
	r.mu.Lock()
	r.nodes, r.persisted, r.conns, r.loadedFor = map[string]*NodeInfo{}, map[string]time.Time{}, map[string]connInfo{}, nil
	r.mu.Unlock()
}

// registryAdmit reports whether a node may be added to the registry.
func registryAdmit(nodeID string) bool {
	registry := reg()
	registry.load()
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	_, known := registry.nodes[nodeID]
	return known || len(registry.nodes) < maxRegisteredNodes
}

// registryNoteConnect records a successful handshake.
func registryNoteConnect(nodeID, ip string, auth spokeAuth) {
	registry := reg()
	registry.load()
	now := time.Now()
	registry.mu.Lock()
	info := registry.nodes[nodeID]
	if info == nil {
		info = &NodeInfo{ID: nodeID, Labels: map[string]string{}}
		registry.nodes[nodeID] = info
	}
	info.LastSeenAt, info.LastIP, info.AuthMethod = now, ip, auth.method
	registry.conns[nodeID] = connInfo{method: auth.method, tokenID: auth.tokenID}
	registry.persisted[nodeID] = now
	registry.mu.Unlock()
	persistNode(nodeID, map[string]interface{}{"status": "online", "last_ip": ip, "last_seen_at": now, "auth_method": auth.method})
}

// registryNoteDisconnect records that a node's connection ended.
func registryNoteDisconnect(nodeID string) {
	registry := reg()
	now := time.Now()
	registry.mu.Lock()
	delete(registry.conns, nodeID)
	if info := registry.nodes[nodeID]; info != nil {
		info.LastSeenAt = now
		registry.persisted[nodeID] = now
	}
	registry.mu.Unlock()
	persistNode(nodeID, map[string]interface{}{"status": "offline", "last_seen_at": now})
}

// registryNoteAnnounce stores what a spoke says about itself.
func registryNoteAnnounce(nodeID, version string, policy map[string]bool) {
	registry := reg()
	version = logSafe(version, 64)
	registry.mu.Lock()
	info := registry.nodes[nodeID]
	changed := false
	if info != nil {
		changed = info.Version != version
		info.Version = version
		info.Policy = policy
	}
	registry.mu.Unlock()
	if changed {
		persistNode(nodeID, map[string]interface{}{"version": version})
	}
}

// persistNode upserts one registry row. A missing row is created; the unique
// name index makes a concurrent first connection harmless.
func persistNode(nodeID string, fields map[string]interface{}) {
	if db.GormDB == nil {
		return
	}
	ensureFleetSchema()
	res := db.GormDB.Model(&db.Node{}).Where("name = ?", nodeID).Updates(fields)
	if res.Error != nil {
		log.Printf("[Hub] could not update node %s: %v", logSafe(nodeID, 64), res.Error)
		return
	}
	if res.RowsAffected > 0 {
		return
	}
	row := db.Node{Name: nodeID, Labels: "{}"}
	if err := db.GormDB.Create(&row).Error; err != nil {
		// Lost a race with another writer: the row exists now, update it.
		_ = db.GormDB.Model(&db.Node{}).Where("name = ?", nodeID).Updates(fields).Error
		return
	}
	_ = db.GormDB.Model(&db.Node{}).Where("id = ?", row.ID).Updates(fields).Error
}

// persistSeen flushes last-seen times of connected nodes that moved on since
// the last write; it is what keeps the database cheap while messages arrive
// every few seconds.
func persistSeen() {
	registry := reg()
	type pending struct {
		id string
		at time.Time
	}
	var todo []pending
	GlobalHub.RLock()
	seen := make(map[string]time.Time, len(GlobalHub.SpokeLastSeen))
	for id, at := range GlobalHub.SpokeLastSeen {
		if _, connected := GlobalHub.Spokes[id]; connected {
			seen[id] = at
		}
	}
	GlobalHub.RUnlock()
	registry.mu.Lock()
	for id, at := range seen {
		info := registry.nodes[id]
		if info == nil {
			continue
		}
		if at.After(info.LastSeenAt) {
			info.LastSeenAt = at
		}
		if at.Sub(registry.persisted[id]) >= lastSeenPersistGap {
			registry.persisted[id] = at
			todo = append(todo, pending{id, at})
		}
	}
	registry.mu.Unlock()
	for _, p := range todo {
		persistNode(p.id, map[string]interface{}{"last_seen_at": p.at})
	}
}

// NodeInMaintenance reports whether a node is in maintenance mode. Fleet
// actions skip such nodes and hub-side alerts about them are suppressed;
// other features (alerting, scheduling) can consult it too. The hub's own node
// and unknown nodes are never in maintenance.
func NodeInMaintenance(nodeID string) bool {
	if nodeID == "" {
		return false
	}
	registry := reg()
	registry.load()
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	info := registry.nodes[nodeID]
	return info != nil && info.Maintenance
}

// NodeLabels returns a node's labels (never nil).
func NodeLabels(nodeID string) map[string]string {
	registry := reg()
	registry.load()
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	if info := registry.nodes[nodeID]; info != nil {
		return copyLabels(info.Labels)
	}
	return map[string]string{}
}

// KnownNodes returns the registry's nodes sorted by id. It reports what the
// registry holds now; LoadRegistry (run when the hub starts) brings in the
// nodes remembered from earlier runs.
func KnownNodes() []NodeInfo {
	registry := reg()
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	out := make([]NodeInfo, 0, len(registry.nodes))
	for _, info := range registry.nodes {
		out = append(out, info.clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// NodePatch is a partial update of operator-controlled node fields.
type NodePatch struct {
	Labels      *map[string]string
	Maintenance *bool
	DisplayName *string
}

// ValidateLabels checks an operator-supplied label set.
func ValidateLabels(labels map[string]string) error {
	if len(labels) > maxNodeLabels {
		return fmt.Errorf("at most %d labels are allowed", maxNodeLabels)
	}
	for k, v := range labels {
		if !labelKeyPattern.MatchString(k) {
			return fmt.Errorf("label key %q must be 1-40 characters: letters, digits, '.', '_' or '-'", k)
		}
		if !labelValuePattern.MatchString(v) {
			return fmt.Errorf("label %q value must be at most 63 characters: letters, digits, '.', '_' or '-'", k)
		}
	}
	return nil
}

// UpdateNode applies a patch to a known node and returns the result.
func UpdateNode(nodeID string, patch NodePatch) (NodeInfo, error) {
	if !ValidNodeID(nodeID) {
		return NodeInfo{}, ErrInvalidNodeName
	}
	if patch.Labels != nil {
		if err := ValidateLabels(*patch.Labels); err != nil {
			return NodeInfo{}, err
		}
	}
	if patch.DisplayName != nil {
		name := strings.TrimSpace(*patch.DisplayName)
		if len(name) > maxDisplayNameLen || logSafe(name, maxDisplayNameLen+1) != name {
			return NodeInfo{}, fmt.Errorf("display name must be at most %d printable characters", maxDisplayNameLen)
		}
		patch.DisplayName = &name
	}
	registry := reg()
	registry.load()

	GlobalHub.RLock()
	_, connected := GlobalHub.Spokes[nodeID]
	GlobalHub.RUnlock()

	registry.mu.Lock()
	info := registry.nodes[nodeID]
	if info == nil {
		if !connected {
			registry.mu.Unlock()
			return NodeInfo{}, ErrNodeNotFound
		}
		info = &NodeInfo{ID: nodeID, Labels: map[string]string{}}
		registry.nodes[nodeID] = info
	}
	fields := map[string]interface{}{}
	if patch.Labels != nil {
		info.Labels = copyLabels(*patch.Labels)
		encoded, _ := json.Marshal(info.Labels)
		fields["labels"] = string(encoded)
	}
	if patch.Maintenance != nil {
		info.Maintenance = *patch.Maintenance
		fields["maintenance"] = *patch.Maintenance
	}
	if patch.DisplayName != nil {
		info.DisplayName = *patch.DisplayName
		fields["display_name"] = *patch.DisplayName
	}
	result := info.clone()
	registry.mu.Unlock()

	if len(fields) > 0 {
		persistNode(nodeID, fields)
	}
	return result, nil
}

// ForgetNode removes an offline node from the registry (its enrolled token, if
// any, is left alone: revoke that separately).
func ForgetNode(nodeID string) error {
	if !ValidNodeID(nodeID) {
		return ErrInvalidNodeName
	}
	registry := reg()
	registry.load()
	GlobalHub.RLock()
	_, connected := GlobalHub.Spokes[nodeID]
	_, seen := GlobalHub.SpokeLastSeen[nodeID]
	GlobalHub.RUnlock()
	if connected {
		return ErrNodeConnected
	}
	registry.mu.Lock()
	_, known := registry.nodes[nodeID]
	delete(registry.nodes, nodeID)
	delete(registry.persisted, nodeID)
	registry.mu.Unlock()
	if !known && !seen {
		return ErrNodeNotFound
	}
	if db.GormDB != nil {
		if err := db.GormDB.Where("name = ?", nodeID).Delete(&db.Node{}).Error; err != nil {
			return err
		}
	}
	GlobalHub.Lock()
	delete(GlobalHub.SpokeLastSeen, nodeID)
	delete(GlobalHub.SpokeCapabilities, nodeID)
	delete(GlobalHub.SpokeWriteLocks, nodeID)
	GlobalHub.Unlock()
	forgetNodeStats(nodeID)
	return nil
}

// pruneRegistry deletes nodes that have been offline since before cutoff and
// have no operator state worth keeping (no maintenance flag, no enrolled
// token). It returns how many were removed.
func pruneRegistry(cutoff time.Time) int {
	if db.GormDB == nil {
		return 0
	}
	ensureFleetSchema()
	var stale []db.Node
	if err := db.GormDB.Where("last_seen_at IS NOT NULL AND last_seen_at < ? AND maintenance = ?", cutoff, false).
		Where("name NOT IN (?)", db.GormDB.Model(&NodeToken{}).Select("node_name")).
		Limit(500).Find(&stale).Error; err != nil {
		log.Printf("[Hub] node registry prune failed: %v", err)
		return 0
	}
	removed := 0
	for _, row := range stale {
		if ForgetNode(row.Name) == nil {
			removed++
		}
	}
	return removed
}

// disconnectIfAuthenticatedBy closes a node's live connection when it
// authenticated with the given method (for example after its token is revoked).
func disconnectIfAuthenticatedBy(nodeID, method, reason string) {
	registry := reg()
	registry.mu.RLock()
	conn, ok := registry.conns[nodeID]
	registry.mu.RUnlock()
	if !ok || conn.method != method {
		return
	}
	GlobalHub.RLock()
	ws := GlobalHub.Spokes[nodeID]
	GlobalHub.RUnlock()
	if ws != nil {
		log.Printf("[Hub] closing node %s: %s", logSafe(nodeID, 64), reason)
		_ = ws.Close()
	}
}

// ConnectionAuth reports how a connected node authenticated ("" when unknown or
// not connected).
func ConnectionAuth(nodeID string) string {
	registry := reg()
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	return registry.conns[nodeID].method
}

// LoadRegistry reads the nodes remembered from earlier runs into memory. The
// hub worker calls it at start-up; the first connection or edit of a node does
// it lazily as well, so nothing depends on the order.
func LoadRegistry() { reg().load() }

// LabelSelector is a parsed "key=value,key2,key3!=value" expression. All terms
// must match.
type LabelSelector struct {
	terms []selectorTerm
}

type selectorTerm struct {
	key, value string
	op         byte // '=' equals, '!' not equals, 'e' exists
}

// ParseLabelSelector parses a comma-separated selector. An empty string matches
// everything.
func ParseLabelSelector(expr string) (LabelSelector, error) {
	var sel LabelSelector
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return sel, nil
	}
	parts := strings.Split(expr, ",")
	if len(parts) > maxNodeLabels {
		return sel, fmt.Errorf("a selector may have at most %d terms", maxNodeLabels)
	}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		var term selectorTerm
		switch {
		case strings.Contains(part, "!="):
			kv := strings.SplitN(part, "!=", 2)
			term = selectorTerm{key: strings.TrimSpace(kv[0]), value: strings.TrimSpace(kv[1]), op: '!'}
		case strings.Contains(part, "="):
			kv := strings.SplitN(part, "=", 2)
			term = selectorTerm{key: strings.TrimSpace(kv[0]), value: strings.TrimSpace(kv[1]), op: '='}
		default:
			term = selectorTerm{key: part, op: 'e'}
		}
		if !labelKeyPattern.MatchString(term.key) || !labelValuePattern.MatchString(term.value) {
			return sel, fmt.Errorf("invalid selector term %q", part)
		}
		sel.terms = append(sel.terms, term)
	}
	return sel, nil
}

// Empty reports whether the selector matches everything.
func (s LabelSelector) Empty() bool { return len(s.terms) == 0 }

// Matches reports whether labels satisfy every term.
func (s LabelSelector) Matches(labels map[string]string) bool {
	for _, t := range s.terms {
		v, has := labels[t.key]
		switch t.op {
		case '=':
			if !has || v != t.value {
				return false
			}
		case '!':
			if has && v == t.value {
				return false
			}
		case 'e':
			if !has {
				return false
			}
		}
	}
	return true
}
