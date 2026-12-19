package cluster

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

	"lighthouse/db"
)

// NodeToken is the per-node enrolment credential of one spoke. Only a SHA-256
// hash of the 256-bit random token is stored; the plaintext is shown once when
// the token is created. A token is bound to its NodeName: it authenticates
// that node and no other, so a stolen spoke credential cannot impersonate or
// evict a different node the way the shared HUB_TOKEN can.
type NodeToken struct {
	ID         uint       `gorm:"primaryKey" json:"id"`
	NodeName   string     `gorm:"uniqueIndex;not null" json:"node_name"`
	TokenHash  string     `gorm:"not null" json:"-"`
	Prefix     string     `json:"prefix"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `gorm:"autoCreateTime" json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	LastIP     string     `json:"last_ip"`
	RevokedAt  *time.Time `json:"revoked_at"`
	Note       string     `json:"note"`
}

func init() {
	db.RegisterModels(&NodeToken{})
}

const (
	nodeTokenPrefix = "lhn_"
	maxNodeNoteLen  = 200
)

// Authentication methods recorded for a connection.
const (
	AuthNodeToken = "node_token"
	AuthShared    = "shared"
)

var (
	// ErrInvalidNodeName is returned for node ids the protocol does not accept.
	ErrInvalidNodeName = errors.New("node name must be 1-63 characters: letters, digits, '.', '_' or '-', starting with a letter or digit")
	// ErrReservedNodeName is returned for the names of the hub itself.
	ErrReservedNodeName = errors.New("that node name is reserved for the hub")
	// ErrNoteTooLong is returned when a token note exceeds maxNodeNoteLen.
	ErrNoteTooLong = fmt.Errorf("note must be at most %d characters", maxNodeNoteLen)
	// ErrTokenExists is returned when a node already has an active token.
	ErrTokenExists = errors.New("this node already has an active token; revoke it before issuing a new one")
	// ErrTokenNotFound is returned for an unknown token id.
	ErrTokenNotFound = errors.New("token not found")
)

var nodeIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// ValidNodeID reports whether id is an acceptable node identifier. Node ids end
// up in map keys, database columns, log lines and URLs, so anything outside a
// conservative hostname-like alphabet is refused at the door.
func ValidNodeID(id string) bool { return nodeIDPattern.MatchString(id) }

var hubNodeID = func() string { return "" }

// SetHubNodeID tells the cluster package how to read the hub's own node id, so
// that a spoke can never register under it (it would be taken for the hub's
// local workloads).
func SetHubNodeID(fn func() string) {
	if fn != nil {
		hubNodeID = fn
	}
}

// ReservedNodeID reports whether id names the hub itself.
func ReservedNodeID(id string) bool {
	if strings.EqualFold(id, "local") {
		return true
	}
	hub := hubNodeID()
	return hub != "" && strings.EqualFold(id, hub)
}

// RequireNodeTokens reports whether the hub refuses the shared HUB_TOKEN
// (HUB_REQUIRE_NODE_TOKENS=true), accepting only enrolled per-node tokens.
func RequireNodeTokens() bool { return envBool("HUB_REQUIRE_NODE_TOKENS") }

var (
	schemaMu  sync.Mutex
	schemaFor *gorm.DB
)

// ensureFleetSchema creates the tables this package writes to if the current
// database handle does not have them yet. InitDB migrates them in production;
// this keeps the hub working against a handle opened some other way.
func ensureFleetSchema() {
	handle := db.GormDB
	if handle == nil {
		return
	}
	schemaMu.Lock()
	defer schemaMu.Unlock()
	if schemaFor == handle {
		return
	}
	if err := handle.AutoMigrate(&NodeToken{}, &db.Node{}, &db.AuditLog{}); err != nil {
		log.Printf("[Hub] could not prepare the fleet tables: %v", err)
		return
	}
	schemaFor = handle
}

func hashNodeToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// secretEqual compares two secrets in constant time. Both sides are hashed
// first so the comparison does not leak the length of the expected value.
func secretEqual(a, b string) bool {
	ha, hb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// CreateNodeToken issues a token for nodeName and returns the plaintext, which
// is not recoverable afterwards. A node that only has a revoked token is
// re-issued in place; a node with an active token must have it revoked first.
func CreateNodeToken(nodeName, note, createdBy string) (string, NodeToken, error) {
	nodeName = strings.TrimSpace(nodeName)
	note = strings.TrimSpace(note)
	switch {
	case !ValidNodeID(nodeName):
		return "", NodeToken{}, ErrInvalidNodeName
	case ReservedNodeID(nodeName):
		return "", NodeToken{}, ErrReservedNodeName
	case len(note) > maxNodeNoteLen:
		return "", NodeToken{}, ErrNoteTooLong
	case db.GormDB == nil:
		return "", NodeToken{}, errNoDatabase
	}
	ensureFleetSchema()

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", NodeToken{}, fmt.Errorf("generate token: %w", err)
	}
	token := nodeTokenPrefix + hex.EncodeToString(raw)
	now := time.Now()
	hash, prefix := hashNodeToken(token), token[:len(nodeTokenPrefix)+8]

	var existing NodeToken
	err := db.GormDB.Where("node_name = ?", nodeName).First(&existing).Error
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		rec := NodeToken{NodeName: nodeName, TokenHash: hash, Prefix: prefix, CreatedBy: createdBy, CreatedAt: now, Note: note}
		if err := db.GormDB.Create(&rec).Error; err != nil {
			// A concurrent request created the row first.
			if db.GormDB.Where("node_name = ?", nodeName).First(&existing).Error == nil {
				return "", NodeToken{}, ErrTokenExists
			}
			return "", NodeToken{}, err
		}
		return token, rec, nil
	case err != nil:
		return "", NodeToken{}, err
	case existing.RevokedAt == nil:
		return "", NodeToken{}, ErrTokenExists
	}

	// Re-issue a node whose previous token was revoked, keeping its row (and the
	// unique node name) but clearing everything that belonged to the old token.
	res := db.GormDB.Model(&NodeToken{}).Where("id = ? AND revoked_at IS NOT NULL", existing.ID).Updates(map[string]interface{}{
		"token_hash":   hash,
		"prefix":       prefix,
		"created_by":   createdBy,
		"created_at":   now,
		"last_used_at": nil,
		"last_ip":      "",
		"revoked_at":   nil,
		"note":         note,
	})
	if res.Error != nil {
		return "", NodeToken{}, res.Error
	}
	if res.RowsAffected != 1 {
		return "", NodeToken{}, ErrTokenExists
	}
	var rec NodeToken
	if err := db.GormDB.First(&rec, existing.ID).Error; err != nil {
		return "", NodeToken{}, err
	}
	return token, rec, nil
}

var errNoDatabase = errors.New("the database is not available")

// ListNodeTokens returns every enrolled token, newest node name last. The hash
// is never part of the JSON form.
func ListNodeTokens() ([]NodeToken, error) {
	if db.GormDB == nil {
		return nil, nil
	}
	ensureFleetSchema()
	var tokens []NodeToken
	err := db.GormDB.Order("node_name asc").Limit(5000).Find(&tokens).Error
	return tokens, err
}

// RevokeNodeToken disables a token and cuts the connection of a node that is
// currently authenticated with it. Revoking an already revoked token removes
// the record, so a decommissioned node does not leave rows behind forever.
func RevokeNodeToken(id uint) (revoked NodeToken, removed bool, err error) {
	if db.GormDB == nil {
		return revoked, false, errNoDatabase
	}
	ensureFleetSchema()
	if err = db.GormDB.First(&revoked, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			err = ErrTokenNotFound
		}
		return revoked, false, err
	}
	if revoked.RevokedAt != nil {
		if err = db.GormDB.Delete(&NodeToken{}, id).Error; err != nil {
			return revoked, false, err
		}
		return revoked, true, nil
	}
	now := time.Now()
	if err = db.GormDB.Model(&NodeToken{}).Where("id = ?", id).Update("revoked_at", now).Error; err != nil {
		return revoked, false, err
	}
	revoked.RevokedAt = &now
	disconnectIfAuthenticatedBy(revoked.NodeName, AuthNodeToken, "node token revoked")
	return revoked, false, nil
}

// authFailure describes why a handshake was refused. The reason goes to the
// audit trail only; the peer always receives the same generic answer.
type authFailure struct {
	reason      string
	unavailable bool // the credential store could not be read: answer 503, not 401
}

type spokeAuth struct {
	method  string
	tokenID uint
}

// authenticateSpoke decides whether the presented credential may act as nodeID.
//
//   - An enrolled token (lhn_...) must belong to exactly that node, be
//     unrevoked and arrive in the Authorization header.
//   - The legacy shared HUB_TOKEN keeps working unless HUB_REQUIRE_NODE_TOKENS
//     is set. Once a node has authenticated with its own token the shared one
//     is no longer accepted for that node, so enrolling a node closes the
//     shared-token impersonation path for it.
func authenticateSpoke(nodeID, presented string, fromQuery bool, sharedToken string) (spokeAuth, *authFailure) {
	presented = strings.TrimSpace(presented)
	if presented == "" {
		return spokeAuth{}, &authFailure{reason: "no credential presented"}
	}
	ensureFleetSchema()

	if strings.HasPrefix(presented, nodeTokenPrefix) {
		if fromQuery {
			return spokeAuth{}, &authFailure{reason: "node token sent in the URL; use the Authorization header"}
		}
		var rec NodeToken
		err := db.GormDB.Where("node_name = ?", nodeID).First(&rec).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return spokeAuth{}, &authFailure{reason: "no token enrolled for this node"}
		}
		if err != nil {
			return spokeAuth{}, &authFailure{reason: "token store unavailable", unavailable: true}
		}
		if !secretEqual(hashNodeToken(presented), rec.TokenHash) {
			return spokeAuth{}, &authFailure{reason: "token does not belong to this node"}
		}
		if rec.RevokedAt != nil {
			return spokeAuth{}, &authFailure{reason: "token revoked"}
		}
		return spokeAuth{method: AuthNodeToken, tokenID: rec.ID}, nil
	}

	if RequireNodeTokens() {
		return spokeAuth{}, &authFailure{reason: "shared token refused: HUB_REQUIRE_NODE_TOKENS is set"}
	}
	if sharedToken == "" || !secretEqual(presented, sharedToken) {
		return spokeAuth{}, &authFailure{reason: "invalid shared token"}
	}
	var rec NodeToken
	err := db.GormDB.Where("node_name = ?", nodeID).First(&rec).Error
	if err == nil && rec.LastUsedAt != nil {
		return spokeAuth{}, &authFailure{reason: "shared token refused: this node is enrolled and has used its own token"}
	}
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return spokeAuth{}, &authFailure{reason: "token store unavailable", unavailable: true}
	}
	return spokeAuth{method: AuthShared}, nil
}

// sharedTokenValid reports whether presented is the shared token and shared
// tokens are accepted at all. It lets the handshake tell a caller that proved
// it holds the shared token that its node_id is malformed, without telling an
// unauthenticated caller anything.
func sharedTokenValid(presented, sharedToken string) bool {
	return !RequireNodeTokens() && sharedToken != "" && secretEqual(strings.TrimSpace(presented), sharedToken)
}

func touchNodeToken(id uint, ip string) {
	now := time.Now()
	if err := db.GormDB.Model(&NodeToken{}).Where("id = ?", id).Updates(map[string]interface{}{"last_used_at": now, "last_ip": ip}).Error; err != nil {
		log.Printf("[Hub] could not record node token use: %v", err)
	}
}

// authLimiter throttles failed spoke handshakes per client address. Once an
// address has failed `max` times inside `window` every further attempt is
// refused (429) before any credential is examined, so a guessing attack gets
// nothing back and costs the hub almost nothing.
type authLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
	max      int
	window   time.Duration
}

const (
	authAuditPerWindow = 5 // individually audited failures per address and window
	authLimiterMaxKeys = 4096
)

var defaultAuthLimiter = newAuthLimiter(10, 5*time.Minute)

func newAuthLimiter(max int, window time.Duration) *authLimiter {
	return &authLimiter{failures: make(map[string][]time.Time), max: max, window: window}
}

func (l *authLimiter) recentLocked(ip string, now time.Time) []time.Time {
	cutoff := now.Add(-l.window)
	kept := l.failures[ip][:0]
	for _, t := range l.failures[ip] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.failures, ip)
		return nil
	}
	l.failures[ip] = kept
	return kept
}

// blocked reports whether ip must be refused right now and for how long.
func (l *authLimiter) blocked(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	recent := l.recentLocked(ip, now)
	if len(recent) < l.max {
		return false, 0
	}
	return true, recent[0].Add(l.window).Sub(now)
}

// fail records one failed handshake and reports how it should be audited:
// individually for the first few, as a block notice when it trips the limit,
// and not at all after that (a flood must not become a database flood).
func (l *authLimiter) fail(ip string) (audit bool, nowBlocked bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.failures) >= authLimiterMaxKeys {
		for key := range l.failures {
			l.recentLocked(key, now)
		}
		if len(l.failures) >= authLimiterMaxKeys {
			l.failures = make(map[string][]time.Time)
		}
	}
	recent := append(l.recentLocked(ip, now), now)
	l.failures[ip] = recent
	n := len(recent)
	return n <= authAuditPerWindow || n == l.max, n == l.max
}

func (l *authLimiter) reset() {
	l.mu.Lock()
	l.failures = make(map[string][]time.Time)
	l.mu.Unlock()
}

// logSafe makes an attacker-controlled string safe for a log line or audit
// row: control characters become spaces and the length is bounded.
func logSafe(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		b.WriteRune(r)
		if b.Len() >= max {
			break
		}
	}
	return b.String()
}

// recordAuthFailure counts a refused handshake and writes it to the audit
// trail (rate limited). The presented credential is never logged.
func recordAuthFailure(ip, nodeID, reason string) {
	audit, nowBlocked := defaultAuthLimiter.fail(ip)
	if !audit {
		return
	}
	node := logSafe(nodeID, 64)
	status, message := "Failed", fmt.Sprintf("spoke authentication refused from %s: %s", ip, reason)
	if nowBlocked {
		status, message = "Blocked", fmt.Sprintf("too many failed spoke authentications from %s; refusing further attempts for %s", ip, defaultAuthLimiter.window)
	}
	log.Printf("[Hub] node %q: %s", node, message)
	writeAuditEvent(node, "hub", "SPOKE_AUTH", "Node:"+node, status, message, time.Now())
}

// writeAuditEvent appends one row to the audit trail and fires the same alert
// hook as the main audit writer. nodeID is empty for hub-side events.
func writeAuditEvent(nodeID, username, action, resource, status, message string, when time.Time) {
	if db.GormDB == nil {
		return
	}
	ensureFleetSchema()
	entry := db.AuditLog{NodeID: nodeID, Username: username, Action: action, Resource: resource, Status: status, Message: message, Timestamp: when}
	// The audit subsystem's hook keeps the tamper-evident hash chain intact; a
	// raw insert would leave a row that breaks it.
	var err error
	if db.AuditWriterHook != nil {
		err = db.AuditWriterHook(&entry)
	} else {
		err = db.GormDB.Create(&entry).Error
	}
	if err != nil {
		log.Printf("[Hub] failed to write audit log: %v", err)
		return
	}
	if db.OnAuditLogged != nil {
		db.OnAuditLogged(action, resource, status, message)
	}
}
