package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
	"lighthouse/db"
)

const (
	auditRequestIDContextKey = "audit_request_id"
	auditGenesisHash         = "genesis"
)

var auditChainMu sync.Mutex

func init() {
	db.AuditWriterHook = writeAuditEntry
}

// auditRequestIDMiddleware attaches a unique request ID to every HTTP request
// (preserving a safe caller-supplied X-Request-ID if present) and mirrors it to
// the X-Request-ID response header.
func auditRequestIDMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			reqID := sanitizeAuditRequestID(c.Request().Header.Get("X-Request-ID"))
			if reqID == "" {
				reqID = newAuditRequestID()
			}
			c.Set(auditRequestIDContextKey, reqID)
			c.Response().Header().Set("X-Request-ID", reqID)
			return next(c)
		}
	}
}

func sanitizeAuditRequestID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 64 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.') {
			return ""
		}
	}
	return s
}

func newAuditRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return hex.EncodeToString([]byte(time.Now().UTC().Format("20060102150405.000000")))
	}
	return hex.EncodeToString(b[:])
}

func auditRequestIDFromContext(c echo.Context) string {
	if c == nil {
		return ""
	}
	if v, ok := c.Get(auditRequestIDContextKey).(string); ok {
		return v
	}
	return sanitizeAuditRequestID(c.Response().Header().Get("X-Request-ID"))
}

func auditActorTypeFromContext(c echo.Context, userID int) string {
	if c != nil {
		if claims := claimsFromContext(c); claims != nil && claims.PAT != nil {
			return auditActorPAT
		}
	}
	if userID > 0 {
		return auditActorUser
	}
	return auditActorSystem
}

func inferAuditActorType(userID int, action, message string) string {
	switch {
	case strings.HasPrefix(action, "SPOKE_"):
		return auditActorSpoke
	case strings.HasPrefix(message, "via MCP:"):
		return auditActorAgent
	case strings.HasPrefix(action, "OP:") && strings.Contains(message, "via automation"):
		return auditActorAutomation
	case strings.HasPrefix(action, "OP:") && strings.Contains(message, "via schedule"):
		return auditActorSchedule
	case strings.HasPrefix(action, "OP:") && strings.Contains(message, "via MCP"):
		return auditActorAgent
	case userID > 0:
		return auditActorUser
	default:
		return auditActorSystem
	}
}

// logAuditCtx writes a v2 audit entry populated with IP, RequestID, ActorType,
// Category, and SHA-256 hash chain fields from the Echo request context.
func logAuditCtx(c echo.Context, userID int, username, action, resource, status, message string) {
	logAuditDetailsCtx(c, userID, username, action, resource, status, message, "")
}

// logAuditDetailsCtx is like logAuditCtx with structured Details (e.g. settings diff).
func logAuditDetailsCtx(c echo.Context, userID int, username, action, resource, status, message, details string) {
	if userID < 0 {
		userID = 0
	}
	ip := ""
	if c != nil {
		ip = c.RealIP()
	}
	entry := db.AuditLog{
		UserID:    uint(userID),
		Username:  username,
		ActorType: auditActorTypeFromContext(c, userID),
		IP:        ip,
		RequestID: auditRequestIDFromContext(c),
		Category:  auditCategoryForAction(action, resource),
		Action:    action,
		Resource:  resource,
		Status:    status,
		Message:   message,
		Details:   details,
	}
	if err := writeAuditEntry(&entry); err != nil {
		log.Printf("Failed to write audit log: %v", err)
	}
	if db.OnAuditLogged != nil {
		db.OnAuditLogged(action, resource, status, message)
	}
}

// writeAuditEntry fills defaults, computes PrevHash/Hash under auditChainMu,
// persists the row, and enqueues it for async forwarding (webhook/syslog).
func writeAuditEntry(entry *db.AuditLog) error {
	if entry == nil {
		return errors.New("nil audit entry")
	}
	if entry.ActorType == "" {
		entry.ActorType = inferAuditActorType(int(entry.UserID), entry.Action, entry.Message)
	}
	if entry.Category == "" {
		entry.Category = auditCategoryForAction(entry.Action, entry.Resource)
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	// Truncate to microsecond UTC so SQLite and PostgreSQL round-trip the exact
	// same instant for canonical hash verification.
	entry.Timestamp = entry.Timestamp.UTC().Truncate(time.Microsecond)

	auditChainMu.Lock()
	var prev db.AuditLog
	prevHash := auditGenesisHash
	if db.GormDB != nil {
		if err := db.GormDB.Select("id", "hash").Order("id DESC").Limit(1).Take(&prev).Error; err == nil && prev.Hash != "" {
			prevHash = prev.Hash
		}
	}
	entry.PrevHash = prevHash
	entry.Hash = computeAuditHash(prevHash, entry)

	var createErr error
	if db.GormDB != nil {
		createErr = db.GormDB.Create(entry).Error
	}
	auditChainMu.Unlock()

	if createErr == nil {
		enqueueAuditForward(*entry)
	}
	return createErr
}

// auditCanonicalPayload defines the fixed field order used for SHA-256 chaining.
type auditCanonicalPayload struct {
	PrevHash  string `json:"prev_hash"`
	NodeID    string `json:"node_id"`
	UserID    uint   `json:"user_id"`
	Username  string `json:"username"`
	ActorType string `json:"actor_type"`
	IP        string `json:"ip"`
	RequestID string `json:"request_id"`
	Category  string `json:"category"`
	Action    string `json:"action"`
	Resource  string `json:"resource"`
	Status    string `json:"status"`
	Message   string `json:"message"`
	Details   string `json:"details"`
	Timestamp string `json:"timestamp"`
}

func computeAuditHash(prevHash string, entry *db.AuditLog) string {
	payload := auditCanonicalPayload{
		PrevHash:  prevHash,
		NodeID:    entry.NodeID,
		UserID:    entry.UserID,
		Username:  entry.Username,
		ActorType: entry.ActorType,
		IP:        entry.IP,
		RequestID: entry.RequestID,
		Category:  entry.Category,
		Action:    entry.Action,
		Resource:  entry.Resource,
		Status:    entry.Status,
		Message:   entry.Message,
		Details:   entry.Details,
		Timestamp: entry.Timestamp.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
	}
	raw, _ := json.Marshal(payload)
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

// auditCheckpointPayload is stored as JSON in Details on AUDIT_PRUNE_CHECKPOINT
// rows so retention pruning preserves verifiable chain continuity.
type auditCheckpointPayload struct {
	PrunedUpToID   uint   `json:"pruned_up_to_id"`
	PrunedUpToHash string `json:"pruned_up_to_hash"`
	PrunedCount    int64  `json:"pruned_count"`
	Signature      string `json:"signature"`
}

func auditCheckpointKey() []byte {
	h := sha256.New()
	h.Write([]byte("lighthouse-audit-checkpoint:"))
	h.Write(SECRET_KEY)
	return h.Sum(nil)
}

func signAuditCheckpoint(p *auditCheckpointPayload) string {
	mac := hmac.New(sha256.New, auditCheckpointKey())
	raw, _ := json.Marshal(struct {
		PrunedUpToID   uint   `json:"pruned_up_to_id"`
		PrunedUpToHash string `json:"pruned_up_to_hash"`
		PrunedCount    int64  `json:"pruned_count"`
	}{
		PrunedUpToID:   p.PrunedUpToID,
		PrunedUpToHash: p.PrunedUpToHash,
		PrunedCount:    p.PrunedCount,
	})
	mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}

func verifyAuditCheckpointSignature(p auditCheckpointPayload) bool {
	if p.PrunedUpToHash == "" || p.Signature == "" {
		return false
	}
	expected := signAuditCheckpoint(&p)
	return hmac.Equal([]byte(expected), []byte(p.Signature))
}

type auditVerifyResult struct {
	Valid          bool   `json:"valid"`
	Checked        int    `json:"checked"`
	LegacySkipped  int    `json:"legacy_skipped"`
	CheckpointHash string `json:"checkpoint_hash,omitempty"`
	HeadHash       string `json:"head_hash,omitempty"`
	FirstBrokenID  uint   `json:"first_broken_id,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// verifyAuditChain walks the AuditLog table in ID order and checks that every
// hashed row matches its computed SHA-256 and links cleanly from the previous
// row (or from "genesis", or from a valid signed prune checkpoint).
func verifyAuditChain() (*auditVerifyResult, error) {
	if db.GormDB == nil {
		return nil, errors.New("database not initialized")
	}

	res := &auditVerifyResult{Valid: true}

	// Check if a prune checkpoint exists to seed the expected starting PrevHash.
	expectedPrev := auditGenesisHash
	var latestCheckpoint db.AuditLog
	if err := db.GormDB.Where("action = ?", auditActionAuditPruneCheckpoint).Order("id DESC").Limit(1).Take(&latestCheckpoint).Error; err == nil {
		var cp auditCheckpointPayload
		if jsonErr := json.Unmarshal([]byte(latestCheckpoint.Details), &cp); jsonErr != nil || !verifyAuditCheckpointSignature(cp) {
			return &auditVerifyResult{
				Valid:         false,
				FirstBrokenID: latestCheckpoint.ID,
				Reason:        "invalid prune checkpoint signature",
			}, nil
		}
		// Only seed from the checkpoint if rows before the checkpoint's pruned_up_to_id
		// were actually pruned (i.e. the first hashed row in the table has PrevHash == cp.PrunedUpToHash).
		var firstHashed db.AuditLog
		if err := db.GormDB.Where("hash <> ''").Order("id ASC").Limit(1).Take(&firstHashed).Error; err == nil {
			if firstHashed.ID > cp.PrunedUpToID && firstHashed.PrevHash == cp.PrunedUpToHash {
				expectedPrev = cp.PrunedUpToHash
				res.CheckpointHash = cp.PrunedUpToHash
			}
		}
	}

	const batchSize = 500
	var lastID uint
	startedChain := false

	for {
		var batch []db.AuditLog
		if err := db.GormDB.Where("id > ?", lastID).Order("id ASC").Limit(batchSize).Find(&batch).Error; err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			break
		}
		for i := range batch {
			row := &batch[i]
			lastID = row.ID

			if row.Hash == "" {
				if startedChain {
					res.Valid = false
					res.FirstBrokenID = row.ID
					res.Reason = "unhashed row found after hash chain started"
					return res, nil
				}
				res.LegacySkipped++
				continue
			}

			startedChain = true
			res.Checked++

			if row.PrevHash != expectedPrev {
				res.Valid = false
				res.FirstBrokenID = row.ID
				res.Reason = "prev_hash mismatch (missing, inserted, or reordered record)"
				return res, nil
			}
			computed := computeAuditHash(row.PrevHash, row)
			if row.Hash != computed {
				res.Valid = false
				res.FirstBrokenID = row.ID
				res.Reason = "record hash mismatch (tampered field)"
				return res, nil
			}
			expectedPrev = row.Hash
			res.HeadHash = row.Hash
		}
		if len(batch) < batchSize {
			break
		}
	}

	return res, nil
}

func auditActorFromContext(c echo.Context) (int, string) {
	if c != nil {
		if claims := claimsFromContext(c); claims != nil {
			uname := claims.Username
			if uname == "" {
				uname = fmt.Sprintf("user:%d", claims.ID)
			}
			return claims.ID, uname
		}
	}
	return 0, "system"
}

// auditSettingsDiff builds a safe summary and JSON diff for global settings
// updates: non-secret fields report old->new values, while secret fields only
// report "changed".
func auditSettingsDiff(oldSetting db.Setting, nonSecret map[string]interface{}, secretUpdates map[string]interface{}) (string, string) {
	oldMap := map[string]interface{}{
		"metrics_retention_days": oldSetting.MetricsRetentionDays,
		"smtp_host":              oldSetting.SmtpHost,
		"smtp_port":              oldSetting.SmtpPort,
		"smtp_user":              oldSetting.SmtpUser,
		"google_client_id":       oldSetting.GoogleClientID,
		"alerts_email_address":   oldSetting.AlertsEmailAddress,
		"backup_enabled":         oldSetting.BackupEnabled,
		"backup_provider":        oldSetting.BackupProvider,
		"backup_cron":            oldSetting.BackupCron,
		"backup_bucket":          oldSetting.BackupBucket,
		"backup_region":          oldSetting.BackupRegion,
		"backup_endpoint":        oldSetting.BackupEndpoint,
		"archival_enabled":       oldSetting.ArchivalEnabled,
		"archive_metrics":        oldSetting.ArchiveMetrics,
		"archive_logs":           oldSetting.ArchiveLogs,
		"archival_provider":      oldSetting.ArchivalProvider,
		"archival_cron":          oldSetting.ArchivalCron,
		"archival_bucket":        oldSetting.ArchivalBucket,
		"archival_region":        oldSetting.ArchivalRegion,
		"archival_endpoint":      oldSetting.ArchivalEndpoint,
		"auto_scan_enabled":      oldSetting.AutoScanEnabled,
		"scheduled_scan_enabled": oldSetting.ScheduledScanEnabled,
		"scheduled_scan_cron":    oldSetting.ScheduledScanCron,
	}

	diff := map[string]interface{}{}
	var parts []string

	keys := make([]string, 0, len(oldMap))
	for k := range oldMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		newVal, exists := nonSecret[k]
		if !exists {
			continue
		}
		oldStr := fmt.Sprintf("%v", oldMap[k])
		newStr := fmt.Sprintf("%v", newVal)
		if oldStr != newStr {
			diff[k] = map[string]interface{}{"old": oldMap[k], "new": newVal}
			parts = append(parts, fmt.Sprintf("%s (%s -> %s)", k, oldStr, newStr))
		}
	}

	secKeys := make([]string, 0, len(secretUpdates))
	for k := range secretUpdates {
		secKeys = append(secKeys, k)
	}
	sort.Strings(secKeys)
	for _, k := range secKeys {
		diff[k] = "changed"
		parts = append(parts, k+" (changed)")
	}

	if len(parts) == 0 {
		return "Updated global settings (no field changes)", "{}"
	}
	raw, _ := json.Marshal(diff)
	return "Updated global settings: " + strings.Join(parts, ", "), string(raw)
}
