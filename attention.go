package main

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"lighthouse/db"

	"gorm.io/gorm"
)

// Attention items are the shared "something needs a human" record. Detectors in
// any feature (crash reports, posture, capacity, backups, updates, scans ...)
// raise them; the Attention Inbox ranks and shows them; operations offered as
// one-click fixes are attached to them. Raising is idempotent: the Key names the
// situation, so a detector can call RaiseAttention on every tick without
// creating duplicates, and ResolveAttention closes it when the cause is gone.

// Attention severities, most urgent first.
const (
	AttentionCritical = "critical"
	AttentionHigh     = "high"
	AttentionMedium   = "medium"
	AttentionLow      = "low"
	AttentionInfo     = "info"
)

// Attention statuses.
const (
	AttentionOpen     = "open"
	AttentionAcked    = "acked"
	AttentionSnoozed  = "snoozed"
	AttentionResolved = "resolved"
)

// AttentionAction is a one-click next step shown on an item. OpID/Params run
// through RunOperation; URL is an in-app link instead.
type AttentionAction struct {
	Label  string            `json:"label"`
	OpID   string            `json:"op_id,omitempty"`
	Params map[string]string `json:"params,omitempty"`
	URL    string            `json:"url,omitempty"`
}

// AttentionItem is one situation that needs attention.
type AttentionItem struct {
	ID           uint       `gorm:"primaryKey" json:"id"`
	Key          string     `gorm:"column:item_key;uniqueIndex;not null" json:"key"` // stable identity, e.g. "crash:web", "backup:stale"
	Kind         string     `gorm:"index" json:"kind"`               // detector family, e.g. "crash", "posture", "capacity"
	Source       string     `json:"source"`                          // feature that raised it
	Severity     string     `gorm:"index" json:"severity"`
	Status       string     `gorm:"index" json:"status"`
	Title        string     `json:"title"`
	Detail       string     `gorm:"type:text" json:"detail"`
	EvidenceJSON string     `gorm:"type:text" json:"evidence_json"`
	ActionsJSON  string     `gorm:"type:text" json:"actions_json"`
	SubjectKind  string     `gorm:"index" json:"subject_kind"` // "container", "node", "stack", "system", ...
	Subject      string     `gorm:"index" json:"subject"`      // container name, node id, stack name
	NodeID       string     `json:"node_id"`
	Project      string     `json:"project"`
	Environment  string     `json:"environment"`
	Owner        string     `json:"owner"`
	Occurrences  int        `json:"occurrences"`
	AckedBy      string     `json:"acked_by"`
	SnoozedUntil *time.Time `json:"snoozed_until"`
	FirstSeen    time.Time  `json:"first_seen"`
	LastSeen     time.Time  `gorm:"index" json:"last_seen"`
	ResolvedAt   *time.Time `json:"resolved_at"`
	ResolveNote  string     `json:"resolve_note"`
}

func init() {
	db.RegisterModels(&AttentionItem{})
}

// AttentionInput is what a detector supplies.
type AttentionInput struct {
	Key         string
	Kind        string
	Source      string
	Severity    string
	Title       string
	Detail      string
	Evidence    map[string]interface{}
	Actions     []AttentionAction
	SubjectKind string
	Subject     string
	NodeID      string
	Project     string
	Environment string
	Owner       string
}

var errAttentionKey = errors.New("attention item needs a key and a title")

// RaiseAttention creates the item, or refreshes it if it already exists:
//   - an open item gets its LastSeen, severity, text, evidence and actions
//     updated and its occurrence count bumped;
//   - an acknowledged item stays acknowledged but is refreshed;
//   - a snoozed item stays quiet until the snooze ends, then reopens;
//   - a resolved item is reopened (the problem is back).
func RaiseAttention(in AttentionInput) (*AttentionItem, error) {
	in.Key = strings.TrimSpace(in.Key)
	if in.Key == "" || strings.TrimSpace(in.Title) == "" {
		return nil, errAttentionKey
	}
	switch in.Severity {
	case AttentionCritical, AttentionHigh, AttentionMedium, AttentionLow, AttentionInfo:
	default:
		in.Severity = AttentionMedium
	}
	item, err := raiseAttentionOnce(in)
	if err != nil {
		// Two detectors raising the same key at once can both try to create it;
		// the loser succeeds as an update on the second attempt.
		if retried, retryErr := raiseAttentionOnce(in); retryErr == nil {
			return retried, nil
		}
	}
	return item, err
}

func raiseAttentionOnce(in AttentionInput) (*AttentionItem, error) {
	evidence, _ := json.Marshal(in.Evidence)
	actions, _ := json.Marshal(in.Actions)
	if len(in.Actions) == 0 {
		actions = []byte("[]")
	}
	now := time.Now()

	var item AttentionItem
	err := db.GormDB.Where("item_key = ?", in.Key).First(&item).Error
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		item = AttentionItem{
			Key: in.Key, Status: AttentionOpen, FirstSeen: now, Occurrences: 1,
		}
	case err != nil:
		return nil, err
	default:
		item.Occurrences++
		switch item.Status {
		case AttentionResolved:
			item.Status = AttentionOpen
			item.ResolvedAt = nil
			item.ResolveNote = ""
			item.AckedBy = ""
			item.SnoozedUntil = nil
			item.FirstSeen = now
			item.Occurrences = 1
		case AttentionSnoozed:
			if item.SnoozedUntil == nil || !item.SnoozedUntil.After(now) {
				item.Status = AttentionOpen
				item.SnoozedUntil = nil
			}
		}
	}

	item.Kind, item.Source, item.Severity = in.Kind, in.Source, in.Severity
	item.Title, item.Detail = in.Title, in.Detail
	item.EvidenceJSON, item.ActionsJSON = string(evidence), string(actions)
	item.SubjectKind, item.Subject, item.NodeID = in.SubjectKind, in.Subject, in.NodeID
	item.Project, item.Environment, item.Owner = in.Project, in.Environment, in.Owner
	item.LastSeen = now

	if err := db.GormDB.Save(&item).Error; err != nil {
		return nil, err
	}
	return &item, nil
}

// ResolveAttention closes the item with the given key. It reports whether an
// open, acknowledged or snoozed item was actually closed.
func ResolveAttention(key, note string) (bool, error) {
	now := time.Now()
	res := db.GormDB.Model(&AttentionItem{}).
		Where("item_key = ? AND status <> ?", key, AttentionResolved).
		Updates(map[string]interface{}{"status": AttentionResolved, "resolved_at": now, "resolve_note": note})
	return res.RowsAffected > 0, res.Error
}

// ResolveAttentionExcept closes every open item of a kind and source whose key
// is not in keep. A detector that recomputes its whole set on each tick uses
// this to retire items whose cause has disappeared.
func ResolveAttentionExcept(source, kind string, keep []string, note string) (int64, error) {
	q := db.GormDB.Model(&AttentionItem{}).Where("source = ? AND kind = ? AND status <> ?", source, kind, AttentionResolved)
	if len(keep) > 0 {
		q = q.Where("item_key NOT IN ?", keep)
	}
	res := q.Updates(map[string]interface{}{"status": AttentionResolved, "resolved_at": time.Now(), "resolve_note": note})
	return res.RowsAffected, res.Error
}

// DecodeAttentionActions parses an item's stored actions.
func DecodeAttentionActions(item AttentionItem) []AttentionAction {
	var actions []AttentionAction
	_ = json.Unmarshal([]byte(item.ActionsJSON), &actions)
	return actions
}
