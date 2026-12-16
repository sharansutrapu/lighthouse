package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"lighthouse/db"
)

// ContainerSpecRevision is one saved state of a container's spec: what the
// container was configured with before its first edit, and what each edit or
// revert applied afterwards. The spec is stored sealed (it carries the real
// values of secret variables, so that a revert restores them); it is never
// returned to a client. History follows the container's name.
type ContainerSpecRevision struct {
	ID            uint      `gorm:"primaryKey" json:"id"`
	ContainerName string    `gorm:"index;size:128;not null" json:"container_name"`
	Kind          string    `gorm:"size:16" json:"kind"`
	SpecSealed    string    `gorm:"type:text" json:"-"`
	Image         string    `gorm:"size:512" json:"image"`
	Note          string    `gorm:"size:1000" json:"note"`
	ChangesJSON   string    `gorm:"type:text" json:"-"`
	ActorUserID   int       `json:"actor_user_id"`
	ActorName     string    `gorm:"size:128" json:"actor_name"`
	CreatedAt     time.Time `gorm:"index" json:"created_at"`
}

func init() {
	db.RegisterModels(&ContainerSpecRevision{})
}

const (
	revisionInitial = "initial"
	revisionApply   = "apply"
	revisionRevert  = "revert"

	maxRevisionsPerContainer = 20
	revisionRetention        = 365 * 24 * time.Hour
	maxNoteLength            = 500
)

// changeSummary is what history keeps of a change: where, never what.
type changeSummary struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	Risk string `json:"risk"`
}

// revisionView is a revision as listed to a client.
type revisionView struct {
	ID          uint            `json:"id"`
	Kind        string          `json:"kind"`
	Note        string          `json:"note"`
	Image       string          `json:"image"`
	ActorUserID int             `json:"actor_user_id"`
	ActorName   string          `json:"actor_name"`
	CreatedAt   time.Time       `json:"created_at"`
	Changes     []changeSummary `json:"changes"`
}

func cleanNote(note string) string {
	note = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, note)), " ")
	if len(note) > maxNoteLength {
		note = truncateUTF8(note, maxNoteLength)
	}
	return note
}

// truncateUTF8 cuts s to at most n bytes without splitting a character.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// saveSpecRevision stores spec as a new revision and prunes the history.
func saveSpecRevision(name, kind, note string, actorID int, actorName string, spec ContainerSpec, changes []Change) (uint, error) {
	b, err := json.Marshal(spec)
	if err != nil {
		return 0, err
	}
	sealed, err := sealSecret(string(b))
	if err != nil {
		return 0, fmt.Errorf("could not seal the spec: %w", err)
	}
	summary := make([]changeSummary, len(changes))
	for i, c := range changes {
		summary[i] = changeSummary{Path: c.Path, Kind: c.Kind, Risk: c.Risk}
	}
	changesJSON, _ := json.Marshal(summary)

	rev := ContainerSpecRevision{
		ContainerName: name, Kind: kind, SpecSealed: sealed, Image: truncate(spec.Image, 512),
		Note: cleanNote(note), ChangesJSON: string(changesJSON),
		ActorUserID: actorID, ActorName: truncate(actorName, 128),
	}
	if err := db.GormDB.Create(&rev).Error; err != nil {
		return 0, err
	}
	pruneSpecRevisions(name)
	return rev.ID, nil
}

// pruneSpecRevisions keeps the newest revisions of one container and drops
// anything past the retention period.
func pruneSpecRevisions(name string) {
	var stale []uint
	db.GormDB.Model(&ContainerSpecRevision{}).Where("container_name = ?", name).
		Order("id desc").Offset(maxRevisionsPerContainer).Limit(1000).Pluck("id", &stale)
	if len(stale) > 0 {
		db.GormDB.Where("id IN ?", stale).Delete(&ContainerSpecRevision{})
	}
	db.GormDB.Where("created_at < ?", time.Now().Add(-revisionRetention)).Delete(&ContainerSpecRevision{})
}

func countSpecRevisions(name string) int64 {
	var n int64
	db.GormDB.Model(&ContainerSpecRevision{}).Where("container_name = ?", name).Count(&n)
	return n
}

// listSpecRevisions returns a container's history, newest first.
func listSpecRevisions(name string) ([]revisionView, error) {
	var rows []ContainerSpecRevision
	if err := db.GormDB.Where("container_name = ?", name).Order("id desc").Limit(maxRevisionsPerContainer).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]revisionView, 0, len(rows))
	for _, r := range rows {
		v := revisionView{
			ID: r.ID, Kind: r.Kind, Note: r.Note, Image: r.Image,
			ActorUserID: r.ActorUserID, ActorName: r.ActorName, CreatedAt: r.CreatedAt,
			Changes: []changeSummary{},
		}
		_ = json.Unmarshal([]byte(r.ChangesJSON), &v.Changes)
		out = append(out, v)
	}
	return out, nil
}

var errRevisionNotFound = errors.New("revision not found")

// loadSpecRevision opens one revision of the named container. A revision that
// belongs to another container is reported exactly like one that does not
// exist.
func loadSpecRevision(id uint, name string) (ContainerSpec, ContainerSpecRevision, error) {
	var rev ContainerSpecRevision
	if err := db.GormDB.Where("id = ? AND container_name = ?", id, name).First(&rev).Error; err != nil {
		return ContainerSpec{}, rev, errRevisionNotFound
	}
	plain, err := openSecret(rev.SpecSealed)
	if err != nil {
		return ContainerSpec{}, rev, fmt.Errorf("could not open the saved spec: %w", err)
	}
	var spec ContainerSpec
	if err := json.Unmarshal([]byte(plain), &spec); err != nil {
		return ContainerSpec{}, rev, fmt.Errorf("the saved spec is unreadable: %w", err)
	}
	return normalizeSpec(spec), rev, nil
}

// moveSpecRevisions makes a renamed container's history follow its new name.
func moveSpecRevisions(oldName, newName string) {
	if oldName == "" || newName == "" || oldName == newName {
		return
	}
	db.GormDB.Model(&ContainerSpecRevision{}).Where("container_name = ?", oldName).Update("container_name", newName)
	pruneSpecRevisions(newName)
}

// ─── prepared specs ──────────────────────────────────────────────────────────

// A spec is too large for an operation parameter, so the apply endpoint
// validates it, parks it here and hands the operation a reference. A reference
// belongs to one account and one container, is unguessable, and expires.
type pendingSpec struct {
	UserID    int
	Container string // the container parameter the spec was prepared for
	Spec      ContainerSpec
	Note      string
	Kind      string
	Expires   time.Time
}

const (
	pendingSpecTTL  = 15 * time.Minute
	maxPendingSpecs = 256
)

var pendingSpecs = struct {
	sync.Mutex
	m map[string]pendingSpec
}{m: map[string]pendingSpec{}}

func putPendingSpec(p pendingSpec) string {
	ref := generateSecureCode()
	p.Expires = time.Now().Add(pendingSpecTTL)
	pendingSpecs.Lock()
	defer pendingSpecs.Unlock()
	now := time.Now()
	for k, v := range pendingSpecs.m {
		if now.After(v.Expires) {
			delete(pendingSpecs.m, k)
		}
	}
	for len(pendingSpecs.m) >= maxPendingSpecs {
		oldest, first := "", true
		var oldestAt time.Time
		for k, v := range pendingSpecs.m {
			if first || v.Expires.Before(oldestAt) {
				oldest, oldestAt, first = k, v.Expires, false
			}
		}
		delete(pendingSpecs.m, oldest)
	}
	pendingSpecs.m[ref] = p
	return ref
}

func peekPendingSpec(ref string) (pendingSpec, bool) {
	pendingSpecs.Lock()
	defer pendingSpecs.Unlock()
	p, ok := pendingSpecs.m[ref]
	if !ok || time.Now().After(p.Expires) {
		delete(pendingSpecs.m, ref)
		return pendingSpec{}, false
	}
	return p, true
}

func dropPendingSpec(ref string) {
	pendingSpecs.Lock()
	delete(pendingSpecs.m, ref)
	pendingSpecs.Unlock()
}

// ─── per-container edit lock ─────────────────────────────────────────────────

var editLocks sync.Map

// tryLockEdit claims a container for an edit. A second edit of the same
// container (a double click, a replayed request) is refused instead of
// racing the first.
func tryLockEdit(containerID string) (release func(), ok bool) {
	if _, held := editLocks.LoadOrStore(containerID, struct{}{}); held {
		return nil, false
	}
	return func() { editLocks.Delete(containerID) }, true
}
