package main

import (
	"strings"
	"time"

	"lighthouse/db"
)

// AuditEntry is one audit-log record as the correlation logic sees it.
type AuditEntry struct {
	Time     time.Time
	UserID   uint
	Username string
	Action   string
	Resource string
	Status   string
}

// AuditSource answers "what did LightHouse itself do around this time?". It is
// a small interface so the correlation rules can be tested with a fake log.
type AuditSource interface {
	// Between returns the audit entries recorded in [from, to], oldest first.
	Between(from, to time.Time) []AuditEntry
}

const maxAuditEntriesPerWindow = 500

// dbAuditSource reads the audit_logs table.
type dbAuditSource struct{}

func (dbAuditSource) Between(from, to time.Time) []AuditEntry {
	var rows []db.AuditLog
	if err := db.GormDB.Where("timestamp >= ? AND timestamp <= ?", from.Local(), to.Local()).
		Order("timestamp asc").Limit(maxAuditEntriesPerWindow).Find(&rows).Error; err != nil {
		return nil
	}
	out := make([]AuditEntry, 0, len(rows))
	for _, r := range rows {
		out = append(out, AuditEntry{Time: r.Timestamp, UserID: r.UserID, Username: r.Username, Action: r.Action, Resource: r.Resource, Status: r.Status})
	}
	return out
}

// The audit actions that account for each kind of activity. Operations
// (OP:<id>) account for anything: they are LightHouse acting on a resource.
var (
	createActions = map[string]bool{
		"CREATE": true, "CREATE_CONTAINER": true, "CREATE_FAILED": true, "START_FAILED": true,
		"DEPLOY": true, "DEPLOY_FAILED": true, "UPDATE_APPLIED": true, "UPDATE_ROLLBACK": true,
	}
	execActions = map[string]bool{
		"SHELL": true, "EXEC": true, "FILE_LIST": true, "FILE_READ": true, "FILE_WRITE": true,
		"FILE_UPLOAD": true, "FILE_DOWNLOAD": true,
	}
	pullActions  = map[string]bool{"PULL": true, "PULL_FAILED": true}
	alterActions = map[string]bool{"STOP": true, "RESTART": true, "DELETE": true, "UPDATE_APPLIED": true, "UPDATE_ROLLBACK": true, "RESOURCE_TUNING": true}
)

// counts reports whether the entry records something LightHouse really did:
// refused and blocked attempts changed nothing.
func (e AuditEntry) counts() bool {
	switch strings.ToLower(e.Status) {
	case "forbidden", "denied", "blocked":
		return false
	}
	return true
}

func actionFits(action string, corr corrKind) bool {
	if strings.HasPrefix(action, "OP:") {
		return true
	}
	switch corr {
	case corrCreate:
		return createActions[action]
	case corrExec:
		return execActions[action]
	case corrPull:
		return pullActions[action]
	case corrAlter:
		return alterActions[action]
	}
	return false
}

var auditResourceKinds = map[string]bool{"container": true, "stack": true, "image": true, "gitops": true, "volume": true, "network": true, "registry": true}

// splitAuditResource separates an audit resource ("Container:web Path:/etc",
// "Stack:shop", "container:3f2a...", or a bare container ID) into its kind and
// its first token.
func splitAuditResource(resource string) (kind, target string) {
	r := strings.TrimSpace(resource)
	if i := strings.Index(r, ":"); i > 0 && auditResourceKinds[strings.ToLower(r[:i])] {
		kind, r = strings.ToLower(r[:i]), r[i+1:]
	}
	target, _, _ = strings.Cut(strings.TrimSpace(r), " ")
	return kind, target
}

// refersToContainer reports whether the entry names this container, by name or
// by (at least 12 characters of) its ID. A name is matched whole: a shell in
// "web-2" never accounts for an exec into "web". aliases (optional) maps an ID
// to the names it was seen under, so an entry that names a container by an ID
// which no longer exists, as a recreate through LightHouse does with the old
// one, still accounts for the new container of the same name.
func (e AuditEntry) refersToContainer(name, id string, aliases containerAliases) bool {
	kind, tok := splitAuditResource(e.Resource)
	if (kind != "" && kind != "container") || tok == "" {
		return false
	}
	if tok == name || (id != "" && len(tok) >= 12 && strings.HasPrefix(id, tok)) {
		return true
	}
	if aliases != nil && len(tok) >= 12 && hexOnly.MatchString(tok) {
		for _, n := range aliases(tok) {
			if n == name {
				return true
			}
		}
	}
	return false
}

func (e AuditEntry) refersToStack(project string) bool {
	kind, tok := splitAuditResource(e.Resource)
	return kind == "stack" && project != "" && tok == project
}

func (e AuditEntry) refersToImage(ref string) bool {
	kind, tok := splitAuditResource(e.Resource)
	return kind == "image" && tok != "" && imageRefsMatch(tok, ref)
}

// findAttribution returns the audit entry that accounts for a candidate: an
// action of the right kind on the same container (or, for creations, the same
// LightHouse stack; for pulls, the same image).
func findAttribution(c detectionCandidate, entries []AuditEntry) *AuditEntry {
	for i := range entries {
		e := &entries[i]
		if !e.counts() || !actionFits(e.Action, c.Corr) {
			continue
		}
		switch c.Corr {
		case corrPull:
			if e.refersToImage(c.Subject) {
				return e
			}
		case corrCreate:
			if e.refersToContainer(c.Subject, c.ContainerID, c.aliases) || e.refersToStack(c.Project) {
				return e
			}
		default:
			if e.refersToContainer(c.Subject, c.ContainerID, c.aliases) {
				return e
			}
		}
	}
	return nil
}

// resolveCandidate decides what to do with a candidate once its audit window
// is complete: whether to publish it, and whether LightHouse did the thing
// (then by names the audit entry).
func resolveCandidate(c detectionCandidate, src AuditSource) (emit, attributed bool, by *AuditEntry) {
	if c.Corr == corrNone || src == nil {
		return true, false, nil
	}
	by = findAttribution(c, src.Between(c.At.Add(-c.Window), c.At.Add(c.Window)))
	attributed = by != nil
	return !(c.OnlyUnattributed && attributed), attributed, by
}
