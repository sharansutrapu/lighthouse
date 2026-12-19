package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"gorm.io/gorm"

	"lighthouse/db"
)

// REST API of the Attention Inbox.
//
//	GET  /api/attention?status=&severity=&limit=&before_id=
//	GET  /api/attention/summary
//	POST /api/attention/:id/ack | /snooze | /unsnooze | /resolve
//
// Every handler authenticates the caller, re-reads their permissions from the
// database and applies the inbox visibility rules (attentionVisibleTo) before it
// shows or changes anything. An item a caller may not see is reported as not
// found.

const (
	attentionBatch       = 200
	attentionListDefault = 50
	attentionListMax     = 200
	attentionTopCount    = 5
	maxSnoozeMinutes     = 30 * 24 * 60
	maxResolveNoteRunes  = 500
	attentionBodyLimit   = 4 << 10
	maxEvidenceEntries   = 40
	maxActionsShown      = 6
)

func init() {
	RegisterFeatureRoutes(registerInboxRoutes)
}

func registerInboxRoutes(r *echo.Group, _ *client.Client) {
	r.GET("/attention", handleGETAttention())
	r.GET("/attention/summary", handleGETAttentionSummary())
	r.POST("/attention/:id/ack", handlePOSTAttentionAck())
	r.POST("/attention/:id/snooze", handlePOSTAttentionSnooze())
	r.POST("/attention/:id/unsnooze", handlePOSTAttentionUnsnooze())
	r.POST("/attention/:id/resolve", handlePOSTAttentionResolve())
}

// ─── visibility ──────────────────────────────────────────────────────────────

var (
	attentionRulesMu sync.RWMutex
	attentionRules   = map[string]func(c *UserClaims, item AttentionItem) bool{}
)

// RegisterAttentionSubjectRule lets a feature that raises items about something
// other than a container, node or the system decide who may see them. Without a
// rule such items are visible to admins and to users with the system-health
// permission only. Call it from init().
func RegisterAttentionSubjectRule(subjectKind string, visible func(c *UserClaims, item AttentionItem) bool) {
	switch subjectKind {
	case "", "container", "node", "system":
		panic("RegisterAttentionSubjectRule: " + subjectKind + " is handled by the inbox itself")
	}
	attentionRulesMu.Lock()
	defer attentionRulesMu.Unlock()
	attentionRules[subjectKind] = visible
}

// attentionVisibleTo is the single visibility decision for items, shared by the
// REST API and the MCP tool. claims must come from the database, not the token.
//
//   - Admins see everything.
//   - Container items are visible when the container matches the caller's
//     visibility patterns, and never for the LightHouse container or an
//     EXCLUDE_CONTAINERS entry.
//   - Node, system and any other kind of item need the system-health permission.
func attentionVisibleTo(c *UserClaims, item AttentionItem) bool {
	if c == nil {
		return false
	}
	if c.IsAdmin {
		return true
	}
	attentionRulesMu.RLock()
	rule := attentionRules[item.SubjectKind]
	attentionRulesMu.RUnlock()
	if rule != nil {
		return rule(c, item)
	}
	if item.SubjectKind == "container" {
		name := strings.TrimSpace(item.Subject)
		if name == "" || isExcludedContainer(name, attentionEvidenceImage(item)) {
			return false
		}
		return matchesAuthorizedContainer(c.ID, name)
	}
	return c.CanViewSystemHealth
}

// attentionEvidenceImage returns the image a container item recorded, so the
// platform container is recognised by its image as well as its name.
func attentionEvidenceImage(item AttentionItem) string {
	if !strings.Contains(item.EvidenceJSON, `"image"`) {
		return ""
	}
	var ev struct {
		Image string `json:"image"`
	}
	_ = json.Unmarshal([]byte(item.EvidenceJSON), &ev)
	return ev.Image
}

// inboxAuth authenticates the request and returns the caller's permissions as
// they are in the database right now.
func inboxAuth(c echo.Context) (*UserClaims, bool) {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		return nil, false
	}
	fresh := *claims
	if err := refreshClaimsFromDBOpts(&fresh, false); err != nil {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Account is not active"})
		return nil, false
	}
	return &fresh, true
}

// ─── views ───────────────────────────────────────────────────────────────────

type attentionActionView struct {
	Label  string            `json:"label"`
	OpID   string            `json:"op_id,omitempty"`
	Params map[string]string `json:"params,omitempty"`
	URL    string            `json:"url,omitempty"`
	CanRun *bool             `json:"can_run,omitempty"` // operation actions only: may the caller run it
}

type attentionView struct {
	ID           uint                   `json:"id"`
	Key          string                 `json:"key"`
	Kind         string                 `json:"kind"`
	Source       string                 `json:"source"`
	Severity     string                 `json:"severity"`
	Status       string                 `json:"status"`
	Title        string                 `json:"title"`
	Detail       string                 `json:"detail"`
	Evidence     map[string]interface{} `json:"evidence"`
	Actions      []attentionActionView  `json:"actions"`
	SubjectKind  string                 `json:"subject_kind"`
	Subject      string                 `json:"subject"`
	NodeID       string                 `json:"node_id"`
	Project      string                 `json:"project"`
	Environment  string                 `json:"environment"`
	Owner        string                 `json:"owner"`
	Occurrences  int                    `json:"occurrences"`
	AckedBy      string                 `json:"acked_by"`
	SnoozedUntil *time.Time             `json:"snoozed_until"`
	FirstSeen    time.Time              `json:"first_seen"`
	LastSeen     time.Time              `json:"last_seen"`
	ResolvedAt   *time.Time             `json:"resolved_at"`
	ResolveNote  string                 `json:"resolve_note"`
}

func toAttentionView(item AttentionItem, claims *UserClaims) attentionView {
	return attentionView{
		ID: item.ID, Key: item.Key, Kind: item.Kind, Source: item.Source, Severity: item.Severity, Status: item.Status,
		Title:    truncateRunes(redactSecrets(item.Title), 200),
		Detail:   truncateRunes(redactSecrets(item.Detail), 2000),
		Evidence: scrubEvidence(item.EvidenceJSON), Actions: attentionActionsFor(item, claims),
		SubjectKind: item.SubjectKind, Subject: item.Subject, NodeID: item.NodeID,
		Project: item.Project, Environment: item.Environment, Owner: item.Owner,
		Occurrences: item.Occurrences, AckedBy: item.AckedBy, SnoozedUntil: item.SnoozedUntil,
		FirstSeen: item.FirstSeen, LastSeen: item.LastSeen, ResolvedAt: item.ResolvedAt, ResolveNote: item.ResolveNote,
	}
}

func toAttentionViews(items []AttentionItem, claims *UserClaims) []attentionView {
	views := make([]attentionView, 0, len(items))
	for _, it := range items {
		views = append(views, toAttentionView(it, claims))
	}
	return views
}

// sensitiveEvidenceKey matches evidence keys that look like they hold a
// credential. Detectors are expected to keep secrets out of evidence; this is
// the safety net for the ones that slip.
var sensitiveEvidenceKey = regexp.MustCompile(`(?i)pass|secret|token|key|auth|pwd|credential`)

func scrubEvidence(raw string) map[string]interface{} {
	out := map[string]interface{}{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	var m map[string]interface{}
	if json.Unmarshal([]byte(raw), &m) != nil {
		return out
	}
	return scrubEvidenceMap(m, 0)
}

func scrubEvidenceMap(m map[string]interface{}, depth int) map[string]interface{} {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > maxEvidenceEntries {
		keys = keys[:maxEvidenceEntries]
	}
	out := make(map[string]interface{}, len(keys))
	for _, k := range keys {
		if sensitiveEvidenceKey.MatchString(k) {
			out[truncateRunes(k, 80)] = "[redacted]"
			continue
		}
		out[truncateRunes(k, 80)] = scrubEvidenceValue(m[k], depth)
	}
	return out
}

func scrubEvidenceValue(v interface{}, depth int) interface{} {
	switch x := v.(type) {
	case string:
		return truncateRunes(redactSecrets(x), 500)
	case map[string]interface{}:
		if depth >= 2 {
			return "[omitted]"
		}
		return scrubEvidenceMap(x, depth+1)
	case []interface{}:
		if len(x) > 20 {
			x = x[:20]
		}
		out := make([]interface{}, len(x))
		for i, e := range x {
			out[i] = scrubEvidenceValue(e, depth+1)
		}
		return out
	}
	return v
}

// adminOnlyPaths are in-app pages a non-admin is redirected away from.
var adminOnlyPaths = []string{"/admin", "/audit", "/nodes", "/health"}

// safeInternalURL accepts only in-app paths, so an action can never send the
// browser to another site or run script.
func safeInternalURL(u string) bool {
	if len(u) == 0 || len(u) > 300 || u[0] != '/' || strings.HasPrefix(u, "//") {
		return false
	}
	return !strings.ContainsAny(u, "\\\x00\r\n\t ")
}

func requiresAdminPage(u string) bool {
	for _, p := range adminOnlyPaths {
		if u == p || strings.HasPrefix(u, p+"/") || strings.HasPrefix(u, p+"?") {
			return true
		}
	}
	return false
}

// attentionActionsFor lists the item's next steps the caller can use: links to
// pages they can open, and operations flagged with whether they may run them.
// Running an operation is still decided by the operation pipeline.
func attentionActionsFor(item AttentionItem, claims *UserClaims) []attentionActionView {
	out := []attentionActionView{}
	for _, a := range DecodeAttentionActions(item) {
		if len(out) >= maxActionsShown {
			break
		}
		label := truncateRunes(strings.TrimSpace(a.Label), 60)
		if label == "" {
			continue
		}
		switch {
		case a.OpID != "":
			op, known := GetOperation(a.OpID)
			can := known && (op.Allowed == nil || op.Allowed(claims))
			params := map[string]string{}
			for k, v := range a.Params {
				if len(params) < 8 {
					params[truncateRunes(k, 40)] = truncateRunes(v, 200)
				}
			}
			out = append(out, attentionActionView{Label: label, OpID: a.OpID, Params: params, CanRun: &can})
		case safeInternalURL(a.URL):
			if !claims.IsAdmin && requiresAdminPage(a.URL) {
				continue
			}
			out = append(out, attentionActionView{Label: label, URL: a.URL})
		}
	}
	return out
}

// ─── listing ─────────────────────────────────────────────────────────────────

// streamAttention walks the items of q in order, a batch at a time, until fn
// returns true.
func streamAttention(q *gorm.DB, fn func(AttentionItem) (stop bool)) error {
	q = q.Session(&gorm.Session{})
	for offset := 0; ; offset += attentionBatch {
		var batch []AttentionItem
		if err := q.Offset(offset).Limit(attentionBatch).Find(&batch).Error; err != nil {
			return err
		}
		for _, it := range batch {
			if fn(it) {
				return nil
			}
		}
		if len(batch) < attentionBatch {
			return nil
		}
	}
}

func orderedAttention(statuses []string) *gorm.DB {
	return db.GormDB.Model(&AttentionItem{}).Where("status IN ?", statuses).
		Order(attentionRankSQL + " DESC, last_seen DESC, id DESC")
}

// listVisibleAttention returns up to limit items the caller may see, most
// urgent first. afterID continues a previous page: the result starts after that
// item. cursorFound is false when afterID is not a visible item of this list.
func listVisibleAttention(claims *UserClaims, statuses []string, severity string, limit int, afterID uint) (items []AttentionItem, cursorFound bool, err error) {
	q := orderedAttention(statuses)
	if severity != "" {
		q = q.Where("severity = ?", severity)
	}
	skipping := afterID != 0
	err = streamAttention(q, func(it AttentionItem) bool {
		if !attentionVisibleTo(claims, it) {
			return false
		}
		if skipping {
			skipping = it.ID != afterID
			return false
		}
		items = append(items, it)
		return len(items) >= limit
	})
	return items, !skipping, err
}

func parseAttentionStatuses(raw string) ([]string, bool) {
	if strings.TrimSpace(raw) == "" {
		return []string{AttentionOpen}, true
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if !validAttentionStatus(p) {
			return nil, false
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, true
}

func parseAttentionLimit(raw string, def, ceiling int) (int, bool) {
	if raw == "" {
		return def, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 0, false
	}
	return min(n, ceiling), true
}

func handleGETAttention() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := inboxAuth(c)
		if !ok {
			return nil
		}
		statuses, valid := parseAttentionStatuses(c.QueryParam("status"))
		if !valid {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "status must be open, acked, snoozed or resolved"})
		}
		severity := c.QueryParam("severity")
		if severity != "" && !validAttentionSeverity(severity) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "severity must be critical, high, medium, low or info"})
		}
		limit, valid := parseAttentionLimit(c.QueryParam("limit"), attentionListDefault, attentionListMax)
		if !valid {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "limit must be a positive number"})
		}
		var afterID uint
		if raw := c.QueryParam("before_id"); raw != "" {
			if afterID, valid = parseUintParam(raw); !valid {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid before_id"})
			}
		}

		wakeExpiredSnoozes(time.Now())
		items, cursorFound, err := listVisibleAttention(claims, statuses, severity, limit, afterID)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load the inbox"})
		}
		if !cursorFound {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid before_id"})
		}
		return c.JSON(http.StatusOK, toAttentionViews(items, claims))
	}
}

type attentionSummary struct {
	OpenTotal  int              `json:"open_total"`
	BySeverity map[string]int   `json:"by_severity"`
	Top        []attentionView  `json:"top"`
	Detectors  []DetectorStatus `json:"detectors"`
}

// detectorsFor reports the detector status list. The text of a failure can name
// containers or paths, so only callers who may see the system's health get it.
func detectorsFor(claims *UserClaims) []DetectorStatus {
	statuses := detectorStatuses()
	if claims.IsAdmin || claims.CanViewSystemHealth {
		return statuses
	}
	for i := range statuses {
		if statuses[i].LastError != "" {
			statuses[i].LastError = "This check could not complete on its last run."
		}
	}
	return statuses
}

// summarizeAttention counts the open items the caller may see. Counts and the
// top list come from the visible set only, so a restricted user cannot infer
// what they are not shown.
func summarizeAttention(claims *UserClaims) (attentionSummary, error) {
	sum := attentionSummary{BySeverity: map[string]int{}, Top: []attentionView{}}
	for _, s := range attentionSeverities {
		sum.BySeverity[s] = 0
	}
	var top []AttentionItem
	err := streamAttention(orderedAttention([]string{AttentionOpen}), func(it AttentionItem) bool {
		if !attentionVisibleTo(claims, it) {
			return false
		}
		sum.OpenTotal++
		sum.BySeverity[it.Severity]++
		if len(top) < attentionTopCount {
			top = append(top, it)
		}
		return false
	})
	sum.Top = toAttentionViews(top, claims)
	sum.Detectors = detectorsFor(claims)
	return sum, err
}

func handleGETAttentionSummary() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := inboxAuth(c)
		if !ok {
			return nil
		}
		wakeExpiredSnoozes(time.Now())
		sum, err := summarizeAttention(claims)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load the inbox"})
		}
		return c.JSON(http.StatusOK, sum)
	}
}

// ─── changing items ──────────────────────────────────────────────────────────

// loadVisibleAttentionItem authenticates, parses the :id parameter and loads the
// item. Hidden and missing items are indistinguishable (404).
func loadVisibleAttentionItem(c echo.Context) (*UserClaims, AttentionItem, bool) {
	var item AttentionItem
	claims, ok := inboxAuth(c)
	if !ok {
		return nil, item, false
	}
	id, valid := parseUintParam(c.Param("id"))
	if !valid {
		_ = c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid item id"})
		return nil, item, false
	}
	wakeExpiredSnoozes(time.Now())
	if err := db.GormDB.Where("id = ?", id).First(&item).Error; err != nil || !attentionVisibleTo(claims, item) {
		_ = c.JSON(http.StatusNotFound, map[string]string{"error": "Item not found"})
		return nil, item, false
	}
	return claims, item, true
}

// readAttentionBody decodes a small JSON body into dst. An empty body is not an
// error; callers validate what they need.
func readAttentionBody(c echo.Context, dst interface{}) (status int, msg string) {
	body := http.MaxBytesReader(c.Response(), c.Request().Body, attentionBodyLimit)
	err := json.NewDecoder(body).Decode(dst)
	var tooLarge *http.MaxBytesError
	switch {
	case err == nil, errors.Is(err, io.EOF):
		return 0, ""
	case errors.As(err, &tooLarge):
		return http.StatusRequestEntityTooLarge, "Request body too large"
	}
	return http.StatusBadRequest, "Invalid request body"
}

// transitionAttention moves an item between statuses. The update only applies
// while the item is still in one of the from statuses, so two people acting at
// once cannot overwrite each other, and a request replayed after the change is
// harmless.
func transitionAttention(c echo.Context, claims *UserClaims, item AttentionItem, from []string, updates map[string]interface{}, auditAction, auditDetail string) error {
	res := db.GormDB.Model(&AttentionItem{}).Where("id = ? AND status IN ?", item.ID, from).Updates(updates)
	if res.Error != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to update the item"})
	}
	var fresh AttentionItem
	if err := db.GormDB.Where("id = ?", item.ID).First(&fresh).Error; err != nil {
		return c.JSON(http.StatusNotFound, map[string]string{"error": "Item not found"})
	}
	if res.RowsAffected == 0 && fresh.Status == AttentionResolved {
		return c.JSON(http.StatusConflict, map[string]string{"error": "The item was resolved in the meantime"})
	}
	if res.RowsAffected > 0 {
		logAudit(claims.ID, claims.Username, auditAction, "Attention:"+fresh.Key, "Success", auditDetail+": "+truncateRunes(redactSecrets(fresh.Title), 120))
	}
	return c.JSON(http.StatusOK, toAttentionView(fresh, claims))
}

func attentionResolvedConflict(c echo.Context) error {
	return c.JSON(http.StatusConflict, map[string]string{"error": "The item is already resolved. If the problem returns it will reopen by itself."})
}

func handlePOSTAttentionAck() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, item, ok := loadVisibleAttentionItem(c)
		if !ok {
			return nil
		}
		switch item.Status {
		case AttentionResolved:
			return attentionResolvedConflict(c)
		case AttentionAcked:
			return c.JSON(http.StatusOK, toAttentionView(item, claims))
		}
		return transitionAttention(c, claims, item, []string{AttentionOpen, AttentionSnoozed},
			map[string]interface{}{"status": AttentionAcked, "acked_by": claims.Username, "snoozed_until": nil},
			"ATTENTION_ACK", "Acknowledged")
	}
}

func handlePOSTAttentionSnooze() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, item, ok := loadVisibleAttentionItem(c)
		if !ok {
			return nil
		}
		var req struct {
			Minutes *int `json:"minutes"`
		}
		if status, msg := readAttentionBody(c, &req); status != 0 {
			return c.JSON(status, map[string]string{"error": msg})
		}
		if req.Minutes == nil || *req.Minutes < 1 || *req.Minutes > maxSnoozeMinutes {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "minutes must be between 1 and 43200 (30 days)"})
		}
		if item.Status == AttentionResolved {
			return attentionResolvedConflict(c)
		}
		until := time.Now().Add(time.Duration(*req.Minutes) * time.Minute)
		return transitionAttention(c, claims, item, []string{AttentionOpen, AttentionAcked, AttentionSnoozed},
			map[string]interface{}{"status": AttentionSnoozed, "snoozed_until": until},
			"ATTENTION_SNOOZE", "Snoozed for "+countOf(*req.Minutes, "minute"))
	}
}

func handlePOSTAttentionUnsnooze() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, item, ok := loadVisibleAttentionItem(c)
		if !ok {
			return nil
		}
		switch item.Status {
		case AttentionResolved:
			return attentionResolvedConflict(c)
		case AttentionOpen, AttentionAcked:
			return c.JSON(http.StatusOK, toAttentionView(item, claims))
		}
		return transitionAttention(c, claims, item, []string{AttentionSnoozed},
			map[string]interface{}{"status": AttentionOpen, "snoozed_until": nil},
			"ATTENTION_UNSNOOZE", "Snooze ended")
	}
}

func handlePOSTAttentionResolve() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, item, ok := loadVisibleAttentionItem(c)
		if !ok {
			return nil
		}
		var req struct {
			Note string `json:"note"`
		}
		if status, msg := readAttentionBody(c, &req); status != 0 {
			return c.JSON(status, map[string]string{"error": msg})
		}
		note := strings.TrimSpace(req.Note)
		if len([]rune(note)) > maxResolveNoteRunes || strings.ContainsAny(note, "\x00") {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "note must be at most 500 characters"})
		}
		if item.Status == AttentionResolved {
			return c.JSON(http.StatusOK, toAttentionView(item, claims))
		}
		detail := "Resolved"
		if note != "" {
			detail += " (" + truncateRunes(note, 80) + ")"
		}
		return transitionAttention(c, claims, item, []string{AttentionOpen, AttentionAcked, AttentionSnoozed},
			map[string]interface{}{"status": AttentionResolved, "resolved_at": time.Now(), "resolve_note": note},
			"ATTENTION_RESOLVE", detail)
	}
}
