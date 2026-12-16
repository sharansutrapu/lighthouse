package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureRoutes(registerPostureRoutes)
}

func registerPostureRoutes(r *echo.Group, cli *client.Client) {
	eng := sharedPostureEngine(cli)
	r.GET("/posture/summary", handleGETPostureSummary(eng))
	r.GET("/posture/findings", handleGETPostureFindings())
	r.GET("/posture/rules", handleGETPostureRules())
	r.POST("/posture/scan", handlePOSTPostureScan(eng))
	r.POST("/posture/findings/:id/accept", handlePOSTPostureAccept())
	r.POST("/posture/findings/:id/unaccept", handlePOSTPostureUnaccept())

	registerDetectionRoutes(r)
}

// postureViewer is the caller as the posture endpoints see them, with
// permissions read from the database rather than the token.
type postureViewer struct {
	Claims *UserClaims
	Admin  bool
	// Host is true for administrators and accounts with the system-health
	// permission: only they see host findings and the global score.
	Host bool
	// NoPlatform hides the LightHouse container even from administrators, as
	// every MCP tool does.
	NoPlatform bool
}

// postureViewerOf authenticates the request. On failure it writes the response
// and returns nil.
func postureViewerOf(c echo.Context) *postureViewer {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		return nil
	}
	fresh := *claims
	if err := refreshClaimsFromDBOpts(&fresh, false); err != nil {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Account is not active"})
		return nil
	}
	return &postureViewer{Claims: &fresh, Admin: fresh.IsAdmin, Host: fresh.IsAdmin || fresh.CanViewSystemHealth}
}

// canSeeContainer applies the visibility model: administrators see everything;
// everyone else sees the containers matching their patterns, minus the
// LightHouse container and the operator's excluded containers.
func (v *postureViewer) canSeeContainer(name, image string) bool {
	if v.NoPlatform && isLightHouseSelfContainer(name, image) {
		return false
	}
	if v.Admin {
		return true
	}
	return !isExcludedContainer(name, image) && matchesAuthorizedContainer(v.Claims.ID, name)
}

// relatedContainers decodes the container names stored on an image finding.
func relatedContainers(f PostureFinding) []string {
	var names []string
	_ = json.Unmarshal([]byte(f.RelatedJSON), &names)
	return names
}

// visibleRelated keeps the related containers the viewer may see.
func (v *postureViewer) visibleRelated(f PostureFinding) []string {
	var out []string
	for _, name := range relatedContainers(f) {
		if v.canSeeContainer(name, f.Subject) {
			out = append(out, name)
		}
	}
	return out
}

// canSee reports whether a finding may be shown to the viewer. Host findings
// need the host permission; container findings follow container visibility;
// an image finding is visible only when a visible container runs the image,
// so a restricted user cannot learn which images exist elsewhere.
func (v *postureViewer) canSee(f PostureFinding) bool {
	switch f.SubjectKind {
	case postureKindHost:
		return v.Host
	case postureKindContainer:
		return v.canSeeContainer(f.Subject, f.Image)
	case postureKindImage:
		if v.Admin && !v.NoPlatform {
			return true
		}
		return len(v.visibleRelated(f)) > 0
	}
	return false
}

func (v *postureViewer) filter(findings []PostureFinding) []PostureFinding {
	out := make([]PostureFinding, 0, len(findings))
	for _, f := range findings {
		if v.canSee(f) {
			out = append(out, f)
		}
	}
	return out
}

// PostureFixView is the remedy attached to a finding.
type PostureFixView struct {
	Label  string            `json:"label"`
	OpID   string            `json:"op_id,omitempty"`
	Params map[string]string `json:"params,omitempty"`
	URL    string            `json:"url,omitempty"`
}

// PostureFindingView is a finding as the API returns it. It never contains an
// environment value: the details only ever name variables.
type PostureFindingView struct {
	ID             uint              `json:"id"`
	RuleID         string            `json:"rule_id"`
	Title          string            `json:"title"`
	Category       string            `json:"category"`
	Severity       string            `json:"severity"`
	Status         string            `json:"status"`
	SubjectKind    string            `json:"subject_kind"`
	Subject        string            `json:"subject"`
	NodeID         string            `json:"node_id"`
	Project        string            `json:"project,omitempty"`
	Image          string            `json:"image,omitempty"`
	Detail         string            `json:"detail"`
	Remediation    string            `json:"remediation"`
	Evidence       map[string]string `json:"evidence,omitempty"`
	Related        []string          `json:"related,omitempty"`
	Fix            *PostureFixView   `json:"fix,omitempty"`
	FirstSeen      time.Time         `json:"first_seen"`
	LastSeen       time.Time         `json:"last_seen"`
	FixedAt        *time.Time        `json:"fixed_at,omitempty"`
	AcceptedBy     string            `json:"accepted_by,omitempty"`
	AcceptedReason string            `json:"accepted_reason,omitempty"`
	AcceptedUntil  *time.Time        `json:"accepted_until,omitempty"`
}

func (v *postureViewer) view(f PostureFinding) PostureFindingView {
	out := PostureFindingView{
		ID: f.ID, RuleID: f.RuleID, Title: f.RuleID, Category: f.SubjectKind, Severity: f.Severity, Status: f.Status,
		SubjectKind: f.SubjectKind, Subject: f.Subject, NodeID: f.NodeID, Project: f.Project, Image: f.Image,
		Detail: f.Detail, Remediation: f.Remediation, FirstSeen: f.FirstSeen, LastSeen: f.LastSeen, FixedAt: f.FixedAt,
		AcceptedBy: f.AcceptedBy, AcceptedReason: f.AcceptedReason, AcceptedUntil: f.AcceptedUntil,
	}
	if r := postureRuleByID(f.RuleID); r != nil {
		out.Title = r.Title
	}
	if f.SubjectKind == postureKindImage {
		out.Related = v.visibleRelated(f)
		out.Image = f.Subject
	}
	if f.EvidenceJSON != "" {
		_ = json.Unmarshal([]byte(f.EvidenceJSON), &out.Evidence)
	}
	if f.FixOp != "" || f.FixURL != "" {
		fix := &PostureFixView{Label: f.FixLabel, OpID: f.FixOp, URL: f.FixURL}
		if f.FixParamsJSON != "" {
			_ = json.Unmarshal([]byte(f.FixParamsJSON), &fix.Params)
		}
		out.Fix = fix
	}
	return out
}

func (v *postureViewer) views(findings []PostureFinding) []PostureFindingView {
	out := make([]PostureFindingView, 0, len(findings))
	for _, f := range findings {
		out = append(out, v.view(f))
	}
	return out
}

// sortFindings puts the most serious, most recently seen findings first.
func sortFindings(findings []PostureFinding) {
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := postureSeverityRank(findings[i].Severity), postureSeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if !findings[i].LastSeen.Equal(findings[j].LastSeen) {
			return findings[i].LastSeen.After(findings[j].LastSeen)
		}
		return findings[i].ID < findings[j].ID
	})
}

const (
	postureListDefaultLimit = 200
	postureListMaxLimit     = 500
	postureQueryCap         = 5000
)

func validPostureSeverity(s string) bool { return postureSeverityRank(s) >= 0 }

func validPostureCategory(s string) bool {
	return s == postureKindContainer || s == postureKindImage || s == postureKindHost
}

// postureListParams are the validated filters of a findings listing.
type postureListParams struct {
	Status   string
	Severity string
	Category string
	Subject  string
	Limit    int
}

// parsePostureListParams validates the filters shared by the REST endpoint and
// the MCP tool. get returns the raw value of a named filter.
func parsePostureListParams(get func(string) string, maxLimit int) (postureListParams, error) {
	p := postureListParams{Status: get("status"), Severity: strings.ToLower(get("severity")), Category: strings.ToLower(get("category")), Subject: get("subject"), Limit: postureListDefaultLimit}
	if p.Status == "" {
		p.Status = postureStatusOpen
	}
	if p.Status != "all" && p.Status != postureStatusOpen && p.Status != postureStatusFixed && p.Status != postureStatusAccepted {
		return p, errors.New("status must be open, accepted, fixed or all")
	}
	if p.Severity != "" && !validPostureSeverity(p.Severity) {
		return p, errors.New("severity must be critical, high, medium, low or info")
	}
	if p.Category != "" && !validPostureCategory(p.Category) {
		return p, errors.New("category must be container, image or host")
	}
	if len(p.Subject) > 255 || strings.ContainsFunc(p.Subject, unicode.IsControl) {
		return p, errors.New("subject is too long or contains invalid characters")
	}
	if n, err := strconv.Atoi(get("limit")); err == nil && n > 0 && n <= maxLimit {
		p.Limit = n
	}
	return p, nil
}

// listPostureFindings returns the findings matching p that the viewer may see,
// most serious first, and how many matched before the limit was applied.
func listPostureFindings(v *postureViewer, p postureListParams) ([]PostureFinding, int, error) {
	postureExpireAcceptances(time.Now())
	q := db.GormDB.Model(&PostureFinding{}).Where("node_id = ?", postureLocalNode)
	if p.Status != "all" {
		q = q.Where("status = ?", p.Status)
	}
	if p.Severity != "" {
		q = q.Where("severity = ?", p.Severity)
	}
	if p.Category != "" {
		q = q.Where("subject_kind = ?", p.Category)
	}
	if p.Subject != "" {
		q = q.Where("subject = ?", p.Subject)
	}
	var rows []PostureFinding
	if err := q.Order("last_seen desc").Order("id desc").Limit(postureQueryCap).Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	visible := v.filter(rows)
	sortFindings(visible)
	total := len(visible)
	if total > p.Limit {
		visible = visible[:p.Limit]
	}
	return visible, total, nil
}

// handleGETPostureFindings lists findings the caller may see.
func handleGETPostureFindings() echo.HandlerFunc {
	return func(c echo.Context) error {
		v := postureViewerOf(c)
		if v == nil {
			return nil
		}
		p, err := parsePostureListParams(c.QueryParam, postureListMaxLimit)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		findings, total, err := listPostureFindings(v, p)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load findings"})
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"findings": v.views(findings), "total": total, "truncated": total > len(findings)})
	}
}

// PostureRuleView is one entry of the rule catalogue.
type PostureRuleView struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Weight      int    `json:"weight"`
	Description string `json:"description"`
	Remediation string `json:"remediation"`
	HasFix      bool   `json:"has_fix"`
}

// handleGETPostureRules lists the checks posture runs. The catalogue is the
// same for everyone and holds no data about the host.
func handleGETPostureRules() echo.HandlerFunc {
	return func(c echo.Context) error {
		if postureViewerOf(c) == nil {
			return nil
		}
		out := make([]PostureRuleView, 0, len(postureRules))
		for _, r := range postureRules {
			out = append(out, PostureRuleView{ID: r.ID, Title: r.Title, Category: r.Category, Severity: r.Severity, Weight: r.Weight, Description: r.Description, Remediation: r.Remediation, HasFix: r.Fix != nil})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		return c.JSON(http.StatusOK, out)
	}
}

type postureChangeView struct {
	ID          uint   `json:"id"`
	RuleID      string `json:"rule_id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	SubjectKind string `json:"subject_kind"`
	Subject     string `json:"subject"`
}

type postureChangesView struct {
	Baseline      bool                `json:"baseline"` // true until a second evaluation exists to compare with
	Since         *time.Time          `json:"since,omitempty"`
	New           []postureChangeView `json:"new"`
	NewTotal      int                 `json:"new_total"`
	Resolved      []postureChangeView `json:"resolved"`
	ResolvedTotal int                 `json:"resolved_total"`
}

type postureProjectView struct {
	Name   string         `json:"name"`
	Score  int            `json:"score"`
	Grade  string         `json:"grade"`
	Counts map[string]int `json:"counts"`
}

type posturePointView struct {
	Time  time.Time `json:"time"`
	Score int       `json:"score"`
}

type postureScopeView struct {
	Mode string `json:"mode"`
	Node string `json:"node"`
	// RemoteContainers counts containers on spoke nodes that were not
	// evaluated: the hub only has their inventory, not their configuration.
	RemoteContainers int `json:"remote_containers_not_evaluated"`
}

type postureSummaryView struct {
	Scope       postureScopeView          `json:"scope"`
	EvaluatedAt *time.Time                `json:"evaluated_at,omitempty"`
	Evaluating  bool                      `json:"evaluating"`
	HostVisible bool                      `json:"host_visible"`
	Score       *int                      `json:"score"`
	Grade       string                    `json:"grade,omitempty"`
	Delta       *int                      `json:"delta,omitempty"`
	Trend       []posturePointView        `json:"trend"`
	Counts      map[string]int            `json:"counts"`
	ByCategory  map[string]map[string]int `json:"by_category"`
	Accepted    int                       `json:"accepted"`
	Projects    []postureProjectView      `json:"projects"`
	Changes     postureChangesView        `json:"changes"`
}

const postureChangeListMax = 25

func postureChangeOf(f PostureFinding) postureChangeView {
	title := f.RuleID
	if r := postureRuleByID(f.RuleID); r != nil {
		title = r.Title
	}
	return postureChangeView{ID: f.ID, RuleID: f.RuleID, Title: title, Severity: f.Severity, SubjectKind: f.SubjectKind, Subject: f.Subject}
}

// postureSummaryFor builds the summary for one viewer. Counts, projects and
// changes only reflect what the viewer may see; the global score and the trend
// need the host permission.
func postureSummaryFor(v *postureViewer, evaluating bool, now time.Time) postureSummaryView {
	postureExpireAcceptances(now)
	var all []PostureFinding
	db.GormDB.Where("node_id = ? AND status IN ?", postureLocalNode, []string{postureStatusOpen, postureStatusAccepted}).Limit(postureQueryCap * 4).Find(&all)

	var open []PostureFinding
	out := postureSummaryView{
		Evaluating: evaluating, HostVisible: v.Host, Trend: []posturePointView{},
		Counts: map[string]int{}, ByCategory: map[string]map[string]int{}, Projects: []postureProjectView{},
		Changes: postureChangesView{New: []postureChangeView{}, Resolved: []postureChangeView{}},
	}
	out.Scope = postureScopeView{Mode: LighthouseMode, Node: NodeID, RemoteContainers: remoteContainersFor(v)}

	var visibleOpen, visibleAll []PostureFinding
	for _, f := range all {
		if f.Status == postureStatusOpen {
			open = append(open, f)
		}
		if !v.canSee(f) {
			continue
		}
		visibleAll = append(visibleAll, f)
		if f.Status == postureStatusOpen {
			visibleOpen = append(visibleOpen, f)
		} else {
			out.Accepted++
		}
	}
	out.Counts = postureCountsOf(visibleOpen)
	for _, cat := range []string{postureKindHost, postureKindContainer, postureKindImage} {
		var inCat []PostureFinding
		for _, f := range visibleOpen {
			if f.SubjectKind == cat {
				inCat = append(inCat, f)
			}
		}
		out.ByCategory[cat] = postureCountsOf(inCat)
	}

	byProject := map[string][]PostureFinding{}
	for _, f := range visibleOpen {
		if f.SubjectKind == postureKindContainer && f.Project != "" {
			byProject[f.Project] = append(byProject[f.Project], f)
		}
	}
	for name, fs := range byProject {
		score := postureScore(postureScoreItems(fs))
		out.Projects = append(out.Projects, postureProjectView{Name: name, Score: score, Grade: postureGrade(score), Counts: postureCountsOf(fs)})
	}
	sort.Slice(out.Projects, func(i, j int) bool {
		if out.Projects[i].Score != out.Projects[j].Score {
			return out.Projects[i].Score < out.Projects[j].Score
		}
		return out.Projects[i].Name < out.Projects[j].Name
	})

	last, prev := postureEvalTimes()
	if !last.IsZero() {
		out.EvaluatedAt = &last
	}
	if v.Host {
		score := postureScore(postureScoreItems(open))
		out.Score, out.Grade = &score, postureGrade(score)
		snaps := postureTrend(postureLocalNode, 90)
		for _, s := range snaps {
			out.Trend = append(out.Trend, posturePointView{Time: s.Time, Score: s.Score})
		}
		if n := len(snaps); n >= 2 {
			delta := snaps[n-1].Score - snaps[n-2].Score
			out.Delta = &delta
		}
	}

	if prev.IsZero() {
		out.Changes.Baseline = true
		return out
	}
	out.Changes.Since = &prev
	for _, f := range visibleAll {
		if f.FirstSeen.After(prev) {
			out.Changes.NewTotal++
			if len(out.Changes.New) < postureChangeListMax {
				out.Changes.New = append(out.Changes.New, postureChangeOf(f))
			}
		}
	}
	var fixed []PostureFinding
	db.GormDB.Where("node_id = ? AND status = ? AND fixed_at > ?", postureLocalNode, postureStatusFixed, prev).Order("fixed_at desc").Limit(postureQueryCap).Find(&fixed)
	for _, f := range v.filter(fixed) {
		out.Changes.ResolvedTotal++
		if len(out.Changes.Resolved) < postureChangeListMax {
			out.Changes.Resolved = append(out.Changes.Resolved, postureChangeOf(f))
		}
	}
	return out
}

// remoteContainersFor counts spoke containers the viewer could see: they are
// not evaluated, and the UI says so instead of presenting partial data as
// complete.
func remoteContainersFor(v *postureViewer) int {
	if LighthouseMode != "hub" {
		return 0
	}
	n := 0
	for _, ctr := range cluster.ListSpokeContainers() {
		if v.canSeeContainer(ctr.Name, ctr.Image) {
			n++
		}
	}
	return n
}

// handleGETPostureSummary returns the score, counts, trend and changes.
func handleGETPostureSummary(eng *postureEngine) echo.HandlerFunc {
	return func(c echo.Context) error {
		v := postureViewerOf(c)
		if v == nil {
			return nil
		}
		evaluating := false
		if eng != nil {
			if eng.run.TryLock() {
				eng.run.Unlock()
			} else {
				evaluating = true
			}
		}
		return c.JSON(http.StatusOK, postureSummaryFor(v, evaluating, time.Now()))
	}
}

// handlePOSTPostureScan runs a full evaluation now. It needs the host
// permission and is debounced, because it inspects every container.
func handlePOSTPostureScan(eng *postureEngine) echo.HandlerFunc {
	return func(c echo.Context) error {
		v := postureViewerOf(c)
		if v == nil {
			return nil
		}
		if !v.Host {
			logAudit(v.Claims.ID, v.Claims.Username, "POSTURE_SCAN", "Posture", "Forbidden", "system health permission required")
			return c.JSON(http.StatusForbidden, map[string]string{"error": "System health access required"})
		}
		if wait := eng.scanWait(); wait > 0 {
			secs := int(wait.Seconds()) + 1
			c.Response().Header().Set("Retry-After", strconv.Itoa(secs))
			return c.JSON(http.StatusTooManyRequests, map[string]interface{}{"error": "A scan ran moments ago; try again shortly", "retry_after_seconds": secs})
		}
		// A scan that is cut short would close findings it could not re-check, so it
		// is not tied to the caller's connection; the engine applies its own timeout.
		ev, err := eng.TryEvaluateAll(context.WithoutCancel(c.Request().Context()))
		switch {
		case errors.Is(err, errPostureBusy):
			return c.JSON(http.StatusConflict, map[string]string{"error": "A scan is already running"})
		case errors.Is(err, errPostureDocker):
			return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Docker unavailable"})
		case err != nil:
			logAudit(v.Claims.ID, v.Claims.Username, "POSTURE_SCAN", "Posture", "Failed", err.Error())
			return c.JSON(http.StatusBadGateway, map[string]string{"error": "The scan could not be completed"})
		}
		logAudit(v.Claims.ID, v.Claims.Username, "POSTURE_SCAN", "Posture", "Success",
			fmt.Sprintf("Evaluated %d containers and %d images; score %d", ev.Containers, ev.Images, ev.Score))
		return c.JSON(http.StatusOK, ev)
	}
}

const (
	postureAcceptBodyLimit  = 8 << 10
	postureAcceptReasonMax  = 500
	postureAcceptDefaultDay = 30
)

type postureAcceptRequest struct {
	Reason string `json:"reason"`
	Days   int    `json:"days"`
}

// cleanAcceptReason trims a reason and rejects empty, oversized or
// control-character input.
func cleanAcceptReason(raw string) (string, error) {
	reason := strings.TrimSpace(raw)
	if reason == "" {
		return "", errors.New("a reason is required")
	}
	if len([]rune(reason)) > postureAcceptReasonMax {
		return "", fmt.Errorf("the reason must be at most %d characters", postureAcceptReasonMax)
	}
	if strings.ContainsFunc(reason, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) {
		return "", errors.New("the reason contains invalid characters")
	}
	return reason, nil
}

// postureAdminOnly authenticates the request and requires an administrator,
// verified against the database.
func postureAdminOnly(c echo.Context, action string) *postureViewer {
	v := postureViewerOf(c)
	if v == nil {
		return nil
	}
	if !v.Admin {
		logAudit(v.Claims.ID, v.Claims.Username, action, "Posture", "Forbidden", "administrator access required")
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Administrator access required"})
		return nil
	}
	return v
}

// handlePOSTPostureAccept accepts the risk of an open finding for up to 90 days.
func handlePOSTPostureAccept() echo.HandlerFunc {
	return func(c echo.Context) error {
		v := postureAdminOnly(c, "POSTURE_ACCEPT")
		if v == nil {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid finding id"})
		}
		var req postureAcceptRequest
		c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, postureAcceptBodyLimit)
		if err := c.Bind(&req); err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				return c.JSON(http.StatusRequestEntityTooLarge, map[string]string{"error": "Request body too large"})
			}
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		reason, err := cleanAcceptReason(req.Reason)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		days := req.Days
		if days == 0 {
			days = postureAcceptDefaultDay
		}
		if days < 1 || days > postureMaxAcceptDays {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("days must be between 1 and %d", postureMaxAcceptDays)})
		}

		f, err := postureAccept(id, v.Claims.Username, reason, days, time.Now())
		switch {
		case errors.Is(err, errPostureNotFound):
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Finding not found"})
		case errors.Is(err, errPostureState):
			return c.JSON(http.StatusConflict, map[string]string{"error": "Only open findings can be accepted"})
		case err != nil:
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to accept the finding"})
		}
		logAudit(v.Claims.ID, v.Claims.Username, "POSTURE_ACCEPT", "Posture:"+f.RuleID+":"+f.Subject, "Success",
			fmt.Sprintf("Accepted for %d days: %s", days, postureTruncateRunes(reason, 200)))
		_, _ = ResolveAttention(postureAttentionKey(*f), "risk accepted by "+v.Claims.Username)
		return c.JSON(http.StatusOK, v.view(*f))
	}
}

// handlePOSTPostureUnaccept reopens an accepted finding.
func handlePOSTPostureUnaccept() echo.HandlerFunc {
	return func(c echo.Context) error {
		v := postureAdminOnly(c, "POSTURE_UNACCEPT")
		if v == nil {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid finding id"})
		}
		f, err := postureUnaccept(id)
		switch {
		case errors.Is(err, errPostureNotFound):
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Finding not found"})
		case errors.Is(err, errPostureState):
			return c.JSON(http.StatusConflict, map[string]string{"error": "Only accepted findings can be reopened"})
		case err != nil:
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to reopen the finding"})
		}
		logAudit(v.Claims.ID, v.Claims.Username, "POSTURE_UNACCEPT", "Posture:"+f.RuleID+":"+f.Subject, "Success", "Reopened an accepted finding")
		if postureAttentionWorthy(*f) {
			postureRaiseAttention(*f)
		}
		return c.JSON(http.StatusOK, v.view(*f))
	}
}

func postureTruncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
