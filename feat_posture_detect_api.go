package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
)

func registerDetectionRoutes(r *echo.Group) {
	r.GET("/detections", handleGETDetections())
	r.GET("/detections/rules", handleGETDetectionRules())
	r.GET("/detections/settings", handleGETDetectionSettings())
	r.PUT("/detections/settings", handlePUTDetectionSettings())
	r.POST("/detections/:id/ack", handlePOSTDetectionAck())
}

// canSeeDetection applies the visibility model to a detection. A detection
// about a container follows the container's visibility, so out-of-band
// activity on a hidden container never reaches a restricted user; detections
// about anything else (an image pulled from an unlisted registry) are for
// administrators.
func (v *postureViewer) canSeeDetection(d Detection) bool {
	if d.SubjectKind == postureKindContainer {
		return v.canSeeContainer(d.Subject, d.Image)
	}
	return v.Admin
}

// canAcknowledge reports whether the caller may acknowledge detections:
// administrators and accounts that can act on containers. Read-only accounts
// can see a detection but cannot dismiss it.
func canAcknowledge(c *UserClaims) bool {
	return c.IsAdmin || c.CanStart || c.CanStop || c.CanRestart || c.CanDelete || c.CanShell
}

// DetectionView is a detection as the API returns it.
type DetectionView struct {
	ID          uint              `json:"id"`
	Time        time.Time         `json:"time"`
	LastSeen    time.Time         `json:"last_seen"`
	RuleID      string            `json:"rule_id"`
	Title       string            `json:"title"`
	Mitre       string            `json:"mitre"`
	MitreName   string            `json:"mitre_name,omitempty"`
	MitreURL    string            `json:"mitre_url,omitempty"`
	Severity    string            `json:"severity"`
	SubjectKind string            `json:"subject_kind"`
	Subject     string            `json:"subject"`
	NodeID      string            `json:"node_id"`
	Summary     string            `json:"summary"`
	Evidence    map[string]string `json:"evidence,omitempty"`
	Attributed  bool              `json:"attributed"`
	Status      string            `json:"status"`
	AckedBy     string            `json:"acked_by,omitempty"`
	AckedAt     *time.Time        `json:"acked_at,omitempty"`
	Occurrences int               `json:"occurrences"`
}

func detectionViewOf(d Detection) DetectionView {
	out := DetectionView{
		ID: d.ID, Time: d.Time, LastSeen: d.LastSeen, RuleID: d.RuleID, Title: d.RuleID, Mitre: d.Mitre,
		MitreName: mitreName(d.Mitre), MitreURL: mitreURL(d.Mitre), Severity: d.Severity, SubjectKind: d.SubjectKind,
		Subject: d.Subject, NodeID: d.NodeID, Summary: d.Summary, Attributed: d.Attributed, Status: d.Status,
		AckedBy: d.AckedBy, AckedAt: d.AckedAt, Occurrences: d.Occurrences,
	}
	if r := detectionRuleByID(d.RuleID); r != nil {
		out.Title = r.Title
	}
	if d.EvidenceJSON != "" {
		_ = json.Unmarshal([]byte(d.EvidenceJSON), &out.Evidence)
	}
	return out
}

var relativeSince = regexp.MustCompile(`^([0-9]{1,4})([mhd])$`)

// parseSince accepts an RFC 3339 timestamp or a relative age such as 90m, 24h
// or 7d. An empty value means no lower bound.
func parseSince(raw string, now time.Time) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, nil
	}
	if m := relativeSince.FindStringSubmatch(raw); m != nil {
		n, _ := strconv.Atoi(m[1])
		unit := map[string]time.Duration{"m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}[m[2]]
		return now.Add(-time.Duration(n) * unit), nil
	}
	return time.Time{}, errors.New("since must be an RFC 3339 time or an age such as 90m, 24h or 7d")
}

const (
	detectionListDefaultLimit = 100
	detectionListMaxLimit     = 500
)

type detectionListParams struct {
	Severity string
	Status   string
	Since    time.Time
	Limit    int
}

// parseDetectionListParams validates the filters shared by the REST endpoint
// and the MCP tool.
func parseDetectionListParams(get func(string) string, now time.Time) (detectionListParams, error) {
	p := detectionListParams{Severity: strings.ToLower(get("severity")), Status: strings.ToLower(get("status")), Limit: detectionListDefaultLimit}
	if p.Severity != "" && !validPostureSeverity(p.Severity) {
		return p, errors.New("severity must be critical, high, medium, low or info")
	}
	if p.Status == "" {
		p.Status = "all"
	}
	if p.Status != "all" && p.Status != detectionNew && p.Status != detectionAcked {
		return p, errors.New("status must be new, acked or all")
	}
	since, err := parseSince(get("since"), now)
	if err != nil {
		return p, err
	}
	p.Since = since
	if n, err := strconv.Atoi(get("limit")); err == nil && n > 0 && n <= detectionListMaxLimit {
		p.Limit = n
	}
	return p, nil
}

// listDetections returns the detections matching p that the viewer may see,
// newest first, and how many matched before the limit was applied.
func listDetections(v *postureViewer, p detectionListParams) ([]Detection, int, error) {
	q := db.GormDB.Model(&Detection{}).Where("node_id = ?", postureLocalNode)
	if p.Severity != "" {
		q = q.Where("severity = ?", p.Severity)
	}
	if p.Status != "all" {
		q = q.Where("status = ?", p.Status)
	}
	if !p.Since.IsZero() {
		q = q.Where("time >= ?", p.Since.Local())
	}
	var rows []Detection
	if err := q.Order("time desc").Order("id desc").Limit(detectionMaxRows).Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	visible := rows[:0]
	for _, d := range rows {
		if v.canSeeDetection(d) {
			visible = append(visible, d)
		}
	}
	total := len(visible)
	if total > p.Limit {
		visible = visible[:p.Limit]
	}
	return visible, total, nil
}

// handleGETDetections lists detections the caller may see, newest first.
func handleGETDetections() echo.HandlerFunc {
	return func(c echo.Context) error {
		v := postureViewerOf(c)
		if v == nil {
			return nil
		}
		p, err := parseDetectionListParams(c.QueryParam, time.Now())
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		rows, total, err := listDetections(v, p)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load detections"})
		}
		views := make([]DetectionView, 0, len(rows))
		for _, d := range rows {
			views = append(views, detectionViewOf(d))
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"detections": views, "total": total, "truncated": total > len(rows)})
	}
}

// handlePOSTDetectionAck acknowledges a detection. A detection the caller may
// not see is reported as missing.
func handlePOSTDetectionAck() echo.HandlerFunc {
	return func(c echo.Context) error {
		v := postureViewerOf(c)
		if v == nil {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid detection id"})
		}
		var d Detection
		if err := db.GormDB.Where("id = ?", id).First(&d).Error; err != nil || !v.canSeeDetection(d) {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Detection not found"})
		}
		if !canAcknowledge(v.Claims) {
			logAudit(v.Claims.ID, v.Claims.Username, "DETECTION_ACK", "Detection:"+strconv.Itoa(int(d.ID)), "Forbidden", "operator permission required")
			return c.JSON(http.StatusForbidden, map[string]string{"error": "You need permission to act on containers to acknowledge detections"})
		}
		now := time.Now()
		res := db.GormDB.Model(&Detection{}).Where("id = ? AND status = ?", d.ID, detectionNew).
			Updates(map[string]interface{}{"status": detectionAcked, "acked_by": v.Claims.Username, "acked_at": now})
		if res.Error != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to acknowledge the detection"})
		}
		if res.RowsAffected == 0 {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Already acknowledged"})
		}
		d.Status, d.AckedBy, d.AckedAt = detectionAcked, v.Claims.Username, &now
		logAudit(v.Claims.ID, v.Claims.Username, "DETECTION_ACK", detectionAuditResource(d), "Success", fmt.Sprintf("Acknowledged %s: %s", d.RuleID, postureTruncateRunes(d.Summary, 200)))
		_, _ = ResolveAttention(detectionAttentionKey(d), "acknowledged by "+v.Claims.Username)
		return c.JSON(http.StatusOK, detectionViewOf(d))
	}
}

// DetectionRuleView is one entry of the detection catalogue.
type DetectionRuleView struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Mitre       string `json:"mitre"`
	MitreName   string `json:"mitre_name"`
	MitreURL    string `json:"mitre_url"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

func handleGETDetectionRules() echo.HandlerFunc {
	return func(c echo.Context) error {
		if postureViewerOf(c) == nil {
			return nil
		}
		out := make([]DetectionRuleView, 0, len(detectionRules))
		for _, r := range detectionRules {
			out = append(out, DetectionRuleView{ID: r.ID, Title: r.Title, Mitre: r.Mitre, MitreName: mitreName(r.Mitre), MitreURL: mitreURL(r.Mitre), Severity: r.Severity, Description: r.Description})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		return c.JSON(http.StatusOK, out)
	}
}

type detectionSettings struct {
	RegistryAllowlist []string `json:"registry_allowlist"`
}

const detectionSettingsBodyLimit = 16 << 10

// handleGETDetectionSettings returns the detection settings; administrators only.
func handleGETDetectionSettings() echo.HandlerFunc {
	return func(c echo.Context) error {
		if postureAdminOnly(c, "DETECTION_SETTINGS") == nil {
			return nil
		}
		list := parseRegistryAllowlist(GetFeatureSetting(registryAllowlistKey, ""))
		if list == nil {
			list = []string{}
		}
		return c.JSON(http.StatusOK, detectionSettings{RegistryAllowlist: list})
	}
}

// cleanRegistryAllowlist validates and normalises allow-list entries.
func cleanRegistryAllowlist(entries []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, e := range entries {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || seen[e] {
			continue
		}
		if len(e) > maxRegistryEntryChars || !registryEntry.MatchString(e) {
			return nil, fmt.Errorf("%q is not a valid registry host (use host, host:port or *.domain)", postureTruncateRunes(e, 60))
		}
		seen[e] = true
		out = append(out, e)
	}
	if len(out) > maxRegistryAllowlist {
		return nil, fmt.Errorf("at most %d registries may be listed", maxRegistryAllowlist)
	}
	return out, nil
}

// handlePUTDetectionSettings stores the registry allow-list; administrators
// only. An empty list switches the registry rule off.
func handlePUTDetectionSettings() echo.HandlerFunc {
	return func(c echo.Context) error {
		v := postureAdminOnly(c, "DETECTION_SETTINGS")
		if v == nil {
			return nil
		}
		var req detectionSettings
		c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, detectionSettingsBodyLimit)
		if err := c.Bind(&req); err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				return c.JSON(http.StatusRequestEntityTooLarge, map[string]string{"error": "Request body too large"})
			}
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		list, err := cleanRegistryAllowlist(req.RegistryAllowlist)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		if err := SetFeatureSetting(registryAllowlistKey, strings.Join(list, ",")); err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to save the settings"})
		}
		logAudit(v.Claims.ID, v.Claims.Username, "DETECTION_SETTINGS", "Detections", "Success", fmt.Sprintf("Registry allow-list set to %d entries", len(list)))
		return c.JSON(http.StatusOK, detectionSettings{RegistryAllowlist: list})
	}
}
