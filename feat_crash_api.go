package main

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"gorm.io/gorm"

	"lighthouse/db"
)

// REST API for crash reports. Every handler authenticates, re-reads the
// caller's permissions from the database and filters with the same visibility
// model as the rest of the product: a restricted user only ever sees reports of
// containers matching their patterns, never the platform container's and never
// excluded ones, and a report they may not see is reported as not found.

const (
	crashDefaultLimit = 50
	crashMaxLimit     = 200
	crashScanBatch    = 250
)

// crashHexIDRe recognises a (short or full) Docker container id.
var crashHexIDRe = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// crashListColumns are the columns a list needs: everything but the logs and
// the JSON blobs.
var crashListColumns = []string{
	"id", "created_at", "node_id", "container_id", "container_name", "image", "project", "service",
	"reason", "title", "exit_code", "signal", "oom_killed", "restart_count", "started_at", "finished_at",
	"uptime_seconds", "loop_count", "logs_unavailable", "logs_omitted", "changed_since_last_run",
}

// crashViewer decides which reports a caller may see.
type crashViewer struct {
	isAdmin           bool
	adminSeesPlatform bool
	patterns          []*regexp.Regexp
}

// newCrashViewer builds the viewer for a caller whose claims were just
// refreshed from the database. REST lets administrators see the platform
// container like the rest of the UI does; MCP never exposes it.
func newCrashViewer(claims *UserClaims, adminSeesPlatform bool) crashViewer {
	v := crashViewer{isAdmin: claims.IsAdmin, adminSeesPlatform: adminSeesPlatform}
	if !v.isAdmin {
		v.patterns = getAuthorizedPatterns(claims.ID)
	}
	return v
}

// canSee reports whether the caller may see reports of this container.
func (v crashViewer) canSee(name, image string) bool {
	if isLightHouseSelfContainer(name, image) {
		return v.isAdmin && v.adminSeesPlatform
	}
	if v.isAdmin {
		return true
	}
	if isExcludedContainer(name, image) {
		return false
	}
	for _, p := range v.patterns {
		if p.MatchString(name) {
			return true
		}
	}
	return false
}

// seesAll reports whether no per-report filtering is needed.
func (v crashViewer) seesAll() bool { return v.isAdmin && v.adminSeesPlatform }

// crashListQuery is a validated list request.
type crashListQuery struct {
	Container string
	Limit     int
	BeforeID  uint
}

// parseCrashLimit validates a limit parameter: empty means the default, junk is
// an error and anything above maxLimit is clamped.
func parseCrashLimit(raw string, def, maxLimit int) (int, bool) {
	if raw == "" {
		return def, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 0, false
	}
	return min(n, maxLimit), true
}

// crashContainerFilter narrows a query to one container, by name or by a
// (short) id. Only hex ids are matched by prefix, so no wildcard can be
// smuggled into the LIKE.
func crashContainerFilter(tx *gorm.DB, ref string) *gorm.DB {
	switch {
	case ref == "":
		return tx
	case crashHexIDRe.MatchString(ref):
		return tx.Where("(container_name = ? OR container_id LIKE ?)", ref, ref+"%")
	}
	return tx.Where("container_name = ?", ref)
}

// listCrashReports returns up to q.Limit reports the viewer may see, newest
// first, and whether more exist. Hidden reports are skipped while scanning, so
// neither the result nor the paging reveals how many there are.
func listCrashReports(v crashViewer, q crashListQuery) ([]CrashReport, bool, error) {
	batch := crashScanBatch
	if v.seesAll() {
		batch = q.Limit + 1
	}
	var out []CrashReport
	cursor := q.BeforeID
	scanned := 0
	for scanned <= crashMaxTotalReports {
		tx := db.GormDB.Model(&CrashReport{}).Select(crashListColumns).Order("id desc").Limit(batch)
		if cursor > 0 {
			tx = tx.Where("id < ?", cursor)
		}
		var rows []CrashReport
		if err := crashContainerFilter(tx, q.Container).Find(&rows).Error; err != nil {
			return nil, false, err
		}
		for _, r := range rows {
			if !v.canSee(r.ContainerName, r.Image) {
				continue
			}
			if len(out) == q.Limit {
				return out, true, nil
			}
			out = append(out, r)
		}
		if len(rows) < batch {
			break
		}
		cursor = rows[len(rows)-1].ID
		scanned += len(rows)
	}
	return out, false, nil
}

// loadCrashReport returns the full report if it exists and the viewer may see it.
func loadCrashReport(v crashViewer, id uint) (*CrashReport, bool) {
	var r CrashReport
	if err := db.GormDB.Where("id = ?", id).Take(&r).Error; err != nil {
		return nil, false
	}
	if !v.canSee(r.ContainerName, r.Image) {
		return nil, false
	}
	return &r, true
}

// ─── views ────────────────────────────────────────────────────────────────────

type crashSummaryView struct {
	ID                  uint       `json:"id"`
	CreatedAt           time.Time  `json:"created_at"`
	NodeID              string     `json:"node_id"`
	ContainerID         string     `json:"container_id"`
	ContainerName       string     `json:"container_name"`
	Image               string     `json:"image"`
	Project             string     `json:"project"`
	Service             string     `json:"service"`
	Reason              string     `json:"reason"`
	Title               string     `json:"title"`
	ExitCode            int        `json:"exit_code"`
	Signal              string     `json:"signal"`
	OOMKilled           bool       `json:"oom_killed"`
	RestartCount        int        `json:"restart_count"`
	StartedAt           *time.Time `json:"started_at"`
	FinishedAt          *time.Time `json:"finished_at"`
	UptimeSeconds       *int64     `json:"uptime_seconds"`
	LoopCount           int        `json:"loop_count"`
	LogsUnavailable     bool       `json:"logs_unavailable"`
	LogsOmitted         bool       `json:"logs_omitted"`
	ChangedSinceLastRun bool       `json:"changed_since_last_run"`
}

func crashSummary(r CrashReport) crashSummaryView {
	return crashSummaryView{
		ID: r.ID, CreatedAt: r.CreatedAt, NodeID: r.NodeID, ContainerID: r.ContainerID, ContainerName: r.ContainerName,
		Image: r.Image, Project: r.Project, Service: r.Service, Reason: r.Reason, Title: r.Title, ExitCode: r.ExitCode,
		Signal: r.Signal, OOMKilled: r.OOMKilled, RestartCount: r.RestartCount, StartedAt: r.StartedAt,
		FinishedAt: r.FinishedAt, UptimeSeconds: r.UptimeSeconds, LoopCount: r.LoopCount,
		LogsUnavailable: r.LogsUnavailable, LogsOmitted: r.LogsOmitted, ChangedSinceLastRun: r.ChangedSinceLastRun,
	}
}

// crashDetailView is the full report. Environment variables appear as keys
// only; the logs were redacted when the report was captured.
type crashDetailView struct {
	crashSummaryView
	ImageID        string            `json:"image_id"`
	DockerError    string            `json:"docker_error"`
	MemoryLimit    int64             `json:"memory_limit"`
	LastMemory     int64             `json:"last_memory"`
	LastCPU        float64           `json:"last_cpu"`
	Logs           string            `json:"logs"`
	LogsTruncated  bool              `json:"logs_truncated"`
	LogsNote       string            `json:"logs_note"`
	ConfigHash     string            `json:"config_hash"`
	PrevConfigHash string            `json:"prev_config_hash"`
	Samples        []crashSample     `json:"samples"`
	Health         *crashHealth      `json:"health"`
	EnvKeys        []string          `json:"env_keys"`
	Labels         map[string]string `json:"labels"`
	RecentChanges  []crashChange     `json:"recent_changes"`
	Explanation    Explanation       `json:"explanation"`
}

func crashDetail(r CrashReport, v crashViewer) crashDetailView {
	view := crashDetailView{
		crashSummaryView: crashSummary(r),
		ImageID:          r.ImageID, DockerError: r.DockerError, MemoryLimit: r.MemoryLimit,
		LastMemory: r.LastMemory, LastCPU: r.LastCPU, Logs: r.Logs, LogsTruncated: r.LogsTruncated, LogsNote: r.LogsNote,
		ConfigHash: r.ConfigHash, PrevConfigHash: r.PrevConfigHash,
		Samples: []crashSample{}, EnvKeys: []string{}, Labels: map[string]string{}, RecentChanges: []crashChange{},
	}
	decodeCrashJSON(r.SamplesJSON, &view.Samples)
	decodeCrashJSON(r.EnvKeysJSON, &view.EnvKeys)
	decodeCrashJSON(r.LabelsJSON, &view.Labels)
	decodeCrashJSON(r.RecentChangesJSON, &view.RecentChanges)
	decodeCrashJSON(r.ExplanationJSON, &view.Explanation)
	if r.HealthJSON != "" {
		view.Health = &crashHealth{}
		decodeCrashJSON(r.HealthJSON, view.Health)
	}
	if view.Explanation.Steps == nil {
		view.Explanation.Steps = []string{}
	}
	if !v.isAdmin {
		// The audit log is an administrators' record: other users learn what
		// changed, not who changed it.
		for i := range view.RecentChanges {
			view.RecentChanges[i].Actor = ""
		}
	}
	return view
}

// crashScope says where reports come from, so a list is never mistaken for a
// fleet-wide view.
type crashScope struct {
	NodeID              string `json:"node_id"`
	Mode                string `json:"mode"`
	RemoteNodesIncluded bool   `json:"remote_nodes_included"`
	Note                string `json:"note,omitempty"`
}

func currentCrashScope() crashScope {
	mode := LighthouseMode
	if mode == "" {
		mode = "standalone"
	}
	s := crashScope{NodeID: NodeID, Mode: mode}
	if mode == "hub" {
		s.Note = "Crash reports are captured on the node that runs the container. Only this hub's own containers are covered; reports from remote nodes are not collected here."
	}
	return s
}

// crashListResponse is the list payload shared by REST and MCP.
type crashListResponse struct {
	Reports      []crashSummaryView `json:"reports"`
	HasMore      bool               `json:"has_more"`
	NextBeforeID uint               `json:"next_before_id,omitempty"`
	Scope        crashScope         `json:"scope"`
}

func newCrashListResponse(rows []CrashReport, hasMore bool) crashListResponse {
	resp := crashListResponse{Reports: make([]crashSummaryView, 0, len(rows)), HasMore: hasMore, Scope: currentCrashScope()}
	for _, r := range rows {
		resp.Reports = append(resp.Reports, crashSummary(r))
	}
	if hasMore && len(rows) > 0 {
		resp.NextBeforeID = rows[len(rows)-1].ID
	}
	return resp
}

// ─── handlers ─────────────────────────────────────────────────────────────────

func registerCrashRoutes(r *echo.Group, _ *client.Client) {
	r.GET("/crashes", handleGETCrashes())
	r.GET("/crashes/:id", handleGETCrash())
	r.DELETE("/crashes/:id", handleDELETECrash())
	r.GET("/containers/:id/crashes", handleGETContainerCrashes())
}

// crashAuthenticate returns the caller with permissions re-read from the
// database. On failure it has already written the 401/403 response.
func crashAuthenticate(c echo.Context) (*UserClaims, bool) {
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

func crashBadRequest(c echo.Context, msg string) error {
	return c.JSON(http.StatusBadRequest, map[string]string{"error": msg})
}

// serveCrashList answers a list request for one (optional) container.
func serveCrashList(c echo.Context, caller *UserClaims, container string) error {
	if container != "" && !crashContainerRefRe.MatchString(container) {
		return crashBadRequest(c, "Invalid container")
	}
	limit, ok := parseCrashLimit(c.QueryParam("limit"), crashDefaultLimit, crashMaxLimit)
	if !ok {
		return crashBadRequest(c, "Invalid limit")
	}
	q := crashListQuery{Container: container, Limit: limit}
	if raw := c.QueryParam("before_id"); raw != "" {
		id, valid := parseUintParam(raw)
		if !valid {
			return crashBadRequest(c, "Invalid before_id")
		}
		q.BeforeID = id
	}
	rows, hasMore, err := listCrashReports(newCrashViewer(caller, true), q)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load crash reports"})
	}
	return c.JSON(http.StatusOK, newCrashListResponse(rows, hasMore))
}

// handleGETCrashes lists reports, newest first, optionally for one container.
func handleGETCrashes() echo.HandlerFunc {
	return func(c echo.Context) error {
		caller, ok := crashAuthenticate(c)
		if !ok {
			return nil
		}
		return serveCrashList(c, caller, c.QueryParam("container"))
	}
}

// handleGETContainerCrashes lists the reports of one container given by name or
// id. Reports outlive their container, so Docker is not consulted: an unknown
// container and a hidden one both simply have no visible reports.
func handleGETContainerCrashes() echo.HandlerFunc {
	return func(c echo.Context) error {
		caller, ok := crashAuthenticate(c)
		if !ok {
			return nil
		}
		return serveCrashList(c, caller, c.Param("id"))
	}
}

// handleGETCrash returns one full report.
func handleGETCrash() echo.HandlerFunc {
	return func(c echo.Context) error {
		caller, ok := crashAuthenticate(c)
		if !ok {
			return nil
		}
		id, valid := parseUintParam(c.Param("id"))
		if !valid {
			return crashBadRequest(c, "Invalid crash report id")
		}
		viewer := newCrashViewer(caller, true)
		report, found := loadCrashReport(viewer, id)
		if !found {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Crash report not found"})
		}
		c.Response().Header().Set("Cache-Control", "no-store")
		return c.JSON(http.StatusOK, crashDetail(*report, viewer))
	}
}

// handleDELETECrash removes one report. Administrators only; the check runs on
// the live account before the report is even looked up.
func handleDELETECrash() echo.HandlerFunc {
	return func(c echo.Context) error {
		caller, ok := crashAuthenticate(c)
		if !ok {
			return nil
		}
		if !caller.IsAdmin {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Administrator access required"})
		}
		id, valid := parseUintParam(c.Param("id"))
		if !valid {
			return crashBadRequest(c, "Invalid crash report id")
		}
		var report CrashReport
		if err := db.GormDB.Select("id", "container_name").Where("id = ?", id).Take(&report).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return c.JSON(http.StatusNotFound, map[string]string{"error": "Crash report not found"})
			}
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load crash report"})
		}
		res := db.GormDB.Where("id = ?", id).Delete(&CrashReport{})
		if res.Error != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to delete crash report"})
		}
		if res.RowsAffected == 0 {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Crash report not found"})
		}
		logAudit(caller.ID, caller.Username, "CRASH_REPORT_DELETE", "Container:"+report.ContainerName, "Success", fmt.Sprintf("Deleted crash report #%d", id))
		return c.JSON(http.StatusOK, map[string]interface{}{"status": "deleted", "id": id})
	}
}
