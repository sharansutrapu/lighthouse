package main

import (
	"context"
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
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

// REST and MCP surface of the scheduler and of maintenance windows.
//
//	GET    /api/schedules                  own schedules (admins: all)
//	POST   /api/schedules                  create; needs the right to run the operation
//	PUT    /api/schedules/:id              replace; owner or admin
//	DELETE /api/schedules/:id              owner or admin
//	POST   /api/schedules/:id/run-now      owner or admin
//	GET    /api/schedules/preview          next run times and a description
//	GET    /api/maintenance-windows        admin
//	GET    /api/maintenance-windows/active windows in force that concern the caller
//	POST|PUT|DELETE /api/maintenance-windows[/:id]   admin

const (
	scheduleNameMax     = 100
	windowMaxOneOff     = 31 * 24 * time.Hour
	windowMaxRecurring  = 7 * 24 * 60 // minutes
	windowPatternMax    = 200
	windowBannerMax     = 300
	previewMaxCount     = 20
	automationListLimit = 500
)

var windowEnvRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,40}$`)

func init() {
	RegisterFeatureRoutes(registerAutomationScheduleRoutes)
	RegisterFeatureMCP(registerAutomationScheduleMCP)
}

func registerAutomationScheduleRoutes(r *echo.Group, cli *client.Client) {
	s := autoSharedScheduler(cli)
	r.GET("/schedules", handleGETSchedules(s))
	r.POST("/schedules", handlePOSTSchedule(cli))
	r.GET("/schedules/preview", handleGETSchedulePreview())
	r.PUT("/schedules/:id", handlePUTSchedule(cli))
	r.DELETE("/schedules/:id", handleDELETESchedule())
	r.POST("/schedules/:id/run-now", handlePOSTScheduleRunNow(s))

	r.GET("/maintenance-windows", handleGETMaintenanceWindows())
	r.GET("/maintenance-windows/active", handleGETActiveMaintenance(cli))
	r.POST("/maintenance-windows", handlePOSTMaintenanceWindow())
	r.PUT("/maintenance-windows/:id", handlePUTMaintenanceWindow())
	r.DELETE("/maintenance-windows/:id", handleDELETEMaintenanceWindow())
}

// ─── schedules ───────────────────────────────────────────────────────────────

type scheduleRequest struct {
	Name            string            `json:"name"`
	CronExpr        string            `json:"cron_expr"`
	Timezone        string            `json:"timezone"`
	OpID            string            `json:"op_id"`
	Params          map[string]string `json:"params"`
	Enabled         *bool             `json:"enabled"`
	SkipIfUnhealthy bool              `json:"skip_if_unhealthy"`
	MissedRunPolicy string            `json:"missed_run_policy"`
	NotifyOnFailure bool              `json:"notify_on_failure"`
}

type scheduleView struct {
	ID              uint              `json:"id"`
	Name            string            `json:"name"`
	OwnerUserID     uint              `json:"owner_user_id"`
	OwnerName       string            `json:"owner_name"`
	Enabled         bool              `json:"enabled"`
	CronExpr        string            `json:"cron_expr"`
	Description     string            `json:"description"`
	Timezone        string            `json:"timezone"`
	OpID            string            `json:"op_id"`
	OpTitle         string            `json:"op_title"`
	Params          map[string]string `json:"params"`
	SkipIfUnhealthy bool              `json:"skip_if_unhealthy"`
	MissedRunPolicy string            `json:"missed_run_policy"`
	NextRunAt       *time.Time        `json:"next_run_at"`
	LastRunAt       *time.Time        `json:"last_run_at"`
	LastStatus      string            `json:"last_status"`
	LastMessage     string            `json:"last_message"`
	LastRunID       uint              `json:"last_run_id"`
	NotifyOnFailure bool              `json:"notify_on_failure"`
	Running         bool              `json:"running"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
}

func toScheduleView(s Schedule, owners map[uint]string, running bool) scheduleView {
	v := scheduleView{
		ID: s.ID, Name: s.Name, OwnerUserID: s.OwnerUserID, OwnerName: owners[s.OwnerUserID], Enabled: s.Enabled,
		CronExpr: s.CronExpr, Description: describeCron(s.CronExpr), Timezone: s.Timezone, OpID: s.OpID,
		Params: autoDecodeParams(s.ParamsJSON), SkipIfUnhealthy: s.SkipIfUnhealthy, MissedRunPolicy: s.MissedRunPolicy,
		NextRunAt: s.NextRunAt, LastRunAt: s.LastRunAt, LastStatus: s.LastStatus, LastMessage: s.LastMessage,
		LastRunID: s.LastRunID, NotifyOnFailure: s.NotifyOnFailure, Running: running, CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
	}
	if op, ok := GetOperation(s.OpID); ok {
		v.OpTitle = op.Title
	}
	return v
}

// autoOwnerNames maps account ids to usernames in one query.
func autoOwnerNames(ids []uint) map[uint]string {
	names := map[uint]string{}
	if len(ids) == 0 {
		return names
	}
	var users []db.User
	if err := db.GormDB.Select("id", "username").Where("id IN ?", ids).Find(&users).Error; err == nil {
		for _, u := range users {
			names[u.ID] = u.Username
		}
	}
	return names
}

// loadManagedSchedule finds a schedule the caller may manage: their own, or any
// for an admin. Everything else is reported as not found.
func loadManagedSchedule(c echo.Context, claims *UserClaims) (Schedule, bool) {
	id, ok := autoParamID(c)
	if !ok {
		return Schedule{}, false
	}
	q := db.GormDB.Where("id = ?", id)
	if !claims.IsAdmin {
		q = q.Where("owner_user_id = ?", claims.ID)
	}
	var sch Schedule
	if err := q.First(&sch).Error; err != nil {
		_ = autoJSONError(c, http.StatusNotFound, "Schedule not found")
		return Schedule{}, false
	}
	return sch, true
}

func handleGETSchedules(s *autoScheduler) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		views, err := listScheduleViews(claims, s)
		if err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to load schedules")
		}
		return c.JSON(http.StatusOK, views)
	}
}

// listScheduleViews returns the caller's schedules, or every schedule for an admin.
func listScheduleViews(claims *UserClaims, s *autoScheduler) ([]scheduleView, error) {
	q := db.GormDB.Order("name").Limit(automationListLimit)
	if !claims.IsAdmin {
		q = q.Where("owner_user_id = ?", claims.ID)
	}
	var schedules []Schedule
	if err := q.Find(&schedules).Error; err != nil {
		return nil, err
	}
	ids := make([]uint, 0, len(schedules))
	for _, sch := range schedules {
		ids = append(ids, sch.OwnerUserID)
	}
	owners := autoOwnerNames(ids)
	views := make([]scheduleView, 0, len(schedules))
	for _, sch := range schedules {
		views = append(views, toScheduleView(sch, owners, s != nil && s.isRunning(sch.ID)))
	}
	return views, nil
}

// validateScheduleRequest checks a create or update request against what the
// schedule's owner may do right now, and returns the row to store.
func validateScheduleRequest(ctx context.Context, cli *client.Client, owner *UserClaims, req scheduleRequest, now time.Time) (Schedule, *accessError) {
	bad := func(msg string) (Schedule, *accessError) {
		return Schedule{}, &accessError{Status: http.StatusBadRequest, Message: msg}
	}
	name, ok := autoCleanText(req.Name, scheduleNameMax)
	if !ok || name == "" {
		return bad("A name of up to 100 characters is required.")
	}
	expr := strings.TrimSpace(req.CronExpr)
	tz := strings.TrimSpace(req.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	cs, loc, err := autoScheduleTiming(expr, tz)
	if err != nil {
		return bad(err.Error())
	}
	if cs.next(now, loc).IsZero() {
		return bad("This expression never fires.")
	}
	policy := req.MissedRunPolicy
	if policy == "" {
		policy = schedMissedSkip
	}
	if policy != schedMissedSkip && policy != schedMissedRunOnce {
		return bad("missed_run_policy must be skip or run_once.")
	}
	op, found := GetOperation(req.OpID)
	if !found {
		return bad("Unknown operation.")
	}
	if err := autoCheckParamMap(req.Params); err != nil {
		return bad(err.Error())
	}
	for _, v := range req.Params {
		if strings.Contains(v, "{{") {
			return bad("Placeholders such as {{container}} are only available in automation rules.")
		}
	}
	if aerr := autoCheckRunnable(ctx, cli, owner, ActorSchedule, op, req.Params, true); aerr != nil {
		return Schedule{}, aerr
	}
	return Schedule{
		Name: name, OwnerUserID: uint(owner.ID), CronExpr: expr, Timezone: tz, OpID: op.ID,
		ParamsJSON: autoEncodeParams(req.Params), SkipIfUnhealthy: req.SkipIfUnhealthy, MissedRunPolicy: policy,
		NotifyOnFailure: req.NotifyOnFailure,
	}, nil
}

// armSchedule sets NextRunAt for an enabled schedule from `now`.
func armSchedule(sch *Schedule, now time.Time) {
	sch.NextRunAt = nil
	if !sch.Enabled {
		return
	}
	if cs, loc, err := autoScheduleTiming(sch.CronExpr, sch.Timezone); err == nil {
		if next := cs.next(now, loc); !next.IsZero() {
			n := next.UTC()
			sch.NextRunAt = &n
		}
	}
}

func scheduleNameTaken(owner uint, name string, exceptID uint) bool {
	var n int64
	q := db.GormDB.Model(&Schedule{}).Where("owner_user_id = ? AND name = ?", owner, name)
	if exceptID != 0 {
		q = q.Where("id <> ?", exceptID)
	}
	q.Count(&n)
	return n > 0
}

func autoRespondAccess(c echo.Context, claims *UserClaims, action, resource string, aerr *accessError) error {
	if aerr.Audit {
		logAudit(claims.ID, claims.Username, action, resource, "Forbidden", aerr.Message)
	}
	return autoJSONError(c, aerr.Status, aerr.Message)
}

func handlePOSTSchedule(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		var req scheduleRequest
		if !autoBindJSON(c, &req, false) {
			return nil
		}
		now := time.Now()
		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()
		sch, aerr := validateScheduleRequest(ctx, cli, claims, req, now)
		if aerr != nil {
			return autoRespondAccess(c, claims, "SCHEDULE_CREATE", "Schedule:"+req.OpID, aerr)
		}
		var owned int64
		db.GormDB.Model(&Schedule{}).Where("owner_user_id = ?", claims.ID).Count(&owned)
		if owned >= automationMaxPerUser {
			return autoJSONError(c, http.StatusConflict, fmt.Sprintf("You can own at most %d schedules.", automationMaxPerUser))
		}
		if scheduleNameTaken(sch.OwnerUserID, sch.Name, 0) {
			return autoJSONError(c, http.StatusConflict, "You already have a schedule with this name.")
		}
		sch.Enabled = req.Enabled == nil || *req.Enabled
		armSchedule(&sch, now)
		if err := db.GormDB.Create(&sch).Error; err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to save the schedule")
		}
		logAudit(claims.ID, claims.Username, "SCHEDULE_CREATE", fmt.Sprintf("Schedule:%d", sch.ID), "Success",
			fmt.Sprintf("Created schedule %q: %s (%s) runs %s", sch.Name, sch.CronExpr, sch.Timezone, sch.OpID))
		return c.JSON(http.StatusCreated, toScheduleView(sch, map[uint]string{sch.OwnerUserID: claims.Username}, false))
	}
}

func handlePUTSchedule(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		current, ok := loadManagedSchedule(c, claims)
		if !ok {
			return nil
		}
		var req scheduleRequest
		if !autoBindJSON(c, &req, false) {
			return nil
		}
		// The schedule keeps running as its owner, so the change is checked
		// against the owner's permissions, whoever edits it.
		owner, err := autoLoadClaims(current.OwnerUserID)
		if err != nil {
			return autoJSONError(c, http.StatusForbidden, "The owner's account is not active.")
		}
		now := time.Now()
		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()
		updated, aerr := validateScheduleRequest(ctx, cli, owner, req, now)
		if aerr != nil {
			return autoRespondAccess(c, claims, "SCHEDULE_UPDATE", fmt.Sprintf("Schedule:%d", current.ID), aerr)
		}
		if scheduleNameTaken(current.OwnerUserID, updated.Name, current.ID) {
			return autoJSONError(c, http.StatusConflict, "The owner already has a schedule with this name.")
		}
		current.Name, current.CronExpr, current.Timezone, current.OpID = updated.Name, updated.CronExpr, updated.Timezone, updated.OpID
		current.ParamsJSON, current.SkipIfUnhealthy, current.MissedRunPolicy = updated.ParamsJSON, updated.SkipIfUnhealthy, updated.MissedRunPolicy
		current.NotifyOnFailure = updated.NotifyOnFailure
		if req.Enabled != nil {
			current.Enabled = *req.Enabled
		}
		armSchedule(&current, now)
		// Only the edited columns are written: the worker updates the run
		// state of the same row concurrently.
		err = db.GormDB.Model(&Schedule{}).Where("id = ?", current.ID).Updates(map[string]interface{}{
			"name": current.Name, "cron_expr": current.CronExpr, "timezone": current.Timezone, "op_id": current.OpID,
			"params_json": current.ParamsJSON, "skip_if_unhealthy": current.SkipIfUnhealthy, "missed_run_policy": current.MissedRunPolicy,
			"notify_on_failure": current.NotifyOnFailure, "enabled": current.Enabled, "next_run_at": current.NextRunAt,
		}).Error
		if err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to save the schedule")
		}
		logAudit(claims.ID, claims.Username, "SCHEDULE_UPDATE", fmt.Sprintf("Schedule:%d", current.ID), "Success", fmt.Sprintf("Updated schedule %q", current.Name))
		return c.JSON(http.StatusOK, toScheduleView(current, autoOwnerNames([]uint{current.OwnerUserID}), false))
	}
}

func handleDELETESchedule() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		sch, ok := loadManagedSchedule(c, claims)
		if !ok {
			return nil
		}
		if err := db.GormDB.Delete(&Schedule{}, sch.ID).Error; err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to delete the schedule")
		}
		logAudit(claims.ID, claims.Username, "SCHEDULE_DELETE", fmt.Sprintf("Schedule:%d", sch.ID), "Success", fmt.Sprintf("Deleted schedule %q", sch.Name))
		return c.NoContent(http.StatusNoContent)
	}
}

// handlePOSTScheduleRunNow runs a schedule immediately, exactly as the
// schedule would (its owner's permissions, the same guards), without moving its
// timetable. A body of {"dry_run": true} only reports what would happen.
func handlePOSTScheduleRunNow(s *autoScheduler) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		sch, ok := loadManagedSchedule(c, claims)
		if !ok {
			return nil
		}
		var req struct {
			DryRun bool `json:"dry_run"`
		}
		if !autoBindJSON(c, &req, true) {
			return nil
		}
		out, err := s.runNow(sch, req.DryRun)
		if errors.Is(err, errScheduleBusy) {
			return autoJSONError(c, http.StatusConflict, "This schedule is already running.")
		}
		verb := "run"
		if req.DryRun {
			verb = "dry-run"
		}
		logAudit(claims.ID, claims.Username, "SCHEDULE_RUN_NOW", fmt.Sprintf("Schedule:%d", sch.ID), "Success", fmt.Sprintf("Started a %s of schedule %q by hand: %s", verb, sch.Name, out.Status))
		if out.Report == nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"status": out.Status, "error": out.Message})
		}
		return c.JSON(statusForReport(out.Report, nil), out.Report)
	}
}

func handleGETSchedulePreview() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := autoCaller(c); !ok {
			return nil
		}
		count := 5
		if v, err := strconv.Atoi(c.QueryParam("count")); err == nil && v >= 1 && v <= previewMaxCount {
			count = v
		}
		tz := strings.TrimSpace(c.QueryParam("tz"))
		if tz == "" {
			tz = "UTC"
		}
		runs, err := cronUpcoming(c.QueryParam("cron"), tz, time.Now(), count)
		if err != nil {
			return autoJSONError(c, http.StatusBadRequest, err.Error())
		}
		next := make([]string, len(runs))
		for i, r := range runs {
			next[i] = r.Format(time.RFC3339)
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"description": describeCron(c.QueryParam("cron")), "timezone": tz, "next": next,
		})
	}
}

// ─── maintenance windows ─────────────────────────────────────────────────────

type windowRequest struct {
	Name            string     `json:"name"`
	ScopeKind       string     `json:"scope_kind"`
	Pattern         string     `json:"pattern"`
	Timezone        string     `json:"timezone"`
	Recurring       bool       `json:"recurring"`
	CronExpr        string     `json:"cron_expr"`
	DurationMinutes int        `json:"duration_minutes"`
	StartsAt        *time.Time `json:"starts_at"`
	EndsAt          *time.Time `json:"ends_at"`
	SuppressAlerts  bool       `json:"suppress_alerts"`
	HoldAutomation  bool       `json:"hold_automation"`
	HoldUpdates     bool       `json:"hold_updates"`
	Banner          string     `json:"banner"`
}

type windowView struct {
	MaintenanceWindow
	Description string     `json:"description,omitempty"`
	ActiveNow   bool       `json:"active_now"`
	ActiveSince *time.Time `json:"active_since,omitempty"`
	ActiveUntil *time.Time `json:"active_until,omitempty"`
	NextStart   *time.Time `json:"next_start,omitempty"`
}

func toWindowView(w MaintenanceWindow, now time.Time) windowView {
	v := windowView{MaintenanceWindow: w}
	if w.Recurring {
		v.Description = describeCron(w.CronExpr)
		if cs, loc, err := autoScheduleTiming(w.CronExpr, w.Timezone); err == nil {
			if next := cs.next(now, loc); !next.IsZero() {
				v.NextStart = &next
			}
		}
	} else if w.StartsAt != nil && w.StartsAt.After(now) {
		v.NextStart = w.StartsAt
	}
	if start, end, ok := w.span(now); ok {
		v.ActiveNow, v.ActiveSince, v.ActiveUntil = true, &start, &end
	}
	return v
}

// validateWindowRequest checks a window definition and returns the row to store.
func validateWindowRequest(req windowRequest, now time.Time) (MaintenanceWindow, string) {
	name, ok := autoCleanText(req.Name, scheduleNameMax)
	if !ok || name == "" {
		return MaintenanceWindow{}, "A name of up to 100 characters is required."
	}
	banner, ok := autoCleanText(req.Banner, windowBannerMax)
	if !ok {
		return MaintenanceWindow{}, "The banner is too long or has control characters."
	}
	w := MaintenanceWindow{
		Name: name, ScopeKind: req.ScopeKind, Banner: banner, SuppressAlerts: req.SuppressAlerts,
		HoldAutomation: req.HoldAutomation, HoldUpdates: req.HoldUpdates, Recurring: req.Recurring,
	}
	switch req.ScopeKind {
	case maintScopeAll:
	case maintScopePattern:
		pattern, ok := autoCleanText(req.Pattern, windowPatternMax)
		if !ok || pattern == "" {
			return w, "A container pattern of up to 200 characters is required."
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return w, "The container pattern is not a valid regular expression."
		}
		w.Pattern = pattern
	case maintScopeEnv:
		if !windowEnvRe.MatchString(req.Pattern) {
			return w, "The environment must be 1-40 letters, digits, dots, dashes or underscores."
		}
		w.Pattern = req.Pattern
	default:
		return w, "scope_kind must be all, container_pattern or label_env."
	}

	tz := strings.TrimSpace(req.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	if _, err := cronLoadZone(tz); err != nil {
		return w, err.Error()
	}
	w.Timezone = tz

	if !req.Recurring {
		if req.StartsAt == nil || req.EndsAt == nil {
			return w, "starts_at and ends_at are required for a one-off window."
		}
		start, end := req.StartsAt.UTC(), req.EndsAt.UTC()
		switch {
		case !end.After(start):
			return w, "The window must end after it starts."
		case end.Sub(start) > windowMaxOneOff:
			return w, "A one-off window can last at most 31 days."
		case !end.After(now):
			return w, "The window has already ended."
		}
		w.StartsAt, w.EndsAt = &start, &end
		return w, ""
	}

	if req.DurationMinutes < 1 || req.DurationMinutes > windowMaxRecurring {
		return w, "duration_minutes must be between 1 and 10080."
	}
	cs, loc, err := autoScheduleTiming(req.CronExpr, tz)
	if err != nil {
		return w, err.Error()
	}
	// Occurrences must not overlap, so that "which stretch is in force" is
	// unambiguous (the evaluation in span relies on it).
	length := time.Duration(req.DurationMinutes) * time.Minute
	cursor := now
	var previous time.Time
	for i := 0; i < 24; i++ {
		next := cs.next(cursor, loc)
		if next.IsZero() {
			break
		}
		if !previous.IsZero() && next.Sub(previous) < length {
			return w, "The window is longer than the gap between two of its starts; shorten it or run it less often."
		}
		previous, cursor = next, next
	}
	if previous.IsZero() {
		return w, "This expression never fires."
	}
	w.CronExpr, w.DurationMinutes = strings.TrimSpace(req.CronExpr), req.DurationMinutes
	return w, ""
}

func autoRequireAdmin(c echo.Context) (*UserClaims, bool) {
	claims, ok := autoCaller(c)
	if !ok {
		return nil, false
	}
	if !claims.IsAdmin {
		_ = autoJSONError(c, http.StatusForbidden, "Admin access required")
		return nil, false
	}
	return claims, true
}

func handleGETMaintenanceWindows() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := autoRequireAdmin(c); !ok {
			return nil
		}
		var windows []MaintenanceWindow
		if err := db.GormDB.Order("id desc").Limit(maintenanceMaxWindows).Find(&windows).Error; err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to load maintenance windows")
		}
		now := time.Now()
		views := make([]windowView, 0, len(windows))
		for _, w := range windows {
			views = append(views, toWindowView(w, now))
		}
		return c.JSON(http.StatusOK, views)
	}
}

// visibleActiveWindows returns the windows in force that concern the caller:
// everything for an admin; for others the windows that cover everything and
// those that cover at least one container they can see. A window about
// containers someone cannot see is not described to them.
func visibleActiveWindows(ctx context.Context, cli *client.Client, claims *UserClaims, now time.Time) []windowView {
	views := []windowView{}
	var containers []autoContainer
	listed := false
	for _, aw := range maintenanceWindowsAt(now) {
		w := aw.Window
		if !claims.IsAdmin {
			if w.ScopeKind != maintScopeAll {
				if !listed {
					containers, _ = autoListContainers(ctx, cli)
					listed = true
				}
				if !windowCoversVisible(w, containers, claims) {
					continue
				}
			}
			w.Pattern, w.CreatedBy = "", ""
		}
		v := toWindowView(w, now)
		views = append(views, v)
	}
	return views
}

func windowCoversVisible(w MaintenanceWindow, containers []autoContainer, claims *UserClaims) bool {
	for _, ctr := range containers {
		if autoVisibleTo(claims, ctr.Name, ctr.Image) && w.appliesTo(ctr.Name, ctr.Env) {
			return true
		}
	}
	return false
}

func handleGETActiveMaintenance(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 10*time.Second)
		defer cancel()
		return c.JSON(http.StatusOK, visibleActiveWindows(ctx, cli, claims, time.Now()))
	}
}

func handlePOSTMaintenanceWindow() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoRequireAdmin(c)
		if !ok {
			return nil
		}
		var req windowRequest
		if !autoBindJSON(c, &req, false) {
			return nil
		}
		w, problem := validateWindowRequest(req, time.Now())
		if problem != "" {
			return autoJSONError(c, http.StatusBadRequest, problem)
		}
		var total int64
		db.GormDB.Model(&MaintenanceWindow{}).Count(&total)
		if total >= maintenanceMaxWindows {
			return autoJSONError(c, http.StatusConflict, fmt.Sprintf("At most %d maintenance windows can exist; delete old ones first.", maintenanceMaxWindows))
		}
		w.CreatedBy = claims.Username
		if err := db.GormDB.Create(&w).Error; err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to save the maintenance window")
		}
		logAudit(claims.ID, claims.Username, "MAINTENANCE_CREATE", fmt.Sprintf("MaintenanceWindow:%d", w.ID), "Success", fmt.Sprintf("Created maintenance window %q (%s)", w.Name, w.ScopeKind))
		return c.JSON(http.StatusCreated, toWindowView(w, time.Now()))
	}
}

func loadWindowParam(c echo.Context) (MaintenanceWindow, bool) {
	id, ok := autoParamID(c)
	if !ok {
		return MaintenanceWindow{}, false
	}
	var w MaintenanceWindow
	if err := db.GormDB.Where("id = ?", id).First(&w).Error; err != nil {
		_ = autoJSONError(c, http.StatusNotFound, "Maintenance window not found")
		return MaintenanceWindow{}, false
	}
	return w, true
}

func handlePUTMaintenanceWindow() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoRequireAdmin(c)
		if !ok {
			return nil
		}
		current, ok := loadWindowParam(c)
		if !ok {
			return nil
		}
		var req windowRequest
		if !autoBindJSON(c, &req, false) {
			return nil
		}
		updated, problem := validateWindowRequest(req, time.Now())
		if problem != "" {
			return autoJSONError(c, http.StatusBadRequest, problem)
		}
		updated.ID, updated.CreatedBy, updated.CreatedAt = current.ID, current.CreatedBy, current.CreatedAt
		if err := db.GormDB.Save(&updated).Error; err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to save the maintenance window")
		}
		logAudit(claims.ID, claims.Username, "MAINTENANCE_UPDATE", fmt.Sprintf("MaintenanceWindow:%d", updated.ID), "Success", fmt.Sprintf("Updated maintenance window %q", updated.Name))
		return c.JSON(http.StatusOK, toWindowView(updated, time.Now()))
	}
}

func handleDELETEMaintenanceWindow() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoRequireAdmin(c)
		if !ok {
			return nil
		}
		w, ok := loadWindowParam(c)
		if !ok {
			return nil
		}
		if err := db.GormDB.Delete(&MaintenanceWindow{}, w.ID).Error; err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to delete the maintenance window")
		}
		logAudit(claims.ID, claims.Username, "MAINTENANCE_DELETE", fmt.Sprintf("MaintenanceWindow:%d", w.ID), "Success", fmt.Sprintf("Deleted maintenance window %q", w.Name))
		return c.NoContent(http.StatusNoContent)
	}
}

// ─── MCP ─────────────────────────────────────────────────────────────────────

func registerAutomationScheduleMCP(s *server.MCPServer, cli *client.Client) {
	s.AddTool(mcp.NewTool("list_schedules",
		mcp.WithDescription("List the scheduled operations this account owns (all of them for an administrator), with their next and last run."),
	), mcpListSchedulesHandler())
	s.AddTool(mcp.NewTool("list_maintenance_windows",
		mcp.WithDescription("List maintenance windows: all of them for an administrator, otherwise the windows in force right now that cover containers this account can see."),
	), mcpListMaintenanceHandler(cli))
}

func mcpListSchedulesHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		views, err := listScheduleViews(caller, nil)
		if err != nil {
			return mcp.NewToolResultError("Failed to load schedules"), nil
		}
		b, _ := json.MarshalIndent(views, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}

func mcpListMaintenanceHandler(cli *client.Client) server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		now := time.Now()
		var views []windowView
		if caller.IsAdmin {
			var windows []MaintenanceWindow
			if err := db.GormDB.Order("id desc").Limit(maintenanceMaxWindows).Find(&windows).Error; err != nil {
				return mcp.NewToolResultError("Failed to load maintenance windows"), nil
			}
			for _, w := range windows {
				views = append(views, toWindowView(w, now))
			}
		} else {
			callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			views = visibleActiveWindows(callCtx, cli, caller, now)
		}
		sort.SliceStable(views, func(i, j int) bool { return views[i].ID < views[j].ID })
		b, _ := json.MarshalIndent(views, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}
