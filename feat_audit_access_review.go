package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"gorm.io/gorm"
	"lighthouse/db"
)

const (
	maxAccessReviewSnapshots = 52
	accessReviewWeeklyPeriod = 7 * 24 * time.Hour
)

// AccessReviewSnapshot stores a weekly (or manual) point-in-time snapshot of
// every account's effective permissions, resolved containers, and PAT posture.
type AccessReviewSnapshot struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`
	Trigger   string    `gorm:"size:32" json:"trigger"` // "weekly" | "manual"
	Summary   string    `gorm:"type:text" json:"summary"`
}

func init() {
	db.RegisterModels(&AccessReviewSnapshot{})
	RegisterFeatureWorker("audit-access-review", runAccessReviewWorker)
}

type accessReviewContainerRef struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	NodeID string `json:"node_id"`
	State  string `json:"state"`
}

type accessReviewUserEntry struct {
	UserID                 uint                       `json:"user_id"`
	Username               string                     `json:"username"`
	Email                  string                     `json:"email"`
	IsActive               bool                       `json:"is_active"`
	IsAdmin                bool                       `json:"is_admin"`
	IsRestrictedAccess     bool                       `json:"is_restricted_access"`
	TeamID                 *uint                      `json:"team_id"`
	TeamName               string                     `json:"team_name,omitempty"`
	EffectiveActions       map[string]bool            `json:"effective_actions"`
	ShellPermission        bool                       `json:"shell_permission"`
	EffectivePatterns      []string                   `json:"effective_patterns"`
	ResolvedContainers     []accessReviewContainerRef `json:"resolved_containers"`
	ResolvedContainerCount int                        `json:"resolved_container_count"`
	PATCount               int                        `json:"pat_count"`
	PATScopes              []string                   `json:"pat_scopes"`
	LastLoginAt            *time.Time                 `json:"last_login_at"`
}

type accessReviewReport struct {
	GeneratedAt       time.Time               `json:"generated_at"`
	DockerUnavailable bool                    `json:"docker_unavailable,omitempty"`
	UnavailableNodes  []string                `json:"unavailable_nodes,omitempty"`
	Users             []accessReviewUserEntry `json:"users"`
}

// accessReviewStartDelay is the pause before the first weekly-snapshot check;
// tests shorten it.
var accessReviewStartDelay = 20 * time.Second

func runAccessReviewWorker(ctx context.Context, cli *client.Client) {
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()

	select {
	case <-ctx.Done():
		return
	case <-time.After(accessReviewStartDelay):
		maybeCaptureWeeklyAccessReviewSnapshot(ctx, cli, time.Now().UTC())
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			maybeCaptureWeeklyAccessReviewSnapshot(ctx, cli, time.Now().UTC())
		}
	}
}

func maybeCaptureWeeklyAccessReviewSnapshot(ctx context.Context, cli *client.Client, now time.Time) {
	if db.GormDB == nil {
		return
	}
	var latest AccessReviewSnapshot
	err := db.GormDB.Order("created_at DESC, id DESC").Limit(1).Take(&latest).Error
	if err == nil && now.Sub(latest.CreatedAt) < accessReviewWeeklyPeriod {
		return
	}
	if _, snapErr := captureAccessReviewSnapshot(ctx, cli, "weekly", now); snapErr != nil {
		log.Printf("[Audit] weekly access review snapshot failed: %v", snapErr)
	}
}

func captureAccessReviewSnapshot(ctx context.Context, cli *client.Client, trigger string, now time.Time) (*AccessReviewSnapshot, error) {
	rep, err := buildAccessReviewReport(ctx, cli)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(rep.Users)
	if err != nil {
		return nil, err
	}
	snap := AccessReviewSnapshot{
		CreatedAt: now.UTC(),
		Trigger:   trigger,
		Summary:   string(encoded),
	}
	if err := db.GormDB.Create(&snap).Error; err != nil {
		return nil, err
	}
	pruneAccessReviewSnapshots(maxAccessReviewSnapshots)
	return &snap, nil
}

func pruneAccessReviewSnapshots(keep int) {
	if db.GormDB == nil || keep < 1 {
		return
	}
	var ids []uint
	if err := db.GormDB.Model(&AccessReviewSnapshot{}).Order("created_at DESC, id DESC").Pluck("id", &ids).Error; err != nil {
		return
	}
	if len(ids) <= keep {
		return
	}
	toDelete := ids[keep:]
	db.GormDB.Where("id IN ?", toDelete).Delete(&AccessReviewSnapshot{})
}

// parseAccessReviewTime reads a timestamp produced by MAX() over a time column,
// which SQLite returns as text in its storage format.
func parseAccessReviewTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999 -0700 MST",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func buildAccessReviewReport(ctx context.Context, cli *client.Client) (*accessReviewReport, error) {
	if db.GormDB == nil {
		return nil, errors.New("database not initialized")
	}

	var users []db.User
	if err := db.GormDB.Preload("Team").Order("id ASC").Find(&users).Error; err != nil {
		return nil, err
	}

	// Collect live containers (tolerate Docker unavailability gracefully).
	var allContainers []accessContainer
	var unavailable []string
	dockerUnavailable := false
	if cli != nil || LighthouseMode == "hub" {
		cList, down, err := collectContainers(ctx, cli)
		if err != nil {
			dockerUnavailable = true
		} else {
			allContainers = cList
			unavailable = down
		}
	} else {
		dockerUnavailable = true
	}

	// Collect PATs per user.
	now := time.Now().UTC()
	var tokens []db.ApiToken
	_ = db.GormDB.Find(&tokens).Error
	patCounts := map[uint]int{}
	patScopeSets := map[uint]map[string]bool{}
	for _, tok := range tokens {
		if tok.ExpiresAt != nil && !now.Before(*tok.ExpiresAt) {
			continue // skip expired tokens from active PAT count/scopes
		}
		patCounts[tok.UserID]++
		if patScopeSets[tok.UserID] == nil {
			patScopeSets[tok.UserID] = map[string]bool{}
		}
		scopes, _ := effectivePATScopes(tok.Scopes)
		for _, s := range scopes {
			patScopeSets[tok.UserID][s] = true
		}
	}

	// Last login per user across sessions, OIDC identities, and audit logs; the
	// newest row per user is computed in the database, never every row.
	lastLogins := map[uint]time.Time{}
	recordLogin := func(uid uint, ts time.Time) {
		if uid == 0 || ts.IsZero() {
			return
		}
		if prev, ok := lastLogins[uid]; !ok || ts.After(prev) {
			lastLogins[uid] = ts.UTC()
		}
	}
	type userLastSeen struct {
		UserID uint
		At     string
	}
	newest := func(model interface{}, column string, where string, args ...interface{}) {
		var rows []userLastSeen
		q := db.GormDB.Model(model).Select("user_id AS user_id, MAX(" + column + ") AS at").Group("user_id")
		if where != "" {
			q = q.Where(where, args...)
		}
		if err := q.Scan(&rows).Error; err != nil {
			return
		}
		for _, r := range rows {
			if ts, ok := parseAccessReviewTime(r.At); ok {
				recordLogin(r.UserID, ts)
			}
		}
	}
	if db.GormDB.Migrator().HasTable(&UserSession{}) {
		newest(&UserSession{}, "created_at", "")
	}
	if db.GormDB.Migrator().HasTable(&UserIdentity{}) {
		newest(&UserIdentity{}, "last_login_at", "")
	}
	newest(&db.AuditLog{}, "timestamp", "action = ? AND status = ?", auditActionLogin, "Success")

	entries := make([]accessReviewUserEntry, 0, len(users))
	for _, u := range users {
		t := u.Team
		teamCanStart := t != nil && t.CanStart
		teamCanStop := t != nil && t.CanStop
		teamCanRestart := t != nil && t.CanRestart
		teamCanDelete := t != nil && t.CanDelete
		teamCanShell := t != nil && t.CanShell
		teamCanHealth := t != nil && t.CanViewSystemHealth
		teamCanScans := t != nil && t.CanRunScans
		teamCanCreateDep := t != nil && t.CanCreateDeployments
		teamCanEditDep := t != nil && t.CanEditDeployments
		teamCanDeleteDep := t != nil && t.CanDeleteDeployments

		// Effective action flags: user OR team, with server toggles applied.
		// Admins bypass ALLOW_START/STOP/RESTART/DELETE, while ALLOW_SHELL
		// still applies to everyone (including admins).
		effStart := u.IsActive && (u.IsAdmin || (CanStart && (u.CanStart || teamCanStart)))
		effStop := u.IsActive && (u.IsAdmin || (CanStop && (u.CanStop || teamCanStop)))
		effRestart := u.IsActive && (u.IsAdmin || (CanRestart && (u.CanRestart || teamCanRestart)))
		effDelete := u.IsActive && (u.IsAdmin || (CanDelete && (u.CanDelete || teamCanDelete)))
		effShell := u.IsActive && AllowShell && (u.CanShell || teamCanShell)

		effectiveActions := map[string]bool{
			"start":              effStart,
			"stop":               effStop,
			"restart":            effRestart,
			"delete":             effDelete,
			"shell":              effShell,
			"view_system_health": u.IsActive && (u.IsAdmin || u.CanViewSystemHealth || teamCanHealth),
			"run_scans":          u.IsActive && (u.IsAdmin || u.CanRunScans || teamCanScans),
			"create_deployments": u.IsActive && (u.IsAdmin || u.CanCreateDeployments || teamCanCreateDep),
			"edit_deployments":   u.IsActive && (u.IsAdmin || u.CanEditDeployments || teamCanEditDep),
			"delete_deployments": u.IsActive && (u.IsAdmin || u.CanDeleteDeployments || teamCanDeleteDep),
		}

		// Effective visibility patterns and resolved containers.
		var patternStrings []string
		var resolved []accessReviewContainerRef
		if u.IsAdmin {
			patternStrings = []string{"* (admin: all non-excluded)"}
			if u.IsActive {
				for _, ctr := range allContainers {
					if !isOperatorExcludedContainer(ctr.Name) {
						resolved = append(resolved, accessReviewContainerRef{
							ID: ctr.ID, Name: ctr.Name, NodeID: ctr.NodeID, State: ctr.State,
						})
					}
				}
			}
		} else {
			visPatterns, unrestricted := buildVisibilityPatterns(u.IsRestrictedAccess, u.AllowedContainers, t)
			if unrestricted {
				patternStrings = []string{".*"}
			} else {
				for _, vp := range visPatterns {
					if vp.Raw != "" {
						patternStrings = append(patternStrings, vp.Raw)
					} else if vp.Regex != "" {
						patternStrings = append(patternStrings, vp.Regex)
					}
				}
			}
			if u.IsActive {
				for _, ctr := range allContainers {
					if isExcludedContainer(ctr.Name, ctr.Image) || (!u.IsAdmin && isLightHouseSelfContainer(ctr.Name, ctr.Image)) {
						continue
					}
					matched := false
					for _, vp := range visPatterns {
						if vp.Compiled != nil && vp.Compiled.MatchString(ctr.Name) {
							matched = true
							break
						}
					}
					if matched {
						resolved = append(resolved, accessReviewContainerRef{
							ID: ctr.ID, Name: ctr.Name, NodeID: ctr.NodeID, State: ctr.State,
						})
					}
				}
			}
		}
		if patternStrings == nil {
			patternStrings = []string{}
		}
		if resolved == nil {
			resolved = []accessReviewContainerRef{}
		}
		sort.Slice(resolved, func(i, j int) bool {
			if resolved[i].Name != resolved[j].Name {
				return resolved[i].Name < resolved[j].Name
			}
			return resolved[i].NodeID < resolved[j].NodeID
		})

		var patScopes []string
		for s := range patScopeSets[u.ID] {
			patScopes = append(patScopes, s)
		}
		sort.Strings(patScopes)
		if patScopes == nil {
			patScopes = []string{}
		}

		var lastLoginPtr *time.Time
		if ts, ok := lastLogins[u.ID]; ok {
			copyTS := ts
			lastLoginPtr = &copyTS
		}

		teamName := ""
		if t != nil {
			teamName = t.Name
		}

		entries = append(entries, accessReviewUserEntry{
			UserID:                 u.ID,
			Username:               u.Username,
			Email:                  u.Email,
			IsActive:               u.IsActive,
			IsAdmin:                u.IsAdmin,
			IsRestrictedAccess:     u.IsRestrictedAccess || t != nil,
			TeamID:                 u.TeamID,
			TeamName:               teamName,
			EffectiveActions:       effectiveActions,
			ShellPermission:        effShell,
			EffectivePatterns:      patternStrings,
			ResolvedContainers:     resolved,
			ResolvedContainerCount: len(resolved),
			PATCount:               patCounts[u.ID],
			PATScopes:              patScopes,
			LastLoginAt:            lastLoginPtr,
		})
	}

	return &accessReviewReport{
		GeneratedAt:       now,
		DockerUnavailable: dockerUnavailable,
		UnavailableNodes:  unavailable,
		Users:             entries,
	}, nil
}

// ─── Diffing ──────────────────────────────────────────────────────────────────

type accessReviewUserDiff struct {
	UserID            uint     `json:"user_id"`
	Username          string   `json:"username"`
	GainedPermissions []string `json:"gained_permissions,omitempty"`
	LostPermissions   []string `json:"lost_permissions,omitempty"`
	GainedContainers  []string `json:"gained_containers,omitempty"`
	LostContainers    []string `json:"lost_containers,omitempty"`
	AdminChanged      *bool    `json:"admin_changed,omitempty"`
	ActiveChanged     *bool    `json:"active_changed,omitempty"`
	PATCountDelta     int      `json:"pat_count_delta,omitempty"`
}

type accessReviewDiffResult struct {
	BaselineSnapshotID uint                   `json:"baseline_snapshot_id"`
	BaselineAt         *time.Time             `json:"baseline_at"`
	CurrentAt          time.Time              `json:"current_at"`
	AddedUsers         []string               `json:"added_users"`
	RemovedUsers       []string               `json:"removed_users"`
	ChangedUsers       []accessReviewUserDiff `json:"changed_users"`
}

func computeAccessReviewDiff(baseline []accessReviewUserEntry, current []accessReviewUserEntry, snapID uint, snapAt *time.Time, curAt time.Time) accessReviewDiffResult {
	baseByID := make(map[uint]accessReviewUserEntry, len(baseline))
	for _, u := range baseline {
		baseByID[u.UserID] = u
	}
	curByID := make(map[uint]accessReviewUserEntry, len(current))
	for _, u := range current {
		curByID[u.UserID] = u
	}

	added := []string{}
	removed := []string{}
	changed := []accessReviewUserDiff{}

	for _, u := range current {
		prev, ok := baseByID[u.UserID]
		if !ok {
			added = append(added, u.Username)
			continue
		}
		var d accessReviewUserDiff
		d.UserID = u.UserID
		d.Username = u.Username

		var gainedPerms, lostPerms []string
		for k, nowVal := range u.EffectiveActions {
			prevVal := prev.EffectiveActions[k]
			if nowVal && !prevVal {
				gainedPerms = append(gainedPerms, k)
			} else if !nowVal && prevVal {
				lostPerms = append(lostPerms, k)
			}
		}
		sort.Strings(gainedPerms)
		sort.Strings(lostPerms)
		d.GainedPermissions = gainedPerms
		d.LostPermissions = lostPerms

		prevCtrs := map[string]bool{}
		for _, c := range prev.ResolvedContainers {
			prevCtrs[c.Name] = true
		}
		curCtrs := map[string]bool{}
		for _, c := range u.ResolvedContainers {
			curCtrs[c.Name] = true
		}
		var gainedCtrs, lostCtrs []string
		for name := range curCtrs {
			if !prevCtrs[name] {
				gainedCtrs = append(gainedCtrs, name)
			}
		}
		for name := range prevCtrs {
			if !curCtrs[name] {
				lostCtrs = append(lostCtrs, name)
			}
		}
		sort.Strings(gainedCtrs)
		sort.Strings(lostCtrs)
		d.GainedContainers = gainedCtrs
		d.LostContainers = lostCtrs

		if u.IsAdmin != prev.IsAdmin {
			v := u.IsAdmin
			d.AdminChanged = &v
		}
		if u.IsActive != prev.IsActive {
			v := u.IsActive
			d.ActiveChanged = &v
		}
		d.PATCountDelta = u.PATCount - prev.PATCount

		if len(d.GainedPermissions) > 0 || len(d.LostPermissions) > 0 ||
			len(d.GainedContainers) > 0 || len(d.LostContainers) > 0 ||
			d.AdminChanged != nil || d.ActiveChanged != nil || d.PATCountDelta != 0 {
			changed = append(changed, d)
		}
	}

	for _, u := range baseline {
		if _, ok := curByID[u.UserID]; !ok {
			removed = append(removed, u.Username)
		}
	}

	sort.Strings(added)
	sort.Strings(removed)
	return accessReviewDiffResult{
		BaselineSnapshotID: snapID,
		BaselineAt:         snapAt,
		CurrentAt:          curAt,
		AddedUsers:         added,
		RemovedUsers:       removed,
		ChangedUsers:       changed,
	}
}

// ─── HTTP handlers ────────────────────────────────────────────────────────────

func handleGETAccessReview(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := requireAuditAdmin(c)
		if !ok {
			return nil
		}
		if strings.EqualFold(strings.TrimSpace(c.QueryParam("format")), "csv") {
			return streamAccessReviewCSV(c, cli, admin)
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()
		rep, err := buildAccessReviewReport(ctx, cli)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to build access review report"})
		}
		return c.JSON(http.StatusOK, rep)
	}
}

func handleGETAccessReviewExport(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := requireAuditAdmin(c)
		if !ok {
			return nil
		}
		return streamAccessReviewCSV(c, cli, admin)
	}
}

func streamAccessReviewCSV(c echo.Context, cli *client.Client, admin *UserClaims) error {
	ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
	defer cancel()
	rep, err := buildAccessReviewReport(ctx, cli)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to build access review report"})
	}

	res := c.Response()
	res.Header().Set(echo.HeaderContentType, "text/csv; charset=utf-8")
	res.Header().Set(echo.HeaderContentDisposition, `attachment; filename="lighthouse-access-review.csv"`)
	res.Header().Set("Cache-Control", "no-store")
	res.WriteHeader(http.StatusOK)

	w := csv.NewWriter(res)
	_ = w.Write([]string{
		"user_id", "username", "email", "is_active", "is_admin", "team",
		"effective_actions", "shell_permission", "effective_patterns",
		"resolved_container_count", "resolved_containers", "pat_count", "pat_scopes", "last_login_at",
	})
	for _, u := range rep.Users {
		var actions []string
		for k, v := range u.EffectiveActions {
			if v {
				actions = append(actions, k)
			}
		}
		sort.Strings(actions)
		ctrNames := make([]string, 0, len(u.ResolvedContainers))
		for _, ctr := range u.ResolvedContainers {
			ctrNames = append(ctrNames, ctr.Name)
		}
		lastLogin := ""
		if u.LastLoginAt != nil {
			lastLogin = u.LastLoginAt.UTC().Format(time.RFC3339)
		}
		_ = w.Write([]string{
			strconv.FormatUint(uint64(u.UserID), 10),
			auditCSVSafeCell(u.Username),
			auditCSVSafeCell(u.Email),
			strconv.FormatBool(u.IsActive),
			strconv.FormatBool(u.IsAdmin),
			auditCSVSafeCell(u.TeamName),
			auditCSVSafeCell(strings.Join(actions, ",")),
			strconv.FormatBool(u.ShellPermission),
			auditCSVSafeCell(strings.Join(u.EffectivePatterns, ",")),
			strconv.Itoa(u.ResolvedContainerCount),
			auditCSVSafeCell(strings.Join(ctrNames, ",")),
			strconv.Itoa(u.PATCount),
			auditCSVSafeCell(strings.Join(u.PATScopes, ",")),
			lastLogin,
		})
	}
	w.Flush()
	res.Flush()

	logAuditCtx(c, admin.ID, admin.Username, auditActionAccessReviewExport, "AccessReview", "Success",
		fmt.Sprintf("Exported access review for %d user(s)", len(rep.Users)))
	return nil
}

func handleGETAccessReviewSnapshots() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := requireAuditAdmin(c); !ok {
			return nil
		}
		var snaps []AccessReviewSnapshot
		if err := db.GormDB.Select("id", "created_at", "trigger", "summary").
			Order("created_at DESC, id DESC").Limit(maxAccessReviewSnapshots).Find(&snaps).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to list snapshots"})
		}
		out := make([]map[string]interface{}, 0, len(snaps))
		for _, s := range snaps {
			var users []accessReviewUserEntry
			_ = json.Unmarshal([]byte(s.Summary), &users)
			out = append(out, map[string]interface{}{
				"id":         s.ID,
				"created_at": s.CreatedAt,
				"trigger":    s.Trigger,
				"user_count": len(users),
			})
		}
		return c.JSON(http.StatusOK, out)
	}
}

func handlePOSTAccessReviewSnapshot(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := requireAuditAdmin(c)
		if !ok {
			return nil
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()
		snap, err := captureAccessReviewSnapshot(ctx, cli, "manual", time.Now().UTC())
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to capture snapshot"})
		}
		logAuditCtx(c, admin.ID, admin.Username, auditActionAccessReviewSnapshot, fmt.Sprintf("Snapshot:%d", snap.ID), "Success",
			"Captured manual access review snapshot")
		return c.JSON(http.StatusCreated, map[string]interface{}{
			"id":         snap.ID,
			"created_at": snap.CreatedAt,
			"trigger":    snap.Trigger,
		})
	}
}

func handleGETAccessReviewDiff(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := requireAuditAdmin(c); !ok {
			return nil
		}
		sinceRaw := strings.TrimSpace(c.QueryParam("since"))

		var snap AccessReviewSnapshot
		var err error
		if sinceRaw == "" {
			err = db.GormDB.Order("created_at DESC, id DESC").Limit(1).Take(&snap).Error
		} else if snapID, ok := parseUintParam(sinceRaw); ok {
			err = db.GormDB.Where("id = ?", snapID).First(&snap).Error
		} else {
			ts, _, parseErr := parseAuditTimestampParam(sinceRaw, false)
			if parseErr != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "since must be a snapshot ID or ISO timestamp"})
			}
			err = db.GormDB.Where("created_at <= ?", ts).Order("created_at DESC, id DESC").Limit(1).Take(&snap).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				err = db.GormDB.Where("created_at >= ?", ts).Order("created_at ASC, id ASC").Limit(1).Take(&snap).Error
			}
		}

		if errors.Is(err, gorm.ErrRecordNotFound) {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "No baseline access review snapshot found"})
		}
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load baseline snapshot"})
		}

		var baselineUsers []accessReviewUserEntry
		if err := json.Unmarshal([]byte(snap.Summary), &baselineUsers); err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Corrupted baseline snapshot"})
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()
		rep, err := buildAccessReviewReport(ctx, cli)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to build current access review"})
		}

		ts := snap.CreatedAt
		diff := computeAccessReviewDiff(baselineUsers, rep.Users, snap.ID, &ts, rep.GeneratedAt)
		return c.JSON(http.StatusOK, diff)
	}
}
