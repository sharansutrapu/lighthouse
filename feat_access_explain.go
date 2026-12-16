package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"gorm.io/gorm"
)

// The access explainer answers "what can this user do with this container, and
// why?". Each capability is a chain of reasons in the order the real checks run
// (account, server toggle, permission flag, exclusion, platform protection,
// visibility pattern). The chain is built from the helpers enforcement itself
// calls (containerActionEnvAllowed, claimsAllowContainerAction,
// inspectContainerExcluded, matchesAuthorizedContainer, the visibility-pattern
// builder) and, where an enforcement entry point can be called without HTTP
// (the container operations and the file explorer), its verdict decides.

// Reason statuses.
const (
	reasonPass = "pass" // a requirement is met
	reasonFail = "fail" // a requirement is not met
	reasonInfo = "info" // context that does not decide
	reasonSkip = "skip" // a check that does not apply to this account
)

type accessReason struct {
	Code    string `json:"code"`
	Status  string `json:"status"`
	Message string `json:"message"`
	Source  string `json:"source,omitempty"`
}

type accessCapability struct {
	Capability string         `json:"capability"`
	Label      string         `json:"label"`
	Allowed    bool           `json:"allowed"`
	Summary    string         `json:"summary"`
	Reasons    []accessReason `json:"reasons"`
}

// accessCapabilities are the things the explainer reports, in display order.
var accessCapabilities = []struct{ id, label string }{
	{"view", "View in lists and inspect"},
	{"logs", "Read logs"},
	{"start", "Start"},
	{"stop", "Stop"},
	{"restart", "Restart"},
	{"remove", "Remove"},
	{"shell", "Open a shell"},
	{"files", "Browse and edit files"},
	{"scan", "Run vulnerability scans"},
	{"update-limits", "Change resource limits"},
}

type explainTarget struct {
	ID      string
	Name    string
	Image   string
	NodeID  string
	Remote  bool
	Running bool
}

// explainFacts is everything a capability chain needs.
type explainFacts struct {
	ctx          context.Context
	cli          *client.Client
	user         db.User
	claims       *UserClaims // live, team-merged permissions; nil for a deactivated account
	target       explainTarget
	patterns     []visibilityPattern
	unrestricted bool
	matched      *visibilityPattern
	platform     bool
	envExcluded  bool // matches EXCLUDE_CONTAINERS (never the platform container)
}

var explainNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// errExplainTargetNotFound distinguishes "no such container" from failures.
var errExplainTargetNotFound = errors.New("container not found")

type explainPatternView struct {
	Raw     string `json:"raw"`
	Source  string `json:"source"`
	Regex   string `json:"regex"`
	Valid   bool   `json:"valid"`
	Error   string `json:"error,omitempty"`
	Matches bool   `json:"matches_container"`
}

// handleGETAccessExplain explains one user's access to one container.
func handleGETAccessExplain(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return nil
		}
		userID, valid := parseUintParam(c.QueryParam("user_id"))
		if !valid {
			return jsonError(c, http.StatusBadRequest, "user_id must be a positive number")
		}
		ref := strings.TrimSpace(c.QueryParam("container"))
		if ref == "" || len(ref) > maxResourceNameLen || !explainNameRe.MatchString(ref) {
			return jsonError(c, http.StatusBadRequest, "container must be a container name or ID")
		}
		nodeID := strings.TrimSpace(c.QueryParam("node_id"))
		if nodeID != "" && (len(nodeID) > maxNodeIDLen || !nodeIDRe.MatchString(nodeID)) {
			return jsonError(c, http.StatusBadRequest, "node_id is not a valid node name")
		}

		var user db.User
		if err := db.GormDB.Preload("Team").Where("id = ?", userID).First(&user).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return jsonError(c, http.StatusNotFound, "User not found")
			}
			return jsonError(c, http.StatusInternalServerError, "Failed to load user")
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()
		target, err := resolveExplainTarget(ctx, cli, ref, nodeID)
		switch {
		case errors.Is(err, errExplainTargetNotFound):
			return jsonError(c, http.StatusNotFound, "Container not found")
		case errors.Is(err, errDockerUnavailable):
			return jsonError(c, http.StatusServiceUnavailable, "Docker unavailable")
		case err != nil:
			return jsonError(c, http.StatusInternalServerError, "Failed to look up the container")
		}

		facts := newExplainFacts(ctx, cli, user, target)
		resp := facts.explain()
		return c.JSON(http.StatusOK, resp)
	}
}

// resolveExplainTarget finds the container by name or ID: on this node first,
// then (in hub mode) on the spokes. nodeID narrows the search to one node.
func resolveExplainTarget(ctx context.Context, cli *client.Client, ref, nodeID string) (explainTarget, error) {
	localRequested := nodeID == "" || nodeID == NodeID
	if localRequested {
		if cli == nil {
			if LighthouseMode != "hub" {
				return explainTarget{}, errDockerUnavailable
			}
		} else if insp, err := cli.ContainerInspect(ctx, ref, client.ContainerInspectOptions{}); err == nil {
			t := explainTarget{ID: insp.Container.ID, NodeID: NodeID, Running: insp.Container.State != nil && insp.Container.State.Running}
			t.Name = strings.TrimPrefix(insp.Container.Name, "/")
			if insp.Container.Config != nil {
				t.Image = insp.Container.Config.Image
			}
			return t, nil
		}
	}
	if LighthouseMode == "hub" {
		remote, _ := remoteContainers()
		for _, rc := range remote {
			if nodeID != "" && rc.NodeID != nodeID {
				continue
			}
			if rc.Name == ref || (len(ref) >= 12 && isLowerHex(ref) && strings.HasPrefix(rc.ID, ref)) {
				return explainTarget{ID: rc.ID, Name: rc.Name, Image: rc.Image, NodeID: rc.NodeID, Remote: true, Running: rc.State == "running"}, nil
			}
		}
	}
	return explainTarget{}, errExplainTargetNotFound
}

func newExplainFacts(ctx context.Context, cli *client.Client, user db.User, target explainTarget) *explainFacts {
	f := &explainFacts{ctx: ctx, cli: cli, user: user, target: target}
	if user.IsActive {
		claims := &UserClaims{ID: int(user.ID), Username: user.Username}
		if err := refreshClaimsFromDBOpts(claims, false); err == nil {
			f.claims = claims
		}
	}
	f.platform = isLightHouseSelfContainer(target.Name, target.Image)
	f.envExcluded = !f.platform && isExcludedContainer(target.Name, target.Image)
	f.patterns, f.unrestricted = buildVisibilityPatterns(user.IsRestrictedAccess, user.AllowedContainers, user.Team)
	for i := range f.patterns {
		if p := &f.patterns[i]; p.Compiled != nil && p.Compiled.MatchString(target.Name) {
			f.matched = p
			break
		}
	}
	return f
}

func (f *explainFacts) isAdmin() bool { return f.user.IsAdmin }

func (f *explainFacts) teamName() string {
	if f.user.Team != nil {
		return f.user.Team.Name
	}
	return ""
}

// explain builds the full response.
func (f *explainFacts) explain() map[string]interface{} {
	caps := make([]accessCapability, 0, len(accessCapabilities))
	for _, def := range accessCapabilities {
		caps = append(caps, f.capability(def.id, def.label))
	}

	patterns := make([]explainPatternView, 0, len(f.patterns))
	for _, p := range f.patterns {
		patterns = append(patterns, explainPatternView{
			Raw: p.Raw, Source: p.Source, Regex: p.Regex, Valid: p.Err == "", Error: p.Err,
			Matches: p.Compiled != nil && p.Compiled.MatchString(f.target.Name),
		})
	}

	var team interface{}
	if f.user.Team != nil {
		team = map[string]interface{}{"id": f.user.Team.ID, "name": f.user.Team.Name}
	}
	return map[string]interface{}{
		"user": map[string]interface{}{
			"id": f.user.ID, "username": f.user.Username, "is_admin": f.user.IsAdmin, "is_active": f.user.IsActive,
			"is_restricted": f.user.IsRestrictedAccess || f.user.Team != nil, "team": team,
		},
		"container": map[string]interface{}{
			"id": f.target.ID, "name": f.target.Name, "image": f.target.Image, "node_id": f.target.NodeID, "is_remote": f.target.Remote,
			"is_platform": f.platform, "is_excluded": f.envExcluded,
		},
		"patterns":     patterns,
		"capabilities": caps,
		"warnings":     f.warnings(),
		"server_toggles": map[string]bool{
			"allow_start": CanStart, "allow_stop": CanStop, "allow_restart": CanRestart, "allow_delete": CanDelete, "allow_shell": AllowShell,
		},
	}
}

// warnings are account-level findings worth an administrator's attention.
func (f *explainFacts) warnings() []string {
	var w []string
	u := f.user
	if u.Team != nil && !u.IsRestrictedAccess {
		w = append(w, fmt.Sprintf("%s is a member of team %q, which makes the account restricted to the visibility patterns even though its own \"restricted access\" setting is off.", u.Username, u.Team.Name))
	}
	if u.Team != nil && u.Team.AllowedContainers != "" && (u.AllowedContainers == "" || u.AllowedContainers == ".*") {
		w = append(w, fmt.Sprintf("The account's own pattern list (%q) is replaced by team %q's patterns instead of being combined with them.", u.AllowedContainers, u.Team.Name))
	}
	for _, p := range f.patterns {
		if p.Err != "" {
			w = append(w, fmt.Sprintf("Pattern %q is ignored by enforcement: %s.", p.Raw, p.Err))
		}
	}
	if !u.IsAdmin && f.platform && f.matched != nil {
		w = append(w, "A visibility pattern matches the LightHouse platform container: this account can view its details and logs (but not operate it).")
	}
	if !u.IsAdmin && !f.unrestricted && len(f.patterns) == 1 && f.patterns[0].Source == patternSourceDefault {
		w = append(w, "No visibility patterns are configured, so this restricted account sees no containers.")
	}
	return w
}

// handleGETAccessUsers lists accounts for the explainer's user picker.
func handleGETAccessUsers() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return nil
		}
		limit := 50
		if v, ok := parseUintParam(c.QueryParam("limit")); ok && v <= 100 {
			limit = int(v)
		}
		q := db.GormDB.Model(&db.User{}).Preload("Team").Order("username").Limit(limit)
		if term := strings.TrimSpace(c.QueryParam("q")); term != "" {
			if len(term) > 64 {
				return jsonError(c, http.StatusBadRequest, "q is too long")
			}
			q = q.Where("lower(username) LIKE ? ESCAPE '\\'", "%"+escapeLike(strings.ToLower(term))+"%")
		}
		var users []db.User
		if err := q.Find(&users).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to list users")
		}
		out := make([]map[string]interface{}, 0, len(users))
		for _, u := range users {
			entry := map[string]interface{}{
				"id": u.ID, "username": u.Username, "is_admin": u.IsAdmin, "is_active": u.IsActive, "team": nil,
				"team_id": u.TeamID, "is_restricted_access": u.IsRestrictedAccess, "allowed_containers": u.AllowedContainers,
			}
			if u.Team != nil {
				entry["team"] = u.Team.Name
			}
			out = append(out, entry)
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"users": out})
	}
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// maxExplainContainers bounds the container picker's list.
const maxExplainContainers = 2000

type explainContainerEntry struct {
	Name       string `json:"name"`
	Image      string `json:"image"`
	State      string `json:"state"`
	NodeID     string `json:"node_id"`
	IsRemote   bool   `json:"is_remote"`
	IsPlatform bool   `json:"is_platform"`
	IsExcluded bool   `json:"is_excluded"`
}

// handleGETAccessContainers lists every container the explainer can be asked
// about - on this node and, in hub mode, on the spokes - including the ones the
// platform hides, flagged as such. Administrators only.
func handleGETAccessContainers(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return nil
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 10*time.Second)
		defer cancel()
		all, unavailable, err := collectContainers(ctx, cli)
		switch {
		case errors.Is(err, errDockerUnavailable):
			return jsonError(c, http.StatusServiceUnavailable, "Docker unavailable")
		case err != nil:
			return jsonError(c, http.StatusInternalServerError, "Failed to list containers")
		}
		sort.Slice(all, func(i, j int) bool {
			if all[i].Name != all[j].Name {
				return all[i].Name < all[j].Name
			}
			return all[i].NodeID < all[j].NodeID
		})
		truncated := len(all) > maxExplainContainers
		if truncated {
			all = all[:maxExplainContainers]
		}
		entries := make([]explainContainerEntry, 0, len(all))
		for _, ctr := range all {
			platform := isLightHouseSelfContainer(ctr.Name, ctr.Image)
			entries = append(entries, explainContainerEntry{
				Name: ctr.Name, Image: ctr.Image, State: ctr.State, NodeID: ctr.NodeID, IsRemote: ctr.Remote,
				IsPlatform: platform, IsExcluded: !platform && isExcludedContainer(ctr.Name, ctr.Image),
			})
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"containers": entries, "truncated": truncated, "partial": len(unavailable) > 0, "unavailable_nodes": nonNil(unavailable),
		})
	}
}

// remoteSupports reports whether the node that owns a remote container
// announced a protocol capability.
func remoteSupports(nodeID, capability string) bool { return cluster.SpokeSupports(nodeID, capability) }
