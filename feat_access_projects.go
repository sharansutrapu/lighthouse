package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func init() {
	RegisterFeatureRoutes(registerAccessRoutes)
	RegisterFeatureWorker("access-discovery", runAccessDiscovery)
}

// registerAccessRoutes mounts the projects, ownership and access-explainer
// API on the authenticated /api group. Every handler checks the caller itself;
// the admin ones verify admin status against the database, not the token.
func registerAccessRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/projects", handleGETProjects(cli))
	r.GET("/projects/:id", handleGETProjectByID(cli))
	r.POST("/projects", handlePOSTProject())
	r.PUT("/projects/:id", handlePUTProject())
	r.DELETE("/projects/:id", handleDELETEProject())
	r.PUT("/resources/assignment", handlePUTAssignment())
	r.GET("/resources/ownership", handleGETOwnership(cli))

	r.GET("/admin/access/explain", handleGETAccessExplain(cli))
	r.POST("/admin/access/simulate", handlePOSTAccessSimulate(cli))
	r.GET("/admin/access/users", handleGETAccessUsers())
	r.GET("/admin/access/containers", handleGETAccessContainers(cli))
	r.GET("/admin/access/settings", handleGETAccessSettings())
	r.PUT("/admin/access/settings", handlePUTAccessSettings())
}

func jsonError(c echo.Context, status int, message string) error {
	return c.JSON(status, map[string]string{"error": message})
}

// liveCaller returns the authenticated caller with their permissions re-read
// from the database. When it returns false the response has been written.
func liveCaller(c echo.Context) (*UserClaims, bool) {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = jsonError(c, http.StatusUnauthorized, "Authentication required")
		return nil, false
	}
	fresh := *claims
	if err := refreshClaimsFromDBOpts(&fresh, false); err != nil {
		switch err.Error() {
		case "user not found":
			_ = jsonError(c, http.StatusUnauthorized, "Authentication required")
		case "account deactivated":
			_ = jsonError(c, http.StatusForbidden, "Account is not active")
		default:
			_ = jsonError(c, http.StatusInternalServerError, "Could not verify the account")
		}
		return nil, false
	}
	return &fresh, true
}

// liveAdmin is liveCaller for admin-only endpoints.
func liveAdmin(c echo.Context) (*UserClaims, bool) {
	claims, ok := liveCaller(c)
	if !ok {
		return nil, false
	}
	if !claims.IsAdmin {
		_ = jsonError(c, http.StatusForbidden, "Admin access required")
		return nil, false
	}
	return claims, true
}

// decodeStrictJSON reads a size-capped JSON body into dst, rejecting unknown
// fields and trailing data. On failure it has written the response.
func decodeStrictJSON(c echo.Context, dst interface{}, limit int64) bool {
	c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, limit)
	dec := json.NewDecoder(c.Request().Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(dst)
	if err == nil && dec.More() {
		err = errors.New("trailing data")
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			_ = jsonError(c, http.StatusRequestEntityTooLarge, "Request body is too large")
		} else {
			_ = jsonError(c, http.StatusBadRequest, "Invalid request body")
		}
		return false
	}
	return true
}

// visibleInventory lists the containers the caller may see, plus the nodes
// whose containers are unknown.
func visibleInventory(ctx context.Context, cli *client.Client, claims *UserClaims) ([]accessContainer, []string, *accessError) {
	all, unavailable, err := collectContainers(ctx, cli)
	if err != nil {
		return nil, nil, &accessError{Status: http.StatusInternalServerError, Message: "Failed to list containers"}
	}
	return visibleContainers(claims, all), unavailable, nil
}

// ─── projects ─────────────────────────────────────────────────────────────────

type projectCounts struct {
	Total   int `json:"total"`
	Running int `json:"running"`
	Stopped int `json:"stopped"`
}

// projectSummary is a project as listed: its metadata plus what the caller can
// see of it. The inline runbook is only sent with the single-project response.
type projectSummary struct {
	Project
	OwnerTeam    string         `json:"owner_team"`
	HasRunbook   bool           `json:"has_runbook"`
	Counts       projectCounts  `json:"counts"`
	Environments map[string]int `json:"environments"`
	Nodes        []string       `json:"nodes"`
}

type projectBucket struct {
	counts projectCounts
	envs   map[string]int
	nodes  map[string]struct{}
}

func (b *projectBucket) add(c accessContainer, o Ownership) {
	b.counts.Total++
	if c.State == "running" {
		b.counts.Running++
	} else {
		b.counts.Stopped++
	}
	b.envs[o.Environment]++
	b.nodes[c.NodeID] = struct{}{}
}

func teamNameMap() map[uint]string {
	var teams []db.Team
	names := map[uint]string{}
	if err := db.GormDB.Select("id", "name").Limit(maxTeamsInSnapshot).Find(&teams).Error; err == nil {
		for _, t := range teams {
			names[t.ID] = t.Name
		}
	}
	return names
}

// projectListing is the body of GET /api/projects and of the list_projects MCP
// tool.
type projectListing struct {
	Projects          []projectSummary `json:"projects"`
	Unassigned        int              `json:"unassigned"`
	VisibleContainers int              `json:"visible_containers"`
	Partial           bool             `json:"partial"`
	UnavailableNodes  []string         `json:"unavailable_nodes"`
}

// listProjectsFor lists projects for one caller. Counts come from the
// containers the caller can see; a project none of whose containers the caller
// can see does not exist for them (administrators see every project).
func listProjectsFor(ctx context.Context, cli *client.Client, claims *UserClaims) (*projectListing, *accessError) {
	visible, unavailable, aerr := visibleInventory(ctx, cli, claims)
	if aerr != nil {
		return nil, aerr
	}

	var projects []Project
	if err := db.GormDB.Order("name").Limit(maxProjects).Find(&projects).Error; err != nil {
		return nil, &accessError{Status: http.StatusInternalServerError, Message: "Failed to load projects"}
	}
	resolver := currentOwnershipResolver()
	buckets := map[uint]*projectBucket{}
	unassigned := 0
	for _, ctr := range visible {
		o := resolver.Resolve(kindContainer, ctr.Name, ctr.NodeID, ctr.Labels)
		if o.ProjectID == 0 {
			unassigned++
			continue
		}
		b := buckets[o.ProjectID]
		if b == nil {
			b = &projectBucket{envs: map[string]int{}, nodes: map[string]struct{}{}}
			buckets[o.ProjectID] = b
		}
		b.add(ctr, o)
	}

	teams := teamNameMap()
	summaries := make([]projectSummary, 0, len(projects))
	for _, p := range projects {
		b := buckets[p.ID]
		if b == nil && !claims.IsAdmin {
			continue
		}
		s := projectSummary{Project: p, Environments: map[string]int{}, Nodes: []string{}}
		s.HasRunbook = p.RunbookURL != "" || p.RunbookMarkdown != ""
		s.RunbookMarkdown = ""
		if p.OwnerTeamID != nil {
			s.OwnerTeam = teams[*p.OwnerTeamID]
		}
		if b != nil {
			s.Counts, s.Environments = b.counts, b.envs
			for node := range b.nodes {
				s.Nodes = append(s.Nodes, node)
			}
			sort.Strings(s.Nodes)
		}
		summaries = append(summaries, s)
	}
	return &projectListing{
		Projects: summaries, Unassigned: unassigned, VisibleContainers: len(visible),
		Partial: len(unavailable) > 0, UnavailableNodes: nonNil(unavailable),
	}, nil
}

// handleGETProjects lists the projects the caller can see.
func handleGETProjects(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()
		listing, aerr := listProjectsFor(ctx, cli, claims)
		if aerr != nil {
			return jsonError(c, aerr.Status, aerr.Message)
		}
		return c.JSON(http.StatusOK, listing)
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// projectContainer is one workload of a project as the caller sees it.
type projectContainer struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Image       string `json:"image"`
	State       string `json:"state"`
	Status      string `json:"status"`
	NodeID      string `json:"node_id"`
	IsRemote    bool   `json:"is_remote"`
	Environment string `json:"environment"`
	OwnerTeam   string `json:"owner_team"`
	Source      string `json:"source"`
}

const maxProjectContainers = 500

// handleGETProjectByID returns one project with the containers the caller can
// see in it. A project the caller has no visible container in is reported as
// not found, exactly like one that does not exist.
func handleGETProjectByID(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		id, valid := parseUintParam(c.Param("id"))
		if !valid {
			return jsonError(c, http.StatusBadRequest, "Invalid project ID")
		}
		var p Project
		if err := db.GormDB.Where("id = ?", id).First(&p).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return jsonError(c, http.StatusNotFound, "Project not found")
			}
			return jsonError(c, http.StatusInternalServerError, "Failed to load project")
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()
		visible, unavailable, aerr := visibleInventory(ctx, cli, claims)
		if aerr != nil {
			return jsonError(c, aerr.Status, aerr.Message)
		}

		resolver := currentOwnershipResolver()
		var containers []projectContainer
		counts := projectCounts{}
		envs := map[string]int{}
		truncated := false
		for _, ctr := range visible {
			o := resolver.Resolve(kindContainer, ctr.Name, ctr.NodeID, ctr.Labels)
			if o.ProjectID != p.ID {
				continue
			}
			counts.Total++
			if ctr.State == "running" {
				counts.Running++
			} else {
				counts.Stopped++
			}
			envs[o.Environment]++
			if len(containers) >= maxProjectContainers {
				truncated = true
				continue
			}
			shortID := ctr.ID
			if len(shortID) > 12 {
				shortID = shortID[:12]
			}
			containers = append(containers, projectContainer{
				ID: shortID, Name: ctr.Name, Image: ctr.Image, State: ctr.State, Status: ctr.Status,
				NodeID: ctr.NodeID, IsRemote: ctr.Remote, Environment: o.Environment, OwnerTeam: o.OwnerTeam, Source: o.Source,
			})
		}
		if counts.Total == 0 && !claims.IsAdmin {
			return jsonError(c, http.StatusNotFound, "Project not found")
		}
		sort.Slice(containers, func(i, j int) bool {
			if containers[i].Name != containers[j].Name {
				return containers[i].Name < containers[j].Name
			}
			return containers[i].NodeID < containers[j].NodeID
		})

		ownerTeam := ""
		if p.OwnerTeamID != nil {
			ownerTeam = teamNameMap()[*p.OwnerTeamID]
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"project":           p,
			"owner_team":        ownerTeam,
			"counts":            counts,
			"environments":      envs,
			"containers":        nonNilContainers(containers),
			"truncated":         truncated,
			"partial":           len(unavailable) > 0,
			"unavailable_nodes": nonNil(unavailable),
		})
	}
}

func nonNilContainers(c []projectContainer) []projectContainer {
	if c == nil {
		return []projectContainer{}
	}
	return c
}

// ownerTeamExists checks that a referenced team is real.
func ownerTeamExists(id *uint) bool {
	if id == nil {
		return true
	}
	var n int64
	return db.GormDB.Model(&db.Team{}).Where("id = ?", *id).Count(&n).Error == nil && n > 0
}

func projectNameTaken(name string, exceptID uint) bool {
	var n int64
	q := db.GormDB.Model(&Project{}).Where("lower(name) = ?", strings.ToLower(name))
	if exceptID != 0 {
		q = q.Where("id <> ?", exceptID)
	}
	return q.Count(&n).Error != nil || n > 0
}

func handlePOSTProject() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var in projectInput
		if !decodeStrictJSON(c, &in, projectBodyLimit) {
			return nil
		}
		clean, err := in.validate()
		if err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		if !ownerTeamExists(clean.OwnerTeamID) {
			return jsonError(c, http.StatusBadRequest, "owner_team_id does not match a team")
		}
		var total int64
		if err := db.GormDB.Model(&Project{}).Count(&total).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to create project")
		}
		if total >= maxProjects {
			return jsonError(c, http.StatusConflict, "The project limit has been reached; delete unused projects first")
		}
		if projectNameTaken(clean.Name, 0) {
			return jsonError(c, http.StatusConflict, "A project with this name already exists")
		}
		p := Project{
			Name: clean.Name, Description: clean.Description, RunbookURL: clean.RunbookURL, RunbookMarkdown: clean.RunbookMarkdown,
			RepoURL: clean.RepoURL, DashboardURL: clean.DashboardURL, Tier: clean.Tier, OwnerTeamID: clean.OwnerTeamID,
		}
		if err := db.GormDB.Create(&p).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to create project")
		}
		unignoreProjectName(p.Name)
		invalidateOwnership()
		logAudit(claims.ID, claims.Username, "PROJECT_CREATE", "Project:"+p.Name, "Success", "Administrator created a project")
		return c.JSON(http.StatusCreated, p)
	}
}

func handlePUTProject() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		id, valid := parseUintParam(c.Param("id"))
		if !valid {
			return jsonError(c, http.StatusBadRequest, "Invalid project ID")
		}
		var in projectInput
		if !decodeStrictJSON(c, &in, projectBodyLimit) {
			return nil
		}
		clean, err := in.validate()
		if err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		if !ownerTeamExists(clean.OwnerTeamID) {
			return jsonError(c, http.StatusBadRequest, "owner_team_id does not match a team")
		}
		var p Project
		if err := db.GormDB.Where("id = ?", id).First(&p).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return jsonError(c, http.StatusNotFound, "Project not found")
			}
			return jsonError(c, http.StatusInternalServerError, "Failed to load project")
		}
		if projectNameTaken(clean.Name, p.ID) {
			return jsonError(c, http.StatusConflict, "A project with this name already exists")
		}
		// Every field is written (including empty ones) and the project stops
		// being "auto-discovered": from now on it is a human's.
		updates := map[string]interface{}{
			"name": clean.Name, "description": clean.Description, "runbook_url": clean.RunbookURL, "runbook_markdown": clean.RunbookMarkdown,
			"repo_url": clean.RepoURL, "dashboard_url": clean.DashboardURL, "tier": clean.Tier, "owner_team_id": clean.OwnerTeamID,
			"auto_discovered": false,
		}
		if err := db.GormDB.Model(&Project{}).Where("id = ?", p.ID).Updates(updates).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to update project")
		}
		unignoreProjectName(clean.Name)
		invalidateOwnership()
		logAudit(claims.ID, claims.Username, "PROJECT_UPDATE", "Project:"+clean.Name, "Success", "Administrator edited a project")
		if err := db.GormDB.Where("id = ?", p.ID).First(&p).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to load project")
		}
		return c.JSON(http.StatusOK, p)
	}
}

// handleDELETEProject removes a project and detaches its assignments (an
// assignment that then overrides nothing is removed). The name is remembered so
// discovery does not bring the project straight back while its containers still
// carry the label; creating a project of that name again clears the memory.
func handleDELETEProject() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		id, valid := parseUintParam(c.Param("id"))
		if !valid {
			return jsonError(c, http.StatusBadRequest, "Invalid project ID")
		}
		var p Project
		if err := db.GormDB.Where("id = ?", id).First(&p).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return jsonError(c, http.StatusNotFound, "Project not found")
			}
			return jsonError(c, http.StatusInternalServerError, "Failed to load project")
		}
		err := db.GormDB.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&ResourceAssignment{}).Where("project_id = ?", p.ID).Update("project_id", nil).Error; err != nil {
				return err
			}
			if err := tx.Where("project_id IS NULL AND environment = ? AND owner_team_id IS NULL", "").Delete(&ResourceAssignment{}).Error; err != nil {
				return err
			}
			return tx.Where("id = ?", p.ID).Delete(&Project{}).Error
		})
		if err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to delete project")
		}
		ignoreProjectName(p.Name)
		invalidateOwnership()
		logAudit(claims.ID, claims.Username, "PROJECT_DELETE", "Project:"+p.Name, "Success", "Administrator deleted a project")
		return c.NoContent(http.StatusNoContent)
	}
}

// ─── manual assignments ───────────────────────────────────────────────────────

// handlePUTAssignment sets (or, when it overrides nothing, removes) the manual
// assignment of one resource. It is an upsert, so repeating a request is
// harmless.
func handlePUTAssignment() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var in assignmentInput
		if !decodeStrictJSON(c, &in, assignmentBodyLimit) {
			return nil
		}
		clean, err := in.validate()
		if err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		if clean.ProjectID != nil {
			var n int64
			if db.GormDB.Model(&Project{}).Where("id = ?", *clean.ProjectID).Count(&n).Error != nil || n == 0 {
				return jsonError(c, http.StatusBadRequest, "project_id does not match a project")
			}
		}
		if !ownerTeamExists(clean.OwnerTeamID) {
			return jsonError(c, http.StatusBadRequest, "owner_team_id does not match a team")
		}
		target := clean.Kind + ":" + clean.Name
		if clean.NodeID != "" {
			target += "@" + clean.NodeID
		}

		if clean.empty() {
			res := db.GormDB.Where("kind = ? AND name = ? AND node_id = ?", clean.Kind, clean.Name, clean.NodeID).Delete(&ResourceAssignment{})
			if res.Error != nil {
				return jsonError(c, http.StatusInternalServerError, "Failed to clear assignment")
			}
			invalidateOwnership()
			logAudit(claims.ID, claims.Username, "RESOURCE_ASSIGNMENT_CLEAR", target, "Success", "Administrator cleared a manual assignment")
			return c.JSON(http.StatusOK, map[string]interface{}{"cleared": res.RowsAffected > 0})
		}

		var exists int64
		db.GormDB.Model(&ResourceAssignment{}).Where("kind = ? AND name = ? AND node_id = ?", clean.Kind, clean.Name, clean.NodeID).Count(&exists)
		if exists == 0 {
			var total int64
			if err := db.GormDB.Model(&ResourceAssignment{}).Count(&total).Error; err != nil {
				return jsonError(c, http.StatusInternalServerError, "Failed to save assignment")
			}
			if total >= maxAssignments {
				return jsonError(c, http.StatusConflict, "The assignment limit has been reached; clear unused assignments first")
			}
		}
		row := ResourceAssignment{Kind: clean.Kind, Name: clean.Name, NodeID: clean.NodeID, ProjectID: clean.ProjectID, Environment: clean.Environment, OwnerTeamID: clean.OwnerTeamID}
		err = db.GormDB.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "kind"}, {Name: "name"}, {Name: "node_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"project_id", "environment", "owner_team_id", "updated_at"}),
		}).Create(&row).Error
		if err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to save assignment")
		}
		invalidateOwnership()
		logAudit(claims.ID, claims.Username, "RESOURCE_ASSIGNMENT_SET", target, "Success", "Administrator set a manual assignment")
		return c.JSON(http.StatusOK, map[string]interface{}{
			"kind": clean.Kind, "name": clean.Name, "node_id": clean.NodeID,
			"project_id": clean.ProjectID, "environment": clean.Environment, "owner_team_id": clean.OwnerTeamID,
		})
	}
}

// ─── ownership of one resource ────────────────────────────────────────────────

// ownershipAnswer is the body of GET /api/resources/ownership and of the
// get_ownership MCP tool.
type ownershipAnswer struct {
	Kind      string       `json:"kind"`
	Name      string       `json:"name"`
	NodeID    string       `json:"node_id"`
	Ownership Ownership    `json:"ownership"`
	Project   *projectLink `json:"project"`
}

// lookupOwnership answers "who owns this?" for one resource the caller can see.
// A resource the caller cannot see is reported as not found, exactly like one
// that does not exist.
func lookupOwnership(ctx context.Context, cli *client.Client, claims *UserClaims, kind, name, nodeID string) (*ownershipAnswer, *accessError) {
	kind, name, nodeID = strings.ToLower(strings.TrimSpace(kind)), strings.TrimSpace(name), strings.TrimSpace(nodeID)
	switch {
	case !resourceKinds[kind]:
		return nil, &accessError{Status: http.StatusBadRequest, Message: "kind must be container, stack, volume, network or image"}
	case name == "" || len(name) > maxResourceNameLen || !resourceRe.MatchString(name):
		return nil, &accessError{Status: http.StatusBadRequest, Message: "name is missing or not a valid resource name"}
	case nodeID != "" && (len(nodeID) > maxNodeIDLen || !nodeIDRe.MatchString(nodeID)):
		return nil, &accessError{Status: http.StatusBadRequest, Message: "node_id is not a valid node name"}
	}

	visible, _, aerr := visibleInventory(ctx, cli, claims)
	if aerr != nil {
		return nil, aerr
	}
	target, found := findVisibleResource(claims, visible, kind, name, nodeID)
	if !found {
		return nil, &accessError{Status: http.StatusNotFound, Message: "Resource not found"}
	}

	own := ResolveOwnership(kind, target.name, target.nodeID, target.labels)
	answer := &ownershipAnswer{Kind: kind, Name: target.name, NodeID: target.nodeID, Ownership: own}
	if own.ProjectID != 0 {
		var p Project
		if err := db.GormDB.Where("id = ?", own.ProjectID).First(&p).Error; err == nil {
			answer.Project = &projectLink{
				ID: p.ID, Name: p.Name, Description: p.Description, Tier: p.Tier, RunbookURL: p.RunbookURL,
				HasRunbook: p.RunbookURL != "" || p.RunbookMarkdown != "", RepoURL: p.RepoURL, DashboardURL: p.DashboardURL,
			}
		}
	}
	return answer, nil
}

// handleGETOwnership answers "who owns this?" for one resource the caller can
// see.
func handleGETOwnership(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()
		answer, aerr := lookupOwnership(ctx, cli, claims, c.QueryParam("kind"), c.QueryParam("name"), c.QueryParam("node_id"))
		if aerr != nil {
			return jsonError(c, aerr.Status, aerr.Message)
		}
		return c.JSON(http.StatusOK, answer)
	}
}

// projectLink is the part of a project shown next to a resource: enough to
// reach its runbook, repository and dashboard.
type projectLink struct {
	ID           uint   `json:"id"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	Tier         string `json:"tier"`
	RunbookURL   string `json:"runbook_url"`
	HasRunbook   bool   `json:"has_runbook"`
	RepoURL      string `json:"repo_url"`
	DashboardURL string `json:"dashboard_url"`
}

type ownershipTarget struct {
	name   string
	nodeID string
	labels map[string]string
}

// findVisibleResource locates a resource among the caller's visible
// containers, or - for administrators, who see everything - accepts it as
// named. A container is matched by name or by (the start of) its ID; volumes,
// networks and images are visible while a visible container uses them; a stack
// is visible while a visible container belongs to its Compose project.
func findVisibleResource(claims *UserClaims, visible []accessContainer, kind, name, nodeID string) (ownershipTarget, bool) {
	sameNode := func(c accessContainer) bool { return nodeID == "" || c.NodeID == nodeID }
	switch kind {
	case kindContainer:
		for _, c := range visible {
			if sameNode(c) && (c.Name == name || (len(name) >= 12 && isLowerHex(name) && strings.HasPrefix(c.ID, name))) {
				return ownershipTarget{c.Name, c.NodeID, c.Labels}, true
			}
		}
		return ownershipTarget{}, false
	case kindStack:
		for _, c := range visible {
			if sameNode(c) && strings.EqualFold(c.Labels[labelComposeProject], name) {
				return ownershipTarget{name, nodeID, nil}, true
			}
		}
	case kindVolume:
		for _, c := range visible {
			for _, v := range c.Volumes {
				if sameNode(c) && v == name {
					return ownershipTarget{name, c.NodeID, nil}, true
				}
			}
		}
	case kindNetwork:
		for _, c := range visible {
			for _, n := range c.Networks {
				if sameNode(c) && (n.Name == name || (n.ID != "" && n.ID == name)) {
					return ownershipTarget{name, c.NodeID, nil}, true
				}
			}
		}
	case kindImage:
		ref := canonicalImageRef(name)
		for _, c := range visible {
			if sameNode(c) && (canonicalImageRef(c.Image) == ref || (c.ImageID != "" && c.ImageID == name)) {
				return ownershipTarget{name, c.NodeID, nil}, true
			}
		}
	}
	if claims.IsAdmin {
		return ownershipTarget{name, nodeID, nil}, true
	}
	return ownershipTarget{}, false
}

// ─── discovery bookkeeping ────────────────────────────────────────────────────

const settingIgnoredProjects = "access.ignored_projects"

const maxIgnoredProjects = 500

func ignoredProjectNames() map[string]bool {
	var names []string
	GetFeatureSettingJSON(settingIgnoredProjects, &names)
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	return set
}

func storeIgnoredProjects(names []string) {
	if len(names) > maxIgnoredProjects {
		names = names[len(names)-maxIgnoredProjects:]
	}
	_ = SetFeatureSettingJSON(settingIgnoredProjects, names)
}

func ignoreProjectName(name string) {
	var names []string
	GetFeatureSettingJSON(settingIgnoredProjects, &names)
	lower := strings.ToLower(name)
	for _, n := range names {
		if n == lower {
			return
		}
	}
	storeIgnoredProjects(append(names, lower))
}

func unignoreProjectName(name string) {
	var names []string
	if !GetFeatureSettingJSON(settingIgnoredProjects, &names) {
		return
	}
	lower := strings.ToLower(name)
	kept := names[:0]
	for _, n := range names {
		if n != lower {
			kept = append(kept, n)
		}
	}
	if len(kept) != len(names) {
		storeIgnoredProjects(kept)
	}
}
