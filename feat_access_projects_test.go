package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Extra users of the projects tests.
const (
	accShopper = 9211 // ^shop-.*$
	accPayer   = 9212 // ^pay-api$
)

const projectsContainersJSON = `[
 {"Id":"a1b2c3d40001","Names":["/shop-web"],"Image":"nginx:alpine","State":"running","Status":"Up 1h",
  "Labels":{"com.docker.compose.project":"shop","lighthouse.env":"production","lighthouse.owner":"Payments"}},
 {"Id":"a1b2c3d40002","Names":["/shop-db"],"Image":"postgres:16","State":"exited","Status":"Exited","Labels":{"com.docker.compose.project":"shop"}},
 {"Id":"a1b2c3d40003","Names":["/pay-api"],"Image":"pay:1","State":"running","Status":"Up","Labels":{"com.docker.compose.project":"payments","lighthouse.env":"stg"}},
 {"Id":"a1b2c3d40004","Names":["/lighthouse"],"Image":"lighthouse:latest","State":"running","Status":"Up","Labels":{"com.docker.compose.project":"lighthouse"}},
 {"Id":"a1b2c3d40005","Names":["/secret-internal"],"Image":"vault:1","State":"running","Status":"Up","Labels":{"com.docker.compose.project":"vaultproj"}},
 {"Id":"a1b2c3d40006","Names":["/lonely"],"Image":"alpine","State":"running","Status":"Up"}
]`

type projectsFixture struct {
	shop, pay, vault, empty, platformRow Project
}

func setupProjectsAPI(t *testing.T) (projectsFixture, func(user int, method, path, body string) *responseView) {
	t.Helper()
	accessEnv(t)
	setupAccessDB(t)
	seedAccessUser(t, db.User{ID: accShopper, IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^shop-.*$"})
	seedAccessUser(t, db.User{ID: accPayer, IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^pay-api$"})
	patternGeneration.Add(1)

	d, cli := newAccessDocker(t)
	d.containersJSON = projectsContainersJSON
	e := newAccessEcho(cli, registerAccessRoutes)

	fx := projectsFixture{
		shop:        Project{Name: "shop", Description: "storefront", Tier: "high"},
		pay:         Project{Name: "payments"},
		vault:       Project{Name: "vaultproj"},
		empty:       Project{Name: "empty-one"},
		platformRow: Project{Name: "lighthouse"},
	}
	for _, p := range []*Project{&fx.shop, &fx.pay, &fx.vault, &fx.empty, &fx.platformRow} {
		require.NoError(t, db.GormDB.Create(p).Error)
	}
	invalidateOwnership()
	return fx, func(user int, method, path, body string) *responseView {
		rec := accessCall(e, user, method, path, body)
		return &responseView{Code: rec.Code, Body: rec.Body.Bytes(), Header: rec.Header()}
	}
}

// responseView is the part of a recorded response the tests read.
type responseView struct {
	Code   int
	Body   []byte
	Header http.Header
}

func (r *responseView) json(t *testing.T, v interface{}) {
	t.Helper()
	require.NoError(t, json.Unmarshal(r.Body, v), string(r.Body))
}

func (r *responseView) String() string { return string(r.Body) }

type projectListResponse struct {
	Projects []struct {
		ID           uint           `json:"id"`
		Name         string         `json:"name"`
		OwnerTeam    string         `json:"owner_team"`
		HasRunbook   bool           `json:"has_runbook"`
		Runbook      string         `json:"runbook_markdown"`
		Counts       projectCounts  `json:"counts"`
		Environments map[string]int `json:"environments"`
	} `json:"projects"`
	Unassigned        int      `json:"unassigned"`
	VisibleContainers int      `json:"visible_containers"`
	Partial           bool     `json:"partial"`
	UnavailableNodes  []string `json:"unavailable_nodes"`
}

func (l projectListResponse) names() []string {
	names := []string{}
	for _, p := range l.Projects {
		names = append(names, p.Name)
	}
	return names
}

// Counts and the project list are computed from the caller's visible
// containers only; a project with nothing visible does not exist for them.
func TestProjectsList_IsScopedToVisibleContainers(t *testing.T) {
	fx, call := setupProjectsAPI(t)
	require.NoError(t, db.GormDB.Model(&Project{}).Where("id = ?", fx.shop.ID).Update("runbook_markdown", "# secret runbook").Error)
	invalidateOwnership()

	list := func(user int) projectListResponse {
		rec := call(user, http.MethodGet, "/api/projects", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.String())
		var out projectListResponse
		rec.json(t, &out)
		return out
	}

	admin := list(accAdmin)
	assert.ElementsMatch(t, []string{"shop", "payments", "vaultproj", "empty-one", "lighthouse"}, admin.names(), "administrators see every project")
	byName := map[string]int{}
	for _, p := range admin.Projects {
		byName[p.Name] = p.Counts.Total
		assert.Empty(t, p.Runbook, "the list never carries the inline runbook")
	}
	assert.Equal(t, map[string]int{"shop": 2, "payments": 1, "vaultproj": 0, "empty-one": 0, "lighthouse": 1}, byName, "the excluded container is invisible even to administrators")
	assert.Equal(t, 1, admin.Unassigned, "lonely belongs to no project")

	shopper := list(accShopper)
	assert.Equal(t, []string{"shop"}, shopper.names())
	assert.Equal(t, projectCounts{Total: 2, Running: 1, Stopped: 1}, shopper.Projects[0].Counts)
	assert.Equal(t, map[string]int{"prod": 1, "": 1}, shopper.Projects[0].Environments, "environment values are normalised")
	assert.Equal(t, 2, shopper.VisibleContainers)
	assert.Zero(t, shopper.Unassigned)
	assert.True(t, shopper.Projects[0].HasRunbook)

	assert.Equal(t, []string{"payments"}, list(accPayer).names())

	matchAll := list(accMatchAll)
	assert.ElementsMatch(t, []string{"shop", "payments"}, matchAll.names(), "the platform and excluded containers never make a project visible to a non-admin")
	assert.Equal(t, 1, matchAll.Unassigned)
	assert.Equal(t, 4, matchAll.VisibleContainers)

	nobody := list(accNoPatterns)
	assert.Empty(t, nobody.Projects)
	assert.JSONEq(t, `[]`, mustMarshal(t, nobody.Projects))
	assert.Zero(t, nobody.VisibleContainers)

	assert.Equal(t, http.StatusUnauthorized, call(0, http.MethodGet, "/api/projects", "").Code)
	assert.Equal(t, http.StatusForbidden, call(accInactive, http.MethodGet, "/api/projects", "").Code)
}

func mustMarshal(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

func TestProjectDetail_ShowsOnlyVisibleContainers(t *testing.T) {
	fx, call := setupProjectsAPI(t)

	type detail struct {
		Project    Project            `json:"project"`
		OwnerTeam  string             `json:"owner_team"`
		Counts     projectCounts      `json:"counts"`
		Containers []projectContainer `json:"containers"`
	}
	get := func(user int, id uint) (*responseView, detail) {
		rec := call(user, http.MethodGet, fmt.Sprintf("/api/projects/%d", id), "")
		var d detail
		if rec.Code == http.StatusOK {
			rec.json(t, &d)
		}
		return rec, d
	}

	rec, d := get(accShopper, fx.shop.ID)
	require.Equal(t, http.StatusOK, rec.Code, rec.String())
	require.Len(t, d.Containers, 2)
	assert.Equal(t, "shop-db", d.Containers[0].Name)
	assert.Equal(t, "exited", d.Containers[0].State)
	assert.Equal(t, "shop-web", d.Containers[1].Name)
	assert.Equal(t, "prod", d.Containers[1].Environment)
	assert.Equal(t, "Payments", d.Containers[1].OwnerTeam)
	assert.Equal(t, "label", d.Containers[1].Source)
	assert.Equal(t, "a1b2c3d40001", d.Containers[1].ID)

	hidden, _ := get(accShopper, fx.pay.ID)
	missing, _ := get(accShopper, 999999)
	assert.Equal(t, http.StatusNotFound, hidden.Code)
	assert.Equal(t, missing.String(), hidden.String(), "a hidden project looks exactly like one that does not exist")
	emptyForUser, _ := get(accShopper, fx.empty.ID)
	assert.Equal(t, http.StatusNotFound, emptyForUser.Code)
	emptyForAdmin, _ := get(accAdmin, fx.empty.ID)
	assert.Equal(t, http.StatusOK, emptyForAdmin.Code)

	_, adminShop := get(accAdmin, fx.shop.ID)
	assert.Len(t, adminShop.Containers, 2)
	_, matchAllPay := get(accMatchAll, fx.pay.ID)
	assert.Len(t, matchAllPay.Containers, 1)
	platform, _ := get(accMatchAll, fx.platformRow.ID)
	assert.Equal(t, http.StatusNotFound, platform.Code, "a non-admin cannot reach the platform container through its project")
	_, platformAdmin := get(accAdmin, fx.platformRow.ID)
	assert.Len(t, platformAdmin.Containers, 1)

	for _, bad := range []string{"abc", "0", "-1", "1;DROP%20TABLE%20projects", "99999999999999999999", "1%20OR%201=1", "1.5"} {
		rec := call(accAdmin, http.MethodGet, "/api/projects/"+bad, "")
		assert.Equal(t, http.StatusBadRequest, rec.Code, "id %q", bad)
	}
}

func TestProjectsAPI_WritesAreAdminOnly(t *testing.T) {
	fx, call := setupProjectsAPI(t)
	body := `{"name":"intruder"}`
	assignment := `{"kind":"container","name":"shop-web","environment":"dev"}`
	for _, user := range []int{0, accWebOnly, accTeamDB, accMatchAll, accHealth, accInactive} {
		for _, tc := range []struct{ method, path, body string }{
			{http.MethodPost, "/api/projects", body},
			{http.MethodPut, fmt.Sprintf("/api/projects/%d", fx.shop.ID), body},
			{http.MethodDelete, fmt.Sprintf("/api/projects/%d", fx.shop.ID), ""},
			{http.MethodPut, "/api/resources/assignment", assignment},
			{http.MethodGet, "/api/admin/access/explain?user_id=1&container=web", ""},
			{http.MethodPost, "/api/admin/access/simulate", `{"allowed_containers":"web"}`},
			{http.MethodGet, "/api/admin/access/users", ""},
		} {
			rec := call(user, tc.method, tc.path, tc.body)
			want := http.StatusForbidden
			if user == 0 {
				want = http.StatusUnauthorized
			}
			assert.Equal(t, want, rec.Code, "user %d %s %s", user, tc.method, tc.path)
		}
	}
	var n int64
	db.GormDB.Model(&Project{}).Count(&n)
	assert.EqualValues(t, 5, n, "nothing may have been created, changed or deleted")
	db.GormDB.Model(&ResourceAssignment{}).Count(&n)
	assert.Zero(t, n)
}

func TestProjectsAPI_AdminLifecycle(t *testing.T) {
	fx, call := setupProjectsAPI(t)
	require.NoError(t, db.GormDB.Create(&db.Team{ID: 77, Name: "sre-ops"}).Error)

	create := `{"name":"Billing API","description":"invoices","tier":"Critical","owner_team_id":77,"runbook_url":"https://wiki.example.com/billing","runbook_markdown":"# Steps\n1. restart","repo_url":"https://git.example.com/billing","dashboard_url":"https://grafana.example.com/d/b"}`
	rec := call(accAdmin, http.MethodPost, "/api/projects", create)
	require.Equal(t, http.StatusCreated, rec.Code, rec.String())
	var created Project
	rec.json(t, &created)
	assert.Equal(t, "Billing API", created.Name)
	assert.Equal(t, "critical", created.Tier)
	assert.False(t, created.AutoDiscovered)

	assert.Equal(t, http.StatusConflict, call(accAdmin, http.MethodPost, "/api/projects", strings.ReplaceAll(create, "Billing API", "billing api")).Code, "names are unique ignoring case; a replayed request must not duplicate")

	update := `{"name":"Billing","description":"","tier":"","owner_team_id":null,"runbook_url":"","runbook_markdown":"","repo_url":"","dashboard_url":""}`
	rec = call(accAdmin, http.MethodPut, fmt.Sprintf("/api/projects/%d", created.ID), update)
	require.Equal(t, http.StatusOK, rec.Code, rec.String())
	var updated Project
	rec.json(t, &updated)
	assert.Equal(t, "Billing", updated.Name)
	assert.Empty(t, updated.Description, "empty values must be written, not skipped")
	assert.Nil(t, updated.OwnerTeamID)
	assert.Empty(t, updated.RunbookURL)

	// An auto-discovered project becomes human-owned on the first edit.
	var discovered Project
	require.NoError(t, db.GormDB.Create(&Project{Name: "found", AutoDiscovered: true}).Error)
	require.NoError(t, db.GormDB.Where("name = ?", "found").First(&discovered).Error)
	require.True(t, discovered.AutoDiscovered)
	require.Equal(t, http.StatusOK, call(accAdmin, http.MethodPut, fmt.Sprintf("/api/projects/%d", discovered.ID), `{"name":"found","description":"mine"}`).Code)
	require.NoError(t, db.GormDB.First(&discovered, discovered.ID).Error)
	assert.False(t, discovered.AutoDiscovered)

	assert.Equal(t, http.StatusConflict, call(accAdmin, http.MethodPut, fmt.Sprintf("/api/projects/%d", created.ID), `{"name":"SHOP"}`).Code, "renaming onto another project is refused")
	assert.Equal(t, http.StatusNotFound, call(accAdmin, http.MethodPut, "/api/projects/987654", `{"name":"x"}`).Code)
	assert.Equal(t, http.StatusNotFound, call(accAdmin, http.MethodDelete, "/api/projects/987654", "").Code)

	assert.Equal(t, http.StatusNoContent, call(accAdmin, http.MethodDelete, fmt.Sprintf("/api/projects/%d", fx.empty.ID), "").Code)
	assert.Equal(t, http.StatusNotFound, call(accAdmin, http.MethodGet, fmt.Sprintf("/api/projects/%d", fx.empty.ID), "").Code)

	for _, action := range []string{"PROJECT_CREATE", "PROJECT_UPDATE", "PROJECT_DELETE"} {
		var n int64
		db.GormDB.Model(&db.AuditLog{}).Where("action = ?", action).Count(&n)
		assert.NotZero(t, n, "%s must be audited", action)
	}
}

func TestProjectsAPI_RejectsHostileInput(t *testing.T) {
	fx, call := setupProjectsAPI(t)
	huge := `{"name":"big","runbook_markdown":"` + strings.Repeat("x", projectBodyLimit) + `"}`
	tests := []struct {
		name string
		body string
		want int
	}{
		{"not JSON", `name=x`, http.StatusBadRequest},
		{"empty body", ``, http.StatusBadRequest},
		{"array", `[]`, http.StatusBadRequest},
		{"unknown field", `{"name":"x","is_admin":true}`, http.StatusBadRequest},
		{"trailing data", `{"name":"x"}{"name":"y"}`, http.StatusBadRequest},
		{"wrong type", `{"name":123}`, http.StatusBadRequest},
		{"negative team id", `{"name":"x","owner_team_id":-1}`, http.StatusBadRequest},
		{"unknown team", `{"name":"x","owner_team_id":424242}`, http.StatusBadRequest},
		{"javascript link", `{"name":"x","runbook_url":"javascript:alert(1)"}`, http.StatusBadRequest},
		{"credentials in link", `{"name":"x","repo_url":"https://u:p@h.example.com"}`, http.StatusBadRequest},
		{"markup in name", `{"name":"<img src=x onerror=alert(1)>"}`, http.StatusBadRequest},
		{"oversized body", huge, http.StatusRequestEntityTooLarge},
		{"too-long description", `{"name":"x","description":"` + strings.Repeat("d", 501) + `"}`, http.StatusBadRequest},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			rec := call(accAdmin, http.MethodPost, "/api/projects", tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.String())
			rec = call(accAdmin, http.MethodPut, fmt.Sprintf("/api/projects/%d", fx.shop.ID), tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.String())
		})
	}
	var shop Project
	require.NoError(t, db.GormDB.First(&shop, fx.shop.ID).Error)
	assert.Equal(t, "storefront", shop.Description, "rejected updates must not change anything")
}

func TestProjectsAPI_ProjectLimit(t *testing.T) {
	_, call := setupProjectsAPI(t)
	var rows []Project
	for i := 0; i < maxProjects-5; i++ {
		rows = append(rows, Project{Name: fmt.Sprintf("bulk-%d", i)})
	}
	require.NoError(t, db.GormDB.CreateInBatches(&rows, 100).Error)
	assert.Equal(t, http.StatusConflict, call(accAdmin, http.MethodPost, "/api/projects", `{"name":"one-too-many"}`).Code)
}

func TestAssignmentAPI_SetOverrideClearAndCascade(t *testing.T) {
	fx, call := setupProjectsAPI(t)
	require.NoError(t, db.GormDB.Create(&db.Team{ID: 78, Name: "ops"}).Error)

	own := func(user int, query string) (int, Ownership, map[string]interface{}) {
		rec := call(user, http.MethodGet, "/api/resources/ownership?"+query, "")
		var body struct {
			Ownership Ownership              `json:"ownership"`
			Project   map[string]interface{} `json:"project"`
		}
		if rec.Code == http.StatusOK {
			rec.json(t, &body)
		}
		return rec.Code, body.Ownership, body.Project
	}

	code, o, project := own(accAdmin, "kind=container&name=shop-web")
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, "shop", o.Project)
	assert.Equal(t, "prod", o.Environment)
	assert.Equal(t, "label", o.Source)
	assert.Equal(t, "high", project["tier"])
	assert.NotContains(t, project, "runbook_markdown")

	set := fmt.Sprintf(`{"kind":"container","name":"shop-web","project_id":%d,"environment":"Staging","owner_team_id":78}`, fx.pay.ID)
	rec := call(accAdmin, http.MethodPut, "/api/resources/assignment", set)
	require.Equal(t, http.StatusOK, rec.Code, rec.String())
	require.Equal(t, http.StatusOK, call(accAdmin, http.MethodPut, "/api/resources/assignment", set).Code, "a repeated request is harmless")
	var n int64
	db.GormDB.Model(&ResourceAssignment{}).Count(&n)
	assert.EqualValues(t, 1, n, "upsert, not insert")

	_, o, _ = own(accAdmin, "kind=container&name=shop-web")
	assert.Equal(t, "payments", o.Project, "a manual assignment beats the labels")
	assert.Equal(t, "staging", o.Environment)
	assert.Equal(t, "ops", o.OwnerTeam)
	assert.Equal(t, "assignment", o.Source)

	// Deleting the project detaches it but keeps the rest of the override.
	require.Equal(t, http.StatusNoContent, call(accAdmin, http.MethodDelete, fmt.Sprintf("/api/projects/%d", fx.pay.ID), "").Code)
	var a ResourceAssignment
	require.NoError(t, db.GormDB.First(&a).Error)
	assert.Nil(t, a.ProjectID)
	assert.Equal(t, "staging", a.Environment)
	_, o, _ = own(accAdmin, "kind=container&name=shop-web")
	assert.Equal(t, "shop", o.Project, "the label decides again")
	assert.Equal(t, "staging", o.Environment)

	// An empty assignment removes the row.
	rec = call(accAdmin, http.MethodPut, "/api/resources/assignment", `{"kind":"container","name":"shop-web"}`)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"cleared":true}`, rec.String())
	db.GormDB.Model(&ResourceAssignment{}).Count(&n)
	assert.Zero(t, n)
	rec = call(accAdmin, http.MethodPut, "/api/resources/assignment", `{"kind":"container","name":"shop-web"}`)
	assert.JSONEq(t, `{"cleared":false}`, rec.String(), "clearing twice is harmless")

	// A project deletion removes assignments that carried nothing else.
	require.NoError(t, db.GormDB.Create(&ResourceAssignment{Kind: kindContainer, Name: "only-project", ProjectID: &fx.vault.ID}).Error)
	require.Equal(t, http.StatusNoContent, call(accAdmin, http.MethodDelete, fmt.Sprintf("/api/projects/%d", fx.vault.ID), "").Code)
	db.GormDB.Model(&ResourceAssignment{}).Count(&n)
	assert.Zero(t, n)

	var audited int64
	db.GormDB.Model(&db.AuditLog{}).Where("action LIKE ?", "RESOURCE_ASSIGNMENT_%").Count(&audited)
	assert.EqualValues(t, 4, audited)
}

func TestAssignmentAPI_RejectsHostileInput(t *testing.T) {
	fx, call := setupProjectsAPI(t)
	tests := map[string]string{
		"unknown kind":        `{"kind":"pod","name":"x","environment":"dev"}`,
		"path traversal":      `{"kind":"container","name":"../../etc/passwd","environment":"dev"}`,
		"newline in name":     `{"kind":"container","name":"a\nb","environment":"dev"}`,
		"huge name":           `{"kind":"container","name":"` + strings.Repeat("n", 300) + `","environment":"dev"}`,
		"bad environment":     `{"kind":"container","name":"x","environment":"Pr od!"}`,
		"unknown project":     `{"kind":"container","name":"x","project_id":424242}`,
		"zero project":        `{"kind":"container","name":"x","project_id":0}`,
		"unknown team":        `{"kind":"container","name":"x","owner_team_id":424242}`,
		"unknown field":       `{"kind":"container","name":"x","environment":"dev","admin":true}`,
		"project as string":   fmt.Sprintf(`{"kind":"container","name":"x","project_id":"%d OR 1=1"}`, fx.shop.ID),
		"environment as list": `{"kind":"container","name":"x","environment":["dev"]}`,
	}
	for name, body := range tests {
		rec := call(accAdmin, http.MethodPut, "/api/resources/assignment", body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.String())
	}
	assert.Equal(t, http.StatusRequestEntityTooLarge, call(accAdmin, http.MethodPut, "/api/resources/assignment", `{"kind":"container","name":"x","environment":"`+strings.Repeat("e", assignmentBodyLimit)+`"}`).Code)
	var n int64
	db.GormDB.Model(&ResourceAssignment{}).Count(&n)
	assert.Zero(t, n)
}

func TestAssignmentAPI_Limit(t *testing.T) {
	_, call := setupProjectsAPI(t)
	var rows []ResourceAssignment
	for i := 0; i < maxAssignments; i++ {
		rows = append(rows, ResourceAssignment{Kind: kindContainer, Name: fmt.Sprintf("c-%d", i), Environment: "dev"})
	}
	require.NoError(t, db.GormDB.CreateInBatches(&rows, 500).Error)
	assert.Equal(t, http.StatusConflict, call(accAdmin, http.MethodPut, "/api/resources/assignment", `{"kind":"container","name":"one-more","environment":"dev"}`).Code)
	assert.Equal(t, http.StatusOK, call(accAdmin, http.MethodPut, "/api/resources/assignment", `{"kind":"container","name":"c-5","environment":"prod"}`).Code, "changing an existing assignment still works at the limit")
}

func TestOwnershipAPI_OnlyVisibleResources(t *testing.T) {
	_, call := setupProjectsAPI(t)

	status := func(user int, query string) int {
		return call(user, http.MethodGet, "/api/resources/ownership?"+query, "").Code
	}
	assert.Equal(t, http.StatusOK, status(accShopper, "kind=container&name=shop-web"))
	assert.Equal(t, http.StatusOK, status(accShopper, "kind=container&name=a1b2c3d40001"), "a full-length container ID works too")
	assert.Equal(t, http.StatusNotFound, status(accShopper, "kind=container&name=pay-api"), "someone else's container does not exist for them")
	assert.Equal(t, http.StatusNotFound, status(accShopper, "kind=container&name=nope"))
	assert.Equal(t, http.StatusNotFound, status(accMatchAll, "kind=container&name=lighthouse"), "the platform container is for administrators")
	assert.Equal(t, http.StatusNotFound, status(accMatchAll, "kind=container&name=secret-internal"), "excluded containers are hidden")
	assert.Equal(t, http.StatusOK, status(accAdmin, "kind=container&name=lighthouse"))
	assert.Equal(t, http.StatusNotFound, status(accAdmin, "kind=container&name=secret-internal"))
	assert.Equal(t, http.StatusNotFound, status(accAdmin, "kind=container&name=ghost"))
	assert.Equal(t, http.StatusNotFound, status(accShopper, "kind=container&name=shop-web&node_id=other-node"))

	// Stacks follow the Compose project of a visible container.
	assert.Equal(t, http.StatusOK, status(accShopper, "kind=stack&name=shop"))
	assert.Equal(t, http.StatusOK, status(accShopper, "kind=stack&name=SHOP"))
	assert.Equal(t, http.StatusNotFound, status(accShopper, "kind=stack&name=payments"))
	assert.Equal(t, http.StatusOK, status(accAdmin, "kind=stack&name=anything"))

	// Image, volume and network need a visible container that uses them.
	assert.Equal(t, http.StatusOK, status(accShopper, "kind=image&name=nginx:alpine"))
	assert.Equal(t, http.StatusOK, status(accShopper, "kind=image&name=docker.io/library/nginx:alpine"))
	assert.Equal(t, http.StatusNotFound, status(accShopper, "kind=image&name=pay:1"))

	for _, bad := range []string{"kind=pod&name=x", "kind=container", "kind=container&name=", "kind=container&name=../x", "kind=container&name=a%0Ab", "kind=container&name=" + strings.Repeat("a", 300), "kind=container&name=x&node_id=bad%20node", ""} {
		assert.Equal(t, http.StatusBadRequest, status(accAdmin, bad), "query %q", bad)
	}
	assert.Equal(t, http.StatusUnauthorized, status(0, "kind=container&name=shop-web"))
}

func TestOwnershipAPI_VolumeAndNetworkUseTheVisibleContainerInventory(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	_, cli := newAccessDocker(t) // the default fixture: web, db, platform, excluded with their own volumes and networks
	e := newAccessEcho(cli, registerAccessRoutes)
	get := func(user int, query string) int {
		return accessCall(e, user, http.MethodGet, "/api/resources/ownership?"+query, "").Code
	}
	assert.Equal(t, http.StatusOK, get(accWebOnly, "kind=volume&name=web-data"))
	assert.Equal(t, http.StatusNotFound, get(accWebOnly, "kind=volume&name=db-data"))
	assert.Equal(t, http.StatusNotFound, get(accMatchAll, "kind=volume&name=lh-data"))
	assert.Equal(t, http.StatusNotFound, get(accMatchAll, "kind=volume&name=secret-vol"))
	assert.Equal(t, http.StatusOK, get(accWebOnly, "kind=network&name=web-net"))
	assert.Equal(t, http.StatusOK, get(accWebOnly, "kind=network&name=net-web"), "a network is also found by ID")
	assert.Equal(t, http.StatusNotFound, get(accWebOnly, "kind=network&name=db-net"))
	assert.Equal(t, http.StatusOK, get(accAdmin, "kind=volume&name=orphan-vol"))
}

func TestProjectsList_HubModeIncludesRemoteContainersAndFlagsMissingNodes(t *testing.T) {
	fx, call := setupProjectsAPI(t)
	LighthouseMode = "hub"
	NodeID = "hub-node"
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers["acc-spoke"] = []map[string]interface{}{
		{"Id": "remote0000001", "Names": []interface{}{"/shop-cache"}, "Image": "redis:7", "State": "running",
			"Labels": map[string]interface{}{"com.docker.compose.project": "shop", "lighthouse.env": "dev"}},
		{"Id": "remote0000002", "Names": []interface{}{"/billing"}, "Image": "mysql:8", "State": "running",
			"Labels": map[string]interface{}{"com.docker.compose.project": "payments"}},
	}
	cluster.GlobalHub.SpokeLastSeen["acc-offline"] = time.Now()
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeContainers, "acc-spoke")
		delete(cluster.GlobalHub.SpokeLastSeen, "acc-offline")
		cluster.GlobalHub.Unlock()
	})
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", accShopper).Update("allowed_containers", "^shop-.*$").Error)
	patternGeneration.Add(1)

	rec := call(accShopper, http.MethodGet, "/api/projects", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.String())
	var list projectListResponse
	rec.json(t, &list)
	require.Len(t, list.Projects, 1)
	assert.Equal(t, 3, list.Projects[0].Counts.Total, "the remote container joins its Compose project")
	assert.Equal(t, 1, list.Projects[0].Environments["dev"])
	assert.True(t, list.Partial, "a disconnected spoke means the counts may be incomplete")
	assert.Contains(t, list.UnavailableNodes, "acc-offline")
	assert.NotContains(t, rec.String(), "billing", "a remote container outside the patterns stays hidden")

	var detail struct {
		Containers []projectContainer `json:"containers"`
	}
	call(accShopper, http.MethodGet, fmt.Sprintf("/api/projects/%d", fx.shop.ID), "").json(t, &detail)
	remote := 0
	for _, c := range detail.Containers {
		if c.IsRemote {
			remote++
			assert.Equal(t, "acc-spoke", c.NodeID)
		}
	}
	assert.Equal(t, 1, remote)
}
