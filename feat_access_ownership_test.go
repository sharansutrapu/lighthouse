package main

import (
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func uintPtr(v uint) *uint { return &v }

func TestNormalizeEnvironment(t *testing.T) {
	for in, want := range map[string]string{
		"prod": "prod", "Production": "prod", " PROD ": "prod",
		"stg": "staging", "staging": "staging", "Stage": "staging",
		"dev": "dev", "DEVELOPMENT": "dev",
		"qa": "qa", "Perf-Test": "perf-test", "": "", "   ": "",
	} {
		assert.Equal(t, want, NormalizeEnvironment(in), "input %q", in)
	}
}

func TestEnvironmentFromName(t *testing.T) {
	for in, want := range map[string]string{
		"shop-api-prod": "prod", "shop_db_production": "prod", "shop.web.staging": "staging", "shop-stg": "staging",
		"shop-dev": "dev", "billing-development": "dev", "shop-stage": "staging",
		"prod": "", "reproduction": "", "shop-devops": "", "shop-prodigy": "", "webdev": "",
	} {
		assert.Equal(t, want, environmentFromName(in), "name %q", in)
	}
}

func testResolver() *ownershipResolver {
	r := newOwnershipResolver()
	r.addTeam(1, "Payments Team")
	r.addTeam(2, "sre")
	r.addProject(Project{ID: 1, Name: "shop", OwnerTeamID: uintPtr(1)})
	r.addProject(Project{ID: 2, Name: "Payments"})
	r.addProject(Project{ID: 3, Name: "orphaned-owner", OwnerTeamID: uintPtr(99)})
	r.addAssignment(ResourceAssignment{Kind: kindContainer, Name: "web", ProjectID: uintPtr(2), Environment: "Production", OwnerTeamID: uintPtr(2)})
	r.addAssignment(ResourceAssignment{Kind: kindContainer, Name: "web", NodeID: "node-b", Environment: "dev"})
	r.addAssignment(ResourceAssignment{Kind: kindContainer, Name: "ghost", ProjectID: uintPtr(404), OwnerTeamID: uintPtr(404)})
	return r
}

func TestOwnershipResolver_Precedence(t *testing.T) {
	r := testResolver()
	labels := map[string]string{labelProject: "shop", labelEnvironment: "staging", labelOwner: "payments team", labelComposeProject: "compose-name"}

	t.Run("a manual assignment beats every label", func(t *testing.T) {
		o := r.Resolve(kindContainer, "web", "node-a", labels)
		assert.Equal(t, Ownership{Project: "Payments", ProjectID: 2, Environment: "prod", OwnerTeam: "sre", OwnerTeamID: 2, Source: ownershipSourceAssignment,
			Sources: map[string]string{"project": "assignment", "environment": "assignment", "owner": "assignment"}}, o)
	})
	t.Run("an assignment for the node replaces the one for every node", func(t *testing.T) {
		o := r.Resolve(kindContainer, "web", "node-b", labels)
		assert.Equal(t, "dev", o.Environment)
		assert.Equal(t, "shop", o.Project, "the node-specific assignment names no project, so the label decides")
		assert.Equal(t, ownershipSourceLabel, o.Sources["project"])
	})
	t.Run("lighthouse labels beat the Compose label", func(t *testing.T) {
		o := r.Resolve(kindContainer, "api", "", labels)
		assert.Equal(t, "shop", o.Project)
		assert.Equal(t, uint(1), o.ProjectID)
		assert.Equal(t, "staging", o.Environment)
		assert.Equal(t, "Payments Team", o.OwnerTeam, "the label is matched to the team ignoring case")
		assert.Equal(t, uint(1), o.OwnerTeamID)
		assert.Equal(t, ownershipSourceLabel, o.Source)
	})
	t.Run("Compose project is the fallback and its project owner becomes the owner", func(t *testing.T) {
		o := r.Resolve(kindContainer, "api", "", map[string]string{labelComposeProject: "SHOP"})
		assert.Equal(t, "shop", o.Project, "matched to the stored project ignoring case")
		assert.Equal(t, "", o.Environment)
		assert.Equal(t, "Payments Team", o.OwnerTeam)
		assert.Equal(t, ownershipSourceProject, o.Sources["owner"])
		assert.Equal(t, ownershipSourceCompose, o.Source)
	})
	t.Run("an unknown Compose project is reported without a project id", func(t *testing.T) {
		o := r.Resolve(kindContainer, "api", "", map[string]string{labelComposeProject: "fresh_proj"})
		assert.Equal(t, "fresh_proj", o.Project)
		assert.Zero(t, o.ProjectID)
	})
	t.Run("nothing known", func(t *testing.T) {
		o := r.Resolve(kindContainer, "loner", "", nil)
		assert.Equal(t, Ownership{Source: ownershipSourceNone}, o)
	})
	t.Run("a stack is its own Compose project", func(t *testing.T) {
		o := r.Resolve(kindStack, "shop", "", nil)
		assert.Equal(t, "shop", o.Project)
		assert.Equal(t, ownershipSourceCompose, o.Sources["project"])
		assert.Equal(t, "", r.Resolve(kindVolume, "shop", "", nil).Project, "other kinds do not borrow their name")
	})
	t.Run("assignments that point at deleted rows are ignored", func(t *testing.T) {
		o := r.Resolve(kindContainer, "ghost", "", map[string]string{labelProject: "shop"})
		assert.Equal(t, "shop", o.Project)
		assert.Equal(t, ownershipSourceLabel, o.Source)
		assert.Equal(t, "Payments Team", o.OwnerTeam, "the project's team still applies")
		assert.Equal(t, "", r.Resolve(kindContainer, "x", "", map[string]string{labelProject: "orphaned-owner"}).OwnerTeam, "a project owner that no longer exists is no owner")
	})
}

func TestOwnershipResolver_EnvironmentNormalisationAndHeuristic(t *testing.T) {
	r := testResolver()
	for in, want := range map[string]string{"Production": "prod", "STG": "staging", "development": "dev", "qa": "qa"} {
		assert.Equal(t, want, r.Resolve(kindContainer, "x", "", map[string]string{labelEnvironment: in}).Environment, in)
	}
	assert.Equal(t, "", r.Resolve(kindContainer, "x", "", map[string]string{labelEnvironment: "not valid!"}).Environment)

	assert.Equal(t, "", r.Resolve(kindContainer, "shop-api-prod", "", nil).Environment, "the name heuristic is off unless configured")
	r.envFromName = true
	o := r.Resolve(kindContainer, "shop-api-prod", "", nil)
	assert.Equal(t, "prod", o.Environment)
	assert.Equal(t, ownershipSourceName, o.Sources["environment"])
	assert.Equal(t, "dev", r.Resolve(kindContainer, "shop-api-prod", "", map[string]string{labelEnvironment: "dev"}).Environment, "a label beats the heuristic")
}

func TestOwnershipResolver_HostileLabelsAreIgnored(t *testing.T) {
	r := testResolver()
	long := strings.Repeat("a", 200)
	for _, bad := range []string{"<script>alert(1)</script>", "../../etc", "a\nb", long, "-leading", "x;DROP TABLE", ""} {
		o := r.Resolve(kindContainer, "x", "", map[string]string{labelProject: bad, labelComposeProject: bad, labelOwner: bad, labelEnvironment: bad})
		assert.Equal(t, Ownership{Source: ownershipSourceNone}, o, "label value %q must not leak into ownership", bad)
	}
}

func TestOwnershipResolver_UnknownOwnerLabelKeepsTheText(t *testing.T) {
	o := testResolver().Resolve(kindContainer, "x", "", map[string]string{labelOwner: "platform-guild"})
	assert.Equal(t, "platform-guild", o.OwnerTeam)
	assert.Zero(t, o.OwnerTeamID, "an owner that is not a team has no id")
}

func TestResolveOwnership_ReadsTheDatabase(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	require.NoError(t, db.GormDB.Create(&db.Team{ID: 41, Name: "ops-team"}).Error)
	require.NoError(t, db.GormDB.Create(&Project{Name: "inventory", OwnerTeamID: uintPtr(41)}).Error)
	labels := map[string]string{labelComposeProject: "inventory"}

	o := ResolveOwnership(kindContainer, "stock-api", "n1", labels)
	assert.Equal(t, "inventory", o.Project)
	assert.Equal(t, "ops-team", o.OwnerTeam)

	require.NoError(t, db.GormDB.Create(&ResourceAssignment{Kind: kindContainer, Name: "stock-api", Environment: "prod"}).Error)
	assert.Equal(t, "", ResolveOwnership(kindContainer, "stock-api", "n1", labels).Environment, "the snapshot is cached")
	invalidateOwnership()
	assert.Equal(t, "prod", ResolveOwnership(kindContainer, "stock-api", "n1", labels).Environment)

	require.NoError(t, db.InitDB(":memory:"))
	assert.Equal(t, ownershipSourceCompose, ResolveOwnership(kindContainer, "stock-api", "n1", labels).Source, "a new database handle drops the old snapshot")

	require.NoError(t, SetFeatureSetting(settingEnvFromName, "true"))
	invalidateOwnership()
	assert.Equal(t, "prod", ResolveOwnership(kindContainer, "stock-prod", "", nil).Environment, "the heuristic follows the setting")
}

func TestProjectInputValidation(t *testing.T) {
	good := projectInput{Name: " Shop Front-end_1.0 ", Description: "d", Tier: "High", RunbookURL: "https://wiki.example.com/shop", RepoURL: "http://git.example.com/x", DashboardURL: "https://grafana.example.com/d/1?orgId=1"}
	clean, err := good.validate()
	require.NoError(t, err)
	assert.Equal(t, "Shop Front-end_1.0", clean.Name)
	assert.Equal(t, "high", clean.Tier)

	tests := []struct {
		name   string
		mutate func(*projectInput)
		want   string
	}{
		{"name required", func(p *projectInput) { p.Name = "  " }, "name is required"},
		{"name too long", func(p *projectInput) { p.Name = strings.Repeat("a", 65) }, "name must be"},
		{"name charset", func(p *projectInput) { p.Name = "<b>x</b>" }, "name must be"},
		{"name must start with a letter or digit", func(p *projectInput) { p.Name = "-x" }, "name must be"},
		{"description too long", func(p *projectInput) { p.Description = strings.Repeat("d", 501) }, "description"},
		{"tier enum", func(p *projectInput) { p.Tier = "urgent" }, "tier must be"},
		{"runbook too big", func(p *projectInput) { p.RunbookMarkdown = strings.Repeat("x", maxRunbookLen+1) }, "runbook_markdown"},
		{"runbook NUL", func(p *projectInput) { p.RunbookMarkdown = "a\x00b" }, "NUL"},
		{"runbook invalid UTF-8", func(p *projectInput) { p.RunbookMarkdown = "a\xffb" }, "UTF-8"},
		{"javascript url", func(p *projectInput) { p.RunbookURL = "javascript:alert(1)" }, "runbook_url must be an http or https URL"},
		{"data url", func(p *projectInput) { p.RepoURL = "data:text/html,<script>" }, "repo_url must be an http or https URL"},
		{"ftp url", func(p *projectInput) { p.DashboardURL = "ftp://x.example.com/f" }, "dashboard_url"},
		{"relative url", func(p *projectInput) { p.RunbookURL = "/wiki/shop" }, "runbook_url"},
		{"hostless url", func(p *projectInput) { p.RunbookURL = "https:///path" }, "runbook_url"},
		{"credentials in url", func(p *projectInput) { p.RepoURL = "https://user:secret@git.example.com/x" }, "must not contain credentials"},
		{"whitespace in url", func(p *projectInput) { p.RunbookURL = "https://a.example.com/x y" }, "whitespace"},
		{"newline in url", func(p *projectInput) { p.RunbookURL = "https://a.example.com/x\nSet-Cookie: a=b" }, "whitespace"},
		{"url too long", func(p *projectInput) { p.RunbookURL = "https://a.example.com/" + strings.Repeat("a", maxURLLen) }, "too long"},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			p := good
			tc.mutate(&p)
			_, err := p.validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.NotContains(t, err.Error(), "secret", "errors must not echo credentials")
		})
	}
}

func TestAssignmentInputValidation(t *testing.T) {
	clean, err := assignmentInput{Kind: " Container ", Name: "web-1", NodeID: "node-a", Environment: "Production"}.validate()
	require.NoError(t, err)
	assert.Equal(t, kindContainer, clean.Kind)
	assert.Equal(t, "prod", clean.Environment)
	for _, name := range []string{"ghcr.io/org/app:1.2", "nginx@sha256:abc", "my_vol.v2"} {
		_, err := assignmentInput{Kind: "image", Name: name, Environment: "dev"}.validate()
		assert.NoError(t, err, name)
	}

	for name, in := range map[string]assignmentInput{
		"unknown kind":       {Kind: "pod", Name: "x"},
		"empty name":         {Kind: "container", Name: ""},
		"path traversal":     {Kind: "container", Name: "../etc/passwd"},
		"newline in name":    {Kind: "container", Name: "a\nb"},
		"name too long":      {Kind: "container", Name: strings.Repeat("a", 256)},
		"space in name":      {Kind: "container", Name: "a b"},
		"bad node":           {Kind: "container", Name: "x", NodeID: "no de"},
		"node too long":      {Kind: "container", Name: "x", NodeID: strings.Repeat("n", 129)},
		"bad environment":    {Kind: "container", Name: "x", Environment: "Pro d!"},
		"long environment":   {Kind: "container", Name: "x", Environment: strings.Repeat("e", 33)},
		"zero project id":    {Kind: "container", Name: "x", ProjectID: uintPtr(0)},
		"zero owner team id": {Kind: "container", Name: "x", OwnerTeamID: uintPtr(0)},
	} {
		_, err := in.validate()
		assert.Error(t, err, name)
	}
	assert.True(t, assignmentInput{Kind: "container", Name: "x"}.empty())
	assert.False(t, assignmentInput{Kind: "container", Name: "x", Environment: "dev"}.empty())
}
