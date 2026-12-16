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

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setupSimulate(t *testing.T, containersJSON string) (*accessDocker, *echo.Echo) {
	t.Helper()
	accessEnv(t)
	setupAccessDB(t)
	d, cli := newAccessDocker(t)
	d.containersJSON = containersJSON
	return d, newAccessEcho(cli, registerAccessRoutes)
}

// simContainers is a Docker container list with the given names.
func simContainers(names ...string) string {
	items := make([]string, 0, len(names))
	for i, n := range names {
		items = append(items, fmt.Sprintf(`{"Id":"sim%09d","Names":["/%s"],"Image":"img-%s:1","State":"running","Status":"Up"}`, i, n, n))
	}
	return "[" + strings.Join(items, ",") + "]"
}

func simBody(patterns string, restricted bool) string {
	body, _ := json.Marshal(map[string]interface{}{"allowed_containers": patterns, "is_restricted_access": restricted})
	return string(body)
}

func runSimulation(t *testing.T, e *echo.Echo, user int, body string) (int, simulateResult) {
	t.Helper()
	rec := accessCall(e, user, http.MethodPost, "/api/admin/access/simulate", body)
	var res simulateResult
	if rec.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res), rec.Body.String())
	}
	return rec.Code, res
}

func simNames(list []simulatedContainer) []string {
	names := []string{}
	for _, c := range list {
		names = append(names, c.Name)
	}
	return names
}

// findings maps each lint code to its severity.
func findings(res simulateResult) map[string]string {
	out := map[string]string{}
	for _, f := range res.Warnings {
		out[f.Code] = f.Severity
	}
	return out
}

func TestSimulate_PreviewsWhatThePatternsMatchWithoutTouchingDocker(t *testing.T) {
	d, e := setupSimulate(t, "")

	code, res := runSimulation(t, e, accAdmin, simBody("web, db-*", true))
	require.Equal(t, http.StatusOK, code)
	assert.False(t, res.Unrestricted)
	assert.Equal(t, []string{"web"}, simNames(res.Matched))
	assert.Equal(t, "web", res.Matched[0].MatchedPattern)
	assert.ElementsMatch(t, []string{"db", "lighthouse", "secret-internal"}, simNames(res.Unmatched))
	assert.Equal(t, 1, res.MatchedCount)
	assert.Equal(t, 3, res.UnmatchedCount)
	assert.Equal(t, 4, res.ContainersChecked)
	assert.Empty(t, res.Hidden)
	require.Len(t, res.Patterns, 2)
	assert.Equal(t, "^db-.*$", res.Patterns[1].Regex, "the glob is shown the way enforcement reads it")
	assert.Equal(t, 1, res.Patterns[0].MatchCount)
	assert.Equal(t, 0, res.Patterns[1].MatchCount)
	assert.False(t, res.Partial)

	d.mu.Lock()
	defer d.mu.Unlock()
	for _, call := range d.calls {
		assert.True(t, strings.HasPrefix(call, "GET "), "the simulator only reads: %s", call)
	}
}

func TestSimulate_PlatformExcludedAndMatchAllContainers(t *testing.T) {
	_, e := setupSimulate(t, "")

	_, res := runSimulation(t, e, accAdmin, simBody(".*", true))
	assert.ElementsMatch(t, []string{"web", "db", "lighthouse"}, simNames(res.Matched))
	assert.Equal(t, []string{"secret-internal"}, simNames(res.Hidden), "EXCLUDE_CONTAINERS hides a container even from a pattern that matches it")
	assert.Equal(t, 1, res.HiddenCount)
	for _, c := range res.Matched {
		assert.Equal(t, c.Name == "lighthouse", c.IsPlatform, c.Name)
	}
	assert.Equal(t, "warn", findings(res)["match_all"])

	_, res = runSimulation(t, e, accAdmin, simBody("light*", true))
	assert.Equal(t, []string{"lighthouse"}, simNames(res.Matched))
	assert.Equal(t, "warn", findings(res)["platform"])
	assert.NotContains(t, findings(res), "match_all")
}

func TestSimulate_AccountAndTeamRulesMatchEnforcement(t *testing.T) {
	_, e := setupSimulate(t, "")
	body := func(patterns string, restricted bool, team uint) string {
		raw, _ := json.Marshal(map[string]interface{}{"allowed_containers": patterns, "is_restricted_access": restricted, "team_id": team})
		return string(raw)
	}

	t.Run("an account that is not restricted and has no team sees everything", func(t *testing.T) {
		_, res := runSimulation(t, e, accAdmin, simBody("^web$", false))
		assert.True(t, res.Unrestricted)
		assert.ElementsMatch(t, []string{"web", "db", "lighthouse"}, simNames(res.Matched))
		assert.Contains(t, findings(res), "unrestricted_account")
	})

	t.Run("the team's patterns replace an empty or default list", func(t *testing.T) {
		_, res := runSimulation(t, e, accAdmin, body(".*", true, accTeamID))
		assert.Equal(t, []string{"db"}, simNames(res.Matched))
		assert.Contains(t, findings(res), "team_replaces_default")
		require.Len(t, res.Patterns, 1)
		assert.Equal(t, patternSourceTeam, res.Patterns[0].Source)
	})

	t.Run("a custom list and the team's list are combined", func(t *testing.T) {
		_, res := runSimulation(t, e, accAdmin, body("^web$", true, accTeamID))
		assert.ElementsMatch(t, []string{"web", "db"}, simNames(res.Matched))
		sources := []string{res.Patterns[0].Source, res.Patterns[1].Source}
		assert.Equal(t, []string{patternSourceUser, patternSourceTeam}, sources)
	})

	t.Run("joining a team makes an unrestricted account restricted", func(t *testing.T) {
		_, res := runSimulation(t, e, accAdmin, body("^web$", false, accTeamID))
		assert.False(t, res.Unrestricted)
		assert.Contains(t, findings(res), "team_makes_restricted")
	})

	t.Run("a restricted account without patterns sees nothing", func(t *testing.T) {
		_, res := runSimulation(t, e, accAdmin, simBody("", true))
		assert.Empty(t, res.Matched)
		assert.Equal(t, "warn", findings(res)["no_usable_patterns"])
	})

	t.Run("an unknown team is rejected", func(t *testing.T) {
		code, _ := runSimulation(t, e, accAdmin, body("web", true, 424242))
		assert.Equal(t, http.StatusBadRequest, code)
	})
}

func TestSimulate_ReportsPatternsEnforcementWouldSkip(t *testing.T) {
	_, e := setupSimulate(t, "")

	_, res := runSimulation(t, e, accAdmin, simBody("(unclosed, web", true))
	require.Len(t, res.Errors, 1)
	assert.Equal(t, "(unclosed", res.Errors[0].Pattern)
	assert.Contains(t, res.Errors[0].Message, "enforcement would skip")
	assert.False(t, res.Patterns[0].Valid)
	assert.Equal(t, []string{"web"}, simNames(res.Matched), "the valid pattern still works")

	_, res = runSimulation(t, e, accAdmin, simBody("(unclosed", true))
	assert.Empty(t, res.Matched)
	assert.Equal(t, "warn", findings(res)["no_usable_patterns"])
}

func TestSimulate_HostilePatternsAreBoundedAndReported(t *testing.T) {
	_, e := setupSimulate(t, simContainers("web", strings.Repeat("a", 200)))

	cases := map[string]string{
		"catastrophic backtracking shape": "^(a+)+$",
		"nested quantifiers":              "^(a*)*$",
		"alternation explosion":           "^(a|aa)+$",
		"huge counted repeat":             "(a{1000}){1000}",
		"repeat above the limit":          "a{1001}",
		"nested repetition operator":      "a**",
		"too long":                        strings.Repeat("a", maxContainerPatternLen+1),
		"deep nesting":                    strings.Repeat("(", 500) + "a" + strings.Repeat(")", 500),
		"unicode class":                   `\p{L}+`,
	}
	for name, pattern := range cases {
		pattern := pattern
		t.Run(name, func(t *testing.T) {
			started := time.Now()
			code, res := runSimulation(t, e, accAdmin, simBody(pattern, true))
			require.Equal(t, http.StatusOK, code)
			assert.Less(t, time.Since(started), 3*time.Second, "a pattern must not be able to stall the server")
			assert.Len(t, res.Patterns, 1)
			for _, p := range res.Patterns {
				if !p.Valid {
					assert.NotEmpty(t, p.Error)
					assert.LessOrEqual(t, len(p.Error), 220, "the compile error is bounded")
				}
			}
		})
	}

	_, res := runSimulation(t, e, accAdmin, simBody("(a{1000}){1000}", true))
	require.Len(t, res.Errors, 1)
	assert.False(t, res.Patterns[0].Valid)

	_, res = runSimulation(t, e, accAdmin, simBody("^(a+)+$", true))
	assert.True(t, res.Patterns[0].Valid, "RE2 has no catastrophic backtracking, so this one is allowed")
	assert.Equal(t, 1, res.Patterns[0].MatchCount)
}

func TestSimulate_LintFindings(t *testing.T) {
	_, e := setupSimulate(t, simContainers("web", "webhook-db", "api", "lighthouse", "db"))

	tests := []struct {
		pattern    string
		want       map[string]string // code -> severity that must be present
		wantAbsent []string
	}{
		{"^web", map[string]string{"unanchored": "warn"}, nil},
		{"(web|api)", map[string]string{"unanchored": "warn"}, nil},
		{"web$", map[string]string{"unanchored": "info"}, nil},
		{".*", map[string]string{"match_all": "warn"}, []string{"platform", "glob_translated"}},
		{".+", map[string]string{"match_all": "warn"}, nil},
		{"^.+$", map[string]string{"match_all": "warn"}, nil},
		{"(.*)", map[string]string{"match_all": "warn"}, nil},
		{"web-*", map[string]string{"glob_translated": "info"}, []string{"glob_in_regex", "match_all"}},
		{"^web-*$", map[string]string{"glob_in_regex": "warn"}, []string{"glob_translated"}},
		{"web?", map[string]string{"glob_question": "warn"}, nil},
		{"{a,b}", map[string]string{"comma_in_braces": "warn"}, nil},
		{"web,web", map[string]string{"duplicate": "info"}, nil},
		{"nothing-like-this", map[string]string{"unused": "info"}, nil},
		{"light*", map[string]string{"platform": "warn"}, []string{"match_all"}},
		{"^lighthouse$", map[string]string{"platform": "warn"}, nil},
		{"^web$", nil, []string{"unanchored", "match_all", "platform", "glob_in_regex", "glob_translated", "unused", "duplicate"}},
		{"web, api, db", nil, []string{"unanchored", "match_all", "platform", "unused"}},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.pattern, func(t *testing.T) {
			code, res := runSimulation(t, e, accAdmin, simBody(tc.pattern, true))
			require.Equal(t, http.StatusOK, code)
			got := findings(res)
			for want, severity := range tc.want {
				assert.Equal(t, severity, got[want], "finding %q for %q (all: %v)", want, tc.pattern, got)
			}
			for _, absent := range tc.wantAbsent {
				assert.NotContains(t, got, absent, "finding %q must not appear for %q", absent, tc.pattern)
			}
		})
	}

	t.Run("an unanchored pattern names what it also matches", func(t *testing.T) {
		_, res := runSimulation(t, e, accAdmin, simBody("^web", true))
		var finding *lintFinding
		for i := range res.Warnings {
			if res.Warnings[i].Code == "unanchored" {
				finding = &res.Warnings[i]
			}
		}
		require.NotNil(t, finding)
		assert.Equal(t, []string{"webhook-db"}, finding.Examples)
		assert.ElementsMatch(t, []string{"web", "webhook-db"}, simNames(res.Matched))
	})

	t.Run("warnings are listed before notes", func(t *testing.T) {
		_, res := runSimulation(t, e, accAdmin, simBody("nothing-like-this, .*", true))
		seenInfo := false
		for _, w := range res.Warnings {
			if w.Severity == "info" {
				seenInfo = true
			}
			assert.False(t, seenInfo && w.Severity == "warn", "a warning follows a note: %+v", res.Warnings)
		}
	})
}

func TestSimulate_RejectsHostileRequests(t *testing.T) {
	_, e := setupSimulate(t, "")

	tooMany := strings.TrimSuffix(strings.Repeat("a,", maxSimulatePatterns+1), ",")
	tests := []struct {
		name string
		body string
		want int
	}{
		{"not JSON", `not json`, http.StatusBadRequest},
		{"empty body", ``, http.StatusBadRequest},
		{"unknown field", `{"allowed_containers":"web","is_restricted_access":true,"is_admin":true}`, http.StatusBadRequest},
		{"trailing data", `{"allowed_containers":"web"} {"x":1}`, http.StatusBadRequest},
		{"wrong type", `{"allowed_containers":["web"]}`, http.StatusBadRequest},
		{"negative team", `{"allowed_containers":"web","team_id":-1}`, http.StatusBadRequest},
		{"text too long", simBody(strings.Repeat("a", maxSimulateInputLen+1), true), http.StatusBadRequest},
		{"too many patterns", simBody(tooMany, true), http.StatusBadRequest},
		{"NUL byte", `{"allowed_containers":"we\u0000b"}`, http.StatusBadRequest},
		{"body over the size limit", `{"allowed_containers":"` + strings.Repeat("a", maxSimulateBody) + `"}`, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			rec := accessCall(e, accAdmin, http.MethodPost, "/api/admin/access/simulate", tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
		})
	}

	exactly := strings.TrimSuffix(strings.Repeat("a,", maxSimulatePatterns), ",")
	code, res := runSimulation(t, e, accAdmin, simBody(exactly, true))
	assert.Equal(t, http.StatusOK, code, "the limits are inclusive")
	assert.Len(t, res.Patterns, maxSimulatePatterns)
}

func TestSimulate_ReportsAnUnreadableContainerList(t *testing.T) {
	d, e := setupSimulate(t, "")
	d.listFails = true

	code, res := runSimulation(t, e, accAdmin, simBody("web, (unclosed", true))
	require.Equal(t, http.StatusOK, code, "the patterns can still be checked without a daemon")
	assert.NotEmpty(t, res.InventoryProblem)
	assert.Empty(t, res.Matched)
	assert.Len(t, res.Errors, 1)
}

func TestSimulate_HubModeIncludesRemoteContainers(t *testing.T) {
	_, e := setupSimulate(t, "")
	LighthouseMode, NodeID = "hub", "hub-node"
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers["sim-spoke"] = []map[string]interface{}{
		{"Id": "sim-r1", "Names": []interface{}{"/web-edge"}, "Image": "nginx", "State": "running"},
		{"Id": "sim-r2", "Names": []interface{}{"/billing"}, "Image": "mysql", "State": "running"},
	}
	cluster.GlobalHub.SpokeLastSeen["sim-gone"] = time.Now()
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeContainers, "sim-spoke")
		delete(cluster.GlobalHub.SpokeLastSeen, "sim-gone")
		cluster.GlobalHub.Unlock()
	})

	_, res := runSimulation(t, e, accAdmin, simBody("web*", true))
	assert.ElementsMatch(t, []string{"web", "web-edge"}, simNames(res.Matched))
	for _, c := range res.Matched {
		assert.Equal(t, c.Name == "web-edge", c.IsRemote, c.Name)
		if c.IsRemote {
			assert.Equal(t, "sim-spoke", c.NodeID)
		}
	}
	assert.Contains(t, simNames(res.Unmatched), "billing")
	assert.True(t, res.Partial, "a spoke that is known but disconnected means the list is incomplete")
	assert.Contains(t, res.UnavailableNodes, "sim-gone")
}

func TestAnalyzePatterns_StaysWithinItsBounds(t *testing.T) {
	patterns, _ := buildVisibilityPatterns(true, "web*", nil)

	many := make([]accessContainer, maxSimulateContainers+500)
	for i := range many {
		many[i] = accessContainer{Name: fmt.Sprintf("web-%d", i), NodeID: "n"}
	}
	res := analyzePatterns(patterns, false, many, simulateRequest{AllowedContainers: "web*", IsRestrictedAccess: true}, nil, time.Now().Add(time.Minute))
	assert.True(t, res.Truncated)
	assert.Equal(t, maxSimulateContainers, res.ContainersChecked)
	assert.Equal(t, maxSimulateContainers, res.MatchedCount)
	assert.Len(t, res.Matched, maxSimulateListed, "the returned lists are capped")
	assert.Contains(t, findings(res), "truncated")

	res = analyzePatterns(patterns, false, many[:100], simulateRequest{AllowedContainers: "web*", IsRestrictedAccess: true}, nil, time.Now().Add(-time.Second))
	assert.True(t, res.Truncated, "a spent time budget stops the analysis")
	assert.Zero(t, res.ContainersChecked)
}

func TestFullyAnchored(t *testing.T) {
	for expr, want := range map[string]bool{
		`^web$`:       true,
		`^(a|b)$`:     true,
		`^a|b$`:       false,
		`^web`:        false,
		`web$`:        false,
		`^web\$`:      false,
		`^[$]x$`:      true,
		`^(?:a|b)c$`:  true,
		`^a$|^b$`:     false,
		`^web[|]db$`:  true,
		`^web\|db$`:   true,
		``:            false,
		`^`:           false,
		`^[a-z]+-\d$`: true,
	} {
		assert.Equal(t, want, fullyAnchored(expr), expr)
	}
}

// The simulator reuses the enforcement builder, so a pattern list it describes
// is the one a real account would get.
func TestSimulate_AgreesWithEnforcementForRealAccounts(t *testing.T) {
	_, e := setupSimulate(t, "")
	for _, user := range []int{accWebOnly, accTeamDB, accMatchAll, accNoPatterns} {
		var u db.User
		require.NoError(t, db.GormDB.Preload("Team").First(&u, user).Error)
		body := map[string]interface{}{"allowed_containers": u.AllowedContainers, "is_restricted_access": u.IsRestrictedAccess}
		if u.TeamID != nil {
			body["team_id"] = *u.TeamID
		}
		raw, _ := json.Marshal(body)
		_, res := runSimulation(t, e, accAdmin, string(raw))

		visible := map[string]bool{}
		for _, c := range res.Matched {
			visible[c.Name] = true
		}
		for _, name := range []string{"web", "db"} {
			assert.Equal(t, matchesAuthorizedContainer(user, name), visible[name], "user %d, container %q", user, name)
		}
	}
}
