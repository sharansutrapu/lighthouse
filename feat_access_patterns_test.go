package main

import (
	"regexp"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
)

// legacyVisibilityPatterns is the algorithm getAuthorizedPatterns used before
// it was split into buildVisibilityPatterns. Keeping it here pins the
// refactoring: the two must produce the same regular expressions for every
// combination of account flags, patterns and team.
func legacyVisibilityPatterns(restricted bool, userAllowed string, team *db.Team) []string {
	isRestricted := restricted || team != nil
	allowed := userAllowed
	if team != nil && team.AllowedContainers != "" {
		if allowed == "" || allowed == ".*" {
			allowed = team.AllowedContainers
		} else {
			allowed = allowed + "," + team.AllowedContainers
		}
	}
	if !isRestricted {
		return []string{".*"}
	}
	if allowed == "" {
		return []string{"^$"}
	}
	var out []string
	for _, p := range strings.Split(allowed, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		var regP string
		if strings.HasPrefix(p, "^") || strings.HasSuffix(p, "$") {
			regP = p
		} else {
			regP = strings.ReplaceAll(p, "*", ".*")
			regP = strings.ReplaceAll(regP, "..*", ".*")
			if !strings.ContainsAny(regP, "()[]{}|") {
				if !strings.HasPrefix(regP, "^") {
					regP = "^" + regP
				}
				if !strings.HasSuffix(regP, "$") {
					regP = regP + "$"
				}
			}
		}
		if len(regP) > maxContainerPatternLen {
			continue
		}
		if re, err := regexp.Compile(regP); err == nil {
			out = append(out, re.String())
		}
	}
	return out
}

func regexStrings(res []*regexp.Regexp) []string {
	var out []string
	for _, re := range res {
		out = append(out, re.String())
	}
	return out
}

func TestCompileVisibilityPatterns_MatchesTheOriginalAlgorithm(t *testing.T) {
	lists := []string{
		"", ".*", "web", "web*", " web , db* ,, ", "^web$", "^web", "web$", "(web|db)", "[ab]+", "web-?", "a{2,3}",
		"^(unterminated", "(unterminated", "*", "**", "web.*", "..*", "web,^db$,(x|y),*-cache",
		"^" + strings.Repeat("a", maxContainerPatternLen+5) + "$", strings.Repeat("b", maxContainerPatternLen), "web,^" + strings.Repeat("c", 400),
	}
	teams := []*db.Team{
		nil,
		{AllowedContainers: ""},
		{AllowedContainers: ".*"},
		{AllowedContainers: "team-*"},
		{AllowedContainers: "^t1$, t2"},
		{AllowedContainers: "(oops"},
	}
	for _, restricted := range []bool{false, true} {
		for _, list := range lists {
			for _, team := range teams {
				got := regexStrings(compileVisibilityPatterns(restricted, list, team))
				want := legacyVisibilityPatterns(restricted, list, team)
				assert.Equal(t, want, got, "restricted=%v list=%q team=%+v", restricted, list, team)
			}
		}
	}
}

func TestBuildVisibilityPatterns_MergeAndSources(t *testing.T) {
	tests := []struct {
		name         string
		restricted   bool
		allowed      string
		team         *db.Team
		unrestricted bool
		want         []visibilityPattern // Raw, Source, Regex only
	}{
		{"no flag and no team sees everything", false, "web", nil, true,
			[]visibilityPattern{{Raw: ".*", Source: patternSourceDefault, Regex: ".*"}}},
		{"restricted without patterns sees nothing", true, "", nil, false,
			[]visibilityPattern{{Raw: "", Source: patternSourceDefault, Regex: "^$"}}},
		{"plain name and glob are anchored", true, "web, api-*", nil, false,
			[]visibilityPattern{{Raw: "web", Source: patternSourceUser, Regex: "^web$"}, {Raw: "api-*", Source: patternSourceUser, Regex: "^api-.*$"}}},
		{"explicit regex is used as typed", true, "^db", nil, false,
			[]visibilityPattern{{Raw: "^db", Source: patternSourceUser, Regex: "^db"}}},
		{"grouping characters disable auto-anchoring", true, "(web|db)", nil, false,
			[]visibilityPattern{{Raw: "(web|db)", Source: patternSourceUser, Regex: "(web|db)"}}},
		{"team membership restricts even without the flag", false, "", &db.Team{AllowedContainers: "ops-*"}, false,
			[]visibilityPattern{{Raw: "ops-*", Source: patternSourceTeam, Regex: "^ops-.*$"}}},
		{"the team replaces a default .* of the account", true, ".*", &db.Team{AllowedContainers: "^db$"}, false,
			[]visibilityPattern{{Raw: "^db$", Source: patternSourceTeam, Regex: "^db$"}}},
		{"own and team patterns are combined", true, "web", &db.Team{AllowedContainers: "db"}, false,
			[]visibilityPattern{{Raw: "web", Source: patternSourceUser, Regex: "^web$"}, {Raw: "db", Source: patternSourceTeam, Regex: "^db$"}}},
		{"a team without patterns adds nothing", true, "web", &db.Team{}, false,
			[]visibilityPattern{{Raw: "web", Source: patternSourceUser, Regex: "^web$"}}},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got, unrestricted := buildVisibilityPatterns(tc.restricted, tc.allowed, tc.team)
			assert.Equal(t, tc.unrestricted, unrestricted)
			if assert.Len(t, got, len(tc.want)) {
				for i := range got {
					assert.Equal(t, tc.want[i].Raw, got[i].Raw)
					assert.Equal(t, tc.want[i].Source, got[i].Source)
					assert.Equal(t, tc.want[i].Regex, got[i].Regex)
					assert.Empty(t, got[i].Err)
					assert.NotNil(t, got[i].Compiled)
				}
			}
		})
	}
}

func TestBuildVisibilityPatterns_ReportsWhyEnforcementSkipsAPattern(t *testing.T) {
	long := "^" + strings.Repeat("a", maxContainerPatternLen+1) + "$"
	patterns, _ := buildVisibilityPatterns(true, "ok, (broken, "+long+", ["+strings.Repeat("x", 500), nil)
	assert.Len(t, patterns, 4)
	assert.Empty(t, patterns[0].Err)
	assert.Contains(t, patterns[1].Err, "missing closing )")
	assert.Contains(t, patterns[2].Err, "longer than")
	assert.Nil(t, patterns[2].Compiled)
	assert.NotEmpty(t, patterns[3].Err)
	for _, p := range patterns {
		assert.LessOrEqual(t, len(p.Err), 210, "error text must stay bounded")
	}
}

// The quiet validity check analysis endpoints use and the logging one used by
// enforcement must always agree on which patterns are usable.
func TestCheckVisibilityRegex_AgreesWithAppendValidatedPattern(t *testing.T) {
	for _, regex := range []string{
		"^web$", ".*", "", "(", "a{1001}", "(a+)+$", `\p{Han}+`, "[z-a]", strings.Repeat("a", maxContainerPatternLen), strings.Repeat("a", maxContainerPatternLen+1), "^$",
	} {
		compiled, problem := checkVisibilityRegex(regex)
		enforced := appendValidatedPattern(nil, regex)
		assert.Equal(t, problem == "", len(enforced) == 1, "regex %q", regex)
		assert.Equal(t, problem == "", compiled != nil, "regex %q", regex)
	}
}

func TestGetAuthorizedPatterns_UsesTheSharedBuilder(t *testing.T) {
	setupAccessDB(t)
	for _, tc := range []struct {
		user int
		want []string
	}{
		{accWebOnly, []string{"^web$"}},
		{accTeamDB, []string{"^db$"}},
		{accUnbounded, []string{".*"}},
		{accNoPatterns, []string{"^$"}},
		{accMatchAll, []string{"^.*$"}},
	} {
		assert.Equal(t, tc.want, regexStrings(getAuthorizedPatterns(tc.user)), "user %d", tc.user)
	}
}
