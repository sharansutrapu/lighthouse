package main

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

// The pattern simulator previews a visibility change before it is saved: which
// of today's containers a pattern list would let an account see, which patterns
// enforcement would silently skip, and where a pattern is likely to match more
// (or less) than its author meant. It builds the pattern list with the same
// function enforcement uses and never executes or changes anything.

const (
	maxSimulateBody       = 32 << 10
	maxSimulateInputLen   = 8192
	maxSimulatePatterns   = 100
	maxSimulateContainers = 5000
	maxSimulateListed     = 500
	maxSimulateFindings   = 200
	simulateBudget        = 3 * time.Second
)

type simulateRequest struct {
	AllowedContainers  string `json:"allowed_containers"`
	IsRestrictedAccess bool   `json:"is_restricted_access"`
	TeamID             *uint  `json:"team_id"`
}

type simulatedContainer struct {
	Name           string `json:"name"`
	Image          string `json:"image"`
	State          string `json:"state"`
	NodeID         string `json:"node_id"`
	IsRemote       bool   `json:"is_remote"`
	IsPlatform     bool   `json:"is_platform,omitempty"`
	MatchedPattern string `json:"matched_pattern,omitempty"`
}

type lintFinding struct {
	Code     string   `json:"code"`
	Severity string   `json:"severity"` // "warn" or "info"
	Pattern  string   `json:"pattern,omitempty"`
	Message  string   `json:"message"`
	Examples []string `json:"examples,omitempty"`
}

type simulateError struct {
	Pattern string `json:"pattern"`
	Message string `json:"message"`
}

type simulatePatternView struct {
	Raw        string `json:"raw"`
	Source     string `json:"source"`
	Regex      string `json:"regex"`
	Valid      bool   `json:"valid"`
	Error      string `json:"error,omitempty"`
	MatchCount int    `json:"match_count"`
}

type simulateResult struct {
	Unrestricted      bool                  `json:"unrestricted"`
	Patterns          []simulatePatternView `json:"patterns"`
	Errors            []simulateError       `json:"errors"`
	Warnings          []lintFinding         `json:"warnings"`
	Matched           []simulatedContainer  `json:"matched"`
	Unmatched         []simulatedContainer  `json:"unmatched"`
	Hidden            []simulatedContainer  `json:"hidden"`
	MatchedCount      int                   `json:"matched_count"`
	UnmatchedCount    int                   `json:"unmatched_count"`
	HiddenCount       int                   `json:"hidden_count"`
	Truncated         bool                  `json:"truncated"`
	Partial           bool                  `json:"partial"`
	UnavailableNodes  []string              `json:"unavailable_nodes"`
	InventoryProblem  string                `json:"inventory_problem,omitempty"`
	ContainersChecked int                   `json:"containers_checked"`
}

// handlePOSTAccessSimulate previews a visibility pattern list (admin only).
func handlePOSTAccessSimulate(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return nil
		}
		var req simulateRequest
		if !decodeStrictJSON(c, &req, maxSimulateBody) {
			return nil
		}
		if msg := validateSimulateInput(req.AllowedContainers); msg != "" {
			return jsonError(c, http.StatusBadRequest, msg)
		}
		var team *db.Team
		if req.TeamID != nil {
			var t db.Team
			if err := db.GormDB.Where("id = ?", *req.TeamID).First(&t).Error; err != nil {
				return jsonError(c, http.StatusBadRequest, "team_id does not match a team")
			}
			team = &t
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 10*time.Second)
		defer cancel()
		containers, unavailable, err := collectContainers(ctx, cli)
		problem := ""
		if err != nil {
			problem = "The container list could not be read, so matches cannot be previewed."
			containers = nil
		}

		patterns, unrestricted := buildVisibilityPatterns(req.IsRestrictedAccess, req.AllowedContainers, team)
		result := analyzePatterns(patterns, unrestricted, containers, req, team, time.Now().Add(simulateBudget))
		result.Partial = len(unavailable) > 0
		result.UnavailableNodes = nonNil(unavailable)
		result.InventoryProblem = problem
		return c.JSON(http.StatusOK, result)
	}
}

// validateSimulateInput bounds the pattern text before anything is compiled.
func validateSimulateInput(text string) string {
	switch {
	case len(text) > maxSimulateInputLen:
		return fmt.Sprintf("allowed_containers must be at most %d characters", maxSimulateInputLen)
	case !utf8.ValidString(text) || strings.ContainsRune(text, 0):
		return "allowed_containers must be valid text without NUL characters"
	}
	count := 0
	for _, p := range strings.Split(text, ",") {
		if strings.TrimSpace(p) != "" {
			count++
		}
	}
	if count > maxSimulatePatterns {
		return fmt.Sprintf("at most %d patterns can be simulated at once", maxSimulatePatterns)
	}
	return ""
}

var (
	// universalProbes are names a match-everything pattern matches all of.
	universalProbes = []string{"a", "web", "x-y_z.9", "0", "lighthouse", strings.Repeat("z", 60)}
	// globStarRe finds a * that reads as a glob wildcard (not as a regex
	// quantifier applied to ., a group or a class).
	globStarRe     = regexp.MustCompile(`(^|[^.)\]}\\])\*`)
	braceCommaRe   = regexp.MustCompile(`\{[^{},]*,[^{}]*\}`)
	regexMetaChars = "()[]{}|"
)

// analyzePatterns evaluates the pattern list against the containers. It is a
// pure function of its inputs apart from the deadline.
func analyzePatterns(patterns []visibilityPattern, unrestricted bool, containers []accessContainer, req simulateRequest, team *db.Team, deadline time.Time) simulateResult {
	res := simulateResult{
		Unrestricted: unrestricted, Errors: []simulateError{}, Warnings: []lintFinding{},
		Matched: []simulatedContainer{}, Unmatched: []simulatedContainer{}, Hidden: []simulatedContainer{}, UnavailableNodes: []string{},
	}
	if len(containers) > maxSimulateContainers {
		containers = containers[:maxSimulateContainers]
		res.Truncated = true
	}
	res.ContainersChecked = len(containers)

	// matches[i] lists the containers pattern i matches. The deadline is
	// checked between patterns because one pattern can be slow on its own; a
	// container whose patterns were not all tried is left out entirely.
	matches := make([][]int, len(patterns))
	firstMatch := make([]int, len(containers))
	hits := make([]int, 0, len(patterns))
scan:
	for ci, ctr := range containers {
		hits = hits[:0]
		for pi, p := range patterns {
			if time.Now().After(deadline) {
				res.Truncated = true
				res.ContainersChecked = ci
				containers, firstMatch = containers[:ci], firstMatch[:ci]
				break scan
			}
			if p.Compiled != nil && p.Compiled.MatchString(ctr.Name) {
				hits = append(hits, pi)
			}
		}
		firstMatch[ci] = -1
		for _, pi := range hits {
			matches[pi] = append(matches[pi], ci)
			if firstMatch[ci] < 0 {
				firstMatch[ci] = pi
			}
		}
	}

	res.Patterns = make([]simulatePatternView, 0, len(patterns))
	for pi, p := range patterns {
		res.Patterns = append(res.Patterns, simulatePatternView{Raw: p.Raw, Source: p.Source, Regex: p.Regex, Valid: p.Err == "", Error: p.Err, MatchCount: len(matches[pi])})
		if p.Err != "" {
			res.Errors = append(res.Errors, simulateError{Pattern: p.Raw, Message: p.Err + "; enforcement would skip this pattern"})
		}
	}

	for ci, ctr := range containers {
		sim := simulatedContainer{Name: ctr.Name, Image: ctr.Image, State: ctr.State, NodeID: ctr.NodeID, IsRemote: ctr.Remote, IsPlatform: isLightHouseSelfContainer(ctr.Name, ctr.Image)}
		switch {
		case firstMatch[ci] < 0:
			res.UnmatchedCount++
			if len(res.Unmatched) < maxSimulateListed {
				res.Unmatched = append(res.Unmatched, sim)
			}
		case !sim.IsPlatform && isExcludedContainer(ctr.Name, ctr.Image):
			sim.MatchedPattern = patterns[firstMatch[ci]].Raw
			res.HiddenCount++
			if len(res.Hidden) < maxSimulateListed {
				res.Hidden = append(res.Hidden, sim)
			}
		default:
			sim.MatchedPattern = patterns[firstMatch[ci]].Raw
			res.MatchedCount++
			if len(res.Matched) < maxSimulateListed {
				res.Matched = append(res.Matched, sim)
			}
		}
	}

	res.Warnings = lintPatterns(patterns, unrestricted, containers, matches, req, team)
	if res.Truncated {
		res.Warnings = append(res.Warnings, lintFinding{Code: "truncated", Severity: "info", Message: "Only part of the container list could be checked within the size and time limits."})
	}
	return res
}

// lintPatterns finds patterns that probably do not do what their author meant.
func lintPatterns(patterns []visibilityPattern, unrestricted bool, containers []accessContainer, matches [][]int, req simulateRequest, team *db.Team) []lintFinding {
	var out []lintFinding
	add := func(f lintFinding) {
		if len(out) < maxSimulateFindings {
			out = append(out, f)
		}
	}

	switch {
	case unrestricted:
		add(lintFinding{Code: "unrestricted_account", Severity: "info", Message: "An account without the restricted flag and without a team ignores patterns and sees every container (except the platform and EXCLUDE_CONTAINERS ones)."})
	case team != nil && !req.IsRestrictedAccess:
		add(lintFinding{Code: "team_makes_restricted", Severity: "info", Message: fmt.Sprintf("Joining team %q makes the account restricted to the patterns even though its own restricted flag is off.", team.Name)})
	}
	if team != nil && team.AllowedContainers != "" && (req.AllowedContainers == "" || req.AllowedContainers == ".*") {
		add(lintFinding{Code: "team_replaces_default", Severity: "info", Message: fmt.Sprintf("The account's own list (%q) is replaced by team %q's patterns, not combined with them.", req.AllowedContainers, team.Name)})
	}
	if braceCommaRe.MatchString(req.AllowedContainers) {
		add(lintFinding{Code: "comma_in_braces", Severity: "warn", Message: "A comma inside {…} separates two patterns, so {a,b} is not read as a group. Write (a|b) instead."})
	}

	usable := 0
	seen := map[string]bool{}
	for pi, p := range patterns {
		if p.Err != "" {
			continue
		}
		if p.Source == patternSourceDefault && !unrestricted {
			continue
		}
		usable++
		if p.Source == patternSourceDefault {
			continue
		}
		if seen[p.Raw] {
			add(lintFinding{Code: "duplicate", Severity: "info", Pattern: p.Raw, Message: fmt.Sprintf("%q is listed more than once.", p.Raw)})
		}
		seen[p.Raw] = true

		regexMode := strings.HasPrefix(p.Raw, "^") || strings.HasSuffix(p.Raw, "$")
		universal := matchesAllProbes(p)
		if universal {
			add(lintFinding{Code: "match_all", Severity: "warn", Pattern: p.Raw,
				Message: fmt.Sprintf("%q matches every container name, including the LightHouse platform container and any container created later.", p.Raw)})
		}
		extras := unanchoredExtras(p, containers, matches[pi])
		switch {
		case len(extras) > 0:
			add(lintFinding{Code: "unanchored", Severity: "warn", Pattern: p.Raw, Examples: firstN(extras, 5),
				Message: fmt.Sprintf("%q is not anchored, so it also matches %d container(s) whose name merely contains or starts with it. Anchor it with ^ and $.", p.Raw, len(extras))})
		case !universal && !fullyAnchored(p.Regex):
			add(lintFinding{Code: "unanchored", Severity: "info", Pattern: p.Raw,
				Message: fmt.Sprintf("%q is not anchored (^…$): it also matches any name that merely contains or starts with it, such as a container added later.", p.Raw)})
		}
		if regexMode && globStarRe.MatchString(p.Raw) {
			add(lintFinding{Code: "glob_in_regex", Severity: "warn", Pattern: p.Raw,
				Message: fmt.Sprintf("%q starts with ^ or ends with $, so it is read as a regular expression and * repeats the previous character instead of matching any text. For \"starts with\" write ^name.*$ (or just name*).", p.Raw)})
		} else if !regexMode && globStarRe.MatchString(p.Raw) && !strings.ContainsAny(p.Raw, regexMetaChars) {
			add(lintFinding{Code: "glob_translated", Severity: "info", Pattern: p.Raw,
				Message: fmt.Sprintf("%q is treated as a glob and becomes %s here. Alert rules and other regular-expression fields do not translate globs: there it would mean the text before the * followed by any number of the preceding character.", p.Raw, p.Regex)})
		}
		if strings.Contains(strings.ReplaceAll(p.Raw, "(?", ""), "?") && !strings.ContainsAny(p.Raw, regexMetaChars+"\\") {
			add(lintFinding{Code: "glob_question", Severity: "warn", Pattern: p.Raw,
				Message: fmt.Sprintf("In %q the ? is a regular-expression quantifier (the previous character is optional), not \"any one character\". Use . for one character.", p.Raw)})
		}
		if !universal && len(containers) > 0 && len(matches[pi]) == 0 {
			add(lintFinding{Code: "unused", Severity: "info", Pattern: p.Raw, Message: fmt.Sprintf("%q matches no current container; check for a typo.", p.Raw)})
		}
		if !universal && p.Compiled != nil && p.Compiled.MatchString("lighthouse") {
			add(lintFinding{Code: "platform", Severity: "warn", Pattern: p.Raw,
				Message: fmt.Sprintf("%q matches the LightHouse platform container: an account with it can view that container's details (logs, scans, starting, stopping, shell and files stay blocked).", p.Raw)})
		}
	}
	if !unrestricted && usable == 0 {
		add(lintFinding{Code: "no_usable_patterns", Severity: "warn", Message: "There is no usable pattern, so the account would see no containers."})
	}

	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity == "warn" && out[j].Severity != "warn" })
	return out
}

// matchesAllProbes reports whether a pattern matches every probe name, which is
// what a "match everything" pattern such as .* or ^.+$ does.
func matchesAllProbes(p visibilityPattern) bool {
	if p.Compiled == nil {
		return false
	}
	for _, name := range universalProbes {
		if !p.Compiled.MatchString(name) {
			return false
		}
	}
	return true
}

// unanchoredExtras names the containers a pattern matches only because it is
// not anchored: the ones its whole-name form ^(?:…)$ would not match.
func unanchoredExtras(p visibilityPattern, containers []accessContainer, matched []int) []string {
	if p.Compiled == nil || fullyAnchored(p.Regex) {
		return nil
	}
	strict, problem := checkVisibilityRegex("^(?:" + p.Regex + ")$")
	if problem != "" {
		return nil
	}
	var extras []string
	for _, ci := range matched {
		if !strict.MatchString(containers[ci].Name) {
			extras = append(extras, containers[ci].Name)
		}
	}
	return extras
}

// fullyAnchored reports whether a regular expression is a single alternative
// that starts with ^ and ends with an unescaped $.
func fullyAnchored(expr string) bool {
	if !strings.HasPrefix(expr, "^") || !strings.HasSuffix(expr, "$") || strings.HasSuffix(expr, `\$`) {
		return false
	}
	depth, inClass := 0, false
	for i := 0; i < len(expr); i++ {
		switch ch := expr[i]; {
		case ch == '\\':
			i++
		case inClass:
			if ch == ']' {
				inClass = false
			}
		case ch == '[':
			inClass = true
		case ch == '(':
			depth++
		case ch == ')':
			depth--
		case ch == '|' && depth == 0:
			return false
		}
	}
	return true
}

func firstN(items []string, n int) []string {
	if len(items) > n {
		return items[:n]
	}
	return items
}
