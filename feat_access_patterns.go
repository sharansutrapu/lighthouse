package main

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"

	"lighthouse/db"
)

// Where an effective visibility pattern comes from.
const (
	patternSourceUser    = "user"
	patternSourceTeam    = "team"
	patternSourceDefault = "default" // an implicit pattern: match-everything or match-nothing
)

// visibilityPattern is one entry of an account's effective container
// visibility list. getAuthorizedPatterns builds its regexes from exactly these
// entries, and the access explainer and pattern simulator read them too, so
// what they report is what enforcement does.
type visibilityPattern struct {
	Raw      string         // as typed, trimmed
	Source   string         // patternSourceUser, patternSourceTeam or patternSourceDefault
	Regex    string         // the regular expression after glob translation and anchoring
	Compiled *regexp.Regexp // nil when enforcement skips the pattern
	Err      string         // why enforcement skips it
}

// visibilityRegexSource turns one trimmed, non-empty pattern into the regular
// expression enforcement compiles. A pattern that starts with ^ or ends with $
// is a regex and is used verbatim; anything else has * widened to a glob and,
// unless it uses regex grouping characters, is anchored on both ends.
func visibilityRegexSource(p string) string {
	if strings.HasPrefix(p, "^") || strings.HasSuffix(p, "$") {
		return p
	}
	regP := strings.ReplaceAll(p, "*", ".*")
	regP = strings.ReplaceAll(regP, "..*", ".*")
	if !strings.ContainsAny(regP, "()[]{}|") {
		if !strings.HasPrefix(regP, "^") {
			regP = "^" + regP
		}
		if !strings.HasSuffix(regP, "$") {
			regP = regP + "$"
		}
	}
	return regP
}

// maxRegexpProgramSize bounds how large a visibility pattern may expand to once
// counted repetitions are unrolled. Go's regexp is linear-time, so there is no
// catastrophic backtracking, but a short pattern such as (a{1000}){1000} still
// compiles to a program of millions of instructions.
const maxRegexpProgramSize = 20000

// checkVisibilityRegex applies the limits every visibility pattern is held to
// (appendValidatedPattern, which enforcement uses, delegates here): a length
// cap, a size cap on the compiled form, and a successful compile. It returns
// the reason a pattern is unusable. It is quiet, so analysis endpoints can call
// it freely.
func checkVisibilityRegex(regP string) (*regexp.Regexp, string) {
	if len(regP) > maxContainerPatternLen {
		return nil, fmt.Sprintf("longer than %d characters", maxContainerPatternLen)
	}
	if parsed, err := syntax.Parse(regP, syntax.Perl); err == nil && programSize(parsed) > maxRegexpProgramSize {
		return nil, "too complex: it expands to a very large program"
	}
	compiled, err := regexp.Compile(regP)
	if err != nil {
		return nil, regexpErrorText(err)
	}
	return compiled, ""
}

// programSize estimates the number of instructions a parsed expression
// compiles to, saturating just above maxRegexpProgramSize.
func programSize(re *syntax.Regexp) int {
	size := 1
	for _, sub := range re.Sub {
		size += programSize(sub)
		if size > maxRegexpProgramSize {
			return maxRegexpProgramSize + 1
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		size = len(re.Rune)
	case syntax.OpRepeat:
		n := re.Max
		if n < re.Min {
			n = re.Min
		}
		if n < 1 {
			n = 1
		}
		if size > (maxRegexpProgramSize+1)/n {
			return maxRegexpProgramSize + 1
		}
		size *= n
	}
	if size > maxRegexpProgramSize {
		return maxRegexpProgramSize + 1
	}
	return size
}

// regexpErrorText keeps only the reason from a regexp syntax error, bounded so
// a hostile pattern cannot bounce a huge string back through an API.
func regexpErrorText(err error) string {
	msg := strings.TrimPrefix(err.Error(), "error parsing regexp: ")
	if len(msg) > 200 {
		msg = msg[:200] + "…"
	}
	return msg
}

// buildVisibilityPatterns lists the patterns that decide which containers an
// account may see, merging the account's own list with its team's exactly as
// enforcement does:
//
//   - an account without the restricted flag and without a team sees everything;
//   - a team member is always restricted, whatever the flag says;
//   - the account's own list is replaced by the team's when it is empty or the
//     default ".*", and otherwise the two lists are combined;
//   - a restricted account with no patterns at all sees nothing.
func buildVisibilityPatterns(restricted bool, userAllowed string, team *db.Team) (patterns []visibilityPattern, unrestricted bool) {
	if !restricted && team == nil {
		return []visibilityPattern{{Raw: ".*", Source: patternSourceDefault, Regex: ".*", Compiled: regexp.MustCompile(".*")}}, true
	}

	type part struct{ text, source string }
	parts := []part{{userAllowed, patternSourceUser}}
	if team != nil && team.AllowedContainers != "" {
		if userAllowed == "" || userAllowed == ".*" {
			parts = []part{{team.AllowedContainers, patternSourceTeam}}
		} else {
			parts = append(parts, part{team.AllowedContainers, patternSourceTeam})
		}
	}
	texts := make([]string, 0, len(parts))
	for _, p := range parts {
		texts = append(texts, p.text)
	}
	if strings.Join(texts, ",") == "" {
		return []visibilityPattern{{Source: patternSourceDefault, Regex: "^$", Compiled: regexp.MustCompile("^$")}}, false
	}

	for _, p := range parts {
		for _, raw := range strings.Split(p.text, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			vp := visibilityPattern{Raw: raw, Source: p.source, Regex: visibilityRegexSource(raw)}
			vp.Compiled, vp.Err = checkVisibilityRegex(vp.Regex)
			patterns = append(patterns, vp)
		}
	}
	return patterns, false
}

// compileVisibilityPatterns is the enforcement form of buildVisibilityPatterns:
// the compiled regexes of every pattern that is usable. Unusable ones are
// skipped (and logged) so one bad entry cannot break visibility for the rest.
func compileVisibilityPatterns(restricted bool, userAllowed string, team *db.Team) []*regexp.Regexp {
	built, _ := buildVisibilityPatterns(restricted, userAllowed, team)
	var compiled []*regexp.Regexp
	for _, p := range built {
		compiled = appendValidatedPattern(compiled, p.Regex)
	}
	return compiled
}
