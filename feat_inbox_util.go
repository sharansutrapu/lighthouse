package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// attentionRankSQL orders severities the same way severityRank does, so the
// database can sort items most urgent first.
const attentionRankSQL = "CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END"

var attentionSeverities = []string{AttentionCritical, AttentionHigh, AttentionMedium, AttentionLow, AttentionInfo}

func validAttentionSeverity(s string) bool {
	for _, v := range attentionSeverities {
		if s == v {
			return true
		}
	}
	return false
}

func validAttentionStatus(s string) bool {
	switch s {
	case AttentionOpen, AttentionAcked, AttentionSnoozed, AttentionResolved:
		return true
	}
	return false
}

// truncateRunes cuts s to at most n runes, marking the cut with an ellipsis.
func truncateRunes(s string, n int) string {
	if n <= 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	value, exp := float64(n), 0
	for value >= unit && exp < 4 {
		value /= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", value, "KMGT"[exp-1])
}

// humanDuration renders a span the way a person would say it.
func humanDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return countOf(max(int(d.Seconds()), 1), "second")
	case d < time.Hour:
		return countOf(int(d.Minutes()), "minute")
	case d < 48*time.Hour:
		return countOf(int(d.Hours()), "hour")
	}
	return countOf(int(d.Hours()/24), "day")
}

// countOf renders "1 minute" / "3 minutes". Nouns with an irregular plural pass
// it as the optional third argument.
func countOf(n int, noun string, plural ...string) string {
	if n == 1 {
		return "1 " + noun
	}
	if len(plural) > 0 {
		return fmt.Sprintf("%d %s", n, plural[0])
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func percentOf(part, whole int64) float64 {
	if whole <= 0 {
		return 0
	}
	return float64(part) * 100 / float64(whole)
}

func roundTo(v float64, places int) float64 {
	p := 1.0
	for i := 0; i < places; i++ {
		p *= 10
	}
	if v < 0 {
		return -float64(int64(-v*p+0.5)) / p
	}
	return float64(int64(v*p+0.5)) / p
}

// secretPatterns find credentials in free text (error messages, log lines,
// URLs) so they never reach an item that many people can read.
var secretPatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@]+@`), "${1}***@"},
	{regexp.MustCompile(`(?i)([?&][\w.-]*(?:token|auth|apikey|api_key|key|password|pwd|secret|sig|signature|credential)[\w.-]*=)[^&\s"']+`), "${1}***"},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), "${1} ***"},
	{regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key)\b(["']?\s*[=:]\s*["']?)[^\s,;"'}]+`), "${1}${2}***"},
	{regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), "***"},
}

func redactSecrets(s string) string {
	for _, p := range secretPatterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}

// safeText prepares an error or log excerpt for display: secrets removed,
// whitespace collapsed, length bounded.
func safeText(s string, maxRunes int) string {
	s = redactSecrets(strings.Join(strings.Fields(s), " "))
	return truncateRunes(s, maxRunes)
}

// lastLine returns the last non-empty line of a multi-line log.
func lastLine(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if line := strings.TrimSpace(lines[i]); line != "" {
			return line
		}
	}
	return ""
}

// abnormalExit reports whether an exit looks like a failure rather than a
// deliberate stop. 137 (SIGKILL) and 143 (SIGTERM) are what `docker stop`
// produces, so they only count when the kernel killed the process for memory.
func abnormalExit(code int, oomKilled bool) bool {
	if oomKilled {
		return true
	}
	return code != 0 && code != 137 && code != 143
}

// inboxLocalNode names this server in item keys and subjects.
func inboxLocalNode() string {
	if strings.TrimSpace(NodeID) != "" {
		return NodeID
	}
	return "local"
}

func shortContainerID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
