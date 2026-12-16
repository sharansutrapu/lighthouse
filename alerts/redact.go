package alerts

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// secretReplacers scrub the shapes credentials most often take in text that
// ends up in alert details: log lines, compose output, error messages. It is a
// safety net, not a guarantee, so it errs on the side of masking.
var secretReplacers = []struct {
	re   *regexp.Regexp
	repl string
}{
	// scheme://user:password@host
	{regexp.MustCompile(`(://[^/\s:@]*:)[^@\s/]+@`), `${1}[REDACTED]@`},
	// Authorization header values
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), `${1} [REDACTED]`},
	// key=value / key: value where the key names a secret
	{regexp.MustCompile(`(?i)([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|authorization)[A-Za-z0-9_.-]*)(["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&"']+)`), `${1}${2}[REDACTED]`},
	// Telegram bot tokens inside API URLs
	{regexp.MustCompile(`(/bot)\d{5,}:[A-Za-z0-9_-]{20,}`), `${1}[REDACTED]`},
}

// RedactSecrets masks credentials in free text.
func RedactSecrets(s string) string {
	if s == "" {
		return s
	}
	for _, r := range secretReplacers {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// clipText shortens s to at most max bytes without splitting a character,
// marking the cut with an ellipsis.
func clipText(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// hostLabel reduces a URL to its host so it can be shown and stored without
// the path or query that usually carry a webhook's secret.
func hostLabel(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	return rest
}
