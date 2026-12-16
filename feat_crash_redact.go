package main

import (
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Redaction for everything a crash report stores. Logs are the risky part:
// applications print tokens, passwords and connection strings, and a report
// outlives the container and is readable by more people than the container's
// owner. Environment values are never stored at all (keys only).

const (
	crashRedacted      = "[REDACTED]"
	crashRedactedKey   = "[REDACTED PRIVATE KEY]"
	crashMaxLabelCount = 40
	crashMaxLabelValue = 200
	crashMaxEnvKeys    = 200
)

var (
	crashPrivateKeyBlock = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	// A block cut off by the log tail has no END line; drop everything after BEGIN.
	crashPrivateKeyOpen = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*`)
	// scheme://user:password@host, where the password may itself contain ':' or '@'.
	crashURLCreds = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://[^\s/:@]*):([^\s/]*)@`)
	crashAuthLine = regexp.MustCompile(`(?i)(\bauthorization["']?[ \t]*[:=][ \t]*["']?)((?:bearer|basic|digest|token|negotiate)[ \t]+)?[^\s"',;]+`)
	crashBearer   = regexp.MustCompile(`(?i)\b(bearer)[ \t]+[A-Za-z0-9\-._~+/]{8,}=*`)
	// key=value, key: value and "key":"value" pairs; the key is judged in code.
	crashPair = regexp.MustCompile(`([A-Za-z0-9_.\-]{1,80})(["']?[ \t]*[:=][ \t]*)("(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*'|[^\s"';&]+)`)
	// --password hunter2 style command-line flags.
	crashFlag = regexp.MustCompile(`(?:(?m:^)|[\s"'])(--?[A-Za-z][A-Za-z0-9_-]*)([ \t]+)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"'-][^\s"']*)`)
	crashANSI = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)

	// Well-known credential formats that appear without a telling key name.
	crashTokenFormats = []*regexp.Regexp{
		regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b`),    // AWS access key id
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), // JWT
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`),                                 // GitHub token
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{30,}\b`),                               // GitHub fine-grained token
		regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`),                               // Slack token
		regexp.MustCompile(`\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b`),                       // Stripe key
		regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`),                                     // Google API key
	}

	crashCamelBoundary = regexp.MustCompile(`([a-z0-9])([A-Z])|([A-Z]+)([A-Z][a-z])`)
)

// crashSecretWords are key-name segments that mark a value as a credential.
var crashSecretWords = map[string]bool{
	"password": true, "passwd": true, "pass": true, "pwd": true, "passphrase": true,
	"secret": true, "token": true, "apikey": true,
	"credential": true, "credentials": true, "cred": true, "creds": true,
	"privatekey": true, "accesskey": true, "secretkey": true,
}

// crashKeyQualifiers turn a following "key" segment into a credential name
// (api_key, access-key, privateKey ...).
var crashKeyQualifiers = map[string]bool{
	"api": true, "access": true, "private": true, "secret": true, "master": true,
	"encryption": true, "signing": true, "client": true, "auth": true,
}

// crashSecretSuffixes catch run-together names such as DBPASSWORD or authtoken.
var crashSecretSuffixes = []string{"password", "passwd", "secret", "token", "apikey", "accesskey", "privatekey", "secretkey"}

// crashSecretKey reports whether a key name (an environment variable, a JSON
// field, a query parameter) names a credential.
func crashSecretKey(key string) bool {
	spaced := crashCamelBoundary.ReplaceAllString(key, "${1}${3}_${2}${4}")
	segments := strings.FieldsFunc(strings.ToLower(spaced), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	for i, seg := range segments {
		if crashSecretWords[seg] {
			return true
		}
		if seg == "key" && i > 0 && crashKeyQualifiers[segments[i-1]] {
			return true
		}
	}
	if len(segments) == 1 {
		for _, suffix := range crashSecretSuffixes {
			if strings.HasSuffix(segments[0], suffix) {
				return true
			}
		}
	}
	return false
}

// redactLogSecrets masks credentials in log text: private-key blocks,
// scheme://user:pass@ URLs, Authorization headers and bearer tokens,
// password=/secret=/token=/api_key= pairs (also in JSON and YAML form) and
// well-known token formats (AWS access key ids, JWTs, GitHub, Slack, Stripe and
// Google keys). It is a pure function and idempotent.
func redactLogSecrets(text string) string {
	if text == "" {
		return text
	}
	text = crashPrivateKeyBlock.ReplaceAllString(text, crashRedactedKey)
	text = crashPrivateKeyOpen.ReplaceAllString(text, crashRedactedKey)
	text = crashURLCreds.ReplaceAllString(text, "${1}:"+crashRedacted+"@")
	text = crashAuthLine.ReplaceAllString(text, "${1}${2}"+crashRedacted)
	text = crashBearer.ReplaceAllString(text, "${1} "+crashRedacted)
	text = redactSecretMatches(text, crashPair)
	text = redactSecretMatches(text, crashFlag)
	for _, re := range crashTokenFormats {
		text = re.ReplaceAllString(text, crashRedacted)
	}
	return text
}

// redactSecretMatches masks the value (group 3) of every match of re whose key
// (group 1) names a credential. A match whose key is harmless is skipped
// without consuming its value, so "https://host/?token=abc" still reaches the
// token. Trailing sentence punctuation stays outside the mask.
func redactSecretMatches(s string, re *regexp.Regexp) string {
	var b strings.Builder
	pos := 0
	for pos < len(s) {
		loc := re.FindStringSubmatchIndex(s[pos:])
		if loc == nil {
			break
		}
		keyStart, keyEnd := pos+loc[2], pos+loc[3]
		sepEnd := pos + loc[5]
		valStart, valEnd := pos+loc[6], pos+loc[7]
		if crashSecretKey(s[keyStart:keyEnd]) {
			value := s[valStart:valEnd]
			if strings.HasPrefix(value, crashRedacted) {
				// Already masked (a second pass over redacted text).
				b.WriteString(s[pos:valEnd])
				pos = valEnd
				continue
			}
			tail := ""
			if !strings.HasPrefix(value, `"`) && !strings.HasPrefix(value, `'`) {
				trimmed := strings.TrimRight(value, ",.)]}")
				tail = value[len(trimmed):]
				value = trimmed
			}
			b.WriteString(s[pos:valStart])
			b.WriteString(crashRedactedValue(value))
			b.WriteString(tail)
			pos = valEnd
			continue
		}
		b.WriteString(s[pos:sepEnd])
		pos = sepEnd
	}
	b.WriteString(s[pos:])
	return b.String()
}

// crashRedactedValue replaces a value, keeping its quotes so JSON stays valid.
func crashRedactedValue(v string) string {
	switch {
	case strings.HasPrefix(v, `"`):
		return `"` + crashRedacted + `"`
	case strings.HasPrefix(v, `'`):
		return `'` + crashRedacted + `'`
	}
	return crashRedacted
}

// redactKnownValues removes the values of credential-looking environment
// variables from text wherever they appear, whatever format the application
// printed them in. Short values are left alone: masking "on" or "1" would
// mangle ordinary text.
func redactKnownValues(text string, env []string) string {
	var values []string
	for _, kv := range env {
		key, value, ok := strings.Cut(kv, "=")
		if !ok || len(value) < 6 || !crashSecretKey(key) {
			continue
		}
		values = append(values, value)
		if len(values) == 100 {
			break
		}
	}
	// Longest first, so a value that contains another is masked as a whole.
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	for _, v := range values {
		text = strings.ReplaceAll(text, v, crashRedacted)
	}
	return text
}

// sanitizeLogText makes log text safe to store and display: valid UTF-8 (a
// PostgreSQL text column rejects anything else), no NULs, ANSI colour and
// terminal escapes, other control characters or bidirectional overrides that
// could disguise a line in the UI.
func sanitizeLogText(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = crashANSI.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == '\r':
			return '\n'
		case r < 0x20 || r == 0x7f:
			return -1
		case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f:
			return -1
		}
		return r
	}, s)
}

// crashTailText keeps the last max bytes of s, starting at a line boundary so
// no half line (and no half secret) survives, and reports whether it cut.
func crashTailText(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	t := s[len(s)-max:]
	if i := strings.IndexByte(t, '\n'); i >= 0 && i+1 < len(t) {
		t = t[i+1:]
	}
	return strings.ToValidUTF8(t, ""), true
}

// crashEnvKeys returns the sorted, de-duplicated names of the environment
// variables; values never leave this function.
func crashEnvKeys(env []string) []string {
	seen := make(map[string]bool, len(env))
	keys := make([]string, 0, len(env))
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		key = strings.TrimSpace(key)
		if key == "" || seen[key] {
			continue
		}
		if len(key) > 128 {
			key = key[:128]
		}
		seen[key] = true
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) > crashMaxEnvKeys {
		keys = keys[:crashMaxEnvKeys]
	}
	return keys
}

// crashSafeLabels keeps a bounded copy of container labels with the values of
// credential-looking ones masked (reverse-proxy labels often carry basic-auth
// hashes).
func crashSafeLabels(labels map[string]string) map[string]string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > crashMaxLabelCount {
		keys = keys[:crashMaxLabelCount]
	}
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		v := labels[k]
		lk := strings.ToLower(k)
		switch {
		case crashSecretKey(k), strings.Contains(lk, "basicauth"), strings.Contains(lk, "htpasswd"), strings.HasSuffix(lk, ".users"):
			v = crashRedacted
		default:
			v = redactLogSecrets(v)
		}
		if len(v) > crashMaxLabelValue {
			v = strings.ToValidUTF8(v[:crashMaxLabelValue], "") + "…"
		}
		out[k] = v
	}
	return out
}

// crashClip shortens s to at most n bytes (on a rune boundary) with an ellipsis.
func crashClip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

// tailBuffer is an io.Writer that retains only the last max bytes written, so
// reading a huge log stream never holds more than about twice that in memory.
type tailBuffer struct {
	max       int
	buf       []byte
	truncated bool
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > 2*t.max {
		drop := len(t.buf) - t.max
		t.buf = append(t.buf[:0], t.buf[drop:]...)
		t.truncated = true
	}
	return len(p), nil
}

// String returns the retained tail (at most max bytes).
func (t *tailBuffer) String() string {
	if len(t.buf) > t.max {
		t.truncated = true
		return string(t.buf[len(t.buf)-t.max:])
	}
	return string(t.buf)
}
