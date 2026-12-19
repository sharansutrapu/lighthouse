package gitops

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// MaxDeploymentLogBytes caps stored docker-compose / git output per deployment.
	MaxDeploymentLogBytes = 64 * 1024
	// MaxBackoffDuration caps exponential back-off between failed sync attempts.
	MaxBackoffDuration = 30 * time.Minute
)

var (
	urlCredsPattern = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^:@/\s]+):([^@/\s]+)@`)
	scpSSHPattern   = regexp.MustCompile(`^[a-zA-Z0-9._-]+@([a-zA-Z0-9.-]+):([^\s]+)$`)
	profilePattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	// Numeric host spellings (2130706433, 0x7f.1, 0177.0.0.1) that net.ParseIP
	// rejects but git/curl still resolve as IPv4 addresses.
	legacyIPv4Pattern = regexp.MustCompile(`^(0[xX][0-9a-fA-F]+|[0-9]+)(\.(0[xX][0-9a-fA-F]+|[0-9]+))*$`)
)

// ScrubCredentials removes embedded user:password credentials from URLs and
// replaces any known secret strings with [REDACTED] before logging or alerting.
func ScrubCredentials(s string, extraSecrets ...string) string {
	if s == "" {
		return ""
	}
	out := urlCredsPattern.ReplaceAllString(s, "${1}***@")
	for _, sec := range extraSecrets {
		if sec != "" {
			out = strings.ReplaceAll(out, sec, "[REDACTED]")
		}
	}
	return out
}

// CapOutput truncates logs to maxBytes, appending a truncation marker if cut.
func CapOutput(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	const marker = "\n...[truncated]"
	if maxBytes <= len(marker) {
		return s[:maxBytes]
	}
	return s[:maxBytes-len(marker)] + marker
}

// BackoffDuration computes exponential back-off for consecutive failures:
// 1m, 2m, 4m, 8m, 16m, capped at 30m.
func BackoffDuration(consecutiveFailures int) time.Duration {
	if consecutiveFailures <= 0 {
		return 0
	}
	shift := consecutiveFailures - 1
	if shift > 10 {
		shift = 10
	}
	d := time.Minute << shift
	if d > MaxBackoffDuration {
		return MaxBackoffDuration
	}
	return d
}

// ValidateHost checks SSRF-disallowed hosts (localhost, .internal, loopback,
// link-local, unspecified, multicast IPs).
func ValidateHost(host string) error {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return fmt.Errorf("invalid repo_url host")
	}
	if strings.HasPrefix(h, "-") {
		return fmt.Errorf("repo_url host %q is not permitted", h)
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".internal") {
		return fmt.Errorf("repo_url host %q is not permitted", h)
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("repo_url IP %q is not permitted", h)
		}
	} else if legacyIPv4Pattern.MatchString(h) {
		return fmt.Errorf("repo_url host %q must be a hostname or a dotted-decimal IP address", h)
	}
	return nil
}

// ValidateRepoURLForAuth validates repo URLs, additionally allowing SCP-style
// SSH URLs (git@host:org/repo.git) when authType is "ssh".
func ValidateRepoURLForAuth(raw, authType string) error {
	if raw == "" {
		return fmt.Errorf("repo_url is required")
	}
	if strings.Contains(raw, "::") {
		return fmt.Errorf("unsupported git transport syntax in repo_url")
	}
	if strings.HasPrefix(raw, "-") || strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("invalid repo_url")
	}
	if authType == "ssh" {
		if m := scpSSHPattern.FindStringSubmatch(raw); len(m) == 3 {
			if err := ValidateHost(m[1]); err != nil {
				return err
			}
			return nil
		}
	}
	return ValidateRepoURL(raw)
}

// ValidateComposePath validates a single relative compose file path against
// path traversal, absolute paths, and flag injection.
func ValidateComposePath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "docker-compose.yml", nil
	}
	if strings.ContainsRune(p, '\x00') || strings.HasPrefix(p, "-") {
		return "", fmt.Errorf("invalid compose path %q", raw)
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || filepath.IsAbs(p) {
		return "", fmt.Errorf("invalid compose path %q: must be relative", raw)
	}
	// Reject Windows drive prefixes like C:foo even on Linux.
	if len(p) >= 2 && p[1] == ':' {
		return "", fmt.Errorf("invalid compose path %q: must be relative", raw)
	}
	normalized := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return "", fmt.Errorf("invalid compose path %q: traversal not allowed", raw)
		}
	}
	clean := filepath.Clean(p)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || strings.Contains(clean, "..") {
		return "", fmt.Errorf("invalid compose path %q", raw)
	}
	return clean, nil
}

// ValidateComposePaths validates an ordered list of compose file paths.
func ValidateComposePaths(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	if len(paths) > 16 {
		return nil, fmt.Errorf("too many compose paths (max 16)")
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		clean, err := ValidateComposePath(p)
		if err != nil {
			return nil, err
		}
		out = append(out, clean)
	}
	return out, nil
}

// ValidateProfiles validates docker compose profile names.
func ValidateProfiles(profiles []string) ([]string, error) {
	if len(profiles) == 0 {
		return nil, nil
	}
	if len(profiles) > 32 {
		return nil, fmt.Errorf("too many profiles (max 32)")
	}
	out := make([]string, 0, len(profiles))
	for _, p := range profiles {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		if !profilePattern.MatchString(trimmed) {
			return nil, fmt.Errorf("invalid compose profile %q", p)
		}
		out = append(out, trimmed)
	}
	return out, nil
}

// ValidateBranch validates a git branch name against flag injection and whitespace.
func ValidateBranch(branch string) error {
	if branch == "" || strings.HasPrefix(branch, "-") || strings.Contains(branch, "..") || strings.ContainsAny(branch, " \t\r\n") {
		return fmt.Errorf("invalid git branch %q", branch)
	}
	return nil
}

// SanitizeRepoURL strips any userinfo from a URL for safe logging.
func SanitizeRepoURL(raw string) string {
	if m := scpSSHPattern.FindStringSubmatch(raw); len(m) == 3 {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	return u.String()
}
