// Package alerts provides the Alerting and Notification Engine for LightHouse.
// It surfaces persistent rule definitions from SQLite and describes the
// canonical payload sent to every downstream notification channel.
package alerts

import (
	"regexp"
	"time"
)

// AlertRule mirrors a row in the alert_rules table.
// Container pattern and channel configuration are stored as raw strings so
// they can be persisted directly to/from SQLite without any extra marshalling.
type AlertRule struct {
	ID               int64  `json:"id"`
	Name             string `json:"name"`
	ContainerPattern string `json:"container_pattern"`
	// EventTypes is a comma-separated list of Docker daemon event actions to
	// watch.  Supported values: "die", "oom", "health_status".
	EventTypes string `json:"event_types"`
	// LogPattern is a Go regular expression that is matched against every log
	// line produced by a targeted container (e.g. "(?i)error|exception|fatal").
	// An empty string disables log scanning for this rule.
	LogPattern string `json:"log_pattern"`
	Enabled    bool   `json:"enabled"`
	// CooldownSeconds is the minimum number of seconds that must elapse between
	// two consecutive notifications for the same rule+container, preventing alert storms.
	CooldownSeconds      int     `json:"cooldown_seconds"`
	EnableSlack          bool    `json:"enable_slack"`
	EnableMSTeams        bool    `json:"enable_msteams"`
	EnableGChat          bool    `json:"enable_gchat"`
	EnableGenericWebhook bool    `json:"enable_generic_webhook"`
	EnableEmail          bool    `json:"enable_email"`
	EnableNtfy           bool    `json:"enable_ntfy"`
	EnableTelegram       bool    `json:"enable_telegram"`
	EnableDiscord        bool    `json:"enable_discord"`
	EnablePushover       bool    `json:"enable_pushover"`
	EmailAddress         string  `json:"email_address"`
	MetricCPUThreshold   float64 `json:"metric_cpu_threshold"`
	MetricMemThreshold   int64   `json:"metric_mem_threshold"` // unit given by MetricMemUnit
	// MetricMemUnit says how MetricMemThreshold is read: "percent" (of the
	// container's memory limit, or of the host's memory) or "mb". An empty value
	// is a row from before the column existed and is classified when it is used.
	MetricMemUnit          string `json:"metric_mem_unit"`
	MetricStorageThreshold int64  `json:"metric_storage_threshold"` // percent (0-100)
	// ExitCodeFilter narrows "die" events: "any" (the default) alerts on every
	// exit, "nonzero" ignores clean exits and deliberate stops.
	ExitCodeFilter string     `json:"exit_code_filter"`
	CreatedAt      *time.Time `json:"created_at,omitempty"`

	// compiledContainerRe and compiledLogRe are compiled once at rule-load time
	// and reused for every match call. This eliminates the overhead of
	// regexp.MustCompile on every event/log-line evaluation.
	compiledContainerRe *regexp.Regexp
	compiledLogRe       *regexp.Regexp
}

// matchesContainer returns true if the rule's ContainerPattern matches name.
func (r *AlertRule) matchesContainer(name string) bool {
	if r.compiledContainerRe == nil {
		return false
	}
	return r.compiledContainerRe.MatchString(name)
}

// matchesLog returns true if the rule's LogPattern matches line.
func (r *AlertRule) matchesLog(line string) bool {
	if r.compiledLogRe == nil {
		return false
	}
	return r.compiledLogRe.MatchString(line)
}

// NotificationPayload is the normalised message that the AlertManager passes
// to the delivery layer whenever a rule fires.
type NotificationPayload struct {
	RuleName      string `json:"rule_name"`
	ContainerName string `json:"container_name"`
	// Type is either "event" (Docker lifecycle) or "log" (pattern match).
	Type string `json:"type"`
	// Details carries the raw Docker event action or the matching log line.
	Details   string `json:"details"`
	Timestamp string `json:"timestamp"`
	// NodeID names the node the alert is about; empty for the local node.
	NodeID string `json:"node_id,omitempty"`
	// ExitCode is set for container exit events.
	ExitCode *int `json:"exit_code,omitempty"`
}
