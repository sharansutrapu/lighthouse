package main

import (
	"time"

	"lighthouse/db"
)

// Persistent state of the scheduler, maintenance windows and automation rules.
//
// Booleans carry no `default:` tag on purpose: GORM would turn a stored false
// back into the default on Create.

// Schedule runs one operation on a timetable, as its owner.
type Schedule struct {
	ID          uint   `gorm:"primaryKey" json:"id"`
	Name        string `gorm:"size:120;not null" json:"name"`
	OwnerUserID uint   `gorm:"index;not null" json:"owner_user_id"`
	Enabled     bool   `json:"enabled"`
	// CronExpr is a five-field expression (or @daily style descriptor) evaluated
	// in Timezone, an IANA zone name.
	CronExpr   string `gorm:"size:120;not null" json:"cron_expr"`
	Timezone   string `gorm:"size:64;not null" json:"timezone"`
	OpID       string `gorm:"size:80;not null" json:"op_id"`
	ParamsJSON string `gorm:"type:text" json:"-"`
	// SkipIfUnhealthy skips a run when the container the operation targets
	// reports an unhealthy status.
	SkipIfUnhealthy bool `json:"skip_if_unhealthy"`
	// MissedRunPolicy is "skip" or "run_once": what to do with a run that came
	// due while LightHouse was not running.
	MissedRunPolicy string     `gorm:"size:16;not null" json:"missed_run_policy"`
	NextRunAt       *time.Time `gorm:"index" json:"next_run_at"`
	LastRunAt       *time.Time `json:"last_run_at"`
	LastStatus      string     `gorm:"size:24" json:"last_status"`
	LastMessage     string     `gorm:"size:400" json:"last_message"`
	LastRunID       uint       `json:"last_run_id"`
	NotifyOnFailure bool       `json:"notify_on_failure"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// Schedule.LastStatus values besides the operation run statuses (succeeded,
// failed, denied, blocked, dry_run).
const (
	schedStatusRunning     = "running"
	schedStatusSkipped     = "skipped"
	schedStatusInterrupted = "interrupted"
)

// Schedule.MissedRunPolicy values.
const (
	schedMissedSkip    = "skip"
	schedMissedRunOnce = "run_once"
)

// Maintenance window scopes.
const (
	maintScopeAll     = "all"
	maintScopePattern = "container_pattern"
	maintScopeEnv     = "label_env"
)

// MaintenanceWindow is a period during which alerts, automation and updates are
// quietened for everything (or a subset) it covers. It is either one-off
// (StartsAt..EndsAt) or recurring (CronExpr marks each start, DurationMinutes
// its length, both read in Timezone).
type MaintenanceWindow struct {
	ID   uint   `gorm:"primaryKey" json:"id"`
	Name string `gorm:"size:120;not null" json:"name"`
	// ScopeKind is "all", "container_pattern" (Pattern is a regular expression
	// matched against container names) or "label_env" (Pattern is the value of
	// the lighthouse.env label).
	ScopeKind       string     `gorm:"size:24;not null" json:"scope_kind"`
	Pattern         string     `gorm:"size:200" json:"pattern"`
	Timezone        string     `gorm:"size:64" json:"timezone"`
	Recurring       bool       `json:"recurring"`
	CronExpr        string     `gorm:"size:120" json:"cron_expr"`
	DurationMinutes int        `json:"duration_minutes"`
	StartsAt        *time.Time `json:"starts_at"`
	EndsAt          *time.Time `gorm:"index" json:"ends_at"`
	SuppressAlerts  bool       `json:"suppress_alerts"`
	HoldAutomation  bool       `json:"hold_automation"`
	HoldUpdates     bool       `json:"hold_updates"`
	Banner          string     `gorm:"size:300" json:"banner"`
	CreatedBy       string     `gorm:"size:100" json:"created_by"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// Circuit breaker states.
const (
	autoBreakerClosed = "closed"
	autoBreakerOpen   = "open"
)

// AutomationRule is "when X happens, do Y safely". New rules start in dry-run
// and act with their owner's live permissions.
type AutomationRule struct {
	ID          uint   `gorm:"primaryKey" json:"id"`
	Name        string `gorm:"size:120;not null" json:"name"`
	OwnerUserID uint   `gorm:"index;not null" json:"owner_user_id"`
	Enabled     bool   `json:"enabled"`
	DryRun      bool   `json:"dry_run"`
	TriggerType string `gorm:"size:24;index;not null" json:"trigger_type"`
	// TriggerParamsJSON and ScopeJSON hold autoTriggerParams and autoScope.
	TriggerParamsJSON string `gorm:"type:text" json:"-"`
	ScopeJSON         string `gorm:"type:text" json:"-"`
	// OpID is the operation to run; it may be empty for a rule that only
	// notifies (NotifyHuman). ParamsTemplate is a JSON object of operation
	// parameters that may use {{container}}, {{node}} and {{reason}}.
	OpID           string `gorm:"size:80" json:"op_id"`
	ParamsTemplate string `gorm:"type:text" json:"-"`
	// NotifyHuman raises an attention item (and an alert) whenever the rule acts.
	NotifyHuman        bool       `json:"notify_human"`
	NotifyMessage      string     `gorm:"size:300" json:"notify_message"`
	CooldownSeconds    int        `json:"cooldown_seconds"`
	MaxAttemptsPerHour int        `json:"max_attempts_per_hour"`
	BreakerThreshold   int        `json:"breaker_threshold"`
	BreakerState       string     `gorm:"size:8;not null" json:"breaker_state"`
	BreakerOpenedAt    *time.Time `json:"breaker_opened_at"`
	// BreakerResetAt is when a person last closed the breaker. Attempts before
	// it no longer count towards the hourly limit or as a fix that did not hold.
	BreakerResetAt      *time.Time `json:"breaker_reset_at"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	LastFailureAt       *time.Time `json:"last_failure_at"`
	ProdOptIn           bool       `json:"prod_opt_in"`
	LastFiredAt         *time.Time `json:"last_fired_at"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// AutomationLog decisions.
const (
	autoDecisionFired              = "fired"
	autoDecisionDryRun             = "dry_run"
	autoDecisionSkippedCooldown    = "skipped_cooldown"
	autoDecisionSkippedMaintenance = "skipped_maintenance"
	autoDecisionSkippedScope       = "skipped_scope"
	autoDecisionBreakerOpen        = "breaker_open"
	autoDecisionDenied             = "denied"
	autoDecisionFailed             = "failed"
)

var automationDecisions = []string{
	autoDecisionFired, autoDecisionDryRun, autoDecisionSkippedCooldown, autoDecisionSkippedMaintenance,
	autoDecisionSkippedScope, autoDecisionBreakerOpen, autoDecisionDenied, autoDecisionFailed,
}

// AutomationLog is the audit trail of what a rule decided and why. It holds
// 30 days and at most 5000 rows (see pruneAutomationLog).
type AutomationLog struct {
	ID                  uint      `gorm:"primaryKey" json:"id"`
	RuleID              uint      `gorm:"index;not null" json:"rule_id"`
	Time                time.Time `gorm:"column:occurred_at;index" json:"time"`
	Subject             string    `gorm:"size:200;index" json:"subject"`
	TriggerType         string    `gorm:"size:24" json:"trigger_type"`
	TriggerEvidenceJSON string    `gorm:"type:text" json:"-"`
	Decision            string    `gorm:"size:24;index" json:"decision"`
	RunID               uint      `json:"run_id"`
	Message             string    `gorm:"size:500" json:"message"`
}

const (
	automationLogRetention = 30 * 24 * time.Hour
	automationLogMaxRows   = 5000
	// automationRunRetention bounds the operation_runs rows that schedules and
	// automation rules create; the audit log keeps the permanent record.
	automationRunRetention = 30 * 24 * time.Hour
)

func init() {
	db.RegisterModels(&Schedule{}, &MaintenanceWindow{}, &AutomationRule{}, &AutomationLog{})
	db.RegisterAlertRuleSeeds(
		db.AlertRule{Name: "Schedule Failed", ContainerPattern: "system", EventTypes: "schedule_failed", EnableGenericWebhook: true, Enabled: false},
		db.AlertRule{Name: "Automation Escalation", ContainerPattern: ".*", EventTypes: "automation_notify,automation_breaker_open", EnableGenericWebhook: true, Enabled: false},
	)
}
