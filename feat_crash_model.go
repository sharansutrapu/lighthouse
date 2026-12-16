package main

import (
	"encoding/json"
	"strings"
	"time"

	"lighthouse/db"
)

// Crash reports ("last words"): when a container dies unexpectedly a bounded,
// redacted forensic record is captured within about a second and kept after the
// container is gone. The pieces live in feat_crash_*.go:
//
//	classify  which deaths are unexpected (pure, table-tested) and the event tracker
//	capture   inspect + logs + samples + recent changes -> CrashReport
//	explain   exit-code explainer
//	redact    secret redaction for logs, env and labels
//	ring      best-effort log ring for containers that remove themselves (--rm)
//	worker    the eventbus consumer, attention items, alerts, retention
//	api/mcp   REST routes and AI-agent tools, both visibility-filtered
//
// Scope: reports are captured for containers on the node that runs this
// LightHouse process (the standalone host, or a hub's own daemon). Spoke nodes
// run no feature workers, so remote containers have no reports and every API
// response says so instead of presenting the list as fleet-wide.

// Crash report reasons stored in CrashReport.Reason.
const (
	crashReasonOOM       = "oom"
	crashReasonExit      = "exit_nonzero"
	crashReasonUnhealthy = "unhealthy"
)

// Retention settings (see featureconfig.go) and limits.
const (
	crashSettingRetentionDays   = "crash.retention_days"
	crashSettingMaxPerContainer = "crash.max_per_container"

	crashDefaultRetentionDays   = 30
	crashDefaultMaxPerContainer = 50
	crashMaxTotalReports        = 5000
)

// Alert event type and the audit action written for every captured report.
const (
	crashAlertEvent  = "crash_report"
	crashAuditAction = "CRASH_REPORT"
)

// CrashReport is the forensic record of one unexpected container death. The
// heavy parts (logs and the JSON columns) are only ever returned by the detail
// endpoints; list queries select the light columns.
type CrashReport struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`

	NodeID        string `gorm:"index" json:"node_id"`
	ContainerID   string `gorm:"index" json:"container_id"`
	ContainerName string `gorm:"index" json:"container_name"`
	Image         string `json:"image"`
	ImageID       string `json:"image_id"`
	Project       string `json:"project"` // compose project label
	Service       string `json:"service"` // compose service label

	Reason        string     `gorm:"index" json:"reason"`
	Title         string     `json:"title"`     // explanation headline, kept out of the JSON column for cheap lists
	ExitCode      int        `json:"exit_code"` // -1 when unknown
	Signal        string     `json:"signal"`
	OOMKilled     bool       `json:"oom_killed"`
	DockerError   string     `gorm:"type:text" json:"docker_error"`
	RestartCount  int        `json:"restart_count"`
	StartedAt     *time.Time `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at"`
	UptimeSeconds *int64     `json:"uptime_seconds"`
	MemoryLimit   int64      `json:"memory_limit"`
	LastMemory    int64      `json:"last_memory"`
	LastCPU       float64    `json:"last_cpu"`
	LoopCount     int        `json:"loop_count"` // unexpected deaths of this container in the last 10 minutes, this one included

	Logs            string `gorm:"type:text" json:"-"`
	LogsUnavailable bool   `json:"logs_unavailable"`
	LogsOmitted     bool   `json:"logs_omitted"`
	LogsTruncated   bool   `json:"logs_truncated"`
	LogsNote        string `json:"logs_note"`

	ConfigHash          string `json:"config_hash"`
	PrevConfigHash      string `json:"prev_config_hash"`
	ChangedSinceLastRun bool   `json:"changed_since_last_run"`

	SamplesJSON       string `gorm:"type:text" json:"-"`
	HealthJSON        string `gorm:"type:text" json:"-"`
	EnvKeysJSON       string `gorm:"type:text" json:"-"`
	LabelsJSON        string `gorm:"type:text" json:"-"`
	RecentChangesJSON string `gorm:"type:text" json:"-"`
	ExplanationJSON   string `gorm:"type:text" json:"-"`
}

// crashSample is one resource reading from the minutes before the death.
type crashSample struct {
	T      time.Time `json:"t"`
	CPU    float64   `json:"cpu"`
	Memory int64     `json:"memory"`
}

// crashHealthEntry is one health-check run (output redacted and clipped).
type crashHealthEntry struct {
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	ExitCode int       `json:"exit_code"`
	Output   string    `json:"output"`
}

// crashHealth is the health state at the time of the death.
type crashHealth struct {
	Status        string             `json:"status"`
	FailingStreak int                `json:"failing_streak"`
	Log           []crashHealthEntry `json:"log"`
}

// crashChange is one thing that happened to the container or its stack shortly
// before it died: an audit entry, an operation run, an update or a GitOps sync.
type crashChange struct {
	Time    time.Time `json:"time"`
	Kind    string    `json:"kind"` // audit | operation | update | gitops
	Action  string    `json:"action"`
	Actor   string    `json:"actor,omitempty"`
	Status  string    `json:"status,omitempty"`
	Summary string    `json:"summary"`
}

func init() {
	db.RegisterModels(&CrashReport{})
	db.RegisterAlertRuleSeeds(db.AlertRule{
		Name:                 "Crash Report Captured",
		ContainerPattern:     ".*",
		EventTypes:           crashAlertEvent,
		CooldownSeconds:      120,
		EnableGenericWebhook: true,
		Enabled:              false,
	})
	RegisterFeatureWorker("crash", crashWorkerMain)
	RegisterFeatureRoutes(registerCrashRoutes)
	RegisterFeatureMCP(registerCrashMCP)
}

// crashRetention returns the configured age limit (days) and per-container cap,
// clamped to sane bounds so a bad setting can neither disable pruning nor
// delete everything.
func crashRetention() (days, perContainer int) {
	days = clampCrashInt(GetFeatureSettingInt(crashSettingRetentionDays, crashDefaultRetentionDays), 1, 3650)
	perContainer = clampCrashInt(GetFeatureSettingInt(crashSettingMaxPerContainer, crashDefaultMaxPerContainer), 1, 1000)
	return days, perContainer
}

func clampCrashInt(v, lo, hi int) int {
	return min(max(v, lo), hi)
}

// decodeCrashJSON fills out from a stored JSON column; a missing or damaged
// column leaves out untouched rather than failing the whole report.
func decodeCrashJSON(raw string, out interface{}) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	_ = json.Unmarshal([]byte(raw), out)
}

// encodeCrashJSON marshals v for a text column ("" when it cannot be encoded).
func encodeCrashJSON(v interface{}) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}
