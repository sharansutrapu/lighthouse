package main

import (
	"encoding/json"
	"time"

	"lighthouse/db"
)

// Policy scopes, update modes, and version pin strategies.
const (
	updatesScopeContainer = "container"
	updatesScopeStack     = "stack"
	updatesScopeLabel     = "label"

	updatesModeOff      = "off"
	updatesModeNotify   = "notify"
	updatesModeAuto     = "auto"
	updatesModeApproval = "approval"

	updatesPinNone      = "none"
	updatesPinMajorLock = "major-lock"
	updatesPinMinor     = "minor"
	updatesPinPatch     = "patch"

	updatesDefaultCooldownHours = 24
	updatesDefaultHealthTimeout = 60
	updatesDefaultStopTimeout   = 30
)

// Candidate lifecycle statuses.
const (
	updatesCandAvailable       = "available"
	updatesCandPinned          = "pinned"
	updatesCandCooldown        = "cooldown"
	updatesCandHeld            = "held"
	updatesCandPendingApproval = "pending_approval"
	updatesCandBlockedGate     = "blocked_gate"
	updatesCandApplied         = "applied"
	updatesCandDismissed       = "dismissed"
	updatesCandUpToDate        = "up_to_date"
	updatesCandError           = "error"
)

// Approval lifecycle statuses.
const (
	updatesApprovalPending    = "pending"
	updatesApprovalApproved   = "approved"
	updatesApprovalDenied     = "denied"
	updatesApprovalApplied    = "applied"
	updatesApprovalFailed     = "failed"
	updatesApprovalSuperseded = "superseded"
)

// Container labels recognized by the update pipeline.
const (
	updatesLabelMode          = "lighthouse.update"
	updatesLabelWindow        = "lighthouse.update.window"
	updatesLabelCooldown      = "lighthouse.update.cooldown"
	updatesLabelPin           = "lighthouse.update.pin"
	updatesLabelRequireScan   = "lighthouse.update.require_scan"
	updatesLabelHealthTimeout = "lighthouse.update.health_timeout"
	updatesLabelWatchtower    = "com.centurylinklabs.watchtower.enable"
)

// Retention caps for update pipeline tables.
const (
	updatesRunRetention       = 90 * 24 * time.Hour
	updatesMaxRuns            = 1000
	updatesApprovalRetention  = 90 * 24 * time.Hour
	updatesMaxApprovals       = 1000
	updatesCandidateRetention = 30 * 24 * time.Hour
	updatesMaxCandidates      = 1000
)

// UpdatePolicy configures how updates are detected and applied for a
// container, compose stack, or label selector.
type UpdatePolicy struct {
	ID                   uint      `gorm:"primaryKey" json:"id"`
	Scope                string    `gorm:"size:24;not null;uniqueIndex:idx_update_policy_scope_subject" json:"scope"`
	Subject              string    `gorm:"size:255;not null;uniqueIndex:idx_update_policy_scope_subject" json:"subject"`
	Mode                 string    `gorm:"size:16;not null" json:"mode"`
	Window               string    `gorm:"size:160" json:"window"`
	CooldownHours        int       `json:"cooldown_hours"`
	Pin                  string    `gorm:"size:24;not null" json:"pin"`
	RequireScan          bool      `json:"require_scan"`
	HealthTimeoutSeconds int       `json:"health_timeout_seconds"`
	OwnerUserID          uint      `json:"owner_user_id"`
	CreatedBy            string    `gorm:"size:100" json:"created_by"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// UpdateCandidate represents the latest check state for one running container.
type UpdateCandidate struct {
	ID               uint      `gorm:"primaryKey" json:"id"`
	Subject          string    `gorm:"size:255;not null;uniqueIndex:idx_update_cand_subject_node" json:"subject"`
	NodeID           string    `gorm:"size:100;not null;uniqueIndex:idx_update_cand_subject_node" json:"node_id"`
	ContainerID      string    `gorm:"size:128" json:"container_id"`
	StackName        string    `gorm:"size:160" json:"stack_name,omitempty"`
	Image            string    `gorm:"size:512;not null" json:"image"`
	CurrentImageID   string    `gorm:"size:128" json:"current_image_id"`
	CurrentDigest    string    `gorm:"size:128" json:"current_digest"`
	NewDigest        string    `gorm:"size:128" json:"new_digest"`
	NewTag           string    `gorm:"size:128" json:"new_tag"`
	CurrentVersion   string    `gorm:"size:64" json:"current_version,omitempty"`
	NewVersion       string    `gorm:"size:64" json:"new_version,omitempty"`
	FirstSeenAt      time.Time `gorm:"index" json:"first_seen_at"`
	LastCheckedAt    time.Time `gorm:"index" json:"last_checked_at"`
	SemverJump       string    `gorm:"size:24" json:"semver_jump"`
	ReleaseNotesURL  string    `gorm:"size:512" json:"release_notes_url,omitempty"`
	Status           string    `gorm:"size:32;index" json:"status"`
	PolicyMode       string    `gorm:"size:16" json:"policy_mode"`
	PolicySource     string    `gorm:"size:64" json:"policy_source,omitempty"`
	GateAllowed      *bool     `json:"gate_allowed,omitempty"`
	GateDecisionJSON string    `gorm:"type:text" json:"-"`
	LastError        string    `gorm:"size:500" json:"last_error,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// UpdateApproval holds a queued update awaiting approval by a second admin.
type UpdateApproval struct {
	ID               uint       `gorm:"primaryKey" json:"id"`
	CandidateID      uint       `gorm:"index" json:"candidate_id"`
	Subject          string     `gorm:"size:255;index;not null" json:"subject"`
	NodeID           string     `gorm:"size:100" json:"node_id"`
	StackName        string     `gorm:"size:160" json:"stack_name,omitempty"`
	Image            string     `gorm:"size:512" json:"image"`
	CurrentDigest    string     `gorm:"size:128" json:"current_digest"`
	NewDigest        string     `gorm:"size:128" json:"new_digest"`
	SemverJump       string     `gorm:"size:24" json:"semver_jump"`
	ReleaseNotesURL  string     `gorm:"size:512" json:"release_notes_url,omitempty"`
	GateAllowed      *bool      `json:"gate_allowed,omitempty"`
	GateDecisionJSON string     `gorm:"type:text" json:"-"`
	Status           string     `gorm:"size:24;index;not null" json:"status"`
	RequestedByID    int        `json:"requested_by_id"`
	RequestedBy      string     `gorm:"size:100" json:"requested_by"`
	DecidedByID      int        `json:"decided_by_id,omitempty"`
	DecidedBy        string     `gorm:"size:100" json:"decided_by,omitempty"`
	DecisionNote     string     `gorm:"size:400" json:"decision_note,omitempty"`
	RunID            uint       `json:"run_id,omitempty"`
	CreatedAt        time.Time  `gorm:"index" json:"created_at"`
	DecidedAt        *time.Time `json:"decided_at,omitempty"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// UpdateRun records an applied, rolled-back, blocked, or failed update execution.
type UpdateRun struct {
	ID                  uint      `gorm:"primaryKey" json:"id"`
	Subject             string    `gorm:"size:255;index;not null" json:"subject"`
	Kind                string    `gorm:"size:24;not null" json:"kind"`
	NodeID              string    `gorm:"size:100" json:"node_id"`
	StackName           string    `gorm:"size:160" json:"stack_name,omitempty"`
	Image               string    `gorm:"size:512" json:"image"`
	PreviousImageID     string    `gorm:"size:128" json:"previous_image_id"`
	NewImageID          string    `gorm:"size:128" json:"new_image_id"`
	PreviousDigest      string    `gorm:"size:128" json:"previous_digest"`
	NewDigest           string    `gorm:"size:128" json:"new_digest"`
	PreviousContainerID string    `gorm:"size:128" json:"previous_container_id,omitempty"`
	NewContainerID      string    `gorm:"size:128" json:"new_container_id,omitempty"`
	Status              string    `gorm:"size:24;index;not null" json:"status"`
	Trigger             string    `gorm:"size:32" json:"trigger"`
	ActorUserID         int       `json:"actor_user_id"`
	ActorName           string    `gorm:"size:100" json:"actor_name"`
	OperationRunID      uint      `json:"operation_run_id,omitempty"`
	RollbackOfRunID     uint      `json:"rollback_of_run_id,omitempty"`
	CanRollback         bool      `json:"can_rollback"`
	RolledBackByRunID   uint      `json:"rolled_back_by_run_id,omitempty"`
	GateDecisionJSON    string    `gorm:"type:text" json:"-"`
	Message             string    `gorm:"size:500" json:"message"`
	WarningsJSON        string    `gorm:"type:text" json:"-"`
	StartedAt           time.Time `gorm:"index" json:"started_at"`
	FinishedAt          time.Time `json:"finished_at"`
	DurationMs          int64     `json:"duration_ms"`
}

// updateCandidateView is the REST/MCP projection of UpdateCandidate.
type updateCandidateView struct {
	UpdateCandidate
	UpdateAvailable bool                `json:"update_available"`
	GateSummary     *updatesGateSummary `json:"gate_summary,omitempty"`
}

// updateApprovalView is the REST projection of UpdateApproval.
type updateApprovalView struct {
	UpdateApproval
	GateSummary *updatesGateSummary `json:"gate_summary,omitempty"`
}

// updateRunView is the REST projection of UpdateRun.
type updateRunView struct {
	UpdateRun
	Warnings    []string            `json:"warnings,omitempty"`
	GateSummary *updatesGateSummary `json:"gate_summary,omitempty"`
}

func init() {
	db.RegisterModels(&UpdatePolicy{}, &UpdateCandidate{}, &UpdateApproval{}, &UpdateRun{})
	db.RegisterAlertRuleSeeds(
		db.AlertRule{
			Name:                 "Image Update Available",
			ContainerPattern:     ".*",
			EventTypes:           "update_available",
			CooldownSeconds:      3600,
			EnableGenericWebhook: true,
			Enabled:              false,
		},
		db.AlertRule{
			Name:                 "Container Update Applied",
			ContainerPattern:     ".*",
			EventTypes:           "update_applied",
			CooldownSeconds:      60,
			EnableGenericWebhook: true,
			Enabled:              false,
		},
		db.AlertRule{
			Name:                 "Container Update Rolled Back",
			ContainerPattern:     ".*",
			EventTypes:           "update_rolled_back",
			CooldownSeconds:      60,
			EnableGenericWebhook: true,
			Enabled:              false,
		},
	)
}

func toUpdateCandidateView(c UpdateCandidate) updateCandidateView {
	v := updateCandidateView{
		UpdateCandidate: c,
		UpdateAvailable: c.NewDigest != "" && c.NewDigest != c.CurrentDigest && c.Status != updatesCandUpToDate && c.Status != updatesCandApplied,
	}
	if c.GateDecisionJSON != "" {
		var gs updatesGateSummary
		if json.Unmarshal([]byte(c.GateDecisionJSON), &gs) == nil {
			v.GateSummary = &gs
		}
	}
	return v
}

func toUpdateApprovalView(a UpdateApproval) updateApprovalView {
	v := updateApprovalView{UpdateApproval: a}
	if a.GateDecisionJSON != "" {
		var gs updatesGateSummary
		if json.Unmarshal([]byte(a.GateDecisionJSON), &gs) == nil {
			v.GateSummary = &gs
		}
	}
	return v
}

func toUpdateRunView(r UpdateRun) updateRunView {
	v := updateRunView{UpdateRun: r}
	if r.WarningsJSON != "" {
		var w []string
		if json.Unmarshal([]byte(r.WarningsJSON), &w) == nil {
			v.Warnings = w
		}
	}
	if r.GateDecisionJSON != "" {
		var gs updatesGateSummary
		if json.Unmarshal([]byte(r.GateDecisionJSON), &gs) == nil {
			v.GateSummary = &gs
		}
	}
	return v
}
