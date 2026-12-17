package main

import (
	"time"

	"lighthouse/db"
)

func init() {
	db.RegisterModels(
		&PolicyRuleRecord{},
		&PolicyOverride{},
		&PolicyTeamQuota{},
		&ApprovalRequest{},
		&ElevationGrant{},
	)
	db.RegisterAlertRuleSeeds(
		db.AlertRule{
			Name:                 "Policy: Guardrail Denied",
			ContainerPattern:     ".*",
			EventTypes:           "policy_deny",
			CooldownSeconds:      300,
			EnableGenericWebhook: true,
			Enabled:              false,
		},
		db.AlertRule{
			Name:                 "Policy: Break-Glass Activated",
			ContainerPattern:     ".*",
			EventTypes:           "break_glass_granted",
			CooldownSeconds:      60,
			EnableGenericWebhook: true,
			Enabled:              true,
		},
	)
}

// Feature settings keys for the policy engine.
const (
	policySettingProfile           = "policy.profile"
	policySettingAdminExempt       = "policy.admin_exempt"
	policySettingHostBindAllowlist = "policy.host_bind_allowlist"
	policySettingRegistryAllowlist = "policy.registry_allowlist"
	policySettingTeamApprovers     = "policy.team_approvers"
)

// Built-in policy profiles.
const (
	policyProfileSafe     = "safe"
	policyProfileBalanced = "balanced"
	policyProfileOpen     = "open"
)

// Policy rule effects and simulation decisions.
const (
	policyEffectDeny            = "deny"
	policyEffectWarn            = "warn"
	policyEffectRequireApproval = "require_approval"
)

// Policy workload actions.
const (
	policyActionCreate  = "create"
	policyActionUpdate  = "update"
	policyActionCompose = "compose"
	policyActionExec    = "exec"
	policyActionDelete  = "delete"
)

// Approval statuses.
const (
	approvalStatusPending  = "pending"
	approvalStatusApproved = "approved"
	approvalStatusDenied   = "denied"
	approvalStatusExpired  = "expired"
	approvalStatusConsumed = "consumed"
)

// Break-glass elevation statuses.
const (
	elevationStatusPending = "pending"
	elevationStatusActive  = "active"
	elevationStatusDenied  = "denied"
	elevationStatusRevoked = "revoked"
	elevationStatusExpired = "expired"
)

// Bounds and retention caps.
const (
	policyMaxRules          = 200
	policyMaxOverrides      = 500
	policyMaxRuleDepth      = 8
	policyMaxRuleConditions = 64
	policyMaxBodyBytes      = 256 << 10
	policyComposeBodyBytes  = 1 << 20
	policyApprovalTTL       = 24 * time.Hour
	policyMaxBreakGlass     = 8 * time.Hour
	policyMaxRetentionRows  = 2000
	policyRetentionAge      = 90 * 24 * time.Hour
)

// PolicyRuleRecord stores a custom policy rule (or an admin toggle/override for
// a built-in rule's global enabled state and effect).
type PolicyRuleRecord struct {
	ID            uint      `gorm:"primaryKey" json:"id"`
	RuleID        string    `gorm:"uniqueIndex;size:80;not null" json:"rule_id"`
	Title         string    `gorm:"size:120" json:"title"`
	Description   string    `gorm:"size:500" json:"description"`
	BuiltIn       bool      `json:"built_in"`
	Enabled       bool      `json:"enabled"`
	Effect        string    `gorm:"size:24;not null" json:"effect"`
	AppliesToJSON string    `gorm:"type:text" json:"applies_to_json"`
	WhenJSON      string    `gorm:"type:text" json:"when_json"`
	Message       string    `gorm:"size:500" json:"message"`
	Remediation   string    `gorm:"size:500" json:"remediation"`
	CreatedAt     time.Time `gorm:"autoCreateTime" json:"created_at"`
	UpdatedAt     time.Time `gorm:"autoUpdateTime" json:"updated_at"`
}

// PolicyOverride stores a per-team, per-project, or per-environment rule
// enable/disable or effect override layered over the active profile.
type PolicyOverride struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	ScopeType  string    `gorm:"uniqueIndex:idx_policy_override_scope;size:24;not null" json:"scope_type"`   // team|project|env|project_env
	ScopeValue string    `gorm:"uniqueIndex:idx_policy_override_scope;size:128;not null" json:"scope_value"` // team name/id, project, env, project:env
	RuleID     string    `gorm:"uniqueIndex:idx_policy_override_scope;size:80;not null" json:"rule_id"`
	Enabled    *bool     `json:"enabled"`
	Effect     string    `gorm:"size:24" json:"effect"`
	CreatedAt  time.Time `gorm:"autoCreateTime" json:"created_at"`
	UpdatedAt  time.Time `gorm:"autoUpdateTime" json:"updated_at"`
}

// PolicyTeamQuota defines resource ceilings for all containers owned by or
// matching a team. Zero values mean unlimited for that dimension.
type PolicyTeamQuota struct {
	ID            uint      `gorm:"primaryKey" json:"id"`
	TeamID        uint      `gorm:"uniqueIndex;not null" json:"team_id"`
	MaxContainers int       `json:"max_containers"`
	MaxMemoryMB   int64     `json:"max_memory_mb"`
	MaxCPUCores   float64   `json:"max_cpu_cores"`
	MaxVolumes    int       `json:"max_volumes"`
	UpdatedAt     time.Time `gorm:"autoUpdateTime" json:"updated_at"`
}

// ApprovalRequest records a pending/decided/consumed approval bound to the
// exact SHA-256 hash of the requested operation and parameters.
type ApprovalRequest struct {
	ID              uint       `gorm:"primaryKey" json:"id"`
	Kind            string     `gorm:"index;size:32;not null" json:"kind"`
	OpID            string     `gorm:"index;size:64" json:"op_id"`
	Resource        string     `gorm:"index;size:255" json:"resource"`
	ParamsJSON      string     `gorm:"type:text" json:"params_json"`
	ParamsHash      string     `gorm:"index;size:64;not null" json:"params_hash"`
	RequesterUserID int        `gorm:"index;not null" json:"requester_user_id"`
	RequesterName   string     `gorm:"size:128" json:"requester_name"`
	OwnerTeamID     uint       `gorm:"index" json:"owner_team_id"`
	Reason          string     `gorm:"size:500" json:"reason"`
	FindingsJSON    string     `gorm:"type:text" json:"findings_json"`
	Status          string     `gorm:"index;size:24;not null" json:"status"`
	DecidedBy       int        `json:"decided_by"`
	DecidedByName   string     `gorm:"size:128" json:"decided_by_name"`
	DecisionNote    string     `gorm:"size:500" json:"decision_note"`
	DecidedAt       *time.Time `json:"decided_at"`
	ExpiresAt       time.Time  `gorm:"index" json:"expires_at"`
	ConsumedAt      *time.Time `json:"consumed_at"`
	CreatedAt       time.Time  `gorm:"index;autoCreateTime" json:"created_at"`
}

// ElevationGrant records a time-boxed JIT break-glass elevation request/grant.
type ElevationGrant struct {
	ID              uint       `gorm:"primaryKey" json:"id"`
	UserID          int        `gorm:"index;not null" json:"user_id"`
	Username        string     `gorm:"size:128" json:"username"`
	Scope           string     `gorm:"type:text;not null" json:"scope"` // comma-separated rule IDs or "all-policy"
	Reason          string     `gorm:"size:500;not null" json:"reason"`
	Status          string     `gorm:"index;size:24;not null" json:"status"`
	DurationMinutes int        `json:"duration_minutes"`
	GrantedBy       int        `json:"granted_by"`
	GrantedByName   string     `gorm:"size:128" json:"granted_by_name"`
	StartsAt        *time.Time `json:"starts_at"`
	ExpiresAt       *time.Time `gorm:"index" json:"expires_at"`
	RevokedAt       *time.Time `json:"revoked_at"`
	RevokedBy       int        `json:"revoked_by"`
	CreatedAt       time.Time  `gorm:"index;autoCreateTime" json:"created_at"`
}
