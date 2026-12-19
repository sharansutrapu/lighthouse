// Package db defines the GORM data model for LightHouse (users, teams, role
// templates, containers stats, audit logs, alert rules, settings, API tokens,
// GitOps projects, etc.) and owns database initialization/migration for both
// the SQLite (standalone) and PostgreSQL (hub/spoke) deployment modes.
package db

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// GormDB is the process-wide GORM handle used for all ORM queries.
// DB is the underlying *sql.DB, used for the handful of call sites that need
// raw SQL (e.g. reading a single scalar column without the ORM's overhead).
var GormDB *gorm.DB
var DB *sql.DB

// User is a LightHouse account: local-password or Google-OAuth login,
// per-user action permissions (can_*), container visibility, and optional
// Team membership whose permissions are OR'd in on top of the user's own.
type User struct {
	ID                   uint       `gorm:"primaryKey" json:"id"`
	Username             string     `gorm:"uniqueIndex" json:"username"`
	Password             string     `json:"-"`
	Email                string     `gorm:"uniqueIndex" json:"email"`
	InviteToken          string     `json:"-"`
	InviteExpiresAt      *time.Time `json:"invite_expires_at"`
	RoleTemplateID       *uint      `json:"role_template_id"`
	IsAdmin              bool       `gorm:"default:false" json:"is_admin"`
	PasswordChanged      bool       `gorm:"default:false" json:"password_changed"`
	CanStart             bool       `gorm:"default:false" json:"can_start"`
	CanStop              bool       `gorm:"default:false" json:"can_stop"`
	CanRestart           bool       `gorm:"default:false" json:"can_restart"`
	CanDelete            bool       `gorm:"default:false" json:"can_delete"`
	CanShell             bool       `gorm:"default:false" json:"can_shell"`
	CanViewSystemHealth  bool       `gorm:"default:false" json:"can_view_system_health"`
	CanRunScans          bool       `gorm:"default:false" json:"can_run_scans"`
	CanCreateDeployments bool       `gorm:"default:false" json:"can_create_deployments"`
	CanEditDeployments   bool       `gorm:"default:false" json:"can_edit_deployments"`
	CanDeleteDeployments bool       `gorm:"default:false" json:"can_delete_deployments"`
	IsRestrictedAccess   bool       `gorm:"default:true" json:"is_restricted_access"`
	AllowedContainers    string     `gorm:"default:'.*'" json:"allowed_containers"`
	IsActive             bool       `gorm:"default:true" json:"is_active"`
	PasswordVersion      int        `gorm:"default:1" json:"password_version"`
	GoogleID             string     `json:"google_id"`
	TeamID               *uint      `json:"team_id"`
	Team                 *Team      `gorm:"foreignKey:TeamID;constraint:OnDelete:SET NULL;" json:"team"`
}

// Team groups users under a shared set of permissions, container-visibility
// pattern, and alert notification routing (webhooks/email).
type Team struct {
	ID                   uint      `gorm:"primaryKey" json:"id"`
	Name                 string    `gorm:"uniqueIndex;not null" json:"name"`
	Description          string    `json:"description"`
	AllowedContainers    string    `gorm:"default:'.*'" json:"allowed_containers"`
	RoleTemplateID       *uint     `json:"role_template_id"`
	CanStart             bool      `gorm:"default:false" json:"can_start"`
	CanStop              bool      `gorm:"default:false" json:"can_stop"`
	CanRestart           bool      `gorm:"default:false" json:"can_restart"`
	CanDelete            bool      `gorm:"default:false" json:"can_delete"`
	CanShell             bool      `gorm:"default:false" json:"can_shell"`
	CanViewSystemHealth  bool      `gorm:"default:false" json:"can_view_system_health"`
	CanRunScans          bool      `gorm:"default:false" json:"can_run_scans"`
	CanCreateDeployments bool      `gorm:"default:false" json:"can_create_deployments"`
	CanEditDeployments   bool      `gorm:"default:false" json:"can_edit_deployments"`
	CanDeleteDeployments bool      `gorm:"default:false" json:"can_delete_deployments"`
	AlertsEmailAddress   string    `gorm:"default:''" json:"alerts_email_address"`
	SlackWebhookUrl      string    `gorm:"default:'';serializer:vault" json:"slack_webhook_url"`
	MSTeamsWebhookUrl    string    `gorm:"default:'';serializer:vault" json:"msteams_webhook_url"`
	GChatWebhookUrl      string    `gorm:"default:'';serializer:vault" json:"gchat_webhook_url"`
	GenericWebhookUrl    string    `gorm:"default:'';serializer:vault" json:"generic_webhook_url"`
	CreatedAt            time.Time `gorm:"autoCreateTime" json:"created_at"`
	UpdatedAt            time.Time `gorm:"autoUpdateTime" json:"updated_at"`
}

// Stat is one periodic CPU/memory/network/disk sample for a single container.
type Stat struct {
	ID             uint    `gorm:"primaryKey" json:"id"`
	NodeID         string  `gorm:"index" json:"node_id"`
	ContainerID    string  `gorm:"index:idx_stats_container_time" json:"container_id"`
	CPU            float64 `json:"cpu"`
	Memory         int64   `json:"memory"`
	NetRxBytes     int64   `gorm:"default:0" json:"net_rx_bytes"`
	NetTxBytes     int64   `gorm:"default:0" json:"net_tx_bytes"`
	DiskReadBytes  int64   `gorm:"default:0" json:"disk_read_bytes"`
	DiskWriteBytes int64   `gorm:"default:0" json:"disk_write_bytes"`
	// Timestamp also has its own index: retention pruning and time-window
	// queries filter on it alone, which the composite index cannot serve.
	Timestamp time.Time `gorm:"index:idx_stats_container_time;index:idx_stats_timestamp;autoCreateTime" json:"timestamp"`
}

// SystemStat is one periodic CPU/memory/network/disk sample for the host
// machine as a whole (as opposed to a single container, see Stat).
type SystemStat struct {
	ID             uint      `gorm:"primaryKey" json:"id"`
	NodeID         string    `gorm:"index" json:"node_id"`
	CPU            float64   `json:"cpu"`
	Memory         int64     `json:"memory"`
	NetRxBytes     int64     `gorm:"default:0" json:"net_rx_bytes"`
	NetTxBytes     int64     `gorm:"default:0" json:"net_tx_bytes"`
	DiskReadBytes  int64     `gorm:"default:0" json:"disk_read_bytes"`
	DiskWriteBytes int64     `gorm:"default:0" json:"disk_write_bytes"`
	Timestamp      time.Time `gorm:"index;autoCreateTime" json:"timestamp"`
}

// AuditLog is a permanent record of one sensitive action (login, container
// start/stop, settings change, etc.), written by logAudit / logAuditCtx in
// package main. Records carry a SHA-256 hash chain (PrevHash -> Hash) for
// tamper detection.
type AuditLog struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	NodeID    string    `gorm:"index" json:"node_id"`
	UserID    uint      `gorm:"index" json:"user_id"`
	Username  string    `gorm:"index" json:"username"`
	ActorType string    `gorm:"index" json:"actor_type"` // user|pat|agent|automation|schedule|system|spoke
	IP        string    `json:"ip"`
	RequestID string    `gorm:"index" json:"request_id"`
	Category  string    `gorm:"index" json:"category"` // auth|access|container|stack|gitops|settings|alerts|shell|files|backup|system
	Action    string    `gorm:"index" json:"action"`
	Resource  string    `json:"resource"`
	Status    string    `gorm:"index" json:"status"`
	Message   string    `json:"message"`
	Details   string    `json:"details"`
	PrevHash  string    `json:"prev_hash"`
	Hash      string    `gorm:"index" json:"hash"`
	Timestamp time.Time `gorm:"index;autoCreateTime" json:"timestamp"`
}

// RoleTemplate is a reusable permission preset an administrator can apply
// when creating a new local/invited user, instead of setting every can_*
// flag by hand each time.
type RoleTemplate struct {
	ID                   uint   `gorm:"primaryKey" json:"id"`
	Name                 string `gorm:"uniqueIndex;not null" json:"name"`
	CanStart             bool   `gorm:"default:false" json:"can_start"`
	CanStop              bool   `gorm:"default:false" json:"can_stop"`
	CanRestart           bool   `gorm:"default:false" json:"can_restart"`
	CanDelete            bool   `gorm:"default:false" json:"can_delete"`
	CanShell             bool   `gorm:"default:false" json:"can_shell"`
	CanViewSystemHealth  bool   `gorm:"default:false" json:"can_view_system_health"`
	CanRunScans          bool   `gorm:"default:false" json:"can_run_scans"`
	CanCreateDeployments bool   `gorm:"default:false" json:"can_create_deployments"`
	CanEditDeployments   bool   `gorm:"default:false" json:"can_edit_deployments"`
	CanDeleteDeployments bool   `gorm:"default:false" json:"can_delete_deployments"`
	IsRestrictedAccess   bool   `gorm:"default:true" json:"is_restricted_access"`
	AllowedContainers    string `gorm:"default:'.*'" json:"allowed_containers"`
}

// Setting is the single-row (ID=1) table of global application configuration:
// SMTP, Google OAuth, cloud backup/archival credentials, and scan scheduling.
// Fields tagged serializer:vault are encrypted at rest (see vault.go and
// docs/SECURITY.md) and are never returned by the API: responses carry has_*
// booleans instead.
type Setting struct {
	ID                   uint   `gorm:"primaryKey" json:"id"`
	MetricsRetentionDays int    `gorm:"default:30" json:"metrics_retention_days"`
	SmtpHost             string `gorm:"default:''" json:"smtp_host"`
	SmtpPort             int    `gorm:"default:587" json:"smtp_port"`
	SmtpUser             string `gorm:"default:''" json:"smtp_user"`
	SmtpPass             string `gorm:"default:'';serializer:vault" json:"smtp_pass"`
	GoogleClientID       string `gorm:"default:''" json:"google_client_id"`
	GoogleClientSecret   string `gorm:"default:'';serializer:vault" json:"google_client_secret"`
	SlackWebhookUrl      string `gorm:"default:'';serializer:vault" json:"slack_webhook_url"`
	MSTeamsWebhookUrl    string `gorm:"default:'';serializer:vault" json:"msteams_webhook_url"`
	GChatWebhookUrl      string `gorm:"default:'';serializer:vault" json:"gchat_webhook_url"`
	GenericWebhookUrl    string `gorm:"default:'';serializer:vault" json:"generic_webhook_url"`
	AlertsEmailAddress   string `gorm:"default:''" json:"alerts_email_address"`
	BackupEnabled        bool   `json:"backup_enabled"`
	BackupProvider       string `json:"backup_provider"` // "s3", "gcs", "azure", "local"
	BackupCron           string `json:"backup_cron"`     // e.g. "0 0 * * *"
	BackupBucket         string `json:"backup_bucket"`
	BackupRegion         string `json:"backup_region"`
	BackupEndpoint       string `json:"backup_endpoint"`
	BackupAuth1          string `gorm:"serializer:vault" json:"backup_auth1"` // AccessKey, GCS JSON, Azure Account
	BackupAuth2          string `gorm:"serializer:vault" json:"backup_auth2"` // SecretKey, Azure Key

	ArchivalEnabled  bool   `json:"archival_enabled"`
	ArchiveMetrics   bool   `json:"archive_metrics"`
	ArchiveLogs      bool   `json:"archive_logs"`
	ArchivalProvider string `json:"archival_provider"` // "s3", "gcs", "azure"
	ArchivalCron     string `json:"archival_cron"`     // e.g. "0 * * * *"
	ArchivalBucket   string `json:"archival_bucket"`
	ArchivalRegion   string `json:"archival_region"`
	ArchivalEndpoint string `json:"archival_endpoint"`
	ArchivalAuth1    string `gorm:"serializer:vault" json:"archival_auth1"`
	ArchivalAuth2    string `gorm:"serializer:vault" json:"archival_auth2"`
	// ArchivalLastRun marks the end of the last window that was archived so a
	// restart resumes from there instead of skipping the gap.
	ArchivalLastRun      *time.Time `json:"-"`
	AutoScanEnabled      bool       `json:"auto_scan_enabled"`
	ScheduledScanEnabled bool       `json:"scheduled_scan_enabled"`
	ScheduledScanCron    string     `json:"scheduled_scan_cron"`
}

// AlertRule defines when the alerting engine (package alerts) should fire: a
// container-name pattern, optional Docker event types / log regex / metric
// thresholds to match, a per-rule cooldown, and which channels to notify.
type AlertRule struct {
	ID                     uint      `gorm:"primaryKey" json:"id"`
	Name                   string    `gorm:"not null;uniqueIndex" json:"name"`
	ContainerPattern       string    `gorm:"not null;default:'.*'" json:"container_pattern"`
	EventTypes             string    `gorm:"not null;default:''" json:"event_types"`
	LogPattern             string    `gorm:"not null;default:''" json:"log_pattern"`
	Enabled                bool      `gorm:"index;not null;default:true" json:"enabled"`
	CooldownSeconds        int       `gorm:"not null;default:300" json:"cooldown_seconds"`
	EnableSlack            bool      `gorm:"not null;default:false" json:"enable_slack"`
	EnableMSTeams          bool      `gorm:"not null;default:false" json:"enable_msteams"`
	EnableGChat            bool      `gorm:"not null;default:false" json:"enable_gchat"`
	EnableGenericWebhook   bool      `gorm:"not null;default:true" json:"enable_generic_webhook"`
	EnableEmail            bool      `gorm:"not null;default:false" json:"enable_email"`
	EnableNtfy             bool      `gorm:"not null;default:false" json:"enable_ntfy"`
	EnableTelegram         bool      `gorm:"not null;default:false" json:"enable_telegram"`
	EnableDiscord          bool      `gorm:"not null;default:false" json:"enable_discord"`
	EnablePushover         bool      `gorm:"not null;default:false" json:"enable_pushover"`
	EmailAddress           string    `gorm:"not null;default:''" json:"email_address"`
	MetricCpuThreshold     float64   `gorm:"default:0" json:"metric_cpu_threshold"`
	MetricMemThreshold     int64     `gorm:"default:0" json:"metric_mem_threshold"`
	MetricMemUnit          string    `gorm:"not null;default:''" json:"metric_mem_unit"` // "percent" | "mb"; see ClassifyMemUnit
	MetricStorageThreshold int64     `gorm:"default:0" json:"metric_storage_threshold"`
	ExitCodeFilter         string    `gorm:"not null;default:''" json:"exit_code_filter"` // "any" | "nonzero"; only affects "die" events
	CreatedAt              time.Time `gorm:"autoCreateTime" json:"created_at"`
}

// AlertHistory is a permanent record of one fired alert and its delivery outcome.
type AlertHistory struct {
	ID              uint       `gorm:"primaryKey" json:"id"`
	NodeID          string     `gorm:"index" json:"node_id"`
	RuleID          *uint      `gorm:"index" json:"rule_id"`
	RuleName        string     `json:"rule_name"`
	ContainerName   string     `json:"container_name"`
	AlertType       string     `json:"alert_type"`
	Details         string     `json:"details"`
	DeliveryStatus  string     `gorm:"default:''" json:"delivery_status"`
	DeliveryChannel string     `gorm:"default:''" json:"delivery_channel"`
	SilenceID       *uint      `gorm:"index" json:"silence_id"`
	IncidentID      *uint      `gorm:"index" json:"incident_id"`
	Timestamp       time.Time  `gorm:"index;autoCreateTime" json:"timestamp"`
	AlertRule       *AlertRule `gorm:"foreignKey:RuleID;constraint:OnDelete:SET NULL;" json:"-"`
}

// Node represents a registered remote node in hub/spoke clustering mode. The
// hub keeps one row per spoke that ever authenticated, so a node that is
// offline (or the hub that restarted) stays visible with its last-seen time.
// Name is the spoke's node id; Labels is a JSON object of operator-set labels.
// Credentials live in the hub's node_tokens table, never here.
type Node struct {
	ID          uint       `gorm:"primaryKey" json:"id"`
	Name        string     `gorm:"uniqueIndex" json:"name"`
	DisplayName string     `json:"display_name"`
	Labels      string     `gorm:"type:text" json:"labels"`
	Maintenance bool       `json:"maintenance"`
	LastSeenAt  *time.Time `json:"last_seen_at"`
	Version     string     `json:"version"`
	LastIP      string     `json:"last_ip"`
	Status      string     `json:"status"`
	AuthMethod  string     `json:"auth_method"`
	CreatedAt   time.Time  `gorm:"autoCreateTime" json:"created_at"`
}

// ImageScanResult is one stored Trivy vulnerability scan of an image. Several
// rows are kept per image so scans can be compared over time (bounded by the
// scanner's retention); the newest row is the current result.
type ImageScanResult struct {
	ID        int       `json:"id" gorm:"primaryKey"`
	Image     string    `json:"image" gorm:"index"`
	Result    string    `json:"result"` // JSON string of Trivy output
	CreatedAt time.Time `json:"created_at"`
	// ImageDigest is the image ID (sha256:...) of the scanned content, so
	// results are shared by tags that point at the same image. Empty for rows
	// whose digest was not known (older rows, scans reported by a spoke).
	ImageDigest string `json:"image_digest,omitempty" gorm:"index"`
	// DBUpdatedAt is the build time of the Trivy vulnerability database the scan
	// used; nil when unknown or when the scan failed.
	DBUpdatedAt *time.Time `json:"db_updated_at,omitempty"`
}

// GitProject is one GitOps-managed deployment: either tracking a Git
// repository/branch/compose-path, or inline compose YAML pasted directly,
// optionally targeted at a remote Spoke node.
type GitProject struct {
	ID                  int        `json:"id" gorm:"primaryKey"`
	Name                string     `json:"name"`
	SourceType          string     `json:"source_type"`     // "git" or "inline"
	ComposeContent      string     `json:"compose_content"` // inline YAML
	RepoURL             string     `json:"repo_url"`
	Branch              string     `json:"branch"`
	ComposePath         string     `json:"compose_path"`              // Legacy single path to docker-compose.yml inside repo
	ComposePaths        string     `json:"compose_paths"`             // JSON array of ordered relative compose file paths
	Profiles            string     `json:"profiles"`                  // JSON array of docker compose profiles
	AuthType            string     `json:"auth_type"`                 // "none", "token", "ssh"
	AuthToken           string     `gorm:"serializer:vault" json:"-"` // For private repos; encrypted at rest, never serialised, see gitProjectView
	SSHPublicKey        string     `json:"ssh_public_key"`            // Public key for read-only deploy key (never private key)
	PullPolicy          string     `json:"pull_policy"`               // "", "missing", "always"
	AutoSync            bool       `json:"auto_sync"`                 // Poll/webhook auto-sync enabled
	AutoHeal            bool       `json:"auto_heal"`                 // Auto-heal persistent drift
	AutoHealDelayMin    int        `json:"auto_heal_delay_min"`       // Minutes drift must persist before auto-heal
	RequireApproval     bool       `json:"require_approval"`          // Require a second user to approve new commits
	Pinned              bool       `json:"pinned"`                    // Prevent auto-sync/webhook from advancing commit
	PendingCommit       string     `json:"pending_commit"`            // Commit SHA awaiting approval
	ApprovedCommit      string     `json:"approved_commit"`           // Commit SHA explicitly approved
	OwnerID             uint       `json:"owner_id"`                  // Creator user ID
	LastEditorID        uint       `json:"last_editor_id"`            // Last modifier user ID
	TargetNode          string     `json:"target_node"`               // Node ID to deploy to (empty for local)
	LastCommit          string     `json:"last_commit"`
	Status              string     `json:"status"` // "synced", "failed", "pending", "awaiting_approval", "spoke_upgrade_required"
	LastError           string     `gorm:"type:text" json:"last_error"`
	LastAttemptAt       *time.Time `json:"last_attempt_at"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	NextRetryAt         *time.Time `json:"next_retry_at"`
	AlertedFailure      bool       `json:"alerted_failure"`
	CreatedAt           time.Time  `gorm:"autoCreateTime" json:"created_at"`
	UpdatedAt           time.Time  `gorm:"autoUpdateTime" json:"updated_at"`
}

// GitDeployment is a historical record of one GitOps sync/deploy attempt for
// a GitProject, including the resulting docker-compose output.
type GitDeployment struct {
	ID              int       `json:"id" gorm:"primaryKey"`
	ProjectID       int       `json:"project_id" gorm:"index"`
	CommitSHA       string    `json:"commit_sha"`
	Status          string    `json:"status"` // "success", "failed"
	Logs            string    `json:"logs"`
	ComposeSnapshot string    `gorm:"type:text" json:"-"` // Optional snapshot for inline rollback
	CreatedAt       time.Time `gorm:"autoCreateTime" json:"created_at"`
}

// ApiToken is a long-lived personal access token (`lh_pat_...`). Only a
// SHA-256 hash of the token is ever stored in Token — the plaintext is shown
// once at creation time and is not recoverable afterward.
type ApiToken struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	UserID    uint      `gorm:"index" json:"user_id"`
	Name      string    `json:"name"`
	Token     string    `gorm:"uniqueIndex" json:"-"`
	CreatedAt time.Time `gorm:"autoCreateTime" json:"created_at"`
	LastUsed  time.Time `json:"last_used"`
	// Prefix is the first characters of the plaintext token, kept so a token can
	// be recognised in lists.
	Prefix string `json:"prefix"`
	// Scopes is the comma-separated list of granted scopes ("read,write"). Empty
	// marks a legacy token from before scopes existed; it acts as read+write.
	Scopes string `json:"scopes"`
	// ExpiresAt is nil only for legacy tokens, which never expire.
	ExpiresAt *time.Time `json:"expires_at"`
	// AllowedCIDRs is a comma-separated allow-list of networks the token may be
	// used from; empty means any address.
	AllowedCIDRs string `json:"allowed_cidrs"`
	LastUsedIP   string `json:"last_used_ip"`
}

// Stack represents an interactive Docker Compose stack managed directly through
// the In-Browser Stack Studio (Dockge & Portainer Stacks parity).
type Stack struct {
	ID             uint      `gorm:"primaryKey" json:"id"`
	Name           string    `gorm:"uniqueIndex;not null" json:"name"`
	ComposeContent string    `gorm:"type:text" json:"compose_content"`
	EnvContent     string    `gorm:"type:text;serializer:vault" json:"env_content"`
	Status         string    `gorm:"default:'stopped'" json:"status"` // "running", "stopped", "failed", "pending"
	CreatedAt      time.Time `gorm:"autoCreateTime" json:"created_at"`
	UpdatedAt      time.Time `gorm:"autoUpdateTime" json:"updated_at"`
}

// Registry stores private Docker registry credentials (Docker Hub, GHCR, AWS ECR, Harbor).
type Registry struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Name      string    `gorm:"uniqueIndex;not null" json:"name"`
	URL       string    `gorm:"not null" json:"url"`
	Username  string    `json:"username"`
	Password  string    `gorm:"serializer:vault" json:"-"`
	IsDefault bool      `gorm:"default:false" json:"is_default"`
	CreatedAt time.Time `gorm:"autoCreateTime" json:"created_at"`
	UpdatedAt time.Time `gorm:"autoUpdateTime" json:"updated_at"`
}

// UpdateRollbackLog records canary update attempts and automated rollback events.
type UpdateRollbackLog struct {
	ID            uint      `gorm:"primaryKey" json:"id"`
	ContainerName string    `json:"container_name"`
	OldImageID    string    `json:"old_image_id"`
	NewImageID    string    `json:"new_image_id"`
	Status        string    `json:"status"` // "success", "rolled_back", "failed"
	Message       string    `json:"message"`
	Timestamp     time.Time `gorm:"autoCreateTime" json:"timestamp"`
}

// OnAuditLogged can be set to be called whenever an audit log is created.
var OnAuditLogged func(action, resource, status, details string)

// AuditWriterHook, when set by the audit subsystem in package main, persists
// an audit row under the hash-chain mutex so spoke-forwarded and system events
// enter the same tamper-evident chain.
var AuditWriterHook func(entry *AuditLog) error

// InitDB opens the database connection (SQLite by default, or PostgreSQL if
// DB_TYPE=postgres / DB_DSN is set), tunes connection-pool and SQLite pragma
// settings for the deployment mode, runs GORM auto-migration for every model,
// and seeds default settings/role templates/alert rules on first run.
func InitDB(dataSourceName string) error {
	var err error

	dbType := os.Getenv("DB_TYPE")
	if dbType == "" {
		dbType = "sqlite"
	}
	dbDSN := os.Getenv("DB_DSN")
	if dbDSN == "" {
		if dbType == "sqlite" {
			dbDSN = dataSourceName
		}
	}

	config := &gorm.Config{Logger: newGormLogger(os.Stderr)}

	if dbType == "postgres" {
		GormDB, err = gorm.Open(postgres.Open(dbDSN), config)
	} else {
		if err := prepareSQLiteFile(dbDSN); err != nil {
			return err
		}
		GormDB, err = gorm.Open(sqlite.Open(dbDSN), config)
	}

	if err != nil {
		return err
	}
	if err := GormDB.Use(vaultPlugin{}); err != nil {
		return err
	}

	recordConnection(dbType, dbDSN)

	DB, err = GormDB.DB()
	if err != nil {
		return err
	}

	// Optimize DB Connection Pooling
	// SQLite is a single-file DB — only 1 writer can hold the lock at a time.
	// Using more than 1 connection causes "database is locked" errors that silently
	// drop metrics, settings and audit log writes. PostgreSQL keeps a full pool.
	if dbType == "postgres" {
		DB.SetMaxOpenConns(100)
		DB.SetMaxIdleConns(20)
		DB.SetConnMaxLifetime(time.Hour)
	} else {
		// Single connection for SQLite to eliminate lock contention
		DB.SetMaxOpenConns(1)
		DB.SetMaxIdleConns(1)
		DB.SetConnMaxLifetime(0) // keep connection alive; SQLite has no server-side timeout

		// Enable WAL mode for crash-safe writes — data survives hard stops and OOM kills.
		// busy_timeout prevents "database is locked" on the rare write collision.
		// synchronous=NORMAL gives a good balance of durability vs. performance.
		_, _ = DB.Exec("PRAGMA journal_mode=WAL")
		_, _ = DB.Exec("PRAGMA busy_timeout=5000")
		_, _ = DB.Exec("PRAGMA synchronous=NORMAL")
		// 8 MB page cache — sufficient for a metrics DB with 30s write cadence.
		// The previous 64 MB was pinning 64 MB permanently in the Go heap.
		_, _ = DB.Exec("PRAGMA cache_size=-8000")
	}

	models := []interface{}{
		&User{},
		&Team{},
		&Stat{},
		&SystemStat{},
		&AuditLog{},
		&RoleTemplate{},
		&Setting{},
		&AlertRule{},
		&AlertHistory{},
		&Node{},
		&ImageScanResult{},
		&GitProject{},
		&GitDeployment{},
		&ApiToken{},
		&Stack{},
		&Registry{},
		&UpdateRollbackLog{},
	}
	models = append(models, registeredModels()...)
	err = GormDB.AutoMigrate(models...)
	if err != nil {
		log.Printf("AutoMigrate failed: %v", err)
		return err
	}

	scrubLegacyNodeCredentials()
	seedDefaults()
	return nil
}

// newGormLogger keeps GORM's output to what an operator can act on: errors and
// slow queries. A missing row is an expected answer (seeding and lookups use
// First to ask "does it exist?"), so it is not logged. Parameters are kept out
// of the SQL text so a failing statement never prints a secret.
func newGormLogger(out io.Writer) logger.Interface {
	return logger.New(log.New(out, "", log.LstdFlags), logger.Config{
		SlowThreshold:             2 * time.Second,
		LogLevel:                  logger.Warn,
		IgnoreRecordNotFoundError: true,
		ParameterizedQueries:      true,
	})
}

// prepareSQLiteFile makes sure the database file is readable by its owner
// alone: it holds password hashes, API token hashes and (encrypted) secrets.
// SQLite gives its -wal and -shm files the permissions of the main file. The
// directory is the caller's to create (0750); a missing one is left for the
// driver to report.
func prepareSQLiteFile(dsn string) error {
	path := sqliteFilePath(dsn)
	if path == "" || strings.Contains(dsn, "mode=ro") {
		return nil
	}
	if info, err := os.Stat(filepath.Dir(path)); err != nil || !info.IsDir() { // #nosec G703 -- operator-configured database path
		return nil
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 G703 -- operator-configured database path
	if err != nil {
		return fmt.Errorf("opening the database file: %w", err)
	}
	defer f.Close()
	if runtime.GOOS == "windows" {
		return nil
	}
	if info, err := f.Stat(); err == nil && info.Mode().Perm()&0o077 != 0 {
		if err := f.Chmod(0o600); err != nil {
			log.Printf("[DB] WARNING: could not restrict the database file to its owner (mode %04o): %v", info.Mode().Perm(), err) // #nosec G706 -- error text only
		}
	}
	return nil
}

// scrubLegacyNodeCredentials blanks the plaintext "token" column that early
// hub versions kept on nodes. Nothing reads it any more; per-node tokens are
// stored only as hashes in node_tokens.
func scrubLegacyNodeCredentials() {
	if !GormDB.Migrator().HasColumn("nodes", "token") {
		return
	}
	if err := GormDB.Exec("UPDATE nodes SET token = '' WHERE token IS NOT NULL AND token <> ''").Error; err != nil {
		log.Printf("[DB] could not clear legacy node tokens: %v", err)
	}
}

// seedDefaults inserts the baseline Setting row, default RoleTemplates, and
// the standard library of AlertRules on a fresh database, plus a couple of
// one-time hotfix updates for rules created with now-corrected default values
// in older LightHouse versions.
func seedDefaults() {
	// Settings
	var count int64
	GormDB.Model(&Setting{}).Where("id = ?", 1).Count(&count)
	if count == 0 {
		if err := GormDB.Create(&Setting{ID: 1, MetricsRetentionDays: 30}).Error; err != nil {
			log.Printf("[DB] could not seed the default settings: %v", err)
		}
	}

	// Role Templates
	defaultRoles := []RoleTemplate{
		{Name: "Full Admin", CanStart: true, CanStop: true, CanRestart: true, CanDelete: true, CanShell: true,
			CanViewSystemHealth: true, CanRunScans: true, CanCreateDeployments: true, CanEditDeployments: true, CanDeleteDeployments: true,
			IsRestrictedAccess: false, AllowedContainers: ".*"},
		{Name: "Read-Only Observer", IsRestrictedAccess: false, AllowedContainers: ".*"},
	}
	for _, r := range defaultRoles {
		var existing RoleTemplate
		if err := GormDB.Where("name = ?", r.Name).First(&existing).Error; err != nil {
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				log.Printf("[DB] could not look up role template %q: %v", r.Name, err)
				continue
			}
			unrestricted := !r.IsRestrictedAccess
			if err := GormDB.Create(&r).Error; err != nil {
				log.Printf("[DB] could not seed role template %q: %v", r.Name, err)
				continue
			}
			// Create replaces a false bool with the column default (true), so an
			// unrestricted template must be switched back afterwards.
			if unrestricted {
				GormDB.Model(&RoleTemplate{}).Where("id = ?", r.ID).Update("is_restricted_access", false)
			}
		}
	}

	// Default Alert Rules. Enabled is explicit: a small core set (OOM, failed
	// health checks, critical storage, backup/GitOps/vulnerability failures)
	// starts on; the noisy or overlapping ones start off. The 'die' rules stay
	// off because Docker also emits 'die' for clean exits and deliberate stops.
	// Only fresh installs are affected; existing rules are never touched.
	defaultRules := []AlertRule{
		{Name: "Container Crash", ContainerPattern: ".*", EventTypes: "die", ExitCodeFilter: ExitCodeNonzero, MetricCpuThreshold: 0, MetricMemThreshold: 0, MetricStorageThreshold: 0, EnableGenericWebhook: true, Enabled: false},
		{Name: "Container High CPU", ContainerPattern: ".*", MetricCpuThreshold: 85, EnableGenericWebhook: true, Enabled: false},
		{Name: "Container High Memory", ContainerPattern: ".*", MetricMemThreshold: 1024, MetricMemUnit: MemUnitMB, EnableGenericWebhook: true, Enabled: false},
		// NOTE: Docker does not emit a 'restart' event. Container restarts are
		// detected via rapid 'die' events. We listen to 'die' with a short cooldown.
		{Name: "Container Restart Loop", ContainerPattern: ".*", EventTypes: "die", ExitCodeFilter: ExitCodeNonzero, CooldownSeconds: 60, EnableGenericWebhook: true, Enabled: false},
		{Name: "Container Health Check Failed", ContainerPattern: ".*", EventTypes: "health_status: unhealthy,unhealthy", CooldownSeconds: 120, EnableGenericWebhook: true, Enabled: true},
		{Name: "Container Flapping / CrashLoop", ContainerPattern: ".*", EventTypes: "die", ExitCodeFilter: ExitCodeNonzero, CooldownSeconds: 30, EnableGenericWebhook: true, Enabled: false},
		{Name: "System High CPU", ContainerPattern: "system", MetricCpuThreshold: 90, EnableGenericWebhook: true, Enabled: false},
		{Name: "System High Memory", ContainerPattern: "system", MetricMemThreshold: 90, MetricMemUnit: MemUnitPercent, EnableGenericWebhook: true, Enabled: false},
		{Name: "System Low Storage", ContainerPattern: "system", MetricStorageThreshold: 90, EnableGenericWebhook: true, Enabled: false},
		{Name: "System Storage Critical", ContainerPattern: "system", MetricStorageThreshold: 95, CooldownSeconds: 120, EnableGenericWebhook: true, Enabled: true},
		{Name: "OOM Killed", ContainerPattern: ".*", EventTypes: "oom", CooldownSeconds: 60, EnableGenericWebhook: true, Enabled: true},
		{Name: "Deployment Failed", ContainerPattern: ".*", EventTypes: "deployment_failed", EnableGenericWebhook: true, Enabled: false},
		{Name: "High Vulnerability Detected", ContainerPattern: ".*", EventTypes: "vulnerability_found", EnableGenericWebhook: true, Enabled: true},
		{Name: "Image Pull BackOff", ContainerPattern: ".*", EventTypes: "image_pull_error", EnableGenericWebhook: true, Enabled: false},
		{Name: "Container Stopped", ContainerPattern: ".*", EventTypes: "stop", EnableGenericWebhook: true, Enabled: false},
		{Name: "Container Killed", ContainerPattern: ".*", EventTypes: "kill", EnableGenericWebhook: true, Enabled: false},
		{Name: "System Audit Event", ContainerPattern: "system", EventTypes: "audit", EnableGenericWebhook: true, Enabled: false},
		{Name: "Authentication Failed", ContainerPattern: "system", EventTypes: "auth_failed", EnableGenericWebhook: true, Enabled: false},
		{Name: "GitOps Sync Failed", ContainerPattern: "system", EventTypes: "gitops_failed", EnableGenericWebhook: true, Enabled: true},
		{Name: "Backup Failed", ContainerPattern: "system", EventTypes: "backup_failed", EnableGenericWebhook: true, Enabled: true},
	}
	defaultRules = append(defaultRules, registeredAlertRuleSeeds()...)
	for _, r := range defaultRules {
		var existing AlertRule
		if err := GormDB.Where("name = ?", r.Name).First(&existing).Error; err != nil {
			wantEnabled := r.Enabled
			if err := GormDB.Create(&r).Error; err != nil {
				log.Printf("[DB] could not seed alert rule %q: %v", r.Name, err)
				continue
			}
			// Create replaces a false bool with the column default (true), so a
			// rule that should start disabled must be switched off afterwards.
			if !wantEnabled {
				GormDB.Model(&AlertRule{}).Where("id = ?", r.ID).Update("enabled", false)
			}
		}
	}

	// Hotfix: Ensure "High Vulnerability Detected" rule has correct event type if it was created with the bugged value previously
	GormDB.Model(&AlertRule{}).Where("name = ? AND event_types = ?", "High Vulnerability Detected", "vulnerability_high").Update("event_types", "vulnerability_found")

	// Hotfix: "Container Restart Loop" was created with event_types='restart' which doesn't exist in Docker.
	// Fix to 'die' with a 60s cooldown so rapid container deaths are detected.
	GormDB.Model(&AlertRule{}).Where("name = ? AND event_types = ?", "Container Restart Loop", "restart").
		Updates(map[string]interface{}{"event_types": "die", "cooldown_seconds": 60})

	// Hotfix: "Container High Memory" was originally seeded with 85 MB which triggered false positives for normal containers.
	// Update default threshold to 1024 MB (1GB).
	GormDB.Model(&AlertRule{}).Where("name = ? AND metric_mem_threshold = ?", "Container High Memory", 85).
		Update("metric_mem_threshold", 1024)

	migrateAlertRules()
}
