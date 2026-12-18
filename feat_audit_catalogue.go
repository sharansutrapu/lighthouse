package main

import "strings"

// Audit categories defined by Audit v2.
const (
	auditCatAuth      = "auth"
	auditCatAccess    = "access"
	auditCatContainer = "container"
	auditCatStack     = "stack"
	auditCatGitOps    = "gitops"
	auditCatSettings  = "settings"
	auditCatAlerts    = "alerts"
	auditCatShell     = "shell"
	auditCatFiles     = "files"
	auditCatBackup    = "backup"
	auditCatSystem    = "system"
)

// Audit actor types defined by Audit v2.
const (
	auditActorUser       = "user"
	auditActorPAT        = "pat"
	auditActorAgent      = "agent"
	auditActorAutomation = "automation"
	auditActorSchedule   = "schedule"
	auditActorSystem     = "system"
	auditActorSpoke      = "spoke"
)

// Typed audit action constants (existing + S-13 + Audit v2).
const (
	// Auth & Identity
	auditActionLogin                   = "LOGIN"
	auditActionLoginFailed             = "LOGIN_FAILED"
	auditActionMFAEnabled              = "MFA_ENABLED"
	auditActionMFADisabled             = "MFA_DISABLED"
	auditActionMFAFailed               = "MFA_FAILED"
	auditActionRecoveryCodeUsed        = "RECOVERY_CODE_USED"
	auditActionSessionRevoked          = "SESSION_REVOKED"
	auditActionPATCreated              = "PAT_CREATED"
	auditActionPATRevoked              = "PAT_REVOKED"
	auditActionPATUsedFirst            = "PAT_USED_FIRST"
	auditActionPATDenied               = "PAT_DENIED"
	auditActionPasswordChanged         = "PASSWORD_CHANGED"
	auditActionResetPassword           = "RESET_PASSWORD"
	auditActionAccountUnlocked         = "ACCOUNT_UNLOCKED"
	auditActionOIDCTeamSync            = "OIDC_TEAM_SYNC"
	auditActionIdentitySettingsUpdated = "IDENTITY_SETTINGS_UPDATED"

	// Access & RBAC
	auditActionCreateUser              = "CREATE_USER"
	auditActionCreateUserInvite        = "CREATE_USER_INVITE"
	auditActionDeleteUser              = "DELETE_USER"
	auditActionUpdateUserStatus        = "UPDATE_USER_STATUS"
	auditActionUpdateUserPermissions   = "UPDATE_USER_PERMISSIONS"
	auditActionTeamCreate              = "TEAM_CREATE"
	auditActionTeamUpdate              = "TEAM_UPDATE"
	auditActionTeamDelete              = "TEAM_DELETE"
	auditActionRoleTemplateCreate      = "ROLE_TEMPLATE_CREATE"
	auditActionRoleTemplateDelete      = "ROLE_TEMPLATE_DELETE"
	auditActionProjectCreate           = "PROJECT_CREATE"
	auditActionProjectUpdate           = "PROJECT_UPDATE"
	auditActionProjectDelete           = "PROJECT_DELETE"
	auditActionResourceAssignSet       = "RESOURCE_ASSIGNMENT_SET"
	auditActionResourceAssignClear     = "RESOURCE_ASSIGNMENT_CLEAR"
	auditActionResourceAssignExpire    = "RESOURCE_ASSIGNMENT_EXPIRE"
	auditActionAccessSettingsUpdate    = "ACCESS_SETTINGS_UPDATE"
	auditActionAccessReviewExport      = "ACCESS_REVIEW_EXPORT"
	auditActionAccessReviewSnapshot    = "ACCESS_REVIEW_SNAPSHOT"

	// Containers, Images, Volumes, Networks, Posture, Supply, Crash, Attention
	auditActionContainerStart          = "start"
	auditActionContainerStop           = "stop"
	auditActionContainerRestart        = "restart"
	auditActionContainerRemove         = "remove"
	auditActionStartUpper              = "START"
	auditActionStopUpper               = "STOP"
	auditActionRestartUpper            = "RESTART"
	auditActionCreate                  = "CREATE"
	auditActionCreateFailed            = "CREATE_FAILED"
	auditActionStartFailed             = "START_FAILED"
	auditActionUpdate                  = "UPDATE"
	auditActionDelete                  = "DELETE"
	auditActionScan                    = "SCAN"
	auditActionPull                    = "PULL"
	auditActionPullFailed              = "PULL_FAILED"
	auditActionResourceTuning          = "RESOURCE_TUNING"
	auditActionDownloadLogs            = "DOWNLOAD_LOGS"
	auditActionUpdateApply             = "UPDATE_APPLY"
	auditActionUpdateApplied           = "UPDATE_APPLIED"
	auditActionUpdateRollback          = "UPDATE_ROLLBACK"
	auditActionPrune                   = "PRUNE"
	auditActionPruneVolume             = "PRUNE_VOLUME"
	auditActionFleetRestart            = "FLEET_RESTART"
	auditActionContainerSpec           = "CONTAINER_SPEC"
	auditActionContainerSpecPlan       = "CONTAINER_SPEC_PLAN"
	auditActionContainerSpecHistory    = "CONTAINER_SPEC_HISTORY"
	auditActionContainerSpecRevert     = "CONTAINER_SPEC_REVERT"
	auditActionContainerComposeExport  = "CONTAINER_COMPOSE_EXPORT"
	auditActionCrashReport             = "CRASH_REPORT"
	auditActionCrashReportDelete       = "CRASH_REPORT_DELETE"
	auditActionPostureScan             = "POSTURE_SCAN"
	auditActionPostureAccept           = "POSTURE_ACCEPT"
	auditActionPostureUnaccept         = "POSTURE_UNACCEPT"
	auditActionDetection               = "DETECTION"
	auditActionDetectionAck            = "DETECTION_ACK"
	auditActionDetectionSettings       = "DETECTION_SETTINGS"
	auditActionSuppressVuln            = "SUPPRESS_VULN"
	auditActionUpdateSuppression       = "UPDATE_SUPPRESSION"
	auditActionRemoveSuppression       = "REMOVE_SUPPRESSION"
	auditActionVEXImport               = "VEX_IMPORT"
	auditActionRefreshIntel            = "REFRESH_INTEL"
	auditActionAttentionAck            = "ATTENTION_ACK"
	auditActionAttentionSnooze         = "ATTENTION_SNOOZE"
	auditActionAttentionUnsnooze       = "ATTENTION_UNSNOOZE"
	auditActionAttentionResolve        = "ATTENTION_RESOLVE"

	// Stacks
	auditActionDeploy                  = "DEPLOY"
	auditActionDeployFailed            = "DEPLOY_FAILED"
	auditActionDown                    = "DOWN"
	auditActionStackRollback           = "STACK_ROLLBACK"

	// GitOps
	auditActionGitOpsCreate            = "GITOPS_CREATE"
	auditActionGitOpsUpdate            = "GITOPS_UPDATE"
	auditActionGitOpsSync              = "GITOPS_SYNC"
	auditActionGitOpsDelete            = "GITOPS_DELETE"

	// Settings, Fleet, Automation
	auditActionUpdateSettings          = "UPDATE_SETTINGS"
	auditActionUpdateBackupSettings    = "UPDATE_BACKUP_SETTINGS"
	auditActionAuditSettingsUpdate     = "AUDIT_SETTINGS_UPDATE"
	auditActionVaultMigrate            = "VAULT_MIGRATE"
	auditActionNodeTokenCreate         = "NODE_TOKEN_CREATE"
	auditActionNodeTokenRevoke         = "NODE_TOKEN_REVOKE"
	auditActionNodeTokenDelete         = "NODE_TOKEN_DELETE"
	auditActionNodeUpdate              = "NODE_UPDATE"
	auditActionNodeForget              = "NODE_FORGET"
	auditActionAutomationRuleCreate    = "AUTOMATION_RULE_CREATE"
	auditActionAutomationRuleUpdate    = "AUTOMATION_RULE_UPDATE"
	auditActionAutomationRuleDelete    = "AUTOMATION_RULE_DELETE"
	auditActionAutomationRuleLive      = "AUTOMATION_RULE_LIVE"
	auditActionAutomationRuleDryRun    = "AUTOMATION_RULE_DRY_RUN"
	auditActionAutomationBreakerReset  = "AUTOMATION_BREAKER_RESET"
	auditActionScheduleCreate          = "SCHEDULE_CREATE"
	auditActionScheduleUpdate          = "SCHEDULE_UPDATE"
	auditActionScheduleDelete          = "SCHEDULE_DELETE"
	auditActionScheduleRunNow          = "SCHEDULE_RUN_NOW"
	auditActionMaintenanceCreate       = "MAINTENANCE_CREATE"
	auditActionMaintenanceUpdate       = "MAINTENANCE_UPDATE"
	auditActionMaintenanceDelete       = "MAINTENANCE_DELETE"

	// Alerts
	auditActionCreateAlertRule         = "CREATE_ALERT_RULE"
	auditActionUpdateAlertRule         = "UPDATE_ALERT_RULE"
	auditActionDeleteAlertRule         = "DELETE_ALERT_RULE"
	auditActionToggleAlertRule         = "TOGGLE_ALERT_RULE"
	auditActionBulkUpdateChannels      = "BULK_UPDATE_CHANNELS"
	auditActionWipeAlertHistory        = "WIPE_ALERT_HISTORY"
	auditActionCreateAlertSilence      = "CREATE_ALERT_SILENCE"
	auditActionDeleteAlertSilence      = "DELETE_ALERT_SILENCE"
	auditActionAckAlertIncident        = "ACK_ALERT_INCIDENT"
	auditActionResolveAlertIncident    = "RESOLVE_ALERT_INCIDENT"
	auditActionUpdateAlertChannel      = "UPDATE_ALERT_CHANNEL"
	auditActionClearAlertChannel       = "CLEAR_ALERT_CHANNEL"
	auditActionTestAlertChannel        = "TEST_ALERT_CHANNEL"

	// Shell & Exec
	auditActionShellOpen               = "SHELL"
	auditActionShellClose              = "SHELL_CLOSE"
	auditActionShellTerminate          = "SHELL_TERMINATE"
	auditActionShellRecordingView      = "SHELL_RECORDING_VIEW"
	auditActionExec                    = "EXEC"

	// Files
	auditActionFileList                = "FILE_LIST"
	auditActionFileRead                = "FILE_READ"
	auditActionFileWrite               = "FILE_WRITE"
	auditActionFileDownload            = "FILE_DOWNLOAD"
	auditActionFileUpload              = "FILE_UPLOAD"

	// Backup
	auditActionBackupBeforeChange      = "BACKUP_BEFORE_CHANGE"
	auditActionBackupRun               = "BACKUP_RUN"
	auditActionBackupVerify            = "BACKUP_VERIFY"
	auditActionBackupRestoreStage      = "BACKUP_RESTORE_STAGE"
	auditActionBackupRestoreDryRun     = "BACKUP_RESTORE_DRYRUN"
	auditActionBackupRestoreCancel     = "BACKUP_RESTORE_CANCEL"

	// System & Audit internals
	auditActionSystemPrune             = "SYSTEM_PRUNE"
	auditActionAuditExport             = "AUDIT_EXPORT"
	auditActionAuditPruneCheckpoint    = "AUDIT_PRUNE_CHECKPOINT"
)

// auditEventCatalogue maps every known audit action to its default category.
// Actions emitted dynamically with prefixes ("OP:", "SPOKE_") are resolved by
// auditCategoryForAction.
var auditEventCatalogue = map[string]string{
	// Auth
	auditActionLogin:                   auditCatAuth,
	auditActionLoginFailed:             auditCatAuth,
	auditActionMFAEnabled:              auditCatAuth,
	auditActionMFADisabled:             auditCatAuth,
	auditActionMFAFailed:               auditCatAuth,
	auditActionRecoveryCodeUsed:        auditCatAuth,
	auditActionSessionRevoked:          auditCatAuth,
	auditActionPATCreated:              auditCatAuth,
	auditActionPATRevoked:              auditCatAuth,
	auditActionPATUsedFirst:            auditCatAuth,
	auditActionPATDenied:               auditCatAuth,
	auditActionPasswordChanged:         auditCatAuth,
	auditActionResetPassword:           auditCatAuth,
	auditActionAccountUnlocked:         auditCatAuth,
	auditActionOIDCTeamSync:            auditCatAuth,
	auditActionIdentitySettingsUpdated: auditCatAuth,

	// Access
	auditActionCreateUser:            auditCatAccess,
	auditActionCreateUserInvite:      auditCatAccess,
	auditActionDeleteUser:            auditCatAccess,
	auditActionUpdateUserStatus:      auditCatAccess,
	auditActionUpdateUserPermissions: auditCatAccess,
	auditActionTeamCreate:            auditCatAccess,
	auditActionTeamUpdate:            auditCatAccess,
	auditActionTeamDelete:            auditCatAccess,
	auditActionRoleTemplateCreate:    auditCatAccess,
	auditActionRoleTemplateDelete:    auditCatAccess,
	auditActionProjectCreate:         auditCatAccess,
	auditActionProjectUpdate:         auditCatAccess,
	auditActionProjectDelete:         auditCatAccess,
	auditActionResourceAssignSet:     auditCatAccess,
	auditActionResourceAssignClear:   auditCatAccess,
	auditActionResourceAssignExpire:  auditCatAccess,
	auditActionAccessSettingsUpdate:  auditCatAccess,
	auditActionAccessReviewExport:    auditCatAccess,
	auditActionAccessReviewSnapshot:  auditCatAccess,

	// Container
	auditActionContainerStart:         auditCatContainer,
	auditActionContainerStop:          auditCatContainer,
	auditActionContainerRestart:       auditCatContainer,
	auditActionContainerRemove:        auditCatContainer,
	auditActionStartUpper:             auditCatContainer,
	auditActionStopUpper:              auditCatContainer,
	auditActionRestartUpper:           auditCatContainer,
	auditActionCreate:                 auditCatContainer,
	auditActionCreateFailed:           auditCatContainer,
	auditActionStartFailed:            auditCatContainer,
	auditActionUpdate:                 auditCatContainer,
	auditActionDelete:                 auditCatContainer,
	auditActionScan:                   auditCatContainer,
	auditActionPull:                   auditCatContainer,
	auditActionPullFailed:             auditCatContainer,
	auditActionResourceTuning:         auditCatContainer,
	auditActionDownloadLogs:           auditCatContainer,
	auditActionUpdateApply:            auditCatContainer,
	auditActionUpdateApplied:          auditCatContainer,
	auditActionUpdateRollback:         auditCatContainer,
	auditActionPrune:                  auditCatContainer,
	auditActionPruneVolume:            auditCatContainer,
	auditActionFleetRestart:           auditCatContainer,
	auditActionContainerSpec:          auditCatContainer,
	auditActionContainerSpecPlan:      auditCatContainer,
	auditActionContainerSpecHistory:   auditCatContainer,
	auditActionContainerSpecRevert:    auditCatContainer,
	auditActionContainerComposeExport: auditCatContainer,
	auditActionCrashReport:            auditCatContainer,
	auditActionCrashReportDelete:      auditCatContainer,
	auditActionPostureScan:            auditCatContainer,
	auditActionPostureAccept:          auditCatContainer,
	auditActionPostureUnaccept:        auditCatContainer,
	auditActionDetection:              auditCatContainer,
	auditActionDetectionAck:           auditCatContainer,
	auditActionDetectionSettings:      auditCatContainer,
	auditActionSuppressVuln:           auditCatContainer,
	auditActionUpdateSuppression:      auditCatContainer,
	auditActionRemoveSuppression:      auditCatContainer,
	auditActionVEXImport:              auditCatContainer,
	auditActionRefreshIntel:           auditCatContainer,
	auditActionAttentionAck:           auditCatContainer,
	auditActionAttentionSnooze:        auditCatContainer,
	auditActionAttentionUnsnooze:      auditCatContainer,
	auditActionAttentionResolve:       auditCatContainer,

	// Stack
	auditActionDeploy:        auditCatStack,
	auditActionDeployFailed:  auditCatStack,
	auditActionDown:          auditCatStack,
	auditActionStackRollback: auditCatStack,

	// GitOps
	auditActionGitOpsCreate: auditCatGitOps,
	auditActionGitOpsUpdate: auditCatGitOps,
	auditActionGitOpsSync:   auditCatGitOps,
	auditActionGitOpsDelete: auditCatGitOps,

	// Settings
	auditActionUpdateSettings:         auditCatSettings,
	auditActionUpdateBackupSettings:   auditCatSettings,
	auditActionAuditSettingsUpdate:    auditCatSettings,
	auditActionVaultMigrate:           auditCatSettings,
	auditActionNodeTokenCreate:        auditCatSettings,
	auditActionNodeTokenRevoke:        auditCatSettings,
	auditActionNodeTokenDelete:        auditCatSettings,
	auditActionNodeUpdate:             auditCatSettings,
	auditActionNodeForget:             auditCatSettings,
	auditActionAutomationRuleCreate:   auditCatSettings,
	auditActionAutomationRuleUpdate:   auditCatSettings,
	auditActionAutomationRuleDelete:   auditCatSettings,
	auditActionAutomationRuleLive:     auditCatSettings,
	auditActionAutomationRuleDryRun:   auditCatSettings,
	auditActionAutomationBreakerReset: auditCatSettings,
	auditActionScheduleCreate:         auditCatSettings,
	auditActionScheduleUpdate:         auditCatSettings,
	auditActionScheduleDelete:         auditCatSettings,
	auditActionScheduleRunNow:         auditCatSettings,
	auditActionMaintenanceCreate:      auditCatSettings,
	auditActionMaintenanceUpdate:      auditCatSettings,
	auditActionMaintenanceDelete:      auditCatSettings,

	// Alerts
	auditActionCreateAlertRule:      auditCatAlerts,
	auditActionUpdateAlertRule:      auditCatAlerts,
	auditActionDeleteAlertRule:      auditCatAlerts,
	auditActionToggleAlertRule:      auditCatAlerts,
	auditActionBulkUpdateChannels:   auditCatAlerts,
	auditActionWipeAlertHistory:     auditCatAlerts,
	auditActionCreateAlertSilence:   auditCatAlerts,
	auditActionDeleteAlertSilence:   auditCatAlerts,
	auditActionAckAlertIncident:     auditCatAlerts,
	auditActionResolveAlertIncident: auditCatAlerts,
	auditActionUpdateAlertChannel:   auditCatAlerts,
	auditActionClearAlertChannel:    auditCatAlerts,
	auditActionTestAlertChannel:     auditCatAlerts,

	// Shell
	auditActionShellOpen:          auditCatShell,
	auditActionShellClose:         auditCatShell,
	auditActionShellTerminate:     auditCatShell,
	auditActionShellRecordingView: auditCatShell,
	auditActionExec:               auditCatShell,

	// Files
	auditActionFileList:     auditCatFiles,
	auditActionFileRead:     auditCatFiles,
	auditActionFileWrite:    auditCatFiles,
	auditActionFileDownload: auditCatFiles,
	auditActionFileUpload:   auditCatFiles,

	// Backup
	auditActionBackupBeforeChange:  auditCatBackup,
	auditActionBackupRun:           auditCatBackup,
	auditActionBackupVerify:        auditCatBackup,
	auditActionBackupRestoreStage:  auditCatBackup,
	auditActionBackupRestoreDryRun: auditCatBackup,
	auditActionBackupRestoreCancel: auditCatBackup,

	// System
	auditActionSystemPrune:          auditCatSystem,
	auditActionAuditExport:          auditCatSystem,
	auditActionAuditPruneCheckpoint: auditCatSystem,

	// Safety Recycle Bin
	"RESTORE": auditCatContainer,
	"PURGE":   auditCatSystem,

	// Policy, Approvals & Break-Glass
	"POLICY_CONFIG_UPDATE":    auditCatSettings,
	"POLICY_RULE_CREATE":      auditCatSettings,
	"POLICY_RULE_UPDATE":      auditCatSettings,
	"POLICY_RULE_DELETE":      auditCatSettings,
	"POLICY_OVERRIDE_UPDATE":  auditCatSettings,
	"POLICY_OVERRIDE_DELETE":  auditCatSettings,
	"POLICY_QUOTA_UPDATE":     auditCatSettings,
	"POLICY_DENY":             auditCatAccess,
	"POLICY_WARN":             auditCatAccess,
	"APPROVAL_REQUESTED":      auditCatAccess,
	"APPROVAL_SELF_DENIED":    auditCatAccess,
	"APPROVAL_CONSUMED":       auditCatAccess,
	"APPROVAL_EXPIRED":        auditCatAccess,
	"BREAK_GLASS_REQUESTED":   auditCatAccess,
	"BREAK_GLASS_GRANTED":     auditCatAccess,
	"BREAK_GLASS_DENIED":      auditCatAccess,
	"BREAK_GLASS_SELF_DENIED": auditCatAccess,
	"BREAK_GLASS_REVOKED":     auditCatAccess,
	"BREAK_GLASS_EXPIRED":     auditCatAccess,
	"BREAK_GLASS_USED":        auditCatAccess,

	// Updates v2
	"UPDATE_POLICY_CREATE":    auditCatSettings,
	"UPDATE_POLICY_UPDATE":    auditCatSettings,
	"UPDATE_POLICY_DELETE":    auditCatSettings,
	"UPDATE_APPROVAL_REQUEST": auditCatContainer,
	"UPDATE_APPROVE":          auditCatContainer,
	"UPDATE_DENY":             auditCatContainer,

	// Wave 2 (GitOps2, Metrics, Logs)
	"GITOPS_AUTO_HEAL":         auditCatGitOps,
	"GITOPS_DEPLOY_KEY_ROTATE": auditCatGitOps,
	"GITOPS_APPROVE":           auditCatGitOps,
	"GITOPS_ROLLBACK":          auditCatGitOps,
	"GITOPS_PIN":               auditCatGitOps,
	"GITOPS_UNPIN":             auditCatGitOps,
	"GITOPS_WEBHOOK_ROTATE":    auditCatGitOps,
	"METRICS_CHECK_CREATE":     auditCatSettings,
	"METRICS_CHECK_UPDATE":     auditCatSettings,
	"METRICS_CHECK_DELETE":     auditCatSettings,
	"LOG_VIEW_CREATE":          auditCatSettings,
	"LOG_VIEW_UPDATE":          auditCatSettings,
	"LOG_VIEW_DELETE":          auditCatSettings,

	// Wave 3 (Onboarding, Catalog, Topology, Reports, AgentOps)
	"SUPPORT_BUNDLE_EXPORT":      auditCatSystem,
	"UPGRADE_SNAPSHOT":           auditCatSystem,
	"SETUP_WIZARD_UPDATED":       auditCatSettings,
	"CATALOG_DEPLOY":             auditCatStack,
	"CATALOG_TEMPLATE_SAVE":      auditCatStack,
	"CATALOG_TEMPLATE_DELETE":    auditCatStack,
	"CATALOG_IMPORT":             auditCatStack,
	"STACK_CLONE":                auditCatStack,
	"DIAGNOSTICS_NETWORK":        auditCatSystem,
	"VOLUME_BROWSE":              auditCatFiles,
	"DEBUG_SIDECAR_START":        auditCatContainer,
	"DEBUG_SIDECAR_STOP":         auditCatContainer,
	"REPORT_SUBSCRIPTION_SAVE":   auditCatSettings,
	"REPORT_SUBSCRIPTION_DELETE": auditCatSettings,
	"REPORT_SEND":                auditCatSystem,
	"ONCALL_ROTATION_SAVE":       auditCatAlerts,
	"ONCALL_ROTATION_DELETE":     auditCatAlerts,
	"ONCALL_ACK":                 auditCatAlerts,
	"MSP_TENANT_SAVE":            auditCatSettings,
	"MSP_TENANT_DELETE":          auditCatSettings,
	"AI_ASSIST_RUN":              auditCatSystem,
	"EVENT_WEBHOOK_SAVE":         auditCatSettings,
	"EVENT_WEBHOOK_DELETE":       auditCatSettings,
}

// auditAllCategories lists the supported filter categories in display order.
var auditAllCategories = []string{
	auditCatAuth,
	auditCatAccess,
	auditCatContainer,
	auditCatStack,
	auditCatGitOps,
	auditCatSettings,
	auditCatAlerts,
	auditCatShell,
	auditCatFiles,
	auditCatBackup,
	auditCatSystem,
}

// auditCategoryForAction returns the canonical category for an action and
// optional resource prefix (e.g. "Stack:" or "GitOps:" disambiguates shared verbs).
func auditCategoryForAction(action, resource string) string {
	switch {
	case strings.HasPrefix(resource, "GitOps:"):
		return auditCatGitOps
	case strings.HasPrefix(resource, "Stack:"):
		return auditCatStack
	case strings.HasPrefix(resource, "Registry:"):
		return auditCatSettings
	}
	if cat, ok := auditEventCatalogue[action]; ok {
		return cat
	}
	if strings.HasPrefix(action, "OP:") {
		opID := strings.TrimPrefix(action, "OP:")
		switch {
		case strings.HasPrefix(opID, "container."):
			return auditCatContainer
		case strings.HasPrefix(opID, "stack."):
			return auditCatStack
		case strings.HasPrefix(opID, "backup."):
			return auditCatBackup
		case strings.HasPrefix(opID, "gitops."):
			return auditCatGitOps
		case strings.HasPrefix(opID, "system."):
			return auditCatSystem
		default:
			return auditCatSystem
		}
	}
	if strings.HasPrefix(action, "SPOKE_") {
		sub := strings.TrimPrefix(action, "SPOKE_")
		switch {
		case strings.HasPrefix(sub, "COMPOSE_"):
			return auditCatStack
		case sub == "EXEC":
			return auditCatShell
		default:
			return auditCatContainer
		}
	}
	return auditCatSystem
}

// auditIsCatalogued reports whether an action string is recognized by the
// catalogue (either directly or via a known dynamic prefix).
func auditIsCatalogued(action string) bool {
	if _, ok := auditEventCatalogue[action]; ok {
		return true
	}
	return strings.HasPrefix(action, "OP:") || strings.HasPrefix(action, "SPOKE_")
}
