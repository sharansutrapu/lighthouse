package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
	"gorm.io/gorm/clause"
)

func init() {
	RegisterFeatureRoutes(registerPolicyRoutes)
	RegisterFeatureMCP(registerPolicyMCP)
}

func registerPolicyRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/policy/config", handleGETPolicyConfig())
	r.PUT("/policy/config", handlePUTPolicyConfig())
	r.GET("/policy/rules", handleGETPolicyRules())
	r.POST("/policy/rules", handlePOSTPolicyRule())
	r.PUT("/policy/rules/:id", handlePUTPolicyRule())
	r.DELETE("/policy/rules/:id", handleDELETEPolicyRule())
	r.GET("/policy/overrides", handleGETPolicyOverrides())
	r.PUT("/policy/overrides", handlePUTPolicyOverride())
	r.DELETE("/policy/overrides/:id", handleDELETEPolicyOverride())
	r.GET("/policy/quotas", handleGETPolicyQuotas(cli))
	r.PUT("/policy/quotas/:teamId", handlePUTPolicyQuota())
	r.POST("/policy/simulate", handlePOSTPolicySimulate(cli))

	r.GET("/approvals", handleGETApprovals())
	r.POST("/approvals/request", handlePOSTApprovalRequest())
	r.POST("/approvals/:id/approve", handlePOSTApprovalDecide(true))
	r.POST("/approvals/:id/deny", handlePOSTApprovalDecide(false))

	r.GET("/break-glass", handleGETBreakGlass())
	r.POST("/break-glass/request", handlePOSTBreakGlassRequest())
	r.POST("/break-glass/:id/grant", handlePOSTBreakGlassGrant())
	r.POST("/break-glass/:id/deny", handlePOSTBreakGlassDeny())
	r.POST("/break-glass/:id/revoke", handlePOSTBreakGlassRevoke())
}

// ─── enforcement helpers for REST / MCP callers ──────────────────────────────

// policyEnforceContainerCreate evaluates policy and team quotas for a REST or
// MCP container create request. Returns (evalResult, approvalIDCreated, status, errMsg).
func policyEnforceContainerCreate(ctx context.Context, cli *client.Client, claims *UserClaims, req ContainerCreateRequest) (PolicyEvalResult, uint, int, string) {
	w := policyWorkloadFromCreateRequest(req)
	res := policyEvaluateWorkloads(claims, []PolicyWorkload{w})
	q := policyCheckQuota(ctx, cli, claims, []PolicyWorkload{w}, "")
	policyMergeQuota(&res, q)

	if len(res.Violations) > 0 {
		policyAuditOutcome(claims, "Container:"+req.Name, res)
		return res, 0, http.StatusForbidden, policyFormatBlockError(res)
	}

	if res.ApprovalRequired {
		hash := policyCreateRequestHash(req)
		if req.ApprovalID > 0 {
			if _, err := policyVerifyAndConsumeApproval(req.ApprovalID, claims.ID, claims.Username, hash); err != nil {
				return res, 0, http.StatusConflict, "Approval invalid: " + err.Error()
			}
			res.ApprovalRequired = false
			res.ApprovalTriggers = nil
			res.Allowed = true
			if len(res.Warnings) > 0 {
				res.Decision = policyEffectWarn
			} else {
				res.Decision = "allow"
			}
		} else {
			clean := req
			clean.Env = policyEnvKeysFromList(req.Env) // never persist env values in ApprovalRequest
			pJSON, _ := json.Marshal(clean)
			app, _, err := policyCreateApprovalRequest(
				claims, "container_create", "container.create", "Container:"+req.Name,
				string(pJSON), hash, w.OwnerTeamID,
				"Policy requires approval to create container "+req.Name, res.ApprovalTriggers,
			)
			var appID uint
			if err == nil && app != nil {
				appID = app.ID
			}
			policyAuditOutcome(claims, "Container:"+req.Name, res)
			return res, appID, http.StatusConflict, policyFormatBlockError(res)
		}
	}

	policyAuditOutcome(claims, "Container:"+req.Name, res)
	return res, 0, http.StatusOK, ""
}

// policyEnforceStackCompose evaluates compose content for stack create/update/deploy.
func policyEnforceStackCompose(ctx context.Context, cli *client.Client, claims *UserClaims, stackName, composeYAML, envContent string, action string, isDeploy bool, approvalID uint) (PolicyEvalResult, uint, int, string) {
	workloads, err := policyWorkloadsFromCompose(stackName, composeYAML, envContent)
	if err != nil {
		// A deploy must never skip policy because the file could not be
		// evaluated: the deploy tool may still accept what this parser refuses.
		// Drafts (create/update) are let through so syntax validation reports
		// the problem without blocking saves.
		if isDeploy && !errors.Is(err, errEmptyCompose) {
			return PolicyEvalResult{Decision: policyEffectDeny}, 0, http.StatusUnprocessableEntity, "Policy could not evaluate the compose file: " + err.Error()
		}
		return PolicyEvalResult{Allowed: true, Decision: "allow"}, 0, http.StatusOK, ""
	}
	for i := range workloads {
		workloads[i].Action = action
	}
	res := policyEvaluateWorkloads(claims, workloads)
	if isDeploy {
		q := policyCheckQuota(ctx, cli, claims, workloads, stackName)
		policyMergeQuota(&res, q)
	}

	resource := "Stack:" + stackName
	if len(res.Violations) > 0 {
		policyAuditOutcome(claims, resource, res)
		return res, 0, http.StatusForbidden, policyFormatBlockError(res)
	}

	if res.ApprovalRequired && isDeploy {
		var teamID uint
		for _, w := range workloads {
			if w.OwnerTeamID > 0 {
				teamID = w.OwnerTeamID
				break
			}
		}
		hash := policyStackParamsHash("stack.deploy", stackName, composeYAML, envContent)
		if approvalID > 0 {
			if _, err := policyVerifyAndConsumeApproval(approvalID, claims.ID, claims.Username, hash); err != nil {
				return res, 0, http.StatusConflict, "Approval invalid: " + err.Error()
			}
			res.ApprovalRequired = false
			res.ApprovalTriggers = nil
			res.Allowed = true
			if len(res.Warnings) > 0 {
				res.Decision = policyEffectWarn
			} else {
				res.Decision = "allow"
			}
		} else {
			pJSON, _ := json.Marshal(map[string]string{"stack": stackName})
			app, _, appErr := policyCreateApprovalRequest(
				claims, "stack_deploy", "stack.deploy", resource,
				string(pJSON), hash, teamID,
				"Policy requires approval to deploy stack "+stackName, res.ApprovalTriggers,
			)
			var appID uint
			if appErr == nil && app != nil {
				appID = app.ID
			}
			policyAuditOutcome(claims, resource, res)
			return res, appID, http.StatusConflict, policyFormatBlockError(res)
		}
	}

	policyAuditOutcome(claims, resource, res)
	return res, 0, http.StatusOK, ""
}

// policyEnforceStackDelete checks delete-action policy rules (e.g. prod approval).
func policyEnforceStackDelete(claims *UserClaims, stack db.Stack, approvalID uint) (PolicyEvalResult, uint, int, string) {
	own := ResolveOwnership(kindStack, stack.Name, "", nil)
	w := PolicyWorkload{
		Kind:        "compose_service",
		Action:      policyActionDelete,
		Name:        stack.Name,
		StackName:   stack.Name,
		Environment: own.Environment,
		OwnerTeam:   own.OwnerTeam,
		OwnerTeamID: own.OwnerTeamID,
	}
	if w.Environment == "" && strings.TrimSpace(stack.ComposeContent) != "" {
		if workloads, err := policyWorkloadsFromCompose(stack.Name, stack.ComposeContent, stack.EnvContent); err == nil {
			for _, cw := range workloads {
				if cw.Environment == "prod" {
					w.Environment = "prod"
					break
				}
			}
		}
	}
	res := policyEvaluateWorkloads(claims, []PolicyWorkload{w})
	resource := "Stack:" + stack.Name
	if len(res.Violations) > 0 {
		policyAuditOutcome(claims, resource, res)
		return res, 0, http.StatusForbidden, policyFormatBlockError(res)
	}
	if res.ApprovalRequired {
		params := map[string]string{"stack": stack.Name}
		hash := policyGenericParamsHash("stack.down", stack.Name, params)
		if approvalID > 0 {
			if _, err := policyVerifyAndConsumeApproval(approvalID, claims.ID, claims.Username, hash); err != nil {
				return res, 0, http.StatusConflict, "Approval invalid: " + err.Error()
			}
			res.ApprovalRequired = false
			res.ApprovalTriggers = nil
			res.Allowed = true
			res.Decision = "allow"
		} else {
			pJSON, _ := json.Marshal(params)
			app, _, err := policyCreateApprovalRequest(
				claims, "stack_down", "stack.down", resource,
				string(pJSON), hash, w.OwnerTeamID,
				"Policy requires approval to take down production stack "+stack.Name, res.ApprovalTriggers,
			)
			var appID uint
			if err == nil && app != nil {
				appID = app.ID
			}
			policyAuditOutcome(claims, resource, res)
			return res, appID, http.StatusConflict, policyFormatBlockError(res)
		}
	}
	return res, 0, http.StatusOK, ""
}

func policyFormatBlockError(res PolicyEvalResult) string {
	var parts []string
	for _, v := range res.Violations {
		s := v.Message
		if v.Workload != "" {
			s = fmt.Sprintf("[%s] %s", v.Workload, s)
		}
		if v.Remediation != "" {
			s += " (" + v.Remediation + ")"
		}
		parts = append(parts, s)
	}
	for _, v := range res.ApprovalTriggers {
		s := v.Message
		if v.Workload != "" {
			s = fmt.Sprintf("[%s] %s", v.Workload, s)
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return "Blocked by policy"
	}
	if len(parts) > 4 {
		parts = append(parts[:4], fmt.Sprintf("and %d more", len(parts)-4))
	}
	return "Policy blocked: " + strings.Join(parts, "; ")
}

// ─── config & allow-lists ────────────────────────────────────────────────────

type policyConfigView struct {
	Profile           string   `json:"profile"`
	AdminExempt       bool     `json:"admin_exempt"`
	TeamApprovers     bool     `json:"team_approvers"`
	HostBindAllowlist []string `json:"host_bind_allowlist"`
	RegistryAllowlist []string `json:"registry_allowlist"`
}

func currentPolicyConfigView() policyConfigView {
	profile := policyActiveProfile()
	al := policyCurrentAllowlists()
	if al.HostBinds == nil {
		al.HostBinds = []string{}
	}
	if al.Registries == nil {
		al.Registries = []string{}
	}
	return policyConfigView{
		Profile:           profile,
		AdminExempt:       policyIsAdminExemptForProfile(profile),
		TeamApprovers:     policyTeamApproversEnabled(),
		HostBindAllowlist: al.HostBinds,
		RegistryAllowlist: al.Registries,
	}
}

func handleGETPolicyConfig() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveCaller(c); !ok {
			return nil
		}
		return c.JSON(http.StatusOK, currentPolicyConfigView())
	}
}

func policyCleanStringList(in []string, maxItems int) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" || len(v) > 512 || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func handlePUTPolicyConfig() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var in struct {
			Profile       *string
			AdminExempt   *bool
			TeamApprovers *bool
		}
		c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, policyMaxBodyBytes)
		var rawMap map[string]json.RawMessage
		if err := json.NewDecoder(c.Request().Body).Decode(&rawMap); err != nil {
			return jsonError(c, http.StatusBadRequest, "Invalid request body")
		}
		for k := range rawMap {
			switch k {
			case "profile", "admin_exempt", "team_approvers", "host_bind_allowlist", "registry_allowlist":
			default:
				return jsonError(c, http.StatusBadRequest, "Unknown setting field: "+k)
			}
		}
		if raw, has := rawMap["profile"]; has {
			var p string
			if err := json.Unmarshal(raw, &p); err != nil {
				return jsonError(c, http.StatusBadRequest, "profile must be a string")
			}
			p = strings.ToLower(strings.TrimSpace(p))
			if p != policyProfileSafe && p != policyProfileBalanced && p != policyProfileOpen {
				return jsonError(c, http.StatusBadRequest, "profile must be safe, balanced, or open")
			}
			in.Profile = &p
		}
		if raw, has := rawMap["admin_exempt"]; has {
			var b bool
			if err := json.Unmarshal(raw, &b); err != nil {
				return jsonError(c, http.StatusBadRequest, "admin_exempt must be a boolean")
			}
			in.AdminExempt = &b
		}
		if raw, has := rawMap["team_approvers"]; has {
			var b bool
			if err := json.Unmarshal(raw, &b); err != nil {
				return jsonError(c, http.StatusBadRequest, "team_approvers must be a boolean")
			}
			in.TeamApprovers = &b
		}
		if raw, has := rawMap["host_bind_allowlist"]; has {
			var list []string
			if err := json.Unmarshal(raw, &list); err != nil {
				return jsonError(c, http.StatusBadRequest, "host_bind_allowlist must be a list of strings")
			}
			if err := SetFeatureSettingJSON(policySettingHostBindAllowlist, policyCleanStringList(list, 100)); err != nil {
				return jsonError(c, http.StatusInternalServerError, "Failed saving host bind allow-list")
			}
		}
		if raw, has := rawMap["registry_allowlist"]; has {
			var list []string
			if err := json.Unmarshal(raw, &list); err != nil {
				return jsonError(c, http.StatusBadRequest, "registry_allowlist must be a list of strings")
			}
			if err := SetFeatureSettingJSON(policySettingRegistryAllowlist, policyCleanStringList(list, 100)); err != nil {
				return jsonError(c, http.StatusInternalServerError, "Failed saving registry allow-list")
			}
		}
		if in.Profile != nil {
			if err := SetFeatureSetting(policySettingProfile, *in.Profile); err != nil {
				return jsonError(c, http.StatusInternalServerError, "Failed saving profile")
			}
			// If profile changed and admin_exempt was not explicitly included, reset to profile default.
			if in.AdminExempt == nil {
				_ = DeleteFeatureSetting(policySettingAdminExempt)
			}
		}
		if in.AdminExempt != nil {
			if err := SetFeatureSetting(policySettingAdminExempt, strconv.FormatBool(*in.AdminExempt)); err != nil {
				return jsonError(c, http.StatusInternalServerError, "Failed saving admin_exempt")
			}
		}
		if in.TeamApprovers != nil {
			if err := SetFeatureSetting(policySettingTeamApprovers, strconv.FormatBool(*in.TeamApprovers)); err != nil {
				return jsonError(c, http.StatusInternalServerError, "Failed saving team_approvers")
			}
		}

		cfg := currentPolicyConfigView()
		logAudit(claims.ID, claims.Username, "POLICY_CONFIG_UPDATE", "Policy:config", "Success",
			fmt.Sprintf("profile=%s admin_exempt=%t team_approvers=%t", cfg.Profile, cfg.AdminExempt, cfg.TeamApprovers))
		return c.JSON(http.StatusOK, cfg)
	}
}

// ─── rules CRUD ──────────────────────────────────────────────────────────────

func handleGETPolicyRules() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveCaller(c); !ok {
			return nil
		}
		return c.JSON(http.StatusOK, policyLoadBaseRules(policyActiveProfile()))
	}
}

func handlePOSTPolicyRule() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var r PolicyRule
		if !decodeStrictJSON(c, &r, policyMaxBodyBytes) {
			return nil
		}
		r.ID = strings.TrimSpace(r.ID)
		r.BuiltIn = false
		if err := policyValidateRule(r); err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		for _, bi := range policyBuiltInCatalog() {
			if bi.Rule.ID == r.ID {
				return jsonError(c, http.StatusConflict, "Rule ID collides with built-in rule")
			}
		}
		var count int64
		db.GormDB.Model(&PolicyRuleRecord{}).Count(&count)
		if count >= policyMaxRules {
			return jsonError(c, http.StatusBadRequest, "Maximum rule limit reached")
		}

		appliesJSON, _ := json.Marshal(r.AppliesTo)
		whenJSON, _ := json.Marshal(r.When)
		rec := PolicyRuleRecord{
			RuleID:        r.ID,
			Title:         r.Title,
			Description:   r.Description,
			BuiltIn:       false,
			Enabled:       r.Enabled,
			Effect:        r.Effect,
			AppliesToJSON: string(appliesJSON),
			WhenJSON:      string(whenJSON),
			Message:       r.Message,
			Remediation:   r.Remediation,
		}
		if err := db.GormDB.Create(&rec).Error; err != nil {
			return jsonError(c, http.StatusConflict, "A rule with that ID already exists")
		}
		logAudit(claims.ID, claims.Username, "POLICY_RULE_CREATE", "PolicyRule:"+r.ID, "Success", fmt.Sprintf("effect=%s enabled=%t", r.Effect, r.Enabled))
		return c.JSON(http.StatusCreated, r)
	}
}

func handlePUTPolicyRule() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		ruleID := strings.TrimSpace(c.Param("id"))
		if ruleID == "" || len(ruleID) > 80 {
			return jsonError(c, http.StatusBadRequest, "Invalid rule ID")
		}
		var r PolicyRule
		if !decodeStrictJSON(c, &r, policyMaxBodyBytes) {
			return nil
		}
		r.ID = ruleID

		isBuiltIn := false
		var builtInRule PolicyRule
		for _, bi := range policyBuiltInCatalog() {
			if bi.Rule.ID == ruleID {
				isBuiltIn = true
				builtInRule = bi.Rule
				break
			}
		}

		if isBuiltIn {
			if r.Effect == "" {
				r.Effect = policyEffectDeny
			}
			switch r.Effect {
			case policyEffectDeny, policyEffectWarn, policyEffectRequireApproval:
			default:
				return jsonError(c, http.StatusBadRequest, "Invalid effect")
			}
			if r.Message == "" {
				r.Message = builtInRule.Message
			}
			if r.Remediation == "" {
				r.Remediation = builtInRule.Remediation
			}
			rec := PolicyRuleRecord{
				RuleID:      ruleID,
				Title:       builtInRule.Title,
				Description: builtInRule.Description,
				BuiltIn:     true,
				Enabled:     r.Enabled,
				Effect:      r.Effect,
				Message:     r.Message,
				Remediation: r.Remediation,
			}
			if err := db.GormDB.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "rule_id"}},
				DoUpdates: clause.AssignmentColumns([]string{"enabled", "effect", "message", "remediation", "updated_at"}),
			}).Create(&rec).Error; err != nil {
				return jsonError(c, http.StatusInternalServerError, "Failed updating rule")
			}
			logAudit(claims.ID, claims.Username, "POLICY_RULE_UPDATE", "PolicyRule:"+ruleID, "Success", fmt.Sprintf("built-in enabled=%t effect=%s", r.Enabled, r.Effect))
			return c.JSON(http.StatusOK, rec)
		}

		var existing PolicyRuleRecord
		if err := db.GormDB.Where("rule_id = ?", ruleID).First(&existing).Error; err != nil {
			return jsonError(c, http.StatusNotFound, "Policy rule not found")
		}
		if err := policyValidateRule(r); err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		appliesJSON, _ := json.Marshal(r.AppliesTo)
		whenJSON, _ := json.Marshal(r.When)
		if err := db.GormDB.Model(&existing).Updates(map[string]interface{}{
			"title":           r.Title,
			"description":     r.Description,
			"enabled":         r.Enabled,
			"effect":          r.Effect,
			"applies_to_json": string(appliesJSON),
			"when_json":       string(whenJSON),
			"message":         r.Message,
			"remediation":     r.Remediation,
		}).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed updating rule")
		}
		logAudit(claims.ID, claims.Username, "POLICY_RULE_UPDATE", "PolicyRule:"+ruleID, "Success", fmt.Sprintf("enabled=%t effect=%s", r.Enabled, r.Effect))
		return c.JSON(http.StatusOK, r)
	}
}

func handleDELETEPolicyRule() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		ruleID := strings.TrimSpace(c.Param("id"))
		for _, bi := range policyBuiltInCatalog() {
			if bi.Rule.ID == ruleID {
				return jsonError(c, http.StatusBadRequest, "Built-in rules cannot be deleted; disable them instead")
			}
		}
		res := db.GormDB.Where("rule_id = ?", ruleID).Delete(&PolicyRuleRecord{})
		if res.Error != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed deleting rule")
		}
		if res.RowsAffected == 0 {
			return jsonError(c, http.StatusNotFound, "Policy rule not found")
		}
		_ = db.GormDB.Where("rule_id = ?", ruleID).Delete(&PolicyOverride{}).Error
		logAudit(claims.ID, claims.Username, "POLICY_RULE_DELETE", "PolicyRule:"+ruleID, "Success", "Deleted custom policy rule")
		return c.JSON(http.StatusOK, map[string]string{"message": "Policy rule deleted"})
	}
}

// ─── overrides ───────────────────────────────────────────────────────────────

// policyRuleExists reports whether id names a built-in or stored custom rule.
func policyRuleExists(id string) bool {
	for _, bi := range policyBuiltInCatalog() {
		if bi.Rule.ID == id {
			return true
		}
	}
	var n int64
	return db.GormDB.Model(&PolicyRuleRecord{}).Where("rule_id = ?", id).Count(&n).Error == nil && n > 0
}

func handleGETPolicyOverrides() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return nil
		}
		return c.JSON(http.StatusOK, policyLoadOverrides())
	}
}

func handlePUTPolicyOverride() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var in struct {
			ScopeType  string `json:"scope_type"`
			ScopeValue string `json:"scope_value"`
			RuleID     string `json:"rule_id"`
			Enabled    *bool  `json:"enabled"`
			Effect     string `json:"effect"`
		}
		if !decodeStrictJSON(c, &in, 32<<10) {
			return nil
		}
		in.ScopeType = strings.ToLower(strings.TrimSpace(in.ScopeType))
		in.ScopeValue = strings.TrimSpace(in.ScopeValue)
		in.RuleID = strings.TrimSpace(in.RuleID)
		in.Effect = strings.ToLower(strings.TrimSpace(in.Effect))

		switch in.ScopeType {
		case "team", "project", "env", "project_env":
		default:
			return jsonError(c, http.StatusBadRequest, "scope_type must be team, project, env, or project_env")
		}
		if in.ScopeValue == "" || len(in.ScopeValue) > 128 {
			return jsonError(c, http.StatusBadRequest, "scope_value is required")
		}
		if in.RuleID == "" || len(in.RuleID) > 80 {
			return jsonError(c, http.StatusBadRequest, "rule_id is required")
		}
		if in.Effect != "" && in.Effect != policyEffectDeny && in.Effect != policyEffectWarn && in.Effect != policyEffectRequireApproval {
			return jsonError(c, http.StatusBadRequest, "effect must be empty, deny, warn, or require_approval")
		}
		if in.ScopeType == "env" {
			in.ScopeValue = NormalizeEnvironment(in.ScopeValue)
		}
		if !policyRuleExists(in.RuleID) {
			return jsonError(c, http.StatusBadRequest, "rule_id does not match a policy rule")
		}

		ov := PolicyOverride{
			ScopeType:  in.ScopeType,
			ScopeValue: in.ScopeValue,
			RuleID:     in.RuleID,
			Enabled:    in.Enabled,
			Effect:     in.Effect,
		}
		if err := db.GormDB.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "scope_type"}, {Name: "scope_value"}, {Name: "rule_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"enabled", "effect", "updated_at"}),
		}).Create(&ov).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed saving policy override")
		}
		// GORM Create skips false/nil updates on insert only if default; ensure explicit update when Enabled != nil.
		if in.Enabled != nil {
			_ = db.GormDB.Model(&PolicyOverride{}).
				Where("scope_type = ? AND scope_value = ? AND rule_id = ?", ov.ScopeType, ov.ScopeValue, ov.RuleID).
				Updates(map[string]interface{}{"enabled": *in.Enabled, "effect": ov.Effect}).Error
		}
		_ = db.GormDB.Where("scope_type = ? AND scope_value = ? AND rule_id = ?", ov.ScopeType, ov.ScopeValue, ov.RuleID).First(&ov).Error
		logAudit(claims.ID, claims.Username, "POLICY_OVERRIDE_UPDATE", fmt.Sprintf("PolicyOverride:%s:%s:%s", ov.ScopeType, ov.ScopeValue, ov.RuleID), "Success", "Updated policy override")
		return c.JSON(http.StatusOK, ov)
	}
}

func handleDELETEPolicyOverride() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return jsonError(c, http.StatusNotFound, "Override not found")
		}
		res := db.GormDB.Delete(&PolicyOverride{}, id)
		if res.Error != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed deleting override")
		}
		if res.RowsAffected == 0 {
			return jsonError(c, http.StatusNotFound, "Override not found")
		}
		logAudit(claims.ID, claims.Username, "POLICY_OVERRIDE_DELETE", fmt.Sprintf("PolicyOverride:%d", id), "Success", "Deleted policy override")
		return c.JSON(http.StatusOK, map[string]string{"message": "Override deleted"})
	}
}

// ─── quotas ──────────────────────────────────────────────────────────────────

func handleGETPolicyQuotas(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		var teams []db.Team
		if claims.IsAdmin {
			_ = db.GormDB.Order("name").Find(&teams).Error
		} else {
			tid, _ := policyCallerTeam(claims)
			if tid == 0 {
				return c.JSON(http.StatusOK, []PolicyQuotaUsage{})
			}
			_ = db.GormDB.Where("id = ?", tid).Find(&teams).Error
		}

		var quotas []PolicyTeamQuota
		_ = db.GormDB.Find(&quotas).Error
		byTeam := map[uint]PolicyTeamQuota{}
		for _, q := range quotas {
			byTeam[q.TeamID] = q
		}

		ctx := c.Request().Context()
		out := make([]PolicyQuotaUsage, 0, len(teams))
		for _, t := range teams {
			q := byTeam[t.ID]
			out = append(out, policyComputeTeamUsage(ctx, cli, t, q, ""))
		}
		return c.JSON(http.StatusOK, out)
	}
}

func handlePUTPolicyQuota() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		teamID, ok := parseUintParam(c.Param("teamId"))
		if !ok {
			return jsonError(c, http.StatusNotFound, "Team not found")
		}
		var team db.Team
		if err := db.GormDB.First(&team, teamID).Error; err != nil {
			return jsonError(c, http.StatusNotFound, "Team not found")
		}
		var in struct {
			MaxContainers int     `json:"max_containers"`
			MaxMemoryMB   int64   `json:"max_memory_mb"`
			MaxCPUCores   float64 `json:"max_cpu_cores"`
			MaxVolumes    int     `json:"max_volumes"`
		}
		if !decodeStrictJSON(c, &in, 16<<10) {
			return nil
		}
		if in.MaxContainers < 0 || in.MaxMemoryMB < 0 || in.MaxCPUCores < 0 || in.MaxVolumes < 0 {
			return jsonError(c, http.StatusBadRequest, "Quota limits cannot be negative")
		}
		q := PolicyTeamQuota{
			TeamID:        teamID,
			MaxContainers: in.MaxContainers,
			MaxMemoryMB:   in.MaxMemoryMB,
			MaxCPUCores:   in.MaxCPUCores,
			MaxVolumes:    in.MaxVolumes,
		}
		if err := db.GormDB.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "team_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"max_containers", "max_memory_mb", "max_cpu_cores", "max_volumes", "updated_at"}),
		}).Create(&q).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed saving quota")
		}
		logAudit(claims.ID, claims.Username, "POLICY_QUOTA_UPDATE", "Team:"+team.Name, "Success",
			fmt.Sprintf("containers=%d mem_mb=%d cpu=%.2f volumes=%d", q.MaxContainers, q.MaxMemoryMB, q.MaxCPUCores, q.MaxVolumes))
		return c.JSON(http.StatusOK, q)
	}
}

// ─── simulation ──────────────────────────────────────────────────────────────

type policySimulateInput struct {
	ComposeContent string                  `json:"compose_content"`
	EnvContent     string                  `json:"env_content"`
	StackName      string                  `json:"stack_name"`
	ContainerSpec  *ContainerSpec          `json:"container_spec"`
	CreateRequest  *ContainerCreateRequest `json:"create_request"`
	Action         string                  `json:"action"`
	Project        string                  `json:"project"`
	Environment    string                  `json:"environment"`
}

func policyRunSimulation(ctx context.Context, cli *client.Client, claims *UserClaims, in policySimulateInput) (PolicyEvalResult, error) {
	var workloads []PolicyWorkload
	excludeProj := ""

	switch {
	case strings.TrimSpace(in.ComposeContent) != "":
		var err error
		workloads, err = policyWorkloadsFromCompose(strings.TrimSpace(in.StackName), in.ComposeContent, in.EnvContent)
		if err != nil {
			return PolicyEvalResult{}, err
		}
		excludeProj = strings.TrimSpace(in.StackName)
	case in.ContainerSpec != nil:
		action := strings.TrimSpace(in.Action)
		if action == "" {
			action = policyActionUpdate
		}
		w := policyWorkloadFromContainerSpec(*in.ContainerSpec, action)
		workloads = []PolicyWorkload{w}
	case in.CreateRequest != nil:
		w := policyWorkloadFromCreateRequest(*in.CreateRequest)
		workloads = []PolicyWorkload{w}
	default:
		return PolicyEvalResult{}, errors.New("compose_content, container_spec, or create_request is required")
	}

	for i := range workloads {
		if in.Action != "" && policyAllowedActions[in.Action] {
			workloads[i].Action = in.Action
		}
		if in.Project != "" && workloads[i].Project == "" {
			workloads[i].Project = in.Project
		}
		if in.Environment != "" && workloads[i].Environment == "" {
			workloads[i].Environment = NormalizeEnvironment(in.Environment)
		}
	}

	res := policyEvaluateWorkloads(claims, workloads)
	q := policyCheckQuota(ctx, cli, claims, workloads, excludeProj)
	policyMergeQuota(&res, q)
	return res, nil
}

func handlePOSTPolicySimulate(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !claims.IsAdmin && !claims.CanStart && !claims.CanCreateDeployments && !claims.CanEditDeployments {
			return jsonError(c, http.StatusForbidden, "Permission denied")
		}
		var in policySimulateInput
		if !decodeStrictJSON(c, &in, policyComposeBodyBytes) {
			return nil
		}
		res, err := policyRunSimulation(c.Request().Context(), cli, claims, in)
		if err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		return c.JSON(http.StatusOK, res)
	}
}

// ─── approvals API ───────────────────────────────────────────────────────────

func handleGETApprovals() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		policyExpireStale(time.Now())

		q := db.GormDB.Model(&ApprovalRequest{}).Order("id desc").Limit(200)
		if st := strings.TrimSpace(c.QueryParam("status")); st != "" {
			q = q.Where("status = ?", st)
		}
		if c.QueryParam("mine") == "true" {
			q = q.Where("requester_user_id = ?", claims.ID)
		} else if !claims.IsAdmin {
			if policyTeamApproversEnabled() {
				tid, _ := policyCallerTeam(claims)
				if tid > 0 {
					q = q.Where("requester_user_id = ? OR owner_team_id = ?", claims.ID, tid)
				} else {
					q = q.Where("requester_user_id = ?", claims.ID)
				}
			} else {
				q = q.Where("requester_user_id = ?", claims.ID)
			}
		}

		var rows []ApprovalRequest
		if err := q.Find(&rows).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to load approvals")
		}
		return c.JSON(http.StatusOK, rows)
	}
}

func handlePOSTApprovalRequest() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		var in struct {
			Kind           string                  `json:"kind"`
			OpID           string                  `json:"op_id"`
			Resource       string                  `json:"resource"`
			Params         map[string]string       `json:"params"`
			Reason         string                  `json:"reason"`
			CreateRequest  *ContainerCreateRequest `json:"create_request"`
			StackName      string                  `json:"stack_name"`
			ComposeContent string                  `json:"compose_content"`
			EnvContent     string                  `json:"env_content"`
		}
		if !decodeStrictJSON(c, &in, policyComposeBodyBytes) {
			return nil
		}
		in.Kind = strings.TrimSpace(in.Kind)
		in.OpID = strings.TrimSpace(in.OpID)
		in.Resource = strings.TrimSpace(in.Resource)
		if in.Kind == "" {
			in.Kind = "operation"
		}
		if in.Resource == "" {
			in.Resource = in.OpID
		}
		// create_request and stack payloads derive their own resource below.
		derivesResource := in.CreateRequest != nil || (in.StackName != "" && in.ComposeContent != "")
		if in.Resource == "" && !derivesResource {
			return jsonError(c, http.StatusBadRequest, "resource or op_id is required")
		}

		var hash, paramsJSON string
		switch {
		case in.CreateRequest != nil:
			in.Kind = "container_create"
			in.OpID = "container.create"
			in.Resource = "Container:" + in.CreateRequest.Name
			hash = policyCreateRequestHash(*in.CreateRequest)
			clean := *in.CreateRequest
			clean.Env = policyEnvKeysFromList(clean.Env)
			b, _ := json.Marshal(clean)
			paramsJSON = string(b)
		case in.StackName != "" && in.ComposeContent != "":
			in.Kind = "stack_deploy"
			in.OpID = "stack.deploy"
			in.Resource = "Stack:" + in.StackName
			hash = policyStackParamsHash("stack.deploy", in.StackName, in.ComposeContent, in.EnvContent)
			b, _ := json.Marshal(map[string]string{"stack": in.StackName})
			paramsJSON = string(b)
		default:
			hash = policyGenericParamsHash(in.OpID, in.Resource, in.Params)
			b, _ := json.Marshal(in.Params)
			paramsJSON = string(b)
		}

		teamID, _ := policyCallerTeam(claims)
		req, reused, err := policyCreateApprovalRequest(claims, in.Kind, in.OpID, in.Resource, paramsJSON, hash, teamID, in.Reason, nil)
		if err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed creating approval request")
		}
		status := http.StatusCreated
		if reused {
			status = http.StatusOK
		}
		return c.JSON(status, req)
	}
}

func handlePOSTApprovalDecide(approve bool) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return jsonError(c, http.StatusNotFound, "Approval request not found")
		}
		var in struct {
			Note string `json:"note"`
		}
		if c.Request().ContentLength != 0 {
			if !decodeStrictJSON(c, &in, 8<<10) {
				return nil
			}
		}
		req, code, err := policyDecideApproval(claims, id, approve, in.Note)
		if err != nil {
			return jsonError(c, code, err.Error())
		}
		return c.JSON(http.StatusOK, req)
	}
}

// ─── break-glass API ─────────────────────────────────────────────────────────

func handleGETBreakGlass() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		policyExpireStale(time.Now())
		q := db.GormDB.Model(&ElevationGrant{}).Order("id desc").Limit(200)
		if !claims.IsAdmin {
			q = q.Where("user_id = ?", claims.ID)
		}
		if st := strings.TrimSpace(c.QueryParam("status")); st != "" {
			q = q.Where("status = ?", st)
		}
		var grants []ElevationGrant
		if err := q.Find(&grants).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to load break-glass grants")
		}
		return c.JSON(http.StatusOK, grants)
	}
}

func handlePOSTBreakGlassRequest() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		var in struct {
			Scope           string `json:"scope"`
			Reason          string `json:"reason"`
			DurationMinutes int    `json:"duration_minutes"`
		}
		if !decodeStrictJSON(c, &in, 16<<10) {
			return nil
		}
		grant, err := policyRequestBreakGlass(claims, in.Scope, in.Reason, in.DurationMinutes)
		if err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		return c.JSON(http.StatusCreated, grant)
	}
}

func handlePOSTBreakGlassGrant() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return jsonError(c, http.StatusNotFound, "Break-glass request not found")
		}
		var in struct {
			DurationMinutes int `json:"duration_minutes"`
		}
		if c.Request().ContentLength != 0 {
			if !decodeStrictJSON(c, &in, 8<<10) {
				return nil
			}
		}
		grant, code, err := policyGrantBreakGlass(claims, id, in.DurationMinutes)
		if err != nil {
			return jsonError(c, code, err.Error())
		}
		return c.JSON(http.StatusOK, grant)
	}
}

func handlePOSTBreakGlassDeny() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return jsonError(c, http.StatusNotFound, "Break-glass request not found")
		}
		grant, code, err := policyDenyBreakGlass(claims, id)
		if err != nil {
			return jsonError(c, code, err.Error())
		}
		return c.JSON(http.StatusOK, grant)
	}
}

func handlePOSTBreakGlassRevoke() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return jsonError(c, http.StatusNotFound, "Break-glass grant not found")
		}
		grant, code, err := policyRevokeBreakGlass(claims, id)
		if err != nil {
			return jsonError(c, code, err.Error())
		}
		return c.JSON(http.StatusOK, grant)
	}
}

// ─── MCP tool ────────────────────────────────────────────────────────────────

func registerPolicyMCP(s *server.MCPServer, cli *client.Client) {
	s.AddTool(mcp.NewTool("policy_simulate",
		mcp.WithDescription("Simulate LightHouse policy guardrails and team quotas for a Compose file or container create specification as the calling user."),
		mcp.WithString("compose_content", mcp.Description("Docker Compose YAML content to simulate.")),
		mcp.WithString("env_content", mcp.Description("Optional .env content for variable interpolation.")),
		mcp.WithString("stack_name", mcp.Description("Optional stack name.")),
		mcp.WithString("container_name", mcp.Description("Container name (when simulating a single container create).")),
		mcp.WithString("image", mcp.Description("Container image (when simulating a single container create).")),
		mcp.WithString("network", mcp.Description("Container network mode (e.g. bridge, host).")),
		mcp.WithNumber("memory_mb", mcp.Description("Container memory limit in MB.")),
	), mcpPolicySimulateHandler(cli))
}

func mcpPolicySimulateHandler(cli *client.Client) server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		if !caller.IsAdmin && !caller.CanStart && !caller.CanCreateDeployments && !caller.CanEditDeployments {
			return mcpPermissionDenied("start or deployment permission required to simulate policy"), nil
		}
		compose := getMCPStringParam(request, "compose_content")
		envContent := getMCPStringParam(request, "env_content")
		stackName := getMCPStringParam(request, "stack_name")

		in := policySimulateInput{
			ComposeContent: compose,
			EnvContent:     envContent,
			StackName:      stackName,
		}
		if strings.TrimSpace(compose) == "" {
			img := getMCPStringParam(request, "image")
			name := getMCPStringParam(request, "container_name")
			if img == "" {
				return mcp.NewToolResultError("compose_content or image is required"), nil
			}
			in.CreateRequest = &ContainerCreateRequest{
				Name:     name,
				Image:    img,
				Network:  getMCPStringParam(request, "network"),
				MemoryMB: int64(getMCPIntParam(request, "memory_mb", 0)),
			}
		}

		res, err := policyRunSimulation(ctx, cli, caller, in)
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Policy simulation failed: %v", err)), nil
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}
