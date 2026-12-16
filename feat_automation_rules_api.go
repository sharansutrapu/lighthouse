package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

// REST and MCP surface of the automation rules.
//
//	GET    /api/automation/rules                      own rules (admins: all)
//	POST   /api/automation/rules                      create, always in dry-run; needs the right to run the operation
//	PUT    /api/automation/rules/:id                  replace; owner or admin
//	DELETE /api/automation/rules/:id                  owner or admin
//	POST   /api/automation/rules/:id/dry-run-toggle   switch between dry-run and live; owner or admin
//	POST   /api/automation/rules/:id/reset-breaker    close an open circuit breaker; owner or admin
//	POST   /api/automation/rules/:id/backtest         replay the rule against stored history (feat_automation_backtest.go)
//	POST   /api/automation/backtest                   the same for an unsaved definition
//	GET    /api/automation/log                        decisions of the caller's rules (?rule_id=&decision=&limit=&before=)
//	GET    /api/automation/templates                  starting points for new rules
//	GET    /api/automation/triggers                   trigger types and their defaults

const (
	ruleNameMax         = scheduleNameMax
	ruleNotifyMax       = 300
	ruleRegexMax        = 200
	ruleCooldownMin     = 30
	ruleCooldownMax     = 24 * 60 * 60
	ruleCooldownDefault = 300
	ruleAttemptsMax     = 60
	ruleAttemptsDefault = 3
	ruleBreakerMax      = 20
	ruleBreakerDefault  = 3
	ruleRecentWindow    = 24 * time.Hour
	automationLogLimit  = 100
	automationLogMax    = 200
)

var ruleNodeRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// ruleClock is the time source of the handlers that stamp rules; tests replace it.
var ruleClock = time.Now

func init() {
	RegisterFeatureRoutes(registerAutomationRuleRoutes)
	RegisterFeatureMCP(registerAutomationRuleMCP)
}

func registerAutomationRuleRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/automation/rules", handleGETRules())
	r.POST("/automation/rules", handlePOSTRule(cli))
	r.PUT("/automation/rules/:id", handlePUTRule(cli))
	r.DELETE("/automation/rules/:id", handleDELETERule())
	r.POST("/automation/rules/:id/dry-run-toggle", handlePOSTRuleDryRunToggle(cli))
	r.POST("/automation/rules/:id/reset-breaker", handlePOSTRuleResetBreaker())
	r.POST("/automation/rules/:id/backtest", handlePOSTRuleBacktest(cli))
	r.POST("/automation/backtest", handlePOSTBacktest(cli))
	r.GET("/automation/log", handleGETAutomationLog())
	r.GET("/automation/templates", handleGETAutomationTemplates())
	r.GET("/automation/triggers", handleGETAutomationTriggers())
}

// ─── rules ───────────────────────────────────────────────────────────────────

// ruleRequest is the definition of a rule as the API takes and returns it.
type ruleRequest struct {
	Name               string            `json:"name"`
	Enabled            *bool             `json:"enabled"`
	TriggerType        string            `json:"trigger_type"`
	TriggerParams      autoTriggerParams `json:"trigger_params"`
	Scope              autoScope         `json:"scope"`
	OpID               string            `json:"op_id"`
	Params             map[string]string `json:"params"`
	NotifyHuman        bool              `json:"notify_human"`
	NotifyMessage      string            `json:"notify_message"`
	CooldownSeconds    int               `json:"cooldown_seconds"`
	MaxAttemptsPerHour int               `json:"max_attempts_per_hour"`
	BreakerThreshold   int               `json:"breaker_threshold"`
	ProdOptIn          bool              `json:"prod_opt_in"`
}

// Rule.Status values, the one-word state the UI shows.
const (
	ruleStatusBreakerOpen = "breaker_open"
	ruleStatusDisabled    = "disabled"
	ruleStatusDryRun      = "dry_run"
	ruleStatusLive        = "live"
)

func (r AutomationRule) status() string {
	switch {
	case r.BreakerState == autoBreakerOpen:
		return ruleStatusBreakerOpen
	case !r.Enabled:
		return ruleStatusDisabled
	case r.DryRun:
		return ruleStatusDryRun
	}
	return ruleStatusLive
}

type ruleView struct {
	ID                  uint              `json:"id"`
	Name                string            `json:"name"`
	OwnerUserID         uint              `json:"owner_user_id"`
	OwnerName           string            `json:"owner_name"`
	Enabled             bool              `json:"enabled"`
	DryRun              bool              `json:"dry_run"`
	Status              string            `json:"status"`
	TriggerType         string            `json:"trigger_type"`
	TriggerTitle        string            `json:"trigger_title"`
	TriggerParams       autoTriggerParams `json:"trigger_params"`
	Scope               autoScope         `json:"scope"`
	OpID                string            `json:"op_id"`
	OpTitle             string            `json:"op_title"`
	Params              map[string]string `json:"params"`
	NotifyHuman         bool              `json:"notify_human"`
	NotifyMessage       string            `json:"notify_message"`
	CooldownSeconds     int               `json:"cooldown_seconds"`
	MaxAttemptsPerHour  int               `json:"max_attempts_per_hour"`
	BreakerThreshold    int               `json:"breaker_threshold"`
	BreakerState        string            `json:"breaker_state"`
	BreakerOpenedAt     *time.Time        `json:"breaker_opened_at"`
	ConsecutiveFailures int               `json:"consecutive_failures"`
	ProdOptIn           bool              `json:"prod_opt_in"`
	LastFiredAt         *time.Time        `json:"last_fired_at"`
	// OwnerCanRun is false when the owner's account is inactive or may no
	// longer run the operation: every run of the rule is then denied.
	OwnerCanRun bool `json:"owner_can_run"`
	// Recent counts the decisions of the last 24 hours.
	Recent    map[string]int `json:"recent"`
	Notice    string         `json:"notice,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// buildRuleViews renders rules for the API with a handful of queries, however
// many rules there are.
func buildRuleViews(rules []AutomationRule) []ruleView {
	ownerIDs := make([]uint, 0, len(rules))
	ruleIDs := make([]uint, 0, len(rules))
	seen := map[uint]bool{}
	for _, r := range rules {
		ruleIDs = append(ruleIDs, r.ID)
		if !seen[r.OwnerUserID] {
			seen[r.OwnerUserID] = true
			ownerIDs = append(ownerIDs, r.OwnerUserID)
		}
	}
	names := autoOwnerNames(ownerIDs)
	owners := make(map[uint]*UserClaims, len(ownerIDs))
	for _, id := range ownerIDs {
		if claims, err := autoLoadClaims(id); err == nil {
			owners[id] = claims
		}
	}
	recent := recentDecisions(ruleIDs, time.Now().Add(-ruleRecentWindow))

	views := make([]ruleView, 0, len(rules))
	for _, r := range rules {
		v := ruleView{
			ID: r.ID, Name: r.Name, OwnerUserID: r.OwnerUserID, OwnerName: names[r.OwnerUserID], Enabled: r.Enabled, DryRun: r.DryRun,
			Status: r.status(), TriggerType: r.TriggerType, TriggerParams: r.triggerParams(), Scope: r.scope(), OpID: r.OpID,
			Params: r.paramsTemplate(), NotifyHuman: r.NotifyHuman, NotifyMessage: r.NotifyMessage, CooldownSeconds: r.CooldownSeconds,
			MaxAttemptsPerHour: r.MaxAttemptsPerHour, BreakerThreshold: r.BreakerThreshold, BreakerState: r.BreakerState,
			BreakerOpenedAt: r.BreakerOpenedAt, ConsecutiveFailures: r.ConsecutiveFailures, ProdOptIn: r.ProdOptIn,
			LastFiredAt: r.LastFiredAt, Recent: recent[r.ID], CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		}
		if v.Recent == nil {
			v.Recent = map[string]int{}
		}
		if info, ok := autoTriggerInfoFor(r.TriggerType); ok {
			v.TriggerTitle = info.Title
		}
		owner := owners[r.OwnerUserID]
		v.OwnerCanRun = owner != nil
		if op, ok := GetOperation(r.OpID); ok {
			v.OpTitle = op.Title
			v.OwnerCanRun = owner != nil && (op.Allowed == nil || op.Allowed(owner))
		} else if r.OpID != "" {
			v.OwnerCanRun = false
		}
		views = append(views, v)
	}
	return views
}

// recentDecisions counts, per rule, the decisions logged since the given time.
func recentDecisions(ruleIDs []uint, since time.Time) map[uint]map[string]int {
	out := map[uint]map[string]int{}
	if len(ruleIDs) == 0 {
		return out
	}
	var rows []struct {
		RuleID   uint
		Decision string
		N        int
	}
	err := db.GormDB.Model(&AutomationLog{}).Select("rule_id, decision, count(*) as n").
		Where("rule_id IN ? AND occurred_at >= ?", ruleIDs, since.UTC()).Group("rule_id, decision").Scan(&rows).Error
	if err != nil {
		return out
	}
	for _, r := range rows {
		if out[r.RuleID] == nil {
			out[r.RuleID] = map[string]int{}
		}
		out[r.RuleID][r.Decision] = r.N
	}
	return out
}

// listRuleViews returns the caller's rules, or every rule for an admin.
func listRuleViews(claims *UserClaims) ([]ruleView, error) {
	q := db.GormDB.Order("name").Order("id").Limit(automationListLimit)
	if !claims.IsAdmin {
		q = q.Where("owner_user_id = ?", claims.ID)
	}
	var rules []AutomationRule
	if err := q.Find(&rules).Error; err != nil {
		return nil, err
	}
	return buildRuleViews(rules), nil
}

// loadManagedRule finds a rule the caller may manage: their own, or any for an
// admin. Everything else is reported as not found.
func loadManagedRule(c echo.Context, claims *UserClaims) (AutomationRule, bool) {
	id, ok := autoParamID(c)
	if !ok {
		return AutomationRule{}, false
	}
	rule, found := findManagedRule(claims, id)
	if !found {
		_ = autoJSONError(c, http.StatusNotFound, "Rule not found")
	}
	return rule, found
}

func findManagedRule(claims *UserClaims, id uint) (AutomationRule, bool) {
	q := db.GormDB.Where("id = ?", id)
	if !claims.IsAdmin {
		q = q.Where("owner_user_id = ?", claims.ID)
	}
	var rule AutomationRule
	if err := q.First(&rule).Error; err != nil {
		return AutomationRule{}, false
	}
	return rule, true
}

func ruleNameTaken(owner uint, name string, exceptID uint) bool {
	var n int64
	q := db.GormDB.Model(&AutomationRule{}).Where("owner_user_id = ? AND name = ?", owner, name)
	if exceptID != 0 {
		q = q.Where("id <> ?", exceptID)
	}
	q.Count(&n)
	return n > 0
}

// normalizeRuleScope validates the scope a trigger type allows and clears what
// it does not use.
func normalizeRuleScope(info autoTriggerInfo, in autoScope) (autoScope, string) {
	node := strings.TrimSpace(in.NodeID)
	if node != "" && node != "local" && !ruleNodeRe.MatchString(node) {
		return autoScope{}, `The node must be "local" or the id of a connected node.`
	}
	switch info.Target {
	case targetContainer:
		pattern, ok := autoCleanText(in.ContainerRegex, ruleRegexMax)
		if !ok {
			return autoScope{}, "The container pattern is too long or has control characters."
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return autoScope{}, "The container pattern is not a valid regular expression."
		}
		env := strings.TrimSpace(in.Env)
		if env != "" && !windowEnvRe.MatchString(env) {
			return autoScope{}, "The environment must be 1-40 letters, digits, dots, dashes or underscores."
		}
		return autoScope{ContainerRegex: pattern, Env: env, NodeID: node}, ""
	case targetSystem:
		if node != "" && node != "local" {
			return autoScope{}, "Disk rules look at the host LightHouse runs on; leave the node empty."
		}
	case targetNode:
		if node == "local" {
			return autoScope{}, "Node rules need the id of a connected node, or no node for all of them."
		}
	}
	return autoScope{NodeID: node}, ""
}

func ruleLimit(name string, value, low, high, fallback int) (int, string) {
	if value == 0 {
		return fallback, ""
	}
	if value < low || value > high {
		return 0, fmt.Sprintf("%s must be between %d and %d.", name, low, high)
	}
	return value, ""
}

// normalizeRuleTiming validates what decides when a rule fires and how it is
// held back (trigger, scope, cooldown, attempt limit, breaker, production
// opt-in) and returns those columns of the rule. It needs no owner, so the
// backtest of an unsaved definition shares it.
func normalizeRuleTiming(req ruleRequest) (AutomationRule, string) {
	info, ok := autoTriggerInfoFor(req.TriggerType)
	if !ok {
		return AutomationRule{}, "Unknown trigger type."
	}
	if info.Hub && LighthouseMode != "hub" {
		return AutomationRule{}, "Node rules need LightHouse to run in hub mode."
	}
	params, err := autoNormalizeTrigger(req.TriggerType, req.TriggerParams)
	if err != nil {
		return AutomationRule{}, err.Error()
	}
	scope, problem := normalizeRuleScope(info, req.Scope)
	if problem != "" {
		return AutomationRule{}, problem
	}
	cooldown, problem := ruleLimit("Cooldown", req.CooldownSeconds, ruleCooldownMin, ruleCooldownMax, ruleCooldownDefault)
	if problem != "" {
		return AutomationRule{}, problem
	}
	attempts, problem := ruleLimit("Attempts per hour", req.MaxAttemptsPerHour, 1, ruleAttemptsMax, ruleAttemptsDefault)
	if problem != "" {
		return AutomationRule{}, problem
	}
	threshold, problem := ruleLimit("The breaker threshold", req.BreakerThreshold, 1, ruleBreakerMax, ruleBreakerDefault)
	if problem != "" {
		return AutomationRule{}, problem
	}
	return AutomationRule{
		TriggerType: req.TriggerType, TriggerParamsJSON: autoEncodeJSON(params), ScopeJSON: autoEncodeJSON(scope),
		CooldownSeconds: cooldown, MaxAttemptsPerHour: attempts, BreakerThreshold: threshold, ProdOptIn: req.ProdOptIn,
	}, ""
}

// ruleSampleVars stand in for the placeholders when a parameter template is
// validated before any trigger exists.
var ruleSampleVars = map[string]string{"container": "sample-container", "node": "", "reason": "sample reason"}

// ruleTemplateUsesContainer reports whether the template names the target
// container through {{container}}; if so it is only known at run time.
func ruleTemplateUsesContainer(tmpl map[string]string) bool {
	for _, v := range tmpl {
		if names, err := autoTemplateVars(v); err == nil {
			for _, n := range names {
				if n == "container" {
					return true
				}
			}
		}
	}
	return false
}

// validateParamsTemplate checks a template: names and values like any stored
// parameter, and only the allow-listed placeholders, {{container}} only where
// the trigger supplies a container.
func validateParamsTemplate(triggerType string, tmpl map[string]string) error {
	if err := autoCheckParamMap(tmpl); err != nil {
		return err
	}
	for k, v := range tmpl {
		names, err := autoTemplateVars(v)
		if err != nil {
			return fmt.Errorf("parameter %q: %v", k, err)
		}
		for _, n := range names {
			if n == "container" && !autoTargetsContainer(triggerType) {
				return fmt.Errorf("parameter %q: {{container}} is only available to rules about a container", k)
			}
		}
	}
	return nil
}

// validateRuleRequest checks a create or update request against what the
// rule's owner may do right now, and returns the row to store.
func validateRuleRequest(ctx context.Context, cli *client.Client, owner *UserClaims, req ruleRequest) (AutomationRule, *accessError) {
	bad := func(msg string) (AutomationRule, *accessError) {
		return AutomationRule{}, &accessError{Status: http.StatusBadRequest, Message: msg}
	}
	name, ok := autoCleanText(req.Name, ruleNameMax)
	if !ok || name == "" {
		return bad("A name of up to 100 characters is required.")
	}
	rule, problem := normalizeRuleTiming(req)
	if problem != "" {
		return bad(problem)
	}
	message, ok := autoCleanText(req.NotifyMessage, ruleNotifyMax)
	if !ok {
		return bad("The message is too long or has control characters.")
	}
	rule.Name, rule.NotifyHuman, rule.NotifyMessage = name, req.NotifyHuman, message

	opID := strings.TrimSpace(req.OpID)
	if opID == "" {
		if !req.NotifyHuman {
			return bad(`Choose an operation to run, or turn on "notify a person".`)
		}
		if len(req.Params) > 0 {
			return bad("A rule that only notifies takes no parameters.")
		}
		rule.ParamsTemplate = "{}"
		return rule, nil
	}
	op, found := GetOperation(opID)
	if !found {
		return bad("Unknown operation.")
	}
	if err := validateParamsTemplate(rule.TriggerType, req.Params); err != nil {
		return bad(err.Error())
	}
	rendered := autoRenderTemplate(req.Params, ruleSampleVars)
	if aerr := autoCheckRunnable(ctx, cli, owner, ActorAutomation, op, rendered, !ruleTemplateUsesContainer(req.Params)); aerr != nil {
		return AutomationRule{}, aerr
	}
	rule.OpID, rule.ParamsTemplate = op.ID, autoEncodeParams(req.Params)
	return rule, nil
}

// sameBehavior reports whether two rules would act on the same things in the
// same way. Changing that on a live rule puts it back into dry-run.
func (r AutomationRule) sameBehavior(o AutomationRule) bool {
	return r.TriggerType == o.TriggerType && r.TriggerParamsJSON == o.TriggerParamsJSON && r.ScopeJSON == o.ScopeJSON &&
		r.OpID == o.OpID && r.ParamsTemplate == o.ParamsTemplate && r.ProdOptIn == o.ProdOptIn
}

func handleGETRules() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		views, err := listRuleViews(claims)
		if err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to load automation rules")
		}
		return c.JSON(http.StatusOK, views)
	}
}

func handlePOSTRule(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		var req ruleRequest
		if !autoBindJSON(c, &req, false) {
			return nil
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()
		rule, aerr := validateRuleRequest(ctx, cli, claims, req)
		if aerr != nil {
			return autoRespondAccess(c, claims, "AUTOMATION_RULE_CREATE", "AutomationRule:"+req.OpID, aerr)
		}
		var owned int64
		db.GormDB.Model(&AutomationRule{}).Where("owner_user_id = ?", claims.ID).Count(&owned)
		if owned >= automationMaxPerUser {
			return autoJSONError(c, http.StatusConflict, fmt.Sprintf("You can own at most %d automation rules.", automationMaxPerUser))
		}
		if ruleNameTaken(uint(claims.ID), rule.Name, 0) {
			return autoJSONError(c, http.StatusConflict, "You already have a rule with this name.")
		}
		rule.OwnerUserID = uint(claims.ID)
		rule.Enabled = req.Enabled == nil || *req.Enabled
		rule.DryRun = true
		rule.BreakerState = autoBreakerClosed
		if err := db.GormDB.Create(&rule).Error; err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to save the rule")
		}
		logAudit(claims.ID, claims.Username, "AUTOMATION_RULE_CREATE", fmt.Sprintf("AutomationRule:%d", rule.ID), "Success",
			fmt.Sprintf("Created rule %q (%s -> %s); it starts in dry-run", rule.Name, rule.TriggerType, autoOrNothing(rule.OpID)))
		return c.JSON(http.StatusCreated, buildRuleViews([]AutomationRule{rule})[0])
	}
}

func autoOrNothing(opID string) string {
	if opID == "" {
		return "notify"
	}
	return opID
}

func handlePUTRule(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		current, ok := loadManagedRule(c, claims)
		if !ok {
			return nil
		}
		var req ruleRequest
		if !autoBindJSON(c, &req, false) {
			return nil
		}
		// The rule keeps acting as its owner, so a change is checked against
		// the owner's permissions, whoever edits it.
		owner, err := autoLoadClaims(current.OwnerUserID)
		if err != nil {
			return autoJSONError(c, http.StatusForbidden, "The owner's account is not active.")
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()
		updated, aerr := validateRuleRequest(ctx, cli, owner, req)
		if aerr != nil {
			return autoRespondAccess(c, claims, "AUTOMATION_RULE_UPDATE", fmt.Sprintf("AutomationRule:%d", current.ID), aerr)
		}
		if ruleNameTaken(current.OwnerUserID, updated.Name, current.ID) {
			return autoJSONError(c, http.StatusConflict, "The owner already has a rule with this name.")
		}
		values := map[string]interface{}{
			"name": updated.Name, "trigger_type": updated.TriggerType, "trigger_params_json": updated.TriggerParamsJSON,
			"scope_json": updated.ScopeJSON, "op_id": updated.OpID, "params_template": updated.ParamsTemplate,
			"notify_human": updated.NotifyHuman, "notify_message": updated.NotifyMessage, "cooldown_seconds": updated.CooldownSeconds,
			"max_attempts_per_hour": updated.MaxAttemptsPerHour, "breaker_threshold": updated.BreakerThreshold, "prod_opt_in": updated.ProdOptIn,
		}
		if req.Enabled != nil {
			values["enabled"] = *req.Enabled
		}
		notice := ""
		if !current.DryRun && !current.sameBehavior(updated) {
			values["dry_run"] = true
			notice = "You changed what this rule does, so it went back to dry-run. Watch its log, then switch it on again."
		}
		// Only the edited columns are written: the engine updates the state of
		// the same row concurrently.
		if err := db.GormDB.Model(&AutomationRule{}).Where("id = ?", current.ID).Updates(values).Error; err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to save the rule")
		}
		logAudit(claims.ID, claims.Username, "AUTOMATION_RULE_UPDATE", fmt.Sprintf("AutomationRule:%d", current.ID), "Success",
			fmt.Sprintf("Updated rule %q%s", updated.Name, autoIf(notice != "", "; back in dry-run", "")))
		return respondRule(c, http.StatusOK, current.ID, notice)
	}
}

func autoIf(cond bool, yes, no string) string {
	if cond {
		return yes
	}
	return no
}

// respondRule answers with the stored state of a rule.
func respondRule(c echo.Context, status int, id uint, notice string) error {
	var rule AutomationRule
	if err := db.GormDB.Where("id = ?", id).First(&rule).Error; err != nil {
		return autoJSONError(c, http.StatusNotFound, "Rule not found")
	}
	view := buildRuleViews([]AutomationRule{rule})[0]
	view.Notice = notice
	return c.JSON(status, view)
}

func handleDELETERule() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		rule, ok := loadManagedRule(c, claims)
		if !ok {
			return nil
		}
		if err := db.GormDB.Where("rule_id = ?", rule.ID).Delete(&AutomationLog{}).Error; err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to delete the rule")
		}
		if err := db.GormDB.Where("id = ?", rule.ID).Delete(&AutomationRule{}).Error; err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to delete the rule")
		}
		_, _ = ResolveAttention(autoBreakerKey(rule.ID), "the rule was deleted")
		logAudit(claims.ID, claims.Username, "AUTOMATION_RULE_DELETE", fmt.Sprintf("AutomationRule:%d", rule.ID), "Success", fmt.Sprintf("Deleted rule %q", rule.Name))
		return c.NoContent(http.StatusNoContent)
	}
}

// handlePOSTRuleDryRunToggle switches a rule between dry-run and live. A body
// of {"dry_run": false} (or true) sets the state; an empty body flips it.
// Going live needs the owner to be able to run the operation right now.
func handlePOSTRuleDryRunToggle(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		rule, ok := loadManagedRule(c, claims)
		if !ok {
			return nil
		}
		var req struct {
			DryRun *bool `json:"dry_run"`
		}
		if !autoBindJSON(c, &req, true) {
			return nil
		}
		dryRun := !rule.DryRun
		if req.DryRun != nil {
			dryRun = *req.DryRun
		}
		if !dryRun {
			if aerr := checkRuleCanGoLive(c.Request().Context(), cli, rule); aerr != nil {
				return autoRespondAccess(c, claims, "AUTOMATION_RULE_LIVE", fmt.Sprintf("AutomationRule:%d", rule.ID), aerr)
			}
		}
		if err := db.GormDB.Model(&AutomationRule{}).Where("id = ?", rule.ID).Update("dry_run", dryRun).Error; err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to save the rule")
		}
		action, detail := "AUTOMATION_RULE_LIVE", fmt.Sprintf("Switched rule %q on: it now acts for real", rule.Name)
		if dryRun {
			action, detail = "AUTOMATION_RULE_DRY_RUN", fmt.Sprintf("Put rule %q into dry-run", rule.Name)
		}
		logAudit(claims.ID, claims.Username, action, fmt.Sprintf("AutomationRule:%d", rule.ID), "Success", detail)
		return respondRule(c, http.StatusOK, rule.ID, "")
	}
}

// checkRuleCanGoLive re-checks, with the owner's permissions as they are now,
// that the rule's operation is one the owner may run.
func checkRuleCanGoLive(ctx context.Context, cli *client.Client, rule AutomationRule) *accessError {
	owner, err := autoLoadClaims(rule.OwnerUserID)
	if err != nil {
		return &accessError{Status: http.StatusForbidden, Message: "The owner's account is not active."}
	}
	if rule.OpID == "" {
		return nil
	}
	op, found := GetOperation(rule.OpID)
	if !found {
		return &accessError{Status: http.StatusConflict, Message: "The rule's operation no longer exists."}
	}
	callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tmpl := rule.paramsTemplate()
	return autoCheckRunnable(callCtx, cli, owner, ActorAutomation, op, autoRenderTemplate(tmpl, ruleSampleVars), !ruleTemplateUsesContainer(tmpl))
}

// handlePOSTRuleResetBreaker closes an open circuit breaker. A person decides
// when the problem is fixed; the rule never closes it by itself. Earlier
// attempts stop counting, so the rule starts afresh.
func handlePOSTRuleResetBreaker() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		rule, ok := loadManagedRule(c, claims)
		if !ok {
			return nil
		}
		err := db.GormDB.Model(&AutomationRule{}).Where("id = ?", rule.ID).Updates(map[string]interface{}{
			"breaker_state": autoBreakerClosed, "breaker_opened_at": nil, "breaker_reset_at": ruleClock().UTC(),
			"consecutive_failures": 0, "last_failure_at": nil,
		}).Error
		if err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to reset the circuit breaker")
		}
		_, _ = ResolveAttention(autoBreakerKey(rule.ID), "the circuit breaker was reset by "+claims.Username)
		logAudit(claims.ID, claims.Username, "AUTOMATION_BREAKER_RESET", fmt.Sprintf("AutomationRule:%d", rule.ID), "Success",
			fmt.Sprintf("Reset the circuit breaker of rule %q", rule.Name))
		return respondRule(c, http.StatusOK, rule.ID, "")
	}
}

// ─── log ─────────────────────────────────────────────────────────────────────

type automationLogView struct {
	ID          uint                   `json:"id"`
	RuleID      uint                   `json:"rule_id"`
	RuleName    string                 `json:"rule_name"`
	Time        time.Time              `json:"time"`
	Subject     string                 `json:"subject"`
	TriggerType string                 `json:"trigger_type"`
	Decision    string                 `json:"decision"`
	RunID       uint                   `json:"run_id,omitempty"`
	Message     string                 `json:"message"`
	Evidence    map[string]interface{} `json:"evidence,omitempty"`
}

// autoSubjectContainer extracts the container name from a log subject ("web",
// "node-1/web"); ok is false for subjects that are not containers ("system",
// "node:node-1").
func autoSubjectContainer(subject string) (string, bool) {
	if subject == "system" || strings.HasPrefix(subject, "node:") {
		return "", false
	}
	if i := strings.Index(subject, "/"); i >= 0 {
		return subject[i+1:], true
	}
	return subject, true
}

func handleGETAutomationLog() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		limit := automationLogLimit
		if v, err := strconv.Atoi(c.QueryParam("limit")); err == nil && v >= 1 && v <= automationLogMax {
			limit = v
		}
		q := db.GormDB.Model(&AutomationLog{}).Order("id desc")
		if !claims.IsAdmin {
			q = q.Where("rule_id IN (?)", db.GormDB.Model(&AutomationRule{}).Select("id").Where("owner_user_id = ?", claims.ID))
		}
		if raw := c.QueryParam("rule_id"); raw != "" {
			id, ok := parseUintParam(raw)
			if !ok {
				return autoJSONError(c, http.StatusBadRequest, "Invalid rule_id")
			}
			if _, found := findManagedRule(claims, id); !found {
				return autoJSONError(c, http.StatusNotFound, "Rule not found")
			}
			q = q.Where("rule_id = ?", id)
		}
		if d := c.QueryParam("decision"); d != "" {
			if !autoKnownDecision(d) {
				return autoJSONError(c, http.StatusBadRequest, "Unknown decision")
			}
			q = q.Where("decision = ?", d)
		}
		if raw := c.QueryParam("before"); raw != "" {
			id, ok := parseUintParam(raw)
			if !ok {
				return autoJSONError(c, http.StatusBadRequest, "Invalid before")
			}
			q = q.Where("id < ?", id)
		}
		// Rows about containers the caller can no longer see are dropped after
		// the query, so fetch extra to still fill a page.
		fetch := limit
		if !claims.IsAdmin {
			fetch = limit * 4
		}
		var rows []AutomationLog
		if err := q.Limit(fetch).Find(&rows).Error; err != nil {
			return autoJSONError(c, http.StatusInternalServerError, "Failed to load the automation log")
		}
		return c.JSON(http.StatusOK, buildLogViews(claims, rows, limit))
	}
}

func autoKnownDecision(d string) bool {
	for _, known := range automationDecisions {
		if known == d {
			return true
		}
	}
	return false
}

func buildLogViews(claims *UserClaims, rows []AutomationLog, limit int) []automationLogView {
	ids := make([]uint, 0, len(rows))
	seen := map[uint]bool{}
	for _, r := range rows {
		if !seen[r.RuleID] {
			seen[r.RuleID] = true
			ids = append(ids, r.RuleID)
		}
	}
	ruleNames := map[uint]string{}
	if len(ids) > 0 {
		var rules []AutomationRule
		if err := db.GormDB.Select("id", "name").Where("id IN ?", ids).Find(&rules).Error; err == nil {
			for _, r := range rules {
				ruleNames[r.ID] = r.Name
			}
		}
	}
	views := make([]automationLogView, 0, len(rows))
	for _, r := range rows {
		if len(views) >= limit {
			break
		}
		if name, isContainer := autoSubjectContainer(r.Subject); isContainer && !autoVisibleTo(claims, name, "") {
			continue
		}
		v := automationLogView{
			ID: r.ID, RuleID: r.RuleID, RuleName: ruleNames[r.RuleID], Time: r.Time, Subject: r.Subject, TriggerType: r.TriggerType,
			Decision: r.Decision, RunID: r.RunID, Message: r.Message,
		}
		if r.TriggerEvidenceJSON != "" {
			_ = json.Unmarshal([]byte(r.TriggerEvidenceJSON), &v.Evidence)
		}
		views = append(views, v)
	}
	return views
}

// ─── catalogues ──────────────────────────────────────────────────────────────

type templateView struct {
	autoTemplate
	Available bool   `json:"available"`
	Reason    string `json:"unavailable_reason,omitempty"`
}

func handleGETAutomationTemplates() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		views := []templateView{}
		for _, t := range automationTemplates() {
			v := templateView{autoTemplate: t, Available: true}
			if info, found := autoTriggerInfoFor(t.Rule.TriggerType); found && info.Hub && LighthouseMode != "hub" {
				v.Available, v.Reason = false, "Needs LightHouse in hub mode."
			}
			if op, found := GetOperation(t.Rule.OpID); found && op.Allowed != nil && !op.Allowed(claims) {
				v.Available, v.Reason = false, "Your account may not run "+op.Title+"."
			}
			views = append(views, v)
		}
		return c.JSON(http.StatusOK, views)
	}
}

type triggerView struct {
	autoTriggerInfo
	Available bool `json:"available"`
}

func handleGETAutomationTriggers() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := autoCaller(c); !ok {
			return nil
		}
		views := make([]triggerView, 0, len(autoTriggerTypes))
		for _, t := range autoTriggerTypes {
			views = append(views, triggerView{autoTriggerInfo: t, Available: !t.Hub || LighthouseMode == "hub"})
		}
		return c.JSON(http.StatusOK, views)
	}
}

// ─── MCP ─────────────────────────────────────────────────────────────────────

func registerAutomationRuleMCP(s *server.MCPServer, _ *client.Client) {
	s.AddTool(mcp.NewTool("list_automation_rules",
		mcp.WithDescription("List the automation rules this account owns (all of them for an administrator): trigger, action, whether the rule is in dry-run or live, circuit breaker state and what it decided in the last 24 hours."),
	), mcpListAutomationRulesHandler())
}

func mcpListAutomationRulesHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		views, err := listRuleViews(caller)
		if err != nil {
			return mcp.NewToolResultError("Failed to load automation rules"), nil
		}
		sort.SliceStable(views, func(i, j int) bool { return views[i].ID < views[j].ID })
		b, _ := json.MarshalIndent(views, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}
}
