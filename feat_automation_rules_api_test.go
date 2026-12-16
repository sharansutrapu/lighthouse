package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var autoDeleterClaims = &UserClaims{ID: mcpDeleter, Username: "deleter"}

func autoRuleBody(overrides map[string]interface{}) string {
	body := map[string]interface{}{
		"name": "heal web", "trigger_type": "oom",
		"op_id": "container.restart", "params": map[string]string{"container": "{{container}}"},
	}
	for k, v := range overrides {
		body[k] = v
	}
	b, _ := json.Marshal(body)
	return string(b)
}

func autoPostRule(t *testing.T, cli *client.Client, claims *UserClaims, overrides map[string]interface{}) ruleView {
	t.Helper()
	code, body := opsRESTCall(t, cli, handlePOSTRule(cli), http.MethodPost, "/automation/rules", autoRuleBody(overrides), claims, "")
	require.Equal(t, http.StatusCreated, code, string(body))
	var view ruleView
	autoDecode(t, body, &view)
	return view
}

func TestRuleREST_Authentication(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	handlers := map[string]echo.HandlerFunc{
		"list": handleGETRules(), "create": handlePOSTRule(cli), "update": handlePUTRule(cli), "delete": handleDELETERule(),
		"toggle": handlePOSTRuleDryRunToggle(cli), "reset": handlePOSTRuleResetBreaker(), "backtest": handlePOSTRuleBacktest(cli),
		"backtest unsaved": handlePOSTBacktest(cli), "log": handleGETAutomationLog(), "templates": handleGETAutomationTemplates(),
		"triggers": handleGETAutomationTriggers(),
	}
	gone := &UserClaims{ID: mcpDeactivated, Username: "gone", IsAdmin: true}
	for name, h := range handlers {
		code, _ := opsRESTCall(t, cli, h, http.MethodPost, "/x", `{}`, nil, "1")
		assert.Equal(t, http.StatusUnauthorized, code, name)
		code, _ = opsRESTCall(t, cli, h, http.MethodPost, "/x", `{}`, gone, "1")
		assert.Equal(t, http.StatusForbidden, code, name+": a deactivated account is refused even with a valid token")
	}
}

func TestRuleREST_CreateListAndOwnership(t *testing.T) {
	opsTestEnv(t)
	od, cli := newOpsDocker(t)
	create := handlePOSTRule(cli)

	code, body := opsRESTCall(t, cli, create, http.MethodPost, "/automation/rules", autoRuleBody(map[string]interface{}{
		"scope": map[string]string{"container_regex": "^web", "env": "staging"}, "notify_human": true, "notify_message": "look at it",
	}), autoAdminClaims, "")
	require.Equal(t, http.StatusCreated, code, string(body))
	var view ruleView
	autoDecode(t, body, &view)
	assert.Equal(t, "heal web", view.Name)
	assert.EqualValues(t, mcpAdmin, view.OwnerUserID)
	assert.Equal(t, "admin", view.OwnerName)
	assert.True(t, view.Enabled)
	assert.True(t, view.DryRun, "a new rule starts in dry-run")
	assert.Equal(t, ruleStatusDryRun, view.Status)
	assert.Equal(t, "Out of memory", view.TriggerTitle)
	assert.Equal(t, "Restart container", view.OpTitle)
	assert.Equal(t, map[string]string{"container": "{{container}}"}, view.Params)
	assert.Equal(t, autoScope{ContainerRegex: "^web", Env: "staging"}, view.Scope)
	assert.Equal(t, "look at it", view.NotifyMessage)
	assert.Equal(t, ruleCooldownDefault, view.CooldownSeconds)
	assert.Equal(t, ruleAttemptsDefault, view.MaxAttemptsPerHour)
	assert.Equal(t, ruleBreakerDefault, view.BreakerThreshold)
	assert.Equal(t, autoBreakerClosed, view.BreakerState)
	assert.True(t, view.OwnerCanRun)
	assert.Equal(t, map[string]int{}, view.Recent)
	assert.Empty(t, od.recorded(), "creating a rule never touches Docker")

	var stored AutomationRule
	require.NoError(t, db.GormDB.First(&stored, view.ID).Error)
	assert.True(t, stored.DryRun)
	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "AUTOMATION_RULE_CREATE").First(&audit).Error)
	assert.Equal(t, "Success", audit.Status)

	t.Run("a rule can be created switched off", func(t *testing.T) {
		v := autoPostRule(t, cli, autoAdminClaims, map[string]interface{}{"name": "sleeping", "enabled": false})
		assert.False(t, v.Enabled)
		assert.Equal(t, ruleStatusDisabled, v.Status)
		var row AutomationRule
		require.NoError(t, db.GormDB.First(&row, v.ID).Error)
		assert.False(t, row.Enabled, "a stored false must stay false")
	})

	t.Run("a rule that only notifies needs no operation", func(t *testing.T) {
		v := autoPostRule(t, cli, autoAdminClaims, map[string]interface{}{
			"name": "escalate", "trigger_type": "restart_loop", "op_id": "", "params": map[string]string{}, "notify_human": true,
		})
		assert.Empty(t, v.OpID)
		assert.True(t, v.OwnerCanRun)
		assert.Equal(t, autoTriggerParams{Deaths: 3, WindowMinutes: 10}, v.TriggerParams, "defaults fill the blanks")
	})

	t.Run("a starter automates what they may run", func(t *testing.T) {
		autoPostRule(t, cli, autoStarterClaims, map[string]interface{}{"name": "start web", "op_id": "container.start", "trigger_type": "exit_nonzero"})
	})

	t.Run("listing is scoped to the owner, admins see everything", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, handleGETRules(), http.MethodGet, "/automation/rules", "", autoStarterClaims, "")
		require.Equal(t, http.StatusOK, code)
		var own []ruleView
		autoDecode(t, body, &own)
		require.Len(t, own, 1)
		assert.Equal(t, "start web", own[0].Name)

		code, body = opsRESTCall(t, cli, handleGETRules(), http.MethodGet, "/automation/rules", "", autoAdminClaims, "")
		require.Equal(t, http.StatusOK, code)
		var all []ruleView
		autoDecode(t, body, &all)
		assert.Len(t, all, 4)

		code, body = opsRESTCall(t, cli, handleGETRules(), http.MethodGet, "/automation/rules", "", autoObserverClaims, "")
		require.Equal(t, http.StatusOK, code)
		assert.JSONEq(t, `[]`, string(body), "an account with no rules gets an empty list, not null")
	})

	t.Run("a repeated request does not create a second rule", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, create, http.MethodPost, "/automation/rules", autoRuleBody(nil), autoAdminClaims, "")
		assert.Equal(t, http.StatusConflict, code)
		assert.Contains(t, autoErrorOf(t, body), "already have")
		var n int64
		db.GormDB.Model(&AutomationRule{}).Where("owner_user_id = ? AND name = ?", mcpAdmin, "heal web").Count(&n)
		assert.EqualValues(t, 1, n)
	})

	t.Run("an owner is capped", func(t *testing.T) {
		var owned int64
		db.GormDB.Model(&AutomationRule{}).Where("owner_user_id = ?", mcpAdmin).Count(&owned)
		for i := int(owned); i < automationMaxPerUser; i++ {
			require.NoError(t, db.GormDB.Create(&AutomationRule{Name: fmt.Sprintf("filler %d", i), OwnerUserID: mcpAdmin, TriggerType: trigOOM, BreakerState: autoBreakerClosed}).Error)
		}
		code, body := opsRESTCall(t, cli, create, http.MethodPost, "/automation/rules", autoRuleBody(map[string]interface{}{"name": "one too many"}), autoAdminClaims, "")
		assert.Equal(t, http.StatusConflict, code)
		assert.Contains(t, autoErrorOf(t, body), "at most")
	})
}

func TestRuleREST_CreateValidation(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	create := handlePOSTRule(cli)
	none := map[string]string{}

	tests := []struct {
		name      string
		overrides map[string]interface{}
		want      int
		contains  string
	}{
		{"missing name", map[string]interface{}{"name": "  "}, 400, "name"},
		{"name too long", map[string]interface{}{"name": strings.Repeat("n", 101)}, 400, "name"},
		{"control characters in the name", map[string]interface{}{"name": "bad\x07name"}, 400, "name"},
		{"unknown trigger", map[string]interface{}{"trigger_type": "cpu_high"}, 400, "Unknown trigger"},
		{"a node trigger without hub mode", map[string]interface{}{"trigger_type": "node_offline", "op_id": "", "params": none, "notify_human": true}, 400, "hub mode"},
		{"unhealthy minutes out of range", map[string]interface{}{"trigger_type": "unhealthy_for", "trigger_params": map[string]int{"minutes": 5000}}, 400, "minutes"},
		{"a restart loop of one death", map[string]interface{}{"trigger_type": "restart_loop", "trigger_params": map[string]int{"deaths": 1}}, 400, "deaths"},
		{"disk percent out of range", map[string]interface{}{"trigger_type": "disk_high", "op_id": "image.prune_dangling", "params": none, "trigger_params": map[string]int{"percent": 10}}, 400, "percent"},
		{"an invalid container pattern", map[string]interface{}{"scope": map[string]string{"container_regex": "("}}, 400, "regular expression"},
		{"an over-long container pattern", map[string]interface{}{"scope": map[string]string{"container_regex": strings.Repeat("a", 201)}}, 400, "pattern"},
		{"an invalid environment", map[string]interface{}{"scope": map[string]string{"env": "pr od!"}}, 400, "environment"},
		{"a node id with a path in it", map[string]interface{}{"scope": map[string]string{"node_id": "../x"}}, 400, "node"},
		{"a disk rule scoped to a remote node", map[string]interface{}{"trigger_type": "disk_high", "op_id": "image.prune_dangling", "params": none, "scope": map[string]string{"node_id": "spoke-1"}}, 400, "Disk rules"},
		{"a cooldown below the minimum", map[string]interface{}{"cooldown_seconds": 5}, 400, "Cooldown"},
		{"a negative cooldown", map[string]interface{}{"cooldown_seconds": -1}, 400, "Cooldown"},
		{"more attempts per hour than allowed", map[string]interface{}{"max_attempts_per_hour": 61}, 400, "Attempts"},
		{"a breaker threshold above the maximum", map[string]interface{}{"breaker_threshold": 21}, 400, "breaker"},
		{"no action at all", map[string]interface{}{"op_id": "", "params": none}, 400, "notify"},
		{"notify-only with parameters", map[string]interface{}{"op_id": "", "notify_human": true, "params": map[string]string{"container": "web"}}, 400, "no parameters"},
		{"an over-long message", map[string]interface{}{"notify_message": strings.Repeat("m", 301)}, 400, "message"},
		{"unknown operation", map[string]interface{}{"op_id": "container.explode"}, 400, "Unknown operation"},
		{"missing required parameter", map[string]interface{}{"params": none}, 400, "required"},
		{"unknown parameter", map[string]interface{}{"params": map[string]string{"container": "{{container}}", "rm_rf": "1"}}, 400, "unknown parameter"},
		{"a secret-looking parameter", map[string]interface{}{"params": map[string]string{"container": "{{container}}", "api_token": "x"}}, 400, "secret"},
		{"a parameter value that is too long", map[string]interface{}{"params": map[string]string{"container": strings.Repeat("a", 600)}}, 400, "too long"},
		{"an unknown placeholder", map[string]interface{}{"params": map[string]string{"container": "{{secret}}"}}, 400, "placeholder"},
		{"a placeholder that is not closed", map[string]interface{}{"params": map[string]string{"container": "{{container"}}, 400, "placeholder"},
		{"a container placeholder in a rule that is not about a container", map[string]interface{}{"trigger_type": "disk_high"}, 400, "only available"},
		{"a container that does not exist", map[string]interface{}{"params": map[string]string{"container": "ghost"}}, 404, "not found"},
		{"an invalid container id", map[string]interface{}{"params": map[string]string{"container": "../etc"}}, 400, "Invalid container"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, body := opsRESTCall(t, cli, create, http.MethodPost, "/automation/rules", autoRuleBody(tc.overrides), autoAdminClaims, "")
			require.Equal(t, tc.want, code, string(body))
			assert.Contains(t, autoErrorOf(t, body), tc.contains)
		})
	}

	t.Run("malformed and oversized bodies", func(t *testing.T) {
		code, _ := opsRESTCall(t, cli, create, http.MethodPost, "/automation/rules", `{"name":`, autoAdminClaims, "")
		assert.Equal(t, http.StatusBadRequest, code)
		code, _ = opsRESTCall(t, cli, create, http.MethodPost, "/automation/rules", ``, autoAdminClaims, "")
		assert.Equal(t, http.StatusBadRequest, code)
		code, _ = opsRESTCall(t, cli, create, http.MethodPost, "/automation/rules", `{"name":"`+strings.Repeat("x", automationBodyLimit)+`"}`, autoAdminClaims, "")
		assert.Equal(t, http.StatusRequestEntityTooLarge, code)
	})

	t.Run("a node rule is fine in hub mode", func(t *testing.T) {
		LighthouseMode = "hub"
		v := autoPostRule(t, cli, autoAdminClaims, map[string]interface{}{
			"name": "nodes", "trigger_type": "node_offline", "op_id": "", "params": none, "notify_human": true, "scope": map[string]string{"node_id": "spoke-1"},
		})
		assert.Equal(t, autoScope{NodeID: "spoke-1"}, v.Scope)
		assert.Equal(t, autoTriggerParams{Minutes: 2}, v.TriggerParams)
	})

	var n int64
	db.GormDB.Model(&AutomationRule{}).Count(&n)
	assert.EqualValues(t, 1, n, "nothing invalid may be stored")
}

func TestRuleREST_ARuleCanNeverBeGivenAnOperationItsOwnerCannotRun(t *testing.T) {
	opsTestEnv(t)
	od, cli := newOpsDocker(t)
	create := handlePOSTRule(cli)
	atRunTime := map[string]string{"container": "{{container}}"}

	tests := []struct {
		name   string
		user   *UserClaims
		opID   string
		params map[string]string
		want   int
	}{
		{"an observer has no action rights", autoObserverClaims, "container.start", atRunTime, 403},
		{"a starter may not restart", autoStarterClaims, "container.restart", atRunTime, 403},
		{"a starter may not stop", autoStarterClaims, "container.stop", map[string]string{"container": "web"}, 403},
		{"a starter cannot target a container they cannot see", autoStarterClaims, "container.start", map[string]string{"container": "db"}, 403},
		{"nor the platform container", autoStarterClaims, "container.start", map[string]string{"container": "lighthouse"}, 404},
		{"a starter may not deploy stacks", autoStarterClaims, "stack.deploy", map[string]string{"stack": "s1"}, 403},
		{"a starter may not remove images", autoStarterClaims, "image.prune_dangling", map[string]string{}, 403},
		{"an admin may restart anything", autoAdminClaims, "container.restart", map[string]string{"container": "db"}, 201},
		{"a starter may start what they see", autoStarterClaims, "container.start", map[string]string{"container": "web"}, 201},
		{"a starter may start whatever the trigger names; the owner's visibility applies when it fires", autoStarterClaims, "container.start", atRunTime, 201},
		{"an account that may delete can clean up images", autoDeleterClaims, "image.prune_dangling", map[string]string{}, 201},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, body := opsRESTCall(t, cli, create, http.MethodPost, "/automation/rules",
				autoRuleBody(map[string]interface{}{"name": fmt.Sprintf("case %d", i), "op_id": tc.opID, "params": tc.params}), tc.user, "")
			assert.Equal(t, tc.want, code, string(body))
		})
	}
	assert.Empty(t, od.recorded(), "creating a rule must never touch Docker")

	t.Run("the server's ALLOW_* switches apply as they do to the user", func(t *testing.T) {
		CanStart = false
		code, _ := opsRESTCall(t, cli, create, http.MethodPost, "/automation/rules", autoRuleBody(map[string]interface{}{"name": "toggle", "op_id": "container.start"}), autoStarterClaims, "")
		assert.Equal(t, http.StatusForbidden, code)
	})

	var denied int64
	db.GormDB.Model(&db.AuditLog{}).Where("action = ? AND status = ?", "AUTOMATION_RULE_CREATE", "Forbidden").Count(&denied)
	assert.Greater(t, denied, int64(0), "refusals that are security relevant are audited")
}

func TestRuleREST_UpdateAndDelete(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	update, remove, toggle := handlePUTRule(cli), handleDELETERule(), handlePOSTRuleDryRunToggle(cli)

	starterRule := autoPostRule(t, cli, autoStarterClaims, map[string]interface{}{"name": "start web", "op_id": "container.start", "trigger_type": "exit_nonzero"})
	id := fmt.Sprint(starterRule.ID)
	edit := func(o map[string]interface{}) string {
		return autoRuleBody(autoMergeMaps(map[string]interface{}{"name": "start web", "op_id": "container.start", "trigger_type": "exit_nonzero"}, o))
	}
	reload := func() AutomationRule {
		var row AutomationRule
		require.NoError(t, db.GormDB.First(&row, starterRule.ID).Error)
		return row
	}

	t.Run("the owner edits", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, update, http.MethodPut, "/x", edit(map[string]interface{}{"name": "start web 2", "cooldown_seconds": 900}), autoStarterClaims, id)
		require.Equal(t, http.StatusOK, code, string(body))
		var v ruleView
		autoDecode(t, body, &v)
		assert.Equal(t, "start web 2", v.Name)
		assert.Equal(t, 900, v.CooldownSeconds)
		assert.True(t, v.DryRun, "an edit never switches a rule on")
		assert.Empty(t, v.Notice)
		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "AUTOMATION_RULE_UPDATE").First(&audit).Error)
	})

	t.Run("someone else's rule is not found", func(t *testing.T) {
		for _, user := range []*UserClaims{autoObserverClaims, autoDeleterClaims} {
			code, _ := opsRESTCall(t, cli, update, http.MethodPut, "/x", edit(map[string]interface{}{"name": "hijacked"}), user, id)
			assert.Equal(t, http.StatusNotFound, code)
			code, _ = opsRESTCall(t, cli, remove, http.MethodDelete, "/x", "", user, id)
			assert.Equal(t, http.StatusNotFound, code)
			code, _ = opsRESTCall(t, cli, toggle, http.MethodPost, "/x", `{"dry_run":false}`, user, id)
			assert.Equal(t, http.StatusNotFound, code)
		}
		assert.Equal(t, "start web 2", reload().Name)
		assert.True(t, reload().DryRun)
	})

	t.Run("malformed and unknown ids", func(t *testing.T) {
		for _, bad := range []string{"abc", "0", "-1", "1;DROP TABLE users", "99999999999999"} {
			code, _ := opsRESTCall(t, cli, update, http.MethodPut, "/x", edit(nil), autoAdminClaims, bad)
			assert.Equal(t, http.StatusBadRequest, code, bad)
			code, _ = opsRESTCall(t, cli, remove, http.MethodDelete, "/x", "", autoAdminClaims, bad)
			assert.Equal(t, http.StatusBadRequest, code, bad)
		}
		code, _ := opsRESTCall(t, cli, update, http.MethodPut, "/x", edit(nil), autoAdminClaims, "9999")
		assert.Equal(t, http.StatusNotFound, code)
	})

	t.Run("an admin's edit is checked against the owner's permissions", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, update, http.MethodPut, "/x", edit(map[string]interface{}{"op_id": "container.restart"}), autoAdminClaims, id)
		assert.Equal(t, http.StatusForbidden, code, string(body))
		assert.Equal(t, "container.start", reload().OpID, "an administrator cannot lend their rights to someone else's rule")
	})

	t.Run("a deactivated owner's rule cannot be edited into anything", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&AutomationRule{}).Where("id = ?", starterRule.ID).Update("owner_user_id", mcpDeactivated).Error)
		code, _ := opsRESTCall(t, cli, update, http.MethodPut, "/x", edit(nil), autoAdminClaims, id)
		assert.Equal(t, http.StatusForbidden, code)
		require.NoError(t, db.GormDB.Model(&AutomationRule{}).Where("id = ?", starterRule.ID).Update("owner_user_id", mcpStarter).Error)
	})

	t.Run("a live rule that is changed goes back to dry-run, a retuned one does not", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, toggle, http.MethodPost, "/x", `{"dry_run":false}`, autoStarterClaims, id)
		require.Equal(t, http.StatusOK, code, string(body))
		require.False(t, reload().DryRun)

		code, body = opsRESTCall(t, cli, update, http.MethodPut, "/x", edit(map[string]interface{}{"name": "start web 2", "cooldown_seconds": 1200, "max_attempts_per_hour": 5}), autoStarterClaims, id)
		require.Equal(t, http.StatusOK, code, string(body))
		var v ruleView
		autoDecode(t, body, &v)
		assert.False(t, v.DryRun, "only timing limits changed: the rule stays live")
		assert.Empty(t, v.Notice)

		code, body = opsRESTCall(t, cli, update, http.MethodPut, "/x", edit(map[string]interface{}{"name": "start web 2", "scope": map[string]string{"container_regex": "^w"}}), autoStarterClaims, id)
		require.Equal(t, http.StatusOK, code, string(body))
		autoDecode(t, body, &v)
		assert.True(t, v.DryRun, "a different scope is a different rule")
		assert.Contains(t, v.Notice, "dry-run")
		assert.True(t, reload().DryRun)

		require.NoError(t, db.GormDB.Model(&AutomationRule{}).Where("id = ?", starterRule.ID).Update("dry_run", false).Error)
		code, body = opsRESTCall(t, cli, update, http.MethodPut, "/x", edit(map[string]interface{}{"name": "start web 2", "scope": map[string]string{"container_regex": "^w"}, "prod_opt_in": true}), autoStarterClaims, id)
		require.Equal(t, http.StatusOK, code, string(body))
		assert.True(t, reload().DryRun, "widening a rule to production also re-arms dry-run")
	})

	t.Run("a rule can be switched off and on without touching anything else", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, update, http.MethodPut, "/x", edit(map[string]interface{}{"name": "start web 2", "scope": map[string]string{"container_regex": "^w"}, "prod_opt_in": true, "enabled": false}), autoStarterClaims, id)
		require.Equal(t, http.StatusOK, code, string(body))
		var v ruleView
		autoDecode(t, body, &v)
		assert.False(t, v.Enabled)
		assert.Equal(t, ruleStatusDisabled, v.Status)
	})

	t.Run("a duplicate name is refused", func(t *testing.T) {
		other := autoPostRule(t, cli, autoStarterClaims, map[string]interface{}{"name": "other", "op_id": "container.start"})
		code, body := opsRESTCall(t, cli, update, http.MethodPut, "/x", edit(map[string]interface{}{"name": "other", "scope": map[string]string{"container_regex": "^w"}}), autoStarterClaims, id)
		assert.Equal(t, http.StatusConflict, code, string(body))
		assert.Equal(t, "start web 2", reload().Name)
		code, _ = opsRESTCall(t, cli, remove, http.MethodDelete, "/x", "", autoStarterClaims, fmt.Sprint(other.ID))
		assert.Equal(t, http.StatusNoContent, code)
	})

	t.Run("delete removes the rule, its log and its breaker item", func(t *testing.T) {
		require.NoError(t, db.GormDB.Create(&AutomationLog{RuleID: starterRule.ID, Time: time.Now(), Subject: "web", Decision: autoDecisionFired}).Error)
		_, err := RaiseAttention(AttentionInput{Key: autoBreakerKey(starterRule.ID), Kind: "automation", Source: "automation", Severity: AttentionHigh, Title: "stopped"})
		require.NoError(t, err)

		code, _ := opsRESTCall(t, cli, remove, http.MethodDelete, "/x", "", autoStarterClaims, id)
		assert.Equal(t, http.StatusNoContent, code)
		var rules, logs int64
		db.GormDB.Model(&AutomationRule{}).Where("id = ?", starterRule.ID).Count(&rules)
		db.GormDB.Model(&AutomationLog{}).Where("rule_id = ?", starterRule.ID).Count(&logs)
		assert.Zero(t, rules)
		assert.Zero(t, logs)
		var item AttentionItem
		require.NoError(t, db.GormDB.Where("item_key = ?", autoBreakerKey(starterRule.ID)).First(&item).Error)
		assert.Equal(t, AttentionResolved, item.Status)
		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "AUTOMATION_RULE_DELETE").First(&audit).Error)

		code, _ = opsRESTCall(t, cli, remove, http.MethodDelete, "/x", "", autoStarterClaims, id)
		assert.Equal(t, http.StatusNotFound, code, "a replayed delete is a clean 404")
	})
}

func TestRuleREST_DryRunToggle(t *testing.T) {
	opsTestEnv(t)
	od, cli := newOpsDocker(t)
	toggle := handlePOSTRuleDryRunToggle(cli)
	rule := autoPostRule(t, cli, autoStarterClaims, map[string]interface{}{"name": "start web", "op_id": "container.start", "trigger_type": "exit_nonzero"})
	id := fmt.Sprint(rule.ID)
	state := func() bool {
		var row AutomationRule
		require.NoError(t, db.GormDB.First(&row, rule.ID).Error)
		return row.DryRun
	}
	require.True(t, state(), "a new rule is in dry-run")

	t.Run("the owner switches it on", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, toggle, http.MethodPost, "/x", `{"dry_run":false}`, autoStarterClaims, id)
		require.Equal(t, http.StatusOK, code, string(body))
		var v ruleView
		autoDecode(t, body, &v)
		assert.False(t, v.DryRun)
		assert.Equal(t, ruleStatusLive, v.Status)
		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "AUTOMATION_RULE_LIVE").First(&audit).Error)
		assert.Contains(t, audit.Message, "start web")
	})

	t.Run("asking for the state it already has changes nothing", func(t *testing.T) {
		code, _ := opsRESTCall(t, cli, toggle, http.MethodPost, "/x", `{"dry_run":false}`, autoStarterClaims, id)
		assert.Equal(t, http.StatusOK, code)
		assert.False(t, state())
	})

	t.Run("an empty body flips it", func(t *testing.T) {
		code, _ := opsRESTCall(t, cli, toggle, http.MethodPost, "/x", ``, autoAdminClaims, id)
		assert.Equal(t, http.StatusOK, code)
		assert.True(t, state(), "an administrator may manage any rule")
		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "AUTOMATION_RULE_DRY_RUN").First(&audit).Error)
	})

	t.Run("it cannot go live when the owner may no longer run the operation", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("can_start", false).Error)
		code, body := opsRESTCall(t, cli, toggle, http.MethodPost, "/x", `{"dry_run":false}`, autoAdminClaims, id)
		assert.Equal(t, http.StatusForbidden, code, string(body))
		assert.True(t, state())
		var denied int64
		db.GormDB.Model(&db.AuditLog{}).Where("action = ? AND status = ?", "AUTOMATION_RULE_LIVE", "Forbidden").Count(&denied)
		assert.EqualValues(t, 1, denied)

		code, _ = opsRESTCall(t, cli, toggle, http.MethodPost, "/x", `{"dry_run":true}`, autoAdminClaims, id)
		assert.Equal(t, http.StatusOK, code, "going back to dry-run is always allowed")
	})

	t.Run("it cannot go live for a deactivated owner or a vanished operation", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&AutomationRule{}).Where("id = ?", rule.ID).Update("owner_user_id", mcpDeactivated).Error)
		code, _ := opsRESTCall(t, cli, toggle, http.MethodPost, "/x", `{"dry_run":false}`, autoAdminClaims, id)
		assert.Equal(t, http.StatusForbidden, code)
		require.NoError(t, db.GormDB.Model(&AutomationRule{}).Where("id = ?", rule.ID).Updates(map[string]interface{}{"owner_user_id": mcpAdmin, "op_id": "container.vanished"}).Error)
		code, _ = opsRESTCall(t, cli, toggle, http.MethodPost, "/x", `{"dry_run":false}`, autoAdminClaims, id)
		assert.Equal(t, http.StatusConflict, code)
	})

	t.Run("a notify-only rule needs no operation to go live", func(t *testing.T) {
		v := autoPostRule(t, cli, autoObserverClaims, map[string]interface{}{"name": "escalate", "trigger_type": "restart_loop", "op_id": "", "params": map[string]string{}, "notify_human": true})
		code, body := opsRESTCall(t, cli, toggle, http.MethodPost, "/x", `{"dry_run":false}`, autoObserverClaims, fmt.Sprint(v.ID))
		assert.Equal(t, http.StatusOK, code, string(body))
	})

	t.Run("malformed and oversized bodies", func(t *testing.T) {
		code, _ := opsRESTCall(t, cli, toggle, http.MethodPost, "/x", `{"dry_run":`, autoAdminClaims, id)
		assert.Equal(t, http.StatusBadRequest, code)
		code, _ = opsRESTCall(t, cli, toggle, http.MethodPost, "/x", `{"dry_run":"`+strings.Repeat("x", automationBodyLimit)+`"}`, autoAdminClaims, id)
		assert.Equal(t, http.StatusRequestEntityTooLarge, code)
	})
	assert.Empty(t, od.recorded(), "switching a rule on does not run it")
}

func TestRuleREST_ResetBreaker(t *testing.T) {
	rig := newAutoEngineRig(t)
	cli := (*client.Client)(nil)
	reset := handlePOSTRuleResetBreaker()
	ruleClock = rig.clock.Now
	t.Cleanup(func() { ruleClock = time.Now })

	rule := autoSeedRule(t, AutomationRule{Name: "heal web", OwnerUserID: mcpStarter, OpID: "container.start", TriggerType: trigOOM, CooldownSeconds: 30, MaxAttemptsPerHour: 2, BreakerThreshold: 10}, true, false)
	id := fmt.Sprint(rule.ID)
	for i := 0; i < 3; i++ {
		rig.fire("oom", "web", nil)
		rig.advance(time.Minute)
	}
	require.Equal(t, 2, rig.runner.count())
	require.Equal(t, autoBreakerOpen, autoReloadRule(t, rule.ID).BreakerState)
	var item AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", autoBreakerKey(rule.ID)).First(&item).Error)
	require.Equal(t, AttentionOpen, item.Status)

	t.Run("only the owner or an administrator may reset it", func(t *testing.T) {
		code, _ := opsRESTCall(t, cli, reset, http.MethodPost, "/x", "", autoObserverClaims, id)
		assert.Equal(t, http.StatusNotFound, code)
		code, _ = opsRESTCall(t, cli, reset, http.MethodPost, "/x", "", autoStarterClaims, "abc")
		assert.Equal(t, http.StatusBadRequest, code)
		assert.Equal(t, autoBreakerOpen, autoReloadRule(t, rule.ID).BreakerState)
	})

	t.Run("the owner resets it", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, reset, http.MethodPost, "/x", "", autoStarterClaims, id)
		require.Equal(t, http.StatusOK, code, string(body))
		var v ruleView
		autoDecode(t, body, &v)
		assert.Equal(t, autoBreakerClosed, v.BreakerState)
		assert.Nil(t, v.BreakerOpenedAt)
		assert.Zero(t, v.ConsecutiveFailures)
		require.NoError(t, db.GormDB.Where("item_key = ?", autoBreakerKey(rule.ID)).First(&item).Error)
		assert.Equal(t, AttentionResolved, item.Status, "the escalation is closed with the breaker")
		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "AUTOMATION_BREAKER_RESET").First(&audit).Error)
	})

	t.Run("the rule starts afresh: earlier attempts no longer count against it", func(t *testing.T) {
		rig.fire("oom", "web", nil)
		assert.Equal(t, 3, rig.runner.count(), "it acts at once, although two attempts were made in the last hour")
		rig.advance(time.Minute)
		rig.fire("oom", "web", nil)
		assert.Equal(t, 4, rig.runner.count())
		rig.advance(time.Minute)
		rig.fire("oom", "web", nil)
		assert.Equal(t, 4, rig.runner.count(), "the limit applies again to what happened since the reset")
		assert.Equal(t, autoBreakerOpen, autoReloadRule(t, rule.ID).BreakerState)
	})
}

func TestAutomationLogREST(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)
	logs := handleGETAutomationLog()
	now := time.Now()

	adminRule := autoSeedRule(t, AutomationRule{Name: "admin rule", OwnerUserID: mcpAdmin}, true, false)
	observerRule := autoSeedRule(t, AutomationRule{Name: "observer rule", OwnerUserID: mcpObserver, OpID: "", NotifyHuman: true}, true, false)
	seed := func(rule AutomationRule, subject, decision string, ago time.Duration) AutomationLog {
		row := AutomationLog{RuleID: rule.ID, Time: now.Add(-ago), Subject: subject, TriggerType: trigOOM, Decision: decision, Message: "about " + subject,
			TriggerEvidenceJSON: `{"container":"` + subject + `","reason":"killed"}`}
		require.NoError(t, db.GormDB.Create(&row).Error)
		return row
	}
	seed(adminRule, "web", autoDecisionFired, 5*time.Minute)
	seed(adminRule, "db", autoDecisionDryRun, 4*time.Minute)
	seed(observerRule, "db", autoDecisionDryRun, 3*time.Minute)
	seed(observerRule, "web", autoDecisionSkippedCooldown, 2*time.Minute)
	seed(observerRule, "spoke-1/db", autoDecisionDryRun, 90*time.Second)
	seed(observerRule, "spoke-1/web", autoDecisionDryRun, 80*time.Second)
	seed(observerRule, "system", autoDecisionFailed, time.Minute)

	fetch := func(claims *UserClaims, query string) (int, []automationLogView) {
		code, body := opsRESTCall(t, cli, logs, http.MethodGet, "/automation/log"+query, "", claims, "")
		var views []automationLogView
		if code == http.StatusOK {
			autoDecode(t, body, &views)
		}
		return code, views
	}
	subjects := func(views []automationLogView) []string {
		var out []string
		for _, v := range views {
			out = append(out, v.Subject)
		}
		return out
	}

	t.Run("an administrator sees every rule's decisions, newest first", func(t *testing.T) {
		code, views := fetch(autoAdminClaims, "")
		require.Equal(t, http.StatusOK, code)
		assert.Equal(t, []string{"system", "spoke-1/web", "spoke-1/db", "web", "db", "db", "web"}, subjects(views))
		assert.Equal(t, "observer rule", views[0].RuleName)
		assert.Equal(t, "killed", views[len(views)-1].Evidence["reason"])
	})

	t.Run("an owner sees their own rules, and not what concerns containers they cannot see", func(t *testing.T) {
		code, views := fetch(autoObserverClaims, "")
		require.Equal(t, http.StatusOK, code)
		assert.Equal(t, []string{"system", "spoke-1/web", "web"}, subjects(views), "a restricted account does not learn that the db container exists")
		for _, v := range views {
			assert.Equal(t, "observer rule", v.RuleName)
		}
	})

	t.Run("an account without rules sees nothing", func(t *testing.T) {
		code, views := fetch(autoStarterClaims, "")
		require.Equal(t, http.StatusOK, code)
		assert.Empty(t, views)
	})

	t.Run("filters", func(t *testing.T) {
		_, views := fetch(autoAdminClaims, fmt.Sprintf("?rule_id=%d", adminRule.ID))
		assert.Equal(t, []string{"db", "web"}, subjects(views))
		_, views = fetch(autoAdminClaims, "?decision=dry_run")
		assert.Len(t, views, 4)
		_, views = fetch(autoAdminClaims, "?limit=2")
		assert.Equal(t, []string{"system", "spoke-1/web"}, subjects(views))
		_, views = fetch(autoAdminClaims, fmt.Sprintf("?limit=2&before=%d", views[1].ID))
		assert.Equal(t, []string{"spoke-1/db", "web"}, subjects(views))
		_, views = fetch(autoAdminClaims, "?limit=0")
		assert.Len(t, views, 7, "an unusable limit falls back to the default")
	})

	t.Run("hostile parameters", func(t *testing.T) {
		code, _ := fetch(autoStarterClaims, fmt.Sprintf("?rule_id=%d", adminRule.ID))
		assert.Equal(t, http.StatusNotFound, code, "someone else's rule is not found")
		for _, query := range []string{"?rule_id=abc", "?rule_id=0", "?rule_id=1%27%20OR%201=1", "?before=-3", "?decision=fired%27%3B--", "?decision=exploded"} {
			code, _ := fetch(autoAdminClaims, query)
			assert.Equal(t, http.StatusBadRequest, code, query)
		}
		code, _ = fetch(autoAdminClaims, "?rule_id=9999")
		assert.Equal(t, http.StatusNotFound, code)
	})
}

func TestAutomationTemplatesAndTriggersREST(t *testing.T) {
	opsTestEnv(t)
	_, cli := newOpsDocker(t)

	t.Run("every template is a valid rule for someone who may run its operation", func(t *testing.T) {
		templates := automationTemplates()
		require.Len(t, templates, 4)
		seen := map[string]bool{}
		for _, tpl := range templates {
			assert.False(t, seen[tpl.ID], "template ids are unique")
			seen[tpl.ID] = true
			assert.NotEmpty(t, tpl.Details, tpl.ID)
			_, aerr := validateRuleRequest(context.Background(), cli, &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true}, tpl.Rule)
			assert.Nil(t, aerr, tpl.ID)
		}
		assert.Equal(t, "image.prune_dangling", templates[2].Rule.OpID, "the disk template uses the dangling-image clean-up")
		assert.Equal(t, 85, templates[2].Rule.TriggerParams.Percent)
		assert.Equal(t, 3, templates[0].Rule.TriggerParams.Minutes, "autoheal waits 3 unhealthy minutes")
		assert.True(t, templates[1].Rule.NotifyHuman, "the out-of-memory template also raises an attention item")
		assert.Empty(t, templates[3].Rule.OpID, "the restart-loop template only notifies")
	})

	t.Run("availability follows the caller's permissions", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, handleGETAutomationTemplates(), http.MethodGet, "/automation/templates", "", autoObserverClaims, "")
		require.Equal(t, http.StatusOK, code)
		var views []templateView
		autoDecode(t, body, &views)
		require.Len(t, views, 4)
		avail := map[string]bool{}
		for _, v := range views {
			avail[v.ID] = v.Available
			if !v.Available {
				assert.NotEmpty(t, v.Reason, v.ID)
			}
		}
		assert.Equal(t, map[string]bool{"autoheal-unhealthy": false, "restart-after-oom": false, "clean-disk-85": false, "restart-loop-escalate": true}, avail)

		code, body = opsRESTCall(t, cli, handleGETAutomationTemplates(), http.MethodGet, "/automation/templates", "", autoAdminClaims, "")
		require.Equal(t, http.StatusOK, code)
		autoDecode(t, body, &views)
		for _, v := range views {
			assert.True(t, v.Available, v.ID)
		}
	})

	t.Run("triggers list their defaults and whether they apply here", func(t *testing.T) {
		code, body := opsRESTCall(t, cli, handleGETAutomationTriggers(), http.MethodGet, "/automation/triggers", "", autoObserverClaims, "")
		require.Equal(t, http.StatusOK, code)
		var views []triggerView
		autoDecode(t, body, &views)
		require.Len(t, views, len(autoTriggerTypes))
		avail := map[string]bool{}
		for _, v := range views {
			avail[v.Type] = v.Available
		}
		assert.True(t, avail[trigOOM])
		assert.False(t, avail[trigNodeOffline], "node rules need hub mode")
		LighthouseMode = "hub"
		_, body = opsRESTCall(t, cli, handleGETAutomationTriggers(), http.MethodGet, "/automation/triggers", "", autoObserverClaims, "")
		autoDecode(t, body, &views)
		for _, v := range views {
			assert.True(t, v.Available, v.Type)
		}
	})
}

func TestAutomationRuleMCPTool(t *testing.T) {
	opsTestEnv(t)
	autoSeedRule(t, AutomationRule{Name: "admin rule", OwnerUserID: mcpAdmin}, true, false)
	autoSeedRule(t, AutomationRule{Name: "starter rule", OwnerUserID: mcpStarter, OpID: "container.start"}, true, true)

	res, err := mcpListAutomationRulesHandler()(mcpCtx(mcpStarter), mockMCPRequestWithMap("list_automation_rules", nil))
	require.NoError(t, err)
	require.False(t, res.IsError, resultText(res))
	assert.Contains(t, resultText(res), "starter rule")
	assert.NotContains(t, resultText(res), "admin rule", "agents see what their account owns")
	assert.Contains(t, resultText(res), `"status": "dry_run"`)

	res, err = mcpListAutomationRulesHandler()(mcpCtx(mcpAdmin), mockMCPRequestWithMap("list_automation_rules", nil))
	require.NoError(t, err)
	assert.Contains(t, resultText(res), "admin rule")
	assert.Contains(t, resultText(res), "starter rule")

	for name, ctx := range map[string]context.Context{"no claims": context.Background(), "unknown user": mcpCtx(mcpUnknown), "deactivated user": mcpCtx(mcpDeactivated)} {
		res, err = mcpListAutomationRulesHandler()(ctx, mockMCPRequestWithMap("list_automation_rules", nil))
		require.NoError(t, err, name)
		assert.True(t, res.IsError, name)
		assert.Contains(t, resultText(res), "Unauthorized", name)
	}
}

func TestRuleView_OwnerCanRunFollowsTheOwnersLivePermissions(t *testing.T) {
	opsTestEnv(t)
	autoSeedRule(t, AutomationRule{Name: "start", OwnerUserID: mcpStarter, OpID: "container.start"}, true, false)
	autoSeedRule(t, AutomationRule{Name: "vanished", OwnerUserID: mcpAdmin, OpID: "container.vanished"}, true, false)
	autoSeedRule(t, AutomationRule{Name: "gone", OwnerUserID: mcpDeactivated}, true, false)

	canRun := func() map[string]bool {
		views, err := listRuleViews(&UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true})
		require.NoError(t, err)
		out := map[string]bool{}
		for _, v := range views {
			out[v.Name] = v.OwnerCanRun
		}
		return out
	}
	assert.Equal(t, map[string]bool{"start": true, "vanished": false, "gone": false}, canRun())
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpStarter).Update("can_start", false).Error)
	assert.False(t, canRun()["start"], "the page shows a rule whose owner lost the right as one that cannot run")
}
