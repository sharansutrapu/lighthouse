package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var covPolicyNames = map[int]string{
	mcpAdmin: "admin", mcpObserver: "observer", mcpDeployer: "deployer", mcpEditor: "editor",
	mcpStarter: "starter", mcpHealth: "health", mcpDeleter: "deleter", mcpTeamDeploy: "teamdeployer",
	mcpShellUser: "shelluser", mcpDeactivated: "gone",
}

// covPolicyUserTeammate is a second member of team 1 ("deployers").
const covPolicyUserTeammate = 42

// covPolicyCall invokes handler as userID (<=0 means no claims). The claims are
// deliberately over-privileged so the live database record must win.
func covPolicyCall(t *testing.T, handler echo.HandlerFunc, method, target, body string, userID int, params map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	_, c, rec := newJSONRequestG(method, target, body)
	if len(params) > 0 {
		names := make([]string, 0, len(params))
		vals := make([]string, 0, len(params))
		for k, v := range params {
			names = append(names, k)
			vals = append(vals, v)
		}
		c.SetParamNames(names...)
		c.SetParamValues(vals...)
	}
	if userID > 0 {
		name := covPolicyNames[userID]
		if name == "" {
			name = "ghost"
		}
		mockClaimsContext(c, &UserClaims{
			ID: userID, Username: name, IsAdmin: true, CanStart: true, CanStop: true, CanRestart: true,
			CanDelete: true, CanCreateDeployments: true, CanEditDeployments: true, CanDeleteDeployments: true,
		})
	}
	require.NoError(t, handler(c))
	return rec
}

func covPolicyDecode(t *testing.T, rec *httptest.ResponseRecorder, dst interface{}) {
	t.Helper()
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), dst), "body=%s", rec.Body.String())
}

func covPolicyErr(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var out map[string]string
	covPolicyDecode(t, rec, &out)
	return out["error"]
}

func covPolicyAuditCount(t *testing.T, action string) int {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("action = ?", action).Count(&n).Error)
	return int(n)
}

func covPolicyEnv(t *testing.T) {
	t.Helper()
	policyTestEnv(t)
	teamID := uint(1)
	require.NoError(t, db.GormDB.Create(&db.User{
		ID: covPolicyUserTeammate, Username: "teammate", Email: "teammate@t", IsActive: true, TeamID: &teamID,
	}).Error)
}

func covPolicyID(id uint) map[string]string { return map[string]string{"id": fmt.Sprint(id)} }

const covPolicyRuleBody = `{"id":"custom.no_root","title":"No root","description":"d","enabled":true,"effect":"deny",` +
	`"applies_to":["create","compose"],"when":{"field":"user","op":"in","value":["root","0"]},"message":"no root","remediation":"use uid 1000"}`

type covPolicyRoute struct {
	name    string
	handler echo.HandlerFunc
	method  string
	body    string
	params  map[string]string
	admin   bool
}

func covPolicyRoutes() []covPolicyRoute {
	idp := map[string]string{"id": "1"}
	return []covPolicyRoute{
		{"GET config", handleGETPolicyConfig(), http.MethodGet, "", nil, false},
		{"PUT config", handlePUTPolicyConfig(), http.MethodPut, `{"profile":"safe"}`, nil, true},
		{"GET rules", handleGETPolicyRules(), http.MethodGet, "", nil, false},
		{"POST rule", handlePOSTPolicyRule(), http.MethodPost, covPolicyRuleBody, nil, true},
		{"PUT rule", handlePUTPolicyRule(), http.MethodPut, covPolicyRuleBody, map[string]string{"id": "custom.no_root"}, true},
		{"DELETE rule", handleDELETEPolicyRule(), http.MethodDelete, "", map[string]string{"id": "custom.no_root"}, true},
		{"GET overrides", handleGETPolicyOverrides(), http.MethodGet, "", nil, true},
		{"PUT override", handlePUTPolicyOverride(), http.MethodPut, `{"scope_type":"env","scope_value":"prod","rule_id":"policy.no_privileged"}`, nil, true},
		{"DELETE override", handleDELETEPolicyOverride(), http.MethodDelete, "", idp, true},
		{"GET quotas", handleGETPolicyQuotas(nil), http.MethodGet, "", nil, false},
		{"PUT quota", handlePUTPolicyQuota(), http.MethodPut, `{"max_containers":3}`, map[string]string{"teamId": "1"}, true},
		{"POST simulate", handlePOSTPolicySimulate(nil), http.MethodPost, `{"create_request":{"image":"nginx:1.25"}}`, nil, false},
		{"GET approvals", handleGETApprovals(), http.MethodGet, "", nil, false},
		{"POST approval request", handlePOSTApprovalRequest(), http.MethodPost, `{"op_id":"x.y"}`, nil, false},
		{"POST approve", handlePOSTApprovalDecide(true), http.MethodPost, `{}`, idp, false},
		{"POST deny", handlePOSTApprovalDecide(false), http.MethodPost, `{}`, idp, false},
		{"GET break-glass", handleGETBreakGlass(), http.MethodGet, "", nil, false},
		{"POST break-glass request", handlePOSTBreakGlassRequest(), http.MethodPost, `{"scope":"all-policy","reason":"r"}`, nil, false},
		{"POST break-glass grant", handlePOSTBreakGlassGrant(), http.MethodPost, `{}`, idp, true},
		{"POST break-glass deny", handlePOSTBreakGlassDeny(), http.MethodPost, ``, idp, true},
		{"POST break-glass revoke", handlePOSTBreakGlassRevoke(), http.MethodPost, ``, idp, false},
	}
}

func TestCovPolicyAuthMatrixAndNoSideEffects(t *testing.T) {
	covPolicyEnv(t)

	for _, rt := range covPolicyRoutes() {
		t.Run(rt.name, func(t *testing.T) {
			rec := covPolicyCall(t, rt.handler, rt.method, "/x", rt.body, 0, rt.params)
			assert.Equal(t, http.StatusUnauthorized, rec.Code, "no claims")
			assert.Equal(t, "Authentication required", covPolicyErr(t, rec))

			rec = covPolicyCall(t, rt.handler, rt.method, "/x", rt.body, mcpUnknown, rt.params)
			assert.Equal(t, http.StatusUnauthorized, rec.Code, "claims for a user that no longer exists")

			rec = covPolicyCall(t, rt.handler, rt.method, "/x", rt.body, mcpDeactivated, rt.params)
			assert.Equal(t, http.StatusForbidden, rec.Code, "deactivated admin")
			assert.Equal(t, "Account is not active", covPolicyErr(t, rec))

			if rt.admin {
				rec = covPolicyCall(t, rt.handler, rt.method, "/x", rt.body, mcpDeployer, rt.params)
				assert.Equal(t, http.StatusForbidden, rec.Code, "non-admin")
				assert.Equal(t, "Admin access required", covPolicyErr(t, rec))
			}
		})
	}

	// None of the rejected calls may have mutated state or written policy audit rows.
	for _, model := range []interface{}{&PolicyRuleRecord{}, &PolicyOverride{}, &PolicyTeamQuota{}, &ApprovalRequest{}, &ElevationGrant{}} {
		var n int64
		require.NoError(t, db.GormDB.Model(model).Count(&n).Error)
		assert.Zero(t, n, "%T", model)
	}
	var audits int64
	require.NoError(t, db.GormDB.Model(&db.AuditLog{}).
		Where("action LIKE 'POLICY_%' OR action LIKE 'APPROVAL_%' OR action LIKE 'BREAK_GLASS_%'").Count(&audits).Error)
	assert.Zero(t, audits)
}

func TestCovPolicyConfig(t *testing.T) {
	covPolicyEnv(t)
	get := func(user int) policyConfigView {
		rec := covPolicyCall(t, handleGETPolicyConfig(), http.MethodGet, "/api/policy/config", "", user, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var v policyConfigView
		covPolicyDecode(t, rec, &v)
		return v
	}
	put := func(body string) *httptest.ResponseRecorder {
		return covPolicyCall(t, handlePUTPolicyConfig(), http.MethodPut, "/api/policy/config", body, mcpAdmin, nil)
	}

	def := get(mcpObserver) // any authenticated user may read
	assert.Equal(t, policyProfileBalanced, def.Profile)
	assert.False(t, def.AdminExempt)
	assert.False(t, def.TeamApprovers)
	assert.NotNil(t, def.HostBindAllowlist, "allow-lists are always arrays")
	assert.Empty(t, def.RegistryAllowlist)

	t.Run("invalid bodies are rejected without changes", func(t *testing.T) {
		for name, tc := range map[string]struct{ body, wantErr string }{
			"malformed json":        {`{"profile":`, "Invalid request body"},
			"not an object":         {`[1]`, "Invalid request body"},
			"empty body":            {``, "Invalid request body"},
			"unknown field":         {`{"profile":"safe","bogus":1}`, "Unknown setting field: bogus"},
			"profile not string":    {`{"profile":5}`, "profile must be a string"},
			"profile unknown":       {`{"profile":"paranoid"}`, "profile must be safe, balanced, or open"},
			"admin_exempt not bool": {`{"admin_exempt":"yes"}`, "admin_exempt must be a boolean"},
			"team_approvers bad":    {`{"team_approvers":1}`, "team_approvers must be a boolean"},
			"host allowlist bad":    {`{"host_bind_allowlist":"/srv"}`, "host_bind_allowlist must be a list of strings"},
			"registry allowlist":    {`{"registry_allowlist":[1]}`, "registry_allowlist must be a list of strings"},
			"oversized":             {`{"profile":"` + strings.Repeat("a", policyMaxBodyBytes+10) + `"}`, "Invalid request body"},
		} {
			rec := put(tc.body)
			assert.Equal(t, http.StatusBadRequest, rec.Code, name)
			assert.Equal(t, tc.wantErr, covPolicyErr(t, rec), name)
		}
		assert.Equal(t, def, get(mcpAdmin))
		assert.Zero(t, covPolicyAuditCount(t, "POLICY_CONFIG_UPDATE"))
	})

	t.Run("profile change resets admin_exempt to the profile default", func(t *testing.T) {
		rec := put(`{"profile":" OPEN ","team_approvers":true}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var v policyConfigView
		covPolicyDecode(t, rec, &v)
		assert.Equal(t, policyProfileOpen, v.Profile)
		assert.True(t, v.AdminExempt, "open profile defaults to admin_exempt")
		assert.True(t, v.TeamApprovers)
		assert.Equal(t, v, get(mcpObserver))

		rec = put(`{"admin_exempt":false}`)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.False(t, get(mcpAdmin).AdminExempt, "explicit override beats the default")

		rec = put(`{"profile":"safe"}`)
		require.Equal(t, http.StatusOK, rec.Code)
		v = get(mcpAdmin)
		assert.Equal(t, policyProfileSafe, v.Profile)
		assert.False(t, v.AdminExempt)
		assert.True(t, v.TeamApprovers, "unrelated settings are left alone")

		rec = put(`{"profile":"open","admin_exempt":false}`)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.False(t, get(mcpAdmin).AdminExempt, "profile and admin_exempt together keep the explicit value")
		assert.Equal(t, 4, covPolicyAuditCount(t, "POLICY_CONFIG_UPDATE"))
	})

	t.Run("allow-lists are trimmed, deduplicated, filtered and capped", func(t *testing.T) {
		many := make([]string, 0, 150)
		for i := 0; i < 150; i++ {
			many = append(many, fmt.Sprintf("/srv/%d", i))
		}
		manyJSON := `["` + strings.Join(many, `","`) + `"]`
		rec := put(`{"host_bind_allowlist":[" /srv/a ","/srv/a","","  ","/srv/b","` + strings.Repeat("x", 513) + `"],"registry_allowlist":["ghcr.io","ghcr.io"]}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		v := get(mcpAdmin)
		assert.Equal(t, []string{"/srv/a", "/srv/b"}, v.HostBindAllowlist)
		assert.Equal(t, []string{"ghcr.io"}, v.RegistryAllowlist)

		rec = put(`{"host_bind_allowlist":` + manyJSON + `}`)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Len(t, get(mcpAdmin).HostBindAllowlist, 100)

		rec = put(`{"host_bind_allowlist":[],"registry_allowlist":null}`)
		require.Equal(t, http.StatusOK, rec.Code)
		v = get(mcpAdmin)
		assert.Empty(t, v.HostBindAllowlist)
		assert.NotNil(t, v.HostBindAllowlist)
		assert.Empty(t, v.RegistryAllowlist)
	})

	t.Run("allow-list data flow reaches evaluation", func(t *testing.T) {
		require.Equal(t, http.StatusOK, put(`{"profile":"balanced","host_bind_allowlist":["/srv/apps"]}`).Code)
		allowed := covPolicyCall(t, handlePOSTPolicySimulate(nil), http.MethodPost, "/s",
			`{"create_request":{"name":"a","image":"nginx:1.25","volumes":["/srv/apps/data:/data"],"memory_mb":64}}`, mcpDeployer, nil)
		require.Equal(t, http.StatusOK, allowed.Code, allowed.Body.String())
		var res PolicyEvalResult
		covPolicyDecode(t, allowed, &res)
		assert.True(t, res.Allowed, "bind under allow-list is permitted: %+v", res.Violations)
	})
}

func TestCovPolicyRulesLifecycle(t *testing.T) {
	covPolicyEnv(t)
	listRules := func() []PolicyRule {
		rec := covPolicyCall(t, handleGETPolicyRules(), http.MethodGet, "/api/policy/rules", "", mcpObserver, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var rules []PolicyRule
		covPolicyDecode(t, rec, &rules)
		return rules
	}
	findRule := func(id string) *PolicyRule {
		for _, r := range listRules() {
			if r.ID == id {
				r := r
				return &r
			}
		}
		return nil
	}
	post := func(body string) *httptest.ResponseRecorder {
		return covPolicyCall(t, handlePOSTPolicyRule(), http.MethodPost, "/api/policy/rules", body, mcpAdmin, nil)
	}
	put := func(id, body string) *httptest.ResponseRecorder {
		return covPolicyCall(t, handlePUTPolicyRule(), http.MethodPut, "/api/policy/rules/"+id, body, mcpAdmin, map[string]string{"id": id})
	}
	del := func(id string) *httptest.ResponseRecorder {
		return covPolicyCall(t, handleDELETEPolicyRule(), http.MethodDelete, "/api/policy/rules/"+id, "", mcpAdmin, map[string]string{"id": id})
	}

	builtins := policyBuiltInCatalog()
	require.NotEmpty(t, builtins)
	assert.Len(t, listRules(), len(builtins), "only built-in rules exist initially")

	t.Run("create validates the rule", func(t *testing.T) {
		deep := `{"field":"user","op":"equals","value":"x"}`
		for i := 0; i < policyMaxRuleDepth; i++ {
			deep = `{"not":` + deep + `}`
		}
		for name, tc := range map[string]struct {
			body       string
			wantStatus int
			wantErr    string
		}{
			"malformed":        {`{"id":`, 400, "Invalid request body"},
			"unknown field":    {`{"id":"a","title":"t","effect":"deny","when":{"field":"user","op":"exists"},"extra":1}`, 400, "Invalid request body"},
			"trailing data":    {covPolicyRuleBody + `{}`, 400, "Invalid request body"},
			"oversized":        {`{"id":"a","title":"` + strings.Repeat("t", policyMaxBodyBytes) + `"}`, 413, "Request body is too large"},
			"missing id":       {`{"title":"t","effect":"deny","when":{"field":"user","op":"exists"}}`, 400, "rule id must be 1..80 characters"},
			"id too long":      {`{"id":"` + strings.Repeat("i", 81) + `","title":"t","effect":"deny","when":{"field":"user","op":"exists"}}`, 400, "rule id must be 1..80 characters"},
			"missing title":    {`{"id":"a","effect":"deny","when":{"field":"user","op":"exists"}}`, 400, "rule title is required"},
			"bad effect":       {`{"id":"a","title":"t","effect":"allow","when":{"field":"user","op":"exists"}}`, 400, `invalid rule effect "allow"`},
			"bad applies_to":   {`{"id":"a","title":"t","effect":"deny","applies_to":["bogus"],"when":{"field":"user","op":"exists"}}`, 400, `unknown applies_to action "bogus"`},
			"unknown field in": {`{"id":"a","title":"t","effect":"deny","when":{"field":"nope","op":"exists"}}`, 400, `unknown workload field "nope"`},
			"unknown op":       {`{"id":"a","title":"t","effect":"deny","when":{"field":"user","op":"regex"}}`, 400, `unknown condition operator "regex"`},
			"in needs list":    {`{"id":"a","title":"t","effect":"deny","when":{"field":"user","op":"in","value":"root"}}`, 400, `operator "in" requires a list value`},
			"empty when":       {`{"id":"a","title":"t","effect":"deny","when":{}}`, 400, "exactly one of"},
			"too deep":         {`{"id":"a","title":"t","effect":"deny","when":` + deep + `}`, 400, "nesting exceeds maximum depth"},
			"built-in id":      {`{"id":"policy.no_privileged","title":"t","effect":"deny","when":{"field":"user","op":"exists"}}`, 409, "Rule ID collides with built-in rule"},
		} {
			rec := post(tc.body)
			assert.Equal(t, tc.wantStatus, rec.Code, name)
			assert.Contains(t, covPolicyErr(t, rec), tc.wantErr, name)
		}
		assert.Len(t, listRules(), len(builtins))
		assert.Zero(t, covPolicyAuditCount(t, "POLICY_RULE_CREATE"))
	})

	t.Run("create, list, update and delete a custom rule", func(t *testing.T) {
		// built_in in the body must not let callers mint a "built-in" custom rule.
		rec := post(strings.Replace(covPolicyRuleBody, `"enabled":true`, `"built_in":true,"enabled":true`, 1))
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var created PolicyRule
		covPolicyDecode(t, rec, &created)
		assert.Equal(t, "custom.no_root", created.ID)
		assert.False(t, created.BuiltIn)

		var row PolicyRuleRecord
		require.NoError(t, db.GormDB.Where("rule_id = ?", "custom.no_root").First(&row).Error)
		assert.False(t, row.BuiltIn)
		assert.True(t, row.Enabled)
		assert.Equal(t, "deny", row.Effect)
		assert.Contains(t, row.AppliesToJSON, "compose")
		assert.Contains(t, row.WhenJSON, `"user"`)
		assert.Equal(t, 1, covPolicyAuditCount(t, "POLICY_RULE_CREATE"))

		got := findRule("custom.no_root")
		require.NotNil(t, got)
		assert.Equal(t, "No root", got.Title)
		assert.Equal(t, []string{"create", "compose"}, got.AppliesTo)
		assert.Equal(t, "use uid 1000", got.Remediation)

		dup := post(covPolicyRuleBody)
		assert.Equal(t, http.StatusConflict, dup.Code)
		assert.Equal(t, "A rule with that ID already exists", covPolicyErr(t, dup))

		// The stored rule is enforced by simulation.
		sim := covPolicyCall(t, handlePOSTPolicySimulate(nil), http.MethodPost, "/s", `{"create_request":{"name":"x","image":"nginx:1.25"},"project":"p"}`, mcpDeployer, nil)
		require.Equal(t, http.StatusOK, sim.Code)
		var res PolicyEvalResult
		covPolicyDecode(t, sim, &res)
		assert.False(t, policyHasViolation(res, "custom.no_root"), "no user set, rule does not match")

		// Update: URL id wins over the body id; body is validated.
		upd := put("custom.no_root", `{"id":"someone.else","title":"No root v2","enabled":false,"effect":"warn","applies_to":["update"],"when":{"field":"user","op":"equals","value":"root"}}`)
		require.Equal(t, http.StatusOK, upd.Code, upd.Body.String())
		var updated PolicyRule
		covPolicyDecode(t, upd, &updated)
		assert.Equal(t, "custom.no_root", updated.ID)
		got = findRule("custom.no_root")
		require.NotNil(t, got)
		assert.Equal(t, "No root v2", got.Title)
		assert.False(t, got.Enabled)
		assert.Equal(t, "warn", got.Effect)
		assert.Equal(t, []string{"update"}, got.AppliesTo)
		assert.Nil(t, findRule("someone.else"))
		var count int64
		db.GormDB.Model(&PolicyRuleRecord{}).Where("rule_id = ?", "custom.no_root").Count(&count)
		assert.EqualValues(t, 1, count)
		assert.Equal(t, 1, covPolicyAuditCount(t, "POLICY_RULE_UPDATE"))

		bad := put("custom.no_root", `{"title":"x","effect":"allow","when":{"field":"user","op":"exists"}}`)
		assert.Equal(t, http.StatusBadRequest, bad.Code)
		assert.Equal(t, "No root v2", findRule("custom.no_root").Title, "failed update leaves the rule unchanged")

		// Deleting also drops overrides attached to the rule.
		ovr := covPolicyCall(t, handlePUTPolicyOverride(), http.MethodPut, "/o",
			`{"scope_type":"project","scope_value":"billing","rule_id":"custom.no_root","enabled":true}`, mcpAdmin, nil)
		require.Equal(t, http.StatusOK, ovr.Code, ovr.Body.String())
		keep := covPolicyCall(t, handlePUTPolicyOverride(), http.MethodPut, "/o",
			`{"scope_type":"project","scope_value":"billing","rule_id":"policy.no_privileged","effect":"warn"}`, mcpAdmin, nil)
		require.Equal(t, http.StatusOK, keep.Code)

		rec = del("custom.no_root")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Nil(t, findRule("custom.no_root"))
		var left []PolicyOverride
		require.NoError(t, db.GormDB.Find(&left).Error)
		require.Len(t, left, 1)
		assert.Equal(t, "policy.no_privileged", left[0].RuleID)
		assert.Equal(t, 1, covPolicyAuditCount(t, "POLICY_RULE_DELETE"))

		again := del("custom.no_root")
		assert.Equal(t, http.StatusNotFound, again.Code)
		assert.Equal(t, "Policy rule not found", covPolicyErr(t, again))
	})

	t.Run("update validates id, body and existence", func(t *testing.T) {
		assert.Equal(t, "Invalid rule ID", covPolicyErr(t, put(strings.Repeat("i", 81), covPolicyRuleBody)))
		assert.Equal(t, "Invalid rule ID", covPolicyErr(t, covPolicyCall(t, handlePUTPolicyRule(), http.MethodPut, "/r", covPolicyRuleBody, mcpAdmin, map[string]string{"id": "  "})))
		rec := put("custom.no_root", `{"title":`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		rec = put("custom.no_root", `{"title":"t","unknown":true}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		rec = put("custom.never_created", covPolicyRuleBody)
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "Policy rule not found", covPolicyErr(t, rec))
		rec = put("policy.no_privileged", `{"enabled":true,"effect":"allow"}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "Invalid effect", covPolicyErr(t, rec))
	})

	t.Run("built-in rules can be toggled but not deleted", func(t *testing.T) {
		const id = "policy.no_privileged"
		before := findRule(id)
		require.NotNil(t, before)

		rec := put(id, `{"enabled":false}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var row PolicyRuleRecord
		covPolicyDecode(t, rec, &row)
		assert.True(t, row.BuiltIn)
		assert.False(t, row.Enabled)
		assert.Equal(t, policyEffectDeny, row.Effect, "effect defaults to deny")
		assert.Equal(t, before.Message, row.Message, "message defaults to the built-in text")
		assert.Equal(t, before.Remediation, row.Remediation)

		after := findRule(id)
		require.NotNil(t, after)
		assert.False(t, after.Enabled)
		assert.True(t, after.BuiltIn)

		// Second PUT upserts rather than duplicating.
		rec = put(id, `{"enabled":true,"effect":"warn","message":"custom msg","remediation":"custom fix"}`)
		require.Equal(t, http.StatusOK, rec.Code)
		after = findRule(id)
		assert.True(t, after.Enabled)
		assert.Equal(t, "warn", after.Effect)
		assert.Equal(t, "custom msg", after.Message)
		var count int64
		db.GormDB.Model(&PolicyRuleRecord{}).Where("rule_id = ?", id).Count(&count)
		assert.EqualValues(t, 1, count)
		assert.Equal(t, 3, covPolicyAuditCount(t, "POLICY_RULE_UPDATE"))

		rec = del(id)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, covPolicyErr(t, rec), "Built-in rules cannot be deleted")
		assert.NotNil(t, findRule(id))
	})

	t.Run("rule count limit", func(t *testing.T) {
		var n int64
		db.GormDB.Model(&PolicyRuleRecord{}).Count(&n)
		for i := int(n); i < policyMaxRules; i++ {
			require.NoError(t, db.GormDB.Create(&PolicyRuleRecord{RuleID: fmt.Sprintf("filler.%d", i), Effect: "warn"}).Error)
		}
		rec := post(strings.Replace(covPolicyRuleBody, "custom.no_root", "custom.one_too_many", 1))
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "Maximum rule limit reached", covPolicyErr(t, rec))
	})
}

func TestCovPolicyOverrides(t *testing.T) {
	covPolicyEnv(t)
	putOv := func(body string) *httptest.ResponseRecorder {
		return covPolicyCall(t, handlePUTPolicyOverride(), http.MethodPut, "/api/policy/overrides", body, mcpAdmin, nil)
	}
	listOv := func() []PolicyOverride {
		rec := covPolicyCall(t, handleGETPolicyOverrides(), http.MethodGet, "/api/policy/overrides", "", mcpAdmin, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out []PolicyOverride
		covPolicyDecode(t, rec, &out)
		return out
	}
	assert.Empty(t, listOv())

	t.Run("validation", func(t *testing.T) {
		long := strings.Repeat("v", 129)
		for name, tc := range map[string]struct{ body, wantErr string }{
			"malformed":          {`{"scope_type":`, "Invalid request body"},
			"unknown field":      {`{"scope_type":"env","scope_value":"prod","rule_id":"policy.no_privileged","x":1}`, "Invalid request body"},
			"bad scope type":     {`{"scope_type":"cluster","scope_value":"a","rule_id":"policy.no_privileged"}`, "scope_type must be"},
			"empty scope":        {`{"scope_type":"team","scope_value":"  ","rule_id":"policy.no_privileged"}`, "scope_value is required"},
			"scope too long":     {`{"scope_type":"team","scope_value":"` + long + `","rule_id":"policy.no_privileged"}`, "scope_value is required"},
			"missing rule":       {`{"scope_type":"team","scope_value":"a"}`, "rule_id is required"},
			"rule id too long":   {`{"scope_type":"team","scope_value":"a","rule_id":"` + strings.Repeat("r", 81) + `"}`, "rule_id is required"},
			"bad effect":         {`{"scope_type":"team","scope_value":"a","rule_id":"policy.no_privileged","effect":"allow"}`, "effect must be empty"},
			"unknown rule":       {`{"scope_type":"team","scope_value":"a","rule_id":"policy.nonexistent"}`, "rule_id does not match a policy rule"},
			"enabled not a bool": {`{"scope_type":"team","scope_value":"a","rule_id":"policy.no_privileged","enabled":"yes"}`, "Invalid request body"},
		} {
			rec := putOv(tc.body)
			assert.Equal(t, http.StatusBadRequest, rec.Code, name)
			assert.Contains(t, covPolicyErr(t, rec), tc.wantErr, name)
		}
		assert.Equal(t, http.StatusRequestEntityTooLarge,
			putOv(`{"scope_type":"team","scope_value":"`+strings.Repeat("v", 33<<10)+`","rule_id":"x"}`).Code)
		assert.Empty(t, listOv())
		assert.Zero(t, covPolicyAuditCount(t, "POLICY_OVERRIDE_UPDATE"))
	})

	t.Run("upsert normalises, persists explicit false and updates in place", func(t *testing.T) {
		rec := putOv(`{"scope_type":" ENV ","scope_value":" Production ","rule_id":"policy.no_privileged","enabled":false,"effect":" WARN "}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var ov PolicyOverride
		covPolicyDecode(t, rec, &ov)
		assert.Equal(t, "env", ov.ScopeType)
		assert.Equal(t, NormalizeEnvironment("Production"), ov.ScopeValue)
		require.NotNil(t, ov.Enabled)
		assert.False(t, *ov.Enabled)
		assert.Equal(t, "warn", ov.Effect)
		assert.NotZero(t, ov.ID)

		// Same key again flips enabled and clears effect without creating a second row.
		rec = putOv(`{"scope_type":"env","scope_value":"production","rule_id":"policy.no_privileged","enabled":true}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var ov2 PolicyOverride
		covPolicyDecode(t, rec, &ov2)
		assert.Equal(t, ov.ID, ov2.ID)
		require.NotNil(t, ov2.Enabled)
		assert.True(t, *ov2.Enabled)
		assert.Empty(t, ov2.Effect)

		// enabled omitted: effect-only override with no enable flag.
		rec = putOv(`{"scope_type":"team","scope_value":"deployers","rule_id":"policy.no_host_network","effect":"require_approval"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var ov3 PolicyOverride
		covPolicyDecode(t, rec, &ov3)
		assert.Nil(t, ov3.Enabled)

		all := listOv()
		require.Len(t, all, 2)
		assert.Equal(t, ov.ID, all[0].ID)
		assert.Equal(t, 3, covPolicyAuditCount(t, "POLICY_OVERRIDE_UPDATE"))
	})

	t.Run("override changes simulation results and delete restores them", func(t *testing.T) {
		sim := func() PolicyEvalResult {
			rec := covPolicyCall(t, handlePOSTPolicySimulate(nil), http.MethodPost, "/s",
				`{"create_request":{"name":"x","image":"nginx:1.25","network":"host","memory_mb":64}}`, mcpTeamDeploy, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var res PolicyEvalResult
			covPolicyDecode(t, rec, &res)
			return res
		}
		// ov3 above turned policy.no_host_network into require_approval for team "deployers".
		res := sim()
		assert.True(t, res.ApprovalRequired, "%+v", res)
		assert.False(t, policyHasViolation(res, "policy.no_host_network"))

		var disable PolicyOverride
		rec := putOv(`{"scope_type":"team","scope_value":"deployers","rule_id":"policy.no_host_network","enabled":false}`)
		require.Equal(t, http.StatusOK, rec.Code)
		covPolicyDecode(t, rec, &disable)
		res = sim()
		assert.False(t, res.ApprovalRequired)
		assert.False(t, policyHasViolation(res, "policy.no_host_network"))

		del := covPolicyCall(t, handleDELETEPolicyOverride(), http.MethodDelete, "/o", "", mcpAdmin, covPolicyID(disable.ID))
		require.Equal(t, http.StatusOK, del.Code, del.Body.String())
		assert.Equal(t, "Override deleted", covPolicyDecodeMsg(t, del))
		assert.Equal(t, 1, covPolicyAuditCount(t, "POLICY_OVERRIDE_DELETE"))
		var n int64
		db.GormDB.Model(&PolicyOverride{}).Where("id = ?", disable.ID).Count(&n)
		assert.Zero(t, n)
		assert.Len(t, listOv(), 1)
	})

	t.Run("delete rejects bad and unknown ids", func(t *testing.T) {
		for _, id := range []string{"abc", "-1", "", "0", "999999"} {
			rec := covPolicyCall(t, handleDELETEPolicyOverride(), http.MethodDelete, "/o", "", mcpAdmin, map[string]string{"id": id})
			assert.Equal(t, http.StatusNotFound, rec.Code, "id=%q", id)
			assert.Equal(t, "Override not found", covPolicyErr(t, rec))
		}
		assert.Len(t, listOv(), 1)
	})
}

func covPolicyDecodeMsg(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var out map[string]string
	covPolicyDecode(t, rec, &out)
	return out["message"]
}

func TestCovPolicyQuotas(t *testing.T) {
	covPolicyEnv(t)
	require.NoError(t, db.GormDB.Create(&db.Team{ID: 2, Name: "alpha", AllowedContainers: "^none$"}).Error)
	// Team 1's AllowedContainers pattern makes the mock "web" container count towards it.
	require.NoError(t, db.GormDB.Model(&db.Team{}).Where("id = ?", 1).Update("allowed_containers", "^web$").Error)
	_, cli := newMCPDocker(t)

	putQ := func(team, body string) *httptest.ResponseRecorder {
		return covPolicyCall(t, handlePUTPolicyQuota(), http.MethodPut, "/api/policy/quotas/"+team, body, mcpAdmin, map[string]string{"teamId": team})
	}
	getQ := func(user int, cli bool) []PolicyQuotaUsage {
		h := handleGETPolicyQuotas(nil)
		if cli {
			_, dc := newMCPDocker(t)
			h = handleGETPolicyQuotas(dc)
		}
		rec := covPolicyCall(t, h, http.MethodGet, "/api/policy/quotas", "", user, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out []PolicyQuotaUsage
		covPolicyDecode(t, rec, &out)
		return out
	}

	t.Run("update validation", func(t *testing.T) {
		for name, tc := range map[string]struct {
			team, body string
			status     int
			wantErr    string
		}{
			"non numeric team": {"abc", `{}`, 404, "Team not found"},
			"unknown team":     {"999", `{}`, 404, "Team not found"},
			"negative cont":    {"1", `{"max_containers":-1}`, 400, "cannot be negative"},
			"negative mem":     {"1", `{"max_memory_mb":-5}`, 400, "cannot be negative"},
			"negative cpu":     {"1", `{"max_cpu_cores":-0.5}`, 400, "cannot be negative"},
			"negative vol":     {"1", `{"max_volumes":-2}`, 400, "cannot be negative"},
			"unknown field":    {"1", `{"max_pods":3}`, 400, "Invalid request body"},
			"wrong type":       {"1", `{"max_containers":"many"}`, 400, "Invalid request body"},
			"fractional count": {"1", `{"max_containers":1.5}`, 400, "Invalid request body"},
			"malformed":        {"1", `{`, 400, "Invalid request body"},
			"oversized":        {"1", `{"max_containers":` + strings.Repeat("1", 17<<10) + `}`, 413, "too large"},
		} {
			rec := putQ(tc.team, tc.body)
			assert.Equal(t, tc.status, rec.Code, name)
			assert.Contains(t, covPolicyErr(t, rec), tc.wantErr, name)
		}
		var n int64
		db.GormDB.Model(&PolicyTeamQuota{}).Count(&n)
		assert.Zero(t, n)
		assert.Zero(t, covPolicyAuditCount(t, "POLICY_QUOTA_UPDATE"))
	})

	t.Run("update, upsert and read back", func(t *testing.T) {
		rec := putQ("1", `{"max_containers":3,"max_memory_mb":1024,"max_cpu_cores":1.5,"max_volumes":4}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var q PolicyTeamQuota
		covPolicyDecode(t, rec, &q)
		assert.Equal(t, uint(1), q.TeamID)
		assert.Equal(t, 3, q.MaxContainers)
		assert.EqualValues(t, 1024, q.MaxMemoryMB)
		assert.InDelta(t, 1.5, q.MaxCPUCores, 1e-9)
		assert.Equal(t, 4, q.MaxVolumes)

		// Zero means unlimited and replaces earlier values; still a single row.
		rec = putQ("1", `{"max_containers":2}`)
		require.Equal(t, http.StatusOK, rec.Code)
		var rows []PolicyTeamQuota
		require.NoError(t, db.GormDB.Where("team_id = ?", 1).Find(&rows).Error)
		require.Len(t, rows, 1)
		assert.Equal(t, 2, rows[0].MaxContainers)
		assert.Zero(t, rows[0].MaxMemoryMB)
		assert.Zero(t, rows[0].MaxVolumes)
		assert.Equal(t, 2, covPolicyAuditCount(t, "POLICY_QUOTA_UPDATE"))

		assert.Equal(t, http.StatusOK, putQ("2", `{"max_volumes":9}`).Code)
	})

	t.Run("admin sees every team sorted by name with live usage", func(t *testing.T) {
		out := getQ(mcpAdmin, true)
		require.Len(t, out, 2)
		assert.Equal(t, "alpha", out[0].TeamName)
		assert.Equal(t, 9, out[0].MaxVolumes)
		assert.Equal(t, "deployers", out[1].TeamName)
		assert.Equal(t, 2, out[1].MaxContainers)
		assert.Equal(t, 1, out[1].ContainersUsed, "the mocked web container belongs to team 1")
		assert.Zero(t, out[0].ContainersUsed)

		// Without a docker client (or with an unreachable daemon) usage is simply zero.
		assert.Zero(t, getQ(mcpAdmin, false)[1].ContainersUsed)
		down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("docker unavailable")
		})
		rec := covPolicyCall(t, handleGETPolicyQuotas(down), http.MethodGet, "/q", "", mcpAdmin, nil)
		require.Equal(t, http.StatusOK, rec.Code)
		var downOut []PolicyQuotaUsage
		covPolicyDecode(t, rec, &downOut)
		require.Len(t, downOut, 2)
		assert.Zero(t, downOut[1].ContainersUsed)
		assert.Equal(t, 2, downOut[1].MaxContainers)
	})

	t.Run("non-admins only see their own team and teamless users see none", func(t *testing.T) {
		own := getQ(mcpTeamDeploy, true)
		require.Len(t, own, 1)
		assert.Equal(t, uint(1), own[0].TeamID)
		assert.Equal(t, 2, own[0].MaxContainers)

		rec := covPolicyCall(t, handleGETPolicyQuotas(cli), http.MethodGet, "/q", "", mcpObserver, nil)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.JSONEq(t, `[]`, rec.Body.String())
	})
}

func TestCovPolicySimulate(t *testing.T) {
	covPolicyEnv(t)
	sim := func(user int, body string) *httptest.ResponseRecorder {
		return covPolicyCall(t, handlePOSTPolicySimulate(nil), http.MethodPost, "/api/policy/simulate", body, user, nil)
	}

	t.Run("permission gate", func(t *testing.T) {
		for _, tc := range []struct {
			user int
			want int
		}{
			{mcpObserver, 403}, {mcpHealth, 403}, {mcpDeleter, 403}, {mcpShellUser, 403},
			{mcpStarter, 200}, {mcpEditor, 200}, {mcpDeployer, 200}, {mcpTeamDeploy, 200}, {mcpAdmin, 200},
		} {
			rec := sim(tc.user, `{"create_request":{"name":"a","image":"nginx:1.25"}}`)
			assert.Equal(t, tc.want, rec.Code, "user %d", tc.user)
			if tc.want == 403 {
				assert.Equal(t, "Permission denied", covPolicyErr(t, rec))
			}
		}
	})

	t.Run("invalid input", func(t *testing.T) {
		for name, tc := range map[string]struct {
			body    string
			status  int
			wantErr string
		}{
			"malformed":        {`{`, 400, "Invalid request body"},
			"unknown field":    {`{"create_request":{"image":"x"},"bogus":1}`, 400, "Invalid request body"},
			"nothing to check": {`{}`, 400, "compose_content, container_spec, or create_request is required"},
			"blank compose":    {`{"compose_content":"   "}`, 400, "required"},
			"bad yaml":         {`{"compose_content":"services: [unterminated"}`, 400, ""},
			"oversized":        {`{"compose_content":"` + strings.Repeat("a", policyComposeBodyBytes) + `"}`, 413, "too large"},
		} {
			rec := sim(mcpDeployer, tc.body)
			assert.Equal(t, tc.status, rec.Code, name)
			assert.Contains(t, covPolicyErr(t, rec), tc.wantErr, name)
		}
	})

	decode := func(rec *httptest.ResponseRecorder) PolicyEvalResult {
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var res PolicyEvalResult
		covPolicyDecode(t, rec, &res)
		return res
	}

	t.Run("create request, container spec and compose sources", func(t *testing.T) {
		res := decode(sim(mcpDeployer, `{"create_request":{"name":"a","image":"nginx:1.25","network":"host"}}`))
		assert.False(t, res.Allowed)
		assert.Equal(t, policyEffectDeny, res.Decision)
		assert.True(t, policyHasViolation(res, "policy.no_host_network"))
		assert.NotEmpty(t, res.Workloads)

		res = decode(sim(mcpDeployer, `{"container_spec":{"image":"nginx:1.25","name":"a","privileged":true}}`))
		assert.True(t, policyHasViolation(res, "policy.no_privileged"))
		for _, w := range res.Workloads {
			assert.Equal(t, policyActionUpdate, w.Action, "container_spec defaults to the update action")
		}

		res = decode(sim(mcpDeployer, `{"container_spec":{"image":"nginx:1.25","name":"a"},"action":"exec","project":"billing","environment":"Production"}`))
		require.NotEmpty(t, res.Workloads)
		assert.Equal(t, policyActionExec, res.Workloads[0].Action)
		assert.Equal(t, "billing", res.Workloads[0].Project)
		assert.Equal(t, NormalizeEnvironment("Production"), res.Workloads[0].Environment)

		res = decode(sim(mcpDeployer, `{"stack_name":"s","compose_content":"services:\n  web:\n    image: nginx:1.25\n    privileged: true\n    mem_limit: 64m\n"}`))
		assert.True(t, policyHasViolation(res, "policy.no_privileged"))

		res = decode(sim(mcpAdmin, `{"create_request":{"name":"ok","image":"nginx:1.25","memory_mb":64}}`))
		assert.True(t, res.Allowed, "%+v", res)
		assert.Empty(t, res.Violations)

		// An unknown action name is ignored instead of being copied onto the workload.
		res = decode(sim(mcpDeployer, `{"create_request":{"name":"a","image":"nginx:1.25"},"action":"bogus"}`))
		assert.Equal(t, policyActionCreate, res.Workloads[0].Action)
	})

	t.Run("quota breaches are merged into the verdict", func(t *testing.T) {
		require.NoError(t, db.GormDB.Create(&PolicyTeamQuota{TeamID: 1, MaxMemoryMB: 100}).Error)
		res := decode(sim(mcpTeamDeploy, `{"create_request":{"name":"big","image":"nginx:1.25","memory_mb":512}}`))
		assert.False(t, res.Allowed)
		require.NotNil(t, res.Quota)
		assert.False(t, res.Quota.Allowed)
		assert.NotEmpty(t, res.Quota.Exceeded)

		small := decode(sim(mcpTeamDeploy, `{"create_request":{"name":"small","image":"nginx:1.25","memory_mb":50}}`))
		require.NotNil(t, small.Quota)
		assert.True(t, small.Quota.Allowed)

		// Simulation is read-only: no approvals and no audit rows were created.
		var n int64
		db.GormDB.Model(&ApprovalRequest{}).Count(&n)
		assert.Zero(t, n)
	})
}

func TestCovPolicyApprovalRequestAndListing(t *testing.T) {
	covPolicyEnv(t)
	reqApproval := func(user int, body string) *httptest.ResponseRecorder {
		return covPolicyCall(t, handlePOSTApprovalRequest(), http.MethodPost, "/api/approvals/request", body, user, nil)
	}
	list := func(user int, query string) []ApprovalRequest {
		rec := covPolicyCall(t, handleGETApprovals(), http.MethodGet, "/api/approvals"+query, "", user, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out []ApprovalRequest
		covPolicyDecode(t, rec, &out)
		return out
	}

	t.Run("validation", func(t *testing.T) {
		for name, tc := range map[string]struct {
			body    string
			status  int
			wantErr string
		}{
			"malformed":        {`{`, 400, "Invalid request body"},
			"unknown field":    {`{"op_id":"a","bogus":1}`, 400, "Invalid request body"},
			"no resource/op":   {`{"kind":"operation"}`, 400, "resource or op_id is required"},
			"blank op":         {`{"op_id":"   "}`, 400, "resource or op_id is required"},
			"params wrong":     {`{"op_id":"a","params":{"k":1}}`, 400, "Invalid request body"},
			"oversized":        {`{"op_id":"a","reason":"` + strings.Repeat("r", policyComposeBodyBytes) + `"}`, 413, "too large"},
			"empty body":       {``, 400, "Invalid request body"},
			"compose no stack": {`{"compose_content":"services: {}"}`, 400, "resource or op_id is required"},
		} {
			rec := reqApproval(mcpDeployer, tc.body)
			assert.Equal(t, tc.status, rec.Code, name)
			assert.Contains(t, covPolicyErr(t, rec), tc.wantErr, name)
		}
		var n int64
		db.GormDB.Model(&ApprovalRequest{}).Count(&n)
		assert.Zero(t, n)
		assert.Zero(t, covPolicyAuditCount(t, "APPROVAL_REQUESTED"))
	})

	var generic, container, stack ApprovalRequest

	t.Run("generic request, then identical retry is reused", func(t *testing.T) {
		rec := reqApproval(mcpTeamDeploy, `{"op_id":"stack.down","params":{"stack":"prod"},"reason":"  needs it  "}`)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		covPolicyDecode(t, rec, &generic)
		assert.Equal(t, "operation", generic.Kind, "kind defaults to operation")
		assert.Equal(t, "stack.down", generic.Resource, "resource defaults to op_id")
		assert.Equal(t, approvalStatusPending, generic.Status)
		assert.Equal(t, mcpTeamDeploy, generic.RequesterUserID)
		assert.Equal(t, "teamdeployer", generic.RequesterName)
		assert.Equal(t, uint(1), generic.OwnerTeamID)
		assert.Equal(t, "needs it", generic.Reason)
		assert.Equal(t, policyGenericParamsHash("stack.down", "stack.down", map[string]string{"stack": "prod"}), generic.ParamsHash)
		assert.WithinDuration(t, time.Now().Add(policyApprovalTTL), generic.ExpiresAt, time.Minute)
		assert.Equal(t, 1, covPolicyAuditCount(t, "APPROVAL_REQUESTED"))

		var att AttentionItem
		require.NoError(t, db.GormDB.Where("item_key = ?", policyApprovalAttentionKey(generic.ID)).First(&att).Error)
		assert.Equal(t, AttentionOpen, att.Status)

		retry := reqApproval(mcpTeamDeploy, `{"op_id":"stack.down","params":{"stack":"prod"}}`)
		assert.Equal(t, http.StatusOK, retry.Code, "duplicate pending request is reused")
		var again ApprovalRequest
		covPolicyDecode(t, retry, &again)
		assert.Equal(t, generic.ID, again.ID)
		assert.Equal(t, 1, covPolicyAuditCount(t, "APPROVAL_REQUESTED"), "no second audit row for a reused request")

		other := reqApproval(mcpDeployer, `{"op_id":"stack.down","params":{"stack":"prod"}}`)
		assert.Equal(t, http.StatusCreated, other.Code, "another user gets their own request")
		changed := reqApproval(mcpTeamDeploy, `{"op_id":"stack.down","params":{"stack":"other"}}`)
		assert.Equal(t, http.StatusCreated, changed.Code, "different params are a different request")
	})

	t.Run("container create request never stores env values", func(t *testing.T) {
		rec := reqApproval(mcpTeamDeploy, `{"kind":"ignored","resource":"ignored","create_request":{"name":"web-new","image":"nginx:1.25","env":["API_KEY=super-secret","MODE=prod"]},"reason":"`+strings.Repeat("x", 600)+`"}`)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		covPolicyDecode(t, rec, &container)
		assert.Equal(t, "container_create", container.Kind)
		assert.Equal(t, "container.create", container.OpID)
		assert.Equal(t, "Container:web-new", container.Resource)
		assert.NotContains(t, container.ParamsJSON, "super-secret")
		assert.Contains(t, container.ParamsJSON, "API_KEY")
		assert.Len(t, container.Reason, 500, "reason is truncated")
		assert.Equal(t, policyCreateRequestHash(ContainerCreateRequest{Name: "web-new", Image: "nginx:1.25", Env: []string{"API_KEY=super-secret", "MODE=prod"}}), container.ParamsHash)

		def := reqApproval(mcpObserver, `{"resource":"Thing:1"}`)
		require.Equal(t, http.StatusCreated, def.Code)
		var d ApprovalRequest
		covPolicyDecode(t, def, &d)
		assert.Equal(t, "Policy approval required for Thing:1", d.Reason, "default reason names the resource")
		assert.Zero(t, d.OwnerTeamID, "teamless requesters have no owner team")
	})

	t.Run("stack deploy request", func(t *testing.T) {
		rec := reqApproval(mcpDeployer, `{"stack_name":"api","compose_content":"services: {}","env_content":"A=1"}`)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		covPolicyDecode(t, rec, &stack)
		assert.Equal(t, "stack_deploy", stack.Kind)
		assert.Equal(t, "Stack:api", stack.Resource)
		assert.Equal(t, policyStackParamsHash("stack.deploy", "api", "services: {}", "A=1"), stack.ParamsHash)
		assert.JSONEq(t, `{"stack":"api"}`, stack.ParamsJSON)
	})

	t.Run("listing honours visibility, filters and expiry", func(t *testing.T) {
		all := list(mcpAdmin, "")
		require.GreaterOrEqual(t, len(all), 6)
		for i := 1; i < len(all); i++ {
			assert.Greater(t, all[i-1].ID, all[i].ID, "newest first")
		}

		mine := list(mcpAdmin, "?mine=true")
		assert.Empty(t, mine, "admin requested nothing")

		// Without team approvers a user sees only their own requests.
		own := list(mcpTeamDeploy, "")
		for _, a := range own {
			assert.Equal(t, mcpTeamDeploy, a.RequesterUserID)
		}
		assert.Len(t, own, 3)

		// A teammate sees nothing until team approvers is enabled.
		assert.Empty(t, list(covPolicyUserTeammate, ""))
		require.NoError(t, SetFeatureSetting(policySettingTeamApprovers, "true"))
		teamView := list(covPolicyUserTeammate, "")
		assert.Len(t, teamView, 3, "team-owned requests of teamdeployer become visible")
		for _, a := range teamView {
			assert.Equal(t, uint(1), a.OwnerTeamID)
		}
		assert.Empty(t, list(covPolicyUserTeammate, "?mine=true"), "mine=true narrows to the caller")
		for _, a := range list(mcpObserver, "") {
			assert.Equal(t, mcpObserver, a.RequesterUserID, "teamless caller sees only own even with team approvers on")
		}
		assert.Len(t, list(mcpDeployer, ""), 2, "deployer has no team: own requests only")

		assert.Len(t, list(mcpAdmin, "?status=pending"), len(all))
		assert.Empty(t, list(mcpAdmin, "?status=approved"))
		assert.Empty(t, list(mcpAdmin, "?status=bogus"))

		// Pending requests past their expiry are flipped to expired when listed.
		require.NoError(t, db.GormDB.Model(&ApprovalRequest{}).Where("id = ?", generic.ID).
			Update("expires_at", time.Now().Add(-time.Minute)).Error)
		expired := list(mcpAdmin, "?status=expired")
		require.Len(t, expired, 1)
		assert.Equal(t, generic.ID, expired[0].ID)
		assert.Equal(t, 1, covPolicyAuditCount(t, "APPROVAL_EXPIRED"))
		var att AttentionItem
		require.NoError(t, db.GormDB.Where("item_key = ?", policyApprovalAttentionKey(generic.ID)).First(&att).Error)
		assert.Equal(t, AttentionResolved, att.Status)

		// Expired request is replaced by a fresh one on retry.
		retry := reqApproval(mcpTeamDeploy, `{"op_id":"stack.down","params":{"stack":"prod"}}`)
		assert.Equal(t, http.StatusCreated, retry.Code)
	})
}

func TestCovPolicyApprovalDecisions(t *testing.T) {
	covPolicyEnv(t)
	newApproval := func(requester int, owner uint, op string) uint {
		a, _, err := policyCreateApprovalRequest(&UserClaims{ID: requester, Username: covPolicyNames[requester]},
			"operation", op, "Res:"+op, "{}", policyGenericParamsHash(op, "Res:"+op, nil), owner, "why", nil)
		require.NoError(t, err)
		return a.ID
	}
	decide := func(approve bool, user int, id string, body string) *httptest.ResponseRecorder {
		return covPolicyCall(t, handlePOSTApprovalDecide(approve), http.MethodPost, "/api/approvals/"+id, body, user, map[string]string{"id": id})
	}
	load := func(id uint) ApprovalRequest {
		var a ApprovalRequest
		require.NoError(t, db.GormDB.First(&a, id).Error)
		return a
	}

	t.Run("bad ids and bodies", func(t *testing.T) {
		id := newApproval(mcpTeamDeploy, 1, "op.a")
		for _, bad := range []string{"abc", "-3", "0", "9999999"} {
			rec := decide(true, mcpAdmin, bad, `{}`)
			assert.Equal(t, http.StatusNotFound, rec.Code, bad)
			assert.Equal(t, "approval request not found", strings.ToLower(covPolicyErr(t, rec)))
		}
		for name, body := range map[string]string{
			"malformed":     `{"note":`,
			"unknown field": `{"note":"x","force":true}`,
			"wrong type":    `{"note":5}`,
			"trailing":      `{} {}`,
		} {
			rec := decide(true, mcpAdmin, fmt.Sprint(id), body)
			assert.Equal(t, http.StatusBadRequest, rec.Code, name)
		}
		assert.Equal(t, http.StatusRequestEntityTooLarge, decide(true, mcpAdmin, fmt.Sprint(id), `{"note":"`+strings.Repeat("n", 9<<10)+`"}`).Code)
		assert.Equal(t, approvalStatusPending, load(id).Status, "rejected calls leave the request pending")
	})

	t.Run("approve with empty body, note truncation and audit", func(t *testing.T) {
		id := newApproval(mcpTeamDeploy, 1, "op.b")
		rec := decide(true, mcpAdmin, fmt.Sprint(id), ``)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got ApprovalRequest
		covPolicyDecode(t, rec, &got)
		assert.Equal(t, approvalStatusApproved, got.Status)
		assert.Equal(t, mcpAdmin, got.DecidedBy)
		assert.Equal(t, "admin", got.DecidedByName)
		assert.NotNil(t, got.DecidedAt)
		assert.Equal(t, got.Status, load(id).Status)
		assert.Equal(t, 1, covPolicyAuditCount(t, "APPROVAL_APPROVED"))

		id2 := newApproval(mcpTeamDeploy, 1, "op.c")
		rec = decide(true, mcpAdmin, fmt.Sprint(id2), `{"note":"  `+strings.Repeat("n", 600)+`  "}`)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.LessOrEqual(t, len(load(id2).DecisionNote), 500)
	})

	t.Run("deny, then the decision is final", func(t *testing.T) {
		id := newApproval(mcpTeamDeploy, 1, "op.d")
		rec := decide(false, mcpAdmin, fmt.Sprint(id), `{"note":"too risky"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		got := load(id)
		assert.Equal(t, approvalStatusDenied, got.Status)
		assert.Equal(t, "too risky", got.DecisionNote)
		assert.Equal(t, 1, covPolicyAuditCount(t, "APPROVAL_DENIED"))

		var att AttentionItem
		require.NoError(t, db.GormDB.Where("item_key = ?", policyApprovalAttentionKey(id)).First(&att).Error)
		assert.Equal(t, AttentionResolved, att.Status)

		for _, approve := range []bool{true, false} {
			rec = decide(approve, mcpAdmin, fmt.Sprint(id), `{}`)
			assert.Equal(t, http.StatusConflict, rec.Code)
			assert.Equal(t, "approval request is already denied", covPolicyErr(t, rec))
		}
		assert.Equal(t, approvalStatusDenied, load(id).Status)

		// A denied approval cannot be consumed to run the operation.
		_, err := policyCheckApprovalValid(id, mcpTeamDeploy, got.ParamsHash)
		assert.ErrorContains(t, err, "denied")
	})

	t.Run("requester can never decide their own request", func(t *testing.T) {
		id := newApproval(mcpAdmin, 0, "op.self")
		for _, approve := range []bool{true, false} {
			rec := decide(approve, mcpAdmin, fmt.Sprint(id), `{}`)
			assert.Equal(t, http.StatusForbidden, rec.Code, "even admins")
			assert.Contains(t, covPolicyErr(t, rec), "requester cannot approve")
		}
		assert.Equal(t, approvalStatusPending, load(id).Status)
		assert.Equal(t, 2, covPolicyAuditCount(t, "APPROVAL_SELF_DENIED"))
	})

	t.Run("who may decide: admins, and same-team approvers only when enabled", func(t *testing.T) {
		id := newApproval(mcpTeamDeploy, 1, "op.team")
		for _, user := range []int{mcpObserver, mcpDeployer, covPolicyUserTeammate} {
			rec := decide(true, user, fmt.Sprint(id), `{}`)
			assert.Equal(t, http.StatusForbidden, rec.Code, "user %d with team approvers disabled", user)
			assert.Contains(t, covPolicyErr(t, rec), "only an administrator or authorised team approver")
		}
		require.NoError(t, SetFeatureSetting(policySettingTeamApprovers, "true"))
		assert.Equal(t, http.StatusForbidden, decide(true, mcpObserver, fmt.Sprint(id), `{}`).Code, "other team / no team")
		assert.Equal(t, approvalStatusPending, load(id).Status)

		// Requests that belong to no team can only be decided by admins.
		noTeam := newApproval(mcpDeployer, 0, "op.noteam")
		assert.Equal(t, http.StatusForbidden, decide(true, covPolicyUserTeammate, fmt.Sprint(noTeam), `{}`).Code)

		// A member of a different team is refused.
		require.NoError(t, db.GormDB.Create(&db.Team{ID: 2, Name: "other"}).Error)
		other := uint(2)
		require.NoError(t, db.GormDB.Create(&db.User{ID: 77, Username: "outsider", Email: "o@t", IsActive: true, TeamID: &other}).Error)
		assert.Equal(t, http.StatusForbidden, decide(true, 77, fmt.Sprint(id), `{}`).Code)

		rec := decide(true, covPolicyUserTeammate, fmt.Sprint(id), `{"note":"ok"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		got := load(id)
		assert.Equal(t, approvalStatusApproved, got.Status)
		assert.Equal(t, covPolicyUserTeammate, got.DecidedBy)

		// A deactivated approver is rejected before any policy logic runs.
		id3 := newApproval(mcpTeamDeploy, 1, "op.inactive")
		assert.Equal(t, http.StatusForbidden, decide(true, mcpDeactivated, fmt.Sprint(id3), `{}`).Code)
		assert.Equal(t, approvalStatusPending, load(id3).Status)
	})

	t.Run("expired requests cannot be decided", func(t *testing.T) {
		id := newApproval(mcpTeamDeploy, 1, "op.exp")
		require.NoError(t, db.GormDB.Model(&ApprovalRequest{}).Where("id = ?", id).
			Update("expires_at", time.Now().Add(-time.Second)).Error)
		rec := decide(true, mcpAdmin, fmt.Sprint(id), `{}`)
		assert.Equal(t, http.StatusConflict, rec.Code)
		assert.Equal(t, "approval request has expired", covPolicyErr(t, rec))
		assert.Equal(t, approvalStatusExpired, load(id).Status)
		rec = decide(true, mcpAdmin, fmt.Sprint(id), `{}`)
		assert.Equal(t, "approval request is already expired", covPolicyErr(t, rec))
	})
}

// TestCovPolicyApprovalEndToEndContainerCreate drives a require_approval rule
// through request -> decision -> create with approval_id -> replay refused.
func TestCovPolicyApprovalEndToEndContainerCreate(t *testing.T) {
	covPolicyEnv(t)
	md, cli := newMCPDocker(t)

	rule := covPolicyCall(t, handlePOSTPolicyRule(), http.MethodPost, "/r",
		`{"id":"custom.canary_approval","title":"Canary needs approval","enabled":true,"effect":"require_approval","applies_to":["create"],"when":{"field":"image.tag","op":"equals","value":"canary"}}`, mcpAdmin, nil)
	require.Equal(t, http.StatusCreated, rule.Code, rule.Body.String())

	create := func(user int, body string) *httptest.ResponseRecorder {
		return covPolicyCall(t, handlePOSTContainersCreate(cli), http.MethodPost, "/api/containers/create", body, user, nil)
	}
	const body = `{"name":"web-canary","image":"nginx:canary","memory_mb":64}`

	first := create(mcpDeployer, body)
	require.Equal(t, http.StatusConflict, first.Code, first.Body.String())
	var resp struct {
		ApprovalID uint   `json:"approval_id"`
		Error      string `json:"error"`
	}
	covPolicyDecode(t, first, &resp)
	require.NotZero(t, resp.ApprovalID)
	assert.Contains(t, resp.Error, "Policy blocked")
	assert.Zero(t, md.created)

	// The same request via the API is idempotent with the one the enforcer created.
	reqRec := covPolicyCall(t, handlePOSTApprovalRequest(), http.MethodPost, "/a",
		`{"create_request":`+body+`}`, mcpDeployer, nil)
	assert.Equal(t, http.StatusOK, reqRec.Code, "enforcer-created request is reused: %s", reqRec.Body.String())
	var reused ApprovalRequest
	covPolicyDecode(t, reqRec, &reused)
	assert.Equal(t, resp.ApprovalID, reused.ID)

	// Using the approval before a decision, or with tampered parameters, is refused.
	pending := create(mcpDeployer, `{"name":"web-canary","image":"nginx:canary","memory_mb":64,"approval_id":`+fmt.Sprint(resp.ApprovalID)+`}`)
	assert.Equal(t, http.StatusConflict, pending.Code)
	assert.Contains(t, pending.Body.String(), "still pending")

	// Requester cannot approve; admin can.
	assert.Equal(t, http.StatusForbidden, covPolicyCall(t, handlePOSTApprovalDecide(true), http.MethodPost, "/a", `{}`, mcpDeployer, covPolicyID(resp.ApprovalID)).Code)
	ok := covPolicyCall(t, handlePOSTApprovalDecide(true), http.MethodPost, "/a", `{"note":"go"}`, mcpAdmin, covPolicyID(resp.ApprovalID))
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())

	tampered := create(mcpDeployer, `{"name":"web-canary","image":"nginx:canary","memory_mb":128,"approval_id":`+fmt.Sprint(resp.ApprovalID)+`}`)
	assert.Equal(t, http.StatusConflict, tampered.Code)
	assert.Contains(t, tampered.Body.String(), "do not match")
	stolen := create(mcpTeamDeploy, `{"name":"web-canary","image":"nginx:canary","memory_mb":64,"approval_id":`+fmt.Sprint(resp.ApprovalID)+`}`)
	assert.Equal(t, http.StatusConflict, stolen.Code)
	assert.Contains(t, stolen.Body.String(), "different user")
	assert.Zero(t, md.created)

	done := create(mcpDeployer, `{"name":"web-canary","image":"nginx:canary","memory_mb":64,"approval_id":`+fmt.Sprint(resp.ApprovalID)+`}`)
	require.Equal(t, http.StatusCreated, done.Code, done.Body.String())
	assert.Equal(t, 1, md.created)
	var consumed ApprovalRequest
	require.NoError(t, db.GormDB.First(&consumed, resp.ApprovalID).Error)
	assert.Equal(t, approvalStatusConsumed, consumed.Status)
	assert.NotNil(t, consumed.ConsumedAt)
	assert.Equal(t, 1, covPolicyAuditCount(t, "APPROVAL_CONSUMED"))

	replay := create(mcpDeployer, `{"name":"web-canary","image":"nginx:canary","memory_mb":64,"approval_id":`+fmt.Sprint(resp.ApprovalID)+`}`)
	assert.Equal(t, http.StatusConflict, replay.Code)
	assert.Contains(t, replay.Body.String(), "already been consumed")
	assert.Equal(t, 1, md.created)

	// A consumed request can no longer be decided.
	again := covPolicyCall(t, handlePOSTApprovalDecide(false), http.MethodPost, "/a", `{}`, mcpAdmin, covPolicyID(resp.ApprovalID))
	assert.Equal(t, http.StatusConflict, again.Code)
}

// TestCovPolicyApprovalEndToEndStack covers stack deploy enforcement helpers.
func TestCovPolicyStackEnforcement(t *testing.T) {
	covPolicyEnv(t)
	claims := &UserClaims{ID: mcpDeployer, Username: "deployer"}

	require.Equal(t, http.StatusCreated, covPolicyCall(t, handlePOSTPolicyRule(), http.MethodPost, "/r",
		`{"id":"custom.nginx_approval","title":"nginx needs approval","enabled":true,"effect":"require_approval","applies_to":["compose"],"when":{"field":"image.repo","op":"equals","value":"library/nginx"}}`, mcpAdmin, nil).Code)

	const compose = "services:\n  web:\n    image: nginx:1.25\n    mem_limit: 64m\n"
	res, approvalID, status, msg := policyEnforceStackCompose(context.Background(), nil, claims, "shop", compose, "", policyActionCompose, true, 0)
	assert.Equal(t, http.StatusConflict, status, msg)
	require.NotZero(t, approvalID)
	assert.True(t, res.ApprovalRequired)

	// Drafts (not deploys) are not gated.
	_, _, status, _ = policyEnforceStackCompose(context.Background(), nil, claims, "shop", compose, "", policyActionCompose, false, 0)
	assert.Equal(t, http.StatusOK, status)

	_, _, status, msg = policyEnforceStackCompose(context.Background(), nil, claims, "shop", compose, "", policyActionCompose, true, approvalID)
	assert.Equal(t, http.StatusConflict, status)
	assert.Contains(t, msg, "still pending")

	_, _, err := policyDecideApproval(&UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true, IsActive: true}, approvalID, true, "")
	require.NoError(t, err)
	res, _, status, msg = policyEnforceStackCompose(context.Background(), nil, claims, "shop", compose, "", policyActionCompose, true, approvalID)
	assert.Equal(t, http.StatusOK, status, msg)
	assert.False(t, res.ApprovalRequired)
	assert.True(t, res.Allowed)

	// A compose file that cannot be parsed blocks deploys but not draft saves.
	_, _, status, msg = policyEnforceStackCompose(context.Background(), nil, claims, "bad", "services: [", "", policyActionCompose, true, 0)
	assert.Equal(t, http.StatusUnprocessableEntity, status)
	assert.Contains(t, msg, "could not evaluate")
	_, _, status, _ = policyEnforceStackCompose(context.Background(), nil, claims, "bad", "services: [", "", policyActionCompose, false, 0)
	assert.Equal(t, http.StatusOK, status)

	// Stack delete in a prod environment requires approval via the built-in rule.
	stack := db.Stack{Name: "prod-api", ComposeContent: "services:\n  web:\n    image: nginx:1.25\n    mem_limit: 64m\n    labels:\n      lighthouse.env: prod\n"}
	_, delApproval, status, _ := policyEnforceStackDelete(claims, stack, 0)
	assert.Equal(t, http.StatusConflict, status)
	assert.NotZero(t, delApproval)
	_, _, status, msg = policyEnforceStackDelete(claims, stack, 987654)
	assert.Equal(t, http.StatusConflict, status)
	assert.Contains(t, msg, "Approval invalid")
	_, _, status, _ = policyEnforceStackDelete(claims, db.Stack{Name: "dev-api", ComposeContent: "services:\n  web:\n    image: nginx:1.25\n"}, 0)
	assert.Equal(t, http.StatusOK, status)
}

func TestCovPolicyBreakGlassRequestValidation(t *testing.T) {
	covPolicyEnv(t)
	request := func(user int, body string) *httptest.ResponseRecorder {
		return covPolicyCall(t, handlePOSTBreakGlassRequest(), http.MethodPost, "/api/break-glass/request", body, user, nil)
	}
	for name, tc := range map[string]struct {
		body    string
		wantErr string
	}{
		"malformed":        {`{`, "Invalid request body"},
		"unknown field":    {`{"scope":"all-policy","reason":"r","admin":true}`, "Invalid request body"},
		"missing scope":    {`{"reason":"r"}`, "scope is required"},
		"blank scope":      {`{"scope":"  ","reason":"r"}`, "scope is required"},
		"only separators":  {`{"scope":" , ,","reason":"r"}`, "at least one rule ID"},
		"rule id too long": {`{"scope":"` + strings.Repeat("r", 81) + `","reason":"r"}`, "too long"},
		"missing reason":   {`{"scope":"all-policy"}`, "reason is required"},
		"blank reason":     {`{"scope":"all-policy","reason":"   "}`, "reason is required"},
		"duration too big": {`{"scope":"all-policy","reason":"r","duration_minutes":481}`, "cannot exceed 480 minutes"},
		"duration string":  {`{"scope":"all-policy","reason":"r","duration_minutes":"60"}`, "Invalid request body"},
	} {
		rec := request(mcpDeployer, tc.body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, name)
		assert.Contains(t, covPolicyErr(t, rec), tc.wantErr, name)
	}
	assert.Equal(t, http.StatusRequestEntityTooLarge, request(mcpDeployer, `{"scope":"all-policy","reason":"`+strings.Repeat("r", 17<<10)+`"}`).Code)
	var n int64
	db.GormDB.Model(&ElevationGrant{}).Count(&n)
	assert.Zero(t, n)

	for name, tc := range map[string]struct {
		body         string
		wantScope    string
		wantDuration int
	}{
		"wildcard":              {`{"scope":"*","reason":"r"}`, "all-policy", 60},
		"dedupe and trim":       {`{"scope":" a , b,,a ","reason":"r","duration_minutes":-5}`, "a,b", 60},
		"max boundary duration": {`{"scope":"policy.no_privileged","reason":"r","duration_minutes":480}`, "policy.no_privileged", 480},
		"min duration":          {`{"scope":"all-policy","reason":"r","duration_minutes":1}`, "all-policy", 1},
	} {
		rec := request(mcpDeployer, tc.body)
		require.Equal(t, http.StatusCreated, rec.Code, "%s: %s", name, rec.Body.String())
		var g ElevationGrant
		covPolicyDecode(t, rec, &g)
		assert.Equal(t, tc.wantScope, g.Scope, name)
		assert.Equal(t, tc.wantDuration, g.DurationMinutes, name)
		assert.Equal(t, elevationStatusPending, g.Status, name)
		assert.Equal(t, mcpDeployer, g.UserID, name)
		assert.Equal(t, "deployer", g.Username, name)
		assert.Nil(t, g.ExpiresAt)
	}
	long := request(mcpDeployer, `{"scope":"all-policy","reason":"`+strings.Repeat("r", 800)+`"}`)
	require.Equal(t, http.StatusCreated, long.Code)
	var g ElevationGrant
	covPolicyDecode(t, long, &g)
	assert.Len(t, g.Reason, 500)
	assert.Equal(t, 5, covPolicyAuditCount(t, "BREAK_GLASS_REQUESTED"))
}

func TestCovPolicyBreakGlassLifecycle(t *testing.T) {
	covPolicyEnv(t)

	var hookEvents []string
	prev := policyAlertHook
	policyAlertHook = func(eventType, subject, details string) { hookEvents = append(hookEvents, eventType+"|"+subject) }
	t.Cleanup(func() { policyAlertHook = prev })

	newGrant := func(user int, scope string, minutes int) ElevationGrant {
		g, err := policyRequestBreakGlass(&UserClaims{ID: user, Username: covPolicyNames[user]}, scope, "incident", minutes)
		require.NoError(t, err)
		return *g
	}
	call := func(h echo.HandlerFunc, user int, id string, body string) *httptest.ResponseRecorder {
		return covPolicyCall(t, h, http.MethodPost, "/bg/"+id, body, user, map[string]string{"id": id})
	}
	load := func(id uint) ElevationGrant {
		var g ElevationGrant
		require.NoError(t, db.GormDB.First(&g, id).Error)
		return g
	}
	list := func(user int, query string) []ElevationGrant {
		rec := covPolicyCall(t, handleGETBreakGlass(), http.MethodGet, "/api/break-glass"+query, "", user, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out []ElevationGrant
		covPolicyDecode(t, rec, &out)
		return out
	}

	t.Run("bad ids", func(t *testing.T) {
		for _, h := range []struct {
			name string
			fn   echo.HandlerFunc
			user int
		}{
			{"grant", handlePOSTBreakGlassGrant(), mcpAdmin},
			{"deny", handlePOSTBreakGlassDeny(), mcpAdmin},
			{"revoke", handlePOSTBreakGlassRevoke(), mcpAdmin},
		} {
			for _, id := range []string{"abc", "0", "-1", "123456"} {
				rec := call(h.fn, h.user, id, `{}`)
				assert.Equal(t, http.StatusNotFound, rec.Code, "%s id=%s", h.name, id)
				assert.Contains(t, covPolicyErr(t, rec), "not found")
			}
		}
	})

	t.Run("grant: body validation, self-grant, duration override and activation", func(t *testing.T) {
		g := newGrant(mcpDeployer, "policy.no_host_network", 30)
		id := fmt.Sprint(g.ID)

		assert.Equal(t, http.StatusBadRequest, call(handlePOSTBreakGlassGrant(), mcpAdmin, id, `{"duration_minutes":`).Code)
		assert.Equal(t, http.StatusBadRequest, call(handlePOSTBreakGlassGrant(), mcpAdmin, id, `{"scope":"all-policy"}`).Code, "unknown field")
		assert.Equal(t, http.StatusRequestEntityTooLarge, call(handlePOSTBreakGlassGrant(), mcpAdmin, id, `{"duration_minutes":1,"x":"`+strings.Repeat("a", 9<<10)+`"}`).Code)
		tooLong := call(handlePOSTBreakGlassGrant(), mcpAdmin, id, `{"duration_minutes":481}`)
		assert.Equal(t, http.StatusBadRequest, tooLong.Code)
		assert.Contains(t, covPolicyErr(t, tooLong), "cannot exceed 480")
		assert.Equal(t, elevationStatusPending, load(g.ID).Status)
		assert.Empty(t, hookEvents)

		own := newGrant(mcpAdmin, "all-policy", 10)
		self := call(handlePOSTBreakGlassGrant(), mcpAdmin, fmt.Sprint(own.ID), `{}`)
		assert.Equal(t, http.StatusForbidden, self.Code)
		assert.Contains(t, covPolicyErr(t, self), "cannot grant their own")
		assert.Equal(t, elevationStatusPending, load(own.ID).Status)
		assert.Equal(t, 1, covPolicyAuditCount(t, "BREAK_GLASS_SELF_DENIED"))

		start := time.Now()
		rec := call(handlePOSTBreakGlassGrant(), mcpAdmin, id, `{"duration_minutes":90}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got ElevationGrant
		covPolicyDecode(t, rec, &got)
		assert.Equal(t, elevationStatusActive, got.Status)
		assert.Equal(t, 90, got.DurationMinutes, "admin's duration overrides the requested one")
		assert.Equal(t, mcpAdmin, got.GrantedBy)
		assert.Equal(t, "admin", got.GrantedByName)
		require.NotNil(t, got.StartsAt)
		require.NotNil(t, got.ExpiresAt)
		assert.WithinDuration(t, start.Add(90*time.Minute), *got.ExpiresAt, time.Minute)
		assert.Equal(t, []string{"break_glass_granted|deployer"}, hookEvents)
		assert.Equal(t, 1, covPolicyAuditCount(t, "BREAK_GLASS_GRANTED"))

		var att AttentionItem
		require.NoError(t, db.GormDB.Where("item_key = ?", policyBreakGlassAttentionKey(g.ID)).First(&att).Error)
		assert.Equal(t, AttentionOpen, att.Status)

		// Active grants cannot be granted or denied again.
		for _, h := range []echo.HandlerFunc{handlePOSTBreakGlassGrant(), handlePOSTBreakGlassDeny()} {
			again := call(h, mcpAdmin, id, `{}`)
			assert.Equal(t, http.StatusConflict, again.Code)
			assert.Equal(t, "elevation request is already active", covPolicyErr(t, again))
		}

		// Omitting the body keeps the requested duration.
		g2 := newGrant(mcpEditor, "all-policy", 15)
		rec = call(handlePOSTBreakGlassGrant(), mcpAdmin, fmt.Sprint(g2.ID), ``)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 15, load(g2.ID).DurationMinutes)
	})

	t.Run("only admins may grant or deny", func(t *testing.T) {
		g := newGrant(mcpDeployer, "all-policy", 10)
		for _, user := range []int{mcpTeamDeploy, mcpObserver, mcpDeployer} {
			assert.Equal(t, http.StatusForbidden, call(handlePOSTBreakGlassGrant(), user, fmt.Sprint(g.ID), `{}`).Code)
			assert.Equal(t, http.StatusForbidden, call(handlePOSTBreakGlassDeny(), user, fmt.Sprint(g.ID), ``).Code)
		}
		assert.Equal(t, elevationStatusPending, load(g.ID).Status)
	})

	t.Run("deny closes the request and resolves attention", func(t *testing.T) {
		g := newGrant(mcpDeployer, "all-policy", 10)
		rec := call(handlePOSTBreakGlassDeny(), mcpAdmin, fmt.Sprint(g.ID), ``)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got ElevationGrant
		covPolicyDecode(t, rec, &got)
		assert.Equal(t, elevationStatusDenied, got.Status)
		assert.Equal(t, mcpAdmin, got.GrantedBy)
		assert.NotNil(t, got.RevokedAt)
		assert.Equal(t, elevationStatusDenied, load(g.ID).Status)
		assert.Equal(t, 1, covPolicyAuditCount(t, "BREAK_GLASS_DENIED"))
		var att AttentionItem
		require.NoError(t, db.GormDB.Where("item_key = ?", policyBreakGlassAttentionKey(g.ID)).First(&att).Error)
		assert.Equal(t, AttentionResolved, att.Status)

		// Denied requests can be neither granted nor revoked.
		again := call(handlePOSTBreakGlassGrant(), mcpAdmin, fmt.Sprint(g.ID), `{}`)
		assert.Equal(t, http.StatusConflict, again.Code)
		assert.Equal(t, "elevation request is already denied", covPolicyErr(t, again))
		rev := call(handlePOSTBreakGlassRevoke(), mcpAdmin, fmt.Sprint(g.ID), ``)
		assert.Equal(t, http.StatusConflict, rev.Code)
		assert.Equal(t, "elevation is already denied", covPolicyErr(t, rev))
	})

	t.Run("revoke: grantee or admin only, pending or active only", func(t *testing.T) {
		pending := newGrant(mcpDeployer, "all-policy", 10)
		stranger := call(handlePOSTBreakGlassRevoke(), mcpTeamDeploy, fmt.Sprint(pending.ID), ``)
		assert.Equal(t, http.StatusForbidden, stranger.Code)
		assert.Contains(t, covPolicyErr(t, stranger), "only an administrator or the grantee")
		assert.Equal(t, elevationStatusPending, load(pending.ID).Status)

		rec := call(handlePOSTBreakGlassRevoke(), mcpDeployer, fmt.Sprint(pending.ID), ``)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		got := load(pending.ID)
		assert.Equal(t, elevationStatusRevoked, got.Status)
		assert.Equal(t, mcpDeployer, got.RevokedBy)
		assert.NotNil(t, got.RevokedAt)

		again := call(handlePOSTBreakGlassRevoke(), mcpDeployer, fmt.Sprint(pending.ID), ``)
		assert.Equal(t, http.StatusConflict, again.Code)
		assert.Equal(t, "elevation is already revoked", covPolicyErr(t, again))

		active := newGrant(mcpDeployer, "all-policy", 10)
		require.Equal(t, http.StatusOK, call(handlePOSTBreakGlassGrant(), mcpAdmin, fmt.Sprint(active.ID), `{}`).Code)
		rec = call(handlePOSTBreakGlassRevoke(), mcpAdmin, fmt.Sprint(active.ID), ``)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, mcpAdmin, load(active.ID).RevokedBy)
		var att AttentionItem
		require.NoError(t, db.GormDB.Where("item_key = ?", policyBreakGlassAttentionKey(active.ID)).First(&att).Error)
		assert.Equal(t, AttentionResolved, att.Status)
		assert.Equal(t, 2, covPolicyAuditCount(t, "BREAK_GLASS_REVOKED"))
	})

	t.Run("listing: own grants for users, everything for admins, filter and expiry", func(t *testing.T) {
		var total int64
		db.GormDB.Model(&ElevationGrant{}).Count(&total)
		all := list(mcpAdmin, "")
		assert.EqualValues(t, total, len(all))
		for i := 1; i < len(all); i++ {
			assert.Greater(t, all[i-1].ID, all[i].ID)
		}
		for _, g := range list(mcpDeployer, "") {
			assert.Equal(t, mcpDeployer, g.UserID)
		}
		assert.Empty(t, list(mcpObserver, ""))
		for _, g := range list(mcpAdmin, "?status=revoked") {
			assert.Equal(t, elevationStatusRevoked, g.Status)
		}
		assert.Empty(t, list(mcpAdmin, "?status=bogus"))

		// An active grant past its expiry is flipped to expired on read and can't be revoked.
		g := newGrant(mcpStarter, "all-policy", 5)
		require.Equal(t, http.StatusOK, call(handlePOSTBreakGlassGrant(), mcpAdmin, fmt.Sprint(g.ID), `{}`).Code)
		require.NoError(t, db.GormDB.Model(&ElevationGrant{}).Where("id = ?", g.ID).Update("expires_at", time.Now().Add(-time.Minute)).Error)
		expired := list(mcpStarter, "?status=expired")
		require.Len(t, expired, 1)
		assert.Equal(t, g.ID, expired[0].ID)
		assert.Equal(t, 1, covPolicyAuditCount(t, "BREAK_GLASS_EXPIRED"))
		rev := call(handlePOSTBreakGlassRevoke(), mcpAdmin, fmt.Sprint(g.ID), ``)
		assert.Equal(t, http.StatusConflict, rev.Code)
		assert.Equal(t, "elevation is already expired", covPolicyErr(t, rev))
	})
}

func TestCovPolicyExpiryAndRetention(t *testing.T) {
	covPolicyEnv(t)
	now := time.Now()
	old := now.Add(-policyRetentionAge - time.Hour)

	require.NoError(t, db.GormDB.Create(&[]ApprovalRequest{
		{Kind: "k", ParamsHash: "h1", RequesterUserID: 1, Status: approvalStatusApproved, ExpiresAt: now.Add(-time.Minute)},
		{Kind: "k", ParamsHash: "h2", RequesterUserID: 1, Status: approvalStatusPending, ExpiresAt: now.Add(time.Hour)},
		{Kind: "k", ParamsHash: "h3", RequesterUserID: 1, Status: approvalStatusDenied, ExpiresAt: now, CreatedAt: old},
		{Kind: "k", ParamsHash: "h4", RequesterUserID: 1, Status: approvalStatusPending, ExpiresAt: now.Add(time.Hour), CreatedAt: old},
	}).Error)
	require.NoError(t, db.GormDB.Create(&[]ElevationGrant{
		{UserID: 3, Scope: "all-policy", Reason: "r", Status: elevationStatusRevoked, CreatedAt: old},
		{UserID: 3, Scope: "all-policy", Reason: "r", Status: elevationStatusPending},
	}).Error)

	policyExpireStale(now)

	var approvals []ApprovalRequest
	require.NoError(t, db.GormDB.Order("id").Find(&approvals).Error)
	require.Len(t, approvals, 3, "old denied row pruned, old pending row kept")
	assert.Equal(t, approvalStatusExpired, approvals[0].Status, "approved-but-unused approvals expire too")
	assert.Equal(t, approvalStatusPending, approvals[1].Status)
	var grants []ElevationGrant
	require.NoError(t, db.GormDB.Find(&grants).Error)
	require.Len(t, grants, 1)
	assert.Equal(t, elevationStatusPending, grants[0].Status)

	// The cap prunes the oldest rows first.
	for i := 0; i < 5; i++ {
		require.NoError(t, db.GormDB.Create(&ElevationGrant{UserID: 3, Scope: "s", Reason: "r", Status: elevationStatusPending}).Error)
	}
	policyPruneCap(&ElevationGrant{}, 3)
	var n int64
	db.GormDB.Model(&ElevationGrant{}).Count(&n)
	assert.EqualValues(t, 3, n)
	policyPruneCap(&ElevationGrant{}, 10)
	db.GormDB.Model(&ElevationGrant{}).Count(&n)
	assert.EqualValues(t, 3, n)
}

func TestCovPolicyAttentionVisibility(t *testing.T) {
	covPolicyEnv(t)
	team := policyApprovalAttentionVisible
	evidence := `{"owner_team_id":1}`
	item := AttentionItem{Owner: "someone", EvidenceJSON: evidence}

	assert.False(t, team(nil, item))
	assert.True(t, team(&UserClaims{ID: mcpAdmin, IsAdmin: true}, item))
	assert.True(t, team(&UserClaims{ID: mcpDeployer, Username: "someone"}, item), "owner sees own item")
	assert.False(t, team(&UserClaims{ID: mcpTeamDeploy, Username: "teamdeployer"}, item), "team approvers disabled")
	require.NoError(t, SetFeatureSetting(policySettingTeamApprovers, "true"))
	assert.True(t, team(&UserClaims{ID: mcpTeamDeploy, Username: "teamdeployer"}, item))
	assert.False(t, team(&UserClaims{ID: mcpObserver, Username: "observer"}, item), "no team")
	assert.False(t, team(&UserClaims{ID: mcpTeamDeploy, Username: "teamdeployer"}, AttentionItem{EvidenceJSON: `{"owner_team_id":2}`}))
	assert.False(t, team(&UserClaims{ID: mcpTeamDeploy, Username: "teamdeployer"}, AttentionItem{EvidenceJSON: `not json`}))
	assert.False(t, team(&UserClaims{ID: mcpTeamDeploy, Username: "teamdeployer"}, AttentionItem{EvidenceJSON: `{"owner_team_id":0}`}))

	bg := policyBreakGlassAttentionVisible
	assert.False(t, bg(nil, item))
	assert.True(t, bg(&UserClaims{IsAdmin: true}, item))
	assert.True(t, bg(&UserClaims{Username: "someone"}, item))
	assert.False(t, bg(&UserClaims{Username: "other"}, item))
	assert.False(t, bg(&UserClaims{Username: ""}, AttentionItem{}))
}

// covPolicyRouter mounts a feature's routes under /api behind a middleware that
// turns the X-Test-User header into JWT claims, like the real auth layer does.
func covPolicyRouter(register func(*echo.Group, *client.Client), cli *client.Client) *echo.Echo {
	e := echo.New()
	g := e.Group("/api", func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if id, err := strconv.Atoi(c.Request().Header.Get("X-Test-User")); err == nil {
				mockClaimsContext(c, &UserClaims{ID: id, Username: covPolicyNames[id], IsAdmin: true, CanStart: true, CanCreateDeployments: true})
			}
			return next(c)
		}
	})
	register(g, cli)
	return e
}

func covPolicyServe(e *echo.Echo, method, target, body string, userID int) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	if userID > 0 {
		req.Header.Set("X-Test-User", strconv.Itoa(userID))
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func TestCovPolicyRoutesOverHTTP(t *testing.T) {
	covPolicyEnv(t)
	e := covPolicyRouter(registerPolicyRoutes, nil)

	got := map[string]bool{}
	for _, r := range e.Routes() {
		got[r.Method+" "+r.Path] = true
	}
	for _, want := range []string{
		"GET /api/policy/config", "PUT /api/policy/config", "GET /api/policy/rules", "POST /api/policy/rules",
		"PUT /api/policy/rules/:id", "DELETE /api/policy/rules/:id", "GET /api/policy/overrides", "PUT /api/policy/overrides",
		"DELETE /api/policy/overrides/:id", "GET /api/policy/quotas", "PUT /api/policy/quotas/:teamId", "POST /api/policy/simulate",
		"GET /api/approvals", "POST /api/approvals/request", "POST /api/approvals/:id/approve", "POST /api/approvals/:id/deny",
		"GET /api/break-glass", "POST /api/break-glass/request", "POST /api/break-glass/:id/grant",
		"POST /api/break-glass/:id/deny", "POST /api/break-glass/:id/revoke",
	} {
		assert.True(t, got[want], "route %s is registered", want)
	}

	assert.Equal(t, http.StatusUnauthorized, covPolicyServe(e, http.MethodGet, "/api/policy/config", "", 0).Code)
	assert.Contains(t, []int{http.StatusMethodNotAllowed, http.StatusNotFound}, covPolicyServe(e, http.MethodDelete, "/api/policy/config", "", mcpAdmin).Code)
	assert.Equal(t, http.StatusNotFound, covPolicyServe(e, http.MethodGet, "/api/policy/nothing", "", mcpAdmin).Code)

	// Rules: create -> read -> update -> delete through the router.
	rec := covPolicyServe(e, http.MethodPost, "/api/policy/rules", covPolicyRuleBody, mcpAdmin)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Contains(t, covPolicyServe(e, http.MethodGet, "/api/policy/rules", "", mcpObserver).Body.String(), "custom.no_root")
	assert.Equal(t, http.StatusForbidden, covPolicyServe(e, http.MethodDelete, "/api/policy/rules/custom.no_root", "", mcpDeployer).Code)
	rec = covPolicyServe(e, http.MethodPut, "/api/policy/rules/custom.no_root", strings.Replace(covPolicyRuleBody, `"deny"`, `"warn"`, 1), mcpAdmin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, http.StatusOK, covPolicyServe(e, http.MethodDelete, "/api/policy/rules/custom.no_root", "", mcpAdmin).Code)
	assert.Equal(t, http.StatusNotFound, covPolicyServe(e, http.MethodDelete, "/api/policy/rules/custom.no_root", "", mcpAdmin).Code)

	// Quotas by team id in the path.
	assert.Equal(t, http.StatusOK, covPolicyServe(e, http.MethodPut, "/api/policy/quotas/1", `{"max_containers":4}`, mcpAdmin).Code)
	assert.Equal(t, http.StatusNotFound, covPolicyServe(e, http.MethodPut, "/api/policy/quotas/77", `{"max_containers":4}`, mcpAdmin).Code)
	rec = covPolicyServe(e, http.MethodGet, "/api/policy/quotas", "", mcpTeamDeploy)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"max_containers":4`)

	// Approvals: request -> approve; second request -> deny.
	rec = covPolicyServe(e, http.MethodPost, "/api/approvals/request", `{"op_id":"x.one"}`, mcpTeamDeploy)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var a1 ApprovalRequest
	covPolicyDecode(t, rec, &a1)
	rec = covPolicyServe(e, http.MethodPost, fmt.Sprintf("/api/approvals/%d/approve", a1.ID), `{"note":"fine"}`, mcpAdmin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, covPolicyServe(e, http.MethodGet, "/api/approvals?status=approved&mine=true", "", mcpTeamDeploy).Body.String(), "fine")
	rec = covPolicyServe(e, http.MethodPost, "/api/approvals/request", `{"op_id":"x.two"}`, mcpTeamDeploy)
	var a2 ApprovalRequest
	covPolicyDecode(t, rec, &a2)
	assert.Equal(t, http.StatusOK, covPolicyServe(e, http.MethodPost, fmt.Sprintf("/api/approvals/%d/deny", a2.ID), ``, mcpAdmin).Code)
	assert.Equal(t, http.StatusNotFound, covPolicyServe(e, http.MethodPost, "/api/approvals/notanumber/deny", ``, mcpAdmin).Code)

	// Break-glass: request -> grant -> revoke, and request -> deny.
	rec = covPolicyServe(e, http.MethodPost, "/api/break-glass/request", `{"scope":"all-policy","reason":"outage"}`, mcpDeployer)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var g1 ElevationGrant
	covPolicyDecode(t, rec, &g1)
	rec = covPolicyServe(e, http.MethodPost, fmt.Sprintf("/api/break-glass/%d/grant", g1.ID), `{"duration_minutes":5}`, mcpAdmin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, covPolicyServe(e, http.MethodGet, "/api/break-glass?status=active", "", mcpDeployer).Body.String(), `"status":"active"`)
	assert.Equal(t, http.StatusOK, covPolicyServe(e, http.MethodPost, fmt.Sprintf("/api/break-glass/%d/revoke", g1.ID), ``, mcpDeployer).Code)
	rec = covPolicyServe(e, http.MethodPost, "/api/break-glass/request", `{"scope":"all-policy","reason":"again"}`, mcpDeployer)
	var g2 ElevationGrant
	covPolicyDecode(t, rec, &g2)
	assert.Equal(t, http.StatusOK, covPolicyServe(e, http.MethodPost, fmt.Sprintf("/api/break-glass/%d/deny", g2.ID), ``, mcpAdmin).Code)

	// Simulation and overrides.
	rec = covPolicyServe(e, http.MethodPost, "/api/policy/simulate", `{"create_request":{"image":"nginx:1.25","network":"host"}}`, mcpDeployer)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "policy.no_host_network")
	rec = covPolicyServe(e, http.MethodPut, "/api/policy/overrides", `{"scope_type":"project","scope_value":"p","rule_id":"policy.no_host_network","enabled":false}`, mcpAdmin)
	require.Equal(t, http.StatusOK, rec.Code)
	var ov PolicyOverride
	covPolicyDecode(t, rec, &ov)
	assert.Equal(t, http.StatusOK, covPolicyServe(e, http.MethodDelete, fmt.Sprintf("/api/policy/overrides/%d", ov.ID), "", mcpAdmin).Code)
	assert.Equal(t, http.StatusOK, covPolicyServe(e, http.MethodPut, "/api/policy/config", `{"profile":"safe"}`, mcpAdmin).Code)
}

func TestCovPolicyMCPSimulate(t *testing.T) {
	covPolicyEnv(t)
	run := func(user int, args map[string]interface{}) *mcp.CallToolResult {
		res, err := mcpPolicySimulateHandler(nil)(mcpCtx(user), mockMCPRequestWithMap("policy_simulate", args))
		require.NoError(t, err)
		return res
	}

	res := run(mcpDeployer, map[string]interface{}{})
	assert.True(t, res.IsError)
	assert.Contains(t, resultText(res), "compose_content or image is required")

	res = run(mcpDeployer, map[string]interface{}{"compose_content": "services: [unterminated"})
	assert.True(t, res.IsError)
	assert.Contains(t, resultText(res), "Policy simulation failed")

	res = run(mcpDeployer, map[string]interface{}{"image": "nginx:1.25", "container_name": "x", "network": "host", "memory_mb": 64})
	require.False(t, res.IsError, resultText(res))
	var out PolicyEvalResult
	require.NoError(t, json.Unmarshal([]byte(resultText(res)), &out))
	assert.False(t, out.Allowed)
	assert.True(t, policyHasViolation(out, "policy.no_host_network"))

	res = run(mcpAdmin, map[string]interface{}{"image": "nginx:1.25", "memory_mb": 64})
	require.False(t, res.IsError, resultText(res))
	assert.Contains(t, resultText(res), `"allowed": true`)

	for _, user := range []int{mcpObserver, mcpDeactivated, mcpUnknown} {
		assert.True(t, run(user, map[string]interface{}{"image": "nginx:1.25"}).IsError, "user %d", user)
	}
}

func TestCovPolicyOpGuardStackOperations(t *testing.T) {
	covPolicyEnv(t)
	fakeDockerOnPath(t, 0, "ok\n")
	require.Equal(t, http.StatusCreated, covPolicyCall(t, handlePOSTPolicyRule(), http.MethodPost, "/r",
		`{"id":"custom.nginx_approval","title":"nginx needs approval","enabled":true,"effect":"require_approval","applies_to":["compose"],"when":{"field":"image.repo","op":"equals","value":"library/nginx"}}`, mcpAdmin, nil).Code)

	mk := func(name, compose string) {
		require.NoError(t, db.GormDB.Create(&db.Stack{Name: name, ComposeContent: compose}).Error)
	}
	mk("gated", "services:\n  web:\n    image: nginx:1.25\n    mem_limit: 64m\n")
	mk("unparsable", "services: [unterminated")
	mk("privileged", "services:\n  web:\n    image: redis:7\n    privileged: true\n    mem_limit: 64m\n")

	run := func(stack string, opts RunOptions) *RunReport {
		rep, err := RunOperation(context.Background(), nil, userActor(mcpDeployer), "stack.deploy", map[string]string{"stack": stack}, opts)
		require.NoError(t, err)
		return rep
	}
	hasCode := func(rep *RunReport, code string) bool {
		for _, f := range rep.Findings {
			if f.Code == code {
				return true
			}
		}
		return false
	}

	rep := run("unparsable", RunOptions{})
	assert.Equal(t, RunBlocked, rep.Run.Status)
	assert.True(t, hasCode(rep, "policy_unevaluable"))

	rep = run("privileged", RunOptions{})
	assert.Equal(t, RunBlocked, rep.Run.Status)

	rep = run("gated", RunOptions{DryRun: true})
	assert.Equal(t, RunBlocked, rep.Run.Status, "dry run reports the gate but creates no approval")
	var n int64
	db.GormDB.Model(&ApprovalRequest{}).Count(&n)
	assert.Zero(t, n)

	rep = run("gated", RunOptions{})
	assert.Equal(t, RunBlocked, rep.Run.Status)
	assert.True(t, hasCode(rep, "approval_request_created"))
	var req ApprovalRequest
	require.NoError(t, db.GormDB.First(&req).Error)
	assert.Equal(t, "stack.deploy", req.OpID)
	assert.Equal(t, "Stack:gated", req.Resource)

	rep = run("gated", RunOptions{ApprovalID: req.ID})
	assert.Equal(t, RunBlocked, rep.Run.Status)
	assert.True(t, hasCode(rep, "approval_invalid"), "pending approval cannot be used")

	_, _, err := policyDecideApproval(&UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true, IsActive: true}, req.ID, true, "")
	require.NoError(t, err)
	rep = run("gated", RunOptions{ApprovalID: req.ID})
	assert.Equal(t, RunSucceeded, rep.Run.Status, "%+v", rep.Findings)
	rep = run("gated", RunOptions{ApprovalID: req.ID})
	assert.Equal(t, RunBlocked, rep.Run.Status, "approval is single-use")
}

func TestCovPolicyExpiryWorkerSweepsOnStart(t *testing.T) {
	covPolicyEnv(t)
	a := ApprovalRequest{Kind: "k", ParamsHash: "h", RequesterUserID: mcpDeployer, Status: approvalStatusPending, ExpiresAt: time.Now().Add(-time.Minute)}
	require.NoError(t, db.GormDB.Create(&a).Error)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the worker sweeps once, then exits because the context is already done
	policyExpiryWorker(ctx, nil)

	var got ApprovalRequest
	require.NoError(t, db.GormDB.First(&got, a.ID).Error)
	assert.Equal(t, approvalStatusExpired, got.Status)
}
