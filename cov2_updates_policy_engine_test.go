package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func cov2UpdatesPolicyEnv(t *testing.T) {
	t.Helper()
	policyTestEnv(t)
	t.Cleanup(invalidateOwnership)
	require.NoError(t, db.GormDB.AutoMigrate(&FeatureSetting{}))
}

func cov2UpdatesPolicyRule(t *testing.T, id, effect, when string, appliesTo ...string) {
	t.Helper()
	applies := ""
	if len(appliesTo) > 0 {
		b, _ := json.Marshal(appliesTo)
		applies = string(b)
	}
	require.NoError(t, db.GormDB.Create(&PolicyRuleRecord{
		RuleID: id, Title: "Title " + id, Enabled: true, Effect: effect, WhenJSON: when, AppliesToJSON: applies,
		Message: "msg " + id, Remediation: "fix " + id,
	}).Error)
}

const cov2UpdatesNameBad = `{"field":"name","op":"equals","value":"bad"}`

func cov2UpdatesBadWorkload() PolicyWorkload {
	w := policySafeBaselineWorkload()
	w.Name = "bad"
	return w
}

func TestCov2UpdatesPolicyFieldsAndRuleValidation(t *testing.T) {
	assert.True(t, policyIsKnownField("labels.team"))
	assert.False(t, policyIsKnownField("labels."), "a labels selector needs a key")
	assert.False(t, policyIsKnownField("label.team"))
	assert.True(t, policyIsKnownField("image.registry"))

	leaf := PolicyWhen{Field: "privileged", Op: "equals", Value: true}
	rule := func(w PolicyWhen) PolicyRule {
		return PolicyRule{ID: "r", Title: "t", Effect: policyEffectDeny, When: w}
	}
	var n int
	assert.EqualError(t, policyValidateWhen(nil, 1, &n), "when condition cannot be nil")

	// Nesting depth: policyMaxRuleDepth levels are fine, one more is not.
	nest := func(levels int) PolicyWhen {
		w := leaf
		for i := 1; i < levels; i++ {
			inner := w
			w = PolicyWhen{Not: &inner}
		}
		return w
	}
	assert.NoError(t, policyValidateRule(rule(nest(policyMaxRuleDepth))))
	err := policyValidateRule(rule(nest(policyMaxRuleDepth + 1)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nesting exceeds maximum depth")

	// Node count: policyMaxRuleConditions leaves plus the root exceeds the cap.
	wide := func(leaves int) PolicyWhen {
		all := make([]PolicyWhen, leaves)
		for i := range all {
			all[i] = leaf
		}
		return PolicyWhen{All: all}
	}
	assert.NoError(t, policyValidateRule(rule(wide(policyMaxRuleConditions-1))))
	err = policyValidateRule(rule(wide(policyMaxRuleConditions)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds maximum")

	// Combinators: any/all/not are validated recursively and exactly one mode is required.
	assert.NoError(t, policyValidateRule(rule(PolicyWhen{Any: []PolicyWhen{leaf, {Not: &leaf}}})))
	bad := PolicyWhen{Field: "nope", Op: "equals"}
	assert.Error(t, policyValidateRule(rule(PolicyWhen{All: []PolicyWhen{leaf, bad}})))
	assert.Error(t, policyValidateRule(rule(PolicyWhen{Any: []PolicyWhen{leaf, bad}})))
	assert.Error(t, policyValidateRule(rule(PolicyWhen{Not: &bad})))
	assert.Error(t, policyValidateRule(rule(PolicyWhen{Any: []PolicyWhen{leaf}, Not: &leaf})), "two modes at once")
	assert.Error(t, policyValidateRule(rule(PolicyWhen{Any: []PolicyWhen{leaf}, Field: "privileged", Op: "equals"})))
	assert.NoError(t, policyValidateRule(rule(PolicyWhen{Field: "memory_mb", Op: "gt", Value: "128"})), "numeric strings are accepted")
	assert.NoError(t, policyValidateRule(rule(PolicyWhen{Field: "image.tag", Op: "not_in", Value: []interface{}{"latest", 1}})))
	assert.Error(t, policyValidateRule(rule(PolicyWhen{Field: "image.tag", Op: "not_in", Value: "latest"})))
	assert.Error(t, policyValidateRule(rule(PolicyWhen{Field: "memory_mb", Op: "lt", Value: true})))
	assert.Error(t, policyValidateRule(PolicyRule{ID: strings.Repeat("x", 81), Title: "t", Effect: policyEffectWarn, When: leaf}))
	assert.Error(t, policyValidateRule(PolicyRule{ID: "x", Title: "  ", Effect: policyEffectWarn, When: leaf}))
}

func TestCov2UpdatesPolicyGetFieldCoversEveryField(t *testing.T) {
	w := PolicyWorkload{
		Kind: "container", Action: "create", Name: "n", Image: "i", ImageRegistry: "reg", ImageRepo: "repo", ImageTag: "tag", ImageDigest: "dig",
		Privileged: true, CapAdd: []string{"a"}, CapDrop: []string{"d"}, Devices: []string{"/dev/x"}, SecurityOpt: []string{"so"},
		PidMode: "pm", IpcMode: "im", NetworkMode: "nm", User: "u", BindSources: []string{"/b"}, MountTargets: []string{"/m"},
		PortNumbers: []int{80}, Labels: map[string]string{"k": "v"}, MemoryBytes: 5, MemoryMB: 6, CPUCores: 1.5, CPUShares: 7,
		PidsLimit: 8, Replicas: 3, HasHealthcheck: true, ReadOnlyRootfs: true, RestartPolicy: "always", EnvKeys: []string{"E"},
		Project: "proj", Environment: "prod", OwnerTeam: "team",
	}
	want := map[string]interface{}{
		"privileged": true, "cap_add": w.CapAdd, "cap_drop": w.CapDrop, "devices": w.Devices, "security_opt": w.SecurityOpt,
		"pid_mode": "pm", "ipc_mode": "im", "network_mode": "nm", "user": "u", "bind_sources": w.BindSources,
		"mount_targets": w.MountTargets, "port_numbers": w.PortNumbers, "published_ports": w.PortNumbers,
		"image": "i", "image.registry": "reg", "image.repo": "repo", "image.tag": "tag", "image.digest": "dig",
		"memory_bytes": int64(5), "memory_mb": int64(6), "cpu_cores": 1.5, "cpu_shares": int64(7), "pids_limit": int64(8),
		"replicas": 3, "has_healthcheck": true, "read_only_rootfs": true, "restart_policy": "always", "env_keys": w.EnvKeys,
		"environment": "prod", "project": "proj", "owner_team": "team", "action": "create", "kind": "container", "name": "n",
		"labels.k": "v", "labels.missing": "",
	}
	for field, exp := range want {
		assert.Equal(t, exp, policyGetField(w, field), field)
	}
	assert.Nil(t, policyGetField(w, "bogus"))
	assert.Equal(t, "", policyGetField(PolicyWorkload{}, "labels.k"), "a workload without labels yields the empty string")
	// Every field the validator accepts is readable (an accepted-but-unreadable field would silently never match).
	for field := range policyKnownFields {
		assert.NotNil(t, policyGetField(w, field), field)
	}
}

func TestCov2UpdatesPolicyOperatorTruthTables(t *testing.T) {
	al := PolicyAllowlists{HostBinds: []string{"/srv/data", "/"}, Registries: []string{"ghcr.io", "*.corp.example", " "}}
	eval := func(w PolicyWorkload, n PolicyWhen) bool { return policyEvalWhen(w, &n, al) }
	w := PolicyWorkload{Name: "web", MemoryMB: 256, CapAdd: []string{"NET_ADMIN", "CHOWN"}, PortNumbers: []int{80, 8080}, Image: "x", Labels: map[string]string{"tier": "prod"}}

	// nil nodes and combinators
	assert.False(t, policyEvalWhen(w, nil, al))
	assert.True(t, eval(w, PolicyWhen{Not: &PolicyWhen{Field: "name", Op: "equals", Value: "db"}}))
	assert.False(t, eval(w, PolicyWhen{Not: &PolicyWhen{Field: "name", Op: "equals", Value: "web"}}))
	assert.False(t, eval(w, PolicyWhen{Any: []PolicyWhen{{Field: "name", Op: "equals", Value: "db"}, {Field: "name", Op: "equals", Value: "api"}}}))
	assert.False(t, eval(w, PolicyWhen{All: []PolicyWhen{{Field: "name", Op: "equals", Value: "web"}, {Field: "name", Op: "equals", Value: "api"}}}))

	// negated operators are exact complements
	for _, tc := range []struct {
		op, neg string
		field   string
		value   interface{}
	}{
		{"equals", "not_equals", "name", "web"},
		{"eq", "neq", "name", "db"},
		{"in", "not_in", "name", []string{"web", "api"}},
		{"contains", "not_contains", "cap_add", "CHOWN"},
		{"exists", "not_exists", "name", nil},
		{"exists", "not_exists", "devices", nil},
	} {
		a := eval(w, PolicyWhen{Field: tc.field, Op: tc.op, Value: tc.value})
		b := eval(w, PolicyWhen{Field: tc.field, Op: tc.neg, Value: tc.value})
		assert.NotEqual(t, a, b, "%s vs %s on %s", tc.op, tc.neg, tc.field)
	}
	assert.False(t, eval(w, PolicyWhen{Field: "name", Op: "bogus_op", Value: "web"}), "an unknown operator never matches")

	// numeric comparison, including strings and json.Number
	assert.True(t, eval(w, PolicyWhen{Field: "memory_mb", Op: "gt", Value: 255}))
	assert.False(t, eval(w, PolicyWhen{Field: "memory_mb", Op: "gt", Value: 256}), "strictly greater")
	assert.True(t, eval(w, PolicyWhen{Field: "memory_mb", Op: "lt", Value: "257"}))
	assert.False(t, eval(w, PolicyWhen{Field: "memory_mb", Op: "lt", Value: "abc"}))
	assert.False(t, eval(w, PolicyWhen{Field: "name", Op: "gt", Value: 1}), "a non-numeric actual never compares")
	f, ok := policyAsFloat(json.Number("2.5"))
	assert.True(t, ok)
	assert.Equal(t, 2.5, f)
	_, ok = policyAsFloat(json.Number("x"))
	assert.False(t, ok)
	_, ok = policyAsFloat(" 7 ")
	assert.True(t, ok)
	_, ok = policyAsFloat(struct{}{})
	assert.False(t, ok)
	f, ok = policyAsFloat(int64(9))
	assert.True(t, ok)
	assert.Equal(t, 9.0, f)

	// existence per type
	for v, want := range map[string]bool{"nil": false, "true": true, "false": false, "str": true, "blank": false, "int0": false, "int5": true,
		"i640": false, "i645": true, "f0": false, "f1": true, "slice0": false, "slice1": true, "ints0": false, "ints1": true, "other": false} {
		var val interface{}
		switch v {
		case "true":
			val = true
		case "false":
			val = false
		case "str":
			val = "x"
		case "blank":
			val = "  "
		case "int0":
			val = 0
		case "int5":
			val = 5
		case "i640":
			val = int64(0)
		case "i645":
			val = int64(5)
		case "f0":
			val = 0.0
		case "f1":
			val = 0.5
		case "slice0":
			val = []string{}
		case "slice1":
			val = []string{"a"}
		case "ints0":
			val = []int{}
		case "ints1":
			val = []int{1}
		case "other":
			val = struct{}{}
		}
		assert.Equal(t, want, policyValueExists(val), v)
	}

	// equality across types
	assert.True(t, policyValuesEqual(true, true))
	assert.True(t, policyValuesEqual(true, "TRUE"), "a boolean compares to its string form case-insensitively")
	assert.False(t, policyValuesEqual(true, false))
	assert.True(t, policyValuesEqual(5, 5.0))
	assert.True(t, policyValuesEqual(int64(5), "5"))
	assert.False(t, policyValuesEqual(5, "five"))
	assert.False(t, policyValuesEqual(1.5, nil))
	assert.True(t, policyValuesEqual("a", "a"))
	assert.False(t, policyValuesEqual("a", "A"), "strings compare case-sensitively")
	assert.True(t, policyValuesEqual([]string{"a"}, "[a]"))

	// membership, containment, prefix on every supported shape
	assert.False(t, policyValueIn("a", "not-a-list"))
	assert.True(t, policyValueIn("a", []string{"a"}))
	assert.True(t, policyValueIn([]int{80, 443}, []interface{}{443}))
	assert.False(t, policyValueIn([]int{80}, []interface{}{443}))
	assert.True(t, policyValueIn([]string{"x", "y"}, []string{"y"}))
	assert.True(t, policyValueIn(8, []interface{}{8}))
	assert.True(t, policyValueContains([]int{80, 443}, 443))
	assert.False(t, policyValueContains([]int{80}, 443))
	assert.True(t, policyValueContains("hello world", "o w"))
	assert.True(t, policyValueContains([]string{"NET_ADMIN"}, "ADMIN"), "list items match by substring")
	assert.False(t, policyValueContains(42, "4"))
	assert.True(t, policyValuePrefix("/etc/passwd", "/etc"))
	assert.True(t, policyValuePrefix([]string{"/srv", "/etc/x"}, "/etc"))
	assert.False(t, policyValuePrefix([]string{"/srv"}, "/etc"))
	assert.False(t, policyValuePrefix(5, "5"))
}

func TestCov2UpdatesPolicyAllowlistMatching(t *testing.T) {
	al := PolicyAllowlists{HostBinds: []string{"/srv/data", " ", "/opt/app/"}, Registries: []string{"GHCR.io", "*.corp.example"}}
	hostSetting := "setting:" + policySettingHostBindAllowlist
	regSetting := "setting:" + policySettingRegistryAllowlist

	// An unconfigured setting-backed allowlist imposes no restriction.
	assert.True(t, policyMatchesAllowlist([]string{"/anywhere"}, "bind_sources", hostSetting, PolicyAllowlists{}))
	assert.True(t, policyMatchesAllowlist("anything.io", "image.registry", regSetting, PolicyAllowlists{}))
	entries, unconfigured := policyResolveAllowlistValue(hostSetting, al)
	assert.False(t, unconfigured)
	assert.Equal(t, al.HostBinds, entries)
	entries, unconfigured = policyResolveAllowlistValue([]interface{}{"x", 1}, al)
	assert.False(t, unconfigured)
	assert.Equal(t, []string{"x", "1"}, entries)

	// Paths: a directory allows itself and its children, not siblings sharing a prefix, and "..": cleaned.
	assert.True(t, policyMatchesAllowlist([]string{"/srv/data"}, "bind_sources", hostSetting, al))
	assert.True(t, policyMatchesAllowlist([]string{"/srv/data/sub/dir"}, "bind_sources", hostSetting, al))
	assert.True(t, policyMatchesAllowlist([]string{"/opt/app/cache"}, "mount_targets", hostSetting, al), "trailing slashes on entries are normalised")
	assert.False(t, policyMatchesAllowlist([]string{"/srv/database"}, "bind_sources", hostSetting, al))
	assert.False(t, policyMatchesAllowlist([]string{"/srv/data/../secret"}, "bind_sources", hostSetting, al), "traversal is cleaned before matching")
	assert.False(t, policyMatchesAllowlist([]string{"/srv/data", "/etc"}, "bind_sources", hostSetting, al), "every entry must be allowed")
	assert.True(t, policyMatchesAllowlist([]string{"/srv/data"}, "devices", hostSetting, al))
	assert.True(t, policyMatchesAllowlist([]string{"/"}, "bind_sources", []string{"/"}, PolicyAllowlists{}))
	assert.False(t, policyMatchesAllowlist([]string{"/anything"}, "bind_sources", []string{"/"}, PolicyAllowlists{}), "allowing / does not open up every host path")
	assert.False(t, policyMatchesAllowlist([]string{"relative/path"}, "bind_sources", []string{"/srv"}, PolicyAllowlists{}))
	assert.False(t, policyMatchesAllowlist([]string{"/x"}, "bind_sources", []string{"", "  "}, PolicyAllowlists{}), "blank entries allow nothing")

	// Registries: exact (case-insensitive) or a strict wildcard subdomain.
	assert.True(t, policyMatchesAllowlist("ghcr.io", "image.registry", regSetting, al))
	assert.True(t, policyMatchesAllowlist("GHCR.IO", "image.registry", regSetting, al))
	assert.True(t, policyMatchesAllowlist("reg.corp.example", "image.registry", regSetting, al))
	assert.False(t, policyMatchesAllowlist(".corp.example", "image.registry", regSetting, al), "the wildcard needs a label in front")
	assert.False(t, policyMatchesAllowlist("corp.example", "image.registry", regSetting, al))
	assert.False(t, policyMatchesAllowlist("reg.corp.example.evil.net", "image.registry", regSetting, al))
	assert.False(t, policyMatchesAllowlist("ghcr.io.evil.net", "image.registry", regSetting, al))

	// Other fields use case-insensitive equality; empty strings and unsupported types follow the documented rules.
	assert.True(t, policyMatchesAllowlist("Prod", "environment", []string{"prod"}, PolicyAllowlists{}))
	assert.False(t, policyMatchesAllowlist("dev", "environment", []string{"prod"}, PolicyAllowlists{}))
	assert.True(t, policyMatchesAllowlist("   ", "environment", []string{"prod"}, PolicyAllowlists{}), "an empty value has nothing to restrict")
	assert.False(t, policyMatchesAllowlist(42, "environment", []string{"prod"}, PolicyAllowlists{}))
	assert.False(t, policyMatchesAllowlist("x", "environment", []string{}, PolicyAllowlists{}), "an empty explicit list allows nothing")

	// not_matches_allowlist is the complement through the evaluator.
	w := PolicyWorkload{ImageRegistry: "docker.io"}
	assert.True(t, policyEvalWhen(w, &PolicyWhen{Field: "image.registry", Op: "not_matches_allowlist", Value: regSetting}, al))
	assert.False(t, policyEvalWhen(PolicyWorkload{ImageRegistry: "ghcr.io"}, &PolicyWhen{Field: "image.registry", Op: "not_matches_allowlist", Value: regSetting}, al))
}

func TestCov2UpdatesPolicyWithoutDatabase(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })

	assert.Equal(t, policyProfileBalanced, policyActiveProfile())
	assert.False(t, policyIsAdminExemptForProfile(policyProfileBalanced))
	assert.True(t, policyIsAdminExemptForProfile(policyProfileOpen), "the open profile exempts admins by default")
	assert.Equal(t, PolicyAllowlists{}, policyCurrentAllowlists())
	rules := policyLoadBaseRules(policyProfileSafe)
	assert.NotEmpty(t, rules, "built-in rules load without a database")
	assert.Nil(t, policyLoadOverrides())
	assert.Nil(t, policyActiveBreakGlassSet(5, time.Now()))
	tid, tname := policyCallerTeam(&UserClaims{ID: 5})
	assert.Zero(t, tid)
	assert.Empty(t, tname)

	// Evaluation still works (built-ins only) and a nil caller is evaluated as an anonymous non-admin.
	w := policySafeBaselineWorkload()
	w.Privileged = true
	res := policyEvaluateWorkloads(nil, []PolicyWorkload{w})
	assert.False(t, res.Allowed)
	assert.True(t, policyHasViolation(res, "policy.no_privileged"))
	assert.False(t, res.AdminExempt)
}

func TestCov2UpdatesPolicyLoadRulesFromDatabase(t *testing.T) {
	cov2UpdatesPolicyEnv(t)
	catalog := policyBuiltInCatalog()
	require.NotEmpty(t, catalog)
	builtin := catalog[0].Rule.ID

	// A stored record for a built-in rule overrides enable/effect/message/remediation only where set.
	require.NoError(t, db.GormDB.Create(&PolicyRuleRecord{RuleID: builtin, Enabled: false, Effect: policyEffectWarn, Message: "custom msg"}).Error)
	cov2UpdatesPolicyRule(t, "cov2.custom", policyEffectDeny, cov2UpdatesNameBad, policyActionCreate, policyActionExec)
	cov2UpdatesPolicyRule(t, "cov2.bad_json", policyEffectDeny, `{not json`)
	cov2UpdatesPolicyRule(t, "cov2.bad_effect", "allow", cov2UpdatesNameBad)
	cov2UpdatesPolicyRule(t, "cov2.bad_field", policyEffectDeny, `{"field":"nope","op":"equals","value":1}`)
	require.NoError(t, db.GormDB.Create(&PolicyRuleRecord{RuleID: "cov2.bad_applies", Title: "t", Enabled: true, Effect: policyEffectDeny, WhenJSON: cov2UpdatesNameBad, AppliesToJSON: "[[["}).Error)

	rules := policyLoadBaseRules(policyProfileBalanced)
	byID := map[string]PolicyRule{}
	for _, r := range rules {
		byID[r.ID] = r
	}
	b := byID[builtin]
	assert.False(t, b.Enabled)
	assert.Equal(t, policyEffectWarn, b.Effect)
	assert.Equal(t, "custom msg", b.Message)
	assert.Equal(t, catalog[0].Rule.Remediation, b.Remediation, "unset fields keep the built-in text")
	assert.True(t, b.BuiltIn)

	c, ok := byID["cov2.custom"]
	require.True(t, ok)
	assert.Equal(t, []string{policyActionCreate, policyActionExec}, c.AppliesTo)
	assert.False(t, c.BuiltIn)
	assert.NotContains(t, byID, "cov2.bad_json", "records with unparsable conditions are ignored")
	assert.NotContains(t, byID, "cov2.bad_effect", "records failing validation are ignored")
	assert.NotContains(t, byID, "cov2.bad_field")
	_, ok = byID["cov2.bad_applies"]
	assert.True(t, ok, "an unparsable applies_to is dropped and the rule keeps the default applicability")
	assert.Empty(t, byID["cov2.bad_applies"].AppliesTo)

	// Applicability of the default (empty) applies_to list.
	assert.True(t, policyRuleApplies(PolicyRule{}, policyActionCreate))
	assert.True(t, policyRuleApplies(PolicyRule{}, policyActionUpdate))
	assert.True(t, policyRuleApplies(PolicyRule{}, policyActionCompose))
	assert.False(t, policyRuleApplies(PolicyRule{}, policyActionExec))
	assert.False(t, policyRuleApplies(PolicyRule{}, policyActionDelete))
	assert.True(t, policyRuleApplies(PolicyRule{AppliesTo: []string{policyActionDelete}}, policyActionDelete))
	assert.False(t, policyRuleApplies(PolicyRule{AppliesTo: []string{policyActionDelete}}, policyActionCreate))

	// A broken rules table degrades to the built-ins instead of failing evaluation.
	require.NoError(t, db.GormDB.Migrator().DropTable(&PolicyRuleRecord{}))
	rules = policyLoadBaseRules(policyProfileBalanced)
	assert.Len(t, rules, len(catalog))
}

func TestCov2UpdatesPolicyOverridesByTeamAndScope(t *testing.T) {
	enabled, disabled := true, false
	base := []PolicyRule{
		{ID: "a", Enabled: true, Effect: policyEffectDeny},
		{ID: "b", Enabled: false, Effect: policyEffectWarn},
	}
	apply := func(ovs []PolicyOverride, teamID uint, team, project, env string) map[string]PolicyRule {
		out := map[string]PolicyRule{}
		for _, r := range policyApplyOverrides(base, ovs, teamID, team, project, env) {
			out[r.ID] = r
		}
		return out
	}

	// No overrides: the same slice comes back and the input is never mutated.
	assert.Equal(t, base, policyApplyOverrides(base, nil, 1, "t", "p", "prod"))

	ovs := []PolicyOverride{
		{ScopeType: "team", ScopeValue: "7", RuleID: "a", Enabled: &disabled},
		{ScopeType: "team", ScopeValue: "ghost", RuleID: "missing-rule", Enabled: &disabled},
		{ScopeType: "env", ScopeValue: "production", RuleID: "b", Enabled: &enabled},
		{ScopeType: "project", ScopeValue: "Shop", RuleID: "b", Effect: policyEffectDeny},
		{ScopeType: "project_env", ScopeValue: " shop:prod ", RuleID: "a", Effect: policyEffectRequireApproval},
	}
	// Matching team by numeric ID.
	got := apply(ovs, 7, "", "", "")
	assert.False(t, got["a"].Enabled)
	assert.False(t, got["b"].Enabled, "project/env overrides need project/env context")
	// A different team is unaffected.
	got = apply(ovs, 8, "other", "", "")
	assert.True(t, got["a"].Enabled)
	// Team by name, case-insensitively, when the ID is unknown.
	named := []PolicyOverride{{ScopeType: "team", ScopeValue: "DEPLOYERS", RuleID: "a", Enabled: &disabled}}
	assert.False(t, apply(named, 0, "deployers", "", "")["a"].Enabled)
	assert.True(t, apply(named, 0, "", "", "")["a"].Enabled, "no team at all means no team override")
	// Project + environment layering, last (most specific) wins.
	got = apply(ovs, 0, "", "shop", "PROD")
	assert.True(t, got["b"].Enabled)
	assert.Equal(t, policyEffectDeny, got["b"].Effect)
	assert.Equal(t, policyEffectRequireApproval, got["a"].Effect)
	assert.Equal(t, policyEffectDeny, base[0].Effect, "the base rules are not modified")
	assert.False(t, base[1].Enabled)
}

func TestCov2UpdatesPolicyBreakGlassAndAdminExempt(t *testing.T) {
	cov2UpdatesPolicyEnv(t)
	cov2UpdatesPolicyRule(t, "cov2.deny_bad", policyEffectDeny, cov2UpdatesNameBad)
	cov2UpdatesPolicyRule(t, "cov2.approve_bad", policyEffectRequireApproval, cov2UpdatesNameBad)
	deployer := &UserClaims{ID: mcpDeployer, Username: "deployer", CanCreateDeployments: true}
	admin := &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true}
	w := cov2UpdatesBadWorkload()

	res := policyEvaluateWorkloads(deployer, []PolicyWorkload{w})
	assert.False(t, res.Allowed)
	assert.Equal(t, policyEffectDeny, res.Decision)
	assert.True(t, policyHasViolation(res, "cov2.deny_bad"))
	assert.True(t, res.ApprovalRequired)
	require.Len(t, res.ApprovalTriggers, 1)
	assert.Equal(t, SeverityBlock, res.ApprovalTriggers[0].Severity)
	findings := policyToOpFindings(res)
	var codes []string
	for _, f := range findings {
		codes = append(codes, f.Severity+":"+f.Code)
		if f.Code == "cov2.deny_bad" {
			assert.Contains(t, f.Message, "[bad] msg cov2.deny_bad")
			assert.Contains(t, f.Message, "Remediation: fix cov2.deny_bad")
		}
		if f.Code == "cov2.approve_bad" {
			assert.True(t, strings.HasSuffix(f.Message, "(approval required)"))
		}
	}
	assert.Contains(t, codes, "block:cov2.deny_bad")
	assert.Contains(t, codes, "block:cov2.approve_bad")

	// Only an approval rule: decision is require_approval.
	require.NoError(t, db.GormDB.Where("rule_id = ?", "cov2.deny_bad").Delete(&PolicyRuleRecord{}).Error)
	res = policyEvaluateWorkloads(deployer, []PolicyWorkload{w})
	assert.Equal(t, policyEffectRequireApproval, res.Decision)
	assert.False(t, res.Allowed)
	cov2UpdatesPolicyRule(t, "cov2.deny_bad", policyEffectDeny, cov2UpdatesNameBad)

	// Break-glass: only an active, unexpired, unrevoked grant covering the rule counts.
	future, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	mk := func(scope, status string, exp *time.Time, revoked *time.Time) uint {
		g := ElevationGrant{UserID: mcpDeployer, Username: "deployer", Scope: scope, Reason: "r", Status: status, ExpiresAt: exp, RevokedAt: revoked}
		require.NoError(t, db.GormDB.Create(&g).Error)
		return g.ID
	}
	mk("cov2.deny_bad", elevationStatusActive, &past, nil)     // expired
	mk("cov2.deny_bad", elevationStatusActive, &future, &past) // revoked
	mk("cov2.deny_bad", elevationStatusPending, &future, nil)  // never granted
	mk("cov2.other_rule", elevationStatusActive, &future, nil) // other rule
	res = policyEvaluateWorkloads(deployer, []PolicyWorkload{w})
	assert.True(t, policyHasViolation(res, "cov2.deny_bad"), "grants that are expired, revoked, pending or for another rule do not help")
	assert.False(t, res.BreakGlassUsed)
	// Another user's grant never applies.
	require.NoError(t, db.GormDB.Create(&ElevationGrant{UserID: mcpObserver, Username: "o", Scope: "all-policy", Reason: "r", Status: elevationStatusActive, ExpiresAt: &future}).Error)
	res = policyEvaluateWorkloads(deployer, []PolicyWorkload{w})
	assert.True(t, policyHasViolation(res, "cov2.deny_bad"))

	g1 := mk(" , cov2.deny_bad ,", elevationStatusActive, &future, nil)
	g2 := mk("*", elevationStatusActive, &future, nil)
	res = policyEvaluateWorkloads(deployer, []PolicyWorkload{w})
	assert.False(t, policyHasViolation(res, "cov2.deny_bad"), "a covering grant downgrades the deny")
	assert.True(t, policyHasWarning(res, "cov2.deny_bad"))
	assert.True(t, res.BreakGlassUsed)
	assert.Equal(t, []uint{g1, g2}, res.BreakGlassIDs, "only grants that covered the bypassed rule are reported, in ascending order")
	assert.True(t, res.ApprovalRequired, "break-glass does not waive approval rules")
	assert.Equal(t, policyEffectRequireApproval, res.Decision)
	for _, f := range policyToOpFindings(res) {
		if f.Code == "cov2.deny_bad" {
			assert.Equal(t, SeverityWarn, f.Severity)
			assert.Contains(t, f.Message, "(allowed via break-glass)")
		}
	}

	covers := policyActiveBreakGlassSet(mcpDeployer, time.Now())
	require.Len(t, covers, 3, "expired, revoked and pending grants are not usable")
	assert.Equal(t, []uint{g1, g2}, policyCoveringGrantIDs(covers, "cov2.deny_bad"))
	assert.Equal(t, []uint{g2}, policyCoveringGrantIDs(covers, "unrelated.rule"), "only the wildcard grant covers an unlisted rule")
	assert.Nil(t, policyActiveBreakGlassSet(0, time.Now()))

	// Administrators are subject to deny rules unless admin_exempt is enabled.
	res = policyEvaluateWorkloads(admin, []PolicyWorkload{w})
	assert.False(t, res.Allowed)
	assert.True(t, policyHasViolation(res, "cov2.deny_bad"))
	require.NoError(t, SetFeatureSetting(policySettingAdminExempt, "true"))
	res = policyEvaluateWorkloads(admin, []PolicyWorkload{w})
	assert.True(t, res.AdminExempt)
	assert.True(t, res.Allowed)
	assert.Equal(t, policyEffectWarn, res.Decision)
	assert.True(t, policyHasWarning(res, "cov2.deny_bad"))
	assert.True(t, policyHasWarning(res, "cov2.approve_bad"), "an exempt admin does not need approval either")
	assert.False(t, res.ApprovalRequired)
	assert.False(t, res.BreakGlassUsed)
	res = policyEvaluateWorkloads(deployer, []PolicyWorkload{w})
	assert.False(t, res.AdminExempt, "the exemption never applies to non-admins")
}

func TestCov2UpdatesPolicyTeamOverrideAndEvaluateUpdate(t *testing.T) {
	cov2UpdatesPolicyEnv(t)
	cov2UpdatesPolicyRule(t, "cov2.deny_bad", policyEffectDeny, cov2UpdatesNameBad)
	cov2UpdatesPolicyRule(t, "cov2.deny_priv", policyEffectDeny, `{"field":"privileged","op":"equals","value":true}`)
	cov2UpdatesPolicyRule(t, "cov2.approve_bad", policyEffectRequireApproval, cov2UpdatesNameBad)
	member := &UserClaims{ID: mcpTeamDeploy, Username: "teamdeployer"}
	owned := cov2UpdatesBadWorkload() // labelled as owned by the "deployers" team
	w := cov2UpdatesBadWorkload()
	delete(w.Labels, "lighthouse.owner")
	w.OwnerTeam, w.OwnerTeamID = "", 0

	// The caller's team (resolved from the database) selects team overrides, by ID.
	res := policyEvaluateWorkloads(member, []PolicyWorkload{w})
	assert.True(t, policyHasViolation(res, "cov2.deny_bad"))
	off := false
	require.NoError(t, db.GormDB.Create(&PolicyOverride{ScopeType: "team", ScopeValue: "1", RuleID: "cov2.deny_bad", Enabled: &off}).Error)
	res = policyEvaluateWorkloads(member, []PolicyWorkload{w})
	assert.False(t, policyHasViolation(res, "cov2.deny_bad"), "team override applies through the caller's team")
	res = policyEvaluateWorkloads(&UserClaims{ID: mcpDeployer, Username: "deployer"}, []PolicyWorkload{w})
	assert.True(t, policyHasViolation(res, "cov2.deny_bad"), "a caller outside the team is unaffected")
	res = policyEvaluateWorkloads(&UserClaims{ID: mcpDeployer, Username: "deployer"}, []PolicyWorkload{owned})
	assert.False(t, policyHasViolation(res, "cov2.deny_bad"), "a workload owned by the team gets the team override whoever deploys it")
	require.NoError(t, db.GormDB.Where("1 = 1").Delete(&PolicyOverride{}).Error)

	// Update evaluation: violations that already existed on the container are downgraded to warnings.
	oldW := cov2UpdatesBadWorkload()
	newW := cov2UpdatesBadWorkload()
	deployer := &UserClaims{ID: mcpDeployer, Username: "deployer"}
	res = policyEvaluateUpdate(deployer, oldW, newW)
	assert.False(t, policyHasViolation(res, "cov2.deny_bad"))
	var pre *PolicyViolation
	for i := range res.Warnings {
		if res.Warnings[i].RuleID == "cov2.deny_bad" {
			pre = &res.Warnings[i]
		}
	}
	require.NotNil(t, pre)
	assert.True(t, pre.PreExisting)
	assert.Equal(t, SeverityWarn, pre.Severity)
	assert.True(t, strings.HasSuffix(pre.Message, "(pre-existing on container)"))
	assert.True(t, res.ApprovalRequired, "an approval rule still applies to the edit")
	assert.False(t, res.Allowed)
	assert.Equal(t, policyEffectRequireApproval, res.Decision)

	// A violation the edit introduces still blocks.
	newW.Privileged = true
	res = policyEvaluateUpdate(deployer, oldW, newW)
	assert.True(t, policyHasViolation(res, "cov2.deny_priv"))
	assert.False(t, policyHasViolation(res, "cov2.deny_bad"))
	assert.Equal(t, policyEffectDeny, res.Decision)
	assert.False(t, res.Allowed)

	// With no approval rule and only pre-existing denies the edit is allowed with warnings.
	require.NoError(t, db.GormDB.Where("rule_id = ?", "cov2.approve_bad").Delete(&PolicyRuleRecord{}).Error)
	res = policyEvaluateUpdate(deployer, oldW, cov2UpdatesBadWorkload())
	assert.True(t, res.Allowed)
	assert.Equal(t, policyEffectWarn, res.Decision)
	assert.Empty(t, res.Violations)

	// A clean edit short-circuits.
	clean := policySafeBaselineWorkload()
	res = policyEvaluateUpdate(deployer, clean, clean)
	assert.True(t, res.Allowed)
	assert.Equal(t, "allow", res.Decision)
}
