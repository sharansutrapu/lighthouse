package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCov2UpdatesValidatePolicyBoundaries(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	ok := func() UpdatePolicy {
		return UpdatePolicy{Scope: " Container ", Subject: " web ", Mode: " AUTO ", Pin: "", HealthTimeoutSeconds: 0}
	}

	assert.EqualError(t, validateUpdatePolicy(nil), "policy is required")

	p := ok()
	require.NoError(t, validateUpdatePolicy(&p))
	assert.Equal(t, "container", p.Scope, "input is normalised")
	assert.Equal(t, "web", p.Subject)
	assert.Equal(t, updatesModeAuto, p.Mode)
	assert.Equal(t, updatesPinNone, p.Pin, "an empty pin defaults to none")
	assert.Equal(t, updatesDefaultHealthTimeout, p.HealthTimeoutSeconds, "an unset health timeout defaults")

	for name, mutate := range map[string]func(*UpdatePolicy){
		"bad scope":          func(p *UpdatePolicy) { p.Scope = "cluster" },
		"empty subject":      func(p *UpdatePolicy) { p.Subject = "  " },
		"subject too long":   func(p *UpdatePolicy) { p.Subject = strings.Repeat("s", 256) },
		"bad mode":           func(p *UpdatePolicy) { p.Mode = "yolo" },
		"bad pin":            func(p *UpdatePolicy) { p.Pin = "exact" },
		"negative cooldown":  func(p *UpdatePolicy) { p.CooldownHours = -1 },
		"cooldown too large": func(p *UpdatePolicy) { p.CooldownHours = 721 },
		"timeout too small":  func(p *UpdatePolicy) { p.HealthTimeoutSeconds = 4 },
		"timeout too large":  func(p *UpdatePolicy) { p.HealthTimeoutSeconds = 601 },
		"bad window":         func(p *UpdatePolicy) { p.Window = "not a cron" },
	} {
		p := ok()
		mutate(&p)
		assert.Error(t, validateUpdatePolicy(&p), name)
	}
	for name, mutate := range map[string]func(*UpdatePolicy){
		"cooldown 0":        func(p *UpdatePolicy) { p.CooldownHours = 0 },
		"cooldown 720":      func(p *UpdatePolicy) { p.CooldownHours = 720 },
		"timeout 5":         func(p *UpdatePolicy) { p.HealthTimeoutSeconds = 5 },
		"timeout 600":       func(p *UpdatePolicy) { p.HealthTimeoutSeconds = 600 },
		"subject 255":       func(p *UpdatePolicy) { p.Subject = strings.Repeat("s", 255) },
		"label scope":       func(p *UpdatePolicy) { p.Scope = updatesScopeLabel },
		"cron window":       func(p *UpdatePolicy) { p.Window = "0 2 * * *|90|Europe/Berlin" },
		"cron window short": func(p *UpdatePolicy) { p.Window = "0 2 * * *" },
	} {
		p := ok()
		mutate(&p)
		assert.NoError(t, validateUpdatePolicy(&p), name)
	}
}

func TestCov2UpdatesWindowValidationAndMembership(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	now := time.Date(2026, 12, 16, 2, 30, 0, 0, time.UTC)
	start, end := now.Add(-time.Hour), now.Add(time.Hour)
	mw := MaintenanceWindow{Name: "Night Shift", ScopeKind: maintScopeAll, StartsAt: &start, EndsAt: &end}
	require.NoError(t, db.GormDB.Create(&mw).Error)

	// Empty and named windows are valid; so is a cron window; junk is not.
	assert.NoError(t, validateUpdatesWindow(""))
	assert.NoError(t, validateUpdatesWindow("  "))
	assert.NoError(t, validateUpdatesWindow("night shift"), "named windows match case-insensitively")
	assert.NoError(t, validateUpdatesWindow(fmt.Sprint(mw.ID)), "a window can be referenced by ID")
	assert.NoError(t, validateUpdatesWindow("0 2 * * *|30"))
	for _, bad := range []string{"someday", "0 2 * * *|0", "0 2 * * *|1441", "0 2 * * *|x", "0 2 * * *|60|Mars/Base", "0 2 * * *|60|UTC|extra", "99 99 * * *"} {
		assert.Error(t, validateUpdatesWindow(bad), bad)
	}

	// Membership: empty window is always open; named windows use their own span.
	assert.True(t, updatesInPolicyWindow("", now))
	assert.True(t, updatesInPolicyWindow("   ", now))
	assert.True(t, updatesInPolicyWindow("Night Shift", now))
	assert.True(t, updatesInPolicyWindow(fmt.Sprint(mw.ID), now))
	assert.False(t, updatesInPolicyWindow("Night Shift", now.Add(3*time.Hour)), "after the maintenance window ends")

	// Cron windows: boundaries are start-inclusive, end-exclusive.
	assert.True(t, updatesInPolicyWindow("0 2 * * *|60|UTC", time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)))
	assert.True(t, updatesInPolicyWindow("0 2 * * *|60|UTC", time.Date(2026, 12, 16, 2, 59, 59, 0, time.UTC)))
	assert.False(t, updatesInPolicyWindow("0 2 * * *|60|UTC", time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)))
	assert.False(t, updatesInPolicyWindow("0 2 * * *|60|UTC", time.Date(2026, 12, 16, 1, 59, 59, 0, time.UTC)))
	assert.True(t, updatesInPolicyWindow("0 2 * * *|60|Europe/Berlin", time.Date(2026, 12, 16, 1, 30, 0, 0, time.UTC)), "02:30 Berlin is 01:30 UTC in winter")

	// An unparsable window never opens (fails closed).
	assert.False(t, updatesInPolicyWindow("garbage", now))
	assert.False(t, updatesInPolicyWindow("0 2 * * *|60|Mars/Base", now))
	assert.False(t, updatesInPolicyWindow("0 2 * * *|0", now))

	// Without a database only the cron form can be evaluated.
	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })
	assert.False(t, updatesInPolicyWindow("Night Shift", now), "a named window cannot be resolved without a database")
	assert.True(t, updatesInPolicyWindow("30 2 * * *|10|UTC", now))
	assert.NoError(t, validateUpdatesWindow("0 2 * * *"))
	assert.Error(t, validateUpdatesWindow("Night Shift"))
}

func TestCov2UpdatesResolvePolicyLabelsAndMatching(t *testing.T) {
	// matchLabelPolicy
	assert.False(t, matchLabelPolicy("tier", nil))
	assert.False(t, matchLabelPolicy("", map[string]string{"tier": "prod"}))
	assert.True(t, matchLabelPolicy("tier", map[string]string{"tier": "prod"}), "key-only selector")
	assert.False(t, matchLabelPolicy("env", map[string]string{"tier": "prod"}))
	assert.True(t, matchLabelPolicy("tier = prod", map[string]string{"tier": "prod"}), "key=value selector tolerates spaces")
	assert.False(t, matchLabelPolicy("tier=dev", map[string]string{"tier": "prod"}))
	assert.False(t, matchLabelPolicy("env=prod", map[string]string{"tier": "prod"}))

	// normalizers
	assert.Equal(t, updatesModeAuto, normalizeUpdateMode(" AUTO ", "x"))
	assert.Equal(t, "fallback", normalizeUpdateMode("sometimes", "fallback"))
	assert.Equal(t, "", normalizeUpdateMode("", ""))
	assert.Equal(t, updatesPinMinor, normalizeUpdatePin("Minor"))
	assert.Equal(t, updatesPinNone, normalizeUpdatePin("exact"))

	// DB policy: unknown mode falls back to notify, missing timeout to the default, owner is carried.
	pol := resolveUpdatePolicy("web", "", nil, []UpdatePolicy{{Scope: updatesScopeContainer, Subject: "WEB", Mode: "weird", Pin: "weird", OwnerUserID: 9, Window: " night "}})
	assert.Equal(t, updatesModeNotify, pol.Mode)
	assert.Equal(t, updatesPinNone, pol.Pin)
	assert.Equal(t, updatesDefaultHealthTimeout, pol.HealthTimeoutSeconds)
	assert.Equal(t, uint(9), pol.OwnerUserID)
	assert.Equal(t, "night", pol.Window)
	assert.Equal(t, "policy:container:WEB", pol.Source)

	// Labels: every recognised key, with out-of-range values ignored.
	labels := map[string]string{
		updatesLabelMode: "approval", updatesLabelWindow: " 0 3 * * * ", updatesLabelCooldown: "720", updatesLabelPin: "minor",
		updatesLabelRequireScan: "YES", updatesLabelHealthTimeout: "600",
	}
	pol = resolveUpdatePolicy("c", "", labels, nil)
	assert.Equal(t, updatesModeApproval, pol.Mode)
	assert.Equal(t, "0 3 * * *", pol.Window)
	assert.Equal(t, 720, pol.CooldownHours)
	assert.Equal(t, updatesPinMinor, pol.Pin)
	assert.True(t, pol.RequireScan)
	assert.Equal(t, 600, pol.HealthTimeoutSeconds)
	assert.Equal(t, "label:"+updatesLabelMode, pol.Source)

	bad := map[string]string{updatesLabelMode: "sometimes", updatesLabelCooldown: "721", updatesLabelHealthTimeout: "4", updatesLabelRequireScan: "maybe"}
	pol = resolveUpdatePolicy("c", "", bad, nil)
	def := defaultUpdatesPolicy()
	assert.Equal(t, def, pol, "invalid label values leave the default policy untouched")
	for _, tc := range []struct {
		labels map[string]string
		want   bool
	}{
		{map[string]string{updatesLabelRequireScan: "false"}, false},
		{map[string]string{updatesLabelRequireScan: "0"}, false},
		{map[string]string{updatesLabelRequireScan: "no"}, false},
		{map[string]string{updatesLabelRequireScan: "1"}, true},
		{map[string]string{updatesLabelRequireScan: "true"}, true},
	} {
		assert.Equal(t, tc.want, resolveUpdatePolicy("c", "", tc.labels, nil).RequireScan, "%v", tc.labels)
	}
	assert.Equal(t, 0, resolveUpdatePolicy("c", "", map[string]string{updatesLabelCooldown: "0"}, nil).CooldownHours, "0 disables the cooldown")
	assert.Equal(t, 5, resolveUpdatePolicy("c", "", map[string]string{updatesLabelHealthTimeout: "5"}, nil).HealthTimeoutSeconds)

	// Watchtower labels apply only when no LightHouse label did.
	assert.Equal(t, updatesModeNotify, resolveUpdatePolicy("c", "", map[string]string{updatesLabelWatchtower: "TRUE"}, nil).Mode)
	assert.Equal(t, "label:"+updatesLabelWatchtower, resolveUpdatePolicy("c", "", map[string]string{updatesLabelWatchtower: "yes"}, nil).Source)
	assert.Equal(t, updatesModeOff, resolveUpdatePolicy("c", "", map[string]string{updatesLabelWatchtower: "No"}, nil).Mode)
	assert.Equal(t, "default", resolveUpdatePolicy("c", "", map[string]string{updatesLabelWatchtower: "maybe"}, nil).Source)
	both := map[string]string{updatesLabelWatchtower: "false", updatesLabelPin: "patch"}
	pol = resolveUpdatePolicy("c", "", both, nil)
	assert.Equal(t, updatesModeNotify, pol.Mode, "a LightHouse label takes precedence over Watchtower's opt-out")
	assert.Equal(t, updatesPinPatch, pol.Pin)

	// Label-scope DB policy sits between stack and container labels.
	pol = resolveUpdatePolicy("c", "", map[string]string{"tier": "prod"}, []UpdatePolicy{{Scope: updatesScopeLabel, Subject: "tier=prod", Mode: updatesModeOff, Pin: updatesPinNone}})
	assert.Equal(t, updatesModeOff, pol.Mode)
	pol = resolveUpdatePolicy("c", "", map[string]string{"tier": "dev"}, []UpdatePolicy{{Scope: updatesScopeLabel, Subject: "tier=prod", Mode: updatesModeOff, Pin: updatesPinNone}})
	assert.Equal(t, updatesModeNotify, pol.Mode)
}

func TestCov2UpdatesPinMatrix(t *testing.T) {
	jumps := []string{"major", "minor", "patch", "digest"}
	want := map[string][]bool{
		updatesPinNone:      {true, true, true, true},
		updatesPinMajorLock: {false, true, true, true},
		updatesPinMinor:     {false, false, true, true},
		updatesPinPatch:     {false, false, false, true},
		"":                  {true, true, true, true},
		"unknown":           {true, true, true, true},
	}
	for pin, exp := range want {
		for i, j := range jumps {
			assert.Equal(t, exp[i], updatesPinAllows(pin, j), "pin=%q jump=%s", pin, j)
		}
	}
}
