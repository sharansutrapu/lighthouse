package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"
)

// updatesEffectivePolicy is the resolved policy for a single container after
// applying precedence: DB container > DB stack > DB label > LightHouse labels >
// Watchtower labels > default (notify).
type updatesEffectivePolicy struct {
	Mode                 string `json:"mode"`
	Window               string `json:"window"`
	CooldownHours        int    `json:"cooldown_hours"`
	Pin                  string `json:"pin"`
	RequireScan          bool   `json:"require_scan"`
	HealthTimeoutSeconds int    `json:"health_timeout_seconds"`
	Source               string `json:"source"`
	OwnerUserID          uint   `json:"owner_user_id,omitempty"`
}

func defaultUpdatesPolicy() updatesEffectivePolicy {
	return updatesEffectivePolicy{
		Mode:                 updatesModeNotify,
		CooldownHours:        updatesDefaultCooldownHours,
		Pin:                  updatesPinNone,
		RequireScan:          false,
		HealthTimeoutSeconds: updatesDefaultHealthTimeout,
		Source:               "default",
	}
}

func validateUpdatePolicy(p *UpdatePolicy) error {
	if p == nil {
		return errors.New("policy is required")
	}
	p.Scope = strings.ToLower(strings.TrimSpace(p.Scope))
	p.Subject = strings.TrimSpace(p.Subject)
	p.Mode = strings.ToLower(strings.TrimSpace(p.Mode))
	p.Pin = strings.ToLower(strings.TrimSpace(p.Pin))
	p.Window = strings.TrimSpace(p.Window)

	switch p.Scope {
	case updatesScopeContainer, updatesScopeStack, updatesScopeLabel:
	default:
		return errors.New("scope must be container, stack, or label")
	}
	if p.Subject == "" || len(p.Subject) > 255 {
		return errors.New("subject is required and must be at most 255 characters")
	}
	switch p.Mode {
	case updatesModeOff, updatesModeNotify, updatesModeAuto, updatesModeApproval:
	default:
		return errors.New("mode must be off, notify, auto, or approval")
	}
	if p.Pin == "" {
		p.Pin = updatesPinNone
	}
	switch p.Pin {
	case updatesPinNone, updatesPinPatch, updatesPinMinor, updatesPinMajorLock:
	default:
		return errors.New("pin must be none, patch, minor, or major-lock")
	}
	if p.CooldownHours < 0 || p.CooldownHours > 720 {
		return errors.New("cooldown_hours must be between 0 and 720")
	}
	if p.HealthTimeoutSeconds == 0 {
		p.HealthTimeoutSeconds = updatesDefaultHealthTimeout
	}
	if p.HealthTimeoutSeconds < 5 || p.HealthTimeoutSeconds > 600 {
		return errors.New("health_timeout_seconds must be between 5 and 600")
	}
	if p.Window != "" {
		if err := validateUpdatesWindow(p.Window); err != nil {
			return err
		}
	}
	return nil
}

func validateUpdatesWindow(window string) error {
	window = strings.TrimSpace(window)
	if window == "" {
		return nil
	}
	// If it matches an existing maintenance window by ID or name, accept it.
	if db.GormDB != nil {
		for _, w := range loadMaintenanceWindows() {
			if fmt.Sprint(w.ID) == window || strings.EqualFold(w.Name, window) {
				return nil
			}
		}
	}
	// Otherwise it must be a valid cron window: "<cron>" or "<cron>|<durationMin>[|<tz>]".
	_, _, _, err := parseUpdatesCronWindow(window)
	return err
}

func parseUpdatesCronWindow(window string) (expr string, dur time.Duration, tz string, err error) {
	parts := strings.Split(strings.TrimSpace(window), "|")
	expr = strings.TrimSpace(parts[0])
	dur = 60 * time.Minute
	tz = "UTC"
	if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
		mins, convErr := strconv.Atoi(strings.TrimSpace(parts[1]))
		if convErr != nil || mins < 1 || mins > 24*60 {
			return "", 0, "", errors.New("window duration must be 1..1440 minutes")
		}
		dur = time.Duration(mins) * time.Minute
	}
	if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
		tz = strings.TrimSpace(parts[2])
	}
	if len(parts) > 3 {
		return "", 0, "", errors.New("invalid window format")
	}
	if _, err := parseCronExpr(expr); err != nil {
		return "", 0, "", fmt.Errorf("window must name a maintenance window or valid cron expression: %w", err)
	}
	if _, err := cronLoadZone(tz); err != nil {
		return "", 0, "", err
	}
	return expr, dur, tz, nil
}

// updatesInPolicyWindow reports whether `at` lies inside the policy's update
// window (empty window allows any time).
func updatesInPolicyWindow(window string, at time.Time) bool {
	window = strings.TrimSpace(window)
	if window == "" {
		return true
	}
	if db.GormDB != nil {
		for _, w := range loadMaintenanceWindows() {
			if fmt.Sprint(w.ID) == window || strings.EqualFold(w.Name, window) {
				_, _, ok := w.span(at)
				return ok
			}
		}
	}
	expr, dur, tz, err := parseUpdatesCronWindow(window)
	if err != nil {
		return false
	}
	c, err := parseCronExpr(expr)
	if err != nil {
		return false
	}
	loc, err := cronLoadZone(tz)
	if err != nil {
		return false
	}
	start := c.next(at.Add(-dur), loc)
	return !start.IsZero() && !start.After(at) && at.Before(start.Add(dur))
}

// updatesIsHeldAt reports whether a maintenance window with HoldUpdates=true
// blocks updates for subject at `at`.
func updatesIsHeldAt(subject, env string, at time.Time) (*MaintenanceWindow, bool) {
	if db.GormDB == nil {
		return nil, false
	}
	aw := maintenanceFor(subject, env, at, func(w *MaintenanceWindow) bool { return w.HoldUpdates })
	if aw == nil {
		return nil, false
	}
	w := aw.Window
	return &w, true
}

func loadAllUpdatePolicies() []UpdatePolicy {
	if db.GormDB == nil {
		return nil
	}
	var policies []UpdatePolicy
	_ = db.GormDB.Order("id asc").Find(&policies).Error
	return policies
}

func matchLabelPolicy(subject string, labels map[string]string) bool {
	if len(labels) == 0 || subject == "" {
		return false
	}
	if k, v, hasEq := strings.Cut(subject, "="); hasEq {
		val, ok := labels[strings.TrimSpace(k)]
		return ok && val == strings.TrimSpace(v)
	}
	_, ok := labels[subject]
	return ok
}

// resolveUpdatePolicy resolves the effective policy for a container using:
// 1. DB container policy
// 2. DB stack policy (com.docker.compose.project)
// 3. DB label policy
// 4. Container lighthouse.update* labels
// 5. Watchtower label (com.centurylinklabs.watchtower.enable=false)
// 6. Default (notify)
func resolveUpdatePolicy(containerName, stackName string, labels map[string]string, policies []UpdatePolicy) updatesEffectivePolicy {
	if p := findMatchingDBPolicy(containerName, stackName, labels, policies); p != nil {
		eff := updatesEffectivePolicy{
			Mode:                 normalizeUpdateMode(p.Mode, updatesModeNotify),
			Window:               strings.TrimSpace(p.Window),
			CooldownHours:        p.CooldownHours,
			Pin:                  normalizeUpdatePin(p.Pin),
			RequireScan:          p.RequireScan,
			HealthTimeoutSeconds: p.HealthTimeoutSeconds,
			Source:               "policy:" + p.Scope + ":" + p.Subject,
			OwnerUserID:          p.OwnerUserID,
		}
		if eff.HealthTimeoutSeconds <= 0 {
			eff.HealthTimeoutSeconds = updatesDefaultHealthTimeout
		}
		return eff
	}

	eff := defaultUpdatesPolicy()
	if len(labels) == 0 {
		return eff
	}

	hasLH := false
	if rawMode, ok := labels[updatesLabelMode]; ok && strings.TrimSpace(rawMode) != "" {
		if m := normalizeUpdateMode(rawMode, ""); m != "" {
			eff.Mode = m
			eff.Source = "label:" + updatesLabelMode
			hasLH = true
		}
	}
	if v := strings.TrimSpace(labels[updatesLabelWindow]); v != "" {
		eff.Window = v
		hasLH = true
	}
	if v := strings.TrimSpace(labels[updatesLabelCooldown]); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 720 {
			eff.CooldownHours = n
			hasLH = true
		}
	}
	if v := strings.TrimSpace(labels[updatesLabelPin]); v != "" {
		eff.Pin = normalizeUpdatePin(v)
		hasLH = true
	}
	if v := strings.ToLower(strings.TrimSpace(labels[updatesLabelRequireScan])); v == "true" || v == "1" || v == "yes" {
		eff.RequireScan = true
		hasLH = true
	} else if v == "false" || v == "0" || v == "no" {
		eff.RequireScan = false
		hasLH = true
	}
	if v := strings.TrimSpace(labels[updatesLabelHealthTimeout]); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 5 && n <= 600 {
			eff.HealthTimeoutSeconds = n
			hasLH = true
		}
	}

	if !hasLH {
		if wt, ok := labels[updatesLabelWatchtower]; ok {
			switch strings.ToLower(strings.TrimSpace(wt)) {
			case "false", "0", "no":
				eff.Mode = updatesModeOff
				eff.Source = "label:" + updatesLabelWatchtower
			case "true", "1", "yes":
				eff.Mode = updatesModeNotify
				eff.Source = "label:" + updatesLabelWatchtower
			}
		}
	}
	return eff
}

func findMatchingDBPolicy(containerName, stackName string, labels map[string]string, policies []UpdatePolicy) *UpdatePolicy {
	for i := range policies {
		if policies[i].Scope == updatesScopeContainer && strings.EqualFold(policies[i].Subject, containerName) {
			return &policies[i]
		}
	}
	if stackName != "" {
		for i := range policies {
			if policies[i].Scope == updatesScopeStack && strings.EqualFold(policies[i].Subject, stackName) {
				return &policies[i]
			}
		}
	}
	for i := range policies {
		if policies[i].Scope == updatesScopeLabel && matchLabelPolicy(policies[i].Subject, labels) {
			return &policies[i]
		}
	}
	return nil
}

func normalizeUpdateMode(raw, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case updatesModeOff, updatesModeNotify, updatesModeAuto, updatesModeApproval:
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return fallback
	}
}

func normalizeUpdatePin(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case updatesPinNone, updatesPinPatch, updatesPinMinor, updatesPinMajorLock:
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return updatesPinNone
	}
}

// updatesPinAllows enforces version pinning rules:
// - none: allows any jump
// - major-lock: allows minor, patch, digest (blocks major)
// - minor: allows patch, digest (blocks minor, major)
// - patch: allows digest rebuilds only (blocks patch, minor, major)
func updatesPinAllows(pin, semverJump string) bool {
	switch normalizeUpdatePin(pin) {
	case updatesPinNone:
		return true
	case updatesPinMajorLock:
		return semverJump != "major"
	case updatesPinMinor:
		return semverJump == "patch" || semverJump == "digest"
	case updatesPinPatch:
		return semverJump == "digest"
	default:
		return true
	}
}
