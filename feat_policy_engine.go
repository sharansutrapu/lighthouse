package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"
)

// PolicyWhen is one node in a declarative JSON rule condition tree.
// A node is either a combinator (All / Any / Not) or a leaf predicate
// (Field, Op, Value).
type PolicyWhen struct {
	All   []PolicyWhen `json:"all,omitempty"`
	Any   []PolicyWhen `json:"any,omitempty"`
	Not   *PolicyWhen  `json:"not,omitempty"`
	Field string       `json:"field,omitempty"`
	Op    string       `json:"op,omitempty"`
	Value interface{}  `json:"value,omitempty"`
}

// PolicyRule is a compiled, validated policy rule.
type PolicyRule struct {
	ID          string     `json:"id"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	BuiltIn     bool       `json:"built_in"`
	Enabled     bool       `json:"enabled"`
	AppliesTo   []string   `json:"applies_to"`
	When        PolicyWhen `json:"when"`
	Effect      string     `json:"effect"` // "deny" | "warn" | "require_approval"
	Message     string     `json:"message"`
	Remediation string     `json:"remediation"`
}

// PolicyViolation is one triggered rule finding for a workload.
type PolicyViolation struct {
	RuleID      string `json:"rule_id"`
	Title       string `json:"title"`
	Effect      string `json:"effect"`   // effective effect after admin/break-glass/override
	Severity    string `json:"severity"` // "block" | "warn"
	Message     string `json:"message"`
	Remediation string `json:"remediation,omitempty"`
	Workload    string `json:"workload,omitempty"`
	BreakGlass  bool   `json:"break_glass,omitempty"`
	PreExisting bool   `json:"pre_existing,omitempty"`
}

// PolicyAllowlists holds dynamic allow-list settings for evaluation.
type PolicyAllowlists struct {
	HostBinds  []string `json:"host_bind_allowlist"`
	Registries []string `json:"registry_allowlist"`
}

// PolicyEvalResult summarises policy evaluation across one or more workloads.
type PolicyEvalResult struct {
	Profile          string            `json:"profile"`
	AdminExempt      bool              `json:"admin_exempt"`
	BreakGlassUsed   bool              `json:"break_glass_used"`
	BreakGlassIDs    []uint            `json:"break_glass_ids,omitempty"`
	Allowed          bool              `json:"allowed"`
	Decision         string            `json:"decision"` // "allow" | "warn" | "deny" | "require_approval"
	ApprovalRequired bool              `json:"approval_required"`
	Violations       []PolicyViolation `json:"violations"`
	Warnings         []PolicyViolation `json:"warnings"`
	ApprovalTriggers []PolicyViolation `json:"approval_triggers"`
	Quota            *PolicyQuotaCheck `json:"quota,omitempty"`
	Workloads        []PolicyWorkload  `json:"workloads,omitempty"`
}

var policyAllowedOps = map[string]bool{
	"equals":                true,
	"eq":                    true,
	"not_equals":            true,
	"neq":                   true,
	"in":                    true,
	"not_in":                true,
	"contains":              true,
	"not_contains":          true,
	"prefix":                true,
	"matches_allowlist":     true,
	"matches-allowlist":     true,
	"not_matches_allowlist": true,
	"exists":                true,
	"not_exists":            true,
	"greater_than":          true,
	"gt":                    true,
	"less_than":             true,
	"lt":                    true,
}

var policyAllowedActions = map[string]bool{
	policyActionCreate:  true,
	policyActionUpdate:  true,
	policyActionCompose: true,
	policyActionExec:    true,
	policyActionDelete:  true,
}

var policyKnownFields = map[string]bool{
	"privileged":       true,
	"cap_add":          true,
	"cap_drop":         true,
	"devices":          true,
	"security_opt":     true,
	"pid_mode":         true,
	"ipc_mode":         true,
	"network_mode":     true,
	"user":             true,
	"bind_sources":     true,
	"mount_targets":    true,
	"port_numbers":     true,
	"published_ports":  true,
	"image":            true,
	"image.registry":   true,
	"image.repo":       true,
	"image.tag":        true,
	"image.digest":     true,
	"memory_bytes":     true,
	"memory_mb":        true,
	"cpu_cores":        true,
	"cpu_shares":       true,
	"pids_limit":       true,
	"replicas":         true,
	"has_healthcheck":  true,
	"read_only_rootfs": true,
	"restart_policy":   true,
	"env_keys":         true,
	"environment":      true,
	"project":          true,
	"owner_team":       true,
	"action":           true,
	"kind":             true,
	"name":             true,
}

func policyIsKnownField(field string) bool {
	if policyKnownFields[field] {
		return true
	}
	if strings.HasPrefix(field, "labels.") && len(field) > len("labels.") {
		return true
	}
	return false
}

// policyValidateRule compiles and validates a PolicyRule, rejecting unknown
// fields, unknown operators, invalid effects, or oversized trees.
func policyValidateRule(r PolicyRule) error {
	id := strings.TrimSpace(r.ID)
	if id == "" || len(id) > 80 {
		return errors.New("rule id must be 1..80 characters")
	}
	if strings.TrimSpace(r.Title) == "" {
		return errors.New("rule title is required")
	}
	switch r.Effect {
	case policyEffectDeny, policyEffectWarn, policyEffectRequireApproval:
	default:
		return fmt.Errorf("invalid rule effect %q (must be deny, warn, or require_approval)", r.Effect)
	}
	for _, a := range r.AppliesTo {
		if !policyAllowedActions[a] {
			return fmt.Errorf("unknown applies_to action %q", a)
		}
	}
	count := 0
	if err := policyValidateWhen(&r.When, 1, &count); err != nil {
		return err
	}
	return nil
}

func policyValidateWhen(w *PolicyWhen, depth int, count *int) error {
	if w == nil {
		return errors.New("when condition cannot be nil")
	}
	if depth > policyMaxRuleDepth {
		return fmt.Errorf("when condition nesting exceeds maximum depth %d", policyMaxRuleDepth)
	}
	*count++
	if *count > policyMaxRuleConditions {
		return fmt.Errorf("when condition exceeds maximum %d nodes", policyMaxRuleConditions)
	}

	modes := 0
	if len(w.All) > 0 {
		modes++
	}
	if len(w.Any) > 0 {
		modes++
	}
	if w.Not != nil {
		modes++
	}
	isLeaf := w.Field != "" || w.Op != ""
	if isLeaf {
		modes++
	}
	if modes != 1 {
		return errors.New("when node must specify exactly one of all, any, not, or {field, op}")
	}
	for i := range w.All {
		if err := policyValidateWhen(&w.All[i], depth+1, count); err != nil {
			return err
		}
	}
	for i := range w.Any {
		if err := policyValidateWhen(&w.Any[i], depth+1, count); err != nil {
			return err
		}
	}
	if w.Not != nil {
		if err := policyValidateWhen(w.Not, depth+1, count); err != nil {
			return err
		}
	}
	if isLeaf {
		if !policyIsKnownField(w.Field) {
			return fmt.Errorf("unknown workload field %q", w.Field)
		}
		if !policyAllowedOps[w.Op] {
			return fmt.Errorf("unknown condition operator %q", w.Op)
		}
		if w.Op == "in" || w.Op == "not_in" {
			if _, ok := policyAsStringOrNumSlice(w.Value); !ok {
				return fmt.Errorf("operator %q requires a list value", w.Op)
			}
		}
		if w.Op == "greater_than" || w.Op == "gt" || w.Op == "less_than" || w.Op == "lt" {
			if _, ok := policyAsFloat(w.Value); !ok {
				return fmt.Errorf("operator %q requires a numeric value", w.Op)
			}
		}
	}
	return nil
}

// ─── field extraction & condition evaluation ─────────────────────────────────

func policyGetField(w PolicyWorkload, field string) interface{} {
	if strings.HasPrefix(field, "labels.") {
		k := strings.TrimPrefix(field, "labels.")
		if w.Labels == nil {
			return ""
		}
		return w.Labels[k]
	}
	switch field {
	case "privileged":
		return w.Privileged
	case "cap_add":
		return w.CapAdd
	case "cap_drop":
		return w.CapDrop
	case "devices":
		return w.Devices
	case "security_opt":
		return w.SecurityOpt
	case "pid_mode":
		return w.PidMode
	case "ipc_mode":
		return w.IpcMode
	case "network_mode":
		return w.NetworkMode
	case "user":
		return w.User
	case "bind_sources":
		return w.BindSources
	case "mount_targets":
		return w.MountTargets
	case "port_numbers", "published_ports":
		return w.PortNumbers
	case "image":
		return w.Image
	case "image.registry":
		return w.ImageRegistry
	case "image.repo":
		return w.ImageRepo
	case "image.tag":
		return w.ImageTag
	case "image.digest":
		return w.ImageDigest
	case "memory_bytes":
		return w.MemoryBytes
	case "memory_mb":
		return w.MemoryMB
	case "cpu_cores":
		return w.CPUCores
	case "cpu_shares":
		return w.CPUShares
	case "pids_limit":
		return w.PidsLimit
	case "replicas":
		return w.Replicas
	case "has_healthcheck":
		return w.HasHealthcheck
	case "read_only_rootfs":
		return w.ReadOnlyRootfs
	case "restart_policy":
		return w.RestartPolicy
	case "env_keys":
		return w.EnvKeys
	case "environment":
		return w.Environment
	case "project":
		return w.Project
	case "owner_team":
		return w.OwnerTeam
	case "action":
		return w.Action
	case "kind":
		return w.Kind
	case "name":
		return w.Name
	}
	return nil
}

func policyEvalWhen(w PolicyWorkload, node *PolicyWhen, allowlists PolicyAllowlists) bool {
	if node == nil {
		return false
	}
	if len(node.All) > 0 {
		for i := range node.All {
			if !policyEvalWhen(w, &node.All[i], allowlists) {
				return false
			}
		}
		return true
	}
	if len(node.Any) > 0 {
		for i := range node.Any {
			if policyEvalWhen(w, &node.Any[i], allowlists) {
				return true
			}
		}
		return false
	}
	if node.Not != nil {
		return !policyEvalWhen(w, node.Not, allowlists)
	}
	return policyEvalLeaf(policyGetField(w, node.Field), node.Field, node.Op, node.Value, allowlists)
}

func policyEvalLeaf(actual interface{}, field, op string, expected interface{}, allowlists PolicyAllowlists) bool {
	switch op {
	case "exists":
		return policyValueExists(actual)
	case "not_exists":
		return !policyValueExists(actual)
	case "equals", "eq":
		return policyValuesEqual(actual, expected)
	case "not_equals", "neq":
		return !policyValuesEqual(actual, expected)
	case "in":
		return policyValueIn(actual, expected)
	case "not_in":
		return !policyValueIn(actual, expected)
	case "contains":
		return policyValueContains(actual, expected)
	case "not_contains":
		return !policyValueContains(actual, expected)
	case "prefix":
		return policyValuePrefix(actual, expected)
	case "matches_allowlist", "matches-allowlist":
		return policyMatchesAllowlist(actual, field, expected, allowlists)
	case "not_matches_allowlist":
		return !policyMatchesAllowlist(actual, field, expected, allowlists)
	case "greater_than", "gt":
		a, okA := policyAsFloat(actual)
		b, okB := policyAsFloat(expected)
		return okA && okB && a > b
	case "less_than", "lt":
		a, okA := policyAsFloat(actual)
		b, okB := policyAsFloat(expected)
		return okA && okB && a < b
	}
	return false
}

func policyValueExists(v interface{}) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return strings.TrimSpace(t) != ""
	case int:
		return t != 0
	case int64:
		return t != 0
	case float64:
		return t != 0
	case []string:
		return len(t) > 0
	case []int:
		return len(t) > 0
	}
	return false
}

func policyAsFloat(v interface{}) (float64, bool) {
	switch t := v.(type) {
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	case float64:
		return t, true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return f, err == nil
	}
	return 0, false
}

func policyAsStringOrNumSlice(v interface{}) ([]string, bool) {
	switch t := v.(type) {
	case []string:
		return t, true
	case []interface{}:
		out := make([]string, 0, len(t))
		for _, item := range t {
			out = append(out, fmt.Sprint(item))
		}
		return out, true
	}
	return nil, false
}

func policyValuesEqual(actual, expected interface{}) bool {
	switch a := actual.(type) {
	case bool:
		if eb, ok := expected.(bool); ok {
			return a == eb
		}
		return strings.EqualFold(fmt.Sprint(a), fmt.Sprint(expected))
	case int, int64, float64:
		af, okA := policyAsFloat(actual)
		ef, okE := policyAsFloat(expected)
		return okA && okE && af == ef
	case string:
		return a == fmt.Sprint(expected)
	}
	return fmt.Sprint(actual) == fmt.Sprint(expected)
}

func policyValueIn(actual, expected interface{}) bool {
	list, ok := policyAsStringOrNumSlice(expected)
	if !ok {
		return false
	}
	set := make(map[string]bool, len(list))
	for _, s := range list {
		set[s] = true
	}
	switch a := actual.(type) {
	case []string:
		for _, item := range a {
			if set[item] {
				return true
			}
		}
		return false
	case []int:
		for _, item := range a {
			if set[strconv.Itoa(item)] {
				return true
			}
		}
		return false
	default:
		return set[fmt.Sprint(actual)]
	}
}

func policyValueContains(actual, expected interface{}) bool {
	needle := fmt.Sprint(expected)
	switch a := actual.(type) {
	case []string:
		for _, item := range a {
			if item == needle || strings.Contains(item, needle) {
				return true
			}
		}
		return false
	case []int:
		for _, item := range a {
			if strconv.Itoa(item) == needle {
				return true
			}
		}
		return false
	case string:
		return strings.Contains(a, needle)
	}
	return false
}

func policyValuePrefix(actual, expected interface{}) bool {
	pref := fmt.Sprint(expected)
	switch a := actual.(type) {
	case []string:
		for _, item := range a {
			if strings.HasPrefix(item, pref) {
				return true
			}
		}
		return false
	case string:
		return strings.HasPrefix(a, pref)
	}
	return false
}

func policyResolveAllowlistValue(expected interface{}, allowlists PolicyAllowlists) (entries []string, isUnconfiguredSetting bool) {
	if s, ok := expected.(string); ok {
		switch s {
		case "setting:" + policySettingHostBindAllowlist:
			if len(allowlists.HostBinds) == 0 {
				return nil, true
			}
			return allowlists.HostBinds, false
		case "setting:" + policySettingRegistryAllowlist:
			if len(allowlists.Registries) == 0 {
				return nil, true
			}
			return allowlists.Registries, false
		}
	}
	list, _ := policyAsStringOrNumSlice(expected)
	return list, false
}

func policyMatchesAllowlist(actual interface{}, field string, expected interface{}, allowlists PolicyAllowlists) bool {
	entries, unconfigured := policyResolveAllowlistValue(expected, allowlists)
	if unconfigured {
		// Unconfigured allowlist setting imposes no extra restriction.
		return true
	}
	isPath := field == "bind_sources" || field == "mount_targets" || field == "devices"
	matchOne := func(val string) bool {
		if len(entries) == 0 {
			return false
		}
		for _, raw := range entries {
			allowed := strings.TrimSpace(raw)
			if allowed == "" {
				continue
			}
			if isPath {
				cleanAllowed := path.Clean(allowed)
				cleanVal := val
				if strings.HasPrefix(cleanVal, "/") {
					cleanVal = path.Clean(cleanVal)
				}
				if cleanVal == cleanAllowed || (cleanAllowed != "/" && strings.HasPrefix(cleanVal, cleanAllowed+"/")) {
					return true
				}
			} else if field == "image.registry" {
				lowVal := strings.ToLower(val)
				lowAllowed := strings.ToLower(allowed)
				if strings.HasPrefix(lowAllowed, "*.") {
					suffix := strings.TrimPrefix(lowAllowed, "*")
					if strings.HasSuffix(lowVal, suffix) && len(lowVal) > len(suffix) {
						return true
					}
				} else if lowVal == lowAllowed {
					return true
				}
			} else if strings.EqualFold(val, allowed) {
				return true
			}
		}
		return false
	}

	switch a := actual.(type) {
	case []string:
		for _, item := range a {
			if !matchOne(item) {
				return false
			}
		}
		return true
	case string:
		if strings.TrimSpace(a) == "" {
			return true
		}
		return matchOne(a)
	}
	return false
}

// ─── built-in rules & profiles ───────────────────────────────────────────────

type policyProfilePreset struct {
	Enabled bool
	Effect  string
}

type policyBuiltInSpec struct {
	Rule     PolicyRule
	Profiles map[string]policyProfilePreset
}

var policySafeCapAllowlist = []interface{}{
	"NET_BIND_SERVICE", "CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "FOWNER", "KILL", "AUDIT_WRITE",
}

var policyWorkloadActions = []string{policyActionCreate, policyActionUpdate, policyActionCompose}

func policyBuiltInCatalog() []policyBuiltInSpec {
	return []policyBuiltInSpec{
		{
			Rule: PolicyRule{
				ID:          "policy.no_privileged",
				Title:       "Disallow privileged containers",
				Description: "Privileged containers disable Linux namespace and capability isolation and effectively grant host root.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When:        PolicyWhen{Field: "privileged", Op: "equals", Value: true},
				Message:     "Privileged containers are prohibited by policy.",
				Remediation: "Remove privileged: true and grant only the minimal Linux capabilities required.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectDeny},
				policyProfileOpen:     {Enabled: true, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.no_dangerous_caps",
				Title:       "Disallow dangerous Linux capabilities",
				Description: "Restricts cap_add to a safe baseline allow-list (NET_BIND_SERVICE, CHOWN, SETUID, SETGID, DAC_OVERRIDE, FOWNER, KILL, AUDIT_WRITE).",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When: PolicyWhen{All: []PolicyWhen{
					{Field: "cap_add", Op: "exists"},
					{Not: &PolicyWhen{Field: "cap_add", Op: "matches_allowlist", Value: policySafeCapAllowlist}},
				}},
				Message:     "Workload requests capabilities outside the safe capability allow-list.",
				Remediation: "Drop dangerous capabilities (such as SYS_ADMIN, NET_ADMIN, ALL) and keep only minimal required caps.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectDeny},
				policyProfileOpen:     {Enabled: true, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.no_devices",
				Title:       "Disallow host device mappings",
				Description: "Mapping host devices exposes raw kernel/hardware interfaces inside the container.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When:        PolicyWhen{Field: "devices", Op: "exists"},
				Message:     "Mapping host devices into containers is disallowed by policy.",
				Remediation: "Remove devices: mappings or request a policy exception/approval.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectDeny},
				policyProfileOpen:     {Enabled: true, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.no_host_pid",
				Title:       "Disallow host PID namespace",
				Description: "pid: host lets a container inspect and signal every process on the host.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When:        PolicyWhen{Field: "pid_mode", Op: "equals", Value: "host"},
				Message:     "Sharing the host PID namespace (pid: host) is prohibited.",
				Remediation: "Remove pid: host so the container uses its own process namespace.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectDeny},
				policyProfileOpen:     {Enabled: true, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.no_host_ipc",
				Title:       "Disallow host IPC namespace",
				Description: "ipc: host exposes host shared memory segments to the container.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When:        PolicyWhen{Field: "ipc_mode", Op: "equals", Value: "host"},
				Message:     "Sharing the host IPC namespace (ipc: host) is prohibited.",
				Remediation: "Remove ipc: host or use ipc: private.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectDeny},
				policyProfileOpen:     {Enabled: true, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.no_host_network",
				Title:       "Disallow host network mode",
				Description: "network_mode: host bypasses Docker network isolation and binds directly to host interfaces.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When:        PolicyWhen{Field: "network_mode", Op: "equals", Value: "host"},
				Message:     "Using host network mode (network_mode: host) is prohibited.",
				Remediation: "Use a bridge or user-defined Docker network with explicit published ports.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectDeny},
				policyProfileOpen:     {Enabled: true, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.no_docker_socket",
				Title:       "Disallow container runtime socket mounts",
				Description: "Mounting docker.sock, podman.sock, or containerd.sock grants full root control over the host.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When: PolicyWhen{Any: []PolicyWhen{
					{Field: "bind_sources", Op: "contains", Value: "docker.sock"},
					{Field: "bind_sources", Op: "contains", Value: "podman.sock"},
					{Field: "bind_sources", Op: "contains", Value: "containerd.sock"},
				}},
				Message:     "Mounting the container runtime socket is prohibited.",
				Remediation: "Remove the runtime socket mount or use a read-only proxy scoped to safe endpoints.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectDeny},
				policyProfileOpen:     {Enabled: true, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.no_sensitive_host_paths",
				Title:       "Disallow sensitive host filesystem binds",
				Description: "Blocks bind mounts of /, /etc, /proc, /sys, /var, /var/run, /run, /var/lib, /root, /boot, ~, or escaping relative paths.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When: PolicyWhen{Any: []PolicyWhen{
					{Field: "bind_sources", Op: "in", Value: []string{"/", "/etc", "/var", "/var/lib", "/var/run", "/run", "/proc", "/sys", "/root", "/boot"}},
					{Field: "bind_sources", Op: "prefix", Value: "/etc/"},
					{Field: "bind_sources", Op: "prefix", Value: "/proc/"},
					{Field: "bind_sources", Op: "prefix", Value: "/sys/"},
					{Field: "bind_sources", Op: "prefix", Value: "/var/run/"},
					{Field: "bind_sources", Op: "prefix", Value: "/run/"},
					{Field: "bind_sources", Op: "prefix", Value: "/var/lib/docker"},
					{Field: "bind_sources", Op: "prefix", Value: "/root/"},
					{Field: "bind_sources", Op: "prefix", Value: "/boot/"},
					{Field: "bind_sources", Op: "prefix", Value: "~"},
					{Field: "bind_sources", Op: "prefix", Value: ".."},
				}},
				Message:     "Mounting sensitive host paths is prohibited by policy.",
				Remediation: "Use a named Docker volume or bind a dedicated application data directory.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectDeny},
				policyProfileOpen:     {Enabled: true, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.bind_allowlist",
				Title:       "Enforce host bind path allow-list",
				Description: "When policy.host_bind_allowlist is configured, every bind mount must reside under an allowed prefix.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When: PolicyWhen{All: []PolicyWhen{
					{Field: "bind_sources", Op: "exists"},
					{Not: &PolicyWhen{Field: "bind_sources", Op: "matches_allowlist", Value: "setting:" + policySettingHostBindAllowlist}},
				}},
				Message:     "Bind mount path is outside the configured host bind allow-list.",
				Remediation: "Use a named volume or a host path under policy.host_bind_allowlist.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectDeny},
				policyProfileOpen:     {Enabled: false, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.registry_allowlist",
				Title:       "Enforce allowed image registries",
				Description: "When policy.registry_allowlist is configured, images must come from an approved registry.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When: PolicyWhen{All: []PolicyWhen{
					{Field: "image.registry", Op: "exists"},
					{Not: &PolicyWhen{Field: "image.registry", Op: "matches_allowlist", Value: "setting:" + policySettingRegistryAllowlist}},
				}},
				Message:     "Image registry is not in the configured registry allow-list.",
				Remediation: "Use an image from an approved registry in policy.registry_allowlist.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectDeny},
				policyProfileOpen:     {Enabled: false, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.require_image_digest",
				Title:       "Require immutable image digest",
				Description: "Requires images to be pinned by sha256 digest (@sha256:...) so tags cannot mutate silently.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When: PolicyWhen{All: []PolicyWhen{
					{Field: "image", Op: "exists"},
					{Field: "image.digest", Op: "not_exists"},
				}},
				Message:     "Image must be pinned with an immutable @sha256 digest.",
				Remediation: "Pin the image reference with @sha256:... (e.g. nginx:1.25@sha256:...).",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: false, Effect: policyEffectWarn},
				policyProfileOpen:     {Enabled: false, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.no_latest_tag",
				Title:       "Disallow mutable :latest tag",
				Description: "Flags images using an implicit or explicit :latest tag without a digest pin.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When: PolicyWhen{All: []PolicyWhen{
					{Field: "image", Op: "exists"},
					{Field: "image.digest", Op: "not_exists"},
					{Field: "image.tag", Op: "in", Value: []string{"", "latest"}},
				}},
				Message:     "Image uses mutable :latest tag.",
				Remediation: "Specify an explicit version tag (e.g. :1.25-alpine) or @sha256 digest.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectWarn},
				policyProfileOpen:     {Enabled: false, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.require_memory_limit",
				Title:       "Require memory limit",
				Description: "Containers without a memory limit can exhaust host RAM and trigger the kernel OOM killer.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When:        PolicyWhen{Field: "memory_bytes", Op: "less_than", Value: 1},
				Message:     "Workload does not define a memory limit.",
				Remediation: "Set memory_mb / mem_limit or deploy.resources.limits.memory.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectWarn},
				policyProfileOpen:     {Enabled: false, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.require_healthcheck",
				Title:       "Require container healthcheck",
				Description: "Healthchecks let LightHouse and Docker detect wedged processes automatically.",
				BuiltIn:     true,
				AppliesTo:   []string{policyActionUpdate, policyActionCompose},
				When:        PolicyWhen{Field: "has_healthcheck", Op: "equals", Value: false},
				Message:     "Workload does not define a healthcheck.",
				Remediation: "Add a healthcheck probe to the service or container spec.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectWarn},
				policyProfileOpen:     {Enabled: false, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.require_readonly_rootfs",
				Title:       "Recommend read-only root filesystem",
				Description: "A read-only root filesystem limits post-exploitation persistence inside containers.",
				BuiltIn:     true,
				AppliesTo:   []string{policyActionUpdate, policyActionCompose},
				When:        PolicyWhen{Field: "read_only_rootfs", Op: "equals", Value: false},
				Message:     "Container root filesystem is writable.",
				Remediation: "Set read_only: true and mount writable paths as tmpfs or volumes.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectWarn},
				policyProfileBalanced: {Enabled: false, Effect: policyEffectWarn},
				policyProfileOpen:     {Enabled: false, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.require_owner_label",
				Title:       "Require lighthouse.owner label",
				Description: "Requires every workload to identify its owning team via lighthouse.owner.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When:        PolicyWhen{Field: "labels.lighthouse.owner", Op: "not_exists"},
				Message:     "Missing required label lighthouse.owner.",
				Remediation: "Add label lighthouse.owner=<team>.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: false, Effect: policyEffectWarn},
				policyProfileOpen:     {Enabled: false, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.require_env_label",
				Title:       "Require lighthouse.env label",
				Description: "Requires every workload to declare its environment via lighthouse.env.",
				BuiltIn:     true,
				AppliesTo:   policyWorkloadActions,
				When:        PolicyWhen{Field: "labels.lighthouse.env", Op: "not_exists"},
				Message:     "Missing required label lighthouse.env.",
				Remediation: "Add label lighthouse.env=dev|staging|prod.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectDeny},
				policyProfileBalanced: {Enabled: false, Effect: policyEffectWarn},
				policyProfileOpen:     {Enabled: false, Effect: policyEffectWarn},
			},
		},
		{
			Rule: PolicyRule{
				ID:          "policy.prod_destructive_approval",
				Title:       "Require approval for destructive production actions",
				Description: "Destructive actions (remove / stack down) on lighthouse.env=prod resources require peer approval.",
				BuiltIn:     true,
				AppliesTo:   []string{policyActionDelete},
				When:        PolicyWhen{Field: "environment", Op: "equals", Value: "prod"},
				Message:     "Destructive action on a production resource requires peer approval.",
				Remediation: "Submit an approval request via /approvals and pass the approved approval_id.",
			},
			Profiles: map[string]policyProfilePreset{
				policyProfileSafe:     {Enabled: true, Effect: policyEffectRequireApproval},
				policyProfileBalanced: {Enabled: true, Effect: policyEffectRequireApproval},
				policyProfileOpen:     {Enabled: false, Effect: policyEffectWarn},
			},
		},
	}
}

// ─── settings, rules & overrides resolution ──────────────────────────────────

func policyNormalizeProfile(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case policyProfileSafe:
		return policyProfileSafe
	case policyProfileOpen:
		return policyProfileOpen
	default:
		return policyProfileBalanced
	}
}

func policyActiveProfile() string {
	if db.GormDB == nil {
		return policyProfileBalanced
	}
	return policyNormalizeProfile(GetFeatureSetting(policySettingProfile, policyProfileBalanced))
}

func policyIsAdminExemptForProfile(profile string) bool {
	def := profile == policyProfileOpen
	if db.GormDB == nil {
		return def
	}
	return GetFeatureSettingBool(policySettingAdminExempt, def)
}

func policyCurrentAllowlists() PolicyAllowlists {
	var al PolicyAllowlists
	if db.GormDB != nil {
		GetFeatureSettingJSON(policySettingHostBindAllowlist, &al.HostBinds)
		GetFeatureSettingJSON(policySettingRegistryAllowlist, &al.Registries)
	}
	return al
}

func policyLoadBaseRules(profile string) []PolicyRule {
	catalog := policyBuiltInCatalog()
	builtInByID := map[string]int{}
	rules := make([]PolicyRule, 0, len(catalog))
	for _, spec := range catalog {
		r := spec.Rule
		preset := spec.Profiles[profile]
		r.Enabled = preset.Enabled
		r.Effect = preset.Effect
		builtInByID[r.ID] = len(rules)
		rules = append(rules, r)
	}

	if db.GormDB == nil {
		return rules
	}
	var records []PolicyRuleRecord
	if err := db.GormDB.Order("id").Limit(policyMaxRules).Find(&records).Error; err != nil {
		return rules
	}
	for _, rec := range records {
		if idx, isBuiltIn := builtInByID[rec.RuleID]; isBuiltIn {
			rules[idx].Enabled = rec.Enabled
			if rec.Effect != "" {
				rules[idx].Effect = rec.Effect
			}
			if rec.Message != "" {
				rules[idx].Message = rec.Message
			}
			if rec.Remediation != "" {
				rules[idx].Remediation = rec.Remediation
			}
			continue
		}
		var when PolicyWhen
		if err := json.Unmarshal([]byte(rec.WhenJSON), &when); err != nil {
			continue
		}
		var applies []string
		if rec.AppliesToJSON != "" {
			_ = json.Unmarshal([]byte(rec.AppliesToJSON), &applies)
		}
		r := PolicyRule{
			ID:          rec.RuleID,
			Title:       rec.Title,
			Description: rec.Description,
			BuiltIn:     false,
			Enabled:     rec.Enabled,
			AppliesTo:   applies,
			When:        when,
			Effect:      rec.Effect,
			Message:     rec.Message,
			Remediation: rec.Remediation,
		}
		if err := policyValidateRule(r); err == nil {
			rules = append(rules, r)
		}
	}
	return rules
}

func policyLoadOverrides() []PolicyOverride {
	if db.GormDB == nil {
		return nil
	}
	var overrides []PolicyOverride
	_ = db.GormDB.Order("id").Limit(policyMaxOverrides).Find(&overrides).Error
	return overrides
}

func policyApplyOverrides(base []PolicyRule, overrides []PolicyOverride, teamID uint, teamName, project, env string) []PolicyRule {
	if len(overrides) == 0 {
		return base
	}
	out := make([]PolicyRule, len(base))
	copy(out, base)
	byID := make(map[string]int, len(out))
	for i := range out {
		byID[out[i].ID] = i
	}

	// Specificity order: team -> project -> env -> project_env (last wins).
	applyScope := func(scopeType string, match func(val string) bool) {
		for _, ov := range overrides {
			if ov.ScopeType != scopeType || !match(ov.ScopeValue) {
				continue
			}
			idx, ok := byID[ov.RuleID]
			if !ok {
				continue
			}
			if ov.Enabled != nil {
				out[idx].Enabled = *ov.Enabled
			}
			if ov.Effect != "" {
				out[idx].Effect = ov.Effect
			}
		}
	}

	if teamID > 0 || teamName != "" {
		applyScope("team", func(v string) bool {
			if teamID > 0 && v == strconv.FormatUint(uint64(teamID), 10) {
				return true
			}
			return teamName != "" && strings.EqualFold(v, teamName)
		})
	}
	if project != "" {
		applyScope("project", func(v string) bool { return strings.EqualFold(v, project) })
	}
	if env != "" {
		norm := NormalizeEnvironment(env)
		applyScope("env", func(v string) bool { return NormalizeEnvironment(v) == norm })
	}
	if project != "" && env != "" {
		norm := NormalizeEnvironment(env)
		target := strings.ToLower(project) + ":" + norm
		applyScope("project_env", func(v string) bool { return strings.ToLower(strings.TrimSpace(v)) == target })
	}
	return out
}

func policyRuleApplies(r PolicyRule, action string) bool {
	if len(r.AppliesTo) == 0 {
		return action == policyActionCreate || action == policyActionUpdate || action == policyActionCompose
	}
	for _, a := range r.AppliesTo {
		if a == action {
			return true
		}
	}
	return false
}

// policyCallerTeam looks up the caller's team ID and name from the database.
func policyCallerTeam(claims *UserClaims) (uint, string) {
	if claims == nil || claims.ID == 0 || db.GormDB == nil {
		return 0, ""
	}
	var u db.User
	if err := db.GormDB.Preload("Team").First(&u, claims.ID).Error; err != nil || u.Team == nil {
		return 0, ""
	}
	return u.Team.ID, u.Team.Name
}

// policyGrantCover is one usable break-glass grant and the rules it covers.
type policyGrantCover struct {
	ID    uint
	All   bool
	Rules map[string]bool
}

func (g policyGrantCover) covers(ruleID string) bool { return g.All || g.Rules[ruleID] }

// policyActiveBreakGlassSet returns the active, unexpired, unrevoked
// ElevationGrants of userID with the rules each one covers.
func policyActiveBreakGlassSet(userID int, now time.Time) []policyGrantCover {
	if userID == 0 || db.GormDB == nil {
		return nil
	}
	var grants []ElevationGrant
	if err := db.GormDB.Where("user_id = ? AND status = ?", userID, elevationStatusActive).Find(&grants).Error; err != nil {
		return nil
	}
	var covers []policyGrantCover
	for _, g := range grants {
		if g.ExpiresAt != nil && !g.ExpiresAt.After(now) {
			continue
		}
		if g.RevokedAt != nil {
			continue
		}
		c := policyGrantCover{ID: g.ID, Rules: map[string]bool{}}
		for _, tok := range strings.Split(g.Scope, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if tok == "all-policy" || tok == "*" {
				c.All = true
			} else {
				c.Rules[tok] = true
			}
		}
		covers = append(covers, c)
	}
	return covers
}

// policyEvaluateWorkloads evaluates a slice of PolicyWorkload items for a caller.
func policyEvaluateWorkloads(claims *UserClaims, workloads []PolicyWorkload) PolicyEvalResult {
	profile := policyActiveProfile()
	adminExempt := claims != nil && claims.IsAdmin && policyIsAdminExemptForProfile(profile)
	allowlists := policyCurrentAllowlists()
	baseRules := policyLoadBaseRules(profile)
	overrides := policyLoadOverrides()

	callerTeamID, callerTeamName := policyCallerTeam(claims)
	var bgGrants []policyGrantCover
	if claims != nil && claims.ID > 0 {
		bgGrants = policyActiveBreakGlassSet(claims.ID, time.Now())
	}

	res := PolicyEvalResult{
		Profile:     profile,
		AdminExempt: adminExempt,
		Allowed:     true,
		Decision:    "allow",
		Workloads:   workloads,
	}
	usedGrantIDs := map[uint]bool{}

	for _, w := range workloads {
		teamID := w.OwnerTeamID
		teamName := w.OwnerTeam
		if teamID == 0 && callerTeamID != 0 {
			teamID = callerTeamID
			teamName = callerTeamName
		}
		effective := policyApplyOverrides(baseRules, overrides, teamID, teamName, w.Project, w.Environment)
		for _, rule := range effective {
			if !rule.Enabled || !policyRuleApplies(rule, w.Action) {
				continue
			}
			if !policyEvalWhen(w, &rule.When, allowlists) {
				continue
			}
			eff := rule.Effect
			sev := SeverityWarn
			usedBG := false

			switch eff {
			case policyEffectDeny:
				if adminExempt {
					eff = policyEffectWarn
					sev = SeverityWarn
				} else if covering := policyCoveringGrantIDs(bgGrants, rule.ID); len(covering) > 0 {
					eff = policyEffectWarn
					sev = SeverityWarn
					usedBG = true
					res.BreakGlassUsed = true
					for _, gid := range covering {
						usedGrantIDs[gid] = true
					}
				} else {
					sev = SeverityBlock
				}
			case policyEffectRequireApproval:
				if adminExempt {
					eff = policyEffectWarn
					sev = SeverityWarn
				} else {
					sev = SeverityBlock
				}
			case policyEffectWarn:
				sev = SeverityWarn
			}

			v := PolicyViolation{
				RuleID:      rule.ID,
				Title:       rule.Title,
				Effect:      eff,
				Severity:    sev,
				Message:     rule.Message,
				Remediation: rule.Remediation,
				Workload:    w.Name,
				BreakGlass:  usedBG,
			}
			switch eff {
			case policyEffectDeny:
				res.Violations = append(res.Violations, v)
			case policyEffectRequireApproval:
				res.ApprovalRequired = true
				res.ApprovalTriggers = append(res.ApprovalTriggers, v)
			default:
				res.Warnings = append(res.Warnings, v)
			}
		}
	}

	for gid := range usedGrantIDs {
		res.BreakGlassIDs = append(res.BreakGlassIDs, gid)
	}
	sort.Slice(res.BreakGlassIDs, func(i, j int) bool { return res.BreakGlassIDs[i] < res.BreakGlassIDs[j] })

	switch {
	case len(res.Violations) > 0:
		res.Allowed = false
		res.Decision = policyEffectDeny
	case res.ApprovalRequired:
		res.Allowed = false
		res.Decision = policyEffectRequireApproval
	case len(res.Warnings) > 0:
		res.Allowed = true
		res.Decision = policyEffectWarn
	}
	return res
}

// policyCoveringGrantIDs lists the grants that cover ruleID, so a bypass is
// attributed only to the elevations that actually allowed it.
func policyCoveringGrantIDs(grants []policyGrantCover, ruleID string) []uint {
	var ids []uint
	for _, g := range grants {
		if g.covers(ruleID) {
			ids = append(ids, g.ID)
		}
	}
	return ids
}

// policyEvaluateUpdate evaluates an edit from oldW -> newW so that pre-existing
// unchanged deny violations on the existing container do not block unrelated edits.
func policyEvaluateUpdate(claims *UserClaims, oldW, newW PolicyWorkload) PolicyEvalResult {
	oldW.Action = policyActionUpdate
	newW.Action = policyActionUpdate
	newRes := policyEvaluateWorkloads(claims, []PolicyWorkload{newW})
	if len(newRes.Violations) == 0 {
		return newRes
	}
	oldRes := policyEvaluateWorkloads(claims, []PolicyWorkload{oldW})
	oldDeny := map[string]bool{}
	for _, v := range oldRes.Violations {
		oldDeny[v.RuleID] = true
	}
	var remaining []PolicyViolation
	for _, v := range newRes.Violations {
		if oldDeny[v.RuleID] {
			v.Effect = policyEffectWarn
			v.Severity = SeverityWarn
			v.PreExisting = true
			v.Message = v.Message + " (pre-existing on container)"
			newRes.Warnings = append(newRes.Warnings, v)
		} else {
			remaining = append(remaining, v)
		}
	}
	newRes.Violations = remaining
	if len(newRes.Violations) == 0 {
		if newRes.ApprovalRequired {
			newRes.Allowed = false
			newRes.Decision = policyEffectRequireApproval
		} else if len(newRes.Warnings) > 0 {
			newRes.Allowed = true
			newRes.Decision = policyEffectWarn
		} else {
			newRes.Allowed = true
			newRes.Decision = "allow"
		}
	}
	return newRes
}

func policyToOpFindings(res PolicyEvalResult) []Finding {
	var out []Finding
	for _, v := range res.Violations {
		msg := v.Message
		if v.Workload != "" {
			msg = fmt.Sprintf("[%s] %s", v.Workload, msg)
		}
		if v.Remediation != "" {
			msg += " Remediation: " + v.Remediation
		}
		out = append(out, Finding{Severity: SeverityBlock, Code: v.RuleID, Message: msg})
	}
	for _, v := range res.ApprovalTriggers {
		msg := v.Message
		if v.Workload != "" {
			msg = fmt.Sprintf("[%s] %s", v.Workload, msg)
		}
		out = append(out, Finding{Severity: SeverityBlock, Code: v.RuleID, Message: msg + " (approval required)"})
	}
	for _, v := range res.Warnings {
		msg := v.Message
		if v.Workload != "" {
			msg = fmt.Sprintf("[%s] %s", v.Workload, msg)
		}
		if v.BreakGlass {
			msg += " (allowed via break-glass)"
		}
		out = append(out, Finding{Severity: SeverityWarn, Code: v.RuleID, Message: msg})
	}
	return out
}
