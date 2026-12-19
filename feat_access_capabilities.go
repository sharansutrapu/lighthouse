package main

import (
	"fmt"
	"log"
	"strings"

	"lighthouse/db"
)

// capability builds the reason chain for one capability and settles the
// verdict. Where enforcement can be called directly (container operations, the
// file explorer) its answer is the verdict; a chain that disagrees is reported
// rather than trusted.
func (f *explainFacts) capability(id, label string) accessCapability {
	var reasons []accessReason
	var oracle *bool
	switch id {
	case "view":
		reasons = f.viewChain()
	case "logs":
		reasons = f.logsChain()
	case "start", "stop", "restart", "remove":
		reasons = f.actionChain(id)
		oracle = f.actionOracle(id)
	case "shell":
		reasons = f.shellChain()
	case "files":
		reasons = f.filesChain()
		oracle = f.filesOracle()
	case "scan":
		reasons = f.scanChain()
	case "update-limits":
		reasons = f.limitsChain()
	}

	allowed := true
	for _, r := range reasons {
		if r.Status == reasonFail {
			allowed = false
			break
		}
	}
	if oracle != nil && *oracle != allowed {
		log.Printf("[Access] explainer chain for %q disagrees with enforcement (chain allows=%v, enforcement allows=%v)", id, allowed, *oracle)
		reasons = append(reasons, accessReason{
			Code:    "explainer_mismatch",
			Status:  reasonInfo,
			Message: fmt.Sprintf("The checks above say %s, but the enforcement code path answered %s; the enforcement answer is shown.", allowWord(allowed), allowWord(*oracle)),
		})
		allowed = *oracle
	}
	return accessCapability{Capability: id, Label: label, Allowed: allowed, Summary: capabilitySummary(allowed, reasons), Reasons: reasons}
}

func allowWord(allowed bool) string {
	if allowed {
		return "allowed"
	}
	return "denied"
}

func capabilitySummary(allowed bool, reasons []accessReason) string {
	if allowed {
		return "Allowed"
	}
	for _, r := range reasons {
		if r.Status == reasonFail {
			return "Denied: " + r.Message
		}
	}
	return "Denied"
}

// ─── chains ───────────────────────────────────────────────────────────────────

func (f *explainFacts) head() []accessReason {
	reasons := []accessReason{f.accountReason()}
	if f.user.IsAdmin {
		reasons = append(reasons, accessReason{
			Code: "administrator", Status: reasonInfo,
			Message: "Administrator: not limited by visibility patterns or by the ALLOW_START/STOP/RESTART/DELETE toggles (ALLOW_SHELL still applies).",
		})
	}
	if f.user.Team != nil {
		msg := fmt.Sprintf("Member of team %q: the team's permissions and visibility patterns are added to the account's own.", f.user.Team.Name)
		if !f.user.IsRestrictedAccess {
			msg += " Team members are always limited by patterns."
		}
		reasons = append(reasons, accessReason{Code: "team", Status: reasonInfo, Message: msg, Source: patternSourceTeam})
	}
	return reasons
}

func (f *explainFacts) viewChain() []accessReason {
	return append(f.head(), f.excludedReason(true), f.platformReason(platformReadable), f.patternReason())
}

func (f *explainFacts) logsChain() []accessReason {
	reasons := append(f.head(), f.excludedReason(false), f.platformReason(platformHidden), f.patternReason())
	return f.withNodeSupport(reasons, "logs")
}

func (f *explainFacts) actionChain(action string) []accessReason {
	toggle := map[string]string{"start": "ALLOW_START", "stop": "ALLOW_STOP", "restart": "ALLOW_RESTART", "remove": "ALLOW_DELETE"}[action]
	flag := map[string]string{"start": "can_start", "stop": "can_stop", "restart": "can_restart", "remove": "can_delete"}[action]
	rule := platformAdminsOnly
	if action == "stop" || action == "remove" {
		rule = platformProtected
	}
	reasons := append(f.head(),
		f.toggleReason(toggle, containerActionEnvAllowed(action), true),
		f.flagReason(flag, true),
		f.excludedReason(false),
		f.platformReason(rule),
		f.patternReason(),
	)
	return f.withNodeSupport(reasons, "actions")
}

func (f *explainFacts) shellChain() []accessReason {
	reasons := append(f.head(),
		f.toggleReason("ALLOW_SHELL", AllowShell, false),
		f.flagReason("can_shell", false),
		f.excludedReason(false),
		f.platformReason(platformAdminsOnly),
		f.patternReason(),
	)
	return f.withNodeSupport(reasons, "shell")
}

func (f *explainFacts) filesChain() []accessReason {
	reasons := append(f.head(),
		f.toggleReason("ALLOW_SHELL", AllowShell, false),
		f.flagReason("can_shell", true),
		f.excludedReason(false),
		f.platformReason(platformAdminsOnly),
		f.patternReason(),
	)
	if f.target.Remote {
		reasons = append(reasons, accessReason{Code: "unsupported_remote", Status: reasonFail, Message: "File access works on containers of this node only, not on containers of remote nodes."})
	}
	return reasons
}

func (f *explainFacts) scanChain() []accessReason {
	reasons := append(f.head(),
		f.flagReason("can_run_scans", true),
		f.excludedReason(false),
		f.platformReason(platformHidden),
		f.patternReason(),
	)
	return f.withNodeSupport(reasons, "scan")
}

func (f *explainFacts) limitsChain() []accessReason {
	reasons := append(f.head(),
		accessReason{Code: "server_toggle", Status: reasonInfo, Message: "Changing limits is gated by can_start; this endpoint does not check the ALLOW_START toggle."},
		f.flagReason("can_start", true),
		f.excludedReason(false),
		f.platformReason(platformAdminsOnly),
		f.patternReason(),
	)
	if f.target.Remote {
		reasons = append(reasons, accessReason{Code: "unsupported_remote", Status: reasonFail, Message: "Resource limits can be changed for containers of this node only, not on remote nodes."})
	}
	return reasons
}

// withNodeSupport adds the check that a remote container's node announced the
// capability the operation needs.
func (f *explainFacts) withNodeSupport(reasons []accessReason, capability string) []accessReason {
	if !f.target.Remote {
		return reasons
	}
	if remoteSupports(f.target.NodeID, capability) {
		return append(reasons, accessReason{Code: "node_support", Status: reasonPass, Message: fmt.Sprintf("Node %q supports %q.", f.target.NodeID, capability)})
	}
	return append(reasons, accessReason{Code: "node_support", Status: reasonFail, Message: fmt.Sprintf("Node %q has not announced the %q capability (its agent needs an upgrade).", f.target.NodeID, capability)})
}

// ─── enforcement oracles ──────────────────────────────────────────────────────

// actionOracle asks the container operation itself whether the account may run
// it - the same Authorize the operation pipeline, automations and AI agents use.
func (f *explainFacts) actionOracle(action string) *bool {
	if f.claims == nil {
		return nil
	}
	if f.target.Remote && !remoteSupports(f.target.NodeID, "actions") {
		return nil
	}
	op, ok := GetOperation("container." + action)
	if !ok {
		return nil
	}
	oc := OpContext{
		Ctx: f.ctx, Cli: f.cli,
		Actor:  Actor{Kind: ActorUser, UserID: f.claims.ID, Username: f.claims.Username},
		Claims: f.claims, Params: map[string]string{"container": f.target.ID},
	}
	allowed := op.Authorize(oc) == nil
	return &allowed
}

// filesOracle calls the file explorer's authorisation.
func (f *explainFacts) filesOracle() *bool {
	if f.claims == nil || f.target.Remote || f.cli == nil {
		return nil
	}
	_, aerr := authorizeContainerFilesFor(f.ctx, f.cli, f.claims, f.target.ID, true)
	allowed := aerr == nil
	return &allowed
}

// ─── reasons ──────────────────────────────────────────────────────────────────

type platformRule int

const (
	platformReadable   platformRule = iota // reading is governed by patterns; the platform container is not special
	platformAdminsOnly                     // only administrators may operate it
	platformHidden                         // hidden from non-administrators for logs and scans, though patterns still show its details
	platformProtected                      // nobody may stop or remove it
)

func (f *explainFacts) accountReason() accessReason {
	if f.user.IsActive {
		return accessReason{Code: "account_active", Status: reasonPass, Message: "The account is active."}
	}
	return accessReason{Code: "account_active", Status: reasonFail, Message: "The account is deactivated: every request is refused."}
}

func (f *explainFacts) toggleReason(name string, on, adminBypass bool) accessReason {
	state := "off"
	if on {
		state = "on"
	}
	switch {
	case adminBypass && f.user.IsAdmin:
		return accessReason{Code: "server_toggle", Status: reasonSkip, Message: fmt.Sprintf("%s is %s on this server, but administrators bypass this toggle.", name, state), Source: "server"}
	case on:
		return accessReason{Code: "server_toggle", Status: reasonPass, Message: fmt.Sprintf("%s is on: the server allows this.", name), Source: "server"}
	case adminBypass:
		return accessReason{Code: "server_toggle", Status: reasonFail, Message: fmt.Sprintf("%s is off on this server: only administrators can do this.", name), Source: "server"}
	default:
		return accessReason{Code: "server_toggle", Status: reasonFail, Message: fmt.Sprintf("%s is off on this server: nobody, administrators included, can do this.", name), Source: "server"}
	}
}

// flagValues returns what the account and its team grant for one permission,
// and the effective value enforcement reads.
func (f *explainFacts) flagValues(name string) (user, team, effective bool) {
	u, t := f.user, f.user.Team
	if t == nil {
		t = &db.Team{}
	}
	var claimed func(*UserClaims) bool
	switch name {
	case "can_start":
		user, team, claimed = u.CanStart, t.CanStart, func(c *UserClaims) bool { return c.CanStart }
	case "can_stop":
		user, team, claimed = u.CanStop, t.CanStop, func(c *UserClaims) bool { return c.CanStop }
	case "can_restart":
		user, team, claimed = u.CanRestart, t.CanRestart, func(c *UserClaims) bool { return c.CanRestart }
	case "can_delete":
		user, team, claimed = u.CanDelete, t.CanDelete, func(c *UserClaims) bool { return c.CanDelete }
	case "can_shell":
		user, team, claimed = u.CanShell, t.CanShell, func(c *UserClaims) bool { return c.CanShell }
	case "can_run_scans":
		user, team, claimed = u.CanRunScans, t.CanRunScans, func(c *UserClaims) bool { return c.CanRunScans }
	}
	effective = user || team
	if f.claims != nil && claimed != nil {
		effective = claimed(f.claims)
	}
	return user, team, effective
}

func (f *explainFacts) flagReason(name string, adminBypass bool) accessReason {
	userHas, teamHas, effective := f.flagValues(name)
	if adminBypass && f.user.IsAdmin {
		return accessReason{Code: "permission_flag", Status: reasonSkip, Message: fmt.Sprintf("Administrators do not need %s.", name)}
	}
	if !effective {
		who := "the account"
		if f.user.Team != nil {
			who = fmt.Sprintf("the account or its team %q", f.user.Team.Name)
		}
		return accessReason{Code: "permission_flag", Status: reasonFail, Message: fmt.Sprintf("%s is not granted by %s.", name, who)}
	}
	switch {
	case userHas && teamHas:
		return accessReason{Code: "permission_flag", Status: reasonPass, Message: fmt.Sprintf("%s is granted by the account and by team %q.", name, f.teamName()), Source: "user+team"}
	case teamHas:
		return accessReason{Code: "permission_flag", Status: reasonPass, Message: fmt.Sprintf("%s is granted by team %q.", name, f.teamName()), Source: patternSourceTeam}
	default:
		return accessReason{Code: "permission_flag", Status: reasonPass, Message: fmt.Sprintf("%s is granted by the account itself.", name), Source: patternSourceUser}
	}
}

// excludedReason reports EXCLUDE_CONTAINERS. hiddenFromAll is the container
// list's rule, which hides excluded containers from administrators too; every
// other entry point lets administrators through (inspectContainerExcluded).
func (f *explainFacts) excludedReason(hiddenFromAll bool) accessReason {
	switch {
	case !f.envExcluded:
		return accessReason{Code: "excluded_container", Status: reasonPass, Message: "Not listed in EXCLUDE_CONTAINERS."}
	case hiddenFromAll:
		return accessReason{Code: "excluded_container", Status: reasonFail, Message: "Listed in EXCLUDE_CONTAINERS: hidden from every account in container lists, administrators included."}
	case inspectContainerExcluded(f.user.IsAdmin, f.target.Name, f.target.Image):
		return accessReason{Code: "excluded_container", Status: reasonFail, Message: "Listed in EXCLUDE_CONTAINERS: hidden from non-administrators."}
	default:
		return accessReason{Code: "excluded_container", Status: reasonSkip, Message: "Listed in EXCLUDE_CONTAINERS, but administrators bypass the exclusion for this action."}
	}
}

func (f *explainFacts) platformReason(rule platformRule) accessReason {
	switch {
	case !f.platform:
		return accessReason{Code: "platform_container", Status: reasonPass, Message: "Not the LightHouse platform container."}
	case rule == platformProtected:
		return accessReason{Code: "platform_container", Status: reasonFail, Message: "This is the LightHouse platform container, which LightHouse never stops or removes."}
	case rule == platformAdminsOnly && f.user.IsAdmin:
		return accessReason{Code: "platform_container", Status: reasonPass, Message: "This is the LightHouse platform container; administrators may operate it."}
	case rule == platformAdminsOnly:
		return accessReason{Code: "platform_container", Status: reasonFail, Message: "This is the LightHouse platform container: only administrators may operate it."}
	case rule == platformHidden && f.user.IsAdmin:
		return accessReason{Code: "platform_container", Status: reasonPass, Message: "This is the LightHouse platform container; administrators may use it."}
	case rule == platformHidden:
		return accessReason{Code: "platform_container", Status: reasonFail, Message: "This is the LightHouse platform container: it is hidden from non-administrators."}
	default:
		return accessReason{Code: "platform_container", Status: reasonInfo, Message: "This is the LightHouse platform container; reading its details is governed by the visibility patterns."}
	}
}

// patternReason applies the visibility patterns with the same helper every
// handler calls, and explains the answer from the pattern list.
func (f *explainFacts) patternReason() accessReason {
	if f.user.IsAdmin {
		return accessReason{Code: "pattern", Status: reasonSkip, Message: "Administrators are not limited by visibility patterns."}
	}
	if matchesAuthorizedContainer(int(f.user.ID), f.target.Name) {
		switch {
		case f.unrestricted:
			return accessReason{Code: "pattern", Status: reasonPass, Message: "The account is unrestricted: every container name matches.", Source: patternSourceDefault}
		case f.matched != nil:
			return accessReason{Code: "pattern", Status: reasonPass,
				Message: fmt.Sprintf("%q matches pattern %q from the %s.", f.target.Name, f.matched.Raw, sourceLabel(f.matched.Source, f.teamName())), Source: f.matched.Source}
		default:
			return accessReason{Code: "pattern", Status: reasonPass, Message: fmt.Sprintf("%q matches the cached visibility patterns (they were changed less than 30 seconds ago).", f.target.Name)}
		}
	}
	return accessReason{Code: "pattern", Status: reasonFail, Message: f.noMatchMessage()}
}

func sourceLabel(source, team string) string {
	switch source {
	case patternSourceTeam:
		return fmt.Sprintf("team %q's list", team)
	case patternSourceUser:
		return "account's own list"
	}
	return "default"
}

func (f *explainFacts) noMatchMessage() string {
	usable := []string{}
	for _, p := range f.patterns {
		if p.Err != "" {
			continue
		}
		if p.Source == patternSourceDefault && p.Raw == "" {
			return "The account has no visibility patterns, so it sees no containers."
		}
		usable = append(usable, fmt.Sprintf("%s (%s)", p.Raw, p.Source))
	}
	if len(usable) == 0 {
		return "None of the account's visibility patterns is usable, so it sees no containers."
	}
	more := ""
	if len(usable) > 5 {
		usable, more = usable[:5], fmt.Sprintf(" and %d more", len(usable)-5)
	}
	return fmt.Sprintf("No visibility pattern matches %q. Patterns: %s%s.", f.target.Name, strings.Join(usable, ", "), more)
}
