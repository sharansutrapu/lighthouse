package main

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"lighthouse/alerts"
	"lighthouse/cluster"
	"lighthouse/db"
	"lighthouse/eventbus"

	"github.com/moby/moby/client"
)

// The automation engine turns Docker events and a 30 second look at the host
// into decisions. Every candidate action passes the same guards, in this
// order, and every decision (except "this event is not about this rule") is
// written to automation_logs:
//
//	scope -> production opt-in -> circuit breaker -> maintenance window ->
//	cooldown -> attempt limit / ineffective repeats -> dry run or act
//
// Acting means RunOperation with ActorAutomation and the rule owner's live
// permissions; a rule never has more rights than its owner has right now.

const (
	autoStateTick     = 30 * time.Second
	autoRunTimeout    = 2 * time.Minute
	autoAttemptWindow = time.Hour
	autoSkipLogEvery  = 5 * time.Minute
	autoDeliberateGap = 15 * time.Second
	autoMaxDeaths     = 100
)

func init() {
	RegisterFeatureWorker("automation", automationWorker)
	// The owner of a rule must see the item that says their rule stopped, even
	// without the system-health permission.
	RegisterAttentionSubjectRule("automation", func(c *UserClaims, item AttentionItem) bool {
		return c.CanViewSystemHealth || (item.Owner != "" && item.Owner == c.Username)
	})
}

// autoScope narrows what a rule may act on. A mismatch is simply "not about
// this rule" and is not logged.
type autoScope struct {
	ContainerRegex string `json:"container_regex,omitempty"`
	Env            string `json:"env,omitempty"`
	// NodeID is empty for any node, "local" for this host only, or a spoke id.
	NodeID string `json:"node_id,omitempty"`
}

func (r AutomationRule) scope() autoScope {
	var s autoScope
	_ = autoUnmarshal(r.ScopeJSON, &s)
	return s
}

func (r AutomationRule) paramsTemplate() map[string]string {
	return autoDecodeParams(r.ParamsTemplate)
}

// autoTarget is what a trigger fired for.
type autoTarget struct {
	Kind   string
	Name   string // container name, "system" or a node id
	ID     string // container id
	Image  string
	NodeID string
	Env    string
}

// subject is the stable key attempts, cooldowns and log rows are grouped by.
func (t autoTarget) subject() string {
	switch t.Kind {
	case targetSystem:
		return "system"
	case targetNode:
		return "node:" + t.Name
	}
	if t.NodeID != "" {
		return t.NodeID + "/" + t.Name
	}
	return t.Name
}

// maintenanceSubject is how maintenance windows name the target.
func (t autoTarget) maintenanceSubject() string {
	if t.Kind == targetContainer {
		return t.Name
	}
	return maintenanceSystemSubject
}

// autoContainerRef is what the operation receives for {{container}}: the name
// when it is a valid identifier, otherwise (and for remote containers, which
// are addressed by id) the id.
func autoContainerRef(t autoTarget) string {
	if t.NodeID == "" && isValidContainerID(t.Name) {
		return t.Name
	}
	if t.ID != "" {
		return t.ID
	}
	return t.Name
}

var (
	autoRegexMu    sync.Mutex
	autoRegexCache = map[string]*regexp.Regexp{}
)

func autoRegexp(pattern string) (*regexp.Regexp, error) {
	autoRegexMu.Lock()
	defer autoRegexMu.Unlock()
	if re, ok := autoRegexCache[pattern]; ok {
		return re, nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	if len(autoRegexCache) > 256 {
		autoRegexCache = map[string]*regexp.Regexp{}
	}
	autoRegexCache[pattern] = re
	return re, nil
}

func autoScopeMatches(s autoScope, t autoTarget) bool {
	switch s.NodeID {
	case "":
	case "local":
		if t.NodeID != "" {
			return false
		}
	default:
		if t.NodeID != s.NodeID {
			return false
		}
	}
	if t.Kind != targetContainer {
		return true
	}
	if s.Env != "" && !strings.EqualFold(t.Env, s.Env) {
		return false
	}
	if s.ContainerRegex != "" {
		re, err := autoRegexp(s.ContainerRegex)
		if err != nil || !re.MatchString(t.Name) {
			return false
		}
	}
	return true
}

// autoTrigger is one firing of a trigger, before the guards.
type autoTrigger struct {
	Type     string
	Reason   string
	Target   autoTarget
	Evidence map[string]interface{}
}

type autoEngine struct {
	cli        *client.Client
	now        func() time.Time
	run        autoOpRunner
	containers func(ctx context.Context, cli *client.Client) ([]autoContainer, error)
	disk       func() (total, used int64, err error)
	nodes      func() []cluster.NodeStatus
	escalate   func(eventType, container, details string)

	mu        sync.Mutex
	unhealthy map[string]time.Time   // local container id -> first seen unhealthy
	deaths    map[string][]time.Time // node/name -> deaths that were not deliberate
	kills     map[string]time.Time   // node/name -> last stop or kill request
	skipSeen  map[string]time.Time   // log throttle for skipped decisions
}

func newAutoEngine(cli *client.Client) *autoEngine {
	return &autoEngine{
		cli:        cli,
		now:        time.Now,
		run:        RunOperation,
		containers: autoListContainers,
		disk:       rootFilesystemUsage,
		nodes: func() []cluster.NodeStatus {
			if LighthouseMode != "hub" {
				return nil
			}
			return cluster.SnapshotSpokes()
		},
		escalate:  autoEscalate,
		unhealthy: map[string]time.Time{},
		deaths:    map[string][]time.Time{},
		kills:     map[string]time.Time{},
		skipSeen:  map[string]time.Time{},
	}
}

func autoEscalate(eventType, container, details string) {
	if container != "" {
		alerts.Global.TriggerContainerEvent(eventType, container, details)
		return
	}
	alerts.Global.TriggerSystemAlert(eventType, details)
}

func automationWorker(ctx context.Context, cli *client.Client) {
	e := newAutoEngine(cli)
	events, cancel := eventbus.Default.Subscribe("automation", 256)
	defer cancel()
	tick := time.NewTicker(autoStateTick)
	defer tick.Stop()
	prune := time.NewTicker(autoPruneEvery)
	defer prune.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			e.handleEvent(ctx, ev)
		case <-tick.C:
			e.tick(ctx)
		case <-prune.C:
			pruneAutomationLog(e.now())
		}
	}
}

func (e *autoEngine) recoverPanic(where string) {
	if r := recover(); r != nil {
		log.Printf("[Automation] %s handler crashed: %v", where, r)
	}
}

func (e *autoEngine) enabledRules(types ...string) []AutomationRule {
	var rules []AutomationRule
	if err := db.GormDB.Where("enabled = ? AND trigger_type IN ?", true, types).Order("id").Find(&rules).Error; err != nil {
		log.Printf("[Automation] could not load rules: %v", err)
		return nil
	}
	return rules
}

// ─── events ──────────────────────────────────────────────────────────────────

func (e *autoEngine) handleEvent(ctx context.Context, ev eventbus.Event) {
	defer e.recoverPanic("event")
	if !ev.IsContainer() || ev.Name == "" {
		return
	}
	if ev.Action != "kill" && ev.Action != "die" && ev.Action != "oom" {
		return
	}
	at := ev.Time
	if at.IsZero() {
		at = e.now()
	}
	key := ev.NodeID + "/" + ev.Name
	target := autoTarget{Kind: targetContainer, Name: ev.Name, ID: ev.ActorID, Image: ev.Image, NodeID: ev.NodeID, Env: ev.Attributes[automationEnvLabel]}
	evidence := func(extra map[string]interface{}) map[string]interface{} {
		out := map[string]interface{}{"container": ev.Name, "image": ev.Image, "event": ev.Action}
		if ev.NodeID != "" {
			out["node"] = ev.NodeID
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}

	switch ev.Action {
	case "kill":
		e.mu.Lock()
		e.kills[key] = at
		e.mu.Unlock()
	case "oom":
		for _, rule := range e.enabledRules(trigOOM) {
			if ok, reason := evalOOM(ev.Action); ok {
				e.process(ctx, rule, autoTrigger{Type: trigOOM, Reason: reason, Target: target, Evidence: evidence(nil)})
			}
		}
	case "die":
		code, hasCode := ev.ExitCode()
		e.mu.Lock()
		kill, killed := e.kills[key]
		deliberate := killed && at.Sub(kill) <= autoDeliberateGap && at.Sub(kill) >= -time.Second
		if !deliberate {
			e.deaths[key] = append(e.deaths[key], at)
			if n := len(e.deaths[key]); n > autoMaxDeaths {
				e.deaths[key] = e.deaths[key][n-autoMaxDeaths:]
			}
		}
		deaths := append([]time.Time(nil), e.deaths[key]...)
		e.mu.Unlock()

		looped := false
		for _, rule := range e.enabledRules(trigExitNonzero, trigRestartLoop) {
			switch rule.TriggerType {
			case trigExitNonzero:
				if ok, reason := evalExitNonzero(ev.Action, code, hasCode, deliberate); ok {
					e.process(ctx, rule, autoTrigger{Type: trigExitNonzero, Reason: reason, Target: target, Evidence: evidence(map[string]interface{}{"exit_code": code})})
				}
			case trigRestartLoop:
				if deliberate {
					continue
				}
				p := rule.triggerParams()
				if ok, n, reason := evalRestartLoop(p, deaths, at); ok {
					decision := e.process(ctx, rule, autoTrigger{Type: trigRestartLoop, Reason: reason, Target: target,
						Evidence: evidence(map[string]interface{}{"deaths": n, "window_minutes": p.WindowMinutes, "exit_code": code})})
					looped = looped || decision == autoDecisionFired || decision == autoDecisionDryRun
				}
			}
		}
		if looped {
			// After acting, a new loop needs fresh deaths.
			e.mu.Lock()
			delete(e.deaths, key)
			e.mu.Unlock()
		}
	}
}

// ─── periodic state checks ───────────────────────────────────────────────────

func (e *autoEngine) tick(ctx context.Context) {
	defer e.recoverPanic("tick")
	now := e.now()
	listCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	containers, err := e.containers(listCtx, e.cli)
	cancel()
	if err == nil {
		autoRememberEnvs(containers)
		e.trackHealth(containers, now)
	}
	e.trim(now)

	for _, rule := range e.enabledRules(trigUnhealthyFor, trigDiskHigh, trigNodeOffline) {
		p := rule.triggerParams()
		switch rule.TriggerType {
		case trigUnhealthyFor:
			if err != nil {
				continue
			}
			for _, c := range containers {
				if c.NodeID != "" || c.Health != "unhealthy" || c.State != "running" {
					continue
				}
				e.mu.Lock()
				since := e.unhealthy[c.ID]
				e.mu.Unlock()
				ok, reason := evalUnhealthyFor(p, since, now)
				if !ok {
					continue
				}
				decision := e.process(ctx, rule, autoTrigger{Type: trigUnhealthyFor, Reason: reason,
					Target:   autoTarget{Kind: targetContainer, Name: c.Name, ID: c.ID, Image: c.Image, Env: c.Env},
					Evidence: map[string]interface{}{"container": c.Name, "image": c.Image, "unhealthy_since": since.UTC().Format(time.RFC3339)}})
				if decision == autoDecisionFired || decision == autoDecisionDryRun {
					e.mu.Lock()
					e.unhealthy[c.ID] = now // the timer starts over after an action
					e.mu.Unlock()
				}
			}
		case trigDiskHigh:
			total, used, derr := e.disk()
			if derr != nil {
				continue
			}
			if ok, percent, reason := evalDiskHigh(p, total, used); ok {
				e.process(ctx, rule, autoTrigger{Type: trigDiskHigh, Reason: reason, Target: autoTarget{Kind: targetSystem, Name: "system"},
					Evidence: map[string]interface{}{"used_percent": fmt.Sprintf("%.1f", percent), "limit_percent": p.Percent}})
			}
		case trigNodeOffline:
			for _, n := range e.nodes() {
				if ok, reason := evalNodeOffline(p, n.Connected, n.LastSeen, now); ok {
					e.process(ctx, rule, autoTrigger{Type: trigNodeOffline, Reason: reason, Target: autoTarget{Kind: targetNode, Name: n.ID, NodeID: n.ID},
						Evidence: map[string]interface{}{"node": n.ID, "last_seen": n.LastSeen.UTC().Format(time.RFC3339)}})
				}
			}
		}
	}
}

// trackHealth remembers when each local container first looked unhealthy. The
// clock starts when LightHouse first sees it, so a restart of LightHouse
// delays a rule rather than acting on a guess.
func (e *autoEngine) trackHealth(containers []autoContainer, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	seen := map[string]bool{}
	for _, c := range containers {
		if c.NodeID != "" || c.Health != "unhealthy" || c.State != "running" {
			continue
		}
		seen[c.ID] = true
		if _, ok := e.unhealthy[c.ID]; !ok {
			e.unhealthy[c.ID] = now
		}
	}
	for id := range e.unhealthy {
		if !seen[id] {
			delete(e.unhealthy, id)
		}
	}
}

// trim bounds the in-memory trackers.
func (e *autoEngine) trim(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, at := range e.kills {
		if now.Sub(at) > time.Minute {
			delete(e.kills, k)
		}
	}
	for k, list := range e.deaths {
		kept := list[:0]
		for _, d := range list {
			if now.Sub(d) <= 24*time.Hour {
				kept = append(kept, d)
			}
		}
		if len(kept) == 0 {
			delete(e.deaths, k)
		} else {
			e.deaths[k] = kept
		}
	}
	for k, at := range e.skipSeen {
		if now.Sub(at) > autoSkipLogEvery {
			delete(e.skipSeen, k)
		}
	}
}

// ─── the guards ──────────────────────────────────────────────────────────────

var (
	autoAllAttempts  = []string{autoDecisionFired, autoDecisionFailed, autoDecisionDenied, autoDecisionDryRun}
	autoRealAttempts = []string{autoDecisionFired, autoDecisionFailed, autoDecisionDenied}
)

// process runs one trigger through the guards and returns the decision, or ""
// when the trigger is not about this rule.
func (e *autoEngine) process(ctx context.Context, rule AutomationRule, tr autoTrigger) string {
	now := e.now()
	var current []AutomationRule
	if err := db.GormDB.Where("id = ? AND enabled = ?", rule.ID, true).Limit(1).Find(&current).Error; err != nil || len(current) == 0 {
		return "" // deleted or switched off since the caller loaded it
	}
	rule = current[0]
	if !autoScopeMatches(rule.scope(), tr.Target) {
		return ""
	}
	if tr.Target.Kind == targetContainer && !e.mayAutomate(rule, tr.Target) {
		return ""
	}
	subject := tr.Target.subject()

	if tr.Target.Kind == targetContainer && autoIsProdEnv(tr.Target.Env) && !rule.ProdOptIn {
		return e.skip(rule, tr, autoDecisionSkippedScope, "production container: this rule has no production opt-in")
	}
	if rule.BreakerState == autoBreakerOpen {
		return e.skip(rule, tr, autoDecisionBreakerOpen, "the circuit breaker is open; a person has to reset it")
	}
	hold := maintenanceFor(tr.Target.maintenanceSubject(), tr.Target.Env, now, func(w *MaintenanceWindow) bool { return w.HoldAutomation })
	if hold != nil {
		return e.skip(rule, tr, autoDecisionSkippedMaintenance,
			fmt.Sprintf("maintenance window %q is in force until %s", hold.Window.Name, hold.End.UTC().Format(time.RFC3339)))
	}
	if cooldown := time.Duration(rule.CooldownSeconds) * time.Second; cooldown > 0 {
		if last := e.lastAttempt(rule.ID, subject, autoAllAttempts, now.Add(-cooldown)); last != nil {
			return e.skip(rule, tr, autoDecisionSkippedCooldown,
				fmt.Sprintf("cooling down: acted %s ago (cooldown %s)", autoDurationText(now.Sub(last.Time)), autoDurationText(cooldown)))
		}
	}

	if rule.DryRun {
		decision, runID, message := e.dryRun(ctx, rule, tr)
		e.record(rule, tr, decision, runID, message)
		return decision
	}

	if e.checkAttempts(&rule, tr, now) {
		return autoDecisionBreakerOpen
	}

	decision, runID, message := e.act(ctx, rule, tr)
	e.record(rule, tr, decision, runID, message)
	switch decision {
	case autoDecisionFired:
		e.updateRule(rule.ID, map[string]interface{}{"last_fired_at": now.UTC()})
		if rule.NotifyHuman {
			e.notifyHuman(rule, tr)
		}
	case autoDecisionFailed, autoDecisionDenied:
		e.updateRule(rule.ID, map[string]interface{}{"last_fired_at": now.UTC()})
		if e.noteFailure(&rule, now) {
			e.openBreaker(rule, tr, fmt.Sprintf("%d failed or ineffective attempts in a row; the latest: %s", rule.ConsecutiveFailures, message))
		}
	}
	return decision
}

// mayAutomate keeps automation away from the platform container and excluded
// containers, and from containers the owner may not see.
func (e *autoEngine) mayAutomate(rule AutomationRule, t autoTarget) bool {
	if isExcludedContainer(t.Name, t.Image) {
		return false
	}
	owner, err := autoLoadClaims(rule.OwnerUserID)
	if err != nil {
		return true // a gone owner is reported by the run itself (denied) rather than hidden
	}
	return owner.IsAdmin || matchesAuthorizedContainer(owner.ID, t.Name)
}

// checkAttempts applies the hourly attempt limit and notices a fix that did
// not hold (the problem came back after an earlier successful attempt). It
// opens the breaker and returns true when the rule must stop.
func (e *autoEngine) checkAttempts(rule *AutomationRule, tr autoTrigger, now time.Time) bool {
	subject := tr.Target.subject()
	since := now.Add(-autoAttemptWindow)
	if rule.BreakerResetAt != nil && rule.BreakerResetAt.After(since) {
		since = *rule.BreakerResetAt // a person closed the breaker: start counting afresh
	}
	attempts := e.countAttempts(rule.ID, subject, autoRealAttempts, since)
	if rule.MaxAttemptsPerHour > 0 && attempts >= rule.MaxAttemptsPerHour {
		e.openBreaker(*rule, tr, fmt.Sprintf("it already acted %d times in the last hour (limit %d) and the problem is still there", attempts, rule.MaxAttemptsPerHour))
		return true
	}
	if rule.OpID == "" {
		return false // a notification cannot be ineffective
	}
	if last := e.lastAttempt(rule.ID, subject, autoRealAttempts, since); last != nil && last.Decision == autoDecisionFired {
		if e.noteFailure(rule, now) {
			e.openBreaker(*rule, tr, fmt.Sprintf("the problem came back after %d attempts to fix it", rule.ConsecutiveFailures))
			return true
		}
	}
	return false
}

// noteFailure counts one failed or ineffective attempt (counts older than the
// attempt window are forgotten first) and reports whether the breaker
// threshold is reached.
func (e *autoEngine) noteFailure(rule *AutomationRule, now time.Time) bool {
	count := rule.ConsecutiveFailures
	if rule.LastFailureAt != nil && now.Sub(*rule.LastFailureAt) > autoAttemptWindow {
		count = 0
	}
	count++
	at := now.UTC()
	rule.ConsecutiveFailures, rule.LastFailureAt = count, &at
	e.updateRule(rule.ID, map[string]interface{}{"consecutive_failures": count, "last_failure_at": at})
	threshold := rule.BreakerThreshold
	if threshold <= 0 {
		threshold = 3
	}
	return count >= threshold
}

// openBreaker stops the rule and asks a person to take over.
func (e *autoEngine) openBreaker(rule AutomationRule, tr autoTrigger, reason string) {
	now := e.now().UTC()
	e.updateRule(rule.ID, map[string]interface{}{"breaker_state": autoBreakerOpen, "breaker_opened_at": now})
	e.record(rule, tr, autoDecisionBreakerOpen, 0, "circuit breaker opened: "+reason)
	_, err := RaiseAttention(AttentionInput{
		Key: autoBreakerKey(rule.ID), Kind: "automation", Source: "automation", Severity: AttentionHigh,
		Title:  fmt.Sprintf("Automation rule %q stopped and needs a person", rule.Name),
		Detail: "The rule paused itself: " + reason + ". Fix the underlying problem, then reset the circuit breaker on the Automation page.",
		Evidence: map[string]interface{}{
			"rule_id": rule.ID, "rule": rule.Name, "trigger": rule.TriggerType, "subject": tr.Target.subject(),
			"consecutive_failures": rule.ConsecutiveFailures, "reason": reason,
		},
		Actions:     []AttentionAction{{Label: "Open Automation", URL: "/automation"}},
		SubjectKind: "automation", Subject: rule.Name, Owner: autoUsername(rule.OwnerUserID),
	})
	if err != nil {
		log.Printf("[Automation] could not raise the breaker item for rule %d: %v", rule.ID, err)
	}
	e.escalate("automation_breaker_open", "", fmt.Sprintf("Automation rule %q stopped: %s", rule.Name, reason))
}

func autoBreakerKey(ruleID uint) string { return fmt.Sprintf("automation:breaker:%d", ruleID) }

// ─── acting ──────────────────────────────────────────────────────────────────

func autoActor(rule AutomationRule) Actor {
	return Actor{Kind: ActorAutomation, UserID: int(rule.OwnerUserID), Via: fmt.Sprintf("automation #%d %s", rule.ID, rule.Name)}
}

// operationParams renders the rule's parameter template for a trigger.
func (r AutomationRule) operationParams(tr autoTrigger) map[string]string {
	vars := map[string]string{"node": tr.Target.NodeID, "reason": tr.Reason}
	if tr.Target.Kind == targetContainer {
		vars["container"] = autoContainerRef(tr.Target)
	}
	return autoRenderTemplate(r.paramsTemplate(), vars)
}

func (e *autoEngine) safeRun(ctx context.Context, actor Actor, opID string, params map[string]string, opts RunOptions) (report *RunReport, err error) {
	defer func() {
		if r := recover(); r != nil {
			report, err = nil, fmt.Errorf("the automated run crashed: %v", r)
		}
	}()
	return e.run(ctx, e.cli, actor, opID, params, opts)
}

// dryRun reports what the rule would do. It exercises permissions, preflight
// and guards through a dry run of the operation, so a rule whose owner could
// not act shows up as "denied" before it is ever switched on.
func (e *autoEngine) dryRun(ctx context.Context, rule AutomationRule, tr autoTrigger) (string, uint, string) {
	if rule.OpID == "" {
		return autoDecisionDryRun, 0, "would notify a human: " + tr.Reason
	}
	runCtx, cancel := context.WithTimeout(ctx, autoRunTimeout)
	defer cancel()
	report, err := e.safeRun(runCtx, autoActor(rule), rule.OpID, rule.operationParams(tr), RunOptions{DryRun: true})
	return autoDecisionFor(report, err)
}

// act performs the rule's action. A notify-only rule has no operation: telling
// a human is the action.
func (e *autoEngine) act(ctx context.Context, rule AutomationRule, tr autoTrigger) (string, uint, string) {
	if rule.OpID == "" {
		return autoDecisionFired, 0, "notified a human: " + tr.Reason
	}
	runCtx, cancel := context.WithTimeout(ctx, autoRunTimeout)
	defer cancel()
	report, err := e.safeRun(runCtx, autoActor(rule), rule.OpID, rule.operationParams(tr), RunOptions{})
	return autoDecisionFor(report, err)
}

// autoDecisionFor maps the outcome of an operation run to a log decision.
func autoDecisionFor(report *RunReport, err error) (decision string, runID uint, message string) {
	if report == nil {
		return autoDecisionFailed, 0, autoErrText(err)
	}
	runID, message = report.Run.ID, report.Run.Message
	if report.Plan != "" {
		message = report.Plan
	}
	if message == "" {
		message = autoErrText(err)
	}
	switch report.Run.Status {
	case RunSucceeded:
		return autoDecisionFired, runID, message
	case RunDryRun:
		return autoDecisionDryRun, runID, message
	case RunDenied:
		return autoDecisionDenied, runID, message
	case RunBlocked:
		if autoHasFinding(report.Findings, "maintenance_window") {
			return autoDecisionSkippedMaintenance, runID, message
		}
		return autoDecisionDenied, runID, message
	}
	return autoDecisionFailed, runID, message
}

func (e *autoEngine) notifyHuman(rule AutomationRule, tr autoTrigger) {
	detail := tr.Reason
	if rule.NotifyMessage != "" {
		detail += ". " + rule.NotifyMessage
	}
	severity := AttentionMedium
	if rule.TriggerType == trigRestartLoop || rule.TriggerType == trigNodeOffline {
		severity = AttentionHigh
	}
	actions := []AttentionAction{{Label: "Open Automation", URL: "/automation"}}
	if tr.Target.Kind == targetContainer {
		restart := AttentionAction{Label: "Restart " + tr.Target.Name, OpID: "container.restart", Params: map[string]string{"container": autoContainerRef(tr.Target)}}
		actions = append([]AttentionAction{restart}, actions...)
	}
	subjectKind := tr.Target.Kind
	_, err := RaiseAttention(AttentionInput{
		Key: fmt.Sprintf("automation:notify:%d:%s", rule.ID, tr.Target.subject()), Kind: "automation", Source: "automation", Severity: severity,
		Title: fmt.Sprintf("%s: %s", rule.Name, tr.Target.subject()), Detail: detail, Evidence: tr.Evidence, Actions: actions,
		SubjectKind: subjectKind, Subject: tr.Target.Name, NodeID: tr.Target.NodeID, Environment: tr.Target.Env, Owner: autoUsername(rule.OwnerUserID),
	})
	if err != nil {
		log.Printf("[Automation] could not raise an attention item for rule %d: %v", rule.ID, err)
	}
	container := ""
	if tr.Target.Kind == targetContainer && tr.Target.NodeID == "" {
		container = tr.Target.Name
	}
	e.escalate("automation_notify", container, fmt.Sprintf("%s: %s", rule.Name, detail))
}

// ─── bookkeeping ─────────────────────────────────────────────────────────────

// skip logs a decision not to act, at most once per rule, decision and
// subject every few minutes (a state trigger re-evaluates every 30 seconds).
func (e *autoEngine) skip(rule AutomationRule, tr autoTrigger, decision, message string) string {
	key := fmt.Sprintf("%d|%s|%s", rule.ID, decision, tr.Target.subject())
	now := e.now()
	e.mu.Lock()
	last, seen := e.skipSeen[key]
	if !seen || now.Sub(last) >= autoSkipLogEvery {
		e.skipSeen[key] = now
		e.mu.Unlock()
		e.record(rule, tr, decision, 0, message)
		return decision
	}
	e.mu.Unlock()
	return decision
}

func (e *autoEngine) record(rule AutomationRule, tr autoTrigger, decision string, runID uint, message string) {
	evidence := map[string]interface{}{"reason": tr.Reason}
	for k, v := range tr.Evidence {
		evidence[k] = v
	}
	row := AutomationLog{
		RuleID: rule.ID, Time: e.now().UTC(), Subject: tr.Target.subject(), TriggerType: tr.Type,
		TriggerEvidenceJSON: autoEncodeJSON(evidence), Decision: decision, RunID: runID, Message: autoTrunc(message, 500),
	}
	if err := db.GormDB.Create(&row).Error; err != nil {
		log.Printf("[Automation] could not write the log for rule %d: %v", rule.ID, err)
	}
}

func (e *autoEngine) updateRule(id uint, values map[string]interface{}) {
	if err := db.GormDB.Model(&AutomationRule{}).Where("id = ?", id).Updates(values).Error; err != nil {
		log.Printf("[Automation] could not update rule %d: %v", id, err)
	}
}

func (e *autoEngine) lastAttempt(ruleID uint, subject string, decisions []string, since time.Time) *AutomationLog {
	var rows []AutomationLog
	q := db.GormDB.Where("rule_id = ? AND subject = ? AND decision IN ? AND occurred_at >= ?", ruleID, subject, decisions, since.UTC())
	if err := q.Order("occurred_at desc").Limit(1).Find(&rows).Error; err != nil || len(rows) == 0 {
		return nil
	}
	return &rows[0]
}

func (e *autoEngine) countAttempts(ruleID uint, subject string, decisions []string, since time.Time) int {
	var n int64
	db.GormDB.Model(&AutomationLog{}).Where("rule_id = ? AND subject = ? AND decision IN ? AND occurred_at >= ?", ruleID, subject, decisions, since.UTC()).Count(&n)
	return int(n)
}

// pruneAutomationLog keeps the last 30 days and at most 5000 rows.
func pruneAutomationLog(now time.Time) {
	if db.GormDB == nil {
		return
	}
	if err := db.GormDB.Where("occurred_at < ?", now.Add(-automationLogRetention).UTC()).Delete(&AutomationLog{}).Error; err != nil {
		log.Printf("[Automation] could not prune the log: %v", err)
	}
	var cutoff []uint
	db.GormDB.Model(&AutomationLog{}).Order("id desc").Offset(automationLogMaxRows).Limit(1).Pluck("id", &cutoff)
	if len(cutoff) > 0 {
		db.GormDB.Where("id <= ?", cutoff[0]).Delete(&AutomationLog{})
	}
}
