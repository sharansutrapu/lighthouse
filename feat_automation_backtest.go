package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

// Backtest: "what would this rule have done over the last N days?" It replays
// the trigger against what LightHouse stored (alert history for the events, the
// audit log to tell deliberate stops from failures, container metrics to see
// whether an unhealthy container kept running) and then applies the same guards
// the engine applies: scope, production opt-in, circuit breaker, maintenance
// windows, cooldown and the hourly attempt limit.
//
// It is an approximation and says so in its answer: the stored history is
// thinner than the real event stream. Nothing is run and nothing is written.

const (
	backtestDefaultDays = 7
	backtestMaxDays     = 30
	backtestMaxRows     = 20000
	backtestTimelineMax = 200
	backtestStatLimit   = 5000
	backtestMaxSteps    = 10000
	// Metrics are only consulted for this many unhealthy periods per replay.
	backtestMaxStatQueries = 200
	// At most this many replays run at once; the others are told to retry.
	backtestConcurrency = 2
	// Container metrics arrive every 30 seconds; a silence this long means the
	// container was not running.
	backtestStatGap = 3 * time.Minute
	// An alert is stored when it is delivered, up to 30 seconds after the event,
	// and an audit row when the action returned (a stop can take a minute).
	backtestStopBefore = 90 * time.Second
	backtestStopAfter  = 45 * time.Second
	// Several alert rules may store the same event; rows this close are one event.
	backtestDedupe = 5 * time.Second

	backtestWouldFire = "would_fire"
)

// backtestSlots bounds how many replays run at the same time: each one reads a
// lot of history.
var backtestSlots = make(chan struct{}, backtestConcurrency)

// acquireBacktestSlot reserves one of the replay slots without waiting; it
// returns nil when they are all taken.
func acquireBacktestSlot() func() {
	select {
	case backtestSlots <- struct{}{}:
		return func() { <-backtestSlots }
	default:
		return nil
	}
}

// backtestDisk reads the host's disk usage; tests replace it.
var backtestDisk = rootFilesystemUsage

type backtestEvent struct {
	Time     time.Time
	Name     string
	Action   string // oom, die, unhealthy, healthy, start, stop, kill, restart
	ExitCode int
	HasExit  bool
}

type backtestStop struct {
	Time time.Time
	Name string
}

var backtestDetailRe = regexp.MustCompile(`^Docker event: ([a-z_]+)(?:: ([a-z]+))?(?: \(exit code (-?\d+)\))?`)

// parseBacktestEvent reads what the alert manager wrote into a history row:
// "Docker event: die (exit code 137)", "Docker event: health_status: unhealthy",
// or, for the recovery alert after a downtime, a message about the container
// having started again.
func parseBacktestEvent(alertType, details string) (ev backtestEvent, ok bool) {
	if alertType == "recovery" {
		return backtestEvent{Action: "start"}, true
	}
	m := backtestDetailRe.FindStringSubmatch(details)
	if m == nil {
		return ev, false
	}
	action := m[1]
	if action == "health_status" {
		if m[2] != "unhealthy" && m[2] != "healthy" {
			return ev, false
		}
		action = m[2]
	}
	switch action {
	case "oom", "die", "unhealthy", "healthy", "start", "stop", "kill", "restart":
	default:
		return ev, false
	}
	ev.Action = action
	if m[3] != "" {
		if code, err := strconv.Atoi(m[3]); err == nil {
			ev.ExitCode, ev.HasExit = code, true
		}
	}
	return ev, true
}

// ─── the replay ──────────────────────────────────────────────────────────────

type backtestPoint struct {
	Time     time.Time `json:"time"`
	Subject  string    `json:"subject"`
	Decision string    `json:"decision"`
	Message  string    `json:"message"`
}

type backtestDay struct {
	Date      string `json:"date"`
	WouldFire int    `json:"would_fire"`
}

type backtestSource struct {
	Name string `json:"name"`
	Rows int    `json:"rows"`
	Note string `json:"note,omitempty"`
}

type backtestCurrent struct {
	UsedPercent  float64 `json:"used_percent"`
	LimitPercent int     `json:"limit_percent"`
	WouldFire    bool    `json:"would_fire"`
}

type backtestResult struct {
	RuleID            uint            `json:"rule_id,omitempty"`
	TriggerType       string          `json:"trigger_type"`
	Days              int             `json:"days"`
	From              time.Time       `json:"from"`
	To                time.Time       `json:"to"`
	Supported         bool            `json:"supported"`
	EventsConsidered  int             `json:"events_considered"`
	WouldFire         int             `json:"would_fire"`
	Skipped           map[string]int  `json:"skipped"`
	BreakerWouldOpen  bool            `json:"breaker_would_open"`
	Containers        []string        `json:"containers"`
	Timeline          []backtestPoint `json:"timeline"`
	TimelineTruncated bool            `json:"timeline_truncated"`
	PerDay            []backtestDay   `json:"per_day"`
	// Actual is what the saved rule really decided in the same period.
	Actual         map[string]int   `json:"actual,omitempty"`
	Current        *backtestCurrent `json:"current,omitempty"`
	Sources        []backtestSource `json:"sources"`
	Approximations []string         `json:"approximations"`
}

// backtestSim applies the engine's guards, in the engine's order, to a series
// of firings of one rule.
type backtestSim struct {
	rule     AutomationRule
	held     func(subject, env string, at time.Time) *autoActiveWindow
	attempts map[string][]time.Time
	lastAct  map[string]time.Time

	failures  int
	failureAt time.Time
	open      bool

	points    []backtestPoint
	counts    map[string]int
	acted     map[string]bool
	perDay    map[string]int
	truncated bool
}

func newBacktestSim(rule AutomationRule, held func(string, string, time.Time) *autoActiveWindow) *backtestSim {
	if held == nil {
		held = func(string, string, time.Time) *autoActiveWindow { return nil }
	}
	return &backtestSim{
		rule: rule, held: held, attempts: map[string][]time.Time{}, lastAct: map[string]time.Time{},
		counts: map[string]int{}, acted: map[string]bool{}, perDay: map[string]int{},
	}
}

func (s *backtestSim) record(t autoTarget, at time.Time, decision, message string) {
	s.counts[decision]++
	if len(s.points) >= backtestTimelineMax {
		s.truncated = true
		return
	}
	s.points = append(s.points, backtestPoint{Time: at.UTC(), Subject: t.subject(), Decision: decision, Message: message})
}

// consider runs one firing through the guards. It returns the decision and,
// when the situation may change by itself (a cooldown running out, a
// maintenance window ending), the time to look again.
func (s *backtestSim) consider(t autoTarget, at time.Time, reason string) (string, time.Time) {
	subject := t.subject()
	if t.Kind == targetContainer && autoIsProdEnv(t.Env) && !s.rule.ProdOptIn {
		s.record(t, at, autoDecisionSkippedScope, "production container: this rule has no production opt-in")
		return autoDecisionSkippedScope, time.Time{}
	}
	if s.open {
		s.counts[autoDecisionBreakerOpen]++
		return autoDecisionBreakerOpen, time.Time{}
	}
	if hold := s.held(t.maintenanceSubject(), t.Env, at); hold != nil {
		s.record(t, at, autoDecisionSkippedMaintenance, fmt.Sprintf("maintenance window %q is in force until %s", hold.Window.Name, hold.End.UTC().Format(time.RFC3339)))
		return autoDecisionSkippedMaintenance, hold.End
	}
	if cooldown := time.Duration(s.rule.CooldownSeconds) * time.Second; cooldown > 0 {
		if last, ok := s.lastAct[subject]; ok && at.Sub(last) < cooldown {
			s.record(t, at, autoDecisionSkippedCooldown, fmt.Sprintf("cooling down: acted %s ago (cooldown %s)", autoDurationText(at.Sub(last)), autoDurationText(cooldown)))
			return autoDecisionSkippedCooldown, last.Add(cooldown)
		}
	}
	since := at.Add(-autoAttemptWindow)
	recent := 0
	var last time.Time
	for _, a := range s.attempts[subject] {
		if !a.Before(since) {
			recent++
			last = a
		}
	}
	if s.rule.MaxAttemptsPerHour > 0 && recent >= s.rule.MaxAttemptsPerHour {
		s.openBreaker(t, at, fmt.Sprintf("it already acted %d times in the last hour (limit %d) and the problem is still there", recent, s.rule.MaxAttemptsPerHour))
		return autoDecisionBreakerOpen, time.Time{}
	}
	if s.rule.OpID != "" && !last.IsZero() && s.noteFailure(at) {
		s.openBreaker(t, at, fmt.Sprintf("the problem came back after %d attempts to fix it", s.failures))
		return autoDecisionBreakerOpen, time.Time{}
	}
	s.attempts[subject] = append(s.attempts[subject], at)
	s.lastAct[subject] = at
	s.acted[t.Name] = true
	s.perDay[at.UTC().Format("2006-01-02")]++
	s.record(t, at, backtestWouldFire, reason)
	return backtestWouldFire, time.Time{}
}

// noteFailure mirrors the engine: failures older than the attempt window are
// forgotten, and the breaker opens at the threshold (3 when unset).
func (s *backtestSim) noteFailure(at time.Time) bool {
	if !s.failureAt.IsZero() && at.Sub(s.failureAt) > autoAttemptWindow {
		s.failures = 0
	}
	s.failures++
	s.failureAt = at
	threshold := s.rule.BreakerThreshold
	if threshold <= 0 {
		threshold = 3
	}
	return s.failures >= threshold
}

func (s *backtestSim) openBreaker(t autoTarget, at time.Time, reason string) {
	s.open = true
	s.record(t, at, autoDecisionBreakerOpen, "circuit breaker would open: "+reason)
}

// backtestInput is everything the replay needs, so that it can be tested
// without a database or a Docker daemon.
type backtestInput struct {
	// Ctx stops a replay that takes too long.
	Ctx        context.Context
	Rule       AutomationRule
	From, To   time.Time
	Events     []backtestEvent // chronological
	Stops      []backtestStop
	Containers map[string]autoContainer // the containers that exist today, by name
	Visible    func(name, image string) bool
	Held       func(subject, env string, at time.Time) *autoActiveWindow
	// Samples returns when a container reported metrics inside a period; nil
	// when metrics are not available.
	Samples func(c autoContainer, from, to time.Time) []time.Time
}

type backtestOutcome struct {
	Sim *backtestSim
	// Matching counts the events about containers the rule covers; Considered
	// those the trigger reacts to (for unhealthy_for: unhealthy periods).
	Matching   int
	Considered int
	// Interrupted is set when the context ended before the replay did.
	Interrupted bool
}

// backtestFilter keeps the events the rule could have been about: containers
// the owner may automate that fall inside the rule's scope. Anything else is
// dropped without a trace, as the engine does and as the visibility model asks.
func backtestFilter(in backtestInput) map[string][]backtestEvent {
	scope := in.Rule.scope()
	byName := map[string][]backtestEvent{}
	for _, ev := range in.Events {
		c := in.Containers[ev.Name]
		if isExcludedContainer(ev.Name, c.Image) || (in.Visible != nil && !in.Visible(ev.Name, c.Image)) {
			continue
		}
		if !autoScopeMatches(scope, autoTarget{Kind: targetContainer, Name: ev.Name, Env: c.Env}) {
			continue
		}
		byName[ev.Name] = append(byName[ev.Name], ev)
	}
	return byName
}

// backtestDeliberate reports whether a person stopped or restarted the
// container around the time of the event.
func backtestDeliberate(ev backtestEvent, stops []backtestStop) bool {
	for _, s := range stops {
		if s.Name != ev.Name {
			continue
		}
		if d := s.Time.Sub(ev.Time); d >= -backtestStopAfter && d <= backtestStopBefore {
			return true
		}
	}
	return false
}

type backtestEpisode struct {
	Start, End time.Time
}

// unhealthyEpisodes finds the stretches during which a container was unhealthy:
// from an unhealthy event to the next event that says it recovered or went away,
// or to `to` when none follows.
func unhealthyEpisodes(events []backtestEvent, to time.Time) []backtestEpisode {
	var out []backtestEpisode
	var start time.Time
	for _, ev := range events {
		switch ev.Action {
		case "unhealthy":
			if start.IsZero() {
				start = ev.Time
			}
		case "healthy", "start", "die", "oom", "stop", "kill":
			if !start.IsZero() {
				out = append(out, backtestEpisode{Start: start, End: ev.Time})
				start = time.Time{}
			}
		}
	}
	if !start.IsZero() {
		out = append(out, backtestEpisode{Start: start, End: to})
	}
	return out
}

// aliveUntil reads container metrics for the time the container was last seen
// running. known is false when the metrics do not cover the start of the
// period, in which case nothing can be said.
func aliveUntil(samples []time.Time, from, to time.Time) (until time.Time, known bool) {
	if len(samples) == 0 || samples[0].Sub(from) > backtestStatGap {
		return time.Time{}, false
	}
	last := samples[0]
	for _, s := range samples[1:] {
		if s.Sub(last) > backtestStatGap {
			return last, true
		}
		last = s
	}
	if to.Sub(last) > backtestStatGap {
		return last, true
	}
	return to, true
}

func automationSortedKeys(m map[string][]backtestEvent) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// runBacktest replays the rule. The trigger types that need no history of
// their own (disk and node state) are handled by the caller.
func runBacktest(in backtestInput) backtestOutcome {
	sim := newBacktestSim(in.Rule, in.Held)
	byName := backtestFilter(in)
	p := in.Rule.triggerParams()
	out := backtestOutcome{Sim: sim}

	var cursors []*btCursor
	for _, name := range automationSortedKeys(byName) {
		events := byName[name]
		out.Matching += len(events)
		c := in.Containers[name]
		target := autoTarget{Kind: targetContainer, Name: name, ID: c.ID, Image: c.Image, Env: c.Env}
		if in.Rule.TriggerType == trigUnhealthyFor {
			episodes := unhealthyEpisodes(events, in.To)
			out.Considered += len(episodes)
			cursors = append(cursors, newUnhealthyCursor(in, sim, target, episodes, p))
			continue
		}
		cursors = append(cursors, newEventCursor(in, sim, target, events, p, &out.Considered))
	}

	// The containers share one circuit breaker and one budget, so they are
	// replayed together, step by step in time order.
	for steps := 0; steps < 2*backtestMaxRows; steps++ {
		if steps%256 == 0 && in.Ctx != nil && in.Ctx.Err() != nil {
			out.Interrupted = true
			break
		}
		var next *btCursor
		var nextAt time.Time
		for _, c := range cursors {
			if at, ok := c.peek(); ok && (next == nil || at.Before(nextAt)) {
				next, nextAt = c, at
			}
		}
		if next == nil {
			break
		}
		next.run()
	}
	return out
}

// btCursor is one container's replay: peek says when its next step happens,
// run performs it. A step may change when the following one is.
type btCursor struct {
	peek func() (time.Time, bool)
	run  func()
}

// newEventCursor replays the events of a container for the event triggers.
func newEventCursor(in backtestInput, sim *backtestSim, target autoTarget, events []backtestEvent, p autoTriggerParams, considered *int) *btCursor {
	i := 0
	var deaths []time.Time
	return &btCursor{
		peek: func() (time.Time, bool) {
			if i < len(events) {
				return events[i].Time, true
			}
			return time.Time{}, false
		},
		run: func() {
			ev := events[i]
			i++
			switch in.Rule.TriggerType {
			case trigOOM:
				if ok, reason := evalOOM(ev.Action); ok {
					*considered++
					sim.consider(target, ev.Time, reason)
				}
			case trigExitNonzero:
				deliberate := ev.Action == "die" && backtestDeliberate(ev, in.Stops)
				if ok, reason := evalExitNonzero(ev.Action, ev.ExitCode, ev.HasExit, deliberate); ok {
					*considered++
					sim.consider(target, ev.Time, reason)
				}
			case trigRestartLoop:
				if ev.Action != "die" || backtestDeliberate(ev, in.Stops) {
					return
				}
				*considered++
				deaths = append(deaths, ev.Time)
				window := time.Duration(p.WindowMinutes) * time.Minute
				for len(deaths) > 0 && ev.Time.Sub(deaths[0]) > window {
					deaths = deaths[1:]
				}
				if ok, _, reason := evalRestartLoop(p, deaths, ev.Time); ok {
					if decision, _ := sim.consider(target, ev.Time, reason); decision == backtestWouldFire {
						deaths = nil // after acting, a new loop needs fresh deaths
					}
				}
			}
		},
	}
}

// newUnhealthyCursor replays a container's unhealthy periods. After an action
// the rule's timer starts over, as in the engine; after a cooldown or a
// maintenance window held it back it looks again when that is over.
func newUnhealthyCursor(in backtestInput, sim *backtestSim, target autoTarget, episodes []backtestEpisode, p autoTriggerParams) *btCursor {
	wait := time.Duration(p.Minutes) * time.Minute
	container, exists := in.Containers[target.Name]
	next := 0
	loaded := false
	var since, at, end time.Time
	steps := 0

	return &btCursor{
		peek: func() (time.Time, bool) {
			for {
				if !loaded {
					if next >= len(episodes) {
						return time.Time{}, false
					}
					ep := episodes[next]
					next++
					if in.Samples != nil && exists {
						if until, known := aliveUntil(in.Samples(container, ep.Start, ep.End), ep.Start, ep.End); known && until.Before(ep.End) {
							ep.End = until
						}
					}
					since, at, end, steps, loaded = ep.Start, ep.Start.Add(wait), ep.End, 0, true
				}
				if !at.After(end) && steps < backtestMaxSteps {
					return at, true
				}
				loaded = false
			}
		},
		run: func() {
			steps++
			ok, reason := evalUnhealthyFor(p, since, at)
			if !ok {
				loaded = false
				return
			}
			decision, retry := sim.consider(target, at, reason)
			switch {
			case decision == backtestWouldFire:
				since = at
				at = at.Add(wait)
			case retry.IsZero():
				loaded = false
			default:
				if soonest := at.Add(autoStateTick); retry.Before(soonest) {
					retry = soonest
				}
				at = retry
			}
		},
	}
}

// ─── gathering the history ───────────────────────────────────────────────────

type backtestHistory struct {
	Events     []backtestEvent
	Stops      []backtestStop
	Containers map[string]autoContainer
	Truncated  bool
	StatRows   int
}

// loadBacktestHistory reads the stored history for the period. The inventory of
// containers that exist today is best effort: without Docker the replay still
// works, it just knows less about each container.
func loadBacktestHistory(ctx context.Context, cli *client.Client, from, to time.Time) (backtestHistory, error) {
	h := backtestHistory{Containers: map[string]autoContainer{}}
	listCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	containers, _ := autoListContainers(listCtx, cli)
	cancel()
	byID := map[string]string{}
	for _, c := range containers {
		if c.NodeID != "" {
			continue
		}
		h.Containers[c.Name] = c
		byID[c.ID] = c.Name
		if len(c.ID) > 12 {
			byID[c.ID[:12]] = c.Name
		}
	}

	var rows []db.AlertHistory
	err := db.GormDB.Select("container_name", "alert_type", "details", "timestamp").
		Where("timestamp >= ? AND timestamp <= ? AND alert_type IN ? AND COALESCE(node_id, '') IN ?", from.UTC(), to.UTC(), []string{"event", "recovery"}, []string{"", NodeID}).
		Order("timestamp asc").Limit(backtestMaxRows + 1).Find(&rows).Error
	if err != nil {
		return h, err
	}
	if len(rows) > backtestMaxRows {
		rows, h.Truncated = rows[:backtestMaxRows], true
	}
	type key struct{ name, action string }
	lastSeen := map[key]time.Time{}
	for _, r := range rows {
		ev, ok := parseBacktestEvent(r.AlertType, r.Details)
		if !ok || r.ContainerName == "" {
			continue
		}
		ev.Name, ev.Time = r.ContainerName, r.Timestamp
		k := key{ev.Name, ev.Action}
		if at, seen := lastSeen[k]; seen && ev.Time.Sub(at) < backtestDedupe {
			continue
		}
		lastSeen[k] = ev.Time
		h.Events = append(h.Events, ev)
	}

	var audit []db.AuditLog
	err = db.GormDB.Select("resource", "timestamp").
		Where("timestamp >= ? AND timestamp <= ? AND status = ? AND action IN ?", from.Add(-backtestStopBefore).UTC(), to.UTC(), "Success",
			[]string{"stop", "restart", "OP:container.stop", "OP:container.restart"}).
		Limit(backtestMaxRows).Find(&audit).Error
	if err != nil {
		return h, err
	}
	for _, a := range audit {
		name := strings.TrimSpace(a.Resource)
		for _, prefix := range []string{"container:", "Container:"} {
			name = strings.TrimPrefix(name, prefix)
		}
		if known, ok := byID[name]; ok {
			name = known
		} else if len(name) > 12 {
			if known, ok := byID[name[:12]]; ok {
				name = known
			}
		}
		h.Stops = append(h.Stops, backtestStop{Time: a.Timestamp, Name: name})
	}
	return h, nil
}

// statSamples reads when a container reported metrics inside a period.
func statSamples(c autoContainer, from, to time.Time) []time.Time {
	var times []time.Time
	err := db.GormDB.Model(&db.Stat{}).Where("container_id = ? AND timestamp >= ? AND timestamp <= ?", c.ID, from.UTC(), to.UTC()).
		Order("timestamp asc").Limit(backtestStatLimit).Pluck("timestamp", &times).Error
	if err != nil {
		return nil
	}
	return times
}

// ─── the answer ──────────────────────────────────────────────────────────────

// backtestApproximations always accompany a result: what the replay cannot
// know, so nobody mistakes it for a promise.
func backtestApproximations(triggerType string, h backtestHistory, scope autoScope) []string {
	notes := []string{
		"The replay reads the alert history, which only holds events that an alert rule recorded. It keeps one row per alert rule for each 30 seconds of activity of a container, so quick bursts are undercounted, and a row is stamped when the alert was delivered, up to 30 seconds after the event.",
		"Every action the rule would take is assumed to work. A real rule also stops when an operation fails or is refused.",
		"Environment labels, container ids and maintenance windows are read as they are today; containers that no longer exist count as non-production.",
	}
	switch triggerType {
	case trigUnhealthyFor:
		notes = append(notes, "An unhealthy period lasts until the next event that says the container recovered, stopped or died; for containers that still exist it also ends when the container stopped reporting metrics. The built-in \"Container Health Check Failed\" alert rule records the start of one.")
	case trigRestartLoop, trigExitNonzero:
		notes = append(notes, "Exits only show up when an alert rule records \"die\" events (the built-in \"Container Crash\" alert rule does, and is off by default). Stops you made yourself are recognised from the audit log: a stop or restart within about a minute of the exit.")
	case trigOOM:
		notes = append(notes, "Out-of-memory kills only show up when an alert rule records \"oom\" events (the built-in \"OOM Killed\" alert rule does).")
	}
	if scope.NodeID != "" && scope.NodeID != "local" {
		notes = append(notes, "Only this host's history is replayed; the remote node the rule is scoped to is not.")
	}
	if h.Truncated {
		notes = append(notes, fmt.Sprintf("The period holds more than %d alert rows; only the oldest were replayed.", backtestMaxRows))
	}
	return notes
}

// executeBacktest replays a rule for the viewer. Only containers the viewer may
// see take part, and they are not counted otherwise either.
func executeBacktest(ctx context.Context, cli *client.Client, rule AutomationRule, viewer *UserClaims, days int, saved bool) (backtestResult, error) {
	now := time.Now().UTC()
	from := now.Add(-time.Duration(days) * 24 * time.Hour)
	res := backtestResult{
		TriggerType: rule.TriggerType, Days: days, From: from, To: now, Supported: true, Skipped: map[string]int{},
		Containers: []string{}, Timeline: []backtestPoint{}, PerDay: []backtestDay{}, Sources: []backtestSource{},
	}
	if saved {
		res.RuleID = rule.ID
		res.Actual = actualDecisions(rule.ID, from)
	}

	switch rule.TriggerType {
	case trigDiskHigh:
		res.Supported = false
		res.Approximations = []string{"LightHouse does not store the disk usage of the host over time, so this trigger cannot be replayed. Only the reading right now is shown."}
		if total, used, err := backtestDisk(); err == nil && total > 0 {
			ok, percent, _ := evalDiskHigh(rule.triggerParams(), total, used)
			res.Current = &backtestCurrent{UsedPercent: percent, LimitPercent: rule.triggerParams().Percent, WouldFire: ok}
		}
		return res, nil
	case trigNodeOffline:
		res.Supported = false
		res.Approximations = []string{"LightHouse does not store when nodes were offline, so this trigger cannot be replayed."}
		return res, nil
	}

	history, err := loadBacktestHistory(ctx, cli, from, now)
	if err != nil {
		return res, err
	}
	visible := func(name, image string) bool {
		return !isExcludedContainer(name, image) && (viewer.IsAdmin || matchesAuthorizedContainer(viewer.ID, name))
	}
	windows := loadMaintenanceWindows()
	held := func(subject, env string, at time.Time) *autoActiveWindow {
		return maintenanceHoldIn(windows, subject, env, at)
	}
	statRows, statQueries := 0, 0
	samples := func(c autoContainer, f, t time.Time) []time.Time {
		if statQueries >= backtestMaxStatQueries {
			return nil
		}
		statQueries++
		s := statSamples(c, f, t)
		statRows += len(s)
		return s
	}
	stops := make([]backtestStop, 0, len(history.Stops))
	for _, s := range history.Stops {
		if visible(s.Name, history.Containers[s.Name].Image) {
			stops = append(stops, s)
		}
	}
	out := runBacktest(backtestInput{
		Ctx: ctx, Rule: rule, From: from, To: now, Events: history.Events, Stops: stops, Containers: history.Containers,
		Visible: visible, Held: held, Samples: samples,
	})
	if out.Interrupted {
		return res, context.DeadlineExceeded
	}

	sim := out.Sim
	res.EventsConsidered = out.Considered
	res.WouldFire = sim.counts[backtestWouldFire]
	res.Skipped = map[string]int{
		"cooldown":    sim.counts[autoDecisionSkippedCooldown],
		"maintenance": sim.counts[autoDecisionSkippedMaintenance],
		"scope":       sim.counts[autoDecisionSkippedScope],
		"breaker":     sim.counts[autoDecisionBreakerOpen],
	}
	res.BreakerWouldOpen = sim.open
	res.Timeline, res.TimelineTruncated = sim.points, sim.truncated
	if res.Timeline == nil {
		res.Timeline = []backtestPoint{}
	}
	for name := range sim.acted {
		res.Containers = append(res.Containers, name)
	}
	sort.Strings(res.Containers)
	for date, n := range sim.perDay {
		res.PerDay = append(res.PerDay, backtestDay{Date: date, WouldFire: n})
	}
	sort.Slice(res.PerDay, func(i, j int) bool { return res.PerDay[i].Date < res.PerDay[j].Date })

	res.Sources = []backtestSource{
		{Name: "Alert history", Rows: out.Matching, Note: "events about the containers this rule covers"},
		{Name: "Audit log", Rows: len(stops), Note: "stops and restarts of visible containers, to tell deliberate ones from failures"},
		{Name: "Container metrics", Rows: statRows, Note: "samples, used to see whether an unhealthy container kept running"},
	}
	res.Approximations = backtestApproximations(rule.TriggerType, history, rule.scope())
	if statQueries >= backtestMaxStatQueries {
		res.Approximations = append(res.Approximations, fmt.Sprintf("Metrics were only consulted for the first %d unhealthy periods.", backtestMaxStatQueries))
	}
	return res, nil
}

// actualDecisions counts what the saved rule really decided since `from`.
func actualDecisions(ruleID uint, from time.Time) map[string]int {
	out := map[string]int{}
	var rows []struct {
		Decision string
		N        int
	}
	err := db.GormDB.Model(&AutomationLog{}).Select("decision, count(*) as n").
		Where("rule_id = ? AND occurred_at >= ?", ruleID, from.UTC()).Group("decision").Scan(&rows).Error
	if err != nil {
		return out
	}
	for _, r := range rows {
		out[r.Decision] = r.N
	}
	return out
}

// ─── REST ────────────────────────────────────────────────────────────────────

type backtestRequest struct {
	ruleRequest
	Days int `json:"days"`
}

func backtestDaysOf(days int) (int, error) {
	if days == 0 {
		return backtestDefaultDays, nil
	}
	if days < 1 || days > backtestMaxDays {
		return 0, fmt.Errorf("days must be between 1 and %d", backtestMaxDays)
	}
	return days, nil
}

// handlePOSTRuleBacktest replays a saved rule. The containers taking part are
// the ones its owner may automate.
func handlePOSTRuleBacktest(cli *client.Client) echo.HandlerFunc {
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
			Days int `json:"days"`
		}
		if !autoBindJSON(c, &req, true) {
			return nil
		}
		days, err := backtestDaysOf(req.Days)
		if err != nil {
			return autoJSONError(c, http.StatusBadRequest, err.Error())
		}
		viewer, err := autoLoadClaims(rule.OwnerUserID)
		if err != nil {
			viewer = claims
		}
		return respondBacktest(c, cli, rule, viewer, days, true)
	}
}

// respondBacktest runs a replay in one of the limited slots and answers with
// the result; when every slot is taken the caller is asked to try again.
func respondBacktest(c echo.Context, cli *client.Client, rule AutomationRule, viewer *UserClaims, days int, saved bool) error {
	release := acquireBacktestSlot()
	if release == nil {
		c.Response().Header().Set("Retry-After", "5")
		return autoJSONError(c, http.StatusTooManyRequests, "Other backtests are running; try again in a moment.")
	}
	defer release()
	ctx, cancel := context.WithTimeout(c.Request().Context(), 30*time.Second)
	defer cancel()
	res, err := executeBacktest(ctx, cli, rule, viewer, days, saved)
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return autoJSONError(c, http.StatusGatewayTimeout, "The replay took too long")
	case err != nil:
		return autoJSONError(c, http.StatusInternalServerError, "Failed to replay the rule")
	}
	return c.JSON(http.StatusOK, res)
}

// handlePOSTBacktest replays a definition that is not saved (yet), as the
// caller: only containers the caller may see take part.
func handlePOSTBacktest(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := autoCaller(c)
		if !ok {
			return nil
		}
		var req backtestRequest
		if !autoBindJSON(c, &req, false) {
			return nil
		}
		days, err := backtestDaysOf(req.Days)
		if err != nil {
			return autoJSONError(c, http.StatusBadRequest, err.Error())
		}
		rule, problem := normalizeRuleTiming(req.ruleRequest)
		if problem != "" {
			return autoJSONError(c, http.StatusBadRequest, problem)
		}
		if opID := strings.TrimSpace(req.OpID); len(opID) <= 80 {
			rule.OpID = opID
		}
		return respondBacktest(c, cli, rule, claims, days, false)
	}
}
