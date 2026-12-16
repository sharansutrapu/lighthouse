package main

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/moby/moby/client"

	"lighthouse/alerts"
	"lighthouse/db"
	"lighthouse/eventbus"
)

// The crash worker: consumes Docker events, judges each death, captures a
// report for the unexpected ones, tells the rest of LightHouse (attention
// inbox, alerts, audit log) and keeps the table within its retention limits.

const (
	crashAttentionSource = "crash"
	crashAttentionKind   = "crash"
	// crashRecoveredAfter is how long a container must have been up again
	// before its attention item is resolved.
	crashRecoveredAfter = 10 * time.Minute
	crashCaptureWorkers = 4
	crashLoopSeverity   = 3 // crashes in the loop window that make an item critical
)

// crashContainerRefRe is the set of names and ids Docker accepts for a
// container; anything else is rejected before it reaches a query or the daemon.
var crashContainerRefRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,254}$`)

type crashWorker struct {
	cli     *client.Client
	tracker *crashTracker
	sem     chan struct{}
	wg      sync.WaitGroup
	// maintBusy keeps the slow maintenance pass from overlapping itself.
	maintBusy atomic.Bool

	// ring follows the logs of containers that remove themselves (see
	// feat_crash_ring.go); starts queues the containers to check.
	ring   *crashRing
	starts chan string

	// loops remembers recent death times per container for the crash-loop count.
	loopMu sync.Mutex
	loops  map[string][]time.Time

	now    func() time.Time
	nodeID func() string
	// alert delivers a container event to the alert engine; tests replace it.
	alert func(eventType, container, details string)

	flushEvery time.Duration
	maintEvery time.Duration
	pruneEvery time.Duration
}

func newCrashWorker(cli *client.Client) *crashWorker {
	w := &crashWorker{
		cli:    cli,
		sem:    make(chan struct{}, crashCaptureWorkers),
		starts: make(chan string, crashRingQueue),
		loops:  map[string][]time.Time{},
		now:    time.Now,
		nodeID: func() string { return NodeID },
		alert: func(eventType, container, details string) {
			alerts.Global.TriggerContainerEvent(eventType, container, details)
		},
		flushEvery: 100 * time.Millisecond,
		maintEvery: 60 * time.Second,
		pruneEvery: time.Hour,
	}
	w.tracker = newCrashTracker(func() time.Time { return w.now() })
	w.ring = newCrashRing(func() time.Time { return w.now() })
	return w
}

// crashWorkerMain is the registered feature worker.
func crashWorkerMain(ctx context.Context, cli *client.Client) {
	newCrashWorker(cli).run(ctx, eventbus.Default)
}

// crashRecover keeps a panic in one event or capture from ending the worker.
func crashRecover(what string) {
	if r := recover(); r != nil {
		log.Printf("[Crash] %s panicked: %v", what, r)
	}
}

// run consumes events until ctx is cancelled.
func (w *crashWorker) run(ctx context.Context, bus *eventbus.Bus) {
	if db.GormDB == nil {
		return
	}
	events, unsubscribe := bus.Subscribe("crash", 256)
	defer unsubscribe()
	defer w.wg.Wait()
	// Stops the background goroutines however run returns (it waits for them).
	ctx, stop := context.WithCancel(ctx)
	defer stop()

	w.prune()
	w.wg.Add(crashRingStarters)
	for i := 0; i < crashRingStarters; i++ {
		go w.ringStarter(ctx)
	}

	flush := time.NewTicker(w.flushEvery)
	defer flush.Stop()
	maint := time.NewTicker(w.maintEvery)
	defer maint.Stop()
	prune := time.NewTicker(w.pruneEvery)
	defer prune.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			w.ringStart(ev)
			w.dispatch(ctx, w.observe(ev))
		case <-flush.C:
			w.dispatch(ctx, w.tracker.due())
		case <-maint.C:
			w.startMaintenance(ctx)
		case <-prune.C:
			w.prune()
		}
	}
}

// observe feeds one event to the tracker, shielding the loop from panics.
// Events that come from another node are ignored: a capture reads the local
// daemon, which knows nothing about them.
func (w *crashWorker) observe(ev eventbus.Event) (ready []*crashDeath) {
	defer crashRecover("event handling")
	if ev.NodeID != "" {
		return nil
	}
	return w.tracker.observe(ev)
}

// dispatch captures the given deaths on a small bounded pool so a slow Docker
// daemon cannot stall event consumption.
func (w *crashWorker) dispatch(ctx context.Context, deaths []*crashDeath) {
	for _, d := range deaths {
		w.wg.Add(1)
		go func(d *crashDeath) {
			defer w.wg.Done()
			defer crashRecover("crash capture")
			select {
			case w.sem <- struct{}{}:
				defer func() { <-w.sem }()
			case <-ctx.Done():
				return
			}
			w.process(ctx, d)
		}(d)
	}
}

// process judges one death and, if it is a crash, captures and announces it.
func (w *crashWorker) process(ctx context.Context, d *crashDeath) {
	if d.HasDie {
		// The container is dead: whatever the verdict, its log ring ends here.
		d.Ring = w.ring.take(d.ID)
	}
	verdict := classifyDeath(d.facts(func() bool { return crashInitiatedByLightHouse(d) }))
	if !verdict.Report {
		return
	}
	got, err := w.capture(ctx, d, verdict)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[Crash] could not capture a report for %s: %v", d.Name, err)
		}
		return
	}
	w.announce(got)
}

// announce tells the rest of LightHouse about a stored report: the audit log,
// the attention inbox (not for hidden containers) and the alert engine.
func (w *crashWorker) announce(got *crashCaptured) {
	r := got.Report
	summary := crashSummaryLine(r)

	logAudit(0, "system", crashAuditAction, "Container:"+r.ContainerName, "Success", fmt.Sprintf("%s (report #%d)", summary, r.ID))
	if !isExcludedContainer(r.ContainerName, r.Image) {
		w.raiseAttention(got)
	}
	w.alert(crashAlertEvent, r.ContainerName, fmt.Sprintf("%s. %s. Full report: /crashes/%d", summary, r.Title, r.ID))
	crashEnforceRetention(r.NodeID, r.ContainerName)
}

// raiseAttention puts the crash in the attention inbox. The evidence holds
// numbers and the headline only: log text stays in the report, where the
// visibility rules protect it.
func (w *crashWorker) raiseAttention(got *crashCaptured) {
	r := got.Report
	severity := AttentionHigh
	title := fmt.Sprintf("%s crashed", r.ContainerName)
	if r.LoopCount >= crashLoopSeverity {
		severity = AttentionCritical
		title = fmt.Sprintf("%s is crash-looping (%d crashes in %d minutes)", r.ContainerName, r.LoopCount, int(crashLoopWindow/time.Minute))
	}
	var expl Explanation
	decodeCrashJSON(r.ExplanationJSON, &expl)

	evidence := map[string]interface{}{
		"report_id":              r.ID,
		"reason":                 r.Reason,
		"headline":               r.Title,
		"exit_code":              r.ExitCode,
		"signal":                 r.Signal,
		"oom_killed":             r.OOMKilled,
		"loop_count":             r.LoopCount,
		"image":                  r.Image,
		"restart_count":          r.RestartCount,
		"memory_limit":           r.MemoryLimit,
		"last_memory":            r.LastMemory,
		"changed_since_last_run": r.ChangedSinceLastRun,
	}
	if r.UptimeSeconds != nil {
		evidence["uptime_seconds"] = *r.UptimeSeconds
	}

	actions := []AttentionAction{{Label: "Open crash report", URL: fmt.Sprintf("/crashes/%d", r.ID)}}
	if !got.Gone {
		ref := r.ContainerName
		if !isValidContainerID(ref) {
			ref = r.ContainerID // names with dots are not accepted as operation targets
		}
		actions = append(actions, AttentionAction{Label: "Restart", OpID: "container.restart", Params: map[string]string{"container": ref}})
	}

	if _, err := RaiseAttention(AttentionInput{
		Key:         "crash:" + r.ContainerName,
		Kind:        crashAttentionKind,
		Source:      crashAttentionSource,
		Severity:    severity,
		Title:       title,
		Detail:      expl.Summary,
		Evidence:    evidence,
		Actions:     actions,
		SubjectKind: "container",
		Subject:     r.ContainerName,
		NodeID:      r.NodeID,
	}); err != nil {
		log.Printf("[Crash] could not raise an attention item for %s: %v", r.ContainerName, err)
	}
}

// startMaintenance prunes the in-memory state (event tracker, crash-loop
// history, stale log rings) and resolves, off the event loop, the attention
// items of containers that recovered.
func (w *crashWorker) startMaintenance(ctx context.Context) {
	w.tracker.prune()
	w.pruneLoops(w.now())
	w.ring.expire()
	if !w.maintBusy.CompareAndSwap(false, true) {
		return
	}
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer w.maintBusy.Store(false)
		defer crashRecover("maintenance")
		w.resolveRecovered(ctx)
	}()
}

// resolveRecovered closes the attention item of every container that has been
// running again for more than ten minutes (or no longer exists).
func (w *crashWorker) resolveRecovered(ctx context.Context) {
	var items []AttentionItem
	err := db.GormDB.Where("source = ? AND kind = ? AND status <> ?", crashAttentionSource, crashAttentionKind, AttentionResolved).
		Order("id asc").Limit(200).Find(&items).Error
	if err != nil {
		return
	}
	for _, item := range items {
		if ctx.Err() != nil {
			return
		}
		if why, ok := w.recovered(ctx, item); ok {
			if _, err := ResolveAttention(item.Key, why); err != nil {
				log.Printf("[Crash] could not resolve %s: %v", item.Key, err)
			}
		}
	}
}

// recovered reports whether the container behind an attention item is healthy
// again, with the note to record when it is.
func (w *crashWorker) recovered(ctx context.Context, item AttentionItem) (string, bool) {
	if w.cli == nil || !crashContainerRefRe.MatchString(item.Subject) {
		return "", false
	}
	cctx, cancel := context.WithTimeout(ctx, crashDockerTimeout)
	defer cancel()
	res, err := w.cli.ContainerInspect(cctx, item.Subject, client.ContainerInspectOptions{})
	switch {
	case err == nil:
		st := res.Container.State
		if st == nil || !st.Running || st.Restarting || st.Paused {
			return "", false
		}
		if started := parseDockerTime(st.StartedAt); !started.IsZero() && w.now().Sub(started) > crashRecoveredAfter {
			return "the container has been running for more than 10 minutes", true
		}
	case isNoSuchContainer(err):
		if w.now().Sub(item.LastSeen) > crashRecoveredAfter {
			return "the container no longer exists", true
		}
	}
	return "", false
}

// ─── was this death LightHouse's own doing? ───────────────────────────────────

// crashStopActions are the audit actions (lower-case) of changes that stop,
// restart, replace or remove containers.
var crashStopActions = map[string]bool{
	"stop": true, "restart": true, "remove": true, "delete": true, "down": true, "deploy": true,
	"update_applied": true, "update_rollback": true,
	"op:container.stop": true, "op:container.restart": true, "op:container.remove": true,
	"op:stack.stop": true, "op:stack.restart": true, "op:stack.down": true, "op:stack.deploy": true,
}

var crashStopOps = []string{
	"container.stop", "container.restart", "container.remove",
	"stack.stop", "stack.restart", "stack.down", "stack.deploy",
}

// crashInitiatedByLightHouse reports whether the audit log or an operation run
// shows LightHouse stopping, restarting or removing the container around its
// death. It is the backstop for the docker kill/stop events: LightHouse writes
// its record when the action returns, i.e. just after the die it caused, so an
// older record (a restart that finished before this crash) does not count, and
// an operation counts when it was running at the moment of the die.
func crashInitiatedByLightHouse(d *crashDeath) bool {
	if db.GormDB == nil {
		return false
	}
	when := d.when()
	since := when.Add(-crashActionSkew)
	until := when.Add(crashActionSkew)

	var audits []db.AuditLog
	err := db.GormDB.Where("timestamp >= ? AND status IN ?", since, []string{"Success", "Rollback"}).
		Order("timestamp desc").Limit(200).Find(&audits).Error
	if err == nil {
		for _, a := range audits {
			if crashStopActions[strings.ToLower(a.Action)] && crashResourceTargets(a.Resource, d) {
				return true
			}
		}
	}

	var runs []OperationRun
	err = db.GormDB.Where("started_at <= ? AND finished_at >= ? AND dry_run = ? AND status IN ? AND op_id IN ?",
		until, since, false, []string{RunSucceeded, RunFailed}, crashStopOps).
		Order("started_at desc").Limit(50).Find(&runs).Error
	if err == nil {
		for _, run := range runs {
			if crashResourceTargets(run.Resource, d) {
				return true
			}
		}
	}
	return false
}

// crashResourceTargets reports whether an audit/operation resource string
// ("web", "Container:web", "container:3f4a9c1b2d3e", "Stack:app") names this
// container or the compose project it belongs to.
func crashResourceTargets(resource string, d *crashDeath) bool {
	res := strings.TrimSpace(resource)
	lower := strings.ToLower(res)
	switch {
	case strings.HasPrefix(lower, "stack:"):
		return crashStackTargets(strings.TrimSpace(res[len("stack:"):]), d)
	case strings.HasPrefix(lower, "container:"):
		res = strings.TrimSpace(res[len("container:"):])
	}
	if res == "" {
		return false
	}
	if res == d.Name || res == d.ID {
		return true
	}
	return len(res) >= 6 && len(res) <= len(d.ID) && crashIsLowerHex(res) && strings.HasPrefix(d.ID, res)
}

// crashStackTargets matches a stack reference (name, or the numeric id the
// operations API also accepts) against the container's compose project.
func crashStackTargets(ref string, d *crashDeath) bool {
	project := d.Attrs["com.docker.compose.project"]
	if project == "" || ref == "" {
		return false
	}
	if strings.EqualFold(ref, project) {
		return true
	}
	if id, ok := parseUintParam(ref); ok {
		var stack db.Stack
		if err := db.GormDB.Select("name").Where("id = ?", id).Take(&stack).Error; err == nil {
			return strings.EqualFold(stack.Name, project)
		}
	}
	return false
}

func crashIsLowerHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return s != ""
}
