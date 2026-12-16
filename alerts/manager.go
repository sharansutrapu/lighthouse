// Package alerts implements LightHouse's alerting engine: it evaluates alert
// rules against Docker events, log lines and resource metrics, applies per-rule
// cooldowns and burst grouping to avoid notification floods, suppresses alerts
// during maintenance windows and silences, files them into incidents, and
// dispatches what is left to the configured channels (email, Slack, Microsoft
// Teams, Google Chat, generic webhooks, ntfy, Telegram, Discord, Pushover) with
// a delivery record per destination. It subscribes to the Docker daemon event
// stream, lazily spawns per-container log tailers, and on a hub also watches
// the containers and nodes that spokes report.
package alerts

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"
)

// ─── AlertManager ────────────────────────────────────────────────────────────

// AlertManager is the central background service. It owns:
//   - an in-memory rules cache (rulesMu / rules)
//   - a rate-limit map to enforce per-rule cooldowns (ltMu / lastTriggered)
//   - a registry of live log-tailer goroutines keyed by container ID (tailsMu / activeTails)
//   - the record of what fired, so recoveries only follow real alerts (state.go)
//   - a root context whose cancellation propagates to every child goroutine
type AlertManager struct {
	cli *client.Client

	// rulesMu guards the rules map. Use RLock for reads, Lock for writes.
	rulesMu sync.RWMutex
	rules   map[int64]*AlertRule

	// ltMu guards the lastTriggered map. A plain Mutex is used because every
	// access is a short critical section (read-then-write).
	ltMu          sync.Mutex
	lastTriggered map[string]time.Time

	// startedAtMu guards the startedAt map
	startedAtMu sync.Mutex
	startedAt   map[string]time.Time

	// scanThrottleMu guards the activeScans map
	scanThrottleMu sync.Mutex
	activeScans    map[string]time.Time

	// tailsMu guards the activeTails map.
	tailsMu     sync.Mutex
	activeTails map[string]context.CancelFunc // containerID → cancel

	// debounceMu guards groupedDebounce
	debounceMu      sync.Mutex
	groupedDebounce map[string]*ContainerDebounceGroup
	deliveryWG      sync.WaitGroup
	stopped         bool

	// firedMu guards fired: what fired per target, awaiting a recovery.
	firedMu    sync.Mutex
	fired      map[string]map[firedKey]*firedState
	firedCount int

	// killMu guards recentKill: kill/stop requests, to tell a deliberate stop
	// from a crash.
	killMu     sync.Mutex
	recentKill map[string]time.Time

	// labelsMu guards labels: container labels seen on events, for silences.
	labelsMu sync.Mutex
	labels   map[string]labelEntry

	// incidentMu serialises incident bookkeeping.
	incidentMu sync.Mutex

	// remoteMu guards the previous inventory seen from spokes.
	remoteMu    sync.Mutex
	remoteSeen  map[string]remoteSeen
	remoteNodes map[string]bool

	// nodeMu guards nodeOffline: spokes already reported offline.
	nodeMu      sync.Mutex
	nodeOffline map[string]bool

	// lastPrune is when the retention of the alert tables last ran; only the
	// housekeeping loop touches it.
	lastPrune time.Time

	ctx    context.Context
	cancel context.CancelFunc
}

// TriggeredRule stores details about an alert that fired during a debounce window.
type TriggeredRule struct {
	Rule      *AlertRule
	AlertType string
	Details   string
	Count     int
	Meta      alertMeta
}

// alertMeta carries what an alert knows beyond its text.
type alertMeta struct {
	// NodeID is the spoke the alert is about; empty for this node.
	NodeID string
	// ExitCode is the exit code of a container exit.
	ExitCode *int
	// Cause says why the alert can end later (see state.go); empty when it has
	// no natural end, as for a matched log line.
	Cause string
}

// ContainerDebounceGroup tracks all alerts triggered for a specific target in a short window.
type ContainerDebounceGroup struct {
	Triggers map[int64]*TriggeredRule
	// Recoveries are kept apart from Triggers so a recovery in the same window
	// never merges into the alert it ends.
	Recoveries map[firedKey]*TriggeredRule
	Timer      *time.Timer
	Container  string
	NodeID     string
}

// Global is the singleton alert manager for the platform.
var Global *AlertManager

// panicHook is told about every recovered panic; tests use it.
var panicHook func(name string, recovered interface{})

// NewAlertManager creates a ready-to-run AlertManager.
// Call Start() to begin background processing.
func NewAlertManager(cli *client.Client) *AlertManager {
	ctx, cancel := context.WithCancel(context.Background())
	Global = &AlertManager{
		cli:             cli,
		rules:           make(map[int64]*AlertRule),
		lastTriggered:   make(map[string]time.Time),
		startedAt:       make(map[string]time.Time),
		activeScans:     make(map[string]time.Time),
		activeTails:     make(map[string]context.CancelFunc),
		groupedDebounce: make(map[string]*ContainerDebounceGroup),
		ctx:             ctx,
		cancel:          cancel,
	}
	return Global
}

// context returns the manager's root context; a manager built without one
// (a bare struct in a test) gets a background context.
func (am *AlertManager) context() context.Context {
	if am.ctx != nil {
		return am.ctx
	}
	return context.Background()
}

// safely runs fn and recovers from a panic, so one bad event, line or delivery
// can never take the process down. It reports whether fn returned normally.
func (am *AlertManager) safely(name string, fn func()) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[Alerts] panic in %s recovered: %v\n%s", name, r, debug.Stack())
			if panicHook != nil {
				panicHook(name, r)
			}
			ok = false
		}
	}()
	fn()
	return true
}

// superviseBackoff is how long a crashed background loop waits before restarting.
var superviseBackoff = 5 * time.Second

// supervise runs a background loop on its own goroutine and restarts it after a
// panic until the manager is stopped.
func (am *AlertManager) supervise(name string, fn func()) {
	go func() {
		for {
			if am.safely(name, fn) {
				return
			}
			select {
			case <-am.context().Done():
				return
			case <-time.After(superviseBackoff):
			}
		}
	}()
}

// Start loads rules from the database and spins up the background loops.
// It is safe to call Start only once.
func (am *AlertManager) Start() {
	am.ReloadRules()
	db.OnAuditLogged = func(action, resource, status, details string) {
		am.TriggerSystemAlert("audit", fmt.Sprintf("Action: %s\nResource: %s\nStatus: %s\n%s", action, resource, status, details))
	}
	if am.cli != nil {
		am.supervise("docker-events", am.listenToDockerEvents)
		am.supervise("log-tailers", am.syncLogTailersLoop)
	}
	am.supervise("metrics", am.checkMetricsLoop)
	am.supervise("housekeeping", am.housekeepingLoop)
}

// Stop shuts down all background goroutines cleanly. The root context is
// cancelled, which cascades to every log-tailer and the event listener.
func (am *AlertManager) Stop() {
	if am.cancel != nil {
		am.cancel()
	}
	am.debounceMu.Lock()
	am.stopped = true
	for containerName, group := range am.groupedDebounce {
		if group.Timer != nil {
			group.Timer.Stop()
		}
		delete(am.groupedDebounce, containerName)
	}
	am.debounceMu.Unlock()
	// Also explicitly cancel any tailers that may have been started after the
	// root context was created (belt-and-suspenders).
	am.tailsMu.Lock()
	for _, cancel := range am.activeTails {
		cancel()
	}
	am.tailsMu.Unlock()
	am.deliveryWG.Wait()
}

// ReloadRules refreshes the in-memory rules cache from SQLite.
// It is safe to call concurrently and must be called after every CRUD
// operation on alert_rules so the engine stays in sync without a restart.
func (am *AlertManager) ReloadRules() {
	var dbRules []db.AlertRule
	if err := db.GormDB.Where("enabled = ?", true).Find(&dbRules).Error; err != nil {
		log.Printf("[Alerts] ReloadRules: query failed: %v", err)
		return
	}

	newRules := make(map[int64]*AlertRule)
	for _, dbR := range dbRules {
		r := &AlertRule{
			ID:                     int64(dbR.ID),
			Name:                   dbR.Name,
			ContainerPattern:       dbR.ContainerPattern,
			EventTypes:             dbR.EventTypes,
			LogPattern:             dbR.LogPattern,
			Enabled:                dbR.Enabled,
			CooldownSeconds:        dbR.CooldownSeconds,
			EnableSlack:            dbR.EnableSlack,
			EnableMSTeams:          dbR.EnableMSTeams,
			EnableGChat:            dbR.EnableGChat,
			EnableGenericWebhook:   dbR.EnableGenericWebhook,
			EnableEmail:            dbR.EnableEmail,
			EnableNtfy:             dbR.EnableNtfy,
			EnableTelegram:         dbR.EnableTelegram,
			EnableDiscord:          dbR.EnableDiscord,
			EnablePushover:         dbR.EnablePushover,
			EmailAddress:           dbR.EmailAddress,
			MetricCPUThreshold:     dbR.MetricCpuThreshold,
			MetricMemThreshold:     dbR.MetricMemThreshold,
			MetricMemUnit:          dbR.MetricMemUnit,
			MetricStorageThreshold: dbR.MetricStorageThreshold,
			ExitCodeFilter:         dbR.ExitCodeFilter,
		}
		// Compile regex patterns once at load time so hot-paths
		// (per-event, per-log-line) don't recompile them repeatedly.
		if re, err := regexp.Compile(dbR.ContainerPattern); err == nil {
			r.compiledContainerRe = re
		} else {
			log.Printf("[Alerts] Rule %q has invalid ContainerPattern %q: %v — skipping", dbR.Name, dbR.ContainerPattern, err)
			continue
		}
		if dbR.LogPattern != "" {
			if re, err := regexp.Compile(dbR.LogPattern); err == nil {
				r.compiledLogRe = re
			} else {
				log.Printf("[Alerts] Rule %q has invalid LogPattern %q: %v — log matching disabled", dbR.Name, dbR.LogPattern, err)
			}
		}
		newRules[r.ID] = r
	}

	am.rulesMu.Lock()
	am.rules = newRules
	am.rulesMu.Unlock()

	log.Printf("[Alerts] Rules reloaded — %d active rule(s)", len(newRules))

	// Adjust log tailers to reflect the new rule set immediately.
	go am.safely("sync-log-tailers", am.syncLogTailers)
}

// snapshotRules returns the active rules without holding the lock, so callers
// can trigger alerts (which take other locks) while iterating.
func (am *AlertManager) snapshotRules() []*AlertRule {
	am.rulesMu.RLock()
	defer am.rulesMu.RUnlock()
	rules := make([]*AlertRule, 0, len(am.rules))
	for _, r := range am.rules {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	return rules
}

func (am *AlertManager) rulesByID() map[int64]*AlertRule {
	return rulesIndex(am.snapshotRules())
}

func rulesIndex(rules []*AlertRule) map[int64]*AlertRule {
	byID := make(map[int64]*AlertRule, len(rules))
	for _, r := range rules {
		byID[r.ID] = r
	}
	return byID
}

// ─── Docker Event Listener ────────────────────────────────────────────────────

// listenToDockerEvents connects to the Docker daemon event stream and processes
// container lifecycle events (die, oom, health_status) against the rule cache.
// If the stream drops it automatically reconnects after a short backoff.
func (am *AlertManager) listenToDockerEvents() {
	if am.cli == nil {
		return
	}
	for {
		select {
		case <-am.ctx.Done():
			return
		default:
		}

		am.runEventLoop()

		// Back off before reconnecting, unless we are shutting down.
		select {
		case <-am.ctx.Done():
			return
		case <-time.After(5 * time.Second):
			log.Printf("[Alerts] Reconnecting to Docker event stream…")
		}
	}
}

// runEventLoop is the inner event-processing loop. It returns when the stream
// closes or when the manager's root context is cancelled.
func (am *AlertManager) runEventLoop() {
	if am.cli == nil {
		return
	}
	evCtx, evCancel := context.WithCancel(am.ctx)
	defer evCancel()

	eventRes := am.cli.Events(evCtx, client.EventsListOptions{})
	messages, errs := eventRes.Messages, eventRes.Err

	for {
		select {
		case msg, ok := <-messages:
			if !ok {
				return
			}
			// We only care about container-level events.
			if msg.Type != events.ContainerEventType {
				continue
			}
			am.safely("container-event", func() { am.processContainerEvent(msg) })

		case err, ok := <-errs:
			if !ok {
				return
			}
			if err != nil && err != context.Canceled {
				log.Printf("[Alerts] Docker event stream error: %v", err)
			}
			return

		case <-am.ctx.Done():
			return
		}
	}
}

// TriggerSystemAlert manually triggers a system-level alert.
// It iterates through all active rules, and if the rule's EventTypes contains
// the specified eventType, it dispatches an alert with the provided details.
func (am *AlertManager) TriggerSystemAlert(eventType string, details string) {
	if am == nil {
		return
	}
	am.rulesMu.RLock()
	defer am.rulesMu.RUnlock()

	for _, rule := range am.rules {
		if rule.EventTypes == "" {
			continue
		}
		// A system alert is not tied to a specific container, so we bypass ContainerPattern
		// and just check if the rule is listening for this event type.
		for _, ev := range splitTrim(rule.EventTypes, ",") {
			if ev == eventType {
				am.triggerAlert(rule, "System", "system", details)
				break
			}
		}
	}
}

// TriggerContainerEvent manually triggers an event tied to a specific container.
// This is used by external subsystems (e.g. vulnerability scans) to emit alerts
// that correctly evaluate against the rule's ContainerPattern.
func (am *AlertManager) TriggerContainerEvent(eventType string, containerName string, details string) {
	if am == nil {
		return
	}
	am.rulesMu.RLock()
	defer am.rulesMu.RUnlock()

	for _, rule := range am.rules {
		if rule.EventTypes == "" {
			continue
		}

		if !rule.matchesContainer(containerName) {
			continue
		}

		for _, ev := range splitTrim(rule.EventTypes, ",") {
			if ev == eventType {
				am.triggerAlert(rule, containerName, "event", details)
				break
			}
		}
	}
}

// containerEvent is a container lifecycle event, from the local Docker daemon
// or inferred from a spoke's inventory.
type containerEvent struct {
	Name   string
	Action string
	Attrs  map[string]string
	NodeID string // empty for this node
}

// processContainerEvent handles one Docker event from the local daemon.
func (am *AlertManager) processContainerEvent(msg events.Message) { //nolint:gocritic
	containerName := strings.TrimPrefix(msg.Actor.Attributes["name"], "/")
	if containerName == "" && msg.Actor.ID != "" {
		containerName = msg.Actor.ID
		if len(containerName) > 12 {
			containerName = containerName[:12]
		}
	}
	action := string(msg.Action)

	// When a container starts, re-sync log tailers so we begin scanning the
	// new container's log stream immediately.
	if action == "start" {
		go am.safely("sync-log-tailers", am.syncLogTailers)

		am.startedAtMu.Lock()
		if am.startedAt == nil {
			am.startedAt = make(map[string]time.Time)
		}
		am.startedAt[containerName] = time.Now()
		am.startedAtMu.Unlock()

		go am.safely("auto-scan", func() { am.autoScan(msg, containerName) })
	}

	am.noteLabels(containerName, msg.Actor.Attributes)
	am.dispatchContainerEvent(containerEvent{Name: containerName, Action: action, Attrs: msg.Actor.Attributes})
}

// autoScan scans the image of a started container when auto-scan is enabled.
func (am *AlertManager) autoScan(msg events.Message, containerName string) {
	var settings db.Setting
	if err := db.GormDB.First(&settings).Error; err != nil || !settings.AutoScanEnabled {
		return
	}
	img, ok := msg.Actor.Attributes["image"]
	if !ok || img == "" {
		return
	}
	am.scanThrottleMu.Lock()
	if am.activeScans == nil {
		am.activeScans = make(map[string]time.Time)
	}
	lastScan, scanned := am.activeScans[img]
	if scanned && time.Since(lastScan) < 30*time.Minute {
		am.scanThrottleMu.Unlock()
		return // skip, scanned recently
	}
	am.activeScans[img] = time.Now()
	am.scanThrottleMu.Unlock()

	log.Printf("[Alerts] Auto-scanning image %s for started container %s", img, containerName)
	// The scanner has built-in deduplication for recent scans (1h cache),
	// but we'll fire it off here.
	_, _ = scanner.ExecuteAndSaveScan(context.Background(), am.cli, img)
}

// eventMatches reports whether a rule's event token matches a Docker action;
// "health_status" matches every health change and the "unhealthy"/"healthy"
// shorthands match one.
func eventMatches(token, action string) bool {
	return token == action ||
		(token == "health_status" && strings.HasPrefix(action, "health_status")) ||
		(token == "unhealthy" && action == "health_status: unhealthy") ||
		(token == "healthy" && action == "health_status: healthy") ||
		(strings.HasPrefix(token, "health_status") && action == token)
}

// exitFilterAllows applies a rule's exit-code filter to a "die" event. With
// "nonzero", clean exits and exits that follow a requested stop or kill are not
// crashes and do not alert.
func (am *AlertManager) exitFilterAllows(rule *AlertRule, target string, exitCode *int) bool {
	if rule.ExitCodeFilter != db.ExitCodeNonzero {
		return true
	}
	if exitCode != nil && *exitCode == 0 {
		return false
	}
	return !am.recentlyKilled(target)
}

// dispatchContainerEvent evaluates one container event against every rule: it
// recovers what had fired when the container is back, then raises the alerts
// the event itself calls for.
func (am *AlertManager) dispatchContainerEvent(ev containerEvent) {
	target := groupKey(ev.NodeID, ev.Name)
	rules := am.snapshotRules()
	action := ev.Action
	exitCode := parseExitCode(ev.Attrs)

	if action == "kill" && ev.Attrs["signal"] != "0" {
		am.noteKill(target)
	}

	switch action {
	case "start":
		am.recoverFired(rulesIndex(rules), target, ev.Name, ev.NodeID,
			"Container started successfully after a crash/downtime.", causeDown, causeUnhealthy)
	case "health_status: healthy":
		am.recoverFired(rulesIndex(rules), target, ev.Name, ev.NodeID, "Container is healthy again.", causeUnhealthy)
	}

	for _, rule := range rules {
		if rule.EventTypes == "" || !rule.matchesContainer(ev.Name) {
			continue
		}
		for _, token := range splitTrim(rule.EventTypes, ",") {
			if !eventMatches(token, action) {
				continue
			}
			if action == "die" && !am.exitFilterAllows(rule, target, exitCode) {
				break
			}

			details := "Docker event: " + action
			if exitCode != nil {
				details += fmt.Sprintf(" (exit code %d)", *exitCode)
			}
			meta := alertMeta{NodeID: ev.NodeID, ExitCode: exitCode}
			if isDownAction(action) {
				meta.Cause = causeDown
				if strings.Contains(action, "unhealthy") {
					meta.Cause = causeUnhealthy
				}
			}
			am.triggerAlertMeta(rule, ev.Name, "event", details, meta)
			break // one alert per rule per event, however many tokens match
		}
	}
}

// recoverFired raises a recovery for every rule that fired for target with one
// of the given causes. Whether it is actually sent is decided at delivery: only
// a fire that was notified is worth a recovery.
func (am *AlertManager) recoverFired(rules map[int64]*AlertRule, target, container, nodeID, details string, causes ...string) {
	for _, fk := range am.firedFor(target, causes...) {
		if rule := rules[fk.RuleID]; rule != nil {
			am.triggerAlertMeta(rule, container, "recovery", details, alertMeta{NodeID: nodeID, Cause: fk.Cause})
		}
	}
}

// ─── Lazy Log Tailer ─────────────────────────────────────────────────────────

// syncLogTailersLoop periodically calls syncLogTailers to handle containers
// that appeared after the initial startup and containers whose rules changed.
func (am *AlertManager) syncLogTailersLoop() {
	if am.cli == nil {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-am.ctx.Done():
			return
		case <-ticker.C:
			am.syncLogTailers()
		}
	}
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// syncLogTailers reconciles the set of active log-tailer goroutines with the
// current rule cache and the list of running containers.
//
// For each running container that matches at least one log-pattern rule, exactly
// one tailer goroutine is maintained. Tailers for containers that are no longer
// running or no longer matched by any rule are cancelled immediately.
func (am *AlertManager) syncLogTailers() {
	// Snapshot the rules so we don't hold rulesMu across slow Docker API calls.
	am.rulesMu.RLock()
	logRules := make([]*AlertRule, 0, len(am.rules))
	for _, r := range am.rules {
		if r.LogPattern != "" {
			logRules = append(logRules, r)
		}
	}
	am.rulesMu.RUnlock()

	if am.cli == nil {
		return
	}

	// Fetch running containers.
	listResult, err := am.cli.ContainerList(am.ctx, client.ContainerListOptions{})
	if err != nil {
		log.Printf("[Alerts] syncLogTailers: ContainerList error: %v", err)
		return
	}

	// Build a map of containers that need a tailer:
	// containerID → containerName.
	needTailer := make(map[string]string)
	for _, ctr := range listResult.Items {
		name := ""
		if len(ctr.Names) > 0 {
			name = strings.TrimPrefix(ctr.Names[0], "/")
		}
		for _, rule := range logRules {
			if !rule.matchesContainer(name) {
				continue
			}
			needTailer[ctr.ID] = name
			break
		}
	}

	am.tailsMu.Lock()
	defer am.tailsMu.Unlock()

	// Cancel tailers for containers that are no longer needed.
	for id, cancel := range am.activeTails {
		if _, needed := needTailer[id]; !needed {
			log.Printf("[Alerts] Stopping log tailer for container %s", shortID(id))
			cancel()
			delete(am.activeTails, id)
		}
	}

	// Start tailers for containers that don't have one yet.
	for id, name := range needTailer {
		if _, active := am.activeTails[id]; !active {
			tailCtx, tailCancel := context.WithCancel(am.ctx)
			am.activeTails[id] = tailCancel
			log.Printf("[Alerts] Starting log tailer for container %s (%s)", shortID(id), name)
			go am.safely("log-tailer "+name, func() { am.tailContainerLogs(tailCtx, id, name) })
		}
	}
}

// evaluateLogLine checks a single log line against every log-pattern rule that
// targets the given container.
func (am *AlertManager) evaluateLogLine(containerName, line string) {
	am.rulesMu.RLock()
	defer am.rulesMu.RUnlock()

	for _, rule := range am.rules {
		if rule.LogPattern == "" {
			continue
		}
		if !rule.matchesContainer(containerName) {
			continue
		}
		if !rule.matchesLog(line) {
			continue
		}

		// Truncate very long lines so the notification stays readable.
		am.triggerAlert(rule, containerName, "log", clipText(line, 500))
	}
}

// ─── Trigger & Cooldown ───────────────────────────────────────────────────────

var groupingWindow = 30 * time.Second

// SetGroupingWindow changes how long alerts for one target are collected into a
// single notification and returns the previous value. Tests of the components
// that raise alerts use it to see the result without a 30-second wait.
func SetGroupingWindow(d time.Duration) time.Duration {
	prev := groupingWindow
	groupingWindow = d
	return prev
}

// triggerAlert enqueues an alert into the target's 30-second grouping window.
func (am *AlertManager) triggerAlert(rule *AlertRule, containerName, alertType, details string) {
	am.triggerAlertMeta(rule, containerName, alertType, details, alertMeta{})
}

// triggerAlertMeta enqueues an alert into the target's grouping window. The
// per-rule cooldown is evaluated at the time the window fires (delivery), not
// at the time the alert triggers. This ensures:
//   - alerts arriving during the window are always counted (Count++), so a
//     burst of identical alerts is one alert with a count
//   - the cooldown clock starts only when the digest is actually sent
func (am *AlertManager) triggerAlertMeta(rule *AlertRule, containerName, alertType, details string, meta alertMeta) {
	details = RedactSecrets(details)

	am.debounceMu.Lock()
	defer am.debounceMu.Unlock()
	if am.stopped {
		return
	}
	if am.groupedDebounce == nil {
		am.groupedDebounce = make(map[string]*ContainerDebounceGroup)
	}

	key := groupKey(meta.NodeID, containerName)
	recovery := alertType == "recovery"
	if !recovery && meta.Cause != "" {
		am.noteFire(key, rule.ID, meta.Cause)
	}

	group, ok := am.groupedDebounce[key]
	if !ok {
		group = &ContainerDebounceGroup{
			Triggers:  make(map[int64]*TriggeredRule),
			Container: containerName,
			NodeID:    meta.NodeID,
		}
		am.groupedDebounce[key] = group

		// Grouping window. After it fires we evaluate cooldowns and deliver.
		group.Timer = time.AfterFunc(groupingWindow, func() {
			am.safely("grouping-window", func() { am.flushGroup(key) })
		})
	}

	var existing *TriggeredRule
	if recovery {
		if group.Recoveries == nil {
			group.Recoveries = make(map[firedKey]*TriggeredRule)
		}
		existing = group.Recoveries[firedKey{rule.ID, meta.Cause}]
	} else {
		existing = group.Triggers[rule.ID]
	}
	if existing != nil {
		existing.Count++
		// Keep most recent details so the digest shows the latest occurrence.
		existing.Details = details
		if meta.ExitCode != nil {
			existing.Meta.ExitCode = meta.ExitCode
		}
		return
	}
	tr := &TriggeredRule{Rule: rule, AlertType: alertType, Details: details, Count: 1, Meta: meta}
	if recovery {
		group.Recoveries[firedKey{rule.ID, meta.Cause}] = tr
	} else {
		group.Triggers[rule.ID] = tr
	}
}

// flushGroup ends a grouping window: it applies the cooldowns to the alerts
// that accumulated and delivers what remains.
func (am *AlertManager) flushGroup(key string) {
	am.debounceMu.Lock()
	g, exists := am.groupedDebounce[key]
	if !exists || am.stopped {
		am.debounceMu.Unlock()
		return
	}
	am.deliveryWG.Add(1)
	defer am.deliveryWG.Done()
	// Snapshot and clear the group before releasing the lock so new
	// triggers for the same target can immediately start a fresh window.
	fires := make([]TriggeredRule, 0, len(g.Triggers))
	for _, tr := range g.Triggers {
		fires = append(fires, *tr)
	}
	recoveries := make([]TriggeredRule, 0, len(g.Recoveries))
	for _, tr := range g.Recoveries {
		recoveries = append(recoveries, *tr)
	}
	container := g.Container
	delete(am.groupedDebounce, key)
	am.debounceMu.Unlock()

	sort.Slice(fires, func(i, j int) bool { return fires[i].Rule.ID < fires[j].Rule.ID })
	sort.Slice(recoveries, func(i, j int) bool { return recoveries[i].Rule.ID < recoveries[j].Rule.ID })

	// A maintenance window mutes the digest: deliverGroup records it as
	// suppressed and notifies nobody. Muted alerts do not start the rule
	// cooldowns, so the first real alert after the window is not held back.
	muted := maintenanceActive(container)

	// Now evaluate cooldowns at delivery time (not at trigger time).
	// This is the correct place to stamp lastTriggered — after grouping,
	// right before sending. Recoveries have no cooldown of their own: each one
	// follows a notified alert and happens once.
	var batch []TriggeredRule
	for _, tr := range fires {
		if muted || am.checkCooldown(tr.Rule.ID, key, tr.Rule.CooldownSeconds) {
			batch = append(batch, tr)
		}
	}
	batch = append(batch, recoveries...)
	if len(batch) > 0 {
		am.deliverGroup(container, batch)
	}
}

// checkCooldown returns true if the rule may fire right now (i.e., its cooldown
// window has elapsed) and atomically updates the last-triggered timestamp.
// This must be called at DELIVERY time, not trigger time, so the cooldown
// clock starts when the user actually receives the notification.
func (am *AlertManager) checkCooldown(ruleID int64, containerName string, cooldownSeconds int) bool {
	am.ltMu.Lock()
	defer am.ltMu.Unlock()
	if am.lastTriggered == nil {
		am.lastTriggered = make(map[string]time.Time)
	}

	key := fmt.Sprintf("%d-%s", ruleID, containerName)
	last, seen := am.lastTriggered[key]
	if seen && time.Since(last) < time.Duration(cooldownSeconds)*time.Second {
		return false
	}
	am.lastTriggered[key] = time.Now()
	return true
}

// ─── Background loops ────────────────────────────────────────────────────────

// checkMetricsLoop periodically evaluates the metric thresholds of the rules.
func (am *AlertManager) checkMetricsLoop() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-am.ctx.Done():
			return
		case <-ticker.C:
			am.safely("evaluate-metrics", am.evaluateMetrics)
		}
	}
}

// housekeepingLoop watches what spokes report (every few seconds) and, once a
// minute, prunes bookkeeping and resolves quiet incidents.
func (am *AlertManager) housekeepingLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	ticks := 0
	for {
		select {
		case <-am.ctx.Done():
			return
		case <-ticker.C:
			ticks++
			am.safely("remote-state", func() {
				am.observeRemote()
				am.checkNodes(time.Now())
			})
			if ticks%4 == 0 {
				am.safely("housekeeping", am.housekeep)
			}
		}
	}
}

func (am *AlertManager) housekeep() {
	now := time.Now()
	am.pruneState(now)
	am.sweepIncidents(now)
	if now.Sub(am.lastPrune) >= pruneInterval {
		am.lastPrune = now
		pruneAlertTables(now)
	}
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

// splitTrim splits s by sep and trims whitespace from each element.
func splitTrim(s, sep string) []string {
	parts := strings.Split(s, sep)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
