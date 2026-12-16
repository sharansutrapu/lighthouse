package main

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"lighthouse/db"
	"lighthouse/eventbus"

	"github.com/moby/moby/api/types/container"
)

const (
	maxQueuedDetections  = 10000
	maxTrackedContainers = 4096
	execSeenTTL          = time.Minute
	healthcheckCacheTTL  = 5 * time.Minute
	deferSlack           = time.Second
)

type hcCacheEntry struct {
	command string // the command line Docker reports for the container's healthcheck probe
	fetched time.Time
}

type queuedCandidate struct {
	due time.Time
	c   detectionCandidate
}

// detector turns Docker events into detection candidates and publishes them.
// Everything it depends on is injected, so the rules can be driven by fake
// events, a fake clock, a fake audit log and a fake daemon.
type detector struct {
	now            func() time.Time
	audit          AuditSource
	inspect        func(ctx context.Context, id string) (container.InspectResponse, error)
	allowlist      func() []string
	managedProject func(project, workdir string) bool
	publish        func(c detectionCandidate, attributed bool, by *AuditEntry)

	mu       sync.Mutex
	windows  map[string]*restartWindow
	execSeen map[string]time.Time
	hc       map[string]hcCacheEntry
	names    map[string]*idNames
	queue    []queuedCandidate
}

// idNames are the names one container ID was seen under.
type idNames struct {
	names map[string]bool
	seen  time.Time
}

const maxNamesPerID = 4

func newDetector() *detector {
	return &detector{
		now:            time.Now,
		audit:          dbAuditSource{},
		allowlist:      func() []string { return parseRegistryAllowlist(GetFeatureSetting(registryAllowlistKey, "")) },
		managedProject: lighthouseManagedProject,
		publish:        publishDetection,
		windows:        map[string]*restartWindow{},
		execSeen:       map[string]time.Time{},
		hc:             map[string]hcCacheEntry{},
		names:          map[string]*idNames{},
	}
}

// remember records which name a container ID carried when an event about it
// was seen (and, for a rename, the old one). A recreate through LightHouse
// stops and removes the old container and creates a new one of the same name,
// but its audit entry names the old ID: this is how that entry is tied to the
// new container.
func (d *detector) remember(ev eventbus.Event) {
	if ev.ActorID == "" || ev.Name == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.names == nil {
		d.names = map[string]*idNames{}
	}
	if len(d.names) >= maxTrackedContainers {
		for id, n := range d.names {
			if ev.Time.Sub(n.seen) > time.Hour {
				delete(d.names, id)
			}
		}
		if len(d.names) >= maxTrackedContainers {
			d.names = map[string]*idNames{}
		}
	}
	entry := d.names[ev.ActorID]
	if entry == nil {
		entry = &idNames{names: map[string]bool{}}
		d.names[ev.ActorID] = entry
	}
	entry.seen = ev.Time
	for _, n := range []string{ev.Name, strings.TrimPrefix(ev.Attributes["oldName"], "/")} {
		if n != "" && len(entry.names) < maxNamesPerID {
			entry.names[n] = true
		}
	}
}

// namesForID returns the names remembered for container IDs that start with prefix.
func (d *detector) namesForID(prefix string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for id, entry := range d.names {
		if strings.HasPrefix(id, prefix) {
			for n := range entry.names {
				out = append(out, n)
			}
		}
	}
	return out
}

// lighthouseManagedProject reports whether a compose project is one LightHouse
// deploys: a Stack Studio stack (the compose project is named after it) or a
// GitOps checkout under LightHouse's workspace.
func lighthouseManagedProject(project, workdir string) bool {
	if strings.Contains(filepath.ToSlash(workdir), "/lighthouse-gitops/") {
		return true
	}
	if project == "" {
		return false
	}
	var n int64
	db.GormDB.Model(&db.Stack{}).Where("name = ?", project).Count(&n)
	return n > 0
}

// isScannerContainer recognises the short-lived vulnerability-scanner
// containers LightHouse starts itself (trivy with the Docker socket mounted):
// the scanner image, and, when the container can be inspected, the exact shape
// of its invocation. They are not reported.
func isScannerContainer(image string, insp *container.InspectResponse) bool {
	if !isScannerImage(image) {
		return false
	}
	if insp == nil || insp.Config == nil || insp.HostConfig == nil {
		return true
	}
	return len(insp.Config.Cmd) > 0 && insp.Config.Cmd[0] == "image" && insp.HostConfig.AutoRemove
}

// Handle evaluates one event and returns the candidates it produces, without
// publishing them.
func (d *detector) Handle(ctx context.Context, ev eventbus.Event) []detectionCandidate {
	if ev.NodeID != "" {
		return nil
	}
	if ev.Time.IsZero() {
		ev.Time = d.now()
	}
	switch ev.Scope {
	case "image":
		if ev.Action == "pull" {
			return d.onImagePull(ev)
		}
	case "container":
		d.remember(ev)
		var out []detectionCandidate
		switch {
		case ev.Action == "create":
			out = d.onCreate(ctx, ev)
		case ev.Action == "start" || ev.Action == "die":
			out = d.onRestart(ev)
		case strings.HasPrefix(ev.Action, "exec_"):
			out = d.onExec(ctx, ev)
		}
		return append(out, d.onAlter(ev)...)
	}
	return nil
}

// Process handles an event and publishes or queues what it finds.
func (d *detector) Process(ctx context.Context, ev eventbus.Event) {
	for _, c := range d.Handle(ctx, ev) {
		d.dispatch(c)
	}
}

// dispatch publishes a candidate now, or holds it until its audit window has
// closed: until LightHouse's clock has passed the event time plus the window,
// every audit entry that could account for it has been written.
func (d *detector) dispatch(c detectionCandidate) {
	if c.Corr == corrNone || c.Window <= 0 {
		d.publish(c, false, nil)
		return
	}
	at := c.At
	if at.IsZero() {
		at = d.now()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.queue) >= maxQueuedDetections {
		d.queue = d.queue[1:]
	}
	d.queue = append(d.queue, queuedCandidate{due: at.Add(c.Window + deferSlack), c: c})
}

// Tick publishes the queued candidates whose audit window has closed.
func (d *detector) Tick(now time.Time) {
	d.mu.Lock()
	var due []detectionCandidate
	keep := d.queue[:0]
	for _, q := range d.queue {
		if q.due.After(now) {
			keep = append(keep, q)
		} else {
			due = append(due, q.c)
		}
	}
	d.queue = keep
	d.mu.Unlock()

	sort.SliceStable(due, func(i, j int) bool { return due[i].At.Before(due[j].At) })
	for _, c := range due {
		resolving := c
		resolving.aliases = d.namesForID
		if emit, attributed, by := resolveCandidate(resolving, d.audit); emit {
			d.publish(c, attributed, by)
		}
	}
}

func (d *detector) pending() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.queue)
}

func copyEvidence(in map[string]string, extra map[string]string) map[string]string {
	out := make(map[string]string, len(in)+len(extra))
	for k, v := range in {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// riskyCreateRules maps the detections that reuse a posture rule: the question
// "is this configuration dangerous?" has one answer in both places.
var riskyCreateRules = []struct{ detection, posture string }{
	{"DR-001", "PH-001"},
	{"DR-002", "PH-002"},
	{"DR-007", "PH-007"},
	{"DR-008", "PH-003"},
}

func (d *detector) onCreate(ctx context.Context, ev eventbus.Event) []detectionCandidate {
	name, image := ev.Name, ev.Image
	var facts *ContainerFacts
	var insp *container.InspectResponse
	if d.inspect != nil && ev.ActorID != "" {
		if r, err := d.inspect(ctx, ev.ActorID); err == nil {
			insp = &r
			f := buildContainerFacts(r, ev.Time)
			facts = &f
			if f.Name != "" {
				name = f.Name
			}
			if f.Image != "" {
				image = f.Image
			}
		}
	}
	if name == "" || isScannerContainer(image, insp) {
		return nil
	}
	project := ev.Attributes[composeProjectLabel]
	mk := func(ruleID, summary string, evidence map[string]string) detectionCandidate {
		return detectionCandidate{
			Rule: detectionRuleByID(ruleID), SubjectKind: postureKindContainer, Subject: name, Image: image,
			Summary: summary, Evidence: copyEvidence(evidence, map[string]string{"image": image}), At: ev.Time,
			Corr: corrCreate, ContainerID: ev.ActorID, Project: project, Window: createCorrelationWindow,
		}
	}

	var out []detectionCandidate
	if facts != nil {
		rf := RuleFacts{Container: facts, Now: ev.Time}
		for _, m := range riskyCreateRules {
			if hit := postureRuleByID(m.posture).Check(rf); hit != nil {
				out = append(out, mk(m.detection, hit.Detail, hit.Evidence))
			}
		}
	}

	if allow := d.allowlist(); len(allow) > 0 {
		if host := registryHost(image); host != "" && !registryAllowed(host, allow) {
			out = append(out, mk("DR-005", fmt.Sprintf("Container %s was created from %s, which is not on the registry allow-list.", name, image),
				map[string]string{"registry": host}))
		}
	}

	if facts != nil {
		current := publicPortKeys(facts)
		if prior, known := loadPortBaseline(name); known {
			if added := portsAdded(current, prior); len(added) > 0 {
				out = append(out, mk("DR-006", fmt.Sprintf("%s now publishes on all interfaces: %s.", name, strings.Join(added, ", ")),
					map[string]string{"new_ports": strings.Join(added, ", ")}))
			}
		}
		savePortBaseline(name, current)
	}

	if !hasManagedLabel(ev.Attributes) && !d.managedProject(project, ev.Attributes["com.docker.compose.project.working_dir"]) {
		c := mk("DR-003", fmt.Sprintf("Container %s was created from %s without LightHouse.", name, image), nil)
		c.OnlyUnattributed = true
		out = append(out, c)
	}
	return out
}

func (d *detector) onExec(ctx context.Context, ev eventbus.Event) []detectionCandidate {
	info, ok := parseExecAction(ev.Action)
	if !ok || ev.Name == "" {
		return nil
	}
	key := ev.ActorID + "|" + ev.Attributes["execID"]
	if ev.Attributes["execID"] == "" {
		key = ev.ActorID + "|" + info.Command
	}
	if !d.firstSight(key, ev.Time) || d.isHealthcheckExec(ctx, ev.ActorID, info.Command) {
		return nil
	}
	bin, args := execBinary(info.Command)
	return []detectionCandidate{{
		Rule: detectionRuleByID("DR-004"), SubjectKind: postureKindContainer, Subject: ev.Name, Image: ev.Image,
		Summary:  fmt.Sprintf("A command (%s) was run inside %s without going through LightHouse.", bin, ev.Name),
		Evidence: map[string]string{"program": bin, "arguments": fmt.Sprint(args), "image": ev.Image},
		At:       ev.Time, Corr: corrExec, ContainerID: ev.ActorID, Window: execCorrelationWindow, OnlyUnattributed: true,
	}}
}

// firstSight reports whether an exec has not been seen yet: Docker emits both
// exec_create and exec_start for one exec.
func (d *detector) firstSight(key string, at time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.execSeen) > maxTrackedContainers {
		for k, t := range d.execSeen {
			if at.Sub(t) > execSeenTTL {
				delete(d.execSeen, k)
			}
		}
		if len(d.execSeen) > maxTrackedContainers {
			d.execSeen = map[string]time.Time{}
		}
	}
	if seen, ok := d.execSeen[key]; ok && at.Sub(seen) <= execSeenTTL {
		return false
	}
	d.execSeen[key] = at
	return true
}

// isHealthcheckExec reports whether command is the container's own healthcheck
// probe. The daemon runs probes as execs and emits exec events for them, so
// without this every healthy container would look like it is being entered.
func (d *detector) isHealthcheckExec(ctx context.Context, id, command string) bool {
	d.mu.Lock()
	entry, ok := d.hc[id]
	d.mu.Unlock()
	if !ok || d.now().Sub(entry.fetched) > healthcheckCacheTTL {
		entry = hcCacheEntry{fetched: d.now()}
		if d.inspect != nil {
			if r, err := d.inspect(ctx, id); err == nil && r.Config != nil && r.Config.Healthcheck != nil {
				entry.command = healthcheckExecCommand(r.Config.Healthcheck.Test, r.Config.Shell)
			}
		}
		d.mu.Lock()
		if len(d.hc) >= maxTrackedContainers {
			d.hc = map[string]hcCacheEntry{}
		}
		d.hc[id] = entry
		d.mu.Unlock()
	}
	return entry.command != "" && strings.TrimSpace(command) == entry.command
}

var lighthouseAlterActions = map[string]bool{"stop": true, "kill": true, "update": true, "rename": true, "destroy": true}

func (d *detector) onAlter(ev eventbus.Event) []detectionCandidate {
	if !lighthouseAlterActions[ev.Action] || !isLightHouseSelfContainer(ev.Name, ev.Image) {
		return nil
	}
	return []detectionCandidate{{
		Rule: detectionRuleByID("DR-009"), SubjectKind: postureKindContainer, Subject: ev.Name, Image: ev.Image,
		Summary:  fmt.Sprintf("The LightHouse container %s received %q.", ev.Name, ev.Action),
		Evidence: map[string]string{"event": ev.Action},
		At:       ev.Time, Corr: corrAlter, ContainerID: ev.ActorID, Window: alterCorrelationWindow,
	}}
}

func (d *detector) onRestart(ev eventbus.Event) []detectionCandidate {
	if ev.Name == "" {
		return nil
	}
	d.mu.Lock()
	w := d.windows[ev.Name]
	if w == nil {
		if len(d.windows) >= maxTrackedContainers {
			d.windows = map[string]*restartWindow{}
		}
		w = &restartWindow{}
		d.windows[ev.Name] = w
	}
	starts, dies, storm := w.add(ev.Action, ev.Time)
	d.mu.Unlock()
	if !storm {
		return nil
	}
	return []detectionCandidate{{
		Rule: detectionRuleByID("DR-010"), SubjectKind: postureKindContainer, Subject: ev.Name, Image: ev.Image,
		Summary:  fmt.Sprintf("%s started %d and died %d times within five minutes.", ev.Name, starts, dies),
		Evidence: map[string]string{"starts": fmt.Sprint(starts), "dies": fmt.Sprint(dies), "window": "5m"},
		At:       ev.Time,
	}}
}

func (d *detector) onImagePull(ev eventbus.Event) []detectionCandidate {
	allow := d.allowlist()
	ref := ev.Attributes["name"]
	if ref == "" {
		ref = ev.ActorID
	}
	if len(allow) == 0 || ref == "" || isScannerImage(ref) {
		return nil
	}
	host := registryHost(ref)
	if host == "" || registryAllowed(host, allow) {
		return nil
	}
	return []detectionCandidate{{
		Rule: detectionRuleByID("DR-005"), SubjectKind: postureKindImage, Subject: ref, Image: ref,
		Summary:  fmt.Sprintf("Image %s was pulled from %s, which is not on the registry allow-list.", ref, host),
		Evidence: map[string]string{"registry": host},
		At:       ev.Time, Corr: corrPull, Window: pullCorrelationWindow,
	}}
}

// publicPortKeys lists the container ports a container publishes on all
// interfaces, as "port/proto". The host port is left out on purpose: a
// recreated container with a dynamic host port still exposes the same service.
func publicPortKeys(f *ContainerFacts) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range f.Ports {
		if p.AllInterfaces && !seen[p.Port] {
			seen[p.Port] = true
			out = append(out, p.Port)
		}
	}
	sort.Strings(out)
	return out
}

func portsAdded(current, prior []string) []string {
	known := make(map[string]bool, len(prior))
	for _, p := range prior {
		known[p] = true
	}
	var added []string
	for _, p := range current {
		if !known[p] {
			added = append(added, p)
		}
	}
	return added
}
