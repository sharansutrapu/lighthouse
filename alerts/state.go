package alerts

import (
	"context"
	"strings"
	"time"

	"github.com/moby/moby/client"
)

// Causes a recovery can be paired with. A rule "fires" for a target (a container
// on a node, or a node) when it raises an alert whose cause can end later; the
// engine remembers that so a recovery notification is sent only for rules that
// really fired, and only once.
const (
	causeDown      = "down"
	causeUnhealthy = "unhealthy"
	causeNode      = "node"
	causeMetric    = "metric:" // + cpu | mem | storage
)

const (
	maxFiredEntries = 10000
	firedTTL        = 24 * time.Hour
	maxLabelEntries = 512
	labelTTL        = 10 * time.Minute
)

type firedKey struct {
	RuleID int64
	Cause  string
}

type firedState struct {
	// Notified is true once the alert reached the delivery stage unsuppressed:
	// only then is a recovery worth sending.
	Notified bool
	At       time.Time
}

// groupKey names an alert target: the container name for the local node (the
// historic key), node/container for a remote one.
func groupKey(nodeID, container string) string {
	if nodeID == "" {
		return container
	}
	return nodeID + "/" + container
}

// noteFire remembers that rule fired for target because of cause.
func (am *AlertManager) noteFire(target string, ruleID int64, cause string) {
	am.firedMu.Lock()
	defer am.firedMu.Unlock()
	if am.fired == nil {
		am.fired = make(map[string]map[firedKey]*firedState)
	}
	k := firedKey{ruleID, cause}
	if st := am.fired[target][k]; st != nil {
		st.At = time.Now()
		return
	}
	if am.firedCount >= maxFiredEntries {
		return
	}
	if am.fired[target] == nil {
		am.fired[target] = make(map[firedKey]*firedState)
	}
	am.fired[target][k] = &firedState{At: time.Now()}
	am.firedCount++
}

// markNotified records that the fire reached delivery unsuppressed.
func (am *AlertManager) markNotified(target string, ruleID int64, cause string) {
	am.firedMu.Lock()
	defer am.firedMu.Unlock()
	if st := am.fired[target][firedKey{ruleID, cause}]; st != nil {
		st.Notified = true
	}
}

// firedFor lists what fired for target with one of the given causes.
func (am *AlertManager) firedFor(target string, causes ...string) []firedKey {
	am.firedMu.Lock()
	defer am.firedMu.Unlock()
	var out []firedKey
	for k := range am.fired[target] {
		for _, c := range causes {
			if k.Cause == c {
				out = append(out, k)
				break
			}
		}
	}
	return out
}

// hasFired reports whether rule currently has a fire recorded for target.
func (am *AlertManager) hasFired(target string, ruleID int64, cause string) bool {
	am.firedMu.Lock()
	defer am.firedMu.Unlock()
	return am.fired[target][firedKey{ruleID, cause}] != nil
}

// takeFired removes the fire and reports whether it existed and had notified.
func (am *AlertManager) takeFired(target string, ruleID int64, cause string) (notified bool) {
	am.firedMu.Lock()
	defer am.firedMu.Unlock()
	k := firedKey{ruleID, cause}
	st := am.fired[target][k]
	if st == nil {
		return false
	}
	delete(am.fired[target], k)
	if len(am.fired[target]) == 0 {
		delete(am.fired, target)
	}
	am.firedCount--
	return st.Notified
}

// noteKill remembers that a kill/stop was requested for target, so the exit
// that follows is recognised as deliberate.
func (am *AlertManager) noteKill(target string) {
	am.killMu.Lock()
	defer am.killMu.Unlock()
	if am.recentKill == nil {
		am.recentKill = make(map[string]time.Time)
	}
	am.recentKill[target] = time.Now()
}

// recentlyKilled reports whether a kill/stop was requested for target within
// DeliberateStopWindow.
func (am *AlertManager) recentlyKilled(target string) bool {
	am.killMu.Lock()
	defer am.killMu.Unlock()
	t, ok := am.recentKill[target]
	return ok && time.Since(t) <= DeliberateStopWindow
}

// reservedEventAttrs are Docker event attributes that are not container labels.
var reservedEventAttrs = map[string]bool{
	"name": true, "image": true, "exitCode": true, "signal": true, "execDuration": true, "container": true,
}

// noteLabels caches the labels carried by a Docker event.
func (am *AlertManager) noteLabels(target string, attrs map[string]string) {
	labels := make(map[string]string, len(attrs))
	for k, v := range attrs {
		if !reservedEventAttrs[k] {
			labels[k] = v
		}
	}
	am.storeLabels(target, labels)
}

func (am *AlertManager) storeLabels(target string, labels map[string]string) {
	am.labelsMu.Lock()
	defer am.labelsMu.Unlock()
	if am.labels == nil {
		am.labels = make(map[string]labelEntry)
	}
	if _, exists := am.labels[target]; !exists && len(am.labels) >= maxLabelEntries {
		for k, e := range am.labels {
			if time.Since(e.At) > labelTTL {
				delete(am.labels, k)
			}
		}
		if len(am.labels) >= maxLabelEntries {
			return
		}
	}
	am.labels[target] = labelEntry{Labels: labels, At: time.Now()}
}

type labelEntry struct {
	Labels map[string]string
	At     time.Time
}

// labelsFor returns a container's labels for silence matching: from the hub's
// inventory for a remote container, otherwise from recent events or an inspect.
func (am *AlertManager) labelsFor(ctx context.Context, nodeID, container string) map[string]string {
	if nodeID != "" {
		if RemoteInventory != nil {
			for _, rc := range RemoteInventory() {
				if rc.NodeID == nodeID && rc.Name == container {
					return rc.Labels
				}
			}
		}
		return nil
	}
	am.labelsMu.Lock()
	e, ok := am.labels[container]
	am.labelsMu.Unlock()
	if ok && time.Since(e.At) < labelTTL {
		return e.Labels
	}
	if am.cli == nil || container == "" {
		return nil
	}
	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	labels := map[string]string{}
	if insp, err := am.cli.ContainerInspect(callCtx, container, client.ContainerInspectOptions{}); err == nil && insp.Container.Config != nil {
		for k, v := range insp.Container.Config.Labels {
			labels[k] = v
		}
	}
	am.storeLabels(container, labels)
	return labels
}

// pruneState drops in-memory bookkeeping nothing will ask for again, so it
// cannot grow without bound on a long-running node.
func (am *AlertManager) pruneState(now time.Time) {
	am.firedMu.Lock()
	for target, entries := range am.fired {
		for k, st := range entries {
			if now.Sub(st.At) > firedTTL {
				delete(entries, k)
				am.firedCount--
			}
		}
		if len(entries) == 0 {
			delete(am.fired, target)
		}
	}
	am.firedMu.Unlock()

	am.killMu.Lock()
	for k, t := range am.recentKill {
		if now.Sub(t) > time.Minute {
			delete(am.recentKill, k)
		}
	}
	am.killMu.Unlock()

	am.labelsMu.Lock()
	for k, e := range am.labels {
		if now.Sub(e.At) > labelTTL {
			delete(am.labels, k)
		}
	}
	am.labelsMu.Unlock()

	am.ltMu.Lock()
	for k, t := range am.lastTriggered {
		if now.Sub(t) > 48*time.Hour {
			delete(am.lastTriggered, k)
		}
	}
	am.ltMu.Unlock()

	am.startedAtMu.Lock()
	for k, t := range am.startedAt {
		if now.Sub(t) > 24*time.Hour {
			delete(am.startedAt, k)
		}
	}
	am.startedAtMu.Unlock()

	am.scanThrottleMu.Lock()
	for k, t := range am.activeScans {
		if now.Sub(t) > 24*time.Hour {
			delete(am.activeScans, k)
		}
	}
	am.scanThrottleMu.Unlock()
}

// isDownAction reports whether a Docker event means the container stopped
// serving; the matching recovery is its next start.
func isDownAction(action string) bool {
	switch action {
	case "die", "oom", "kill", "stop":
		return true
	}
	return strings.Contains(action, "unhealthy")
}
