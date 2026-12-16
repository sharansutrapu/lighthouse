package main

import (
	"context"
	"fmt"
	"sync"
	"time"

	"lighthouse/cluster"
)

// Built-in "Broken" detectors: containers that are down or failing right now,
// and nodes that stopped answering.

const (
	// A running container counts as crash-looping when Docker had to restart it
	// at least this often within the window.
	crashLoopMinRestarts = 2

	nodeOfflineGrace    = 2 * time.Minute
	nodeOfflineCritical = 10 * time.Minute
)

func init() {
	RegisterDetector(Detector{Name: "container-health", Kind: "container_health", Run: runContainerHealth})
	RegisterDetector(Detector{Name: "node-offline", Kind: "node_offline", Run: runNodeOffline})
}

var inboxRestartTracker = newRestartTracker()

// restartTracker watches Docker's restart counter between runs. Docker only
// keeps a lifetime total, which includes old and harmless restarts, so a crash
// loop is recognised by how often the counter moved recently.
type restartTracker struct {
	mu   sync.Mutex
	seen map[string]restartHistory
}

type restartHistory struct {
	count    int
	restarts []time.Time
}

func newRestartTracker() *restartTracker {
	return &restartTracker{seen: map[string]restartHistory{}}
}

// observe records a container's current restart count and returns how many
// restarts it has seen within the crash-loop window. The first observation only
// sets the baseline.
func (t *restartTracker) observe(id string, count int, now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	h, known := t.seen[id]
	if known && count > h.count {
		for i := 0; i < min(count-h.count, 100); i++ {
			h.restarts = append(h.restarts, now)
		}
	}
	h.count = count
	cutoff := now.Add(-crashLoopWindow)
	kept := h.restarts[:0]
	for _, at := range h.restarts {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	h.restarts = kept
	t.seen[id] = h
	return len(h.restarts)
}

// retain forgets containers that no longer exist.
func (t *restartTracker) retain(present []InboxContainer) {
	ids := make(map[string]bool, len(present))
	for _, c := range present {
		ids[c.ID] = true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for id := range t.seen {
		if !ids[id] {
			delete(t.seen, id)
		}
	}
}

func runContainerHealth(ctx context.Context, env DetectorEnv) ([]AttentionInput, error) {
	containers, err := env.Containers(ctx)
	items := brokenContainerItems(containers, env.Now, inboxRestartTracker)
	if err == nil {
		inboxRestartTracker.retain(containers)
	}
	return items, err
}

// brokenContainerItems turns an inventory into items. A container yields at
// most one item, the most serious thing wrong with it.
func brokenContainerItems(containers []InboxContainer, now time.Time, tracker *restartTracker) []AttentionInput {
	var items []AttentionInput
	for _, c := range containers {
		restarts := 0
		if c.State == stateRunning && c.Detailed {
			restarts = tracker.observe(c.ID, c.RestartCount, now)
		}
		switch {
		case c.State == stateRestarting:
			items = append(items, crashLoopItem(c, AttentionCritical, restarts))
		case c.State == stateRunning && restarts >= crashLoopMinRestarts:
			items = append(items, crashLoopItem(c, AttentionHigh, restarts))
		case c.State == stateRunning && c.Health == "unhealthy":
			items = append(items, unhealthyItem(c))
		case c.State == stateExited && c.Detailed && restartsAutomatically(c.RestartPolicy) && abnormalExit(c.ExitCode, c.OOMKilled):
			items = append(items, exitedItem(c, now))
		}
	}
	return items
}

func restartsAutomatically(policy string) bool {
	return policy == "always" || policy == "unless-stopped"
}

func containerEvidence(c InboxContainer) map[string]interface{} {
	return map[string]interface{}{"container": c.Name, "image": c.Image, "node": c.NodeID, "state": c.State}
}

func containerItem(c InboxContainer, key, severity, title, detail string, evidence map[string]interface{}, actions ...AttentionAction) AttentionInput {
	return AttentionInput{
		Key:         fmt.Sprintf("%s:%s:%s", key, c.NodeID, c.Name),
		Severity:    severity,
		Title:       title,
		Detail:      detail,
		Evidence:    evidence,
		Actions:     actions,
		SubjectKind: "container",
		Subject:     c.Name,
		NodeID:      c.NodeID,
	}
}

func openContainerAction(c InboxContainer) AttentionAction {
	return AttentionAction{Label: "Open container", URL: "/containers/" + c.ShortID()}
}

func viewLogsAction(c InboxContainer) AttentionAction {
	return AttentionAction{Label: "View logs", URL: "/logs?c=" + c.ShortID()}
}

func containerOpAction(label, opID string, c InboxContainer) AttentionAction {
	return AttentionAction{Label: label, OpID: opID, Params: map[string]string{"container": c.ShortID()}}
}

func unhealthyItem(c InboxContainer) AttentionInput {
	ev := containerEvidence(c)
	ev["health"] = "unhealthy"
	detail := fmt.Sprintf("Docker's health check for %s is failing", c.Name)
	if c.HealthStreak > 0 {
		ev["failing_checks_in_a_row"] = c.HealthStreak
		detail += fmt.Sprintf(" (%s in a row)", countOf(c.HealthStreak, "failed check"))
	}
	detail += ", so the service is probably not answering requests. Look at its logs; restarting it often clears a stuck process."
	return containerItem(c, "broken:unhealthy", AttentionHigh, c.Name+" is unhealthy", detail, ev,
		containerOpAction("Restart", "container.restart", c), viewLogsAction(c), openContainerAction(c))
}

func crashLoopItem(c InboxContainer, severity string, restarts int) AttentionInput {
	ev := containerEvidence(c)
	var title, detail string
	if c.State == stateRestarting {
		title = c.Name + " keeps restarting"
		detail = fmt.Sprintf("%s is in a restart loop: it starts, fails and Docker starts it again, so the service is effectively down.", c.Name)
	} else {
		title = fmt.Sprintf("%s restarted %s in the last %s", c.Name, countOf(restarts, "time"), humanDuration(crashLoopWindow))
		detail = fmt.Sprintf("%s is up right now, but Docker had to restart it %s within %s. Something makes it fail soon after it starts.",
			c.Name, countOf(restarts, "time"), humanDuration(crashLoopWindow))
	}
	if restarts > 0 {
		ev["restarts_in_last_10_minutes"] = restarts
	}
	if c.Detailed {
		ev["restart_count"] = c.RestartCount
		if c.OOMKilled {
			ev["oom_killed"] = true
			detail += " The last exit was caused by running out of memory" + memoryLimitSuffix(c) + "."
		} else if c.ExitCode != 0 {
			ev["last_exit_code"] = c.ExitCode
			detail += fmt.Sprintf(" The last exit code was %d.", c.ExitCode)
		}
	}
	return containerItem(c, "broken:crashloop", severity, title, detail, ev, viewLogsAction(c), openContainerAction(c))
}

func memoryLimitSuffix(c InboxContainer) string {
	if c.MemLimit <= 0 {
		return ""
	}
	return " (limit " + humanBytes(c.MemLimit) + ")"
}

func exitedItem(c InboxContainer, now time.Time) AttentionInput {
	ev := containerEvidence(c)
	ev["exit_code"] = c.ExitCode
	ev["restart_policy"] = c.RestartPolicy
	detail := fmt.Sprintf("%s is set to restart automatically (%s) but is stopped. ", c.Name, c.RestartPolicy)
	var title string
	if c.OOMKilled {
		ev["oom_killed"] = true
		title = c.Name + " was killed for running out of memory"
		detail += "The kernel killed it for running out of memory" + memoryLimitSuffix(c)
	} else {
		title = fmt.Sprintf("%s stopped unexpectedly (exit code %d)", c.Name, c.ExitCode)
		detail += fmt.Sprintf("It exited with code %d", c.ExitCode)
	}
	if !c.FinishedAt.IsZero() {
		ev["stopped_at"] = c.FinishedAt.UTC().Format(time.RFC3339)
		detail += fmt.Sprintf(" %s ago", humanDuration(now.Sub(c.FinishedAt)))
	}
	detail += " and Docker did not bring it back."
	if c.StateError != "" {
		ev["docker_error"] = c.StateError
		detail += " Docker reported: " + c.StateError
	}
	return containerItem(c, "broken:exited", AttentionHigh, title, detail, ev,
		containerOpAction("Start", "container.start", c), viewLogsAction(c), openContainerAction(c))
}

// ─── nodes ───────────────────────────────────────────────────────────────────

// inboxSpokeSnapshot is the hub's view of its spokes; tests replace it.
var inboxSpokeSnapshot = cluster.SnapshotSpokes

func runNodeOffline(_ context.Context, env DetectorEnv) ([]AttentionInput, error) {
	if LighthouseMode != "hub" {
		return nil, nil
	}
	return nodeOfflineItems(inboxSpokeSnapshot(), env.Now), nil
}

// nodeOfflineItems reports spokes that have been disconnected for longer than a
// brief reconnect would explain.
func nodeOfflineItems(nodes []cluster.NodeStatus, now time.Time) []AttentionInput {
	var items []AttentionInput
	for _, n := range nodes {
		if n.Connected || n.LastSeen.IsZero() {
			continue
		}
		offline := now.Sub(n.LastSeen)
		if offline < nodeOfflineGrace {
			continue
		}
		severity := AttentionHigh
		if offline >= nodeOfflineCritical {
			severity = AttentionCritical
		}
		items = append(items, AttentionInput{
			Key:      "broken:node_offline:" + n.ID,
			Severity: severity,
			Title:    fmt.Sprintf("Node %s is offline", n.ID),
			Detail: fmt.Sprintf("Node %s has not been connected to this hub for %s. Its containers cannot be managed or monitored from here, and they may be down.",
				n.ID, humanDuration(offline)),
			Evidence: map[string]interface{}{
				"node":        n.ID,
				"last_seen":   n.LastSeen.UTC().Format(time.RFC3339),
				"offline_for": humanDuration(offline),
			},
			Actions:     []AttentionAction{{Label: "Open nodes", URL: "/nodes"}},
			SubjectKind: "node",
			Subject:     n.ID,
			NodeID:      n.ID,
		})
	}
	return items
}
