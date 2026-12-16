package alerts

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// remoteSeen is the last state observed for one remote container.
type remoteSeen struct {
	Name      string
	State     string
	Unhealthy bool
}

var exitStatusRe = regexp.MustCompile(`^(?:Exited|Restarting) \((-?\d+)\)`)

// observeRemote compares the spokes' latest container inventory with the
// previous one and raises the events a local Docker daemon would have produced:
// a running container that is no longer running is a "die", one that becomes
// unhealthy or healthy is a health_status change, and one that starts again is
// a "start" (which recovers what fired). Spokes only report their inventory
// every few seconds, so this is polling, not streaming, and a container that
// crashes and restarts between two reports is missed. The first report from a
// node is only a baseline, so connecting a spoke never raises a burst of alerts.
func (am *AlertManager) observeRemote() {
	if RemoteInventory == nil {
		return
	}
	inventory := RemoteInventory()
	next := make(map[string]remoteSeen, len(inventory))
	nodes := make(map[string]bool)
	byKey := make(map[string]RemoteContainer, len(inventory))
	for _, rc := range inventory {
		if rc.ID == "" || rc.Name == "" {
			continue
		}
		key := rc.NodeID + "|" + rc.ID
		next[key] = remoteSeen{
			Name:      rc.Name,
			State:     strings.ToLower(rc.State),
			Unhealthy: strings.Contains(rc.Status, "(unhealthy)"),
		}
		byKey[key] = rc
		nodes[rc.NodeID] = true
	}

	am.remoteMu.Lock()
	prev, prevNodes := am.remoteSeen, am.remoteNodes
	am.remoteSeen, am.remoteNodes = next, nodes
	am.remoteMu.Unlock()

	for key, cur := range next {
		rc := byKey[key]
		if !prevNodes[rc.NodeID] {
			continue
		}
		old, known := prev[key]
		switch {
		case !known:
			if cur.State == "running" {
				am.remoteEvent(rc, "start", nil)
			}
		case old.State == "running" && (cur.State == "exited" || cur.State == "dead" || cur.State == "restarting"):
			attrs := map[string]string{}
			if m := exitStatusRe.FindStringSubmatch(rc.Status); m != nil {
				attrs["exitCode"] = m[1]
			}
			am.remoteEvent(rc, "die", attrs)
		case old.State != "running" && cur.State == "running":
			am.remoteEvent(rc, "start", nil)
		case cur.State == "running" && cur.Unhealthy && !old.Unhealthy:
			am.remoteEvent(rc, "health_status: unhealthy", nil)
		case cur.State == "running" && !cur.Unhealthy && old.Unhealthy:
			am.remoteEvent(rc, "health_status: healthy", nil)
		}
	}
}

func (am *AlertManager) remoteEvent(rc RemoteContainer, action string, attrs map[string]string) {
	if action == "start" {
		am.startedAtMu.Lock()
		if am.startedAt == nil {
			am.startedAt = make(map[string]time.Time)
		}
		am.startedAt[groupKey(rc.NodeID, rc.Name)] = time.Now()
		am.startedAtMu.Unlock()
	}
	am.dispatchContainerEvent(containerEvent{Name: rc.Name, Action: action, Attrs: attrs, NodeID: rc.NodeID})
}

// checkNodes reports spokes that stayed disconnected longer than
// NodeOfflineGrace as "node_offline" system alerts, and recovers them when they
// reconnect. It only knows nodes that connected since this hub started.
func (am *AlertManager) checkNodes(now time.Time) {
	if NodeStatuses == nil {
		return
	}
	for _, n := range NodeStatuses() {
		am.nodeMu.Lock()
		if am.nodeOffline == nil {
			am.nodeOffline = make(map[string]bool)
		}
		offline := am.nodeOffline[n.ID]
		switch {
		case !n.Connected && !offline && now.Sub(n.LastSeen) >= NodeOfflineGrace:
			am.nodeOffline[n.ID] = true
			am.nodeMu.Unlock()
			am.nodeWentOffline(n, now)
		case n.Connected && offline:
			delete(am.nodeOffline, n.ID)
			am.nodeMu.Unlock()
			am.recoverFired(am.rulesByID(), groupKey(n.ID, "System"), "System", n.ID,
				fmt.Sprintf("Node %s is connected again.", n.ID), causeNode)
		default:
			am.nodeMu.Unlock()
		}
	}
}

func (am *AlertManager) nodeWentOffline(n NodeStatus, now time.Time) {
	ago := now.Sub(n.LastSeen).Round(time.Second)
	details := fmt.Sprintf("Node %s has been offline for %s (last seen %s).", n.ID, ago, n.LastSeen.UTC().Format(time.RFC3339))
	for _, rule := range am.snapshotRules() {
		if hasEventType(rule, EventNodeOffline) {
			am.triggerAlertMeta(rule, "System", "event", details, alertMeta{NodeID: n.ID, Cause: causeNode})
		}
	}
}

// hasEventType reports whether rule lists eventType among its event types.
func hasEventType(rule *AlertRule, eventType string) bool {
	for _, ev := range splitTrim(rule.EventTypes, ",") {
		if ev == eventType {
			return true
		}
	}
	return false
}

// parseExitCode reads a Docker exitCode attribute.
func parseExitCode(attrs map[string]string) *int {
	raw := strings.TrimSpace(attrs["exitCode"])
	if raw == "" {
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return nil
	}
	return &n
}
