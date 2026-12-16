package main

import (
	"encoding/json"
	"fmt"
	"time"
)

// Trigger types and their evaluators. Evaluators are pure functions of plain
// values (no Docker, no clock, no database) so each decision can be tested
// with a table; the engine gathers the inputs.

const (
	trigUnhealthyFor = "unhealthy_for"
	trigRestartLoop  = "restart_loop"
	trigOOM          = "oom"
	trigExitNonzero  = "exit_nonzero"
	trigDiskHigh     = "disk_high"
	trigNodeOffline  = "node_offline"
)

// Target kinds: what a trigger is about.
const (
	targetContainer = "container"
	targetSystem    = "system"
	targetNode      = "node"
)

// autoTriggerParams holds the tunables of the trigger types; each type uses a
// subset and normalisation clears the rest.
type autoTriggerParams struct {
	Minutes       int `json:"minutes,omitempty"`        // unhealthy_for, node_offline
	Deaths        int `json:"deaths,omitempty"`         // restart_loop
	WindowMinutes int `json:"window_minutes,omitempty"` // restart_loop
	Percent       int `json:"percent,omitempty"`        // disk_high
}

// autoTriggerInfo describes one trigger type for the API and the UI.
type autoTriggerInfo struct {
	Type        string            `json:"type"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Kind        string            `json:"kind"`   // "event" (Docker event bus) or "state" (30 second check)
	Target      string            `json:"target"` // what it is about: container, system or node
	Hub         bool              `json:"hub_only"`
	Defaults    autoTriggerParams `json:"defaults"`
}

var autoTriggerTypes = []autoTriggerInfo{
	{Type: trigUnhealthyFor, Title: "Unhealthy for N minutes", Kind: "state", Target: targetContainer,
		Description: "A container's health check has been failing continuously for this long. Local containers only.",
		Defaults:    autoTriggerParams{Minutes: 3}},
	{Type: trigRestartLoop, Title: "Restart loop", Kind: "event", Target: targetContainer,
		Description: "A container died N times within M minutes. Deliberate stops (docker stop/kill) are not counted.",
		Defaults:    autoTriggerParams{Deaths: 3, WindowMinutes: 10}},
	{Type: trigOOM, Title: "Out of memory", Kind: "event", Target: targetContainer,
		Description: "A container was killed for exceeding its memory limit."},
	{Type: trigExitNonzero, Title: "Exited with an error", Kind: "event", Target: targetContainer,
		Description: "A container exited with a non-zero code. Deliberate stops are ignored.",
	},
	{Type: trigDiskHigh, Title: "Disk usage high", Kind: "state", Target: targetSystem,
		Description: "The host's root filesystem is at least this full. Checked on the node LightHouse runs on.",
		Defaults:    autoTriggerParams{Percent: 85}},
	{Type: trigNodeOffline, Title: "Node offline", Kind: "state", Target: targetNode, Hub: true,
		Description: "A connected node has been unreachable for this long. Hub mode only.",
		Defaults:    autoTriggerParams{Minutes: 2}},
}

func autoTriggerInfoFor(triggerType string) (autoTriggerInfo, bool) {
	for _, t := range autoTriggerTypes {
		if t.Type == triggerType {
			return t, true
		}
	}
	return autoTriggerInfo{}, false
}

// autoNormalizeTrigger fills defaults, validates ranges and clears parameters
// the trigger type does not use.
func autoNormalizeTrigger(triggerType string, in autoTriggerParams) (autoTriggerParams, error) {
	info, ok := autoTriggerInfoFor(triggerType)
	if !ok {
		return autoTriggerParams{}, fmt.Errorf("unknown trigger type %q", triggerType)
	}
	out := info.Defaults
	pick := func(name string, value, low, high int, dst *int) error {
		if value == 0 {
			return nil
		}
		if value < low || value > high {
			return fmt.Errorf("%s must be between %d and %d", name, low, high)
		}
		*dst = value
		return nil
	}
	var err error
	switch triggerType {
	case trigUnhealthyFor, trigNodeOffline:
		err = pick("minutes", in.Minutes, 1, 1440, &out.Minutes)
	case trigRestartLoop:
		if err = pick("deaths", in.Deaths, 2, 50, &out.Deaths); err == nil {
			err = pick("window_minutes", in.WindowMinutes, 1, 1440, &out.WindowMinutes)
		}
	case trigDiskHigh:
		err = pick("percent", in.Percent, 50, 99, &out.Percent)
	}
	return out, err
}

func autoDurationText(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	}
	return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
}

// evalUnhealthyFor fires when a container has been unhealthy since `since`
// (zero: it is not unhealthy) for at least the configured time.
func evalUnhealthyFor(p autoTriggerParams, since, now time.Time) (bool, string) {
	if since.IsZero() || now.Sub(since) < time.Duration(p.Minutes)*time.Minute {
		return false, ""
	}
	return true, "unhealthy for " + autoDurationText(now.Sub(since))
}

// evalRestartLoop counts the deaths inside the sliding window ending at now.
func evalRestartLoop(p autoTriggerParams, deaths []time.Time, now time.Time) (bool, int, string) {
	window := time.Duration(p.WindowMinutes) * time.Minute
	n := 0
	for _, d := range deaths {
		if !d.After(now) && now.Sub(d) <= window {
			n++
		}
	}
	if n < p.Deaths {
		return false, n, ""
	}
	return true, n, fmt.Sprintf("%d deaths within %d minutes", n, p.WindowMinutes)
}

// evalOOM fires for the daemon's out-of-memory event.
func evalOOM(action string) (bool, string) {
	if action != "oom" {
		return false, ""
	}
	return true, "killed for exceeding its memory limit"
}

// evalExitNonzero fires for a die event with a non-zero exit code that was not
// preceded by a stop or kill request.
func evalExitNonzero(action string, code int, hasCode, deliberate bool) (bool, string) {
	if action != "die" || !hasCode || code == 0 || deliberate {
		return false, ""
	}
	return true, fmt.Sprintf("exited with code %d", code)
}

// evalDiskHigh compares used/total against the limit.
func evalDiskHigh(p autoTriggerParams, total, used int64) (bool, float64, string) {
	if total <= 0 || used < 0 {
		return false, 0, ""
	}
	percent := float64(used) / float64(total) * 100
	if percent < float64(p.Percent) {
		return false, percent, ""
	}
	return true, percent, fmt.Sprintf("disk is %.1f%% full (limit %d%%)", percent, p.Percent)
}

// evalNodeOffline fires for a node that is not connected and was last seen at
// least the configured time ago.
func evalNodeOffline(p autoTriggerParams, connected bool, lastSeen, now time.Time) (bool, string) {
	if connected || lastSeen.IsZero() || now.Sub(lastSeen) < time.Duration(p.Minutes)*time.Minute {
		return false, ""
	}
	return true, "unreachable for " + autoDurationText(now.Sub(lastSeen))
}

func (r AutomationRule) triggerParams() autoTriggerParams {
	var p autoTriggerParams
	_ = autoUnmarshal(r.TriggerParamsJSON, &p)
	return p
}

func autoEncodeJSON(v interface{}) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// autoTargetsContainer reports whether the trigger supplies a container, which
// decides whether {{container}} is available to the rule's parameters.
func autoTargetsContainer(triggerType string) bool {
	info, ok := autoTriggerInfoFor(triggerType)
	return ok && info.Target == targetContainer
}
