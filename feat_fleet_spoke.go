package main

import (
	"errors"
	"fmt"

	"lighthouse/cluster"
)

// Spoke-side wiring. When this process runs as a spoke it applies its own
// environment's rules to everything the hub asks for, exactly as a standalone
// server applies them to its users: ALLOW_START, ALLOW_STOP, ALLOW_RESTART,
// ALLOW_DELETE and ALLOW_SHELL (or ALLOW_BASH) must be enabled on the node, and
// the LightHouse container itself can never be stopped or removed. The
// toggles default to off, as everywhere else, so a spoke only does what its
// operator enabled; the hub shows each node's policy on the Nodes page.

func init() {
	cluster.SetHubNodeID(func() string { return NodeID })
	cluster.SpokeVersion = Version
	cluster.SetSpokePolicy(fleetSpokePolicyCheck, fleetSpokePolicyReport)
	cluster.SetLiveStatsSource(fleetSpokeLiveStats)
}

// fleetSpokePolicyReport is what the spoke tells the hub it permits.
func fleetSpokePolicyReport() map[string]bool {
	return map[string]bool{
		"start":   CanStart,
		"stop":    CanStop,
		"restart": CanRestart,
		"remove":  CanDelete,
		"shell":   AllowShell,
	}
}

// fleetSpokePolicyCheck decides whether the spoke may carry out one hub request.
func fleetSpokePolicyCheck(req cluster.PolicyRequest) error {
	var toggle string
	var enabled bool
	switch req.Action {
	case "start", "update", "compose_up":
		toggle, enabled = "ALLOW_START", CanStart
	case "stop":
		toggle, enabled = "ALLOW_STOP", CanStop
	case "restart":
		toggle, enabled = "ALLOW_RESTART", CanRestart
	case "remove", "compose_down", "resource_remove", "resource_prune":
		toggle, enabled = "ALLOW_DELETE", CanDelete
	case "shell":
		toggle, enabled = "ALLOW_SHELL", AllowShell
	default:
		return fmt.Errorf("refused by spoke policy: %q is not an action this node performs", req.Action)
	}
	if !enabled {
		return fmt.Errorf("refused by spoke policy: %s is not enabled on this node", toggle)
	}
	if (req.Action == "stop" || req.Action == "remove") && isLightHouseSelfContainer(req.Name, req.Image) {
		return errors.New("refused by spoke policy: the LightHouse platform container cannot be stopped or removed")
	}
	return nil
}

// fleetSpokeLiveStats hands the stats poller's current figures to the spoke
// agent, which pushes them to the hub every few seconds.
func fleetSpokeLiveStats() []cluster.LiveStatSample {
	liveStatsMu.RLock()
	defer liveStatsMu.RUnlock()
	samples := make([]cluster.LiveStatSample, 0, len(liveStatsCache))
	for id, stats := range liveStatsCache {
		samples = append(samples, cluster.LiveStatSample{
			ID:        id,
			CPU:       stats.CPU,
			Memory:    stats.Memory,
			NetRx:     stats.NetRxBytes,
			NetTx:     stats.NetTxBytes,
			DiskRead:  stats.DiskReadBytes,
			DiskWrite: stats.DiskWriteBytes,
		})
	}
	return samples
}
