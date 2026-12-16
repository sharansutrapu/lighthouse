package main

import (
	"context"
	"fmt"
)

// Built-in "At risk" detectors for capacity: a container close to its memory
// limit and a host disk that is filling up.

const (
	memoryWarnPercent   = 90.0
	memoryHighPercent   = 95.0
	diskHighPercent     = 85.0
	diskCriticalPercent = 95.0
)

func init() {
	RegisterDetector(Detector{Name: "memory-pressure", Kind: "memory", Run: runMemoryPressure})
	RegisterDetector(Detector{Name: "host-disk", Kind: "disk", Run: runHostDisk})
}

func runMemoryPressure(ctx context.Context, env DetectorEnv) ([]AttentionInput, error) {
	containers, err := env.Containers(ctx)
	return memoryPressureItems(containers, env.Stats), err
}

// memoryPressureItems flags running local containers whose working set is at
// least 90 % of their memory limit. Containers without a limit, and containers
// on spokes (whose live stats the hub does not receive), are not judged.
func memoryPressureItems(containers []InboxContainer, stats map[string]LiveStat) []AttentionInput {
	var items []AttentionInput
	for _, c := range containers {
		if c.State != stateRunning || c.Remote || !c.Detailed || c.MemLimit <= 0 {
			continue
		}
		st, ok := stats[c.ID]
		if !ok {
			continue
		}
		pct := percentOf(st.MemoryBytes, c.MemLimit)
		if pct < memoryWarnPercent {
			continue
		}
		severity := AttentionMedium
		if pct >= memoryHighPercent {
			severity = AttentionHigh
		}
		ev := containerEvidence(c)
		ev["memory_used"] = humanBytes(st.MemoryBytes)
		ev["memory_limit"] = humanBytes(c.MemLimit)
		ev["memory_percent"] = roundTo(pct, 1)
		detail := fmt.Sprintf("%s is using %s of its %s memory limit. At the limit the kernel kills the process (out of memory) and the service restarts or stops. Raise the limit or find out what keeps growing.",
			c.Name, humanBytes(st.MemoryBytes), humanBytes(c.MemLimit))
		items = append(items, containerItem(c, "risk:memory", severity,
			fmt.Sprintf("%s is using %.0f%% of its memory limit", c.Name, pct), detail, ev,
			openContainerAction(c)))
	}
	return items
}

// inboxDiskUsage reads the filesystem Docker's data lives on; tests replace it.
var inboxDiskUsage = rootFilesystemUsage

func runHostDisk(_ context.Context, env DetectorEnv) ([]AttentionInput, error) {
	total, used, err := inboxDiskUsage()
	if err != nil {
		return nil, fmt.Errorf("reading disk usage: %w", err)
	}
	return hostDiskItems(inboxLocalNode(), total, used), nil
}

// hostDiskItems reports a filesystem that is at least 85 % full (critical at
// 95 %). Only this server's disk is known; spokes do not report disk usage.
func hostDiskItems(node string, total, used int64) []AttentionInput {
	pct := percentOf(used, total)
	if total <= 0 || pct < diskHighPercent {
		return nil
	}
	severity := AttentionHigh
	if pct >= diskCriticalPercent {
		severity = AttentionCritical
	}
	return []AttentionInput{{
		Key:      "risk:disk:" + node,
		Severity: severity,
		Title:    fmt.Sprintf("Disk is %.0f%% full on %s", pct, node),
		Detail: fmt.Sprintf("The disk on %s is %.0f%% full (%s of %s used). When it fills up, containers cannot write data, logs or database files and Docker itself can stop working. Free space now by removing unused images, stopped containers and old volumes.",
			node, pct, humanBytes(used), humanBytes(total)),
		Evidence: map[string]interface{}{
			"node":         node,
			"used":         humanBytes(used),
			"free":         humanBytes(total - used),
			"total":        humanBytes(total),
			"percent_used": roundTo(pct, 1),
		},
		Actions:     []AttentionAction{{Label: "Open system health", URL: "/health"}},
		SubjectKind: "node",
		Subject:     node,
		NodeID:      node,
	}}
}
