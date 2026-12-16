package alerts

import (
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/moby/moby/client"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"

	"lighthouse/db"
)

// Variables for mocking in tests
var (
	diskUsage        = disk.Usage
	memVirtualMemory = mem.VirtualMemory
)

const (
	metricStatMaxAge = 2 * time.Minute
	hostStatMaxAge   = 3 * time.Minute
	metricStatLimit  = 20000
	startGracePeriod = 2 * time.Minute
	mib              = 1024 * 1024
)

// clearLevel is where a metric that fired counts as back to normal: a few
// points below the threshold (5 points for a percentage, never lower than half
// of it; 5% of the value for megabytes). Without the gap a value hovering at the
// threshold would fire and recover on every sample.
func clearLevel(threshold float64, percent bool) float64 {
	if percent {
		level := threshold - 5
		if floor := threshold / 2; level < floor {
			level = floor
		}
		return level
	}
	return threshold * 0.95
}

// memUnit says how rule's memory threshold is read; rows from before the unit
// existed are classified the way the migration classifies them.
func memUnit(rule *AlertRule) string {
	switch strings.ToLower(rule.MetricMemUnit) {
	case db.MemUnitMB:
		return db.MemUnitMB
	case db.MemUnitPercent:
		return db.MemUnitPercent
	}
	return db.ClassifyMemUnit(rule.ContainerPattern, rule.MetricMemThreshold)
}

// metricSample is one reading of one metric for one target, compared with one
// rule's threshold.
type metricSample struct {
	Rule      *AlertRule
	Container string
	NodeID    string
	AlertType string // metric_cpu | metric_mem | metric_storage
	Metric    string // cpu | mem | storage
	Value     float64
	Threshold float64
	Percent   bool
	FireText  string
	ClearText string
}

// applyMetric fires above the threshold and, once the value has dropped below
// the clear level, recovers a rule that had fired. Between the two nothing
// happens.
func (am *AlertManager) applyMetric(s metricSample) {
	cause := causeMetric + s.Metric
	switch {
	case s.Value > s.Threshold:
		am.triggerAlertMeta(s.Rule, s.Container, s.AlertType, s.FireText, alertMeta{NodeID: s.NodeID, Cause: cause})
	case s.Value < clearLevel(s.Threshold, s.Percent) && am.hasFired(groupKey(s.NodeID, s.Container), s.Rule.ID, cause):
		am.triggerAlertMeta(s.Rule, s.Container, "recovery", s.ClearText, alertMeta{NodeID: s.NodeID, Cause: cause})
	}
}

// ─── Evaluation ───────────────────────────────────────────────────────────────

// evaluateMetrics checks every enabled rule's CPU/memory/storage thresholds
// against the latest known stats and fires alerts for any rule that crosses its
// threshold (subject to its cooldown). Container rules look at containers on
// this node and, on a hub, at the spokes' containers; rules for "system" look
// at the host.
func (am *AlertManager) evaluateMetrics() {
	am.rulesMu.RLock()
	activeRules := make([]*AlertRule, 0, len(am.rules))
	for _, r := range am.rules {
		if r.Enabled && (r.MetricCPUThreshold > 0 || r.MetricMemThreshold > 0 || r.MetricStorageThreshold > 0) {
			activeRules = append(activeRules, r)
		}
	}
	am.rulesMu.RUnlock()

	if len(activeRules) == 0 || db.GormDB == nil {
		return
	}
	am.evaluateContainerMetrics(activeRules)
	am.evaluateHostMetrics(activeRules)
}

// metricTarget is a container with a recent stat sample.
type metricTarget struct {
	Name   string
	NodeID string // empty for this node
	ID     string
	CPU    float64
	Memory int64
}

// evaluateContainerMetrics resolves the latest stat of every container to a
// name and checks the container rules against it. The names of containers on
// this node come from the local daemon, those on spokes from the hub's
// inventory; a sample whose container cannot be named is skipped.
func (am *AlertManager) evaluateContainerMetrics(rules []*AlertRule) {
	var containerRules []*AlertRule
	for _, r := range rules {
		if !db.IsSystemPattern(r.ContainerPattern) && (r.MetricCPUThreshold > 0 || r.MetricMemThreshold > 0) {
			containerRules = append(containerRules, r)
		}
	}
	if len(containerRules) == 0 {
		return
	}

	// Stats from spokes carry the spoke's own time zone and the database
	// compares times as text, so recency is judged here, on the newest rows.
	var stats []db.Stat
	if err := db.GormDB.Order("id DESC").Limit(metricStatLimit).Find(&stats).Error; err != nil {
		log.Printf("[Alerts] evaluateMetrics: failed to query recent stats: %v", err)
		return
	}
	latest := make(map[string]db.Stat)
	for _, s := range stats {
		if time.Since(s.Timestamp) > metricStatMaxAge {
			continue
		}
		if k := s.NodeID + "|" + s.ContainerID; latest[k].ID == 0 {
			latest[k] = s
		}
	}

	localNames := make(map[string]string)
	if am.cli != nil {
		listResult, err := am.cli.ContainerList(am.context(), client.ContainerListOptions{All: true})
		if err != nil {
			log.Printf("[Alerts] evaluateMetrics: container list failed: %v", err)
		} else {
			for _, c := range listResult.Items {
				if len(c.Names) == 0 {
					continue
				}
				name := strings.TrimPrefix(c.Names[0], "/")
				localNames[c.ID] = name
				if len(c.ID) >= 12 {
					localNames[c.ID[:12]] = name
				}
			}
		}
	}
	remote := make(map[string]string) // node|id → name
	remoteNodes := make(map[string]bool)
	if RemoteInventory != nil {
		for _, rc := range RemoteInventory() {
			remoteNodes[rc.NodeID] = true
			remote[rc.NodeID+"|"+rc.ID] = rc.Name
			if len(rc.ID) >= 12 {
				remote[rc.NodeID+"|"+rc.ID[:12]] = rc.Name
			}
		}
	}

	var targets []metricTarget
	for _, s := range latest {
		t := metricTarget{ID: s.ContainerID, CPU: s.CPU, Memory: s.Memory}
		if remoteNodes[s.NodeID] {
			name, ok := remote[s.NodeID+"|"+s.ContainerID]
			if !ok {
				continue
			}
			t.Name, t.NodeID = name, s.NodeID
		} else {
			name, ok := localNames[s.ContainerID]
			if !ok {
				continue // no longer exists, or not on this node
			}
			t.Name = name
		}
		targets = append(targets, t)
	}

	limits := make(map[string]uint64)
	for _, t := range targets {
		am.startedAtMu.Lock()
		startT, hasStart := am.startedAt[groupKey(t.NodeID, t.Name)]
		am.startedAtMu.Unlock()
		if hasStart && time.Since(startT) < startGracePeriod {
			continue
		}
		for _, rule := range containerRules {
			if rule.matchesContainer(t.Name) {
				am.checkContainerRule(rule, t, limits)
			}
		}
	}
}

func (am *AlertManager) checkContainerRule(rule *AlertRule, t metricTarget, limits map[string]uint64) {
	if rule.MetricCPUThreshold > 0 {
		am.applyMetric(metricSample{
			Rule: rule, Container: t.Name, NodeID: t.NodeID, AlertType: "metric_cpu", Metric: "cpu",
			Value: t.CPU, Threshold: rule.MetricCPUThreshold, Percent: true,
			FireText:  fmt.Sprintf("High CPU Detected: %.2f%% (Threshold: %.2f%%)", t.CPU, rule.MetricCPUThreshold),
			ClearText: fmt.Sprintf("CPU back to normal: %.2f%% (alert threshold %.2f%%)", t.CPU, rule.MetricCPUThreshold),
		})
	}
	if rule.MetricMemThreshold <= 0 {
		return
	}
	threshold := float64(rule.MetricMemThreshold)
	if memUnit(rule) == db.MemUnitMB {
		usedMB := float64(t.Memory) / mib
		am.applyMetric(metricSample{
			Rule: rule, Container: t.Name, NodeID: t.NodeID, AlertType: "metric_mem", Metric: "mem",
			Value: usedMB, Threshold: threshold,
			FireText:  fmt.Sprintf("High Memory Detected: %.0f MB (Threshold: %.0f MB)", usedMB, threshold),
			ClearText: fmt.Sprintf("Memory back to normal: %.0f MB (alert threshold %.0f MB)", usedMB, threshold),
		})
		return
	}
	// A percentage needs the container's memory limit, which only the local
	// daemon can tell; spokes do not report limits, so those rules need MB.
	if t.NodeID != "" {
		return
	}
	limit, ok := limits[t.ID]
	if !ok {
		limit = am.memoryLimit(t.ID)
		limits[t.ID] = limit
	}
	if limit == 0 {
		return
	}
	percent := float64(t.Memory) / float64(limit) * 100
	am.applyMetric(metricSample{
		Rule: rule, Container: t.Name, AlertType: "metric_mem", Metric: "mem",
		Value: percent, Threshold: threshold, Percent: true,
		FireText:  fmt.Sprintf("High Memory Detected: %.1f%% used (Threshold: %d%%)", percent, rule.MetricMemThreshold),
		ClearText: fmt.Sprintf("Memory back to normal: %.1f%% used (alert threshold %d%%)", percent, rule.MetricMemThreshold),
	})
}

// memoryLimit returns the container's memory limit, or the host's total memory
// when it has none; 0 means unknown.
func (am *AlertManager) memoryLimit(containerID string) uint64 {
	if am.cli != nil {
		if insp, err := am.cli.ContainerInspect(am.context(), containerID, client.ContainerInspectOptions{}); err == nil &&
			insp.Container.HostConfig != nil && insp.Container.HostConfig.Memory > 0 {
			return uint64(insp.Container.HostConfig.Memory)
		}
	}
	if vm, err := memVirtualMemory(); err == nil && vm.Total > 0 {
		return vm.Total
	}
	return 0
}

// evaluateHostMetrics checks the rules that watch the host ("system" rules):
// CPU and memory of this node and of every spoke that reports system stats,
// and storage of this node.
func (am *AlertManager) evaluateHostMetrics(rules []*AlertRule) {
	var hostRules []*AlertRule
	for _, r := range rules {
		if db.IsSystemPattern(r.ContainerPattern) && (r.MetricCPUThreshold > 0 || r.MetricMemThreshold > 0) {
			hostRules = append(hostRules, r)
		}
	}
	if len(hostRules) > 0 {
		am.evaluateHostLoad(hostRules)
	}
	am.evaluateStorageMetrics(rules)
}

// evaluateHostLoad compares each node's latest system sample with the host
// rules. CPU comes from the samples the stats collector stores (a CPU reading
// needs a measurement window the collector already provides); this node's
// memory is read live. A spoke reports memory in use but not its total, so its
// memory can only be checked against a megabyte threshold.
func (am *AlertManager) evaluateHostLoad(rules []*AlertRule) {
	var rows []db.SystemStat
	if err := db.GormDB.Order("id DESC").Limit(5000).Find(&rows).Error; err != nil {
		log.Printf("[Alerts] evaluateHostLoad: failed to query system stats: %v", err)
		return
	}
	latest := make(map[string]db.SystemStat)
	for _, r := range rows {
		if time.Since(r.Timestamp) > hostStatMaxAge {
			continue
		}
		if _, seen := latest[r.NodeID]; !seen {
			latest[r.NodeID] = r
		}
	}

	spokes := make(map[string]bool)
	if NodeStatuses != nil {
		for _, n := range NodeStatuses() {
			spokes[n.ID] = true
		}
	}
	local := localNodeID()

	for nodeID, s := range latest {
		isLocal := nodeID == "" || nodeID == local
		if !isLocal && !spokes[nodeID] {
			continue
		}
		node := nodeID
		if isLocal {
			node = ""
		}
		for _, rule := range rules {
			if rule.MetricCPUThreshold > 0 {
				am.applyMetric(metricSample{
					Rule: rule, Container: "System", NodeID: node, AlertType: "metric_cpu", Metric: "cpu",
					Value: s.CPU, Threshold: rule.MetricCPUThreshold, Percent: true,
					FireText:  fmt.Sprintf("High System CPU: %.1f%% (Threshold: %.1f%%)", s.CPU, rule.MetricCPUThreshold),
					ClearText: fmt.Sprintf("System CPU back to normal: %.1f%% (alert threshold %.1f%%)", s.CPU, rule.MetricCPUThreshold),
				})
			}
			if rule.MetricMemThreshold > 0 {
				am.checkHostMemory(rule, node, s)
			}
		}
	}
}

func (am *AlertManager) checkHostMemory(rule *AlertRule, node string, s db.SystemStat) {
	threshold := float64(rule.MetricMemThreshold)
	if memUnit(rule) == db.MemUnitMB {
		usedMB := float64(s.Memory) / mib
		if node == "" {
			vm, err := memVirtualMemory()
			if err != nil {
				log.Printf("[Alerts] host memory: %v", err)
				return
			}
			usedMB = float64(vm.Used) / mib
		}
		am.applyMetric(metricSample{
			Rule: rule, Container: "System", NodeID: node, AlertType: "metric_mem", Metric: "mem",
			Value: usedMB, Threshold: threshold,
			FireText:  fmt.Sprintf("High System Memory: %.0f MB used (Threshold: %.0f MB)", usedMB, threshold),
			ClearText: fmt.Sprintf("System memory back to normal: %.0f MB used (alert threshold %.0f MB)", usedMB, threshold),
		})
		return
	}
	if node != "" {
		return // no total memory for a spoke
	}
	vm, err := memVirtualMemory()
	if err != nil {
		log.Printf("[Alerts] host memory: %v", err)
		return
	}
	am.applyMetric(metricSample{
		Rule: rule, Container: "System", AlertType: "metric_mem", Metric: "mem",
		Value: vm.UsedPercent, Threshold: threshold, Percent: true,
		FireText:  fmt.Sprintf("High System Memory: %.1f%% used (Threshold: %d%%)", vm.UsedPercent, rule.MetricMemThreshold),
		ClearText: fmt.Sprintf("System memory back to normal: %.1f%% used (alert threshold %d%%)", vm.UsedPercent, rule.MetricMemThreshold),
	})
}

// evaluateStorageMetrics checks the host's disk usage against rules with a
// MetricStorageThreshold whose container pattern covers "system". Spokes do not
// report disk usage, so this only watches the node LightHouse runs on.
func (am *AlertManager) evaluateStorageMetrics(activeRules []*AlertRule) {
	var storageRules []*AlertRule
	for _, r := range activeRules {
		if r.MetricStorageThreshold > 0 && (db.IsSystemPattern(r.ContainerPattern) || r.matchesContainer("system")) {
			storageRules = append(storageRules, r)
		}
	}
	if len(storageRules) == 0 {
		return
	}

	usage, err := diskUsage("/")
	if err != nil {
		log.Printf("[Alerts] evaluateStorageMetrics: failed to get disk usage: %v", err)
		return
	}
	for _, rule := range storageRules {
		am.applyMetric(metricSample{
			Rule: rule, Container: "System", AlertType: "metric_storage", Metric: "storage",
			Value: usage.UsedPercent, Threshold: float64(rule.MetricStorageThreshold), Percent: true,
			FireText:  fmt.Sprintf("Low Disk Space: %.1f%% used (Threshold: %d%%)", usage.UsedPercent, rule.MetricStorageThreshold),
			ClearText: fmt.Sprintf("Disk space back to normal: %.1f%% used (alert threshold %d%%)", usage.UsedPercent, rule.MetricStorageThreshold),
		})
	}
}
