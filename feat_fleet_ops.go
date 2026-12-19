package main

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/client"

	"lighthouse/cluster"
)

// fleet.rolling_restart restarts matching containers node by node, a few at a
// time, and waits for each batch to be running (and healthy, where the image
// defines a health check) before starting the next. A failure stops the
// rollout by default, so a bad restart never takes the whole fleet down.
//
// It is an administrator-only operation. It never touches the LightHouse
// container or excluded containers, skips nodes in maintenance mode, nodes that
// are offline and nodes whose own policy forbids restarts, and says so in the
// plan.

const fleetOpRollingRestart = "fleet.rolling_restart"

const (
	fleetMaxContainers        = 500
	fleetMaxBatch             = 20
	fleetMaxNodeList          = 50
	fleetDefaultHealthTimeout = 120
	fleetMinHealthTimeout     = 5
	fleetMaxHealthTimeout     = 1800
)

var (
	// fleetRestart restarts one container; tests replace it.
	fleetRestart = func(ctx context.Context, cli *client.Client, t *opContainerTarget) error {
		return performContainerAction(ctx, cli, t, "restart", false)
	}
	// fleetHealth reports where one container is on its way to healthy.
	fleetHealth = inspectFleetHealth
	// fleetPollInterval is the pause between health checks.
	fleetPollInterval = 2 * time.Second

	fleetPatternChars = regexp.MustCompile(`^[A-Za-z0-9_.*?-]{1,128}$`)
)

func init() {
	RegisterOperation(Operation{
		ID:          fleetOpRollingRestart,
		Title:       "Rolling restart",
		Description: "Restart matching containers node by node, a few at a time, waiting for each batch to be healthy before the next.",
		Category:    "fleet",
		Risk:        OpRiskHigh,
		Params: []OpParam{
			{Name: "nodes", Label: "Nodes", Type: "string", Help: "Comma-separated node ids; use the hub's own node id for its local containers"},
			{Name: "node_selector", Label: "Node label selector", Type: "string", Help: "e.g. env=prod,region=eu: selects nodes, or narrows the list above"},
			{Name: "container", Label: "Container name pattern", Type: "string", Help: "Glob on the container name, e.g. web-*; * matches every container"},
			{Name: "container_label", Label: "Container label selector", Type: "string", Help: "e.g. tier=frontend"},
			{Name: "batch_size", Label: "Batch size", Type: "int", Help: "Containers restarted at once on a node (default 1, at most 20)"},
			{Name: "health_timeout", Label: "Health gate timeout (seconds)", Type: "int", Help: "How long to wait for a batch to become healthy (default 120)"},
			{Name: "stop_on_failure", Label: "Stop on failure", Type: "bool", Help: "Stop the rollout at the first failed batch (default true)"},
		},
		Allowed: func(c *UserClaims) bool { return c.IsAdmin },
		Authorize: func(oc OpContext) *accessError {
			if !oc.Claims.IsAdmin {
				return &accessError{Status: 403, Message: "Only administrators can run fleet operations.", Audit: true}
			}
			return nil
		},
		Preflight: func(oc OpContext) []Finding {
			_, findings := buildFleetPlan(oc)
			return findings
		},
		Plan: func(oc OpContext) (string, error) {
			plan, findings := buildFleetPlan(oc)
			if fleetHasBlock(findings) {
				return "", fmt.Errorf("%s", firstBlockMessage(findings))
			}
			return plan.describe(), nil
		},
		Resource: func(p map[string]string) string {
			resource := "Fleet:" + fleetFirstNonEmpty(p["nodes"], p["node_selector"]) + "/" + fleetFirstNonEmpty(p["container"], p["container_label"])
			if len(resource) > 200 {
				resource = resource[:200]
			}
			return resource
		},
		Run: runFleetRollingRestart,
	})
	RegisterOpGuard(fleetMaintenanceGuard)
}

func fleetFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// fleetMaintenanceGuard warns when an operation targets a container on a node
// that is in maintenance mode. It does not block: operators doing maintenance
// are the ones who need to act on that node.
func fleetMaintenanceGuard(oc OpContext, op Operation) []Finding {
	if LighthouseMode != "hub" || op.ID == fleetOpRollingRestart {
		return nil
	}
	ref := oc.Params["container"]
	if ref == "" {
		return nil
	}
	nodeID, _, _, remote := cluster.FindSpokeContainer(ref)
	if !remote || !cluster.NodeInMaintenance(nodeID) {
		return nil
	}
	return []Finding{{Severity: SeverityWarn, Code: "node_maintenance", Message: fmt.Sprintf("Node %s is in maintenance mode.", nodeID)}}
}

type fleetContainer struct {
	ID     string
	Name   string
	Image  string
	Labels map[string]string
}

type fleetNodePlan struct {
	NodeID  string
	Local   bool
	Batches [][]fleetContainer
}

type fleetPlan struct {
	Nodes         []fleetNodePlan
	Skipped       []string
	BatchSize     int
	Total         int
	HealthTimeout time.Duration
	StopOnFailure bool
}

type fleetParams struct {
	nodes         []string
	nodeSelector  cluster.LabelSelector
	pattern       *regexp.Regexp
	labelSelector cluster.LabelSelector
	batchSize     int
	healthTimeout time.Duration
	stopOnFailure bool
}

func fleetBlock(code, format string, args ...interface{}) Finding {
	return Finding{Severity: SeverityBlock, Code: code, Message: fmt.Sprintf(format, args...)}
}

// fleetGlobToRegexp turns a name pattern ("web-*", "db-?") into an anchored regexp.
func fleetGlobToRegexp(glob string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for _, r := range glob {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

func parseFleetParams(p map[string]string) (fleetParams, []Finding) {
	params := fleetParams{batchSize: 1, healthTimeout: fleetDefaultHealthTimeout * time.Second, stopOnFailure: true}
	var findings []Finding

	seen := map[string]bool{}
	for _, raw := range strings.Split(p["nodes"], ",") {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if hubOwnNodeID(id) {
			id = NodeID
		} else if !cluster.ValidNodeID(id) {
			findings = append(findings, fleetBlock("invalid_node", "%q is not a valid node id.", id))
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		params.nodes = append(params.nodes, id)
	}
	if len(params.nodes) > fleetMaxNodeList {
		findings = append(findings, fleetBlock("too_many_nodes", "At most %d nodes can be listed; use a label selector instead.", fleetMaxNodeList))
	}
	selector, err := cluster.ParseLabelSelector(p["node_selector"])
	if err != nil {
		findings = append(findings, fleetBlock("invalid_selector", "Node selector: %v.", err))
	}
	params.nodeSelector = selector
	if len(params.nodes) == 0 && selector.Empty() && err == nil {
		findings = append(findings, fleetBlock("no_nodes", "Name the nodes to roll through, or give a node label selector."))
	}

	if pattern := p["container"]; pattern != "" {
		if !fleetPatternChars.MatchString(pattern) {
			findings = append(findings, fleetBlock("invalid_pattern", "The container pattern may only contain letters, digits, '.', '_', '-', '*' and '?'."))
		} else {
			params.pattern = fleetGlobToRegexp(pattern)
		}
	}
	labelSelector, err := cluster.ParseLabelSelector(p["container_label"])
	if err != nil {
		findings = append(findings, fleetBlock("invalid_selector", "Container label selector: %v.", err))
	}
	params.labelSelector = labelSelector
	if params.pattern == nil && labelSelector.Empty() && err == nil && p["container"] == "" {
		findings = append(findings, fleetBlock("no_containers", "Give a container name pattern or a label selector (use * to match every container)."))
	}

	if v := p["batch_size"]; v != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 1 || n > fleetMaxBatch {
			findings = append(findings, fleetBlock("invalid_batch", "The batch size must be between 1 and %d.", fleetMaxBatch))
		} else {
			params.batchSize = n
		}
	}
	if v := p["health_timeout"]; v != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < fleetMinHealthTimeout || n > fleetMaxHealthTimeout {
			findings = append(findings, fleetBlock("invalid_timeout", "The health gate timeout must be between %d and %d seconds.", fleetMinHealthTimeout, fleetMaxHealthTimeout))
		} else {
			params.healthTimeout = time.Duration(n) * time.Second
		}
	}
	if p["stop_on_failure"] == "false" {
		params.stopOnFailure = false
	}
	return params, findings
}

func fleetHasBlock(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == SeverityBlock {
			return true
		}
	}
	return false
}

// localFleetContainers lists the hub's own running containers.
func localFleetContainers(ctx context.Context, cli *client.Client) ([]fleetContainer, error) {
	if cli == nil {
		return nil, fmt.Errorf("docker is unavailable")
	}
	listCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	res, err := cli.ContainerList(listCtx, client.ContainerListOptions{})
	if err != nil {
		return nil, err
	}
	var containers []fleetContainer
	for _, item := range res.Items {
		name := item.ID
		if len(item.Names) > 0 {
			name = strings.TrimPrefix(item.Names[0], "/")
		}
		containers = append(containers, fleetContainer{ID: item.ID, Name: name, Image: item.Image, Labels: item.Labels})
	}
	return containers, nil
}

func remoteFleetContainers(nodeID string) []fleetContainer {
	var containers []fleetContainer
	for _, ref := range cluster.ListSpokeContainers() {
		if ref.NodeID == nodeID && ref.State == "running" {
			containers = append(containers, fleetContainer{ID: ref.ID, Name: ref.Name, Image: ref.Image, Labels: ref.Labels})
		}
	}
	return containers
}

// buildFleetPlan works out which containers on which nodes would be restarted,
// and why anything is left out. Findings include blockers (bad input, unknown
// nodes, an empty or oversized selection) and the nodes that are skipped.
func buildFleetPlan(oc OpContext) (fleetPlan, []Finding) {
	params, findings := parseFleetParams(oc.Params)
	plan := fleetPlan{BatchSize: params.batchSize, HealthTimeout: params.healthTimeout, StopOnFailure: params.stopOnFailure}
	if fleetHasBlock(findings) {
		return plan, findings
	}

	spokes := map[string]cluster.NodeStatus{}
	for _, spoke := range cluster.SnapshotSpokes() {
		spokes[spoke.ID] = spoke
	}

	var candidates []string
	if len(params.nodes) > 0 {
		candidates = params.nodes
	} else {
		for id, spoke := range spokes {
			if params.nodeSelector.Matches(spoke.Labels) {
				candidates = append(candidates, id)
			}
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		// The hub's own containers go last: a fleet is rolled out from the edges in.
		li, lj := candidates[i] == NodeID, candidates[j] == NodeID
		if li != lj {
			return lj
		}
		return candidates[i] < candidates[j]
	})

	skip := func(severity, code, node, reason string) {
		findings = append(findings, Finding{Severity: severity, Code: code, Message: fmt.Sprintf("Skipping %s: %s.", node, reason)})
		plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s: %s", node, reason))
	}

	for _, nodeID := range candidates {
		local := nodeID == NodeID
		var containers []fleetContainer
		if local {
			if !params.nodeSelector.Empty() && len(params.nodes) > 0 {
				skip(SeverityInfo, "node_not_selected", nodeID, "the hub has no labels to match the node selector")
				continue
			}
			var err error
			if containers, err = localFleetContainers(oc.Ctx, oc.Cli); err != nil {
				skip(SeverityWarn, "local_unavailable", nodeID, "its Docker daemon could not be read ("+err.Error()+")")
				continue
			}
		} else {
			spoke, known := spokes[nodeID]
			switch {
			case !known:
				findings = append(findings, fleetBlock("unknown_node", "Node %q is not known to this hub.", nodeID))
				continue
			case len(params.nodes) > 0 && !params.nodeSelector.Matches(spoke.Labels):
				skip(SeverityInfo, "node_not_selected", nodeID, "its labels do not match the node selector")
				continue
			case spoke.Maintenance:
				skip(SeverityInfo, "node_maintenance", nodeID, "the node is in maintenance mode")
				continue
			case !spoke.Connected:
				skip(SeverityWarn, "node_offline", nodeID, "the node is offline")
				continue
			case !cluster.SpokeSupports(nodeID, "actions"):
				skip(SeverityWarn, "node_unsupported", nodeID, "the spoke is too old to take actions from the hub")
				continue
			case spoke.Policy != nil && !spoke.Policy["restart"]:
				skip(SeverityWarn, "node_policy", nodeID, "the node does not allow restarts (ALLOW_RESTART is off on it)")
				continue
			}
			containers = remoteFleetContainers(nodeID)
		}

		var matched []fleetContainer
		for _, c := range containers {
			if isLightHouseSelfContainer(c.Name, c.Image) || isExcludedContainer(c.Name, c.Image) {
				continue
			}
			if params.pattern != nil && !params.pattern.MatchString(c.Name) {
				continue
			}
			if !params.labelSelector.Matches(c.Labels) {
				continue
			}
			matched = append(matched, c)
		}
		if len(matched) == 0 {
			continue
		}
		sort.Slice(matched, func(i, j int) bool { return matched[i].Name < matched[j].Name })
		nodePlan := fleetNodePlan{NodeID: nodeID, Local: local}
		for start := 0; start < len(matched); start += params.batchSize {
			end := start + params.batchSize
			if end > len(matched) {
				end = len(matched)
			}
			nodePlan.Batches = append(nodePlan.Batches, matched[start:end])
		}
		plan.Nodes = append(plan.Nodes, nodePlan)
		plan.Total += len(matched)
	}

	switch {
	case plan.Total > fleetMaxContainers:
		findings = append(findings, fleetBlock("too_many_containers", "%d containers match; a rolling restart is limited to %d. Narrow the selection.", plan.Total, fleetMaxContainers))
	case plan.Total == 0 && !fleetHasBlock(findings):
		findings = append(findings, fleetBlock("nothing_to_do", "No running container matches the selection on a node that can be restarted."))
	}
	return plan, findings
}

// describe is the dry-run output: what would be restarted, in which order.
func (p fleetPlan) describe() string {
	var b strings.Builder
	stop := "no"
	if p.StopOnFailure {
		stop = "yes"
	}
	fmt.Fprintf(&b, "Would restart %d container(s) on %d node(s), %d at a time, waiting up to %s for each batch to become healthy; stop on failure: %s.\n",
		p.Total, len(p.Nodes), p.BatchSize, p.HealthTimeout, stop)
	for _, node := range p.Nodes {
		label := node.NodeID
		if node.Local {
			label += " (hub)"
		}
		var batches []string
		for i, batch := range node.Batches {
			names := make([]string, len(batch))
			for j, c := range batch {
				names[j] = c.Name
			}
			batches = append(batches, fmt.Sprintf("batch %d: %s", i+1, strings.Join(names, ", ")))
		}
		fmt.Fprintf(&b, "- %s: %s\n", label, strings.Join(batches, "; "))
	}
	for _, skipped := range p.Skipped {
		fmt.Fprintf(&b, "- skipped %s\n", skipped)
	}
	return strings.TrimSpace(b.String())
}

type fleetHealthState int

const (
	fleetHealthPending fleetHealthState = iota
	fleetHealthOK
	fleetHealthFailed
)

// classifyFleetHealth turns a container's state into the gate's verdict.
func classifyFleetHealth(running bool, status string, exitCode int, health string) (fleetHealthState, string) {
	switch {
	case status == "exited" || status == "dead":
		return fleetHealthFailed, fmt.Sprintf("the container is %s (exit code %d)", status, exitCode)
	case !running:
		return fleetHealthPending, "not running yet (" + status + ")"
	case health == "unhealthy":
		return fleetHealthFailed, "its health check is failing"
	case health == "" || health == "healthy":
		return fleetHealthOK, "running"
	default:
		return fleetHealthPending, "health check " + health
	}
}

type fleetInspectedState struct {
	Running  bool   `json:"Running"`
	Status   string `json:"Status"`
	ExitCode int    `json:"ExitCode"`
	Health   *struct {
		Status string `json:"Status"`
	} `json:"Health"`
}

func fleetHealthFromState(state *fleetInspectedState) (fleetHealthState, string) {
	if state == nil {
		return fleetHealthPending, "no state reported yet"
	}
	health := ""
	if state.Health != nil {
		health = state.Health.Status
	}
	return classifyFleetHealth(state.Running, state.Status, state.ExitCode, health)
}

// inspectFleetHealth asks the container's own node how it is doing.
func inspectFleetHealth(ctx context.Context, cli *client.Client, t *opContainerTarget) (fleetHealthState, string) {
	callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if t.NodeID != "" {
		raw, err := cluster.CallSpoke(callCtx, t.NodeID, "container_inspect", map[string]string{"container_id": t.ID})
		if err != nil {
			return fleetHealthPending, "could not inspect: " + err.Error()
		}
		var result struct {
			Container struct {
				State *fleetInspectedState `json:"State"`
			} `json:"Container"`
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			return fleetHealthPending, "unreadable inspect response"
		}
		return fleetHealthFromState(result.Container.State)
	}
	if cli == nil {
		return fleetHealthPending, "docker is unavailable"
	}
	inspected, err := cli.ContainerInspect(callCtx, t.ID, client.ContainerInspectOptions{})
	if err != nil {
		return fleetHealthPending, "could not inspect: " + err.Error()
	}
	state := inspected.Container.State
	if state == nil {
		return fleetHealthPending, "no state reported yet"
	}
	health := ""
	if state.Health != nil {
		health = string(state.Health.Status)
	}
	return classifyFleetHealth(state.Running, string(state.Status), state.ExitCode, health)
}

type fleetResult struct {
	Node      string `json:"node"`
	Container string `json:"container"`
	Status    string `json:"status"` // "restarted", "failed" or "unhealthy"
	Detail    string `json:"detail,omitempty"`
}

func fleetTarget(node fleetNodePlan, c fleetContainer) *opContainerTarget {
	target := &opContainerTarget{ID: c.ID, Name: c.Name, Image: c.Image, Running: true}
	if !node.Local {
		target.NodeID = node.NodeID
	}
	return target
}

// fleetRestartBatch restarts one batch concurrently and returns a result per
// container.
func fleetRestartBatch(oc OpContext, node fleetNodePlan, batch []fleetContainer) []fleetResult {
	results := make([]fleetResult, len(batch))
	var wg sync.WaitGroup
	for i, c := range batch {
		i, c := i, c
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = fleetResult{Node: node.NodeID, Container: c.Name, Status: "restarted"}
			if err := fleetRestart(oc.Ctx, oc.Cli, fleetTarget(node, c)); err != nil {
				results[i].Status, results[i].Detail = "failed", err.Error()
			}
		}()
	}
	wg.Wait()
	return results
}

// fleetHealthGate waits until every restarted container is running (and healthy,
// where it has a health check). Containers that fail or do not get there in
// time are marked unhealthy.
func fleetHealthGate(oc OpContext, node fleetNodePlan, batch []fleetContainer, results []fleetResult, timeout time.Duration) {
	pending := map[int]bool{}
	for i := range batch {
		if results[i].Status == "restarted" {
			pending[i] = true
		}
	}
	deadline := time.Now().Add(timeout)
	last := map[int]string{}
	for len(pending) > 0 {
		for i := range pending {
			state, detail := fleetHealth(oc.Ctx, oc.Cli, fleetTarget(node, batch[i]))
			last[i] = detail
			switch state {
			case fleetHealthOK:
				delete(pending, i)
			case fleetHealthFailed:
				results[i].Status, results[i].Detail = "unhealthy", detail
				delete(pending, i)
			}
		}
		if len(pending) == 0 {
			return
		}
		if oc.Ctx.Err() != nil || !time.Now().Before(deadline) {
			break
		}
		select {
		case <-oc.Ctx.Done():
		case <-time.After(fleetPollInterval):
		}
	}
	for i := range pending {
		results[i].Status = "unhealthy"
		results[i].Detail = fmt.Sprintf("not healthy within %s (last: %s)", timeout, last[i])
	}
}

func runFleetRollingRestart(oc OpContext) (OpResult, error) {
	plan, findings := buildFleetPlan(oc)
	if fleetHasBlock(findings) {
		return OpResult{}, fmt.Errorf("%s", firstBlockMessage(findings))
	}

	var results []fleetResult
	var skipped []string
	skipped = append(skipped, plan.Skipped...)
	aborted, abortReason := false, ""
	failures := 0

nodes:
	for _, node := range plan.Nodes {
		if !node.Local && cluster.NodeInMaintenance(node.NodeID) {
			skipped = append(skipped, node.NodeID+": the node entered maintenance mode during the rollout")
			continue
		}
		for number, batch := range node.Batches {
			if oc.Ctx.Err() != nil {
				aborted, abortReason = true, "the request was cancelled"
				break nodes
			}
			batchResults := fleetRestartBatch(oc, node, batch)
			fleetHealthGate(oc, node, batch, batchResults, plan.HealthTimeout)
			failed := 0
			for _, r := range batchResults {
				status, detail := "Success", "restarted and healthy"
				if r.Status != "restarted" {
					failed++
					status, detail = "Failed", r.Status+": "+r.Detail
				}
				logAudit(oc.Claims.ID, oc.Actor.Username, "FLEET_RESTART", "Container:"+r.Container+"@"+r.Node, status, auditDetail(oc.Actor, detail))
			}
			results = append(results, batchResults...)
			if failed > 0 {
				failures += failed
				if plan.StopOnFailure {
					aborted = true
					abortReason = fmt.Sprintf("batch %d on %s had %d failure(s)", number+1, node.NodeID, failed)
					break nodes
				}
			}
		}
	}

	restarted := 0
	for _, r := range results {
		if r.Status == "restarted" {
			restarted++
		}
	}
	result := OpResult{
		Message: fmt.Sprintf("Restarted %d of %d container(s) on %d node(s).", restarted, plan.Total, len(plan.Nodes)),
		Data: map[string]interface{}{
			"restarted": restarted, "failed": failures, "planned": plan.Total,
			"aborted": aborted, "results": results, "skipped": skipped,
		},
	}
	switch {
	case aborted:
		return result, fmt.Errorf("rolling restart stopped: %s; %d of %d container(s) were restarted before that", abortReason, restarted, plan.Total)
	case failures > 0:
		return result, fmt.Errorf("rolling restart finished with %d failure(s); %d of %d container(s) were restarted", failures, restarted, plan.Total)
	}
	return result, nil
}
