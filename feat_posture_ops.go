package main

import (
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// Operations behind the one-click posture fixes. Both change a running
// container in place with `docker update`, so they need no recreate. They
// follow container.start's rules: an administrator, or an account with the
// start permission (and the server-wide ALLOW_START switch) on a container it
// may see; the LightHouse container is reachable by administrators only.

func init() {
	RegisterOperation(Operation{
		ID:          "container.set_limits",
		Title:       "Set container resource limits",
		Description: "Set a memory, CPU or process-count limit on a running container without restarting it (docker update).",
		Category:    "container",
		Risk:        OpRiskMedium,
		Params: []OpParam{
			{Name: "container", Label: "Container", Type: "container", Required: true, Help: "Container ID or name"},
			{Name: "memory_mb", Label: "Memory limit (MB)", Type: "int", Help: "At least 6"},
			{Name: "cpus", Label: "CPU limit", Type: "string", Help: "Number of CPUs, e.g. 0.5 or 2"},
			{Name: "pids_limit", Label: "Process limit", Type: "int", Help: "Maximum number of processes"},
		},
		Allowed:   canTuneContainers,
		Authorize: authorizeContainerTuning(func(oc OpContext) error { _, err := parseLimitsParams(oc.Params); return err }),
		Preflight: limitsPreflight,
		Plan:      limitsPlan,
		Run:       limitsRun,
	})

	RegisterOperation(Operation{
		ID:          "container.set_restart_policy",
		Title:       "Set container restart policy",
		Description: "Change what Docker does when a running container exits, without restarting it (docker update).",
		Category:    "container",
		Risk:        OpRiskLow,
		Params: []OpParam{
			{Name: "container", Label: "Container", Type: "container", Required: true, Help: "Container ID or name"},
			{Name: "policy", Label: "Policy", Type: "enum", Required: true, Enum: []string{"no", "always", "unless-stopped", "on-failure"}},
			{Name: "max_retries", Label: "Maximum retries", Type: "int", Help: "Only for on-failure; 0 means unlimited"},
		},
		Allowed:   canTuneContainers,
		Authorize: authorizeContainerTuning(func(oc OpContext) error { _, _, err := parseRestartParams(oc.Params); return err }),
		Preflight: tuningRemotePreflight,
		Plan:      restartPlan,
		Run:       restartRun,
	})
}

func canTuneContainers(c *UserClaims) bool {
	return c.IsAdmin || (c.CanStart && CanStart)
}

// authorizeContainerTuning builds the Authorize of a container-tuning operation
// from its parameter validator.
func authorizeContainerTuning(validate func(OpContext) error) func(OpContext) *accessError {
	return func(oc OpContext) *accessError {
		if !oc.Claims.IsAdmin && !containerActionEnvAllowed("start") {
			return &accessError{Status: http.StatusForbidden, Message: "This action is disabled on this server.", Audit: true}
		}
		if !canTuneContainers(oc.Claims) {
			return &accessError{Status: http.StatusForbidden, Message: "This action is not permitted for this account.", Audit: true}
		}
		if _, aerr := resolveOpContainer(oc, "start"); aerr != nil {
			return aerr
		}
		if err := validate(oc); err != nil {
			return &accessError{Status: http.StatusBadRequest, Message: err.Error()}
		}
		return nil
	}
}

const (
	minLimitMemoryMB = 6 // the smallest limit Docker accepts
	maxLimitMemoryMB = 1 << 22
	maxLimitPids     = 4194304 // the Linux pid_max ceiling
	maxLimitCPUs     = 1024
)

// limitsRequest is the validated input of container.set_limits; a zero field
// means "leave as is".
type limitsRequest struct {
	MemoryMB int64
	NanoCPUs int64
	Pids     int64
}

func parseLimitsParams(params map[string]string) (limitsRequest, error) {
	var req limitsRequest
	if v := params["memory_mb"]; v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < minLimitMemoryMB || n > maxLimitMemoryMB {
			return req, fmt.Errorf("memory_mb must be between %d and %d", minLimitMemoryMB, maxLimitMemoryMB)
		}
		req.MemoryMB = n
	}
	if v := params["cpus"]; v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0.01 || f > maxLimitCPUs {
			return req, fmt.Errorf("cpus must be a number between 0.01 and %d", maxLimitCPUs)
		}
		req.NanoCPUs = int64(math.Round(f * 1e9))
	}
	if v := params["pids_limit"]; v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 || n > maxLimitPids {
			return req, fmt.Errorf("pids_limit must be between 1 and %d", maxLimitPids)
		}
		req.Pids = n
	}
	if req == (limitsRequest{}) {
		return req, fmt.Errorf("set at least one of memory_mb, cpus or pids_limit")
	}
	return req, nil
}

func parseRestartParams(params map[string]string) (container.RestartPolicyMode, int, error) {
	mode := container.RestartPolicyMode(params["policy"])
	retries := 0
	if v := params["max_retries"]; v != "" {
		if mode != container.RestartPolicyOnFailure {
			return "", 0, fmt.Errorf("max_retries only applies to the on-failure policy")
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 10000 {
			return "", 0, fmt.Errorf("max_retries must be between 0 and 10000")
		}
		retries = n
	}
	if err := container.ValidateRestartPolicy(container.RestartPolicy{Name: mode, MaximumRetryCount: retries}); err != nil {
		return "", 0, err
	}
	return mode, retries, nil
}

// tuningRemotePreflight blocks changes to containers on remote nodes: there is
// no spoke command for them yet.
func tuningRemotePreflight(oc OpContext) []Finding {
	target, aerr := resolveOpContainer(oc, "start")
	if aerr != nil || target == nil {
		return nil
	}
	if target.NodeID != "" {
		return []Finding{{Severity: SeverityBlock, Code: "remote_node", Message: fmt.Sprintf("%s runs on node %s; this change can only be made on the node itself.", target.Name, target.NodeID)}}
	}
	return nil
}

func limitsPreflight(oc OpContext) []Finding {
	findings := tuningRemotePreflight(oc)
	if len(findings) > 0 {
		return findings
	}
	target, aerr := resolveOpContainer(oc, "start")
	if aerr != nil || target == nil {
		return nil
	}
	if isLightHouseSelfContainer(target.Name, target.Image) {
		findings = append(findings, Finding{Severity: SeverityWarn, Code: "platform_container", Message: "This is the LightHouse container: a limit that is too low can stop LightHouse itself."})
	}
	req, err := parseLimitsParams(oc.Params)
	if err != nil {
		return findings
	}
	if used := postureLiveMemory(target.ID); req.MemoryMB > 0 && used > 0 && req.MemoryMB*(1<<20) < used {
		findings = append(findings, Finding{
			Severity: SeverityBlock, Code: "below_usage", Overridable: true,
			Message: fmt.Sprintf("The new memory limit (%d MB) is below the container's current use (%d MB); it would likely be killed.", req.MemoryMB, used>>20),
		})
	}
	return findings
}

func limitsPlan(oc OpContext) (string, error) {
	target, aerr := resolveOpContainer(oc, "start")
	if aerr != nil {
		return "", fmt.Errorf("%s", aerr.Message)
	}
	req, err := parseLimitsParams(oc.Params)
	if err != nil {
		return "", err
	}
	cur := currentTuning(oc, target.ID)
	var changes []string
	if req.MemoryMB > 0 {
		changes = append(changes, fmt.Sprintf("memory %s -> %d MB", cur.memory(), req.MemoryMB))
	}
	if req.NanoCPUs > 0 {
		changes = append(changes, fmt.Sprintf("CPUs %s -> %s", cur.cpus(), formatCPUs(req.NanoCPUs)))
	}
	if req.Pids > 0 {
		changes = append(changes, fmt.Sprintf("processes %s -> %d", cur.pids(), req.Pids))
	}
	return fmt.Sprintf("Would update %s in place (no restart): %s.", target.Name, strings.Join(changes, ", ")), nil
}

func limitsRun(oc OpContext) (OpResult, error) {
	target, aerr := resolveOpContainer(oc, "start")
	if aerr != nil {
		return OpResult{}, fmt.Errorf("%s", aerr.Message)
	}
	req, err := parseLimitsParams(oc.Params)
	if err != nil {
		return OpResult{}, err
	}
	if target.NodeID != "" || oc.Cli == nil {
		return OpResult{}, fmt.Errorf("docker is unavailable for this container")
	}

	res := container.Resources{}
	if req.MemoryMB > 0 {
		res.Memory = req.MemoryMB << 20
		// A finite swap limit below the new memory limit is rejected by Docker,
		// so keep it consistent (twice the memory, Docker's own default).
		if cur := currentTuning(oc, target.ID); cur.swap > 0 && cur.swap < res.Memory {
			res.MemorySwap = res.Memory * 2
		}
	}
	if req.NanoCPUs > 0 {
		res.NanoCPUs = req.NanoCPUs
	}
	if req.Pids > 0 {
		res.PidsLimit = &req.Pids
	}
	upd, err := oc.Cli.ContainerUpdate(oc.Ctx, target.ID, client.ContainerUpdateOptions{Resources: &res})
	if err != nil {
		return OpResult{}, fmt.Errorf("docker update failed: %w", err)
	}
	return OpResult{
		Message: fmt.Sprintf("Updated resource limits of %s", target.Name),
		Data:    map[string]interface{}{"container": target.Name, "id": target.ID, "warnings": upd.Warnings},
	}, nil
}

func restartPlan(oc OpContext) (string, error) {
	target, aerr := resolveOpContainer(oc, "start")
	if aerr != nil {
		return "", fmt.Errorf("%s", aerr.Message)
	}
	mode, retries, err := parseRestartParams(oc.Params)
	if err != nil {
		return "", err
	}
	cur := currentTuning(oc, target.ID)
	to := string(mode)
	if retries > 0 {
		to += fmt.Sprintf(" (up to %d retries)", retries)
	}
	return fmt.Sprintf("Would change the restart policy of %s from %q to %s in place (no restart).", target.Name, cur.restart, to), nil
}

func restartRun(oc OpContext) (OpResult, error) {
	target, aerr := resolveOpContainer(oc, "start")
	if aerr != nil {
		return OpResult{}, fmt.Errorf("%s", aerr.Message)
	}
	mode, retries, err := parseRestartParams(oc.Params)
	if err != nil {
		return OpResult{}, err
	}
	if target.NodeID != "" || oc.Cli == nil {
		return OpResult{}, fmt.Errorf("docker is unavailable for this container")
	}
	upd, err := oc.Cli.ContainerUpdate(oc.Ctx, target.ID, client.ContainerUpdateOptions{
		RestartPolicy: &container.RestartPolicy{Name: mode, MaximumRetryCount: retries},
	})
	if err != nil {
		return OpResult{}, fmt.Errorf("docker update failed: %w", err)
	}
	return OpResult{
		Message: fmt.Sprintf("Set restart policy of %s to %s", target.Name, mode),
		Data:    map[string]interface{}{"container": target.Name, "id": target.ID, "warnings": upd.Warnings},
	}, nil
}

// tuningState is a container's current limits, read for plans and swap handling.
type tuningState struct {
	known    bool
	mem      int64
	swap     int64
	nanoCPUs int64
	pidsMax  int64
	restart  string
}

func currentTuning(oc OpContext, id string) tuningState {
	if oc.Cli == nil {
		return tuningState{}
	}
	insp, err := oc.Cli.ContainerInspect(oc.Ctx, id, client.ContainerInspectOptions{})
	if err != nil || insp.Container.HostConfig == nil {
		return tuningState{}
	}
	hc := insp.Container.HostConfig
	st := tuningState{known: true, mem: hc.Memory, swap: hc.MemorySwap, nanoCPUs: hc.NanoCPUs, restart: string(hc.RestartPolicy.Name)}
	if hc.PidsLimit != nil {
		st.pidsMax = *hc.PidsLimit
	}
	return st
}

func (s tuningState) memory() string {
	if !s.known || s.mem == 0 {
		return "unlimited"
	}
	return fmt.Sprintf("%d MB", s.mem>>20)
}

func (s tuningState) cpus() string {
	if !s.known || s.nanoCPUs == 0 {
		return "unlimited"
	}
	return formatCPUs(s.nanoCPUs)
}

func (s tuningState) pids() string {
	if !s.known || s.pidsMax <= 0 {
		return "unlimited"
	}
	return strconv.FormatInt(s.pidsMax, 10)
}

func formatCPUs(nano int64) string {
	return strconv.FormatFloat(float64(nano)/1e9, 'f', -1, 64)
}
