package main

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"strings"
	"sync"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// policyQuotaMu serialises quota-checked workload creations so concurrent
// creates cannot race past a team's limits.
var policyQuotaMu sync.Mutex

// PolicyQuotaUsage describes a team's live consumption and configured ceilings.
type PolicyQuotaUsage struct {
	TeamID         uint    `json:"team_id"`
	TeamName       string  `json:"team_name"`
	ContainersUsed int     `json:"containers_used"`
	MaxContainers  int     `json:"max_containers"`
	MemoryMBUsed   int64   `json:"memory_mb_used"`
	MaxMemoryMB    int64   `json:"max_memory_mb"`
	CPUCoresUsed   float64 `json:"cpu_cores_used"`
	MaxCPUCores    float64 `json:"max_cpu_cores"`
	VolumesUsed    int     `json:"volumes_used"`
	MaxVolumes     int     `json:"max_volumes"`
}

// PolicyQuotaCheck is the outcome of evaluating new workloads against a team quota.
type PolicyQuotaCheck struct {
	PolicyQuotaUsage
	RequestedContainers int      `json:"requested_containers"`
	RequestedMemoryMB   int64    `json:"requested_memory_mb"`
	RequestedCPUCores   float64  `json:"requested_cpu_cores"`
	RequestedVolumes    int      `json:"requested_volumes"`
	Allowed             bool     `json:"allowed"`
	Exceeded            []string `json:"exceeded,omitempty"`
}

func policyTeamPatterns(team db.Team) []*regexp.Regexp {
	if strings.TrimSpace(team.AllowedContainers) == "" {
		return nil
	}
	return compileVisibilityPatterns(true, team.AllowedContainers, &team)
}

func policyMatchesPatterns(patterns []*regexp.Regexp, name string) bool {
	for _, p := range patterns {
		if p != nil && p.MatchString(name) {
			return true
		}
	}
	return false
}

// policyComputeTeamUsage counts containers, memory, CPU cores, and mounted
// volumes belonging to team from the Docker daemon. If excludeComposeProject is
// non-empty, containers belonging to that compose project are excluded (used
// when re-deploying an existing stack so replaced containers are not double-counted).
func policyComputeTeamUsage(ctx context.Context, cli *client.Client, team db.Team, quota PolicyTeamQuota, excludeComposeProject string) PolicyQuotaUsage {
	usage := PolicyQuotaUsage{
		TeamID:        team.ID,
		TeamName:      team.Name,
		MaxContainers: quota.MaxContainers,
		MaxMemoryMB:   quota.MaxMemoryMB,
		MaxCPUCores:   quota.MaxCPUCores,
		MaxVolumes:    quota.MaxVolumes,
	}
	if cli == nil {
		return usage
	}
	if ctx == nil {
		ctx = context.Background()
	}
	listCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	res, err := cli.ContainerList(listCtx, client.ContainerListOptions{All: true})
	if err != nil {
		return usage
	}

	patterns := policyTeamPatterns(team)
	needInspect := quota.MaxMemoryMB > 0 || quota.MaxCPUCores > 0
	inspected := 0

	for _, ctr := range res.Items {
		name := ""
		if len(ctr.Names) > 0 {
			name = strings.TrimPrefix(ctr.Names[0], "/")
		}
		if isLightHouseSelfContainer(name, ctr.Image) || isExcludedContainer(name, ctr.Image) {
			continue
		}
		if excludeComposeProject != "" && ctr.Labels["com.docker.compose.project"] == excludeComposeProject {
			continue
		}

		owned := false
		own := ResolveOwnership(kindContainer, name, NodeID, ctr.Labels)
		if own.OwnerTeamID != 0 && own.OwnerTeamID == team.ID {
			owned = true
		} else if own.OwnerTeamID == 0 && policyMatchesPatterns(patterns, name) {
			owned = true
		}
		if !owned {
			continue
		}

		usage.ContainersUsed++
		usage.VolumesUsed += len(ctr.Mounts)

		if needInspect && inspected < 100 {
			inspected++
			inspCtx, inspCancel := context.WithTimeout(ctx, 3*time.Second)
			insp, inspErr := cli.ContainerInspect(inspCtx, ctr.ID, client.ContainerInspectOptions{})
			inspCancel()
			if inspErr == nil {
				if hc := insp.Container.HostConfig; hc != nil {
					if hc.Memory > 0 {
						usage.MemoryMBUsed += hc.Memory >> 20
					}
					if hc.NanoCPUs > 0 {
						usage.CPUCoresUsed += float64(hc.NanoCPUs) / 1e9
					}
				}
				if len(ctr.Mounts) == 0 && len(insp.Container.Mounts) > 0 {
					usage.VolumesUsed += len(insp.Container.Mounts)
				}
			}
		}
	}
	usage.CPUCoresUsed = math.Round(usage.CPUCoresUsed*1000) / 1000
	return usage
}

func policyWorkloadRequestedResources(workloads []PolicyWorkload) (containers int, memoryMB int64, cpuCores float64, volumes int) {
	for _, w := range workloads {
		rep := w.Replicas
		if rep <= 0 {
			rep = 1
		}
		containers += rep
		memoryMB += w.MemoryMB * int64(rep)
		cpuCores += w.CPUCores * float64(rep)
		volumes += len(w.Mounts) * rep
	}
	cpuCores = math.Round(cpuCores*1000) / 1000
	return
}

// policyResolveTargetTeam picks the team whose quota applies: explicit workload
// owner team first, then the caller's team.
func policyResolveTargetTeam(claims *UserClaims, workloads []PolicyWorkload) (db.Team, bool) {
	if db.GormDB == nil {
		return db.Team{}, false
	}
	for _, w := range workloads {
		if w.OwnerTeamID > 0 {
			var t db.Team
			if err := db.GormDB.First(&t, w.OwnerTeamID).Error; err == nil {
				return t, true
			}
		}
	}
	if claims != nil && claims.ID > 0 {
		var u db.User
		if err := db.GormDB.Preload("Team").First(&u, claims.ID).Error; err == nil && u.Team != nil {
			return *u.Team, true
		}
	}
	return db.Team{}, false
}

// policyCheckQuota evaluates workloads against the applicable team's quota.
// excludeComposeProject should be set when deploying a compose stack so its own
// existing containers are not counted twice.
func policyCheckQuota(ctx context.Context, cli *client.Client, claims *UserClaims, workloads []PolicyWorkload, excludeComposeProject string) *PolicyQuotaCheck {
	if db.GormDB == nil || len(workloads) == 0 {
		return nil
	}
	team, ok := policyResolveTargetTeam(claims, workloads)
	if !ok {
		return nil
	}
	var quota PolicyTeamQuota
	if err := db.GormDB.Where("team_id = ?", team.ID).First(&quota).Error; err != nil {
		return nil
	}
	if quota.MaxContainers <= 0 && quota.MaxMemoryMB <= 0 && quota.MaxCPUCores <= 0 && quota.MaxVolumes <= 0 {
		return nil
	}

	usage := policyComputeTeamUsage(ctx, cli, team, quota, excludeComposeProject)
	reqC, reqM, reqCPU, reqV := policyWorkloadRequestedResources(workloads)

	check := &PolicyQuotaCheck{
		PolicyQuotaUsage:    usage,
		RequestedContainers: reqC,
		RequestedMemoryMB:   reqM,
		RequestedCPUCores:   reqCPU,
		RequestedVolumes:    reqV,
		Allowed:             true,
	}

	if quota.MaxContainers > 0 && usage.ContainersUsed+reqC > quota.MaxContainers {
		check.Exceeded = append(check.Exceeded, fmt.Sprintf(
			"Team %q container quota exceeded: %d/%d used (+%d requested)",
			team.Name, usage.ContainersUsed, quota.MaxContainers, reqC))
	}
	if quota.MaxMemoryMB > 0 && usage.MemoryMBUsed+reqM > quota.MaxMemoryMB {
		check.Exceeded = append(check.Exceeded, fmt.Sprintf(
			"Team %q memory quota exceeded: %d/%d MB used (+%d MB requested)",
			team.Name, usage.MemoryMBUsed, quota.MaxMemoryMB, reqM))
	}
	if quota.MaxCPUCores > 0 && usage.CPUCoresUsed+reqCPU > quota.MaxCPUCores+1e-6 {
		check.Exceeded = append(check.Exceeded, fmt.Sprintf(
			"Team %q CPU quota exceeded: %.2f/%.2f cores used (+%.2f requested)",
			team.Name, usage.CPUCoresUsed, quota.MaxCPUCores, reqCPU))
	}
	if quota.MaxVolumes > 0 && usage.VolumesUsed+reqV > quota.MaxVolumes {
		check.Exceeded = append(check.Exceeded, fmt.Sprintf(
			"Team %q volume quota exceeded: %d/%d used (+%d requested)",
			team.Name, usage.VolumesUsed, quota.MaxVolumes, reqV))
	}
	if len(check.Exceeded) > 0 {
		check.Allowed = false
	}
	return check
}

// policyEvaluateQuotaDelta checks whether an in-place/recreate container edit
// increases resource usage past the team's quota.
func policyCheckUpdateQuota(ctx context.Context, cli *client.Client, claims *UserClaims, oldW, newW PolicyWorkload) *PolicyQuotaCheck {
	if db.GormDB == nil {
		return nil
	}
	team, ok := policyResolveTargetTeam(claims, []PolicyWorkload{newW})
	if !ok {
		return nil
	}
	var quota PolicyTeamQuota
	if err := db.GormDB.Where("team_id = ?", team.ID).First(&quota).Error; err != nil {
		return nil
	}
	if quota.MaxMemoryMB <= 0 && quota.MaxCPUCores <= 0 && quota.MaxVolumes <= 0 {
		return nil
	}
	usage := policyComputeTeamUsage(ctx, cli, team, quota, "")
	deltaMem := newW.MemoryMB - oldW.MemoryMB
	if deltaMem < 0 {
		deltaMem = 0
	}
	deltaCPU := newW.CPUCores - oldW.CPUCores
	if deltaCPU < 0 {
		deltaCPU = 0
	}
	deltaVol := len(newW.Mounts) - len(oldW.Mounts)
	if deltaVol < 0 {
		deltaVol = 0
	}
	if deltaMem == 0 && deltaCPU == 0 && deltaVol == 0 {
		return nil
	}

	check := &PolicyQuotaCheck{
		PolicyQuotaUsage:  usage,
		RequestedMemoryMB: deltaMem,
		RequestedCPUCores: math.Round(deltaCPU*1000) / 1000,
		RequestedVolumes:  deltaVol,
		Allowed:           true,
	}
	if quota.MaxMemoryMB > 0 && usage.MemoryMBUsed+deltaMem > quota.MaxMemoryMB {
		check.Exceeded = append(check.Exceeded, fmt.Sprintf(
			"Team %q memory quota exceeded: %d/%d MB used (+%d MB increase requested)",
			team.Name, usage.MemoryMBUsed, quota.MaxMemoryMB, deltaMem))
	}
	if quota.MaxCPUCores > 0 && usage.CPUCoresUsed+deltaCPU > quota.MaxCPUCores+1e-6 {
		check.Exceeded = append(check.Exceeded, fmt.Sprintf(
			"Team %q CPU quota exceeded: %.2f/%.2f cores used (+%.2f cores increase requested)",
			team.Name, usage.CPUCoresUsed, quota.MaxCPUCores, deltaCPU))
	}
	if quota.MaxVolumes > 0 && usage.VolumesUsed+deltaVol > quota.MaxVolumes {
		check.Exceeded = append(check.Exceeded, fmt.Sprintf(
			"Team %q volume quota exceeded: %d/%d used (+%d volume increase requested)",
			team.Name, usage.VolumesUsed, quota.MaxVolumes, deltaVol))
	}
	if len(check.Exceeded) > 0 {
		check.Allowed = false
	}
	return check
}

// policySummaryQuotaNote formats quota check failures into policy violations.
func policyQuotaViolations(q *PolicyQuotaCheck) []PolicyViolation {
	if q == nil || q.Allowed {
		return nil
	}
	out := make([]PolicyViolation, 0, len(q.Exceeded))
	for _, msg := range q.Exceeded {
		out = append(out, PolicyViolation{
			RuleID:      "policy.team_quota",
			Title:       "Team resource quota exceeded",
			Effect:      policyEffectDeny,
			Severity:    SeverityBlock,
			Message:     msg,
			Remediation: "Remove unused containers/volumes or ask an administrator to raise the team quota.",
			Workload:    q.TeamName,
		})
	}
	return out
}

// Ensure container package import is used cleanly even if HostConfig helpers evolve.
var _ = container.MountPoint{}
