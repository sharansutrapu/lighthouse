package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// Timing of a recreate. Variables so tests can run it in milliseconds.
var (
	healthPollInterval = time.Second
	// healthStableWindow is how long a container without a healthcheck must keep
	// running before it counts as up: long enough to catch a crash on start.
	healthStableWindow = 3 * time.Second
	rollbackTimeout    = 90 * time.Second
)

const defaultStopTimeout = 30

// Outcomes of a recreate.
const (
	outcomeApplied        = "applied"
	outcomeRolledBack     = "rolled_back"
	outcomeRollbackFailed = "rollback_failed"
	outcomeFailed         = "failed" // nothing was changed
)

type recreateInput struct {
	Old           container.InspectResponse
	NewSpec       ContainerSpec
	KeepOld       bool
	StopTimeout   *int
	HealthTimeout time.Duration
}

type recreateOutcome struct {
	Status       string
	NewID        string
	KeptOldName  string // set when the old container was kept
	Reason       string // why a change was rolled back
	HealthOutput string
	Warnings     []string
	Err          error
}

func dockerMessage(err error) string {
	return truncate(strings.TrimSpace(err.Error()), 400)
}

func hasHealthcheck(cfg *container.Config) bool {
	return cfg != nil && cfg.Healthcheck != nil && len(cfg.Healthcheck.Test) > 0 && cfg.Healthcheck.Test[0] != "NONE"
}

func lastHealthOutput(h *container.Health) string {
	if h == nil || len(h.Log) == 0 {
		return ""
	}
	out := strings.Join(strings.Fields(h.Log[len(h.Log)-1].Output), " ")
	return truncate(out, 200)
}

// waitForHealthy blocks until the container counts as up, or says why not. A
// container with a healthcheck must report healthy; one without must keep
// running for healthStableWindow, so a crash right after start is caught.
func waitForHealthy(ctx context.Context, cli *client.Client, id string, timeout time.Duration) (health string, err error) {
	deadline := time.Now().Add(timeout)
	var upSince time.Time
	for {
		res, inspectErr := cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
		if inspectErr != nil {
			return "", fmt.Errorf("the new container could not be inspected: %s", dockerMessage(inspectErr))
		}
		c := res.Container
		st := c.State
		if st == nil {
			return "", errors.New("the new container reported no state")
		}
		switch {
		case st.Restarting || c.RestartCount > 0:
			return "", fmt.Errorf("the new container keeps restarting (exit code %d)", st.ExitCode)
		case !st.Running:
			reason := fmt.Sprintf("the new container stopped with exit code %d", st.ExitCode)
			if st.Error != "" {
				reason += ": " + truncate(st.Error, 200)
			}
			return "", errors.New(reason)
		}

		if hasHealthcheck(c.Config) {
			if st.Health != nil {
				switch st.Health.Status {
				case container.Healthy:
					return "", nil
				case container.Unhealthy:
					return lastHealthOutput(st.Health), errors.New("the new container reported unhealthy")
				}
			}
		} else {
			if upSince.IsZero() {
				upSince = time.Now()
			}
			if time.Since(upSince) >= healthStableWindow {
				return "", nil
			}
		}

		if time.Now().After(deadline) {
			if hasHealthcheck(c.Config) {
				return lastHealthOutput(st.Health), fmt.Errorf("the new container did not become healthy within %s", formatDurationCompact(timeout))
			}
			return "", fmt.Errorf("the new container did not settle within %s", formatDurationCompact(timeout))
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(healthPollInterval):
		}
	}
}

// recreateRun carries what a recreate has done so far, so a failure can undo
// exactly that.
type recreateRun struct {
	cli        *client.Client
	oldID      string
	oldName    string
	newID      string
	wasRunning bool
	oldStopped bool
	oldRenamed bool
	newStarted bool
}

// rollback removes the new container and puts the old one back as it was. It
// uses its own deadline: the failure being handled may well be a timeout.
func (r *recreateRun) rollback(ctx context.Context, reason string, healthOutput string) recreateOutcome {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	var problems []string

	if r.newStarted {
		quick := 5
		_, _ = r.cli.ContainerStop(rctx, r.newID, client.ContainerStopOptions{Timeout: &quick})
	}
	if _, err := r.cli.ContainerRemove(rctx, r.newID, client.ContainerRemoveOptions{Force: true}); err != nil {
		problems = append(problems, "could not remove the new container: "+dockerMessage(err))
	}
	if r.oldRenamed {
		if _, err := r.cli.ContainerRename(rctx, r.oldID, client.ContainerRenameOptions{NewName: r.oldName}); err != nil {
			problems = append(problems, "could not restore the old name: "+dockerMessage(err))
		}
	}
	if r.wasRunning && (r.oldStopped || r.oldRenamed) {
		if _, err := r.cli.ContainerStart(rctx, r.oldID, client.ContainerStartOptions{}); err != nil {
			problems = append(problems, "could not start the old container again: "+dockerMessage(err))
		}
	}

	out := recreateOutcome{Reason: reason, HealthOutput: healthOutput}
	if len(problems) > 0 {
		out.Status = outcomeRollbackFailed
		out.Err = fmt.Errorf("%s; the rollback also failed (%s)", reason, strings.Join(problems, "; "))
		return out
	}
	out.Status = outcomeRolledBack
	out.Err = fmt.Errorf("rolled back: %s", reason)
	return out
}

// recreateContainer replaces a container with one built from in.NewSpec:
//
//	create the new one under a temporary name (all networks attached),
//	stop the old one, rename it out of the way, give the new one the real name,
//	start it and wait until it is up.
//
// Any failure after the old container was touched restores it. Nothing is
// pulled, and volumes are never removed.
func recreateContainer(ctx context.Context, cli *client.Client, in recreateInput) recreateOutcome {
	old := in.Old
	oldName := strings.TrimPrefix(old.Name, "/")
	stamp := time.Now().Unix()
	tempName := fmt.Sprintf("%s-lh-new-%d", oldName, stamp)
	backupName := fmt.Sprintf("%s-lh-old-%d", oldName, stamp)

	cfg, hc, nc := buildCreateConfig(in.NewSpec, baseFromInspect(old))
	createNC, extras := splitEndpoints(in.NewSpec, nc)
	created, err := cli.ContainerCreate(ctx, client.ContainerCreateOptions{Config: cfg, HostConfig: hc, NetworkingConfig: createNC, Name: tempName})
	if err != nil {
		return recreateOutcome{Status: outcomeFailed, Err: fmt.Errorf("could not create the new container: %s", dockerMessage(err))}
	}

	run := &recreateRun{
		cli: cli, oldID: old.ID, oldName: oldName, newID: created.ID,
		wasRunning: old.State != nil && (old.State.Running || old.State.Restarting),
	}
	fail := func(reason string) recreateOutcome { return run.rollback(ctx, reason, "") }

	for _, ep := range extras {
		if _, err := cli.NetworkConnect(ctx, ep.Name, client.NetworkConnectOptions{Container: created.ID, EndpointConfig: ep.Settings}); err != nil {
			return fail(fmt.Sprintf("could not attach the new container to network %s: %s", ep.Name, dockerMessage(err)))
		}
	}

	if run.wasRunning {
		// Marked before the call: a stop that fails or times out may still have
		// taken effect, and the rollback must then start the old container.
		run.oldStopped = true
		stop := client.ContainerStopOptions{Timeout: in.StopTimeout}
		if _, err := cli.ContainerStop(ctx, old.ID, stop); err != nil {
			return fail("could not stop the old container: " + dockerMessage(err))
		}
	}
	if _, err := cli.ContainerRename(ctx, old.ID, client.ContainerRenameOptions{NewName: backupName}); err != nil {
		return fail("could not move the old container out of the way: " + dockerMessage(err))
	}
	run.oldRenamed = true
	if _, err := cli.ContainerRename(ctx, created.ID, client.ContainerRenameOptions{NewName: in.NewSpec.Name}); err != nil {
		return fail("could not give the new container its name: " + dockerMessage(err))
	}

	healthOutput := ""
	if run.wasRunning {
		if _, err := cli.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
			return fail("the new container failed to start: " + dockerMessage(err))
		}
		run.newStarted = true
		timeout := in.HealthTimeout
		if timeout <= 0 {
			timeout = defaultHealthTimeout
		}
		var gateErr error
		if healthOutput, gateErr = waitForHealthy(ctx, cli, created.ID, timeout); gateErr != nil {
			return run.rollback(ctx, gateErr.Error(), healthOutput)
		}
	}

	out := recreateOutcome{Status: outcomeApplied, NewID: created.ID}
	if in.KeepOld {
		out.KeptOldName = backupName
		// An old container that restarts with the daemon would fight the new
		// one for its ports.
		policy := container.RestartPolicy{Name: container.RestartPolicyDisabled}
		if _, err := cli.ContainerUpdate(ctx, old.ID, client.ContainerUpdateOptions{RestartPolicy: &policy}); err != nil {
			out.Warnings = append(out.Warnings, "could not disable the kept container's restart policy: "+dockerMessage(err))
		}
	} else if _, err := cli.ContainerRemove(ctx, old.ID, client.ContainerRemoveOptions{Force: true}); err != nil {
		out.KeptOldName = backupName
		out.Warnings = append(out.Warnings, fmt.Sprintf("the new container is running, but the old one (%s) could not be removed: %s", backupName, dockerMessage(err)))
	}
	return out
}

// updateInPlace applies the settings `docker update` can change.
func updateInPlace(ctx context.Context, cli *client.Client, id string, old, updated ContainerSpec) ([]string, error) {
	res := container.Resources{}
	if updated.Memory != old.Memory || updated.MemorySwap != old.MemorySwap {
		res.Memory, res.MemorySwap = updated.Memory, updated.MemorySwap
	}
	if updated.CPUShares != old.CPUShares {
		res.CPUShares = updated.CPUShares
	}
	if updated.NanoCPUs != old.NanoCPUs {
		res.NanoCPUs = updated.NanoCPUs
	}
	if updated.PidsLimit != old.PidsLimit {
		limit := updated.PidsLimit
		if limit == 0 {
			limit = -1
		}
		res.PidsLimit = &limit
	}
	opts := client.ContainerUpdateOptions{Resources: &res}
	if updated.RestartPolicy != old.RestartPolicy || updated.RestartMaxRetries != old.RestartMaxRetries {
		opts.RestartPolicy = &container.RestartPolicy{Name: container.RestartPolicyMode(updated.RestartPolicy), MaximumRetryCount: updated.RestartMaxRetries}
	}
	result, err := cli.ContainerUpdate(ctx, id, opts)
	if err != nil {
		return nil, fmt.Errorf("could not update the container: %s", dockerMessage(err))
	}
	return result.Warnings, nil
}
