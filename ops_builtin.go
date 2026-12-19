package main

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/moby/moby/client"
)

// The built-in operations: lifecycle actions on containers and compose stacks.
// They enforce exactly the rules of the REST endpoints they mirror (per-action
// permission, server-wide ALLOW_* toggles, container visibility, protection of
// the LightHouse container) so that going through the operation pipeline never
// grants more than going through the UI.

func init() {
	for _, action := range []string{"start", "stop", "restart", "remove"} {
		registerContainerOperation(action)
	}
	registerStackOperation("deploy", "Deploy stack", OpRiskMedium, []string{"up", "-d", "--remove-orphans"}, "running",
		func(c *UserClaims) bool { return c.IsAdmin || c.CanCreateDeployments }, func() bool { return CanStart })
	registerStackOperation("stop", "Stop stack", OpRiskMedium, []string{"stop"}, "stopped",
		func(c *UserClaims) bool { return c.IsAdmin || c.CanStop }, func() bool { return CanStop })
	registerStackOperation("restart", "Restart stack", OpRiskMedium, []string{"restart"}, "running",
		func(c *UserClaims) bool { return c.IsAdmin || c.CanRestart }, func() bool { return CanRestart })
	registerStackOperation("down", "Take stack down", OpRiskHigh, []string{"down"}, "stopped",
		func(c *UserClaims) bool { return c.IsAdmin || c.CanDeleteDeployments }, func() bool { return CanDelete })
}

// ─── containers ───────────────────────────────────────────────────────────────

type opContainerTarget struct {
	ID      string
	Name    string
	Image   string
	NodeID  string // non-empty when the container lives on a spoke
	Running bool
}

func claimsAllowContainerAction(c *UserClaims, action string) bool {
	if c.IsAdmin {
		return true
	}
	switch action {
	case "start":
		return c.CanStart
	case "stop":
		return c.CanStop
	case "restart":
		return c.CanRestart
	case "remove":
		return c.CanDelete
	}
	return false
}

// resolveOpContainer finds the container an operation targets and enforces
// visibility. Remote (spoke) containers are recognised in hub mode.
func resolveOpContainer(oc OpContext, action string) (*opContainerTarget, *accessError) {
	id := oc.Params["container"]
	if !isValidContainerID(id) {
		return nil, &accessError{Status: http.StatusBadRequest, Message: "Invalid container ID format"}
	}
	c := oc.Claims

	if LighthouseMode == "hub" {
		if nodeID, name, image, ok := cluster.FindSpokeContainer(id); ok {
			if inspectContainerExcluded(c.IsAdmin, name, image) {
				return nil, &accessError{Status: http.StatusNotFound, Message: "Container not found"}
			}
			if isLightHouseSelfContainer(name, image) && (action == "stop" || action == "remove") {
				return nil, &accessError{Status: http.StatusForbidden, Message: "Cannot stop or remove the LightHouse platform container."}
			}
			if !c.IsAdmin && (isLightHouseSelfContainer(name, image) || !matchesAuthorizedContainer(c.ID, name)) {
				return nil, &accessError{Status: http.StatusForbidden, Message: "Security Restriction: You are not authorized to interact with this container resource.", Audit: true}
			}
			return &opContainerTarget{ID: id, Name: name, Image: image, NodeID: nodeID, Running: true}, nil
		}
	}

	ref, aerr := resolveVisibleContainer(oc.Ctx, oc.Cli, c.ID, c.IsAdmin, true, id)
	if aerr != nil {
		return nil, aerr
	}
	if isLightHouseSelfContainer(ref.Name, ref.Image) && (action == "stop" || action == "remove") {
		return nil, &accessError{Status: http.StatusForbidden, Message: "Cannot stop or remove the LightHouse platform container."}
	}
	return &opContainerTarget{ID: ref.ID, Name: ref.Name, Image: ref.Image, Running: ref.Running}, nil
}

func registerContainerOperation(action string) {
	title := map[string]string{"start": "Start container", "stop": "Stop container", "restart": "Restart container", "remove": "Remove container"}[action]
	risk := map[string]OpRisk{"start": OpRiskLow, "stop": OpRiskMedium, "restart": OpRiskMedium, "remove": OpRiskHigh}[action]
	params := []OpParam{{Name: "container", Label: "Container", Type: "container", Required: true, Help: "Container ID or name"}}
	if action == "remove" {
		params = append(params, OpParam{Name: "force", Label: "Force", Type: "bool", Help: "Remove even if the container is running"})
	}

	RegisterOperation(Operation{
		ID:          "container." + action,
		Title:       title,
		Description: title + " through the audited operation pipeline.",
		Category:    "container",
		Risk:        risk,
		Params:      params,
		Allowed:     func(c *UserClaims) bool { return claimsAllowContainerAction(c, action) && (c.IsAdmin || containerActionEnvAllowed(action)) },
		Authorize: func(oc OpContext) *accessError {
			if !oc.Claims.IsAdmin && !containerActionEnvAllowed(action) {
				return &accessError{Status: http.StatusForbidden, Message: "This action is disabled on this server.", Audit: true}
			}
			if !claimsAllowContainerAction(oc.Claims, action) {
				return &accessError{Status: http.StatusForbidden, Message: "This action is not permitted for this account.", Audit: true}
			}
			_, aerr := resolveOpContainer(oc, action)
			return aerr
		},
		Preflight: func(oc OpContext) []Finding {
			if action != "remove" || oc.Params["force"] == "true" {
				return nil
			}
			target, aerr := resolveOpContainer(oc, action)
			if aerr != nil || target == nil || !target.Running {
				return nil
			}
			return []Finding{{Severity: SeverityBlock, Code: "container_running", Message: fmt.Sprintf("%s is running; stop it first or choose force.", target.Name)}}
		},
		Plan: func(oc OpContext) (string, error) {
			target, aerr := resolveOpContainer(oc, action)
			if aerr != nil {
				return "", fmt.Errorf("%s", aerr.Message)
			}
			return fmt.Sprintf("Would %s container %s (image %s).", action, target.Name, target.Image), nil
		},
		Run: func(oc OpContext) (OpResult, error) {
			target, aerr := resolveOpContainer(oc, action)
			if aerr != nil {
				return OpResult{}, fmt.Errorf("%s", aerr.Message)
			}
			kept := prepareBinContainer(oc.Ctx, oc.Cli, target.ID, action == "remove" && target.NodeID == "")
			if err := performContainerAction(oc.Ctx, oc.Cli, target, action, oc.Params["force"] == "true"); err != nil {
				return OpResult{}, err
			}
			kept.Save(oc.Claims.ID, oc.Actor.Username)
			return OpResult{
				Message: fmt.Sprintf("%s: %s", title, target.Name),
				Data:    map[string]interface{}{"container": target.Name, "id": target.ID},
			}, nil
		},
	})
}

func performContainerAction(ctx context.Context, cli *client.Client, t *opContainerTarget, action string, force bool) error {
	if t.NodeID != "" {
		callCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
		defer cancel()
		_, err := cluster.CallSpoke(callCtx, t.NodeID, "container_action", map[string]string{"container_id": t.ID, "action": action})
		return err
	}
	if cli == nil {
		return fmt.Errorf("docker is unavailable")
	}
	timeout := 60
	switch action {
	case "start":
		_, err := cli.ContainerStart(ctx, t.ID, client.ContainerStartOptions{})
		return err
	case "stop":
		_, err := cli.ContainerStop(ctx, t.ID, client.ContainerStopOptions{Timeout: &timeout})
		return err
	case "restart":
		_, err := cli.ContainerRestart(ctx, t.ID, client.ContainerRestartOptions{Timeout: &timeout})
		return err
	case "remove":
		_, err := cli.ContainerRemove(ctx, t.ID, client.ContainerRemoveOptions{Force: force})
		return err
	}
	return fmt.Errorf("unsupported action %q", action)
}

// ─── compose stacks ───────────────────────────────────────────────────────────

// findStackParam resolves a stack by name or numeric ID.
func findStackParam(v string) (db.Stack, error) {
	var stack db.Stack
	if id, ok := parseUintParam(v); ok {
		if err := db.GormDB.First(&stack, id).Error; err == nil {
			return stack, nil
		}
	}
	if err := db.GormDB.Where("name = ?", v).First(&stack).Error; err != nil {
		return stack, fmt.Errorf("stack not found")
	}
	return stack, nil
}

func registerStackOperation(verb, title string, risk OpRisk, composeArgs []string, resultStatus string, allowed func(*UserClaims) bool, envGate func() bool) {
	// The REST deploy endpoint refuses everyone, admins included, when
	// ALLOW_START is off; the other stack endpoints let admins through.
	gateApplies := func(c *UserClaims) bool { return !c.IsAdmin || verb == "deploy" }
	RegisterOperation(Operation{
		ID:          "stack." + verb,
		Title:       title,
		Description: title + " (docker compose " + strings.Join(composeArgs, " ") + ").",
		Category:    "stack",
		Risk:        risk,
		Params:      []OpParam{{Name: "stack", Label: "Stack", Type: "stack", Required: true, Help: "Stack name or ID"}},
		Allowed:     func(c *UserClaims) bool { return allowed(c) && (!gateApplies(c) || envGate()) },
		Authorize: func(oc OpContext) *accessError {
			if !allowed(oc.Claims) {
				return &accessError{Status: http.StatusForbidden, Message: "Permission denied", Audit: true}
			}
			if gateApplies(oc.Claims) && !envGate() {
				return &accessError{Status: http.StatusForbidden, Message: "This action is disabled on this server.", Audit: true}
			}
			stack, err := findStackParam(oc.Params["stack"])
			if err != nil {
				return &accessError{Status: http.StatusNotFound, Message: "Stack not found"}
			}
			// Like the REST stop and restart endpoints, a non-admin is limited to stacks matching their visibility patterns.
			if (verb == "stop" || verb == "restart") && !oc.Claims.IsAdmin && !matchesAuthorizedContainer(oc.Claims.ID, stack.Name) {
				return &accessError{Status: http.StatusForbidden, Message: "Access denied to this stack", Audit: true}
			}
			return nil
		},
		Preflight: func(oc OpContext) []Finding {
			stack, err := findStackParam(oc.Params["stack"])
			if err != nil || verb != "deploy" {
				return nil
			}
			if strings.TrimSpace(stack.ComposeContent) == "" {
				return []Finding{{Severity: SeverityBlock, Code: "empty_compose", Message: "The stack has no compose definition."}}
			}
			return PreflightStackAs(oc.Ctx, oc.Cli, oc.Claims, stack.Name, stack.ComposeContent, stack.EnvContent, &stack)
		},
		Plan: func(oc OpContext) (string, error) {
			stack, err := findStackParam(oc.Params["stack"])
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("Would run docker compose %s for stack %s.", strings.Join(composeArgs, " "), stack.Name), nil
		},
		Resource: func(p map[string]string) string { return "Stack:" + p["stack"] },
		Run: func(oc OpContext) (OpResult, error) {
			stack, err := findStackParam(oc.Params["stack"])
			if err != nil {
				return OpResult{}, err
			}
			out, runErr := composeRunner(stack.Name, stack.ComposeContent, stack.EnvContent, composeArgs...)
			if runErr != nil {
				if verb == "deploy" {
					db.GormDB.Model(&stack).Update("status", "failed")
				}
				return OpResult{Data: map[string]interface{}{"output": string(out)}}, fmt.Errorf("docker compose %s failed: %s", verb, strings.TrimSpace(string(out)))
			}
			db.GormDB.Model(&stack).Update("status", resultStatus)
			if verb == "deploy" {
				recordStackDeploy(stack, oc.Actor.UserID, oc.Actor.Username)
			}
			return OpResult{
				Message: fmt.Sprintf("%s: %s", title, stack.Name),
				Data:    map[string]interface{}{"stack": stack.Name, "stack_id": strconv.Itoa(int(stack.ID)), "output": string(out)},
			}, nil
		},
	})
}
