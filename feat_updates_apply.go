package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/registry"
	"github.com/moby/moby/client"
)

const (
	updatesOpContainerUpdate = "container.update_image"
	updatesOpStackUpdate     = "stack.update_images"
)

// Testable hooks for backup, alerts, and clock.
var (
	updatesBackupBeforeChange = BackupBeforeChange
	updatesEmitAlert          = func(eventType, subject, details string) {
		alerts.Global.TriggerContainerEvent(eventType, subject, details)
	}
	updatesNow = time.Now
)

func init() {
	allowedContainer := func(c *UserClaims) bool { return c.IsAdmin || (c.CanStart && CanStart) }
	allowedStack := func(c *UserClaims) bool { return c.IsAdmin || (c.CanCreateDeployments && CanStart) }

	RegisterOperation(Operation{
		ID:          updatesOpContainerUpdate,
		Title:       "Update container image",
		Description: "Pull the latest image for a container, evaluate the vulnerability gate, redeploy through Compose (if stack-managed) or recreate with full network/volume preservation, verify health, and roll back automatically on failure.",
		Category:    "container",
		Risk:        OpRiskHigh,
		Params: []OpParam{
			{Name: "container", Label: "Container", Type: "container", Required: true, Help: "Container ID or name"},
			{Name: "digest", Label: "Expected digest", Type: "string", Help: "Optional target digest (sha256:...)"},
			{Name: "health_timeout", Label: "Health timeout (s)", Type: "int", Help: "Seconds to wait for running + healthy (default from policy or 60)"},
			{Name: "stop_timeout", Label: "Stop timeout (s)", Type: "int", Help: "Seconds to wait for graceful stop (default 30)"},
			{Name: "keep_old", Label: "Keep old container", Type: "bool", Help: "Keep replaced container (stopped) after health gate passes"},
			{Name: "accept_anonymous_volume_loss", Label: "Accept anonymous volume loss", Type: "bool", Help: "Allow recreating even if anonymous volumes exist"},
			{Name: "ignore_gate", Label: "Ignore vulnerability gate", Type: "bool", Help: "Admin-only override for vulnerability gate blocks"},
			{Name: "trigger", Label: "Trigger source", Type: "string", Help: "manual, schedule, or approval"},
		},
		Allowed:   allowedContainer,
		Authorize: authorizeContainerUpdate,
		Preflight: preflightContainerUpdate,
		Plan:      planContainerUpdate,
		Run:       runContainerUpdate,
	})

	RegisterOperation(Operation{
		ID:          updatesOpStackUpdate,
		Title:       "Update stack images",
		Description: "Pull updated images for a Compose stack, evaluate vulnerability gates, redeploy via Docker Compose preserving networks and volumes, and verify service health.",
		Category:    "stack",
		Risk:        OpRiskHigh,
		Params: []OpParam{
			{Name: "stack", Label: "Stack", Type: "stack", Required: true, Help: "Stack name or ID"},
			{Name: "health_timeout", Label: "Health timeout (s)", Type: "int", Help: "Seconds to wait for services to become healthy (default 60)"},
			{Name: "ignore_gate", Label: "Ignore vulnerability gate", Type: "bool", Help: "Admin-only override for vulnerability gate blocks"},
		},
		Allowed:   allowedStack,
		Authorize: authorizeStackUpdate,
		Preflight: preflightStackUpdate,
		Plan:      planStackUpdate,
		Run:       runStackUpdate,
	})
}

func updatesCanRunContainerUpdate(c *UserClaims) *accessError {
	if c == nil {
		return &accessError{Status: http.StatusUnauthorized, Message: "Authentication required"}
	}
	if !c.IsAdmin && !c.CanStart {
		return &accessError{Status: http.StatusForbidden, Message: "This action is not permitted for this account.", Audit: true}
	}
	if !c.IsAdmin && !CanStart {
		return &accessError{Status: http.StatusForbidden, Message: "Container updates are disabled on this server (ALLOW_START=false).", Audit: true}
	}
	return nil
}

func authorizeContainerUpdate(oc OpContext) *accessError {
	if aerr := updatesCanRunContainerUpdate(oc.Claims); aerr != nil {
		return aerr
	}
	ctx, cancel := context.WithTimeout(oc.Ctx, 20*time.Second)
	defer cancel()
	t, aerr := resolveEditorTarget(ctx, oc.Cli, oc.Claims, oc.Params["container"])
	if aerr != nil {
		return aerr
	}
	if t.NodeID != "" {
		return remoteEditingError()
	}
	if t.Platform {
		return &accessError{Status: http.StatusForbidden, Message: "The LightHouse platform container cannot be updated via the container updater.", Audit: true}
	}
	if _, err := paramSeconds(oc.Params, "health_timeout", 5, 600, updatesDefaultHealthTimeout); err != nil {
		return &accessError{Status: http.StatusBadRequest, Message: err.Error()}
	}
	if _, err := paramSeconds(oc.Params, "stop_timeout", 0, 600, updatesDefaultStopTimeout); err != nil {
		return &accessError{Status: http.StatusBadRequest, Message: err.Error()}
	}
	if oc.Params["ignore_gate"] == "true" && !oc.Claims.IsAdmin {
		return &accessError{Status: http.StatusForbidden, Message: "Only an administrator may bypass the vulnerability gate.", Audit: true}
	}
	return nil
}

func findManagedStack(nameOrID string) (*db.Stack, bool) {
	if db.GormDB == nil || strings.TrimSpace(nameOrID) == "" {
		return nil, false
	}
	var stack db.Stack
	if id, ok := parseUintParam(nameOrID); ok {
		if err := db.GormDB.First(&stack, id).Error; err == nil {
			return &stack, true
		}
	}
	if err := db.GormDB.Where("LOWER(name) = ?", strings.ToLower(strings.TrimSpace(nameOrID))).First(&stack).Error; err == nil {
		return &stack, true
	}
	return nil, false
}

func preflightContainerUpdate(oc OpContext) []Finding {
	t, aerr := resolveEditorTarget(oc.Ctx, oc.Cli, oc.Claims, oc.Params["container"])
	if aerr != nil {
		return []Finding{{Severity: SeverityBlock, Code: "unavailable", Message: aerr.Message}}
	}
	if t.Platform {
		return []Finding{{Severity: SeverityBlock, Code: "platform_container", Message: "The LightHouse platform container cannot be updated here."}}
	}
	ctx, cancel := context.WithTimeout(oc.Ctx, 20*time.Second)
	defer cancel()
	insp, err := oc.Cli.ContainerInspect(ctx, t.ID, client.ContainerInspectOptions{})
	if err != nil {
		return []Finding{{Severity: SeverityBlock, Code: "unavailable", Message: "Container not found"}}
	}

	var findings []Finding
	stackName := composeProject(insp.Container.Config)
	labels := map[string]string{}
	if insp.Container.Config != nil && insp.Container.Config.Labels != nil {
		labels = insp.Container.Config.Labels
	}
	pol := resolveUpdatePolicy(t.Name, stackName, labels, loadAllUpdatePolicies())

	if win, held := updatesIsHeldAt(t.Name, labels[automationEnvLabel], updatesNow()); held {
		findings = append(findings, Finding{
			Severity:    SeverityBlock,
			Code:        "updates_held",
			Overridable: true,
			Message:     fmt.Sprintf("Updates are currently held by maintenance window %q.", win.Name),
		})
	}

	_, managedStack := findManagedStack(stackName)
	if !managedStack {
		opts := planOptions{
			AcceptAnonymousLoss: oc.Params["accept_anonymous_volume_loss"] == "true",
			ForceRecreate:       true,
		}
		_, unsupported := specFromInspectFull(insp.Container)
		findings = append(findings, structuralFindings(insp.Container, unsupported, opts)...)
	} else {
		findings = append(findings, Finding{
			Severity: SeverityInfo,
			Code:     "compose_stack_redeploy",
			Message:  fmt.Sprintf("%s is managed by stack %q and will be redeployed through Compose.", t.Name, stackName),
		})
	}

	if pol.RequireScan && oc.Params["ignore_gate"] != "true" {
		imageName := ""
		if insp.Container.Config != nil {
			imageName = insp.Container.Config.Image
		}
		targetDigest := strings.TrimSpace(oc.Params["digest"])
		gs := updatesEvaluateGate(ctx, imageName, imageName, targetDigest, true, false)
		if !gs.Allowed {
			for _, r := range gs.Decision.Reasons {
				// In dry-run preflight before pulling, an unscanned new tag is a warning unless a scan for the target digest already failed.
				if r.Code == "not_scanned" && targetDigest == "" {
					findings = append(findings, Finding{
						Severity: SeverityWarn,
						Code:     "scan_required",
						Message:  "A vulnerability scan will be required on the pulled image before applying.",
					})
					continue
				}
				findings = append(findings, Finding{
					Severity:    SeverityBlock,
					Code:        "vulnerability_gate:" + r.Code,
					Overridable: true,
					Message:     r.Message,
				})
			}
		}
	}

	return findings
}

func planContainerUpdate(oc OpContext) (string, error) {
	ctx, cancel := context.WithTimeout(oc.Ctx, 20*time.Second)
	defer cancel()
	t, aerr := resolveEditorTarget(ctx, oc.Cli, oc.Claims, oc.Params["container"])
	if aerr != nil {
		return "", aerr
	}
	insp, err := oc.Cli.ContainerInspect(ctx, t.ID, client.ContainerInspectOptions{})
	if err != nil {
		return "", errors.New("container not found")
	}
	imageName := ""
	var labels map[string]string
	if insp.Container.Config != nil {
		imageName = insp.Container.Config.Image
		labels = insp.Container.Config.Labels
	}
	stackName := composeProject(insp.Container.Config)
	pol := resolveUpdatePolicy(t.Name, stackName, labels, loadAllUpdatePolicies())
	healthTimeout := pol.HealthTimeoutSeconds
	if oc.Params["health_timeout"] != "" {
		healthTimeout, _ = paramSeconds(oc.Params, "health_timeout", 5, 600, pol.HealthTimeoutSeconds)
	}
	if _, managed := findManagedStack(stackName); managed {
		return fmt.Sprintf("Would pull %s, evaluate policy (%s), redeploy stack %s, and verify %s health within %ds.", imageName, pol.Mode, stackName, t.Name, healthTimeout), nil
	}
	return fmt.Sprintf("Would pull %s, evaluate policy (%s), recreate container %s preserving networks/volumes, and verify health within %ds (automatic rollback on failure).", imageName, pol.Mode, t.Name, healthTimeout), nil
}

// updatesPullImageWithAuth pulls imageRef using exact-host-matched registry
// credentials (fixing the S-08 HasPrefix bug).
func updatesPullImageWithAuth(ctx context.Context, cli *client.Client, imageRef string) error {
	pullOpts := client.ImagePullOptions{}
	if db.GormDB != nil {
		var registries []db.Registry
		_ = db.GormDB.Find(&registries).Error
		if reg := updatesMatchRegistry(imageRef, registries); reg != nil && reg.Username != "" {
			// The registry credential travels only in the pull request header.
			authConfig := registry.AuthConfig{ // #nosec G117
				Username:      reg.Username,
				Password:      reg.Password,
				ServerAddress: reg.URL,
			}
			if encoded, err := json.Marshal(authConfig); err == nil {
				pullOpts.RegistryAuth = base64.URLEncoding.EncodeToString(encoded)
			}
		}
	}
	reader, err := cli.ImagePull(ctx, imageRef, pullOpts)
	if err != nil {
		return err
	}
	defer reader.Close()
	// A pull that fails after it started reports the failure inside the stream.
	dec := json.NewDecoder(reader)
	for {
		var msg struct {
			Error string `json:"error"`
		}
		if err := dec.Decode(&msg); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if msg.Error != "" {
			return errors.New(msg.Error)
		}
	}
}

func runContainerUpdate(oc OpContext) (OpResult, error) {
	started := updatesNow()
	if oc.Cli == nil {
		return OpResult{}, errors.New("docker is unavailable")
	}
	t, aerr := resolveEditorTarget(oc.Ctx, oc.Cli, oc.Claims, oc.Params["container"])
	if aerr != nil {
		return OpResult{}, aerr
	}
	if t.Platform {
		return OpResult{}, errors.New("the LightHouse platform container cannot be updated here")
	}

	release, ok := tryLockEdit(t.ID)
	if !ok {
		return OpResult{}, errEditInProgress
	}
	defer release()

	// Phase 1: Inspect running container & image.
	inspCtx, inspCancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), 20*time.Second)
	insp, err := oc.Cli.ContainerInspect(inspCtx, t.ID, client.ContainerInspectOptions{})
	inspCancel()
	if err != nil {
		return OpResult{}, fmt.Errorf("failed to inspect container %s: %w", t.Name, err)
	}

	containerName := strings.TrimPrefix(insp.Container.Name, "/")
	if containerName == "" {
		containerName = t.Name
	}
	var imageName string
	var labels map[string]string
	if insp.Container.Config != nil {
		imageName = insp.Container.Config.Image
		labels = insp.Container.Config.Labels
	}
	if isLightHouseSelfContainer(containerName, imageName) {
		return OpResult{}, errors.New("cannot update the LightHouse platform container")
	}

	stackName := composeProject(insp.Container.Config)
	pol := resolveUpdatePolicy(containerName, stackName, labels, loadAllUpdatePolicies())
	healthSec, _ := paramSeconds(oc.Params, "health_timeout", 5, 600, pol.HealthTimeoutSeconds)
	stopSec, _ := paramSeconds(oc.Params, "stop_timeout", 0, 600, updatesDefaultStopTimeout)
	healthTimeout := time.Duration(healthSec) * time.Second
	trigger := strings.TrimSpace(oc.Params["trigger"])
	if trigger == "" {
		if oc.Actor.Kind == ActorSchedule {
			trigger = "schedule"
		} else {
			trigger = "manual"
		}
	}

	oldImageID := insp.Container.Image
	oldDigest := ""
	imgCtx, imgCancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), 15*time.Second)
	if oldImg, imgErr := oc.Cli.ImageInspect(imgCtx, imageName); imgErr == nil {
		if oldImageID == "" {
			oldImageID = oldImg.ID
		}
		if len(oldImg.RepoDigests) > 0 {
			_, oldDigest, _ = strings.Cut(oldImg.RepoDigests[0], "@")
		}
	}
	imgCancel()

	var warnings []string
	// Safety backup hook before changing container/stack state.
	if bErr := updatesBackupBeforeChange(context.WithoutCancel(oc.Ctx), "update "+containerName+" ("+imageName+")"); bErr != nil {
		log.Printf("[Updates] pre-change safety backup warning for %s: %v", containerName, bErr)
		warnings = append(warnings, "Safety backup before update failed: "+bErr.Error())
	}

	// Phase 2: Pull target image.
	pullCtx, pullCancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), 5*time.Minute)
	pullErr := updatesPullImageWithAuth(pullCtx, oc.Cli, imageName)
	pullCancel()
	if pullErr != nil {
		updatesEmitAlert("image_pull_error", containerName, fmt.Sprintf("Failed pulling latest image %s: %v", imageName, pullErr))
		run := recordUpdateRun(UpdateRun{
			Subject: containerName, Kind: "container", NodeID: NodeID, StackName: stackName,
			Image: imageName, PreviousImageID: oldImageID, PreviousDigest: oldDigest,
			PreviousContainerID: insp.Container.ID, Status: "failed", Trigger: trigger,
			ActorUserID: oc.Actor.UserID, ActorName: oc.Actor.Username,
			Message: "Failed pulling image: " + pullErr.Error(), StartedAt: started,
		}, warnings)
		return OpResult{Data: map[string]interface{}{"status": "failed", "run_id": run.ID}}, fmt.Errorf("failed pulling image %s: %w", imageName, pullErr)
	}

	newImgCtx, newImgCancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), 20*time.Second)
	newImg, newImgErr := oc.Cli.ImageInspect(newImgCtx, imageName)
	newImgCancel()
	if newImgErr != nil {
		return OpResult{}, fmt.Errorf("failed inspecting pulled image %s: %w", imageName, newImgErr)
	}
	newDigest := strings.TrimSpace(oc.Params["digest"])
	if len(newImg.RepoDigests) > 0 {
		if _, dig, ok := strings.Cut(newImg.RepoDigests[0], "@"); ok && dig != "" {
			newDigest = dig
		}
	}

	if newImg.ID == oldImageID && (newDigest == "" || newDigest == oldDigest) {
		run := recordUpdateRun(UpdateRun{
			Subject: containerName, Kind: "container", NodeID: NodeID, StackName: stackName,
			Image: imageName, PreviousImageID: oldImageID, NewImageID: newImg.ID,
			PreviousDigest: oldDigest, NewDigest: newDigest,
			Status: "up_to_date", Trigger: trigger, ActorUserID: oc.Actor.UserID, ActorName: oc.Actor.Username,
			Message: "Container is already running the latest image digest.", StartedAt: started,
		}, warnings)
		updatesMarkCandidateApplied(containerName, newDigest, updatesCandUpToDate)
		return OpResult{
			Message: fmt.Sprintf("%s is already up to date", containerName),
			Data: map[string]interface{}{
				"status":       "up_to_date",
				"container":    containerName,
				"container_id": shortUpdateID(insp.Container.ID),
				"image":        imageName,
				"run_id":       run.ID,
			},
		}, nil
	}

	// Phase 3: Vulnerability gate on the newly pulled digest before applying.
	var gateSummary *updatesGateSummary
	if pol.RequireScan && !(oc.Claims.IsAdmin && oc.Params["ignore_gate"] == "true") {
		gateCtx, gateCancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), 3*time.Minute)
		gs := updatesGateForPulled(gateCtx, oc.Cli, imageName, newImg.ID)
		gateCancel()
		gateSummary = &gs
		if !gs.Allowed {
			reasonMsg := "Vulnerability gate blocked update"
			if len(gs.Decision.Reasons) > 0 {
				reasonMsg = gs.Decision.Reasons[0].Message
			}
			run := recordUpdateRun(UpdateRun{
				Subject: containerName, Kind: "container", NodeID: NodeID, StackName: stackName,
				Image: imageName, PreviousImageID: oldImageID, NewImageID: newImg.ID,
				PreviousDigest: oldDigest, NewDigest: newDigest,
				Status: "blocked", Trigger: trigger, ActorUserID: oc.Actor.UserID, ActorName: oc.Actor.Username,
				GateDecisionJSON: marshalGateSummary(gs),
				Message:          reasonMsg, StartedAt: started,
			}, warnings)
			updatesUpdateCandidateGate(containerName, gs, updatesCandBlockedGate)
			return OpResult{Data: map[string]interface{}{"status": "blocked", "run_id": run.ID, "gate": gs}}, errors.New(reasonMsg)
		}
	}

	// Phase 4: Apply via Compose stack path or standalone editor recreate engine.
	stack, managedByStack := findManagedStack(stackName)
	var (
		applyStatus string
		newCtrID    string
		applyMsg    string
		applyErr    error
	)

	if managedByStack {
		applyStatus, newCtrID, applyMsg, warnings, applyErr = applyComposeContainerUpdate(
			oc, stack, insp.Container, containerName, oldImageID, healthTimeout, warnings,
		)
	} else {
		oldSpec, unsupported := specFromInspectFull(insp.Container)
		opts := planOptions{
			AcceptAnonymousLoss: oc.Params["accept_anonymous_volume_loss"] == "true",
			ForceRecreate:       true,
			HealthTimeout:       healthTimeout,
		}
		for _, f := range structuralFindings(insp.Container, unsupported, opts) {
			if f.Severity == SeverityBlock && !(f.Overridable && oc.Claims.IsAdmin) {
				return OpResult{Data: map[string]interface{}{"status": "failed"}}, errors.New(f.Message)
			}
		}
		newSpec := oldSpec
		newSpec.Image = imageName
		if newSpec.Name == "" {
			newSpec.Name = containerName
		}

		recreateDeadline := time.Duration(stopSec)*time.Second + healthTimeout + 2*time.Minute
		recreateCtx, recreateCancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), recreateDeadline)
		out := recreateContainer(recreateCtx, oc.Cli, recreateInput{
			Old:           insp.Container,
			NewSpec:       newSpec,
			KeepOld:       oc.Params["keep_old"] == "true",
			StopTimeout:   &stopSec,
			HealthTimeout: healthTimeout,
		})
		recreateCancel()
		warnings = append(warnings, out.Warnings...)
		applyStatus = out.Status
		newCtrID = out.NewID
		if out.Err != nil {
			applyErr = out.Err
			applyMsg = out.Err.Error()
		} else {
			applyMsg = fmt.Sprintf("Container %s updated to %s and verified healthy.", containerName, imageName)
		}
	}

	gateJSON := ""
	if gateSummary != nil {
		gateJSON = marshalGateSummary(*gateSummary)
	}

	switch applyStatus {
	case outcomeApplied:
		run := recordUpdateRun(UpdateRun{
			Subject: containerName, Kind: "container", NodeID: NodeID, StackName: stackName,
			Image: imageName, PreviousImageID: oldImageID, NewImageID: newImg.ID,
			PreviousDigest: oldDigest, NewDigest: newDigest,
			PreviousContainerID: insp.Container.ID, NewContainerID: newCtrID,
			Status: "success", Trigger: trigger, ActorUserID: oc.Actor.UserID, ActorName: oc.Actor.Username,
			CanRollback: oldImageID != "", GateDecisionJSON: gateJSON,
			Message: applyMsg, StartedAt: started,
		}, warnings)
		recordLegacyRollbackLog(containerName, oldImageID, newImg.ID, "success", applyMsg)
		updatesMarkCandidateApplied(containerName, newDigest, updatesCandApplied)
		_, _ = ResolveAttention("update:"+containerName, "Updated to "+shortUpdateID(newImg.ID))
		updatesEmitAlert("update_applied", containerName, fmt.Sprintf("Updated %s (%s) from %s to %s", containerName, imageName, shortUpdateID(oldImageID), shortUpdateID(newImg.ID)))
		return OpResult{
			Message: applyMsg,
			Data: map[string]interface{}{
				"status":            "success",
				"message":           applyMsg,
				"container":         containerName,
				"container_id":      shortUpdateID(newCtrID),
				"image":             imageName,
				"previous_image_id": oldImageID,
				"new_image_id":      newImg.ID,
				"run_id":            run.ID,
				"warnings":          warnings,
			},
		}, nil

	case outcomeRolledBack:
		run := recordUpdateRun(UpdateRun{
			Subject: containerName, Kind: "container", NodeID: NodeID, StackName: stackName,
			Image: imageName, PreviousImageID: oldImageID, NewImageID: newImg.ID,
			PreviousDigest: oldDigest, NewDigest: newDigest,
			PreviousContainerID: insp.Container.ID, NewContainerID: newCtrID,
			Status: outcomeRolledBack, Trigger: trigger, ActorUserID: oc.Actor.UserID, ActorName: oc.Actor.Username,
			GateDecisionJSON: gateJSON, Message: applyMsg, StartedAt: started,
		}, warnings)
		recordLegacyRollbackLog(containerName, oldImageID, newImg.ID, outcomeRolledBack, applyMsg)
		updatesEmitAlert("update_rolled_back", containerName, fmt.Sprintf("Update of %s failed health check and rolled back to %s: %s", containerName, shortUpdateID(oldImageID), applyMsg))
		return OpResult{
			Message: applyMsg,
			Data: map[string]interface{}{
				"status":   outcomeRolledBack,
				"message":  applyMsg,
				"run_id":   run.ID,
				"warnings": warnings,
			},
		}, applyErr

	default:
		if applyStatus == "" {
			applyStatus = outcomeFailed
		}
		if applyStatus == outcomeRollbackFailed {
			raiseRollbackFailed(containerName, applyMsg)
			updatesEmitAlert("update_rolled_back", containerName, fmt.Sprintf("Update rollback failed for %s: %s", containerName, applyMsg))
		}
		run := recordUpdateRun(UpdateRun{
			Subject: containerName, Kind: "container", NodeID: NodeID, StackName: stackName,
			Image: imageName, PreviousImageID: oldImageID, NewImageID: newImg.ID,
			PreviousDigest: oldDigest, NewDigest: newDigest,
			PreviousContainerID: insp.Container.ID, NewContainerID: newCtrID,
			Status: applyStatus, Trigger: trigger, ActorUserID: oc.Actor.UserID, ActorName: oc.Actor.Username,
			GateDecisionJSON: gateJSON, Message: applyMsg, StartedAt: started,
		}, warnings)
		recordLegacyRollbackLog(containerName, oldImageID, newImg.ID, applyStatus, applyMsg)
		return OpResult{Data: map[string]interface{}{"status": applyStatus, "run_id": run.ID, "warnings": warnings}}, applyErr
	}
}

func applyComposeContainerUpdate(
	oc OpContext,
	stack *db.Stack,
	oldInsp container.InspectResponse,
	containerName, oldImageID string,
	healthTimeout time.Duration,
	warnings []string,
) (status, newCtrID, msg string, outWarnings []string, err error) {
	outWarnings = warnings
	out, cmdErr := composeRunner(stack.Name, stack.ComposeContent, stack.EnvContent, "up", "-d", "--remove-orphans")
	if cmdErr != nil {
		return outcomeFailed, "", fmt.Sprintf("compose redeploy failed for stack %s: %v (%s)", stack.Name, cmdErr, truncate(string(out), 250)), outWarnings, cmdErr
	}

	inspectCtx, cancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), 20*time.Second)
	newInsp, inspErr := oc.Cli.ContainerInspect(inspectCtx, containerName, client.ContainerInspectOptions{})
	cancel()
	if inspErr != nil {
		return outcomeFailed, "", fmt.Sprintf("redeployed stack %s but container %s could not be inspected", stack.Name, containerName), outWarnings, inspErr
	}
	newCtrID = newInsp.Container.ID

	healthCtx, hCancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), healthTimeout+15*time.Second)
	healthOut, healthErr := waitForHealthy(healthCtx, oc.Cli, newCtrID, healthTimeout)
	hCancel()
	if healthErr != nil {
		reason := healthErr.Error()
		if healthOut != "" {
			reason += " (" + healthOut + ")"
		}
		// Roll back the container to the previous image keeping its compose networks/volumes.
		oldSpec, _ := specFromInspectFull(oldInsp)
		oldSpec.Image = oldImageID
		oldSpec.Name = containerName
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), rollbackTimeout)
		rb := recreateContainer(rbCtx, oc.Cli, recreateInput{
			Old:           newInsp.Container,
			NewSpec:       oldSpec,
			HealthTimeout: healthTimeout,
		})
		rbCancel()
		outWarnings = append(outWarnings, rb.Warnings...)
		if rb.Status == outcomeApplied {
			return outcomeRolledBack, newCtrID, "Compose health check failed (" + reason + "); rolled back to previous image.", outWarnings, errors.New("rolled back: " + reason)
		}
		return outcomeRollbackFailed, newCtrID, "Compose health check failed (" + reason + ") and rollback failed.", outWarnings, errors.New(reason)
	}

	if db.GormDB != nil {
		_ = db.GormDB.Model(stack).Update("status", "running").Error
		recordStackDeploy(*stack, oc.Actor.UserID, oc.Actor.Username)
	}
	return outcomeApplied, newCtrID, fmt.Sprintf("Redeployed stack %s and verified %s healthy.", stack.Name, containerName), outWarnings, nil
}

// ─── stack.update_images operation ───────────────────────────────────────────

func authorizeStackUpdate(oc OpContext) *accessError {
	if oc.Claims == nil {
		return &accessError{Status: http.StatusUnauthorized, Message: "Authentication required"}
	}
	if !oc.Claims.IsAdmin && !oc.Claims.CanCreateDeployments {
		return &accessError{Status: http.StatusForbidden, Message: "Permission denied", Audit: true}
	}
	if !oc.Claims.IsAdmin && !CanStart {
		return &accessError{Status: http.StatusForbidden, Message: "Stack updates are disabled on this server (ALLOW_START=false).", Audit: true}
	}
	stack, ok := findManagedStack(oc.Params["stack"])
	if !ok {
		return &accessError{Status: http.StatusNotFound, Message: "Stack not found"}
	}
	if oc.Claims.IsAdmin {
		return nil
	}
	// Non-admins must be permitted to manage containers in this stack.
	if oc.Cli != nil {
		ctx, cancel := context.WithTimeout(oc.Ctx, 10*time.Second)
		defer cancel()
		if listed, err := oc.Cli.ContainerList(ctx, client.ContainerListOptions{All: true}); err == nil {
			for _, ctr := range listed.Items {
				if ctr.Labels["com.docker.compose.project"] != stack.Name {
					continue
				}
				name := containerSummaryName(ctr)
				if isLightHouseSelfContainer(name, ctr.Image) || !accessCanSee(oc.Claims, name, ctr.Image) {
					return &accessError{Status: http.StatusForbidden, Message: "Stack includes containers outside your visibility scope.", Audit: true}
				}
			}
		}
	}
	return nil
}

func preflightStackUpdate(oc OpContext) []Finding {
	stack, ok := findManagedStack(oc.Params["stack"])
	if !ok {
		return []Finding{{Severity: SeverityBlock, Code: "not_found", Message: "Stack not found"}}
	}
	var findings []Finding
	if win, held := updatesIsHeldAt(stack.Name, "", updatesNow()); held {
		findings = append(findings, Finding{
			Severity:    SeverityBlock,
			Code:        "updates_held",
			Overridable: true,
			Message:     fmt.Sprintf("Updates are currently held by maintenance window %q.", win.Name),
		})
	}
	if oc.Cli != nil {
		ctx, cancel := context.WithTimeout(oc.Ctx, 10*time.Second)
		defer cancel()
		if listed, err := oc.Cli.ContainerList(ctx, client.ContainerListOptions{All: true}); err == nil {
			for _, ctr := range listed.Items {
				if ctr.Labels["com.docker.compose.project"] != stack.Name {
					continue
				}
				name := containerSummaryName(ctr)
				if isLightHouseSelfContainer(name, ctr.Image) {
					findings = append(findings, Finding{
						Severity: SeverityBlock,
						Code:     "platform_container",
						Message:  "Cannot update stack containing the LightHouse platform container.",
					})
				}
			}
		}
	}
	return findings
}

func planStackUpdate(oc OpContext) (string, error) {
	stack, ok := findManagedStack(oc.Params["stack"])
	if !ok {
		return "", errors.New("stack not found")
	}
	return fmt.Sprintf("Would pull latest images for stack %s, check policy gates, redeploy via Compose, and verify service health.", stack.Name), nil
}

func runStackUpdate(oc OpContext) (OpResult, error) {
	started := updatesNow()
	if oc.Cli == nil {
		return OpResult{}, errors.New("docker is unavailable")
	}
	stack, ok := findManagedStack(oc.Params["stack"])
	if !ok {
		return OpResult{}, errors.New("stack not found")
	}

	listCtx, listCancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), 15*time.Second)
	listed, listErr := oc.Cli.ContainerList(listCtx, client.ContainerListOptions{All: true})
	listCancel()
	if listErr != nil {
		return OpResult{}, listErr
	}

	policies := loadAllUpdatePolicies()
	var targets []container.Summary
	for _, ctr := range listed.Items {
		if ctr.Labels["com.docker.compose.project"] != stack.Name {
			continue
		}
		name := containerSummaryName(ctr)
		if isLightHouseSelfContainer(name, ctr.Image) {
			return OpResult{}, errors.New("cannot update stack containing the LightHouse platform container")
		}
		targets = append(targets, ctr)
	}

	var warnings []string
	if bErr := updatesBackupBeforeChange(context.WithoutCancel(oc.Ctx), "update stack "+stack.Name); bErr != nil {
		warnings = append(warnings, "Safety backup before update failed: "+bErr.Error())
	}

	healthSec, _ := paramSeconds(oc.Params, "health_timeout", 5, 600, updatesDefaultHealthTimeout)
	healthTimeout := time.Duration(healthSec) * time.Second

	for _, ctr := range targets {
		pullCtx, pullCancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), 5*time.Minute)
		err := updatesPullImageWithAuth(pullCtx, oc.Cli, ctr.Image)
		pullCancel()
		if err != nil {
			return OpResult{}, fmt.Errorf("failed pulling %s: %w", ctr.Image, err)
		}
		name := containerSummaryName(ctr)
		pol := resolveUpdatePolicy(name, stack.Name, ctr.Labels, policies)
		if pol.RequireScan && !(oc.Claims.IsAdmin && oc.Params["ignore_gate"] == "true") {
			gateCtx, gateCancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), 3*time.Minute)
			pulledID := ""
			if img, imgErr := oc.Cli.ImageInspect(gateCtx, ctr.Image); imgErr == nil {
				pulledID = img.ID
			}
			gs := updatesGateForPulled(gateCtx, oc.Cli, ctr.Image, pulledID)
			gateCancel()
			if !gs.Allowed {
				msg := "Vulnerability gate blocked stack update for " + name
				if len(gs.Decision.Reasons) > 0 {
					msg = fmt.Sprintf("%s (%s): %s", name, ctr.Image, gs.Decision.Reasons[0].Message)
				}
				return OpResult{}, errors.New(msg)
			}
		}
	}

	out, cmdErr := composeRunner(stack.Name, stack.ComposeContent, stack.EnvContent, "up", "-d", "--remove-orphans")
	if cmdErr != nil {
		_ = db.GormDB.Model(stack).Update("status", "failed").Error
		recordUpdateRun(UpdateRun{
			Subject: stack.Name, Kind: "stack", NodeID: NodeID, StackName: stack.Name,
			Status: "failed", Trigger: "manual", ActorUserID: oc.Actor.UserID, ActorName: oc.Actor.Username,
			Message: "Compose up failed: " + truncate(string(out), 250), StartedAt: started,
		}, warnings)
		return OpResult{}, fmt.Errorf("stack update failed: %w", cmdErr)
	}

	// Verify health of running containers in stack.
	reListCtx, reListCancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), 15*time.Second)
	reListed, _ := oc.Cli.ContainerList(reListCtx, client.ContainerListOptions{All: true})
	reListCancel()
	for _, ctr := range reListed.Items {
		if ctr.Labels["com.docker.compose.project"] != stack.Name || ctr.State != "running" {
			continue
		}
		hCtx, hCancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), healthTimeout+15*time.Second)
		_, hErr := waitForHealthy(hCtx, oc.Cli, ctr.ID, healthTimeout)
		hCancel()
		if hErr != nil {
			msg := fmt.Sprintf("service %s failed health verification after stack update: %v", containerSummaryName(ctr), hErr)
			recordUpdateRun(UpdateRun{
				Subject: stack.Name, Kind: "stack", NodeID: NodeID, StackName: stack.Name,
				Status: "failed", Trigger: "manual", ActorUserID: oc.Actor.UserID, ActorName: oc.Actor.Username,
				Message: msg, StartedAt: started,
			}, warnings)
			return OpResult{}, errors.New(msg)
		}
	}

	_ = db.GormDB.Model(stack).Update("status", "running").Error
	recordStackDeploy(*stack, oc.Actor.UserID, oc.Actor.Username)
	run := recordUpdateRun(UpdateRun{
		Subject: stack.Name, Kind: "stack", NodeID: NodeID, StackName: stack.Name,
		Status: "success", Trigger: "manual", ActorUserID: oc.Actor.UserID, ActorName: oc.Actor.Username,
		Message: fmt.Sprintf("Updated stack %s (%d container(s))", stack.Name, len(targets)), StartedAt: started,
	}, warnings)
	updatesEmitAlert("update_applied", stack.Name, fmt.Sprintf("Updated stack %s (%d container(s))", stack.Name, len(targets)))
	return OpResult{
		Message: run.Message,
		Data:    map[string]interface{}{"status": "success", "stack": stack.Name, "run_id": run.ID, "warnings": warnings},
	}, nil
}

// ─── Rollback to previous image kept by an UpdateRun ─────────────────────────

func updatesRollbackRun(ctx context.Context, cli *client.Client, claims *UserClaims, runID uint) (*UpdateRun, int, error) {
	if cli == nil {
		return nil, http.StatusServiceUnavailable, errors.New("docker is unavailable")
	}
	if aerr := updatesCanRunContainerUpdate(claims); aerr != nil {
		return nil, aerr.Status, errors.New(aerr.Message)
	}
	var orig UpdateRun
	if err := db.GormDB.First(&orig, runID).Error; err != nil {
		return nil, http.StatusNotFound, errors.New("update run not found")
	}
	if !claims.IsAdmin && !accessCanSee(claims, orig.Subject, orig.Image) {
		return nil, http.StatusNotFound, errors.New("update run not found")
	}
	if orig.Status != "success" || orig.PreviousImageID == "" {
		return nil, http.StatusConflict, errors.New("this update run has no previous image available for rollback")
	}
	if orig.RolledBackByRunID != 0 {
		return nil, http.StatusConflict, errors.New("this update run has already been rolled back")
	}
	if isLightHouseSelfContainer(orig.Subject, orig.Image) {
		return nil, http.StatusForbidden, errors.New("cannot roll back the LightHouse platform container")
	}

	target, aerr := resolveEditorTarget(ctx, cli, claims, orig.Subject)
	if aerr != nil {
		return nil, aerr.Status, errors.New(aerr.Message)
	}
	if target.NodeID != "" {
		return nil, http.StatusNotImplemented, errors.New("remote rollback is not supported yet")
	}
	release, ok := tryLockEdit(target.ID)
	if !ok {
		return nil, http.StatusConflict, errEditInProgress
	}
	defer release()

	imgCtx, imgCancel := context.WithTimeout(ctx, 15*time.Second)
	_, imgErr := cli.ImageInspect(imgCtx, orig.PreviousImageID)
	imgCancel()
	if imgErr != nil {
		return nil, http.StatusConflict, fmt.Errorf("previous image %s is no longer present on this host", shortUpdateID(orig.PreviousImageID))
	}

	inspCtx, inspCancel := context.WithTimeout(ctx, 20*time.Second)
	insp, inspErr := cli.ContainerInspect(inspCtx, target.ID, client.ContainerInspectOptions{})
	inspCancel()
	if inspErr != nil {
		return nil, http.StatusNotFound, errors.New("container not found")
	}

	started := updatesNow()
	var warnings []string
	if bErr := updatesBackupBeforeChange(ctx, "rollback "+orig.Subject); bErr != nil {
		warnings = append(warnings, "Safety backup before rollback failed: "+bErr.Error())
	}

	oldSpec, _ := specFromInspectFull(insp.Container)
	newSpec := oldSpec
	newSpec.Image = orig.PreviousImageID
	if newSpec.Name == "" {
		newSpec.Name = orig.Subject
	}
	stopSec := updatesDefaultStopTimeout
	healthTimeout := time.Duration(updatesDefaultHealthTimeout) * time.Second
	out := recreateContainer(ctx, cli, recreateInput{
		Old:           insp.Container,
		NewSpec:       newSpec,
		StopTimeout:   &stopSec,
		HealthTimeout: healthTimeout,
	})
	warnings = append(warnings, out.Warnings...)
	if out.Status != outcomeApplied {
		msg := "Rollback failed"
		if out.Err != nil {
			msg = out.Err.Error()
		}
		rbRun := recordUpdateRun(UpdateRun{
			Subject: orig.Subject, Kind: "rollback", NodeID: NodeID, StackName: orig.StackName,
			Image: orig.Image, PreviousImageID: insp.Container.Image, NewImageID: orig.PreviousImageID,
			RollbackOfRunID: orig.ID, Status: out.Status, Trigger: "rollback",
			ActorUserID: claims.ID, ActorName: claims.Username, Message: msg, StartedAt: started,
		}, warnings)
		return &rbRun, http.StatusUnprocessableEntity, errors.New(msg)
	}

	msg := fmt.Sprintf("Rolled back %s to previous image %s", orig.Subject, shortUpdateID(orig.PreviousImageID))
	rbRun := recordUpdateRun(UpdateRun{
		Subject: orig.Subject, Kind: "rollback", NodeID: NodeID, StackName: orig.StackName,
		Image: orig.Image, PreviousImageID: insp.Container.Image, NewImageID: orig.PreviousImageID,
		PreviousDigest: orig.NewDigest, NewDigest: orig.PreviousDigest,
		PreviousContainerID: insp.Container.ID, NewContainerID: out.NewID,
		RollbackOfRunID: orig.ID, Status: "success", Trigger: "rollback",
		ActorUserID: claims.ID, ActorName: claims.Username, Message: msg, StartedAt: started,
	}, warnings)

	_ = db.GormDB.Model(&UpdateRun{}).Where("id = ?", orig.ID).Updates(map[string]interface{}{
		"can_rollback":         false,
		"rolled_back_by_run_id": rbRun.ID,
	}).Error
	recordLegacyRollbackLog(orig.Subject, orig.NewImageID, orig.PreviousImageID, "rolled_back", msg)
	updatesEmitAlert("update_rolled_back", orig.Subject, msg)
	logAudit(claims.ID, claims.Username, "UPDATE_ROLLBACK", "Container:"+orig.Subject, "Success", msg)
	return &rbRun, http.StatusOK, nil
}

// ─── Persistence helpers ─────────────────────────────────────────────────────

func recordUpdateRun(r UpdateRun, warnings []string) UpdateRun {
	now := updatesNow()
	if r.StartedAt.IsZero() {
		r.StartedAt = now
	}
	r.FinishedAt = now
	r.DurationMs = r.FinishedAt.Sub(r.StartedAt).Milliseconds()
	if len(r.Message) > 490 {
		r.Message = r.Message[:490]
	}
	if len(warnings) > 0 {
		if b, err := json.Marshal(warnings); err == nil {
			r.WarningsJSON = string(b)
		}
	}
	if db.GormDB != nil {
		wantRollback := r.CanRollback
		if err := db.GormDB.Create(&r).Error; err == nil && !wantRollback {
			_ = db.GormDB.Model(&UpdateRun{}).Where("id = ?", r.ID).Update("can_rollback", false).Error
		}
		pruneUpdateRuns(now)
	}
	return r
}

func recordLegacyRollbackLog(containerName, oldID, newID, status, message string) {
	if db.GormDB == nil {
		return
	}
	_ = db.GormDB.Create(&db.UpdateRollbackLog{
		ContainerName: containerName,
		OldImageID:    shortUpdateID(oldID),
		NewImageID:    shortUpdateID(newID),
		Status:        status,
		Message:       truncate(message, 450),
	}).Error
}

func updatesMarkCandidateApplied(subject, digest, status string) {
	if db.GormDB == nil {
		return
	}
	updates := map[string]interface{}{
		"status":     status,
		"updated_at": updatesNow(),
	}
	if digest != "" {
		updates["current_digest"] = digest
	}
	_ = db.GormDB.Model(&UpdateCandidate{}).Where("subject = ? AND node_id = ?", subject, NodeID).Updates(updates).Error
}

func updatesUpdateCandidateGate(subject string, gs updatesGateSummary, status string) {
	if db.GormDB == nil {
		return
	}
	allowed := gs.Allowed
	_ = db.GormDB.Model(&UpdateCandidate{}).Where("subject = ? AND node_id = ?", subject, NodeID).Updates(map[string]interface{}{
		"gate_allowed":       &allowed,
		"gate_decision_json": marshalGateSummary(gs),
		"status":             status,
		"updated_at":         updatesNow(),
	}).Error
}

func shortUpdateID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
