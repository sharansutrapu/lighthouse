package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"lighthouse/cluster"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// The editor's three operations. They run through the operation pipeline, so
// permissions, the ALLOW_START toggle, preflight, policy guards, dry runs and
// the audit log apply to them exactly as to start and stop.

const (
	opRecreate  = "container.recreate"
	opDuplicate = "container.duplicate"
	opRename    = "container.rename"
)

var errEditInProgress = errors.New("another change to this container is already in progress")

func remoteEditingError() *accessError {
	return &accessError{Status: http.StatusNotImplemented, Message: "This container runs on a remote node: remote editing is not supported yet."}
}

func init() {
	containerParam := OpParam{Name: "container", Label: "Container", Type: "container", Required: true, Help: "Container ID or name"}
	allowed := func(c *UserClaims) bool { return c.IsAdmin || (c.CanStart && CanStart) }

	RegisterOperation(Operation{
		ID:          opRecreate,
		Title:       "Edit and recreate container",
		Description: "Replace a container with one built from an edited configuration, keeping its volumes, networks and labels. The new container is health-checked and the old one is restored if it fails. Limits and the restart policy are changed in place.",
		Category:    "container",
		Risk:        OpRiskHigh,
		Params: []OpParam{
			containerParam,
			{Name: "spec_ref", Label: "Prepared change", Type: "string", Help: "Reference to a change prepared by the editor; leave empty to recreate with the current configuration"},
			{Name: "mode", Label: "Mode", Type: "enum", Enum: []string{"auto", "recreate"}, Help: "auto changes limits and the restart policy in place; recreate always replaces the container"},
			{Name: "keep_old", Label: "Keep the old container", Type: "bool", Help: "Keep the replaced container (stopped) instead of removing it"},
			{Name: "accept_anonymous_volume_loss", Label: "Accept anonymous volume loss", Type: "bool", Help: "Allow recreating a container whose anonymous volumes will not be carried over"},
			{Name: "health_timeout", Label: "Health timeout (s)", Type: "int", Help: "Seconds to wait for the new container to run and be healthy (default 60)"},
			{Name: "stop_timeout", Label: "Stop timeout (s)", Type: "int", Help: "Seconds the old container gets to stop gracefully (default 30)"},
		},
		Allowed:   allowed,
		Authorize: authorizeRecreate,
		Preflight: preflightRecreate,
		Plan:      planRecreate,
		Run:       runRecreate,
	})

	RegisterOperation(Operation{
		ID:          opDuplicate,
		Title:       "Duplicate container",
		Description: "Create a copy of a container under a new name, optionally with changes. The copy shares the original's volumes and is created stopped unless start is set.",
		Category:    "container",
		Risk:        OpRiskHigh,
		Params: []OpParam{
			containerParam,
			{Name: "name", Label: "Name of the copy", Type: "string", Required: true, Help: "[a-zA-Z0-9][a-zA-Z0-9_.-]+"},
			{Name: "spec_ref", Label: "Prepared change", Type: "string", Help: "Reference to a change prepared by the editor"},
			{Name: "start", Label: "Start the copy", Type: "bool", Help: "Start the copy after creating it"},
		},
		Allowed:   allowed,
		Authorize: authorizeDuplicate,
		Preflight: preflightDuplicate,
		Plan:      planDuplicate,
		Run:       runDuplicate,
	})

	RegisterOperation(Operation{
		ID:          opRename,
		Title:       "Rename container",
		Description: "Rename a container with Docker's rename; the container is not recreated or restarted.",
		Category:    "container",
		Risk:        OpRiskHigh,
		Params: []OpParam{
			containerParam,
			{Name: "name", Label: "New name", Type: "string", Required: true, Help: "[a-zA-Z0-9][a-zA-Z0-9_.-]+"},
		},
		Allowed:   allowed,
		Authorize: authorizeRename,
		Preflight: preflightRename,
		Plan:      planRename,
		Run:       runRename,
	})
}

// ─── target resolution and authorization ─────────────────────────────────────

// editorTarget is the container an editor request is about.
type editorTarget struct {
	ID       string
	Name     string
	Image    string
	Running  bool
	Platform bool   // the LightHouse container itself
	NodeID   string // set for a container that lives on a spoke
}

// resolveEditorTarget finds a container and applies the visibility rules every
// container-scoped request shares. A container the caller may not see is
// reported as missing.
func resolveEditorTarget(ctx context.Context, cli *client.Client, c *UserClaims, id string) (*editorTarget, *accessError) {
	if !isValidContainerID(id) {
		return nil, &accessError{Status: http.StatusBadRequest, Message: "Invalid container ID format"}
	}
	if LighthouseMode == "hub" {
		if nodeID, name, image, ok := cluster.FindSpokeContainer(id); ok {
			if inspectContainerExcluded(c.IsAdmin, name, image) {
				return nil, &accessError{Status: http.StatusNotFound, Message: "Container not found"}
			}
			if !c.IsAdmin && (isLightHouseSelfContainer(name, image) || !matchesAuthorizedContainer(c.ID, name)) {
				return nil, &accessError{Status: http.StatusForbidden, Message: "Security Restriction: You are not authorized to interact with this container resource.", Audit: true}
			}
			return &editorTarget{ID: id, Name: name, Image: image, NodeID: nodeID}, nil
		}
	}
	ref, aerr := resolveVisibleContainer(ctx, cli, c.ID, c.IsAdmin, true, id)
	if aerr != nil {
		return nil, aerr
	}
	return &editorTarget{
		ID: ref.ID, Name: ref.Name, Image: ref.Image, Running: ref.Running,
		Platform: isLightHouseSelfContainer(ref.Name, ref.Image),
	}, nil
}

// editorMayRead is the permission to use the editor's read-only endpoints.
func editorMayRead(c *UserClaims) bool { return c.IsAdmin || c.CanStart }

// authorizeEditorBase applies what every editor operation needs: the right to
// start containers (live, with the server toggle for non-admins), a container
// the caller may see, and not the platform container.
func authorizeEditorBase(oc OpContext) (*editorTarget, *accessError) {
	c := oc.Claims
	if !editorMayRead(c) {
		return nil, &accessError{Status: http.StatusForbidden, Message: "This action is not permitted for this account.", Audit: true}
	}
	if !c.IsAdmin && !CanStart {
		return nil, &accessError{Status: http.StatusForbidden, Message: "This action is disabled on this server.", Audit: true}
	}
	ctx, cancel := context.WithTimeout(oc.Ctx, 20*time.Second)
	defer cancel()
	t, aerr := resolveEditorTarget(ctx, oc.Cli, c, oc.Params["container"])
	if aerr != nil {
		return nil, aerr
	}
	if t.NodeID != "" {
		return nil, remoteEditingError()
	}
	if t.Platform {
		return nil, &accessError{Status: http.StatusForbidden, Message: "The LightHouse platform container cannot be edited, duplicated or renamed.", Audit: true}
	}
	return t, nil
}

// editContext is a container as it is now and the spec it should become.
type editContext struct {
	Target      *editorTarget
	Insp        container.InspectResponse
	Old         ContainerSpec // real values, never sent to a client
	Unsupported []string
	New         ContainerSpec // placeholders resolved
	Pending     *pendingSpec
}

func asAccessError(err error) *accessError {
	var aerr *accessError
	if errors.As(err, &aerr) {
		return aerr
	}
	return &accessError{Status: http.StatusInternalServerError, Message: err.Error()}
}

// loadEditContext authorizes the request, reads the container and, when the
// request refers to a prepared spec, loads it (checking it was prepared for this
// account and container) and resolves the secrets it keeps.
func loadEditContext(oc OpContext) (*editContext, error) {
	target, aerr := authorizeEditorBase(oc)
	if aerr != nil {
		return nil, aerr
	}
	ctx, cancel := context.WithTimeout(oc.Ctx, 20*time.Second)
	defer cancel()
	insp, err := oc.Cli.ContainerInspect(ctx, target.ID, client.ContainerInspectOptions{})
	if err != nil {
		return nil, &accessError{Status: http.StatusNotFound, Message: "Container not found"}
	}
	old, unsupported := specFromInspectFull(insp.Container)
	ec := &editContext{Target: target, Insp: insp.Container, Old: old, Unsupported: unsupported, New: old}

	if ref := oc.Params["spec_ref"]; ref != "" {
		p, ok := peekPendingSpec(ref)
		if !ok {
			return nil, &accessError{Status: http.StatusBadRequest, Message: "The prepared change is unknown or has expired; plan it again."}
		}
		if p.UserID != oc.Actor.UserID || p.Container != oc.Params["container"] {
			return nil, &accessError{Status: http.StatusForbidden, Message: "The prepared change does not belong to this account and container.", Audit: true}
		}
		resolved, err := resolveKeepEnv(p.Spec, old)
		if err != nil {
			return nil, &accessError{Status: http.StatusBadRequest, Message: err.Error()}
		}
		if resolved.Name == "" {
			resolved.Name = old.Name
		}
		ec.New, ec.Pending = resolved, &p
	}
	return ec, nil
}

func dangerousChangeError(d []dangerousSetting) *accessError {
	reasons := make([]string, 0, len(d))
	for _, s := range d {
		reasons = append(reasons, s.Reason)
	}
	if len(reasons) > 4 {
		reasons = append(reasons[:4], fmt.Sprintf("and %d more", len(reasons)-4))
	}
	return &accessError{
		Status:  http.StatusForbidden,
		Message: "Only an administrator may introduce or change these settings: " + strings.Join(reasons, "; ") + ".",
		Audit:   true,
	}
}

// checkNewName applies the rules for a name a container is about to get. The
// reserved name belongs to the platform container; configured exclusions and
// the caller's own visibility patterns stop a rename from hiding a container
// or moving it outside the caller's reach.
func checkNewName(c *UserClaims, name string) *accessError {
	if len(name) > 128 || !containerNameRE.MatchString(name) {
		return &accessError{Status: http.StatusBadRequest, Message: "Container names must match [a-zA-Z0-9][a-zA-Z0-9_.-]+ and be at most 128 characters."}
	}
	if isLightHouseSelfContainer(name, "") || (!c.IsAdmin && isExcludedContainer(name, "")) {
		return &accessError{Status: http.StatusForbidden, Message: "That name is reserved by the server configuration.", Audit: true}
	}
	if !c.IsAdmin && !matchesAuthorizedContainer(c.ID, name) {
		return &accessError{Status: http.StatusForbidden, Message: "The new name must match the container names your account may manage.", Audit: true}
	}
	return nil
}

// authorizeSpecChange applies the rules about what a spec may contain. Only an
// administrator may introduce or change dangerous settings; for a copy, every
// dangerous setting is new.
func authorizeSpecChange(c *UserClaims, ec *editContext, duplicate bool) *accessError {
	if !c.IsAdmin {
		baseline := ec.Old
		if duplicate {
			baseline = ContainerSpec{}
		}
		if d := introducedDangers(baseline, ec.New); len(d) > 0 {
			return dangerousChangeError(d)
		}
	}
	if duplicate || ec.New.Name != ec.Old.Name {
		return checkNewName(c, ec.New.Name)
	}
	return nil
}

func paramSeconds(p map[string]string, key string, min, max, def int) (int, error) {
	v := p[key]
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("%s must be between %d and %d seconds", key, min, max)
	}
	return n, nil
}

func recreateOptions(p map[string]string) (planOptions, error) {
	health, err := paramSeconds(p, "health_timeout", 1, 600, int(defaultHealthTimeout/time.Second))
	if err != nil {
		return planOptions{}, err
	}
	if _, err := paramSeconds(p, "stop_timeout", 0, 600, defaultStopTimeout); err != nil {
		return planOptions{}, err
	}
	return planOptions{
		AcceptAnonymousLoss: p["accept_anonymous_volume_loss"] == "true",
		ForceRecreate:       p["spec_ref"] == "" || p["mode"] == "recreate",
		HealthTimeout:       time.Duration(health) * time.Second,
	}, nil
}

func planContext(oc OpContext) (context.Context, context.CancelFunc) {
	return context.WithTimeout(oc.Ctx, 30*time.Second)
}

// ─── container.recreate ──────────────────────────────────────────────────────

func authorizeRecreate(oc OpContext) *accessError {
	ec, err := loadEditContext(oc)
	if err != nil {
		return asAccessError(err)
	}
	if _, err := recreateOptions(oc.Params); err != nil {
		return &accessError{Status: http.StatusBadRequest, Message: err.Error()}
	}
	return authorizeSpecChange(oc.Claims, ec, false)
}

func preflightRecreate(oc OpContext) []Finding {
	ec, err := loadEditContext(oc)
	if err != nil {
		return []Finding{{Severity: SeverityBlock, Code: "unavailable", Message: err.Error()}}
	}
	opts, _ := recreateOptions(oc.Params)
	ctx, cancel := planContext(oc)
	defer cancel()
	return buildEditPlan(ctx, oc.Cli, oc.Claims, ec, opts).Findings
}

func planRecreate(oc OpContext) (string, error) {
	ec, err := loadEditContext(oc)
	if err != nil {
		return "", err
	}
	opts, _ := recreateOptions(oc.Params)
	ctx, cancel := planContext(oc)
	defer cancel()
	return planText(ec.Target.Name, buildEditPlan(ctx, oc.Cli, oc.Claims, ec, opts), opts.HealthTimeout), nil
}

func runRecreate(oc OpContext) (OpResult, error) {
	started := time.Now()
	if oc.Cli == nil {
		return OpResult{}, errors.New("docker is unavailable")
	}
	ec, err := loadEditContext(oc)
	if err != nil {
		return OpResult{}, err
	}
	opts, err := recreateOptions(oc.Params)
	if err != nil {
		return OpResult{}, err
	}
	release, ok := tryLockEdit(ec.Target.ID)
	if !ok {
		return OpResult{}, errEditInProgress
	}
	defer release()

	name := ec.Target.Name
	spec := ec.New
	if spec.Name == "" {
		spec.Name = name
	}
	changes := diffSpecs(ec.Old, spec)
	data := map[string]interface{}{"container": name, "paths": changePaths(changes), "changes": len(changes)}

	if ec.Pending != nil && len(changes) == 0 && !opts.ForceRecreate {
		data["status"] = "noop"
		return OpResult{Message: fmt.Sprintf("%s: no changes to apply", name), Data: data}, nil
	}

	stopTimeout, _ := paramSeconds(oc.Params, "stop_timeout", 0, 600, defaultStopTimeout)
	deadline := time.Duration(stopTimeout)*time.Second + opts.HealthTimeout + 3*time.Minute
	ctx, cancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), deadline)
	defer cancel()

	inPlace := !opts.ForceRecreate && inPlaceUpdatable(changes, ec.Old, spec)
	if !inPlace {
		for _, f := range structuralFindings(ec.Insp, ec.Unsupported, opts) {
			if f.Severity == SeverityBlock && !f.Overridable {
				return OpResult{Data: map[string]interface{}{"status": outcomeFailed, "container": name}}, errors.New(f.Message)
			}
		}
	}

	note := ""
	if ec.Pending != nil {
		note = ec.Pending.Note
	}
	finish := func(status, message string) (OpResult, error) {
		data["status"] = status
		data["duration_ms"] = time.Since(started).Milliseconds()
		if note != "" {
			message += " (note: " + truncate(note, 200) + ")"
		}
		return OpResult{Message: message, Data: data}, nil
	}

	if inPlace {
		warnings, err := updateInPlace(ctx, oc.Cli, ec.Target.ID, ec.Old, spec)
		if err != nil {
			data["status"] = outcomeFailed
			return OpResult{Data: data}, err
		}
		data["mode"] = "in_place"
		attachRevision(data, ec, oc.Actor, name, spec, changes, warnings)
		return finish("applied", fmt.Sprintf("Updated %s in place: %s", name, summarizeChanges(changes, 8)))
	}

	in := recreateInput{Old: ec.Insp, NewSpec: spec, KeepOld: oc.Params["keep_old"] == "true", HealthTimeout: opts.HealthTimeout}
	if oc.Params["stop_timeout"] != "" || ec.Insp.Config == nil || ec.Insp.Config.StopTimeout == nil {
		in.StopTimeout = &stopTimeout
	}
	out := recreateContainer(ctx, oc.Cli, in)
	data["mode"] = "recreate"

	switch out.Status {
	case outcomeApplied:
		data["id"] = out.NewID
		data["previous_id"] = ec.Insp.ID
		if out.KeptOldName != "" {
			data["previous_name"] = out.KeptOldName
		}
		attachRevision(data, ec, oc.Actor, name, spec, changes, out.Warnings)
		_, _ = ResolveAttention(rollbackAttentionKey(name), "the container was recreated successfully")
		msg := fmt.Sprintf("Recreated %s: %s", name, summarizeChanges(changes, 8))
		if len(changes) == 0 {
			msg = fmt.Sprintf("Recreated %s with its current configuration", name)
		}
		return finish(outcomeApplied, msg)
	case outcomeFailed:
		data["status"] = outcomeFailed
		return OpResult{Data: data}, out.Err
	}

	data["status"] = out.Status
	data["reason"] = out.Reason
	if out.HealthOutput != "" {
		data["health_output"] = out.HealthOutput
	}
	data["duration_ms"] = time.Since(started).Milliseconds()
	if out.Status == outcomeRollbackFailed {
		raiseRollbackFailed(name, out.Err.Error())
	}
	return OpResult{Message: out.Err.Error(), Data: data}, out.Err
}

func rollbackAttentionKey(name string) string { return "editor:rollback-failed:" + name }

// raiseRollbackFailed asks a human to look at a container that an edit left in
// an unknown state.
func raiseRollbackFailed(name, detail string) {
	_, _ = RaiseAttention(AttentionInput{
		Key: rollbackAttentionKey(name), Kind: "edit_rollback_failed", Source: "editor",
		Severity: AttentionHigh, Title: fmt.Sprintf("Editing %s failed and could not be fully rolled back", name),
		Detail:      detail,
		SubjectKind: "container", Subject: name,
	})
}

// attachRevision records the applied spec in the container's history. A failure
// to record it never fails a change that already happened; it is reported as a
// warning instead.
func attachRevision(data map[string]interface{}, ec *editContext, actor Actor, oldName string, spec ContainerSpec, changes []Change, warnings []string) {
	if len(warnings) > 0 {
		data["warnings"] = warnings
	}
	if len(changes) == 0 {
		return
	}
	finalName := spec.Name
	moveSpecRevisions(oldName, finalName)
	kind, note := revisionApply, ""
	if ec.Pending != nil {
		kind, note = ec.Pending.Kind, ec.Pending.Note
	}
	if countSpecRevisions(finalName) == 0 {
		if _, err := saveSpecRevision(finalName, revisionInitial, "Before the first edit", actor.UserID, actor.Username, ec.Old, nil); err != nil {
			data["history_error"] = err.Error()
		}
	}
	id, err := saveSpecRevision(finalName, kind, note, actor.UserID, actor.Username, spec, changes)
	if err != nil {
		data["history_error"] = err.Error()
		return
	}
	data["revision_id"] = id
}

// ─── container.duplicate ─────────────────────────────────────────────────────

func duplicateContext(oc OpContext) (*editContext, error) {
	ec, err := loadEditContext(oc)
	if err != nil {
		return nil, err
	}
	ec.New.Name = oc.Params["name"]
	// Compose and Swarm identify their containers by label; a copy that carried
	// them would be taken for a replica of the original.
	labels := map[string]string{}
	for k, v := range ec.New.Labels {
		if !strings.HasPrefix(k, "com.docker.compose.") && !strings.HasPrefix(k, "com.docker.swarm.") {
			labels[k] = v
		}
	}
	ec.New.Labels = labels
	return ec, nil
}

func authorizeDuplicate(oc OpContext) *accessError {
	ec, err := duplicateContext(oc)
	if err != nil {
		return asAccessError(err)
	}
	return authorizeSpecChange(oc.Claims, ec, true)
}

func preflightDuplicate(oc OpContext) []Finding {
	ec, err := duplicateContext(oc)
	if err != nil {
		return []Finding{{Severity: SeverityBlock, Code: "unavailable", Message: err.Error()}}
	}
	ctx, cancel := planContext(oc)
	defer cancel()
	return buildEditPlan(ctx, oc.Cli, oc.Claims, ec, planOptions{Duplicate: true}).Findings
}

func planDuplicate(oc OpContext) (string, error) {
	ec, err := duplicateContext(oc)
	if err != nil {
		return "", err
	}
	start := ""
	if oc.Params["start"] == "true" {
		start = " and start it"
	}
	return fmt.Sprintf("Would create a copy of %s named %s%s.", ec.Target.Name, ec.New.Name, start), nil
}

func runDuplicate(oc OpContext) (OpResult, error) {
	if oc.Cli == nil {
		return OpResult{}, errors.New("docker is unavailable")
	}
	ec, err := duplicateContext(oc)
	if err != nil {
		return OpResult{}, err
	}
	for _, f := range structuralFindings(ec.Insp, ec.Unsupported, planOptions{Duplicate: true}) {
		if f.Severity == SeverityBlock {
			return OpResult{}, errors.New(f.Message)
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), 2*time.Minute)
	defer cancel()

	cfg, hc, nc := buildCreateConfig(ec.New, baseFromInspect(ec.Insp))
	createNC, extras := splitEndpoints(ec.New, nc)
	created, err := oc.Cli.ContainerCreate(ctx, client.ContainerCreateOptions{Config: cfg, HostConfig: hc, NetworkingConfig: createNC, Name: ec.New.Name})
	if err != nil {
		return OpResult{}, fmt.Errorf("could not create the copy: %s", dockerMessage(err))
	}
	for _, ep := range extras {
		if _, err := oc.Cli.NetworkConnect(ctx, ep.Name, client.NetworkConnectOptions{Container: created.ID, EndpointConfig: ep.Settings}); err != nil {
			_, _ = oc.Cli.ContainerRemove(ctx, created.ID, client.ContainerRemoveOptions{Force: true})
			return OpResult{}, fmt.Errorf("could not attach the copy to network %s: %s", ep.Name, dockerMessage(err))
		}
	}

	data := map[string]interface{}{"container": ec.New.Name, "id": created.ID, "source": ec.Target.Name, "started": false}
	msg := fmt.Sprintf("Created %s as a copy of %s", ec.New.Name, ec.Target.Name)
	if oc.Params["start"] == "true" {
		if _, err := oc.Cli.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
			data["start_error"] = dockerMessage(err)
			msg += "; it could not be started: " + dockerMessage(err)
		} else {
			data["started"] = true
			msg += " and started it"
		}
	}
	if len(created.Warnings) > 0 {
		data["warnings"] = created.Warnings
	}
	return OpResult{Message: msg, Data: data}, nil
}

// ─── container.rename ────────────────────────────────────────────────────────

func authorizeRename(oc OpContext) *accessError {
	if _, aerr := authorizeEditorBase(oc); aerr != nil {
		return aerr
	}
	return checkNewName(oc.Claims, oc.Params["name"])
}

func renameFindings(ctx context.Context, oc OpContext, t *editorTarget, insp container.InspectResponse) []Finding {
	var out []Finding
	name := oc.Params["name"]
	if name == t.Name {
		return append(out, Finding{Severity: SeverityBlock, Code: "same_name", Message: "The container already has this name."})
	}
	listed, err := oc.Cli.ContainerList(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		out = append(out, Finding{Severity: SeverityWarn, Code: "check_skipped", Message: "Name conflicts could not be checked: the container list is unavailable."})
	} else {
		for _, s := range listed.Items {
			if s.ID != t.ID && containerSummaryName(s) == name {
				out = append(out, Finding{Severity: SeverityBlock, Code: "name_conflict", Message: fmt.Sprintf("The name %s is already used by another container.", name)})
				break
			}
		}
	}
	if project := composeProject(insp.Config); project != "" {
		out = append(out, Finding{Severity: SeverityWarn, Code: "compose_managed", Message: fmt.Sprintf("%s is part of compose project %s; Compose will keep finding it by its labels, but its service name no longer matches the container name.", t.Name, project)})
	}
	return append(out, Finding{Severity: SeverityInfo, Code: "renamed", Message: fmt.Sprintf("Other containers that reach this one as %s will need the new name.", t.Name)})
}

func preflightRename(oc OpContext) []Finding {
	t, aerr := authorizeEditorBase(oc)
	if aerr != nil {
		return []Finding{{Severity: SeverityBlock, Code: "unavailable", Message: aerr.Message}}
	}
	ctx, cancel := planContext(oc)
	defer cancel()
	insp, err := oc.Cli.ContainerInspect(ctx, t.ID, client.ContainerInspectOptions{})
	if err != nil {
		return []Finding{{Severity: SeverityBlock, Code: "unavailable", Message: "Container not found"}}
	}
	return renameFindings(ctx, oc, t, insp.Container)
}

func planRename(oc OpContext) (string, error) {
	t, aerr := authorizeEditorBase(oc)
	if aerr != nil {
		return "", aerr
	}
	return fmt.Sprintf("Would rename container %s to %s (no restart).", t.Name, oc.Params["name"]), nil
}

func runRename(oc OpContext) (OpResult, error) {
	if oc.Cli == nil {
		return OpResult{}, errors.New("docker is unavailable")
	}
	t, aerr := authorizeEditorBase(oc)
	if aerr != nil {
		return OpResult{}, aerr
	}
	newName := oc.Params["name"]
	ctx, cancel := context.WithTimeout(context.WithoutCancel(oc.Ctx), 30*time.Second)
	defer cancel()
	if _, err := oc.Cli.ContainerRename(ctx, t.ID, client.ContainerRenameOptions{NewName: newName}); err != nil {
		return OpResult{}, fmt.Errorf("could not rename the container: %s", dockerMessage(err))
	}
	moveSpecRevisions(t.Name, newName)
	return OpResult{
		Message: fmt.Sprintf("Renamed container %s to %s", t.Name, newName),
		Data:    map[string]interface{}{"container": newName, "previous_name": t.Name, "id": t.ID},
	}, nil
}
