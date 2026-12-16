package main

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// EditPlan is what applying a spec would do, computed without touching the
// container. The same findings drive the plan endpoint and the operation's
// preflight, so what the editor shows is what the pipeline enforces.
type EditPlan struct {
	Changes          []Change  `json:"changes"`
	RecreateRequired bool      `json:"recreate_required"`
	InPlaceOK        bool      `json:"in_place_ok"`
	Findings         []Finding `json:"findings"`
}

type planOptions struct {
	AcceptAnonymousLoss bool
	ForceRecreate       bool // recreate even if only in-place settings changed
	Duplicate           bool // the spec is for a copy, not a replacement
	HealthTimeout       time.Duration
}

const defaultHealthTimeout = 60 * time.Second

func (p *EditPlan) add(severity, code, message string, overridable bool) {
	p.Findings = append(p.Findings, Finding{Severity: severity, Code: code, Message: message, Overridable: overridable})
}

// visibleToClaims reports whether the caller may know about a container, so a
// finding about another container never names one they cannot see.
func visibleToClaims(c *UserClaims, name, image string) bool {
	if c.IsAdmin {
		return true
	}
	return !isExcludedContainer(name, image) && matchesAuthorizedContainer(c.ID, name)
}

func containerSummaryName(s container.Summary) string {
	if len(s.Names) == 0 {
		return ""
	}
	return strings.TrimPrefix(s.Names[0], "/")
}

func isNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such") || strings.Contains(msg, "not found")
}

// imageRepo strips the tag and digest from an image reference.
func imageRepo(image string) string {
	if i := strings.Index(image, "@"); i >= 0 {
		image = image[:i]
	}
	if i := strings.LastIndex(image, ":"); i >= 0 && !strings.Contains(image[i:], "/") {
		image = image[:i]
	}
	return image
}

func ipsOverlap(a, b string) bool {
	unspecified := func(s string) bool {
		if s == "" {
			return true
		}
		addr, err := netip.ParseAddr(s)
		return err == nil && addr.IsUnspecified()
	}
	return unspecified(a) || unspecified(b) || a == b
}

func addrText(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// composeProject returns the Compose project that manages a container, if any.
func composeProject(cfg *container.Config) string {
	if cfg == nil {
		return ""
	}
	return cfg.Labels["com.docker.compose.project"]
}

// structuralFindings reports what makes a container unsafe to replace. They
// concern the container as it is, not the requested change, and each one
// refuses instead of guessing.
func structuralFindings(insp container.InspectResponse, unsupported []string, opts planOptions) []Finding {
	var out []Finding
	block := func(code, msg string, overridable bool) {
		out = append(out, Finding{Severity: SeverityBlock, Code: code, Message: msg, Overridable: overridable})
	}
	hc := insp.HostConfig
	if hc == nil {
		hc = &container.HostConfig{}
	}
	name := strings.TrimPrefix(insp.Name, "/")

	links := append([]string(nil), hc.Links...)
	if insp.NetworkSettings != nil {
		for _, ep := range insp.NetworkSettings.Networks {
			if ep != nil {
				links = append(links, ep.Links...)
			}
		}
	}
	if len(links) > 0 {
		block("links", fmt.Sprintf("%s uses legacy links (%s). Recreating it would break them; move it to a user-defined network with aliases first.", name, strings.Join(links, ", ")), false)
	}
	if len(hc.VolumesFrom) > 0 {
		block("volumes_from", fmt.Sprintf("%s takes volumes from %s. A recreate cannot reproduce that reliably; mount the volumes explicitly instead.", name, strings.Join(hc.VolumesFrom, ", ")), false)
	}
	if isSharedNamespace(string(hc.NetworkMode)) || isSharedNamespace(string(hc.PidMode)) || isSharedNamespace(string(hc.IpcMode)) {
		block("shared_namespace", fmt.Sprintf("%s shares a network, PID or IPC namespace with another container. That container would lose it on recreate, so the editor will not do this.", name), false)
	}
	if insp.Config != nil && insp.Config.Labels["com.docker.swarm.service.id"] != "" {
		block("swarm_managed", fmt.Sprintf("%s belongs to a Swarm service; change the service instead.", name), false)
	}
	for _, note := range unsupported {
		block("unsupported_setting", "Cannot edit safely: "+note+".", false)
	}

	if opts.Duplicate {
		return out
	}

	if hc.AutoRemove {
		block("auto_remove", fmt.Sprintf("%s is set to remove itself when it stops. Stopping it for a recreate would delete it with no way back.", name), false)
	}
	if st := insp.State; st != nil {
		switch st.Status {
		case container.StatePaused:
			block("bad_state", fmt.Sprintf("%s is paused; unpause it first.", name), false)
		case container.StateRemoving, container.StateDead:
			block("bad_state", fmt.Sprintf("%s is %s and cannot be recreated.", name, st.Status), false)
		}
	}
	if anon := anonymousVolumes(insp); len(anon) > 0 && !opts.AcceptAnonymousLoss {
		dests := make([]string, len(anon))
		for i, a := range anon {
			dests[i] = a.Destination
		}
		block("anonymous_volumes", fmt.Sprintf("%s has anonymous volumes (at %s). The new container gets fresh ones and the old data would be left behind, unattached. Confirm with accept_anonymous_volume_loss, or mount a named volume at those paths first.", name, strings.Join(dests, ", ")), false)
	}
	if project := composeProject(insp.Config); project != "" {
		block("compose_managed", fmt.Sprintf("%s is managed by compose project %s; edit the stack instead. An administrator can override this.", name, project), true)
	}
	return out
}

type anonymousVolume struct{ Name, Destination string }

// anonymousVolumes lists the container's volumes that Docker created without a
// name (their name is a 64-character hex ID).
func anonymousVolumes(insp container.InspectResponse) []anonymousVolume {
	var out []anonymousVolume
	for _, m := range insp.Mounts {
		if m.Type == "volume" && anonymousVolumeName.MatchString(m.Name) {
			out = append(out, anonymousVolume{Name: m.Name, Destination: m.Destination})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Destination < out[j].Destination })
	return out
}

var envPlaceholderValueRE = regexp.MustCompile(`\$\{[^}]*\}|\$[A-Za-z_]`)

// buildEditPlan computes the changes and findings for ec.New against the
// container as it is now. Docker is only read.
func buildEditPlan(ctx context.Context, cli *client.Client, claims *UserClaims, ec *editContext, opts planOptions) EditPlan {
	changes := diffSpecs(ec.Old, ec.New)
	plan := EditPlan{Changes: changes, Findings: []Finding{}}
	plan.InPlaceOK = !opts.ForceRecreate && !opts.Duplicate && inPlaceUpdatable(changes, ec.Old, ec.New)
	plan.RecreateRequired = !opts.Duplicate && !plan.InPlaceOK && (opts.ForceRecreate || len(changes) > 0)

	willReplace := plan.RecreateRequired
	if willReplace || opts.Duplicate {
		plan.Findings = append(plan.Findings, structuralFindings(ec.Insp, ec.Unsupported, opts)...)
	}
	if !willReplace && !opts.Duplicate {
		return plan
	}

	spec := ec.New
	for _, d := range introducedDangers(dangerBaseline(ec, opts), spec) {
		plan.add(SeverityWarn, "dangerous_setting", "Risky setting: "+d.Reason+".", false)
	}

	nameChanged := opts.Duplicate || spec.Name != ec.Old.Name
	listed, listErr := cli.ContainerList(ctx, client.ContainerListOptions{All: true})
	if listErr != nil {
		plan.add(SeverityWarn, "check_skipped", "Name and port conflicts could not be checked: the container list is unavailable.", false)
	} else {
		if nameChanged {
			for _, s := range listed.Items {
				if s.ID == ec.Target.ID && !opts.Duplicate {
					continue
				}
				if containerSummaryName(s) == spec.Name {
					plan.add(SeverityBlock, "name_conflict", fmt.Sprintf("The name %s is already used by another container.", spec.Name), false)
					break
				}
			}
		}
		plan.portConflicts(claims, ec, listed.Items, spec, opts.Duplicate)
	}

	plan.networkFindings(ctx, cli, spec)

	if opts.Duplicate || spec.Image != ec.Old.Image {
		if _, err := cli.ImageInspect(ctx, spec.Image); err != nil {
			if isNotFoundErr(err) {
				plan.add(SeverityWarn, "image_missing", fmt.Sprintf("The image %s is not present on this host. LightHouse does not pull images here, so pull it first or the change will fail.", spec.Image), false)
			} else {
				plan.add(SeverityWarn, "check_skipped", "The image could not be checked on this host.", false)
			}
		}
	}

	plan.specFindings(ec, opts)

	if !opts.Duplicate && !ec.Target.Running {
		plan.add(SeverityInfo, "not_running", "The container is stopped: the new one is created but not started.", false)
	}
	if willReplace && !opts.Duplicate && spec.Name != ec.Old.Name {
		plan.add(SeverityInfo, "renamed", fmt.Sprintf("Other containers that reach this one as %s will need the new name.", ec.Old.Name), false)
	}
	return plan
}

// dangerBaseline is what a change is compared with when looking for risky
// settings: the container as it is, or nothing at all for a copy.
func dangerBaseline(ec *editContext, opts planOptions) ContainerSpec {
	if opts.Duplicate {
		return ContainerSpec{}
	}
	return ec.Old
}

// portConflicts reports published host ports that a running container already
// holds. The container being replaced is skipped (it is stopped first); the
// original of a copy keeps running, so it counts.
func (p *EditPlan) portConflicts(claims *UserClaims, ec *editContext, others []container.Summary, spec ContainerSpec, duplicate bool) {
	for _, want := range spec.Ports {
		if want.HostPort == 0 {
			continue
		}
		for _, s := range others {
			if (s.ID == ec.Target.ID && !duplicate) || (s.State != container.StateRunning && s.State != container.StateRestarting) {
				continue
			}
			for _, have := range s.Ports {
				if int(have.PublicPort) != want.HostPort || have.Type != want.Protocol || !ipsOverlap(want.HostIP, addrText(have.IP)) {
					continue
				}
				who := "another container"
				if name := containerSummaryName(s); visibleToClaims(claims, name, s.Image) {
					who = "container " + name
				}
				p.add(SeverityBlock, "port_conflict", fmt.Sprintf("Host port %d/%s is already published by %s.", want.HostPort, want.Protocol, who), false)
			}
		}
	}
}

func (p *EditPlan) networkFindings(ctx context.Context, cli *client.Client, spec ContainerSpec) {
	if len(spec.Networks) == 0 {
		return
	}
	nets, err := cli.NetworkList(ctx, client.NetworkListOptions{})
	if err != nil {
		p.add(SeverityWarn, "check_skipped", "The networks could not be checked: the network list is unavailable.", false)
		return
	}
	existing := map[string]bool{}
	for _, n := range nets.Items {
		existing[n.Name] = true
	}
	for _, a := range spec.Networks {
		if a.Name != "bridge" && !existing[a.Name] {
			p.add(SeverityBlock, "network_missing", fmt.Sprintf("The network %s does not exist on this host.", a.Name), false)
		}
	}
}

// specFindings are the checks that need no Docker call.
func (p *EditPlan) specFindings(ec *editContext, opts planOptions) {
	spec := ec.New

	oldBinds := map[string]bool{}
	for _, m := range ec.Old.Mounts {
		if m.Type == "bind" {
			oldBinds[m.Source+"\x00"+m.Target] = true
		}
	}
	for _, m := range spec.Mounts {
		if m.Type == "bind" && (opts.Duplicate || !oldBinds[m.Source+"\x00"+m.Target]) {
			p.add(SeverityInfo, "bind_unverifiable", "Bind mount sources are paths on the Docker host; LightHouse cannot check that they exist.", false)
			break
		}
	}

	oldEnv := map[string]string{}
	for _, e := range ec.Old.Env {
		oldEnv[e.Key] = e.Value
	}
	for _, e := range spec.Env {
		if v, had := oldEnv[e.Key]; (had && v == e.Value) || isSecretEnvKey(e.Key) {
			continue
		}
		if m := envPlaceholderValueRE.FindString(e.Value); m != "" {
			p.add(SeverityWarn, "env_placeholder", fmt.Sprintf("The value of %s contains %q. Docker does not expand placeholders; the text is used as it is.", e.Key, m), false)
		}
	}

	if !opts.Duplicate && imageRepo(spec.Image) != imageRepo(ec.Old.Image) &&
		(len(spec.Command) > 0 || len(spec.Entrypoint) > 0) &&
		equalStrings(spec.Command, ec.Old.Command) && equalStrings(spec.Entrypoint, ec.Old.Entrypoint) {
		p.add(SeverityWarn, "command_pinned", "The image changed, but the command and entrypoint are kept from the old container. Clear them if the new image should use its own defaults.", false)
	}

	if h := spec.Healthcheck; h != nil && !(len(h.Test) == 1 && h.Test[0] == "NONE") && !opts.Duplicate {
		interval, _ := parseDurationLoose(h.Interval)
		if interval == 0 {
			interval = 30 * time.Second
		}
		start, _ := parseDurationLoose(h.StartPeriod)
		timeout := opts.HealthTimeout
		if timeout == 0 {
			timeout = defaultHealthTimeout
		}
		if start+interval > timeout {
			p.add(SeverityWarn, "health_timeout", fmt.Sprintf("The healthcheck needs up to %s before it can report healthy, longer than the %s health gate. Raise health_timeout or the change may be rolled back.", formatDurationCompact(start+interval), formatDurationCompact(timeout)), false)
		}
	}

	if opts.Duplicate {
		p.duplicateFindings(spec)
	}
}

// duplicateFindings warn about what a copy shares with its original.
func (p *EditPlan) duplicateFindings(spec ContainerSpec) {
	var shared []string
	for _, m := range spec.Mounts {
		if (m.Type == "volume" && m.Source != "") || m.Type == "bind" {
			shared = append(shared, m.Target)
		}
	}
	if len(shared) > 0 {
		p.add(SeverityWarn, "shared_data", fmt.Sprintf("The copy uses the same volumes and host folders as the original (at %s). Running both at once can corrupt their data.", strings.Join(shared, ", ")), false)
	}
	for _, n := range spec.Networks {
		if n.IPv4 != "" || n.IPv6 != "" {
			p.add(SeverityWarn, "static_ip", fmt.Sprintf("The fixed address on %s is already used by the original; change it or the copy cannot start.", n.Name), false)
		}
	}
	for _, k := range sortedMapKeys(spec.Labels) {
		if strings.HasPrefix(k, "com.docker.compose.") {
			p.add(SeverityInfo, "compose_labels", "Docker Compose labels are removed from the copy so Compose does not mistake it for one of its own containers.", false)
			break
		}
	}
}

// planText describes a plan in one paragraph, for dry runs and the audit log.
func planText(name string, plan EditPlan, healthTimeout time.Duration) string {
	if len(plan.Changes) == 0 && !plan.RecreateRequired {
		return fmt.Sprintf("Container %s: no changes.", name)
	}
	summary := "its current configuration"
	if len(plan.Changes) > 0 {
		summary = summarizeChanges(plan.Changes, 12)
	}
	if plan.InPlaceOK {
		return fmt.Sprintf("Would update container %s in place, without a restart: %s.", name, summary)
	}
	if healthTimeout == 0 {
		healthTimeout = defaultHealthTimeout
	}
	return fmt.Sprintf("Would recreate container %s (%s). The old container is stopped, renamed and removed once the new one is healthy (waiting up to %s); if it does not come up, the old one is restored.", name, summary, formatDurationCompact(healthTimeout))
}
