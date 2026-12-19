package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/distribution/reference"
	"github.com/labstack/echo/v4"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/image"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/api/types/system"
	"github.com/moby/moby/api/types/volume"
	"github.com/moby/moby/client"
)

// Preflight: look before you leap. These checks run before a stack is deployed
// or a container is created and report, as Findings, what is likely to go
// wrong: clashing ports and names, missing networks and volumes, images for the
// wrong CPU, a full disk, unset variables, mounts that hand over the host, and
// which services a deploy would recreate. They only read Docker state, never
// call a registry, and never put a secret value into a message.

// diskUsageFn reports the disk LightHouse runs on; tests replace it.
var diskUsageFn = rootFilesystemUsage

const (
	preflightTimeout   = 30 * time.Second
	dockerCallTimeout  = 8 * time.Second
	maxImageInspects   = 15
	maxFindingsPerKind = 10
	minFreeDiskBytes   = 256 << 20
	lowFreeDiskBytes   = 2 << 30
)

func init() {
	RegisterFeatureRoutes(registerPreflightRoutes)
}

// preflightViewer is who the findings are for: it decides which container
// names may be mentioned and whether risky mounts are a warning or a block.
type preflightViewer struct {
	Admin  bool
	UserID int
}

func viewerFromClaims(c *UserClaims) preflightViewer {
	if c == nil {
		return preflightViewer{}
	}
	return preflightViewer{Admin: c.IsAdmin, UserID: c.ID}
}

// canSee reports whether the viewer may be told about a container.
func (v preflightViewer) canSee(name, image string) bool {
	if v.Admin {
		return true
	}
	if v.UserID == 0 || isExcludedContainer(name, image) {
		return false
	}
	return matchesAuthorizedContainer(v.UserID, name)
}

// ─── Docker state, read lazily and tolerantly ────────────────────────────────

// dockerSnapshot reads what the checks need from Docker, each at most once. A
// call that fails is remembered and reported once as "skipped", never as a block.
type dockerSnapshot struct {
	ctx context.Context
	cli *client.Client

	containers  []container.Summary
	images      []image.Summary
	networks    []network.Summary
	volumes     []volume.Volume
	info        *system.Info
	inspects    map[string]*image.InspectResponse
	inspectsRun int

	tried   map[string]bool
	working map[string]bool
	skipped []string
}

func newDockerSnapshot(ctx context.Context, cli *client.Client) *dockerSnapshot {
	return &dockerSnapshot{ctx: ctx, cli: cli, tried: map[string]bool{}, working: map[string]bool{}, inspects: map[string]*image.InspectResponse{}}
}

// load runs fetch once per name and records whether it worked.
func (d *dockerSnapshot) load(name string, fetch func(ctx context.Context) error) bool {
	if d.tried[name] {
		return d.working[name]
	}
	d.tried[name] = true
	if d.cli == nil {
		d.skipped = append(d.skipped, name)
		return false
	}
	callCtx, cancel := context.WithTimeout(d.ctx, dockerCallTimeout)
	defer cancel()
	if err := fetch(callCtx); err != nil {
		d.skipped = append(d.skipped, name)
		return false
	}
	d.working[name] = true
	return true
}

func (d *dockerSnapshot) Containers() ([]container.Summary, bool) {
	ok := d.load("containers", func(ctx context.Context) error {
		res, err := d.cli.ContainerList(ctx, client.ContainerListOptions{All: true})
		d.containers = res.Items
		return err
	})
	return d.containers, ok
}

func (d *dockerSnapshot) Images() ([]image.Summary, bool) {
	ok := d.load("images", func(ctx context.Context) error {
		res, err := d.cli.ImageList(ctx, client.ImageListOptions{})
		d.images = res.Items
		return err
	})
	return d.images, ok
}

func (d *dockerSnapshot) Networks() ([]network.Summary, bool) {
	ok := d.load("networks", func(ctx context.Context) error {
		res, err := d.cli.NetworkList(ctx, client.NetworkListOptions{})
		d.networks = res.Items
		return err
	})
	return d.networks, ok
}

func (d *dockerSnapshot) Volumes() ([]volume.Volume, bool) {
	ok := d.load("volumes", func(ctx context.Context) error {
		res, err := d.cli.VolumeList(ctx, client.VolumeListOptions{})
		d.volumes = res.Items
		return err
	})
	return d.volumes, ok
}

func (d *dockerSnapshot) Info() (*system.Info, bool) {
	ok := d.load("host info", func(ctx context.Context) error {
		res, err := d.cli.Info(ctx, client.InfoOptions{})
		if err == nil {
			info := res.Info
			d.info = &info
		}
		return err
	})
	return d.info, ok
}

// InspectImage returns details of a local image, or nil.
func (d *dockerSnapshot) InspectImage(ref string) *image.InspectResponse {
	if got, ok := d.inspects[ref]; ok {
		return got
	}
	d.inspects[ref] = nil
	if d.cli == nil || d.inspectsRun >= maxImageInspects {
		return nil
	}
	d.inspectsRun++
	callCtx, cancel := context.WithTimeout(d.ctx, dockerCallTimeout)
	defer cancel()
	res, err := d.cli.ImageInspect(callCtx, ref)
	if err != nil {
		return nil
	}
	d.inspects[ref] = &res.InspectResponse
	return d.inspects[ref]
}

// ─── collecting findings ─────────────────────────────────────────────────────

type preflightRun struct {
	viewer   preflightViewer
	snap     *dockerSnapshot
	findings []Finding
}

func (r *preflightRun) add(severity, code, message string) {
	r.findings = append(r.findings, Finding{Severity: severity, Code: code, Message: message})
}

// addOverridable adds a block an administrator may override with Force: the
// facts it rests on (a running container, a missing network) can be stale.
func (r *preflightRun) addOverridable(code, message string) {
	r.findings = append(r.findings, Finding{Severity: SeverityBlock, Code: code, Message: message, Overridable: true})
}

var severityOrder = map[string]int{SeverityBlock: 0, SeverityWarn: 1, SeverityInfo: 2}

// sorted returns the findings most serious first, keeping discovery order
// within a severity.
func (r *preflightRun) sorted() []Finding {
	out := append([]Finding(nil), r.findings...)
	sort.SliceStable(out, func(i, j int) bool { return severityOrder[out[i].Severity] < severityOrder[out[j].Severity] })
	return out
}

// finish adds notes about checks that could not run.
func (r *preflightRun) finish() {
	if len(r.snap.skipped) > 0 {
		r.add(SeverityInfo, "docker_unavailable",
			"Docker could not be queried for: "+strings.Join(r.snap.skipped, ", ")+". The checks that depend on it were skipped.")
	}
	if LighthouseMode == "hub" {
		r.add(SeverityInfo, "hub_local_only",
			"These checks cover the Docker host LightHouse runs on. Containers on connected nodes are not considered.")
	}
}

func limited(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:n], ", "), len(items)-n)
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func plural1(n int, singular, pluralForm string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", n, pluralForm)
}

func formatGiB(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(1<<30))
	default:
		return fmt.Sprintf("%d MiB", b>>20)
	}
}

// ─── public API ──────────────────────────────────────────────────────────────

// PreflightStack checks a stack definition before it is saved, deployed or
// changed. name is the stack's (compose project) name and may be empty for a
// stack that has none yet; current is the stored stack being edited, if any.
// It reports as the least privileged viewer: risky mounts are blocked and
// containers are not named. Use PreflightStackAs to report for a known caller.
func PreflightStack(ctx context.Context, cli *client.Client, name, composeYAML, envContent string, current *db.Stack) []Finding {
	findings, _ := runStackPreflight(ctx, cli, preflightViewer{}, name, composeYAML, envContent, current)
	return findings
}

// PreflightStackAs is PreflightStack for a known caller.
func PreflightStackAs(ctx context.Context, cli *client.Client, claims *UserClaims, name, composeYAML, envContent string, current *db.Stack) []Finding {
	findings, _ := runStackPreflight(ctx, cli, viewerFromClaims(claims), name, composeYAML, envContent, current)
	return findings
}

// PreflightContainerCreate checks a container create request.
func PreflightContainerCreate(ctx context.Context, cli *client.Client, req ContainerCreateRequest) []Finding {
	return runContainerPreflight(ctx, cli, preflightViewer{}, req)
}

// PreflightContainerCreateAs is PreflightContainerCreate for a known caller.
func PreflightContainerCreateAs(ctx context.Context, cli *client.Client, claims *UserClaims, req ContainerCreateRequest) []Finding {
	return runContainerPreflight(ctx, cli, viewerFromClaims(claims), req)
}

// ─── stack preflight ─────────────────────────────────────────────────────────

var projectNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// stackPreflightResult is everything one stack preflight produced.
type stackPreflightResult struct {
	Findings []Finding
	Plan     *RecreatePlan
	Services []string
}

func runStackPreflight(ctx context.Context, cli *client.Client, viewer preflightViewer, name, composeYAML, envContent string, current *db.Stack) ([]Finding, *RecreatePlan) {
	res := runStackPreflightFull(ctx, cli, viewer, name, composeYAML, envContent, current)
	return res.Findings, res.Plan
}

func runStackPreflightFull(ctx context.Context, cli *client.Client, viewer preflightViewer, name, composeYAML, envContent string, current *db.Stack) stackPreflightResult {
	ctx, cancel := context.WithTimeout(ctx, preflightTimeout)
	defer cancel()
	r := &preflightRun{viewer: viewer, snap: newDockerSnapshot(ctx, cli)}
	name = strings.TrimSpace(name)

	r.checkStackName(name, current)

	proj, err := parseComposeProject(composeYAML)
	if err != nil {
		r.addOverridable("compose_invalid", err.Error()+".")
		return stackPreflightResult{Findings: r.sorted()}
	}
	env := parseEnvFile(envContent)

	r.checkStructure(proj, env.Vars)
	r.checkVariables(proj, env)

	var services []composeService
	for _, svcName := range proj.Order {
		services = append(services, loadService(svcName, proj.Services[svcName], env.Vars))
	}
	r.checkEnvFiles(services, envContent != "")
	r.checkBinds(services)
	r.checkHostAccess(services)
	r.checkDuplicatePorts(services)
	r.checkMemory(services)
	r.checkPortConflicts(name, services)
	r.checkNameConflicts(name, services)
	r.checkExternalResources(proj, env.Vars)
	toPull := r.checkImages(services)
	r.checkDisk(toPull)
	plan := r.checkRecreate(name, current, proj, env)
	r.finish()

	return stackPreflightResult{Findings: r.sorted(), Plan: plan, Services: proj.Order}
}

func (r *preflightRun) checkStackName(name string, current *db.Stack) {
	if name == "" {
		return
	}
	if !projectNamePattern.MatchString(name) || len(name) > 63 {
		r.add(SeverityBlock, "stack_name_invalid",
			"Docker Compose project names may only contain lowercase letters, digits, hyphens and underscores, and must start with a letter or digit.")
		return
	}
	if current != nil || db.GormDB == nil {
		return
	}
	var n int64
	if err := db.GormDB.Model(&db.Stack{}).Where("name = ?", name).Count(&n).Error; err == nil && n > 0 {
		r.add(SeverityBlock, "stack_name_taken", fmt.Sprintf("A stack named %q already exists.", name))
	}
}

func (r *preflightRun) checkStructure(proj *safetyComposeProject, env map[string]string) {
	if len(proj.Order) == 0 {
		r.add(SeverityWarn, "no_services", "The compose file defines no services, so deploying it starts nothing.")
	}
	for _, name := range proj.Invalid {
		r.addOverridable("service_invalid", fmt.Sprintf("Service %s must be a mapping with an image or build section.", name))
	}
	invalid := map[string]bool{}
	for _, name := range proj.Invalid {
		invalid[name] = true
	}
	for _, name := range proj.Order {
		if invalid[name] {
			continue
		}
		raw := proj.Services[name]
		image, resolved := expand(scalarString(raw["image"]), env)
		inherits := raw["extends"] != nil || raw["provider"] != nil // the image can come from elsewhere
		if raw["build"] == nil && !inherits && (raw["image"] == nil || (resolved && strings.TrimSpace(image) == "")) {
			r.addOverridable("service_no_image", fmt.Sprintf("Service %s has neither an image nor a build section.", name))
		}
		for _, n := range loadService(name, raw, env).Networks {
			if _, declared := proj.Networks[n]; !declared && n != "default" {
				r.addOverridable("network_undefined", fmt.Sprintf("Service %s uses network %s, which is not declared under networks:.", name, n))
			}
		}
	}
}

func (r *preflightRun) checkVariables(proj *safetyComposeProject, env envFile) {
	problems := collectVarProblems(proj.Doc, env.Vars)
	keys := make([]string, 0, len(env.Vars))
	for k := range env.Vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !env.Interpolated[k] {
			continue
		}
		_, probs := interpolate(env.Vars[k], env.Vars)
		for _, p := range probs {
			p.Where = ".env: " + k
			problems = append(problems, p)
		}
	}

	type group struct {
		problem varProblem
		count   int
	}
	var order []string
	groups := map[string]*group{}
	for _, p := range problems {
		key := p.Problem + ":" + p.Name
		if g, ok := groups[key]; ok {
			g.count++
			continue
		}
		groups[key] = &group{problem: p, count: 1}
		order = append(order, key)
	}
	for i, key := range order {
		if i == maxFindingsPerKind {
			r.add(SeverityInfo, "unresolved_variable", fmt.Sprintf("%d more unresolved variables are not listed.", len(order)-maxFindingsPerKind))
			break
		}
		g := groups[key]
		where := g.problem.Where
		if g.count > 1 {
			where += fmt.Sprintf(" (and %d more places)", g.count-1)
		}
		if g.problem.Problem == varRequired {
			r.addOverridable("required_variable_missing",
				fmt.Sprintf("Variable %s is required in %s but has no value in the stack's .env, so docker compose will refuse to start.", g.problem.Name, where))
			continue
		}
		r.add(SeverityWarn, "unresolved_variable",
			fmt.Sprintf("Variable %s is used in %s but is not defined in the stack's .env and has no default; Compose will substitute an empty value.", g.problem.Name, where))
	}
}

func (r *preflightRun) checkEnvFiles(services []composeService, hasEnv bool) {
	for _, svc := range services {
		for _, f := range svc.EnvFiles {
			f = strings.TrimSpace(f)
			switch {
			case f == "":
			case f == ".env" || f == "./.env":
				if !hasEnv {
					r.addOverridable("env_file_missing",
						fmt.Sprintf("Service %s reads env_file %s, but this stack's .env is empty, so there is no such file and Compose will stop. Add variables in the .env tab or remove the env_file entry.", svc.Name, f))
				}
			default:
				r.addOverridable("env_file_missing",
					fmt.Sprintf("Service %s reads env_file %s, but a stack only has a docker-compose.yml and one .env file, so Compose will not find it. Put the variables in the stack's .env tab or under environment:.", svc.Name, displayRef(f)))
			}
		}
	}
}

func (r *preflightRun) checkBinds(services []composeService) {
	reportedEphemeral := map[string]bool{}
	for _, svc := range services {
		for _, b := range svc.Binds {
			if reason := unsafeBindReason(b.Source); reason != "" {
				msg := fmt.Sprintf("Service %s mounts %s, which is %s.", svc.Name, b.Source, reason)
				if r.viewer.Admin {
					r.add(SeverityWarn, "unsafe_bind_path", msg+" Anything in the container can then act on the host.")
				} else {
					r.add(SeverityBlock, "unsafe_bind_path", msg+" Only administrators may deploy stacks that do this; use a named volume or ask one.")
				}
				continue
			}
			if !strings.HasPrefix(b.Source, "/") && !reportedEphemeral[b.Source] {
				reportedEphemeral[b.Source] = true
				r.add(SeverityWarn, "ephemeral_bind_path",
					fmt.Sprintf("Service %s mounts the relative path %s, which resolves inside LightHouse's temporary stack workspace and is not a lasting location. Use an absolute path or a named volume so the data survives clean-ups.", svc.Name, b.Source))
			}
		}
	}
}

func (r *preflightRun) checkHostAccess(services []composeService) {
	var privileged, hostPID []string
	for _, svc := range services {
		if svc.Privileged {
			privileged = append(privileged, svc.Name)
		}
		if svc.HostPID {
			hostPID = append(hostPID, svc.Name)
		}
	}
	if len(privileged) > 0 {
		r.add(SeverityWarn, "privileged_service", fmt.Sprintf("%s run privileged, which gives them nearly full control of the host.", limited(privileged, 5)))
	}
	if len(hostPID) > 0 {
		r.add(SeverityWarn, "host_pid_namespace", fmt.Sprintf("%s share the host's process namespace and can see and signal every process on it.", limited(hostPID, 5)))
	}
}

func (r *preflightRun) checkDuplicatePorts(services []composeService) {
	var all []publishedPort
	for _, svc := range services {
		all = append(all, svc.Ports...)
	}
	reported := 0
	for i := range all {
		for j := i + 1; j < len(all); j++ {
			if portsOverlap(all[i], all[j]) {
				if reported++; reported > maxFindingsPerKind {
					return
				}
				r.add(SeverityBlock, "port_duplicate", fmt.Sprintf("Services %s and %s both publish host port %s.", all[i].Service, all[j].Service, all[i]))
			}
		}
	}
}

func (r *preflightRun) checkMemory(services []composeService) {
	var total int64
	for _, svc := range services {
		total += svc.MemoryLimit * int64(svc.Replicas)
	}
	if total == 0 {
		return
	}
	info, ok := r.snap.Info()
	if !ok || info.MemTotal <= 0 || total <= info.MemTotal {
		return
	}
	r.add(SeverityWarn, "memory_overcommit",
		fmt.Sprintf("The memory limits of this stack add up to %s, more than the %s of RAM on this host. Limits are caps, but if the services use them the kernel will start killing processes.", formatGiB(total), formatGiB(info.MemTotal)))
}

// publishedHostPort is a host port a running container holds.
type publishedHostPort struct {
	publishedPort
	name    string
	image   string
	project string
}

func runningHostPorts(containers []container.Summary) []publishedHostPort {
	var out []publishedHostPort
	for _, c := range containers {
		switch c.State {
		case container.StateRunning, container.StatePaused, container.StateRestarting:
		default:
			continue
		}
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		for _, p := range c.Ports {
			if p.PublicPort == 0 {
				continue
			}
			ip := ""
			if p.IP.IsValid() {
				ip = p.IP.String()
			}
			out = append(out, publishedHostPort{
				publishedPort: publishedPort{IP: ip, Start: int(p.PublicPort), End: int(p.PublicPort), Proto: strings.ToLower(p.Type)},
				name:          name, image: c.Image, project: c.Labels["com.docker.compose.project"],
			})
		}
	}
	return out
}

func (r *preflightRun) checkPortConflicts(project string, services []composeService) {
	var wanted []publishedPort
	for _, svc := range services {
		wanted = append(wanted, svc.Ports...)
	}
	if len(wanted) == 0 {
		return
	}
	containers, ok := r.snap.Containers()
	if !ok {
		return
	}
	r.reportPortConflicts(project, wanted, runningHostPorts(containers))
}

func (r *preflightRun) reportPortConflicts(project string, wanted []publishedPort, held []publishedHostPort) {
	reported := map[string]bool{}
	count := 0
	for _, want := range wanted {
		for _, h := range held {
			if project != "" && h.project == project {
				continue // the stack's own containers are replaced by the deploy
			}
			if !portsOverlap(want, h.publishedPort) {
				continue
			}
			key := want.String() + "|" + h.name
			if reported[key] {
				continue
			}
			reported[key] = true
			if count++; count > maxFindingsPerKind {
				return
			}
			who := "another container on this host"
			if r.viewer.canSee(h.name, h.image) {
				who = fmt.Sprintf("container %q", h.name)
			}
			subject := fmt.Sprintf("Host port %s", want)
			if want.Service != "" {
				subject += fmt.Sprintf(" (service %s)", want.Service)
			}
			r.addOverridable("port_conflict", fmt.Sprintf("%s is already published by %s.", subject, who))
		}
	}
}

func containerHasName(c container.Summary, name string) bool {
	for _, n := range c.Names {
		if strings.TrimPrefix(n, "/") == name {
			return true
		}
	}
	return false
}

func (r *preflightRun) checkNameConflicts(project string, services []composeService) {
	seen := map[string]string{}
	var named []composeService
	for _, svc := range services {
		if svc.ContainerName == "" {
			continue
		}
		if other, dup := seen[svc.ContainerName]; dup {
			r.add(SeverityBlock, "name_duplicate", fmt.Sprintf("Services %s and %s both use container_name %q.", other, svc.Name, svc.ContainerName))
			continue
		}
		seen[svc.ContainerName] = svc.Name
		named = append(named, svc)
	}
	if len(named) == 0 {
		return
	}
	containers, ok := r.snap.Containers()
	if !ok {
		return
	}
	for _, svc := range named {
		for _, c := range containers {
			if containerHasName(c, svc.ContainerName) && (project == "" || c.Labels["com.docker.compose.project"] != project) {
				r.addOverridable("name_conflict", fmt.Sprintf("Container name %q (service %s) is already used by an existing container.", svc.ContainerName, svc.Name))
				break
			}
		}
	}
}

// externalName returns the real name of an `external` network or volume and
// whether the definition is external at all.
func externalName(key string, def map[string]interface{}, env map[string]string) (string, bool) {
	ext, isExternal := def["external"]
	if !isExternal || scalarString(ext) == "false" {
		return "", false
	}
	name := key
	if n := scalarString(def["name"]); n != "" {
		name = n
	} else if m, ok := ext.(map[string]interface{}); ok && scalarString(m["name"]) != "" {
		name = scalarString(m["name"])
	}
	expanded, ok := expand(name, env)
	if !ok {
		return "", false
	}
	return expanded, true
}

func (r *preflightRun) checkExternalResources(proj *safetyComposeProject, env map[string]string) {
	var networks, volumes []string
	for key, def := range proj.Networks {
		if name, ok := externalName(key, def, env); ok {
			networks = append(networks, name)
		}
	}
	for key, def := range proj.Volumes {
		if name, ok := externalName(key, def, env); ok {
			volumes = append(volumes, name)
		}
	}
	sort.Strings(networks)
	sort.Strings(volumes)

	if len(networks) > 0 {
		if existing, ok := r.snap.Networks(); ok {
			have := map[string]bool{}
			for _, n := range existing {
				have[n.Name] = true
				have[n.ID] = true
			}
			for _, name := range networks {
				if !have[name] {
					r.addOverridable("external_network_missing",
						fmt.Sprintf("Network %q is declared external but does not exist on this host. Create it first (docker network create %s) or remove external: true so the stack creates it.", name, name))
				}
			}
		}
	}
	if len(volumes) > 0 {
		if existing, ok := r.snap.Volumes(); ok {
			have := map[string]bool{}
			for _, v := range existing {
				have[v.Name] = true
			}
			for _, name := range volumes {
				if !have[name] {
					r.addOverridable("external_volume_missing",
						fmt.Sprintf("Volume %q is declared external but does not exist on this host. Create it first (docker volume create %s) or remove external: true so the stack creates it.", name, name))
				}
			}
		}
	}
}

// ─── images ──────────────────────────────────────────────────────────────────

// normalizeArch maps the names Docker uses for CPU architectures onto one set.
func normalizeArch(arch string) string {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "x86_64", "amd64", "x86-64":
		return "amd64"
	case "aarch64", "arm64", "arm64v8":
		return "arm64"
	case "armv7l", "armv6l", "armhf", "arm", "armv7", "armv6":
		return "arm"
	case "i386", "i686", "386":
		return "386"
	}
	return strings.ToLower(strings.TrimSpace(arch))
}

// platformArch returns the architecture part of an os/arch[/variant] string.
func platformArch(platform string) string {
	parts := strings.Split(platform, "/")
	if len(parts) >= 2 {
		return normalizeArch(parts[1])
	}
	return normalizeArch(platform)
}

func displayRef(s string) string {
	if len(s) > 100 {
		s = s[:100] + "…"
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// localImageIndex answers "is this image already on the host?".
type localImageIndex struct {
	refs map[string]bool
	ids  []string
}

// imageRefKey is the form a reference is compared in: name and digest when
// it pins one, else name and tag (latest when none is given).
func imageRefKey(named reference.Named) string {
	if digested, ok := named.(reference.Canonical); ok {
		return digested.Name() + "@" + digested.Digest().String()
	}
	return reference.TagNameOnly(named).String()
}

func newLocalImageIndex(images []image.Summary) localImageIndex {
	idx := localImageIndex{refs: map[string]bool{}}
	for _, img := range images {
		idx.ids = append(idx.ids, strings.TrimPrefix(img.ID, "sha256:"))
		for _, tag := range img.RepoTags {
			if named, err := reference.ParseNormalizedNamed(tag); err == nil {
				idx.refs[imageRefKey(named)] = true
			}
		}
		for _, digest := range img.RepoDigests {
			if named, err := reference.ParseNormalizedNamed(digest); err == nil {
				idx.refs[imageRefKey(named)] = true
			}
		}
	}
	return idx
}

func (idx localImageIndex) has(ref string) bool {
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		// An image ID (or its prefix) is not a valid name but is a valid reference.
		short := strings.TrimPrefix(strings.ToLower(ref), "sha256:")
		if len(short) < 4 {
			return false
		}
		for _, id := range idx.ids {
			if strings.HasPrefix(id, short) {
				return true
			}
		}
		return false
	}
	return idx.refs[imageRefKey(named)]
}

// checkImages validates image names, notes which images must be pulled, and
// compares the CPU architecture of local images with the host. It returns the
// images that have to be pulled.
func (r *preflightRun) checkImages(services []composeService) []string {
	return r.checkImageRefs(r.imageUses(services))
}

type safetyImageUse struct {
	Owner    string // "service web" or "the container"
	Image    string
	Platform string
	Build    bool
}

func (r *preflightRun) imageUses(services []composeService) []safetyImageUse {
	var uses []safetyImageUse
	for _, svc := range services {
		if svc.Image == "" {
			continue
		}
		uses = append(uses, safetyImageUse{Owner: "service " + svc.Name, Image: svc.Image, Platform: svc.Platform, Build: svc.HasBuild})
	}
	return uses
}

func (r *preflightRun) checkImageRefs(uses []safetyImageUse) []string {
	var valid []safetyImageUse
	for _, u := range uses {
		if _, err := reference.ParseNormalizedNamed(u.Image); err != nil && !looksLikeImageID(u.Image) {
			r.add(SeverityBlock, "invalid_image_ref",
				fmt.Sprintf("%s uses the image name %q, which is not valid. Image names are lowercase and look like registry/name:tag.", upperFirst(u.Owner), displayRef(u.Image)))
			continue
		}
		valid = append(valid, u)
	}
	if len(valid) == 0 {
		return nil
	}

	images, ok := r.snap.Images()
	if !ok {
		return nil
	}
	local := newLocalImageIndex(images)
	hostArch := ""
	if info, ok := r.snap.Info(); ok {
		hostArch = normalizeArch(info.Architecture)
	}

	var toPull []string
	pulled := map[string]bool{}
	inspected := map[string]bool{}
	for _, u := range valid {
		if !local.has(u.Image) {
			if !u.Build && !pulled[u.Image] {
				pulled[u.Image] = true
				toPull = append(toPull, u.Image)
			}
			if u.Platform != "" && hostArch != "" && platformArch(u.Platform) != hostArch {
				r.add(SeverityWarn, "platform_emulation", platformMessage(u, hostArch))
			}
			continue
		}
		if u.Platform != "" && hostArch != "" && platformArch(u.Platform) != hostArch {
			r.add(SeverityWarn, "platform_emulation", platformMessage(u, hostArch))
			continue
		}
		if hostArch == "" || inspected[u.Image] {
			continue
		}
		inspected[u.Image] = true
		if insp := r.snap.InspectImage(u.Image); insp != nil && insp.Architecture != "" && normalizeArch(insp.Architecture) != hostArch {
			r.add(SeverityWarn, "image_arch_mismatch",
				fmt.Sprintf("Image %s is built for %s but this host is %s. Unless emulation (QEMU/binfmt) is installed it will stop with \"exec format error\".", displayRef(u.Image), normalizeArch(insp.Architecture), hostArch))
		}
	}

	if len(toPull) > 0 {
		sort.Strings(toPull)
		shown := make([]string, 0, len(toPull))
		for _, ref := range toPull {
			shown = append(shown, displayRef(ref))
		}
		r.add(SeverityInfo, "image_pull", fmt.Sprintf("%s not on this host yet and will be pulled: %s. Their size is not known until the pull starts.",
			plural1(len(toPull), "image is", "images are"), limited(shown, 5)))
		r.hintRegistryCredentials(toPull)
	}
	return toPull
}

func platformMessage(u safetyImageUse, hostArch string) string {
	return fmt.Sprintf("%s asks for platform %s on a %s host; it can only run under emulation, which is slow, and fails without QEMU/binfmt.", upperFirst(u.Owner), displayRef(u.Platform), hostArch)
}

func looksLikeImageID(s string) bool {
	s = strings.TrimPrefix(strings.ToLower(s), "sha256:")
	if len(s) < 12 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// hintRegistryCredentials notes registries the images come from that have no
// stored credentials. It never contacts the registry: a private image will
// simply be denied, and the hint says where to fix that.
func (r *preflightRun) hintRegistryCredentials(refs []string) {
	if db.GormDB == nil {
		return
	}
	var stored []db.Registry
	if err := db.GormDB.Select("url").Find(&stored).Error; err != nil {
		return
	}
	known := map[string]bool{}
	for _, reg := range stored {
		known[safetyRegistryHost(reg.URL)] = true
	}
	missing := map[string]bool{}
	for _, ref := range refs {
		named, err := reference.ParseNormalizedNamed(ref)
		if err != nil {
			continue
		}
		domain := reference.Domain(named)
		if domain == "docker.io" || known[domain] {
			continue
		}
		missing[domain] = true
	}
	if len(missing) == 0 {
		return
	}
	hosts := make([]string, 0, len(missing))
	for h := range missing {
		hosts = append(hosts, displayRef(h))
	}
	sort.Strings(hosts)
	r.add(SeverityInfo, "registry_credentials",
		fmt.Sprintf("No registry credentials are stored for %s. If those images are private the pull will be denied; add credentials under Registries.", limited(hosts, 3)))
}

func safetyRegistryHost(url string) string {
	url = strings.TrimSpace(strings.ToLower(url))
	url = strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://")
	if i := strings.Index(url, "/"); i >= 0 {
		url = url[:i]
	}
	if url == "index.docker.io" || url == "registry-1.docker.io" {
		return "docker.io"
	}
	return url
}

// ─── disk ────────────────────────────────────────────────────────────────────

func (r *preflightRun) checkDisk(toPull []string) {
	total, used, err := diskUsageFn()
	if err != nil || total <= 0 {
		return
	}
	free := total - used
	usedPct := int(float64(used) / float64(total) * 100)
	switch {
	case free < minFreeDiskBytes:
		r.addOverridable("disk_critical",
			fmt.Sprintf("Only %s is free on the disk LightHouse runs on (%d%% used). Pulling images or starting containers will fail with \"no space left on device\". Free space first (Disk Reclaim on the dashboard).", formatGiB(free), usedPct))
	case len(toPull) > 0 && (free < lowFreeDiskBytes || usedPct >= 90):
		r.add(SeverityWarn, "disk_low",
			fmt.Sprintf("%s is free on the disk LightHouse runs on (%d%% used) and %s still to be pulled; the pull may not fit. Their size is not known in advance.", formatGiB(free), usedPct, plural1(len(toPull), "image is", "images are")))
	case usedPct >= 95:
		r.add(SeverityWarn, "disk_low", fmt.Sprintf("The disk LightHouse runs on is %d%% full (%s free).", usedPct, formatGiB(free)))
	}
}

// ─── what the deploy would change ────────────────────────────────────────────

// recreateBaseline returns the definition a deploy would be compared with: the
// revision that was deployed last, else the stored definition. fromRunning says
// which of the two it is: only a deployed revision tells what is really up.
func recreateBaseline(current *db.Stack) (composeYAML, envContent, label string, fromRunning, ok bool) {
	if current == nil || db.GormDB == nil {
		return "", "", "", false, false
	}
	if running := runningRevision(db.GormDB, current.ID); running != nil {
		var rev StackRevision
		if err := db.GormDB.Where("id = ?", running.ID).First(&rev).Error; err == nil {
			if env, err := rev.envContent(); err == nil {
				return rev.ComposeContent, env, fmt.Sprintf("running revision #%d", rev.Revision), true, true
			}
		}
	}
	return current.ComposeContent, current.EnvContent, "the stored definition", false, true
}

func (r *preflightRun) checkRecreate(project string, current *db.Stack, proj *safetyComposeProject, env envFile) *RecreatePlan {
	baseCompose, baseEnv, label, fromRunning, ok := recreateBaseline(current)
	if !ok {
		return nil
	}
	oldProj, err := parseComposeProject(baseCompose)
	if err != nil {
		return nil
	}
	plan := safetyPlanRecreate(oldProj, proj, parseEnvFile(baseEnv).Vars, env.Vars, label)
	plan.fromRunning = fromRunning

	if containers, ok := r.snap.Containers(); ok && project != "" {
		plan = reconcilePlanWithContainers(plan, containers, project, proj.Order)
	}
	r.reportPlan(plan)
	return plan
}

// reconcilePlanWithContainers corrects a definition-only plan with what is
// actually running: a service with no container is created, not recreated, and
// every container of the project whose service is gone from the new definition
// is an orphan that `up --remove-orphans` removes.
func reconcilePlanWithContainers(plan *RecreatePlan, containers []container.Summary, project string, services []string) *RecreatePlan {
	running := map[string]bool{}
	for _, c := range containers {
		if c.Labels["com.docker.compose.project"] == project {
			running[c.Labels["com.docker.compose.service"]] = true
		}
	}
	wanted := map[string]bool{}
	for _, name := range services {
		wanted[name] = true
	}
	out := &RecreatePlan{Baseline: plan.Baseline, fromRunning: plan.fromRunning, Created: append([]string{}, plan.Created...), Removed: []string{}, Recreated: []serviceChange{}, Unchanged: []string{}}
	for _, ch := range plan.Recreated {
		if running[ch.Name] {
			out.Recreated = append(out.Recreated, ch)
		} else {
			out.Created = append(out.Created, ch.Name)
		}
	}
	for _, name := range plan.Unchanged {
		if running[name] {
			out.Unchanged = append(out.Unchanged, name)
		} else {
			out.Created = append(out.Created, name)
		}
	}
	for name := range running {
		if name != "" && !wanted[name] {
			out.Removed = append(out.Removed, name)
		}
	}
	sort.Strings(out.Created)
	sort.Strings(out.Removed)
	return out
}

func (r *preflightRun) reportPlan(plan *RecreatePlan) {
	if n := len(plan.Recreated); n > 0 {
		parts := make([]string, 0, n)
		for _, ch := range plan.Recreated {
			parts = append(parts, fmt.Sprintf("%s (%s)", ch.Name, strings.Join(ch.Changes, "; ")))
		}
		r.add(SeverityInfo, "services_recreated",
			fmt.Sprintf("%s will likely be recreated (definition changed since %s): %s.", plural1(n, "service", "services"), plan.Baseline, limited(parts, 8)))
	}
	if n := len(plan.Removed); n > 0 {
		r.add(SeverityWarn, "services_removed",
			fmt.Sprintf("%s no longer in the compose file and will be stopped and removed (stack deploys use --remove-orphans): %s.", plural1(n, "service is", "services are"), limited(plan.Removed, 8)))
	}
	if n := len(plan.Created); n > 0 {
		r.add(SeverityInfo, "services_created", fmt.Sprintf("%s will be created: %s.", plural1(n, "service", "services"), limited(plan.Created, 8)))
	}
	if plan.fromRunning && len(plan.Recreated) == 0 && len(plan.Removed) == 0 && len(plan.Created) == 0 && len(plan.Unchanged) > 0 {
		r.add(SeverityInfo, "no_changes", fmt.Sprintf("Nothing changed since %s; docker compose up will leave the running containers as they are.", plan.Baseline))
	}
}

// ─── container create preflight ──────────────────────────────────────────────

var preflightRestartPolicies = map[string]bool{"": true, "no": true, "always": true, "unless-stopped": true, "on-failure": true}

func runContainerPreflight(ctx context.Context, cli *client.Client, viewer preflightViewer, req ContainerCreateRequest) []Finding {
	ctx, cancel := context.WithTimeout(ctx, preflightTimeout)
	defer cancel()
	r := &preflightRun{viewer: viewer, snap: newDockerSnapshot(ctx, cli)}
	req.Name, req.Image = strings.TrimSpace(req.Name), strings.TrimSpace(req.Image)

	if req.Image == "" {
		r.add(SeverityBlock, "image_required", "An image is required.")
	}
	if !preflightRestartPolicies[req.RestartPolicy] {
		r.add(SeverityBlock, "invalid_restart_policy", fmt.Sprintf("Restart policy %q is not one of no, always, unless-stopped, on-failure.", displayRef(req.RestartPolicy)))
	}
	if req.MemoryMB > 0 && req.MemoryMB < 6 {
		r.add(SeverityBlock, "memory_too_small", "Docker needs a memory limit of at least 6 MB.")
	}

	var wanted []publishedPort
	for _, spec := range req.Ports {
		if p, ok := wizardPort(spec); ok {
			wanted = append(wanted, p)
		} else if strings.Count(spec, ":") >= 2 {
			r.add(SeverityWarn, "port_format_ignored",
				fmt.Sprintf("The port mapping %q is not supported by the create wizard and would be ignored; use host:container, for example 8080:80.", displayRef(spec)))
		}
	}
	for i := 0; i < len(wanted); i++ {
		for j := i + 1; j < len(wanted); j++ {
			if portsOverlap(wanted[i], wanted[j]) {
				r.add(SeverityBlock, "port_duplicate", fmt.Sprintf("Host port %s is mapped more than once.", wanted[i]))
			}
		}
	}

	r.checkContainerName(req.Name)
	if len(wanted) > 0 {
		if containers, ok := r.snap.Containers(); ok {
			r.reportPortConflicts("", wanted, runningHostPorts(containers))
		}
	}
	r.checkContainerVolumes(req.Volumes)
	r.checkContainerNetwork(req.Network)

	if req.MemoryMB > 0 {
		if info, ok := r.snap.Info(); ok && info.MemTotal > 0 && req.MemoryMB<<20 > info.MemTotal {
			r.add(SeverityWarn, "memory_overcommit", fmt.Sprintf("The memory limit of %s is more than the %s of RAM on this host.", formatGiB(req.MemoryMB<<20), formatGiB(info.MemTotal)))
		}
	}
	if req.Image != "" {
		toPull := r.checkImageRefs([]safetyImageUse{{Owner: "the container", Image: req.Image}})
		r.checkDisk(toPull)
	}
	r.finish()
	return r.sorted()
}

// wizardPort reads a port mapping the way the create wizard does: only
// "host:container[/proto]" publishes a port.
func wizardPort(spec string) (publishedPort, bool) {
	parts := strings.Split(strings.TrimSpace(spec), ":")
	if len(parts) != 2 {
		return publishedPort{}, false
	}
	return parsePortSpec(spec)
}

func (r *preflightRun) checkContainerName(name string) {
	if name == "" {
		return
	}
	if containers, ok := r.snap.Containers(); ok {
		for _, c := range containers {
			if containerHasName(c, name) {
				r.addOverridable("name_conflict", fmt.Sprintf("A container named %q already exists on this host.", displayRef(name)))
				return
			}
		}
	}
}

func (r *preflightRun) checkContainerVolumes(volumes []string) {
	reported := map[string]bool{}
	for _, spec := range volumes {
		b, ok := parseVolumeSpec(spec)
		if !ok {
			continue
		}
		if reason := unsafeBindReason(b.Source); reason != "" {
			msg := fmt.Sprintf("The mount %s is %s.", displayRef(b.Source), reason)
			if r.viewer.Admin {
				r.add(SeverityWarn, "unsafe_bind_path", msg+" Anything in the container can then act on the host.")
			} else {
				r.add(SeverityBlock, "unsafe_bind_path", msg+" Only administrators may create containers that do this.")
			}
			continue
		}
		if !strings.HasPrefix(b.Source, "/") && !reported[b.Source] {
			reported[b.Source] = true
			r.add(SeverityWarn, "relative_bind_path", fmt.Sprintf("The mount source %s is a relative path; Docker needs an absolute host path or a volume name.", displayRef(b.Source)))
		}
	}
}

func (r *preflightRun) checkContainerNetwork(name string) {
	name = strings.TrimSpace(name)
	switch name {
	case "", "default", "bridge", "host", "none":
		return
	}
	if strings.HasPrefix(name, "container:") {
		return
	}
	if existing, ok := r.snap.Networks(); ok {
		for _, n := range existing {
			if n.Name == name || n.ID == name {
				return
			}
		}
		r.add(SeverityBlock, "network_not_found", fmt.Sprintf("Network %q does not exist on this host.", displayRef(name)))
	}
}

// ─── REST ────────────────────────────────────────────────────────────────────

func registerPreflightRoutes(r *echo.Group, cli *client.Client) {
	r.POST("/preflight/stack", handlePOSTPreflightStack(cli))
	r.POST("/preflight/container", handlePOSTPreflightContainer(cli))
}

type preflightResponse struct {
	Findings []Finding      `json:"findings"`
	OK       bool           `json:"ok"`
	Counts   map[string]int `json:"counts"`
	Services []string       `json:"services,omitempty"`
	Plan     *RecreatePlan  `json:"plan,omitempty"`
}

func newPreflightResponse(findings []Finding) preflightResponse {
	resp := preflightResponse{Findings: findings, OK: true, Counts: map[string]int{SeverityBlock: 0, SeverityWarn: 0, SeverityInfo: 0}}
	if resp.Findings == nil {
		resp.Findings = []Finding{}
	}
	for _, f := range findings {
		resp.Counts[f.Severity]++
		if f.Severity == SeverityBlock {
			resp.OK = false
		}
	}
	return resp
}

type preflightStackRequest struct {
	Name           string  `json:"name"`
	ComposeContent *string `json:"compose_content"`
	EnvContent     *string `json:"env_content"`
	StackID        *uint64 `json:"stack_id"`
}

// preflightSlots bounds how many checks run at once: each one queries Docker
// several times, and a check is cheap to ask for repeatedly.
var preflightSlots = make(chan struct{}, 4)

// acquirePreflightSlot reserves a slot without waiting. When none is free it
// has already answered the request.
func acquirePreflightSlot(c echo.Context) (release func(), ok bool) {
	select {
	case preflightSlots <- struct{}{}:
		return func() { <-preflightSlots }, true
	default:
		_ = c.JSON(http.StatusTooManyRequests, map[string]string{"error": "Too many checks are running; try again in a moment"})
		return nil, false
	}
}

// handlePOSTPreflightStack checks a stack definition. With stack_id it checks
// that stack: its stored content, or the compose_content/env_content sent
// (what is in the editor), which only an account that may edit the stack can
// do, because comparing arbitrary content against the stored .env would
// otherwise reveal what it holds. The answer names variables, ports and paths,
// never values.
func handlePOSTPreflightStack(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := safetyCaller(c)
		if !ok {
			return nil
		}
		if !claims.IsAdmin && !claims.CanCreateDeployments && !claims.CanEditDeployments {
			return safetyDenied(c)
		}
		var req preflightStackRequest
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
		}

		var current *db.Stack
		name, compose, env := strings.ToLower(strings.TrimSpace(req.Name)), "", ""
		if req.StackID != nil {
			if *req.StackID == 0 || *req.StackID > 1<<32-1 {
				return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
			}
			var rows []db.Stack
			if err := db.GormDB.Where("id = ?", uint(*req.StackID)).Limit(1).Find(&rows).Error; err != nil || len(rows) != 1 {
				return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
			}
			stored := rows[0]
			current, name, compose, env = &stored, stored.Name, stored.ComposeContent, stored.EnvContent
		}
		edited := false
		if req.ComposeContent != nil {
			edited = edited || current == nil || *req.ComposeContent != compose
			compose = *req.ComposeContent
		}
		if req.EnvContent != nil {
			edited = edited || current == nil || *req.EnvContent != env
			env = *req.EnvContent
		}
		if current != nil && edited && !canReadStackSecrets(claims) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied: checking changes to an existing stack needs permission to edit deployments"})
		}
		if strings.TrimSpace(compose) == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "compose_content is required"})
		}
		if len(compose) > maxComposeBytes || len(env) > maxRevisionContentBytes {
			return c.JSON(http.StatusRequestEntityTooLarge, map[string]string{"error": "The stack content is too large to check"})
		}

		release, ok := acquirePreflightSlot(c)
		if !ok {
			return nil
		}
		defer release()
		res := runStackPreflightFull(c.Request().Context(), cli, viewerFromClaims(claims), name, compose, env, current)
		resp := newPreflightResponse(res.Findings)
		resp.Plan, resp.Services = res.Plan, res.Services
		return c.JSON(http.StatusOK, resp)
	}
}

const (
	maxPreflightListEntries = 100
	maxPreflightFieldLen    = 4096
)

// handlePOSTPreflightContainer checks a container create request. Whoever may
// create containers (create-deployments or start) may ask.
func handlePOSTPreflightContainer(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := safetyCaller(c)
		if !ok {
			return nil
		}
		if !claims.IsAdmin && !claims.CanCreateDeployments && !claims.CanStart {
			return safetyDenied(c)
		}
		var req struct {
			Spec *ContainerCreateRequest `json:"spec"`
		}
		if err := c.Bind(&req); err != nil || req.Spec == nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "spec is required"})
		}
		if err := validateContainerSpecSize(req.Spec); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		release, ok := acquirePreflightSlot(c)
		if !ok {
			return nil
		}
		defer release()
		findings := runContainerPreflight(c.Request().Context(), cli, viewerFromClaims(claims), *req.Spec)
		return c.JSON(http.StatusOK, newPreflightResponse(findings))
	}
}

func validateContainerSpecSize(spec *ContainerCreateRequest) error {
	for name, list := range map[string][]string{"ports": spec.Ports, "volumes": spec.Volumes} {
		if len(list) > maxPreflightListEntries {
			return fmt.Errorf("too many %s (at most %d)", name, maxPreflightListEntries)
		}
		for _, s := range list {
			if len(s) > maxPreflightFieldLen {
				return fmt.Errorf("a %s entry is too long", name)
			}
		}
	}
	for _, s := range []string{spec.Name, spec.Image, spec.Network, spec.RestartPolicy, spec.Command} {
		if len(s) > maxPreflightFieldLen {
			return errors.New("a field is too long")
		}
	}
	return nil
}
