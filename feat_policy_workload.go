package main

import (
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/distribution/reference"
	yaml "go.yaml.in/yaml/v3"
)

// PolicyMount represents a normalised container mount.
type PolicyMount struct {
	Type     string `json:"type"` // "bind", "volume", "tmpfs"
	Source   string `json:"source"`
	Target   string `json:"target"`
	Mode     string `json:"mode,omitempty"`
	ReadOnly bool   `json:"read_only"`
}

// PolicyPort represents a normalised published port.
type PolicyPort struct {
	HostIP        string `json:"host_ip,omitempty"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port,omitempty"`
	Proto         string `json:"proto"`
}

// PolicyWorkload is the normalised, engine-ready representation of a container
// create request, an edited ContainerSpec, or a Docker Compose service.
type PolicyWorkload struct {
	Kind           string            `json:"kind"`   // "container" | "compose_service"
	Action         string            `json:"action"` // "create" | "update" | "compose" | "exec" | "delete"
	Name           string            `json:"name"`
	StackName      string            `json:"stack_name,omitempty"`
	Image          string            `json:"image"`
	ImageRegistry  string            `json:"image_registry"`
	ImageRepo      string            `json:"image_repo"`
	ImageTag       string            `json:"image_tag"`
	ImageDigest    string            `json:"image_digest"`
	Privileged     bool              `json:"privileged"`
	CapAdd         []string          `json:"cap_add"`
	CapDrop        []string          `json:"cap_drop"`
	Devices        []string          `json:"devices"`
	SecurityOpt    []string          `json:"security_opt"`
	PidMode        string            `json:"pid_mode"`
	IpcMode        string            `json:"ipc_mode"`
	NetworkMode    string            `json:"network_mode"`
	User           string            `json:"user"`
	Mounts         []PolicyMount     `json:"mounts"`
	BindSources    []string          `json:"bind_sources"`
	MountTargets   []string          `json:"mount_targets"`
	Ports          []PolicyPort      `json:"ports"`
	PortNumbers    []int             `json:"port_numbers"`
	Labels         map[string]string `json:"labels"`
	MemoryBytes    int64             `json:"memory_bytes"`
	MemoryMB       int64             `json:"memory_mb"`
	CPUCores       float64           `json:"cpu_cores"`
	CPUShares      int64             `json:"cpu_shares"`
	PidsLimit      int64             `json:"pids_limit"`
	Replicas       int               `json:"replicas"`
	HasHealthcheck bool              `json:"has_healthcheck"`
	ReadOnlyRootfs bool              `json:"read_only_rootfs"`
	RestartPolicy  string            `json:"restart_policy"`
	EnvKeys        []string          `json:"env_keys"`
	Project        string            `json:"project"`
	Environment    string            `json:"environment"`
	OwnerTeam      string            `json:"owner_team"`
	OwnerTeamID    uint              `json:"owner_team_id,omitempty"`
}

// policyNormalizeImage splits a Docker image reference into registry, repo,
// tag, and digest. Bare images default to registry "docker.io" and tag "latest"
// when no digest is pinned.
func policyNormalizeImage(raw string) (registry, repo, tag, digest string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", ""
	}
	named, err := reference.ParseNormalizedNamed(raw)
	if err != nil {
		return "", raw, "", ""
	}
	registry = strings.ToLower(reference.Domain(named))
	if registry == "index.docker.io" || registry == "registry-1.docker.io" {
		registry = "docker.io"
	}
	repo = reference.Path(named)
	if tagged, ok := named.(reference.NamedTagged); ok {
		tag = tagged.Tag()
	}
	if canonical, ok := named.(reference.Canonical); ok {
		digest = canonical.Digest().String()
	}
	if tag == "" && digest == "" {
		tag = "latest"
	}
	return registry, repo, tag, digest
}

func policyEnvKeysFromList(entries []string) []string {
	seen := map[string]bool{}
	var keys []string
	for _, entry := range entries {
		k, _, _ := strings.Cut(entry, "=")
		k = strings.TrimSpace(k)
		if k != "" && !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func policyParseShortVolume(spec string) (PolicyMount, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return PolicyMount{}, false
	}
	parts := strings.Split(spec, ":")
	switch len(parts) {
	case 1:
		// Anonymous volume at container target
		return PolicyMount{Type: "volume", Target: parts[0]}, true
	case 2, 3:
		src := strings.TrimSpace(parts[0])
		dst := strings.TrimSpace(parts[1])
		mode := ""
		ro := false
		if len(parts) == 3 {
			mode = strings.TrimSpace(parts[2])
			for _, tok := range strings.Split(mode, ",") {
				if strings.TrimSpace(tok) == "ro" {
					ro = true
				}
			}
		}
		typ := "volume"
		if isBindSource(src) {
			typ = "bind"
		}
		return PolicyMount{Type: typ, Source: src, Target: dst, Mode: mode, ReadOnly: ro}, true
	default:
		return PolicyMount{}, false
	}
}

func policyFinalizeWorkload(w *PolicyWorkload) {
	if w.Replicas <= 0 {
		w.Replicas = 1
	}
	if w.Labels == nil {
		w.Labels = map[string]string{}
	}
	w.Image = strings.TrimSpace(w.Image)
	w.ImageRegistry, w.ImageRepo, w.ImageTag, w.ImageDigest = policyNormalizeImage(w.Image)
	w.CapAdd = normalizeCaps(w.CapAdd)
	w.CapDrop = normalizeCaps(w.CapDrop)
	w.PidMode = strings.ToLower(strings.TrimSpace(w.PidMode))
	w.IpcMode = strings.ToLower(strings.TrimSpace(w.IpcMode))
	w.NetworkMode = strings.ToLower(strings.TrimSpace(w.NetworkMode))
	w.RestartPolicy = strings.ToLower(strings.TrimSpace(w.RestartPolicy))
	w.MemoryMB = w.MemoryBytes >> 20

	w.BindSources = nil
	w.MountTargets = nil
	for i := range w.Mounts {
		if w.Mounts[i].Type == "bind" && strings.HasPrefix(w.Mounts[i].Source, "/") {
			w.Mounts[i].Source = path.Clean(w.Mounts[i].Source)
		}
		if w.Mounts[i].Target != "" {
			w.MountTargets = append(w.MountTargets, w.Mounts[i].Target)
		}
		if w.Mounts[i].Type == "bind" && w.Mounts[i].Source != "" {
			w.BindSources = append(w.BindSources, w.Mounts[i].Source)
		}
	}
	w.PortNumbers = nil
	for _, p := range w.Ports {
		if p.HostPort > 0 {
			w.PortNumbers = append(w.PortNumbers, p.HostPort)
		}
	}

	kind := kindContainer
	resName := w.Name
	if w.Kind == "compose_service" && w.StackName != "" {
		kind = kindStack
		resName = w.StackName
	}
	own := ResolveOwnership(kind, resName, "", w.Labels)
	if w.Project == "" {
		w.Project = own.Project
	}
	if w.Environment == "" {
		w.Environment = own.Environment
	} else {
		w.Environment = NormalizeEnvironment(w.Environment)
	}
	if w.OwnerTeam == "" {
		w.OwnerTeam = own.OwnerTeam
		w.OwnerTeamID = own.OwnerTeamID
	}
}

// policyWorkloadFromCreateRequest normalises a REST ContainerCreateRequest.
func policyWorkloadFromCreateRequest(req ContainerCreateRequest) PolicyWorkload {
	w := PolicyWorkload{
		Kind:          "container",
		Action:        policyActionCreate,
		Name:          strings.TrimSpace(req.Name),
		Image:         strings.TrimSpace(req.Image),
		NetworkMode:   req.Network,
		RestartPolicy: req.RestartPolicy,
		MemoryBytes:   req.MemoryMB * 1024 * 1024,
		CPUShares:     req.CPUShares,
		Labels:        cloneStringMap(req.Labels),
		EnvKeys:       policyEnvKeysFromList(req.Env),
		Replicas:      1,
	}
	if w.RestartPolicy == "" {
		w.RestartPolicy = "unless-stopped"
	}
	for _, spec := range req.Volumes {
		if m, ok := policyParseShortVolume(spec); ok {
			w.Mounts = append(w.Mounts, m)
		}
	}
	for _, spec := range req.Ports {
		if p, ok := parsePortSpec(spec); ok {
			w.Ports = append(w.Ports, PolicyPort{
				HostIP:   p.IP,
				HostPort: p.Start,
				Proto:    p.Proto,
			})
		}
	}
	policyFinalizeWorkload(&w)
	return w
}

// policyWorkloadFromContainerSpec normalises an editor ContainerSpec.
func policyWorkloadFromContainerSpec(spec ContainerSpec, action string) PolicyWorkload {
	if action == "" {
		action = policyActionUpdate
	}
	w := PolicyWorkload{
		Kind:           "container",
		Action:         action,
		Name:           strings.TrimSpace(spec.Name),
		Image:          strings.TrimSpace(spec.Image),
		Privileged:     spec.Privileged,
		CapAdd:         cloneStrings(spec.CapAdd),
		CapDrop:        cloneStrings(spec.CapDrop),
		SecurityOpt:    cloneStrings(spec.SecurityOpt),
		PidMode:        spec.PidMode,
		IpcMode:        spec.IpcMode,
		NetworkMode:    spec.NetworkMode,
		User:           strings.TrimSpace(spec.User),
		Labels:         cloneStringMap(spec.Labels),
		MemoryBytes:    spec.Memory,
		CPUCores:       float64(spec.NanoCPUs) / 1e9,
		CPUShares:      spec.CPUShares,
		PidsLimit:      spec.PidsLimit,
		HasHealthcheck: spec.Healthcheck != nil && len(spec.Healthcheck.Test) > 0,
		ReadOnlyRootfs: spec.ReadOnlyRootfs,
		RestartPolicy:  spec.RestartPolicy,
		Replicas:       1,
	}
	for _, d := range spec.Devices {
		if hp := strings.TrimSpace(d.HostPath); hp != "" {
			w.Devices = append(w.Devices, hp)
		}
	}
	for _, m := range spec.Mounts {
		mode := "rw"
		if m.ReadOnly {
			mode = "ro"
		}
		w.Mounts = append(w.Mounts, PolicyMount{
			Type:     m.Type,
			Source:   m.Source,
			Target:   m.Target,
			Mode:     mode,
			ReadOnly: m.ReadOnly,
		})
	}
	for _, p := range spec.Ports {
		proto := p.Protocol
		if proto == "" {
			proto = "tcp"
		}
		w.Ports = append(w.Ports, PolicyPort{
			HostIP:        p.HostIP,
			HostPort:      p.HostPort,
			ContainerPort: p.ContainerPort,
			Proto:         proto,
		})
	}
	seenEnv := map[string]bool{}
	for _, e := range spec.Env {
		k := strings.TrimSpace(e.Key)
		if k != "" && !seenEnv[k] {
			seenEnv[k] = true
			w.EnvKeys = append(w.EnvKeys, k)
		}
	}
	sort.Strings(w.EnvKeys)
	policyFinalizeWorkload(&w)
	return w
}

const (
	policyMaxYAMLDepth = 16
	policyMaxYAMLNodes = 10000
)

// policyResolveYAMLNode expands YAML aliases and YAML merge keys (`<<`) in a
// bounded manner so extension fields (`x-*`) and anchors cannot hide fields
// or cause expansion bombs.
func policyResolveYAMLNode(n *yaml.Node, depth int, budget *int) (interface{}, error) {
	if n == nil {
		return nil, nil
	}
	if depth > policyMaxYAMLDepth {
		return nil, errors.New("compose YAML nesting exceeds safety limit")
	}
	*budget++
	if *budget > policyMaxYAMLNodes {
		return nil, errors.New("compose YAML expansion exceeds node limit")
	}

	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil, nil
		}
		return policyResolveYAMLNode(n.Content[0], depth+1, budget)
	case yaml.AliasNode:
		if n.Alias == nil {
			return nil, nil
		}
		return policyResolveYAMLNode(n.Alias, depth+1, budget)
	case yaml.SequenceNode:
		out := make([]interface{}, 0, len(n.Content))
		for _, item := range n.Content {
			v, err := policyResolveYAMLNode(item, depth+1, budget)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		out := map[string]interface{}{}
		explicit := map[string]bool{}
		var merges []map[string]interface{}

		for i := 0; i+1 < len(n.Content); i += 2 {
			kNode := n.Content[i]
			vNode := n.Content[i+1]
			isMerge := kNode.Tag == "!!merge" || kNode.Value == "<<"
			val, err := policyResolveYAMLNode(vNode, depth+1, budget)
			if err != nil {
				return nil, err
			}
			if isMerge {
				switch m := val.(type) {
				case map[string]interface{}:
					merges = append(merges, m)
				case []interface{}:
					for _, elem := range m {
						if sub, ok := elem.(map[string]interface{}); ok {
							merges = append(merges, sub)
						}
					}
				}
				continue
			}
			key := kNode.Value
			if kNode.Kind != yaml.ScalarNode {
				kv, err := policyResolveYAMLNode(kNode, depth+1, budget)
				if err != nil {
					return nil, err
				}
				key = fmt.Sprint(kv)
			}
			explicit[key] = true
			out[key] = val
		}
		// Apply merges in order; earlier merges win over later merges, and
		// explicit keys win over all merges.
		for _, m := range merges {
			for k, v := range m {
				if !explicit[k] {
					if _, already := out[k]; !already {
						out[k] = v
					}
				}
			}
		}
		return out, nil
	case yaml.ScalarNode:
		var decoded interface{}
		if err := n.Decode(&decoded); err != nil {
			return n.Value, nil
		}
		return decoded, nil
	default:
		return nil, nil
	}
}

func policyParseComposeDoc(composeYAML string) (map[string]interface{}, error) {
	if len(composeYAML) > maxComposeBytes {
		return nil, errors.New("compose YAML is too large")
	}
	if strings.TrimSpace(composeYAML) == "" {
		return nil, errEmptyCompose
	}
	var root yaml.Node
	dec := yaml.NewDecoder(strings.NewReader(composeYAML))
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errEmptyCompose
		}
		return nil, fmt.Errorf("invalid compose YAML: %v", err)
	}
	budget := 0
	resolved, err := policyResolveYAMLNode(&root, 0, &budget)
	if err != nil {
		return nil, err
	}
	doc, ok := resolved.(map[string]interface{})
	if !ok {
		return nil, errors.New("compose root must be a mapping")
	}
	return doc, nil
}

// policyWorkloadsFromCompose parses compose YAML (expanding YAML anchors,
// aliases, merge keys `<<`, same-file `extends`, and `.env` variable
// interpolation) into normalised PolicyWorkload items sorted by service name.
func policyWorkloadsFromCompose(stackName, composeYAML, envContent string) ([]PolicyWorkload, error) {
	doc, err := policyParseComposeDoc(composeYAML)
	if err != nil {
		return nil, err
	}
	env := parseEnvFile(envContent)

	servicesRaw, _ := doc["services"].(map[string]interface{})
	if len(servicesRaw) == 0 {
		return []PolicyWorkload{}, nil
	}
	names := make([]string, 0, len(servicesRaw))
	for name := range servicesRaw {
		names = append(names, name)
	}
	sort.Strings(names)

	bindVolumes := policyBindBackedVolumes(doc["volumes"], env.Vars)

	workloads := make([]PolicyWorkload, 0, len(names))
	for _, name := range names {
		svcMap, ok := servicesRaw[name].(map[string]interface{})
		if !ok {
			continue
		}
		merged, err := policyResolveComposeExtends(name, svcMap, servicesRaw, 0)
		if err != nil {
			return nil, err
		}
		expanded, _ := expandValue(merged, env.Vars).(map[string]interface{})
		w := policyWorkloadFromServiceMap(stackName, name, expanded)
		if policyReclassifyBindVolumes(&w, bindVolumes) {
			policyFinalizeWorkload(&w)
		}
		workloads = append(workloads, w)
	}
	return workloads, nil
}

// policyBindBackedVolumes finds the top-level named volumes that are really
// host bind mounts: the local driver with the bind option (or type none) and a
// device path. Mounting one gives the same host access as a bind mount, so the
// host-path rules must see it. The result maps volume name to host path.
func policyBindBackedVolumes(raw interface{}, env map[string]string) map[string]string {
	vols, _ := expandValue(raw, env).(map[string]interface{})
	out := map[string]string{}
	for name, v := range vols {
		def, _ := v.(map[string]interface{})
		opts, _ := def["driver_opts"].(map[string]interface{})
		device := strings.TrimSpace(scalarString(opts["device"]))
		if device == "" {
			continue
		}
		bindOpt := strings.EqualFold(strings.TrimSpace(scalarString(opts["type"])), "none")
		for _, tok := range strings.Split(scalarString(opts["o"]), ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t == "bind" || t == "rbind" {
				bindOpt = true
			}
		}
		if bindOpt {
			out[name] = device
		}
	}
	return out
}

// policyReclassifyBindVolumes turns mounts of bind-backed named volumes into
// bind mounts of their host path and reports whether it changed anything.
func policyReclassifyBindVolumes(w *PolicyWorkload, bindVolumes map[string]string) bool {
	changed := false
	for i := range w.Mounts {
		if w.Mounts[i].Type != "volume" {
			continue
		}
		if device, ok := bindVolumes[w.Mounts[i].Source]; ok {
			w.Mounts[i].Type, w.Mounts[i].Source = "bind", device
			changed = true
		}
	}
	return changed
}

// policyMaxExtendsDepth bounds same-file `extends` resolution. A chain (or
// cycle) deeper than this cannot be evaluated, so it is refused rather than
// evaluated with the inherited settings left out.
const policyMaxExtendsDepth = 32

var errComposeExtendsDepth = errors.New("compose extends chain is circular or too deep to evaluate")

func policyResolveComposeExtends(name string, svc map[string]interface{}, all map[string]interface{}, depth int) (map[string]interface{}, error) {
	if depth >= policyMaxExtendsDepth {
		return nil, errComposeExtendsDepth
	}
	extRaw, hasExt := svc["extends"]
	if !hasExt || extRaw == nil {
		return svc, nil
	}
	baseName := ""
	switch t := extRaw.(type) {
	case string:
		baseName = strings.TrimSpace(t)
	case map[string]interface{}:
		// Only same-file extends (no file field, or empty file) can be resolved locally.
		if f := strings.TrimSpace(scalarString(t["file"])); f == "" {
			baseName = strings.TrimSpace(scalarString(t["service"]))
		}
	}
	if baseName == "" || baseName == name {
		return svc, nil
	}
	baseRaw, ok := all[baseName].(map[string]interface{})
	if !ok {
		return svc, nil
	}
	base, err := policyResolveComposeExtends(baseName, baseRaw, all, depth+1)
	if err != nil {
		return nil, err
	}
	out := make(map[string]interface{}, len(base)+len(svc))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range svc {
		if k != "extends" {
			out[k] = v
		}
	}
	return out, nil
}

func policyWorkloadFromServiceMap(stackName, svcName string, raw map[string]interface{}) PolicyWorkload {
	cname := strings.TrimSpace(scalarString(raw["container_name"]))
	if cname == "" {
		if stackName != "" {
			cname = stackName + "-" + svcName
		} else {
			cname = svcName
		}
	}
	w := PolicyWorkload{
		Kind:           "compose_service",
		Action:         policyActionCompose,
		Name:           cname,
		StackName:      stackName,
		Image:          strings.TrimSpace(scalarString(raw["image"])),
		Privileged:     strings.EqualFold(scalarString(raw["privileged"]), "true"),
		PidMode:        scalarString(raw["pid"]),
		IpcMode:        scalarString(raw["ipc"]),
		NetworkMode:    scalarString(raw["network_mode"]),
		User:           strings.TrimSpace(scalarString(raw["user"])),
		ReadOnlyRootfs: strings.EqualFold(scalarString(raw["read_only"]), "true"),
		RestartPolicy:  scalarString(raw["restart"]),
		Labels:         map[string]string{},
		Replicas:       1,
	}

	for _, item := range asList(raw["cap_add"]) {
		if s := strings.TrimSpace(scalarString(item)); s != "" {
			w.CapAdd = append(w.CapAdd, s)
		}
	}
	for _, item := range asList(raw["cap_drop"]) {
		if s := strings.TrimSpace(scalarString(item)); s != "" {
			w.CapDrop = append(w.CapDrop, s)
		}
	}
	for _, item := range asList(raw["security_opt"]) {
		if s := strings.TrimSpace(scalarString(item)); s != "" {
			w.SecurityOpt = append(w.SecurityOpt, s)
		}
	}
	for _, item := range asList(raw["devices"]) {
		switch d := item.(type) {
		case map[string]interface{}:
			if src := strings.TrimSpace(scalarString(d["source"])); src != "" {
				w.Devices = append(w.Devices, src)
			}
		default:
			spec := strings.TrimSpace(scalarString(d))
			if spec != "" {
				hostPath, _, _ := strings.Cut(spec, ":")
				if hostPath != "" {
					w.Devices = append(w.Devices, hostPath)
				}
			}
		}
	}

	for _, item := range asList(raw["volumes"]) {
		switch m := item.(type) {
		case map[string]interface{}:
			typ := strings.ToLower(strings.TrimSpace(scalarString(m["type"])))
			src := strings.TrimSpace(scalarString(m["source"]))
			tgt := strings.TrimSpace(scalarString(m["target"]))
			ro := strings.EqualFold(scalarString(m["read_only"]), "true")
			if typ == "" {
				if isBindSource(src) {
					typ = "bind"
				} else {
					typ = "volume"
				}
			}
			mode := "rw"
			if ro {
				mode = "ro"
			}
			w.Mounts = append(w.Mounts, PolicyMount{
				Type:     typ,
				Source:   src,
				Target:   tgt,
				Mode:     mode,
				ReadOnly: ro,
			})
		default:
			if pm, ok := policyParseShortVolume(scalarString(m)); ok {
				w.Mounts = append(w.Mounts, pm)
			}
		}
	}

	for _, item := range asList(raw["ports"]) {
		switch m := item.(type) {
		case map[string]interface{}:
			if p, ok := longPortSpec(m); ok {
				tgt, _ := strconv.Atoi(scalarString(m["target"]))
				w.Ports = append(w.Ports, PolicyPort{
					HostIP:        p.IP,
					HostPort:      p.Start,
					ContainerPort: tgt,
					Proto:         p.Proto,
				})
			}
		default:
			if p, ok := parsePortSpec(scalarString(m)); ok {
				w.Ports = append(w.Ports, PolicyPort{
					HostIP:   p.IP,
					HostPort: p.Start,
					Proto:    p.Proto,
				})
			}
		}
	}

	if lblMap, ok := keyValueMap(raw["labels"]).(map[string]interface{}); ok {
		for k, v := range lblMap {
			if v == nil {
				w.Labels[k] = ""
			} else {
				w.Labels[k] = scalarString(v)
			}
		}
	}
	if envMap, ok := keyValueMap(raw["environment"]).(map[string]interface{}); ok {
		for k := range envMap {
			if strings.TrimSpace(k) != "" {
				w.EnvKeys = append(w.EnvKeys, strings.TrimSpace(k))
			}
		}
		sort.Strings(w.EnvKeys)
	}

	if deploy, ok := raw["deploy"].(map[string]interface{}); ok {
		if n, err := strconv.Atoi(scalarString(deploy["replicas"])); err == nil && n > 0 {
			w.Replicas = n
		}
		if res, ok := deploy["resources"].(map[string]interface{}); ok {
			if limits, ok := res["limits"].(map[string]interface{}); ok {
				if mem, ok := parseMemoryBytes(scalarString(limits["memory"])); ok {
					w.MemoryBytes = mem
				}
				if c, err := strconv.ParseFloat(strings.TrimSpace(scalarString(limits["cpus"])), 64); err == nil && c > 0 {
					w.CPUCores = c
				}
				if pids, err := strconv.ParseInt(strings.TrimSpace(scalarString(limits["pids"])), 10, 64); err == nil && pids > 0 {
					w.PidsLimit = pids
				}
			}
		}
	}
	if w.MemoryBytes == 0 {
		if mem, ok := parseMemoryBytes(scalarString(raw["mem_limit"])); ok {
			w.MemoryBytes = mem
		}
	}
	if w.CPUCores == 0 {
		if c, err := strconv.ParseFloat(strings.TrimSpace(scalarString(raw["cpus"])), 64); err == nil && c > 0 {
			w.CPUCores = c
		}
	}
	if w.CPUShares == 0 {
		if s, err := strconv.ParseInt(strings.TrimSpace(scalarString(raw["cpu_shares"])), 10, 64); err == nil && s > 0 {
			w.CPUShares = s
		}
	}
	if w.PidsLimit == 0 {
		if pids, err := strconv.ParseInt(strings.TrimSpace(scalarString(raw["pids_limit"])), 10, 64); err == nil && pids > 0 {
			w.PidsLimit = pids
		}
	}
	if n, err := strconv.Atoi(scalarString(raw["scale"])); err == nil && n > 0 {
		w.Replicas = n
	}

	if hc, ok := raw["healthcheck"].(map[string]interface{}); ok {
		disabled := strings.EqualFold(scalarString(hc["disable"]), "true")
		hasTest := len(asList(hc["test"])) > 0 || strings.TrimSpace(scalarString(hc["test"])) != ""
		w.HasHealthcheck = !disabled && hasTest
	}

	policyFinalizeWorkload(&w)
	return w
}
