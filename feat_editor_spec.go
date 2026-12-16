package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
)

// The container editor works on a ContainerSpec: the settings of a container
// that a person can sensibly change, in a form that is easy to validate, diff,
// store and render. Three pure functions connect it to Docker:
//
//	specFromInspect    inspect document -> spec (secret values masked)
//	specToCreateConfig spec -> create request
//	diffSpecs          spec, spec -> list of changes
//
// A recreate builds its create request on top of the old container's own
// configuration (see buildCreateConfig), so settings the spec does not cover
// (shm size, cpuset, GPU requests, runtime, ...) survive an edit unchanged.

// envKeepSentinel stands in for the value of a secret-looking variable. A
// client that sends it back unchanged means "keep whatever the live container
// has"; the real value is read from Docker when the change is applied.
const envKeepSentinel = "__KEEP__"

// envMaskedPlaceholder is what sanitizeContainerEnv puts in place of a secret.
const envMaskedPlaceholder = "••••••••••••"

// EnvVar is one environment variable.
type EnvVar struct {
	Key          string `json:"key"`
	Value        string `json:"value"`
	SecretMasked bool   `json:"secret_masked,omitempty"`
}

// PortMapping publishes one container port on the host. HostPort 0 lets Docker
// choose a free port.
type PortMapping struct {
	HostIP        string `json:"host_ip,omitempty"`
	HostPort      int    `json:"host_port,omitempty"`
	ContainerPort int    `json:"container_port"`
	Protocol      string `json:"protocol,omitempty"`
}

// MountSpec is a named volume, a bind mount or a tmpfs. A volume with an empty
// Source is an anonymous volume that Docker creates for the new container.
type MountSpec struct {
	Type        string `json:"type"`
	Source      string `json:"source,omitempty"`
	Target      string `json:"target"`
	ReadOnly    bool   `json:"read_only,omitempty"`
	Propagation string `json:"propagation,omitempty"`
	SELinux     string `json:"selinux,omitempty"`
	NoCopy      bool   `json:"no_copy,omitempty"`
	Options     string `json:"options,omitempty"` // tmpfs only, e.g. "size=64m,noexec"
}

// NetworkAttachment connects the container to a network.
type NetworkAttachment struct {
	Name    string   `json:"name"`
	Aliases []string `json:"aliases,omitempty"`
	IPv4    string   `json:"ipv4,omitempty"`
	IPv6    string   `json:"ipv6,omitempty"`
}

// HealthcheckSpec mirrors a Docker healthcheck. Durations are Go-style
// strings ("30s", "1m"). A nil healthcheck inherits the image's.
type HealthcheckSpec struct {
	Test          []string `json:"test"`
	Interval      string   `json:"interval,omitempty"`
	Timeout       string   `json:"timeout,omitempty"`
	StartPeriod   string   `json:"start_period,omitempty"`
	StartInterval string   `json:"start_interval,omitempty"`
	Retries       int      `json:"retries,omitempty"`
}

// DeviceSpec maps a host device into the container.
type DeviceSpec struct {
	HostPath      string `json:"host_path"`
	ContainerPath string `json:"container_path,omitempty"`
	Permissions   string `json:"permissions,omitempty"`
}

// UlimitSpec is one resource limit.
type UlimitSpec struct {
	Name string `json:"name"`
	Soft int64  `json:"soft"`
	Hard int64  `json:"hard"`
}

// ContainerSpec is the editable configuration of one container.
type ContainerSpec struct {
	Image      string   `json:"image"`
	Name       string   `json:"name"`
	Command    []string `json:"command"`
	Entrypoint []string `json:"entrypoint"`
	Env        []EnvVar `json:"env"`

	Ports           []PortMapping `json:"ports"`
	Expose          []string      `json:"expose"` // exposed but not published, e.g. "80/tcp"
	PublishAllPorts bool          `json:"publish_all_ports"`

	Mounts      []MountSpec         `json:"mounts"`
	Networks    []NetworkAttachment `json:"networks"`
	NetworkMode string              `json:"network_mode"`

	Labels      map[string]string `json:"labels"`
	Healthcheck *HealthcheckSpec  `json:"healthcheck"`

	User       string   `json:"user"`
	WorkingDir string   `json:"working_dir"`
	Hostname   string   `json:"hostname"`
	Domainname string   `json:"domainname"`
	DNS        []string `json:"dns"`
	ExtraHosts []string `json:"extra_hosts"`

	RestartPolicy     string `json:"restart_policy"`
	RestartMaxRetries int    `json:"restart_max_retries"`

	Memory     int64 `json:"memory"`      // bytes, 0 = unlimited
	MemorySwap int64 `json:"memory_swap"` // bytes, -1 = unlimited swap, 0 = default
	CPUShares  int64 `json:"cpu_shares"`
	NanoCPUs   int64 `json:"nano_cpus"` // 1e9 = one CPU
	PidsLimit  int64 `json:"pids_limit"`

	LogDriver  string            `json:"log_driver"`
	LogOptions map[string]string `json:"log_options"`

	ReadOnlyRootfs bool              `json:"read_only_rootfs"`
	CapAdd         []string          `json:"cap_add"`
	CapDrop        []string          `json:"cap_drop"`
	Privileged     bool              `json:"privileged"`
	SecurityOpt    []string          `json:"security_opt"`
	Devices        []DeviceSpec      `json:"devices"`
	Ulimits        []UlimitSpec      `json:"ulimits"`
	Sysctls        map[string]string `json:"sysctls"`
	PidMode        string            `json:"pid_mode"`
	IpcMode        string            `json:"ipc_mode"`

	Init        *bool  `json:"init"`
	Tty         bool   `json:"tty"`
	StdinOpen   bool   `json:"stdin_open"`
	StopSignal  string `json:"stop_signal"`
	StopTimeout *int   `json:"stop_timeout"`
}

var (
	anonymousVolumeName = regexp.MustCompile(`^[0-9a-f]{64}$`)
	bindPropagations    = []string{"shared", "slave", "private", "rshared", "rslave", "rprivate"}
)

// isSecretEnvKey reports whether the variable's value must stay hidden. It
// asks the same sanitizer that protects the inspect endpoint, so the editor can
// never reveal something that endpoint would mask.
func isSecretEnvKey(key string) bool {
	probe := key + "=x"
	return sanitizeContainerEnv([]string{probe})[0] != probe
}

func cloneStrings(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	maps.Copy(out, in)
	return out
}

// normalizeCapName turns "cap_net_admin", "NET_ADMIN" and "net_admin" into
// "NET_ADMIN" ("ALL" stays "ALL").
func normalizeCapName(c string) string {
	c = strings.ToUpper(strings.TrimSpace(c))
	return strings.TrimPrefix(c, "CAP_")
}

func normalizeCaps(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, c := range in {
		n := normalizeCapName(c)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// formatDurationCompact renders a duration as "90s", "5m", "2h" or "250ms".
func formatDurationCompact(d time.Duration) string {
	switch {
	case d == 0:
		return ""
	case d%time.Hour == 0:
		return strconv.FormatInt(int64(d/time.Hour), 10) + "h"
	case d%time.Minute == 0:
		return strconv.FormatInt(int64(d/time.Minute), 10) + "m"
	case d%time.Second == 0:
		return strconv.FormatInt(int64(d/time.Second), 10) + "s"
	case d%time.Millisecond == 0:
		return strconv.FormatInt(int64(d/time.Millisecond), 10) + "ms"
	}
	return d.String()
}

// parseDurationLoose accepts Go durations ("1m30s") and bare seconds ("30").
func parseDurationLoose(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n < 0 || n > 1<<31 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n) * time.Second, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

func splitEnvEntry(entry string) (key, value string) {
	key, value, _ = strings.Cut(entry, "=")
	return key, value
}

func healthFromConfig(h *container.HealthConfig) *HealthcheckSpec {
	if h == nil {
		return nil
	}
	hs := &HealthcheckSpec{
		Test:          cloneStrings(h.Test),
		Interval:      formatDurationCompact(h.Interval),
		Timeout:       formatDurationCompact(h.Timeout),
		StartPeriod:   formatDurationCompact(h.StartPeriod),
		StartInterval: formatDurationCompact(h.StartInterval),
		Retries:       h.Retries,
	}
	if len(hs.Test) == 0 && hs.Interval == "" && hs.Timeout == "" && hs.StartPeriod == "" && hs.StartInterval == "" && hs.Retries == 0 {
		return nil
	}
	return hs
}

func healthToConfig(h *HealthcheckSpec) *container.HealthConfig {
	if h == nil {
		return nil
	}
	cfg := &container.HealthConfig{Test: cloneStrings(h.Test), Retries: h.Retries}
	cfg.Interval, _ = parseDurationLoose(h.Interval)
	cfg.Timeout, _ = parseDurationLoose(h.Timeout)
	cfg.StartPeriod, _ = parseDurationLoose(h.StartPeriod)
	cfg.StartInterval, _ = parseDurationLoose(h.StartInterval)
	if len(cfg.Test) == 0 {
		cfg.Test = nil
	}
	return cfg
}

// sortedPortKeys returns the keys of a port map in a stable order.
func sortedPortKeys(m network.PortMap) []network.Port {
	keys := make([]network.Port, 0, len(m))
	for p := range m {
		keys = append(keys, p)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Num() != keys[j].Num() {
			return keys[i].Num() < keys[j].Num()
		}
		return keys[i].Proto() < keys[j].Proto()
	})
	return keys
}

func isUnsetMode(mode string) bool { return mode == "" || mode == "default" || mode == "bridge" }

func isSharedNamespace(mode string) bool { return strings.HasPrefix(mode, "container:") }

// ownsNetworkNamespace reports whether the container gets its own network
// endpoints (as opposed to host, none or another container's stack).
func ownsNetworkNamespace(mode string) bool {
	return mode != "host" && mode != "none" && !isSharedNamespace(mode)
}

// mountFromBind converts one HostConfig.Binds entry ("src:dst[:opts]").
func mountFromBind(entry string) (MountSpec, string) {
	parts := strings.Split(entry, ":")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" {
		return MountSpec{}, fmt.Sprintf("the bind %q has a format the editor cannot represent", entry)
	}
	m := MountSpec{Target: parts[1]}
	if strings.HasPrefix(parts[0], "/") {
		m.Type, m.Source = "bind", parts[0]
	} else {
		m.Type, m.Source = "volume", parts[0]
	}
	if len(parts) == 3 {
		for _, opt := range strings.Split(parts[2], ",") {
			switch {
			case opt == "ro":
				m.ReadOnly = true
			case opt == "rw", opt == "":
			case opt == "z", opt == "Z":
				m.SELinux = opt
			case opt == "nocopy":
				m.NoCopy = true
			case containsString(bindPropagations, opt):
				m.Propagation = opt
			default:
				return MountSpec{}, fmt.Sprintf("the mount at %s uses the option %q, which the editor cannot represent", m.Target, opt)
			}
		}
	}
	return m, ""
}

// mountFromMount converts one HostConfig.Mounts entry ("--mount" style).
func mountFromMount(m mount.Mount) (MountSpec, string) {
	unsupported := func(what string) (MountSpec, string) {
		return MountSpec{}, fmt.Sprintf("the mount at %s uses %s, which the editor cannot represent", m.Target, what)
	}
	if m.Consistency != "" && m.Consistency != mount.ConsistencyDefault {
		return unsupported("a consistency setting")
	}
	switch m.Type {
	case mount.TypeBind:
		out := MountSpec{Type: "bind", Source: m.Source, Target: m.Target, ReadOnly: m.ReadOnly}
		if o := m.BindOptions; o != nil {
			if o.NonRecursive || o.CreateMountpoint || o.ReadOnlyNonRecursive || o.ReadOnlyForceRecursive {
				return unsupported("advanced bind options")
			}
			out.Propagation = string(o.Propagation)
		}
		return out, ""
	case mount.TypeVolume:
		out := MountSpec{Type: "volume", Source: m.Source, Target: m.Target, ReadOnly: m.ReadOnly}
		if o := m.VolumeOptions; o != nil {
			if len(o.Labels) > 0 || o.Subpath != "" || o.DriverConfig != nil {
				return unsupported("volume labels, a subpath or driver options")
			}
			out.NoCopy = o.NoCopy
		}
		return out, ""
	case mount.TypeTmpfs:
		var opts []string
		if o := m.TmpfsOptions; o != nil {
			if o.SizeBytes > 0 {
				opts = append(opts, "size="+strconv.FormatInt(o.SizeBytes, 10))
			}
			if o.Mode != 0 {
				opts = append(opts, "mode="+strconv.FormatUint(uint64(o.Mode), 8))
			}
			for _, kv := range o.Options {
				switch len(kv) {
				case 1:
					opts = append(opts, kv[0])
				case 2:
					opts = append(opts, kv[0]+"="+kv[1])
				default:
					return unsupported("tmpfs options")
				}
			}
		}
		if m.ReadOnly {
			opts = append(opts, "ro")
		}
		return MountSpec{Type: "tmpfs", Target: m.Target, Options: strings.Join(opts, ",")}, ""
	}
	return unsupported("the mount type " + string(m.Type))
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// convertMounts reads every mount the container was created with. Mounts the
// spec cannot express are reported instead of being dropped.
func convertMounts(hc *container.HostConfig) ([]MountSpec, []string) {
	out := []MountSpec{}
	var unsupported []string
	for _, b := range hc.Binds {
		m, why := mountFromBind(b)
		if why != "" {
			unsupported = append(unsupported, why)
			continue
		}
		out = append(out, m)
	}
	for _, mnt := range hc.Mounts {
		m, why := mountFromMount(mnt)
		if why != "" {
			unsupported = append(unsupported, why)
			continue
		}
		out = append(out, m)
	}
	for target, opts := range hc.Tmpfs {
		out = append(out, MountSpec{Type: "tmpfs", Target: target, Options: opts})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out, unsupported
}

// specFromInspectFull builds the spec with the container's real values. It is
// internal: anything that leaves the server goes through maskSecretEnv. The
// second result lists settings the editor cannot represent faithfully.
func specFromInspectFull(insp container.InspectResponse) (ContainerSpec, []string) {
	cfg := insp.Config
	if cfg == nil {
		cfg = &container.Config{}
	}
	hc := insp.HostConfig
	if hc == nil {
		hc = &container.HostConfig{}
	}
	var unsupported []string

	spec := ContainerSpec{
		Image:          cfg.Image,
		Name:           strings.TrimPrefix(insp.Name, "/"),
		Command:        cloneStrings(cfg.Cmd),
		Entrypoint:     cloneStrings(cfg.Entrypoint),
		Env:            []EnvVar{},
		Ports:          []PortMapping{},
		Expose:         []string{},
		Mounts:         []MountSpec{},
		Networks:       []NetworkAttachment{},
		Labels:         cloneStringMap(cfg.Labels),
		Healthcheck:    healthFromConfig(cfg.Healthcheck),
		User:           cfg.User,
		WorkingDir:     cfg.WorkingDir,
		DNS:            []string{},
		ExtraHosts:     cloneStrings(hc.ExtraHosts),
		LogOptions:     map[string]string{},
		CapAdd:         normalizeCaps(hc.CapAdd),
		CapDrop:        normalizeCaps(hc.CapDrop),
		SecurityOpt:    cloneStrings(hc.SecurityOpt),
		Devices:        []DeviceSpec{},
		Ulimits:        []UlimitSpec{},
		Sysctls:        cloneStringMap(hc.Sysctls),
		PidMode:        string(hc.PidMode),
		IpcMode:        string(hc.IpcMode),
		Privileged:     hc.Privileged,
		ReadOnlyRootfs: hc.ReadonlyRootfs,
		Init:           hc.Init,
		Tty:            cfg.Tty,
		StdinOpen:      cfg.OpenStdin,
		StopSignal:     cfg.StopSignal,
		StopTimeout:    cfg.StopTimeout,

		PublishAllPorts: hc.PublishAllPorts,
		NetworkMode:     string(hc.NetworkMode),
		RestartPolicy:   string(hc.RestartPolicy.Name),
		Memory:          hc.Memory,
		MemorySwap:      hc.MemorySwap,
		CPUShares:       hc.CPUShares,
		NanoCPUs:        hc.NanoCPUs,
	}
	if spec.NetworkMode == "" {
		spec.NetworkMode = "default"
	}
	if spec.RestartPolicy == "" {
		spec.RestartPolicy = string(container.RestartPolicyDisabled)
	}
	spec.RestartMaxRetries = hc.RestartPolicy.MaximumRetryCount
	if hc.PidsLimit != nil && *hc.PidsLimit > 0 {
		spec.PidsLimit = *hc.PidsLimit
	}

	// Docker names an unconfigured hostname after the container ID, and a
	// host-network container reports the host's. Neither is a setting.
	if h := cfg.Hostname; h != "" && !(len(insp.ID) >= 12 && h == insp.ID[:12]) && spec.NetworkMode != "host" {
		spec.Hostname = h
		spec.Domainname = cfg.Domainname
	}

	for _, entry := range cfg.Env {
		key, value := splitEnvEntry(entry)
		spec.Env = append(spec.Env, EnvVar{Key: key, Value: value})
	}

	published := map[network.Port]bool{}
	for _, port := range sortedPortKeys(hc.PortBindings) {
		published[port] = len(hc.PortBindings[port]) > 0
		for _, b := range hc.PortBindings[port] {
			pm := PortMapping{ContainerPort: int(port.Num()), Protocol: string(port.Proto())}
			if b.HostIP.IsValid() {
				pm.HostIP = b.HostIP.String()
			}
			if b.HostPort != "" {
				n, err := strconv.Atoi(b.HostPort)
				if err != nil {
					unsupported = append(unsupported, fmt.Sprintf("the published port %s uses the host port range %q", port, b.HostPort))
					continue
				}
				pm.HostPort = n
			}
			spec.Ports = append(spec.Ports, pm)
		}
	}
	exposed := make([]network.Port, 0, len(cfg.ExposedPorts))
	for p := range cfg.ExposedPorts {
		if !published[p] {
			exposed = append(exposed, p)
		}
	}
	sort.Slice(exposed, func(i, j int) bool {
		if exposed[i].Num() != exposed[j].Num() {
			return exposed[i].Num() < exposed[j].Num()
		}
		return exposed[i].Proto() < exposed[j].Proto()
	})
	for _, p := range exposed {
		spec.Expose = append(spec.Expose, p.String())
	}

	mounts, mountNotes := convertMounts(hc)
	spec.Mounts = mounts
	unsupported = append(unsupported, mountNotes...)

	if ownsNetworkNamespace(spec.NetworkMode) && insp.NetworkSettings != nil {
		names := make([]string, 0, len(insp.NetworkSettings.Networks))
		for name := range insp.NetworkSettings.Networks {
			names = append(names, name)
		}
		sort.Strings(names)
		shortID := ""
		if len(insp.ID) >= 12 {
			shortID = insp.ID[:12]
		}
		for _, name := range names {
			ep := insp.NetworkSettings.Networks[name]
			att := NetworkAttachment{Name: name}
			if ep != nil {
				for _, alias := range ep.Aliases {
					if alias != "" && alias != shortID {
						att.Aliases = append(att.Aliases, alias)
					}
				}
				if ip := ep.IPAMConfig; ip != nil {
					if ip.IPv4Address.IsValid() {
						att.IPv4 = ip.IPv4Address.String()
					}
					if ip.IPv6Address.IsValid() {
						att.IPv6 = ip.IPv6Address.String()
					}
				}
			}
			spec.Networks = append(spec.Networks, att)
		}
		// NetworkMode keeps naming the network a container was created on even
		// after it was moved elsewhere; the attachments are the truth.
		if !isUnsetMode(spec.NetworkMode) {
			attached := false
			for _, a := range spec.Networks {
				attached = attached || a.Name == spec.NetworkMode
			}
			if !attached {
				spec.NetworkMode = "none"
				if len(spec.Networks) > 0 {
					spec.NetworkMode = spec.Networks[0].Name
				}
			}
		}
	}

	for _, ip := range hc.DNS {
		if ip.IsValid() {
			spec.DNS = append(spec.DNS, ip.String())
		}
	}

	spec.LogDriver = hc.LogConfig.Type
	maps.Copy(spec.LogOptions, hc.LogConfig.Config)

	for _, d := range hc.Devices {
		spec.Devices = append(spec.Devices, DeviceSpec{HostPath: d.PathOnHost, ContainerPath: d.PathInContainer, Permissions: d.CgroupPermissions})
	}
	for _, u := range hc.Ulimits {
		if u != nil {
			spec.Ulimits = append(spec.Ulimits, UlimitSpec{Name: u.Name, Soft: u.Soft, Hard: u.Hard})
		}
	}

	return normalizeSpec(spec), unsupported
}

// specFromInspectRaw returns the spec with real secret values. Server-side use
// only.
func specFromInspectRaw(insp container.InspectResponse) ContainerSpec {
	spec, _ := specFromInspectFull(insp)
	return spec
}

// specFromInspect builds the spec of a container for display. Values of
// secret-looking variables (or of variables an already-sanitized inspect
// document has hidden) are replaced by envKeepSentinel.
func specFromInspect(insp container.InspectResponse) ContainerSpec {
	return maskSecretEnv(specFromInspectRaw(insp))
}

// maskSecretEnv returns a copy of the spec that carries no secret values.
func maskSecretEnv(spec ContainerSpec) ContainerSpec {
	out := spec
	out.Env = make([]EnvVar, len(spec.Env))
	for i, e := range spec.Env {
		if e.SecretMasked || isSecretEnvKey(e.Key) || e.Value == envMaskedPlaceholder {
			e = EnvVar{Key: e.Key, Value: envKeepSentinel, SecretMasked: true}
		}
		out.Env[i] = e
	}
	return out
}

// resolveKeepEnv replaces every envKeepSentinel value by the value the live
// container has. It fails, naming the variable, when the live container has no
// such variable: a placeholder must never be created as a literal value.
func resolveKeepEnv(spec ContainerSpec, live ContainerSpec) (ContainerSpec, error) {
	liveValues := make(map[string]string, len(live.Env))
	for _, e := range live.Env {
		liveValues[e.Key] = e.Value
	}
	out := spec
	out.Env = make([]EnvVar, len(spec.Env))
	for i, e := range spec.Env {
		if e.Value == envKeepSentinel {
			v, ok := liveValues[e.Key]
			if !ok {
				return spec, fmt.Errorf("cannot keep the value of %s: the container has no such variable", e.Key)
			}
			e = EnvVar{Key: e.Key, Value: v}
		}
		e.SecretMasked = false
		out.Env[i] = e
	}
	return out, nil
}

// createBase is the old container's own configuration, used as the starting
// point of a new create request.
type createBase struct {
	Config     *container.Config
	HostConfig *container.HostConfig
	Endpoints  map[string]*network.EndpointSettings
}

func baseFromInspect(insp container.InspectResponse) *createBase {
	b := &createBase{Config: insp.Config, HostConfig: insp.HostConfig}
	if insp.NetworkSettings != nil {
		b.Endpoints = insp.NetworkSettings.Networks
	}
	return b
}

// cloneViaJSON deep-copies a Docker API type. These types have stable JSON
// forms (the daemon exchanges them that way), which makes this the least
// error-prone way to copy their maps, slices and pointers.
func cloneViaJSON[T any](in *T) *T {
	out := new(T)
	if in == nil {
		return out
	}
	b, err := json.Marshal(in)
	if err != nil {
		return out
	}
	if err := json.Unmarshal(b, out); err != nil {
		return new(T)
	}
	return out
}

func parseAddrs(in []string) []netip.Addr {
	out := make([]netip.Addr, 0, len(in))
	for _, s := range in {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// bindString renders a volume or bind mount in "src:dst[:opts]" form.
func bindString(m MountSpec) string {
	var opts []string
	if m.ReadOnly {
		opts = append(opts, "ro")
	}
	if m.SELinux != "" {
		opts = append(opts, m.SELinux)
	}
	if m.Propagation != "" {
		opts = append(opts, m.Propagation)
	}
	if m.NoCopy {
		opts = append(opts, "nocopy")
	}
	s := m.Source + ":" + m.Target
	if len(opts) > 0 {
		s += ":" + strings.Join(opts, ",")
	}
	return s
}

func portKey(containerPort int, proto string) (network.Port, bool) {
	if containerPort < 1 || containerPort > 65535 {
		return network.Port{}, false
	}
	if proto == "" {
		proto = "tcp"
	}
	return network.PortFrom(uint16(containerPort), network.IPProtocol(proto))
}

func parsePortProto(s string) (int, string, bool) {
	num, proto, _ := strings.Cut(s, "/")
	n, err := strconv.Atoi(num)
	if err != nil || n < 1 || n > 65535 {
		return 0, "", false
	}
	if proto == "" {
		proto = "tcp"
	}
	return n, strings.ToLower(proto), true
}

// buildCreateConfig turns a spec into a create request. With a base, the
// request starts as a copy of the old container's configuration and every
// setting the spec covers is then assigned from the spec (including zero
// values, so removing a limit really removes it). Anything the spec does not
// cover is carried over untouched. The spec must have been validated.
func buildCreateConfig(spec ContainerSpec, base *createBase) (*container.Config, *container.HostConfig, *network.NetworkingConfig) {
	var cfg *container.Config
	var hc *container.HostConfig
	if base != nil {
		cfg, hc = cloneViaJSON(base.Config), cloneViaJSON(base.HostConfig)
	} else {
		cfg, hc = &container.Config{}, &container.HostConfig{}
	}

	cfg.Image = spec.Image
	cfg.Hostname = spec.Hostname
	cfg.Domainname = spec.Domainname
	cfg.User = spec.User
	cfg.WorkingDir = spec.WorkingDir
	cfg.Tty = spec.Tty
	cfg.OpenStdin = spec.StdinOpen
	cfg.StopSignal = spec.StopSignal
	cfg.StopTimeout = spec.StopTimeout
	cfg.Cmd = nilIfEmpty(spec.Command)
	cfg.Entrypoint = nilIfEmpty(spec.Entrypoint)
	cfg.Healthcheck = healthToConfig(spec.Healthcheck)
	cfg.Labels = nilMapIfEmpty(spec.Labels)

	cfg.Env = nil
	for _, e := range spec.Env {
		if e.Value == envKeepSentinel {
			continue
		}
		cfg.Env = append(cfg.Env, e.Key+"="+e.Value)
	}

	exposed := network.PortSet{}
	bindings := network.PortMap{}
	for _, p := range spec.Ports {
		key, ok := portKey(p.ContainerPort, p.Protocol)
		if !ok {
			continue
		}
		b := network.PortBinding{}
		if p.HostIP != "" {
			b.HostIP, _ = netip.ParseAddr(p.HostIP)
		}
		if p.HostPort > 0 {
			b.HostPort = strconv.Itoa(p.HostPort)
		}
		exposed[key] = struct{}{}
		bindings[key] = append(bindings[key], b)
	}
	for _, e := range spec.Expose {
		if n, proto, ok := parsePortProto(e); ok {
			if key, ok := portKey(n, proto); ok {
				exposed[key] = struct{}{}
			}
		}
	}
	cfg.ExposedPorts = exposed
	if len(exposed) == 0 {
		cfg.ExposedPorts = nil
	}

	volumes := map[string]struct{}{}
	if cfg.Volumes != nil {
		maps.Copy(volumes, cfg.Volumes)
	}
	hc.Binds, hc.Mounts, hc.Tmpfs = nil, nil, nil
	for _, m := range spec.Mounts {
		switch {
		case m.Type == "tmpfs":
			if hc.Tmpfs == nil {
				hc.Tmpfs = map[string]string{}
			}
			hc.Tmpfs[m.Target] = m.Options
		case m.Source == "":
			volumes[m.Target] = struct{}{}
		default:
			hc.Binds = append(hc.Binds, bindString(m))
		}
	}
	cfg.Volumes = nil
	if len(volumes) > 0 {
		cfg.Volumes = volumes
	}

	hc.PortBindings = nil
	if len(bindings) > 0 {
		hc.PortBindings = bindings
	}
	hc.PublishAllPorts = spec.PublishAllPorts
	hc.NetworkMode = container.NetworkMode(spec.NetworkMode)
	hc.RestartPolicy = container.RestartPolicy{Name: container.RestartPolicyMode(spec.RestartPolicy), MaximumRetryCount: spec.RestartMaxRetries}
	hc.Memory = spec.Memory
	hc.MemorySwap = spec.MemorySwap
	hc.CPUShares = spec.CPUShares
	hc.NanoCPUs = spec.NanoCPUs
	hc.PidsLimit = nil
	if spec.PidsLimit != 0 {
		limit := spec.PidsLimit
		hc.PidsLimit = &limit
	}
	hc.LogConfig = container.LogConfig{Type: spec.LogDriver, Config: nilMapIfEmpty(spec.LogOptions)}
	hc.ReadonlyRootfs = spec.ReadOnlyRootfs
	hc.CapAdd = nilIfEmpty(spec.CapAdd)
	hc.CapDrop = nilIfEmpty(spec.CapDrop)
	hc.Privileged = spec.Privileged
	hc.SecurityOpt = nilIfEmpty(spec.SecurityOpt)
	hc.Sysctls = nilMapIfEmpty(spec.Sysctls)
	hc.PidMode = container.PidMode(spec.PidMode)
	hc.IpcMode = container.IpcMode(spec.IpcMode)
	hc.Init = spec.Init
	hc.DNS = parseAddrs(spec.DNS)
	if len(hc.DNS) == 0 {
		hc.DNS = nil
	}
	hc.ExtraHosts = nilIfEmpty(spec.ExtraHosts)
	hc.Links, hc.VolumesFrom = nil, nil

	hc.Devices = nil
	for _, d := range spec.Devices {
		perms := d.Permissions
		if perms == "" {
			perms = "rwm"
		}
		target := d.ContainerPath
		if target == "" {
			target = d.HostPath
		}
		hc.Devices = append(hc.Devices, container.DeviceMapping{PathOnHost: d.HostPath, PathInContainer: target, CgroupPermissions: perms})
	}
	hc.Ulimits = nil
	for _, u := range spec.Ulimits {
		hc.Ulimits = append(hc.Ulimits, &container.Ulimit{Name: u.Name, Soft: u.Soft, Hard: u.Hard})
	}

	nc := &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{}}
	for _, a := range spec.Networks {
		ep := &network.EndpointSettings{Aliases: nilIfEmpty(a.Aliases)}
		if base != nil {
			if old := base.Endpoints[a.Name]; old != nil {
				ep.DriverOpts = maps.Clone(old.DriverOpts)
				ep.GwPriority = old.GwPriority
				if old.IPAMConfig != nil && len(old.IPAMConfig.LinkLocalIPs) > 0 {
					ep.IPAMConfig = &network.EndpointIPAMConfig{LinkLocalIPs: append([]netip.Addr(nil), old.IPAMConfig.LinkLocalIPs...)}
				}
			}
		}
		if a.IPv4 != "" || a.IPv6 != "" {
			if ep.IPAMConfig == nil {
				ep.IPAMConfig = &network.EndpointIPAMConfig{}
			}
			ep.IPAMConfig.IPv4Address, _ = netip.ParseAddr(a.IPv4)
			ep.IPAMConfig.IPv6Address, _ = netip.ParseAddr(a.IPv6)
		}
		nc.EndpointsConfig[a.Name] = ep
	}
	return cfg, hc, nc
}

// specToCreateConfig is buildCreateConfig without a base: the request a brand
// new container with exactly these settings would use.
func specToCreateConfig(spec ContainerSpec) (*container.Config, *container.HostConfig, *network.NetworkingConfig) {
	return buildCreateConfig(spec, nil)
}

func nilIfEmpty(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	return cloneStrings(in)
}

func nilMapIfEmpty(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	return cloneStringMap(in)
}

// primaryNetworkName is the network a container is attached to by its create
// request. Every other attachment is connected afterwards, which works on every
// daemon version (older ones accept only one endpoint at create time).
func primaryNetworkName(spec ContainerSpec) string {
	if !ownsNetworkNamespace(spec.NetworkMode) {
		return ""
	}
	if isUnsetMode(spec.NetworkMode) {
		for _, a := range spec.Networks {
			if a.Name == "bridge" {
				return "bridge"
			}
		}
		return ""
	}
	return spec.NetworkMode
}

type namedEndpoint struct {
	Name     string
	Settings *network.EndpointSettings
}

// splitEndpoints separates the endpoint sent with the create request from the
// ones connected afterwards.
func splitEndpoints(spec ContainerSpec, nc *network.NetworkingConfig) (*network.NetworkingConfig, []namedEndpoint) {
	primary := primaryNetworkName(spec)
	create := &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{}}
	var extras []namedEndpoint
	for _, a := range spec.Networks {
		ep := nc.EndpointsConfig[a.Name]
		if ep == nil {
			continue
		}
		if a.Name == primary {
			create.EndpointsConfig[a.Name] = ep
		} else {
			extras = append(extras, namedEndpoint{Name: a.Name, Settings: ep})
		}
	}
	return create, extras
}
