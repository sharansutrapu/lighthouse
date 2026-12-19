package main

import (
	"encoding/json"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/api/types/system"

	"lighthouse/scanner"
)

// Posture facts are plain values distilled from `docker inspect`, `docker info`
// and the stored scan results. Rules (feat_posture_rules.go) only ever look at
// facts, never at Docker, so every rule is a small pure function that can be
// tested with fixture JSON. Facts never carry environment values: for
// environment variables only the names that look secret are kept.

const (
	postureKindContainer = "container"
	postureKindImage     = "image"
	postureKindHost      = "host"

	// postureHostSubject names the Docker daemon in host findings.
	postureHostSubject = "docker-host"

	composeProjectLabel = "com.docker.compose.project"
)

// PostureMount is one host path or runtime socket mapped into a container.
type PostureMount struct {
	Type        string
	Source      string
	Destination string
	RW          bool
	DockerSock  bool
	Sensitive   bool
}

// PosturePort is one published port binding.
type PosturePort struct {
	Port          string // container side, e.g. "8080/tcp"
	HostIP        string
	HostPort      string
	AllInterfaces bool // bound to 0.0.0.0 / :: (or no address, which means the same)
}

// ContainerFacts describes one container's security-relevant configuration.
type ContainerFacts struct {
	ID      string
	Name    string
	Image   string // the reference the container was created from
	ImageID string
	Project string // compose project label, "" when there is none

	State  string
	Active bool // running, restarting or paused
	Uptime time.Duration

	Privileged    bool
	User          string
	RunsAsRoot    bool
	DangerousCaps []string
	OtherCaps     []string
	Weakened      []string // security options that switch a protection off

	HostNetwork bool
	HostPID     bool
	HostIPC     bool

	Mounts []PostureMount

	MemoryLimit int64
	NanoCPUs    int64
	PidsLimit   int64 // 0 when unlimited
	CPULimited  bool  // a CPU quota or cpuset is configured

	HasHealthcheck bool
	FloatingTag    bool
	FloatingReason string

	SecretEnv []envSecretHit

	Ports []PosturePort

	ReadonlyRootfs bool
	RestartPolicy  string
	AutoRemove     bool

	LogDriver   string
	LogRotation bool // a max-size is configured

	// MemUsageBytes is the live working set when the stats poller has one, used
	// only to suggest a sensible memory limit.
	MemUsageBytes int64
}

// ShortID is the 12-character form the UI uses in container URLs.
func (f ContainerFacts) ShortID() string {
	if len(f.ID) > 12 {
		return f.ID[:12]
	}
	return f.ID
}

// ServiceLike reports whether the container looks like a long-running service
// rather than a one-off job: it publishes a port or defines a healthcheck.
func (f ContainerFacts) ServiceLike() bool {
	return len(f.Ports) > 0 || f.HasHealthcheck
}

// HostFacts describes the Docker daemon.
type HostFacts struct {
	Name               string
	ServerVersion      string
	LoggingDriver      string
	LiveRestore        bool
	SwarmActive        bool
	Rootless           bool
	UserNS             bool
	InsecureRegistries []string
	APIExposure        []string // e.g. "tcp://0.0.0.0:2375 without TLS"

	// JSONFileContainers counts containers logging through json-file and
	// JSONFileUnrotated those without a max-size. The daemon's own log-opts are
	// not reported by the API, but Docker copies them into every container it
	// creates, so they can be inferred from how containers on the host look.
	JSONFileContainers int
	JSONFileUnrotated  int
}

// ImageFacts describes an image that at least one container runs.
type ImageFacts struct {
	Ref        string
	Created    time.Time // zero when unknown
	AgeDays    int       // -1 when unknown
	Scanned    bool
	ScanFailed bool
	ScannedAt  time.Time
	Critical   int
	High       int
	Containers []string
}

const (
	maxPostureMounts = 64
	maxPosturePorts  = 128
)

// buildContainerFacts distils an inspect response into facts. now only
// anchors the uptime.
func buildContainerFacts(insp container.InspectResponse, now time.Time) ContainerFacts {
	f := ContainerFacts{
		ID:      insp.ID,
		Name:    strings.TrimPrefix(insp.Name, "/"),
		ImageID: insp.Image,
	}
	if st := insp.State; st != nil {
		f.State = string(st.Status)
		f.Active = st.Running || st.Restarting || st.Paused
		if st.Running {
			if started, err := time.Parse(time.RFC3339Nano, st.StartedAt); err == nil && !started.IsZero() && started.Before(now) {
				f.Uptime = now.Sub(started)
			}
		}
	}

	if cfg := insp.Config; cfg != nil {
		f.Image = cfg.Image
		f.Project = cfg.Labels[composeProjectLabel]
		f.User = cfg.User
		f.HasHealthcheck = cfg.Healthcheck != nil && len(cfg.Healthcheck.Test) > 0 && !strings.EqualFold(cfg.Healthcheck.Test[0], "NONE")
		f.SecretEnv = detectSecretEnv(cfg.Env)
	}
	f.RunsAsRoot = runsAsRoot(f.User)
	f.FloatingTag, f.FloatingReason = floatingImageTag(f.Image)

	hc := insp.HostConfig
	if hc == nil {
		f.Mounts = collectMounts(insp)
		f.Ports = collectPorts(insp)
		return f
	}
	f.Privileged = hc.Privileged
	f.DangerousCaps, f.OtherCaps = splitCaps(hc.CapAdd)
	f.Weakened = weakenedSecurityOptions(hc.SecurityOpt)
	f.HostNetwork = string(hc.NetworkMode) == "host"
	f.HostPID = hc.PidMode.IsHost()
	f.HostIPC = hc.IpcMode.IsHost()
	f.MemoryLimit = hc.Memory
	f.NanoCPUs = hc.NanoCPUs
	f.CPULimited = hc.NanoCPUs > 0 || hc.CPUQuota > 0 || hc.CpusetCpus != ""
	if hc.PidsLimit != nil && *hc.PidsLimit > 0 {
		f.PidsLimit = *hc.PidsLimit
	}
	f.ReadonlyRootfs = hc.ReadonlyRootfs
	f.RestartPolicy = string(hc.RestartPolicy.Name)
	f.AutoRemove = hc.AutoRemove
	f.LogDriver = hc.LogConfig.Type
	f.LogRotation = logRotationConfigured(hc.LogConfig.Config)

	f.Mounts = collectMounts(insp)
	f.Ports = collectPorts(insp)
	return f
}

// runsAsRoot reports whether a Config.User value means uid 0. An empty user is
// root: Docker runs the image's process as root unless told otherwise.
func runsAsRoot(user string) bool {
	name, _, _ := strings.Cut(strings.TrimSpace(user), ":")
	name = strings.TrimSpace(name)
	return name == "" || name == "0" || strings.EqualFold(name, "root")
}

var dangerousCaps = map[string]bool{
	"ALL": true, "SYS_ADMIN": true, "SYS_MODULE": true, "SYS_PTRACE": true, "SYS_RAWIO": true,
	"SYS_BOOT": true, "DAC_READ_SEARCH": true, "NET_ADMIN": true, "MAC_ADMIN": true,
	"MAC_OVERRIDE": true, "BPF": true, "PERFMON": true,
}

// splitCaps normalises added capabilities and separates the ones that amount
// to host access from the merely additional ones. Both lists are sorted.
func splitCaps(added []string) (dangerous, other []string) {
	seen := map[string]bool{}
	for _, c := range added {
		c = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		if dangerousCaps[c] {
			dangerous = append(dangerous, c)
		} else {
			other = append(other, c)
		}
	}
	sort.Strings(dangerous)
	sort.Strings(other)
	return dangerous, other
}

// weakenedSecurityOptions returns the --security-opt values that disable a
// kernel protection, normalised to "name=value".
func weakenedSecurityOptions(opts []string) []string {
	var out []string
	for _, o := range opts {
		o = strings.ToLower(strings.TrimSpace(o))
		name, value, ok := strings.Cut(strings.Replace(o, ":", "=", 1), "=")
		if !ok {
			continue
		}
		switch {
		case (name == "seccomp" || name == "apparmor" || name == "systempaths") && value == "unconfined",
			name == "label" && value == "disable":
			out = append(out, name+"="+value)
		}
	}
	sort.Strings(out)
	return out
}

// logRotationConfigured reports whether a json-file style max-size is set.
func logRotationConfigured(opts map[string]string) bool {
	v := strings.TrimSpace(opts["max-size"])
	return v != "" && v != "-1" && v != "0"
}

var imageIDRef = regexp.MustCompile(`^(sha256:)?[0-9a-f]{12,64}$`)

// floatingImageTag reports whether an image reference can silently change:
// no tag (which means latest) or an explicit latest. References pinned by
// digest or by image ID never move.
func floatingImageTag(ref string) (bool, string) {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.Contains(ref, "@sha256:") || imageIDRef.MatchString(ref) {
		return false, ""
	}
	last := ref
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		last = ref[i+1:]
	}
	i := strings.LastIndex(last, ":")
	if i < 0 {
		return true, "no tag, which means latest"
	}
	if strings.EqualFold(last[i+1:], "latest") {
		return true, "tag latest"
	}
	return false, ""
}

func isHostPathMount(m container.MountPoint) bool {
	switch m.Type {
	case mount.TypeBind, mount.TypeNamedPipe:
		return true
	case "":
		return m.Name == "" && m.Source != ""
	}
	return false
}

// collectMounts lists bind mounts and runtime sockets, classified. Volumes and
// tmpfs mounts are ignored: their source is a Docker-managed path.
func collectMounts(insp container.InspectResponse) []PostureMount {
	var out []PostureMount
	seen := map[string]bool{}
	add := func(typ, src, dst string, rw bool) {
		if src == "" || len(out) >= maxPostureMounts || seen[src+"\x00"+dst] {
			return
		}
		seen[src+"\x00"+dst] = true
		sock, sensitive := classifyHostPath(src)
		out = append(out, PostureMount{Type: typ, Source: cleanHostPath(src), Destination: dst, RW: rw, DockerSock: sock, Sensitive: sensitive})
	}
	for _, m := range insp.Mounts {
		if isHostPathMount(m) {
			add(string(m.Type), m.Source, m.Destination, m.RW)
		}
	}
	if insp.HostConfig != nil {
		for _, b := range insp.HostConfig.Binds {
			parts := strings.Split(b, ":")
			if len(parts) < 2 || !strings.HasPrefix(parts[0], "/") {
				continue
			}
			rw := true
			if len(parts) > 2 {
				for _, opt := range strings.Split(parts[2], ",") {
					if opt == "ro" {
						rw = false
					}
				}
			}
			add(string(mount.TypeBind), parts[0], parts[1], rw)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

func cleanHostPath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	if strings.HasPrefix(p, "//./pipe/") || p == "" {
		return p
	}
	return path.Clean(p)
}

var runtimeSockets = []string{"docker.sock", "containerd.sock", "podman.sock", "crio.sock"}

// sensitiveRoots are host directories that must not be mounted whole;
// sensitiveTrees are paths that are sensitive together with everything below.
var (
	sensitiveRoots = map[string]bool{
		"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true, "/lib": true, "/lib64": true,
		"/proc": true, "/root": true, "/run": true, "/sbin": true, "/sys": true, "/usr": true, "/var": true, "/var/run": true,
	}
	sensitiveTrees = []string{
		"/etc/ssh", "/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/sudoers", "/etc/sudoers.d", "/etc/docker",
		"/etc/kubernetes", "/etc/ssl/private", "/root", "/proc", "/sys", "/var/lib/docker", "/var/lib/kubelet", "/var/lib/containerd",
	}
)

// classifyHostPath reports whether a bind source is a container runtime
// socket (control of the daemon) or another sensitive host location.
func classifyHostPath(src string) (runtimeSocket, sensitive bool) {
	p := cleanHostPath(src)
	lower := strings.ToLower(p)
	if strings.Contains(lower, "docker_engine") {
		return true, true
	}
	for _, s := range runtimeSockets {
		if lower == s || strings.HasSuffix(lower, "/"+s) {
			return true, true
		}
	}
	if sensitiveRoots[p] {
		return false, true
	}
	for _, tree := range sensitiveTrees {
		if p == tree || strings.HasPrefix(p, tree+"/") {
			return false, true
		}
	}
	return false, false
}

// collectPorts lists published port bindings, preferring what the daemon
// actually bound (it knows about -P and ephemeral ports) over what was asked.
func collectPorts(insp container.InspectResponse) []PosturePort {
	bindings := network.PortMap{}
	switch {
	case insp.NetworkSettings != nil && len(insp.NetworkSettings.Ports) > 0:
		bindings = insp.NetworkSettings.Ports
	case insp.HostConfig != nil:
		bindings = insp.HostConfig.PortBindings
	}
	var out []PosturePort
	for port, list := range bindings {
		for _, b := range list {
			if len(out) >= maxPosturePorts {
				break
			}
			p := PosturePort{Port: port.String(), HostPort: b.HostPort, HostIP: b.HostIP.String()}
			p.AllInterfaces = !b.HostIP.IsValid() || b.HostIP.IsUnspecified()
			if !b.HostIP.IsValid() {
				p.HostIP = ""
			}
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		if out[i].HostPort != out[j].HostPort {
			return out[i].HostPort < out[j].HostPort
		}
		return out[i].HostIP < out[j].HostIP
	})
	return out
}

var apiExposureWarning = regexp.MustCompile(`(?i)API is accessible on (https?)://(\S+) without (encryption|TLS client verification)`)

// buildHostFacts distils the daemon info. containers is only used to infer the
// daemon's default log rotation (see HostFacts).
func buildHostFacts(info system.Info, containers []ContainerFacts) HostFacts {
	h := HostFacts{
		Name:          info.Name,
		ServerVersion: info.ServerVersion,
		LoggingDriver: info.LoggingDriver,
		LiveRestore:   info.LiveRestoreEnabled,
		SwarmActive:   string(info.Swarm.LocalNodeState) == "active",
	}
	for _, opt := range info.SecurityOptions {
		switch {
		case strings.Contains(opt, "name=rootless"):
			h.Rootless = true
		case strings.Contains(opt, "name=userns"):
			h.UserNS = true
		}
	}
	if rc := info.RegistryConfig; rc != nil {
		seen := map[string]bool{}
		add := func(s string) {
			if s != "" && !seen[s] {
				seen[s] = true
				h.InsecureRegistries = append(h.InsecureRegistries, s)
			}
		}
		for name, idx := range rc.IndexConfigs {
			if idx != nil && !idx.Secure && !loopbackHost(name) {
				add(name)
			}
		}
		for _, cidr := range rc.InsecureRegistryCIDRs {
			if !cidr.Addr().IsLoopback() {
				add(cidr.String())
			}
		}
		sort.Strings(h.InsecureRegistries)
	}
	for _, w := range info.Warnings {
		if m := apiExposureWarning.FindStringSubmatch(w); m != nil {
			h.APIExposure = append(h.APIExposure, "tcp://"+m[2]+" without "+strings.ToLower(m[3]))
		}
	}
	for _, c := range containers {
		if c.LogDriver == "json-file" {
			h.JSONFileContainers++
			if !c.LogRotation {
				h.JSONFileUnrotated++
			}
		}
	}
	return h
}

// loopbackHost reports whether a registry name (host[:port]) is the local machine.
func loopbackHost(name string) bool {
	host := name
	if i := strings.LastIndex(name, ":"); i >= 0 && !strings.Contains(name[i:], "]") {
		host = name[:i]
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// postureScanCounts summarises one stored Trivy result.
type postureScanCounts struct {
	Critical int
	High     int
	Failed   bool
}

type postureVuln struct {
	ID       string
	Severity string
}

// postureScanDoc is the part of a stored Trivy result the posture score needs.
type postureScanDoc struct {
	Failed bool
	Vulns  []postureVuln
}

// parseScanDoc reads the vulnerabilities of a stored scan result. The scanner
// stores {"Error": ...} when a scan failed.
func parseScanDoc(raw string) postureScanDoc {
	var doc struct {
		Error   string `json:"Error"`
		Results []struct {
			Vulnerabilities []struct {
				ID       string `json:"VulnerabilityID"`
				Severity string `json:"Severity"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil || doc.Error != "" {
		return postureScanDoc{Failed: true}
	}
	var out postureScanDoc
	for _, r := range doc.Results {
		for _, v := range r.Vulnerabilities {
			switch strings.ToUpper(v.Severity) {
			case "CRITICAL", "HIGH":
				out.Vulns = append(out.Vulns, postureVuln{ID: v.ID, Severity: strings.ToUpper(v.Severity)})
			}
		}
	}
	return out
}

// counts tallies critical and high vulnerabilities, leaving out the ones an
// active global or image suppression of the image hides (the same ones the
// vulnerability gate ignores).
func (d postureScanDoc) counts(set *scanner.SuppressionSet, image string) postureScanCounts {
	if d.Failed {
		return postureScanCounts{Failed: true}
	}
	var out postureScanCounts
	for _, v := range d.Vulns {
		if set.Match(v.ID, image, 0) != nil {
			continue
		}
		if v.Severity == "CRITICAL" {
			out.Critical++
		} else {
			out.High++
		}
	}
	return out
}

// buildImageFacts combines an image's age, its latest scan and the containers
// that use it.
func buildImageFacts(ref string, created time.Time, scan *postureScanCounts, scannedAt time.Time, users []string, now time.Time) ImageFacts {
	f := ImageFacts{Ref: ref, Created: created, AgeDays: -1, Containers: users}
	if !created.IsZero() && created.Before(now) {
		f.AgeDays = int(now.Sub(created).Hours() / 24)
	}
	if scan != nil {
		f.ScannedAt = scannedAt
		if scan.Failed {
			f.ScanFailed = true
		} else {
			f.Scanned = true
			f.Critical, f.High = scan.Critical, scan.High
		}
	}
	return f
}
