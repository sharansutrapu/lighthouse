package main

import (
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"

	"lighthouse/scanner"
)

// Limits that keep a spec (and everything stored or logged from it) bounded.
const (
	maxSpecBytes       = 1 << 20
	maxEnvVars         = 512
	maxEnvValueBytes   = 128 << 10
	maxLabels          = 256
	maxLabelValueBytes = 64 << 10
	maxArgs            = 256
	maxArgBytes        = 32 << 10
	maxPortMappings    = 256
	maxMounts          = 256
	maxNetworks        = 32
	maxAliases         = 32
	maxListEntries     = 128
	maxPathBytes       = 4096
	maxSecurityOptSize = 128 << 10
)

var (
	containerNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]+$`)
	volumeNameRE    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
	aliasRE         = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9_.-]{0,61}[a-zA-Z0-9])?$`)
	hostnameRE      = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)
	userRE          = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.$-]*(:[a-zA-Z0-9_][a-zA-Z0-9_.$-]*)?$`)
	logDriverRE     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	sysctlKeyRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	tmpfsOptionsRE  = regexp.MustCompile(`^[a-zA-Z0-9=,_.:-]{0,512}$`)
	stopSignalRE    = regexp.MustCompile(`^(SIG)?[A-Z0-9+]{1,16}$`)
	capNameRE       = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	permissionsRE   = regexp.MustCompile(`^[rwm]{1,3}$`)
	logMaxSizeRE    = regexp.MustCompile(`^[0-9]+[kKmMgG]?$`)
	numberRE        = regexp.MustCompile(`^[0-9]{1,6}$`)

	restartPolicies = []string{"no", "always", "unless-stopped", "on-failure"}
	ulimitNames     = []string{"core", "cpu", "data", "fsize", "locks", "memlock", "msgqueue", "nice", "nofile", "nproc", "rss", "rtprio", "rttime", "sigpending", "stack"}
	ipcModes        = []string{"", "none", "private", "shareable", "host"}
)

// specError names the field of a spec that failed validation.
type specError struct {
	Field   string
	Message string
}

func (e *specError) Error() string { return e.Field + ": " + e.Message }

func specErr(field, format string, args ...any) error {
	return &specError{Field: field, Message: fmt.Sprintf(format, args...)}
}

// normalizeSpec puts a spec into one canonical form: trimmed text, canonical IP
// addresses, sorted sets and a network mode that matches the attachments. It
// never fails and is idempotent, so a spec compares equal to itself however a
// client formatted it.
func normalizeSpec(spec ContainerSpec) ContainerSpec {
	s := spec
	s.Image = strings.TrimSpace(s.Image)
	s.Name = strings.TrimSpace(s.Name)
	s.User = strings.TrimSpace(s.User)
	s.WorkingDir = strings.TrimSpace(s.WorkingDir)
	s.Hostname = strings.TrimSpace(s.Hostname)
	s.Domainname = strings.TrimSpace(s.Domainname)
	s.StopSignal = strings.TrimSpace(s.StopSignal)
	s.LogDriver = strings.TrimSpace(s.LogDriver)
	s.PidMode = strings.TrimSpace(s.PidMode)
	s.IpcMode = strings.TrimSpace(s.IpcMode)

	s.Command = cloneStrings(s.Command)
	s.Entrypoint = cloneStrings(s.Entrypoint)
	s.Labels = cloneStringMap(s.Labels)
	s.LogOptions = cloneStringMap(s.LogOptions)
	s.Sysctls = cloneStringMap(s.Sysctls)
	s.ExtraHosts = trimmedList(s.ExtraHosts)
	s.SecurityOpt = trimmedList(s.SecurityOpt)
	s.CapAdd = normalizeCaps(s.CapAdd)
	s.CapDrop = normalizeCaps(s.CapDrop)

	s.Env = make([]EnvVar, len(spec.Env))
	for i, e := range spec.Env {
		e.Key = strings.TrimSpace(e.Key)
		if e.Value == envKeepSentinel {
			e.SecretMasked = true
		}
		s.Env[i] = e
	}

	s.Ports = make([]PortMapping, 0, len(spec.Ports))
	seenPorts := map[PortMapping]bool{}
	for _, p := range spec.Ports {
		p.Protocol = strings.ToLower(strings.TrimSpace(p.Protocol))
		if p.Protocol == "" {
			p.Protocol = "tcp"
		}
		p.HostIP = canonicalIP(p.HostIP)
		if !seenPorts[p] {
			seenPorts[p] = true
			s.Ports = append(s.Ports, p)
		}
	}
	sort.SliceStable(s.Ports, func(i, j int) bool {
		a, b := s.Ports[i], s.Ports[j]
		switch {
		case a.ContainerPort != b.ContainerPort:
			return a.ContainerPort < b.ContainerPort
		case a.Protocol != b.Protocol:
			return a.Protocol < b.Protocol
		case a.HostIP != b.HostIP:
			return a.HostIP < b.HostIP
		}
		return a.HostPort < b.HostPort
	})

	s.Expose = make([]string, 0, len(spec.Expose))
	seenExpose := map[string]bool{}
	for _, e := range spec.Expose {
		e = strings.TrimSpace(e)
		if n, proto, ok := parsePortProto(e); ok {
			e = fmt.Sprintf("%d/%s", n, proto)
		}
		if e != "" && !seenExpose[e] {
			seenExpose[e] = true
			s.Expose = append(s.Expose, e)
		}
	}
	sort.Strings(s.Expose)

	s.Mounts = make([]MountSpec, len(spec.Mounts))
	for i, m := range spec.Mounts {
		m.Type = strings.ToLower(strings.TrimSpace(m.Type))
		m.Source = strings.TrimSpace(m.Source)
		m.Target = strings.TrimSpace(m.Target)
		m.Propagation = strings.ToLower(strings.TrimSpace(m.Propagation))
		m.Options = strings.TrimSpace(m.Options)
		if strings.HasPrefix(m.Target, "/") {
			m.Target = path.Clean(m.Target)
		}
		if m.Type == "bind" && strings.HasPrefix(m.Source, "/") {
			m.Source = path.Clean(m.Source)
		}
		s.Mounts[i] = m
	}
	sort.SliceStable(s.Mounts, func(i, j int) bool { return s.Mounts[i].Target < s.Mounts[j].Target })

	s.DNS = make([]string, len(spec.DNS))
	for i, d := range spec.DNS {
		s.DNS[i] = canonicalIP(strings.TrimSpace(d))
	}

	s.Networks = make([]NetworkAttachment, len(spec.Networks))
	for i, n := range spec.Networks {
		n.Name = strings.TrimSpace(n.Name)
		n.IPv4 = canonicalIP(strings.TrimSpace(n.IPv4))
		n.IPv6 = canonicalIP(strings.TrimSpace(n.IPv6))
		n.Aliases = sortedUnique(n.Aliases)
		if len(n.Aliases) == 0 {
			n.Aliases = nil
		}
		s.Networks[i] = n
	}
	s.NetworkMode = strings.TrimSpace(s.NetworkMode)
	switch s.NetworkMode {
	case "", "bridge":
		s.NetworkMode = "default"
	}
	if ownsNetworkNamespace(s.NetworkMode) {
		if s.NetworkMode != "default" && !hasNetwork(s.Networks, s.NetworkMode) {
			s.Networks = append(s.Networks, NetworkAttachment{Name: s.NetworkMode})
		}
		sort.SliceStable(s.Networks, func(i, j int) bool { return s.Networks[i].Name < s.Networks[j].Name })
		if s.NetworkMode == "default" && len(s.Networks) > 0 && !hasNetwork(s.Networks, "bridge") {
			s.NetworkMode = s.Networks[0].Name
		}
	}

	if h := s.Healthcheck; h != nil {
		hc := *h
		hc.Test = trimmedList(hc.Test)
		hc.Interval = canonicalDuration(hc.Interval)
		hc.Timeout = canonicalDuration(hc.Timeout)
		hc.StartPeriod = canonicalDuration(hc.StartPeriod)
		hc.StartInterval = canonicalDuration(hc.StartInterval)
		if len(hc.Test) == 0 && hc.Interval == "" && hc.Timeout == "" && hc.StartPeriod == "" && hc.StartInterval == "" && hc.Retries == 0 {
			s.Healthcheck = nil
		} else {
			s.Healthcheck = &hc
		}
	}

	s.RestartPolicy = strings.ToLower(strings.TrimSpace(s.RestartPolicy))
	if s.RestartPolicy == "" {
		s.RestartPolicy = "no"
	}
	if s.RestartPolicy != "on-failure" {
		s.RestartMaxRetries = 0
	}
	if s.PidsLimit < 0 {
		s.PidsLimit = 0
	}

	s.Devices = make([]DeviceSpec, len(spec.Devices))
	for i, d := range spec.Devices {
		d.HostPath = strings.TrimSpace(d.HostPath)
		d.ContainerPath = strings.TrimSpace(d.ContainerPath)
		d.Permissions = strings.TrimSpace(d.Permissions)
		if d.ContainerPath == "" {
			d.ContainerPath = d.HostPath
		}
		if d.Permissions == "" {
			d.Permissions = "rwm"
		}
		s.Devices[i] = d
	}
	s.Ulimits = make([]UlimitSpec, len(spec.Ulimits))
	for i, u := range spec.Ulimits {
		u.Name = strings.ToLower(strings.TrimSpace(u.Name))
		s.Ulimits[i] = u
	}
	sort.SliceStable(s.Ulimits, func(i, j int) bool { return s.Ulimits[i].Name < s.Ulimits[j].Name })
	return s
}

func trimmedList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func sortedUnique(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func hasNetwork(list []NetworkAttachment, name string) bool {
	for _, n := range list {
		if n.Name == name {
			return true
		}
	}
	return false
}

// canonicalIP returns the canonical text of an IP address and leaves anything
// that is not one untouched, so validation can report it.
func canonicalIP(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return s
}

func canonicalDuration(s string) string {
	d, err := parseDurationLoose(s)
	if err != nil {
		return strings.TrimSpace(s)
	}
	return formatDurationCompact(d)
}

// validateSpec checks a normalized spec. It does not require a name or an
// image to be present; callers that need them say so.
func validateSpec(s ContainerSpec) error {
	if s.Image != "" {
		if len(s.Image) > 512 || strings.ContainsAny(s.Image, " \t\r\n\x00") {
			return specErr("image", "is not a valid image reference")
		}
		if err := scanner.ValidateImageName(s.Image); err != nil {
			return specErr("image", "is not a valid image reference")
		}
	}
	if s.Name != "" && (len(s.Name) > 128 || !containerNameRE.MatchString(s.Name)) {
		return specErr("name", "must match [a-zA-Z0-9][a-zA-Z0-9_.-]+ and be at most 128 characters")
	}
	if err := validateArgs("command", s.Command); err != nil {
		return err
	}
	if err := validateArgs("entrypoint", s.Entrypoint); err != nil {
		return err
	}
	if err := validateEnv(s.Env); err != nil {
		return err
	}
	if err := validatePorts(s); err != nil {
		return err
	}
	if err := validateMounts(s.Mounts); err != nil {
		return err
	}
	if err := validateNetworks(s); err != nil {
		return err
	}
	if err := validateLabels(s.Labels); err != nil {
		return err
	}
	if err := validateHealthcheck(s.Healthcheck); err != nil {
		return err
	}
	if err := validateIdentity(s); err != nil {
		return err
	}
	if err := validateLimits(s); err != nil {
		return err
	}
	if err := validateLogging(s); err != nil {
		return err
	}
	return validateSecurity(s)
}

func hasNUL(s string) bool { return strings.ContainsRune(s, 0) }

func validateArgs(field string, args []string) error {
	if len(args) > maxArgs {
		return specErr(field, "has too many arguments (at most %d)", maxArgs)
	}
	for i, a := range args {
		if len(a) > maxArgBytes || hasNUL(a) {
			return specErr(fmt.Sprintf("%s[%d]", field, i), "is too long or contains a NUL byte")
		}
	}
	return nil
}

func validateEnv(env []EnvVar) error {
	if len(env) > maxEnvVars {
		return specErr("env", "has too many variables (at most %d)", maxEnvVars)
	}
	seen := map[string]bool{}
	for i, e := range env {
		field := fmt.Sprintf("env[%d]", i)
		if e.Key == "" || len(e.Key) > 256 || strings.ContainsAny(e.Key, "=\x00") || strings.IndexFunc(e.Key, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
			return specErr(field+".key", "must be 1-256 characters without spaces, control characters or '='")
		}
		if seen[e.Key] {
			return specErr(field+".key", "%s is defined twice", e.Key)
		}
		seen[e.Key] = true
		if len(e.Value) > maxEnvValueBytes || hasNUL(e.Value) {
			return specErr(field+".value", "is too long or contains a NUL byte")
		}
	}
	return nil
}

func validPort(n int) bool { return n >= 1 && n <= 65535 }

func validatePorts(s ContainerSpec) error {
	if len(s.Ports) > maxPortMappings {
		return specErr("ports", "has too many entries (at most %d)", maxPortMappings)
	}
	type bindKey struct {
		ip    string
		port  int
		proto string
	}
	seen := map[bindKey]bool{}
	for i, p := range s.Ports {
		field := fmt.Sprintf("ports[%d]", i)
		if !validPort(p.ContainerPort) {
			return specErr(field+".container_port", "must be between 1 and 65535")
		}
		if p.HostPort < 0 || p.HostPort > 65535 {
			return specErr(field+".host_port", "must be between 0 and 65535")
		}
		if !containsString([]string{"tcp", "udp", "sctp"}, p.Protocol) {
			return specErr(field+".protocol", "must be tcp, udp or sctp")
		}
		if p.HostIP != "" {
			if a, err := netip.ParseAddr(p.HostIP); err != nil || a.Zone() != "" {
				return specErr(field+".host_ip", "is not a valid IP address")
			}
		}
		if p.HostPort > 0 {
			k := bindKey{p.HostIP, p.HostPort, p.Protocol}
			if seen[k] {
				return specErr(field+".host_port", "%d/%s is published twice", p.HostPort, p.Protocol)
			}
			seen[k] = true
		}
	}
	if len(s.Expose) > maxListEntries {
		return specErr("expose", "has too many entries")
	}
	for i, e := range s.Expose {
		if _, proto, ok := parsePortProto(e); !ok || !containsString([]string{"tcp", "udp", "sctp"}, proto) {
			return specErr(fmt.Sprintf("expose[%d]", i), "must look like 80/tcp")
		}
	}
	return nil
}

func validPath(p string) bool {
	return strings.HasPrefix(p, "/") && len(p) <= maxPathBytes && !strings.ContainsAny(p, "\x00\r\n:")
}

func validateMounts(mounts []MountSpec) error {
	if len(mounts) > maxMounts {
		return specErr("mounts", "has too many entries (at most %d)", maxMounts)
	}
	targets := map[string]bool{}
	for i, m := range mounts {
		field := fmt.Sprintf("mounts[%d]", i)
		if !containsString([]string{"volume", "bind", "tmpfs"}, m.Type) {
			return specErr(field+".type", "must be volume, bind or tmpfs")
		}
		if !validPath(m.Target) || m.Target == "/" {
			return specErr(field+".target", "must be an absolute path inside the container without ':'")
		}
		if targets[m.Target] {
			return specErr(field+".target", "%s is mounted twice", m.Target)
		}
		targets[m.Target] = true
		switch m.Type {
		case "bind":
			if !validPath(m.Source) {
				return specErr(field+".source", "must be an absolute host path without ':'")
			}
		case "volume":
			if m.Source != "" && (len(m.Source) > 255 || !volumeNameRE.MatchString(m.Source)) {
				return specErr(field+".source", "must be a volume name (leave empty for an anonymous volume)")
			}
		case "tmpfs":
			if m.Source != "" || m.ReadOnly || m.Propagation != "" || m.SELinux != "" || m.NoCopy {
				return specErr(field, "a tmpfs takes only a target and options")
			}
			if !tmpfsOptionsRE.MatchString(m.Options) {
				return specErr(field+".options", "may contain only letters, digits and = , _ . : -")
			}
		}
		if m.Propagation != "" && (m.Type != "bind" || !containsString(bindPropagations, m.Propagation)) {
			return specErr(field+".propagation", "is only valid on bind mounts and must be one of %s", strings.Join(bindPropagations, ", "))
		}
		if m.SELinux != "" && (m.Type == "tmpfs" || (m.SELinux != "z" && m.SELinux != "Z")) {
			return specErr(field+".selinux", "must be z or Z")
		}
		if m.NoCopy && m.Type != "volume" {
			return specErr(field+".no_copy", "is only valid on volumes")
		}
	}
	return nil
}

func validateNetworks(s ContainerSpec) error {
	mode := s.NetworkMode
	switch {
	case mode == "default", mode == "host", mode == "none":
	case isSharedNamespace(mode):
		if !containerNameRE.MatchString(strings.TrimPrefix(mode, "container:")) && !isValidContainerID(strings.TrimPrefix(mode, "container:")) {
			return specErr("network_mode", "names an invalid container")
		}
	case len(mode) <= 128 && volumeNameRE.MatchString(mode):
	default:
		return specErr("network_mode", "must be default, host, none, container:<name> or a network name")
	}
	if !ownsNetworkNamespace(mode) && len(s.Networks) > 0 {
		return specErr("networks", "cannot be attached while the network mode is %s", mode)
	}
	if len(s.Networks) > maxNetworks {
		return specErr("networks", "has too many entries (at most %d)", maxNetworks)
	}
	seen := map[string]bool{}
	for i, n := range s.Networks {
		field := fmt.Sprintf("networks[%d]", i)
		if len(n.Name) > 128 || !volumeNameRE.MatchString(n.Name) {
			return specErr(field+".name", "is not a valid network name")
		}
		if seen[n.Name] {
			return specErr(field+".name", "%s is attached twice", n.Name)
		}
		seen[n.Name] = true
		if len(n.Aliases) > maxAliases {
			return specErr(field+".aliases", "has too many entries (at most %d)", maxAliases)
		}
		for _, a := range n.Aliases {
			if !aliasRE.MatchString(a) {
				return specErr(field+".aliases", "%q is not a valid DNS alias", a)
			}
		}
		if n.IPv4 != "" {
			if a, err := netip.ParseAddr(n.IPv4); err != nil || !a.Is4() {
				return specErr(field+".ipv4", "is not a valid IPv4 address")
			}
		}
		if n.IPv6 != "" {
			if a, err := netip.ParseAddr(n.IPv6); err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
				return specErr(field+".ipv6", "is not a valid IPv6 address")
			}
		}
		if n.Name == "bridge" && (len(n.Aliases) > 0 || n.IPv4 != "" || n.IPv6 != "") {
			return specErr(field, "aliases and fixed addresses need a user-defined network, not the default bridge")
		}
	}
	return nil
}

func validateLabels(labels map[string]string) error {
	if len(labels) > maxLabels {
		return specErr("labels", "has too many entries (at most %d)", maxLabels)
	}
	for k, v := range labels {
		if k == "" || len(k) > 256 || hasNUL(k) || strings.ContainsAny(k, "\r\n") {
			return specErr("labels", "the key %q is invalid", truncate(k, 40))
		}
		if len(v) > maxLabelValueBytes || hasNUL(v) {
			return specErr("labels."+k, "is too long or contains a NUL byte")
		}
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func validateHealthcheck(h *HealthcheckSpec) error {
	if h == nil {
		return nil
	}
	if len(h.Test) > 0 {
		switch h.Test[0] {
		case "NONE":
			if len(h.Test) != 1 {
				return specErr("healthcheck.test", "NONE takes no arguments")
			}
		case "CMD":
			if len(h.Test) < 2 || h.Test[1] == "" {
				return specErr("healthcheck.test", "CMD needs a command")
			}
		case "CMD-SHELL":
			if len(h.Test) != 2 || h.Test[1] == "" {
				return specErr("healthcheck.test", "CMD-SHELL takes exactly one command string")
			}
		default:
			return specErr("healthcheck.test", "must start with NONE, CMD or CMD-SHELL")
		}
		if err := validateArgs("healthcheck.test", h.Test); err != nil {
			return err
		}
	}
	for field, v := range map[string]string{"interval": h.Interval, "timeout": h.Timeout, "start_period": h.StartPeriod, "start_interval": h.StartInterval} {
		d, err := parseDurationLoose(v)
		if err != nil || (d != 0 && d < 1e6) || d > 24*3600*1e9 {
			return specErr("healthcheck."+field, "must be a duration between 1ms and 24h, such as 30s")
		}
	}
	if h.Retries < 0 || h.Retries > 1000 {
		return specErr("healthcheck.retries", "must be between 0 and 1000")
	}
	return nil
}

func validateIdentity(s ContainerSpec) error {
	if s.User != "" && (len(s.User) > 128 || !userRE.MatchString(s.User)) {
		return specErr("user", "must be a user or uid, optionally followed by :group")
	}
	if s.WorkingDir != "" && !validPath(s.WorkingDir) {
		return specErr("working_dir", "must be an absolute path")
	}
	if s.Hostname != "" && !hostnameRE.MatchString(s.Hostname) {
		return specErr("hostname", "is not a valid host name")
	}
	if s.Domainname != "" && !hostnameRE.MatchString(s.Domainname) {
		return specErr("domainname", "is not a valid domain name")
	}
	if len(s.DNS) > 16 {
		return specErr("dns", "has too many entries (at most 16)")
	}
	for i, d := range s.DNS {
		if a, err := netip.ParseAddr(d); err != nil || a.Zone() != "" {
			return specErr(fmt.Sprintf("dns[%d]", i), "is not a valid IP address")
		}
	}
	if len(s.ExtraHosts) > maxListEntries {
		return specErr("extra_hosts", "has too many entries")
	}
	for i, h := range s.ExtraHosts {
		host, ip, ok := strings.Cut(h, ":")
		ip = strings.Trim(ip, "[]")
		if _, err := netip.ParseAddr(ip); !ok || !hostnameRE.MatchString(host) || (err != nil && ip != "host-gateway") {
			return specErr(fmt.Sprintf("extra_hosts[%d]", i), "must look like name:ip")
		}
	}
	if s.StopSignal != "" && !stopSignalRE.MatchString(s.StopSignal) {
		return specErr("stop_signal", "must be a signal name such as SIGTERM")
	}
	if s.StopTimeout != nil && (*s.StopTimeout < 0 || *s.StopTimeout > 3600) {
		return specErr("stop_timeout", "must be between 0 and 3600 seconds")
	}
	if s.PidMode != "" && s.PidMode != "host" && !(isSharedNamespace(s.PidMode) && containerNameRE.MatchString(strings.TrimPrefix(s.PidMode, "container:"))) {
		return specErr("pid_mode", "must be empty, host or container:<name>")
	}
	if !containsString(ipcModes, s.IpcMode) && !(isSharedNamespace(s.IpcMode) && containerNameRE.MatchString(strings.TrimPrefix(s.IpcMode, "container:"))) {
		return specErr("ipc_mode", "must be empty, none, private, shareable, host or container:<name>")
	}
	return nil
}

func validateLimits(s ContainerSpec) error {
	if !containsString(restartPolicies, s.RestartPolicy) {
		return specErr("restart_policy", "must be one of %s", strings.Join(restartPolicies, ", "))
	}
	if s.RestartMaxRetries < 0 || s.RestartMaxRetries > 1_000_000 {
		return specErr("restart_max_retries", "must be between 0 and 1000000")
	}
	const minMemory = 6 << 20
	if s.Memory != 0 && (s.Memory < minMemory || s.Memory > 1<<50) {
		return specErr("memory", "must be 0 (unlimited) or between 6 MiB and 1 PiB")
	}
	if s.MemorySwap < -1 || s.MemorySwap > 1<<50 {
		return specErr("memory_swap", "must be -1 (unlimited), 0 (default) or a size in bytes")
	}
	if s.MemorySwap > 0 && s.Memory == 0 {
		return specErr("memory_swap", "needs a memory limit")
	}
	if s.MemorySwap > 0 && s.MemorySwap < s.Memory {
		return specErr("memory_swap", "must not be smaller than the memory limit")
	}
	if s.CPUShares < 0 || s.CPUShares > 262144 || s.CPUShares == 1 {
		return specErr("cpu_shares", "must be 0 or between 2 and 262144")
	}
	if s.NanoCPUs < 0 || s.NanoCPUs > 1024*1_000_000_000 {
		return specErr("nano_cpus", "must be between 0 and 1024 CPUs")
	}
	return nil
}

func validateLogging(s ContainerSpec) error {
	if s.LogDriver != "" && !logDriverRE.MatchString(s.LogDriver) {
		return specErr("log_driver", "is not a valid logging driver name")
	}
	if len(s.LogOptions) > 32 {
		return specErr("log_options", "has too many entries (at most 32)")
	}
	for k, v := range s.LogOptions {
		if k == "" || len(k) > 128 || len(v) > 2048 || hasNUL(k) || hasNUL(v) {
			return specErr("log_options", "the option %q is invalid", truncate(k, 40))
		}
		switch k {
		case "max-size":
			if !logMaxSizeRE.MatchString(v) {
				return specErr("log_options.max-size", "must look like 10m")
			}
		case "max-file":
			if !numberRE.MatchString(v) || v == "0" {
				return specErr("log_options.max-file", "must be a positive number")
			}
		}
	}
	if len(s.Sysctls) > 32 {
		return specErr("sysctls", "has too many entries (at most 32)")
	}
	for k, v := range s.Sysctls {
		if !sysctlKeyRE.MatchString(k) || len(v) > 256 || hasNUL(v) {
			return specErr("sysctls", "the entry %q is invalid", truncate(k, 40))
		}
	}
	return nil
}

func validateSecurity(s ContainerSpec) error {
	for _, list := range []struct {
		field string
		caps  []string
	}{{"cap_add", s.CapAdd}, {"cap_drop", s.CapDrop}} {
		if len(list.caps) > maxListEntries {
			return specErr(list.field, "has too many entries")
		}
		for _, c := range list.caps {
			if c != "ALL" && !capNameRE.MatchString(c) {
				return specErr(list.field, "%q is not a capability name", truncate(c, 40))
			}
		}
	}
	if len(s.SecurityOpt) > maxListEntries {
		return specErr("security_opt", "has too many entries")
	}
	for i, o := range s.SecurityOpt {
		if len(o) > maxSecurityOptSize || hasNUL(o) {
			return specErr(fmt.Sprintf("security_opt[%d]", i), "is too long or contains a NUL byte")
		}
	}
	if len(s.Devices) > maxListEntries {
		return specErr("devices", "has too many entries")
	}
	for i, d := range s.Devices {
		field := fmt.Sprintf("devices[%d]", i)
		if !validPath(d.HostPath) || !validPath(d.ContainerPath) {
			return specErr(field, "needs absolute host and container paths without ':'")
		}
		if !permissionsRE.MatchString(d.Permissions) {
			return specErr(field+".permissions", "must be a combination of r, w and m")
		}
	}
	if len(s.Ulimits) > len(ulimitNames) {
		return specErr("ulimits", "has too many entries")
	}
	seen := map[string]bool{}
	for i, u := range s.Ulimits {
		field := fmt.Sprintf("ulimits[%d]", i)
		if !containsString(ulimitNames, u.Name) {
			return specErr(field+".name", "must be one of %s", strings.Join(ulimitNames, ", "))
		}
		if seen[u.Name] {
			return specErr(field+".name", "%s is set twice", u.Name)
		}
		seen[u.Name] = true
		if u.Soft < -1 || u.Hard < -1 || (u.Hard != -1 && u.Soft > u.Hard) || (u.Soft == -1 && u.Hard != -1) {
			return specErr(field, "the soft limit must not exceed the hard limit")
		}
	}
	return nil
}

// prepareClientSpec normalizes and validates a spec received from a client.
func prepareClientSpec(spec ContainerSpec) (ContainerSpec, error) {
	spec = normalizeSpec(spec)
	return spec, validateSpec(spec)
}
