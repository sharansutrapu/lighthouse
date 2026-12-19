package main

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
)

// Change is one difference between two specs, as shown in the editor's
// Changes panel and summarised in the audit log. Values are display strings;
// the values of secret variables are never included.
type Change struct {
	Path    string `json:"path"`
	Section string `json:"section"`
	Kind    string `json:"kind"` // added, removed or changed ("" means unset)
	Old     string `json:"old"`
	New     string `json:"new"`
	Risk    string `json:"risk"`
	InPlace bool   `json:"in_place,omitempty"` // can be applied without recreating the container
}

const (
	changeAdded   = "added"
	changeRemoved = "removed"
	changeChanged = "changed"

	riskLow    = "low"
	riskMedium = "medium"
	riskHigh   = "high"

	secretDisplay = "••••••••" // #nosec G101 -- display placeholder, not a credential
)

// Sections group changes the way the editor groups its form.
const (
	secBasics    = "basics"
	secEnv       = "env"
	secPorts     = "ports"
	secMounts    = "mounts"
	secNetworks  = "networks"
	secLabels    = "labels"
	secHealth    = "health"
	secResources = "resources"
	secLogging   = "logging"
	secSecurity  = "security"
)

var sectionOrder = map[string]int{
	secBasics: 0, secEnv: 1, secPorts: 2, secMounts: 3, secNetworks: 4,
	secLabels: 5, secHealth: 6, secResources: 7, secLogging: 8, secSecurity: 9,
}

// inPlacePaths are the settings `docker update` can change on a live container.
var inPlacePaths = map[string]bool{
	"memory": true, "memory_swap": true, "cpu_shares": true, "nano_cpus": true,
	"pids_limit": true, "restart_policy": true, "restart_max_retries": true,
}

type diffBuilder struct{ changes []Change }

func (d *diffBuilder) put(section, p, oldV, newV, risk string) {
	if oldV == newV {
		return
	}
	kind := changeChanged
	switch {
	case oldV == "":
		kind = changeAdded
	case newV == "":
		kind = changeRemoved
	}
	d.changes = append(d.changes, Change{Path: p, Section: section, Kind: kind, Old: oldV, New: newV, Risk: risk, InPlace: inPlacePaths[p]})
}

func boolText(b bool) string {
	if b {
		return "true"
	}
	return ""
}

func shellQuoteArg(a string) string {
	if a == "" {
		return "''"
	}
	if strings.ContainsAny(a, " \t\r\n\"'\\$`;&|<>(){}*?#~!") {
		return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return a
}

// shellJoin renders an argument vector the way it would be typed.
func shellJoin(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = shellQuoteArg(a)
	}
	return strings.Join(parts, " ")
}

func editorBytes(n int64) string {
	switch {
	case n <= 0:
		return ""
	case n%(1<<30) == 0:
		return fmt.Sprintf("%d GiB", n>>30)
	case n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	case n%(1<<10) == 0:
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}

func editorCPUs(nano int64) string {
	if nano <= 0 {
		return ""
	}
	return strconv.FormatFloat(float64(nano)/1e9, 'f', -1, 64)
}

func intText(n int64) string {
	if n == 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

func displayPort(p PortMapping) string {
	host := "random"
	if p.HostPort > 0 {
		host = strconv.Itoa(p.HostPort)
	}
	if p.HostIP != "" {
		return p.HostIP + ":" + host
	}
	return host
}

func displayMount(m MountSpec) string {
	switch m.Type {
	case "tmpfs":
		return strings.TrimSpace("tmpfs " + m.Options)
	case "bind":
		return "bind " + displayMountFlags(m.Source, m)
	}
	src := m.Source
	if src == "" {
		src = "(anonymous)"
	}
	return "volume " + displayMountFlags(src, m)
}

func displayMountFlags(src string, m MountSpec) string {
	flags := []string{}
	if m.ReadOnly {
		flags = append(flags, "ro")
	}
	if m.Propagation != "" {
		flags = append(flags, m.Propagation)
	}
	if m.SELinux != "" {
		flags = append(flags, m.SELinux)
	}
	if m.NoCopy {
		flags = append(flags, "nocopy")
	}
	if len(flags) == 0 {
		return src
	}
	return src + " (" + strings.Join(flags, ",") + ")"
}

func displayNetwork(a NetworkAttachment) string {
	parts := []string{}
	if len(a.Aliases) > 0 {
		parts = append(parts, "aliases "+strings.Join(a.Aliases, ","))
	}
	if a.IPv4 != "" {
		parts = append(parts, "ip "+a.IPv4)
	}
	if a.IPv6 != "" {
		parts = append(parts, "ip6 "+a.IPv6)
	}
	if len(parts) == 0 {
		return "attached"
	}
	return strings.Join(parts, "; ")
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func setDiff(d *diffBuilder, section, prefix string, oldList, newList []string, risk func(string) string, display func(string) string) {
	oldSet, newSet := map[string]bool{}, map[string]bool{}
	for _, v := range oldList {
		oldSet[v] = true
	}
	for _, v := range newList {
		newSet[v] = true
	}
	for _, v := range sortedKeys(oldSet) {
		if !newSet[v] {
			d.put(section, prefix+"."+displayKey(v), display(v), "", riskLow)
		}
	}
	for _, v := range sortedKeys(newSet) {
		if !oldSet[v] {
			d.put(section, prefix+"."+displayKey(v), "", display(v), risk(v))
		}
	}
}

func displayKey(v string) string { return truncate(v, 60) }

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func mapDiff(d *diffBuilder, section, prefix string, oldMap, newMap map[string]string, risk string) {
	keys := map[string]bool{}
	for k := range oldMap {
		keys[k] = true
	}
	for k := range newMap {
		keys[k] = true
	}
	for _, k := range sortedKeys(keys) {
		ov, oldOK := oldMap[k]
		nv, newOK := newMap[k]
		switch {
		case !oldOK:
			d.changes = append(d.changes, Change{Path: prefix + "." + k, Section: section, Kind: changeAdded, New: truncate(nv, 200), Risk: risk})
		case !newOK:
			d.changes = append(d.changes, Change{Path: prefix + "." + k, Section: section, Kind: changeRemoved, Old: truncate(ov, 200), Risk: riskLow})
		case ov != nv:
			d.changes = append(d.changes, Change{Path: prefix + "." + k, Section: section, Kind: changeChanged, Old: truncate(ov, 200), New: truncate(nv, 200), Risk: risk})
		}
	}
}

func diffEnv(d *diffBuilder, a, b []EnvVar) {
	oldEnv, newEnv := map[string]string{}, map[string]string{}
	secret := map[string]bool{}
	for _, e := range a {
		oldEnv[e.Key] = e.Value
		secret[e.Key] = secret[e.Key] || e.SecretMasked || isSecretEnvKey(e.Key)
	}
	for _, e := range b {
		newEnv[e.Key] = e.Value
		secret[e.Key] = secret[e.Key] || e.SecretMasked || isSecretEnvKey(e.Key)
	}
	keys := map[string]bool{}
	for k := range oldEnv {
		keys[k] = true
	}
	for k := range newEnv {
		keys[k] = true
	}
	show := func(k, v string) string {
		if secret[k] && v != "" {
			return secretDisplay
		}
		return truncate(v, 200)
	}
	for _, k := range sortedKeys(keys) {
		ov, oldOK := oldEnv[k]
		nv, newOK := newEnv[k]
		p := "env." + k
		switch {
		case !oldOK:
			d.changes = append(d.changes, Change{Path: p, Section: secEnv, Kind: changeAdded, New: show(k, nv), Risk: riskMedium})
		case !newOK:
			d.changes = append(d.changes, Change{Path: p, Section: secEnv, Kind: changeRemoved, Old: show(k, ov), Risk: riskLow})
		case nv == envKeepSentinel || ov == nv:
		default:
			d.changes = append(d.changes, Change{Path: p, Section: secEnv, Kind: changeChanged, Old: show(k, ov), New: show(k, nv), Risk: riskMedium})
		}
	}
}

func groupPorts(ports []PortMapping) map[string][]string {
	out := map[string][]string{}
	for _, p := range ports {
		key := fmt.Sprintf("%d/%s", p.ContainerPort, p.Protocol)
		out[key] = append(out[key], displayPort(p))
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

func diffPorts(d *diffBuilder, a, b ContainerSpec) {
	oldPorts, newPorts := groupPorts(a.Ports), groupPorts(b.Ports)
	keys := map[string]bool{}
	for k := range oldPorts {
		keys[k] = true
	}
	for k := range newPorts {
		keys[k] = true
	}
	for _, k := range sortedKeys(keys) {
		if !equalStrings(oldPorts[k], newPorts[k]) {
			d.put(secPorts, "ports."+k, strings.Join(oldPorts[k], ", "), strings.Join(newPorts[k], ", "), riskMedium)
		}
	}
	setDiff(d, secPorts, "expose", a.Expose, b.Expose, func(string) string { return riskLow }, func(v string) string { return v })
	d.put(secPorts, "publish_all_ports", boolText(a.PublishAllPorts), boolText(b.PublishAllPorts), riskMedium)
}

func diffMounts(d *diffBuilder, a, b []MountSpec) {
	oldM, newM := map[string]MountSpec{}, map[string]MountSpec{}
	keys := map[string]bool{}
	for _, m := range a {
		oldM[m.Target] = m
		keys[m.Target] = true
	}
	for _, m := range b {
		newM[m.Target] = m
		keys[m.Target] = true
	}
	for _, k := range sortedKeys(keys) {
		om, oldOK := oldM[k]
		nm, newOK := newM[k]
		p := "mounts." + k
		switch {
		case !oldOK:
			d.put(secMounts, p, "", displayMount(nm), riskMedium)
		case !newOK:
			d.put(secMounts, p, displayMount(om), "", riskLow)
		case om != nm:
			d.put(secMounts, p, displayMount(om), displayMount(nm), riskMedium)
		}
	}
}

func diffNetworks(d *diffBuilder, a, b ContainerSpec) {
	d.put(secNetworks, "network_mode", a.NetworkMode, b.NetworkMode, riskMedium)
	oldN, newN := map[string]NetworkAttachment{}, map[string]NetworkAttachment{}
	keys := map[string]bool{}
	for _, n := range a.Networks {
		oldN[n.Name] = n
		keys[n.Name] = true
	}
	for _, n := range b.Networks {
		newN[n.Name] = n
		keys[n.Name] = true
	}
	for _, k := range sortedKeys(keys) {
		on, oldOK := oldN[k]
		nn, newOK := newN[k]
		p := "networks." + k
		switch {
		case !oldOK:
			d.put(secNetworks, p, "", displayNetwork(nn), riskMedium)
		case !newOK:
			d.put(secNetworks, p, displayNetwork(on), "", riskLow)
		case displayNetwork(on) != displayNetwork(nn):
			d.put(secNetworks, p, displayNetwork(on), displayNetwork(nn), riskMedium)
		}
	}
}

func diffHealthcheck(d *diffBuilder, a, b *HealthcheckSpec) {
	switch {
	case a == nil && b == nil:
		return
	case b == nil:
		d.put(secHealth, "healthcheck", "set", "", riskLow)
		return
	case a == nil:
		a = &HealthcheckSpec{}
	}
	test := func(h *HealthcheckSpec) string { return shellJoin(h.Test) }
	d.put(secHealth, "healthcheck.test", test(a), test(b), riskLow)
	d.put(secHealth, "healthcheck.interval", a.Interval, b.Interval, riskLow)
	d.put(secHealth, "healthcheck.timeout", a.Timeout, b.Timeout, riskLow)
	d.put(secHealth, "healthcheck.start_period", a.StartPeriod, b.StartPeriod, riskLow)
	d.put(secHealth, "healthcheck.start_interval", a.StartInterval, b.StartInterval, riskLow)
	d.put(secHealth, "healthcheck.retries", intText(int64(a.Retries)), intText(int64(b.Retries)), riskLow)
}

func intPtrText(p *int) string {
	if p == nil {
		return ""
	}
	return strconv.Itoa(*p)
}

func boolPtrText(p *bool) string {
	if p == nil {
		return ""
	}
	return strconv.FormatBool(*p)
}

// diffSpecs lists what differs between two specs, grouped by form section and
// graded by risk. Settings that introduce something dangerous are graded high.
func diffSpecs(a, b ContainerSpec) []Change {
	a, b = normalizeSpec(a), normalizeSpec(b)
	d := &diffBuilder{}

	d.put(secBasics, "image", a.Image, b.Image, riskMedium)
	d.put(secBasics, "name", a.Name, b.Name, riskMedium)
	if !equalStrings(a.Command, b.Command) {
		d.put(secBasics, "command", shellJoin(a.Command), shellJoin(b.Command), riskMedium)
	}
	if !equalStrings(a.Entrypoint, b.Entrypoint) {
		d.put(secBasics, "entrypoint", shellJoin(a.Entrypoint), shellJoin(b.Entrypoint), riskMedium)
	}
	d.put(secBasics, "user", a.User, b.User, riskMedium)
	d.put(secBasics, "working_dir", a.WorkingDir, b.WorkingDir, riskLow)
	d.put(secBasics, "hostname", a.Hostname, b.Hostname, riskLow)
	d.put(secBasics, "domainname", a.Domainname, b.Domainname, riskLow)
	d.put(secBasics, "tty", boolText(a.Tty), boolText(b.Tty), riskLow)
	d.put(secBasics, "stdin_open", boolText(a.StdinOpen), boolText(b.StdinOpen), riskLow)
	d.put(secBasics, "init", boolPtrText(a.Init), boolPtrText(b.Init), riskLow)
	d.put(secBasics, "stop_signal", a.StopSignal, b.StopSignal, riskLow)
	d.put(secBasics, "stop_timeout", intPtrText(a.StopTimeout), intPtrText(b.StopTimeout), riskLow)

	diffEnv(d, a.Env, b.Env)
	diffPorts(d, a, b)
	diffMounts(d, a.Mounts, b.Mounts)
	diffNetworks(d, a, b)
	mapDiff(d, secLabels, "labels", a.Labels, b.Labels, riskLow)
	diffHealthcheck(d, a.Healthcheck, b.Healthcheck)

	d.put(secResources, "restart_policy", a.RestartPolicy, b.RestartPolicy, riskLow)
	d.put(secResources, "restart_max_retries", intText(int64(a.RestartMaxRetries)), intText(int64(b.RestartMaxRetries)), riskLow)
	d.put(secResources, "memory", editorBytes(a.Memory), editorBytes(b.Memory), riskLow)
	d.put(secResources, "memory_swap", swapText(a.MemorySwap), swapText(b.MemorySwap), riskLow)
	d.put(secResources, "cpu_shares", intText(a.CPUShares), intText(b.CPUShares), riskLow)
	d.put(secResources, "nano_cpus", editorCPUs(a.NanoCPUs), editorCPUs(b.NanoCPUs), riskLow)
	d.put(secResources, "pids_limit", intText(a.PidsLimit), intText(b.PidsLimit), riskLow)

	d.put(secLogging, "log_driver", a.LogDriver, b.LogDriver, riskLow)
	mapDiff(d, secLogging, "log_options", a.LogOptions, b.LogOptions, riskLow)

	if !equalStrings(a.DNS, b.DNS) {
		d.put(secNetworks, "dns", strings.Join(a.DNS, ", "), strings.Join(b.DNS, ", "), riskLow)
	}
	setDiff(d, secNetworks, "extra_hosts", a.ExtraHosts, b.ExtraHosts, func(string) string { return riskLow }, func(v string) string { return v })

	d.put(secSecurity, "privileged", boolText(a.Privileged), boolText(b.Privileged), riskMedium)
	d.put(secSecurity, "read_only_rootfs", boolText(a.ReadOnlyRootfs), boolText(b.ReadOnlyRootfs), riskMedium)
	setDiff(d, secSecurity, "cap_add", a.CapAdd, b.CapAdd, func(string) string { return riskMedium }, func(v string) string { return v })
	setDiff(d, secSecurity, "cap_drop", a.CapDrop, b.CapDrop, func(string) string { return riskMedium }, func(v string) string { return v })
	setDiff(d, secSecurity, "security_opt", a.SecurityOpt, b.SecurityOpt, func(string) string { return riskMedium }, func(v string) string { return truncate(v, 120) })
	diffDevices(d, a.Devices, b.Devices)
	diffUlimits(d, a.Ulimits, b.Ulimits)
	mapDiff(d, secSecurity, "sysctls", a.Sysctls, b.Sysctls, riskMedium)
	d.put(secSecurity, "pid_mode", a.PidMode, b.PidMode, riskMedium)
	d.put(secSecurity, "ipc_mode", a.IpcMode, b.IpcMode, riskMedium)

	high := map[string]bool{}
	for _, danger := range introducedDangers(a, b) {
		high[danger.Path] = true
	}
	for i := range d.changes {
		if high[d.changes[i].Path] {
			d.changes[i].Risk = riskHigh
		}
	}
	sort.SliceStable(d.changes, func(i, j int) bool {
		si, sj := sectionOrder[d.changes[i].Section], sectionOrder[d.changes[j].Section]
		if si != sj {
			return si < sj
		}
		return d.changes[i].Path < d.changes[j].Path
	})
	if d.changes == nil {
		return []Change{}
	}
	return d.changes
}

func swapText(n int64) string {
	if n == -1 {
		return "unlimited"
	}
	return editorBytes(n)
}

func diffDevices(d *diffBuilder, a, b []DeviceSpec) {
	show := func(dev DeviceSpec) string {
		return fmt.Sprintf("%s (%s)", dev.HostPath, dev.Permissions)
	}
	oldD, newD := map[string]DeviceSpec{}, map[string]DeviceSpec{}
	keys := map[string]bool{}
	for _, dev := range a {
		oldD[dev.ContainerPath] = dev
		keys[dev.ContainerPath] = true
	}
	for _, dev := range b {
		newD[dev.ContainerPath] = dev
		keys[dev.ContainerPath] = true
	}
	for _, k := range sortedKeys(keys) {
		od, oldOK := oldD[k]
		nd, newOK := newD[k]
		p := "devices." + k
		switch {
		case !oldOK:
			d.put(secSecurity, p, "", show(nd), riskMedium)
		case !newOK:
			d.put(secSecurity, p, show(od), "", riskLow)
		case od != nd:
			d.put(secSecurity, p, show(od), show(nd), riskMedium)
		}
	}
}

func diffUlimits(d *diffBuilder, a, b []UlimitSpec) {
	show := func(u UlimitSpec) string { return fmt.Sprintf("%d:%d", u.Soft, u.Hard) }
	oldU, newU := map[string]UlimitSpec{}, map[string]UlimitSpec{}
	keys := map[string]bool{}
	for _, u := range a {
		oldU[u.Name] = u
		keys[u.Name] = true
	}
	for _, u := range b {
		newU[u.Name] = u
		keys[u.Name] = true
	}
	for _, k := range sortedKeys(keys) {
		ou, oldOK := oldU[k]
		nu, newOK := newU[k]
		p := "ulimits." + k
		switch {
		case !oldOK:
			d.put(secSecurity, p, "", show(nu), riskLow)
		case !newOK:
			d.put(secSecurity, p, show(ou), "", riskLow)
		case ou != nu:
			d.put(secSecurity, p, show(ou), show(nu), riskLow)
		}
	}
}

// changePaths lists the paths of changes (never their values), for audit
// messages and history.
func changePaths(changes []Change) []string {
	paths := make([]string, len(changes))
	for i, c := range changes {
		paths[i] = c.Path
	}
	return paths
}

// summarizeChanges renders at most limit change paths for a log line.
func summarizeChanges(changes []Change, limit int) string {
	paths := changePaths(changes)
	if len(paths) == 0 {
		return "no changes"
	}
	if len(paths) > limit {
		return strings.Join(paths[:limit], ", ") + fmt.Sprintf(" and %d more", len(paths)-limit)
	}
	return strings.Join(paths, ", ")
}

// inPlaceUpdatable reports whether every change can be applied with
// `docker update`. Removing a limit cannot: the update API treats zero as
// "leave as is", so the container has to be recreated.
func inPlaceUpdatable(changes []Change, a, b ContainerSpec) bool {
	if len(changes) == 0 {
		return false
	}
	for _, c := range changes {
		if !c.InPlace {
			return false
		}
	}
	return !(b.Memory == 0 && a.Memory != 0) &&
		!(b.MemorySwap == 0 && a.MemorySwap != 0) &&
		!(b.CPUShares == 0 && a.CPUShares != 0) &&
		!(b.NanoCPUs == 0 && a.NanoCPUs != 0)
}

// ─── dangerous settings ──────────────────────────────────────────────────────

// dangerousSetting is a setting that widens what a container can do to the
// host. Only administrators may introduce or change one.
type dangerousSetting struct {
	Key    string // identity: an unchanged setting is not "introduced"
	Path   string // path of the Change that carries it
	Reason string
}

// dockerDefaultCaps are the capabilities Docker grants without being asked.
var dockerDefaultCaps = map[string]bool{
	"CHOWN": true, "DAC_OVERRIDE": true, "FSETID": true, "FOWNER": true, "MKNOD": true,
	"NET_RAW": true, "SETGID": true, "SETUID": true, "SETFCAP": true, "SETPCAP": true,
	"NET_BIND_SERVICE": true, "SYS_CHROOT": true, "KILL": true, "AUDIT_WRITE": true,
}

// sensitiveHostDirs are host directories whose contents (or any path below
// them) give control of the host: system configuration and credentials, kernel
// interfaces, device nodes and the Docker data directory.
var sensitiveHostDirs = []string{
	"/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/var/lib/docker",
}

// sensitiveBindReason explains why mounting the host path is dangerous, or
// returns "". The Docker socket gives control of the host, and so does any
// directory that contains it.
func sensitiveBindReason(source string) string {
	p := path.Clean(source)
	switch {
	case p == "/":
		return "it exposes the whole host filesystem"
	case strings.HasSuffix(p, "/docker.sock"), p == "/var/run", p == "/run", p == "/var":
		return "it exposes the Docker socket, which gives full control of the host"
	}
	for _, dir := range sensitiveHostDirs {
		if p == dir || strings.HasPrefix(p, dir+"/") {
			return "it exposes " + dir + ", which can be used to take control of the host"
		}
	}
	return ""
}

func dangerousSettings(s ContainerSpec) []dangerousSetting {
	var out []dangerousSetting
	if s.Privileged {
		out = append(out, dangerousSetting{"privileged", "privileged", "privileged mode gives the container almost unrestricted access to the host"})
	}
	for _, c := range s.CapAdd {
		if !dockerDefaultCaps[c] {
			out = append(out, dangerousSetting{"cap_add:" + c, "cap_add." + c, fmt.Sprintf("the capability %s goes beyond Docker's default set", c)})
		}
	}
	for field, mode := range map[string]string{"network_mode": s.NetworkMode, "pid_mode": s.PidMode, "ipc_mode": s.IpcMode} {
		switch {
		case mode == "host":
			out = append(out, dangerousSetting{field + ":host", field, fmt.Sprintf("%s=host shares the host's namespace with the container", field)})
		case isSharedNamespace(mode):
			out = append(out, dangerousSetting{field + ":" + mode, field, fmt.Sprintf("%s=%s shares another container's namespace, which the account may not be allowed to reach", field, truncate(mode, 80))})
		}
	}
	for _, m := range s.Mounts {
		if m.Type != "bind" {
			continue
		}
		if why := sensitiveBindReason(m.Source); why != "" {
			out = append(out, dangerousSetting{"mount:" + m.Source + ":" + m.Target, "mounts." + m.Target, fmt.Sprintf("mounting %s is dangerous: %s", m.Source, why)})
		}
	}
	for _, d := range s.Devices {
		out = append(out, dangerousSetting{"device:" + d.HostPath + ":" + d.ContainerPath + ":" + d.Permissions, "devices." + d.ContainerPath, fmt.Sprintf("the host device %s becomes accessible to the container", d.HostPath)})
	}
	for _, o := range s.SecurityOpt {
		lower := strings.ToLower(o)
		if strings.Contains(lower, "unconfined") || lower == "label=disable" || lower == "label:disable" {
			out = append(out, dangerousSetting{"security_opt:" + o, "security_opt." + displayKey(o), fmt.Sprintf("the security option %s turns off a protection", truncate(o, 60))})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// introducedDangers returns the dangerous settings that b has and a does not.
func introducedDangers(a, b ContainerSpec) []dangerousSetting {
	have := map[string]bool{}
	for _, d := range dangerousSettings(a) {
		have[d.Key] = true
	}
	var out []dangerousSetting
	for _, d := range dangerousSettings(b) {
		if !have[d.Key] {
			out = append(out, d)
		}
	}
	return out
}
