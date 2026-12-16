package main

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// composeServiceYAML renders a container as a Docker Compose service. Values of
// secret-looking variables are replaced by ${NAME} placeholders so exporting a
// container never copies a credential into a file that gets committed or
// shared. Volumes and networks are referenced as external: they already exist.
func composeServiceYAML(spec ContainerSpec) (string, []string) {
	spec = normalizeSpec(spec)
	var warnings []string
	y := &yamlWriter{}
	service := composeServiceName(spec.Name)

	y.comment(fmt.Sprintf("Exported from container %q by LightHouse.", spec.Name))
	y.line(0, "services:")
	y.line(1, yamlScalar(service)+":")
	const ind = 2

	y.kv(ind, "image", yamlScalar(spec.Image))
	if spec.Name != "" {
		y.kv(ind, "container_name", yamlScalar(spec.Name))
	}
	y.strList(ind, "command", escapeCompose(spec.Command))
	y.strList(ind, "entrypoint", escapeCompose(spec.Entrypoint))

	secrets := 0
	if len(spec.Env) > 0 {
		y.line(ind, "environment:")
		for _, e := range spec.Env {
			if e.SecretMasked || e.Value == envKeepSentinel || isSecretEnvKey(e.Key) {
				secrets++
				y.kv(ind+1, yamlScalar(e.Key), yamlScalar("${"+envPlaceholderName(e.Key)+"}"))
				continue
			}
			y.kv(ind+1, yamlScalar(e.Key), yamlScalar(strings.ReplaceAll(e.Value, "$", "$$")))
		}
	}
	if secrets > 0 {
		warnings = append(warnings, fmt.Sprintf("%d secret value(s) were replaced by ${NAME} placeholders. Define them in a .env file next to the compose file.", secrets))
	}

	var ports, tmpfs, volumes []string
	namedVolumes := map[string]bool{}
	for _, p := range spec.Ports {
		entry := strconv.Itoa(p.ContainerPort)
		if p.HostPort > 0 {
			entry = strconv.Itoa(p.HostPort) + ":" + entry
		}
		if p.HostIP != "" {
			if p.HostPort == 0 {
				entry = ":" + entry
			}
			host := p.HostIP
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			entry = host + ":" + entry
		}
		if p.Protocol != "" && p.Protocol != "tcp" {
			entry += "/" + p.Protocol
		}
		ports = append(ports, entry)
	}
	for _, m := range spec.Mounts {
		switch {
		case m.Type == "tmpfs":
			entry := m.Target
			if m.Options != "" {
				entry += ":" + m.Options
			}
			tmpfs = append(tmpfs, entry)
		case m.Source == "":
			volumes = append(volumes, m.Target)
		default:
			volumes = append(volumes, bindString(m))
			if m.Type == "volume" {
				namedVolumes[m.Source] = true
			}
		}
	}
	y.strList(ind, "ports", ports)
	y.strList(ind, "expose", spec.Expose)
	y.strList(ind, "volumes", volumes)
	y.strList(ind, "tmpfs", tmpfs)

	customNetworks := []NetworkAttachment{}
	for _, n := range spec.Networks {
		if n.Name != "bridge" {
			customNetworks = append(customNetworks, n)
		}
	}
	if len(customNetworks) > 0 && ownsNetworkNamespace(spec.NetworkMode) {
		y.line(ind, "networks:")
		for _, n := range customNetworks {
			if len(n.Aliases) == 0 && n.IPv4 == "" && n.IPv6 == "" {
				y.line(ind+1, yamlScalar(n.Name)+": {}")
				continue
			}
			y.line(ind+1, yamlScalar(n.Name)+":")
			y.strList(ind+2, "aliases", n.Aliases)
			if n.IPv4 != "" {
				y.kv(ind+2, "ipv4_address", yamlScalar(n.IPv4))
			}
			if n.IPv6 != "" {
				y.kv(ind+2, "ipv6_address", yamlScalar(n.IPv6))
			}
		}
	} else if !ownsNetworkNamespace(spec.NetworkMode) {
		y.kv(ind, "network_mode", yamlScalar(spec.NetworkMode))
	}

	if labels := composeLabels(spec.Labels); len(labels) > 0 {
		y.line(ind, "labels:")
		for _, k := range sortedMapKeys(labels) {
			y.kv(ind+1, yamlScalar(k), yamlScalar(strings.ReplaceAll(labels[k], "$", "$$")))
		}
	}
	if len(composeLabelsOmitted(spec.Labels)) > 0 {
		warnings = append(warnings, "Labels that belong to Docker Compose itself (com.docker.compose.*) were left out.")
	}

	if h := spec.Healthcheck; h != nil {
		y.line(ind, "healthcheck:")
		if len(h.Test) == 1 && h.Test[0] == "NONE" {
			y.kv(ind+1, "disable", "true")
		} else {
			y.strList(ind+1, "test", escapeCompose(h.Test))
			for _, f := range [][2]string{{"interval", h.Interval}, {"timeout", h.Timeout}, {"start_period", h.StartPeriod}, {"start_interval", h.StartInterval}} {
				if f[1] != "" {
					y.kv(ind+1, f[0], yamlScalar(f[1]))
				}
			}
			if h.Retries > 0 {
				y.kv(ind+1, "retries", strconv.Itoa(h.Retries))
			}
		}
	}

	restart := spec.RestartPolicy
	if restart == "on-failure" && spec.RestartMaxRetries > 0 {
		restart += ":" + strconv.Itoa(spec.RestartMaxRetries)
	}
	y.kv(ind, "restart", yamlScalar(restart))
	if spec.Memory > 0 {
		y.kv(ind, "mem_limit", yamlScalar(composeBytes(spec.Memory)))
	}
	if spec.MemorySwap != 0 {
		swap := "-1"
		if spec.MemorySwap > 0 {
			swap = composeBytes(spec.MemorySwap)
		}
		y.kv(ind, "memswap_limit", yamlScalar(swap))
	}
	if spec.CPUShares > 0 {
		y.kv(ind, "cpu_shares", strconv.FormatInt(spec.CPUShares, 10))
	}
	if spec.NanoCPUs > 0 {
		y.kv(ind, "cpus", yamlScalar(editorCPUs(spec.NanoCPUs)))
	}
	if spec.PidsLimit > 0 {
		y.kv(ind, "pids_limit", strconv.FormatInt(spec.PidsLimit, 10))
	}
	if spec.LogDriver != "" || len(spec.LogOptions) > 0 {
		y.line(ind, "logging:")
		if spec.LogDriver != "" {
			y.kv(ind+1, "driver", yamlScalar(spec.LogDriver))
		}
		if len(spec.LogOptions) > 0 {
			y.line(ind+1, "options:")
			for _, k := range sortedMapKeys(spec.LogOptions) {
				y.kv(ind+2, yamlScalar(k), yamlScalar(spec.LogOptions[k]))
			}
		}
	}

	y.kv(ind, "user", yamlScalarIf(spec.User))
	y.kv(ind, "working_dir", yamlScalarIf(spec.WorkingDir))
	y.kv(ind, "hostname", yamlScalarIf(spec.Hostname))
	y.kv(ind, "domainname", yamlScalarIf(spec.Domainname))
	y.strList(ind, "dns", spec.DNS)
	y.strList(ind, "extra_hosts", spec.ExtraHosts)
	y.boolKV(ind, "read_only", spec.ReadOnlyRootfs)
	y.strList(ind, "cap_add", spec.CapAdd)
	y.strList(ind, "cap_drop", spec.CapDrop)
	y.boolKV(ind, "privileged", spec.Privileged)
	y.strList(ind, "security_opt", spec.SecurityOpt)
	var devices []string
	for _, d := range spec.Devices {
		devices = append(devices, d.HostPath+":"+d.ContainerPath+":"+d.Permissions)
	}
	y.strList(ind, "devices", devices)
	if len(spec.Ulimits) > 0 {
		y.line(ind, "ulimits:")
		for _, u := range spec.Ulimits {
			y.line(ind+1, yamlScalar(u.Name)+":")
			y.kv(ind+2, "soft", strconv.FormatInt(u.Soft, 10))
			y.kv(ind+2, "hard", strconv.FormatInt(u.Hard, 10))
		}
	}
	if len(spec.Sysctls) > 0 {
		y.line(ind, "sysctls:")
		for _, k := range sortedMapKeys(spec.Sysctls) {
			y.kv(ind+1, yamlScalar(k), yamlScalar(spec.Sysctls[k]))
		}
	}
	if spec.PidMode != "" {
		y.kv(ind, "pid", yamlScalar(spec.PidMode))
	}
	if spec.IpcMode != "" {
		y.kv(ind, "ipc", yamlScalar(spec.IpcMode))
	}
	if spec.Init != nil {
		y.boolKV(ind, "init", *spec.Init)
	}
	y.boolKV(ind, "tty", spec.Tty)
	y.boolKV(ind, "stdin_open", spec.StdinOpen)
	y.kv(ind, "stop_signal", yamlScalarIf(spec.StopSignal))
	if spec.StopTimeout != nil {
		y.kv(ind, "stop_grace_period", yamlScalar(strconv.Itoa(*spec.StopTimeout)+"s"))
	}

	if len(namedVolumes) > 0 {
		y.line(0, "volumes:")
		for _, name := range sortedKeys(namedVolumes) {
			y.line(1, yamlScalar(name)+":")
			y.kv(2, "external", "true")
		}
	}
	if len(customNetworks) > 0 && ownsNetworkNamespace(spec.NetworkMode) {
		y.line(0, "networks:")
		for _, n := range customNetworks {
			y.line(1, yamlScalar(n.Name)+":")
			y.kv(2, "external", "true")
		}
	}
	if len(namedVolumes) > 0 || len(customNetworks) > 0 {
		warnings = append(warnings, "Volumes and networks are listed as external: they must already exist where the file is used.")
	}
	return y.String(), warnings
}

var (
	composeServiceNameRE = regexp.MustCompile(`[^a-zA-Z0-9._-]`)
	envPlaceholderRE     = regexp.MustCompile(`[^A-Za-z0-9_]`)
	plainYAMLRE          = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_./-]*$`)
)

var yamlReserved = map[string]bool{"true": true, "false": true, "yes": true, "no": true, "on": true, "off": true, "null": true, "y": true, "n": true}

func composeServiceName(name string) string {
	n := composeServiceNameRE.ReplaceAllString(name, "-")
	if n == "" {
		return "app"
	}
	return n
}

func envPlaceholderName(key string) string {
	n := envPlaceholderRE.ReplaceAllString(key, "_")
	if n == "" || (n[0] >= '0' && n[0] <= '9') {
		n = "_" + n
	}
	return n
}

// escapeCompose doubles the dollar signs compose would otherwise interpolate.
func escapeCompose(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = strings.ReplaceAll(a, "$", "$$")
	}
	return out
}

func composeLabels(labels map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range labels {
		if !strings.HasPrefix(k, "com.docker.compose.") {
			out[k] = v
		}
	}
	return out
}

func composeLabelsOmitted(labels map[string]string) []string {
	var out []string
	for k := range labels {
		if strings.HasPrefix(k, "com.docker.compose.") {
			out = append(out, k)
		}
	}
	return out
}

func sortedMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func composeBytes(n int64) string {
	switch {
	case n%(1<<30) == 0:
		return fmt.Sprintf("%dg", n>>30)
	case n%(1<<20) == 0:
		return fmt.Sprintf("%dm", n>>20)
	case n%(1<<10) == 0:
		return fmt.Sprintf("%dk", n>>10)
	}
	return strconv.FormatInt(n, 10)
}

// yamlScalar renders a string as a YAML scalar: plain when that is
// unambiguous, otherwise double-quoted with every special character escaped.
func yamlScalar(s string) string {
	if plainYAMLRE.MatchString(s) && !yamlReserved[strings.ToLower(s)] {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20, r >= 0x7f && r <= 0x9f, r == 0x2028, r == 0x2029, r == 0xfeff, r == 0xfffd:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func yamlScalarIf(s string) string {
	if s == "" {
		return ""
	}
	return yamlScalar(s)
}

// yamlWriter appends indented lines of a block-style YAML document.
type yamlWriter struct{ b strings.Builder }

func (y *yamlWriter) line(indent int, s string) {
	y.b.WriteString(strings.Repeat("  ", indent))
	y.b.WriteString(s)
	y.b.WriteByte('\n')
}

func (y *yamlWriter) comment(s string) {
	y.b.WriteString("# " + strings.NewReplacer("\n", " ", "\r", " ").Replace(s) + "\n")
}

// kv writes "key: value" where value is already valid YAML; an empty value
// writes nothing.
func (y *yamlWriter) kv(indent int, key, value string) {
	if value == "" {
		return
	}
	y.line(indent, key+": "+value)
}

func (y *yamlWriter) boolKV(indent int, key string, on bool) {
	if on {
		y.kv(indent, key, "true")
	}
}

func (y *yamlWriter) strList(indent int, key string, items []string) {
	if len(items) == 0 {
		return
	}
	y.line(indent, key+":")
	for _, it := range items {
		y.line(indent+1, "- "+yamlScalar(it))
	}
}

func (y *yamlWriter) String() string { return y.b.String() }
