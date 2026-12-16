package main

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"lighthouse/scanner"
)

// parseDockerRun turns the text of a `docker run` command into a spec. The text
// is only ever tokenized: nothing is executed, and shell syntax ($VAR, $(...),
// backticks, ; && |) stays literal. Unknown flags are an error rather than
// being ignored, so a pasted command never silently loses a setting.

const (
	maxRunCommandBytes = 32 << 10
	maxRunTokens       = 1024
)

// runParseError is a problem with the pasted text, safe to show to the user.
type runParseError struct{ msg string }

func (e *runParseError) Error() string { return e.msg }

func runErr(format string, args ...any) error {
	return &runParseError{msg: fmt.Sprintf(format, args...)}
}

// shellSplit splits text into words the way a POSIX shell would for quoting
// and line continuation, without performing any expansion.
func shellSplit(s string) ([]string, error) {
	var tokens []string
	var cur strings.Builder
	inToken := false
	flush := func() {
		if inToken {
			tokens = append(tokens, cur.String())
			cur.Reset()
			inToken = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			if i+1 >= len(s) {
				cur.WriteByte('\\')
				inToken = true
				break
			}
			switch n := s[i+1]; {
			case n == '\n':
				i++
			case n == '\r' && i+2 < len(s) && s[i+2] == '\n':
				i += 2
			default:
				cur.WriteByte(n)
				inToken = true
				i++
			}
		case c == '\'':
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				return nil, errors.New("unterminated single quote")
			}
			cur.WriteString(s[i+1 : i+1+end])
			inToken = true
			i += end + 1
		case c == '"':
			closed := false
			for i++; i < len(s); i++ {
				ch := s[i]
				if ch == '\\' && i+1 < len(s) {
					switch n := s[i+1]; n {
					case '"', '\\', '$', '`':
						cur.WriteByte(n)
						i++
					case '\n':
						i++
					default:
						cur.WriteByte('\\')
					}
					continue
				}
				if ch == '"' {
					closed = true
					break
				}
				cur.WriteByte(ch)
			}
			if !closed {
				return nil, errors.New("unterminated double quote")
			}
			inToken = true
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			flush()
		case c == '#' && !inToken:
			for i < len(s) && s[i] != '\n' {
				i++
			}
		default:
			cur.WriteByte(c)
			inToken = true
		}
		if len(tokens) > maxRunTokens {
			return nil, fmt.Errorf("the command has too many words (at most %d)", maxRunTokens)
		}
	}
	flush()
	if len(tokens) > maxRunTokens {
		return nil, fmt.Errorf("the command has too many words (at most %d)", maxRunTokens)
	}
	return tokens, nil
}

var runShortFlags = map[byte]string{
	'd': "detach", 'i': "interactive", 't': "tty", 'p': "publish", 'v': "volume", 'e': "env",
	'l': "label", 'u': "user", 'w': "workdir", 'h': "hostname", 'm': "memory", 'c': "cpu-shares",
}

var runFlagAliases = map[string]string{"net": "network", "network-alias": "net-alias"}

var runBoolFlags = map[string]bool{
	"detach": true, "interactive": true, "tty": true, "privileged": true, "read-only": true,
	"init": true, "no-healthcheck": true, "rm": true,
}

var runValueFlags = map[string]bool{
	"name": true, "publish": true, "expose": true, "volume": true, "mount": true, "env": true,
	"env-file": true, "restart": true, "network": true, "net-alias": true, "memory": true,
	"memory-swap": true, "cpus": true, "cpu-shares": true, "pids-limit": true, "label": true,
	"user": true, "workdir": true, "entrypoint": true, "hostname": true, "domainname": true,
	"cap-add": true, "cap-drop": true, "health-cmd": true, "health-interval": true,
	"health-timeout": true, "health-retries": true, "health-start-period": true,
	"health-start-interval": true, "log-driver": true, "log-opt": true, "dns": true,
	"add-host": true, "pid": true, "ipc": true, "security-opt": true, "device": true,
	"ulimit": true, "sysctl": true, "stop-signal": true, "stop-timeout": true, "tmpfs": true,
	"ip": true, "ip6": true,
}

type runParser struct {
	spec      ContainerSpec
	network   string
	aliases   []string
	ipv4      string
	ipv6      string
	warnings  []string
	healthCmd *string
	noHealth  bool
}

// parseDockerRun parses the command and returns the spec plus warnings about
// things that were understood but need the reader's attention.
func parseDockerRun(command string) (ContainerSpec, []string, error) {
	if len(command) > maxRunCommandBytes {
		return ContainerSpec{}, nil, runErr("the command is too long (at most %d bytes)", maxRunCommandBytes)
	}
	if hasNUL(command) {
		return ContainerSpec{}, nil, runErr("the command contains a NUL byte")
	}
	tokens, err := shellSplit(command)
	if err != nil {
		return ContainerSpec{}, nil, runErr("%s", err.Error())
	}
	i := 0
	next := func() string {
		if i < len(tokens) {
			return tokens[i]
		}
		return ""
	}
	if next() == "$" {
		i++
	}
	if next() == "sudo" {
		i++
	}
	if next() != "docker" {
		return ContainerSpec{}, nil, runErr("the command must start with 'docker run'")
	}
	i++
	if next() == "container" {
		i++
	}
	if next() != "run" {
		return ContainerSpec{}, nil, runErr("only 'docker run' commands are supported")
	}
	i++

	p := &runParser{spec: ContainerSpec{NetworkMode: "default", RestartPolicy: "no"}}
flags:
	for i < len(tokens) {
		t := tokens[i]
		switch {
		case t == "--":
			i++
			break flags
		case strings.HasPrefix(t, "--"):
			name, value, hasValue := strings.Cut(t[2:], "=")
			if alias, ok := runFlagAliases[name]; ok {
				name = alias
			}
			switch {
			case runBoolFlags[name]:
				on := true
				if hasValue {
					b, err := strconv.ParseBool(value)
					if err != nil {
						return ContainerSpec{}, nil, runErr("--%s takes true or false, not %q", name, value)
					}
					on = b
				}
				if err := p.setBool(name, on); err != nil {
					return ContainerSpec{}, nil, err
				}
			case runValueFlags[name]:
				if !hasValue {
					if i+1 >= len(tokens) {
						return ContainerSpec{}, nil, runErr("the flag --%s needs a value", name)
					}
					i++
					value = tokens[i]
				}
				if err := p.setValue(name, value); err != nil {
					return ContainerSpec{}, nil, err
				}
			default:
				return ContainerSpec{}, nil, runErr("unknown flag --%s: it is not supported by the editor", name)
			}
			i++
		case strings.HasPrefix(t, "-") && len(t) > 1:
			cluster := t[1:]
			for j := 0; j < len(cluster); j++ {
				name, ok := runShortFlags[cluster[j]]
				if !ok {
					return ContainerSpec{}, nil, runErr("unknown flag -%c: it is not supported by the editor", cluster[j])
				}
				if runBoolFlags[name] {
					if err := p.setBool(name, true); err != nil {
						return ContainerSpec{}, nil, err
					}
					continue
				}
				value := strings.TrimPrefix(cluster[j+1:], "=")
				if cluster[j+1:] == "" {
					if i+1 >= len(tokens) {
						return ContainerSpec{}, nil, runErr("the flag -%c needs a value", cluster[j])
					}
					i++
					value = tokens[i]
				}
				if err := p.setValue(name, value); err != nil {
					return ContainerSpec{}, nil, err
				}
				break
			}
			i++
		default:
			break flags
		}
	}

	if i >= len(tokens) {
		return ContainerSpec{}, nil, runErr("no image was found in the command")
	}
	if err := scanner.ValidateImageName(tokens[i]); err != nil || len(tokens[i]) > 512 {
		return ContainerSpec{}, nil, runErr("%q is not a valid image reference", truncate(tokens[i], 80))
	}
	p.spec.Image = tokens[i]
	p.spec.Command = cloneStrings(tokens[i+1:])

	if err := p.finish(); err != nil {
		return ContainerSpec{}, nil, err
	}
	p.noteShellSyntax(tokens)

	spec, err := prepareClientSpec(p.spec)
	if err != nil {
		return ContainerSpec{}, nil, runErr("%s", err.Error())
	}
	return spec, p.warnings, nil
}

var shellOperators = map[string]bool{"&&": true, "||": true, "|": true, ";": true, "&": true, ">": true, ">>": true, "<": true, "2>&1": true}

// noteShellSyntax warns about text that a shell would have interpreted but that
// is taken literally here.
func (p *runParser) noteShellSyntax(tokens []string) {
	expansion, operator := false, false
	for _, t := range tokens {
		if shellOperators[t] {
			operator = true
		}
		if strings.Contains(t, "$") || strings.Contains(t, "`") {
			expansion = true
		}
	}
	if expansion {
		p.warnings = append(p.warnings, "The command contains shell expansions ($VAR, $(...) or backticks). They are not evaluated; the text is used literally.")
	}
	if operator {
		p.warnings = append(p.warnings, "The command contains shell operators such as &&, | or ;. They are not interpreted and end up as literal arguments.")
	}
}

func (p *runParser) setBool(name string, on bool) error {
	switch name {
	case "detach":
	case "interactive":
		p.spec.StdinOpen = on
	case "tty":
		p.spec.Tty = on
	case "privileged":
		p.spec.Privileged = on
	case "read-only":
		p.spec.ReadOnlyRootfs = on
	case "init":
		v := on
		p.spec.Init = &v
	case "no-healthcheck":
		p.noHealth = on
	case "rm":
		return runErr("--rm (remove on exit) is not supported by the editor: a container that deletes itself cannot be edited or rolled back")
	}
	return nil
}

func splitKV(v string) (string, string, bool) { return strings.Cut(v, "=") }

func (p *runParser) setValue(name, value string) error {
	spec := &p.spec
	switch name {
	case "name":
		spec.Name = value
	case "publish":
		ports, err := parsePublish(value)
		if err != nil {
			return err
		}
		spec.Ports = append(spec.Ports, ports...)
	case "expose":
		n, proto, ok := parsePortProto(value)
		if !ok {
			return runErr("--expose %q is not a port such as 8080 or 53/udp", value)
		}
		spec.Expose = append(spec.Expose, fmt.Sprintf("%d/%s", n, proto))
	case "volume":
		m, err := parseVolumeFlag(value)
		if err != nil {
			return err
		}
		spec.Mounts = append(spec.Mounts, m)
	case "mount":
		m, err := parseMountFlag(value)
		if err != nil {
			return err
		}
		spec.Mounts = append(spec.Mounts, m)
	case "env":
		k, v, ok := splitKV(value)
		if !ok {
			return runErr("the variable %q has no value: write it as %s=value (a bare name would be read from your shell)", value, value)
		}
		spec.Env = append(spec.Env, EnvVar{Key: k, Value: v})
	case "env-file":
		return runErr("--env-file is not supported: the file lives on the machine where the command was meant to run, so list the variables with -e instead")
	case "restart":
		policy, retries, _ := strings.Cut(value, ":")
		spec.RestartPolicy = policy
		if retries != "" {
			n, err := strconv.Atoi(retries)
			if err != nil {
				return runErr("--restart %q has an invalid retry count", value)
			}
			spec.RestartMaxRetries = n
		}
	case "network":
		if strings.Contains(value, ",") {
			return runErr("the advanced --network syntax is not supported; use --network <name> with --net-alias and --ip")
		}
		p.network = value
	case "net-alias":
		p.aliases = append(p.aliases, value)
	case "ip":
		p.ipv4 = value
	case "ip6":
		p.ipv6 = value
	case "memory":
		n, err := parseSizeBytes(value)
		if err != nil {
			return runErr("--memory: %s", err.Error())
		}
		spec.Memory = n
	case "memory-swap":
		if value == "-1" {
			spec.MemorySwap = -1
			break
		}
		n, err := parseSizeBytes(value)
		if err != nil {
			return runErr("--memory-swap: %s", err.Error())
		}
		spec.MemorySwap = n
	case "cpus":
		f, err := strconv.ParseFloat(value, 64)
		if err != nil || f < 0 || math.IsNaN(f) || f > 1024 {
			return runErr("--cpus %q is not a number of CPUs", value)
		}
		spec.NanoCPUs = int64(math.Round(f * 1e9))
	case "cpu-shares":
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return runErr("--cpu-shares %q is not a number", value)
		}
		spec.CPUShares = n
	case "pids-limit":
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return runErr("--pids-limit %q is not a number", value)
		}
		spec.PidsLimit = n
	case "label":
		if spec.Labels == nil {
			spec.Labels = map[string]string{}
		}
		k, v, _ := splitKV(value)
		spec.Labels[k] = v
	case "user":
		spec.User = value
	case "workdir":
		spec.WorkingDir = value
	case "entrypoint":
		spec.Entrypoint = []string{value}
	case "hostname":
		spec.Hostname = value
	case "domainname":
		spec.Domainname = value
	case "cap-add":
		spec.CapAdd = append(spec.CapAdd, value)
	case "cap-drop":
		spec.CapDrop = append(spec.CapDrop, value)
	case "health-cmd":
		v := value
		p.healthCmd = &v
	case "health-interval", "health-timeout", "health-start-period", "health-start-interval":
		if _, err := parseDurationLoose(value); err != nil {
			return runErr("--%s: %s", name, err.Error())
		}
		if spec.Healthcheck == nil {
			spec.Healthcheck = &HealthcheckSpec{}
		}
		switch name {
		case "health-interval":
			spec.Healthcheck.Interval = value
		case "health-timeout":
			spec.Healthcheck.Timeout = value
		case "health-start-period":
			spec.Healthcheck.StartPeriod = value
		default:
			spec.Healthcheck.StartInterval = value
		}
	case "health-retries":
		n, err := strconv.Atoi(value)
		if err != nil {
			return runErr("--health-retries %q is not a number", value)
		}
		if spec.Healthcheck == nil {
			spec.Healthcheck = &HealthcheckSpec{}
		}
		spec.Healthcheck.Retries = n
	case "log-driver":
		spec.LogDriver = value
	case "log-opt":
		k, v, ok := splitKV(value)
		if !ok {
			return runErr("--log-opt %q must look like key=value", value)
		}
		if spec.LogOptions == nil {
			spec.LogOptions = map[string]string{}
		}
		spec.LogOptions[k] = v
	case "dns":
		spec.DNS = append(spec.DNS, value)
	case "add-host":
		spec.ExtraHosts = append(spec.ExtraHosts, value)
	case "pid":
		spec.PidMode = value
	case "ipc":
		spec.IpcMode = value
	case "security-opt":
		spec.SecurityOpt = append(spec.SecurityOpt, value)
	case "device":
		d, err := parseDeviceFlag(value)
		if err != nil {
			return err
		}
		spec.Devices = append(spec.Devices, d)
	case "ulimit":
		u, err := parseUlimitFlag(value)
		if err != nil {
			return err
		}
		spec.Ulimits = append(spec.Ulimits, u)
	case "sysctl":
		k, v, ok := splitKV(value)
		if !ok {
			return runErr("--sysctl %q must look like key=value", value)
		}
		if spec.Sysctls == nil {
			spec.Sysctls = map[string]string{}
		}
		spec.Sysctls[k] = v
	case "stop-signal":
		spec.StopSignal = value
	case "stop-timeout":
		n, err := strconv.Atoi(value)
		if err != nil {
			return runErr("--stop-timeout %q is not a number of seconds", value)
		}
		spec.StopTimeout = &n
	case "tmpfs":
		target, opts, _ := strings.Cut(value, ":")
		spec.Mounts = append(spec.Mounts, MountSpec{Type: "tmpfs", Target: target, Options: opts})
	}
	return nil
}

// finish assembles what depends on several flags: the healthcheck and the
// network attachment.
func (p *runParser) finish() error {
	spec := &p.spec
	switch {
	case p.noHealth:
		spec.Healthcheck = &HealthcheckSpec{Test: []string{"NONE"}}
	case p.healthCmd != nil:
		if spec.Healthcheck == nil {
			spec.Healthcheck = &HealthcheckSpec{}
		}
		spec.Healthcheck.Test = []string{"CMD-SHELL", *p.healthCmd}
	}

	if p.network != "" {
		spec.NetworkMode = p.network
	}
	wantsAttachment := len(p.aliases) > 0 || p.ipv4 != "" || p.ipv6 != ""
	if wantsAttachment {
		if !isUnsetMode(spec.NetworkMode) && ownsNetworkNamespace(spec.NetworkMode) {
			spec.Networks = append(spec.Networks, NetworkAttachment{Name: spec.NetworkMode, Aliases: p.aliases, IPv4: p.ipv4, IPv6: p.ipv6})
		} else {
			return runErr("--net-alias, --ip and --ip6 need a user-defined network: add --network <name>")
		}
	}
	for _, ip := range []string{p.ipv4, p.ipv6} {
		if ip != "" {
			if _, err := netip.ParseAddr(ip); err != nil {
				return runErr("%q is not a valid IP address", ip)
			}
		}
	}
	return nil
}

func parsePublish(v string) ([]PortMapping, error) {
	spec, proto := v, "tcp"
	if idx := strings.LastIndex(v, "/"); idx >= 0 {
		spec, proto = v[:idx], strings.ToLower(v[idx+1:])
	}
	if strings.Contains(spec, "-") && !strings.HasPrefix(spec, "[") {
		return nil, runErr("-p %q: port ranges are not supported; list each port", v)
	}
	var hostIP, hostPort, ctrPort string
	if strings.HasPrefix(spec, "[") {
		end := strings.Index(spec, "]")
		if end < 0 || end+1 >= len(spec) || spec[end+1] != ':' {
			return nil, runErr("-p %q is not a valid port mapping", v)
		}
		hostIP = spec[1:end]
		parts := strings.Split(spec[end+2:], ":")
		switch len(parts) {
		case 2:
			hostPort, ctrPort = parts[0], parts[1]
		default:
			return nil, runErr("-p %q is not a valid port mapping", v)
		}
	} else {
		parts := strings.Split(spec, ":")
		switch len(parts) {
		case 1:
			ctrPort = parts[0]
		case 2:
			hostPort, ctrPort = parts[0], parts[1]
		case 3:
			hostIP, hostPort, ctrPort = parts[0], parts[1], parts[2]
		default:
			return nil, runErr("-p %q is not a valid port mapping", v)
		}
	}
	c, err := strconv.Atoi(ctrPort)
	if err != nil || !validPort(c) {
		return nil, runErr("-p %q: %q is not a valid container port", v, ctrPort)
	}
	pm := PortMapping{ContainerPort: c, Protocol: proto, HostIP: hostIP}
	if hostPort != "" {
		h, err := strconv.Atoi(hostPort)
		if err != nil || h < 0 || h > 65535 {
			return nil, runErr("-p %q: %q is not a valid host port", v, hostPort)
		}
		pm.HostPort = h
	}
	return []PortMapping{pm}, nil
}

func parseVolumeFlag(v string) (MountSpec, error) {
	if !strings.Contains(v, ":") {
		if !strings.HasPrefix(v, "/") {
			return MountSpec{}, runErr("-v %q: give the container path as an absolute path", v)
		}
		return MountSpec{Type: "volume", Target: v}, nil
	}
	parts := strings.SplitN(v, ":", 3)
	if !strings.HasPrefix(parts[0], "/") && !volumeNameRE.MatchString(parts[0]) {
		return MountSpec{}, runErr("-v %q: the source must be an absolute host path or a volume name (relative paths such as ./data are resolved by your shell, which is not available here)", v)
	}
	m, why := mountFromBind(v)
	if why != "" {
		return MountSpec{}, runErr("-v %q: %s", v, why)
	}
	return m, nil
}

func parseMountFlag(v string) (MountSpec, error) {
	var m MountSpec
	var tmpfsSize, tmpfsMode string
	for _, field := range strings.Split(v, ",") {
		k, val, hasVal := strings.Cut(field, "=")
		switch k {
		case "type":
			m.Type = val
		case "source", "src":
			m.Source = val
		case "target", "destination", "dst":
			m.Target = val
		case "readonly", "ro":
			on := true
			if hasVal {
				b, err := strconv.ParseBool(val)
				if err != nil {
					return MountSpec{}, runErr("--mount: readonly takes true or false")
				}
				on = b
			}
			m.ReadOnly = on
		case "bind-propagation":
			m.Propagation = val
		case "volume-nocopy":
			m.NoCopy = !hasVal || val == "true" || val == "1"
		case "tmpfs-size":
			tmpfsSize = val
		case "tmpfs-mode":
			tmpfsMode = val
		default:
			return MountSpec{}, runErr("--mount: the key %q is not supported", truncate(k, 40))
		}
	}
	if m.Type == "" {
		m.Type = "volume"
	}
	if m.Type == "tmpfs" {
		var opts []string
		if tmpfsSize != "" {
			n, err := parseSizeBytes(tmpfsSize)
			if err != nil {
				return MountSpec{}, runErr("--mount: tmpfs-size: %s", err.Error())
			}
			opts = append(opts, "size="+strconv.FormatInt(n, 10))
		}
		if tmpfsMode != "" {
			opts = append(opts, "mode="+tmpfsMode)
		}
		if m.ReadOnly {
			opts = append(opts, "ro")
		}
		m.Options, m.ReadOnly = strings.Join(opts, ","), false
	}
	return m, nil
}

func parseDeviceFlag(v string) (DeviceSpec, error) {
	parts := strings.Split(v, ":")
	switch len(parts) {
	case 1:
		return DeviceSpec{HostPath: parts[0]}, nil
	case 2:
		if permissionsRE.MatchString(parts[1]) {
			return DeviceSpec{HostPath: parts[0], Permissions: parts[1]}, nil
		}
		return DeviceSpec{HostPath: parts[0], ContainerPath: parts[1]}, nil
	case 3:
		return DeviceSpec{HostPath: parts[0], ContainerPath: parts[1], Permissions: parts[2]}, nil
	}
	return DeviceSpec{}, runErr("--device %q is not valid", v)
}

func parseUlimitFlag(v string) (UlimitSpec, error) {
	name, limits, ok := strings.Cut(v, "=")
	if !ok {
		return UlimitSpec{}, runErr("--ulimit %q must look like nofile=1024:2048", v)
	}
	softText, hardText, hasHard := strings.Cut(limits, ":")
	soft, err := strconv.ParseInt(softText, 10, 64)
	if err != nil {
		return UlimitSpec{}, runErr("--ulimit %q has an invalid limit", v)
	}
	hard := soft
	if hasHard {
		if hard, err = strconv.ParseInt(hardText, 10, 64); err != nil {
			return UlimitSpec{}, runErr("--ulimit %q has an invalid limit", v)
		}
	}
	return UlimitSpec{Name: name, Soft: soft, Hard: hard}, nil
}

var sizeRE = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)\s*([kKmMgGtT]?)[bB]?$`)

// parseSizeBytes understands "512m", "1.5g", "1GB" and plain byte counts.
func parseSizeBytes(s string) (int64, error) {
	m := sizeRE.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, fmt.Errorf("%q is not a size such as 512m or 1g", s)
	}
	f, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, fmt.Errorf("%q is not a size such as 512m or 1g", s)
	}
	mult := map[string]float64{"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40}[strings.ToLower(m[2])]
	n := f * mult
	if n > float64(1<<50) {
		return 0, fmt.Errorf("%q is too large", s)
	}
	return int64(n), nil
}
