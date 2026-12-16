package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// Compose support for the preflight checks: reading a stack's .env file and
// docker-compose.yml the way `docker compose` does (variable interpolation,
// short and long port/volume syntax) far enough to reason about conflicts,
// unsafe mounts and what a deploy would change. Nothing here runs Docker.

// ─── .env files and ${VARIABLE} interpolation ────────────────────────────────

var envKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// envFile is a parsed .env file.
type envFile struct {
	Vars map[string]string
	// Interpolated holds the keys whose values Compose expands further (a
	// single-quoted value is taken literally).
	Interpolated map[string]bool
}

// parseEnvFile reads KEY=VALUE lines like Compose does: comments, an optional
// "export" prefix, single and double quotes, inline comments on unquoted values.
// A bare KEY (no "=") means "take it from the environment" and defines nothing.
func parseEnvFile(content string) envFile {
	env := envFile{Vars: map[string]string{}, Interpolated: map[string]bool{}}
	for _, line := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		key, raw, found := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !found || !envKeyPattern.MatchString(key) {
			continue
		}
		raw = strings.TrimSpace(raw)
		value, interpolated := raw, true
		switch {
		case strings.HasPrefix(raw, `"`):
			if end := closingQuote(raw, '"'); end > 0 {
				value = strings.NewReplacer(`\"`, `"`, `\n`, "\n").Replace(raw[1:end])
			} else {
				value = strings.TrimPrefix(raw, `"`)
			}
		case strings.HasPrefix(raw, `'`):
			interpolated = false
			if end := strings.Index(raw[1:], `'`); end >= 0 {
				value = raw[1 : end+1]
			} else {
				value = strings.TrimPrefix(raw, `'`)
			}
		default:
			if i := strings.Index(raw, " #"); i >= 0 {
				value = strings.TrimSpace(raw[:i])
			}
		}
		env.Vars[key] = value
		env.Interpolated[key] = interpolated
	}
	return env
}

// closingQuote returns the index of the quote that closes the one at s[0].
func closingQuote(s string, quote byte) int {
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == quote {
			return i
		}
	}
	return -1
}

// Problems an interpolation can have.
const (
	varUnset    = "unset"    // referenced, not defined, no default: Compose substitutes ""
	varRequired = "required" // ${VAR:?message} without a value: Compose stops
)

// varProblem is one reference that could not be satisfied.
type varProblem struct {
	Name    string
	Problem string
	Where   string // filled in by the walkers
}

func isVarStart(c byte) bool { return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') }
func isVarChar(c byte) bool  { return isVarStart(c) || (c >= '0' && c <= '9') }

// interpolate expands $VAR, ${VAR}, ${VAR:-default}, ${VAR-default},
// ${VAR:?msg}, ${VAR?msg}, ${VAR:+alt}, ${VAR+alt} and $$ against env, the way
// Compose does, and reports the references it could not satisfy.
func interpolate(s string, env map[string]string) (string, []varProblem) {
	var out strings.Builder
	var problems []varProblem
	for i := 0; i < len(s); {
		if s[i] != '$' {
			out.WriteByte(s[i])
			i++
			continue
		}
		switch {
		case i+1 < len(s) && s[i+1] == '$':
			out.WriteByte('$')
			i += 2
		case i+1 < len(s) && s[i+1] == '{':
			end := matchingBrace(s, i+1)
			if end < 0 {
				out.WriteString(s[i:])
				return out.String(), problems
			}
			value, probs := evalBraced(s[i+2:end], env)
			if value == nil {
				out.WriteString(s[i : end+1]) // malformed: leave it alone
			} else {
				out.WriteString(*value)
			}
			problems = append(problems, probs...)
			i = end + 1
		case i+1 < len(s) && isVarStart(s[i+1]):
			j := i + 2
			for j < len(s) && isVarChar(s[j]) {
				j++
			}
			name := s[i+1 : j]
			value, set := env[name]
			if !set {
				problems = append(problems, varProblem{Name: name, Problem: varUnset})
			}
			out.WriteString(value)
			i = j
		default:
			out.WriteByte('$')
			i++
		}
	}
	return out.String(), problems
}

// matchingBrace returns the index of the "}" that closes the "{" at s[open].
func matchingBrace(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// evalBraced evaluates the inside of ${...}. A nil value means the expression
// is not valid interpolation syntax.
func evalBraced(expr string, env map[string]string) (*string, []varProblem) {
	if expr == "" || !isVarStart(expr[0]) {
		return nil, nil
	}
	n := 1
	for n < len(expr) && isVarChar(expr[n]) {
		n++
	}
	name, rest := expr[:n], expr[n:]
	value, set := env[name]

	if rest == "" {
		if !set {
			return &value, []varProblem{{Name: name, Problem: varUnset}}
		}
		return &value, nil
	}

	op, operand := "", ""
	for _, candidate := range []string{":-", ":?", ":+", "-", "?", "+"} {
		if strings.HasPrefix(rest, candidate) {
			op, operand = candidate, rest[len(candidate):]
			break
		}
	}
	if op == "" {
		return nil, nil
	}
	nonEmpty := set && value != ""
	useOperand := func() (*string, []varProblem) {
		expanded, probs := interpolate(operand, env)
		return &expanded, probs
	}
	switch op {
	case ":-":
		if nonEmpty {
			return &value, nil
		}
		return useOperand()
	case "-":
		if set {
			return &value, nil
		}
		return useOperand()
	case ":?", "?":
		if (op == ":?" && nonEmpty) || (op == "?" && set) {
			return &value, nil
		}
		empty := ""
		return &empty, []varProblem{{Name: name, Problem: varRequired}}
	case ":+":
		if nonEmpty {
			return useOperand()
		}
	case "+":
		if set {
			return useOperand()
		}
	}
	empty := ""
	return &empty, nil
}

// collectVarProblems walks every string in a parsed document and returns the
// references env cannot satisfy, each with the dotted path where it was found.
func collectVarProblems(doc interface{}, env map[string]string) []varProblem {
	var found []varProblem
	var walk func(v interface{}, where string)
	walk = func(v interface{}, where string) {
		switch t := v.(type) {
		case string:
			if strings.Contains(t, "$") {
				_, probs := interpolate(t, env)
				for _, p := range probs {
					p.Where = where
					found = append(found, p)
				}
			}
		case map[string]interface{}:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(t[k], joinPath(where, k))
			}
		case []interface{}:
			for i, item := range t {
				walk(item, fmt.Sprintf("%s[%d]", where, i))
			}
		}
	}
	walk(doc, "")
	return found
}

func joinPath(base, key string) string {
	if base == "" {
		return key
	}
	return base + "." + key
}

// ─── the compose document ────────────────────────────────────────────────────

const maxComposeBytes = 1 << 20

// composeProject is the parts of a compose file the checks look at.
type safetyComposeProject struct {
	Doc      map[string]interface{}
	Services map[string]map[string]interface{}
	Order    []string
	Networks map[string]map[string]interface{}
	Volumes  map[string]map[string]interface{}
	// Invalid lists services whose definition is not a mapping.
	Invalid []string
}

var errEmptyCompose = errors.New("the compose file is empty")

// parseComposeProject parses compose YAML. Aliases and merge keys are expanded
// by the YAML decoder, which also refuses documents that expand excessively.
func parseComposeProject(text string) (project *safetyComposeProject, err error) {
	defer func() {
		if r := recover(); r != nil {
			project, err = nil, fmt.Errorf("the compose file could not be read (%v)", r)
		}
	}()
	if len(text) > maxComposeBytes {
		return nil, errors.New("the compose file is too large")
	}
	if strings.TrimSpace(text) == "" {
		return nil, errEmptyCompose
	}

	var raw interface{}
	if err := yaml.NewDecoder(strings.NewReader(text)).Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errEmptyCompose
		}
		return nil, fmt.Errorf("the compose file is not valid YAML: %s", cleanMessage(err.Error()))
	}
	doc, ok := normalizeYAML(raw).(map[string]interface{})
	if !ok {
		return nil, errors.New("the top level of the compose file must be a mapping")
	}

	p := &safetyComposeProject{Doc: doc, Services: map[string]map[string]interface{}{}, Networks: map[string]map[string]interface{}{}, Volumes: map[string]map[string]interface{}{}}
	if services, ok := doc["services"].(map[string]interface{}); ok {
		for name, body := range services {
			svc, isMap := body.(map[string]interface{})
			if !isMap {
				p.Invalid = append(p.Invalid, name)
				svc = map[string]interface{}{}
			}
			p.Services[name] = svc
			p.Order = append(p.Order, name)
		}
		sort.Strings(p.Order)
	}
	p.Networks = mappingOfMappings(doc["networks"])
	p.Volumes = mappingOfMappings(doc["volumes"])
	return p, nil
}

// mappingOfMappings reads a top-level networks/volumes section; entries with no
// body (`default:`) become empty mappings.
func mappingOfMappings(v interface{}) map[string]map[string]interface{} {
	out := map[string]map[string]interface{}{}
	m, ok := v.(map[string]interface{})
	if !ok {
		return out
	}
	for k, body := range m {
		if b, ok := body.(map[string]interface{}); ok {
			out[k] = b
		} else {
			out[k] = map[string]interface{}{}
		}
	}
	return out
}

// normalizeYAML turns every mapping into map[string]interface{} (YAML allows
// non-string keys) so the rest of the code deals with one shape.
func normalizeYAML(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		for k, item := range t {
			t[k] = normalizeYAML(item)
		}
		return t
	case map[interface{}]interface{}:
		out := make(map[string]interface{}, len(t))
		for k, item := range t {
			out[fmt.Sprint(k)] = normalizeYAML(item)
		}
		return out
	case []interface{}:
		for i, item := range t {
			t[i] = normalizeYAML(item)
		}
		return t
	}
	return v
}

// scalarString renders a YAML scalar as text ("" for null, maps and lists).
func scalarString(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case int, int64, uint64, bool:
		return fmt.Sprint(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	}
	return ""
}

// ─── services ────────────────────────────────────────────────────────────────

// publishedPort is a host port (or range) a service publishes.
type publishedPort struct {
	Service string
	IP      string // "" means every address
	Start   int
	End     int
	Proto   string
}

func (p publishedPort) String() string {
	ports := strconv.Itoa(p.Start)
	if p.End != p.Start {
		ports += "-" + strconv.Itoa(p.End)
	}
	return ports + "/" + p.Proto
}

func isWildcardIP(ip string) bool { return ip == "" || ip == "0.0.0.0" || ip == "::" }

// portsOverlap reports whether two published ports would compete for a socket.
func portsOverlap(a, b publishedPort) bool {
	if a.Proto != b.Proto || a.Start > b.End || b.Start > a.End {
		return false
	}
	return isWildcardIP(a.IP) || isWildcardIP(b.IP) || a.IP == b.IP
}

var portRangePattern = regexp.MustCompile(`^(\d{1,5})(?:-(\d{1,5}))?$`)

func parsePortRange(s string) (start, end int, ok bool) {
	m := portRangePattern.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, 0, false
	}
	start, _ = strconv.Atoi(m[1])
	end = start
	if m[2] != "" {
		end, _ = strconv.Atoi(m[2])
	}
	if start < 1 || end < start || end > 65535 {
		return 0, 0, false
	}
	return start, end, true
}

// parsePortSpec reads one short-syntax port mapping such as "8080:80",
// "127.0.0.1:8080:80/udp" or "[::1]:9000-9010:9000-9010". Mappings that publish
// no host port ("80") yield ok=false.
func parsePortSpec(spec string) (publishedPort, bool) {
	p := publishedPort{Proto: "tcp"}
	spec = strings.TrimSpace(spec)
	if i := strings.LastIndex(spec, "/"); i >= 0 {
		p.Proto = strings.ToLower(spec[i+1:])
		spec = spec[:i]
	}
	if p.Proto != "tcp" && p.Proto != "udp" && p.Proto != "sctp" {
		return p, false
	}
	if strings.HasPrefix(spec, "[") {
		end := strings.Index(spec, "]")
		if end < 0 {
			return p, false
		}
		p.IP = spec[1:end]
		spec = strings.TrimPrefix(spec[end+1:], ":")
		parts := strings.Split(spec, ":")
		if len(parts) != 2 {
			return p, false
		}
		return finishPort(p, parts[0])
	}
	parts := strings.Split(spec, ":")
	switch len(parts) {
	case 2:
		return finishPort(p, parts[0])
	case 3:
		p.IP = parts[0]
		return finishPort(p, parts[1])
	}
	return p, false
}

func finishPort(p publishedPort, hostPart string) (publishedPort, bool) {
	start, end, ok := parsePortRange(hostPart)
	if !ok {
		return p, false
	}
	p.Start, p.End = start, end
	return p, true
}

// longPortSpec reads the long syntax {target, published, host_ip, protocol}.
func longPortSpec(m map[string]interface{}) (publishedPort, bool) {
	p := publishedPort{Proto: "tcp", IP: scalarString(m["host_ip"])}
	if proto := strings.ToLower(scalarString(m["protocol"])); proto != "" {
		p.Proto = proto
	}
	return finishPort(p, scalarString(m["published"]))
}

// bindMount is a host path a service mounts.
type bindMount struct {
	Service string
	Source  string
	Target  string
}

// parseVolumeSpec reads one short-syntax volume. Only bind mounts (a source that
// is a path) are returned; named volumes yield ok=false.
func parseVolumeSpec(spec string) (bindMount, bool) {
	parts := strings.Split(strings.TrimSpace(spec), ":")
	if len(parts) < 2 {
		return bindMount{}, false
	}
	source := parts[0]
	if !isBindSource(source) {
		return bindMount{}, false
	}
	return bindMount{Source: source, Target: parts[1]}, true
}

func isBindSource(s string) bool {
	return strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, "~") || s == "." || s == ".."
}

var memoryPattern = regexp.MustCompile(`^(?i)(\d+(?:\.\d+)?)\s*([kmgt]?i?b?)$`)

// parseMemoryBytes reads Compose memory values: 512m, 1.5g, 256MB, 1073741824.
func parseMemoryBytes(s string) (int64, bool) {
	m := memoryPattern.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, false
	}
	mult := int64(1)
	switch strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(m[2]), "b"), "i")) {
	case "k":
		mult = 1 << 10
	case "m":
		mult = 1 << 20
	case "g":
		mult = 1 << 30
	case "t":
		mult = 1 << 40
	}
	return int64(n * float64(mult)), true
}

// composeService is what the checks need to know about one service, with
// variables expanded where they could be.
type composeService struct {
	Name          string
	Image         string
	HasBuild      bool
	ContainerName string
	Platform      string
	Ports         []publishedPort
	Binds         []bindMount
	Networks      []string
	NetworkMode   string
	MemoryLimit   int64 // bytes per replica, 0 when unlimited
	Replicas      int
	Privileged    bool
	HostPID       bool
	EnvFiles      []string
	Raw           map[string]interface{}
}

// expand interpolates s and reports whether every reference resolved.
func expand(s string, env map[string]string) (string, bool) {
	out, problems := interpolate(s, env)
	return out, len(problems) == 0
}

// loadService distils a raw service mapping. Fields that still contain an
// unresolved variable after expansion are left out rather than guessed.
func loadService(name string, raw map[string]interface{}, env map[string]string) composeService {
	svc := composeService{Name: name, Replicas: 1, Raw: raw}
	if v, ok := expand(scalarString(raw["image"]), env); ok {
		svc.Image = strings.TrimSpace(v)
	}
	svc.HasBuild = raw["build"] != nil
	if v, ok := expand(scalarString(raw["container_name"]), env); ok {
		svc.ContainerName = strings.TrimSpace(v)
	}
	if v, ok := expand(scalarString(raw["platform"]), env); ok {
		svc.Platform = strings.TrimSpace(v)
	}
	svc.NetworkMode = scalarString(raw["network_mode"])
	svc.Privileged = scalarString(raw["privileged"]) == "true"
	svc.HostPID = scalarString(raw["pid"]) == "host"

	for _, item := range asList(raw["ports"]) {
		switch t := item.(type) {
		case map[string]interface{}:
			if p, ok := longPortSpec(t); ok {
				p.Service = name
				svc.Ports = append(svc.Ports, p)
			}
		default:
			if spec, ok := expand(scalarString(t), env); ok {
				if p, ok := parsePortSpec(spec); ok {
					p.Service = name
					svc.Ports = append(svc.Ports, p)
				}
			}
		}
	}

	for _, item := range asList(raw["volumes"]) {
		switch t := item.(type) {
		case map[string]interface{}:
			if scalarString(t["type"]) != "bind" {
				continue
			}
			if source, ok := expand(scalarString(t["source"]), env); ok && source != "" {
				svc.Binds = append(svc.Binds, bindMount{Service: name, Source: source, Target: scalarString(t["target"])})
			}
		default:
			if spec, ok := expand(scalarString(t), env); ok {
				if b, ok := parseVolumeSpec(spec); ok {
					b.Service = name
					svc.Binds = append(svc.Binds, b)
				}
			}
		}
	}

	switch t := raw["networks"].(type) {
	case []interface{}:
		for _, n := range t {
			svc.Networks = append(svc.Networks, scalarString(n))
		}
	case map[string]interface{}:
		for n := range t {
			svc.Networks = append(svc.Networks, n)
		}
	}
	sort.Strings(svc.Networks)

	envFiles := raw["env_file"]
	if s, isString := envFiles.(string); isString {
		envFiles = []interface{}{s}
	}
	for _, f := range asList(envFiles) {
		switch t := f.(type) {
		case map[string]interface{}:
			if scalarString(t["required"]) != "false" {
				svc.EnvFiles = append(svc.EnvFiles, scalarString(t["path"]))
			}
		default:
			svc.EnvFiles = append(svc.EnvFiles, scalarString(t))
		}
	}

	if deploy, ok := raw["deploy"].(map[string]interface{}); ok {
		if n, err := strconv.Atoi(scalarString(deploy["replicas"])); err == nil && n > 0 {
			svc.Replicas = n
		}
		if res, ok := deploy["resources"].(map[string]interface{}); ok {
			if limits, ok := res["limits"].(map[string]interface{}); ok {
				if v, ok := expand(scalarString(limits["memory"]), env); ok {
					svc.MemoryLimit, _ = parseMemoryBytes(v)
				}
			}
		}
	}
	if v, ok := expand(scalarString(raw["mem_limit"]), env); ok && svc.MemoryLimit == 0 {
		svc.MemoryLimit, _ = parseMemoryBytes(v)
	}
	if n, err := strconv.Atoi(scalarString(raw["scale"])); err == nil && n > 0 {
		svc.Replicas = n
	}
	return svc
}

func asList(v interface{}) []interface{} {
	if l, ok := v.([]interface{}); ok {
		return l
	}
	return nil
}

// ─── unsafe host paths ───────────────────────────────────────────────────────

// unsafeBindReason says why a host path must not be handed to a container, or "".
func unsafeBindReason(source string) string {
	if strings.HasPrefix(source, "~") {
		return "the home directory of the user running LightHouse"
	}
	if !strings.HasPrefix(source, "/") {
		// Relative paths resolve inside the stack workspace; only escapes are unsafe.
		if resolved := path.Clean("/workspace/" + source); resolved != "/workspace" && !strings.HasPrefix(resolved, "/workspace/") {
			return "a path outside the stack's workspace"
		}
		return ""
	}
	clean := path.Clean(source)
	switch base := path.Base(clean); base {
	case "docker.sock", "podman.sock", "containerd.sock":
		return "the container runtime socket (full control of the host)"
	}
	exact := map[string]string{
		"/":        "the host's entire filesystem",
		"/var":     "a directory that contains Docker's runtime and data",
		"/var/lib": "a directory that contains Docker's data",
		"/etc":     "the host's configuration directory (password hashes, SSH keys)",
	}
	if reason, ok := exact[clean]; ok {
		return reason
	}
	for _, prefix := range []struct{ path, reason string }{
		{"/var/run", "the host's runtime directory (Docker socket)"},
		{"/run", "the host's runtime directory (Docker socket)"},
		{"/proc", "the host's process table"},
		{"/sys", "the host's kernel interface"},
		{"/var/lib/docker", "Docker's data directory"},
		{"/root", "the root user's home directory"},
		{"/boot", "the host's boot files"},
		{"/etc/shadow", "the host's password hashes"},
		{"/etc/sudoers.d", "the host's sudo rules"},
		{"/etc/sudoers", "the host's sudo rules"},
		{"/etc/ssh", "the host's SSH keys"},
	} {
		if clean == prefix.path || strings.HasPrefix(clean, prefix.path+"/") {
			return prefix.reason
		}
	}
	return ""
}

// ─── what a deploy would change ──────────────────────────────────────────────

// serviceChange is one service whose definition differs between two versions.
type serviceChange struct {
	Name    string   `json:"service"`
	Changes []string `json:"changes"`
}

// RecreatePlan describes what deploying new content would do to a stack that
// currently runs old content.
type RecreatePlan struct {
	Baseline  string          `json:"baseline"` // what the comparison is against
	Created   []string        `json:"created"`
	Removed   []string        `json:"removed"`
	Recreated []serviceChange `json:"recreated"`
	Unchanged []string        `json:"unchanged"`

	fromRunning bool // the baseline is a deployed revision, not just the stored text
}

// setLikeKeys are service keys whose lists have no meaningful order.
var setLikeKeys = map[string]bool{
	"ports": true, "expose": true, "volumes": true, "tmpfs": true, "cap_add": true, "cap_drop": true, "dns": true,
	"dns_search": true, "extra_hosts": true, "devices": true, "security_opt": true, "profiles": true,
}

// ignoredForRecreate are keys Compose does not treat as a reason to recreate.
var ignoredForRecreate = map[string]bool{"depends_on": true, "scale": true, "profiles": true}

// canonicalService expands variables and normalises the many equivalent ways
// Compose lets the same thing be written, so two definitions can be compared.
func canonicalService(raw map[string]interface{}, env map[string]string) map[string]interface{} {
	out := map[string]interface{}{}
	for key, value := range raw {
		if ignoredForRecreate[key] {
			continue
		}
		out[key] = canonicalValue(key, expandValue(value, env))
	}
	return out
}

func expandValue(v interface{}, env map[string]string) interface{} {
	switch t := v.(type) {
	case string:
		out, _ := interpolate(t, env)
		return out
	case map[string]interface{}:
		m := make(map[string]interface{}, len(t))
		for k, item := range t {
			m[k] = expandValue(item, env)
		}
		return m
	case []interface{}:
		l := make([]interface{}, len(t))
		for i, item := range t {
			l[i] = expandValue(item, env)
		}
		return l
	}
	return v
}

func canonicalValue(key string, v interface{}) interface{} {
	switch key {
	case "environment", "labels":
		return keyValueMap(v)
	case "command", "entrypoint":
		if s, ok := v.(string); ok {
			return safetyShellSplit(s)
		}
	case "build":
		if s, ok := v.(string); ok {
			return map[string]interface{}{"context": s}
		}
	case "env_file":
		if s, ok := v.(string); ok {
			return []interface{}{s}
		}
	}
	if l, ok := v.([]interface{}); ok {
		items := make([]interface{}, len(l))
		for i, item := range l {
			items[i] = canonicalListItem(key, item)
		}
		if setLikeKeys[key] {
			sort.Slice(items, func(i, j int) bool { return jsonKey(items[i]) < jsonKey(items[j]) })
		}
		return items
	}
	if m, ok := v.(map[string]interface{}); ok {
		return m
	}
	switch v.(type) {
	case nil:
		return nil
	case string, int, int64, uint64, float64, bool:
		return scalarString(v)
	}
	return v
}

func canonicalListItem(key string, item interface{}) interface{} {
	switch t := item.(type) {
	case map[string]interface{}:
		return t
	default:
		return strings.TrimSpace(scalarString(t))
	}
}

func jsonKey(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// keyValueMap turns `environment`/`labels` written as a map or as KEY=VALUE
// list entries into one map. A bare KEY (taken from the environment) maps to nil.
func keyValueMap(v interface{}) interface{} {
	out := map[string]interface{}{}
	switch t := v.(type) {
	case map[string]interface{}:
		for k, item := range t {
			if item == nil {
				out[k] = nil
			} else {
				out[k] = scalarString(item)
			}
		}
	case []interface{}:
		for _, item := range t {
			k, val, found := strings.Cut(scalarString(item), "=")
			if found {
				out[k] = val
			} else {
				out[k] = nil
			}
		}
	default:
		return v
	}
	return out
}

// shellSplit splits a command string into words the way a shell would for the
// simple cases Compose files use (quotes group words).
func safetyShellSplit(s string) []interface{} {
	var words []interface{}
	var cur strings.Builder
	var quote rune
	started := false
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, started = r, true
		case r == ' ' || r == '\t' || r == '\n':
			if started || cur.Len() > 0 {
				words = append(words, cur.String())
				cur.Reset()
				started = false
			}
		default:
			cur.WriteRune(r)
			started = true
		}
	}
	if started || cur.Len() > 0 {
		words = append(words, cur.String())
	}
	if words == nil {
		words = []interface{}{}
	}
	return words
}

// diffServiceFields lists, in words, what differs between two canonical
// definitions of the same service. Only key names are reported, never values.
func diffServiceFields(oldDef, newDef map[string]interface{}) []string {
	keys := map[string]bool{}
	for k := range oldDef {
		keys[k] = true
	}
	for k := range newDef {
		keys[k] = true
	}
	changed := map[string]bool{}
	for k := range keys {
		if jsonKey(oldDef[k]) != jsonKey(newDef[k]) {
			changed[k] = true
		}
	}

	var out []string
	if changed["image"] || changed["build"] {
		out = append(out, "image")
	}
	if changed["command"] || changed["entrypoint"] {
		out = append(out, "command")
	}
	if changed["environment"] || changed["env_file"] {
		if names := changedKeyNames(oldDef["environment"], newDef["environment"]); len(names) > 0 {
			out = append(out, "environment: "+joinLimited(names, 5))
		} else {
			out = append(out, "environment")
		}
	}
	if changed["ports"] || changed["expose"] {
		out = append(out, "ports")
	}
	if changed["volumes"] || changed["tmpfs"] {
		out = append(out, "volumes")
	}
	var other []string
	for k := range changed {
		switch k {
		case "image", "build", "command", "entrypoint", "environment", "env_file", "ports", "expose", "volumes", "tmpfs":
		default:
			other = append(other, k)
		}
	}
	if len(other) > 0 {
		sort.Strings(other)
		out = append(out, "settings: "+joinLimited(other, 4))
	}
	return out
}

// changedKeyNames returns the names of environment variables that differ.
func changedKeyNames(oldEnv, newEnv interface{}) []string {
	a, _ := oldEnv.(map[string]interface{})
	b, _ := newEnv.(map[string]interface{})
	seen := map[string]bool{}
	var names []string
	for k, v := range a {
		if jsonKey(v) != jsonKey(b[k]) || !hasKey(b, k) {
			seen[k] = true
			names = append(names, k)
		}
	}
	for k := range b {
		if !seen[k] && !hasKey(a, k) {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	return names
}

func hasKey(m map[string]interface{}, k string) bool {
	_, ok := m[k]
	return ok
}

func joinLimited(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:limit], ", "), len(items)-limit)
}

// planRecreate compares an old and a new version of a stack definition and
// reports which services would be created, removed or recreated.
func safetyPlanRecreate(oldProj, newProj *safetyComposeProject, oldEnv, newEnv map[string]string, baseline string) *RecreatePlan {
	plan := &RecreatePlan{Baseline: baseline, Created: []string{}, Removed: []string{}, Recreated: []serviceChange{}, Unchanged: []string{}}
	for _, name := range newProj.Order {
		oldSvc, existed := oldProj.Services[name]
		if !existed {
			plan.Created = append(plan.Created, name)
			continue
		}
		oldDef, newDef := canonicalService(oldSvc, oldEnv), canonicalService(newProj.Services[name], newEnv)
		if jsonKey(oldDef) == jsonKey(newDef) {
			plan.Unchanged = append(plan.Unchanged, name)
			continue
		}
		plan.Recreated = append(plan.Recreated, serviceChange{Name: name, Changes: diffServiceFields(oldDef, newDef)})
	}
	for _, name := range oldProj.Order {
		if _, still := newProj.Services[name]; !still {
			plan.Removed = append(plan.Removed, name)
		}
	}
	return plan
}
