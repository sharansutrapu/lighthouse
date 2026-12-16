package main

import (
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/distribution/reference"
)

// Runtime detections watch the Docker event stream for changes that bypass or
// weaken LightHouse: privileged or socket-mounting containers, containers
// created or entered outside LightHouse, public ports appearing, the platform
// container being altered, restart storms. Each rule carries a MITRE ATT&CK for
// Containers technique id. This file holds the rule table and the pure helpers
// (event parsing, registry matching, sliding windows); feat_posture_detect_engine.go
// turns events into candidates and feat_posture_detect_audit.go decides, from the
// audit log, whether LightHouse itself did the thing.

// DetectionRule describes one detection.
type DetectionRule struct {
	ID          string
	Title       string
	Mitre       string
	Severity    string
	Description string
}

var detectionRules = []DetectionRule{
	{"DR-001", "Privileged container created", "T1611", postureCritical,
		"A container was created in privileged mode, which gives it every capability and host device access."},
	{"DR-002", "Container runtime socket mounted into a new container", "T1611", postureCritical,
		"A new container mounts the Docker (or another runtime) socket, which is root on the host."},
	{"DR-003", "Container created outside LightHouse", "T1610", postureMedium,
		"A container appeared that LightHouse did not create: no audit entry, stack or managed label accounts for it."},
	{"DR-004", "Out-of-band docker exec", "T1609", postureHigh,
		"Someone ran a command inside a container without going through LightHouse's shell, file explorer or API."},
	{"DR-005", "Image from a registry outside the allow-list", "T1610", postureHigh,
		"An image was pulled, or a container created, from a registry that is not on the configured allow-list."},
	{"DR-006", "New port published on all interfaces", "T1610", postureMedium,
		"A container that kept its name was recreated with a port bound to 0.0.0.0 that it did not publish before."},
	{"DR-007", "Container shares the host network or PID namespace", "T1611", postureHigh,
		"A new container shares the host's network, PID or IPC namespace."},
	{"DR-008", "Sensitive host path mounted into a new container", "T1611", postureHigh,
		"A new container mounts a system directory such as /, /etc, /proc or /sys."},
	{"DR-009", "LightHouse container altered", "T1562", postureHigh,
		"The container LightHouse runs in was stopped, killed, updated, renamed or removed."},
	{"DR-010", "Restart storm", "T1499", postureMedium,
		"A container started or died at least five times within five minutes."},
}

var detectionRuleIndex = func() map[string]*DetectionRule {
	idx := make(map[string]*DetectionRule, len(detectionRules))
	for i := range detectionRules {
		idx[detectionRules[i].ID] = &detectionRules[i]
	}
	return idx
}()

func detectionRuleByID(id string) *DetectionRule { return detectionRuleIndex[id] }

var mitreNames = map[string]string{
	"T1499": "Endpoint Denial of Service",
	"T1562": "Impair Defenses",
	"T1609": "Container Administration Command",
	"T1610": "Deploy Container",
	"T1611": "Escape to Host",
}

func mitreName(id string) string { return mitreNames[id] }

func mitreURL(id string) string {
	if _, ok := mitreNames[id]; !ok {
		return ""
	}
	return "https://attack.mitre.org/techniques/" + url.PathEscape(id) + "/"
}

// Correlation windows around an event: how far from it an audit entry may be
// and still count as LightHouse having done the thing.
const (
	createCorrelationWindow = 30 * time.Second
	execCorrelationWindow   = 10 * time.Second
	pullCorrelationWindow   = 30 * time.Second
	alterCorrelationWindow  = 10 * time.Second

	restartStormWindow    = 5 * time.Minute
	restartStormThreshold = 5
)

// corrKind says which audit entries can account for a candidate.
type corrKind int

const (
	corrNone corrKind = iota
	corrCreate
	corrExec
	corrPull
	corrAlter
)

// containerAliases returns the names a container ID has been seen under.
type containerAliases func(idPrefix string) []string

// detectionCandidate is a rule match waiting to be published. Rules that
// depend on whether LightHouse did the thing carry a correlation kind and a
// window: the candidate is held until the audit log for the whole window is
// complete, then published (or dropped, for out-of-band rules) by
// resolveCandidate.
type detectionCandidate struct {
	Rule        *DetectionRule
	SubjectKind string
	Subject     string
	Image       string
	Summary     string
	Evidence    map[string]string
	At          time.Time

	Corr             corrKind
	ContainerID      string
	Project          string
	Window           time.Duration
	OnlyUnattributed bool

	aliases containerAliases // set when the candidate is resolved
}

// execInfo is a parsed exec_create / exec_start event.
type execInfo struct {
	Phase   string // "create" or "start"
	Command string
}

// parseExecAction parses a Docker exec event action such as
// "exec_create: /bin/sh -c ls" (the action carries the command line).
func parseExecAction(action string) (execInfo, bool) {
	for _, phase := range []string{"create", "start"} {
		prefix := "exec_" + phase
		if action != prefix && !strings.HasPrefix(action, prefix+":") {
			continue
		}
		cmd := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(action, prefix), ":"))
		return execInfo{Phase: phase, Command: cmd}, true
	}
	return execInfo{}, false
}

// execBinary reduces a command line to the program name, which is all a
// detection keeps: arguments often carry credentials.
func execBinary(command string) (string, int) {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return "", 0
	}
	bin := fields[0]
	if len(bin) > 80 {
		bin = bin[:80]
	}
	return bin, len(fields) - 1
}

// healthcheckExecCommand renders the command line Docker reports for a
// healthcheck probe of the given Test (see Config.Healthcheck), so probes can
// be told apart from a person's exec: the daemon runs healthchecks as execs
// and emits exec events for them. shell is the container's Config.Shell.
func healthcheckExecCommand(test, shell []string) string {
	if len(test) < 2 {
		return ""
	}
	switch strings.ToUpper(test[0]) {
	case "CMD":
		return strings.Join(test[1:], " ")
	case "CMD-SHELL":
		if len(shell) == 0 {
			shell = []string{"/bin/sh", "-c"}
		}
		return strings.Join(append(append([]string{}, shell...), test[1]), " ")
	}
	return ""
}

// registryHost returns the registry domain of an image reference
// ("nginx" is docker.io), or "" when the reference is not parseable or is an
// image ID.
func registryHost(ref string) string {
	ref = strings.TrimSpace(ref)
	if imageIDRef.MatchString(ref) {
		return ""
	}
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return ""
	}
	return strings.ToLower(reference.Domain(named))
}

// registryAllowed reports whether host matches an allow-list entry: an exact
// host[:port], or "*.example.com" for any subdomain. docker.io and
// index.docker.io are the same registry.
func registryAllowed(host string, allow []string) bool {
	canon := func(h string) string {
		if h == "index.docker.io" || h == "registry-1.docker.io" {
			return "docker.io"
		}
		return h
	}
	host = canon(strings.ToLower(host))
	for _, entry := range allow {
		entry = canon(strings.ToLower(strings.TrimSpace(entry)))
		switch {
		case entry == "":
		case strings.HasPrefix(entry, "*."):
			if strings.HasSuffix(host, entry[1:]) {
				return true
			}
		case entry == host:
			return true
		}
	}
	return false
}

var registryEntry = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9.\-]*[a-z0-9])?(:[0-9]{1,5})?$`)

const (
	registryAllowlistKey  = "detections.registry_allowlist"
	maxRegistryAllowlist  = 50
	maxRegistryEntryChars = 253
)

// parseRegistryAllowlist splits the stored setting (comma or newline
// separated) into entries.
func parseRegistryAllowlist(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ' ' }) {
		if p := strings.ToLower(strings.TrimSpace(part)); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// restartWindow counts start and die events of one container in a sliding window.
type restartWindow struct {
	starts []time.Time
	dies   []time.Time
}

func prune(times []time.Time, newest time.Time) []time.Time {
	cut := newest.Add(-restartStormWindow)
	kept := times[:0]
	for _, t := range times {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	return kept
}

// add records an event ("start" or "die") and reports whether the container
// has reached the restart-storm threshold; the window is then cleared so the
// next storm needs a fresh run of events.
func (w *restartWindow) add(action string, at time.Time) (starts, dies int, storm bool) {
	switch action {
	case "start":
		w.starts = append(w.starts, at)
	case "die":
		w.dies = append(w.dies, at)
	}
	w.starts, w.dies = prune(w.starts, at), prune(w.dies, at)
	starts, dies = len(w.starts), len(w.dies)
	if starts >= restartStormThreshold || dies >= restartStormThreshold {
		w.starts, w.dies = nil, nil
		return starts, dies, true
	}
	return starts, dies, false
}

// scannerImageRepo is the repository of the vulnerability scanner LightHouse
// runs as short-lived containers with the Docker socket mounted.
const scannerImageRepo = "docker.io/aquasec/trivy"

// imageRepository returns the registry and path of a reference without its tag
// or digest ("docker.io/aquasec/trivy"), or "" when it cannot be parsed.
func imageRepository(ref string) string {
	named, err := reference.ParseNormalizedNamed(strings.TrimSpace(ref))
	if err != nil {
		return ""
	}
	return strings.ToLower(reference.Domain(named) + "/" + reference.Path(named))
}

// isScannerImage reports whether ref is the vulnerability scanner image
// (aquasec/trivy, or the repository TRIVY_IMAGE points at).
func isScannerImage(ref string) bool {
	repo := imageRepository(ref)
	if repo == "" {
		return false
	}
	if repo == scannerImageRepo {
		return true
	}
	if custom := strings.TrimSpace(os.Getenv("TRIVY_IMAGE")); custom != "" {
		return repo == imageRepository(custom)
	}
	return false
}

// lighthouseManagedLabel is the label LightHouse (or anything cooperating with
// it) can put on containers it manages, to account for them without an audit
// entry.
const lighthouseManagedLabel = "lighthouse.managed"

func hasManagedLabel(labels map[string]string) bool {
	v, ok := labels[lighthouseManagedLabel]
	return ok && !strings.EqualFold(strings.TrimSpace(v), "false")
}
