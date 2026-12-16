package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Posture severities, most serious first.
const (
	postureCritical = "critical"
	postureHigh     = "high"
	postureMedium   = "medium"
	postureLow      = "low"
	postureInfo     = "info"
)

// postureSeverityRank orders severities; unknown values rank below info.
func postureSeverityRank(s string) int {
	switch s {
	case postureCritical:
		return 4
	case postureHigh:
		return 3
	case postureMedium:
		return 2
	case postureLow:
		return 1
	case postureInfo:
		return 0
	}
	return -1
}

// RuleFacts is the input of a rule: the facts of whatever is being checked,
// plus the evaluation time for rules that depend on it. Exactly one of
// Container, Image and Host is set, matching the rule's category.
type RuleFacts struct {
	Container *ContainerFacts
	Image     *ImageFacts
	Host      *HostFacts
	Now       time.Time
}

// RuleHit is what a rule reports when its subject violates it. Detail is
// human readable and Evidence holds a few small facts; neither ever contains
// a secret value.
type RuleHit struct {
	Detail   string
	Evidence map[string]string
}

// FixSubject is what a rule's Fix gets to build a suggestion from.
type FixSubject struct {
	Container *ContainerFacts
	Image     *ImageFacts
	Host      *HostFacts
}

// FixSuggestion is a proposed remedy: an audited operation that can be run
// in place, or a link to the page where the change is made.
type FixSuggestion struct {
	Label       string            `json:"label"`
	Description string            `json:"description,omitempty"`
	OpID        string            `json:"op_id,omitempty"`
	Params      map[string]string `json:"params,omitempty"`
	URL         string            `json:"url,omitempty"`
}

// PostureRule is one check. The same structure serves the audit mode here and
// the future policy engine's enforce mode: a rule only says what is wrong with
// a set of facts, and the caller decides whether to report, block or fix.
type PostureRule struct {
	ID          string // stable, never reused: PH-001 ...
	Title       string
	Category    string // container, image or host
	Severity    string
	Weight      int // points the finding costs in the score
	Description string
	Remediation string
	Check       func(RuleFacts) *RuleHit
	Fix         func(FixSubject) *FixSuggestion
}

func containerRule(id, title, severity string, weight int, desc, remediation string, check func(*ContainerFacts) *RuleHit, fix func(FixSubject) *FixSuggestion) PostureRule {
	return PostureRule{
		ID: id, Title: title, Category: postureKindContainer, Severity: severity, Weight: weight,
		Description: desc, Remediation: remediation, Fix: fix,
		Check: func(f RuleFacts) *RuleHit {
			if f.Container == nil {
				return nil
			}
			return check(f.Container)
		},
	}
}

func imageRule(id, title, severity string, weight int, desc, remediation string, check func(*ImageFacts) *RuleHit, fix func(FixSubject) *FixSuggestion) PostureRule {
	return PostureRule{
		ID: id, Title: title, Category: postureKindImage, Severity: severity, Weight: weight,
		Description: desc, Remediation: remediation, Fix: fix,
		Check: func(f RuleFacts) *RuleHit {
			if f.Image == nil {
				return nil
			}
			return check(f.Image)
		},
	}
}

func hostRule(id, title, severity string, weight int, desc, remediation string, check func(*HostFacts, time.Time) *RuleHit) PostureRule {
	return PostureRule{
		ID: id, Title: title, Category: postureKindHost, Severity: severity, Weight: weight,
		Description: desc, Remediation: remediation,
		Check: func(f RuleFacts) *RuleHit {
			if f.Host == nil {
				return nil
			}
			return check(f.Host, f.Now)
		},
	}
}

// limitedList renders up to max items and counts the rest.
func limitedList(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:max], ", "), len(items)-max)
}

func accessWord(rw bool) string {
	if rw {
		return "read-write"
	}
	return "read-only"
}

// editFix points at the container editor, for changes that need a recreate.
func editFix(label, description string) func(FixSubject) *FixSuggestion {
	return func(s FixSubject) *FixSuggestion {
		if s.Container == nil || s.Container.ID == "" {
			return nil
		}
		return &FixSuggestion{Label: label, Description: description, URL: "/containers/" + s.Container.ShortID() + "/edit"}
	}
}

// suggestMemoryLimitMB proposes a limit of twice the live working set,
// rounded up to 64 MB, or a conservative 512 MB when there is no sample.
func suggestMemoryLimitMB(usedBytes int64) int {
	if usedBytes <= 0 {
		return 512
	}
	mb := int(usedBytes/(1<<20)) * 2
	mb = (mb + 63) / 64 * 64
	if mb < 128 {
		mb = 128
	}
	if mb > 1<<16 {
		mb = 1 << 16
	}
	return mb
}

func limitsFix(c *ContainerFacts, label, description string, params map[string]string) *FixSuggestion {
	if c == nil || c.ID == "" {
		return nil
	}
	params["container"] = c.ID
	return &FixSuggestion{Label: label, Description: description, OpID: "container.set_limits", Params: params}
}

// postureImageMaxAgeDays is how old an image may get before it is reported.
const postureImageMaxAgeDays = 180

// postureRules is the rule pack. IDs are part of the contract (accepted
// findings, attention keys and the policy engine refer to them) and must
// never change meaning.
var postureRules = []PostureRule{
	containerRule("PH-001", "Privileged container", postureCritical, 20,
		"A privileged container has every capability and access to all host devices; compromising it compromises the host.",
		"Remove privileged mode. Grant only the capabilities (cap_add) or devices the workload really needs.",
		func(c *ContainerFacts) *RuleHit {
			if !c.Privileged {
				return nil
			}
			return &RuleHit{Detail: "The container runs in privileged mode."}
		},
		editFix("Recreate without privileged mode", "Privileged mode cannot be removed from a running container.")),

	containerRule("PH-002", "Container runtime socket mounted", postureCritical, 20,
		"Access to the Docker socket is root on the host: the container can start privileged containers and read every other container's secrets.",
		"Remove the socket mount. If the workload needs the Docker API, put a socket proxy that allows only the required calls in front of it.",
		func(c *ContainerFacts) *RuleHit {
			var socks []string
			for _, m := range c.Mounts {
				if m.DockerSock {
					socks = append(socks, fmt.Sprintf("%s (%s)", m.Source, accessWord(m.RW)))
				}
			}
			if len(socks) == 0 {
				return nil
			}
			return &RuleHit{Detail: "Mounts " + limitedList(socks, 3) + ".", Evidence: map[string]string{"mounts": limitedList(socks, 5)}}
		},
		editFix("Recreate without the socket mount", "A mount cannot be removed from a running container.")),

	containerRule("PH-003", "Sensitive host path mounted", postureHigh, 10,
		"Mounting system directories such as /, /etc, /proc or /sys exposes the host's configuration, credentials and kernel interfaces to the container.",
		"Mount only the specific files or sub-directories the workload needs, read-only where possible.",
		func(c *ContainerFacts) *RuleHit {
			var paths []string
			for _, m := range c.Mounts {
				if m.Sensitive && !m.DockerSock {
					paths = append(paths, fmt.Sprintf("%s (%s)", m.Source, accessWord(m.RW)))
				}
			}
			if len(paths) == 0 {
				return nil
			}
			return &RuleHit{Detail: "Mounts " + limitedList(paths, 4) + ".", Evidence: map[string]string{"mounts": limitedList(paths, 8)}}
		},
		editFix("Recreate with narrower mounts", "A mount cannot be changed on a running container.")),

	containerRule("PH-004", "Container runs as root", postureMedium, 5,
		"A process running as uid 0 inside the container has far more room to do damage after a compromise than an unprivileged user.",
		"Set USER in the image or user: in the service definition to an unprivileged uid.",
		func(c *ContainerFacts) *RuleHit {
			if !c.RunsAsRoot {
				return nil
			}
			if strings.TrimSpace(c.User) == "" {
				return &RuleHit{Detail: "No user is configured, so the container runs as root."}
			}
			return &RuleHit{Detail: fmt.Sprintf("The container is configured to run as %q (root).", c.User)}
		},
		editFix("Recreate with a non-root user", "The user cannot be changed on a running container.")),

	containerRule("PH-005", "Dangerous capabilities added", postureHigh, 10,
		"Capabilities such as SYS_ADMIN, NET_ADMIN or SYS_PTRACE give a container powers that are close to root on the host.",
		"Drop all capabilities (cap_drop: [ALL]) and add back only what the workload requires.",
		func(c *ContainerFacts) *RuleHit {
			if len(c.DangerousCaps) == 0 {
				return nil
			}
			list := strings.Join(c.DangerousCaps, ", ")
			return &RuleHit{Detail: "Adds capabilities: " + list + ".", Evidence: map[string]string{"capabilities": list}}
		},
		editFix("Recreate with fewer capabilities", "Capabilities cannot be changed on a running container.")),

	containerRule("PH-006", "Additional capabilities added", postureLow, 1,
		"Every added capability widens what a compromised process can do.",
		"Drop all capabilities (cap_drop: [ALL]) and add back only what the workload requires.",
		func(c *ContainerFacts) *RuleHit {
			if len(c.OtherCaps) == 0 {
				return nil
			}
			list := strings.Join(c.OtherCaps, ", ")
			return &RuleHit{Detail: "Adds capabilities: " + list + ".", Evidence: map[string]string{"capabilities": list}}
		},
		editFix("Recreate with fewer capabilities", "Capabilities cannot be changed on a running container.")),

	containerRule("PH-007", "Shares host namespaces", postureHigh, 10,
		"Sharing the host's network, PID or IPC namespace removes the isolation between the container and the host's processes and network.",
		"Remove network_mode: host, pid: host and ipc: host, and publish only the ports the service needs.",
		func(c *ContainerFacts) *RuleHit {
			var shared []string
			if c.HostNetwork {
				shared = append(shared, "network")
			}
			if c.HostPID {
				shared = append(shared, "PID")
			}
			if c.HostIPC {
				shared = append(shared, "IPC")
			}
			if len(shared) == 0 {
				return nil
			}
			list := strings.Join(shared, ", ")
			return &RuleHit{Detail: "Shares the host " + list + " namespace.", Evidence: map[string]string{"namespaces": list}}
		},
		editFix("Recreate with private namespaces", "Namespaces cannot be changed on a running container.")),

	containerRule("PH-008", "No memory limit", postureMedium, 5,
		"Without a memory limit one runaway process can exhaust the host's RAM and get unrelated containers killed.",
		"Set a memory limit (docker update --memory, or mem_limit in the service definition).",
		func(c *ContainerFacts) *RuleHit {
			if !c.Active || c.MemoryLimit > 0 {
				return nil
			}
			return &RuleHit{Detail: "The container has no memory limit."}
		},
		func(s FixSubject) *FixSuggestion {
			if s.Container == nil {
				return nil
			}
			mb := suggestMemoryLimitMB(s.Container.MemUsageBytes)
			why := "A conservative starting point; adjust it to the workload."
			if s.Container.MemUsageBytes > 0 {
				why = "Twice the container's current memory use."
			}
			return limitsFix(s.Container, fmt.Sprintf("Set a %d MB memory limit", mb), why+" Applied in place, without a restart.", map[string]string{"memory_mb": fmt.Sprint(mb)})
		}),

	containerRule("PH-009", "No CPU limit", postureLow, 1,
		"Without a CPU limit a busy container can starve every other workload on the host.",
		"Set a CPU limit (docker update --cpus, or cpus in the service definition).",
		func(c *ContainerFacts) *RuleHit {
			if !c.Active || c.CPULimited {
				return nil
			}
			return &RuleHit{Detail: "The container has no CPU limit."}
		},
		func(s FixSubject) *FixSuggestion {
			return limitsFix(s.Container, "Limit to 1 CPU", "A starting point; raise it for CPU-heavy services. Applied in place, without a restart.", map[string]string{"cpus": "1"})
		}),

	containerRule("PH-010", "No PIDs limit", postureLow, 1,
		"Without a PIDs limit a fork bomb inside the container can exhaust the host's process table.",
		"Set a PIDs limit (docker update --pids-limit, or pids_limit in the service definition).",
		func(c *ContainerFacts) *RuleHit {
			if !c.Active || c.PidsLimit > 0 {
				return nil
			}
			return &RuleHit{Detail: "The container has no limit on the number of processes."}
		},
		func(s FixSubject) *FixSuggestion {
			return limitsFix(s.Container, "Limit to 1024 processes", "Generous for most services; thread-heavy runtimes may need more. Applied in place, without a restart.", map[string]string{"pids_limit": "1024"})
		}),

	containerRule("PH-011", "No healthcheck", postureLow, 2,
		"Without a healthcheck Docker only knows that the process is alive, not that the service works, so alerts and restarts cannot react to a hung service.",
		"Add a HEALTHCHECK to the image or a healthcheck: block to the service definition.",
		func(c *ContainerFacts) *RuleHit {
			if !c.Active || c.HasHealthcheck {
				return nil
			}
			return &RuleHit{Detail: "The container has no healthcheck."}
		},
		editFix("Recreate with a healthcheck", "A healthcheck cannot be added to a running container.")),

	containerRule("PH-012", "Floating image tag", postureMedium, 5,
		"The latest tag (or no tag) can point at different code tomorrow, so a restart can silently change what runs and cannot be rolled back reliably.",
		"Pin a specific version tag or, better, an image digest (image@sha256:...).",
		func(c *ContainerFacts) *RuleHit {
			if !c.FloatingTag {
				return nil
			}
			return &RuleHit{Detail: fmt.Sprintf("Image %s uses %s.", c.Image, c.FloatingReason)}
		},
		editFix("Recreate with a pinned image", "The image reference cannot be changed on a running container.")),

	containerRule("PH-013", "Secrets in environment variables", postureMedium, 5,
		"Environment variables are visible to anyone who can inspect the container and are inherited by every process in it.",
		"Use Docker secrets or a mounted file (the *_FILE convention) instead of literal values.",
		func(c *ContainerFacts) *RuleHit {
			if len(c.SecretEnv) == 0 {
				return nil
			}
			keys := make([]string, 0, len(c.SecretEnv))
			for _, h := range c.SecretEnv {
				keys = append(keys, h.Key)
			}
			list := limitedList(keys, 6)
			return &RuleHit{
				Detail:   "Variables that look like credentials: " + list + ". Their values were not read or stored.",
				Evidence: map[string]string{"variables": limitedList(keys, 12)},
			}
		},
		editFix("Recreate without literal secrets", "Environment cannot be changed on a running container.")),

	containerRule("PH-014", "Port published on all interfaces", postureMedium, 5,
		"A port bound to 0.0.0.0 is reachable from every network the host is attached to, including the internet when the host is public.",
		"Bind to 127.0.0.1 or a private interface (for example 127.0.0.1:8080:80) and put a reverse proxy or firewall in front.",
		func(c *ContainerFacts) *RuleHit {
			seen := map[string]bool{}
			var open []string
			for _, p := range c.Ports {
				if !p.AllInterfaces {
					continue
				}
				label := fmt.Sprintf("%s->%s", p.HostPort, p.Port)
				if !seen[label] {
					seen[label] = true
					open = append(open, label)
				}
			}
			if len(open) == 0 {
				return nil
			}
			return &RuleHit{Detail: "Published on all interfaces: " + limitedList(open, 5) + ".", Evidence: map[string]string{"ports": limitedList(open, 10)}}
		},
		editFix("Recreate with a restricted bind address", "Published ports cannot be changed on a running container.")),

	containerRule("PH-015", "Writable root filesystem", postureLow, 1,
		"A writable root filesystem lets an attacker drop and modify binaries inside the container.",
		"Run with a read-only root filesystem (read_only: true) and mount tmpfs or volumes where the service must write.",
		func(c *ContainerFacts) *RuleHit {
			if !c.Active || c.ReadonlyRootfs {
				return nil
			}
			return &RuleHit{Detail: "The root filesystem is writable."}
		},
		editFix("Recreate with a read-only filesystem", "The filesystem mode cannot be changed on a running container.")),

	containerRule("PH-016", "No restart policy on a service", postureLow, 2,
		"A service without a restart policy stays down after a crash or a host reboot until someone notices.",
		"Set a restart policy such as unless-stopped.",
		func(c *ContainerFacts) *RuleHit {
			if !c.Active || c.AutoRemove || !c.ServiceLike() {
				return nil
			}
			if c.RestartPolicy != "" && c.RestartPolicy != "no" {
				return nil
			}
			return &RuleHit{Detail: "The container publishes a port or defines a healthcheck but has restart policy \"no\"."}
		},
		func(s FixSubject) *FixSuggestion {
			if s.Container == nil || s.Container.ID == "" {
				return nil
			}
			return &FixSuggestion{
				Label: "Restart unless stopped", Description: "Applied in place, without a restart.",
				OpID: "container.set_restart_policy", Params: map[string]string{"container": s.Container.ID, "policy": "unless-stopped"},
			}
		}),

	containerRule("PH-017", "Container logs without rotation", postureMedium, 5,
		"The json-file log driver keeps every line forever unless max-size is set, which is a classic way for a chatty container to fill the disk.",
		"Set log options max-size and max-file on the container, or set them once in the daemon's log-opts.",
		func(c *ContainerFacts) *RuleHit {
			if !c.Active || c.LogDriver != "json-file" || c.LogRotation {
				return nil
			}
			return &RuleHit{Detail: "Logs use the json-file driver without a max-size."}
		},
		editFix("Recreate with log rotation", "Log options cannot be changed on a running container.")),

	containerRule("PH-018", "Security profile weakened", postureHigh, 10,
		"Disabling seccomp, AppArmor, SELinux labelling or masked system paths removes kernel protections that normally contain a compromised container.",
		"Remove the --security-opt override, or replace it with a custom profile that allows only what the workload needs.",
		func(c *ContainerFacts) *RuleHit {
			if len(c.Weakened) == 0 {
				return nil
			}
			list := strings.Join(c.Weakened, ", ")
			return &RuleHit{Detail: "Security options: " + list + ".", Evidence: map[string]string{"options": list}}
		},
		editFix("Recreate with default protections", "Security options cannot be changed on a running container.")),

	hostRule("PH-019", "Docker Engine past end of life", postureHigh, 10,
		"An engine release that no longer gets fixes accumulates known vulnerabilities.",
		"Upgrade Docker Engine to a supported release.",
		func(h *HostFacts, now time.Time) *RuleHit {
			lc, known := dockerEngineLifecycle(h.ServerVersion, now)
			if !known || !lc.Ended {
				return nil
			}
			when := "is no longer maintained"
			if !lc.EOL.IsZero() {
				when = "reached end of life on " + lc.EOL.Format("2006-01-02")
			}
			return &RuleHit{
				Detail:   fmt.Sprintf("Docker Engine %s (release %s) %s.", h.ServerVersion, lc.Cycle, when),
				Evidence: map[string]string{"version": h.ServerVersion},
			}
		}),

	hostRule("PH-020", "Daemon log default without rotation", postureMedium, 5,
		"With json-file as the default log driver and no max-size, every container's logs grow without bound. The daemon's own log-opts are not exposed by the API, so this is inferred from how its containers were created.",
		"Set \"log-opts\": {\"max-size\": \"10m\", \"max-file\": \"3\"} in /etc/docker/daemon.json and restart the daemon; recreate containers to pick it up.",
		func(h *HostFacts, _ time.Time) *RuleHit {
			if h.LoggingDriver != "json-file" || h.JSONFileContainers == 0 || h.JSONFileUnrotated != h.JSONFileContainers {
				return nil
			}
			return &RuleHit{Detail: fmt.Sprintf("The default logging driver is json-file and none of the %d containers using it has a max-size.", h.JSONFileContainers)}
		}),

	hostRule("PH-021", "Live restore disabled", postureLow, 2,
		"Without live-restore every container stops when the Docker daemon restarts, so an engine upgrade or crash takes all services down.",
		"Set \"live-restore\": true in /etc/docker/daemon.json (not available in swarm mode).",
		func(h *HostFacts, _ time.Time) *RuleHit {
			if h.LiveRestore || h.SwarmActive {
				return nil
			}
			return &RuleHit{Detail: "live-restore is disabled."}
		}),

	hostRule("PH-022", "Daemon not rootless and no user-namespace remapping", postureLow, 2,
		"When the daemon runs as root without user-namespace remapping, root inside a container is root on the host if it escapes.",
		"Consider rootless Docker, or enable userns-remap in /etc/docker/daemon.json.",
		func(h *HostFacts, _ time.Time) *RuleHit {
			if h.Rootless || h.UserNS {
				return nil
			}
			return &RuleHit{Detail: "The daemon runs as root without user-namespace remapping."}
		}),

	hostRule("PH-023", "Insecure registries configured", postureHigh, 10,
		"Registries listed as insecure are reached without certificate checks (or over plain HTTP), so images pulled from them can be tampered with in transit.",
		"Put TLS with a trusted certificate on the registry and remove it from insecure-registries.",
		func(h *HostFacts, _ time.Time) *RuleHit {
			if len(h.InsecureRegistries) == 0 {
				return nil
			}
			list := limitedList(h.InsecureRegistries, 5)
			return &RuleHit{Detail: "Insecure registries: " + list + ".", Evidence: map[string]string{"registries": list}}
		}),

	hostRule("PH-024", "Docker API exposed over TCP without TLS", postureCritical, 20,
		"Anyone who can reach an unauthenticated Docker TCP port has root on the host.",
		"Stop listening on TCP, or require mutual TLS (tlsverify) and restrict the port with a firewall.",
		func(h *HostFacts, _ time.Time) *RuleHit {
			if len(h.APIExposure) == 0 {
				return nil
			}
			list := limitedList(h.APIExposure, 3)
			return &RuleHit{Detail: "The daemon reports: " + list + ".", Evidence: map[string]string{"listeners": list}}
		}),

	imageRule("PH-025", "Image has critical vulnerabilities", postureCritical, 20,
		"The latest scan found vulnerabilities rated critical in the packages this image ships.",
		"Update to a patched tag, rebuild on a patched base image, or replace the image, then scan again.",
		func(i *ImageFacts) *RuleHit {
			if !i.Scanned || i.Critical == 0 {
				return nil
			}
			return &RuleHit{
				Detail:   fmt.Sprintf("%d critical and %d high vulnerabilities in the scan of %s.", i.Critical, i.High, i.ScannedAt.Format("2006-01-02")),
				Evidence: map[string]string{"critical": fmt.Sprint(i.Critical), "high": fmt.Sprint(i.High)},
			}
		},
		func(s FixSubject) *FixSuggestion {
			return &FixSuggestion{Label: "Review the scan", URL: "/scans"}
		}),

	imageRule("PH-026", "Image has high vulnerabilities", postureHigh, 10,
		"The latest scan found vulnerabilities rated high in the packages this image ships.",
		"Update to a patched tag or rebuild on a patched base image, then scan again.",
		func(i *ImageFacts) *RuleHit {
			if !i.Scanned || i.High == 0 {
				return nil
			}
			return &RuleHit{
				Detail:   fmt.Sprintf("%d high vulnerabilities in the scan of %s.", i.High, i.ScannedAt.Format("2006-01-02")),
				Evidence: map[string]string{"high": fmt.Sprint(i.High)},
			}
		},
		func(s FixSubject) *FixSuggestion {
			return &FixSuggestion{Label: "Review the scan", URL: "/scans"}
		}),

	imageRule("PH-027", "Image never scanned", postureLow, 2,
		"An image without a scan result may carry known vulnerabilities nobody has looked at.",
		"Run a vulnerability scan, or enable scheduled or automatic scans.",
		func(i *ImageFacts) *RuleHit {
			if i.Scanned {
				return nil
			}
			if i.ScanFailed {
				return &RuleHit{Detail: "The last vulnerability scan of this image failed."}
			}
			return &RuleHit{Detail: "No vulnerability scan exists for this image."}
		},
		func(s FixSubject) *FixSuggestion {
			return &FixSuggestion{Label: "Open scans", URL: "/scans"}
		}),

	imageRule("PH-028", "Image is old", postureLow, 2,
		fmt.Sprintf("Images built more than %d days ago have usually missed base-image and library security updates.", postureImageMaxAgeDays),
		"Pull or rebuild the image to pick up current updates.",
		func(i *ImageFacts) *RuleHit {
			if i.AgeDays < postureImageMaxAgeDays {
				return nil
			}
			return &RuleHit{Detail: fmt.Sprintf("The image was built %d days ago.", i.AgeDays), Evidence: map[string]string{"age_days": fmt.Sprint(i.AgeDays)}}
		},
		func(s FixSubject) *FixSuggestion {
			return &FixSuggestion{Label: "Open images", URL: "/images"}
		}),
}

var postureRuleIndex = func() map[string]*PostureRule {
	idx := make(map[string]*PostureRule, len(postureRules))
	for i := range postureRules {
		idx[postureRules[i].ID] = &postureRules[i]
	}
	return idx
}()

// postureRuleByID returns a registered rule, or nil.
func postureRuleByID(id string) *PostureRule { return postureRuleIndex[id] }

// postureRulesFor lists the rules of one category in ID order.
func postureRulesFor(category string) []*PostureRule {
	var out []*PostureRule
	for i := range postureRules {
		if postureRules[i].Category == category {
			out = append(out, &postureRules[i])
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
