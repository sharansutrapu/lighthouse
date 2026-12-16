package main

import (
	"fmt"
	"regexp"
	"strings"
)

// Error explainer: maps the error text Docker, Docker Compose and registries
// produce onto a cause and a fix in plain language. Rules are tried in order and
// the first match wins, so the list runs from root causes (daemon down, disk
// full) to symptoms, and from specific patterns to generic ones.

// Explanation is a plain-language reading of a Docker or Compose error.
type safetyExplanation struct {
	Code     string `json:"code"`
	Title    string `json:"title"`
	Cause    string `json:"cause"`
	Fix      string `json:"fix"`
	Severity string `json:"severity"` // "critical", "high", "medium" or "low": how much it stops
}

type explainRule struct {
	code     string
	severity string
	match    *regexp.Regexp
	// extract pulls short details (a port, an image) out of the error text;
	// extractText pulls a free-text message, which keeps its spaces.
	extract     map[string][]*regexp.Regexp
	extractText map[string][]*regexp.Regexp
	explain     func(v map[string]string) (title, cause, fix string)
}

const maxExplainInput = 64 << 10

func ci(pattern string) *regexp.Regexp { return regexp.MustCompile(`(?is)` + pattern) }

// ExplainDockerError returns an explanation for text, or nil when nothing in
// the table recognises it. Only short, character-restricted fragments of the
// text (a port, an image name) are echoed back, never URLs or credentials.
func ExplainDockerError(text string) *safetyExplanation {
	text = boundExplainInput(text)
	if strings.TrimSpace(text) == "" {
		return nil
	}
	for _, rule := range explainRules {
		if !rule.match.MatchString(text) {
			continue
		}
		values := make(map[string]string, len(rule.extract)+len(rule.extractText))
		for name, patterns := range rule.extract {
			values[name] = firstCapture(text, patterns, cleanCapture)
		}
		for name, patterns := range rule.extractText {
			values[name] = firstCapture(text, patterns, cleanMessage)
		}
		title, cause, fix := rule.explain(values)
		return &safetyExplanation{Code: rule.code, Title: title, Cause: cause, Fix: fix, Severity: rule.severity}
	}
	return nil
}

// withExplanation adds an "explanation" entry to a failure response when text
// matches a known error, leaving the existing fields as they are.
func withExplanation(body map[string]interface{}, text string) map[string]interface{} {
	if e := ExplainDockerError(text); e != nil {
		body["explanation"] = e
	}
	return body
}

// boundExplainInput keeps the head and the tail of very long output: Compose
// prints validation errors first and runtime errors last.
func boundExplainInput(text string) string {
	if len(text) <= maxExplainInput {
		return text
	}
	return text[:maxExplainInput/4] + "\n" + text[len(text)-maxExplainInput*3/4:]
}

func firstCapture(text string, patterns []*regexp.Regexp, clean func(string) string) string {
	for _, p := range patterns {
		if m := p.FindStringSubmatch(text); len(m) > 1 {
			if v := clean(m[1]); v != "" {
				return v
			}
		}
	}
	return ""
}

var captureJunk = regexp.MustCompile(`[^\w./:@+\-=,\[\]]`)

// cleanCapture makes a fragment of error text safe to echo: it drops anything
// that looks like a URL (which can carry credentials), removes unusual
// characters and caps the length.
func cleanCapture(s string) string {
	s = strings.Trim(strings.TrimSpace(s), "\"'`.,;:()")
	if strings.Contains(s, "://") {
		return ""
	}
	s = captureJunk.ReplaceAllString(s, "")
	if len(s) > 100 {
		s = s[:100]
	}
	return s
}

var (
	logLevelPrefix  = regexp.MustCompile(`(?i)^(?:warn|error|info)\[\d+\]\s*`)
	urlUserinfo     = regexp.MustCompile(`://[^/@\s]+@`)
	composeFilePath = regexp.MustCompile(`(?:[A-Za-z]:)?[\\/][^\s:]*docker-compose[^\s:]*\.ya?ml:?\s*`)
)

// cleanMessage prepares one line of compose output for display: no file
// system paths of the LightHouse host, no URL credentials, bounded length.
func cleanMessage(s string) string {
	s = strings.TrimSpace(s)
	s = composeFilePath.ReplaceAllString(s, "")
	s = urlUserinfo.ReplaceAllString(s, "://")
	s = strings.TrimSpace(logLevelPrefix.ReplaceAllString(s, ""))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

func pick(value, with, without string) string {
	if value == "" {
		return without
	}
	return fmt.Sprintf(with, value)
}

// portPattern matches the host part of "0.0.0.0:8080", "[::]:8080" or ":::8080".
const hostPortPrefix = `(?:\[[0-9a-f:.]*\]|[0-9a-f.:]*?)`

var explainRules = []explainRule{
	{
		code: "socket_permission", severity: "high",
		match: ci(`permission denied while trying to connect to the docker daemon socket|dial unix [^\s]*\.sock: connect: permission denied|got permission denied[^\n]{0,60}docker`),
		explain: func(map[string]string) (string, string, string) {
			return "Permission denied on the Docker socket",
				"The account that runs LightHouse is not allowed to use the Docker socket (/var/run/docker.sock).",
				"Add that account to the docker group, or start the LightHouse container with --group-add for the socket's group id, then restart LightHouse. Do not make the socket world-writable."
		},
	},
	{
		code: "daemon_unreachable", severity: "critical",
		match: ci(`cannot connect to the docker daemon|is the docker daemon running|couldn't connect to docker daemon|error during connect:|dial unix [^\s]*\.sock: connect: (?:no such file or directory|connection refused)|docker daemon is not running`),
		explain: func(map[string]string) (string, string, string) {
			return "LightHouse cannot reach the Docker daemon",
				"The Docker engine is not running, is restarting, or its socket is not available to LightHouse (not mounted, or a different path).",
				"Check that the Docker service is running on the host (for example systemctl status docker). If LightHouse itself runs in a container, make sure /var/run/docker.sock is mounted into it, then try again."
		},
	},
	{
		code: "disk_full", severity: "critical",
		match: ci(`no space left on device|disk quota exceeded`),
		explain: func(map[string]string) (string, string, string) {
			return "The host is out of disk space",
				"Docker could not write because the disk that holds its data (usually /var/lib/docker) is full. Images, stopped containers, build cache, unused volumes and unbounded container logs add up over time.",
				"Free space first: open Disk Reclaim on the dashboard (or run docker system df) to see what takes space, remove unused images, stopped containers and build cache, and put a size limit on chatty container logs. Then retry."
		},
	},
	{
		code: "port_in_use", severity: "medium",
		match: ci(`port is already allocated|address already in use|ports are not available|only one usage of each socket address|failed to bind host port`),
		extract: map[string][]*regexp.Regexp{"port": {
			ci(`bind for ` + hostPortPrefix + `:(\d{1,5}) failed`),
			ci(`listen (?:tcp|udp)[46]? ` + hostPortPrefix + `:(\d{1,5}):`),
			ci(`failed to bind host port for ` + hostPortPrefix + `:(\d{1,5})[:/]`),
			ci(`exposing port (?:tcp|udp) ` + hostPortPrefix + `:(\d{1,5})`),
		}},
		explain: func(v map[string]string) (string, string, string) {
			port := v["port"]
			return pick(port, "Host port %s is already in use", "A host port is already in use"),
				"Another container, or a program on the host, is already listening on that port, so Docker cannot publish it.",
				"Choose a different host port (the left side of a mapping such as 8080:80) or stop whatever uses it. " +
					pick(port, "docker ps --filter publish=%s lists containers publishing it; ss -ltnp on the host shows other programs.",
						"docker ps lists the published ports of running containers; ss -ltnp on the host shows other programs.")
		},
	},
	{
		code: "name_conflict", severity: "medium",
		match:   ci(`conflict\.\s+the (?:container )?name "/?[^"]{1,128}" is already in use|the container name "/?[^"]{1,128}" is already in use`),
		extract: map[string][]*regexp.Regexp{"name": {ci(`the (?:container )?name "/?([^"]{1,128})" is already in use`)}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["name"], `A container named "%s" already exists`, "A container with that name already exists"),
				"Container names are unique on a host. A container with this name exists already, running or stopped, often left behind by an earlier attempt or created outside the stack.",
				"Remove or rename the old container (docker rm <name>), or choose another name. In a compose file, check for a container_name that another container already uses."
		},
	},
	{
		code: "network_exists", severity: "medium",
		match:   ci(`network with name [^\s]+ already exists`),
		extract: map[string][]*regexp.Regexp{"name": {ci(`network with name ([^\s]+) already exists`)}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["name"], `A network named "%s" already exists`, "A network with that name already exists"),
				"A network with this name was created earlier, by another stack or by hand, and Docker will not create a second one.",
				"Reuse the existing network by declaring it external: true in the compose file, or choose a different network name. Remove the old one only if nothing uses it."
		},
	},
	{
		code: "network_pool_overlap", severity: "medium",
		match: ci(`pool overlaps with other one on this address space|all predefined address pools have been fully subnetted`),
		explain: func(map[string]string) (string, string, string) {
			return "The network's IP range overlaps with another network",
				"Docker cannot create the network because its subnet clashes with an existing Docker network or the host's own network, or no free address range is left.",
				"Give the network an explicit, unused subnet in the compose file, or remove an unused network that overlaps (docker network ls, then docker network inspect <name>)."
		},
	},
	{
		code: "registry_rate_limit", severity: "medium",
		match: ci(`toomanyrequests|pull rate limit`),
		explain: func(map[string]string) (string, string, string) {
			return "The registry is rate-limiting image pulls",
				"Docker Hub limits how many images an anonymous or free account may pull from one address in six hours.",
				"Add Docker Hub credentials under Registries to raise the limit, wait and retry, or mirror the image to a registry you control."
		},
	},
	{
		code: "pull_denied", severity: "high",
		match:   ci(`pull access denied for|requested access to the resource is denied|unauthorized: (?:authentication required|incorrect username or password)|denied: requested access|insufficient_scope|(?:head|get) "https?://[^"]+": (?:denied|unauthorized)`),
		extract: map[string][]*regexp.Regexp{"image": {ci(`pull access denied for ([^\s,]+)`)}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["image"], "Docker was denied access to image %s", "Docker was denied access to the image"),
				"The registry refused the pull. Either the image name is misspelled or does not exist (registries answer \"denied\" for both), or the image is private and no valid credentials are configured.",
				"Check the image name and tag. For a private image, add the registry's credentials under Registries (or run docker login on the host) and try again."
		},
	},
	{
		code: "platform_missing", severity: "high",
		match:   ci(`no matching manifest for [a-z0-9/._-]+ in the manifest list entries`),
		extract: map[string][]*regexp.Regexp{"platform": {ci(`no matching manifest for ([a-z0-9/._-]+) in the manifest list entries`)}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["platform"], "This image has no build for %s", "This image has no build for this CPU"),
				"The image's manifest list does not include this host's CPU architecture, so Docker has nothing it can run.",
				"Use an image that publishes your architecture (compare the tags on the registry) or build it for this CPU. To run an image for another architecture, install QEMU emulation and set platform: in the compose file; it will be slower."
		},
	},
	{
		code: "platform_mismatch", severity: "medium",
		match: ci(`requested image's platform \([^)]+\) does not match the detected host platform`),
		extract: map[string][]*regexp.Regexp{
			"image": {ci(`requested image's platform \(([^)]+)\)`)},
			"host":  {ci(`detected host platform \(([^)]+)\)`)},
		},
		explain: func(v map[string]string) (string, string, string) {
			title := "The image is built for a different CPU than this host"
			if v["image"] != "" && v["host"] != "" {
				title = fmt.Sprintf("The image is built for %s but this host is %s", v["image"], v["host"])
			}
			return title,
				"Docker found only an image for another CPU architecture. It may start under emulation, run very slowly, or fail with an exec format error.",
				"Pick a multi-architecture image or one built for this CPU. If emulation is intended, install QEMU/binfmt and set platform: explicitly."
		},
	},
	{
		code: "manifest_unknown", severity: "high",
		match:   ci(`manifest for [^\s]+ not found|manifest unknown|no such manifest`),
		extract: map[string][]*regexp.Regexp{"image": {ci(`manifest for ([^\s]+) not found`)}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["image"], "The image tag %s does not exist", "The image tag does not exist"),
				"The registry has no such tag (\"manifest unknown\"): the tag is misspelled, was deleted, or has not been published yet.",
				"Look the tag up on the registry and correct it in the compose file or container settings. Prefer pinned, published versions over tags that come and go."
		},
	},
	{
		code: "image_missing", severity: "high",
		match:   ci(`unable to find image '[^']+' locally|no such image:? ?[^\s]+`),
		extract: map[string][]*regexp.Regexp{"image": {ci(`unable to find image '([^']+)' locally`), ci(`no such image:? ?([^\s]+)`)}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["image"], "Image %s is not available", "The image is not available"),
				"The image is not stored on this host and could not be pulled.",
				"Pull it by hand (docker pull <image>) to see the underlying registry error, check the spelling, and make sure the host can reach the registry."
		},
	},
	{
		code: "exec_format", severity: "high",
		match: ci(`exec format error`),
		explain: func(map[string]string) (string, string, string) {
			return "The image was built for a different CPU architecture",
				"The program the container tried to start cannot run on this CPU (for example an arm64 image on an amd64 host), or it is a script without a valid #! line or with Windows line endings.",
				"Pull the image for this CPU (docker image inspect --format '{{.Architecture}}' <image> shows what you have), use a multi-architecture image, or install QEMU emulation and set platform: in the compose file. For scripts, check the #! line and use LF line endings."
		},
	},
	{
		code: "oom_killed", severity: "high",
		match: ci(`\boomkilled\b|oom-kill|out of memory|cannot allocate memory|killed process \d+`),
		explain: func(map[string]string) (string, string, string) {
			return "The container ran out of memory",
				"The kernel's out-of-memory killer stopped a process because the container reached its memory limit, or the host ran out of RAM.",
				"Raise the container's memory limit (Resource Tuning), reduce the application's memory use, or move it to a host with more RAM. docker stats shows current usage."
		},
	},
	{
		code: "exit_137", severity: "medium",
		match: ci(`exit(?:ed)?(?: with)?(?: status| code)? 137\b|exited \(137\)|non-zero code: 137`),
		explain: func(map[string]string) (string, string, string) {
			return "The container was killed (exit code 137)",
				"Exit code 137 means SIGKILL. Most often it is the out-of-memory killer; it also happens when a container ignores the stop signal until the timeout or is stopped with docker kill.",
				"Check docker inspect <name> --format '{{.State.OOMKilled}}'. If it says true, raise the memory limit. Otherwise find out who stopped it (docker events, LightHouse audit log)."
		},
	},
	{
		code: "network_not_found", severity: "high",
		match: ci(`network [^\s]+ (?:declared as external, but )?(?:could not be found|not found)|no such network:? ?[^\s]+`),
		extract: map[string][]*regexp.Regexp{"network": {
			ci(`network ([^\s]+) declared as external`),
			ci(`no such network:? ?([^\s]+)`),
			ci(`network ([^\s]+) not found`),
		}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["network"], "Network %s does not exist", "A network does not exist"),
				"The compose file or container refers to a network that was never created or has been removed. This is common for networks declared external: true.",
				"Create the network (docker network create <name>) or remove external: true so the stack creates it itself."
		},
	},
	{
		code: "volume_not_found", severity: "high",
		match:   ci(`no such volume:? ?[^\s]+|volume [^\s]+ declared as external, but could not be found`),
		extract: map[string][]*regexp.Regexp{"volume": {ci(`no such volume:? ?([^\s]+)`), ci(`volume ([^\s]+) declared as external`)}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["volume"], "Volume %s does not exist", "A volume does not exist"),
				"The compose file refers to a volume declared external: true that was never created, or it has been deleted.",
				"Create the volume (docker volume create <name>) or remove external: true so the stack creates it."
		},
	},
	{
		code: "volume_in_use", severity: "medium",
		match: ci(`volume is in use`),
		explain: func(map[string]string) (string, string, string) {
			return "The volume is still in use",
				"A container, running or stopped, still has the volume mounted, so Docker will not remove it.",
				"Remove or stop the containers that mount it first (docker ps -a --filter volume=<name>), then delete the volume."
		},
	},
	{
		code: "network_in_use", severity: "medium",
		match: ci(`has active endpoints`),
		explain: func(map[string]string) (string, string, string) {
			return "The network still has containers attached",
				"Docker will not remove a network while containers are connected to it.",
				"Stop and remove the containers on the network, or disconnect them (docker network disconnect), then remove the network."
		},
	},
	{
		code: "image_in_use", severity: "medium",
		match: ci(`image is being used by (?:running|stopped) container|unable to delete [^\s]+ \(must be forced\)|image is referenced in multiple repositories`),
		explain: func(map[string]string) (string, string, string) {
			return "The image is still in use",
				"A container (running or stopped), or another tag, still refers to the image.",
				"Remove the containers that use it first, or untag it instead of deleting. Forcing the removal is only needed for tags shared with other repositories."
		},
	},
	{
		code: "container_running", severity: "low",
		match: ci(`cannot remove a running container|stop the container before attempting removal or force remove`),
		explain: func(map[string]string) (string, string, string) {
			return "The container is still running",
				"A running container cannot be removed without stopping it.",
				"Stop it first, or remove it with force if you accept that it is killed."
		},
	},
	{
		code: "bind_path_missing", severity: "medium",
		match: ci(`bind source path does not exist|mounts denied|is not shared from the host|error while creating mount source path`),
		extract: map[string][]*regexp.Regexp{"path": {
			ci(`bind source path does not exist: ([^\s]+)`),
			ci(`error while creating mount source path '([^']+)'`),
			ci(`the path ([^\s]+) is not shared from the host`),
		}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["path"], "The host path %s does not exist", "A host path to mount does not exist"),
				"A bind mount points at a file or folder that is missing on the Docker host, and Docker does not create it for you.",
				"Create the path on the host (mkdir -p <path>), correct it in the compose file, or use a named volume instead. Relative paths are resolved inside the stack's workspace on the LightHouse host."
		},
	},
	{
		code: "invalid_image_ref", severity: "high",
		match: ci(`invalid reference format|repository name (?:\([^)]*\) )?must be lowercase|invalid tag format`),
		explain: func(map[string]string) (string, string, string) {
			return "The image name is not valid",
				"Image names must be lowercase and look like registry/namespace/name:tag. An empty or odd value usually means a ${VARIABLE} in the compose file has no value.",
				"Correct the image reference. If it comes from a variable, define the variable in the stack's .env or give it a default such as ${IMAGE:-nginx:alpine}."
		},
	},
	{
		code: "compose_missing", severity: "high",
		match: ci(`exec: "docker(?:-compose)?": executable file not found|'compose' is not a docker command|docker-compose: command not found|docker: command not found`),
		explain: func(map[string]string) (string, string, string) {
			return "Docker Compose is not available on the LightHouse host",
				"Stacks are deployed by running docker compose on the machine where LightHouse runs, and neither the docker CLI with the compose plugin nor docker-compose could be started.",
				"Install the Docker CLI and the compose plugin where LightHouse runs (for the container image, use a build that includes them), then try again."
		},
	},
	{
		code: "compose_no_image", severity: "high",
		match: ci(`service '?"?[^"'\s]+"?'? has neither an image nor a build context|services\.[^\s.]+\.image (?:is required|must be a string)`),
		extract: map[string][]*regexp.Regexp{"service": {
			ci(`service '?"?([^"'\s]+)"?'? has neither an image nor a build context`),
			ci(`services\.([^\s.]+)\.image`),
		}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["service"], "Service %s has no image", "A service has no image"),
				"Every compose service needs an image: or a build: section; this one has neither, or its image value is not text.",
				"Add image: (for example image: nginx:alpine) or build: to the service in the compose file."
		},
	},
	{
		code: "compose_undefined_reference", severity: "high",
		match: ci(`service "[^"]+" refers to undefined (?:network|volume|secret|config) [^\s:]+`),
		extract: map[string][]*regexp.Regexp{
			"service": {ci(`service "([^"]+)" refers to undefined`)},
			"kind":    {ci(`refers to undefined (network|volume|secret|config)`)},
			"name":    {ci(`refers to undefined (?:network|volume|secret|config) ([^\s:]+)`)},
		},
		explain: func(v map[string]string) (string, string, string) {
			what := pick(v["kind"], "a %s", "something")
			if v["name"] != "" {
				what += " named " + v["name"]
			}
			return pick(v["service"], "Service %s uses something that is not defined", "A service uses something that is not defined"),
				"The service refers to " + what + " that is missing from the top-level section of the compose file.",
				"Declare it under the matching top-level key (networks:, volumes:, secrets: or configs:), or remove the reference from the service."
		},
	},
	{
		code: "compose_variable_required", severity: "high",
		match:   ci(`required variable [a-z_][a-z0-9_]* is missing a value`),
		extract: map[string][]*regexp.Regexp{"variable": {ci(`required variable ([a-z_][a-z0-9_]*) is missing a value`)}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["variable"], "The required variable %s has no value", "A required variable has no value"),
				"The compose file uses ${VARIABLE:?message}, which makes Compose stop when the variable is not set.",
				"Define the variable in the stack's .env tab (or give it a value) and deploy again."
		},
	},
	{
		code: "compose_variable_unset", severity: "low",
		match:   ci(`the "?[a-z_][a-z0-9_]*"? variable is not set\. defaulting to a blank string`),
		extract: map[string][]*regexp.Regexp{"variable": {ci(`the "?([a-z_][a-z0-9_]*)"? variable is not set`)}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["variable"], "The variable %s is not set", "A variable is not set"),
				"The compose file refers to a variable that has no value, so Compose substitutes an empty string. That is harmless in some places and breaks image names, ports or paths in others.",
				"Define the variable in the stack's .env tab, or give it a default in the compose file with ${NAME:-default}."
		},
	},
	{
		code: "compose_invalid_yaml", severity: "high",
		match:   ci(`yaml: (?:line \d+:|did not find expected|unmarshal errors|mapping values are not allowed|could not find expected|found character that cannot start)|error parsing yaml|mapping values are not allowed in this context`),
		extract: map[string][]*regexp.Regexp{"line": {ci(`yaml: line (\d+):`)}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["line"], "The compose file is not valid YAML (around line %s)", "The compose file is not valid YAML"),
				"YAML is indentation-sensitive: a tab, a missing space after a colon, or inconsistent indentation makes the file unreadable.",
				"Fix the indentation near the reported line (use spaces, never tabs) and check the file with the Validate button before deploying."
		},
	},
	{
		code: "compose_invalid", severity: "high",
		match: ci(`validating [^\n]*?: [^\n]+|invalid compose project|additional propert(?:y|ies) [^\n]* (?:is|are) not allowed|services\.[\w.-]+ (?:must be|contains an invalid type)`),
		extractText: map[string][]*regexp.Regexp{"detail": {
			ci(`validating [^\n]*?: ([^\n]+)`),
			ci(`((?:additional propert(?:y|ies) [^\n]* (?:is|are) not allowed|services\.[\w.-]+ (?:must be|contains an invalid type)[^\n]*))`),
		}},
		explain: func(v map[string]string) (string, string, string) {
			return "The compose file is not valid",
				"Docker Compose rejected the file's structure" + pick(v["detail"], ": %s", "") + ".",
				"Correct the key named in the message (compare it with the compose file reference), then use Validate before deploying again."
		},
	},
	{
		code: "compose_file_missing", severity: "high",
		match: ci(`no configuration file provided|can't find a suitable configuration file`),
		explain: func(map[string]string) (string, string, string) {
			return "Docker Compose found no compose file",
				"The stack's compose definition is empty or could not be written to the workspace.",
				"Open the stack in Stack Studio, make sure the docker-compose.yml tab has content, save it and deploy again."
		},
	},
	{
		code: "entrypoint_permission", severity: "high",
		match: ci(`exec: "[^"]+": permission denied|starting container process caused[^\n]*permission denied`),
		explain: func(map[string]string) (string, string, string) {
			return "The container's command is not executable",
				"The file named as the command or entrypoint exists but does not have the execute permission (or is on a noexec mount).",
				"Make the file executable in the image (chmod +x in the Dockerfile), run it through an interpreter (command: sh script.sh), or avoid mounting it from a noexec filesystem."
		},
	},
	{
		code: "entrypoint_not_found", severity: "high",
		match:   ci(`exec: "[^"]+": executable file not found|executable file not found in \$path|oci runtime create failed[^\n]*(?:no such file or directory|not found)`),
		extract: map[string][]*regexp.Regexp{"command": {ci(`exec: "([^"]+)": executable file not found`)}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["command"], "The command %s was not found in the image", "The container's command was not found"),
				"The image does not contain the program named in command: or entrypoint: (a typo, a different image variant such as alpine without bash, or a wrong path).",
				"Check the command and entrypoint against the image (docker run --rm --entrypoint sh <image> -c 'ls /path'), and use a path or shell that exists in that image."
		},
	},
	{
		code: "firewall_rules", severity: "high",
		match: ci(`iptables failed|ip6tables failed|no chain/target/match by that name|failed to create nat chain|nft(?:ables)? (?:rule )?failed`),
		explain: func(map[string]string) (string, string, string) {
			return "Docker's firewall rules are missing",
				"Docker could not program the host firewall for the container's network, usually because the DOCKER chain was removed by a firewall reload.",
				"Restart the Docker service on the host (systemctl restart docker) so it recreates its rules, and avoid firewall tools that flush all chains."
		},
	},
	{
		code: "registry_tls", severity: "medium",
		match: ci(`x509: certificate (?:signed by unknown authority|has expired|is not valid)|http: server gave http response to https client|tls: (?:failed to verify certificate|handshake failure)`),
		explain: func(map[string]string) (string, string, string) {
			return "The registry's certificate is not trusted",
				"Docker could not verify the registry's TLS certificate (self-signed, expired, wrong name) or the registry speaks plain HTTP.",
				"Install the registry's CA certificate on the Docker host (/etc/docker/certs.d/<registry>/ca.crt) or, for a trusted internal registry only, list it under insecure-registries in the daemon settings."
		},
	},
	{
		code: "dns_failure", severity: "medium",
		match:   ci(`no such host|server misbehaving|temporary failure in name resolution|name or service not known`),
		extract: map[string][]*regexp.Regexp{"host": {ci(`lookup ([a-z0-9][a-z0-9.-]*[a-z0-9])`)}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["host"], "The host %s cannot be resolved", "A host name cannot be resolved"),
				"Name resolution failed on the Docker host: DNS is down, misconfigured, or the name is wrong.",
				"Check that the host can resolve and reach the name (nslookup, ping), review the DNS servers in /etc/resolv.conf or the Docker daemon's dns setting, and check the registry address for typos."
		},
	},
	{
		code: "registry_unreachable", severity: "medium",
		match: ci(`dial tcp [^\s]+: connect: (?:connection refused|network is unreachable|no route to host)`),
		explain: func(map[string]string) (string, string, string) {
			return "A registry or service could not be reached",
				"The connection was refused or there is no route to the address, so the host cannot talk to that server.",
				"Check that the server is up and its address and port are right, and that no firewall or proxy blocks the connection from the Docker host."
		},
	},
	{
		code: "timeout", severity: "medium",
		match: ci(`context deadline exceeded|client\.timeout exceeded|i/o timeout|tls handshake timeout|net/http: request canceled|operation timed out|deadline exceeded`),
		explain: func(map[string]string) (string, string, string) {
			return "The operation timed out",
				"Docker, or the server it was talking to (often a registry), did not answer in time: a slow or blocked network, an overloaded host, or a very large pull.",
				"Try again. If it keeps happening, check the host's network and DNS, any proxy settings, and the host load; large images may need a faster connection or a nearer mirror."
		},
	},
	{
		code: "container_not_found", severity: "low",
		match:   ci(`no such container:? ?[^\s]+`),
		extract: map[string][]*regexp.Regexp{"container": {ci(`no such container:? ?([^\s]+)`)}},
		explain: func(v map[string]string) (string, string, string) {
			return pick(v["container"], "Container %s does not exist", "The container does not exist"),
				"The container was removed, renamed or never created, so there is nothing to act on.",
				"Refresh the list and pick the container again. If a stack should have created it, deploy the stack."
		},
	},
}
