package main

import (
	"fmt"
	"strconv"
	"strings"
)

// Explanation is the plain-language reading of how a container died: a
// headline, what it means, and what to try next.
type Explanation struct {
	Title   string   `json:"title"`
	Summary string   `json:"summary"`
	Steps   []string `json:"steps"`
}

// crashSignalNames maps Linux signal numbers to their names.
var crashSignalNames = map[int]string{
	1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 4: "SIGILL", 5: "SIGTRAP", 6: "SIGABRT",
	7: "SIGBUS", 8: "SIGFPE", 9: "SIGKILL", 10: "SIGUSR1", 11: "SIGSEGV", 12: "SIGUSR2",
	13: "SIGPIPE", 14: "SIGALRM", 15: "SIGTERM", 16: "SIGSTKFLT", 17: "SIGCHLD", 18: "SIGCONT",
	19: "SIGSTOP", 20: "SIGTSTP", 21: "SIGTTIN", 22: "SIGTTOU", 23: "SIGURG", 24: "SIGXCPU",
	25: "SIGXFSZ", 26: "SIGVTALRM", 27: "SIGPROF", 28: "SIGWINCH", 29: "SIGIO", 30: "SIGPWR",
	31: "SIGSYS",
}

// crashSignalName names signal n ("SIGKILL"), or "signal 40" when it has no
// well-known name.
func crashSignalName(n int) string {
	if name, ok := crashSignalNames[n]; ok {
		return name
	}
	return "signal " + strconv.Itoa(n)
}

// crashSignalNumber parses "SIGKILL", "kill" or "9" into a signal number; 0
// means not a signal.
func crashSignalNumber(sig string) int {
	sig = strings.ToUpper(strings.TrimSpace(sig))
	if sig == "" {
		return 0
	}
	if n, err := strconv.Atoi(sig); err == nil {
		if n >= 1 && n <= 64 {
			return n
		}
		return 0
	}
	if !strings.HasPrefix(sig, "SIG") {
		sig = "SIG" + sig
	}
	for n, name := range crashSignalNames {
		if name == sig {
			return n
		}
	}
	return 0
}

// crashSignalFromExit returns the signal a shell-style exit status of 128+n
// stands for, or 0.
func crashSignalFromExit(code int) int {
	if code > 128 && code <= 128+64 {
		return code - 128
	}
	return 0
}

// ExplainExit turns how a container ended into an explanation. oom says the
// kernel's OOM killer was involved, signal is the terminating signal when
// known ("SIGKILL", "9" or ""), and errText is Docker's State.Error for
// containers that failed to start. The most specific cause wins: OOM, then a
// recognised Docker error, then the signal, then the exit code.
func ExplainExit(exitCode int, oom bool, signal string, errText string) Explanation {
	if oom {
		return crashExplainOOM()
	}
	if e, ok := crashExplainDockerError(errText); ok {
		return e
	}
	sig := crashSignalNumber(signal)
	if sig == 0 {
		sig = crashSignalFromExit(exitCode)
	}
	if sig != 0 {
		return crashExplainSignal(sig)
	}
	return crashExplainStatus(exitCode)
}

func crashExplainOOM() Explanation {
	return Explanation{
		Title:   "Out of memory: the kernel killed the container",
		Summary: "The container used more memory than it was allowed (or the host ran out of memory) and the kernel's out-of-memory killer ended the process. Docker reports this as exit code 137 with OOMKilled set.",
		Steps: []string{
			"Compare the memory samples in this report with the memory limit: usage climbing towards the limit points to a leak or an undersized limit.",
			"Raise the memory limit (or remove it if the host has headroom) when the workload legitimately needs more.",
			"Look for what allocated the memory: large queries or uploads, unbounded caches, too many workers. Language runtimes often need their own cap (for example -Xmx for Java or --max-old-space-size for Node.js) set below the container limit.",
			"Check the host as well: if several containers were killed, the whole machine is short of memory or swap.",
		},
	}
}

func crashExplainStatus(code int) Explanation {
	switch code {
	case 0:
		return Explanation{
			Title:   "Exited normally (exit code 0)",
			Summary: "The main process finished successfully and the container stopped by itself. That is expected for one-off jobs; for a long-running service it means the process ended on its own.",
			Steps: []string{
				"Read the last log lines: a service that exits with 0 usually prints why (finished its work, lost a connection and shut down, or received a shutdown request).",
				"If the command finishes immediately (for example a shell with no terminal attached), give the container a long-running command or start it with -it.",
				"Add a restart policy such as unless-stopped if the service must always be running.",
			},
		}
	case 1:
		return Explanation{
			Title:   "The application reported an error (exit code 1)",
			Summary: "Exit code 1 is the generic failure status: the program itself decided to quit because of an error such as bad configuration, a missing dependency or an unhandled exception.",
			Steps: []string{
				"Read the last log lines in this report; the cause is almost always printed just before the exit.",
				"Check environment variables and configuration files for missing or wrong values.",
				"Check that the services it depends on (database, queue, API) are reachable from this container.",
				"Compare with the last working run: the image, configuration and recent changes are listed in this report.",
			},
		}
	case 2:
		return Explanation{
			Title:   "The command was used incorrectly (exit code 2)",
			Summary: "Many programs and shells use exit code 2 for invalid arguments or a syntax error in a script. It is usually a mistake in how the container is started rather than a runtime crash.",
			Steps: []string{
				"Check the command, entrypoint and arguments of the container for typos and unsupported options.",
				"If the entrypoint is a shell script, check its syntax (sh -n script.sh) or run it through shellcheck.",
				"Check the image version: options are sometimes renamed or removed between releases.",
			},
		}
	case 125:
		return Explanation{
			Title:   "Docker could not run the container (exit code 125)",
			Summary: "Exit code 125 comes from the docker run command rather than from your application: the daemon could not create or start the container, for example because of an invalid option or a conflicting setting.",
			Steps: []string{
				"Read the Docker error text in this report; it names the option or resource that failed.",
				"Check the container's settings: ports, mounts, networks and resource limits.",
				"Look at the Docker daemon logs for the same time.",
			},
		}
	case 126:
		return Explanation{
			Title:   "The command was found but cannot be run (exit code 126)",
			Summary: "The file named as the command exists but could not be executed: it is not marked executable, the user may not run it, or it is the wrong kind of file.",
			Steps: []string{
				"Make the file executable (chmod +x) in the image or in the mounted volume.",
				"Check that the user the container runs as may execute the file and that the mount is not noexec.",
				"Make sure the file matches the platform (not a Windows or wrong-architecture binary).",
			},
		}
	case 127:
		return Explanation{
			Title:   "Command not found (exit code 127)",
			Summary: "The shell could not find the program that was meant to run. The entrypoint or command is misspelled, the program is not installed in the image, or it is not on PATH.",
			Steps: []string{
				"Check the command and entrypoint for typos and use the absolute path of the program.",
				"Check the program is really installed in this image: multi-stage, slim and Alpine images often lack tools.",
				"If it is a script, check for Windows (CRLF) line endings and a valid #! line.",
			},
		}
	case 255:
		return Explanation{
			Title:   "Exited with an unspecified status (exit code 255)",
			Summary: "Exit code 255 is used when a program fails in a way it does not describe, or returns a status outside 0-255 (for example exit(-1)). Some runtimes use it for fatal start-up errors.",
			Steps: []string{
				"Read the last log lines for a fatal error message; 255 itself carries no detail.",
				"Check configuration and environment: fatal start-up errors often end with 255.",
				"If the process is a wrapper script, find which command inside it failed.",
			},
		}
	}
	if code < 0 {
		return Explanation{
			Title:   "The exit code was not recorded",
			Summary: "LightHouse saw the container hit a fatal condition but Docker did not report how the main process ended, so the exit code is unknown.",
			Steps: []string{
				"Check whether the container is still running and read its current logs.",
				"Look at the Docker daemon and kernel logs for the same time.",
			},
		}
	}
	return Explanation{
		Title:   fmt.Sprintf("Exited with code %d", code),
		Summary: fmt.Sprintf("The application ended with status %d. The meaning of this number is defined by the program itself, not by Docker.", code),
		Steps: []string{
			"Read the last log lines in this report; the program usually explains why it quit.",
			"Look the exit code up in the documentation of the application or runtime.",
			"Compare with the last working run using the changes listed in this report.",
		},
	}
}

func crashExplainSignal(n int) Explanation {
	name := crashSignalName(n)
	code := 128 + n
	switch n {
	case 1:
		return Explanation{
			Title:   fmt.Sprintf("Hung up (%s, exit code %d)", name, code),
			Summary: "The process received SIGHUP: its terminal or controlling process went away, or a reload signal arrived that the program does not handle.",
			Steps: []string{
				"Check whether something sent a hangup: a closed terminal session, a process manager or a reload script.",
				"If a daemon is started from a shell wrapper, run it with exec so the shell does not forward the hangup.",
				"Handle SIGHUP in the application if it is meant to reload its configuration.",
			},
		}
	case 2:
		return Explanation{
			Title:   fmt.Sprintf("Interrupted (%s, exit code %d)", name, code),
			Summary: "The process received an interrupt, like pressing Ctrl+C. It was stopped on purpose by a person or a tool, or the terminal it was attached to closed.",
			Steps: []string{
				"Find out who stopped it: the audit log and the recent changes in this report show actions taken through LightHouse.",
				"If nobody interrupted it, look for scripts, CI jobs or docker kill -s INT commands on the host.",
				"Run long-lived services detached (-d) instead of attached to a terminal.",
			},
		}
	case 3:
		return Explanation{
			Title:   fmt.Sprintf("Quit (%s, exit code %d)", name, code),
			Summary: "The process was asked to quit and dump its state (like Ctrl+\\). Java prints a thread dump on SIGQUIT; nginx treats it as a graceful shutdown request.",
			Steps: []string{
				"Look in the logs for a thread dump or core dump written just before the exit.",
				"Check what sent the signal: a script, a debugging session or a docker kill -s QUIT.",
				"If it was a shutdown request, find out who asked for the stop.",
			},
		}
	case 4:
		return Explanation{
			Title:   fmt.Sprintf("Illegal instruction (%s, exit code %d)", name, code),
			Summary: "The CPU refused an instruction: the program needs CPU features this machine lacks, was built for another architecture, or its memory was corrupted.",
			Steps: []string{
				"Check that the image architecture matches the host (arm64 versus amd64) and use the image built for this CPU.",
				"Look for binaries or packages built for newer CPU features (for example AVX) than this host offers.",
				"Try an older or generic build of the application.",
			},
		}
	case 6:
		return Explanation{
			Title:   fmt.Sprintf("Aborted (%s, exit code %d)", name, code),
			Summary: "The program called abort(), usually after detecting an unrecoverable problem: a failed assertion, heap corruption reported by the C library (for example a double free) or a fatal runtime error.",
			Steps: []string{
				"Read the last log lines: assertion messages and runtime errors are printed right before the abort.",
				"Check for memory problems: too little memory or corrupt data can both end in an abort.",
				"Run the same version with debugging enabled to get a stack trace, and try the previous image version to see whether it is a regression.",
			},
		}
	case 7:
		return Explanation{
			Title:   fmt.Sprintf("Bus error (%s, exit code %d)", name, code),
			Summary: "The process accessed memory in an invalid way. A common cause is a memory-mapped file that shrank, or one that lives on a full or failing volume.",
			Steps: []string{
				"Check disk space and the health of the volume the container uses (df -h, dmesg).",
				"If the application memory-maps files, make sure nothing truncates them while they are in use.",
				"Check the shared-memory size: Docker defaults /dev/shm to 64 MB (raise it with --shm-size).",
			},
		}
	case 8:
		return Explanation{
			Title:   fmt.Sprintf("Arithmetic error (%s, exit code %d)", name, code),
			Summary: "A division by zero or another illegal arithmetic operation in native code crashed the process.",
			Steps: []string{
				"Look at the logs and the input data for values that could lead to a division by zero.",
				"Update the application or library: this is a bug in native code.",
				"Try the previous version to see whether it is a regression.",
			},
		}
	case 9:
		return Explanation{
			Title:   fmt.Sprintf("Killed (%s, exit code %d)", name, code),
			Summary: "The process was ended immediately by SIGKILL, which cannot be caught. The usual cause is the kernel's out-of-memory killer; it also happens when docker stop times out and Docker escalates, or when something runs docker kill or kill -9.",
			Steps: []string{
				"Check the memory samples and limit in this report: usage close to the limit means this was an out-of-memory kill.",
				"Look at the host kernel log (dmesg | grep -i killed) for OOM killer messages naming this process.",
				"If the container ignored SIGTERM during a stop, handle SIGTERM in the application or lengthen the stop timeout.",
				"Check who may have killed it: the audit log, orchestrators, watchdogs and clean-up scripts.",
			},
		}
	case 11:
		return Explanation{
			Title:   fmt.Sprintf("Segmentation fault (%s, exit code %d)", name, code),
			Summary: "The program touched memory it is not allowed to use. This is a bug in native code, a corrupted or incompatible library, or a CPU-architecture mismatch.",
			Steps: []string{
				"Check whether the image or a dependency changed recently (see what changed): a new version may have introduced it.",
				"Look for mixed glibc and musl binaries or libraries (for example a glibc-only binary on Alpine) and for architecture mismatches.",
				"Enable core dumps or run with debug symbols to get a stack trace for the maintainers.",
				"Roll back to the previous image version while you investigate.",
			},
		}
	case 13:
		return Explanation{
			Title:   fmt.Sprintf("Broken pipe (%s, exit code %d)", name, code),
			Summary: "The process wrote to a pipe or socket whose other end had closed and did not handle the error.",
			Steps: []string{
				"Find what was on the other end (a pipe, a client or a log shipper) and why it closed.",
				"Make the application ignore SIGPIPE and handle write errors instead.",
			},
		}
	case 14:
		return Explanation{
			Title:   fmt.Sprintf("Timer expired (%s, exit code %d)", name, code),
			Summary: "An alarm timer set by the program fired and the program did not handle the signal.",
			Steps: []string{
				"Look for a watchdog or timeout setting in the application that uses alarm signals.",
				"Read the last log lines for the operation that was running when the timer fired.",
			},
		}
	case 15:
		return Explanation{
			Title:   fmt.Sprintf("Terminated (%s, exit code %d)", name, code),
			Summary: "The process received SIGTERM, the polite stop request that docker stop, restarts, orchestrators and watchdog tools send, and ended instead of exiting with 0.",
			Steps: []string{
				"Find out what asked it to stop: the audit log and the recent changes in this report, and any watchdog (autoheal, Watchtower) or orchestrator.",
				"If the health check was failing, a watchdog may have restarted it; see the health check log in this report.",
				"For host shutdowns and deployments this is expected; handle SIGTERM in the application so it exits with 0 after a clean shutdown.",
			},
		}
	}
	return Explanation{
		Title:   fmt.Sprintf("Terminated by %s (exit code %d)", name, code),
		Summary: fmt.Sprintf("The process was ended by %s, sent by the kernel or by something with access to the container.", name),
		Steps: []string{
			"Look up what the signal means (man 7 signal) and what could have sent it: docker kill -s, a script or a process manager.",
			"Check the audit log and the recent changes in this report for actions that coincide with the exit.",
			"Read the last log lines for messages just before the exit.",
		},
	}
}

// crashDockerErrorRules explain common State.Error strings. The first rule
// whose every term appears in the (lower-cased) error wins, so specific rules
// come before general ones.
var crashDockerErrorRules = []struct {
	allOf []string
	anyOf []string
	out   func() Explanation
}{
	{anyOf: []string{"oom-killed", "oom killed", "init was oom"}, out: crashExplainOOM},
	{anyOf: []string{"exec format error"}, out: func() Explanation {
		return Explanation{
			Title:   "The program cannot run on this machine (exec format error)",
			Summary: "The binary or script has the wrong format: typically an image built for another CPU architecture (for example arm64 on an amd64 host), or a script with no interpreter line (#!).",
			Steps: []string{
				"Compare the image's platform with the host: docker image inspect shows the Architecture.",
				"Pull or build the image for this platform (for example --platform linux/amd64).",
				"For shell scripts, add a #!/bin/sh first line.",
			},
		}
	}},
	{anyOf: []string{"executable file not found", "not found in $path"}, out: func() Explanation {
		return Explanation{
			Title:   "The command to run was not found",
			Summary: "Docker could not start the main process because the program named in the command or entrypoint does not exist in the image or is not on PATH.",
			Steps: []string{
				"Check the command and entrypoint for typos and use the absolute path of the program.",
				"Make sure the program is really inside the image (multi-stage builds often forget to copy it) and matches the image's OS: Alpine uses musl, Debian uses glibc.",
				"If it is a script, check that it exists, is executable and uses Unix (LF) line endings.",
			},
		}
	}},
	{anyOf: []string{"invalid mount config", "bind source path does not exist", "mounts denied", "error mounting", "invalid volume specification", "invalid mount path"}, out: func() Explanation {
		return Explanation{
			Title:   "A volume or bind mount is wrong",
			Summary: "Docker could not set up one of the container's mounts, so the process never started.",
			Steps: []string{
				"Check that every bind-mounted host path exists and is spelled correctly.",
				"Check that the types match: mounting a file onto a directory (or the reverse) fails.",
				"On SELinux hosts add the :z or :Z mount option; on Docker Desktop make sure the path is shared.",
			},
		}
	}},
	{allOf: []string{"network", "not found"}, out: func() Explanation {
		return Explanation{
			Title:   "A network the container needs does not exist",
			Summary: "The container is configured to join a Docker network that has been removed or never existed.",
			Steps: []string{
				"Create the network or fix its name in the container or compose configuration.",
				"If the network belonged to a compose project that was taken down, bring the whole project up again.",
			},
		}
	}},
	{anyOf: []string{"address already in use", "port is already allocated", "ports are not available"}, out: func() Explanation {
		return Explanation{
			Title:   "A network port is already in use",
			Summary: "The container could not publish or bind a port because something else on the host (or another container) already uses it.",
			Steps: []string{
				"Find what is using the port on the host (ss -ltnp or netstat).",
				"Stop the other process or container, or publish this container on a different host port.",
				"Check for a duplicate container from an earlier deployment that was never removed.",
			},
		}
	}},
	{anyOf: []string{"no space left on device"}, out: func() Explanation {
		return Explanation{
			Title:   "The disk is full",
			Summary: "A write failed because the disk behind Docker's data directory or one of the container's volumes has no space left.",
			Steps: []string{
				"Check free space on the Docker data directory and on the volumes the container writes to (df -h).",
				"Reclaim space: remove unused images, containers, volumes and build cache (docker system df shows what is reclaimable).",
				"Make the application rotate or limit its logs and temporary files.",
			},
		}
	}},
	{anyOf: []string{"cannot allocate memory"}, out: func() Explanation {
		return Explanation{
			Title:   "The host could not allocate memory",
			Summary: "The kernel refused a memory request while starting or running the container, which means the host (or the container's cgroup) is out of memory.",
			Steps: []string{
				"Check free memory and swap on the host.",
				"Reduce memory limits and reservations, or stop other workloads.",
				"Look at dmesg for OOM killer messages around the same time.",
			},
		}
	}},
	{anyOf: []string{"read-only file system"}, out: func() Explanation {
		return Explanation{
			Title:   "The application wrote to a read-only file system",
			Summary: "The container tried to write somewhere that is mounted read-only (a read_only root filesystem, a :ro volume, or a disk the host remounted read-only after errors).",
			Steps: []string{
				"Mount a writable volume or tmpfs where the application writes, for example /tmp or its data directory.",
				"If the container runs with a read-only root filesystem, list every path the application needs to write.",
				"Check the host did not remount the disk read-only after an error (dmesg).",
			},
		}
	}},
	{anyOf: []string{"too many open files"}, out: func() Explanation {
		return Explanation{
			Title:   "Too many open files",
			Summary: "The process hit its file-descriptor limit, either from a leak of files and sockets or because the limit is lower than the workload needs.",
			Steps: []string{
				"Raise the limit with --ulimit nofile (or the ulimits setting in compose).",
				"Check the application for a file or socket leak.",
				"Check host-wide limits such as fs.file-max and inotify watches.",
			},
		}
	}},
	{anyOf: []string{"unable to find user", "unable to find group", "no matching entries in passwd"}, out: func() Explanation {
		return Explanation{
			Title:   "The user or group does not exist in the image",
			Summary: "The container is configured to run as a user (or group) that the image does not define.",
			Steps: []string{
				"Check the user: setting in the container or compose configuration and the image's USER instruction.",
				"Use a numeric uid:gid if the image has no matching /etc/passwd entry.",
			},
		}
	}},
	{anyOf: []string{"permission denied"}, out: func() Explanation {
		return Explanation{
			Title:   "Permission denied while starting the process",
			Summary: "The container's user is not allowed to run the program or to open a file it needs at start-up.",
			Steps: []string{
				"Make the file executable (chmod +x) in the image or the mounted volume.",
				"Check that the container's user can read and execute the file; bind mounts with noexec also block execution.",
				"If SELinux or AppArmor is enforcing, look in their logs for denials.",
			},
		}
	}},
	{anyOf: []string{"no such file or directory"}, out: func() Explanation {
		return Explanation{
			Title:   "A file or directory the container needs is missing",
			Summary: "Docker or the process could not find a path it was told to use: the entrypoint, the command, the working directory or a mount.",
			Steps: []string{
				"Check the paths in the entrypoint, command and working directory.",
				"Check that bind-mounted host paths exist.",
				"Scripts with Windows (CRLF) line endings report this error because the interpreter name carries a stray carriage return.",
			},
		}
	}},
	{anyOf: []string{"oci runtime create failed", "runc create failed", "failed to create task for container", "unable to start container process", "starting container process caused", "cannot start container"}, out: func() Explanation {
		return Explanation{
			Title:   "The container runtime could not start the process",
			Summary: "Docker created the container but the runtime failed to start the main process, so it died before running any application code.",
			Steps: []string{
				"Read the full Docker error in this report: it names the file, mount or setting that failed.",
				"Check that the image runs on its own: docker run --rm -it <image> sh.",
				"Look at the Docker daemon and containerd logs for the same time.",
			},
		}
	}},
}

// crashExplainDockerError recognises common Docker State.Error strings.
func crashExplainDockerError(errText string) (Explanation, bool) {
	errText = strings.ToLower(strings.TrimSpace(errText))
	if errText == "" {
		return Explanation{}, false
	}
	for _, rule := range crashDockerErrorRules {
		if crashRuleMatches(errText, rule.allOf, rule.anyOf) {
			return rule.out(), true
		}
	}
	return Explanation{}, false
}

func crashRuleMatches(text string, allOf, anyOf []string) bool {
	for _, term := range allOf {
		if !strings.Contains(text, term) {
			return false
		}
	}
	if len(anyOf) == 0 {
		return len(allOf) > 0
	}
	for _, term := range anyOf {
		if strings.Contains(text, term) {
			return true
		}
	}
	return false
}
