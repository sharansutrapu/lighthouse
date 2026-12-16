package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestExplainExit_Table(t *testing.T) {
	tests := []struct {
		name      string
		code      int
		oom       bool
		signal    string
		errText   string
		wantTitle string
	}{
		{name: "clean exit", code: 0, wantTitle: "Exited normally"},
		{name: "generic failure", code: 1, wantTitle: "reported an error"},
		{name: "misuse", code: 2, wantTitle: "used incorrectly"},
		{name: "docker could not run it", code: 125, wantTitle: "Docker could not run the container"},
		{name: "not executable", code: 126, wantTitle: "cannot be run"},
		{name: "command not found", code: 127, wantTitle: "Command not found"},
		{name: "SIGHUP", code: 129, wantTitle: "SIGHUP"},
		{name: "SIGINT", code: 130, wantTitle: "SIGINT"},
		{name: "SIGQUIT", code: 131, wantTitle: "SIGQUIT"},
		{name: "SIGILL", code: 132, wantTitle: "SIGILL"},
		{name: "SIGABRT", code: 134, wantTitle: "SIGABRT"},
		{name: "SIGBUS", code: 135, wantTitle: "SIGBUS"},
		{name: "SIGFPE", code: 136, wantTitle: "SIGFPE"},
		{name: "SIGKILL", code: 137, wantTitle: "SIGKILL"},
		{name: "SIGUSR1 falls back to the generic signal text", code: 138, wantTitle: "SIGUSR1"},
		{name: "SIGSEGV", code: 139, wantTitle: "SIGSEGV"},
		{name: "SIGPIPE", code: 141, wantTitle: "SIGPIPE"},
		{name: "SIGALRM", code: 142, wantTitle: "SIGALRM"},
		{name: "SIGTERM", code: 143, wantTitle: "SIGTERM"},
		{name: "real-time signal has no name", code: 128 + 34, wantTitle: "signal 34"},
		{name: "255", code: 255, wantTitle: "unspecified status"},
		{name: "program-defined code", code: 42, wantTitle: "Exited with code 42"},
		{name: "unknown exit code", code: -1, wantTitle: "not recorded"},
		{name: "OOM kill", code: 137, oom: true, wantTitle: "Out of memory"},
		{name: "OOM wins over the exit code", code: 1, oom: true, wantTitle: "Out of memory"},
		{name: "OOM wins over a docker error", code: 125, oom: true, errText: "no such file or directory", wantTitle: "Out of memory"},
		{name: "explicit signal name", code: 1, signal: "SIGSEGV", wantTitle: "SIGSEGV"},
		{name: "explicit signal number", code: 0, signal: "15", wantTitle: "SIGTERM"},
		{name: "explicit signal without prefix", code: 0, signal: "kill", wantTitle: "SIGKILL"},
		{name: "junk signal is ignored", code: 1, signal: "banana", wantTitle: "reported an error"},
		{name: "out-of-range signal number is ignored", code: 1, signal: "9999", wantTitle: "reported an error"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := ExplainExit(tc.code, tc.oom, tc.signal, tc.errText)
			assert.Contains(t, e.Title, tc.wantTitle)
			assertWellFormedExplanation(t, e)
		})
	}
}

func assertWellFormedExplanation(t *testing.T, e Explanation) {
	t.Helper()
	assert.NotEmpty(t, e.Title)
	assert.NotEmpty(t, e.Summary)
	assert.GreaterOrEqual(t, len(e.Steps), 2, "every explanation gives at least two next steps: %q", e.Title)
	assert.LessOrEqual(t, len(e.Steps), 4, "and at most four: %q", e.Title)
	for _, s := range e.Steps {
		assert.NotEmpty(t, strings.TrimSpace(s))
	}
}

func TestExplainExit_DockerErrorStrings(t *testing.T) {
	tests := []struct {
		errText   string
		code      int
		wantTitle string
	}{
		{`OCI runtime create failed: runc create failed: unable to start container process: exec: "start.sh": executable file not found in $PATH: unknown`, 127, "command to run was not found"},
		{`failed to create task for container: exec /app/server: exec format error`, 255, "exec format error"},
		{`OCI runtime create failed: runc create failed: unable to start container process: exec: "/entrypoint.sh": permission denied: unknown`, 126, "Permission denied"},
		{`driver failed programming external connectivity on endpoint web: Bind for 0.0.0.0:8080 failed: port is already allocated`, 125, "port is already in use"},
		{`listen tcp4 0.0.0.0:80: bind: address already in use`, 1, "port is already in use"},
		{`write /var/lib/app/data: no space left on device`, 1, "disk is full"},
		{`invalid mount config for type "bind": bind source path does not exist: /srv/app/config`, 125, "volume or bind mount"},
		{`network shop_default not found`, 1, "network the container needs"},
		{`fork/exec /bin/app: cannot allocate memory`, 1, "could not allocate memory"},
		{`open /data/x: read-only file system`, 1, "read-only file system"},
		{`socket: too many open files`, 1, "Too many open files"},
		{`unable to find user app: no matching entries in passwd file`, 126, "user or group does not exist"},
		{`failed to create shim task: OCI runtime create failed: container init was OOM-killed (memory limit too low?)`, 137, "Out of memory"},
		{`chdir to cwd ("/srv/app") set in config.json failed: no such file or directory`, 127, "missing"},
		{`OCI runtime create failed: something unusual happened`, 128, "runtime could not start"},
	}
	for _, tc := range tests {
		t.Run(tc.wantTitle, func(t *testing.T) {
			e := ExplainExit(tc.code, false, "", tc.errText)
			assert.Contains(t, e.Title, tc.wantTitle)
			assertWellFormedExplanation(t, e)
		})
	}

	t.Run("an unrecognised error falls back to the exit code", func(t *testing.T) {
		e := ExplainExit(1, false, "", "some brand new failure")
		assert.Contains(t, e.Title, "reported an error")
	})
	t.Run("error matching is case-insensitive", func(t *testing.T) {
		e := ExplainExit(1, false, "", "NO SPACE LEFT ON DEVICE")
		assert.Contains(t, e.Title, "disk is full")
	})
}

func TestExplainExit_EveryExitCodeAndSignalIsWellFormed(t *testing.T) {
	for code := -1; code <= 300; code++ {
		assertWellFormedExplanation(t, ExplainExit(code, false, "", ""))
	}
	for n := 1; n <= 64; n++ {
		e := ExplainExit(0, false, fmt.Sprint(n), "")
		assertWellFormedExplanation(t, e)
		assert.Contains(t, e.Title, crashSignalName(n))
	}
}

func TestCrashSignalHelpers(t *testing.T) {
	assert.Equal(t, "SIGKILL", crashSignalName(9))
	assert.Equal(t, "signal 40", crashSignalName(40))
	assert.Equal(t, 9, crashSignalNumber("SIGKILL"))
	assert.Equal(t, 9, crashSignalNumber(" kill "))
	assert.Equal(t, 15, crashSignalNumber("15"))
	assert.Equal(t, 0, crashSignalNumber(""))
	assert.Equal(t, 0, crashSignalNumber("0"))
	assert.Equal(t, 0, crashSignalNumber("65"))
	assert.Equal(t, 0, crashSignalNumber("nonsense"))
	assert.Equal(t, 9, crashSignalFromExit(137))
	assert.Equal(t, 0, crashSignalFromExit(128), "128 alone is not a signal")
	assert.Equal(t, 0, crashSignalFromExit(1))
	assert.Equal(t, 0, crashSignalFromExit(193), "beyond signal 64")
}
