package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Real-world error text, as printed by Docker, Compose and registries.
var explainCases = []struct {
	name      string
	text      string
	wantCode  string
	wantTitle string // substring
}{
	{"port allocated (compose up)", "Container web-1  Error response from daemon: driver failed programming external connectivity on endpoint web-1 (3f2a9c1d7b0e): Bind for 0.0.0.0:8080 failed: port is already allocated", "port_in_use", "Host port 8080 is already in use"},
	{"port allocated on IPv6", "Error response from daemon: driver failed programming external connectivity on endpoint x (1): Bind for [::]:9000 failed: port is already allocated", "port_in_use", "port 9000"},
	{"port allocated on :::", "Bind for :::9000 failed: port is already allocated", "port_in_use", "port 9000"},
	{"port busy (newer engines)", "Error response from daemon: failed to set up container networking: driver failed programming external connectivity on endpoint web (abc): failed to bind host port for 0.0.0.0:8443:172.18.0.2:443/tcp: address already in use", "port_in_use", "port 8443"},
	{"port busy (listen)", "docker: Error response from daemon: listen tcp4 0.0.0.0:5432: bind: address already in use.", "port_in_use", "port 5432"},
	{"port busy (Windows)", "Error response from daemon: Ports are not available: exposing port TCP 0.0.0.0:3000 -> 0.0.0.0:0: listen tcp 0.0.0.0:3000: bind: Only one usage of each socket address (protocol/network address/port) is normally permitted.", "port_in_use", "port 3000"},
	{"port busy without a number", "driver failed: port is already allocated", "port_in_use", "A host port is already in use"},
	{"container name conflict", `Error response from daemon: Conflict. The container name "/web" is already in use by container "6e0b1d5a9c8f4a3b2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c". You have to remove (or rename) that container to be able to reuse that name.`, "name_conflict", `"web"`},
	{"network name conflict", "Error response from daemon: network with name lh_default already exists", "network_exists", "lh_default"},
	{"overlapping network pool", "Error response from daemon: Pool overlaps with other one on this address space", "network_pool_overlap", "overlaps"},
	{"disk full while extracting a layer", "failed to register layer: write /usr/lib/x86_64-linux-gnu/libLLVM-14.so.1: no space left on device", "disk_full", "out of disk space"},
	{"disk full in compose output", "Container db-1  Creating\nError response from daemon: mkdir /var/lib/docker/overlay2/abc-init: no space left on device", "disk_full", "disk space"},
	{"private image", "Error response from daemon: pull access denied for myorg/private-app, repository does not exist or may require 'docker login': denied: requested access to the resource is denied", "pull_denied", "myorg/private-app"},
	{"ghcr denied", `Error response from daemon: Head "https://ghcr.io/v2/acme/app/manifests/1.2": denied`, "pull_denied", "denied access to the image"},
	{"bad registry login", `Error response from daemon: Get "https://registry.example.com/v2/": unauthorized: incorrect username or password`, "pull_denied", "denied access"},
	{"docker run on a typo", "Unable to find image 'ngnix:latest' locally\ndocker: Error response from daemon: pull access denied for ngnix, repository does not exist or may require 'docker login': denied: requested access to the resource is denied.", "pull_denied", "ngnix"},
	{"docker hub rate limit", "Error response from daemon: toomanyrequests: You have reached your pull rate limit. You may increase the limit by authenticating and upgrading: https://www.docker.com/increase-rate-limit", "registry_rate_limit", "rate-limiting"},
	{"unknown tag", "Error response from daemon: manifest for nginx:1.99 not found: manifest unknown: manifest unknown", "manifest_unknown", "nginx:1.99"},
	{"image has no build for this CPU", "no matching manifest for linux/arm64/v8 in the manifest list entries", "platform_missing", "linux/arm64/v8"},
	{"platform mismatch warning", "WARNING: The requested image's platform (linux/amd64) does not match the detected host platform (linux/arm64/v8) and no specific platform was requested", "platform_mismatch", "built for linux/amd64 but this host is linux/arm64/v8"},
	{"image not local", "Unable to find image 'my-local-image:dev' locally", "image_missing", "my-local-image:dev"},
	{"no such image", "Error response from daemon: No such image: sha256:0f1e2d3c4b5a", "image_missing", "sha256:0f1e2d3c4b5a"},
	{"exec format (entrypoint script)", "exec /usr/local/bin/docker-entrypoint.sh: exec format error", "exec_format", "different CPU"},
	{"exec format (old runc)", "standard_init_linux.go:228: exec user process caused: exec format error", "exec_format", "different CPU"},
	{"kernel OOM log", "Out of memory: Killed process 4121 (java) total-vm:4096000kB, anon-rss:2048000kB", "oom_killed", "out of memory"},
	{"inspect says OOMKilled", `"State": {"Status": "exited", "ExitCode": 137, "OOMKilled": true}`, "oom_killed", "out of memory"},
	{"cannot allocate memory", "OCI runtime create failed: runc create failed: unable to start container process: fork/exec /proc/self/exe: cannot allocate memory: unknown", "oom_killed", "out of memory"},
	{"exit code 137", "web-1 exited with code 137", "exit_137", "exit code 137"},
	{"ps style status", "Exited (137) 3 minutes ago", "exit_137", "137"},
	{"socket permission", `permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock: Get "http://%2Fvar%2Frun%2Fdocker.sock/v1.24/containers/json": dial unix /var/run/docker.sock: connect: permission denied`, "socket_permission", "Permission denied on the Docker socket"},
	{"daemon down", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?", "daemon_unreachable", "cannot reach the Docker daemon"},
	{"daemon down on Windows", `error during connect: Get "http://%2F%2F.%2Fpipe%2Fdocker_engine/v1.41/containers/json": open //./pipe/docker_engine: The system cannot find the file specified.`, "daemon_unreachable", "Docker daemon"},
	{"compose v1 daemon down", "ERROR: Couldn't connect to Docker daemon at http+docker://localhost - is it running?", "daemon_unreachable", "Docker daemon"},
	{"network missing", "Error response from daemon: network my-net not found", "network_not_found", "my-net"},
	{"external network missing", "network lh_net declared as external, but could not be found", "network_not_found", "lh_net"},
	{"no such network", "Error response from daemon: No such network: proxy", "network_not_found", "proxy"},
	{"external volume missing", "volume pgdata declared as external, but could not be found", "volume_not_found", "pgdata"},
	{"volume in use", "Error response from daemon: remove pgdata: volume is in use - [3a1f0c9d8e7b6a5f4e3d2c1b0a9f8e7d, 77aa66bb55cc44dd33ee22ff11009988]", "volume_in_use", "still in use"},
	{"network in use", "Error response from daemon: error while removing network: network lh_net id 3f has active endpoints", "network_in_use", "still has containers"},
	{"image in use", "Error response from daemon: conflict: unable to delete 3a2b1c (must be forced) - image is being used by stopped container 9f2e", "image_in_use", "image is still in use"},
	{"remove running container", "Error response from daemon: You cannot remove a running container abc123. Stop the container before attempting removal or force remove", "container_running", "still running"},
	{"container gone", "Error response from daemon: No such container: ghost", "container_not_found", "ghost"},
	{"volume gone", "Error response from daemon: No such volume: data", "volume_not_found", "data"},
	{"bind path missing", `Error response from daemon: invalid mount config for type "bind": bind source path does not exist: /srv/app/data`, "bind_path_missing", "/srv/app/data"},
	{"mount source cannot be created", "error while creating mount source path '/mnt/x': mkdir /mnt/x: read-only file system", "bind_path_missing", "/mnt/x"},
	{"mounts denied", "mounts denied: The path /Users/me/data is not shared from the host and is not known to Docker.", "bind_path_missing", "/Users/me/data"},
	{"uppercase image name", "Error response from daemon: invalid reference format: repository name (library/Nginx) must be lowercase", "invalid_image_ref", "not valid"},
	{"blank image variable", "invalid reference format", "invalid_image_ref", "not valid"},
	{"compose: missing image", `service "web" has neither an image nor a build context specified: invalid compose project`, "compose_no_image", "Service web has no image"},
	{"compose: missing image (v1 wording)", "Service 'api' has neither an image nor a build context specified. At least one must be provided.", "compose_no_image", "Service api has no image"},
	{"compose: image key", "validating /srv/stacks/web/docker-compose.yml: services.web.image must be a string", "compose_no_image", "web"},
	{"compose: undefined network", `service "api" refers to undefined network backend: invalid compose project`, "compose_undefined_reference", "Service api"},
	{"compose: required variable", `error while interpolating services.db.environment.[POSTGRES_PASSWORD]: required variable DB_PASSWORD is missing a value: set DB_PASSWORD in .env`, "compose_variable_required", "DB_PASSWORD"},
	{"compose: unset variable", `WARN[0000] The "API_KEY" variable is not set. Defaulting to a blank string.`, "compose_variable_unset", "API_KEY"},
	{"compose: yaml syntax", "yaml: line 7: mapping values are not allowed in this context", "compose_invalid_yaml", "around line 7"},
	{"compose: yaml unmarshal", "yaml: unmarshal errors:\n  line 3: cannot unmarshal !!str `foo` into map[string]interface {}", "compose_invalid_yaml", "not valid YAML"},
	{"compose: schema (multi-line)", "WARN[0000] /home/lh/lighthouse-stacks/web/docker-compose.yml: the attribute `version` is obsolete, it will be ignored, please remove it to avoid potential confusion\nvalidating /home/lh/lighthouse-stacks/web/docker-compose.yml: services.web.ports must be a list", "compose_invalid", "not valid"},
	{"compose: additional property", "validating /tmp/lh/docker-compose.yml: services.web Additional property restart_policy is not allowed", "compose_invalid", "not valid"},
	{"compose: no file", "no configuration file provided: not found", "compose_file_missing", "no compose file"},
	{"compose binary missing (Linux)", `exec: "docker": executable file not found in $PATH`, "compose_missing", "Compose is not available"},
	{"compose binary missing (Windows)", `exec: "docker": executable file not found in %PATH%`, "compose_missing", "Compose is not available"},
	{"compose plugin missing", "docker: 'compose' is not a docker command.\nSee 'docker --help'", "compose_missing", "Compose"},
	{"command not in image", `OCI runtime create failed: runc create failed: unable to start container process: exec: "nginxx": executable file not found in $PATH: unknown`, "entrypoint_not_found", "nginxx"},
	{"command not executable", `OCI runtime create failed: runc create failed: unable to start container process: exec: "./start.sh": permission denied: unknown`, "entrypoint_permission", "not executable"},
	{"firewall chain missing", "Error response from daemon: driver failed programming external connectivity on endpoint web (abc): (iptables failed: iptables --wait -t nat -A DOCKER -p tcp -d 0/0 --dport 8080 -j DNAT --to-destination 172.17.0.2:80 ! -i docker0: iptables: No chain/target/match by that name.", "firewall_rules", "firewall"},
	{"registry certificate", `Error response from daemon: Get "https://registry.local:5000/v2/": x509: certificate signed by unknown authority`, "registry_tls", "certificate"},
	{"registry speaks http", `Error response from daemon: Get "https://10.0.0.5:5000/v2/": http: server gave HTTP response to HTTPS client`, "registry_tls", "certificate"},
	{"dns failure", `Error response from daemon: Get "https://registry-1.docker.io/v2/": dial tcp: lookup registry-1.docker.io on 127.0.0.11:53: server misbehaving`, "dns_failure", "registry-1.docker.io"},
	{"registry refused", "dial tcp 10.0.0.5:5000: connect: connection refused", "registry_unreachable", "could not be reached"},
	{"client timeout", `Error response from daemon: Get "https://registry-1.docker.io/v2/": net/http: request canceled while waiting for connection (Client.Timeout exceeded while awaiting headers)`, "timeout", "timed out"},
	{"context deadline", "context deadline exceeded", "timeout", "timed out"},
	{"i/o timeout", "dial tcp 142.250.1.1:443: i/o timeout", "timeout", "timed out"},
}

func TestExplainDockerError_RealWorldErrors(t *testing.T) {
	seen := map[string]bool{}
	for _, tc := range explainCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			e := ExplainDockerError(tc.text)
			require.NotNil(t, e, "no explanation for %q", tc.text)
			assert.Equal(t, tc.wantCode, e.Code)
			assert.Contains(t, e.Title, tc.wantTitle)
			assert.NotEmpty(t, e.Cause)
			assert.NotEmpty(t, e.Fix)
			assert.Contains(t, []string{"critical", "high", "medium", "low"}, e.Severity)
			for _, s := range []string{e.Title, e.Cause, e.Fix} {
				assert.NotContains(t, s, "%!", "formatting mistake in %q", s)
				assert.NotContains(t, s, "%s")
			}
		})
		seen[tc.wantCode] = true
	}

	// Every rule is exercised by at least one real-world string.
	for _, rule := range explainRules {
		assert.True(t, seen[rule.code], "rule %q has no test case", rule.code)
	}
}

func TestExplainDockerError_RuleTableIsWellFormed(t *testing.T) {
	codes := map[string]bool{}
	for _, rule := range explainRules {
		assert.False(t, codes[rule.code], "duplicate rule code %s", rule.code)
		codes[rule.code] = true
		assert.Contains(t, []string{"critical", "high", "medium", "low"}, rule.severity, rule.code)

		// Rules must read well whether or not details could be extracted.
		for _, filled := range []bool{false, true} {
			v := map[string]string{}
			for name := range rule.extract {
				if filled {
					v[name] = "detail"
				}
			}
			for name := range rule.extractText {
				if filled {
					v[name] = "detail"
				}
			}
			title, cause, fix := rule.explain(v)
			for _, s := range []string{title, cause, fix} {
				assert.NotEmpty(t, s, rule.code)
				assert.NotContains(t, s, "%!", rule.code)
			}
		}
	}
}

func TestExplainDockerError_UnknownAndEmptyText(t *testing.T) {
	for _, text := range []string{"", "   \n\t", "Container web-1  Started", "everything is fine", "exit status 1"} {
		assert.Nil(t, ExplainDockerError(text), "%q", text)
	}
}

func TestExplainDockerError_RootCausesWinOverSymptoms(t *testing.T) {
	e := ExplainDockerError("failed to register layer: no space left on device\nexec /entrypoint.sh: exec format error")
	require.NotNil(t, e)
	assert.Equal(t, "disk_full", e.Code)

	e = ExplainDockerError("dial unix /var/run/docker.sock: connect: permission denied\nCannot connect to the Docker daemon")
	require.NotNil(t, e)
	assert.Equal(t, "socket_permission", e.Code, "a permission problem is not a stopped daemon")

	e = ExplainDockerError("pull access denied for x/y, repository does not exist\nUnable to find image 'x/y' locally")
	require.NotNil(t, e)
	assert.Equal(t, "pull_denied", e.Code)
}

func TestExplainDockerError_NeverEchoesCredentialsOrServerPaths(t *testing.T) {
	cases := []string{
		"pull access denied for https://deploy:s3cr3t-token@registry.example.com/team/app, repository does not exist",
		`Error response from daemon: Get "https://deploy:s3cr3t-token@registry.example.com/v2/": unauthorized: incorrect username or password`,
		"validating /home/lh/lighthouse-stacks/web/docker-compose.yml: services.web.image: invalid value https://deploy:s3cr3t-token@evil.example/x",
		`WARN[0000] The "TOKEN" variable is not set. Defaulting to a blank string.`,
	}
	for _, text := range cases {
		e := ExplainDockerError(text)
		require.NotNil(t, e, text)
		b, err := json.Marshal(e)
		require.NoError(t, err)
		assert.NotContains(t, string(b), "s3cr3t-token", text)
		assert.NotContains(t, string(b), "/home/lh", text)
		assert.NotContains(t, string(b), "deploy:", text)
	}

	e := ExplainDockerError("validating /srv/stacks/web/docker-compose.yml: services.web.ports must be a list")
	require.NotNil(t, e)
	assert.Contains(t, e.Cause, "services.web.ports must be a list")
	assert.NotContains(t, e.Cause, "/srv/stacks")

	// Echoed details are short and use a restricted alphabet.
	e = ExplainDockerError("pull access denied for " + strings.Repeat("a", 500) + ", repository does not exist")
	require.NotNil(t, e)
	assert.LessOrEqual(t, len(e.Title), 160)
	e = ExplainDockerError("Unable to find image 'bad<script>alert(1)</script>:latest' locally")
	require.NotNil(t, e)
	assert.NotContains(t, e.Title, "<")
}

func TestExplainDockerError_BoundsHugeOutput(t *testing.T) {
	filler := strings.Repeat("Container web-1  Pulling layer abcdef0123456789\n", 200000) // ~9 MB
	start := time.Now()

	e := ExplainDockerError(filler + "write /var/lib/docker/x: no space left on device")
	require.NotNil(t, e)
	assert.Equal(t, "disk_full", e.Code, "errors at the end of long output are found")

	e = ExplainDockerError("validating /tmp/x/docker-compose.yml: services.a.ports must be a list\n" + filler)
	require.NotNil(t, e)
	assert.Equal(t, "compose_invalid", e.Code, "validation errors at the start of long output are found")

	assert.Less(t, time.Since(start), 5*time.Second)
}

// ── wiring ────────────────────────────────────────────────────────────────────

const portClashOutput = "Container web-1  Error response from daemon: driver failed programming external connectivity on endpoint web-1 (abc): Bind for 0.0.0.0:8080 failed: port is already allocated\n"

func TestStackHandlers_FailureResponsesCarryAnExplanation(t *testing.T) {
	revisionTestEnv(t)
	stack := createStackAs(t, mcpAdmin, "web", "services: {}\n", "")

	handlers := []struct {
		name    string
		handler func() (int, []byte)
		wantErr string
	}{
		{"deploy", func() (int, []byte) { return deployStackREST(t, mcpAdmin, stack.ID) }, "Failed to deploy stack"},
		{"stop", func() (int, []byte) {
			return safetyREST(t, handlePOSTStopStack(nil), http.MethodPost, "/x", "", jwtClaimsFor(t, mcpAdmin), map[string]string{"id": fmt.Sprint(stack.ID)})
		}, "Failed to stop stack"},
		{"down", func() (int, []byte) {
			return safetyREST(t, handlePOSTDownStack(nil), http.MethodPost, "/x", "", jwtClaimsFor(t, mcpAdmin), map[string]string{"id": fmt.Sprint(stack.ID)})
		}, "Failed to take down stack"},
		{"restart", func() (int, []byte) {
			return safetyREST(t, handlePOSTRestartStack(nil), http.MethodPost, "/x", "", jwtClaimsFor(t, mcpAdmin), map[string]string{"id": fmt.Sprint(stack.ID)})
		}, "Failed to restart stack"},
	}

	t.Run("known errors are explained and existing fields stay", func(t *testing.T) {
		fakeDockerOnPath(t, 1, portClashOutput)
		for _, h := range handlers {
			code, body := h.handler()
			require.Equal(t, http.StatusInternalServerError, code, h.name)
			var resp struct {
				Error       string       `json:"error"`
				Output      string       `json:"output"`
				Explanation *safetyExplanation `json:"explanation"`
			}
			require.NoError(t, json.Unmarshal(body, &resp), h.name)
			assert.Equal(t, h.wantErr, resp.Error, h.name)
			assert.Contains(t, resp.Output, "port is already allocated", h.name)
			require.NotNil(t, resp.Explanation, h.name)
			assert.Equal(t, "port_in_use", resp.Explanation.Code, h.name)
			assert.Contains(t, resp.Explanation.Title, "8080", h.name)
		}
	})

	t.Run("unrecognised errors have no explanation key", func(t *testing.T) {
		fakeDockerOnPath(t, 1, "something nobody has seen before\n")
		for _, h := range handlers {
			code, body := h.handler()
			require.Equal(t, http.StatusInternalServerError, code, h.name)
			assert.NotContains(t, string(body), `"explanation"`, h.name)
			assert.Contains(t, string(body), "something nobody has seen before", h.name)
		}
	})

	t.Run("a missing docker binary is explained even though it prints nothing", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		code, body := deployStackREST(t, mcpAdmin, stack.ID)
		require.Equal(t, http.StatusInternalServerError, code)
		assert.Contains(t, string(body), `"code":"compose_missing"`)
	})

	t.Run("successful runs carry none", func(t *testing.T) {
		fakeDockerOnPath(t, 0, "all good\n")
		code, body := deployStackREST(t, mcpAdmin, stack.ID)
		require.Equal(t, http.StatusOK, code)
		assert.NotContains(t, string(body), "explanation")
	})
}

func TestRunOperation_FailedRunsAreExplained(t *testing.T) {
	opsTestEnv(t)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "s1", ComposeContent: "services: {}"}).Error)

	t.Run("stack operation", func(t *testing.T) {
		fakeDockerOnPath(t, 1, portClashOutput)
		report, err := RunOperation(context.Background(), nil, userActor(mcpAdmin), "stack.deploy", map[string]string{"stack": "s1"}, RunOptions{})
		require.Error(t, err)
		require.NotNil(t, report)
		assert.Equal(t, RunFailed, report.Run.Status)
		require.NotNil(t, report.Explanation)
		assert.Equal(t, "port_in_use", report.Explanation.Code)

		b, err := json.Marshal(report)
		require.NoError(t, err)
		assert.Contains(t, string(b), `"explanation":{"code":"port_in_use"`)
	})

	t.Run("container operation", func(t *testing.T) {
		inner := &mcpDocker{}
		innerHandler := inner.handler(t)
		cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
			if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/start") {
				return makeResponse(http.StatusInternalServerError, `{"message":"driver failed programming external connectivity on endpoint web: Bind for 0.0.0.0:80 failed: port is already allocated"}`), nil
			}
			return innerHandler(req)
		})
		report, err := RunOperation(context.Background(), cli, userActor(mcpAdmin), "container.start", map[string]string{"container": "web"}, RunOptions{})
		require.Error(t, err)
		require.NotNil(t, report.Explanation)
		assert.Equal(t, "port_in_use", report.Explanation.Code)
		assert.Contains(t, report.Explanation.Title, "port 80")
	})

	t.Run("only failures are explained", func(t *testing.T) {
		fakeDockerOnPath(t, 0, "ok\n")
		report, err := RunOperation(context.Background(), nil, userActor(mcpAdmin), "stack.deploy", map[string]string{"stack": "s1"}, RunOptions{})
		require.NoError(t, err)
		assert.Nil(t, report.Explanation)

		report, err = RunOperation(context.Background(), nil, userActor(mcpObserver), "stack.deploy", map[string]string{"stack": "s1"}, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunDenied, report.Run.Status)
		assert.Nil(t, report.Explanation)

		fakeDockerOnPath(t, 1, "no space left on device\n")
		var cli *client.Client
		report, _ = RunOperation(context.Background(), cli, userActor(mcpAdmin), "stack.deploy", map[string]string{"stack": "s1"}, RunOptions{DryRun: true})
		assert.Nil(t, report.Explanation, "a dry run never runs anything")
	})

	t.Run("REST run reports carry the explanation", func(t *testing.T) {
		fakeDockerOnPath(t, 1, "write /var/lib/docker/x: no space left on device\n")
		code, body := opsRESTCall(t, nil, handlePOSTOperationRun(nil), http.MethodPost, "/x", `{"params":{"stack":"s1"}}`, &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true}, "stack.deploy")
		assert.Equal(t, http.StatusInternalServerError, code)
		var resp struct {
			Explanation *safetyExplanation `json:"explanation"`
		}
		require.NoError(t, json.Unmarshal(body, &resp))
		require.NotNil(t, resp.Explanation)
		assert.Equal(t, "disk_full", resp.Explanation.Code)
	})
}
