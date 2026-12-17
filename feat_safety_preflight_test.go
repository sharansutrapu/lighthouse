package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// safetyEnv prepares the database, the server toggles and a roomy disk, so
// that the findings do not depend on the machine the tests run on.
func safetyEnv(t *testing.T) {
	t.Helper()
	setMCPGlobals(t, true, true, true, true)
	prevMode, prevDisk := LighthouseMode, diskUsageFn
	LighthouseMode = "standalone"
	diskUsageFn = func() (int64, int64, error) { return 100 << 30, 10 << 30, nil }
	t.Cleanup(func() { LighthouseMode, diskUsageFn = prevMode, prevDisk })
	setupMCPAuthzDB(t)
}

func adminViewer() *UserClaims { return &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true} }

// restrictedViewer is a deployer who may only see containers named "web".
func restrictedViewer() *UserClaims {
	return &UserClaims{ID: mcpDeployer, Username: "deployer", CanCreateDeployments: true}
}

func findingsWithCode(fs []Finding, code string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Code == code {
			out = append(out, f)
		}
	}
	return out
}

func codesOf(fs []Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Code)
	}
	return out
}

// wantFinding asserts exactly one finding with code and severity and returns it.
func wantFinding(t *testing.T, fs []Finding, code, severity string) Finding {
	t.Helper()
	got := findingsWithCode(fs, code)
	require.Len(t, got, 1, "want one %q finding, have %v", code, codesOf(fs))
	assert.Equal(t, severity, got[0].Severity, code)
	return got[0]
}

func wantNoFinding(t *testing.T, fs []Finding, code string) {
	t.Helper()
	assert.Empty(t, findingsWithCode(fs, code), "unexpected %q finding in %v", code, codesOf(fs))
}

func hasBlock(fs []Finding) bool {
	for _, f := range fs {
		if f.Severity == SeverityBlock {
			return true
		}
	}
	return false
}

func preflightStackAs(t *testing.T, d *safetyDocker, who *UserClaims, name, compose, env string, current *db.Stack) []Finding {
	t.Helper()
	if d == nil {
		return PreflightStackAs(context.Background(), nil, who, name, compose, env, current)
	}
	return PreflightStackAs(context.Background(), d.Client, who, name, compose, env, current)
}

func TestPreflightStack_PortConflicts(t *testing.T) {
	safetyEnv(t)
	d := newSafetyDocker(t)
	d.Containers = []map[string]interface{}{
		fakeContainer("c-db", "db", "postgres:16", "running", map[string]interface{}{"Ports": []interface{}{
			fakePublished("0.0.0.0", 5432, 5432, "tcp"), fakePublished("::", 5432, 5432, "tcp")}}),
		fakeContainer("c-dns", "dns", "coredns", "running", map[string]interface{}{"Ports": []interface{}{fakePublished("127.0.0.1", 53, 53, "udp")}}),
		fakeContainer("c-old", "old", "nginx", "exited", map[string]interface{}{"Ports": []interface{}{fakePublished("0.0.0.0", 8080, 80, "tcp")}}),
		fakeContainer("c-own", "shop-web-1", "nginx", "running", map[string]interface{}{
			"Labels": map[string]string{"com.docker.compose.project": "shop", "com.docker.compose.service": "web"},
			"Ports":  []interface{}{fakePublished("0.0.0.0", 8081, 80, "tcp")},
		}),
	}
	compose := "services:\n  web:\n    image: nginx\n    ports: [\"5432:80\", \"8080:80\", \"8081:80\", \"53:53/tcp\"]\n  dns:\n    image: coredns\n    ports:\n      - \"53:53/udp\"\n"

	t.Run("an administrator is told which container holds the port", func(t *testing.T) {
		conflicts := findingsWithCode(preflightStackAs(t, d, adminViewer(), "shop", compose, "", nil), "port_conflict")
		require.Len(t, conflicts, 2, "5432 (db) and 53/udp (dns); the stopped container and the stack's own container do not count")
		msgs := conflicts[0].Message + " | " + conflicts[1].Message
		assert.Contains(t, msgs, `5432/tcp (service web) is already published by container "db"`)
		assert.Contains(t, msgs, `53/udp (service dns) is already published by container "dns"`)
		for _, f := range conflicts {
			assert.Equal(t, SeverityBlock, f.Severity)
			assert.True(t, f.Overridable, "the facts can be stale, so an administrator may force")
		}
	})

	t.Run("a restricted user is not told which container it is", func(t *testing.T) {
		for name, fs := range map[string][]Finding{
			"restricted deployer": preflightStackAs(t, d, restrictedViewer(), "shop", compose, "", nil),
			"no viewer at all":    PreflightStack(context.Background(), d.Client, "shop", compose, "", nil),
		} {
			conflicts := findingsWithCode(fs, "port_conflict")
			require.Len(t, conflicts, 2, name)
			for _, f := range conflicts {
				assert.Contains(t, f.Message, "another container on this host", name)
				assert.NotContains(t, f.Message, `"db"`, name)
				assert.NotContains(t, f.Message, `"dns"`, name)
			}
		}
	})

	t.Run("the stack's own containers are replaced by the deploy, not in the way", func(t *testing.T) {
		fs := preflightStackAs(t, d, adminViewer(), "shop", "services:\n  web:\n    image: nginx\n    ports: [\"8081:80\"]\n", "", nil)
		wantNoFinding(t, fs, "port_conflict")
		fs = preflightStackAs(t, d, adminViewer(), "other", "services:\n  web:\n    image: nginx\n    ports: [\"8081:80\"]\n", "", nil)
		wantFinding(t, fs, "port_conflict", SeverityBlock)
	})

	t.Run("address and protocol decide whether ports collide", func(t *testing.T) {
		// The existing bind is 127.0.0.1:53/udp.
		for spec, collides := range map[string]bool{
			"127.0.0.1:53:53/udp":   true,
			"0.0.0.0:53:53/udp":     true,
			"53:53/udp":             true,
			"192.168.1.5:53:53/udp": false,
			"127.0.0.1:53:53/tcp":   false,
			"127.0.0.1:54:53/udp":   false,
		} {
			fs := preflightStackAs(t, d, adminViewer(), "n", "services:\n  dns:\n    image: x\n    ports: [\""+spec+"\"]\n", "", nil)
			if collides {
				wantFinding(t, fs, "port_conflict", SeverityBlock)
			} else {
				wantNoFinding(t, fs, "port_conflict")
			}
		}
	})

	t.Run("a port range is checked as a whole", func(t *testing.T) {
		fs := preflightStackAs(t, d, adminViewer(), "n", "services:\n  w:\n    image: x\n    ports: [\"5400-5440:5400-5440\"]\n", "", nil)
		wantFinding(t, fs, "port_conflict", SeverityBlock)
	})

	t.Run("the same port published twice in one file", func(t *testing.T) {
		dup := "services:\n  a:\n    image: x\n    ports: [\"9000:80\"]\n  b:\n    image: x\n    ports:\n      - target: 80\n        published: 9000\n"
		fs := preflightStackAs(t, d, adminViewer(), "n", dup, "", nil)
		f := wantFinding(t, fs, "port_duplicate", SeverityBlock)
		assert.False(t, f.Overridable, "two services can never both own a port")
	})

	t.Run("Docker not answering is a note, never a block", func(t *testing.T) {
		d.Failing["GET /containers/json"] = http.StatusInternalServerError
		defer delete(d.Failing, "GET /containers/json")
		fs := preflightStackAs(t, d, adminViewer(), "shop", compose, "", nil)
		wantNoFinding(t, fs, "port_conflict")
		note := wantFinding(t, fs, "docker_unavailable", SeverityInfo)
		assert.Contains(t, note.Message, "containers")
	})

	t.Run("without a Docker client the checks that need it are skipped", func(t *testing.T) {
		fs := PreflightStackAs(context.Background(), nil, adminViewer(), "shop", compose, "", nil)
		assert.False(t, hasBlock(fs), codesOf(fs))
		wantFinding(t, fs, "docker_unavailable", SeverityInfo)
	})
}

func TestPreflightStack_NameConflicts(t *testing.T) {
	safetyEnv(t)
	d := newSafetyDocker(t)
	d.Containers = []map[string]interface{}{
		fakeContainer("c-web", "web", "nginx", "running", nil),
		fakeContainer("c-own", "shop-b", "nginx", "exited", map[string]interface{}{
			"Labels": map[string]string{"com.docker.compose.project": "shop", "com.docker.compose.service": "b"}}),
	}
	compose := "services:\n  a:\n    image: x\n    container_name: web\n  b:\n    image: x\n    container_name: shop-b\n  c:\n    image: x\n    container_name: free-name\n"

	fs := preflightStackAs(t, d, adminViewer(), "shop", compose, "", nil)
	conflict := wantFinding(t, fs, "name_conflict", SeverityBlock)
	assert.Contains(t, conflict.Message, `"web" (service a)`)
	assert.True(t, conflict.Overridable)

	t.Run("two services asking for the same name", func(t *testing.T) {
		fs := preflightStackAs(t, d, adminViewer(), "shop", "services:\n  a:\n    image: x\n    container_name: same\n  b:\n    image: x\n    container_name: same\n", "", nil)
		f := wantFinding(t, fs, "name_duplicate", SeverityBlock)
		assert.False(t, f.Overridable)
	})

	t.Run("names that come from variables are resolved first", func(t *testing.T) {
		fs := preflightStackAs(t, d, adminViewer(), "shop", "services:\n  a:\n    image: x\n    container_name: ${NAME}\n", "NAME=web\n", nil)
		wantFinding(t, fs, "name_conflict", SeverityBlock)
		fs = preflightStackAs(t, d, adminViewer(), "shop", "services:\n  a:\n    image: x\n    container_name: ${NAME}\n", "", nil)
		wantNoFinding(t, fs, "name_conflict")
	})
}

func TestPreflightStack_ExternalNetworksAndVolumes(t *testing.T) {
	safetyEnv(t)
	d := newSafetyDocker(t)
	d.Networks = []map[string]interface{}{{"Name": "front", "Id": "n-front", "Driver": "bridge"}}
	compose := `services:
  web:
    image: nginx
    networks: [front, back]
    volumes: ["shared:/data", "scratch:/tmp"]
networks:
  front:
    external: true
  back:
    external: true
    name: legacy_back
  unused: {}
volumes:
  shared:
    external: true
  scratch: {}
`
	fs := preflightStackAs(t, d, adminViewer(), "shop", compose, "", nil)
	net := wantFinding(t, fs, "external_network_missing", SeverityBlock)
	assert.Contains(t, net.Message, `"legacy_back"`, "the real name behind the alias is what must exist")
	assert.Contains(t, net.Message, "docker network create legacy_back")
	vol := wantFinding(t, fs, "external_volume_missing", SeverityBlock)
	assert.Contains(t, vol.Message, `"shared"`)
	assert.True(t, net.Overridable && vol.Overridable)

	t.Run("nothing to report once they exist", func(t *testing.T) {
		d.Networks = append(d.Networks, map[string]interface{}{"Name": "legacy_back", "Id": "n-back"})
		d.Volumes = []map[string]interface{}{{"Name": "shared", "Driver": "local"}}
		fs := preflightStackAs(t, d, adminViewer(), "shop", compose, "", nil)
		wantNoFinding(t, fs, "external_network_missing")
		wantNoFinding(t, fs, "external_volume_missing")
	})

	t.Run("a network the file never declares", func(t *testing.T) {
		fs := preflightStackAs(t, d, adminViewer(), "shop", "services:\n  web:\n    image: nginx\n    networks: [ghost]\n", "", nil)
		f := wantFinding(t, fs, "network_undefined", SeverityBlock)
		assert.Contains(t, f.Message, "ghost")
	})

	t.Run("the default network needs no declaration", func(t *testing.T) {
		fs := preflightStackAs(t, d, adminViewer(), "shop", "services:\n  web:\n    image: nginx\n    networks: [default]\n", "", nil)
		wantNoFinding(t, fs, "network_undefined")
	})

	t.Run("a Docker that cannot list networks does not block", func(t *testing.T) {
		d.Networks = nil
		d.Failing["GET /networks"] = http.StatusInternalServerError
		defer delete(d.Failing, "GET /networks")
		fs := preflightStackAs(t, d, adminViewer(), "shop", compose, "", nil)
		wantNoFinding(t, fs, "external_network_missing")
		assert.Contains(t, wantFinding(t, fs, "docker_unavailable", SeverityInfo).Message, "networks")
	})
}

func TestPreflightStack_Images(t *testing.T) {
	safetyEnv(t)
	d := newSafetyDocker(t)
	d.Images = []map[string]interface{}{
		{"Id": "sha256:aaa111", "RepoTags": []string{"nginx:latest"}, "RepoDigests": []string{}},
		{"Id": "sha256:bbb222", "RepoTags": []string{"registry.example.com/team/app:2.0"}, "RepoDigests": []string{"registry.example.com/team/app@sha256:" + strings.Repeat("c", 64)}},
	}
	d.ImageInfo["nginx"] = map[string]interface{}{"Id": "sha256:aaa111", "Architecture": "arm64", "Os": "linux"}
	d.ImageInfo["registry.example.com/team/app:2.0"] = map[string]interface{}{"Id": "sha256:bbb222", "Architecture": "amd64", "Os": "linux"}

	compose := `services:
  web:
    image: nginx
  app:
    image: registry.example.com/team/app:2.0
  pinned:
    image: registry.example.com/team/app@sha256:` + strings.Repeat("c", 64) + `
  cache:
    image: redis:7
  private:
    image: ghcr.io/acme/private:1
  arm:
    image: busybox
    platform: linux/arm64
  broken:
    image: Not A Valid Image
`
	fs := preflightStackAs(t, d, adminViewer(), "shop", compose, "", nil)

	t.Run("a local image built for another CPU", func(t *testing.T) {
		f := wantFinding(t, fs, "image_arch_mismatch", SeverityWarn)
		assert.Contains(t, f.Message, "arm64")
		assert.Contains(t, f.Message, "amd64", "x86_64 is the same CPU as amd64")
		assert.Contains(t, f.Message, "exec format error")
	})
	t.Run("images that must be pulled", func(t *testing.T) {
		f := wantFinding(t, fs, "image_pull", SeverityInfo)
		assert.Contains(t, f.Message, "3 images are not on this host yet")
		for _, want := range []string{"redis:7", "ghcr.io/acme/private:1", "busybox"} {
			assert.Contains(t, f.Message, want)
		}
		assert.NotContains(t, f.Message, "nginx")
		assert.NotContains(t, f.Message, "team/app", "local tags and pinned digests count as present")
	})
	t.Run("a platform that needs emulation", func(t *testing.T) {
		f := wantFinding(t, fs, "platform_emulation", SeverityWarn)
		assert.Contains(t, f.Message, "Service arm")
	})
	t.Run("an invalid reference blocks", func(t *testing.T) {
		f := wantFinding(t, fs, "invalid_image_ref", SeverityBlock)
		assert.Contains(t, f.Message, "Service broken")
	})
	t.Run("private registries are hinted at without calling them", func(t *testing.T) {
		f := wantFinding(t, fs, "registry_credentials", SeverityInfo)
		assert.Contains(t, f.Message, "ghcr.io")
		assert.NotContains(t, f.Message, "docker.io")
		for _, call := range d.Calls {
			assert.NotContains(t, call, "/distribution/", "a registry is never queried")
		}

		require.NoError(t, db.GormDB.Create(&db.Registry{Name: "gh", URL: "https://ghcr.io", Username: "u"}).Error)
		wantNoFinding(t, preflightStackAs(t, d, adminViewer(), "shop", compose, "", nil), "registry_credentials")
	})

	t.Run("services that build locally are not pulled", func(t *testing.T) {
		fs := preflightStackAs(t, d, adminViewer(), "shop", "services:\n  app:\n    image: mine/app:dev\n    build: .\n", "", nil)
		wantNoFinding(t, fs, "image_pull")
	})

	t.Run("an aarch64 host runs arm64 images", func(t *testing.T) {
		d.Info["Architecture"] = "aarch64"
		fs := preflightStackAs(t, d, adminViewer(), "shop", "services:\n  web:\n    image: nginx\n", "", nil)
		wantNoFinding(t, fs, "image_arch_mismatch")
		d.Info["Architecture"] = "x86_64"
	})

	t.Run("hostile image names are bounded and printable", func(t *testing.T) {
		long := "services:\n  a:\n    image: \"" + strings.Repeat("A", 400) + "\\n\\x07bad\"\n"
		fs := preflightStackAs(t, d, adminViewer(), "shop", long, "", nil)
		f := wantFinding(t, fs, "invalid_image_ref", SeverityBlock)
		assert.Less(t, len(f.Message), 400)
		assert.NotContains(t, f.Message, "\n")
		assert.NotContains(t, f.Message, "\x07")
	})
}

func TestPreflightStack_Disk(t *testing.T) {
	safetyEnv(t)
	d := newSafetyDocker(t)
	pull := "services:\n  web:\n    image: not-here:1\n"
	local := "services:\n  web:\n    image: here:1\n"
	d.Images = []map[string]interface{}{{"Id": "sha256:1", "RepoTags": []string{"here:1"}}}
	set := func(total, used int64) { diskUsageFn = func() (int64, int64, error) { return total, used, nil } }
	const gib = int64(1) << 30
	const mib = int64(1) << 20

	set(100*gib, 100*gib-100*mib)
	f := wantFinding(t, preflightStackAs(t, d, adminViewer(), "s", local, "", nil), "disk_critical", SeverityBlock)
	assert.True(t, f.Overridable)
	assert.Contains(t, f.Message, "100 MiB")

	set(100*gib, 99*gib)
	f = wantFinding(t, preflightStackAs(t, d, adminViewer(), "s", pull, "", nil), "disk_low", SeverityWarn)
	assert.Contains(t, f.Message, "1 image is")
	assert.Contains(t, wantFinding(t, preflightStackAs(t, d, adminViewer(), "s", local, "", nil), "disk_low", SeverityWarn).Message, "99% full")

	set(100*gib, 91*gib)
	wantFinding(t, preflightStackAs(t, d, adminViewer(), "s", pull, "", nil), "disk_low", SeverityWarn)
	wantNoFinding(t, preflightStackAs(t, d, adminViewer(), "s", local, "", nil), "disk_low")

	set(1000*gib, 960*gib)
	f = wantFinding(t, preflightStackAs(t, d, adminViewer(), "s", local, "", nil), "disk_low", SeverityWarn)
	assert.Contains(t, f.Message, "96% full")

	set(100*gib, 10*gib)
	fs := preflightStackAs(t, d, adminViewer(), "s", pull, "", nil)
	wantNoFinding(t, fs, "disk_low")
	wantNoFinding(t, fs, "disk_critical")

	diskUsageFn = func() (int64, int64, error) { return 0, 0, assert.AnError }
	assert.False(t, hasBlock(preflightStackAs(t, d, adminViewer(), "s", pull, "", nil)), "an unreadable disk is not a reason to block")
}

func TestPreflightStack_MemoryOvercommit(t *testing.T) {
	safetyEnv(t)
	d := newSafetyDocker(t)
	d.Info["MemTotal"] = 4 << 30

	over := "services:\n  a:\n    image: x\n    deploy:\n      replicas: 2\n      resources:\n        limits:\n          memory: 3g\n"
	f := wantFinding(t, preflightStackAs(t, d, adminViewer(), "s", over, "", nil), "memory_overcommit", SeverityWarn)
	assert.Contains(t, f.Message, "6.0 GiB")
	assert.Contains(t, f.Message, "4.0 GiB")

	fits := "services:\n  a:\n    image: x\n    mem_limit: 512m\n  b:\n    image: x\n    mem_limit: 1g\n"
	wantNoFinding(t, preflightStackAs(t, d, adminViewer(), "s", fits, "", nil), "memory_overcommit")

	byVariable := "services:\n  a:\n    image: x\n    mem_limit: ${LIMIT}\n"
	wantFinding(t, preflightStackAs(t, d, adminViewer(), "s", byVariable, "LIMIT=8g\n", nil), "memory_overcommit", SeverityWarn)
	wantNoFinding(t, preflightStackAs(t, d, adminViewer(), "s", byVariable, "", nil), "memory_overcommit")
}

func TestPreflightStack_UnresolvedVariables(t *testing.T) {
	safetyEnv(t)
	compose := `services:
  web:
    image: ${IMAGE:-nginx}:${TAG}
    environment:
      DB_PASSWORD: ${DB_PASSWORD}
      MODE: ${MODE:-prod}
      TOKEN: ${API_TOKEN:?API_TOKEN is required}
    command: echo $$HOME
`
	env := "TAG=1.25\nOTHER_SECRET=hunter2-top-secret\n"
	fs := preflightStackAs(t, nil, adminViewer(), "shop", compose, env, nil)

	missing := wantFinding(t, fs, "unresolved_variable", SeverityWarn)
	assert.Contains(t, missing.Message, "DB_PASSWORD")
	assert.Contains(t, missing.Message, "services.web.environment.DB_PASSWORD")
	required := wantFinding(t, fs, "required_variable_missing", SeverityBlock)
	assert.Contains(t, required.Message, "API_TOKEN")
	assert.True(t, required.Overridable)
	for _, f := range fs {
		assert.NotContains(t, f.Message, "hunter2-top-secret", "values never appear in findings")
		assert.NotContains(t, f.Message, "1.25")
		assert.NotContains(t, f.Message, "TAG", "a defined variable is not reported")
	}

	t.Run("nothing to report when everything resolves", func(t *testing.T) {
		fs := preflightStackAs(t, nil, adminViewer(), "shop", compose, env+"DB_PASSWORD=x\nAPI_TOKEN=y\n", nil)
		wantNoFinding(t, fs, "unresolved_variable")
		wantNoFinding(t, fs, "required_variable_missing")
	})

	t.Run("the same variable used in many places is one finding", func(t *testing.T) {
		repeated := "services:\n  a:\n    image: ${X}\n  b:\n    image: ${X}\n    command: ${X}\n"
		f := wantFinding(t, preflightStackAs(t, nil, adminViewer(), "shop", repeated, "", nil), "unresolved_variable", SeverityWarn)
		assert.Contains(t, f.Message, "and 2 more places")
	})

	t.Run("variables inside the .env itself", func(t *testing.T) {
		fs := preflightStackAs(t, nil, adminViewer(), "shop", "services:\n  a:\n    image: x\n", "BASE=${ROOT_DIR}/data\nLITERAL='${NOT_EXPANDED}'\n", nil)
		f := wantFinding(t, fs, "unresolved_variable", SeverityWarn)
		assert.Contains(t, f.Message, "ROOT_DIR")
		assert.Contains(t, f.Message, ".env: BASE")
	})

	t.Run("an excessive number of unresolved variables is summarised", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("services:\n  a:\n    image: x\n    environment:\n")
		for i := 0; i < 40; i++ {
			b.WriteString("      K" + strings.Repeat("A", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ": ${V" + strings.Repeat("X", i) + "}\n")
		}
		fs := preflightStackAs(t, nil, adminViewer(), "shop", b.String(), "", nil)
		assert.LessOrEqual(t, len(findingsWithCode(fs, "unresolved_variable")), maxFindingsPerKind+1)
	})
}

func TestPreflightStack_UnsafeBindPaths(t *testing.T) {
	safetyEnv(t)
	compose := `services:
  agent:
    image: x
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /:/host:ro
      - /etc:/hostetc:ro
      - /proc:/p
      - /sys:/s
      - ./data:/data
      - /srv/data:/safe
      - pgdata:/var/lib/postgresql/data
      - type: bind
        source: /run/docker.sock
        target: /sock
volumes:
  pgdata: {}
`
	t.Run("an administrator is warned", func(t *testing.T) {
		fs := preflightStackAs(t, nil, adminViewer(), "s", compose, "", nil)
		unsafe := findingsWithCode(fs, "unsafe_bind_path")
		require.Len(t, unsafe, 6, "docker.sock, /, /etc, /proc, /sys and the long-syntax socket; not ./data, /srv/data or the named volume")
		for _, f := range unsafe {
			assert.Equal(t, SeverityWarn, f.Severity)
			assert.Contains(t, f.Message, "Service agent mounts")
		}
		assert.False(t, hasBlock(fs), codesOf(fs))
		wantFinding(t, fs, "ephemeral_bind_path", SeverityWarn)
	})

	t.Run("everybody else is blocked, and cannot force it", func(t *testing.T) {
		for name, fs := range map[string][]Finding{
			"deployer":  preflightStackAs(t, nil, restrictedViewer(), "s", compose, "", nil),
			"no viewer": PreflightStack(context.Background(), nil, "s", compose, "", nil),
		} {
			unsafe := findingsWithCode(fs, "unsafe_bind_path")
			require.Len(t, unsafe, 6, name)
			for _, f := range unsafe {
				assert.Equal(t, SeverityBlock, f.Severity, name)
				assert.False(t, f.Overridable, name)
			}
		}
	})

	t.Run("paths that merely look similar are fine", func(t *testing.T) {
		safe := "services:\n  a:\n    image: x\n    volumes:\n      - /etc/nginx/conf.d:/c:ro\n      - /var/log/app:/l\n      - /opt/etcetera:/e\n      - /varnish:/v\n      - /data/proc:/p\n"
		wantNoFinding(t, preflightStackAs(t, nil, restrictedViewer(), "s", safe, "", nil), "unsafe_bind_path")
	})

	t.Run("a path that comes from a variable is resolved first", func(t *testing.T) {
		viaVar := "services:\n  a:\n    image: x\n    volumes: [\"${HOST_DIR}:/h\"]\n"
		wantFinding(t, preflightStackAs(t, nil, restrictedViewer(), "s", viaVar, "HOST_DIR=/etc\n", nil), "unsafe_bind_path", SeverityBlock)
		wantNoFinding(t, preflightStackAs(t, nil, restrictedViewer(), "s", viaVar, "HOST_DIR=/srv/app\n", nil), "unsafe_bind_path")
	})

	t.Run("privileged services and the host's process namespace", func(t *testing.T) {
		fs := preflightStackAs(t, nil, adminViewer(), "s", "services:\n  a:\n    image: x\n    privileged: true\n    pid: host\n  b:\n    image: x\n", "", nil)
		assert.Contains(t, wantFinding(t, fs, "privileged_service", SeverityWarn).Message, "a run privileged")
		wantFinding(t, fs, "host_pid_namespace", SeverityWarn)
	})
}

func TestPreflightStack_StructureAndNames(t *testing.T) {
	safetyEnv(t)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "taken", ComposeContent: "services: {}"}).Error)

	tests := []struct {
		name, stack, compose, env string
		code                      string
		severity                  string
		overridable               bool
	}{
		{"broken YAML", "s", "services:\n  web:\n   image: x\n  - oops\n", "", "compose_invalid", SeverityBlock, true},
		{"top level is not a mapping", "s", "- a\n- b\n", "", "compose_invalid", SeverityBlock, true},
		{"service is not a mapping", "s", "services:\n  web: nginx\n", "", "service_invalid", SeverityBlock, true},
		{"service without image or build", "s", "services:\n  web:\n    restart: always\n", "", "service_no_image", SeverityBlock, true},
		{"no services at all", "s", "version: '3'\n", "", "no_services", SeverityWarn, false},
		{"stack name with spaces", "my stack", "services:\n  a:\n    image: x\n", "", "stack_name_invalid", SeverityBlock, false},
		{"stack name with capitals", "MyStack", "services:\n  a:\n    image: x\n", "", "stack_name_invalid", SeverityBlock, false},
		{"stack name already in use", "taken", "services:\n  a:\n    image: x\n", "", "stack_name_taken", SeverityBlock, false},
		{"env_file that the workspace does not have", "s", "services:\n  a:\n    image: x\n    env_file: ./secrets.env\n", "", "env_file_missing", SeverityBlock, true},
		{"env_file .env without any env content", "s", "services:\n  a:\n    image: x\n    env_file: .env\n", "", "env_file_missing", SeverityBlock, true},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			f := wantFinding(t, preflightStackAs(t, nil, adminViewer(), tc.stack, tc.compose, tc.env, nil), tc.code, tc.severity)
			assert.Equal(t, tc.overridable, f.Overridable)
		})
	}

	t.Run("things that look wrong but are fine", func(t *testing.T) {
		for name, compose := range map[string]string{
			"image from extends":        "services:\n  a:\n    extends:\n      service: base\n  base:\n    image: x\n",
			"build instead of an image": "services:\n  a:\n    build: .\n",
			"env_file .env with env":    "services:\n  a:\n    image: x\n    env_file: .env\n",
			"optional env_file":         "services:\n  a:\n    image: x\n    env_file:\n      - path: ./extra.env\n        required: false\n",
		} {
			env := ""
			if strings.Contains(name, "with env") {
				env = "A=1\n"
			}
			fs := preflightStackAs(t, nil, adminViewer(), "s", compose, env, nil)
			assert.False(t, hasBlock(fs), "%s: %v", name, codesOf(fs))
		}
	})

	t.Run("the stack being edited is not 'already in use'", func(t *testing.T) {
		var stored db.Stack
		require.NoError(t, db.GormDB.Where("name = ?", "taken").First(&stored).Error)
		wantNoFinding(t, preflightStackAs(t, nil, adminViewer(), "taken", "services:\n  a:\n    image: x\n", "", &stored), "stack_name_taken")
	})

	t.Run("an alias bomb is refused rather than expanded", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("a: &a [\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\"]\n")
		prev := "a"
		for _, n := range []string{"b", "c", "d", "e", "f", "g", "h", "i", "j"} {
			b.WriteString(n + ": &" + n + " [*" + prev + ",*" + prev + ",*" + prev + ",*" + prev + ",*" + prev + ",*" + prev + ",*" + prev + ",*" + prev + ",*" + prev + "]\n")
			prev = n
		}
		b.WriteString("services: {}\n")
		wantFinding(t, preflightStackAs(t, nil, adminViewer(), "s", b.String(), "", nil), "compose_invalid", SeverityBlock)
	})
}

func TestPreflightStack_RecreatePreview(t *testing.T) {
	revisionTestEnv(t)
	prevDisk := diskUsageFn
	diskUsageFn = func() (int64, int64, error) { return 100 << 30, 10 << 30, nil }
	t.Cleanup(func() { diskUsageFn = prevDisk })
	fakeDockerOnPath(t, 0, "ok\n")

	v1 := "services:\n  web:\n    image: nginx:1.24\n    ports: [\"8080:80\"]\n    environment:\n      LOG_LEVEL: info\n  db:\n    image: postgres:16\n  old:\n    image: legacy\n"
	stack := createStackAs(t, mcpAdmin, "shop", v1, "")
	code, body := deployStackREST(t, mcpAdmin, stack.ID)
	require.Equal(t, http.StatusOK, code, string(body))

	d := newSafetyDocker(t)
	labels := func(service string) map[string]interface{} {
		return map[string]interface{}{"Labels": map[string]string{"com.docker.compose.project": "shop", "com.docker.compose.service": service}}
	}
	allUp := func() {
		d.Containers = []map[string]interface{}{
			fakeContainer("c1", "shop-web-1", "nginx:1.24", "running", labels("web")),
			fakeContainer("c2", "shop-db-1", "postgres:16", "running", labels("db")),
			fakeContainer("c3", "shop-old-1", "legacy", "running", labels("old")),
		}
	}
	allUp()
	var current db.Stack
	require.NoError(t, db.GormDB.First(&current, stack.ID).Error)

	v2 := "services:\n  web:\n    image: nginx:1.25\n    ports: [\"8080:80\"]\n    environment:\n      LOG_LEVEL: debug\n  db:\n    image: postgres:16\n  cache:\n    image: redis:7\n"
	res := runStackPreflightFull(context.Background(), d.Client, preflightViewer{Admin: true, UserID: mcpAdmin}, "shop", v2, "", &current)
	require.NotNil(t, res.Plan)
	assert.Equal(t, "running revision #1", res.Plan.Baseline, "the revision that was deployed, not just the stored text")
	assert.Equal(t, []string{"cache"}, res.Plan.Created)
	assert.Equal(t, []string{"old"}, res.Plan.Removed)
	assert.Equal(t, []string{"db"}, res.Plan.Unchanged)
	require.Len(t, res.Plan.Recreated, 1)
	assert.Equal(t, "web", res.Plan.Recreated[0].Name)
	assert.Equal(t, []string{"image", "environment: LOG_LEVEL"}, res.Plan.Recreated[0].Changes)

	recreated := wantFinding(t, res.Findings, "services_recreated", SeverityInfo)
	assert.Contains(t, recreated.Message, "1 service will likely be recreated")
	assert.Contains(t, recreated.Message, "running revision #1")
	assert.Contains(t, wantFinding(t, res.Findings, "services_removed", SeverityWarn).Message, "old")
	assert.Contains(t, wantFinding(t, res.Findings, "services_created", SeverityInfo).Message, "cache")

	t.Run("two services, as the spec's example reads", func(t *testing.T) {
		allUp()
		v3 := "services:\n  web:\n    image: nginx:1.26\n  db:\n    image: postgres:17\n  old:\n    image: legacy\n"
		fs := PreflightStackAs(context.Background(), d.Client, adminViewer(), "shop", v3, "", &current)
		assert.Contains(t, wantFinding(t, fs, "services_recreated", SeverityInfo).Message, "2 services will likely be recreated")
	})

	t.Run("a service with no container yet is created, not recreated", func(t *testing.T) {
		allUp()
		d.Containers = d.Containers[:1] // only web is up
		res := runStackPreflightFull(context.Background(), d.Client, preflightViewer{Admin: true}, "shop", v2, "", &current)
		assert.ElementsMatch(t, []string{"cache", "db"}, res.Plan.Created)
		assert.Empty(t, res.Plan.Removed, "nothing of the old service is running")
		require.Len(t, res.Plan.Recreated, 1)
	})

	t.Run("a container whose service is no longer in the file is an orphan", func(t *testing.T) {
		allUp()
		d.Containers = append(d.Containers, fakeContainer("c9", "shop-ghost-1", "x", "exited", labels("ghost")))
		fs := PreflightStackAs(context.Background(), d.Client, adminViewer(), "shop", v1, "", &current)
		assert.Contains(t, wantFinding(t, fs, "services_removed", SeverityWarn).Message, "ghost")
	})

	t.Run("nothing changed", func(t *testing.T) {
		allUp()
		fs := PreflightStackAs(context.Background(), d.Client, adminViewer(), "shop", v1, "", &current)
		wantFinding(t, fs, "no_changes", SeverityInfo)
	})

	t.Run("unsaved text is compared with the stored definition when nothing was ever deployed", func(t *testing.T) {
		fresh := createStackAs(t, mcpAdmin, "fresh", "services:\n  web:\n    image: a\n", "")
		var cur db.Stack
		require.NoError(t, db.GormDB.First(&cur, fresh.ID).Error)
		res := runStackPreflightFull(context.Background(), nil, preflightViewer{Admin: true}, "fresh", "services:\n  web:\n    image: b\n", "", &cur)
		require.NotNil(t, res.Plan)
		assert.Equal(t, "the stored definition", res.Plan.Baseline)
		require.Len(t, res.Plan.Recreated, 1)

		res = runStackPreflightFull(context.Background(), nil, preflightViewer{Admin: true}, "fresh", "services:\n  web:\n    image: a\n", "", &cur)
		wantNoFinding(t, res.Findings, "no_changes")
	})

	t.Run("a new stack has nothing to compare with", func(t *testing.T) {
		res := runStackPreflightFull(context.Background(), d.Client, preflightViewer{Admin: true}, "brand-new", v1, "", nil)
		assert.Nil(t, res.Plan)
	})
}

func TestPreflightContainerCreate(t *testing.T) {
	safetyEnv(t)
	d := newSafetyDocker(t)
	d.Containers = []map[string]interface{}{
		fakeContainer("c-web", "web", "nginx", "running", nil),
		fakeContainer("c-db", "db", "postgres", "running", map[string]interface{}{"Ports": []interface{}{fakePublished("0.0.0.0", 5432, 5432, "tcp")}}),
	}
	d.Networks = []map[string]interface{}{{"Name": "backend", "Id": "n1"}}

	bad := ContainerCreateRequest{
		Name: "web", Image: "nginx", Ports: []string{"5432:80", "9000:90", "9000:91", "1.2.3.4:5000:80"},
		Volumes: []string{"/var/run/docker.sock:/var/run/docker.sock", "./rel:/x", "named:/y"},
		Network: "ghost", RestartPolicy: "sometimes", MemoryMB: 4,
	}
	fs := PreflightContainerCreateAs(context.Background(), d.Client, adminViewer(), bad)

	assert.True(t, wantFinding(t, fs, "name_conflict", SeverityBlock).Overridable)
	assert.Contains(t, wantFinding(t, fs, "port_conflict", SeverityBlock).Message, `container "db"`)
	assert.Contains(t, wantFinding(t, fs, "port_duplicate", SeverityBlock).Message, "9000/tcp")
	wantFinding(t, fs, "port_format_ignored", SeverityWarn)
	wantFinding(t, fs, "unsafe_bind_path", SeverityWarn)
	wantFinding(t, fs, "relative_bind_path", SeverityWarn)
	assert.Contains(t, wantFinding(t, fs, "network_not_found", SeverityBlock).Message, "ghost")
	wantFinding(t, fs, "invalid_restart_policy", SeverityBlock)
	wantFinding(t, fs, "memory_too_small", SeverityBlock)
	wantFinding(t, fs, "image_pull", SeverityInfo)

	t.Run("a non-administrator may not mount the host", func(t *testing.T) {
		fs := PreflightContainerCreateAs(context.Background(), d.Client, restrictedViewer(), bad)
		f := wantFinding(t, fs, "unsafe_bind_path", SeverityBlock)
		assert.False(t, f.Overridable)
		assert.Contains(t, wantFinding(t, fs, "port_conflict", SeverityBlock).Message, "another container on this host")
		fs = PreflightContainerCreate(context.Background(), d.Client, bad)
		wantFinding(t, fs, "unsafe_bind_path", SeverityBlock)
	})

	t.Run("a sensible request passes", func(t *testing.T) {
		good := ContainerCreateRequest{Name: "api", Image: "nginx", Ports: []string{"8090:80"}, Volumes: []string{"data:/data"}, Network: "backend", RestartPolicy: "unless-stopped", MemoryMB: 256}
		d.Images = []map[string]interface{}{{"Id": "sha256:1", "RepoTags": []string{"nginx:latest"}}}
		fs := PreflightContainerCreateAs(context.Background(), d.Client, adminViewer(), good)
		assert.False(t, hasBlock(fs), codesOf(fs))
		assert.Empty(t, findingsWithCode(fs, "image_pull"), "the image is already here")
	})

	t.Run("an image is required", func(t *testing.T) {
		wantFinding(t, PreflightContainerCreateAs(context.Background(), d.Client, adminViewer(), ContainerCreateRequest{Name: "x"}), "image_required", SeverityBlock)
	})

	t.Run("a memory limit above the host's RAM", func(t *testing.T) {
		d.Info["MemTotal"] = 1 << 30
		fs := PreflightContainerCreateAs(context.Background(), d.Client, adminViewer(), ContainerCreateRequest{Image: "nginx", MemoryMB: 4096})
		wantFinding(t, fs, "memory_overcommit", SeverityWarn)
	})

	t.Run("host and container-mode networks need no lookup", func(t *testing.T) {
		for _, n := range []string{"host", "none", "bridge", "default", "container:web"} {
			fs := PreflightContainerCreateAs(context.Background(), d.Client, adminViewer(), ContainerCreateRequest{Image: "nginx", Network: n})
			wantNoFinding(t, fs, "network_not_found")
		}
	})
}

func TestPreflightREST_Stack(t *testing.T) {
	safetyEnv(t)
	d := newSafetyDocker(t)
	d.Containers = []map[string]interface{}{
		fakeContainer("c-db", "db", "postgres", "running", map[string]interface{}{"Ports": []interface{}{fakePublished("0.0.0.0", 5432, 5432, "tcp")}}),
	}
	compose := "services:\n  web:\n    image: ${IMAGE}\n    ports: [\"5432:80\"]\n    environment:\n      DB_PASSWORD: ${DB_PASSWORD}\n"
	stored := db.Stack{Name: "shop", ComposeContent: compose, EnvContent: "IMAGE=nginx\nDB_PASSWORD=hunter2-secret\n"}
	require.NoError(t, db.GormDB.Create(&stored).Error)
	h := handlePOSTPreflightStack(d.Client)
	call := func(who *UserClaims, body string) (int, []byte) {
		return safetyREST(t, h, http.MethodPost, "/preflight/stack", body, who, nil)
	}
	id := func() string { return safetyMustJSON(t, stored.ID) }

	t.Run("authentication and permissions", func(t *testing.T) {
		code, _ := call(nil, `{"compose_content":"services: {}"}`)
		assert.Equal(t, http.StatusUnauthorized, code)
		for name, uid := range map[string]int{"observer": mcpObserver, "starter": mcpStarter, "health": mcpHealth, "deleter": mcpDeleter, "deactivated": mcpDeactivated} {
			code, body := call(&UserClaims{ID: uid, IsAdmin: true, CanCreateDeployments: true}, `{"compose_content":"services: {}"}`)
			if name == "deactivated" {
				assert.Equal(t, http.StatusForbidden, code, "an inactive account is refused whatever its token claims")
				continue
			}
			assert.Equal(t, http.StatusForbidden, code, "%s: %s", name, body)
		}
		for name, uid := range map[string]int{"admin": mcpAdmin, "deployer": mcpDeployer, "editor": mcpEditor, "team deployer": mcpTeamDeploy} {
			code, body := call(&UserClaims{ID: uid}, `{"compose_content":"services: {}"}`)
			assert.Equal(t, http.StatusOK, code, "%s: %s", name, body)
		}
	})

	t.Run("a stored stack is checked with its own content and the answer carries no values", func(t *testing.T) {
		code, body := call(&UserClaims{ID: mcpDeployer}, `{"stack_id":`+id()+`}`)
		require.Equal(t, http.StatusOK, code, string(body))
		assert.NotContains(t, string(body), "hunter2-secret")
		var resp preflightResponse
		require.NoError(t, json.Unmarshal(body, &resp))
		assert.False(t, resp.OK)
		assert.Equal(t, 1, resp.Counts[SeverityBlock])
		wantFinding(t, resp.Findings, "port_conflict", SeverityBlock)
		wantNoFinding(t, resp.Findings, "unresolved_variable")
		assert.Equal(t, []string{"web"}, resp.Services)
		require.NotNil(t, resp.Plan)
		assert.Equal(t, "the stored definition", resp.Plan.Baseline)
	})

	t.Run("only an editor may check different content against an existing stack", func(t *testing.T) {
		edited := `{"stack_id":` + id() + `,"compose_content":"services:\n  web:\n    image: ${DB_PASSWORD}\n"}`
		code, body := call(&UserClaims{ID: mcpDeployer}, edited)
		assert.Equal(t, http.StatusForbidden, code, "otherwise the stored .env could be probed through the findings: %s", body)
		assert.NotContains(t, string(body), "hunter2")
		code, _ = call(&UserClaims{ID: mcpDeployer}, `{"stack_id":`+id()+`,"env_content":"X=1"}`)
		assert.Equal(t, http.StatusForbidden, code)
		code, _ = call(&UserClaims{ID: mcpEditor}, edited)
		assert.Equal(t, http.StatusOK, code)
		code, _ = call(&UserClaims{ID: mcpAdmin}, edited)
		assert.Equal(t, http.StatusOK, code)

		same := `{"stack_id":` + id() + `,"compose_content":` + safetyMustJSON(t, compose) + `}`
		code, _ = call(&UserClaims{ID: mcpDeployer}, same)
		assert.Equal(t, http.StatusOK, code, "sending back the stored text is not an edit")
	})

	t.Run("an unsaved definition needs no stack", func(t *testing.T) {
		code, body := call(&UserClaims{ID: mcpDeployer}, `{"name":"New-Stack","compose_content":"services:\n  a:\n    image: x\n    ports: [\"5432:5432\"]\n"}`)
		require.Equal(t, http.StatusOK, code, string(body))
		var resp preflightResponse
		require.NoError(t, json.Unmarshal(body, &resp))
		wantFinding(t, resp.Findings, "port_conflict", SeverityBlock)
		assert.Nil(t, resp.Plan)
	})

	t.Run("hostile input", func(t *testing.T) {
		for name, body := range map[string]string{
			"zero id":            `{"stack_id":0}`,
			"id beyond 32 bits":  `{"stack_id":99999999999}`,
			"unknown id":         `{"stack_id":123456}`,
			"negative id":        `{"stack_id":-1}`,
			"id as a string":     `{"stack_id":"1 OR 1=1"}`,
			"id as an object":    `{"stack_id":{"$ne":1}}`,
			"not json":           `{{{`,
			"compose as a list":  `{"compose_content":["a"]}`,
			"missing everything": `{}`,
			"blank compose":      `{"compose_content":"   "}`,
		} {
			code, resp := call(&UserClaims{ID: mcpAdmin}, body)
			assert.Contains(t, []int{http.StatusNotFound, http.StatusBadRequest}, code, "%s: %s", name, resp)
		}
		big := safetyMustJSON(t, map[string]string{"compose_content": "services:\n  a:\n    image: x\n# " + strings.Repeat("x", maxComposeBytes)})
		code, _ := call(&UserClaims{ID: mcpAdmin}, big)
		assert.Equal(t, http.StatusRequestEntityTooLarge, code)
		bigEnv := safetyMustJSON(t, map[string]string{"compose_content": "services: {}", "env_content": strings.Repeat("A=1\n", maxRevisionContentBytes/4+10)})
		code, _ = call(&UserClaims{ID: mcpAdmin}, bigEnv)
		assert.Equal(t, http.StatusRequestEntityTooLarge, code)
	})

	t.Run("a flood of checks is refused rather than queued", func(t *testing.T) {
		for i := 0; i < cap(preflightSlots); i++ {
			preflightSlots <- struct{}{}
		}
		code, _ := call(&UserClaims{ID: mcpAdmin}, `{"compose_content":"services: {}"}`)
		assert.Equal(t, http.StatusTooManyRequests, code)
		for i := 0; i < cap(preflightSlots); i++ {
			<-preflightSlots
		}
		code, _ = call(&UserClaims{ID: mcpAdmin}, `{"compose_content":"services: {}"}`)
		assert.Equal(t, http.StatusOK, code, "the slots are released afterwards")
	})
}

func TestPreflightREST_Container(t *testing.T) {
	safetyEnv(t)
	d := newSafetyDocker(t)
	d.Containers = []map[string]interface{}{fakeContainer("c-web", "web", "nginx", "running", nil)}
	h := handlePOSTPreflightContainer(d.Client)
	call := func(who *UserClaims, body string) (int, []byte) {
		return safetyREST(t, h, http.MethodPost, "/preflight/container", body, who, nil)
	}
	spec := `{"spec":{"name":"web","image":"nginx"}}`

	code, _ := call(nil, spec)
	assert.Equal(t, http.StatusUnauthorized, code)
	for _, uid := range []int{mcpObserver, mcpEditor, mcpHealth, mcpDeleter} {
		code, _ = call(&UserClaims{ID: uid}, spec)
		assert.Equal(t, http.StatusForbidden, code, "user %d", uid)
	}
	for _, uid := range []int{mcpAdmin, mcpDeployer, mcpStarter, mcpTeamDeploy} {
		code, body := call(&UserClaims{ID: uid}, spec)
		require.Equal(t, http.StatusOK, code, "user %d: %s", uid, body)
		var resp preflightResponse
		require.NoError(t, json.Unmarshal(body, &resp))
		assert.False(t, resp.OK)
		wantFinding(t, resp.Findings, "name_conflict", SeverityBlock)
	}

	for name, body := range map[string]string{
		"no spec":         `{}`,
		"null spec":       `{"spec":null}`,
		"not json":        `[`,
		"too many ports":  `{"spec":{"image":"x","ports":[` + strings.TrimSuffix(strings.Repeat(`"1:1",`, maxPreflightListEntries+1), ",") + `]}}`,
		"giant volume":    `{"spec":{"image":"x","volumes":["` + strings.Repeat("v", maxPreflightFieldLen+1) + `"]}}`,
		"giant image":     `{"spec":{"image":"` + strings.Repeat("i", maxPreflightFieldLen+1) + `"}}`,
		"ports not array": `{"spec":{"image":"x","ports":"8080:80"}}`,
	} {
		code, resp := call(&UserClaims{ID: mcpAdmin}, body)
		assert.Equal(t, http.StatusBadRequest, code, "%s: %s", name, resp)
	}
}

func TestStackDeployOperation_RunsThePreflight(t *testing.T) {
	opsTestEnv(t)
	require.NoError(t, SetFeatureSetting(policySettingAdminExempt, "true"))
	prevDisk := diskUsageFn
	diskUsageFn = func() (int64, int64, error) { return 100 << 30, 10 << 30, nil }
	t.Cleanup(func() { diskUsageFn = prevDisk })
	fakeDockerOnPath(t, 0, "Container shop-web-1 Started\n")

	d := newSafetyDocker(t)
	d.Containers = []map[string]interface{}{
		fakeContainer("c-db", "db", "postgres", "running", map[string]interface{}{"Ports": []interface{}{fakePublished("0.0.0.0", 5432, 5432, "tcp")}}),
	}
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "shop", ComposeContent: "services:\n  web:\n    image: nginx\n    ports: [\"5432:80\"]\n    volumes: [\"/etc:/h\"]\n"}).Error)
	params := map[string]string{"stack": "shop"}

	t.Run("a dry run shows what a deploy would run into", func(t *testing.T) {
		report, err := RunOperation(context.Background(), d.Client, userActor(mcpAdmin), "stack.deploy", params, RunOptions{DryRun: true})
		require.NoError(t, err)
		assert.Equal(t, RunBlocked, report.Run.Status)
		wantFinding(t, report.Findings, "port_conflict", SeverityBlock)
		wantFinding(t, report.Findings, "unsafe_bind_path", SeverityWarn)
	})

	t.Run("an administrator may force past a conflict that can be stale", func(t *testing.T) {
		report, err := RunOperation(context.Background(), d.Client, userActor(mcpAdmin), "stack.deploy", params, RunOptions{DryRun: true, Force: true})
		require.NoError(t, err)
		assert.Equal(t, RunDryRun, report.Run.Status)

		report, err = RunOperation(context.Background(), d.Client, userActor(mcpAdmin), "stack.deploy", params, RunOptions{Force: true})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, report.Run.Status)
	})

	t.Run("a deployer cannot force, and cannot mount the host at all", func(t *testing.T) {
		report, err := RunOperation(context.Background(), d.Client, userActor(mcpDeployer), "stack.deploy", params, RunOptions{DryRun: true, Force: true})
		require.NoError(t, err)
		assert.Equal(t, RunBlocked, report.Run.Status)
		f := wantFinding(t, report.Findings, "unsafe_bind_path", SeverityBlock)
		assert.False(t, f.Overridable)
		assert.Contains(t, wantFinding(t, report.Findings, "port_conflict", SeverityBlock).Message, "another container on this host")
	})
}
