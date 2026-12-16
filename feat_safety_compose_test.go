package main

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseEnvFile(t *testing.T) {
	env := parseEnvFile("# a comment\r\n" +
		"PLAIN=value\r\n" +
		"export EXPORTED=yes\n" +
		"  SPACED = padded  \n" +
		"QUOTED=\"double \\\"quoted\\\" text\"\n" +
		"LITERAL='single ${NOT_EXPANDED}'\n" +
		"INLINE=value # trailing comment\n" +
		"EMPTY=\n" +
		"HASH=abc#def\n" +
		"DUP=first\nDUP=second\n" +
		"BARE_KEY_FROM_HOST\n" +
		"1BAD=nope\n" +
		"=novalue\n" +
		"WITH-DASH.AND_DOT=ok\n")

	assert.Equal(t, "value", env.Vars["PLAIN"])
	assert.Equal(t, "yes", env.Vars["EXPORTED"])
	assert.Equal(t, "padded", env.Vars["SPACED"])
	assert.Equal(t, `double "quoted" text`, env.Vars["QUOTED"])
	assert.Equal(t, "single ${NOT_EXPANDED}", env.Vars["LITERAL"])
	assert.False(t, env.Interpolated["LITERAL"], "single quotes are taken literally")
	assert.True(t, env.Interpolated["PLAIN"])
	assert.Equal(t, "value", env.Vars["INLINE"])
	assert.Equal(t, "", env.Vars["EMPTY"])
	assert.Contains(t, env.Vars, "EMPTY", "an empty value is still a value")
	assert.Equal(t, "abc#def", env.Vars["HASH"], "a # without a space before it is part of the value")
	assert.Equal(t, "second", env.Vars["DUP"])
	assert.NotContains(t, env.Vars, "BARE_KEY_FROM_HOST")
	assert.NotContains(t, env.Vars, "1BAD")
	assert.Equal(t, "ok", env.Vars["WITH-DASH.AND_DOT"])
	assert.Empty(t, parseEnvFile("").Vars)
}

func TestInterpolate(t *testing.T) {
	env := map[string]string{"SET": "value", "EMPTY": "", "NAME": "web", "PORT": "8080"}
	tests := []struct {
		in       string
		want     string
		problems []varProblem
	}{
		{"plain text", "plain text", nil},
		{"${SET}", "value", nil},
		{"$SET and ${SET}", "value and value", nil},
		{"${MISSING}", "", []varProblem{{Name: "MISSING", Problem: varUnset}}},
		{"$MISSING-suffix", "-suffix", []varProblem{{Name: "MISSING", Problem: varUnset}}},
		{"${EMPTY}", "", nil},
		{"${MISSING:-fallback}", "fallback", nil},
		{"${EMPTY:-fallback}", "fallback", nil},
		{"${SET:-fallback}", "value", nil},
		{"${MISSING-fallback}", "fallback", nil},
		{"${EMPTY-fallback}", "", nil},
		{"${MISSING:-${NAME}}", "web", nil},
		{"${MISSING:-${ALSO_MISSING}}", "", []varProblem{{Name: "ALSO_MISSING", Problem: varUnset}}},
		{"${SET:-${ALSO_MISSING}}", "value", nil},
		{"${MISSING:?must be set}", "", []varProblem{{Name: "MISSING", Problem: varRequired}}},
		{"${EMPTY:?must be set}", "", []varProblem{{Name: "EMPTY", Problem: varRequired}}},
		{"${EMPTY?must be set}", "", nil},
		{"${MISSING?must be set}", "", []varProblem{{Name: "MISSING", Problem: varRequired}}},
		{"${SET:?must be set}", "value", nil},
		{"${SET:+alt}", "alt", nil},
		{"${MISSING:+alt}", "", nil},
		{"${EMPTY+alt}", "alt", nil},
		{"${MISSING+alt}", "", nil},
		{"$$HOME costs $$5", "$HOME costs $5", nil},
		{"100$ and $ alone", "100$ and $ alone", nil},
		{"${}", "${}", nil},
		{"${1BAD}", "${1BAD}", nil},
		{"${SET:~weird}", "${SET:~weird}", nil},
		{"unterminated ${SET", "unterminated ${SET", nil},
		{"image: ${REGISTRY:-docker.io}/library/nginx:${TAG:-latest}", "image: docker.io/library/nginx:latest", nil},
		{"${NAME}:${PORT}", "web:8080", nil},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.in, func(t *testing.T) {
			got, problems := interpolate(tc.in, env)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.problems, problems)
		})
	}
}

func TestCollectVarProblems_ReportsWhereVariablesAreUsed(t *testing.T) {
	proj, err := parseComposeProject(`
# ${IN_A_COMMENT} is not a reference
services:
  web:
    image: nginx:${TAG}
    ports:
      - "${HOST_PORT}:80"
    environment:
      DB_PASSWORD: ${DB_PASSWORD}
      MODE: ${MODE:-prod}
  db:
    image: postgres
    environment:
      - POSTGRES_PASSWORD=${DB_PASSWORD}
`)
	require.NoError(t, err)
	problems := collectVarProblems(proj.Doc, map[string]string{"TAG": "1"})

	byName := map[string][]string{}
	for _, p := range problems {
		byName[p.Name] = append(byName[p.Name], p.Where)
	}
	assert.Equal(t, []string{"services.db.environment[0]", "services.web.environment.DB_PASSWORD"}, byName["DB_PASSWORD"])
	assert.Equal(t, []string{"services.web.ports[0]"}, byName["HOST_PORT"])
	assert.NotContains(t, byName, "TAG")
	assert.NotContains(t, byName, "MODE", "a default satisfies the reference")
	assert.NotContains(t, byName, "IN_A_COMMENT", "comments are not part of the parsed document")
}

func TestParsePortSpec(t *testing.T) {
	tests := []struct {
		spec string
		want publishedPort
		ok   bool
	}{
		{"8080:80", publishedPort{Start: 8080, End: 8080, Proto: "tcp"}, true},
		{"127.0.0.1:8080:80", publishedPort{IP: "127.0.0.1", Start: 8080, End: 8080, Proto: "tcp"}, true},
		{"8080:80/udp", publishedPort{Start: 8080, End: 8080, Proto: "udp"}, true},
		{"[::1]:9000:9000", publishedPort{IP: "::1", Start: 9000, End: 9000, Proto: "tcp"}, true},
		{"9000-9010:9000-9010", publishedPort{Start: 9000, End: 9010, Proto: "tcp"}, true},
		{"0.0.0.0:53:53/UDP", publishedPort{IP: "0.0.0.0", Start: 53, End: 53, Proto: "udp"}, true},
		{"80", publishedPort{}, false},
		{"127.0.0.1::80", publishedPort{}, false},
		{"0:80", publishedPort{}, false},
		{"70000:80", publishedPort{}, false},
		{"abc:80", publishedPort{}, false},
		{"8080:80/icmp", publishedPort{}, false},
		{"9010-9000:80", publishedPort{}, false},
		{"1:2:3:4:5", publishedPort{}, false},
		{"[::1:80:80", publishedPort{}, false},
		{"", publishedPort{}, false},
	}
	for _, tc := range tests {
		got, ok := parsePortSpec(tc.spec)
		assert.Equal(t, tc.ok, ok, tc.spec)
		if tc.ok {
			assert.Equal(t, tc.want, got, tc.spec)
		}
	}
}

func TestPortsOverlap(t *testing.T) {
	tcp := func(ip string, start, end int) publishedPort { return publishedPort{IP: ip, Start: start, End: end, Proto: "tcp"} }
	assert.True(t, portsOverlap(tcp("", 80, 80), tcp("", 80, 80)))
	assert.True(t, portsOverlap(tcp("", 8000, 8010), tcp("", 8010, 8020)), "ranges touching at one port overlap")
	assert.False(t, portsOverlap(tcp("", 8000, 8009), tcp("", 8010, 8020)))
	assert.False(t, portsOverlap(tcp("", 80, 80), publishedPort{Start: 80, End: 80, Proto: "udp"}), "tcp and udp are separate")
	assert.True(t, portsOverlap(tcp("0.0.0.0", 80, 80), tcp("127.0.0.1", 80, 80)), "the wildcard address covers every address")
	assert.True(t, portsOverlap(tcp("::", 80, 80), tcp("192.168.1.5", 80, 80)))
	assert.True(t, portsOverlap(tcp("127.0.0.1", 80, 80), tcp("127.0.0.1", 80, 80)))
	assert.False(t, portsOverlap(tcp("127.0.0.1", 80, 80), tcp("192.168.1.5", 80, 80)), "different specific addresses do not collide")
}

func TestParseMemoryBytes(t *testing.T) {
	for in, want := range map[string]int64{
		"512m": 512 << 20, "512M": 512 << 20, "512MB": 512 << 20, "512 MiB": 512 << 20, "1g": 1 << 30, "1.5g": 3 << 29,
		"2GB": 2 << 30, "1024k": 1 << 20, "1073741824": 1 << 30, "100b": 100, "1t": 1 << 40,
	} {
		got, ok := parseMemoryBytes(in)
		assert.True(t, ok, in)
		assert.Equal(t, want, got, in)
	}
	for _, bad := range []string{"", "lots", "-5m", "12x", "1.2.3g", "m512"} {
		_, ok := parseMemoryBytes(bad)
		assert.False(t, ok, bad)
	}
}

func TestUnsafeBindReason(t *testing.T) {
	unsafe := []string{
		"/", "/etc", "/etc/shadow", "/etc/sudoers.d", "/etc/ssh", "/etc/ssh/sshd_config", "/var/run/docker.sock", "/run/docker.sock",
		"/opt/stuff/docker.sock", "/var/run", "/var/run/anything", "/run", "/proc", "/proc/1/ns", "/sys", "/sys/fs/cgroup",
		"/var/lib/docker", "/var/lib/docker/volumes", "/var", "/var/lib", "/root", "/root/.ssh", "/boot",
		"/srv//..//etc", "/etc/", "../outside", "..", "../../etc", "~", "~/.ssh", "/var/run/podman/podman.sock",
	}
	for _, p := range unsafe {
		assert.NotEmpty(t, unsafeBindReason(p), "%q must be flagged", p)
	}
	safe := []string{
		"/etc/nginx", "/etc/ssl/certs", "/etc/localtime", "/var/log", "/var/log/app", "/var/lib/myapp", "/home/app/data", "/srv/data", "/opt/app",
		"/mnt/storage", "/data", "./data", "data/sub", "./a/../b", ".", "/ETC", "/dev/null", "/usr/share/zoneinfo",
	}
	for _, p := range safe {
		assert.Empty(t, unsafeBindReason(p), "%q must be allowed", p)
	}
}

func TestParseComposeProject(t *testing.T) {
	t.Run("a normal file", func(t *testing.T) {
		p, err := parseComposeProject("services:\n  web:\n    image: nginx\n  db:\n    image: postgres\nnetworks:\n  backend:\n    external: true\n  plain:\nvolumes:\n  data:\n")
		require.NoError(t, err)
		assert.Equal(t, []string{"db", "web"}, p.Order)
		assert.Contains(t, p.Networks, "backend")
		assert.Contains(t, p.Networks, "plain", "an entry with no body is still declared")
		assert.Contains(t, p.Volumes, "data")
	})
	t.Run("anchors and merge keys are expanded", func(t *testing.T) {
		p, err := parseComposeProject("x-common: &common\n  restart: always\n  image: nginx\nservices:\n  a:\n    <<: *common\n  b:\n    <<: *common\n    image: redis\n")
		require.NoError(t, err)
		assert.Equal(t, "nginx", p.Services["a"]["image"])
		assert.Equal(t, "redis", p.Services["b"]["image"])
		assert.Equal(t, "always", p.Services["b"]["restart"])
	})
	t.Run("a service that is not a mapping is reported", func(t *testing.T) {
		p, err := parseComposeProject("services:\n  web: nginx\n  ok:\n    image: x\n")
		require.NoError(t, err)
		assert.Equal(t, []string{"web"}, p.Invalid)
	})
	t.Run("no services section is fine", func(t *testing.T) {
		p, err := parseComposeProject("version: '3'\n")
		require.NoError(t, err)
		assert.Empty(t, p.Order)
	})
	for name, text := range map[string]string{
		"empty":            "",
		"only whitespace":  "  \n\t\n",
		"only comments":    "# nothing here\n",
		"broken YAML":      "services:\n  web:\n   image: x\n  - oops\n",
		"tabs":             "services:\n\tweb:\n\t\timage: x\n",
		"top-level list":   "- a\n- b\n",
		"a bare scalar":    "just text\n",
		"too large":        "x: " + strings.Repeat("a", maxComposeBytes) + "\n",
		"unterminated map": "services: {web: {image: x\n",
	} {
		_, err := parseComposeProject(text)
		assert.Error(t, err, name)
	}
}

func TestParseComposeProject_AliasBombIsRefused(t *testing.T) {
	var b strings.Builder
	b.WriteString("a: &a [\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\"]\n")
	prev := "a"
	for _, name := range []string{"b", "c", "d", "e", "f", "g", "h", "i", "j"} {
		b.WriteString(name + ": &" + name + " [*" + prev + ",*" + prev + ",*" + prev + ",*" + prev + ",*" + prev + ",*" + prev + ",*" + prev + ",*" + prev + ",*" + prev + "]\n")
		prev = name
	}
	b.WriteString("services: {}\n")

	start := time.Now()
	_, err := parseComposeProject(b.String())
	assert.Error(t, err, "a billion-laughs document must be refused, not expanded")
	assert.Less(t, time.Since(start), 5*time.Second)
}

func TestPlanRecreate(t *testing.T) {
	parse := func(text string) *safetyComposeProject {
		p, err := parseComposeProject(text)
		require.NoError(t, err)
		return p
	}
	oldProj := parse(`
services:
  web:
    image: nginx:1.24
    ports: ["8080:80", "8443:443"]
    environment:
      LOG_LEVEL: info
      API_KEY: ${API_KEY}
    command: nginx -g "daemon off;"
  worker:
    image: app:1
    environment: ["A=1", "B=2"]
  db:
    image: postgres:16
    depends_on: [web]
  old:
    image: legacy
`)
	newProj := parse(`
services:
  web:
    image: nginx:1.25
    ports: ["8443:443", "8080:80"]
    environment:
      LOG_LEVEL: debug
      API_KEY: ${API_KEY}
    command: ["nginx", "-g", "daemon off;"]
  worker:
    image: app:1
    environment: {B: "2", A: "1"}
  db:
    image: postgres:16
    depends_on: []
  cache:
    image: redis
`)
	plan := safetyPlanRecreate(oldProj, newProj, map[string]string{"API_KEY": "old-secret"}, map[string]string{"API_KEY": "new-secret"}, "running revision #3")

	assert.Equal(t, "running revision #3", plan.Baseline)
	assert.Equal(t, []string{"cache"}, plan.Created)
	assert.Equal(t, []string{"old"}, plan.Removed)
	assert.Equal(t, []string{"db", "worker"}, plan.Unchanged, "reordered ports, map vs list environment and depends_on are not changes")
	require.Len(t, plan.Recreated, 1)
	assert.Equal(t, "web", plan.Recreated[0].Name)
	assert.Equal(t, []string{"image", "environment: API_KEY, LOG_LEVEL"}, plan.Recreated[0].Changes,
		"a change in the environment is reported by variable name only")
	for _, ch := range plan.Recreated {
		for _, c := range ch.Changes {
			assert.NotContains(t, c, "secret", "values must never appear")
		}
	}
}

func TestDiffServiceFields_Categories(t *testing.T) {
	base := map[string]interface{}{"image": "a", "ports": []interface{}{"80:80"}}
	changed := map[string]interface{}{"image": "a", "ports": []interface{}{"81:80"}, "restart": "always", "labels": map[string]interface{}{"x": "1"}, "volumes": []interface{}{"v:/d"}}
	assert.Equal(t, []string{"ports", "volumes", "settings: labels, restart"}, diffServiceFields(base, changed))
	assert.Empty(t, diffServiceFields(base, base))
}

func TestSafetyShellSplit(t *testing.T) {
	assert.Equal(t, []interface{}{"nginx", "-g", "daemon off;"}, safetyShellSplit(`nginx -g "daemon off;"`))
	assert.Equal(t, []interface{}{"sh", "-c", "echo hi"}, safetyShellSplit(`sh -c 'echo hi'`))
	assert.Equal(t, []interface{}{""}, safetyShellSplit(`""`))
	assert.Equal(t, []interface{}{}, safetyShellSplit("   "))
}
