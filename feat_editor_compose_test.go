package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func parseYAML(t *testing.T, doc string) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	require.NoError(t, yaml.Unmarshal([]byte(doc), &out), "the export must be valid YAML:\n%s", doc)
	return out
}

func asMap(t *testing.T, v interface{}) map[string]interface{} {
	t.Helper()
	m, ok := v.(map[string]interface{})
	require.True(t, ok, "expected a mapping, got %T", v)
	return m
}

func TestYAMLScalar_RoundTripsThroughARealParser(t *testing.T) {
	values := []string{
		"plain", "no", "No", "yes", "on", "off", "true", "False", "null", "~", "y", "n",
		"123", "1.5", "0x1F", "1e3", "0o17", ".inf", "2026-01-02",
		"a: b", "- x", "#comment", " leading", "trailing ", "", "multi\nline", "tab\there",
		`quote"inside`, `back\slash`, "it's", "unicode é ✓ 日本", "\u0001control\u007f", "\u2028sep",
		"${VAR}", "$$literal", "[flow]", "{map}", "*star", "&anchor", "!tag", "%directive", "@at",
		"`tick`", "|pipe", ">fold", "?question", "---", "...", "a,b", "host:80", "key=value",
		"line1\r\nline2", "emoji 😀", "\ufeffbom", "0", "-1", "+1", ":", "-", "=", "<<",
	}
	for _, v := range values {
		doc := "k: " + yamlScalar(v) + "\n"
		var got map[string]string
		require.NoError(t, yaml.Unmarshal([]byte(doc), &got), "value %q rendered as %q", v, yamlScalar(v))
		assert.Equal(t, v, got["k"], "value %q rendered as %q", v, yamlScalar(v))
	}
	assert.Equal(t, "plain", yamlScalar("plain"), "safe words stay readable")
	assert.Equal(t, `"no"`, yamlScalar("no"), "YAML would read an unquoted no as false")
	assert.Equal(t, `"8080:80"`, yamlScalar("8080:80"), "YAML 1.1 reads an unquoted 8080:80 as a number in base 60")
}

func TestComposeServiceYAML_RichContainer(t *testing.T) {
	doc, warnings := composeServiceYAML(specFromInspect(richInspect()))

	assert.NotContains(t, doc, "hunter2")
	assert.NotContains(t, doc, "tok-123")

	root := parseYAML(t, doc)
	services := asMap(t, root["services"])
	web := asMap(t, services["web"])

	assert.Equal(t, "nginx:1.25", web["image"])
	assert.Equal(t, "web", web["container_name"])
	assert.Equal(t, []interface{}{"nginx", "-g", "daemon off;"}, web["command"])
	assert.Equal(t, []interface{}{"/docker-entrypoint.sh"}, web["entrypoint"])

	env := asMap(t, web["environment"])
	assert.Equal(t, "info", env["LOG_LEVEL"])
	assert.Equal(t, "${DB_PASSWORD}", env["DB_PASSWORD"], "secrets become placeholders")
	assert.Equal(t, "${API_TOKEN}", env["API_TOKEN"])

	assert.ElementsMatch(t, []interface{}{"5353:53/udp", "8443:80", "127.0.0.1:8080:80"}, web["ports"])
	assert.Equal(t, []interface{}{"9100/tcp"}, web["expose"])
	assert.ElementsMatch(t, []interface{}{"cache:/cache:nocopy", "/srv/config:/etc/web:ro,rslave", "web-data:/var/www:ro"}, web["volumes"])
	assert.Equal(t, []interface{}{"/run:rw,noexec,nosuid,size=65536k"}, web["tmpfs"])

	networks := asMap(t, web["networks"])
	assert.Equal(t, []interface{}{"web", "www"}, asMap(t, networks["frontend"])["aliases"])
	assert.Equal(t, "172.20.0.10", asMap(t, networks["backend"])["ipv4_address"])

	assert.Equal(t, map[string]interface{}{"team": "platform", "traefik.enable": "true"}, asMap(t, web["labels"]))
	health := asMap(t, web["healthcheck"])
	assert.Equal(t, []interface{}{"CMD-SHELL", "curl -f http://localhost/ || exit 1"}, health["test"])
	assert.Equal(t, "30s", health["interval"])
	assert.Equal(t, 3, health["retries"])

	assert.Equal(t, "on-failure:3", web["restart"])
	assert.Equal(t, "512m", web["mem_limit"])
	assert.Equal(t, "1g", web["memswap_limit"])
	assert.Equal(t, 512, web["cpu_shares"])
	assert.Equal(t, "1.5", web["cpus"])
	assert.Equal(t, 200, web["pids_limit"])
	assert.Equal(t, map[string]interface{}{"driver": "json-file", "options": map[string]interface{}{"max-size": "10m", "max-file": "3"}}, asMap(t, web["logging"]))
	assert.Equal(t, "1000:1000", web["user"])
	assert.Equal(t, "/app", web["working_dir"])
	assert.Equal(t, true, web["read_only"])
	assert.Equal(t, []interface{}{"NET_BIND_SERVICE"}, web["cap_add"])
	assert.Equal(t, []interface{}{"ALL"}, web["cap_drop"])
	assert.Equal(t, []interface{}{"1.1.1.1", "8.8.8.8"}, web["dns"])
	assert.Equal(t, []interface{}{"/dev/fuse:/dev/fuse:rwm"}, web["devices"])
	assert.Equal(t, map[string]interface{}{"soft": 1024, "hard": 4096}, asMap(t, asMap(t, web["ulimits"])["nofile"]))
	assert.Equal(t, true, web["init"])
	assert.Equal(t, true, web["stdin_open"])
	assert.Equal(t, "SIGQUIT", web["stop_signal"])
	assert.Equal(t, "20s", web["stop_grace_period"])

	assert.Equal(t, map[string]interface{}{"external": true}, asMap(t, asMap(t, root["volumes"])["web-data"]))
	assert.Equal(t, map[string]interface{}{"external": true}, asMap(t, asMap(t, root["networks"])["backend"]))

	require.Len(t, warnings, 2)
	assert.Contains(t, warnings[0], "2 secret value(s)")
	assert.Contains(t, warnings[1], "external")
}

func TestComposeServiceYAML_Details(t *testing.T) {
	t.Run("dollar signs are escaped for compose, placeholders are not", func(t *testing.T) {
		spec := ContainerSpec{Image: "x", Name: "app", Env: []EnvVar{{Key: "PRICE", Value: "cost $5"}, {Key: "DB_PASSWORD", Value: envKeepSentinel, SecretMasked: true}}, Command: []string{"echo", "$HOME"}}
		doc, _ := composeServiceYAML(spec)
		app := asMap(t, asMap(t, parseYAML(t, doc)["services"])["app"])
		env := asMap(t, app["environment"])
		assert.Equal(t, "cost $$5", env["PRICE"])
		assert.Equal(t, "${DB_PASSWORD}", env["DB_PASSWORD"])
		assert.Equal(t, []interface{}{"echo", "$$HOME"}, app["command"])
	})
	t.Run("compose's own labels are left out", func(t *testing.T) {
		spec := ContainerSpec{Image: "x", Name: "app", Labels: map[string]string{"com.docker.compose.project": "p", "keep": "me"}}
		doc, warnings := composeServiceYAML(spec)
		assert.NotContains(t, doc, "com.docker.compose")
		assert.Contains(t, doc, "keep: me")
		require.Len(t, warnings, 1)
		assert.Contains(t, warnings[0], "com.docker.compose")
	})
	t.Run("host networking and no networks", func(t *testing.T) {
		doc, _ := composeServiceYAML(ContainerSpec{Image: "x", Name: "agent", NetworkMode: "host"})
		agent := asMap(t, asMap(t, parseYAML(t, doc)["services"])["agent"])
		assert.Equal(t, "host", agent["network_mode"])
		assert.NotContains(t, agent, "networks")
	})
	t.Run("the default bridge is not exported as a network", func(t *testing.T) {
		doc, warnings := composeServiceYAML(ContainerSpec{Image: "x", Name: "plain", Networks: []NetworkAttachment{{Name: "bridge"}}})
		assert.NotContains(t, doc, "networks")
		assert.Empty(t, warnings)
	})
	t.Run("an ipv6 host address is bracketed and a random port keeps its address", func(t *testing.T) {
		spec := ContainerSpec{Image: "x", Name: "app", Ports: []PortMapping{{ContainerPort: 80, HostPort: 8080, HostIP: "::1"}, {ContainerPort: 53, Protocol: "udp", HostIP: "10.0.0.1"}}}
		doc, _ := composeServiceYAML(spec)
		app := asMap(t, asMap(t, parseYAML(t, doc)["services"])["app"])
		assert.ElementsMatch(t, []interface{}{"[::1]:8080:80", "10.0.0.1::53/udp"}, app["ports"])
	})
	t.Run("a disabled healthcheck", func(t *testing.T) {
		doc, _ := composeServiceYAML(ContainerSpec{Image: "x", Name: "app", Healthcheck: &HealthcheckSpec{Test: []string{"NONE"}}})
		app := asMap(t, asMap(t, parseYAML(t, doc)["services"])["app"])
		assert.Equal(t, map[string]interface{}{"disable": true}, asMap(t, app["healthcheck"]))
	})
	t.Run("restart no stays a string", func(t *testing.T) {
		doc, _ := composeServiceYAML(ContainerSpec{Image: "x", Name: "app"})
		assert.Equal(t, "no", asMap(t, asMap(t, parseYAML(t, doc)["services"])["app"])["restart"])
	})
	t.Run("hostile names become safe service names", func(t *testing.T) {
		assert.Equal(t, "my-app-1", composeServiceName("my app/1"))
		assert.Equal(t, "app", composeServiceName(""))
		doc, _ := composeServiceYAML(ContainerSpec{Image: "x", Name: "a\nb: c"})
		root := parseYAML(t, doc)
		assert.Contains(t, asMap(t, root["services"]), "a-b--c")
	})
	t.Run("a secret key with odd characters gets a valid placeholder", func(t *testing.T) {
		assert.Equal(t, "my_secret_key", envPlaceholderName("my-secret.key"))
		assert.Equal(t, "_1_KEY", envPlaceholderName("1_KEY"))
		assert.False(t, strings.ContainsAny(envPlaceholderName("a b"), " "))
	})
}
