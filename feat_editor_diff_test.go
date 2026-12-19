package main

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func baseSpec() ContainerSpec { return specFromInspectRaw(richInspect()) }

func changeByPath(changes []Change, path string) (Change, bool) {
	for _, c := range changes {
		if c.Path == path {
			return c, true
		}
	}
	return Change{}, false
}

func pathsOf(changes []Change) []string { return changePaths(changes) }

func TestValidateSpec_AcceptsWhatDockerProduces(t *testing.T) {
	require.NoError(t, validateSpec(baseSpec()), "a spec read from a real container must always be valid, or the editor could not plan it")

	masked, err := prepareClientSpec(specFromInspect(richInspect()))
	require.NoError(t, err, "the masked spec the UI sends back is valid")
	assert.Equal(t, envKeepSentinel, envMap(masked.Env)["DB_PASSWORD"])

	_, err = prepareClientSpec(ContainerSpec{Image: "alpine:3.20"})
	assert.NoError(t, err, "the smallest possible spec")
}

func TestValidateSpec_RejectsHostileAndMalformedInput(t *testing.T) {
	long := strings.Repeat("a", 300)
	tests := []struct {
		name   string
		mutate func(*ContainerSpec)
		field  string
	}{
		{"image with a shell injection", func(s *ContainerSpec) { s.Image = "nginx; rm -rf /" }, "image"},
		{"image that looks like a flag", func(s *ContainerSpec) { s.Image = "-v /:/host alpine" }, "image"},
		{"image with a newline", func(s *ContainerSpec) { s.Image = "nginx\nalpine" }, "image"},
		{"image with upper-case repository", func(s *ContainerSpec) { s.Image = "NGINX" }, "image"},
		{"image far too long", func(s *ContainerSpec) { s.Image = strings.Repeat("a", 600) }, "image"},
		{"one-character name", func(s *ContainerSpec) { s.Name = "a" }, "name"},
		{"name that starts with a dash", func(s *ContainerSpec) { s.Name = "-web" }, "name"},
		{"name with a path", func(s *ContainerSpec) { s.Name = "../etc" }, "name"},
		{"name with a space", func(s *ContainerSpec) { s.Name = "my web" }, "name"},
		{"name too long", func(s *ContainerSpec) { s.Name = long + long }, "name"},
		{"command with a NUL byte", func(s *ContainerSpec) { s.Command = []string{"a\x00b"} }, "command[0]"},
		{"too many command arguments", func(s *ContainerSpec) { s.Command = make([]string, maxArgs+1) }, "command"},
		{"empty env key", func(s *ContainerSpec) { s.Env = append(s.Env, EnvVar{Key: " ", Value: "x"}) }, "env["},
		{"env key with =", func(s *ContainerSpec) { s.Env = append(s.Env, EnvVar{Key: "A=B", Value: "x"}) }, "env["},
		{"env key with a space", func(s *ContainerSpec) { s.Env = append(s.Env, EnvVar{Key: "A B", Value: "x"}) }, "env["},
		{"duplicate env key", func(s *ContainerSpec) { s.Env = append(s.Env, EnvVar{Key: "LOG_LEVEL", Value: "x"}) }, "env["},
		{"env value with NUL", func(s *ContainerSpec) { s.Env = append(s.Env, EnvVar{Key: "X", Value: "a\x00"}) }, "env["},
		{"too many env vars", func(s *ContainerSpec) {
			s.Env = nil
			for i := 0; i <= maxEnvVars; i++ {
				s.Env = append(s.Env, EnvVar{Key: "K" + strconv.Itoa(i), Value: "v"})
			}
		}, "env"},
		{"container port 0", func(s *ContainerSpec) { s.Ports = append(s.Ports, PortMapping{ContainerPort: 0}) }, "ports["},
		{"container port too large", func(s *ContainerSpec) { s.Ports = append(s.Ports, PortMapping{ContainerPort: 70000}) }, "ports["},
		{"negative host port", func(s *ContainerSpec) { s.Ports = append(s.Ports, PortMapping{ContainerPort: 1, HostPort: -1}) }, "ports["},
		{"icmp is not a protocol", func(s *ContainerSpec) { s.Ports = append(s.Ports, PortMapping{ContainerPort: 1, Protocol: "icmp"}) }, "ports["},
		{"bad host ip", func(s *ContainerSpec) { s.Ports = append(s.Ports, PortMapping{ContainerPort: 1, HostIP: "999.1.1.1"}) }, "ports["},
		{"host port published twice", func(s *ContainerSpec) {
			s.Ports = append(s.Ports, PortMapping{ContainerPort: 81, Protocol: "tcp", HostPort: 8443})
		}, "ports["},
		{"expose without a number", func(s *ContainerSpec) { s.Expose = []string{"web/tcp"} }, "expose["},
		{"unknown mount type", func(s *ContainerSpec) { s.Mounts = append(s.Mounts, MountSpec{Type: "nfs", Target: "/n"}) }, "mounts["},
		{"relative mount target", func(s *ContainerSpec) {
			s.Mounts = append(s.Mounts, MountSpec{Type: "volume", Source: "v", Target: "data"})
		}, "mounts["},
		{"mount over root", func(s *ContainerSpec) {
			s.Mounts = append(s.Mounts, MountSpec{Type: "volume", Source: "v", Target: "/"})
		}, "mounts["},
		{"bind with relative source", func(s *ContainerSpec) {
			s.Mounts = append(s.Mounts, MountSpec{Type: "bind", Source: "data", Target: "/d"})
		}, "mounts["},
		{"bind source with a colon", func(s *ContainerSpec) {
			s.Mounts = append(s.Mounts, MountSpec{Type: "bind", Source: "/a:/b", Target: "/d"})
		}, "mounts["},
		{"volume name that is a path", func(s *ContainerSpec) {
			s.Mounts = append(s.Mounts, MountSpec{Type: "volume", Source: "../x", Target: "/d"})
		}, "mounts["},
		{"duplicate mount target", func(s *ContainerSpec) {
			s.Mounts = append(s.Mounts, MountSpec{Type: "volume", Source: "v", Target: "/var/www"})
		}, "mounts["},
		{"tmpfs with a source", func(s *ContainerSpec) {
			s.Mounts = append(s.Mounts, MountSpec{Type: "tmpfs", Source: "x", Target: "/t"})
		}, "mounts["},
		{"tmpfs options with shell characters", func(s *ContainerSpec) {
			s.Mounts = append(s.Mounts, MountSpec{Type: "tmpfs", Target: "/t", Options: "size=1m;rm"})
		}, "mounts["},
		{"propagation on a volume", func(s *ContainerSpec) {
			s.Mounts = append(s.Mounts, MountSpec{Type: "volume", Source: "v", Target: "/p", Propagation: "shared"})
		}, "mounts["},
		{"bad selinux flag", func(s *ContainerSpec) {
			s.Mounts = append(s.Mounts, MountSpec{Type: "bind", Source: "/a", Target: "/s", SELinux: "x"})
		}, "mounts["},
		{"nocopy on a bind", func(s *ContainerSpec) {
			s.Mounts = append(s.Mounts, MountSpec{Type: "bind", Source: "/a", Target: "/s", NoCopy: true})
		}, "mounts["},
		{"network name with a slash", func(s *ContainerSpec) { s.Networks = append(s.Networks, NetworkAttachment{Name: "a/b"}) }, "networks["},
		{"alias with a space", func(s *ContainerSpec) { s.Networks[1].Aliases = []string{"bad alias"} }, "networks["},
		{"ipv4 that is ipv6", func(s *ContainerSpec) { s.Networks[0].IPv4 = "::1" }, "networks["},
		{"ipv6 that is ipv4", func(s *ContainerSpec) { s.Networks[0].IPv6 = "10.0.0.1" }, "networks["},
		{"alias on the default bridge", func(s *ContainerSpec) {
			s.Networks = append(s.Networks, NetworkAttachment{Name: "bridge", Aliases: []string{"x"}})
		}, "networks["},
		{"attachments while in host mode", func(s *ContainerSpec) { s.NetworkMode = "host" }, "networks"},
		{"label key with a newline", func(s *ContainerSpec) { s.Labels["a\nb"] = "x" }, "labels"},
		{"label value with NUL", func(s *ContainerSpec) { s.Labels["ok"] = "a\x00" }, "labels."},
		{"healthcheck with an unknown kind", func(s *ContainerSpec) { s.Healthcheck.Test = []string{"RUN", "x"} }, "healthcheck.test"},
		{"healthcheck CMD-SHELL with three parts", func(s *ContainerSpec) { s.Healthcheck.Test = []string{"CMD-SHELL", "a", "b"} }, "healthcheck.test"},
		{"healthcheck NONE with arguments", func(s *ContainerSpec) { s.Healthcheck.Test = []string{"NONE", "x"} }, "healthcheck.test"},
		{"healthcheck with a bad duration", func(s *ContainerSpec) { s.Healthcheck.Interval = "soon" }, "healthcheck.interval"},
		{"healthcheck interval below a millisecond", func(s *ContainerSpec) { s.Healthcheck.Timeout = "1us" }, "healthcheck.timeout"},
		{"negative healthcheck retries", func(s *ContainerSpec) { s.Healthcheck.Retries = -1 }, "healthcheck.retries"},
		{"user with a shell injection", func(s *ContainerSpec) { s.User = "root; id" }, "user"},
		{"relative working dir", func(s *ContainerSpec) { s.WorkingDir = "app" }, "working_dir"},
		{"hostname with underscores", func(s *ContainerSpec) { s.Hostname = "bad_host" }, "hostname"},
		{"dns that is not an address", func(s *ContainerSpec) { s.DNS = []string{"dns.example.com"} }, "dns["},
		{"extra host without an address", func(s *ContainerSpec) { s.ExtraHosts = []string{"nocolon"} }, "extra_hosts["},
		{"lower-case stop signal", func(s *ContainerSpec) { s.StopSignal = "sigterm" }, "stop_signal"},
		{"absurd stop timeout", func(s *ContainerSpec) { s.StopTimeout = intPtr(99999) }, "stop_timeout"},
		{"pid mode of another kind", func(s *ContainerSpec) { s.PidMode = "private" }, "pid_mode"},
		{"ipc mode of another kind", func(s *ContainerSpec) { s.IpcMode = "everyone" }, "ipc_mode"},
		{"unknown restart policy", func(s *ContainerSpec) { s.RestartPolicy = "sometimes" }, "restart_policy"},
		{"memory below the minimum", func(s *ContainerSpec) { s.Memory, s.MemorySwap = 1<<20, 0 }, "memory"},
		{"swap below memory", func(s *ContainerSpec) { s.MemorySwap = s.Memory - 1 }, "memory_swap"},
		{"swap without memory", func(s *ContainerSpec) { s.Memory, s.MemorySwap = 0, 1<<30 }, "memory_swap"},
		{"cpu shares of one", func(s *ContainerSpec) { s.CPUShares = 1 }, "cpu_shares"},
		{"a million cpus", func(s *ContainerSpec) { s.NanoCPUs = 1_000_000 * 1_000_000_000 }, "nano_cpus"},
		{"upper-case log driver", func(s *ContainerSpec) { s.LogDriver = "JSON" }, "log_driver"},
		{"log max-size that is not a size", func(s *ContainerSpec) { s.LogOptions["max-size"] = "ten" }, "log_options.max-size"},
		{"log max-file of zero", func(s *ContainerSpec) { s.LogOptions["max-file"] = "0" }, "log_options.max-file"},
		{"sysctl with a bad key", func(s *ContainerSpec) { s.Sysctls["a b"] = "1" }, "sysctls"},
		{"capability with a space", func(s *ContainerSpec) { s.CapAdd = []string{"NET ADMIN"} }, "cap_add"},
		{"device with a relative path", func(s *ContainerSpec) {
			s.Devices = []DeviceSpec{{HostPath: "dev/x", ContainerPath: "/dev/x", Permissions: "rwm"}}
		}, "devices["},
		{"device with bad permissions", func(s *ContainerSpec) { s.Devices[0].Permissions = "x" }, "devices["},
		{"unknown ulimit", func(s *ContainerSpec) { s.Ulimits = append(s.Ulimits, UlimitSpec{Name: "vibes", Soft: 1, Hard: 1}) }, "ulimits["},
		{"soft limit above the hard limit", func(s *ContainerSpec) { s.Ulimits[0].Soft = 9999 }, "ulimits["},
		{"ulimit set twice", func(s *ContainerSpec) { s.Ulimits = append(s.Ulimits, UlimitSpec{Name: "nofile", Soft: 1, Hard: 1}) }, "ulimits["},
		{"security option with NUL", func(s *ContainerSpec) { s.SecurityOpt = []string{"a\x00"} }, "security_opt["},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := baseSpec()
			tc.mutate(&s)
			_, err := prepareClientSpec(s)
			require.Error(t, err)
			var se *specError
			require.ErrorAs(t, err, &se)
			assert.True(t, strings.HasPrefix(se.Field, tc.field), "field %q should start with %q (%s)", se.Field, tc.field, se.Message)
		})
	}
}

func TestValidateSpec_AcceptsLargeSeccompProfilesAndEntrypointReset(t *testing.T) {
	s := baseSpec()
	s.SecurityOpt = append(s.SecurityOpt, "seccomp="+strings.Repeat("x", 100<<10))
	s.Entrypoint = []string{""}
	_, err := prepareClientSpec(s)
	assert.NoError(t, err)
}

func TestDangerousSettings(t *testing.T) {
	tests := []struct {
		name string
		spec ContainerSpec
		want []string
	}{
		{"nothing dangerous", ContainerSpec{Image: "x"}, nil},
		{"privileged", ContainerSpec{Privileged: true}, []string{"privileged"}},
		{"docker default capabilities are fine", ContainerSpec{CapAdd: []string{"CHOWN", "NET_BIND_SERVICE", "KILL"}}, nil},
		{"capabilities beyond the default set", ContainerSpec{CapAdd: []string{"SYS_ADMIN", "NET_ADMIN", "CHOWN"}}, []string{"cap_add:NET_ADMIN", "cap_add:SYS_ADMIN"}},
		{"all capabilities", ContainerSpec{CapAdd: []string{"ALL"}}, []string{"cap_add:ALL"}},
		{"host network", ContainerSpec{NetworkMode: "host"}, []string{"network_mode:host"}},
		{"host pid and ipc", ContainerSpec{PidMode: "host", IpcMode: "host"}, []string{"ipc_mode:host", "pid_mode:host"}},
		{"docker socket", ContainerSpec{Mounts: []MountSpec{{Type: "bind", Source: "/var/run/docker.sock", Target: "/docker.sock"}}}, []string{"mount:/var/run/docker.sock:/docker.sock"}},
		{"socket reached through its directory", ContainerSpec{Mounts: []MountSpec{{Type: "bind", Source: "/var/run", Target: "/r"}}}, []string{"mount:/var/run:/r"}},
		{"socket spelled with dots", ContainerSpec{Mounts: []MountSpec{{Type: "bind", Source: "/var/run/../run/docker.sock", Target: "/d"}}}, []string{"mount:/var/run/docker.sock:/d"}},
		{"host root", ContainerSpec{Mounts: []MountSpec{{Type: "bind", Source: "/", Target: "/host"}}}, []string{"mount:/:/host"}},
		{"system directories of the host", ContainerSpec{Mounts: []MountSpec{{Type: "bind", Source: "/etc/ssh", Target: "/e"}, {Type: "bind", Source: "/var/lib/docker", Target: "/d"}, {Type: "bind", Source: "/etcetera", Target: "/x"}}}, []string{"mount:/etc/ssh:/e", "mount:/var/lib/docker:/d"}},
		{"another container's namespaces", ContainerSpec{NetworkMode: "container:db", PidMode: "container:db"}, []string{"network_mode:container:db", "pid_mode:container:db"}},
		{"an ordinary bind and a volume named like a socket", ContainerSpec{Mounts: []MountSpec{{Type: "bind", Source: "/srv/app", Target: "/a"}, {Type: "volume", Source: "docker.sock", Target: "/v"}}}, nil},
		{"devices", ContainerSpec{Devices: []DeviceSpec{{HostPath: "/dev/sda", ContainerPath: "/dev/sda", Permissions: "rwm"}}}, []string{"device:/dev/sda:/dev/sda:rwm"}},
		{"unconfined security options", ContainerSpec{SecurityOpt: []string{"seccomp=unconfined", "apparmor=unconfined", "no-new-privileges", "label=disable"}}, []string{"security_opt:apparmor=unconfined", "security_opt:label=disable", "security_opt:seccomp=unconfined"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var keys []string
			for _, d := range dangerousSettings(normalizeSpec(tc.spec)) {
				keys = append(keys, d.Key)
				assert.NotEmpty(t, d.Reason)
				assert.NotEmpty(t, d.Path)
			}
			assert.Equal(t, tc.want, keys)
		})
	}
}

func TestIntroducedDangers_OnlyNewOrChangedSettingsCount(t *testing.T) {
	priv := baseSpec()
	priv.Privileged = true
	priv.CapAdd = []string{"SYS_ADMIN"}

	assert.Empty(t, introducedDangers(priv, priv), "a setting the container already has is not introduced by an unrelated edit")

	edited := priv
	edited.Memory = 256 << 20
	edited.MemorySwap = 512 << 20
	assert.Empty(t, introducedDangers(priv, edited))

	dropped := priv
	dropped.Privileged = false
	assert.Empty(t, introducedDangers(priv, dropped), "removing a dangerous setting is always allowed")

	moved := baseSpec()
	moved.Mounts = append(moved.Mounts, MountSpec{Type: "bind", Source: "/var/run/docker.sock", Target: "/a"})
	moved2 := moved
	moved2.Mounts = append([]MountSpec(nil), moved.Mounts...)
	moved2.Mounts[len(moved2.Mounts)-1].Target = "/b"
	require.Len(t, introducedDangers(moved, normalizeSpec(moved2)), 1, "the same dangerous source at a new target is a change")

	assert.Len(t, introducedDangers(ContainerSpec{}, priv), 3, "for a copy everything dangerous is new: privileged, SYS_ADMIN and the /dev/fuse device")
}

func TestDiffSpecs_NoChangesForTheSameSpec(t *testing.T) {
	assert.Empty(t, diffSpecs(baseSpec(), baseSpec()))
	assert.NotNil(t, diffSpecs(baseSpec(), baseSpec()), "the JSON must be [] and never null")
	assert.Empty(t, diffSpecs(specFromInspectRaw(richInspect()), specFromInspect(richInspect())), "a masked secret that is kept is not a change")
}

func TestDiffSpecs(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ContainerSpec)
		path   string
		kind   string
		old    string
		new    string
		risk   string
		inPlc  bool
	}{
		{"image", func(s *ContainerSpec) { s.Image = "nginx:1.26" }, "image", changeChanged, "nginx:1.25", "nginx:1.26", riskMedium, false},
		{"rename", func(s *ContainerSpec) { s.Name = "web2" }, "name", changeChanged, "web", "web2", riskMedium, false},
		{"command", func(s *ContainerSpec) { s.Command = []string{"nginx", "-c", "/my conf"} }, "command", changeChanged, "nginx -g 'daemon off;'", "nginx -c '/my conf'", riskMedium, false},
		{"env added", func(s *ContainerSpec) { s.Env = append(s.Env, EnvVar{Key: "NEW", Value: "1"}) }, "env.NEW", changeAdded, "", "1", riskMedium, false},
		{"env removed", func(s *ContainerSpec) { s.Env = s.Env[:1] }, "env.DB_PASSWORD", changeRemoved, secretDisplay, "", riskLow, false},
		{"env changed", func(s *ContainerSpec) { s.Env[0].Value = "debug" }, "env.LOG_LEVEL", changeChanged, "info", "debug", riskMedium, false},
		{"host port moved", func(s *ContainerSpec) { s.Ports[1].HostPort = 9443 }, "ports.80/tcp", changeChanged, "127.0.0.1:8080, 8443", "127.0.0.1:8080, 9443", riskMedium, false},
		{"port added", func(s *ContainerSpec) { s.Ports = append(s.Ports, PortMapping{ContainerPort: 9100, Protocol: "tcp"}) }, "ports.9100/tcp", changeAdded, "", "random", riskMedium, false},
		{"exposed port added", func(s *ContainerSpec) { s.Expose = append(s.Expose, "9200/tcp") }, "expose.9200/tcp", changeAdded, "", "9200/tcp", riskLow, false},
		{"mount changed", func(s *ContainerSpec) { s.Mounts[3].ReadOnly = false }, "mounts./var/www", changeChanged, "volume web-data (ro)", "volume web-data", riskMedium, false},
		{"mount added", func(s *ContainerSpec) {
			s.Mounts = append(s.Mounts, MountSpec{Type: "volume", Source: "logs", Target: "/logs"})
		}, "mounts./logs", changeAdded, "", "volume logs", riskMedium, false},
		{"network alias", func(s *ContainerSpec) { s.Networks[1].Aliases = []string{"web", "site"} }, "networks.frontend", changeChanged, "aliases web,www", "aliases site,web", riskMedium, false},
		{"label added", func(s *ContainerSpec) { s.Labels["owner"] = "me" }, "labels.owner", changeAdded, "", "me", riskLow, false},
		{"healthcheck interval", func(s *ContainerSpec) { s.Healthcheck.Interval = "10s" }, "healthcheck.interval", changeChanged, "30s", "10s", riskLow, false},
		{"healthcheck removed", func(s *ContainerSpec) { s.Healthcheck = nil }, "healthcheck", changeRemoved, "set", "", riskLow, false},
		{"memory", func(s *ContainerSpec) { s.Memory, s.MemorySwap = 1<<30, 2<<30 }, "memory", changeChanged, "512 MiB", "1 GiB", riskLow, true},
		{"cpus", func(s *ContainerSpec) { s.NanoCPUs = 2_000_000_000 }, "nano_cpus", changeChanged, "1.5", "2", riskLow, true},
		{"restart policy", func(s *ContainerSpec) { s.RestartPolicy, s.RestartMaxRetries = "always", 0 }, "restart_policy", changeChanged, "on-failure", "always", riskLow, true},
		{"log option", func(s *ContainerSpec) { s.LogOptions["max-size"] = "50m" }, "log_options.max-size", changeChanged, "10m", "50m", riskLow, false},
		{"read-only rootfs off", func(s *ContainerSpec) { s.ReadOnlyRootfs = false }, "read_only_rootfs", changeRemoved, "true", "", riskMedium, false},
		{"cap added", func(s *ContainerSpec) { s.CapAdd = append(s.CapAdd, "CHOWN") }, "cap_add.CHOWN", changeAdded, "", "CHOWN", riskMedium, false},
		{"cap added beyond the default set", func(s *ContainerSpec) { s.CapAdd = append(s.CapAdd, "SYS_ADMIN") }, "cap_add.SYS_ADMIN", changeAdded, "", "SYS_ADMIN", riskHigh, false},
		{"privileged", func(s *ContainerSpec) { s.Privileged = true }, "privileged", changeAdded, "", "true", riskHigh, false},
		{"docker socket", func(s *ContainerSpec) {
			s.Mounts = append(s.Mounts, MountSpec{Type: "bind", Source: "/var/run/docker.sock", Target: "/var/run/docker.sock"})
		}, "mounts./var/run/docker.sock", changeAdded, "", "bind /var/run/docker.sock", riskHigh, false},
		{"device", func(s *ContainerSpec) {
			s.Devices = append(s.Devices, DeviceSpec{HostPath: "/dev/sda", ContainerPath: "/dev/sda", Permissions: "rwm"})
		}, "devices./dev/sda", changeAdded, "", "/dev/sda (rwm)", riskHigh, false},
		{"unconfined security option", func(s *ContainerSpec) { s.SecurityOpt = append(s.SecurityOpt, "seccomp=unconfined") }, "security_opt.seccomp=unconfined", changeAdded, "", "seccomp=unconfined", riskHigh, false},
		{"pid mode host", func(s *ContainerSpec) { s.PidMode = "host" }, "pid_mode", changeAdded, "", "host", riskHigh, false},
		{"ulimit", func(s *ContainerSpec) { s.Ulimits[0].Soft = 2048 }, "ulimits.nofile", changeChanged, "1024:4096", "2048:4096", riskLow, false},
		{"sysctl removed", func(s *ContainerSpec) { s.Sysctls = map[string]string{} }, "sysctls.net.core.somaxconn", changeRemoved, "1024", "", riskLow, false},
		{"stop timeout", func(s *ContainerSpec) { s.StopTimeout = intPtr(5) }, "stop_timeout", changeChanged, "20", "5", riskLow, false},
		{"dns", func(s *ContainerSpec) { s.DNS = []string{"9.9.9.9"} }, "dns", changeChanged, "1.1.1.1, 8.8.8.8", "9.9.9.9", riskLow, false},
		{"user", func(s *ContainerSpec) { s.User = "root" }, "user", changeChanged, "1000:1000", "root", riskMedium, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := baseSpec()
			tc.mutate(&s)
			changes := diffSpecs(baseSpec(), s)
			c, ok := changeByPath(changes, tc.path)
			require.True(t, ok, "expected a change at %s, got %v", tc.path, pathsOf(changes))
			assert.Equal(t, tc.kind, c.Kind)
			assert.Equal(t, tc.old, c.Old)
			assert.Equal(t, tc.new, c.New)
			assert.Equal(t, tc.risk, c.Risk)
			assert.Equal(t, tc.inPlc, c.InPlace)
		})
	}
}

func TestDiffSpecs_NeverShowsASecretValue(t *testing.T) {
	a := baseSpec()
	b := baseSpec()
	for i := range b.Env {
		if b.Env[i].Key == "DB_PASSWORD" {
			b.Env[i].Value = "brand-new-password"
		}
	}
	b.Env = append(b.Env, EnvVar{Key: "STRIPE_SECRET", Value: "sk_live_abc"})
	changes := diffSpecs(a, b)
	require.Len(t, changes, 2)
	flat := ""
	for _, c := range changes {
		flat += c.Old + "|" + c.New + "|"
	}
	assert.NotContains(t, flat, "hunter2")
	assert.NotContains(t, flat, "brand-new-password")
	assert.NotContains(t, flat, "sk_live_abc")
	pw, _ := changeByPath(changes, "env.DB_PASSWORD")
	assert.Equal(t, changeChanged, pw.Kind, "the change is visible, the value is not")
	assert.Equal(t, secretDisplay, pw.Old)
	assert.Equal(t, secretDisplay, pw.New)
}

func TestDiffSpecs_IsOrderedBySection(t *testing.T) {
	s := baseSpec()
	s.Privileged = true
	s.Memory, s.MemorySwap = 1<<30, 2<<30
	s.Labels["z"] = "1"
	s.Image = "nginx:1.26"
	s.Env = append(s.Env, EnvVar{Key: "A", Value: "1"})
	got := pathsOf(diffSpecs(baseSpec(), s))
	assert.Equal(t, []string{"image", "env.A", "labels.z", "memory", "memory_swap", "privileged"}, got)
}

func TestInPlaceUpdatable(t *testing.T) {
	old := baseSpec()
	limits := baseSpec()
	limits.Memory, limits.MemorySwap, limits.CPUShares, limits.RestartPolicy = 1<<30, 2<<30, 1024, "always"
	assert.True(t, inPlaceUpdatable(diffSpecs(old, limits), old, limits))

	mixed := limits
	mixed.Image = "nginx:1.26"
	assert.False(t, inPlaceUpdatable(diffSpecs(old, mixed), old, mixed), "an image change needs a recreate")

	removed := baseSpec()
	removed.Memory, removed.MemorySwap = 0, 0
	assert.False(t, inPlaceUpdatable(diffSpecs(old, removed), old, removed), "docker update cannot remove a memory limit: zero means unchanged")

	assert.False(t, inPlaceUpdatable(nil, old, old), "no changes is not an in-place update")

	pids := baseSpec()
	pids.PidsLimit = 0
	assert.True(t, inPlaceUpdatable(diffSpecs(old, pids), old, pids), "a pids limit can be lifted in place")
}

func TestSummarizeChanges_NamesPathsNeverValues(t *testing.T) {
	s := baseSpec()
	s.Env = append(s.Env, EnvVar{Key: "TOKEN_X", Value: "leak-me"})
	got := summarizeChanges(diffSpecs(baseSpec(), s), 5)
	assert.Equal(t, "env.TOKEN_X", got)
	assert.NotContains(t, got, "leak-me")
	assert.Equal(t, "no changes", summarizeChanges(nil, 5))

	many := baseSpec()
	for i := 0; i < 15; i++ {
		many.Labels["k"+strings.Repeat("x", i)] = "v"
	}
	assert.Contains(t, summarizeChanges(diffSpecs(baseSpec(), many), 3), "and 12 more")
}
