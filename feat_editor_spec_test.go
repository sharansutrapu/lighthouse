package main

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// inspectFromCreate wraps a create request in the inspect document Docker would
// return for the container it creates.
func inspectFromCreate(id, name string, cfg *container.Config, hc *container.HostConfig, nc *network.NetworkingConfig) container.InspectResponse {
	insp := container.InspectResponse{
		ID: id, Name: "/" + name, Config: cfg, HostConfig: hc,
		NetworkSettings: &container.NetworkSettings{Networks: map[string]*network.EndpointSettings{}},
	}
	if nc != nil {
		for n, ep := range nc.EndpointsConfig {
			insp.NetworkSettings.Networks[n] = ep
		}
	}
	return insp
}

func envMap(env []EnvVar) map[string]string {
	m := map[string]string{}
	for _, e := range env {
		m[e.Key] = e.Value
	}
	return m
}

func TestSpecFromInspect_RichFixture(t *testing.T) {
	spec := specFromInspectRaw(richInspect())

	assert.Equal(t, "nginx:1.25", spec.Image)
	assert.Equal(t, "web", spec.Name)
	assert.Equal(t, []string{"nginx", "-g", "daemon off;"}, spec.Command)
	assert.Equal(t, []string{"/docker-entrypoint.sh"}, spec.Entrypoint)
	assert.Equal(t, map[string]string{"LOG_LEVEL": "info", "DB_PASSWORD": "hunter2", "PATH": "/usr/local/bin:/usr/bin", "API_TOKEN": "tok-123"}, envMap(spec.Env))
	assert.Equal(t, "", spec.Hostname, "the container-ID default hostname is not a setting")
	assert.Equal(t, "1000:1000", spec.User)
	assert.Equal(t, "/app", spec.WorkingDir)
	assert.Equal(t, map[string]string{"team": "platform", "traefik.enable": "true"}, spec.Labels)

	assert.Equal(t, []PortMapping{
		{ContainerPort: 53, Protocol: "udp", HostPort: 5353},
		{ContainerPort: 80, Protocol: "tcp", HostPort: 8443},
		{ContainerPort: 80, Protocol: "tcp", HostPort: 8080, HostIP: "127.0.0.1"},
	}, spec.Ports)
	assert.Equal(t, []string{"9100/tcp"}, spec.Expose, "only ports that are not published are exposed-only")

	assert.Equal(t, []MountSpec{
		{Type: "volume", Source: "cache", Target: "/cache", NoCopy: true},
		{Type: "bind", Source: "/srv/config", Target: "/etc/web", ReadOnly: true, Propagation: "rslave"},
		{Type: "tmpfs", Target: "/run", Options: "rw,noexec,nosuid,size=65536k"},
		{Type: "volume", Source: "web-data", Target: "/var/www", ReadOnly: true},
	}, spec.Mounts)

	assert.Equal(t, "frontend", spec.NetworkMode)
	assert.Equal(t, []NetworkAttachment{
		{Name: "backend", IPv4: "172.20.0.10"},
		{Name: "frontend", Aliases: []string{"web", "www"}},
	}, spec.Networks, "the container's own short ID is not an alias")

	require.NotNil(t, spec.Healthcheck)
	assert.Equal(t, HealthcheckSpec{Test: []string{"CMD-SHELL", "curl -f http://localhost/ || exit 1"}, Interval: "30s", Timeout: "5s", StartPeriod: "10s", Retries: 3}, *spec.Healthcheck)

	assert.Equal(t, "on-failure", spec.RestartPolicy)
	assert.Equal(t, 3, spec.RestartMaxRetries)
	assert.Equal(t, int64(512<<20), spec.Memory)
	assert.Equal(t, int64(1<<30), spec.MemorySwap)
	assert.Equal(t, int64(512), spec.CPUShares)
	assert.Equal(t, int64(1_500_000_000), spec.NanoCPUs)
	assert.Equal(t, int64(200), spec.PidsLimit)
	assert.Equal(t, "json-file", spec.LogDriver)
	assert.Equal(t, map[string]string{"max-size": "10m", "max-file": "3"}, spec.LogOptions)
	assert.True(t, spec.ReadOnlyRootfs)
	assert.Equal(t, []string{"NET_BIND_SERVICE"}, spec.CapAdd, "the CAP_ prefix is dropped")
	assert.Equal(t, []string{"ALL"}, spec.CapDrop)
	assert.Equal(t, []string{"no-new-privileges"}, spec.SecurityOpt)
	assert.Equal(t, []DeviceSpec{{HostPath: "/dev/fuse", ContainerPath: "/dev/fuse", Permissions: "rwm"}}, spec.Devices)
	assert.Equal(t, []UlimitSpec{{Name: "nofile", Soft: 1024, Hard: 4096}}, spec.Ulimits)
	assert.Equal(t, []string{"1.1.1.1", "8.8.8.8"}, spec.DNS)
	assert.Equal(t, []string{"registry.local:10.0.0.5"}, spec.ExtraHosts)
	assert.Equal(t, map[string]string{"net.core.somaxconn": "1024"}, spec.Sysctls)
	require.NotNil(t, spec.Init)
	assert.True(t, *spec.Init)
	assert.True(t, spec.StdinOpen)
	assert.False(t, spec.Tty)
	assert.Equal(t, "SIGQUIT", spec.StopSignal)
	require.NotNil(t, spec.StopTimeout)
	assert.Equal(t, 20, *spec.StopTimeout)
	assert.Equal(t, "private", spec.IpcMode)
}

func TestSpecFromInspect_MasksSecretsAndNeverExposesThem(t *testing.T) {
	masked := specFromInspect(richInspect())
	env := envMap(masked.Env)
	assert.Equal(t, envKeepSentinel, env["DB_PASSWORD"])
	assert.Equal(t, envKeepSentinel, env["API_TOKEN"])
	assert.Equal(t, "info", env["LOG_LEVEL"], "non-secret values stay editable in the clear")
	for _, e := range masked.Env {
		assert.Equal(t, e.Key == "DB_PASSWORD" || e.Key == "API_TOKEN", e.SecretMasked, e.Key)
	}
	b, err := jsonMarshalString(masked)
	require.NoError(t, err)
	assert.NotContains(t, b, "hunter2")
	assert.NotContains(t, b, "tok-123")

	// An inspect document that was already sanitized yields the same masking.
	insp := richInspect()
	insp.Config.Env = sanitizeContainerEnv(insp.Config.Env)
	again := specFromInspect(insp)
	assert.Equal(t, masked.Env, again.Env)

	// An unmasked placeholder with an innocent key is still treated as hidden.
	insp.Config.Env = []string{"GREETING=" + envMaskedPlaceholder}
	assert.Equal(t, []EnvVar{{Key: "GREETING", Value: envKeepSentinel, SecretMasked: true}}, specFromInspect(insp).Env)
}

func TestResolveKeepEnv(t *testing.T) {
	live := specFromInspectRaw(richInspect())
	edited := specFromInspect(richInspect())
	for i := range edited.Env {
		switch edited.Env[i].Key {
		case "LOG_LEVEL":
			edited.Env[i].Value = "debug"
		case "API_TOKEN":
			edited.Env[i] = EnvVar{Key: "API_TOKEN", Value: "rotated"}
		}
	}
	got, err := resolveKeepEnv(edited, live)
	require.NoError(t, err)
	env := envMap(got.Env)
	assert.Equal(t, "hunter2", env["DB_PASSWORD"], "a kept secret is read back from the live container")
	assert.Equal(t, "rotated", env["API_TOKEN"], "a replaced secret is used as given")
	assert.Equal(t, "debug", env["LOG_LEVEL"])
	for _, e := range got.Env {
		assert.NotEqual(t, envKeepSentinel, e.Value)
		assert.False(t, e.SecretMasked)
	}

	ghost := edited
	ghost.Env = append(append([]EnvVar(nil), edited.Env...), EnvVar{Key: "NEW_SECRET", Value: envKeepSentinel, SecretMasked: true})
	_, err = resolveKeepEnv(ghost, live)
	require.Error(t, err, "a placeholder for a variable the container does not have must never become a literal")
	assert.Contains(t, err.Error(), "NEW_SECRET")
}

// TestSpecRoundTrip_ReproducesOriginalSettings is the contract of the three
// mappings: an inspect document becomes a spec, the spec becomes a create
// request, and creating from that request gives a container that yields the
// same spec again.
func TestSpecRoundTrip_ReproducesOriginalSettings(t *testing.T) {
	orig := richInspect()
	spec := specFromInspectRaw(orig)
	cfg, hc, nc := specToCreateConfig(spec)

	assert.Equal(t, "nginx:1.25", cfg.Image)
	assert.ElementsMatch(t, []string{"LOG_LEVEL=info", "DB_PASSWORD=hunter2", "PATH=/usr/local/bin:/usr/bin", "API_TOKEN=tok-123"}, cfg.Env)
	assert.Equal(t, orig.Config.Cmd, cfg.Cmd)
	assert.Equal(t, orig.Config.Entrypoint, cfg.Entrypoint)
	assert.Equal(t, orig.Config.Labels, cfg.Labels)
	assert.Equal(t, orig.Config.User, cfg.User)
	assert.Equal(t, orig.Config.WorkingDir, cfg.WorkingDir)
	assert.Empty(t, cfg.Hostname)
	assert.Equal(t, orig.Config.StopSignal, cfg.StopSignal)
	assert.Equal(t, 20, *cfg.StopTimeout)
	assert.True(t, cfg.OpenStdin)
	assert.Equal(t, orig.Config.ExposedPorts, cfg.ExposedPorts)
	require.NotNil(t, cfg.Healthcheck)
	assert.Equal(t, *orig.Config.Healthcheck, *cfg.Healthcheck)

	assert.ElementsMatch(t, []string{"web-data:/var/www:ro", "/srv/config:/etc/web:ro,rslave", "cache:/cache:nocopy"}, hc.Binds)
	assert.Equal(t, orig.HostConfig.Tmpfs, hc.Tmpfs)
	assert.Equal(t, orig.HostConfig.PortBindings, hc.PortBindings)
	assert.Equal(t, orig.HostConfig.RestartPolicy, hc.RestartPolicy)
	assert.Equal(t, container.NetworkMode("frontend"), hc.NetworkMode)
	assert.Equal(t, orig.HostConfig.LogConfig, hc.LogConfig)
	assert.Equal(t, []string{"NET_BIND_SERVICE"}, hc.CapAdd)
	assert.Equal(t, []string{"ALL"}, hc.CapDrop)
	assert.Equal(t, orig.HostConfig.DNS, hc.DNS)
	assert.Equal(t, orig.HostConfig.ExtraHosts, hc.ExtraHosts)
	assert.Equal(t, orig.HostConfig.Memory, hc.Memory)
	assert.Equal(t, orig.HostConfig.MemorySwap, hc.MemorySwap)
	assert.Equal(t, orig.HostConfig.CPUShares, hc.CPUShares)
	assert.Equal(t, orig.HostConfig.NanoCPUs, hc.NanoCPUs)
	require.NotNil(t, hc.PidsLimit)
	assert.Equal(t, int64(200), *hc.PidsLimit)
	assert.True(t, hc.ReadonlyRootfs)
	assert.Equal(t, orig.HostConfig.SecurityOpt, hc.SecurityOpt)
	assert.Equal(t, orig.HostConfig.Sysctls, hc.Sysctls)
	assert.Equal(t, orig.HostConfig.Devices, hc.Devices)
	assert.Equal(t, orig.HostConfig.Ulimits, hc.Ulimits)
	assert.Equal(t, orig.HostConfig.Init, hc.Init)
	assert.Equal(t, container.IpcMode("private"), hc.IpcMode)
	assert.Empty(t, hc.Links)
	assert.Empty(t, hc.VolumesFrom)

	require.Len(t, nc.EndpointsConfig, 2)
	assert.Equal(t, []string{"web", "www"}, nc.EndpointsConfig["frontend"].Aliases)
	require.NotNil(t, nc.EndpointsConfig["backend"].IPAMConfig)
	assert.Equal(t, "172.20.0.10", nc.EndpointsConfig["backend"].IPAMConfig.IPv4Address.String())

	// Creating from the request reproduces the spec exactly.
	again := specFromInspectRaw(inspectFromCreate(orig.ID, "web", cfg, hc, nc))
	assert.Equal(t, spec, again)
}

func TestBuildCreateConfig_KeepsWhatTheSpecDoesNotCover(t *testing.T) {
	orig := richInspect()
	spec := specFromInspectRaw(orig)
	spec.Memory, spec.MemorySwap = 0, 0
	spec.PidsLimit = 0

	_, hc, _ := buildCreateConfig(spec, baseFromInspect(orig))
	assert.EqualValues(t, 128<<20, hc.ShmSize, "shm size is not in the spec and must survive")
	assert.Equal(t, "lighthouse.slice", hc.CgroupParent)
	assert.Equal(t, "0-1", hc.CpusetCpus)
	assert.Zero(t, hc.Memory, "a limit the spec removes is really removed, not inherited")
	assert.Zero(t, hc.MemorySwap)
	assert.Nil(t, hc.PidsLimit)

	_, plain, _ := specToCreateConfig(spec)
	assert.Zero(t, plain.ShmSize, "without a base nothing is inherited")

	// The base itself is never modified.
	assert.EqualValues(t, 512<<20, orig.HostConfig.Memory)
}

func TestBuildCreateConfig_NeverCreatesAPlaceholderValue(t *testing.T) {
	spec := ContainerSpec{Image: "x", Env: []EnvVar{{Key: "A", Value: "1"}, {Key: "SECRET", Value: envKeepSentinel, SecretMasked: true}}}
	cfg, _, _ := specToCreateConfig(spec)
	assert.Equal(t, []string{"A=1"}, cfg.Env)
}

func TestSpecFromInspect_ModesAndDefaults(t *testing.T) {
	t.Run("host network drops the host's hostname and has no attachments", func(t *testing.T) {
		insp := simpleInspect(10, "agent", "agent:1")
		insp.HostConfig.NetworkMode = "host"
		insp.Config.Hostname = "build-server"
		insp.NetworkSettings.Networks = map[string]*network.EndpointSettings{"host": {}}
		spec := specFromInspectRaw(insp)
		assert.Equal(t, "host", spec.NetworkMode)
		assert.Empty(t, spec.Networks)
		assert.Empty(t, spec.Hostname)
	})
	t.Run("an explicit hostname is kept", func(t *testing.T) {
		insp := simpleInspect(11, "app", "app:1")
		insp.Config.Hostname, insp.Config.Domainname = "app-1", "internal"
		spec := specFromInspectRaw(insp)
		assert.Equal(t, "app-1", spec.Hostname)
		assert.Equal(t, "internal", spec.Domainname)
	})
	t.Run("defaults are normalised", func(t *testing.T) {
		insp := simpleInspect(12, "plain", "plain:1")
		insp.HostConfig.NetworkMode, insp.HostConfig.RestartPolicy = "", container.RestartPolicy{}
		spec := specFromInspectRaw(insp)
		assert.Equal(t, "default", spec.NetworkMode)
		assert.Equal(t, "no", spec.RestartPolicy)
		assert.Equal(t, []NetworkAttachment{{Name: "bridge"}}, spec.Networks)
		for name, v := range map[string]interface{}{"ports": spec.Ports, "mounts": spec.Mounts, "env": spec.Env, "labels": spec.Labels, "dns": spec.DNS, "cap_add": spec.CapAdd} {
			assert.NotNil(t, v, "%s must serialise as [] or {}, never null", name)
		}
	})
	t.Run("a network mode that names a network the container left follows the attachments", func(t *testing.T) {
		insp := simpleInspect(13, "moved", "moved:1")
		insp.HostConfig.NetworkMode = "old-net"
		insp.NetworkSettings.Networks = map[string]*network.EndpointSettings{"new-net": {}}
		assert.Equal(t, "new-net", specFromInspectRaw(insp).NetworkMode)
		insp.NetworkSettings.Networks = map[string]*network.EndpointSettings{}
		assert.Equal(t, "none", specFromInspectRaw(insp).NetworkMode)
	})
}

func TestConvertMounts_RepresentsOrRefuses(t *testing.T) {
	tests := []struct {
		name        string
		hc          container.HostConfig
		want        []MountSpec
		unsupported string
	}{
		{name: "named volume with options", hc: container.HostConfig{Binds: []string{"data:/data:ro,nocopy"}}, want: []MountSpec{{Type: "volume", Source: "data", Target: "/data", ReadOnly: true, NoCopy: true}}},
		{name: "bind with selinux label and propagation", hc: container.HostConfig{Binds: []string{"/srv/x:/x:Z,rshared"}}, want: []MountSpec{{Type: "bind", Source: "/srv/x", Target: "/x", SELinux: "Z", Propagation: "rshared"}}},
		{name: "long syntax bind", hc: container.HostConfig{Mounts: []mount.Mount{{Type: mount.TypeBind, Source: "/a", Target: "/b", ReadOnly: true}}}, want: []MountSpec{{Type: "bind", Source: "/a", Target: "/b", ReadOnly: true}}},
		{name: "long syntax tmpfs", hc: container.HostConfig{Mounts: []mount.Mount{{Type: mount.TypeTmpfs, Target: "/t", TmpfsOptions: &mount.TmpfsOptions{SizeBytes: 1024, Mode: 0o1777}}}}, want: []MountSpec{{Type: "tmpfs", Target: "/t", Options: "size=1024,mode=1777"}}},
		{name: "anonymous volume requested with --mount", hc: container.HostConfig{Mounts: []mount.Mount{{Type: mount.TypeVolume, Target: "/scratch"}}}, want: []MountSpec{{Type: "volume", Target: "/scratch"}}},
		{name: "unknown bind option", hc: container.HostConfig{Binds: []string{"/a:/b:delegated"}}, unsupported: "delegated"},
		{name: "too many fields", hc: container.HostConfig{Binds: []string{"/a:/b:ro:extra"}}, unsupported: "format"},
		{name: "volume subpath", hc: container.HostConfig{Mounts: []mount.Mount{{Type: mount.TypeVolume, Source: "v", Target: "/v", VolumeOptions: &mount.VolumeOptions{Subpath: "sub"}}}}, unsupported: "subpath"},
		{name: "image mount", hc: container.HostConfig{Mounts: []mount.Mount{{Type: mount.TypeImage, Source: "img", Target: "/i"}}}, unsupported: "mount type"},
		{name: "create mountpoint", hc: container.HostConfig{Mounts: []mount.Mount{{Type: mount.TypeBind, Source: "/a", Target: "/b", BindOptions: &mount.BindOptions{CreateMountpoint: true}}}}, unsupported: "advanced bind options"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hc := tc.hc
			got, unsupported := convertMounts(&hc)
			if tc.unsupported != "" {
				require.Len(t, unsupported, 1)
				assert.Contains(t, unsupported[0], tc.unsupported)
				assert.Empty(t, got)
				return
			}
			assert.Empty(t, unsupported)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestBuildCreateConfig_MountEmission(t *testing.T) {
	spec := ContainerSpec{Image: "x", Mounts: []MountSpec{
		{Type: "volume", Source: "data", Target: "/data", ReadOnly: true},
		{Type: "volume", Target: "/anon"},
		{Type: "bind", Source: "/host", Target: "/h", SELinux: "z", Propagation: "rprivate"},
		{Type: "tmpfs", Target: "/tmp", Options: "size=1m"},
	}}
	cfg, hc, _ := specToCreateConfig(spec)
	assert.Equal(t, []string{"data:/data:ro", "/host:/h:z,rprivate"}, hc.Binds)
	assert.Equal(t, map[string]string{"/tmp": "size=1m"}, hc.Tmpfs)
	assert.Contains(t, cfg.Volumes, "/anon", "an anonymous volume is declared on the config, not bound")
	assert.Empty(t, hc.Mounts)
}

func TestSplitEndpoints(t *testing.T) {
	spec := specFromInspectRaw(richInspect())
	_, _, nc := specToCreateConfig(spec)
	create, extras := splitEndpoints(spec, nc)
	require.Len(t, create.EndpointsConfig, 1)
	assert.Contains(t, create.EndpointsConfig, "frontend", "the network named by the mode is attached at create time")
	require.Len(t, extras, 1)
	assert.Equal(t, "backend", extras[0].Name)
	require.NotNil(t, extras[0].Settings.IPAMConfig)
	assert.Equal(t, "172.20.0.10", extras[0].Settings.IPAMConfig.IPv4Address.String(), "static addresses survive")

	bridge := ContainerSpec{Image: "x", NetworkMode: "default", Networks: []NetworkAttachment{{Name: "bridge"}, {Name: "backend", Aliases: []string{"x"}}}}
	_, _, nc = specToCreateConfig(bridge)
	create, extras = splitEndpoints(bridge, nc)
	assert.Contains(t, create.EndpointsConfig, "bridge")
	require.Len(t, extras, 1)
	assert.Equal(t, "backend", extras[0].Name)

	host := ContainerSpec{Image: "x", NetworkMode: "host"}
	_, _, nc = specToCreateConfig(host)
	create, extras = splitEndpoints(host, nc)
	assert.Empty(t, create.EndpointsConfig)
	assert.Empty(t, extras)
}

func TestBuildCreateConfig_CarriesEndpointOptionsOfTheOldContainer(t *testing.T) {
	orig := richInspect()
	orig.NetworkSettings.Networks["backend"].DriverOpts = map[string]string{"com.docker.network.endpoint.sysctls": "net.ipv6.conf.IFNAME.disable_ipv6=1"}
	orig.NetworkSettings.Networks["backend"].GwPriority = 100
	spec := specFromInspectRaw(orig)
	_, _, nc := buildCreateConfig(spec, baseFromInspect(orig))
	assert.Equal(t, orig.NetworkSettings.Networks["backend"].DriverOpts, nc.EndpointsConfig["backend"].DriverOpts)
	assert.Equal(t, 100, nc.EndpointsConfig["backend"].GwPriority)
}

func TestSpecDurations(t *testing.T) {
	for in, want := range map[string]string{"30": "30s", "30s": "30s", "1m": "1m", "90s": "90s", "1m30s": "90s", "500ms": "500ms", "2h": "2h", "": ""} {
		d, err := parseDurationLoose(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, formatDurationCompact(d), in)
	}
	for _, bad := range []string{"-5s", "abc", "1x", "-1"} {
		_, err := parseDurationLoose(bad)
		assert.Error(t, err, bad)
	}
	assert.Equal(t, 90*time.Second, mustDuration(t, "1m30s"))
}

func mustDuration(t *testing.T, s string) time.Duration {
	t.Helper()
	d, err := parseDurationLoose(s)
	require.NoError(t, err)
	return d
}

func jsonMarshalString(v interface{}) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func TestNormalizeSpec_IsCanonicalAndIdempotent(t *testing.T) {
	messy := ContainerSpec{
		Image: " nginx ", Name: " web ", NetworkMode: "bridge", RestartPolicy: "",
		Ports:       []PortMapping{{ContainerPort: 80, Protocol: "TCP", HostIP: "::ffff:127.0.0.1"}, {ContainerPort: 80, HostIP: "::ffff:127.0.0.1"}, {ContainerPort: 53, Protocol: "udp"}},
		Expose:      []string{"8080", "8080/tcp", " 53/UDP "},
		Mounts:      []MountSpec{{Type: "BIND", Source: "/a/../srv//x", Target: "/b/"}, {Type: "volume", Source: "v", Target: "/a"}},
		Networks:    []NetworkAttachment{{Name: "zeta", Aliases: []string{"b", "a", "b", " "}}, {Name: "alpha"}},
		CapAdd:      []string{"cap_net_admin", "NET_ADMIN", "sys_time"},
		Ulimits:     []UlimitSpec{{Name: "NOFILE", Soft: 1, Hard: 2}},
		Devices:     []DeviceSpec{{HostPath: "/dev/x"}},
		DNS:         []string{" 1.1.1.1 "},
		Healthcheck: &HealthcheckSpec{Test: []string{" CMD ", "true"}, Interval: "60", Timeout: "1m30s"},
	}
	n := normalizeSpec(messy)
	assert.Equal(t, "nginx", n.Image)
	assert.Equal(t, "web", n.Name)
	assert.Equal(t, "no", n.RestartPolicy)
	assert.Equal(t, []PortMapping{{ContainerPort: 53, Protocol: "udp"}, {ContainerPort: 80, Protocol: "tcp", HostIP: "::ffff:127.0.0.1"}}, n.Ports, "protocols are lower-cased and duplicates removed")
	assert.Equal(t, []string{"53/udp", "8080/tcp"}, n.Expose)
	assert.Equal(t, []MountSpec{{Type: "volume", Source: "v", Target: "/a"}, {Type: "bind", Source: "/srv/x", Target: "/b"}}, n.Mounts)
	assert.Equal(t, "alpha", n.NetworkMode, "a container that is not on the default bridge is created on its first network")
	assert.Equal(t, []NetworkAttachment{{Name: "alpha"}, {Name: "zeta", Aliases: []string{"a", "b"}}}, n.Networks)
	assert.Equal(t, []string{"NET_ADMIN", "SYS_TIME"}, n.CapAdd)
	assert.Equal(t, "nofile", n.Ulimits[0].Name)
	assert.Equal(t, DeviceSpec{HostPath: "/dev/x", ContainerPath: "/dev/x", Permissions: "rwm"}, n.Devices[0])
	assert.Equal(t, []string{"1.1.1.1"}, n.DNS)
	assert.Equal(t, HealthcheckSpec{Test: []string{"CMD", "true"}, Interval: "1m", Timeout: "90s"}, *n.Healthcheck)

	assert.Equal(t, n, normalizeSpec(n), "normalizing twice changes nothing")

	custom := normalizeSpec(ContainerSpec{NetworkMode: "backend"})
	assert.Equal(t, []NetworkAttachment{{Name: "backend"}}, custom.Networks, "the network named by the mode is always attached")
}
