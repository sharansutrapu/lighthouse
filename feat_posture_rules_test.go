package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/moby/moby/api/types/system"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/scanner"
)

func TestPostureRuleRegistry(t *testing.T) {
	want := []string{
		"PH-001", "PH-002", "PH-003", "PH-004", "PH-005", "PH-006", "PH-007", "PH-008", "PH-009", "PH-010",
		"PH-011", "PH-012", "PH-013", "PH-014", "PH-015", "PH-016", "PH-017", "PH-018",
		"PH-019", "PH-020", "PH-021", "PH-022", "PH-023", "PH-024",
		"PH-025", "PH-026", "PH-027", "PH-028",
	}
	var got []string
	seen := map[string]bool{}
	for _, r := range postureRules {
		got = append(got, r.ID)
		assert.False(t, seen[r.ID], "duplicate rule id %s", r.ID)
		seen[r.ID] = true
		assert.Regexp(t, `^PH-\d{3}$`, r.ID)
		assert.NotEmpty(t, r.Title, r.ID)
		assert.NotEmpty(t, r.Description, r.ID)
		assert.NotEmpty(t, r.Remediation, r.ID)
		assert.NotNil(t, r.Check, r.ID)
		assert.GreaterOrEqual(t, postureSeverityRank(r.Severity), postureSeverityRank(postureLow), "%s severity %q", r.ID, r.Severity)
		assert.Greater(t, r.Weight, 0, r.ID)
		assert.LessOrEqual(t, r.Weight, postureSeverityPoints[r.Severity], "%s may not cost more than its severity allows", r.ID)
		assert.Contains(t, []string{postureKindContainer, postureKindImage, postureKindHost}, r.Category, r.ID)
	}
	sort.Strings(got)
	assert.Equal(t, want, got, "rule ids are a contract: adding is fine, renaming or dropping is not")
	assert.Equal(t, 18, len(postureRulesFor(postureKindContainer)))
	assert.Equal(t, 6, len(postureRulesFor(postureKindHost)))
	assert.Equal(t, 4, len(postureRulesFor(postureKindImage)))
	assert.Nil(t, postureRuleByID("PH-999"))
}

// Every container rule fires on exactly the configuration it is about, and on
// nothing else.
var containerRuleCases = []struct {
	id     string
	mutate func(m map[string]interface{})
	detail string
}{
	{"PH-001", func(m map[string]interface{}) { setPath(m, "HostConfig.Privileged", true) }, "privileged"},
	{"PH-002", func(m map[string]interface{}) {
		setPath(m, "Mounts", []interface{}{map[string]interface{}{"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": true}})
	}, "/var/run/docker.sock (read-write)"},
	{"PH-003", func(m map[string]interface{}) {
		setPath(m, "Mounts", []interface{}{map[string]interface{}{"Type": "bind", "Source": "/etc", "Destination": "/host/etc", "RW": false}})
	}, "/etc (read-only)"},
	{"PH-004", func(m map[string]interface{}) { setPath(m, "Config.User", "") }, "runs as root"},
	{"PH-005", func(m map[string]interface{}) { setPath(m, "HostConfig.CapAdd", []string{"SYS_ADMIN"}) }, "SYS_ADMIN"},
	{"PH-006", func(m map[string]interface{}) { setPath(m, "HostConfig.CapAdd", []string{"CHOWN"}) }, "CHOWN"},
	{"PH-007", func(m map[string]interface{}) { setPath(m, "HostConfig.NetworkMode", "host") }, "network"},
	{"PH-008", func(m map[string]interface{}) { setPath(m, "HostConfig.Memory", 0) }, "no memory limit"},
	{"PH-009", func(m map[string]interface{}) { setPath(m, "HostConfig.NanoCpus", 0) }, "no CPU limit"},
	{"PH-010", func(m map[string]interface{}) { setPath(m, "HostConfig.PidsLimit", 0) }, "number of processes"},
	{"PH-011", func(m map[string]interface{}) { delete(m["Config"].(map[string]interface{}), "Healthcheck") }, "no healthcheck"},
	{"PH-012", func(m map[string]interface{}) { setPath(m, "Config.Image", "nginx:latest") }, "tag latest"},
	{"PH-013", func(m map[string]interface{}) {
		setPath(m, "Config.Env", []string{"PATH=/usr/bin", "DB_PASSWORD=hunter2-very-secret"})
	}, "DB_PASSWORD"},
	{"PH-014", func(m map[string]interface{}) {
		setPath(m, "NetworkSettings.Ports", map[string]interface{}{"80/tcp": []interface{}{map[string]interface{}{"HostIp": "0.0.0.0", "HostPort": "8080"}}})
	}, "8080->80/tcp"},
	{"PH-015", func(m map[string]interface{}) { setPath(m, "HostConfig.ReadonlyRootfs", false) }, "writable"},
	{"PH-016", func(m map[string]interface{}) {
		setPath(m, "HostConfig.RestartPolicy", map[string]interface{}{"Name": "no"})
	}, `restart policy "no"`},
	{"PH-017", func(m map[string]interface{}) { setPath(m, "HostConfig.LogConfig.Config", map[string]string{}) }, "without a max-size"},
	{"PH-018", func(m map[string]interface{}) { setPath(m, "HostConfig.SecurityOpt", []string{"seccomp=unconfined"}) }, "seccomp=unconfined"},
}

func TestContainerRules_EachFiresOnItsOwnConfiguration(t *testing.T) {
	covered := map[string]bool{}
	for _, tc := range containerRuleCases {
		tc := tc
		t.Run(tc.id, func(t *testing.T) {
			m := hardenedInspect("web", "nginx:1.27")
			tc.mutate(m)
			f := factsOf(t, m)
			hits := evaluateContainerRules(&f, postureNow)
			require.Len(t, hits, 1, "only %s should fire, got %v", tc.id, hitsFor(t, m))
			assert.Equal(t, tc.id, hits[0].Rule.ID)
			assert.Contains(t, hits[0].Hit.Detail, tc.detail)
			assert.Equal(t, "web", hits[0].Subject)
			assert.Equal(t, postureKindContainer, hits[0].SubjectKind)
		})
		covered[tc.id] = true
	}
	for _, r := range postureRulesFor(postureKindContainer) {
		assert.True(t, covered[r.ID], "container rule %s has no positive test", r.ID)
	}
}

func TestContainerRules_HardenedContainerHasNoFindings(t *testing.T) {
	assert.Empty(t, hitsFor(t, hardenedInspect("web", "nginx:1.27")))
	// Pinned by digest and by image ID are not floating.
	assert.Empty(t, hitsFor(t, func() map[string]interface{} {
		m := hardenedInspect("web", "nginx@sha256:"+fakeContainerID("x"))
		return m
	}()))
}

func TestContainerRules_NearMissesStayQuiet(t *testing.T) {
	cases := map[string]func(m map[string]interface{}){
		"named non-root user":            func(m map[string]interface{}) { setPath(m, "Config.User", "nobody") },
		"numeric non-root with group":    func(m map[string]interface{}) { setPath(m, "Config.User", "10001:10001") },
		"socket proxy is not the socket": func(m map[string]interface{}) { setBind(m, "/var/run/docker-proxy.sock", "/var/run/docker.sock", true) },
		"localtime is not sensitive":     func(m map[string]interface{}) { setBind(m, "/etc/localtime", "/etc/localtime", false) },
		"application data directory":     func(m map[string]interface{}) { setBind(m, "/srv/app/data", "/data", true) },
		"named volume under docker root": func(m map[string]interface{}) {
			setMount(m, "volume", "/var/lib/docker/volumes/db/_data", "/var/lib/postgresql", true)
		},
		"loopback published port":   func(m map[string]interface{}) { setPorts(m, "127.0.0.1", "5432") },
		"specific interface port":   func(m map[string]interface{}) { setPorts(m, "192.168.1.10", "5432") },
		"version tag":               func(m map[string]interface{}) { setPath(m, "Config.Image", "registry.local:5000/team/app:1.2.3") },
		"image id reference":        func(m map[string]interface{}) { setPath(m, "Config.Image", "sha256:"+fakeContainerID("img")) },
		"on-failure restart policy": func(m map[string]interface{}) { setPath(m, "HostConfig.RestartPolicy.Name", "on-failure") },
		"syslog needs no local rotation": func(m map[string]interface{}) {
			setPath(m, "HostConfig.LogConfig", map[string]interface{}{"Type": "syslog"})
		},
		"local log driver rotates": func(m map[string]interface{}) {
			setPath(m, "HostConfig.LogConfig", map[string]interface{}{"Type": "local"})
		},
		"custom seccomp profile": func(m map[string]interface{}) {
			setPath(m, "HostConfig.SecurityOpt", []string{"seccomp=/etc/profile.json"})
		},
		"no-new-privileges": func(m map[string]interface{}) { setPath(m, "HostConfig.SecurityOpt", []string{"no-new-privileges"}) },
		"bridge network":    func(m map[string]interface{}) { setPath(m, "HostConfig.NetworkMode", "bridge") },
		"cpuset counts as a cpu limit": func(m map[string]interface{}) {
			setPath(m, "HostConfig.NanoCpus", 0)
			setPath(m, "HostConfig.CpusetCpus", "0-1")
		},
		"cpu quota counts as a cpu limit": func(m map[string]interface{}) {
			setPath(m, "HostConfig.NanoCpus", 0)
			setPath(m, "HostConfig.CpuQuota", 50000)
		},
		"secrets file reference": func(m map[string]interface{}) {
			setPath(m, "Config.Env", []string{"DB_PASSWORD_FILE=/run/secrets/db_password"})
		},
		"one-off container without ports": func(m map[string]interface{}) {
			setPath(m, "HostConfig.RestartPolicy.Name", "no")
			setPath(m, "HostConfig.AutoRemove", true)
		},
		"auto-removed service-like": func(m map[string]interface{}) {
			setPath(m, "HostConfig.RestartPolicy.Name", "no")
			setPath(m, "HostConfig.AutoRemove", true)
		},
		"dropped capabilities are fine": func(m map[string]interface{}) { setPath(m, "HostConfig.CapDrop", []string{"ALL"}) },
	}
	for name, mutate := range cases {
		mutate := mutate
		t.Run(name, func(t *testing.T) {
			m := hardenedInspect("web", "nginx:1.27")
			mutate(m)
			assert.Empty(t, hitsFor(t, m))
		})
	}
}

func setMount(m map[string]interface{}, typ, src, dst string, rw bool) {
	mounts, _ := m["Mounts"].([]interface{})
	setPath(m, "Mounts", append(mounts, map[string]interface{}{"Type": typ, "Source": src, "Destination": dst, "RW": rw}))
}

func setBind(m map[string]interface{}, src, dst string, rw bool) { setMount(m, "bind", src, dst, rw) }

func setPorts(m map[string]interface{}, hostIP, hostPort string) {
	setPath(m, "NetworkSettings.Ports", map[string]interface{}{"5432/tcp": []interface{}{map[string]interface{}{"HostIp": hostIP, "HostPort": hostPort}}})
}

func TestContainerRules_StoppedContainersKeepSecurityFindingsButNotOperationalOnes(t *testing.T) {
	m := hardenedInspect("job", "busybox:1.36")
	setPath(m, "State", map[string]interface{}{"Status": "exited", "Running": false})
	setPath(m, "HostConfig.Privileged", true)
	setPath(m, "HostConfig.Memory", 0)
	setPath(m, "HostConfig.ReadonlyRootfs", false)
	delete(m["Config"].(map[string]interface{}), "Healthcheck")
	setPath(m, "HostConfig.LogConfig.Config", map[string]string{})
	assert.Equal(t, []string{"PH-001"}, hitsFor(t, m), "a stopped container can be started again, so privileged still counts; limits and healthchecks only matter while it runs")
}

func TestContainerRules_PublishedPorts(t *testing.T) {
	for name, tc := range map[string]struct {
		hostIP string
		want   bool
	}{
		"all interfaces ipv4": {"0.0.0.0", true},
		"all interfaces ipv6": {"::", true},
		"no address":          {"", true},
		"loopback":            {"127.0.0.1", false},
		"private address":     {"10.0.0.5", false},
	} {
		tc := tc
		t.Run(name, func(t *testing.T) {
			m := hardenedInspect("web", "nginx:1.27")
			setPorts(m, tc.hostIP, "5432")
			assert.Equal(t, tc.want, len(hitsFor(t, m)) == 1, "%v", hitsFor(t, m))
		})
	}

	t.Run("requested bindings are used before the container runs", func(t *testing.T) {
		m := hardenedInspect("web", "nginx:1.27")
		setPath(m, "State", map[string]interface{}{"Status": "created", "Running": false})
		setPath(m, "HostConfig.PortBindings", map[string]interface{}{"80/tcp": []interface{}{map[string]interface{}{"HostIp": "", "HostPort": "8080"}}})
		assert.Equal(t, []string{"PH-014"}, hitsFor(t, m))
	})
}

func TestContainerRules_HostNamespaces(t *testing.T) {
	m := hardenedInspect("web", "nginx:1.27")
	setPath(m, "HostConfig.PidMode", "host")
	setPath(m, "HostConfig.IpcMode", "host")
	f := factsOf(t, m)
	hits := evaluateContainerRules(&f, postureNow)
	require.Len(t, hits, 1)
	assert.Equal(t, "PH-007", hits[0].Rule.ID)
	assert.Equal(t, "PID, IPC", hits[0].Hit.Evidence["namespaces"])
}

func TestContainerRules_SecretEnvIsReportedByNameOnly(t *testing.T) {
	m := hardenedInspect("web", "nginx:1.27")
	setPath(m, "Config.Env", []string{"DB_PASSWORD=hunter2-very-secret", "API_TOKEN=tok-0123456789abcdef"})
	f := factsOf(t, m)
	hits := evaluateContainerRules(&f, postureNow)
	require.Len(t, hits, 1)
	assert.Contains(t, hits[0].Hit.Detail, "API_TOKEN")
	assert.Contains(t, hits[0].Hit.Detail, "DB_PASSWORD")
	blob := fmt.Sprintf("%+v %+v", hits[0], f.SecretEnv)
	assert.NotContains(t, blob, "hunter2")
	assert.NotContains(t, blob, "0123456789abcdef")
}

func TestContainerFacts_Details(t *testing.T) {
	m := hardenedInspect("Web-1", "nginx:1.27")
	setPath(m, "Config.Labels", map[string]string{composeProjectLabel: "shop"})
	setPath(m, "HostConfig.CapAdd", []string{"cap_net_admin", "NET_ADMIN", "chown"})
	setPath(m, "HostConfig.SecurityOpt", []string{"seccomp:unconfined", "label=disable", "apparmor=unconfined", "no-new-privileges"})
	setBind(m, "/", "/host", false)
	setBind(m, "/etc/ssh", "/ssh", true)
	setBind(m, "/srv/data", "/data", true)
	setBind(m, "/run/user/1000/docker.sock", "/docker.sock", true)
	setBind(m, `//./pipe/docker_engine`, `\\.\pipe\docker_engine`, true)
	f := factsOf(t, m)

	assert.Equal(t, "Web-1", f.Name)
	assert.Equal(t, "shop", f.Project)
	assert.Equal(t, []string{"NET_ADMIN"}, f.DangerousCaps)
	assert.Equal(t, []string{"CHOWN"}, f.OtherCaps)
	assert.Equal(t, []string{"apparmor=unconfined", "label=disable", "seccomp=unconfined"}, f.Weakened)
	assert.Equal(t, 26*time.Hour, f.Uptime, "uptime from StartedAt")
	assert.Equal(t, f.ID[:12], f.ShortID())

	bySource := map[string]PostureMount{}
	for _, mt := range f.Mounts {
		bySource[mt.Source] = mt
	}
	assert.True(t, bySource["/"].Sensitive)
	assert.True(t, bySource["/etc/ssh"].Sensitive)
	assert.False(t, bySource["/srv/data"].Sensitive)
	assert.True(t, bySource["/run/user/1000/docker.sock"].DockerSock)
	assert.True(t, bySource["//./pipe/docker_engine"].DockerSock)
}

func TestClassifyHostPath(t *testing.T) {
	for path, want := range map[string][2]bool{ // {runtime socket, sensitive}
		"/":                               {false, true},
		"/etc":                            {false, true},
		"/etc/":                           {false, true},
		"/etc/shadow":                     {false, true},
		"/etc/nginx/nginx.conf":           {false, false},
		"/proc":                           {false, true},
		"/proc/sys/kernel":                {false, true},
		"/sys/fs/cgroup":                  {false, true},
		"/var/lib/docker/containers":      {false, true},
		"/var/lib/mysql":                  {false, false},
		"/var/log":                        {false, false},
		"/var/run":                        {false, true},
		"/home/alice/project":             {false, false},
		"/var/run/docker.sock":            {true, true},
		"/run/containerd/containerd.sock": {true, true},
		"/run/podman/podman.sock":         {true, true},
		"/tmp/../etc":                     {false, true},
	} {
		sock, sensitive := classifyHostPath(path)
		assert.Equal(t, want, [2]bool{sock, sensitive}, path)
	}
}

func TestFloatingImageTag(t *testing.T) {
	for ref, want := range map[string]bool{
		"nginx":                                true,
		"nginx:latest":                         true,
		"NGINX:Latest":                         true,
		"ghcr.io/org/app":                      true,
		"registry.local:5000/app":              true,
		"nginx:1.27":                           false,
		"registry.local:5000/app:2":            false,
		"nginx@sha256:" + fakeContainerID("d"): false,
		"sha256:" + fakeContainerID("id"):      false,
		fakeContainerID("id")[:12]:             false,
		"":                                     false,
		"app:latest@sha256:" + fakeContainerID("d"): false,
	} {
		got, _ := floatingImageTag(ref)
		assert.Equal(t, want, got, ref)
	}
}

func TestHostRules(t *testing.T) {
	hostWith := func(mutate func(m map[string]interface{}), containers ...ContainerFacts) HostFacts {
		m := hardenedHostInfo()
		if mutate != nil {
			mutate(m)
		}
		raw, err := json.Marshal(m)
		require.NoError(t, err)
		var info system.Info
		require.NoError(t, json.Unmarshal(raw, &info))
		return buildHostFacts(info, containers)
	}
	fire := func(h HostFacts) []string {
		var ids []string
		for _, hit := range evaluateHostRules(&h, postureNow) {
			ids = append(ids, hit.Rule.ID)
		}
		return ids
	}
	unrotated := ContainerFacts{LogDriver: "json-file"}
	rotated := ContainerFacts{LogDriver: "json-file", LogRotation: true}

	assert.Empty(t, fire(hostWith(nil)), "a hardened host has no findings")

	t.Run("PH-019 engine past end of life", func(t *testing.T) {
		for version, want := range map[string]bool{
			"29.1.0": false, "25.0.5": false, "28.0.1": true, "27.5.1": true, "24.0.7": true, "23.0.6": true,
			"20.10.24+dfsg1": true, "19.03.15": true, "18.09.9": true, "17.03.2-ce": true, "30.0.0": false, "": false, "unknown": false,
		} {
			ids := fire(hostWith(func(m map[string]interface{}) { m["ServerVersion"] = version }))
			assert.Equal(t, want, len(ids) == 1 && ids[0] == "PH-019", "%q -> %v", version, ids)
		}
		hits := evaluateHostRules(func() *HostFacts {
			h := hostWith(func(m map[string]interface{}) { m["ServerVersion"] = "24.0.7" })
			return &h
		}(), postureNow)
		require.Len(t, hits, 1)
		assert.Contains(t, hits[0].Hit.Detail, "reached end of life on 2024-06-08")
	})
	t.Run("PH-020 daemon log default without rotation", func(t *testing.T) {
		assert.Equal(t, []string{"PH-020"}, fire(hostWith(nil, unrotated, unrotated)))
		assert.Empty(t, fire(hostWith(nil, unrotated, rotated)), "some containers rotate: the daemon default is configured")
		assert.Empty(t, fire(hostWith(nil)), "no containers, no evidence")
		assert.Empty(t, fire(hostWith(func(m map[string]interface{}) { m["LoggingDriver"] = "local" }, ContainerFacts{LogDriver: "local"})))
	})
	t.Run("PH-021 live restore", func(t *testing.T) {
		assert.Equal(t, []string{"PH-021"}, fire(hostWith(func(m map[string]interface{}) { m["LiveRestoreEnabled"] = false })))
		assert.Empty(t, fire(hostWith(func(m map[string]interface{}) {
			m["LiveRestoreEnabled"] = false
			m["Swarm"] = map[string]interface{}{"LocalNodeState": "active"}
		})), "live-restore cannot be used in swarm mode")
	})
	t.Run("PH-022 rootless or userns", func(t *testing.T) {
		assert.Equal(t, []string{"PH-022"}, fire(hostWith(func(m map[string]interface{}) { m["SecurityOptions"] = []string{"name=seccomp,profile=builtin"} })))
		assert.Empty(t, fire(hostWith(func(m map[string]interface{}) { m["SecurityOptions"] = []string{"name=userns"} })))
	})
	t.Run("PH-023 insecure registries", func(t *testing.T) {
		ids := fire(hostWith(func(m map[string]interface{}) {
			setPath(m, "RegistryConfig.IndexConfigs", map[string]interface{}{
				"docker.io":           map[string]interface{}{"Name": "docker.io", "Secure": true},
				"registry.local:5000": map[string]interface{}{"Name": "registry.local:5000", "Secure": false},
			})
		}))
		assert.Equal(t, []string{"PH-023"}, ids)
		assert.Equal(t, []string{"PH-023"}, fire(hostWith(func(m map[string]interface{}) {
			setPath(m, "RegistryConfig.InsecureRegistryCIDRs", []string{"127.0.0.0/8", "10.0.0.0/8"})
		})))
		assert.Empty(t, fire(hostWith(func(m map[string]interface{}) {
			setPath(m, "RegistryConfig.IndexConfigs", map[string]interface{}{"localhost:5000": map[string]interface{}{"Name": "localhost:5000", "Secure": false}})
		})), "a registry on the same machine is fine")
	})
	t.Run("PH-024 API over TCP without TLS", func(t *testing.T) {
		h := hostWith(func(m map[string]interface{}) {
			m["Warnings"] = []string{"WARNING: API is accessible on http://0.0.0.0:2375 without encryption.\n         Access to the remote API is equivalent to root access on the host."}
		})
		hits := evaluateHostRules(&h, postureNow)
		require.Len(t, hits, 1)
		assert.Equal(t, "PH-024", hits[0].Rule.ID)
		assert.Contains(t, hits[0].Hit.Detail, "tcp://0.0.0.0:2375 without encryption")
		assert.Equal(t, []string{"PH-024"}, fire(hostWith(func(m map[string]interface{}) {
			m["Warnings"] = []string{"WARNING: API is accessible on https://0.0.0.0:2376 without TLS client verification."}
		})))
		assert.Empty(t, fire(hostWith(func(m map[string]interface{}) {
			m["Warnings"] = []string{"WARNING: bridge-nf-call-iptables is disabled"}
		})))
	})
}

func TestImageRules(t *testing.T) {
	now := postureNow
	fire := func(f ImageFacts) []string {
		var ids []string
		for _, h := range evaluateImageRules(&f, now) {
			ids = append(ids, h.Rule.ID)
		}
		return ids
	}
	scan := func(critical, high int) *postureScanCounts { return &postureScanCounts{Critical: critical, High: high} }
	recent := now.Add(-10 * 24 * time.Hour)

	assert.Empty(t, fire(buildImageFacts("app:1", recent, scan(0, 0), now, []string{"web"}, now)), "a clean, recent, scanned image")
	assert.Equal(t, []string{"PH-025", "PH-026"}, fire(buildImageFacts("app:1", recent, scan(2, 5), now, []string{"web"}, now)))
	assert.Equal(t, []string{"PH-026"}, fire(buildImageFacts("app:1", recent, scan(0, 1), now, []string{"web"}, now)))
	assert.Equal(t, []string{"PH-027"}, fire(buildImageFacts("app:1", recent, nil, time.Time{}, []string{"web"}, now)), "never scanned")
	assert.Equal(t, []string{"PH-027"}, fire(buildImageFacts("app:1", recent, &postureScanCounts{Failed: true}, now, []string{"web"}, now)), "a failed scan is not a clean scan")
	assert.Equal(t, []string{"PH-028"}, fire(buildImageFacts("app:1", now.Add(-200*24*time.Hour), scan(0, 0), now, nil, now)))
	assert.Empty(t, fire(buildImageFacts("app:1", now.Add(-179*24*time.Hour), scan(0, 0), now, nil, now)))
	assert.Empty(t, fire(buildImageFacts("app:1", time.Time{}, scan(0, 0), now, nil, now)), "unknown age is not reported")

	hits := evaluateImageRules(func() *ImageFacts {
		f := buildImageFacts("app:1", recent, scan(3, 4), now, []string{"web", "worker"}, now)
		return &f
	}(), now)
	require.NotEmpty(t, hits)
	assert.Equal(t, []string{"web", "worker"}, hits[0].Related)
	assert.Contains(t, hits[0].Hit.Detail, "3 critical and 4 high")
	assert.Equal(t, postureKindImage, hits[0].SubjectKind)
	assert.Equal(t, "app:1", hits[0].Subject)
}

func TestParseScanCounts(t *testing.T) {
	trivy := `{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-1","Severity":"CRITICAL"},{"VulnerabilityID":"CVE-2","Severity":"HIGH"},{"VulnerabilityID":"CVE-3","Severity":"high"},{"Severity":"LOW"}]},{"Vulnerabilities":null},{"Vulnerabilities":[{"VulnerabilityID":"CVE-4","Severity":"CRITICAL"}]}]}`
	assert.Equal(t, postureScanCounts{Critical: 2, High: 2}, parseScanDoc(trivy).counts(nil, "app:1"))
	assert.Equal(t, postureScanCounts{}, parseScanDoc(`{"Results":[]}`).counts(nil, "app:1"))
	assert.True(t, parseScanDoc(`{"Error":"trivy scan failed"}`).counts(nil, "app:1").Failed)
	assert.True(t, parseScanDoc(`not json`).counts(nil, "app:1").Failed)

	set := scanner.NewSuppressionSet([]scanner.VulnSuppression{
		{VulnID: "CVE-1", Scope: scanner.ScopeImage, Image: "app:1", ExpiresAt: time.Now().Add(time.Hour)},
		{VulnID: "CVE-3", Scope: scanner.ScopeImage, Image: "other:1", ExpiresAt: time.Now().Add(time.Hour)},
		{VulnID: "CVE-4", Scope: scanner.ScopeGlobal, ExpiresAt: time.Now().Add(-time.Hour)},
	}, time.Now())
	assert.Equal(t, postureScanCounts{Critical: 1, High: 2}, parseScanDoc(trivy).counts(set, "app:1"),
		"an active image suppression hides its CVE, other images' and expired ones do not")
}

func TestFixSuggestions(t *testing.T) {
	m := hardenedInspect("web", "nginx:1.27")
	setPath(m, "HostConfig.Memory", 0)
	setPath(m, "HostConfig.NanoCpus", 0)
	setPath(m, "HostConfig.PidsLimit", 0)
	setPath(m, "HostConfig.RestartPolicy", map[string]interface{}{"Name": "no"})
	setPath(m, "HostConfig.Privileged", true)
	f := factsOf(t, m)
	f.MemUsageBytes = 300 << 20

	fixes := map[string]*FixSuggestion{}
	for _, h := range evaluateContainerRules(&f, postureNow) {
		fixes[h.Rule.ID] = h.Fix
	}
	require.NotNil(t, fixes["PH-008"])
	assert.Equal(t, "container.set_limits", fixes["PH-008"].OpID)
	assert.Equal(t, map[string]string{"container": f.ID, "memory_mb": "640"}, fixes["PH-008"].Params, "twice the live use, rounded up to 64 MB")
	assert.Equal(t, map[string]string{"container": f.ID, "cpus": "1"}, fixes["PH-009"].Params)
	assert.Equal(t, map[string]string{"container": f.ID, "pids_limit": "1024"}, fixes["PH-010"].Params)
	assert.Equal(t, "container.set_restart_policy", fixes["PH-016"].OpID)
	assert.Equal(t, map[string]string{"container": f.ID, "policy": "unless-stopped"}, fixes["PH-016"].Params)
	require.NotNil(t, fixes["PH-001"])
	assert.Empty(t, fixes["PH-001"].OpID, "privileged mode needs a recreate, not an in-place operation")
	assert.Equal(t, "/containers/"+f.ShortID()+"/edit", fixes["PH-001"].URL)

	assert.Equal(t, 512, suggestMemoryLimitMB(0), "no sample: a conservative default")
	assert.Equal(t, 128, suggestMemoryLimitMB(10<<20), "never below 128 MB")
	assert.Equal(t, 1<<16, suggestMemoryLimitMB(1<<50), "bounded")
}

func TestDockerEngineLifecycle(t *testing.T) {
	now := time.Date(2026, 6, 15, 0, 0, 0, 0, time.Local)
	for version, tc := range map[string]struct {
		known, ended bool
		cycle        string
	}{
		"29.1.0":      {true, false, "29"},
		"28.0.1":      {true, true, "28"},
		"26.1.4":      {true, true, "26.1"},
		"26.0.2":      {true, true, "26.0"},
		"25.0.0-rc.1": {true, false, "25.0"},
		"20.10.24":    {true, true, "20.10"},
		"19.03.15":    {true, true, "19.03"},
		"18.09.9":     {true, true, "18.09"},
		"1.13.1":      {true, true, "1.13"},
		"30.2.0":      {false, false, ""},
		"x":           {false, false, ""},
	} {
		lc, known := dockerEngineLifecycle(version, now)
		assert.Equal(t, tc.known, known, version)
		if known {
			assert.Equal(t, tc.ended, lc.Ended, version)
			assert.Equal(t, tc.cycle, lc.Cycle, version)
		}
	}
	later := time.Date(2026, 12, 5, 0, 0, 0, 0, time.Local)
	lc, _ := dockerEngineLifecycle("25.0.5", later)
	assert.True(t, lc.Ended, "25.0 reaches end of life on 2026-12-04")
}

func TestLimitedList(t *testing.T) {
	assert.Equal(t, "a, b", limitedList([]string{"a", "b"}, 3))
	assert.Equal(t, "a, b and 2 more", limitedList([]string{"a", "b", "c", "d"}, 2))
}

func TestContainerRules_OneOffContainerNeedsNoRestartPolicy(t *testing.T) {
	m := hardenedInspect("job", "busybox:1.36")
	setPath(m, "HostConfig.RestartPolicy.Name", "no")
	delete(m["Config"].(map[string]interface{}), "Healthcheck")
	assert.Equal(t, []string{"PH-011"}, hitsFor(t, m), "no ports and no healthcheck: not a service, so only the missing healthcheck is reported")
}
