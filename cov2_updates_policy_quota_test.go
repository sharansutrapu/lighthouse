package main

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ─── workload normalisation ──────────────────────────────────────────────────

func TestCov2UpdatesPolicyNormalizeImageAndVolumes(t *testing.T) {
	reg, repo, tag, dig := policyNormalizeImage("registry-1.docker.io/acme/api:2")
	assert.Equal(t, "docker.io", reg, "the Docker Hub API host is folded into docker.io")
	assert.Equal(t, "acme/api", repo)
	assert.Equal(t, "2", tag)
	assert.Empty(t, dig)
	reg, repo, tag, dig = policyNormalizeImage("  UPPER/Case::bad@@ ")
	assert.Empty(t, reg)
	assert.Equal(t, "UPPER/Case::bad@@", repo, "an unparsable reference is kept verbatim as the repo")
	assert.Empty(t, tag)
	assert.Empty(t, dig)

	for spec, want := range map[string]bool{"": false, "   ": false, "/data": true, "a:/b": true, "a:/b:ro": true, "a:b:c:d": false} {
		_, ok := policyParseShortVolume(spec)
		assert.Equal(t, want, ok, spec)
	}
	m, _ := policyParseShortVolume("/data")
	assert.Equal(t, PolicyMount{Type: "volume", Target: "/data"}, m, "a single path is an anonymous volume")
	m, _ = policyParseShortVolume("/host:/in:ro,z")
	assert.Equal(t, PolicyMount{Type: "bind", Source: "/host", Target: "/in", Mode: "ro,z", ReadOnly: true}, m)
	m, _ = policyParseShortVolume("named:/in:rw")
	assert.Equal(t, "volume", m.Type)
	assert.False(t, m.ReadOnly)

	w := PolicyWorkload{Name: "x", Image: "nginx"}
	policyFinalizeWorkload(&w)
	assert.NotNil(t, w.Labels)
	assert.Equal(t, 1, w.Replicas)

	spec := policyWorkloadFromContainerSpec(ContainerSpec{Name: " c ", Image: "redis", Ports: []PortMapping{{HostPort: 80, ContainerPort: 8080}}}, "")
	assert.Equal(t, policyActionUpdate, spec.Action, "an empty action defaults to update")
	require.Len(t, spec.Ports, 1)
	assert.Equal(t, "tcp", spec.Ports[0].Proto, "an unset protocol is tcp")
	assert.Equal(t, "c", spec.Name)
}

func TestCov2UpdatesPolicyComposeParsingErrors(t *testing.T) {
	policyTestEnv(t)

	_, err := policyParseComposeDoc(strings.Repeat("#", maxComposeBytes+1))
	assert.EqualError(t, err, "compose YAML is too large")
	for _, empty := range []string{"", "  \n\t", "# only a comment\n"} {
		_, err = policyParseComposeDoc(empty)
		assert.ErrorIs(t, err, errEmptyCompose, "%q", empty)
	}
	_, err = policyParseComposeDoc("services: [unclosed")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid compose YAML")
	_, err = policyParseComposeDoc("- a\n- b\n")
	assert.EqualError(t, err, "compose root must be a mapping")

	// Resource limits on the YAML itself: nesting depth and node count (alias bombs).
	deep := strings.Repeat("[", policyMaxYAMLDepth+2) + strings.Repeat("]", policyMaxYAMLDepth+2)
	_, err = policyParseComposeDoc("services:\n  a:\n    image: x\nx-deep: " + deep + "\n")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nesting exceeds")
	var wide strings.Builder
	wide.WriteString("x-list:\n")
	for i := 0; i <= policyMaxYAMLNodes; i++ {
		wide.WriteString("  - a\n")
	}
	_, err = policyParseComposeDoc(wide.String())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "node limit")
	_, err = policyWorkloadsFromCompose("s", wide.String(), "")
	assert.Error(t, err)

	// A document without services yields no workloads; non-mapping services are skipped.
	ws, err := policyWorkloadsFromCompose("s", "version: '3'\n", "")
	require.NoError(t, err)
	assert.Empty(t, ws)
	ws, err = policyWorkloadsFromCompose("s", "services:\n  a: just-a-string\n  b:\n    image: x\n", "")
	require.NoError(t, err)
	require.Len(t, ws, 1)
	assert.Equal(t, "s-b", ws[0].Name)
}

func TestCov2UpdatesPolicyComposeYAMLFeatures(t *testing.T) {
	policyTestEnv(t)
	doc, err := policyParseComposeDoc(`
x-base: &base
  restart: always
  image: from-base
x-other: &other
  user: "1000"
  image: from-other
services:
  merged:
    <<: [*base, *other]
    container_name: m
  override:
    <<: *base
    image: explicit
  ? [complex, key]
  : not-a-service
  num:
    image: img
    ports: [!!int "abc"]
`)
	require.NoError(t, err)
	svcs := doc["services"].(map[string]interface{})
	merged := svcs["merged"].(map[string]interface{})
	assert.Equal(t, "from-base", merged["image"], "earlier merge sources win over later ones")
	assert.Equal(t, "1000", merged["user"])
	assert.Equal(t, "always", merged["restart"])
	assert.Equal(t, "explicit", svcs["override"].(map[string]interface{})["image"], "explicit keys beat merged ones")
	assert.Contains(t, svcs, "[complex key]", "a non-scalar key is flattened to its printed form")
	assert.Equal(t, []interface{}{"abc"}, svcs["num"].(map[string]interface{})["ports"], "an undecodable scalar keeps its text")
}

const cov2UpdatesComposeFeatures = `
x-common: &common
  restart: always
  cap_drop: [ALL, " "]
services:
  web:
    <<: *common
    image: nginx
    container_name: custom-web
    cap_add: [NET_ADMIN]
    security_opt: ["no-new-privileges", ""]
    devices:
      - "/dev/fuse:/dev/fuse:rwm"
      - source: /dev/kvm
        target: /dev/kvm
      - ""
    volumes:
      - type: bind
        source: /srv
        target: /data
        read_only: true
      - source: named
        target: /n
      - source: /abs/src
        target: /abs
      - "/host:/h:ro"
      - bindvol:/bv
      - /anon
      - "a:b:c:d"
    ports:
      - target: 80
        published: 8080
        protocol: tcp
        host_ip: 127.0.0.1
      - target: 81
      - "9090:90"
    labels:
      lighthouse.env: prod
      nolabel:
    environment:
      A: 1
      B:
    deploy:
      replicas: 3
      resources:
        limits:
          memory: 256M
          cpus: "0.5"
          pids: 100
    healthcheck:
      test: ["CMD", "true"]
  worker:
    image: busybox
    mem_limit: 64m
    cpus: 1.5
    cpu_shares: 512
    pids_limit: 50
    scale: 2
    healthcheck:
      disable: true
      test: ["CMD", "x"]
  hc:
    image: busybox
    healthcheck:
      test: "curl -f x"
  nohc:
    image: busybox
    healthcheck:
      interval: 5s
volumes:
  named:
  bindvol:
    driver_opts:
      type: none
      o: bind
      device: /srv/binddata
`

func TestCov2UpdatesPolicyComposeServiceMapping(t *testing.T) {
	policyTestEnv(t)
	ws, err := policyWorkloadsFromCompose("shop", cov2UpdatesComposeFeatures, "")
	require.NoError(t, err)
	by := map[string]PolicyWorkload{}
	var names []string
	for _, w := range ws {
		by[w.Name] = w
		names = append(names, w.Name)
	}
	assert.Equal(t, []string{"shop-hc", "shop-nohc", "custom-web", "shop-worker"}, names, "sorted by service name; container_name wins")

	web := by["custom-web"]
	assert.Equal(t, "compose_service", web.Kind)
	assert.Equal(t, policyActionCompose, web.Action)
	assert.Equal(t, "always", web.RestartPolicy)
	assert.Equal(t, []string{"ALL"}, web.CapDrop, "blank entries are dropped")
	assert.Equal(t, []string{"NET_ADMIN"}, web.CapAdd)
	assert.Equal(t, []string{"no-new-privileges"}, web.SecurityOpt)
	assert.Equal(t, []string{"/dev/fuse", "/dev/kvm"}, web.Devices, "short and long device syntax both yield the host path")
	assert.Contains(t, web.BindSources, "/srv")
	assert.Contains(t, web.BindSources, "/abs/src", "a long-syntax mount with an absolute source is a bind")
	assert.Contains(t, web.BindSources, "/host")
	assert.Contains(t, web.BindSources, "/srv/binddata", "a named volume backed by a host path is a host bind mount")
	assert.NotContains(t, web.BindSources, "named")
	assert.Contains(t, web.MountTargets, "/anon")
	assert.Contains(t, web.MountTargets, "/bv")
	assert.NotContains(t, web.MountTargets, "d", "an invalid short volume is ignored")
	var ro bool
	for _, m := range web.Mounts {
		if m.Target == "/data" {
			ro = m.ReadOnly
			assert.Equal(t, "ro", m.Mode)
		}
	}
	assert.True(t, ro)
	assert.Contains(t, web.PortNumbers, 8080)
	assert.Contains(t, web.PortNumbers, 9090)
	var long PolicyPort
	for _, p := range web.Ports {
		if p.HostPort == 8080 {
			long = p
		}
	}
	assert.Equal(t, PolicyPort{HostIP: "127.0.0.1", HostPort: 8080, ContainerPort: 80, Proto: "tcp"}, long)
	assert.Equal(t, "prod", web.Environment)
	assert.Equal(t, "", web.Labels["nolabel"])
	assert.Equal(t, []string{"A", "B"}, web.EnvKeys)
	assert.Equal(t, 3, web.Replicas)
	assert.Equal(t, int64(256), web.MemoryMB)
	assert.Equal(t, 0.5, web.CPUCores)
	assert.Equal(t, int64(100), web.PidsLimit)
	assert.True(t, web.HasHealthcheck)

	worker := by["shop-worker"]
	assert.Equal(t, int64(64), worker.MemoryMB)
	assert.Equal(t, 1.5, worker.CPUCores)
	assert.Equal(t, int64(512), worker.CPUShares)
	assert.Equal(t, int64(50), worker.PidsLimit)
	assert.Equal(t, 2, worker.Replicas)
	assert.False(t, worker.HasHealthcheck, "a disabled healthcheck is no healthcheck")
	assert.True(t, by["shop-hc"].HasHealthcheck, "a string test counts")
	assert.False(t, by["shop-nohc"].HasHealthcheck, "a healthcheck without a test is no healthcheck")

	// Without a stack name the container name is the service name.
	ws, err = policyWorkloadsFromCompose("", "services:\n  solo:\n    image: x\n", "")
	require.NoError(t, err)
	assert.Equal(t, "solo", ws[0].Name)
}

func TestCov2UpdatesPolicyComposeExtends(t *testing.T) {
	policyTestEnv(t)
	byName := func(yaml string) map[string]PolicyWorkload {
		ws, err := policyWorkloadsFromCompose("", yaml, "")
		require.NoError(t, err)
		out := map[string]PolicyWorkload{}
		for _, w := range ws {
			out[w.Name] = w
		}
		return out
	}
	got := byName(`
services:
  base:
    image: alpine
    user: "1000"
    privileged: true
  child:
    extends: base
    user: "0"
  child2:
    extends:
      service: base
  external:
    extends:
      file: other.yml
      service: base
    image: z
  selfext:
    extends: selfext
    image: s
  missing:
    extends: nothere
    image: m
  blank:
    extends: ""
    image: b
`)
	assert.True(t, got["child"].Privileged, "inherited settings are visible to the policy")
	assert.Equal(t, "0", got["child"].User, "the extending service overrides the base")
	assert.Equal(t, "alpine", got["child2"].Image)
	assert.True(t, got["child2"].Privileged)
	assert.Equal(t, "z", got["external"].Image, "a cross-file extends cannot be resolved locally")
	assert.False(t, got["external"].Privileged)
	assert.Equal(t, "s", got["selfext"].Image)
	assert.Equal(t, "m", got["missing"].Image)
	assert.Equal(t, "b", got["blank"].Image)

	// A long chain still exposes the settings at its end: hiding `privileged` behind
	// many levels of extends must not hide it from policy.
	var chain strings.Builder
	chain.WriteString("services:\n")
	const links = 12
	for i := 0; i < links; i++ {
		fmt.Fprintf(&chain, "  s%d:\n    extends: s%d\n", i, i+1)
	}
	fmt.Fprintf(&chain, "  s%d:\n    image: deep\n    privileged: true\n", links)
	deep := byName(chain.String())
	assert.True(t, deep["s0"].Privileged, "settings inherited through a long extends chain are still evaluated")
	assert.Equal(t, "deep", deep["s0"].Image)

	// A chain too long to evaluate, or a cycle, is refused instead of silently evaluated without its base.
	var tooDeep strings.Builder
	tooDeep.WriteString("services:\n")
	for i := 0; i < policyMaxExtendsDepth+2; i++ {
		fmt.Fprintf(&tooDeep, "  s%d:\n    extends: s%d\n", i, i+1)
	}
	fmt.Fprintf(&tooDeep, "  s%d:\n    image: x\n    privileged: true\n", policyMaxExtendsDepth+2)
	_, err := policyWorkloadsFromCompose("", tooDeep.String(), "")
	assert.ErrorIs(t, err, errComposeExtendsDepth)
	_, err = policyWorkloadsFromCompose("", "services:\n  a:\n    extends: b\n  b:\n    extends: a\n", "")
	assert.ErrorIs(t, err, errComposeExtendsDepth)
}

// ─── team quotas ─────────────────────────────────────────────────────────────

type cov2UpdatesQuotaEnv struct {
	*cov2UpdatesEnv
	team   db.Team
	userID int
}

func cov2UpdatesNewQuotaEnv(t *testing.T) *cov2UpdatesQuotaEnv {
	t.Helper()
	e := cov2UpdatesNewEnv(t)
	team := db.Team{ID: 5, Name: "qa", AllowedContainers: "^qa-.*$"}
	require.NoError(t, db.GormDB.Create(&team).Error)
	require.NoError(t, db.GormDB.Create(&db.Team{ID: 6, Name: "otherteam"}).Error)
	teamID := team.ID
	require.NoError(t, db.GormDB.Create(&db.User{ID: 30, Username: "qauser", Email: "qa@t", IsActive: true, TeamID: &teamID}).Error)
	patternGeneration.Add(1)
	invalidateOwnership()

	add := func(n int, name, image string, memMiB int64, cpus float64, mounts int, labels map[string]string) {
		c := simpleInspect(n, name, image)
		c.HostConfig.Memory = memMiB << 20
		c.HostConfig.NanoCPUs = int64(cpus * 1e9)
		c.Config.Labels = labels
		for i := 0; i < mounts; i++ {
			c.Mounts = append(c.Mounts, container.MountPoint{Type: "volume", Name: fmt.Sprintf("%s-v%d", name, i), Destination: fmt.Sprintf("/d%d", i)})
		}
		e.h.fd.add(c)
	}
	add(70, "qa-1", "busybox:1", 256, 1, 1, nil)
	add(71, "qa-2", "busybox:1", 512, 0.5, 0, nil)
	add(72, "qa-stack-1", "busybox:1", 128, 0.25, 2, map[string]string{"com.docker.compose.project": "qastack"})
	add(73, "qa-agent", "lighthouse-agent:1", 999, 8, 5, nil)                                        // platform: never counted
	add(74, "qa-hidden", "busybox:1", 999, 8, 5, nil)                                                // operator-excluded: never counted
	add(75, "qa-theirs", "busybox:1", 999, 8, 5, map[string]string{"lighthouse.owner": "otherteam"}) // owned by another team
	add(76, "other-1", "busybox:1", 999, 8, 5, nil)                                                  // does not match the team's pattern
	prev := excludedContainerNames
	excludedContainerNames = []string{"qa-hidden"}
	t.Cleanup(func() { excludedContainerNames = prev; invalidateOwnership() })
	e.listMounts = true
	return &cov2UpdatesQuotaEnv{cov2UpdatesEnv: e, team: team, userID: 30}
}

func (q *cov2UpdatesQuotaEnv) setQuota(t *testing.T, quota PolicyTeamQuota) {
	t.Helper()
	require.NoError(t, db.GormDB.Where("team_id = ?", q.team.ID).Delete(&PolicyTeamQuota{}).Error)
	quota.TeamID = q.team.ID
	require.NoError(t, db.GormDB.Create(&quota).Error)
}

func TestCov2UpdatesPolicyTeamUsage(t *testing.T) {
	q := cov2UpdatesNewQuotaEnv(t)
	q.listMounts = false
	ctx := context.Background()
	full := PolicyTeamQuota{MaxContainers: 10, MaxMemoryMB: 4096, MaxCPUCores: 8, MaxVolumes: 10}

	assert.Nil(t, policyTeamPatterns(db.Team{AllowedContainers: "   "}))
	assert.NotEmpty(t, policyTeamPatterns(q.team))

	// Without a Docker client only the ceilings are reported.
	u := policyComputeTeamUsage(ctx, nil, q.team, full, "")
	assert.Equal(t, PolicyQuotaUsage{TeamID: 5, TeamName: "qa", MaxContainers: 10, MaxMemoryMB: 4096, MaxCPUCores: 8, MaxVolumes: 10}, u)

	// Platform, operator-excluded, other-team and non-matching containers never count.
	var noCtx context.Context // a missing context is tolerated
	u = policyComputeTeamUsage(noCtx, q.cli, q.team, full, "")
	assert.Equal(t, 3, u.ContainersUsed)
	assert.EqualValues(t, 256+512+128, u.MemoryMBUsed)
	assert.InDelta(t, 1.75, u.CPUCoresUsed, 1e-9)
	assert.Equal(t, 3, u.VolumesUsed, "mounts are read from the full inspect when the list omits them")

	// Redeploying a stack must not count that stack's current containers twice.
	u = policyComputeTeamUsage(ctx, q.cli, q.team, full, "qastack")
	assert.Equal(t, 2, u.ContainersUsed)
	assert.EqualValues(t, 256+512, u.MemoryMBUsed)
	assert.InDelta(t, 1.5, u.CPUCoresUsed, 1e-9)
	assert.Equal(t, 1, u.VolumesUsed)

	// Memory and CPU are only inspected when a limit on them exists.
	u = policyComputeTeamUsage(ctx, q.cli, q.team, PolicyTeamQuota{MaxContainers: 10}, "")
	assert.Equal(t, 3, u.ContainersUsed)
	assert.Zero(t, u.MemoryMBUsed)
	assert.Zero(t, u.CPUCoresUsed)
	assert.Zero(t, u.VolumesUsed)

	// A daemon that cannot list containers yields an empty usage rather than an error.
	q.h.fd.listFails = true
	u = policyComputeTeamUsage(ctx, q.cli, q.team, full, "")
	assert.Zero(t, u.ContainersUsed)
	q.h.fd.listFails = false

	// Requested resources: replicas default to one and multiply every dimension.
	c, mem, cpu, vols := policyWorkloadRequestedResources([]PolicyWorkload{
		{MemoryMB: 100, CPUCores: 0.3333, Mounts: make([]PolicyMount, 2), Replicas: 0},
		{MemoryMB: 50, CPUCores: 0.25, Mounts: make([]PolicyMount, 1), Replicas: 3},
		{Replicas: -2},
	})
	assert.Equal(t, 1+3+1, c)
	assert.EqualValues(t, 100+150, mem)
	assert.InDelta(t, 0.3333+0.75, cpu, 1e-3, "rounded to three decimals")
	assert.Equal(t, 2+3, vols)
}

func TestCov2UpdatesPolicyResolveTargetTeam(t *testing.T) {
	q := cov2UpdatesNewQuotaEnv(t)

	team, ok := policyResolveTargetTeam(nil, []PolicyWorkload{{OwnerTeamID: 5}})
	require.True(t, ok)
	assert.Equal(t, "qa", team.Name, "the workload's owner team wins")
	team, ok = policyResolveTargetTeam(&UserClaims{ID: q.userID}, []PolicyWorkload{{OwnerTeamID: 999}, {}})
	require.True(t, ok)
	assert.Equal(t, "qa", team.Name, "an unknown owner team falls back to the caller's team")
	_, ok = policyResolveTargetTeam(&UserClaims{ID: mcpObserver}, nil)
	assert.False(t, ok, "a caller without a team has no quota")
	_, ok = policyResolveTargetTeam(&UserClaims{ID: 424242}, nil)
	assert.False(t, ok)
	_, ok = policyResolveTargetTeam(nil, nil)
	assert.False(t, ok)

	prev := db.GormDB
	db.GormDB = nil
	_, ok = policyResolveTargetTeam(&UserClaims{ID: q.userID}, nil)
	assert.False(t, ok)
	assert.Nil(t, policyCheckQuota(context.Background(), q.cli, &UserClaims{ID: q.userID}, []PolicyWorkload{{}}, ""))
	assert.Nil(t, policyCheckUpdateQuota(context.Background(), q.cli, &UserClaims{ID: q.userID}, PolicyWorkload{}, PolicyWorkload{}))
	db.GormDB = prev
}

func TestCov2UpdatesPolicyCheckQuota(t *testing.T) {
	q := cov2UpdatesNewQuotaEnv(t)
	ctx := context.Background()
	claims := &UserClaims{ID: q.userID, Username: "qauser"}
	req := func(replicas int, memMB int64, cpu float64, mounts int) []PolicyWorkload {
		return []PolicyWorkload{{OwnerTeamID: 5, Replicas: replicas, MemoryMB: memMB, CPUCores: cpu, Mounts: make([]PolicyMount, mounts)}}
	}

	assert.Nil(t, policyCheckQuota(ctx, q.cli, claims, nil, ""), "nothing requested, nothing to check")
	assert.Nil(t, policyCheckQuota(ctx, q.cli, &UserClaims{ID: mcpObserver}, req(1, 1, 1, 1), ""), "no team, no quota")
	assert.Nil(t, policyCheckQuota(ctx, q.cli, claims, req(1, 1, 1, 1), ""), "team without a quota row is unlimited")
	q.setQuota(t, PolicyTeamQuota{})
	assert.Nil(t, policyCheckQuota(ctx, q.cli, claims, req(100, 1e6, 100, 100), ""), "a quota of all zeros is unlimited")

	// Containers: 3 in use; the limit is inclusive.
	q.setQuota(t, PolicyTeamQuota{MaxContainers: 4})
	chk := policyCheckQuota(ctx, q.cli, claims, req(1, 0, 0, 0), "")
	require.NotNil(t, chk)
	assert.True(t, chk.Allowed, "3 used + 1 requested = the limit")
	assert.Equal(t, 3, chk.ContainersUsed)
	assert.Equal(t, 1, chk.RequestedContainers)
	chk = policyCheckQuota(ctx, q.cli, claims, req(2, 0, 0, 0), "")
	assert.False(t, chk.Allowed)
	require.Len(t, chk.Exceeded, 1)
	assert.Contains(t, chk.Exceeded[0], `Team "qa" container quota exceeded: 3/4 used (+2 requested)`)
	chk = policyCheckQuota(ctx, q.cli, claims, req(2, 0, 0, 0), "qastack")
	assert.True(t, chk.Allowed, "redeploying a stack excludes its existing containers")

	// Memory: 896 MB in use.
	q.setQuota(t, PolicyTeamQuota{MaxMemoryMB: 1024})
	assert.True(t, policyCheckQuota(ctx, q.cli, claims, req(1, 128, 0, 0), "").Allowed)
	chk = policyCheckQuota(ctx, q.cli, claims, req(1, 129, 0, 0), "")
	assert.False(t, chk.Allowed)
	assert.Contains(t, chk.Exceeded[0], "memory quota exceeded: 896/1024 MB used (+129 MB requested)")
	assert.False(t, policyCheckQuota(ctx, q.cli, claims, req(2, 65, 0, 0), "").Allowed, "replicas multiply the request")

	// CPU: 1.75 cores in use; floating point noise must not flip an exact fit.
	q.setQuota(t, PolicyTeamQuota{MaxCPUCores: 2})
	assert.True(t, policyCheckQuota(ctx, q.cli, claims, req(1, 0, 0.25, 0), "").Allowed)
	chk = policyCheckQuota(ctx, q.cli, claims, req(1, 0, 0.26, 0), "")
	assert.False(t, chk.Allowed)
	assert.Contains(t, chk.Exceeded[0], "CPU quota exceeded")

	// Volumes: 3 in use.
	q.setQuota(t, PolicyTeamQuota{MaxVolumes: 4})
	assert.True(t, policyCheckQuota(ctx, q.cli, claims, req(1, 0, 0, 1), "").Allowed)
	chk = policyCheckQuota(ctx, q.cli, claims, req(1, 0, 0, 2), "")
	assert.False(t, chk.Allowed)
	assert.Contains(t, chk.Exceeded[0], "volume quota exceeded: 3/4 used (+2 requested)")

	// Several dimensions at once are all reported, and become policy violations.
	q.setQuota(t, PolicyTeamQuota{MaxContainers: 3, MaxMemoryMB: 900, MaxCPUCores: 1, MaxVolumes: 3})
	chk = policyCheckQuota(ctx, q.cli, claims, req(1, 10, 1, 1), "")
	assert.False(t, chk.Allowed)
	assert.Len(t, chk.Exceeded, 4)
	vs := policyQuotaViolations(chk)
	require.Len(t, vs, 4)
	for _, v := range vs {
		assert.Equal(t, "policy.team_quota", v.RuleID)
		assert.Equal(t, policyEffectDeny, v.Effect)
		assert.Equal(t, SeverityBlock, v.Severity)
		assert.Equal(t, "qa", v.Workload)
		assert.NotEmpty(t, v.Remediation)
	}
	assert.Nil(t, policyQuotaViolations(nil))
	assert.Nil(t, policyQuotaViolations(&PolicyQuotaCheck{Allowed: true}))

	// The quota feeds the evaluation result as a deny.
	res := policyEvaluateWorkloads(claims, []PolicyWorkload{policySafeBaselineWorkload()})
	policyMergeQuota(&res, chk)
	assert.False(t, res.Allowed)
	assert.Equal(t, policyEffectDeny, res.Decision)
	assert.Same(t, chk, res.Quota)
	assert.Len(t, res.Violations, 4)
}

func TestCov2UpdatesPolicyCheckUpdateQuota(t *testing.T) {
	q := cov2UpdatesNewQuotaEnv(t)
	ctx := context.Background()
	claims := &UserClaims{ID: q.userID, Username: "qauser"}
	wl := func(memMB int64, cpu float64, mounts int) PolicyWorkload {
		return PolicyWorkload{OwnerTeamID: 5, MemoryMB: memMB, CPUCores: cpu, Mounts: make([]PolicyMount, mounts)}
	}

	assert.Nil(t, policyCheckUpdateQuota(ctx, q.cli, &UserClaims{ID: mcpObserver}, wl(1, 1, 1), wl(2, 2, 2)), "no team")
	assert.Nil(t, policyCheckUpdateQuota(ctx, q.cli, claims, wl(1, 1, 1), wl(2, 2, 2)), "no quota row")
	q.setQuota(t, PolicyTeamQuota{MaxContainers: 1})
	assert.Nil(t, policyCheckUpdateQuota(ctx, q.cli, claims, wl(1, 1, 1), wl(2, 2, 2)), "a container-count limit is irrelevant to an edit")

	q.setQuota(t, PolicyTeamQuota{MaxMemoryMB: 1024, MaxCPUCores: 2, MaxVolumes: 4})
	assert.Nil(t, policyCheckUpdateQuota(ctx, q.cli, claims, wl(100, 1, 1), wl(100, 1, 1)), "an edit that changes nothing is free")
	assert.Nil(t, policyCheckUpdateQuota(ctx, q.cli, claims, wl(500, 2, 3), wl(100, 1, 1)), "shrinking never counts against the quota")

	// 896 MB / 1.75 cores / 3 volumes are in use. Only the increase counts.
	chk := policyCheckUpdateQuota(ctx, q.cli, claims, wl(100, 0.25, 1), wl(228, 0.25, 1))
	require.NotNil(t, chk)
	assert.True(t, chk.Allowed, "+128 MB reaches the limit exactly")
	assert.EqualValues(t, 128, chk.RequestedMemoryMB)
	assert.Zero(t, chk.RequestedCPUCores)
	assert.Zero(t, chk.RequestedVolumes)

	chk = policyCheckUpdateQuota(ctx, q.cli, claims, wl(100, 0, 0), wl(229, 0, 0))
	assert.False(t, chk.Allowed)
	assert.Contains(t, chk.Exceeded[0], "memory quota exceeded: 896/1024 MB used (+129 MB increase requested)")

	chk = policyCheckUpdateQuota(ctx, q.cli, claims, wl(0, 0.1, 0), wl(0, 0.4, 0))
	assert.False(t, chk.Allowed)
	assert.Contains(t, chk.Exceeded[0], "CPU quota exceeded")
	assert.InDelta(t, 0.3, chk.RequestedCPUCores, 1e-9)

	chk = policyCheckUpdateQuota(ctx, q.cli, claims, wl(0, 0, 1), wl(0, 0, 3))
	assert.False(t, chk.Allowed)
	assert.Contains(t, chk.Exceeded[0], "volume quota exceeded: 3/4 used (+2 volume increase requested)")
	assert.Equal(t, 2, chk.RequestedVolumes)

	chk = policyCheckUpdateQuota(ctx, q.cli, claims, wl(0, 0, 0), wl(1000, 5, 9))
	assert.Len(t, chk.Exceeded, 3)
}
