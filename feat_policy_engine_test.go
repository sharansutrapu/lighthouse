package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func policyTestEnv(t *testing.T) {
	t.Helper()
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	invalidateOwnership()
}

func policyHasViolation(res PolicyEvalResult, ruleID string) bool {
	for _, v := range res.Violations {
		if v.RuleID == ruleID {
			return true
		}
	}
	return false
}

func policyHasWarning(res PolicyEvalResult, ruleID string) bool {
	for _, v := range res.Warnings {
		if v.RuleID == ruleID {
			return true
		}
	}
	return false
}

func policySafeBaselineWorkload() PolicyWorkload {
	w := PolicyWorkload{
		Kind:           "container",
		Action:         policyActionCreate,
		Name:           "app-1",
		Image:          "ghcr.io/acme/app:1.2.3@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		MemoryBytes:    256 << 20,
		HasHealthcheck: true,
		ReadOnlyRootfs: true,
		Labels: map[string]string{
			"lighthouse.owner": "deployers",
			"lighthouse.env":   "staging",
		},
		Replicas: 1,
	}
	policyFinalizeWorkload(&w)
	return w
}

func TestPolicyNormalizeImage(t *testing.T) {
	cases := []struct {
		raw      string
		registry string
		repo     string
		tag      string
		digest   string
	}{
		{"nginx", "docker.io", "library/nginx", "latest", ""},
		{"nginx:1.25-alpine", "docker.io", "library/nginx", "1.25-alpine", ""},
		{"ghcr.io/acme/web:v2", "ghcr.io", "acme/web", "v2", ""},
		{"index.docker.io/myorg/api:1.0", "docker.io", "myorg/api", "1.0", ""},
		{
			"ghcr.io/acme/web:v2@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"ghcr.io", "acme/web", "v2",
			"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		{"", "", "", "", ""},
	}
	for _, tc := range cases {
		reg, repo, tag, dig := policyNormalizeImage(tc.raw)
		assert.Equal(t, tc.registry, reg, tc.raw)
		assert.Equal(t, tc.repo, repo, tc.raw)
		assert.Equal(t, tc.tag, tag, tc.raw)
		assert.Equal(t, tc.digest, dig, tc.raw)
	}
}

func TestPolicyWorkloadNormalisers(t *testing.T) {
	policyTestEnv(t)

	t.Run("create request normalises ports, volumes, env keys only, and labels", func(t *testing.T) {
		w := policyWorkloadFromCreateRequest(ContainerCreateRequest{
			Name:          "api",
			Image:         "redis:7-alpine",
			Ports:         []string{"127.0.0.1:6379:6379/tcp"},
			Volumes:       []string{"/var/run/../run/docker.sock:/var/run/docker.sock:ro", "cache:/data"},
			Env:           []string{"SECRET_TOKEN=supersecret", "PORT=6379"},
			Network:       "bridge",
			MemoryMB:      128,
			RestartPolicy: "always",
			Labels:        map[string]string{"lighthouse.env": "Production", "lighthouse.owner": "deployers"},
		})
		assert.Equal(t, "docker.io", w.ImageRegistry)
		assert.Equal(t, "library/redis", w.ImageRepo)
		assert.Equal(t, "7-alpine", w.ImageTag)
		assert.Equal(t, []string{"/var/run/docker.sock"}, w.BindSources)
		assert.Equal(t, []string{"PORT", "SECRET_TOKEN"}, w.EnvKeys)
		assert.Equal(t, int64(128<<20), w.MemoryBytes)
		assert.Equal(t, int64(128), w.MemoryMB)
		assert.Equal(t, "prod", w.Environment)
		assert.Equal(t, "deployers", w.OwnerTeam)
		assert.Len(t, w.Mounts, 2)
		assert.Equal(t, []int{6379}, w.PortNumbers)
	})

	t.Run("container spec normalises capabilities, devices, and healthcheck", func(t *testing.T) {
		w := policyWorkloadFromContainerSpec(ContainerSpec{
			Name:           "worker",
			Image:          "ghcr.io/org/worker:1.0",
			Privileged:     true,
			CapAdd:         []string{"cap_net_admin", "SYS_PTRACE"},
			Devices:        []DeviceSpec{{HostPath: "/dev/kvm"}},
			PidMode:        "HOST",
			IpcMode:        "host",
			NetworkMode:    "host",
			Memory:         512 << 20,
			NanoCPUs:       1_500_000_000,
			ReadOnlyRootfs: true,
			Healthcheck:    &HealthcheckSpec{Test: []string{"CMD", "true"}},
			Mounts:         []MountSpec{{Type: "bind", Source: "/etc/../etc/shadow", Target: "/shadow", ReadOnly: true}},
		}, policyActionUpdate)
		assert.Equal(t, policyActionUpdate, w.Action)
		assert.True(t, w.Privileged)
		assert.Equal(t, []string{"NET_ADMIN", "SYS_PTRACE"}, w.CapAdd)
		assert.Equal(t, []string{"/dev/kvm"}, w.Devices)
		assert.Equal(t, "host", w.PidMode)
		assert.Equal(t, "host", w.IpcMode)
		assert.Equal(t, "host", w.NetworkMode)
		assert.Equal(t, []string{"/etc/shadow"}, w.BindSources)
		assert.InDelta(t, 1.5, w.CPUCores, 0.001)
		assert.True(t, w.HasHealthcheck)
		assert.True(t, w.ReadOnlyRootfs)
	})

	t.Run("compose YAML resolves x- extension anchors, merge keys, extends, long-form mounts, and env interpolation", func(t *testing.T) {
		compose := `
x-host-sec: &host_sec
  network_mode: host
  cap_add:
    - SYS_ADMIN

services:
  base:
    image: nginx:1.25
    <<: *host_sec
  web:
    extends:
      service: base
    volumes:
      - type: bind
        source: ${SOCK_PATH:-/var/run/docker.sock}
        target: /sock
        read_only: true
    deploy:
      replicas: 2
      resources:
        limits:
          memory: 256m
          cpus: "0.5"
    healthcheck:
      disable: true
    environment:
      - API_KEY=secret-value
    labels:
      - lighthouse.env=prod
`
		workloads, err := policyWorkloadsFromCompose("shop", compose, "")
		require.NoError(t, err)
		require.Len(t, workloads, 2)

		var web PolicyWorkload
		for _, w := range workloads {
			if w.Name == "shop-web" {
				web = w
			}
		}
		assert.Equal(t, "nginx:1.25", web.Image)
		assert.Equal(t, "host", web.NetworkMode, "network_mode: host inherited via x- anchor + extends")
		assert.Equal(t, []string{"SYS_ADMIN"}, web.CapAdd)
		assert.Equal(t, []string{"/var/run/docker.sock"}, web.BindSources)
		assert.Equal(t, 2, web.Replicas)
		assert.Equal(t, int64(256), web.MemoryMB)
		assert.InDelta(t, 0.5, web.CPUCores, 0.001)
		assert.False(t, web.HasHealthcheck, "disabled healthcheck must count as false")
		assert.Equal(t, []string{"API_KEY"}, web.EnvKeys)
		assert.Equal(t, "prod", web.Environment)
	})

	t.Run("named volumes backed by a host bind are seen as bind mounts", func(t *testing.T) {
		compose := `
services:
  web:
    image: nginx:1.25
    volumes:
      - hostroot:/mnt
      - data:/data
volumes:
  hostroot:
    driver: local
    driver_opts:
      type: none
      o: bind
      device: /etc
  data: {}
`
		workloads, err := policyWorkloadsFromCompose("shop", compose, "")
		require.NoError(t, err)
		require.Len(t, workloads, 1)
		assert.Equal(t, []string{"/etc"}, workloads[0].BindSources)
		assert.Equal(t, []string{"/mnt", "/data"}, workloads[0].MountTargets)

		policyTestEnv(t)
		res := policyEvaluateWorkloads(nil, workloads)
		assert.True(t, policyHasViolation(res, "policy.no_sensitive_host_paths"), "%+v", res.Violations)
	})

	t.Run("a deploy whose compose file cannot be evaluated is refused, a draft is not", func(t *testing.T) {
		policyTestEnv(t)
		tooBig := "services:\n  web:\n    image: nginx\n    privileged: true\nx-pad:\n" + strings.Repeat("  - a\n", policyMaxYAMLNodes+1)
		_, err := policyWorkloadsFromCompose("shop", tooBig, "")
		require.Error(t, err)

		_, _, status, msg := policyEnforceStackCompose(context.Background(), nil, &UserClaims{ID: 1, Username: "u"}, "shop", tooBig, "", policyActionCompose, true, 0)
		assert.Equal(t, http.StatusUnprocessableEntity, status)
		assert.Contains(t, msg, "could not evaluate")

		_, _, status, _ = policyEnforceStackCompose(context.Background(), nil, &UserClaims{ID: 1, Username: "u"}, "shop", tooBig, "", policyActionCompose, false, 0)
		assert.Equal(t, http.StatusOK, status)
	})
}

func TestPolicyRuleValidationAndTruthTables(t *testing.T) {
	t.Run("rejects invalid rule definitions", func(t *testing.T) {
		badRules := []PolicyRule{
			{ID: "", Title: "x", Effect: policyEffectDeny, When: PolicyWhen{Field: "privileged", Op: "equals", Value: true}},
			{ID: "r1", Title: "x", Effect: "allow", When: PolicyWhen{Field: "privileged", Op: "equals", Value: true}},
			{ID: "r2", Title: "x", Effect: policyEffectDeny, AppliesTo: []string{"teleport"}, When: PolicyWhen{Field: "privileged", Op: "equals", Value: true}},
			{ID: "r3", Title: "x", Effect: policyEffectDeny, When: PolicyWhen{Field: "unknown_field", Op: "equals", Value: true}},
			{ID: "r4", Title: "x", Effect: policyEffectDeny, When: PolicyWhen{Field: "privileged", Op: "regex_eval", Value: ".*"}},
			{ID: "r5", Title: "x", Effect: policyEffectDeny, When: PolicyWhen{}},
			{ID: "r6", Title: "x", Effect: policyEffectDeny, When: PolicyWhen{All: []PolicyWhen{{Field: "privileged", Op: "equals", Value: true}}, Field: "privileged", Op: "equals", Value: true}},
			{ID: "r7", Title: "x", Effect: policyEffectDeny, When: PolicyWhen{Field: "memory_mb", Op: "greater_than", Value: "not-a-number"}},
			{ID: "r8", Title: "x", Effect: policyEffectDeny, When: PolicyWhen{Field: "image.tag", Op: "in", Value: "not-a-list"}},
		}
		for _, r := range badRules {
			assert.Error(t, policyValidateRule(r), r.ID)
		}
	})

	t.Run("evaluates all, any, not and leaf operators", func(t *testing.T) {
		w := policySafeBaselineWorkload()
		w.MemoryMB = 512
		w.ImageTag = "1.2.3"
		w.BindSources = []string{"/srv/app/data"}
		w.Labels["tier"] = "backend"

		al := PolicyAllowlists{HostBinds: []string{"/srv/app"}, Registries: []string{"ghcr.io"}}

		assert.True(t, policyEvalWhen(w, &PolicyWhen{All: []PolicyWhen{
			{Field: "memory_mb", Op: "greater_than", Value: 256},
			{Field: "image.registry", Op: "matches_allowlist", Value: "setting:" + policySettingRegistryAllowlist},
			{Field: "labels.tier", Op: "equals", Value: "backend"},
			{Not: &PolicyWhen{Field: "image.tag", Op: "in", Value: []string{"latest", "edge"}}},
		}}, al))

		assert.False(t, policyEvalWhen(w, &PolicyWhen{Any: []PolicyWhen{
			{Field: "privileged", Op: "equals", Value: true},
			{Field: "bind_sources", Op: "prefix", Value: "/etc"},
		}}, al))

		// Registry allowlist must not be fooled by suffix domain spoofing.
		spoof := w
		spoof.ImageRegistry = "ghcr.io.evil.com"
		assert.False(t, policyEvalWhen(spoof, &PolicyWhen{Field: "image.registry", Op: "matches_allowlist", Value: "setting:" + policySettingRegistryAllowlist}, al))
	})
}

func TestPolicyBuiltInRulesAndProfiles(t *testing.T) {
	policyTestEnv(t)
	deployer := &UserClaims{ID: mcpDeployer, Username: "deployer", CanCreateDeployments: true}
	admin := &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true}

	t.Run("balanced profile blocks every dangerous setting and warns on missing limits/latest", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*PolicyWorkload)
			ruleID string
		}{
			{"privileged", func(w *PolicyWorkload) { w.Privileged = true }, "policy.no_privileged"},
			{"dangerous cap", func(w *PolicyWorkload) { w.CapAdd = []string{"NET_ADMIN"} }, "policy.no_dangerous_caps"},
			{"device", func(w *PolicyWorkload) { w.Devices = []string{"/dev/fuse"} }, "policy.no_devices"},
			{"host pid", func(w *PolicyWorkload) { w.PidMode = "host" }, "policy.no_host_pid"},
			{"host ipc", func(w *PolicyWorkload) { w.IpcMode = "host" }, "policy.no_host_ipc"},
			{"host net", func(w *PolicyWorkload) { w.NetworkMode = "host" }, "policy.no_host_network"},
			{"docker.sock", func(w *PolicyWorkload) { w.BindSources = []string{"/var/run/docker.sock"} }, "policy.no_docker_socket"},
			{"sensitive /etc", func(w *PolicyWorkload) { w.BindSources = []string{"/etc/passwd"} }, "policy.no_sensitive_host_paths"},
			{"tilde home", func(w *PolicyWorkload) { w.BindSources = []string{"~/.ssh"} }, "policy.no_sensitive_host_paths"},
		}
		for _, tc := range cases {
			w := policySafeBaselineWorkload()
			tc.mutate(&w)
			res := policyEvaluateWorkloads(deployer, []PolicyWorkload{w})
			assert.False(t, res.Allowed, tc.name)
			assert.True(t, policyHasViolation(res, tc.ruleID), "%s expected violation %s, got %+v", tc.name, tc.ruleID, res.Violations)

			// Admin is also subject to deny rules in balanced unless admin_exempt=true or break-glass.
			adminRes := policyEvaluateWorkloads(admin, []PolicyWorkload{w})
			assert.False(t, adminRes.Allowed, "admin must not bypass deny by default in balanced: %s", tc.name)
		}

		// Safe baseline with NET_BIND_SERVICE and missing memory warns in balanced.
		w := policySafeBaselineWorkload()
		w.CapAdd = []string{"NET_BIND_SERVICE"}
		w.MemoryBytes = 0
		w.MemoryMB = 0
		res := policyEvaluateWorkloads(deployer, []PolicyWorkload{w})
		assert.True(t, res.Allowed)
		assert.Equal(t, policyEffectWarn, res.Decision)
		assert.True(t, policyHasWarning(res, "policy.require_memory_limit"))
		assert.False(t, policyHasViolation(res, "policy.no_dangerous_caps"))
	})

	t.Run("safe profile enforces digest, memory, healthcheck, owner and env labels", func(t *testing.T) {
		require.NoError(t, SetFeatureSetting(policySettingProfile, policyProfileSafe))
		require.NoError(t, SetFeatureSettingJSON(policySettingHostBindAllowlist, []string{"/srv/apps"}))
		require.NoError(t, SetFeatureSettingJSON(policySettingRegistryAllowlist, []string{"ghcr.io"}))

		w := PolicyWorkload{
			Kind:   "compose_service",
			Action: policyActionCompose,
			Name:   "api",
			Image:  "nginx:latest",
			Mounts: []PolicyMount{{Type: "bind", Source: "/opt/other", Target: "/data"}},
			Labels: map[string]string{},
		}
		policyFinalizeWorkload(&w)

		res := policyEvaluateWorkloads(deployer, []PolicyWorkload{w})
		assert.False(t, res.Allowed)
		for _, want := range []string{
			"policy.bind_allowlist",
			"policy.registry_allowlist",
			"policy.require_image_digest",
			"policy.no_latest_tag",
			"policy.require_memory_limit",
			"policy.require_healthcheck",
			"policy.require_owner_label",
			"policy.require_env_label",
		} {
			assert.True(t, policyHasViolation(res, want), "expected violation %s", want)
		}
		assert.True(t, policyHasWarning(res, "policy.require_readonly_rootfs"))

		// Compliant safe workload passes cleanly.
		okW := policySafeBaselineWorkload()
		okW.Action = policyActionCompose
		okW.Mounts = []PolicyMount{{Type: "bind", Source: "/srv/apps/api", Target: "/app"}}
		policyFinalizeWorkload(&okW)
		okRes := policyEvaluateWorkloads(deployer, []PolicyWorkload{okW})
		assert.True(t, okRes.Allowed, "expected compliant workload to pass, got %+v", okRes.Violations)
	})

	t.Run("open profile warns instead of denying and defaults admin_exempt=true", func(t *testing.T) {
		require.NoError(t, SetFeatureSetting(policySettingProfile, policyProfileOpen))
		_ = DeleteFeatureSetting(policySettingAdminExempt)
		w := policySafeBaselineWorkload()
		w.Privileged = true
		res := policyEvaluateWorkloads(deployer, []PolicyWorkload{w})
		assert.True(t, res.Allowed)
		assert.Equal(t, policyEffectWarn, res.Decision)
		assert.True(t, policyHasWarning(res, "policy.no_privileged"))
		assert.True(t, policyIsAdminExemptForProfile(policyProfileOpen))
	})
}

func TestPolicyOverridePrecedence(t *testing.T) {
	policyTestEnv(t)
	require.NoError(t, SetFeatureSetting(policySettingProfile, policyProfileBalanced))

	// Layer team -> project -> env -> project_env overrides on policy.require_memory_limit.
	disabled := false
	enabled := true
	require.NoError(t, db.GormDB.Create(&PolicyOverride{ScopeType: "team", ScopeValue: "deployers", RuleID: "policy.require_memory_limit", Enabled: &enabled, Effect: policyEffectDeny}).Error)
	require.NoError(t, db.GormDB.Create(&PolicyOverride{ScopeType: "project", ScopeValue: "billing", RuleID: "policy.require_memory_limit", Enabled: &disabled}).Error)
	require.NoError(t, db.GormDB.Create(&PolicyOverride{ScopeType: "env", ScopeValue: "prod", RuleID: "policy.require_memory_limit", Enabled: &enabled, Effect: policyEffectDeny}).Error)
	require.NoError(t, db.GormDB.Create(&PolicyOverride{ScopeType: "project_env", ScopeValue: "billing:dev", RuleID: "policy.require_memory_limit", Enabled: &disabled}).Error)

	w := policySafeBaselineWorkload()
	w.MemoryBytes = 0
	w.MemoryMB = 0
	w.Labels = map[string]string{"lighthouse.owner": "deployers", "lighthouse.project": "billing", "lighthouse.env": "prod"}
	w.Environment = ""
	policyFinalizeWorkload(&w)

	teamDeployer := &UserClaims{ID: mcpTeamDeploy, Username: "teamdeployer"}
	// env=prod overrides project=billing -> deny
	resProd := policyEvaluateWorkloads(teamDeployer, []PolicyWorkload{w})
	assert.False(t, resProd.Allowed)
	assert.True(t, policyHasViolation(resProd, "policy.require_memory_limit"))

	// project_env billing:dev disables it
	w.Labels["lighthouse.env"] = "dev"
	w.Environment = ""
	policyFinalizeWorkload(&w)
	resDev := policyEvaluateWorkloads(teamDeployer, []PolicyWorkload{w})
	assert.True(t, resDev.Allowed)
	assert.False(t, policyHasWarning(resDev, "policy.require_memory_limit"))
}

func TestPolicyTeamQuotasAndConcurrency(t *testing.T) {
	policyTestEnv(t)

	// Team 1 ("deployers") has quota: max 2 containers, 512 MB, 2.0 CPU cores, 2 volumes.
	require.NoError(t, db.GormDB.Create(&PolicyTeamQuota{
		TeamID:        1,
		MaxContainers: 2,
		MaxMemoryMB:   512,
		MaxCPUCores:   2.0,
		MaxVolumes:    2,
	}).Error)

	var mu sync.Mutex
	liveContainers := []string{"web-existing"}
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		p := req.URL.Path
		mu.Lock()
		defer mu.Unlock()
		switch {
		case req.Method == http.MethodGet && strings.HasSuffix(p, "/containers/json"):
			var items []string
			for i, name := range liveContainers {
				items = append(items, fmt.Sprintf(`{"Id":"c%d","Names":["/%s"],"Image":"nginx:1.25","Labels":{"lighthouse.owner":"deployers"},"Mounts":[{"Type":"volume","Name":"v%d"}]}`, i, name, i))
			}
			return makeResponse(http.StatusOK, "["+strings.Join(items, ",")+"]"), nil
		case req.Method == http.MethodGet && strings.Contains(p, "/containers/") && strings.HasSuffix(p, "/json"):
			return makeResponse(http.StatusOK, `{"Id":"c0","Name":"/web-existing","HostConfig":{"Memory":268435456,"NanoCPUs":1000000000},"Mounts":[{"Type":"volume","Name":"v0"}]}`), nil
		case req.Method == http.MethodPost && strings.HasSuffix(p, "/containers/create"):
			liveContainers = append(liveContainers, "web-new")
			return makeResponse(http.StatusCreated, `{"Id":"new1234567890"}`), nil
		}
		return makeResponse(http.StatusOK, `{}`), nil
	})

	teamDeployer := &UserClaims{ID: mcpTeamDeploy, Username: "teamdeployer"}

	t.Run("exceeding container, memory, cpu or volume quota is denied with exact numbers", func(t *testing.T) {
		w := policySafeBaselineWorkload()
		w.Name = "web-heavy"
		w.MemoryMB = 512                                                                                                   // 256 used + 512 = 768 > 512
		w.CPUCores = 1.5                                                                                                   // 1.0 used + 1.5 = 2.5 > 2.0
		w.Mounts = []PolicyMount{{Type: "volume", Source: "a", Target: "/a"}, {Type: "volume", Source: "b", Target: "/b"}} // 1 used + 2 = 3 > 2
		q := policyCheckQuota(context.Background(), cli, teamDeployer, []PolicyWorkload{w}, "")
		require.NotNil(t, q)
		assert.False(t, q.Allowed)
		joined := strings.Join(q.Exceeded, " | ")
		assert.Contains(t, joined, "256/512 MB")
		assert.Contains(t, joined, "1.00/2.00 cores")
		assert.Contains(t, joined, "1/2 used")
	})

	t.Run("concurrent REST creates cannot race past max_containers", func(t *testing.T) {
		// Currently 1 container exists, max is 2: two concurrent creates -> 1 succeeds, 1 denied.
		var wg sync.WaitGroup
		statuses := make([]int, 2)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				body := fmt.Sprintf(`{"name":"web-race-%d","image":"nginx:1.25","memory_mb":128}`, idx)
				rec := policyCallREST(t, handlePOSTContainersCreate(cli), http.MethodPost, "/api/containers/create", body, mcpTeamDeploy, nil)
				statuses[idx] = rec.Code
			}(i)
		}
		wg.Wait()
		createdCount, deniedCount := 0, 0
		for _, code := range statuses {
			if code == http.StatusCreated {
				createdCount++
			} else if code == http.StatusForbidden {
				deniedCount++
			}
		}
		assert.Equal(t, 1, createdCount, "exactly one create should fit under quota, got statuses=%v", statuses)
		assert.Equal(t, 1, deniedCount, "second concurrent create must hit quota, got statuses=%v", statuses)
	})
}
