package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

func TestCov2McpParseContainerPortsRejectsMalformedBracketSpecs(t *testing.T) {
	for _, bad := range []string{"[::1]:80", "[::1]:1:2:3", "127.0.0.1::80", "[::1]:8080:0", "[::1]:99999:80", "80:80/ICMP", "65536:80", "9000-8000:80", "8000-70000:80"} {
		_, _, err := parseContainerPorts([]string{bad})
		assert.Error(t, err, "%q must be rejected", bad)
	}
	_, bindings, err := parseContainerPorts([]string{"8000-8010:80", "65535:81", "0:82"})
	require.NoError(t, err, "the full valid port range, a range and an ephemeral host port are accepted")
	assert.Len(t, bindings, 3)
	exposed, bindings, err := parseContainerPorts([]string{" 8080:80/UDP ", "  "})
	require.NoError(t, err)
	assert.Len(t, exposed, 1, "the protocol is case-insensitive and blank entries are skipped")
	assert.Len(t, bindings, 1)
}

// ─── POST /containers/create ─────────────────────────────────────────────────

func TestCov2McpRESTCreateContainer(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	h := handlePOSTContainersCreate(cli)
	post := func(user int, body string) (code int, text string) {
		var claims *UserClaims
		if user != 0 {
			claims = cov2McpUser(user)
		}
		rec := cov2McpRest(t, h, http.MethodPost, "/containers/create", body, claims)
		return rec.Code, rec.Body.String()
	}

	t.Run("who may create", func(t *testing.T) {
		code, _ := post(0, `{"image":"alpine"}`)
		assert.Equal(t, http.StatusUnauthorized, code)
		code, _ = post(mcpDeactivated, `{"image":"alpine"}`)
		assert.Equal(t, http.StatusForbidden, code)
		code, text := post(mcpObserver, `{"image":"alpine"}`)
		assert.Equal(t, http.StatusForbidden, code)
		assert.Contains(t, text, "Permission denied")
		CanStart = false
		code, text = post(mcpAdmin, `{"image":"alpine"}`)
		assert.Equal(t, http.StatusForbidden, code, "the server switch binds admins too")
		assert.Contains(t, text, "ALLOW_START")
		CanStart = true
		assert.Zero(t, d.createCalls)
	})

	t.Run("invalid requests never reach Docker", func(t *testing.T) {
		for name, tc := range map[string]struct {
			user int
			body string
			want int
			text string
		}{
			"unreadable payload":     {mcpAdmin, `{"image":`, http.StatusBadRequest, "Invalid container payload"},
			"no image":               {mcpAdmin, `{"image":"   "}`, http.StatusBadRequest, "image is required"},
			"invalid container name": {mcpAdmin, `{"image":"alpine","name":"bad name"}`, http.StatusBadRequest, "Invalid container name"},
			"platform name":          {mcpStarter, `{"image":"alpine","name":"lighthouse"}`, http.StatusForbidden, "excluded or platform name"},
			"platform network":       {mcpStarter, `{"image":"alpine","network":" Container:lighthouse "}`, http.StatusForbidden, "excluded or platform container network"},
			"host network (policy)":  {mcpStarter, `{"image":"alpine","name":"n1","network":"host"}`, http.StatusForbidden, "prohibited"},
		} {
			code, text := post(tc.user, tc.body)
			assert.Equal(t, tc.want, code, name)
			assert.Contains(t, text, tc.text, name)
		}
		assert.Zero(t, d.createCalls)
	})

	t.Run("an admin may reuse names reserved from others", func(t *testing.T) {
		excludedContainerNames = []string{"reserved"}
		code, text := post(mcpAdmin, `{"image":"alpine","name":"reserved"}`)
		assert.Equal(t, http.StatusCreated, code, text)
		excludedContainerNames = nil
		d.createCalls, d.createBodies, d.createNames = 0, nil, nil
	})

	t.Run("every setting reaches the daemon", func(t *testing.T) {
		startsBefore := d.called("POST /containers/abcdef1234567890abcdef/start")
		auditBefore := cov2McpAuditCount(t, "CREATE", "Success")
		code, text := post(mcpStarter, `{"name":"n1","image":"alpine:3","command":"sleep 10","ports":["8080:80"],"env":["A=1"],"volumes":["data:/data"],"restart_policy":"always","network":"appnet","memory_mb":64,"cpu_shares":512,"labels":{"k":"v"},"start":true}`)
		require.Equal(t, http.StatusCreated, code, text)
		var resp struct {
			ID      string
			Started bool
		}
		require.NoError(t, json.Unmarshal([]byte(text), &resp))
		assert.Equal(t, "abcdef1234567890abcdef", resp.ID)
		assert.True(t, resp.Started)

		require.Len(t, d.createBodies, 1)
		assert.Equal(t, "n1", d.createNames[0])
		var body struct {
			Image      string
			Cmd        []string
			Env        []string
			Labels     map[string]string
			HostConfig struct {
				Binds         []string
				Memory        int64
				CpuShares     int64
				NetworkMode   string
				RestartPolicy struct{ Name string }
				PortBindings  map[string][]struct{ HostPort string }
			}
		}
		require.NoError(t, json.Unmarshal([]byte(d.createBodies[0]), &body))
		assert.Equal(t, "alpine:3", body.Image)
		assert.Equal(t, []string{"sleep", "10"}, body.Cmd)
		assert.Equal(t, []string{"A=1"}, body.Env)
		assert.Equal(t, map[string]string{"k": "v"}, body.Labels)
		assert.Equal(t, []string{"data:/data"}, body.HostConfig.Binds)
		assert.EqualValues(t, 64*1024*1024, body.HostConfig.Memory)
		assert.EqualValues(t, 512, body.HostConfig.CpuShares)
		assert.Equal(t, "appnet", body.HostConfig.NetworkMode)
		assert.Equal(t, "always", body.HostConfig.RestartPolicy.Name)
		assert.Equal(t, "8080", body.HostConfig.PortBindings["80/tcp"][0].HostPort)
		assert.Equal(t, auditBefore+1, cov2McpAuditCount(t, "CREATE", "Success"))
		assert.Equal(t, startsBefore+1, d.called("POST /containers/abcdef1234567890abcdef/start"))
	})

	t.Run("defaults: unless-stopped, no start", func(t *testing.T) {
		d.createBodies = nil
		code, text := post(mcpAdmin, `{"image":"alpine","network":"default"}`)
		require.Equal(t, http.StatusCreated, code, text)
		assert.Contains(t, text, `"started":false`)
		assert.Contains(t, d.createBodies[0], `"unless-stopped"`)
		assert.NotContains(t, d.createBodies[0], `"NetworkMode":"default"`)
	})

	t.Run("a missing image is pulled with the stored registry credentials", func(t *testing.T) {
		require.NoError(t, db.GormDB.Create(&db.Registry{Name: "private", URL: "registry.example", Username: "bot", Password: "s3cret"}).Error)
		d.pullAndRetr, d.createCalls, d.pullAuth = true, 0, nil
		code, text := post(mcpAdmin, `{"image":"registry.example/app:1"}`)
		require.Equal(t, http.StatusCreated, code, text)
		assert.Equal(t, 2, d.createCalls, "creation is retried once the image is local")
		require.Len(t, d.pullAuth, 1)
		raw, err := base64.URLEncoding.DecodeString(d.pullAuth[0])
		require.NoError(t, err)
		assert.Contains(t, string(raw), `"username":"bot"`)
		d.pullAndRetr = false
	})

	t.Run("a failed pull is a failed create and is audited", func(t *testing.T) {
		d.pullAndRetr, d.createCalls = true, 0
		d.fail["POST /images/create"] = 500
		code, text := post(mcpAdmin, `{"image":"alpine","name":"nopull"}`)
		assert.Equal(t, http.StatusInternalServerError, code)
		assert.Contains(t, text, "Failed to create container")
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "CREATE_FAILED", "Failed"))
		delete(d.fail, "POST /images/create")
		d.pullAndRetr = false
	})

	t.Run("a daemon error other than a missing image is not retried", func(t *testing.T) {
		d.fail["POST /containers/create"] = 409
		d.createCalls = 0
		before := d.called("POST /images/create")
		code, _ := post(mcpAdmin, `{"image":"alpine","name":"dup"}`)
		assert.Equal(t, http.StatusInternalServerError, code)
		assert.Equal(t, before, d.called("POST /images/create"))
		delete(d.fail, "POST /containers/create")
	})

	t.Run("a container that cannot start is still reported as created", func(t *testing.T) {
		d.fail["/start"] = 500
		code, text := post(mcpAdmin, `{"image":"alpine","name":"nostart","start":true}`)
		assert.Equal(t, http.StatusCreated, code)
		assert.Contains(t, text, `"started":false`)
		assert.Contains(t, text, "Created, but failed to start")
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "START_FAILED", "Failed"))
		delete(d.fail, "/start")
	})
}

// ─── POST /containers/:id/update ─────────────────────────────────────────────

func TestCov2McpRESTUpdateContainer(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	h := handlePOSTContainersUpdate(cli)
	post := func(user int, id, body string) (int, string) {
		var claims *UserClaims
		if user != 0 {
			claims = cov2McpUser(user)
		}
		rec := cov2McpRest(t, h, http.MethodPost, "/containers/"+id+"/update", body, claims, "id", id)
		return rec.Code, rec.Body.String()
	}

	code, _ := post(0, "web", `{"memory_mb":64}`)
	assert.Equal(t, http.StatusUnauthorized, code)
	code, text := post(mcpObserver, "web", `{"memory_mb":64}`)
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, text, "Permission denied")
	code, text = post(mcpStarter, "web;id", `{"memory_mb":64}`)
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Contains(t, text, "Invalid container ID")
	code, text = post(mcpStarter, "web", `{"memory_mb":`)
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Contains(t, text, "Invalid update payload")
	for name, body := range map[string]string{
		"negative memory":     `{"memory_mb":-1}`,
		"negative swap":       `{"memory_swap_mb":-1}`,
		"negative nano cpus":  `{"nano_cpus":-1}`,
		"swap out of range":   `{"memory_swap_mb":1073741825}`,
		"memory out of range": `{"memory_mb":1073741825}`,
	} {
		code, text = post(mcpStarter, "web", body)
		assert.Equal(t, http.StatusBadRequest, code, name)
		assert.Contains(t, text, "within range", name)
	}
	assert.Empty(t, d.updateBodies, "no refused request reaches Docker")

	t.Run("visibility", func(t *testing.T) {
		code, text := post(mcpStarter, "ghost", `{"memory_mb":64}`)
		assert.Equal(t, http.StatusNotFound, code)
		assert.Contains(t, text, "Container not found")
		code, _ = post(mcpAdmin, "lighthouse", `{"memory_mb":64}`)
		assert.Equal(t, http.StatusOK, code, "the REST editor may retune the platform container for admins")
		d.updateBodies = nil

		before := cov2McpAuditCount(t, "RESOURCE_TUNING", "Denied")
		code, text = post(mcpStarter, "db", `{"memory_mb":64}`)
		assert.Equal(t, http.StatusForbidden, code)
		assert.Contains(t, text, "Security Restriction")
		assert.Equal(t, before+1, cov2McpAuditCount(t, "RESOURCE_TUNING", "Denied"))
		assert.Empty(t, d.updateBodies)
	})

	t.Run("every limit is converted and the change is audited", func(t *testing.T) {
		before := cov2McpAuditCount(t, "RESOURCE_TUNING", "Success")
		code, text := post(mcpStarter, "web", `{"memory_mb":64,"memory_swap_mb":128,"cpu_shares":512,"nano_cpus":1500000000,"restart_policy":"on-failure"}`)
		require.Equal(t, http.StatusOK, code, text)
		require.Len(t, d.updateBodies, 1)
		var body struct {
			Memory, MemorySwap, CpuShares, NanoCpus int64
			RestartPolicy                           struct{ Name string }
		}
		require.NoError(t, json.Unmarshal([]byte(d.updateBodies[0]), &body))
		assert.EqualValues(t, 64*1024*1024, body.Memory)
		assert.EqualValues(t, 128*1024*1024, body.MemorySwap)
		assert.EqualValues(t, 512, body.CpuShares)
		assert.EqualValues(t, 1500000000, body.NanoCpus)
		assert.Equal(t, "on-failure", body.RestartPolicy.Name)
		assert.Equal(t, before+1, cov2McpAuditCount(t, "RESOURCE_TUNING", "Success"))
	})

	t.Run("a daemon failure is a 500", func(t *testing.T) {
		d.fail["/update"] = 500
		code, text := post(mcpStarter, "web", `{"cpu_shares":2}`)
		assert.Equal(t, http.StatusInternalServerError, code)
		assert.Contains(t, text, "Failed to update container")
	})
}

// ─── GET /updates/check and POST /updates/apply ──────────────────────────────

func TestCov2McpUpdatesCheckReadsTheCacheAndHonoursVisibility(t *testing.T) {
	h := newUpdatesDockerHarness(t)
	get := func(user int, path string) (int, string) {
		rec := updatesRequest(t, h.cli, user, http.MethodGet, path, "")
		return rec.Code, rec.Body.String()
	}

	code, _ := get(0, "/api/updates/check")
	assert.Equal(t, http.StatusUnauthorized, code)
	code, text := get(mcpDeactivated, "/api/updates/check")
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, text, "Account is not active")

	t.Run("nothing cached: every visible container is listed without an update", func(t *testing.T) {
		code, text := get(mcpAdmin, "/api/updates/check")
		require.Equal(t, http.StatusOK, code, text)
		var items []UpdateCheckItem
		require.NoError(t, json.Unmarshal([]byte(text), &items))
		names := map[string]UpdateCheckItem{}
		for _, it := range items {
			names[it.ContainerName] = it
		}
		assert.Len(t, names, 2, "web and db; the platform container is never offered")
		assert.NotContains(t, names, "lighthouse")
		assert.False(t, names["web"].UpdateAvailable)
		assert.Len(t, names["web"].ContainerID, 12, "the container id is shortened")
		assert.Equal(t, "nginx:1.25", names["web"].Image)
	})

	t.Run("a cached candidate for the same image is merged in", func(t *testing.T) {
		gate := true
		for _, c := range []UpdateCandidate{
			{Subject: "web", NodeID: NodeID, ContainerID: "x", Image: "nginx:1.25", CurrentDigest: "sha256:old", NewDigest: "sha256:new", SemverJump: "minor", ReleaseNotesURL: "https://example.com/notes", PolicyMode: "notify", StackName: "frontend", GateAllowed: &gate, Status: updatesCandAvailable, LastCheckedAt: time.Now()},
			{Subject: "db", NodeID: NodeID, ContainerID: "y", Image: "postgres:15", CurrentDigest: "sha256:old", NewDigest: "sha256:new", Status: updatesCandAvailable, LastCheckedAt: time.Now()},
		} {
			c := c
			require.NoError(t, db.GormDB.Create(&c).Error)
		}
		code, text := get(mcpAdmin, "/api/updates/check")
		require.Equal(t, http.StatusOK, code)
		var items []UpdateCheckItem
		require.NoError(t, json.Unmarshal([]byte(text), &items))
		byName := map[string]UpdateCheckItem{}
		for _, it := range items {
			byName[it.ContainerName] = it
		}
		web := byName["web"]
		assert.True(t, web.UpdateAvailable)
		assert.Equal(t, "sha256:new", web.NewDigest)
		assert.Equal(t, "minor", web.SemverJump)
		assert.Equal(t, "frontend", web.StackName)
		assert.Equal(t, "notify", web.PolicyMode)
		require.NotNil(t, web.GateAllowed)
		assert.False(t, byName["db"].UpdateAvailable, "a candidate recorded for another image is stale and ignored")
		assert.Empty(t, byName["db"].NewDigest)
	})

	t.Run("non-admins see only their containers", func(t *testing.T) {
		code, text := get(mcpStarter, "/api/updates/check")
		require.Equal(t, http.StatusOK, code)
		assert.Contains(t, text, `"web"`)
		assert.NotContains(t, text, `"db"`)
		excludedContainerNames = []string{"web"}
		code, text = get(mcpStarter, "/api/updates/check")
		require.Equal(t, http.StatusOK, code)
		assert.JSONEq(t, `[]`, text, "an operator-excluded container is hidden from non-admins")
		excludedContainerNames = nil
	})

	t.Run("docker failures are 500s", func(t *testing.T) {
		h.fd.listFails = true
		code, text := get(mcpAdmin, "/api/updates/check")
		assert.Equal(t, http.StatusInternalServerError, code)
		assert.Contains(t, text, "Failed to list containers")

		covUpdatesInstallEngine(t, h)
		code, text = get(mcpAdmin, "/api/updates/check?remote=true")
		assert.Equal(t, http.StatusInternalServerError, code)
		assert.Contains(t, text, "Failed to list containers")
		h.fd.listFails = false
	})
}

func TestCov2McpIsValidSHA256Digest(t *testing.T) {
	valid := "sha256:" + strings.Repeat("aB09", 16)
	assert.True(t, isValidSHA256Digest(valid))
	for name, d := range map[string]string{
		"wrong prefix": "sha512:" + strings.Repeat("a", 64),
		"too short":    "sha256:" + strings.Repeat("a", 63),
		"too long":     "sha256:" + strings.Repeat("a", 65),
		"non-hex":      "sha256:" + strings.Repeat("a", 63) + "g",
		"empty":        "",
	} {
		assert.False(t, isValidSHA256Digest(d), name)
	}
}

func TestCov2McpUpdatesApplyValidationAndOutcomes(t *testing.T) {
	h := newUpdatesDockerHarness(t)
	post := func(user int, body string) (int, string) {
		rec := updatesRequest(t, h.cli, user, http.MethodPost, "/api/updates/apply", body)
		return rec.Code, rec.Body.String()
	}
	goodDigest := "sha256:" + strings.Repeat("a", 64)

	t.Run("who may apply", func(t *testing.T) {
		code, _ := post(0, `{"subject":"web"}`)
		assert.Equal(t, http.StatusUnauthorized, code)
		code, text := post(mcpDeactivated, `{"subject":"web"}`)
		assert.Equal(t, http.StatusForbidden, code)
		assert.Contains(t, text, "Account is not active")
		code, text = post(mcpObserver, `{"subject":"web"}`)
		assert.Equal(t, http.StatusForbidden, code)
		assert.Contains(t, text, "not permitted for this account")
		CanStart = false
		code, text = post(mcpStarter, `{"subject":"web"}`)
		assert.Equal(t, http.StatusForbidden, code)
		assert.Contains(t, text, "ALLOW_START=false")
		CanStart = true
		assert.Zero(t, h.pullCount)
	})

	t.Run("invalid requests", func(t *testing.T) {
		for name, tc := range map[string]struct{ body, want string }{
			"malformed json":      {`{"subject":`, "Invalid request payload"},
			"no target":           {`{}`, "subject or container_id is required"},
			"blank target":        {`{"subject":"  ","container_id":" "}`, "subject or container_id is required"},
			"invalid target":      {`{"subject":"web;rm"}`, "Invalid container reference"},
			"digest format":       {`{"subject":"web","digest":"latest"}`, "Invalid sha256 digest format"},
			"digest with non-hex": {`{"subject":"web","digest":"sha256:` + strings.Repeat("a", 63) + `z"}`, "Invalid sha256 digest format"},
		} {
			code, text := post(mcpAdmin, tc.body)
			assert.Equal(t, http.StatusBadRequest, code, name)
			assert.Contains(t, text, tc.want, name)
		}
		assert.Zero(t, h.pullCount)
	})

	t.Run("ignoring the vulnerability gate is for admins only", func(t *testing.T) {
		code, text := post(mcpStarter, `{"subject":"web","ignore_gate":true}`)
		assert.Equal(t, http.StatusForbidden, code)
		assert.Contains(t, text, "Admin privileges required")
		code, text = post(mcpAdmin, `{"container_id":"web","ignore_gate":true,"digest":"`+goodDigest+`","dry_run":true}`)
		assert.Equal(t, http.StatusOK, code, text)
		assert.Contains(t, text, "dry_run")
	})

	t.Run("an unknown or hidden container is refused with the editor's status", func(t *testing.T) {
		code, text := post(mcpAdmin, `{"subject":"ghost"}`)
		assert.Equal(t, http.StatusNotFound, code)
		assert.Contains(t, text, "not found")
		code, _ = post(mcpStarter, `{"subject":"db"}`)
		assert.Equal(t, http.StatusForbidden, code)
	})

	t.Run("a blocking guard answers 409 with the findings", func(t *testing.T) {
		opsMu.RLock()
		saved := append([]OpGuard(nil), opGuards...)
		opsMu.RUnlock()
		t.Cleanup(func() {
			opsMu.Lock()
			opGuards = saved
			opsMu.Unlock()
		})
		RegisterOpGuard(func(OpContext, Operation) []Finding {
			return []Finding{{Severity: SeverityBlock, Code: "freeze", Message: "change freeze in effect"}}
		})
		code, text := post(mcpAdmin, `{"subject":"web"}`)
		assert.Equal(t, http.StatusConflict, code)
		var resp struct {
			Status   string
			Error    string
			Findings []Finding
		}
		require.NoError(t, json.Unmarshal([]byte(text), &resp))
		assert.Equal(t, "blocked", resp.Status)
		assert.Equal(t, "change freeze in effect", resp.Error)
		require.Len(t, resp.Findings, 1)
		assert.Equal(t, "freeze", resp.Findings[0].Code)
		assert.Zero(t, h.pullCount, "a blocked update pulls nothing")
		assert.Empty(t, h.fd.creates)
	})

	t.Run("a failed recreate is reported as a failure and is recorded", func(t *testing.T) {
		h.pullTarget["nginx:1.25"] = updatesMockImage{ID: "sha256:newweb9999", RepoDigests: []string{"docker.io/library/nginx@sha256:newdig9999"}}
		for key := range h.fd.failOn {
			delete(h.fd.failOn, key)
		}
		h.fd.failOn["create web-lh-new-<ts>"] = 500
		code, text := post(mcpAdmin, `{"subject":"web"}`)
		assert.Equal(t, http.StatusInternalServerError, code, text)
		var resp struct {
			Status string
			Error  string
			Run    OperationRun
		}
		require.NoError(t, json.Unmarshal([]byte(text), &resp))
		assert.Equal(t, "failed", resp.Status)
		assert.Contains(t, resp.Error, "could not create the new container")
		assert.Equal(t, RunFailed, resp.Run.Status)
		assert.Equal(t, int64(1), cov2McpAuditCount(t, "OP:container.update_image", "Failed"))
		var n int64
		db.GormDB.Model(&UpdateRun{}).Where("subject = ? AND status = ?", "web", "success").Count(&n)
		assert.Zero(t, n, "no successful run is recorded for a failed update")
		assert.Equal(t, 1, h.pullCount)
	})

	t.Run("without a database-backed account the request is still refused", func(t *testing.T) {
		code, _ := updatesRequest(t, h.cli, mcpUnknown, http.MethodPost, "/api/updates/apply", `{"subject":"web"}`).Code, ""
		assert.Equal(t, http.StatusForbidden, code)
	})
}
