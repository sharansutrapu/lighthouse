package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func binEnv(t *testing.T) *safetyDocker {
	t.Helper()
	safetyEnv(t)
	sealForTest(t)
	return newSafetyDocker(t)
}

const binSecret = "hunter2-secret"

// inspectFixture is what Docker answers for a container, with a secret in its
// environment and two networks.
func inspectFixture(name string, host map[string]interface{}) map[string]interface{} {
	id := fmt.Sprintf("%x", sha256.Sum256([]byte(name)))
	hostConfig := map[string]interface{}{
		"Binds": []string{"data:/data"}, "NetworkMode": "shop_default",
		"PortBindings":  map[string]interface{}{"80/tcp": []map[string]string{{"HostIp": "", "HostPort": "8080"}}},
		"RestartPolicy": map[string]interface{}{"Name": "unless-stopped"},
	}
	for k, v := range host {
		hostConfig[k] = v
	}
	return map[string]interface{}{
		"Id": id, "Name": "/" + name, "Image": "sha256:imgid",
		"State": map[string]interface{}{"Running": true, "Status": "running"},
		"Config": map[string]interface{}{
			"Hostname": id[:12], "Image": "nginx:1.25", "Env": []string{"API_KEY=" + binSecret, "MODE=prod"},
			"Cmd": []string{"nginx", "-g", "daemon off;"}, "Labels": map[string]string{"com.docker.compose.project": "shop"},
			"ExposedPorts": map[string]interface{}{"80/tcp": map[string]interface{}{}},
		},
		"HostConfig": hostConfig,
		"NetworkSettings": map[string]interface{}{"Networks": map[string]interface{}{
			"shop_default": map[string]interface{}{"Aliases": []string{name, id[:12]}},
			"extra":        map[string]interface{}{"Aliases": []string{id[:12]}},
		}},
	}
}

// addContainer puts a container into the daemon, listed and inspectable by name and ID.
func (d *safetyDocker) addContainer(name string, host map[string]interface{}) map[string]interface{} {
	in := inspectFixture(name, host)
	id := in["Id"].(string)
	d.Containers = append(d.Containers, fakeContainer(id, name, "nginx:1.25", "running", nil))
	d.Inspects[name], d.Inspects[id] = in, in
	return in
}

func inspectOf(t *testing.T, in map[string]interface{}) container.InspectResponse {
	t.Helper()
	var insp container.InspectResponse
	require.NoError(t, json.Unmarshal([]byte(safetyMustJSON(t, in)), &insp))
	return insp
}

func binEntries(t *testing.T) []RecycleBinEntry {
	t.Helper()
	var entries []RecycleBinEntry
	require.NoError(t, db.GormDB.Order("id asc").Find(&entries).Error)
	return entries
}

func lastBinEntry(t *testing.T) RecycleBinEntry {
	t.Helper()
	entries := binEntries(t)
	require.NotEmpty(t, entries)
	return entries[len(entries)-1]
}

// seedBin stores an entry the way a delete would.
func seedBin(t *testing.T, kind, name, image string, payload interface{}, actorID int, needsAdmin bool) RecycleBinEntry {
	t.Helper()
	(&pendingBin{kind: kind, name: name, image: image, summary: "seeded", payload: payload, needsAdmin: needsAdmin}).Save(actorID, "seeder")
	return lastBinEntry(t)
}

func seedContainer(t *testing.T, d *safetyDocker, name string, host map[string]interface{}, actorID int) RecycleBinEntry {
	t.Helper()
	pending := newBinContainer(inspectOf(t, inspectFixture(name, host)))
	require.NotNil(t, pending)
	pending.Save(actorID, "seeder")
	return lastBinEntry(t)
}

func payloadOf(t *testing.T, e RecycleBinEntry, out interface{}) {
	t.Helper()
	plain, err := openSecret(e.PayloadJSON)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(plain), out))
}

func TestRecycleBin_CapturesEveryDeletePath(t *testing.T) {
	d := binEnv(t)
	for _, name := range []string{"web", "api", "db"} {
		d.addContainer(name, nil)
	}
	d.Networks = []map[string]interface{}{{"Name": "backend", "Id": "net-1", "Driver": "bridge"}}
	d.NetInfo["net-1"] = map[string]interface{}{
		"Name": "backend", "Id": "net-1", "Created": "2026-01-01T00:00:00Z", "Scope": "local", "Driver": "bridge", "EnableIPv4": true, "EnableIPv6": false,
		"IPAM":     map[string]interface{}{"Driver": "default", "Config": []map[string]string{{"Subnet": "172.30.0.0/16", "Gateway": "172.30.0.1"}}},
		"Internal": false, "Attachable": true, "Ingress": false, "ConfigOnly": false,
		"Options": map[string]string{"com.docker.network.bridge.name": "br-backend"}, "Labels": map[string]string{"com.docker.compose.project": "shop"},
	}
	d.Volumes = []map[string]interface{}{
		{"Name": "data-vol", "Driver": "local", "Options": map[string]string{"type": "tmpfs"}, "Labels": map[string]string{"team": "ops"}},
		{"Name": "busy-vol", "Driver": "local"},
		{"Name": "other-vol", "Driver": "local"},
	}
	d.VolumeBusy["busy-vol"] = true
	admin := jwtClaimsFor(t, mcpAdmin)

	t.Run("a deleted stack keeps its compose file and .env, sealed", func(t *testing.T) {
		stack := createStackAs(t, mcpAdmin, "shop", "services:\n  web:\n    image: nginx\n", "TOKEN="+binSecret+"\n")
		code, body := safetyREST(t, handleDELETEStack(nil), http.MethodDelete, "/stacks/x", "", admin, map[string]string{"id": fmt.Sprint(stack.ID)})
		require.Equal(t, http.StatusOK, code, string(body))

		e := lastBinEntry(t)
		assert.Equal(t, BinKindStack, e.Kind)
		assert.Equal(t, "shop", e.Name)
		assert.Equal(t, "admin", e.ActorName)
		assert.Equal(t, mcpAdmin, e.ActorID)
		assert.Equal(t, NodeID, e.NodeID)
		assert.WithinDuration(t, time.Now().Add(binRetention), e.ExpiresAt, 5*time.Second, "kept for 30 days")
		assert.Nil(t, e.RestoredAt)
		assert.True(t, strings.HasPrefix(e.PayloadJSON, "sealed:"), "stored through sealSecret")
		assert.NotContains(t, e.PayloadJSON, binSecret, "and not readable as it is stored")
		assert.NotContains(t, e.Summary, binSecret)
		var p binStackPayload
		payloadOf(t, e, &p)
		assert.Contains(t, p.Env, binSecret)
		assert.Contains(t, p.Compose, "nginx")
	})

	t.Run("the container.remove operation", func(t *testing.T) {
		before := len(binEntries(t))
		report, err := RunOperation(context.Background(), d.Client, userActor(mcpAdmin), "container.remove", map[string]string{"container": "web", "force": "true"}, RunOptions{})
		require.NoError(t, err)
		require.Equal(t, RunSucceeded, report.Run.Status, report.Run.Message)

		entries := binEntries(t)
		require.Len(t, entries, before+1)
		e := entries[len(entries)-1]
		assert.Equal(t, BinKindContainer, e.Kind)
		assert.Equal(t, "web", e.Name)
		assert.Equal(t, "nginx:1.25", e.Image)
		assert.Equal(t, "nginx:1.25 · was running", e.Summary)
		assert.False(t, e.NeedsAdmin)
		var p binContainerPayload
		payloadOf(t, e, &p)
		assert.Contains(t, p.Config.Env, "API_KEY="+binSecret, "the full configuration is kept, sealed")
		assert.Equal(t, []string{"web"}, p.Networks["shop_default"], "the container's own ID is not kept as an alias")
		assert.Empty(t, p.Networks["extra"])
		assert.Equal(t, "", p.Config.Hostname, "the default hostname was the old ID")
		assert.Equal(t, "shop_default", string(p.HostConfig.NetworkMode))
		assert.Equal(t, []string{"data:/data"}, p.HostConfig.Binds)
		assert.True(t, p.WasRunning)
	})

	t.Run("a refused or failed remove leaves nothing behind", func(t *testing.T) {
		before := len(binEntries(t))
		report, err := RunOperation(context.Background(), d.Client, userActor(mcpObserver), "container.remove", map[string]string{"container": "api", "force": "true"}, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunDenied, report.Run.Status)
		d.Failing["DELETE /containers/"] = http.StatusInternalServerError
		report, err = RunOperation(context.Background(), d.Client, userActor(mcpAdmin), "container.remove", map[string]string{"container": "api", "force": "true"}, RunOptions{})
		require.Error(t, err)
		assert.Equal(t, RunFailed, report.Run.Status)
		delete(d.Failing, "DELETE /containers/")
		assert.Len(t, binEntries(t), before)
	})

	t.Run("the REST container action", func(t *testing.T) {
		before := len(binEntries(t))
		c, rec := newActionRequest("api", "remove")
		mockUserContext(c, mcpAdmin, true)
		require.NoError(t, handlePOSTContainersIdAction(d.Client)(c))
		require.Equal(t, http.StatusOK, rec.Code)
		entries := binEntries(t)
		require.Len(t, entries, before+1)
		assert.Equal(t, "api", entries[len(entries)-1].Name)
		assert.Equal(t, mcpAdmin, entries[len(entries)-1].ActorID)
	})

	t.Run("the MCP delete_container tool", func(t *testing.T) {
		before := len(binEntries(t))
		res, err := mcpDeleteContainerHandler(d.Client)(mcpCtx(mcpAdmin), mockMCPRequestWithMap("delete_container", map[string]interface{}{"container_id": "db"}))
		require.NoError(t, err)
		require.False(t, res.IsError, resultText(res))
		entries := binEntries(t)
		require.Len(t, entries, before+1)
		assert.Equal(t, "db", entries[len(entries)-1].Name)
	})

	t.Run("a deleted network keeps its settings", func(t *testing.T) {
		before := len(binEntries(t))
		e, g, _, rec := setupEchoWithClaimsHelper(admin)
		RegisterNetworkRoutes(g, d.Client)
		req := httptest.NewRequest(http.MethodDelete, "/api/networks/net-1", nil)
		e.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

		entries := binEntries(t)
		require.Len(t, entries, before+1)
		entry := entries[len(entries)-1]
		assert.Equal(t, BinKindNetwork, entry.Kind)
		assert.Equal(t, "backend", entry.Name)
		assert.Equal(t, "bridge network · 172.30.0.0/16", entry.Summary)
		var p binNetworkPayload
		payloadOf(t, entry, &p)
		assert.Equal(t, "bridge", p.Driver)
		assert.True(t, p.EnableIPv4)
		assert.True(t, p.Attachable)
		assert.Equal(t, "br-backend", p.Options["com.docker.network.bridge.name"])
		assert.Equal(t, "shop", p.Labels["com.docker.compose.project"])
		require.Len(t, p.IPAM.Config, 1)
		assert.Equal(t, "172.30.0.0/16", p.IPAM.Config[0].Subnet.String())
	})

	t.Run("a deleted volume keeps its definition, not its data", func(t *testing.T) {
		before := len(binEntries(t))
		code, body := safetyREST(t, handleDELETEVolumesName(d.Client), http.MethodDelete, "/volumes/data-vol", "", admin, map[string]string{"name": "data-vol"})
		require.Equal(t, http.StatusOK, code, string(body))
		entries := binEntries(t)
		require.Len(t, entries, before+1)
		entry := entries[len(entries)-1]
		assert.Equal(t, BinKindVolume, entry.Kind)
		assert.Equal(t, "data-vol", entry.Name)
		var p binVolumePayload
		payloadOf(t, entry, &p)
		assert.Equal(t, map[string]string{"type": "tmpfs"}, p.DriverOpts)
		assert.Equal(t, map[string]string{"team": "ops"}, p.Labels)
		assert.Zero(t, entry.SizeBytes)
	})

	t.Run("a delete that fails keeps nothing", func(t *testing.T) {
		before := len(binEntries(t))
		code, _ := safetyREST(t, handleDELETEVolumesName(d.Client), http.MethodDelete, "/volumes/busy-vol", "", admin, map[string]string{"name": "busy-vol"})
		assert.Equal(t, http.StatusInternalServerError, code)
		assert.Len(t, binEntries(t), before)
	})

	t.Run("capture is best effort: it never fails the delete", func(t *testing.T) {
		before := len(binEntries(t))
		prev := sealSecret
		sealSecret = func(string) (string, error) { return "", assert.AnError }
		code, _ := safetyREST(t, handleDELETEVolumesName(d.Client), http.MethodDelete, "/volumes/other-vol", "", admin, map[string]string{"name": "other-vol"})
		sealSecret = prev
		assert.Equal(t, http.StatusOK, code, "the volume is gone even though it could not be sealed")
		assert.NotContains(t, d.VolumeNames(), "other-vol")
		assert.Len(t, binEntries(t), before)

		d.Volumes = append(d.Volumes, map[string]interface{}{"Name": "unreadable", "Driver": "local"})
		d.Failing["GET /volumes/unreadable"] = http.StatusInternalServerError
		code, _ = safetyREST(t, handleDELETEVolumesName(d.Client), http.MethodDelete, "/volumes/unreadable", "", admin, map[string]string{"name": "unreadable"})
		assert.Equal(t, http.StatusOK, code, "an inspect that fails does not stop the delete")
		assert.Len(t, binEntries(t), before)
	})

	t.Run("the LightHouse container and Docker's own networks are never kept", func(t *testing.T) {
		self := inspectFixture("lighthouse", nil)
		self["Config"].(map[string]interface{})["Image"] = "lighthouse:latest"
		assert.Nil(t, newBinContainer(inspectOf(t, self)))
		assert.Nil(t, newBinContainer(container.InspectResponse{}), "an inspect without a name or config has nothing to keep")
		for _, builtin := range []string{"bridge", "host", "none"} {
			d.NetInfo[builtin] = map[string]interface{}{"Name": builtin, "Id": "x-" + builtin, "Created": "2026-01-01T00:00:00Z", "Scope": "local", "Driver": "bridge"}
			assert.Nil(t, prepareBinNetwork(context.Background(), d.Client, builtin), builtin)
		}
		d.NetInfo["swarmnet"] = map[string]interface{}{"Name": "swarmnet", "Id": "s1", "Created": "2026-01-01T00:00:00Z", "Scope": "swarm", "Driver": "overlay"}
		assert.Nil(t, prepareBinNetwork(context.Background(), d.Client, "swarmnet"))
		assert.Nil(t, prepareBinNetwork(context.Background(), nil, "x"))
		assert.Nil(t, prepareBinVolume(context.Background(), nil, "x"))
		assert.Nil(t, prepareBinContainer(context.Background(), nil, "x", true))
		assert.Nil(t, prepareBinContainer(context.Background(), d.Client, "web", false), "only removals are captured")
		var none *pendingBin
		none.Save(1, "x") // a skipped capture can be saved without ceremony
	})
}

func addFreeUser(t *testing.T) {
	t.Helper()
	require.NoError(t, db.GormDB.Create(&db.User{ID: 50, Username: "free", Email: "free@t", IsActive: true, CanCreateDeployments: true, CanStart: true, IsRestrictedAccess: false, AllowedContainers: ".*"}).Error)
	patternGeneration.Add(1)
}

type binList struct {
	Entries       []binEntryView `json:"entries"`
	RetentionDays int            `json:"retention_days"`
	CanPurge      bool           `json:"can_purge"`
}

func listBin(t *testing.T, uid int, query string) (int, binList, []byte) {
	t.Helper()
	var claims *UserClaims
	if uid != 0 {
		claims = &UserClaims{ID: uid}
	}
	code, body := safetyREST(t, handleGETRecycleBin(), http.MethodGet, "/recycle-bin?"+query, "", claims, nil)
	var l binList
	if code == http.StatusOK {
		require.NoError(t, json.Unmarshal(body, &l), string(body))
	}
	return code, l, body
}

func binLabels(l binList) []string {
	var out []string
	for _, e := range l.Entries {
		out = append(out, e.Kind+":"+e.Name)
	}
	return out
}

func TestRecycleBin_ListShowsOnlyWhatTheCallerMaySee(t *testing.T) {
	binEnv(t)
	addFreeUser(t)
	prevExcluded := excludedContainerNames
	excludedContainerNames = []string{"hidden"}
	t.Cleanup(func() { excludedContainerNames = prevExcluded })

	secretPayload := binStackPayload{Compose: "services: {}", Env: "TOKEN=" + binSecret}
	for _, kind := range []string{BinKindStack, BinKindNetwork, BinKindVolume} {
		seedBin(t, kind, "web", "", secretPayload, mcpAdmin, false)
		seedBin(t, kind, map[string]string{BinKindStack: "shop", BinKindNetwork: "backend", BinKindVolume: "data"}[kind], "", secretPayload, mcpAdmin, false)
	}
	seedBin(t, BinKindContainer, "web", "nginx", secretPayload, mcpAdmin, false)
	seedBin(t, BinKindContainer, "db", "postgres", secretPayload, mcpAdmin, false)
	seedBin(t, BinKindContainer, "hidden", "alpine", secretPayload, mcpAdmin, false)
	expired := seedBin(t, BinKindContainer, "web", "nginx", secretPayload, mcpAdmin, false)
	require.NoError(t, db.GormDB.Model(&RecycleBinEntry{}).Where("id = ?", expired.ID).Update("expires_at", time.Now().Add(-time.Hour)).Error)
	restored := seedBin(t, BinKindContainer, "web", "nginx", secretPayload, mcpAdmin, false)
	require.NoError(t, db.GormDB.Model(&RecycleBinEntry{}).Where("id = ?", restored.ID).Update("restored_at", time.Now()).Error)

	t.Run("an administrator sees all of it, newest first, but not what has expired", func(t *testing.T) {
		code, l, body := listBin(t, mcpAdmin, "")
		require.Equal(t, http.StatusOK, code, string(body))
		assert.ElementsMatch(t, []string{"stack:web", "stack:shop", "network:web", "network:backend", "volume:web", "volume:data", "container:web", "container:db", "container:hidden"}, binLabels(l))
		assert.Equal(t, 30, l.RetentionDays)
		assert.True(t, l.CanPurge)
		for i := 1; i < len(l.Entries); i++ {
			assert.False(t, l.Entries[i-1].CreatedAt.Before(l.Entries[i].CreatedAt), "newest first")
		}
		assert.NotContains(t, string(body), binSecret, "a stored definition never leaves the server")
		assert.NotContains(t, strings.ToLower(string(body)), "payload")
		for _, e := range l.Entries {
			assert.NotEmpty(t, e.Note, "every entry says what a restore brings back")
			assert.True(t, e.Restorable)
			assert.True(t, e.CanRestore)
		}

		_, withRestored, _ := listBin(t, mcpAdmin, "restored=1")
		assert.Len(t, withRestored.Entries, len(l.Entries)+1)
		assert.NotNil(t, withRestored.Entries[0].RestoredAt, "a restored entry is shown as such")
		assert.False(t, withRestored.Entries[0].Restorable)
	})

	t.Run("a restricted account sees only entries whose names match its patterns", func(t *testing.T) {
		for name, want := range map[string]struct {
			uid       int
			labels    []string
			mustNotSee []string
		}{
			"deployer sees the container and the stack":         {mcpDeployer, []string{"container:web", "stack:web"}, []string{`"name":"backend"`, `"name":"shop"`, `"name":"data"`, `"name":"db"`, `"name":"hidden"`, "postgres", "alpine"}},
			"deleter sees the container, network and volume":    {mcpDeleter, []string{"container:web", "network:web", "volume:web"}, []string{`"name":"backend"`, `"name":"shop"`, `"name":"data"`, `"name":"db"`, `"name":"hidden"`, "postgres", "alpine"}},
			"observer sees only the container":                  {mcpObserver, []string{"container:web"}, []string{`"name":"backend"`, `"name":"shop"`, `"name":"data"`, `"name":"db"`, `"name":"hidden"`, "postgres", "alpine"}},
			"an unrestricted account sees what is not excluded": {50, []string{"container:web", "container:db", "stack:web", "stack:shop"}, []string{`"name":"backend"`, `"name":"data"`, `"name":"hidden"`, "alpine"}},
		} {
			code, l, body := listBin(t, want.uid, "")
			require.Equal(t, http.StatusOK, code, name)
			assert.ElementsMatch(t, want.labels, binLabels(l), name)
			assert.False(t, l.CanPurge, name)
			for _, hidden := range want.mustNotSee {
				assert.NotContains(t, string(body), hidden, "%s must not learn about %s", name, hidden)
			}
		}
	})

	t.Run("filters and limits", func(t *testing.T) {
		_, l, _ := listBin(t, mcpAdmin, "kind=volume")
		assert.ElementsMatch(t, []string{"volume:web", "volume:data"}, binLabels(l))
		_, l, _ = listBin(t, mcpAdmin, "limit=2")
		assert.Len(t, l.Entries, 2)
		for _, q := range []string{"limit=0", "limit=abc", "limit=-5", "limit=100000"} {
			code, l, _ := listBin(t, mcpAdmin, q)
			assert.Equal(t, http.StatusOK, code, q)
			assert.LessOrEqual(t, len(l.Entries), maxBinList, q)
		}
		code, _, _ := listBin(t, mcpAdmin, "kind=everything")
		assert.Equal(t, http.StatusBadRequest, code)
		code, _, _ = listBin(t, mcpAdmin, "kind="+url.QueryEscape("volume' OR '1'='1"))
		assert.Equal(t, http.StatusBadRequest, code)
	})

	t.Run("authentication", func(t *testing.T) {
		code, _, _ := listBin(t, 0, "")
		assert.Equal(t, http.StatusUnauthorized, code)
		code, _, _ = listBin(t, mcpDeactivated, "")
		assert.Equal(t, http.StatusForbidden, code, "a deactivated account sees nothing")
	})
}

// restoreAs calls the restore handler as uid (0 means no credentials at all).
// A nil d means no Docker client.
func restoreAs(t *testing.T, d *safetyDocker, uid int, id interface{}, body string) (int, map[string]interface{}) {
	t.Helper()
	h := handlePOSTRecycleBinRestore(nil)
	if d != nil {
		h = handlePOSTRecycleBinRestore(d.Client)
	}
	var claims *UserClaims
	if uid != 0 {
		claims = &UserClaims{ID: uid}
	}
	code, raw := safetyREST(t, h, http.MethodPost, "/recycle-bin/x/restore", body, claims, map[string]string{"id": fmt.Sprint(id)})
	out := map[string]interface{}{}
	_ = json.Unmarshal(raw, &out)
	return code, out
}

func TestRecycleBin_RestoreContainer(t *testing.T) {
	d := binEnv(t)
	d.Networks = []map[string]interface{}{{"Name": "shop_default", "Id": "n1"}}
	entry := seedContainer(t, d, "web", nil, mcpAdmin)

	t.Run("it is recreated from the saved settings and not started", func(t *testing.T) {
		code, out := restoreAs(t, d, mcpAdmin, entry.ID, "")
		require.Equal(t, http.StatusOK, code, "%v", out)
		assert.Equal(t, "container", out["kind"])
		assert.Equal(t, "web", out["name"])
		assert.Equal(t, false, out["data_restored"])
		assert.Contains(t, out["message"], "Files that lived only inside it")
		assert.Empty(t, d.Called("POST /containers/created-1/start"), "restoring does not start anything by default")

		creates := d.Called("POST /containers/create")
		require.Len(t, creates, 1)
		assert.Contains(t, creates[0], "name=web")
		var sent map[string]interface{}
		require.NoError(t, json.Unmarshal(d.Body("POST /containers/create"), &sent))
		assert.Equal(t, "nginx:1.25", sent["Image"])
		assert.Contains(t, sent["Env"], "API_KEY="+binSecret, "the environment comes back as it was")
		assert.Empty(t, sent["Hostname"])
		host := sent["HostConfig"].(map[string]interface{})
		assert.Equal(t, "shop_default", host["NetworkMode"])
		assert.Equal(t, []interface{}{"data:/data"}, host["Binds"])
		endpoints := sent["NetworkingConfig"].(map[string]interface{})["EndpointsConfig"].(map[string]interface{})
		assert.Equal(t, []interface{}{"web"}, endpoints["shop_default"].(map[string]interface{})["Aliases"])

		assert.Contains(t, d.ContainerNames(), "web")
		var stored RecycleBinEntry
		require.NoError(t, db.GormDB.First(&stored, entry.ID).Error)
		require.NotNil(t, stored.RestoredAt, "the entry is marked as restored")
		warnings, _ := out["warnings"].([]interface{})
		require.Len(t, warnings, 1, "the second network no longer exists")
		assert.Contains(t, warnings[0], `"extra"`)
	})

	t.Run("an entry cannot be restored twice", func(t *testing.T) {
		code, out := restoreAs(t, d, mcpAdmin, entry.ID, "")
		assert.Equal(t, http.StatusConflict, code, "%v", out)
		assert.Contains(t, out["error"], "already restored")
	})

	t.Run("a name that is taken again is a conflict and the entry stays restorable", func(t *testing.T) {
		again := seedContainer(t, d, "web", nil, mcpAdmin)
		code, out := restoreAs(t, d, mcpAdmin, again.ID, "")
		assert.Equal(t, http.StatusConflict, code, "%v", out)
		assert.Contains(t, out["error"], `"web" already exists`)
		var stored RecycleBinEntry
		require.NoError(t, db.GormDB.First(&stored, again.ID).Error)
		assert.Nil(t, stored.RestoredAt)
	})

	t.Run("the other networks are attached again, and it can be started", func(t *testing.T) {
		d.Reset()
		d.Networks = []map[string]interface{}{{"Name": "shop_default", "Id": "n1"}, {"Name": "extra", "Id": "n2"}}
		e := seedContainer(t, d, "api", nil, mcpAdmin)
		code, out := restoreAs(t, d, mcpAdmin, e.ID, `{"start":true}`)
		require.Equal(t, http.StatusOK, code, "%v", out)
		assert.Equal(t, true, out["started"])
		assert.NotEmpty(t, d.Called("POST /networks/extra/connect"))
		assert.NotEmpty(t, d.Called(fmt.Sprintf("POST /containers/%v/start", out["id"])))
		assert.Nil(t, out["warnings"])
	})

	t.Run("a container that cannot be started is reported, not hidden", func(t *testing.T) {
		d.Reset()
		e := seedContainer(t, d, "worker", nil, mcpAdmin)
		d.Failing["/start"] = http.StatusInternalServerError
		code, out := restoreAs(t, d, mcpAdmin, e.ID, `{"start":true}`)
		require.Equal(t, http.StatusOK, code, "%v", out)
		assert.Nil(t, out["started"])
		assert.Contains(t, fmt.Sprint(out["warnings"]), "could not be started")
	})

	t.Run("Docker's refusal is explained", func(t *testing.T) {
		d.Reset()
		e := seedContainer(t, d, "gone-image", nil, mcpAdmin)
		d.Failing["POST /containers/create"] = http.StatusNotFound
		d.FailMsg["POST /containers/create"] = "No such image: nginx:1.25"
		code, out := restoreAs(t, d, mcpAdmin, e.ID, "")
		assert.Equal(t, http.StatusBadGateway, code, "%v", out)
		explanation, _ := out["explanation"].(map[string]interface{})
		require.NotNil(t, explanation, "%v", out)
		assert.Equal(t, "image_missing", explanation["code"])
		var stored RecycleBinEntry
		require.NoError(t, db.GormDB.First(&stored, e.ID).Error)
		assert.Nil(t, stored.RestoredAt, "a failed restore leaves the entry restorable")
	})

	t.Run("a name the daemon reports as taken at create time is a conflict too", func(t *testing.T) {
		d.Reset()
		e := seedContainer(t, d, "race", nil, mcpAdmin)
		d.Failing["POST /containers/create"] = http.StatusConflict
		d.FailMsg["POST /containers/create"] = `Conflict. The container name "/race" is already in use`
		code, _ := restoreAs(t, d, mcpAdmin, e.ID, "")
		assert.Equal(t, http.StatusConflict, code)
	})

	t.Run("without Docker there is nothing to restore into", func(t *testing.T) {
		e := seedContainer(t, d, "offline", nil, mcpAdmin)
		code, _ := restoreAs(t, nil, mcpAdmin, e.ID, "")
		assert.Equal(t, http.StatusServiceUnavailable, code)
	})
}

func TestRecycleBin_RestorePermissions(t *testing.T) {
	d := binEnv(t)
	addFreeUser(t)
	safe := seedContainer(t, d, "web", nil, mcpAdmin)
	privileged := seedContainer(t, d, "web", map[string]interface{}{"Privileged": true}, mcpAdmin)
	require.True(t, privileged.NeedsAdmin, "the entry records that it needs an administrator")
	require.False(t, safe.NeedsAdmin)
	hidden := seedContainer(t, d, "db", nil, mcpAdmin)

	t.Run("somebody who may create or start containers restores an ordinary one", func(t *testing.T) {
		for _, uid := range []int{mcpDeployer, mcpStarter} {
			d.Reset()
			e := seedContainer(t, d, "web", nil, mcpAdmin)
			code, out := restoreAs(t, d, uid, e.ID, "")
			assert.Equal(t, http.StatusOK, code, "user %d: %v", uid, out)
		}
	})

	t.Run("settings beyond the create wizard are for administrators", func(t *testing.T) {
		d.Reset()
		code, out := restoreAs(t, d, mcpDeployer, privileged.ID, "")
		assert.Equal(t, http.StatusForbidden, code)
		assert.Contains(t, out["error"], "administrator")
		var stored RecycleBinEntry
		require.NoError(t, db.GormDB.First(&stored, privileged.ID).Error)
		assert.Nil(t, stored.RestoredAt)
		code, _ = restoreAs(t, d, mcpAdmin, privileged.ID, "")
		assert.Equal(t, http.StatusOK, code)
	})

	t.Run("the saved settings are checked again, whatever the entry claims", func(t *testing.T) {
		d.Reset()
		for name, host := range map[string]map[string]interface{}{
			"privileged":        {"Privileged": true},
			"host pid":          {"PidMode": "host"},
			"capabilities":      {"CapAdd": []string{"SYS_ADMIN"}},
			"devices":           {"Devices": []map[string]string{{"PathOnHost": "/dev/kvm", "PathInContainer": "/dev/kvm", "CgroupPermissions": "rwm"}}},
			"security options":  {"SecurityOpt": []string{"apparmor=unconfined"}},
			"the Docker socket": {"Binds": []string{"/var/run/docker.sock:/var/run/docker.sock"}},
		} {
			e := seedContainer(t, d, "web", host, mcpAdmin)
			require.NoError(t, db.GormDB.Model(&RecycleBinEntry{}).Where("id = ?", e.ID).Update("needs_admin", false).Error)
			code, _ := restoreAs(t, d, mcpDeployer, e.ID, "")
			assert.Equal(t, http.StatusForbidden, code, name)
		}
		assert.Empty(t, d.Called("POST /containers/create"), "nothing was created")
	})

	t.Run("a container the caller cannot see is not found", func(t *testing.T) {
		d.Reset()
		code, out := restoreAs(t, d, mcpDeployer, hidden.ID, "")
		assert.Equal(t, http.StatusNotFound, code, "not 'forbidden': that would confirm it exists: %v", out)
		code, _ = restoreAs(t, d, 50, hidden.ID, "")
		assert.Equal(t, http.StatusOK, code, "an unrestricted account sees it")
	})

	t.Run("who may not restore at all", func(t *testing.T) {
		for name, uid := range map[string]int{"observer": mcpObserver, "editor": mcpEditor, "health": mcpHealth, "deleter": mcpDeleter} {
			d.Reset()
			e := seedContainer(t, d, "web", nil, mcpAdmin)
			code, _ := restoreAs(t, d, uid, e.ID, "")
			assert.Equal(t, http.StatusForbidden, code, name)
		}
		code, _ := restoreAs(t, d, mcpDeactivated, safe.ID, "")
		assert.Equal(t, http.StatusForbidden, code)
		code, _ = restoreAs(t, d, 0, safe.ID, "")
		assert.Equal(t, http.StatusUnauthorized, code)
	})

	t.Run("the server's ALLOW_START switch applies to everyone but administrators", func(t *testing.T) {
		d.Reset()
		e := seedContainer(t, d, "web", nil, mcpAdmin)
		CanStart = false
		code, _ := restoreAs(t, d, mcpDeployer, e.ID, "")
		assert.Equal(t, http.StatusForbidden, code)
		code, _ = restoreAs(t, d, mcpAdmin, e.ID, "")
		assert.Equal(t, http.StatusOK, code)
		CanStart = true
	})

	t.Run("starting needs the start permission", func(t *testing.T) {
		d.Reset()
		e := seedContainer(t, d, "web", nil, mcpAdmin)
		code, _ := restoreAs(t, d, mcpDeployer, e.ID, `{"start":true}`)
		assert.Equal(t, http.StatusForbidden, code, "a deployer may create but not start")
		code, _ = restoreAs(t, d, mcpStarter, e.ID, `{"start":true}`)
		assert.Equal(t, http.StatusOK, code)
	})

	t.Run("hostile identifiers", func(t *testing.T) {
		for _, id := range []interface{}{0, -1, "abc", "1 OR 1=1", "1;DROP TABLE users", 99999999999, 424242, "", "../../etc/passwd"} {
			code, _ := restoreAs(t, d, mcpAdmin, id, "")
			assert.Equal(t, http.StatusNotFound, code, "%v", id)
		}
		code, _ := restoreAs(t, d, mcpAdmin, safe.ID, "{not json")
		assert.Equal(t, http.StatusBadRequest, code)
	})

	t.Run("an expired entry is gone even before the sweep runs", func(t *testing.T) {
		e := seedContainer(t, d, "old", nil, mcpAdmin)
		require.NoError(t, db.GormDB.Model(&RecycleBinEntry{}).Where("id = ?", e.ID).Update("expires_at", time.Now().Add(-time.Minute)).Error)
		code, _ := restoreAs(t, d, mcpAdmin, e.ID, "")
		assert.Equal(t, http.StatusNotFound, code)
	})

	t.Run("an entry that cannot be read is an error, not a crash", func(t *testing.T) {
		e := seedContainer(t, d, "broken", nil, mcpAdmin)
		require.NoError(t, db.GormDB.Model(&RecycleBinEntry{}).Where("id = ?", e.ID).Update("payload_json", "sealed:not-base64!!").Error)
		code, _ := restoreAs(t, d, mcpAdmin, e.ID, "")
		assert.Equal(t, http.StatusInternalServerError, code)
		require.NoError(t, db.GormDB.Model(&RecycleBinEntry{}).Where("id = ?", e.ID).Update("payload_json", "sealed:"+base64.StdEncoding.EncodeToString([]byte("{}"))).Error)
		code, _ = restoreAs(t, d, mcpAdmin, e.ID, "")
		assert.Equal(t, http.StatusInternalServerError, code, "a definition without a configuration")
	})
}

func TestRecycleBin_RestoreStack(t *testing.T) {
	d := binEnv(t)
	addFreeUser(t)
	compose := "services:\n  web:\n    image: nginx\n"
	e := seedBin(t, BinKindStack, "web", "", binStackPayload{Compose: compose, Env: "TOKEN=" + binSecret}, mcpAdmin, false)

	t.Run("a deployer brings the definition back, stopped, with the env kept but not shown", func(t *testing.T) {
		code, out := restoreAs(t, d, mcpDeployer, e.ID, "")
		require.Equal(t, http.StatusOK, code, "%v", out)
		assert.Equal(t, "stack", out["kind"])
		assert.Equal(t, false, out["data_restored"])
		assert.Contains(t, out["message"], "stopped")
		raw, _ := json.Marshal(out)
		assert.NotContains(t, string(raw), binSecret, "the response never carries the .env")

		var stack db.Stack
		require.NoError(t, db.GormDB.Where("name = ?", "web").First(&stack).Error)
		assert.Equal(t, compose, stack.ComposeContent)
		assert.Equal(t, "TOKEN="+binSecret, stack.EnvContent, "the .env is back in the definition")
		assert.Equal(t, "stopped", stack.Status)
		assert.EqualValues(t, stack.ID, out["stack_id"])
		l := listRevisionsAs(t, mcpAdmin, stack.ID)
		require.Len(t, l.Revisions, 1)
		assert.Equal(t, RevisionSourceCreate, l.Revisions[0].Source)
		assert.Equal(t, "Restored from the recycle bin", l.Revisions[0].Note)
		assert.Empty(t, d.Called("POST"), "nothing is deployed")
	})

	t.Run("a name that is taken again is a conflict", func(t *testing.T) {
		again := seedBin(t, BinKindStack, "web", "", binStackPayload{Compose: "services: {}"}, mcpAdmin, false)
		code, out := restoreAs(t, d, mcpAdmin, again.ID, "")
		assert.Equal(t, http.StatusConflict, code)
		assert.Contains(t, out["error"], `"web" already exists`)
		var stored RecycleBinEntry
		require.NoError(t, db.GormDB.First(&stored, again.ID).Error)
		assert.Nil(t, stored.RestoredAt)
	})

	t.Run("only whoever may create stacks restores one", func(t *testing.T) {
		for name, uid := range map[string]int{"editor": mcpEditor, "starter": mcpStarter, "deleter": mcpDeleter, "observer": mcpObserver} {
			entry := seedBin(t, BinKindStack, "web", "", binStackPayload{Compose: compose}, mcpAdmin, false)
			code, _ := restoreAs(t, d, uid, entry.ID, "")
			assert.Contains(t, []int{http.StatusForbidden, http.StatusNotFound}, code, "%s: forbidden, or not even visible", name)
		}
	})
}

func TestRecycleBin_RestoreNetworkAndVolume(t *testing.T) {
	d := binEnv(t)
	network := seedBin(t, BinKindNetwork, "web", "", binNetworkPayload{Driver: "bridge", EnableIPv4: true, Attachable: true, Options: map[string]string{"k": "v"}, Labels: map[string]string{"l": "1"}}, mcpAdmin, false)
	volume := seedBin(t, BinKindVolume, "web", "", binVolumePayload{Driver: "local", DriverOpts: map[string]string{"type": "tmpfs"}, Labels: map[string]string{"team": "ops"}}, mcpAdmin, false)

	t.Run("a network is recreated with its settings", func(t *testing.T) {
		code, out := restoreAs(t, d, mcpAdmin, network.ID, "")
		require.Equal(t, http.StatusOK, code, "%v", out)
		assert.Contains(t, out["message"], "not attached to it again")
		var sent map[string]interface{}
		require.NoError(t, json.Unmarshal(d.Body("POST /networks/create"), &sent))
		assert.Equal(t, "web", sent["Name"])
		assert.Equal(t, "bridge", sent["Driver"])
		assert.Equal(t, true, sent["Attachable"])
		assert.Equal(t, map[string]interface{}{"k": "v"}, sent["Options"])
		assert.Equal(t, map[string]interface{}{"l": "1"}, sent["Labels"])
	})

	t.Run("a volume is recreated empty and says so", func(t *testing.T) {
		code, out := restoreAs(t, d, mcpAdmin, volume.ID, "")
		require.Equal(t, http.StatusOK, code, "%v", out)
		assert.Equal(t, false, out["data_restored"])
		assert.Contains(t, out["message"], "recreated empty")
		assert.Contains(t, out["message"], "not restored")
		var sent map[string]interface{}
		require.NoError(t, json.Unmarshal(d.Body("POST /volumes/create"), &sent))
		assert.Equal(t, "web", sent["Name"])
		assert.Equal(t, map[string]interface{}{"type": "tmpfs"}, sent["DriverOpts"])
		assert.Equal(t, map[string]interface{}{"team": "ops"}, sent["Labels"])
		assert.Contains(t, d.VolumeNames(), "web")
	})

	t.Run("names that exist again are conflicts", func(t *testing.T) {
		n := seedBin(t, BinKindNetwork, "web", "", binNetworkPayload{Driver: "bridge"}, mcpAdmin, false)
		v := seedBin(t, BinKindVolume, "web", "", binVolumePayload{Driver: "local"}, mcpAdmin, false)
		code, _ := restoreAs(t, d, mcpAdmin, n.ID, "")
		assert.Equal(t, http.StatusConflict, code)
		code, _ = restoreAs(t, d, mcpAdmin, v.ID, "")
		assert.Equal(t, http.StatusConflict, code)
	})

	t.Run("anybody may undo their own delete, nobody else's", func(t *testing.T) {
		d.Reset()
		mine := seedBin(t, BinKindVolume, "web", "", binVolumePayload{Driver: "local"}, mcpDeleter, false)
		theirs := seedBin(t, BinKindVolume, "web", "", binVolumePayload{Driver: "local"}, mcpAdmin, false)
		code, _ := restoreAs(t, d, mcpDeleter, theirs.ID, "")
		assert.Equal(t, http.StatusForbidden, code, "somebody else's delete")
		code, out := restoreAs(t, d, mcpDeleter, mine.ID, "")
		assert.Equal(t, http.StatusOK, code, "%v", out)
		code, _ = restoreAs(t, d, mcpDeployer, theirs.ID, "")
		assert.Equal(t, http.StatusNotFound, code, "without the delete permission it is not even visible")
	})

	t.Run("a Docker that refuses is explained and nothing is marked restored", func(t *testing.T) {
		d.Reset()
		v := seedBin(t, BinKindVolume, "web", "", binVolumePayload{Driver: "local"}, mcpAdmin, false)
		d.Failing["POST /volumes/create"] = http.StatusInternalServerError
		d.FailMsg["POST /volumes/create"] = "no space left on device"
		code, out := restoreAs(t, d, mcpAdmin, v.ID, "")
		assert.Equal(t, http.StatusBadGateway, code)
		explanation, _ := out["explanation"].(map[string]interface{})
		require.NotNil(t, explanation, "%v", out)
		assert.Equal(t, "disk_full", explanation["code"])
		var stored RecycleBinEntry
		require.NoError(t, db.GormDB.First(&stored, v.ID).Error)
		assert.Nil(t, stored.RestoredAt)
	})
}

func TestRecycleBin_Purge(t *testing.T) {
	binEnv(t)
	e := seedBin(t, BinKindVolume, "web", "", binVolumePayload{Driver: "local"}, mcpDeleter, false)
	purge := func(uid int, id interface{}) int {
		var claims *UserClaims
		if uid != 0 {
			claims = &UserClaims{ID: uid}
		}
		code, _ := safetyREST(t, handleDELETERecycleBin(), http.MethodDelete, "/recycle-bin/x", "", claims, map[string]string{"id": fmt.Sprint(id)})
		return code
	}

	assert.Equal(t, http.StatusUnauthorized, purge(0, e.ID))
	for name, uid := range map[string]int{"deleter (who can see it and restore it)": mcpDeleter, "deployer": mcpDeployer, "editor": mcpEditor, "observer": mcpObserver} {
		assert.Equal(t, http.StatusForbidden, purge(uid, e.ID), name)
	}
	assert.Len(t, binEntries(t), 1, "nothing was removed")

	for _, id := range []interface{}{0, -1, "abc", "1 OR 1=1", 99999999999, 424242} {
		assert.Equal(t, http.StatusNotFound, purge(mcpAdmin, id), "%v", id)
	}
	assert.Equal(t, http.StatusForbidden, purge(mcpDeactivated, e.ID))

	require.Equal(t, http.StatusOK, purge(mcpAdmin, e.ID))
	assert.Empty(t, binEntries(t))
	assert.Equal(t, http.StatusNotFound, purge(mcpAdmin, e.ID), "it is gone")

	var logs []db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "PURGE").Find(&logs).Error)
	require.Len(t, logs, 1)
	assert.Equal(t, "Volume:web", logs[0].Resource)
}

func TestRecycleBin_RestoreIsAudited(t *testing.T) {
	d := binEnv(t)
	e := seedBin(t, BinKindVolume, "data", "", binVolumePayload{Driver: "local"}, mcpAdmin, false)
	code, _ := restoreAs(t, d, mcpAdmin, e.ID, "")
	require.Equal(t, http.StatusOK, code)
	d.Failing["POST /volumes/create"] = http.StatusInternalServerError
	e2 := seedBin(t, BinKindVolume, "other", "", binVolumePayload{Driver: "local"}, mcpAdmin, false)
	code, _ = restoreAs(t, d, mcpAdmin, e2.ID, "")
	require.Equal(t, http.StatusBadGateway, code)

	var logs []db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "RESTORE").Order("id asc").Find(&logs).Error)
	require.Len(t, logs, 2)
	assert.Equal(t, []string{"Success", "Failed"}, []string{logs[0].Status, logs[1].Status})
	assert.Equal(t, "Volume:data", logs[0].Resource)
}

func TestRecycleBin_ExpiryAndLimits(t *testing.T) {
	binEnv(t)
	now := time.Now()
	fresh := seedBin(t, BinKindVolume, "fresh", "", binVolumePayload{}, 1, false)
	stale := seedBin(t, BinKindVolume, "stale", "", binVolumePayload{}, 1, false)
	require.NoError(t, db.GormDB.Model(&RecycleBinEntry{}).Where("id = ?", stale.ID).Update("expires_at", now.Add(-time.Second)).Error)

	pruneRecycleBin(now)
	entries := binEntries(t)
	require.Len(t, entries, 1, "an expired entry is removed")
	assert.Equal(t, fresh.ID, entries[0].ID)

	t.Run("the bin never grows past its cap; the oldest go first", func(t *testing.T) {
		var many []RecycleBinEntry
		for i := 0; i < maxBinEntries+20; i++ {
			many = append(many, RecycleBinEntry{Kind: BinKindVolume, Name: fmt.Sprintf("v%d", i), ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(-time.Hour + time.Duration(i)*time.Second)})
		}
		require.NoError(t, db.GormDB.CreateInBatches(&many, 100).Error)
		pruneRecycleBin(now)
		var count int64
		require.NoError(t, db.GormDB.Model(&RecycleBinEntry{}).Count(&count).Error)
		assert.EqualValues(t, maxBinEntries, count)
		var newest RecycleBinEntry
		require.NoError(t, db.GormDB.Where("name = ?", fmt.Sprintf("v%d", maxBinEntries+19)).First(&newest).Error)
		var oldest int64
		require.NoError(t, db.GormDB.Model(&RecycleBinEntry{}).Where("name = ?", "v0").Count(&oldest).Error)
		assert.Zero(t, oldest, "the oldest entry made room")
	})

	t.Run("saving a new entry trims too", func(t *testing.T) {
		seedBin(t, BinKindVolume, "one-more", "", binVolumePayload{}, 1, false)
		var count int64
		require.NoError(t, db.GormDB.Model(&RecycleBinEntry{}).Count(&count).Error)
		assert.LessOrEqual(t, count, int64(maxBinEntries))
	})

	t.Run("the worker sweeps and stops with its context", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&RecycleBinEntry{}).Where("name = ?", "one-more").Update("expires_at", now.Add(-time.Hour)).Error)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			binWorker(ctx, nil)
			close(done)
		}()
		require.Eventually(t, func() bool {
			var n int64
			db.GormDB.Model(&RecycleBinEntry{}).Where("name = ?", "one-more").Count(&n)
			return n == 0
		}, 5*time.Second, 20*time.Millisecond, "the first sweep runs at once")
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the worker did not stop when its context ended")
		}
	})

	t.Run("an oversized definition is not kept", func(t *testing.T) {
		before := len(binEntries(t))
		seedAttempt := &pendingBin{kind: BinKindStack, name: "huge", payload: binStackPayload{Compose: strings.Repeat("x", maxBinPayloadBytes+1)}}
		seedAttempt.Save(1, "x")
		assert.Len(t, binEntries(t), before)
	})
}

func TestContainerAdminRestoreReason(t *testing.T) {
	assert.Empty(t, containerAdminRestoreReason(nil))
	assert.Empty(t, containerAdminRestoreReason(&container.HostConfig{}))
	safe := &container.HostConfig{Binds: []string{"data:/data", "/srv/app:/app:ro", "./rel:/x"}, NetworkMode: "host"}
	assert.Empty(t, containerAdminRestoreReason(safe), "named volumes, ordinary paths and host networking (which the wizard allows)")
	for name, hc := range map[string]*container.HostConfig{
		"privileged":    {Privileged: true},
		"pid host":      {PidMode: "host"},
		"ipc host":      {IpcMode: "host"},
		"uts host":      {UTSMode: "host"},
		"userns host":   {UsernsMode: "host"},
		"cap add":       {CapAdd: []string{"NET_ADMIN"}},
		"devices":       {Resources: container.Resources{Devices: []container.DeviceMapping{{PathOnHost: "/dev/kvm", PathInContainer: "/dev/kvm"}}}},
		"security opts": {SecurityOpt: []string{"seccomp=unconfined"}},
		"docker socket": {Binds: []string{"/var/run/docker.sock:/var/run/docker.sock"}},
		"root":          {Binds: []string{"/:/host"}},
		"etc":           {Binds: []string{"/etc:/hostetc:ro"}},
	} {
		assert.NotEmpty(t, containerAdminRestoreReason(hc), name)
	}
}
