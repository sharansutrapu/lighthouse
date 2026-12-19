package main

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"lighthouse/cluster"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const covMainMiB = 1 << 20

func covMainEfficiencyDocker() *covPlatDocker {
	inspect := func(id, name, image string, mem, nanoCPUs int64) covPlatRoute {
		return covPlatRoute{http.MethodGet, "/containers/" + id + "/json", 200,
			fmt.Sprintf(`{"Id":%q,"Name":"/%s","State":{"Running":true},"Config":{"Image":%q},"HostConfig":{"Memory":%d,"NanoCpus":%d}}`, id, name, image, mem, nanoCPUs)}
	}
	return &covPlatDocker{routes: []covPlatRoute{
		{http.MethodGet, "/containers/json", 200, `[
			{"Id":"web-id-0123456789abcdef","Names":["/web"],"Image":"nginx","State":"running"},
			{"Id":"db-id","Names":["/db"],"Image":"postgres","State":"running"},
			{"Id":"api-id","Names":["/api"],"Image":"api","State":"running"},
			{"Id":"free-id","Names":["/free"],"Image":"free","State":"running"},
			{"Id":"cpu-id","Names":["/cpu"],"Image":"cpu","State":"running"},
			{"Id":"lh-id","Names":["/lighthouse"],"Image":"lighthouse:latest","State":"running"}]`},
		inspect("web-id-0123456789abcdef", "web", "nginx", 100*covMainMiB, 0),
		inspect("db-id", "db", "postgres", 1024*covMainMiB, 0),
		inspect("api-id", "api", "api", 512*covMainMiB, 0),
		inspect("free-id", "free", "free", 0, 0),
		inspect("cpu-id", "cpu", "cpu", 256*covMainMiB, 1_000_000_000),
	}}
}

func TestCovMain_ContainerEfficiency(t *testing.T) {
	covMainSetStats(t, map[string]covMainStat{
		"web-id-0123456789abcdef": {Memory: 95 * covMainMiB, CPU: 5},
		"db-id":                   {Memory: 50 * covMainMiB, CPU: 1},
		"api-id":                  {Memory: 256 * covMainMiB, CPU: 10},
		"cpu-id":                  {Memory: 100 * covMainMiB, CPU: 95},
	})
	env := covPlatNewEnv(t, covMainEfficiencyDocker().client(t))
	env.addUser("hweb", false, map[string]interface{}{"can_view_system_health": true, "allowed_containers": "^web$"})
	patternGeneration.Add(1)

	rec := env.do("admin", "GET", "/api/containers/efficiency", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	body := covPlatJSON(t, rec)
	flags := map[string]map[string]interface{}{}
	for _, c := range body["containers"].([]interface{}) {
		m := c.(map[string]interface{})
		flags[m["name"].(string)] = m
	}
	require.Len(t, flags, 5, "the platform container is never audited")
	assert.NotContains(t, flags, "lighthouse")
	assert.Equal(t, "near_oom_risk", flags["web"]["flag"])
	assert.InDelta(t, 95.0, flags["web"]["memory_usage_percent"], 0.01)
	assert.Equal(t, "web-id-01234", flags["web"]["container_id"], "ids are shortened to 12 characters")
	assert.Contains(t, flags["web"]["recommendation"], "Increase memory ceiling")
	assert.Equal(t, "over_provisioned", flags["db"]["flag"])
	assert.Contains(t, flags["db"]["recommendation"], "downsizing limit to 128 MB")
	assert.Equal(t, "optimal", flags["api"]["flag"])
	assert.Equal(t, "unbounded", flags["free"]["flag"])
	assert.EqualValues(t, 0, flags["free"]["memory_limit_mb"])
	assert.Equal(t, "cpu_throttling_risk", flags["cpu"]["flag"], "CPU beyond 90% of its quota overrides the memory verdict")
	assert.EqualValues(t, 1, flags["cpu"]["cpu_limit_cores"])
	assert.Equal(t, "running", flags["web"]["status"])

	assert.EqualValues(t, 5, body["containers_analyzed"])
	assert.EqualValues(t, 1, body["optimal_containers"], "the throttled container no longer counts as optimal")
	assert.EqualValues(t, 1, body["unbounded_containers"])
	assert.EqualValues(t, 90, body["efficiency_score"], "100 minus 10 per unbounded container")
	assert.InDelta(t, 501.0, body["total_used_memory_mb"], 0.01)
	assert.InDelta(t, 100.0+1024+512+256, body["total_allocated_memory_mb"], 0.01)
	assert.InDelta(t, 1024.0-128, body["reclaimable_memory_mb"], 0.01)

	t.Run("a restricted user only sees their own containers", func(t *testing.T) {
		rec := env.do("hweb", "GET", "/api/containers/efficiency", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.EqualValues(t, 1, body["containers_analyzed"])
		assert.Equal(t, "web", body["containers"].([]interface{})[0].(map[string]interface{})["name"])
		assert.NotContains(t, rec.Body.String(), "postgres")
	})

	t.Run("operator exclusions hide containers from non-admins", func(t *testing.T) {
		orig := excludedContainerNames
		defer func() { excludedContainerNames = orig }()
		excludedContainerNames = []string{"web"}
		rec := env.do("hweb", "GET", "/api/containers/efficiency", "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.EqualValues(t, 0, covPlatJSON(t, rec)["containers_analyzed"])
	})

	t.Run("score is floored at 20", func(t *testing.T) {
		var items []string
		for i := 0; i < 12; i++ {
			items = append(items, fmt.Sprintf(`{"Id":"u%d","Names":["/u%d"],"Image":"img","State":"running"}`, i, i))
		}
		many := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/containers/json", 200, "[" + strings.Join(items, ",") + "]"}}}
		manyEnv := covPlatNewEnv(t, many.client(t))
		body := covPlatJSON(t, manyEnv.do("admin", "GET", "/api/containers/efficiency", ""))
		assert.EqualValues(t, 12, body["unbounded_containers"])
		assert.EqualValues(t, 20, body["efficiency_score"])
	})

	t.Run("no containers: a perfect score and an empty array", func(t *testing.T) {
		none := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/containers/json", 200, `[]`}}}
		noneEnv := covPlatNewEnv(t, none.client(t))
		rec := noneEnv.do("admin", "GET", "/api/containers/efficiency", "")
		body := covPlatJSON(t, rec)
		assert.EqualValues(t, 100, body["efficiency_score"])
		assert.Equal(t, []interface{}{}, body["containers"])
	})

	t.Run("docker failures", func(t *testing.T) {
		down := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/containers/json", 500, `{}`}}}
		downEnv := covPlatNewEnv(t, down.client(t))
		rec := downEnv.do("admin", "GET", "/api/containers/efficiency", "")
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "Failed to list containers")

		nilEnv := covPlatNewEnv(t, nil)
		rec = nilEnv.do("admin", "GET", "/api/containers/efficiency", "")
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Contains(t, rec.Body.String(), "Docker unavailable")
	})

	t.Run("access", func(t *testing.T) {
		env := covPlatNewEnv(t, covMainEfficiencyDocker().client(t))
		for _, tc := range []struct {
			who  string
			want int
		}{{"", 401}, {"ghost", 403}, {"plain", 403}, {"deleter", 403}, {"health", 200}} {
			assert.Equal(t, tc.want, env.do(tc.who, "GET", "/api/containers/efficiency", "").Code, tc.who)
		}
	})
}

func covMainInspectDocker() *covPlatDocker {
	body := func(id, name, image string) string {
		return fmt.Sprintf(`{"Id":%q,"Name":"/%s","State":{"Running":true},"Config":{"Image":%q,"Env":["DB_PASSWORD=hunter2","API_TOKEN=tok-abc","PLAIN=visible","URL=postgres://user:pw@db/x"]},"HostConfig":{}}`, id, name, image)
	}
	return &covPlatDocker{routes: []covPlatRoute{
		{http.MethodGet, "/containers/web-id/json", 200, body("web-id", "web", "nginx")},
		{http.MethodGet, "/containers/db-id/json", 200, body("db-id", "db", "postgres")},
		{http.MethodGet, "/containers/lh-id/json", 200, body("lh-id", "lighthouse", "lighthouse:latest")},
	}}
}

func TestCovMain_ContainerInspect(t *testing.T) {
	env := covPlatNewEnv(t, covMainInspectDocker().client(t))
	get := func(who, id string) (int, string) {
		rec := env.do(who, "GET", "/api/containers/"+id+"/inspect", "")
		return rec.Code, rec.Body.String()
	}

	t.Run("positive: secret-looking environment values never leave the server", func(t *testing.T) {
		for _, who := range []string{"admin", "plain"} {
			code, body := get(who, "web-id")
			require.Equal(t, http.StatusOK, code, who+": "+body)
			assert.Contains(t, body, "web")
			assert.Contains(t, body, "PLAIN=visible", "harmless variables stay visible")
			assert.NotContains(t, body, "hunter2", who)
			assert.NotContains(t, body, "tok-abc", who)
			assert.NotContains(t, body, "user:pw", who, "credentials embedded in a URL are redacted too")
			assert.Contains(t, body, "DB_PASSWORD=")
		}
	})

	t.Run("a user sees only containers matching their patterns", func(t *testing.T) {
		code, body := get("plain", "db-id")
		assert.Equal(t, http.StatusForbidden, code)
		assert.Contains(t, body, "Access Denied")
		assert.NotContains(t, body, "postgres")
		code, _ = get("admin", "db-id")
		assert.Equal(t, http.StatusOK, code)
	})

	t.Run("operator exclusions", func(t *testing.T) {
		orig := excludedContainerNames
		defer func() { excludedContainerNames = orig }()
		excludedContainerNames = []string{"web"}
		code, body := get("health", "web-id")
		assert.Equal(t, http.StatusNotFound, code)
		assert.Contains(t, body, "Container not found")
	})

	t.Run("the platform container is open to administrators", func(t *testing.T) {
		code, body := get("admin", "lh-id")
		assert.Equal(t, http.StatusOK, code)
		assert.NotContains(t, body, "hunter2")
	})

	for _, tc := range []struct {
		name, who, id string
		want          int
		contains      string
	}{
		{"unauthenticated", "", "web-id", http.StatusUnauthorized, ""},
		{"deactivated", "ghost", "web-id", http.StatusForbidden, "deactivated"},
		{"unknown container", "admin", "nope-id", http.StatusNotFound, "Container not found"},
		{"id with a space", "admin", "web%20id", http.StatusBadRequest, "Invalid container ID format"},
		{"id with traversal characters", "admin", "..%2F..%2Fetc", http.StatusBadRequest, "Invalid container ID format"},
		{"id with shell metacharacters", "admin", "web;ls", http.StatusBadRequest, "Invalid container ID format"},
	} {
		t.Run("negative: "+tc.name, func(t *testing.T) {
			code, body := get(tc.who, tc.id)
			assert.Equal(t, tc.want, code, body)
			assert.Contains(t, body, tc.contains)
		})
	}

	t.Run("docker down reads as not found", func(t *testing.T) {
		down := &covPlatDocker{}
		downEnv := covPlatNewEnv(t, down.client(t))
		rec := downEnv.do("admin", "GET", "/api/containers/web-id/inspect", "")
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})
}

// covMainHub registers a remote container on a spoke that is announced but not
// connected, and switches the server to hub mode for the test.
func covMainHub(t *testing.T, capabilities map[string]bool) {
	t.Helper()
	origMode := LighthouseMode
	LighthouseMode = "hub"
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers["cov-spoke"] = []map[string]interface{}{
		{"Id": "remote-id", "Names": []interface{}{"/remote"}, "Image": "nginx", "State": "running"},
		{"Id": "lhremote-id", "Names": []interface{}{"/lighthouse"}, "Image": "lighthouse:latest", "State": "running"},
	}
	cluster.GlobalHub.SpokeCapabilities["cov-spoke"] = capabilities
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		LighthouseMode = origMode
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeContainers, "cov-spoke")
		delete(cluster.GlobalHub.SpokeCapabilities, "cov-spoke")
		cluster.GlobalHub.Unlock()
	})
}

func TestCovMain_ContainerInspectOnAHubSpoke(t *testing.T) {
	env := covPlatNewEnv(t, covMainInspectDocker().client(t))
	covMainHub(t, map[string]bool{"logs_history": true})
	get := func(who, id string) (int, string) {
		rec := env.do(who, "GET", "/api/containers/"+id+"/inspect", "")
		return rec.Code, rec.Body.String()
	}

	code, body := get("plain", "remote-id")
	assert.Equal(t, http.StatusForbidden, code, "the remote container is outside the user's patterns")
	assert.Contains(t, body, "Access Denied")

	orig := excludedContainerNames
	excludedContainerNames = []string{"remote"}
	code, body = get("health", "remote-id")
	excludedContainerNames = orig
	assert.Equal(t, http.StatusNotFound, code)
	assert.Contains(t, body, "Container not found")

	code, _ = get("health", "lhremote-id")
	assert.Equal(t, http.StatusNotFound, code, "a remote platform container is hidden from non-admins")

	code, body = get("admin", "remote-id")
	assert.Equal(t, http.StatusServiceUnavailable, code, "the spoke has not announced the inspect capability")
	assert.Contains(t, body, "Spoke upgrade required")

	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeCapabilities["cov-spoke"] = map[string]bool{"inspect": true}
	cluster.GlobalHub.Unlock()
	code, body = get("admin", "remote-id")
	assert.Equal(t, http.StatusBadGateway, code, "a spoke that is not connected is a bad gateway, not a hang")
	assert.Contains(t, body, "spoke not connected")
}
