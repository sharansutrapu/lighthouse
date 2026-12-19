package main

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type covStacksRun struct {
	Project, Compose, Env string
	Args                  []string
}

// covStacksFakeRunner replaces composeRunner so no container tooling is needed.
type covStacksFakeRunner struct {
	calls []covStacksRun
	out   string
	err   error
}

func covStacksInstall(t *testing.T) *covStacksFakeRunner {
	t.Helper()
	fake := &covStacksFakeRunner{out: "ok\n"}
	orig := composeRunner
	composeRunner = func(project, compose, env string, args ...string) ([]byte, error) {
		fake.calls = append(fake.calls, covStacksRun{project, compose, env, args})
		return []byte(fake.out), fake.err
	}
	t.Cleanup(func() { composeRunner = orig })
	return fake
}

// covStacksFlags sets the host-wide action switches and restores them.
func covStacksFlags(t *testing.T, start, stop, restart, del bool) {
	t.Helper()
	ps, pst, pr, pd := CanStart, CanStop, CanRestart, CanDelete
	CanStart, CanStop, CanRestart, CanDelete = start, stop, restart, del
	t.Cleanup(func() { CanStart, CanStop, CanRestart, CanDelete = ps, pst, pr, pd })
}

func covStacksEnv(t *testing.T, docker *covPlatDocker) *covPlatEnv {
	t.Helper()
	var cliEnv *covPlatEnv
	if docker == nil {
		cliEnv = covPlatNewEnv(t, nil)
	} else {
		cliEnv = covPlatNewEnv(t, docker.client(t))
	}
	cliEnv.addUser("starter", false, map[string]interface{}{"can_start": true})
	cliEnv.addUser("deployer", false, map[string]interface{}{"can_create_deployments": true})
	cliEnv.addUser("editor", false, map[string]interface{}{"can_edit_deployments": true})
	cliEnv.addUser("stopper", false, map[string]interface{}{"can_stop": true})
	cliEnv.addUser("restarter", false, map[string]interface{}{"can_restart": true})
	cliEnv.addUser("stackdel", false, map[string]interface{}{"can_delete_deployments": true})
	cliEnv.addUser("webdel", false, map[string]interface{}{"can_delete_deployments": true, "can_stop": true, "can_restart": true, "allowed_containers": "^web.*$"})
	patternGeneration.Add(1)
	return cliEnv
}

func covStacksDocker() *covPlatDocker {
	return &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/containers/json", 200, `[
		{"Id":"aaaaaaaaaaaaaaaaaaaa","Names":["/shop-web-1"],"Image":"nginx","State":"running","Status":"Up 1h","Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"web"}},
		{"Id":"bbbbbbbbbbbbbbbbbbbb","Names":["/shop-db-1"],"Image":"postgres","State":"exited","Status":"Exited","Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"db"}},
		{"Id":"cccccccccccccccccccc","Names":["/blog-web-1"],"Image":"nginx","State":"running","Status":"Up","Labels":{"com.docker.compose.project":"blog","com.docker.compose.service":"web"}},
		{"Id":"dddddddddddddddddddd","Names":["/old-app-1"],"Image":"busybox","State":"exited","Status":"Exited","Labels":{"com.docker.compose.project":"old","com.docker.compose.service":"app"}},
		{"Id":"eeeeeeeeeeeeeeeeeeee","Names":["/lighthouse"],"Image":"lighthouse:latest","State":"running","Status":"Up","Labels":{"com.docker.compose.project":"blog","com.docker.compose.service":"lh"}}]`}}}
}

func covStacksSeed(t *testing.T, name string, offset time.Duration) db.Stack {
	t.Helper()
	s := db.Stack{Name: name, ComposeContent: "services: {}\n# " + name, EnvContent: "SECRET=" + name, Status: "stopped"}
	require.NoError(t, db.GormDB.Create(&s).Error)
	require.NoError(t, db.GormDB.Model(&s).UpdateColumn("updated_at", time.Now().Add(offset)).Error)
	return s
}

func TestCovStacks_ListAndGet(t *testing.T) {
	env := covStacksEnv(t, covStacksDocker())
	assert.JSONEq(t, `[]`, env.do("admin", "GET", "/api/stacks", "").Body.String(), "no stacks yet: an empty array")

	shop := covStacksSeed(t, "shop", -time.Hour)
	blog := covStacksSeed(t, "blog", -2*time.Hour)
	covStacksSeed(t, "old", -3*time.Hour)
	idle := covStacksSeed(t, "idle", -time.Minute)

	list := func(who string) []map[string]interface{} {
		rec := env.do(who, "GET", "/api/stacks", "")
		require.Equal(t, http.StatusOK, rec.Code, who+": "+rec.Body.String())
		return identityList(t, rec.Body.String())
	}

	admin := list("admin")
	require.Len(t, admin, 4)
	order := []string{}
	byName := map[string]map[string]interface{}{}
	for _, s := range admin {
		order = append(order, s["name"].(string))
		byName[s["name"].(string)] = s
	}
	assert.Equal(t, []string{"idle", "shop", "blog", "old"}, order, "most recently updated first")
	assert.Equal(t, "partial", byName["shop"]["status"], "one of two containers runs")
	assert.EqualValues(t, 2, byName["shop"]["service_count"])
	assert.EqualValues(t, 1, byName["shop"]["running_count"])
	assert.Equal(t, "running", byName["blog"]["status"])
	assert.Equal(t, "stopped", byName["old"]["status"])
	assert.Equal(t, "stopped", byName["idle"]["status"], "no containers at all")
	assert.Equal(t, "SECRET=shop", byName["shop"]["env_content"], "administrators read .env")
	_, hasContainers := byName["shop"]["containers"]
	assert.False(t, hasContainers, "the list carries counts, not containers")

	assert.Equal(t, "SECRET=shop", list("editor")[1]["env_content"], "editors read .env")
	for _, who := range []string{"starter", "deployer", "stopper", "restarter", "stackdel"} {
		for _, s := range list(who) {
			assert.Empty(t, s["env_content"], who+" must never see .env content")
		}
		assert.NotContains(t, env.do(who, "GET", "/api/stacks", "").Body.String(), "SECRET=", who)
	}

	for _, who := range []string{"plain", "health", "deleter"} {
		rec := env.do(who, "GET", "/api/stacks", "")
		assert.Equal(t, http.StatusForbidden, rec.Code, who)
		assert.NotContains(t, rec.Body.String(), "shop")
	}
	assert.Equal(t, http.StatusUnauthorized, env.do("", "GET", "/api/stacks", "").Code)
	assert.Equal(t, http.StatusForbidden, env.do("ghost", "GET", "/api/stacks", "").Code)

	t.Run("get by id", func(t *testing.T) {
		rec := env.do("admin", "GET", fmt.Sprintf("/api/stacks/%d", shop.ID), "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, "shop", body["name"])
		assert.EqualValues(t, 2, body["service_count"])
		assert.EqualValues(t, 1, body["running_count"])
		assert.Equal(t, "SECRET=shop", body["env_content"])
		ctrs := body["containers"].([]interface{})
		require.Len(t, ctrs, 2)
		first := ctrs[0].(map[string]interface{})
		assert.Equal(t, "aaaaaaaaaaaa", first["id"], "ids are shortened to 12 characters")
		assert.Equal(t, "shop-web-1", first["name"])
		assert.Equal(t, "web", first["service"])
		assert.Equal(t, "running", first["state"])

		rec = env.do("starter", "GET", fmt.Sprintf("/api/stacks/%d", shop.ID), "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, covPlatJSON(t, rec)["env_content"])

		rec = env.do("editor", "GET", fmt.Sprintf("/api/stacks/%d", idle.ID), "")
		assert.Equal(t, "SECRET=idle", covPlatJSON(t, rec)["env_content"])

		// The platform container is part of "blog" but hidden from non-admins.
		adminBlog := covPlatJSON(t, env.do("admin", "GET", fmt.Sprintf("/api/stacks/%d", blog.ID), ""))
		assert.EqualValues(t, 2, adminBlog["service_count"])
		starterBlog := covPlatJSON(t, env.do("starter", "GET", fmt.Sprintf("/api/stacks/%d", blog.ID), ""))
		assert.EqualValues(t, 1, starterBlog["service_count"], "the platform container is never disclosed to non-admins")
		assert.NotContains(t, env.do("starter", "GET", fmt.Sprintf("/api/stacks/%d", blog.ID), "").Body.String(), "lighthouse")
	})

	t.Run("get by id: errors", func(t *testing.T) {
		for _, tc := range []struct {
			who, id string
			want    int
		}{
			{"", "1", 401}, {"ghost", "1", 403}, {"plain", "1", 403},
			{"admin", "abc", 404}, {"admin", "0", 404}, {"admin", "-5", 404}, {"admin", "999999", 404},
		} {
			assert.Equal(t, tc.want, env.do(tc.who, "GET", "/api/stacks/"+tc.id, "").Code, tc.who+" "+tc.id)
		}
	})
}
