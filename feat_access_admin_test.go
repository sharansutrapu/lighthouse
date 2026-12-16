package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type accessContainersResponse struct {
	Containers []explainContainerEntry `json:"containers"`
	Truncated  bool                    `json:"truncated"`
	Partial    bool                    `json:"partial"`
	Unavail    []string                `json:"unavailable_nodes"`
}

func TestAccessContainers_PickerListsEverythingForAdministrators(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	d, cli := newAccessDocker(t)
	e := newAccessEcho(cli, registerAccessRoutes)

	list := func() accessContainersResponse {
		rec := accessCall(e, accAdmin, http.MethodGet, "/api/admin/access/containers", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out accessContainersResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out
	}

	out := list()
	byName := map[string]explainContainerEntry{}
	names := []string{}
	for _, c := range out.Containers {
		byName[c.Name] = c
		names = append(names, c.Name)
	}
	assert.Equal(t, []string{"db", "lighthouse", "secret-internal", "web"}, names, "sorted by name")
	assert.True(t, byName["lighthouse"].IsPlatform)
	assert.False(t, byName["lighthouse"].IsExcluded, "the platform container is flagged as the platform, not as excluded")
	assert.True(t, byName["secret-internal"].IsExcluded, "administrators can pick containers the platform hides")
	assert.False(t, byName["web"].IsPlatform || byName["web"].IsExcluded)
	assert.Equal(t, "nginx:alpine", byName["web"].Image)
	assert.False(t, out.Truncated)
	assert.False(t, out.Partial)

	names = nil
	for i := 0; i < maxExplainContainers+25; i++ {
		names = append(names, fmt.Sprintf("bulk-%04d", i))
	}
	d.containersJSON = simContainers(names...)
	out = list()
	assert.True(t, out.Truncated)
	assert.Len(t, out.Containers, maxExplainContainers)

	d.listFails = true
	rec := accessCall(e, accAdmin, http.MethodGet, "/api/admin/access/containers", "")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.NotContains(t, rec.Body.String(), "docker is down", "daemon errors are not echoed")

	noDocker := newAccessEcho(nil, registerAccessRoutes)
	assert.Equal(t, http.StatusServiceUnavailable, accessCall(noDocker, accAdmin, http.MethodGet, "/api/admin/access/containers", "").Code)
}

func TestAccessContainers_HubModeListsRemoteNodesAndFlagsMissingOnes(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	LighthouseMode, NodeID = "hub", "hub-node"
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers["pick-spoke"] = []map[string]interface{}{
		{"Id": "pick-r1", "Names": []interface{}{"/edge-web"}, "Image": "nginx", "State": "running"},
	}
	cluster.GlobalHub.SpokeLastSeen["pick-gone"] = time.Now()
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeContainers, "pick-spoke")
		delete(cluster.GlobalHub.SpokeLastSeen, "pick-gone")
		cluster.GlobalHub.Unlock()
	})
	_, cli := newAccessDocker(t)
	e := newAccessEcho(cli, registerAccessRoutes)

	rec := accessCall(e, accAdmin, http.MethodGet, "/api/admin/access/containers", "")
	require.Equal(t, http.StatusOK, rec.Code)
	var out accessContainersResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	var remote *explainContainerEntry
	for i := range out.Containers {
		if out.Containers[i].Name == "edge-web" {
			remote = &out.Containers[i]
		}
	}
	require.NotNil(t, remote)
	assert.True(t, remote.IsRemote)
	assert.Equal(t, "pick-spoke", remote.NodeID)
	assert.True(t, out.Partial, "a spoke that is known but disconnected means the list is incomplete")
	assert.Contains(t, out.Unavail, "pick-gone")
}

// A token can carry a stale or forged is_admin claim; every admin endpoint of
// the feature must look the account up instead of believing it.
func TestAccessAdminEndpoints_DoNotTrustTheTokenForAdminStatus(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	_, cli := newAccessDocker(t)
	require.NoError(t, db.GormDB.Create(&Project{Name: "keep-me"}).Error)
	var keep Project
	require.NoError(t, db.GormDB.Where("name = ?", "keep-me").First(&keep).Error)

	endpoints := []struct {
		name    string
		method  string
		target  string
		id      string
		body    string
		handler echo.HandlerFunc
	}{
		{"explain", http.MethodGet, "/x?user_id=1&container=web", "", "", handleGETAccessExplain(cli)},
		{"simulate", http.MethodPost, "/x", "", `{"allowed_containers":"web"}`, handlePOSTAccessSimulate(cli)},
		{"users", http.MethodGet, "/x", "", "", handleGETAccessUsers()},
		{"containers", http.MethodGet, "/x", "", "", handleGETAccessContainers(cli)},
		{"create project", http.MethodPost, "/x", "", `{"name":"forged"}`, handlePOSTProject()},
		{"update project", http.MethodPut, "/x", fmt.Sprint(keep.ID), `{"name":"forged"}`, handlePUTProject()},
		{"delete project", http.MethodDelete, "/x", fmt.Sprint(keep.ID), "", handleDELETEProject()},
		{"assignment", http.MethodPut, "/x", "", `{"kind":"container","name":"web","environment":"prod"}`, handlePUTAssignment()},
	}
	forged := []struct {
		name   string
		claims *UserClaims
		want   int
	}{
		{"restricted account claiming admin", &UserClaims{ID: accWebOnly, Username: "x", IsAdmin: true}, http.StatusForbidden},
		{"team member claiming admin", &UserClaims{ID: accTeamDB, Username: "x", IsAdmin: true}, http.StatusForbidden},
		{"unrestricted non-admin claiming admin", &UserClaims{ID: accUnbounded, Username: "x", IsAdmin: true}, http.StatusForbidden},
		{"deactivated account claiming admin", &UserClaims{ID: accInactive, Username: "x", IsAdmin: true}, http.StatusForbidden},
		{"deleted account claiming admin", &UserClaims{ID: 987654, Username: "x", IsAdmin: true}, http.StatusUnauthorized},
		{"no claims at all", nil, http.StatusUnauthorized},
	}
	for _, ep := range endpoints {
		for _, f := range forged {
			ep, f := ep, f
			t.Run(ep.name+"/"+f.name, func(t *testing.T) {
				c, rec := matrixContext(ep.method, ep.target, f.claims, ep.id, nil, ep.body)
				require.NoError(t, ep.handler(c))
				assert.Equal(t, f.want, rec.Code, rec.Body.String())
			})
		}
	}

	var after Project
	require.NoError(t, db.GormDB.First(&after, keep.ID).Error)
	assert.Equal(t, "keep-me", after.Name, "no forged request may change a project")
	var n int64
	db.GormDB.Model(&Project{}).Where("name = ?", "forged").Count(&n)
	assert.Zero(t, n)
	db.GormDB.Model(&ResourceAssignment{}).Count(&n)
	assert.Zero(t, n)

	// The real administrator is let through by the very same checks.
	c, rec := matrixContext(http.MethodGet, "/x", &UserClaims{ID: accAdmin}, "", nil, "")
	require.NoError(t, handleGETAccessUsers()(c))
	assert.Equal(t, http.StatusOK, rec.Code)
}

// Every route of the feature that is meant for administrators is mounted
// behind the same check; this walks the mounted routes so a new admin route
// that forgets the check shows up here.
func TestAccessRoutes_EveryAdminRouteRefusesNonAdministrators(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	_, cli := newAccessDocker(t)
	e := newAccessEcho(cli, registerAccessRoutes)

	adminOnly := 0
	for _, r := range e.Routes() {
		if !strings.Contains(r.Path, "/admin/access/") && !isProjectWrite(r) {
			continue
		}
		adminOnly++
		path := strings.NewReplacer(":id", "1").Replace(r.Path)
		body := ""
		if r.Method == http.MethodPost || r.Method == http.MethodPut {
			body = `{"name":"x","allowed_containers":"web","kind":"container"}`
		}
		for _, user := range []int{accWebOnly, accUnbounded, accHealth} {
			rec := accessCall(e, user, r.Method, path+"?user_id=1&container=web", body)
			assert.Equal(t, http.StatusForbidden, rec.Code, "%s %s as user %d", r.Method, r.Path, user)
		}
		assert.Equal(t, http.StatusUnauthorized, accessCall(e, 0, r.Method, path+"?user_id=1&container=web", body).Code, "%s %s without credentials", r.Method, r.Path)
	}
	assert.GreaterOrEqual(t, adminOnly, 8, "the walk found the admin routes (explain, simulate, users, containers, project writes, assignment)")
}

// The picker hands the simulator an account's current patterns, so an
// administrator can preview a change against them.
func TestAccessUsers_CarryThePatternSettingsTheSimulatorStartsFrom(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	_, cli := newAccessDocker(t)
	e := newAccessEcho(cli, registerAccessRoutes)

	rec := accessCall(e, accAdmin, http.MethodGet, "/api/admin/access/users?limit=100", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out struct {
		Users []struct {
			ID                 uint   `json:"id"`
			TeamID             *uint  `json:"team_id"`
			IsRestrictedAccess bool   `json:"is_restricted_access"`
			AllowedContainers  string `json:"allowed_containers"`
		} `json:"users"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	found := 0
	for _, u := range out.Users {
		switch u.ID {
		case accWebOnly:
			found++
			assert.Equal(t, "^web$", u.AllowedContainers)
			assert.True(t, u.IsRestrictedAccess)
			assert.Nil(t, u.TeamID)
		case accTeamDB:
			found++
			require.NotNil(t, u.TeamID)
			assert.EqualValues(t, accTeamID, *u.TeamID)
			assert.Equal(t, ".*", u.AllowedContainers)
		}
	}
	assert.Equal(t, 2, found)
	for _, secret := range []string{"password", "token", "secret"} {
		assert.NotContains(t, strings.ToLower(rec.Body.String()), secret)
	}
}

func isProjectWrite(r *echo.Route) bool {
	if !strings.HasPrefix(r.Path, "/api/projects") && r.Path != "/api/resources/assignment" {
		return false
	}
	return r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete
}
