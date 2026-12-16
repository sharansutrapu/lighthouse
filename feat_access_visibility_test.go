package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Users and teams of the access tests. The ids are unique to this feature's
// tests because the visibility-pattern cache is keyed by user id.
const (
	accAdmin      = 9201
	accWebOnly    = 9202 // ^web$
	accTeamDB     = 9203 // own ".*" is replaced by the team's ^db$
	accUnbounded  = 9204 // restricted flag off, no team: sees everything
	accMatchAll   = 9205 // restricted with ".*"
	accHealth     = 9206 // ^web$ + can_view_system_health
	accTeamHealth = 9207 // ^web$, health permission comes from the team
	accNoPatterns = 9208 // restricted without any pattern
	accInactive   = 9209
	accTeamID     = 9301
	accHealthTeam = 9302
)

// seedAccessUser stores a user with exactly the flags given. GORM replaces a
// zero bool or empty string with the column default on Create, so the values
// that matter are written again afterwards.
func seedAccessUser(t *testing.T, u db.User) {
	t.Helper()
	if u.Username == "" {
		u.Username = fmt.Sprintf("acc-user-%d", u.ID)
	}
	if u.Email == "" {
		u.Email = fmt.Sprintf("acc-user-%d@test", u.ID)
	}
	restricted, allowed, active := u.IsRestrictedAccess, u.AllowedContainers, u.IsActive
	require.NoError(t, db.GormDB.Create(&u).Error)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", u.ID).Updates(map[string]interface{}{
		"is_restricted_access": restricted, "allowed_containers": allowed, "is_active": active,
		"password_changed": true, "password_version": 1,
	}).Error)
}

// setupAccessDB creates the users every access test uses.
func setupAccessDB(t *testing.T) {
	t.Helper()
	require.NoError(t, db.InitDB(":memory:"))
	require.NoError(t, db.GormDB.Create(&db.Team{ID: accTeamID, Name: "db-team", AllowedContainers: "^db$"}).Error)
	require.NoError(t, db.GormDB.Create(&db.Team{ID: accHealthTeam, Name: "sre", AllowedContainers: "^web$", CanViewSystemHealth: true}).Error)
	teamID, healthTeamID := uint(accTeamID), uint(accHealthTeam)

	seedAccessUser(t, db.User{ID: accAdmin, IsAdmin: true, IsActive: true, CanStart: true, CanStop: true, CanRestart: true, CanDelete: true, CanShell: true})
	seedAccessUser(t, db.User{ID: accWebOnly, IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^web$"})
	seedAccessUser(t, db.User{ID: accTeamDB, IsActive: true, IsRestrictedAccess: true, AllowedContainers: ".*", TeamID: &teamID})
	seedAccessUser(t, db.User{ID: accUnbounded, IsActive: true, IsRestrictedAccess: false, AllowedContainers: ".*"})
	seedAccessUser(t, db.User{ID: accMatchAll, IsActive: true, IsRestrictedAccess: true, AllowedContainers: ".*"})
	seedAccessUser(t, db.User{ID: accHealth, IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^web$", CanViewSystemHealth: true})
	seedAccessUser(t, db.User{ID: accTeamHealth, IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^web$", TeamID: &healthTeamID})
	seedAccessUser(t, db.User{ID: accNoPatterns, IsActive: true, IsRestrictedAccess: true, AllowedContainers: ""})
	seedAccessUser(t, db.User{ID: accInactive, IsActive: false, IsRestrictedAccess: true, AllowedContainers: "^web$"})
	patternGeneration.Add(1)
}

// newAccessEcho mounts routes on an /api group whose middleware behaves like the
// production one: the caller is named by the X-Test-User header and their
// permissions are re-read from the database before the handler runs.
func newAccessEcho(cli *client.Client, register ...func(*echo.Group, *client.Client)) *echo.Echo {
	e := echo.New()
	g := e.Group("/api")
	g.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if raw := c.Request().Header.Get("X-Test-User"); raw != "" {
				id, _ := strconv.Atoi(raw)
				claims := &UserClaims{ID: id}
				if err := refreshClaimsFromDBOpts(claims, false); err != nil {
					return c.JSON(http.StatusForbidden, map[string]string{"error": err.Error()})
				}
				c.Set("user", jwt.NewWithClaims(jwt.SigningMethodHS256, claims))
			}
			return next(c)
		}
	})
	for _, r := range register {
		r(g, cli)
	}
	return e
}

// accessCall performs one request as userID (0 = no credentials).
func accessCall(e *echo.Echo, userID int, method, path, body string) *httptest.ResponseRecorder {
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	}
	if userID != 0 {
		req.Header.Set("X-Test-User", strconv.Itoa(userID))
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

// accessDocker is a mocked daemon with four workloads (web, db, the LightHouse
// platform container and an EXCLUDE_CONTAINERS one), each with its own image,
// volume and network, plus an unused image, volume and network.
type accessDocker struct {
	mu             sync.Mutex
	calls          []string
	containersJSON string // overrides accessContainersJSON when set
	listFails      bool
	failImages     bool
	updatedPath    []string
	extra          func(req *http.Request) (*http.Response, error)
}

const accessContainersJSON = `[
 {"Id":"webid0000001","Names":["/web"],"Image":"nginx:alpine","ImageID":"sha256:aaaa","State":"running","Status":"Up",
  "Labels":{"com.docker.compose.project":"shop","lighthouse.env":"prod"},
  "Mounts":[{"Type":"volume","Name":"web-data","Destination":"/data"},{"Type":"bind","Source":"/etc","Destination":"/etc"}],
  "NetworkSettings":{"Networks":{"web-net":{"NetworkID":"net-web"},"bridge":{"NetworkID":"net-bridge"}}}},
 {"Id":"dbid00000002","Names":["/db"],"Image":"postgres:16","ImageID":"sha256:bbbb","State":"running","Status":"Up",
  "Labels":{"com.docker.compose.project":"shop"},
  "Mounts":[{"Type":"volume","Name":"db-data","Destination":"/var/lib/postgresql"}],
  "NetworkSettings":{"Networks":{"db-net":{"NetworkID":"net-db"}}}},
 {"Id":"lhid00000003","Names":["/lighthouse"],"Image":"lighthouse:latest","ImageID":"sha256:cccc","State":"running","Status":"Up",
  "Mounts":[{"Type":"volume","Name":"lh-data","Destination":"/app/data"}],
  "NetworkSettings":{"Networks":{"lh-net":{"NetworkID":"net-lh"}}}},
 {"Id":"sctid0000004","Names":["/secret-internal"],"Image":"vault:1","ImageID":"sha256:dddd","State":"exited","Status":"Exited",
  "Mounts":[{"Type":"volume","Name":"secret-vol","Destination":"/vault"}],
  "NetworkSettings":{"Networks":{"secret-net":{"NetworkID":"net-secret"}}}}
]`

const accessImagesJSON = `[
 {"Id":"sha256:aaaa","RepoTags":["nginx:alpine"],"RepoDigests":[],"Containers":2,"Size":10},
 {"Id":"sha256:bbbb","RepoTags":["postgres:16"],"RepoDigests":[],"Containers":3,"Size":20},
 {"Id":"sha256:cccc","RepoTags":["lighthouse:latest"],"RepoDigests":[],"Containers":1,"Size":30},
 {"Id":"sha256:dddd","RepoTags":["vault:1"],"RepoDigests":[],"Containers":1,"Size":40},
 {"Id":"sha256:eeee","RepoTags":["orphan:1"],"RepoDigests":[],"Containers":0,"Size":50},
 {"Id":"sha256:ffff","RepoTags":[],"RepoDigests":[],"Containers":-1,"Size":60}
]`

const accessVolumesJSON = `{"Volumes":[
 {"Name":"web-data","Driver":"local","UsageData":{"RefCount":3,"Size":10}},
 {"Name":"db-data","Driver":"local","UsageData":{"RefCount":1,"Size":20}},
 {"Name":"lh-data","Driver":"local"},
 {"Name":"secret-vol","Driver":"local"},
 {"Name":"orphan-vol","Driver":"local"}
],"Warnings":["volume secret-vol is shared with a container you cannot see"]}`

const accessNetworksJSON = `[
 {"Name":"bridge","Id":"net-bridge"},{"Name":"host","Id":"net-host"},{"Name":"none","Id":"net-none"},
 {"Name":"web-net","Id":"net-web"},{"Name":"db-net","Id":"net-db"},{"Name":"lh-net","Id":"net-lh"},
 {"Name":"secret-net","Id":"net-secret"},{"Name":"orphan-net","Id":"net-orphan"}
]`

func (d *accessDocker) handler(req *http.Request) (*http.Response, error) {
	d.mu.Lock()
	d.calls = append(d.calls, req.Method+" "+req.URL.Path)
	d.mu.Unlock()
	p := req.URL.Path
	if d.extra != nil {
		if resp, err := d.extra(req); resp != nil || err != nil {
			return resp, err
		}
	}
	switch {
	case req.Method == http.MethodGet && strings.HasSuffix(p, "/containers/json"):
		if d.listFails {
			return nil, errors.New("docker is down")
		}
		if d.containersJSON != "" {
			return makeResponse(http.StatusOK, d.containersJSON), nil
		}
		return makeResponse(http.StatusOK, accessContainersJSON), nil
	case req.Method == http.MethodGet && strings.HasSuffix(p, "/images/json"):
		if d.failImages {
			return nil, errors.New("image list failed")
		}
		return makeResponse(http.StatusOK, accessImagesJSON), nil
	case req.Method == http.MethodGet && strings.HasSuffix(p, "/volumes"):
		return makeResponse(http.StatusOK, accessVolumesJSON), nil
	case req.Method == http.MethodGet && strings.HasSuffix(p, "/networks"):
		return makeResponse(http.StatusOK, accessNetworksJSON), nil
	case req.Method == http.MethodGet && strings.HasSuffix(p, "/system/df"):
		return makeResponse(http.StatusOK, `{"LayersSize":100,"Images":[],"Containers":[],"Volumes":[],"BuildCache":[]}`), nil
	}
	return makeResponse(http.StatusNotFound, `{"message":"not mocked: `+req.Method+" "+p+`"}`), nil
}

func newAccessDocker(t *testing.T) (*accessDocker, *client.Client) {
	d := &accessDocker{}
	return d, mockDockerClientWithRoundTripper(t, d.handler)
}

func (d *accessDocker) sawCall(prefix string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.calls {
		if strings.Contains(c, prefix) {
			return true
		}
	}
	return false
}

// accessEnv pins the server-wide settings the visibility tests depend on.
func accessEnv(t *testing.T) {
	t.Helper()
	setMCPGlobals(t, true, true, true, true)
	prevRestart, prevMode, prevNode := CanRestart, LighthouseMode, NodeID
	CanRestart, LighthouseMode, NodeID = true, "standalone", "local-node"
	excludedContainerNames = []string{"secret-internal"}
	t.Cleanup(func() { CanRestart, LighthouseMode, NodeID = prevRestart, prevMode, prevNode })
}

func decodeItems(t *testing.T, body []byte) []map[string]interface{} {
	t.Helper()
	var wrapped struct {
		Items []map[string]interface{} `json:"Items"`
	}
	if err := json.Unmarshal(body, &wrapped); err == nil && wrapped.Items != nil {
		return wrapped.Items
	}
	var flat []map[string]interface{}
	require.NoError(t, json.Unmarshal(body, &flat), string(body))
	return flat
}

func namesOf(items []map[string]interface{}, key string) []string {
	names := []string{}
	for _, item := range items {
		if v, ok := item[key].(string); ok {
			names = append(names, v)
		}
	}
	return names
}

func imageTags(items []map[string]interface{}) []string {
	tags := []string{}
	for _, item := range items {
		if list, ok := item["RepoTags"].([]interface{}); ok && len(list) > 0 {
			tags = append(tags, list[0].(string))
		} else {
			tags = append(tags, item["Id"].(string))
		}
	}
	return tags
}

// S-17: image, volume and network lists used to show every workload on the host
// to any signed-in user.
func TestResourceLists_AreScopedToVisibleContainers(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	_, cli := newAccessDocker(t)
	e := newAccessEcho(cli, RegisterImageRoutes, RegisterVolumeRoutes, RegisterNetworkRoutes)

	builtin := []string{"bridge", "host", "none"}
	tests := []struct {
		name     string
		user     int
		images   []string
		volumes  []string
		networks []string
		webUsers float64 // reported container count of nginx:alpine, -1 = not asserted
	}{
		{"admin sees everything", accAdmin,
			[]string{"nginx:alpine", "postgres:16", "lighthouse:latest", "vault:1", "orphan:1", "sha256:ffff"},
			[]string{"web-data", "db-data", "lh-data", "secret-vol", "orphan-vol"},
			[]string{"bridge", "host", "none", "web-net", "db-net", "lh-net", "secret-net", "orphan-net"}, 2},
		{"web-only user", accWebOnly,
			[]string{"nginx:alpine"}, []string{"web-data"}, append([]string{"web-net"}, builtin...), 1},
		{"team-granted pattern", accTeamDB,
			[]string{"postgres:16"}, []string{"db-data"}, append([]string{"db-net"}, builtin...), -1},
		{"unrestricted non-admin never sees platform, excluded or unused resources", accUnbounded,
			[]string{"nginx:alpine", "postgres:16"}, []string{"web-data", "db-data"}, append([]string{"web-net", "db-net"}, builtin...), 1},
		{"restricted .* matches the platform and excluded containers but still not their resources", accMatchAll,
			[]string{"nginx:alpine", "postgres:16"}, []string{"web-data", "db-data"}, append([]string{"web-net", "db-net"}, builtin...), 1},
		{"no patterns sees nothing but the built-in networks", accNoPatterns,
			[]string{}, []string{}, builtin, -1},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			images := accessCall(e, tc.user, http.MethodGet, "/api/images", "")
			require.Equal(t, http.StatusOK, images.Code, images.Body.String())
			imageItems := decodeItems(t, images.Body.Bytes())
			assert.ElementsMatch(t, tc.images, imageTags(imageItems))
			if tc.webUsers >= 0 {
				for _, item := range imageItems {
					if tags, _ := item["RepoTags"].([]interface{}); len(tags) > 0 && tags[0] == "nginx:alpine" {
						assert.Equal(t, tc.webUsers, item["Containers"], "container count must only count visible containers")
					}
				}
			}

			volumes := accessCall(e, tc.user, http.MethodGet, "/api/volumes", "")
			require.Equal(t, http.StatusOK, volumes.Code, volumes.Body.String())
			assert.ElementsMatch(t, tc.volumes, namesOf(decodeItems(t, volumes.Body.Bytes()), "Name"))

			networks := accessCall(e, tc.user, http.MethodGet, "/api/networks", "")
			require.Equal(t, http.StatusOK, networks.Code, networks.Body.String())
			assert.ElementsMatch(t, tc.networks, namesOf(decodeItems(t, networks.Body.Bytes()), "Name"))
		})
	}
}

func TestResourceLists_RestrictedResponsesLeakNothing(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	_, cli := newAccessDocker(t)
	e := newAccessEcho(cli, RegisterImageRoutes, RegisterVolumeRoutes, RegisterNetworkRoutes)

	for _, path := range []string{"/api/images", "/api/volumes", "/api/networks"} {
		body := accessCall(e, accWebOnly, http.MethodGet, path, "").Body.String()
		for _, hidden := range []string{"postgres", "db-data", "db-net", "lighthouse", "lh-data", "lh-net", "vault", "secret", "orphan", "sha256:ffff", "shared with a container"} {
			assert.NotContains(t, body, hidden, "%s leaked %q to a restricted user", path, hidden)
		}
	}

	var volumes struct {
		Items []struct {
			Name      string
			UsageData *struct{ RefCount int64 }
		}
		Warnings []string
	}
	require.NoError(t, json.Unmarshal(accessCall(e, accWebOnly, http.MethodGet, "/api/volumes", "").Body.Bytes(), &volumes))
	require.Len(t, volumes.Items, 1)
	assert.Nil(t, volumes.Items[0].UsageData, "reference counts include hidden containers")
	assert.Empty(t, volumes.Warnings)
}

func TestResourceLists_AdminShapeAndCountsAreUnchanged(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	_, cli := newAccessDocker(t)
	e := newAccessEcho(cli, RegisterImageRoutes, RegisterVolumeRoutes, RegisterNetworkRoutes)

	var images struct {
		Items []struct {
			ID         string `json:"Id"`
			Containers int64
		}
	}
	rec := accessCall(e, accAdmin, http.MethodGet, "/api/images", "")
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &images), "standalone responses keep the {Items: [...]} shape")
	require.Len(t, images.Items, 6)
	assert.Equal(t, int64(2), images.Items[0].Containers)
	assert.Equal(t, int64(3), images.Items[1].Containers)
	assert.Equal(t, int64(-1), images.Items[5].Containers)

	var volumes struct {
		Items    []struct{ Name string }
		Warnings []string
	}
	require.NoError(t, json.Unmarshal(accessCall(e, accAdmin, http.MethodGet, "/api/volumes", "").Body.Bytes(), &volumes))
	assert.Len(t, volumes.Items, 5)
	assert.Len(t, volumes.Warnings, 1)
}

func TestResourceLists_FailClosed(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	d, cli := newAccessDocker(t)
	e := newAccessEcho(cli, RegisterImageRoutes, RegisterVolumeRoutes, RegisterNetworkRoutes, RegisterUpdateRoutes, RegisterSystemPruneRoutes)

	for _, path := range []string{"/api/images", "/api/volumes", "/api/networks", "/api/updates/check", "/api/updates/history", "/api/system/df"} {
		rec := accessCall(e, 0, http.MethodGet, path, "")
		assert.Equal(t, http.StatusUnauthorized, rec.Code, path)
	}
	assert.False(t, d.sawCall("/images/json"), "an unauthenticated request must not reach Docker")

	d.listFails = true
	for _, path := range []string{"/api/images", "/api/volumes", "/api/networks"} {
		rec := accessCall(e, accWebOnly, http.MethodGet, path, "")
		assert.Equal(t, http.StatusInternalServerError, rec.Code, "%s must not guess when visibility cannot be determined", path)
		assert.NotContains(t, rec.Body.String(), "web-data")
	}
	rec := accessCall(e, accAdmin, http.MethodGet, "/api/networks", "")
	assert.Equal(t, http.StatusOK, rec.Code, "administrators need no container inventory")

	assert.Equal(t, http.StatusForbidden, accessCall(e, accInactive, http.MethodGet, "/api/images", "").Code, "deactivated accounts are refused by the session middleware")
}

func TestUpdateCheck_OnlyListsVisibleContainers(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	_, cli := newAccessDocker(t)
	e := newAccessEcho(cli, RegisterUpdateRoutes)

	names := func(user int) []string {
		rec := accessCall(e, user, http.MethodGet, "/api/updates/check", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var items []UpdateCheckItem
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &items))
		out := []string{}
		for _, item := range items {
			out = append(out, item.ContainerName)
		}
		return out
	}
	assert.ElementsMatch(t, []string{"web", "db", "secret-internal"}, names(accAdmin), "admins keep the existing list (which already skips the platform container)")
	assert.Equal(t, []string{"web"}, names(accWebOnly))
	assert.Equal(t, []string{"db"}, names(accTeamDB))
	assert.ElementsMatch(t, []string{"web", "db"}, names(accMatchAll), "platform and excluded containers are never listed for non-admins")
	assert.Empty(t, names(accNoPatterns))
}

func TestUpdateHistory_OnlyShowsVisibleContainers(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	_, cli := newAccessDocker(t)
	e := newAccessEcho(cli, RegisterUpdateRoutes)

	base := time.Now().Add(-time.Hour)
	var rows []db.UpdateRollbackLog
	// 250 rows of a hidden container sit between the platform/excluded rows
	// (newest) and the caller's own (oldest): a restricted caller must still get
	// their own, and nobody but an admin may get the others.
	for i := 0; i < 250; i++ {
		rows = append(rows, db.UpdateRollbackLog{ContainerName: "db", Status: "success", Message: "db update", Timestamp: base.Add(time.Duration(i+10) * time.Second)})
	}
	rows = append(rows,
		db.UpdateRollbackLog{ContainerName: "web", Status: "success", Message: "web update", Timestamp: base.Add(2 * time.Second)},
		db.UpdateRollbackLog{ContainerName: "web", Status: "rolled_back", Message: "web rollback", Timestamp: base.Add(time.Second)},
		db.UpdateRollbackLog{ContainerName: "lighthouse", Status: "success", Message: "platform", Timestamp: base.Add(1000 * time.Second)},
		db.UpdateRollbackLog{ContainerName: "secret-internal", Status: "success", Message: "excluded", Timestamp: base.Add(1001 * time.Second)},
	)
	require.NoError(t, db.GormDB.CreateInBatches(&rows, 100).Error)

	history := func(user int) []db.UpdateRollbackLog {
		rec := accessCall(e, user, http.MethodGet, "/api/updates/history", "")
		require.Equal(t, http.StatusOK, rec.Code)
		var out []db.UpdateRollbackLog
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out
	}

	web := history(accWebOnly)
	require.Len(t, web, 2)
	assert.Equal(t, "web update", web[0].Message)
	assert.Equal(t, "web rollback", web[1].Message)

	admin := history(accAdmin)
	assert.Len(t, admin, 100, "admins still get the latest 100 of everything")
	assert.Equal(t, "excluded", admin[0].Message)
	assert.Equal(t, "platform", admin[1].Message)

	matchAll := history(accMatchAll)
	assert.Len(t, matchAll, 100)
	for _, row := range matchAll {
		assert.Equal(t, "db update", row.Message, "platform and excluded containers must not appear for a non-admin")
	}
	assert.Empty(t, history(accNoPatterns))
	empty := accessCall(e, accNoPatterns, http.MethodGet, "/api/updates/history", "")
	assert.JSONEq(t, `[]`, empty.Body.String())
}

func TestSystemDF_NeedsHealthPermission(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	_, cli := newAccessDocker(t)
	e := newAccessEcho(cli, RegisterSystemPruneRoutes)

	tests := []struct {
		name string
		user int
		want int
	}{
		{"anonymous", 0, http.StatusUnauthorized},
		{"restricted user without the permission", accWebOnly, http.StatusForbidden},
		{"user with can_view_system_health", accHealth, http.StatusOK},
		{"permission granted by the team", accTeamHealth, http.StatusOK},
		{"administrator", accAdmin, http.StatusOK},
		{"deactivated account", accInactive, http.StatusForbidden},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			rec := accessCall(e, tc.user, http.MethodGet, "/api/system/df", "")
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			if tc.want != http.StatusOK {
				assert.NotContains(t, rec.Body.String(), "layers_size")
			}
		})
	}
}

// Hub mode: remote items are filtered by the visibility of the containers on
// the node that owns them, and nodes whose containers are unknown are reported.
func TestResourceLists_HubModeFiltersRemoteItemsPerNode(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	configureResourceSpoke(t, map[string]json.RawMessage{
		"list_images": json.RawMessage(`{"Items":[
			{"Id":"sha256:r1","RepoTags":["redis:7"],"Containers":4},
			{"Id":"sha256:r2","RepoTags":["mysql:8"],"Containers":1},
			{"Id":"sha256:aaaa","RepoTags":["nginx:alpine"],"Containers":9}]}`),
		"list_volumes":  json.RawMessage(`{"Volumes":[{"Name":"r-data"},{"Name":"hidden-vol"},{"Name":"web-data"}]}`),
		"list_networks": json.RawMessage(`[{"Name":"r-net","Id":"net-r"},{"Name":"hidden-net","Id":"net-h"},{"Name":"bridge","Id":"remote-bridge"},{"Name":"web-net","Id":"net-web"}]`),
	})
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers["resource-spoke"] = []map[string]interface{}{
		{"Id": "r-cache", "Names": []interface{}{"/cache"}, "Image": "redis:7", "ImageID": "sha256:r1", "State": "running",
			"Mounts":          []interface{}{map[string]interface{}{"Type": "volume", "Name": "r-data"}},
			"NetworkSettings": map[string]interface{}{"Networks": map[string]interface{}{"r-net": map[string]interface{}{"NetworkID": "net-r"}}}},
		{"Id": "r-secret", "Names": []interface{}{"/billing"}, "Image": "mysql:8", "ImageID": "sha256:r2", "State": "running",
			"Mounts":          []interface{}{map[string]interface{}{"Type": "volume", "Name": "hidden-vol"}},
			"NetworkSettings": map[string]interface{}{"Networks": map[string]interface{}{"hidden-net": map[string]interface{}{"NetworkID": "net-h"}}}},
	}
	cluster.GlobalHub.SpokeLastSeen["gone-spoke"] = time.Now()
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeContainers, "resource-spoke")
		delete(cluster.GlobalHub.SpokeLastSeen, "gone-spoke")
		cluster.GlobalHub.Unlock()
	})
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", accWebOnly).Update("allowed_containers", "^(web|cache)$").Error)
	patternGeneration.Add(1)

	_, cli := newAccessDocker(t)
	e := newAccessEcho(cli, RegisterImageRoutes, RegisterVolumeRoutes, RegisterNetworkRoutes)

	rec := accessCall(e, accWebOnly, http.MethodGet, "/api/images", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	items := decodeItems(t, rec.Body.Bytes())
	got := map[string]string{}
	for _, item := range items {
		got[imageTags([]map[string]interface{}{item})[0]] = fmt.Sprint(item["node_id"])
	}
	assert.Equal(t, map[string]string{"nginx:alpine": "hub-node", "redis:7": "resource-spoke"}, got,
		"the same image name on a node where no visible container runs it stays hidden")
	assert.NotContains(t, rec.Body.String(), "mysql")
	assert.Contains(t, rec.Header().Get(unavailableNodesHeader), "gone-spoke", "a disconnected spoke means the list may be incomplete")

	for _, item := range items {
		if item["node_id"] == "resource-spoke" {
			assert.EqualValues(t, 1, item["Containers"])
		}
	}

	vols := namesOf(decodeItems(t, accessCall(e, accWebOnly, http.MethodGet, "/api/volumes", "").Body.Bytes()), "Name")
	assert.ElementsMatch(t, []string{"web-data", "r-data"}, vols)

	nets := decodeItems(t, accessCall(e, accWebOnly, http.MethodGet, "/api/networks", "").Body.Bytes())
	netKeys := []string{}
	for _, n := range nets {
		netKeys = append(netKeys, fmt.Sprintf("%v@%v", n["Name"], n["node_id"]))
	}
	assert.ElementsMatch(t, []string{"web-net@hub-node", "bridge@hub-node", "host@hub-node", "none@hub-node", "bridge@resource-spoke", "r-net@resource-spoke"}, netKeys)

	all := decodeItems(t, accessCall(e, accAdmin, http.MethodGet, "/api/images", "").Body.Bytes())
	assert.Len(t, all, 9, "administrators still see every image on every node")
}

func TestCollectContainers_HubModeSurvivesLocalFailure(t *testing.T) {
	accessEnv(t)
	LighthouseMode = "hub"
	NodeID = "hub-node"
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers["inv-spoke"] = []map[string]interface{}{{"Id": "x1", "Names": []interface{}{"/remote-one"}, "Image": "alpine"}, {"bogus": true}}
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeContainers, "inv-spoke")
		cluster.GlobalHub.Unlock()
	})

	d, cli := newAccessDocker(t)
	d.listFails = true
	containers, unavailable, err := collectContainers(t.Context(), cli)
	require.NoError(t, err)
	assert.Equal(t, []string{"hub-node"}, unavailable)
	require.Len(t, containers, 1)
	assert.Equal(t, "remote-one", containers[0].Name)
	assert.True(t, containers[0].Remote)

	LighthouseMode = "standalone"
	_, _, err = collectContainers(t.Context(), cli)
	assert.Error(t, err, "outside hub mode a failing daemon is an error")
	_, _, err = collectContainers(t.Context(), nil)
	assert.ErrorIs(t, err, errDockerUnavailable)
}
