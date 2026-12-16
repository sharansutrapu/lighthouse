package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func composeContainerJSON(id int, name, project string) string {
	return fmt.Sprintf(`{"Id":"a1b2c3d4%04d","Names":["/%s"],"Image":"img:%d","State":"running","Labels":{"com.docker.compose.project":%q}}`, id, name, id, project)
}

func projectNames(t *testing.T) map[string]Project {
	t.Helper()
	var rows []Project
	require.NoError(t, db.GormDB.Find(&rows).Error)
	out := map[string]Project{}
	for _, p := range rows {
		out[p.Name] = p
	}
	return out
}

func TestDiscoverProjects_CreatesOnlyMissingProjectsAndKeepsHumanEdits(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	d, cli := newAccessDocker(t)
	d.containersJSON = `[` + strings.Join([]string{
		composeContainerJSON(1, "shop-web", "shop"),
		composeContainerJSON(2, "shop-db", "SHOP"),
		composeContainerJSON(3, "pay-api", "payments"),
		composeContainerJSON(4, "lighthouse", "lighthouse"),
		composeContainerJSON(5, "secret-internal", "vaultproj"),
		composeContainerJSON(6, "weird", "<script>alert(1)</script>"),
		composeContainerJSON(7, "toolong", strings.Repeat("p", 80)),
		`{"Id":"a1b2c3d40008","Names":["/labelled"],"Image":"img","State":"running","Labels":{"lighthouse.project":"Label-Defined"}}`,
		`{"Id":"a1b2c3d40009","Names":["/bare"],"Image":"img","State":"running"}`,
	}, ",") + `]`
	require.NoError(t, db.GormDB.Create(&Project{Name: "shop", Description: "keep me", Tier: "high", AutoDiscovered: false}).Error)

	created, err := discoverProjects(t.Context(), cli)
	require.NoError(t, err)
	assert.Equal(t, 2, created)
	projects := projectNames(t)
	assert.Len(t, projects, 3)
	assert.True(t, projects["payments"].AutoDiscovered, "a discovered project is marked as such")
	assert.True(t, projects["Label-Defined"].AutoDiscovered, "lighthouse.project names a project too")
	assert.Equal(t, "keep me", projects["shop"].Description, "discovery never overwrites a human's project")
	assert.Equal(t, "high", projects["shop"].Tier)
	assert.False(t, projects["shop"].AutoDiscovered)
	for _, absent := range []string{"lighthouse", "vaultproj", "<script>alert(1)</script>", "SHOP"} {
		assert.NotContains(t, projects, absent)
	}

	created, err = discoverProjects(t.Context(), cli)
	require.NoError(t, err)
	assert.Zero(t, created, "a second pass finds nothing new")
}

func TestDiscoverProjects_RespectsDeletionsAndLimits(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	d, cli := newAccessDocker(t)
	var containers []string
	for i := 0; i < 80; i++ {
		containers = append(containers, composeContainerJSON(i, fmt.Sprintf("svc-%d", i), fmt.Sprintf("proj-%02d", i)))
	}
	d.containersJSON = `[` + strings.Join(containers, ",") + `]`

	created, err := discoverProjects(t.Context(), cli)
	require.NoError(t, err)
	assert.Equal(t, maxNewProjectsPerRun, created, "one pass is bounded")
	created, err = discoverProjects(t.Context(), cli)
	require.NoError(t, err)
	assert.Equal(t, 30, created)
	assert.Len(t, projectNames(t), 80)

	// A deleted project is not brought back while its containers keep the label.
	e := newAccessEcho(cli, registerAccessRoutes)
	victim := projectNames(t)["proj-07"]
	require.Equal(t, http.StatusNoContent, accessCall(e, accAdmin, http.MethodDelete, fmt.Sprintf("/api/projects/%d", victim.ID), "").Code)
	created, _ = discoverProjects(t.Context(), cli)
	assert.Zero(t, created)
	assert.NotContains(t, projectNames(t), "proj-07")

	// Creating it again by hand clears the memory, so a later delete is remembered afresh.
	require.Equal(t, http.StatusCreated, accessCall(e, accAdmin, http.MethodPost, "/api/projects", `{"name":"Proj-07"}`).Code)
	assert.NotContains(t, ignoredProjectNames(), "proj-07")

	// The overall project limit holds.
	require.NoError(t, db.GormDB.Where("1 = 1").Delete(&Project{}).Error)
	var filler []Project
	for i := 0; i < maxProjects-10; i++ {
		filler = append(filler, Project{Name: fmt.Sprintf("filler-%d", i)})
	}
	require.NoError(t, db.GormDB.CreateInBatches(&filler, 100).Error)
	require.NoError(t, SetFeatureSettingJSON(settingIgnoredProjects, []string{}))
	created, err = discoverProjects(t.Context(), cli)
	require.NoError(t, err)
	assert.Equal(t, 10, created)
	var total int64
	db.GormDB.Model(&Project{}).Count(&total)
	assert.EqualValues(t, maxProjects, total)
}

func TestDiscoverProjects_SeesRemoteContainersAndSurvivesFailures(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	LighthouseMode = "hub"
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers["disc-spoke"] = []map[string]interface{}{
		{"Id": "remote0000001", "Names": []interface{}{"/r-web"}, "Image": "nginx", "Labels": map[string]interface{}{"com.docker.compose.project": "remote-proj"}},
		{"Id": "remote0000002", "Names": []interface{}{"/lighthouse"}, "Image": "lighthouse", "Labels": map[string]interface{}{"com.docker.compose.project": "remote-platform"}},
	}
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeContainers, "disc-spoke")
		cluster.GlobalHub.Unlock()
	})
	d, cli := newAccessDocker(t)
	d.containersJSON = `[` + composeContainerJSON(1, "local-web", "local-proj") + `]`

	created, err := discoverProjects(t.Context(), cli)
	require.NoError(t, err)
	assert.Equal(t, 2, created)
	assert.Contains(t, projectNames(t), "remote-proj")
	assert.NotContains(t, projectNames(t), "remote-platform", "a platform container on a spoke is never advertised either")

	LighthouseMode = "standalone"
	d.listFails = true
	_, err = discoverProjects(t.Context(), cli)
	assert.Error(t, err, "a failing daemon skips the pass")
	assert.NotPanics(t, func() { discoverProjectsSafely(t.Context(), cli) })
	assert.NotPanics(t, func() { discoverProjectsSafely(t.Context(), nil) })

	panicking := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) { panic("daemon exploded") })
	assert.NotPanics(t, func() { discoverProjectsSafely(t.Context(), panicking) }, "a crash costs one pass, not the worker")
}

func TestRunAccessDiscovery_LoopsAndStopsWithItsContext(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	previous := discoveryInterval
	discoveryInterval = 15 * time.Millisecond
	t.Cleanup(func() { discoveryInterval = previous })

	var lists atomic.Int32
	counting := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/containers/json") {
			lists.Add(1)
			return makeResponse(http.StatusOK, `[`+composeContainerJSON(1, "loop-web", "loop-proj")+`]`), nil
		}
		return makeResponse(http.StatusNotFound, `{}`), nil
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		runAccessDiscovery(ctx, counting)
		close(done)
	}()
	require.Eventually(t, func() bool { return lists.Load() >= 3 }, 3*time.Second, 10*time.Millisecond, "the worker must keep polling")
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the worker must return when its context is cancelled")
	}
	assert.Contains(t, projectNames(t), "loop-proj")
}

// seedAssignment stores an assignment that was last edited updatedAgo ago and,
// when seenAgo is set, last found by discovery seenAgo ago.
func seedAssignment(t *testing.T, a ResourceAssignment, updatedAgo, seenAgo time.Duration) {
	t.Helper()
	require.NoError(t, db.GormDB.Create(&a).Error)
	require.NoError(t, db.GormDB.Model(&ResourceAssignment{}).Where("id = ?", a.ID).UpdateColumn("updated_at", time.Now().Add(-updatedAgo)).Error)
	if seenAgo > 0 {
		require.NoError(t, db.GormDB.Model(&ResourceAssignment{}).Where("id = ?", a.ID).UpdateColumn("last_seen_at", time.Now().Add(-seenAgo)).Error)
	}
}

func assignmentNames(t *testing.T) []string {
	t.Helper()
	var rows []ResourceAssignment
	require.NoError(t, db.GormDB.Find(&rows).Error)
	names := []string{}
	for _, a := range rows {
		names = append(names, a.Name)
	}
	return names
}

func TestRefreshAssignments_ExpireOnlyContainersAndStacksGoneForLong(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	day := 24 * time.Hour
	seedAssignment(t, ResourceAssignment{Kind: kindContainer, Name: "alive", Environment: "prod"}, 200*day, 0)
	seedAssignment(t, ResourceAssignment{Kind: kindContainer, Name: "gone-old", Environment: "prod"}, 100*day, 0)
	seedAssignment(t, ResourceAssignment{Kind: kindContainer, Name: "gone-recent", Environment: "prod"}, 10*day, 0)
	seedAssignment(t, ResourceAssignment{Kind: kindContainer, Name: "gone-but-seen", Environment: "prod"}, 300*day, 2*day)
	seedAssignment(t, ResourceAssignment{Kind: kindContainer, Name: "wrong-node", NodeID: "n1", Environment: "prod"}, 100*day, 0)
	seedAssignment(t, ResourceAssignment{Kind: kindStack, Name: "Shop", Environment: "prod"}, 100*day, 0)
	seedAssignment(t, ResourceAssignment{Kind: kindStack, Name: "old-stack", Environment: "prod"}, 100*day, 0)
	seedAssignment(t, ResourceAssignment{Kind: kindVolume, Name: "old-vol", Environment: "prod"}, 400*day, 0)

	containers := []accessContainer{
		{Name: "alive", NodeID: "n2"},
		{Name: "wrong-node", NodeID: "n2"},
		{Name: "shop-web", NodeID: "n2", Labels: map[string]string{labelComposeProject: "shop"}},
	}
	now := time.Now()
	require.NoError(t, refreshAssignments(containers, now))

	assert.ElementsMatch(t, []string{"alive", "gone-recent", "gone-but-seen", "Shop", "old-vol"}, assignmentNames(t),
		"only container and stack assignments that have been gone for over the retention period expire")

	var alive ResourceAssignment
	require.NoError(t, db.GormDB.Where("name = ?", "alive").First(&alive).Error)
	require.NotNil(t, alive.LastSeenAt)
	assert.WithinDuration(t, now, *alive.LastSeenAt, time.Minute)
	assert.Greater(t, time.Since(alive.UpdatedAt), 190*day, "stamping a live assignment must not look like an edit")

	var expired int64
	db.GormDB.Model(&db.AuditLog{}).Where("action = ?", "RESOURCE_ASSIGNMENT_EXPIRE").Count(&expired)
	assert.EqualValues(t, 1, expired, "the removal is audited")

	// A second pass changes nothing, and a fresh stamp is not rewritten.
	require.NoError(t, refreshAssignments(containers, now.Add(time.Hour)))
	var again ResourceAssignment
	require.NoError(t, db.GormDB.Where("name = ?", "alive").First(&again).Error)
	assert.True(t, again.LastSeenAt.Equal(*alive.LastSeenAt), "a resource seen within the refresh interval is not written again")
	assert.Len(t, assignmentNames(t), 5)
}

func TestDiscoverProjects_NeverExpiresAssignmentsWhileANodeIsMissing(t *testing.T) {
	accessEnv(t)
	setupAccessDB(t)
	d, cli := newAccessDocker(t)
	d.containersJSON = `[]`
	seedAssignment(t, ResourceAssignment{Kind: kindContainer, Name: "on-the-missing-node", NodeID: "gone-node", Environment: "prod"}, 365*24*time.Hour, 0)

	LighthouseMode = "hub"
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeLastSeen["gone-node"] = time.Now()
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeLastSeen, "gone-node")
		cluster.GlobalHub.Unlock()
	})

	_, err := discoverProjects(t.Context(), cli)
	require.NoError(t, err)
	assert.Equal(t, []string{"on-the-missing-node"}, assignmentNames(t), "an unreachable node does not make its containers look gone")

	LighthouseMode = "standalone"
	_, err = discoverProjects(t.Context(), cli)
	require.NoError(t, err)
	assert.Empty(t, assignmentNames(t), "with every node answering, a year-old assignment of a missing container expires")
}
