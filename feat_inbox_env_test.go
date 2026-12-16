package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"lighthouse/cluster"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type inboxDockerCalls struct {
	lists    atomic.Int32
	inspects atomic.Int32
}

// inboxDocker is a mocked daemon: list is the /containers/json answer and
// inspect maps a container ID to its /containers/<id>/json answer (a missing
// entry answers 404, like a container that was removed meanwhile).
func inboxDocker(t *testing.T, list []map[string]interface{}, inspect map[string]map[string]interface{}) (*client.Client, *inboxDockerCalls) {
	t.Helper()
	calls := &inboxDockerCalls{}
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		p := req.URL.Path
		switch {
		case req.Method == http.MethodGet && strings.HasSuffix(p, "/containers/json"):
			calls.lists.Add(1)
			b, _ := json.Marshal(list)
			return makeResponse(http.StatusOK, string(b)), nil
		case req.Method == http.MethodGet && strings.Contains(p, "/containers/") && strings.HasSuffix(p, "/json"):
			calls.inspects.Add(1)
			id := strings.TrimSuffix(p[strings.Index(p, "/containers/")+len("/containers/"):], "/json")
			body, ok := inspect[id]
			if !ok {
				return makeResponse(http.StatusNotFound, `{"message":"no such container"}`), nil
			}
			b, _ := json.Marshal(body)
			return makeResponse(http.StatusOK, string(b)), nil
		}
		return makeResponse(http.StatusNotFound, `{"message":"not mocked"}`), nil
	})
	return cli, calls
}

func dockerListEntry(id, name, image, state, status string, extra map[string]interface{}) map[string]interface{} {
	m := map[string]interface{}{"Id": id, "Names": []string{"/" + name}, "Image": image, "ImageID": "sha256:" + id, "State": state, "Status": status}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func TestListLocalContainers_CombinesTheListWithInspectDetail(t *testing.T) {
	isolateInboxState(t)
	excludedContainerNames = []string{"secret-internal"}
	cli, calls := inboxDocker(t,
		[]map[string]interface{}{
			dockerListEntry("web-id", "web", "nginx:1", "running", "Up 3 hours (unhealthy)", nil),
			dockerListEntry("worker-id", "worker", "worker:2", "exited", "Exited (1) 2 hours ago", nil),
			dockerListEntry("lh-id", "lighthouse", "lighthouse:latest", "running", "Up 9 days", nil),
			dockerListEntry("hidden-id", "secret-internal", "busybox", "running", "Up 1 day", nil),
			dockerListEntry("gone-id", "gone", "gone:1", "running", "Up 1 minute", nil),
		},
		map[string]map[string]interface{}{
			"web-id": {
				"Id": "web-id", "Name": "/web", "RestartCount": 7,
				"State": map[string]interface{}{
					"Status": "running", "Running": true, "ExitCode": 0, "StartedAt": "2026-11-28T11:00:00.5Z", "FinishedAt": "0001-01-01T00:00:00Z",
					"Health": map[string]interface{}{"Status": "unhealthy", "FailingStreak": 5},
				},
				"HostConfig": map[string]interface{}{"Memory": 2147483648, "RestartPolicy": map[string]interface{}{"Name": "always"}},
			},
			"worker-id": {
				"Id": "worker-id", "Name": "/worker", "RestartCount": 0,
				"State": map[string]interface{}{
					"Status": "exited", "ExitCode": 137, "OOMKilled": true, "Error": "oom at https://u:pw@host/x", "StartedAt": "2026-11-28T08:00:00Z", "FinishedAt": "2026-11-28T10:00:00Z",
				},
				"HostConfig": map[string]interface{}{"RestartPolicy": map[string]interface{}{"Name": "unless-stopped"}},
			},
			"lh-id": {"Id": "lh-id", "Name": "/lighthouse", "State": map[string]interface{}{"Status": "running", "Running": true}},
		})

	got, err := listLocalContainers(context.Background(), cli)
	require.NoError(t, err)
	require.Len(t, got, 4, "the excluded container is left out")
	byName := map[string]InboxContainer{}
	for _, c := range got {
		byName[c.Name] = c
		assert.Equal(t, "node-a", c.NodeID)
		assert.False(t, c.Remote)
	}

	web := byName["web"]
	assert.True(t, web.Detailed)
	assert.Equal(t, stateRunning, web.State)
	assert.Equal(t, "unhealthy", web.Health)
	assert.Equal(t, 5, web.HealthStreak)
	assert.Equal(t, 7, web.RestartCount)
	assert.Equal(t, "always", web.RestartPolicy)
	assert.EqualValues(t, 2147483648, web.MemLimit)
	assert.Equal(t, 11, web.StartedAt.Hour())
	assert.True(t, web.FinishedAt.IsZero(), "Docker's zero time reads as unset")
	assert.False(t, web.Platform)

	worker := byName["worker"]
	assert.Equal(t, stateExited, worker.State)
	assert.Equal(t, 137, worker.ExitCode)
	assert.True(t, worker.OOMKilled)
	assert.Equal(t, "unless-stopped", worker.RestartPolicy)
	assert.NotContains(t, worker.StateError, "pw", "credentials in Docker's error text are scrubbed")
	assert.False(t, worker.FinishedAt.IsZero())

	assert.True(t, byName["lighthouse"].Platform, "the platform container is kept and marked")

	gone := byName["gone"]
	assert.False(t, gone.Detailed, "a container that cannot be inspected keeps only its list data")
	assert.Equal(t, stateRunning, gone.State)
	assert.EqualValues(t, 1, calls.lists.Load())
}

func TestListLocalContainers_ReadsHealthFromTheListWhenInspectIsUnavailable(t *testing.T) {
	isolateInboxState(t)
	cli, _ := inboxDocker(t,
		[]map[string]interface{}{
			dockerListEntry("a-id", "a", "img", "running", "Up 1 hour", map[string]interface{}{"Health": map[string]interface{}{"Status": "unhealthy", "FailingStreak": 3}}),
			dockerListEntry("b-id", "b", "img", "running", "Up 1 hour (unhealthy)", nil),
			dockerListEntry("c-id", "c", "img", "running", "Up 1 hour", map[string]interface{}{"Health": map[string]interface{}{"Status": "none"}}),
		}, nil)
	got, err := listLocalContainers(context.Background(), cli)
	require.NoError(t, err)
	require.Len(t, got, 3)
	assert.Equal(t, "unhealthy", got[0].Health)
	assert.Equal(t, 3, got[0].HealthStreak)
	assert.Equal(t, "unhealthy", got[1].Health, "the status line is the fallback for older daemons")
	assert.Equal(t, "", got[2].Health, `"none" means no health check`)
}

func TestCollectInboxContainers_WithoutADockerClientReportsIncompleteData(t *testing.T) {
	isolateInboxState(t)
	got, err := collectInboxContainers(context.Background(), nil)
	assert.ErrorIs(t, err, errDockerUnavailable)
	assert.Empty(t, got)

	_, err = (DetectorEnv{}).Containers(context.Background())
	assert.ErrorIs(t, err, errDockerUnavailable, "the helper works on an empty environment too")
}

func TestCollectInboxContainers_UnreachableDockerIsAnError(t *testing.T) {
	isolateInboxState(t)
	cli := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(http.StatusInternalServerError, `{"message":"daemon is down"}`), nil
	})
	got, err := collectInboxContainers(context.Background(), cli)
	require.Error(t, err)
	assert.Empty(t, got)
}

func spokeContainer(id, name, image, state, status string) map[string]interface{} {
	return map[string]interface{}{"Id": id, "Names": []interface{}{"/" + name}, "Image": image, "ImageID": "sha256:" + id, "State": state, "Status": status}
}

func withSpokeContainers(t *testing.T, node string, containers ...map[string]interface{}) {
	t.Helper()
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers[node] = containers
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeContainers, node)
		cluster.GlobalHub.Unlock()
	})
}

func TestListRemoteContainers_ReadsTheSpokeListView(t *testing.T) {
	isolateInboxState(t)
	excludedContainerNames = []string{"infra"}
	withSpokeContainers(t, "spoke-b",
		spokeContainer("zzz-id", "zeta", "z:1", "running", "Up 2 minutes (unhealthy)"),
		spokeContainer("aaa-id", "alpha", "a:1", "restarting", "Restarting (1) 5 seconds ago"),
		spokeContainer("infra-id", "infra", "i:1", "running", "Up 1 day"),
		map[string]interface{}{"Names": []interface{}{"/no-id"}}, // malformed: no ID
		map[string]interface{}{"Id": "h-id", "Names": []interface{}{"/health"}, "Image": "h:1", "State": "running", "Status": "Up", "Health": map[string]interface{}{"Status": "unhealthy"}},
	)
	withSpokeContainers(t, "spoke-a", spokeContainer("lh-id", "lighthouse", "lighthouse:1", "running", "Up 3 days"))

	got := listRemoteContainers()
	var names []string
	for _, c := range got {
		names = append(names, c.NodeID+"/"+c.Name)
		assert.True(t, c.Remote)
		assert.False(t, c.Detailed, "spokes only report the list view")
	}
	assert.Equal(t, []string{"spoke-a/lighthouse", "spoke-b/alpha", "spoke-b/health", "spoke-b/zeta"}, names, "sorted, excluded and malformed entries dropped")
	assert.True(t, got[0].Platform)
	assert.Equal(t, "unhealthy", got[3].Health, "parsed from the status text")
	assert.Equal(t, "unhealthy", got[2].Health, "or from a health field")
	assert.Equal(t, stateRestarting, got[1].State)
}

func TestCollectInboxContainers_HubKeepsSpokeContainersWhenLocalDockerFails(t *testing.T) {
	isolateInboxState(t)
	LighthouseMode = "hub"
	withSpokeContainers(t, "spoke-1", spokeContainer("api-id", "api", "api:1", "running", "Up 1 hour"))
	cli := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(http.StatusInternalServerError, `{"message":"down"}`), nil
	})

	got, err := collectInboxContainers(context.Background(), cli)
	require.Error(t, err, "local data is missing, so the answer is flagged incomplete")
	require.Len(t, got, 1)
	assert.Equal(t, "api", got[0].Name)

	LighthouseMode = "standalone"
	got, _ = collectInboxContainers(context.Background(), cli)
	assert.Empty(t, got, "spokes only matter in hub mode")
}

func TestInventoryCache_SharesOneListAndNeverCachesAFailure(t *testing.T) {
	isolateInboxState(t)
	list := []map[string]interface{}{dockerListEntry("web-id", "web", "nginx:1", "running", "Up", nil)}
	inspect := map[string]map[string]interface{}{"web-id": {"Id": "web-id", "State": map[string]interface{}{"Running": true}}}
	cli, calls := inboxDocker(t, list, inspect)

	first, err := sharedInventory.get(context.Background(), cli)
	require.NoError(t, err)
	second, err := sharedInventory.get(context.Background(), cli)
	require.NoError(t, err)
	assert.Equal(t, first, second)
	assert.EqualValues(t, 1, calls.lists.Load(), "detectors running close together share one inventory")
	assert.EqualValues(t, 1, calls.inspects.Load())
	second[0].Name = "tampered"
	third, _ := sharedInventory.get(context.Background(), cli)
	assert.Equal(t, "web", third[0].Name, "callers get copies")

	sharedInventory.reset()
	failing := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(http.StatusInternalServerError, `{}`), nil
	})
	_, err = sharedInventory.get(context.Background(), failing)
	require.Error(t, err)
	_, err = sharedInventory.get(context.Background(), cli)
	require.NoError(t, err, "a failure is not remembered")
	assert.EqualValues(t, 2, calls.lists.Load())
}

func TestSnapshotLiveStats_CopiesTheCache(t *testing.T) {
	liveStatsMu.Lock()
	liveStatsCache["snapshot-test-id"] = struct {
		CPU            float64
		Memory         int64
		NetRxBytes     int64
		NetTxBytes     int64
		DiskReadBytes  int64
		DiskWriteBytes int64
	}{CPU: 12.5, Memory: 4096}
	liveStatsMu.Unlock()
	t.Cleanup(func() {
		liveStatsMu.Lock()
		delete(liveStatsCache, "snapshot-test-id")
		liveStatsMu.Unlock()
	})

	snap := snapshotLiveStats()
	assert.Equal(t, LiveStat{CPU: 12.5, MemoryBytes: 4096}, snap["snapshot-test-id"])
	snap["snapshot-test-id"] = LiveStat{}
	assert.EqualValues(t, 4096, snapshotLiveStats()["snapshot-test-id"].MemoryBytes, "the snapshot is independent of the live cache")
}

func TestInboxContainer_ShortID(t *testing.T) {
	assert.Equal(t, "0123456789ab", InboxContainer{ID: "0123456789abcdef0123"}.ShortID())
	assert.Equal(t, "short", InboxContainer{ID: "short"}.ShortID())
	assert.Equal(t, "", InboxContainer{}.ShortID())
}
