package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	oldImageID = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	newImageID = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

func TestUpdateCheckInterval(t *testing.T) {
	for value, want := range map[string]time.Duration{
		"":     6 * time.Hour,
		"1":    time.Hour,
		"24":   24 * time.Hour,
		"720":  720 * time.Hour,
		"0":    0,
		" 12 ": 12 * time.Hour,
		"-3":   6 * time.Hour,
		"abc":  6 * time.Hour,
		"2.5":  6 * time.Hour,
		"9999": 6 * time.Hour,
	} {
		t.Setenv("INBOX_UPDATE_CHECK_HOURS", value)
		assert.Equal(t, want, updateCheckInterval(), "INBOX_UPDATE_CHECK_HOURS=%q", value)
	}
}

func TestPullableImageRef(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		ref  string
		want bool
	}{
		{"nginx", true},
		{"nginx:1.25", true},
		{"ghcr.io/org/app:v1", true},
		{"registry.local:5000/team/app", true},
		{"nginx" + digest, false},
		{"nginx:1" + digest, false},
		{"sha256:" + strings.Repeat("a", 64), false},
		{"", false},
		{"   ", false},
		{"Not/Valid UPPER", false},
		{"-flag", false},
		{"has space", false},
	} {
		assert.Equal(t, tc.want, pullableImageRef(tc.ref), "%q", tc.ref)
	}
}

func TestUpdateCandidates(t *testing.T) {
	containers := []InboxContainer{
		testContainer("web"),
		testContainer("stopped", func(c *InboxContainer) { c.State = stateExited }),
		testContainer("lighthouse", func(c *InboxContainer) { c.Platform = true }),
		testContainer("remote", func(c *InboxContainer) { c.Remote = true }),
		testContainer("pinned", func(c *InboxContainer) { c.Image = "nginx@sha256:" + strings.Repeat("b", 64) }),
		testContainer("by-id", func(c *InboxContainer) { c.Image = "sha256:" + strings.Repeat("c", 64) }),
		testContainer("no-image-id", func(c *InboxContainer) { c.ImageID = "" }),
	}
	got := updateCandidates(containers)
	require.Len(t, got, 1)
	assert.Equal(t, "web", got[0].Name, "only running local containers on a pullable reference")
}

type updateChecker struct {
	mu     sync.Mutex
	calls  []string
	latest map[string]string
	fail   map[string]bool
}

func (u *updateChecker) check(_ context.Context, _ *client.Client, ref string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls = append(u.calls, ref)
	if u.fail[ref] {
		return "", errors.New("registry unreachable")
	}
	return u.latest[ref], nil
}

func (u *updateChecker) callCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.calls)
}

func installUpdateChecker(t *testing.T, latest map[string]string) *updateChecker {
	t.Helper()
	u := &updateChecker{latest: latest, fail: map[string]bool{}}
	imageUpdateChecker = u.check
	return u
}

func updateEnv(now time.Time, containers []InboxContainer, listErr error) DetectorEnv {
	env := testEnv(containers, listErr)
	env.Now = now
	return env
}

func runningWith(name, image, imageID string) InboxContainer {
	return testContainer(name, func(c *InboxContainer) { c.Image, c.ImageID = image, imageID })
}

func TestRunImageUpdates_RaisesAnItemWhenTheRegistryHasANewerImage(t *testing.T) {
	isolateInboxState(t)
	checker := installUpdateChecker(t, map[string]string{"nginx:1": newImageID, "api:2": oldImageID})
	containers := []InboxContainer{
		runningWith("web", "nginx:1", oldImageID),
		runningWith("web-twin", "nginx:1", oldImageID),
		runningWith("api", "api:2", oldImageID),
		runningWith("fresh", "nginx:1", newImageID),
		testContainer("lighthouse", func(c *InboxContainer) { c.Platform = true; c.Image = "lighthouse:1" }),
		testContainer("on-spoke", func(c *InboxContainer) { c.Remote, c.NodeID = true, "spoke-1" }),
	}

	items, err := runImageUpdates(context.Background(), updateEnv(inboxNow, containers, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{"stale:update:node-a:web", "stale:update:node-a:web-twin"}, keysOf(items), "api is current and the others are not covered")
	assert.ElementsMatch(t, []string{"api:2", "nginx:1"}, checker.calls, "one pull per distinct image, not per container")

	it := itemWithKey(t, items, "stale:update:node-a:web")
	assert.Equal(t, AttentionLow, it.Severity)
	assert.Equal(t, "A newer image is available for web", it.Title)
	assert.Equal(t, "container", it.SubjectKind)
	assert.Equal(t, "111111111111", it.Evidence["running_image_id"])
	assert.Equal(t, "222222222222", it.Evidence["latest_image_id"])
	assert.Equal(t, "nginx:1", it.Evidence["image"])
	assert.NotEmpty(t, it.Detail)
	assert.Equal(t, []AttentionAction{{Label: "Open container", URL: "/containers/" + testContainer("web").ShortID()}}, it.Actions)
}

func TestRunImageUpdates_ChecksEachImageAtMostOncePerInterval(t *testing.T) {
	isolateInboxState(t)
	checker := installUpdateChecker(t, map[string]string{"nginx:1": newImageID})
	web := runningWith("web", "nginx:1", oldImageID)

	items, err := runImageUpdates(context.Background(), updateEnv(inboxNow, []InboxContainer{web}, nil))
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, 1, checker.callCount())

	// The detector runs hourly, but the registry is only asked every six hours.
	for _, later := range []time.Duration{time.Hour, 3 * time.Hour, 5*time.Hour + 59*time.Minute} {
		items, err = runImageUpdates(context.Background(), updateEnv(inboxNow.Add(later), []InboxContainer{web}, nil))
		require.NoError(t, err)
		assert.Len(t, items, 1, "the finding stays in place between checks")
	}
	assert.Equal(t, 1, checker.callCount(), "no registry traffic inside the interval")

	items, err = runImageUpdates(context.Background(), updateEnv(inboxNow.Add(6*time.Hour), []InboxContainer{web}, nil))
	require.NoError(t, err)
	assert.Equal(t, 2, checker.callCount(), "after the interval it checks again")
	assert.Len(t, items, 1)

	// The registry's latest image is now the one the container runs.
	checker.latest["nginx:1"] = oldImageID
	items, err = runImageUpdates(context.Background(), updateEnv(inboxNow.Add(12*time.Hour), []InboxContainer{web}, nil))
	require.NoError(t, err)
	assert.Empty(t, items)
}

func TestRunImageUpdates_AppliedUpdateClearsTheItemWithoutAnotherPull(t *testing.T) {
	isolateInboxState(t)
	checker := installUpdateChecker(t, map[string]string{"nginx:1": newImageID})
	web := runningWith("web", "nginx:1", oldImageID)
	items, err := runImageUpdates(context.Background(), updateEnv(inboxNow, []InboxContainer{web}, nil))
	require.NoError(t, err)
	require.Len(t, items, 1)

	web.ImageID = newImageID // the container was recreated on the new image
	items, err = runImageUpdates(context.Background(), updateEnv(inboxNow.Add(time.Hour), []InboxContainer{web}, nil))
	require.NoError(t, err)
	assert.Empty(t, items)
	assert.Equal(t, 1, checker.callCount())
}

func TestRunImageUpdates_CanBeTurnedOff(t *testing.T) {
	isolateInboxState(t)
	t.Setenv("INBOX_UPDATE_CHECK_HOURS", "0")
	checker := installUpdateChecker(t, map[string]string{"nginx:1": newImageID})
	items, err := runImageUpdates(context.Background(), updateEnv(inboxNow, []InboxContainer{runningWith("web", "nginx:1", oldImageID)}, nil))
	require.NoError(t, err)
	assert.Empty(t, items)
	assert.Zero(t, checker.callCount(), "switched off means no pulls at all")
}

func TestRunImageUpdates_RegistryTroubleNeverInventsOrHidesFindings(t *testing.T) {
	isolateInboxState(t)
	checker := installUpdateChecker(t, map[string]string{"nginx:1": newImageID, "private:1": "x"})
	web := runningWith("web", "nginx:1", oldImageID)
	priv := runningWith("secret-app", "private:1", oldImageID)

	// One image cannot be checked (private registry); the other can.
	checker.fail["private:1"] = true
	items, err := runImageUpdates(context.Background(), updateEnv(inboxNow, []InboxContainer{web, priv}, nil))
	require.NoError(t, err, "a single unreachable image is not a failed run")
	assert.Equal(t, []string{"stale:update:node-a:web"}, keysOf(items))

	// Later every check fails: the earlier finding stays, and the run says so.
	checker.fail["nginx:1"] = true
	items, err = runImageUpdates(context.Background(), updateEnv(inboxNow.Add(7*time.Hour), []InboxContainer{web, priv}, nil))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "every image tried")
	assert.Equal(t, []string{"stale:update:node-a:web"}, keysOf(items), "an update seen earlier is not forgotten because the registry is down")
}

func TestRunImageUpdates_DockerTroubleSkipsTheChecks(t *testing.T) {
	isolateInboxState(t)
	checker := installUpdateChecker(t, map[string]string{"nginx:1": newImageID})
	items, err := runImageUpdates(context.Background(), updateEnv(inboxNow, nil, errDockerUnavailable))
	assert.ErrorIs(t, err, errDockerUnavailable)
	assert.Empty(t, items)
	assert.Zero(t, checker.callCount())
}

func TestRunImageUpdates_SpreadsABigFleetOverSeveralRuns(t *testing.T) {
	isolateInboxState(t)
	latest := map[string]string{}
	var containers []InboxContainer
	for i := 0; i < maxUpdateChecksPerRun+5; i++ {
		image := fmt.Sprintf("img%02d:1", i)
		latest[image] = newImageID
		containers = append(containers, runningWith(fmt.Sprintf("c%02d", i), image, oldImageID))
	}
	checker := installUpdateChecker(t, latest)

	items, err := runImageUpdates(context.Background(), updateEnv(inboxNow, containers, nil))
	require.NoError(t, err)
	assert.Equal(t, maxUpdateChecksPerRun, checker.callCount(), "a run pulls only a bounded number of images")
	assert.Len(t, items, maxUpdateChecksPerRun)

	items, err = runImageUpdates(context.Background(), updateEnv(inboxNow.Add(time.Hour), containers, nil))
	require.NoError(t, err)
	assert.Equal(t, maxUpdateChecksPerRun+5, checker.callCount(), "the rest follow on the next run, never-checked images first")
	assert.Len(t, items, maxUpdateChecksPerRun+5)
}

func TestUpdateTracker_ForgetsImagesNoContainerUses(t *testing.T) {
	tr := &updateTracker{byRef: map[string]updateState{}}
	tr.record("a:1", "sha256:a", inboxNow, nil)
	tr.record("b:1", "sha256:b", inboxNow, nil)
	tr.retain([]string{"a:1"})
	assert.Equal(t, "sha256:a", tr.latest("a:1"))
	assert.Equal(t, "", tr.latest("b:1"))

	tr.record("a:1", "", inboxNow.Add(time.Hour), errors.New("down"))
	assert.Equal(t, "sha256:a", tr.latest("a:1"), "a failed check keeps the earlier finding")
}

func TestPullLatestImageID_PullsThenInspects(t *testing.T) {
	var paths []string
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		paths = append(paths, req.Method+" "+req.URL.Path)
		switch {
		case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/images/create"):
			assert.Equal(t, "docker.io/library/nginx", req.URL.Query().Get("fromImage"))
			assert.Equal(t, "1.25", req.URL.Query().Get("tag"))
			return makeResponse(http.StatusOK, `{"status":"Pulling from library/nginx"}`+"\n"+`{"status":"Status: Image is up to date for nginx:1.25"}`+"\n"), nil
		case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/json") && strings.Contains(req.URL.Path, "/images/"):
			return makeResponse(http.StatusOK, `{"Id":"`+newImageID+`"}`), nil
		}
		return makeResponse(http.StatusNotFound, `{"message":"not mocked"}`), nil
	})
	id, err := pullLatestImageID(context.Background(), cli, "nginx:1.25")
	require.NoError(t, err)
	assert.Equal(t, newImageID, id)
	require.Len(t, paths, 2)
	assert.Contains(t, paths[0], "POST")
	assert.Contains(t, paths[1], "GET")
}

func TestPullLatestImageID_Failures(t *testing.T) {
	_, err := pullLatestImageID(context.Background(), nil, "nginx:1")
	assert.ErrorIs(t, err, errDockerUnavailable)

	// Docker reports a failed pull inside a 200 response.
	failedPull := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/images/create") {
			return makeResponse(http.StatusOK, `{"errorDetail":{"message":"pull access denied for private"},"error":"pull access denied for private"}`+"\n"), nil
		}
		t.Errorf("a failed pull must not go on to inspect: %s", req.URL.Path)
		return makeResponse(http.StatusNotFound, `{}`), nil
	})
	_, err = pullLatestImageID(context.Background(), failedPull, "private:1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pull access denied")

	down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(http.StatusInternalServerError, `{"message":"daemon down"}`), nil
	})
	_, err = pullLatestImageID(context.Background(), down, "nginx:1")
	require.Error(t, err)

	_, err = pullLatestImageID(context.Background(), down, "NOT A REF")
	require.Error(t, err, "an invalid reference is refused before it reaches Docker")
}

func TestImageUpdatesLifecycleThroughTheFramework(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	checker := installUpdateChecker(t, map[string]string{"nginx:1": newImageID})
	d := withDetectorDefaults(Detector{Name: "image-updates", Kind: "update", Run: runImageUpdates})
	web := runningWith("web", "nginx:1", oldImageID)

	require.NoError(t, executeDetector(context.Background(), d, updateEnv(inboxNow, []InboxContainer{web}, nil)))
	assert.Equal(t, AttentionOpen, itemStatus(t, "stale:update:node-a:web"))

	web.ImageID = newImageID
	require.NoError(t, executeDetector(context.Background(), d, updateEnv(inboxNow.Add(time.Hour), []InboxContainer{web}, nil)))
	assert.Equal(t, AttentionResolved, itemStatus(t, "stale:update:node-a:web"), "updating the container closes its item")
	assert.Equal(t, 1, checker.callCount())
}
