package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBrokenContainerItems(t *testing.T) {
	now := inboxNow
	earlier := now.Add(-3 * time.Hour)
	tests := []struct {
		name         string
		container    InboxContainer
		wantKey      string // empty: nothing may be raised
		wantSeverity string
	}{
		{"healthy running container", testContainer("web"), "", ""},
		{"unhealthy running container", testContainer("web", func(c *InboxContainer) { c.Health = "unhealthy"; c.HealthStreak = 4 }), "broken:unhealthy:node-a:web", AttentionHigh},
		{"unhealthy without detail (spoke)", testContainer("api", func(c *InboxContainer) {
			c.Remote, c.Detailed, c.NodeID, c.Health = true, false, "spoke-1", "unhealthy"
		}), "broken:unhealthy:spoke-1:api", AttentionHigh},
		{"still starting is not unhealthy", testContainer("web", func(c *InboxContainer) { c.Health = "starting" }), "", ""},
		{"unhealthy but stopped", testContainer("web", func(c *InboxContainer) { c.State, c.Health = stateExited, "unhealthy" }), "", ""},
		{"restarting is a crash loop", testContainer("web", func(c *InboxContainer) { c.State, c.RestartCount, c.ExitCode = stateRestarting, 12, 1 }), "broken:crashloop:node-a:web", AttentionCritical},
		{"restarting on a spoke", testContainer("api", func(c *InboxContainer) {
			c.State, c.Remote, c.Detailed, c.NodeID = stateRestarting, true, false, "spoke-1"
		}), "broken:crashloop:spoke-1:api", AttentionCritical},
		{"restarting beats unhealthy", testContainer("web", func(c *InboxContainer) { c.State, c.Health = stateRestarting, "unhealthy" }), "broken:crashloop:node-a:web", AttentionCritical},
		{"exited with a crash code and an automatic restart policy", testContainer("web", func(c *InboxContainer) {
			c.State, c.ExitCode, c.RestartPolicy, c.FinishedAt = stateExited, 1, "always", earlier
		}), "broken:exited:node-a:web", AttentionHigh},
		{"unless-stopped counts too", testContainer("web", func(c *InboxContainer) { c.State, c.ExitCode, c.RestartPolicy = stateExited, 2, "unless-stopped" }), "broken:exited:node-a:web", AttentionHigh},
		{"killed for memory", testContainer("web", func(c *InboxContainer) {
			c.State, c.ExitCode, c.OOMKilled, c.RestartPolicy = stateExited, 137, true, "always"
		}), "broken:exited:node-a:web", AttentionHigh},
		{"clean exit is not broken", testContainer("job", func(c *InboxContainer) { c.State, c.ExitCode, c.RestartPolicy = stateExited, 0, "always" }), "", ""},
		{"docker stop (SIGTERM) is not broken", testContainer("web", func(c *InboxContainer) { c.State, c.ExitCode, c.RestartPolicy = stateExited, 143, "always" }), "", ""},
		{"docker kill (SIGKILL) is not broken", testContainer("web", func(c *InboxContainer) { c.State, c.ExitCode, c.RestartPolicy = stateExited, 137, "unless-stopped" }), "", ""},
		{"no restart policy: a one-off job may fail", testContainer("job", func(c *InboxContainer) { c.State, c.ExitCode, c.RestartPolicy = stateExited, 1, "no" }), "", ""},
		{"on-failure is not an always-on service", testContainer("job", func(c *InboxContainer) { c.State, c.ExitCode, c.RestartPolicy = stateExited, 1, "on-failure" }), "", ""},
		{"exit details unknown (spoke)", testContainer("api", func(c *InboxContainer) { c.State, c.Remote, c.Detailed, c.ExitCode = stateExited, true, false, 1 }), "", ""},
		{"paused", testContainer("web", func(c *InboxContainer) { c.State = "paused" }), "", ""},
		{"created, never started", testContainer("web", func(c *InboxContainer) { c.State = "created" }), "", ""},
		{"empty state", InboxContainer{Name: "weird"}, "", ""},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			items := brokenContainerItems([]InboxContainer{tc.container}, now, newRestartTracker())
			if tc.wantKey == "" {
				assert.Empty(t, items)
				return
			}
			require.Len(t, items, 1)
			it := items[0]
			assert.Equal(t, tc.wantKey, it.Key)
			assert.Equal(t, tc.wantSeverity, it.Severity)
			assert.Equal(t, "container", it.SubjectKind)
			assert.Equal(t, tc.container.Name, it.Subject)
			assert.Equal(t, tc.container.NodeID, it.NodeID)
			assert.NotEmpty(t, it.Title)
			assert.NotEmpty(t, it.Detail, "every item says why")
			assert.Equal(t, tc.container.Image, it.Evidence["image"], "evidence names the image")
			assert.Equal(t, tc.container.Name, it.Evidence["container"])
			require.NotEmpty(t, it.Actions)
			for _, a := range it.Actions {
				assert.NotEmpty(t, a.Label)
				assert.True(t, (a.OpID != "") != (a.URL != ""), "an action is an operation or a link, not both: %+v", a)
				if a.OpID != "" {
					assert.Equal(t, tc.container.ShortID(), a.Params["container"])
					_, known := GetOperation(a.OpID)
					assert.True(t, known, "%s must be a registered operation", a.OpID)
				}
			}
		})
	}
}

func TestBrokenContainerItems_ActionsMatchTheSituation(t *testing.T) {
	tracker := newRestartTracker()
	items := brokenContainerItems([]InboxContainer{
		testContainer("sick", func(c *InboxContainer) { c.Health = "unhealthy" }),
		testContainer("down", func(c *InboxContainer) { c.State, c.ExitCode, c.RestartPolicy = stateExited, 1, "always" }),
		testContainer("loop", func(c *InboxContainer) { c.State = stateRestarting }),
	}, inboxNow, tracker)
	require.Len(t, items, 3)

	ops := func(it AttentionInput) []string {
		var out []string
		for _, a := range it.Actions {
			if a.OpID != "" {
				out = append(out, a.OpID)
			}
		}
		return out
	}
	assert.Equal(t, []string{"container.restart"}, ops(itemWithKey(t, items, "broken:unhealthy:node-a:sick")))
	assert.Equal(t, []string{"container.start"}, ops(itemWithKey(t, items, "broken:exited:node-a:down")))
	assert.Empty(t, ops(itemWithKey(t, items, "broken:crashloop:node-a:loop")), "restarting a crash loop is not a fix, so none is offered")

	loop := itemWithKey(t, items, "broken:crashloop:node-a:loop")
	var urls []string
	for _, a := range loop.Actions {
		urls = append(urls, a.URL)
	}
	short := testContainer("loop").ShortID()
	assert.Contains(t, urls, "/logs?c="+short)
	assert.Contains(t, urls, "/containers/"+short)
}

func TestBrokenContainerItems_EvidenceAndText(t *testing.T) {
	items := brokenContainerItems([]InboxContainer{
		testContainer("web", func(c *InboxContainer) {
			c.State, c.ExitCode, c.OOMKilled, c.RestartPolicy, c.MemLimit = stateExited, 137, true, "always", 512<<20
			c.FinishedAt, c.StateError = inboxNow.Add(-3*time.Hour), "cannot start: no space left on device"
		}),
		testContainer("api", func(c *InboxContainer) { c.Health, c.HealthStreak = "unhealthy", 5 }),
		testContainer("db", func(c *InboxContainer) { c.State, c.RestartCount, c.ExitCode = stateRestarting, 9, 2 }),
	}, inboxNow, newRestartTracker())

	oom := itemWithKey(t, items, "broken:exited:node-a:web")
	assert.Equal(t, "web was killed for running out of memory", oom.Title)
	assert.Contains(t, oom.Detail, "512.0 MiB")
	assert.Contains(t, oom.Detail, "3 hours ago")
	assert.Contains(t, oom.Detail, "no space left on device")
	assert.Equal(t, true, oom.Evidence["oom_killed"])
	assert.Equal(t, 137, oom.Evidence["exit_code"])
	assert.Equal(t, "always", oom.Evidence["restart_policy"])
	assert.Equal(t, "2026-11-28T09:00:00Z", oom.Evidence["stopped_at"])

	sick := itemWithKey(t, items, "broken:unhealthy:node-a:api")
	assert.Equal(t, "api is unhealthy", sick.Title)
	assert.Contains(t, sick.Detail, "5 failed checks in a row")
	assert.Equal(t, 5, sick.Evidence["failing_checks_in_a_row"])

	loop := itemWithKey(t, items, "broken:crashloop:node-a:db")
	assert.Equal(t, "db keeps restarting", loop.Title)
	assert.Equal(t, 9, loop.Evidence["restart_count"])
	assert.Equal(t, 2, loop.Evidence["last_exit_code"])
	assert.Contains(t, loop.Detail, "exit code was 2")
}

func TestRestartTracker_RecognisesRecentRestartsNotLifetimeTotals(t *testing.T) {
	tr := newRestartTracker()
	c := testContainer("web", func(c *InboxContainer) { c.RestartCount = 40 })
	at := inboxNow

	run := func(count int, when time.Time) []AttentionInput {
		c.RestartCount = count
		return brokenContainerItems([]InboxContainer{c}, when, tr)
	}

	assert.Empty(t, run(40, at), "the first sight only sets the baseline, however big the lifetime total")
	assert.Empty(t, run(40, at.Add(time.Minute)), "an old total does not make a stable container a crash loop")
	assert.Empty(t, run(41, at.Add(2*time.Minute)), "one restart in the window is not a loop")

	items := run(43, at.Add(3*time.Minute))
	require.Len(t, items, 1, "three restarts within ten minutes is")
	assert.Equal(t, "broken:crashloop:node-a:web", items[0].Key)
	assert.Equal(t, AttentionHigh, items[0].Severity, "it is up right now, so high rather than critical")
	assert.Equal(t, 3, items[0].Evidence["restarts_in_last_10_minutes"])
	assert.Equal(t, "web restarted 3 times in the last 10 minutes", items[0].Title)

	assert.NotEmpty(t, run(43, at.Add(9*time.Minute)), "still inside the window")
	assert.Empty(t, run(43, at.Add(14*time.Minute)), "quiet for ten minutes: the loop is over")
}

func TestRestartTracker_ForgetsRemovedContainersAndHandlesCounterResets(t *testing.T) {
	tr := newRestartTracker()
	tr.observe("a", 5, inboxNow)
	tr.observe("b", 1, inboxNow)
	tr.retain([]InboxContainer{{ID: "a"}})
	tr.mu.Lock()
	_, hasA := tr.seen["a"]
	_, hasB := tr.seen["b"]
	tr.mu.Unlock()
	assert.True(t, hasA)
	assert.False(t, hasB, "a container that is gone is forgotten")

	assert.Equal(t, 0, tr.observe("a", 0, inboxNow.Add(time.Minute)), "a counter that went down (container recreated) is no restart")
	assert.Equal(t, 100, tr.observe("a", 100000, inboxNow.Add(2*time.Minute)), "a huge jump is bounded")
}

func TestRunContainerHealth_UsesTheInventoryAndKeepsPartialResults(t *testing.T) {
	isolateInboxState(t)
	containers := []InboxContainer{
		testContainer("web", func(c *InboxContainer) { c.Health = "unhealthy" }),
		testContainer("ok"),
	}
	items, err := runContainerHealth(context.Background(), testEnv(containers, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{"broken:unhealthy:node-a:web"}, keysOf(items))

	items, err = runContainerHealth(context.Background(), testEnv(containers, errors.New("spoke list unavailable")))
	assert.Error(t, err, "incomplete data is reported so nothing gets closed")
	assert.Len(t, items, 1, "what was seen is still raised")

	items, err = runContainerHealth(context.Background(), testEnv(nil, errDockerUnavailable))
	assert.ErrorIs(t, err, errDockerUnavailable)
	assert.Empty(t, items)
}

func TestNodeOfflineItems(t *testing.T) {
	now := inboxNow
	nodes := []cluster.NodeStatus{
		{ID: "up", Connected: true, LastSeen: now},
		{ID: "blip", Connected: false, LastSeen: now.Add(-30 * time.Second)},
		{ID: "recent", Connected: false, LastSeen: now.Add(-5 * time.Minute)},
		{ID: "gone", Connected: false, LastSeen: now.Add(-3 * time.Hour)},
		{ID: "unknown", Connected: false},
	}
	items := nodeOfflineItems(nodes, now)
	assert.Equal(t, []string{"broken:node_offline:recent", "broken:node_offline:gone"}, keysOf(items), "a reconnect blip and an unknown last-seen time raise nothing")

	recent := itemWithKey(t, items, "broken:node_offline:recent")
	assert.Equal(t, AttentionHigh, recent.Severity)
	assert.Equal(t, "node", recent.SubjectKind)
	assert.Equal(t, "recent", recent.Subject)
	assert.Equal(t, "5 minutes", recent.Evidence["offline_for"])
	gone := itemWithKey(t, items, "broken:node_offline:gone")
	assert.Equal(t, AttentionCritical, gone.Severity, "ten minutes or more is critical")
	assert.Contains(t, gone.Detail, "3 hours")
	assert.Equal(t, []AttentionAction{{Label: "Open nodes", URL: "/nodes"}}, gone.Actions)
}

func TestRunNodeOffline_OnlyInHubMode(t *testing.T) {
	isolateInboxState(t)
	inboxSpokeSnapshot = func() []cluster.NodeStatus {
		return []cluster.NodeStatus{{ID: "edge", Connected: false, LastSeen: inboxNow.Add(-time.Hour)}}
	}
	items, err := runNodeOffline(context.Background(), testEnv(nil, nil))
	require.NoError(t, err)
	assert.Empty(t, items, "a standalone server has no spokes to lose")

	LighthouseMode = "hub"
	items, err = runNodeOffline(context.Background(), testEnv(nil, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{"broken:node_offline:edge"}, keysOf(items))
}

func TestContainerHealthLifecycleThroughTheFramework(t *testing.T) {
	isolateInboxState(t)
	require.NoError(t, db.InitDB(":memory:"))
	d := Detector{Name: "container-health", Kind: "container_health", Run: runContainerHealth}
	d = withDetectorDefaults(d)

	sick := []InboxContainer{testContainer("web", func(c *InboxContainer) { c.Health = "unhealthy" })}
	require.NoError(t, executeDetector(context.Background(), d, testEnv(sick, nil)))
	assert.Equal(t, AttentionOpen, itemStatus(t, "broken:unhealthy:node-a:web"))

	require.NoError(t, executeDetector(context.Background(), d, testEnv([]InboxContainer{testContainer("web")}, nil)))
	assert.Equal(t, AttentionResolved, itemStatus(t, "broken:unhealthy:node-a:web"), "a recovered container clears its item")

	require.NoError(t, executeDetector(context.Background(), d, testEnv(sick, nil)))
	assert.Equal(t, AttentionOpen, itemStatus(t, "broken:unhealthy:node-a:web"), "and it comes back if it breaks again")

	require.Error(t, executeDetector(context.Background(), d, testEnv(nil, errDockerUnavailable)))
	assert.Equal(t, AttentionOpen, itemStatus(t, "broken:unhealthy:node-a:web"), "an unreachable Docker must not look like a recovery")
}
