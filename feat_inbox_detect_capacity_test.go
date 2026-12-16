package main

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMemoryPressureItems(t *testing.T) {
	// A 1000 byte limit keeps the percentages exact.
	const limit = int64(1000)
	limited := func(mutate ...func(*InboxContainer)) InboxContainer {
		return testContainer("web", append([]func(*InboxContainer){func(c *InboxContainer) { c.MemLimit = limit }}, mutate...)...)
	}

	tests := []struct {
		name         string
		container    InboxContainer
		used         int64
		haveStats    bool
		wantSeverity string // empty: nothing raised
	}{
		{"well below the limit", limited(), 500, true, ""},
		{"just below 90 percent", limited(), 899, true, ""},
		{"at 90 percent", limited(), 900, true, AttentionMedium},
		{"at 94 percent", limited(), 949, true, AttentionMedium},
		{"at 95 percent", limited(), 950, true, AttentionHigh},
		{"over the limit", limited(), 1500, true, AttentionHigh},
		{"no memory limit set", testContainer("web"), 1 << 40, true, ""},
		{"no live stats yet", limited(), 0, false, ""},
		{"stopped container", limited(func(c *InboxContainer) { c.State = stateExited }), limit, true, ""},
		{"remote container: the hub has no live stats", limited(func(c *InboxContainer) { c.Remote, c.Detailed = true, false }), limit, true, ""},
		{"limit unknown without inspect", limited(func(c *InboxContainer) { c.Detailed = false }), limit, true, ""},
		{"negative limit (hostile)", limited(func(c *InboxContainer) { c.MemLimit = -1 }), 500, true, ""},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var s map[string]LiveStat
			if tc.haveStats {
				s = map[string]LiveStat{tc.container.ID: {MemoryBytes: tc.used}}
			}
			items := memoryPressureItems([]InboxContainer{tc.container}, s)
			if tc.wantSeverity == "" {
				assert.Empty(t, items)
				return
			}
			require.Len(t, items, 1)
			it := items[0]
			assert.Equal(t, "risk:memory:node-a:web", it.Key)
			assert.Equal(t, tc.wantSeverity, it.Severity)
			assert.Equal(t, "container", it.SubjectKind)
			assert.Equal(t, "web", it.Subject)
			assert.Equal(t, "1000 B", it.Evidence["memory_limit"])
			assert.NotEmpty(t, it.Evidence["memory_used"])
			assert.NotEmpty(t, it.Detail)
			require.Len(t, it.Actions, 1)
			assert.Equal(t, "/containers/"+tc.container.ShortID(), it.Actions[0].URL)
		})
	}
}

func TestMemoryPressureItems_EvidenceNumbers(t *testing.T) {
	c := testContainer("web", func(c *InboxContainer) { c.MemLimit = 1 << 30 })
	items := memoryPressureItems([]InboxContainer{c}, map[string]LiveStat{c.ID: {MemoryBytes: (1 << 30) * 93 / 100}})
	require.Len(t, items, 1)
	assert.Equal(t, "web is using 93% of its memory limit", items[0].Title)
	assert.Equal(t, 93.0, items[0].Evidence["memory_percent"])
	assert.Equal(t, "952.3 MiB", items[0].Evidence["memory_used"])
	assert.Equal(t, "1.0 GiB", items[0].Evidence["memory_limit"])
}

func TestRunMemoryPressure_ReadsLiveStatsFromTheEnvironment(t *testing.T) {
	c := testContainer("web", func(c *InboxContainer) { c.MemLimit = 1000 })
	env := testEnv([]InboxContainer{c}, nil)
	env.Stats = map[string]LiveStat{c.ID: {MemoryBytes: 990}}
	items, err := runMemoryPressure(context.Background(), env)
	require.NoError(t, err)
	assert.Equal(t, []string{"risk:memory:node-a:web"}, keysOf(items))

	items, err = runMemoryPressure(context.Background(), testEnv([]InboxContainer{c}, errors.New("partial")))
	assert.Error(t, err)
	assert.Empty(t, items, "without stats nothing is judged")
}

func TestHostDiskItems(t *testing.T) {
	const total = int64(100 << 30)
	tests := []struct {
		name         string
		usedPercent  float64
		total        int64
		wantSeverity string
	}{
		{"plenty of room", 40, total, ""},
		{"84 percent", 84, total, ""},
		{"85 percent is high", 85, total, AttentionHigh},
		{"94 percent is still high", 94, total, AttentionHigh},
		{"95 percent is critical", 95, total, AttentionCritical},
		{"full", 100, total, AttentionCritical},
		{"unknown size (hostile)", 99, 0, ""},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			used := int64(float64(tc.total) * tc.usedPercent / 100)
			items := hostDiskItems("node-a", tc.total, used)
			if tc.wantSeverity == "" {
				assert.Empty(t, items)
				return
			}
			require.Len(t, items, 1)
			it := items[0]
			assert.Equal(t, "risk:disk:node-a", it.Key)
			assert.Equal(t, tc.wantSeverity, it.Severity)
			assert.Equal(t, "node", it.SubjectKind)
			assert.Equal(t, "node-a", it.Subject)
			assert.Equal(t, "100.0 GiB", it.Evidence["total"])
			assert.Equal(t, tc.usedPercent, it.Evidence["percent_used"])
			assert.NotEmpty(t, it.Detail)
			assert.Equal(t, []AttentionAction{{Label: "Open system health", URL: "/health"}}, it.Actions)
		})
	}
}

func TestRunHostDisk(t *testing.T) {
	isolateInboxState(t)
	inboxDiskUsage = func() (int64, int64, error) { return 1000, 900, nil }
	items, err := runHostDisk(context.Background(), testEnv(nil, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{"risk:disk:node-a"}, keysOf(items), "keyed by this server's node name")

	inboxDiskUsage = func() (int64, int64, error) { return 1000, 100, nil }
	items, err = runHostDisk(context.Background(), testEnv(nil, nil))
	require.NoError(t, err)
	assert.Empty(t, items)

	inboxDiskUsage = func() (int64, int64, error) { return 0, 0, errors.New("statfs failed") }
	items, err = runHostDisk(context.Background(), testEnv(nil, nil))
	require.Error(t, err, "a disk that cannot be read is a failed run, not an empty disk")
	assert.Empty(t, items)
}

func TestRunHostDisk_NamesAnUnnamedServer(t *testing.T) {
	isolateInboxState(t)
	NodeID = ""
	inboxDiskUsage = func() (int64, int64, error) { return 1000, 990, nil }
	items, err := runHostDisk(context.Background(), testEnv(nil, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{"risk:disk:local"}, keysOf(items))
}
