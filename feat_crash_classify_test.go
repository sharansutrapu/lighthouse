package main

import (
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/eventbus"
)

var crashT0 = time.Date(2026, 6, 10, 12, 0, 0, 0, time.Local)

func crashEvent(action, id, name string, at time.Time, attrs map[string]string) eventbus.Event {
	return eventbus.Event{Time: at, Scope: "container", Action: action, ActorID: id, Name: name, Image: "app:1", Attributes: attrs}
}

func dieEvent(id, name string, at time.Time, exit int) eventbus.Event {
	return crashEvent("die", id, name, at, map[string]string{"exitCode": strconv.Itoa(exit)})
}

func killEvent(id, name string, at time.Time, sig int) eventbus.Event {
	return crashEvent("kill", id, name, at, map[string]string{"signal": strconv.Itoa(sig)})
}

// fakeCrashClock is the wall clock of a tracker under test.
type fakeCrashClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeCrashClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeCrashClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newTestCrashTracker() (*crashTracker, *fakeCrashClock) {
	clock := &fakeCrashClock{now: crashT0}
	tr := newCrashTracker(clock.Now)
	tr.live = func(string) *crashLive { return nil }
	return tr, clock
}

func TestClassifyDeath_Table(t *testing.T) {
	die := crashT0
	base := crashFacts{HasDie: true, DieAt: die, HasExit: true}
	with := func(mod func(f *crashFacts)) crashFacts {
		f := base
		mod(&f)
		return f
	}
	expected := func(why string) crashVerdict { return crashVerdict{Why: why} }
	report := func(reason string) crashVerdict { return crashVerdict{Report: true, Reason: reason} }

	tests := []struct {
		name string
		f    crashFacts
		want crashVerdict
	}{
		{"oom event alone", crashFacts{OOM: true}, report(crashReasonOOM)},
		{"oom followed by die 137", with(func(f *crashFacts) { f.OOM, f.ExitCode = true, 137 }), report(crashReasonOOM)},
		{"oom beats a stop request", with(func(f *crashFacts) { f.OOM, f.ExitCode, f.KillAt = true, 137, die.Add(-time.Second) }), report(crashReasonOOM)},
		{"non-zero exit", with(func(f *crashFacts) { f.ExitCode = 1 }), report(crashReasonExit)},
		{"segfault", with(func(f *crashFacts) { f.ExitCode = 139 }), report(crashReasonExit)},
		{"clean exit", with(func(f *crashFacts) { f.ExitCode = 0 }), expected("clean_exit")},
		{"missing exit code is not a crash", crashFacts{HasDie: true, DieAt: die}, expected("clean_exit")},
		{"docker stop: sigterm then exit 143", with(func(f *crashFacts) { f.ExitCode, f.KillAt = 143, die.Add(-2*time.Second) }), expected("stop_requested")},
		{"docker stop escalating to sigkill", with(func(f *crashFacts) { f.ExitCode, f.KillAt = 137, die.Add(-100*time.Millisecond) }), expected("stop_requested")},
		{"kill 29 s before the die still explains it", with(func(f *crashFacts) { f.ExitCode, f.KillAt = 137, die.Add(-29*time.Second) }), expected("stop_requested")},
		{"kill 31 s before the die no longer does", with(func(f *crashFacts) { f.ExitCode, f.KillAt = 137, die.Add(-31*time.Second) }), report(crashReasonExit)},
		{"kill after the die does not explain it", with(func(f *crashFacts) { f.ExitCode, f.KillAt = 137, die.Add(2*time.Second) }), report(crashReasonExit)},
		{"stop event right after the die (any signal)", with(func(f *crashFacts) { f.ExitCode, f.StopAt = 130, die.Add(200*time.Millisecond) }), expected("stop_requested")},
		{"stop event long after is unrelated", with(func(f *crashFacts) { f.ExitCode, f.StopAt = 130, die.Add(10*time.Second) }), report(crashReasonExit)},
		{"unhealthy then clean exit", with(func(f *crashFacts) { f.UnhealthyAt = die.Add(-90 * time.Second) }), report(crashReasonUnhealthy)},
		{"unhealthy exactly two minutes before", with(func(f *crashFacts) { f.UnhealthyAt = die.Add(-2 * time.Minute) }), report(crashReasonUnhealthy)},
		{"unhealthy too long ago", with(func(f *crashFacts) { f.UnhealthyAt = die.Add(-121 * time.Second) }), expected("clean_exit")},
		{"unhealthy then watchdog restart (sigterm)", with(func(f *crashFacts) {
			f.ExitCode, f.KillAt, f.UnhealthyAt = 143, die.Add(-time.Second), die.Add(-30*time.Second)
		}), report(crashReasonUnhealthy)},
		{"unhealthy then crash keeps the more direct reason", with(func(f *crashFacts) { f.ExitCode, f.UnhealthyAt = 1, die.Add(-30*time.Second) }), report(crashReasonExit)},
		{"unhealthy reported only after the die is ignored", with(func(f *crashFacts) { f.UnhealthyAt = die.Add(time.Second) }), expected("clean_exit")},
		{"never unhealthy", with(func(f *crashFacts) { f.ExitCode = 0 }), expected("clean_exit")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, classifyDeath(tc.f))
		})
	}
}

func TestClassifyDeath_LightHouseInitiatedStops(t *testing.T) {
	die := crashT0
	consulted := 0
	byLightHouse := func(answer bool) func() bool {
		return func() bool { consulted++; return answer }
	}

	f := crashFacts{HasDie: true, DieAt: die, HasExit: true, ExitCode: 137, ByLightHouse: byLightHouse(true)}
	assert.Equal(t, crashVerdict{Why: "lighthouse_action"}, classifyDeath(f), "a stop LightHouse recorded is expected")
	assert.Equal(t, 1, consulted)

	consulted = 0
	f.ByLightHouse = byLightHouse(false)
	assert.Equal(t, crashVerdict{Report: true, Reason: crashReasonExit}, classifyDeath(f))
	assert.Equal(t, 1, consulted)

	consulted = 0
	f.OOM, f.ByLightHouse = true, byLightHouse(true)
	assert.Equal(t, crashVerdict{Report: true, Reason: crashReasonOOM}, classifyDeath(f), "an OOM kill is always reported")
	assert.Zero(t, consulted, "the database is not consulted when the answer cannot change")

	consulted = 0
	clean := crashFacts{HasDie: true, DieAt: die, HasExit: true, ExitCode: 0, ByLightHouse: byLightHouse(true)}
	assert.Equal(t, crashVerdict{Why: "clean_exit"}, classifyDeath(clean))
	assert.Zero(t, consulted, "clean exits never touch the database")
}

func TestCrashTracker_DieWaitsForTheDebounceWindow(t *testing.T) {
	tr, clock := newTestCrashTracker()
	assert.Empty(t, tr.observe(dieEvent("c1", "web", crashT0, 1)))
	assert.Empty(t, tr.due(), "the death is still collecting events")

	clock.Advance(crashDebounce)
	due := tr.due()
	require.Len(t, due, 1)
	d := due[0]
	assert.Equal(t, "c1", d.ID)
	assert.Equal(t, "web", d.Name)
	assert.True(t, d.HasDie)
	assert.True(t, d.HasExit)
	assert.Equal(t, 1, d.ExitCode)
	assert.False(t, d.OOM)
	assert.Empty(t, tr.due(), "a death is handed out once")
}

func TestCrashTracker_OOMAndDieBecomeOneDeath(t *testing.T) {
	for _, order := range [][]string{{"oom", "die"}, {"die", "oom"}} {
		t.Run(order[0]+" then "+order[1], func(t *testing.T) {
			tr, clock := newTestCrashTracker()
			for i, action := range order {
				at := crashT0.Add(time.Duration(i) * 20 * time.Millisecond)
				ev := crashEvent("oom", "c1", "web", at, nil)
				if action == "die" {
					ev = dieEvent("c1", "web", at, 137)
				}
				assert.Empty(t, tr.observe(ev))
				clock.Advance(20 * time.Millisecond)
			}
			clock.Advance(crashDebounce)
			due := tr.due()
			require.Len(t, due, 1, "oom + die for the same death is a single death")
			assert.True(t, due[0].OOM)
			assert.True(t, due[0].HasDie)
			assert.Equal(t, 137, due[0].ExitCode)
			assert.Equal(t, crashVerdict{Report: true, Reason: crashReasonOOM}, classifyDeath(due[0].facts(nil)))
		})
	}
}

func TestCrashTracker_OOMWithoutADieWaitsLongerThenStandsAlone(t *testing.T) {
	tr, clock := newTestCrashTracker()
	tr.observe(crashEvent("oom", "c1", "web", crashT0, nil))

	clock.Advance(crashDebounce + 100*time.Millisecond)
	assert.Empty(t, tr.due(), "the die may still be on its way")

	clock.Advance(crashOOMWait)
	due := tr.due()
	require.Len(t, due, 1)
	assert.True(t, due[0].OOM)
	assert.False(t, due[0].HasDie, "the container survived the OOM kill")
	assert.Equal(t, crashT0, due[0].when())
}

func TestCrashTracker_DieArrivingAfterAnOOMShortensTheWait(t *testing.T) {
	tr, clock := newTestCrashTracker()
	tr.observe(crashEvent("oom", "c1", "web", crashT0, nil))
	clock.Advance(100 * time.Millisecond)
	tr.observe(dieEvent("c1", "web", crashT0.Add(100*time.Millisecond), 137))

	clock.Advance(crashDebounce)
	assert.Len(t, tr.due(), 1, "no need to wait the full OOM window once the die is in")
}

func TestCrashTracker_StopRequestsExplainTheDie(t *testing.T) {
	t.Run("docker stop: kill, die, stop", func(t *testing.T) {
		tr, clock := newTestCrashTracker()
		tr.observe(killEvent("c1", "web", crashT0, 15))
		tr.observe(dieEvent("c1", "web", crashT0.Add(2*time.Second), 143))
		tr.observe(crashEvent("stop", "c1", "web", crashT0.Add(2*time.Second+10*time.Millisecond), nil))
		clock.Advance(crashDebounce)
		due := tr.due()
		require.Len(t, due, 1)
		assert.Equal(t, crashVerdict{Why: "stop_requested"}, classifyDeath(due[0].facts(nil)))
	})

	t.Run("docker kill with the default signal", func(t *testing.T) {
		tr, clock := newTestCrashTracker()
		tr.observe(killEvent("c1", "web", crashT0, 9))
		tr.observe(dieEvent("c1", "web", crashT0.Add(5*time.Millisecond), 137))
		clock.Advance(crashDebounce)
		due := tr.due()
		require.Len(t, due, 1)
		assert.Equal(t, crashVerdict{Why: "stop_requested"}, classifyDeath(due[0].facts(nil)))
	})

	t.Run("a reload signal is not a stop request", func(t *testing.T) {
		tr, clock := newTestCrashTracker()
		tr.observe(killEvent("c1", "web", crashT0, 1)) // SIGHUP, docker kill -s HUP
		tr.observe(dieEvent("c1", "web", crashT0.Add(5*time.Second), 1))
		clock.Advance(crashDebounce)
		due := tr.due()
		require.Len(t, due, 1)
		assert.Equal(t, crashVerdict{Report: true, Reason: crashReasonExit}, classifyDeath(due[0].facts(nil)))
	})

	t.Run("a stop request for the previous run does not explain a later crash", func(t *testing.T) {
		tr, clock := newTestCrashTracker()
		tr.observe(killEvent("c1", "web", crashT0, 15))
		tr.observe(crashEvent("start", "c1", "web", crashT0.Add(3*time.Second), nil)) // restarted
		tr.observe(dieEvent("c1", "web", crashT0.Add(10*time.Second), 1))
		clock.Advance(crashDebounce)
		due := tr.due()
		require.Len(t, due, 1)
		assert.Equal(t, crashVerdict{Report: true, Reason: crashReasonExit}, classifyDeath(due[0].facts(nil)))
	})
}

func TestCrashTracker_UnhealthyThenDie(t *testing.T) {
	tr, clock := newTestCrashTracker()
	tr.observe(crashEvent("health_status: unhealthy", "c1", "web", crashT0, nil))
	tr.observe(dieEvent("c1", "web", crashT0.Add(90*time.Second), 0))
	clock.Advance(crashDebounce)
	due := tr.due()
	require.Len(t, due, 1)
	assert.Equal(t, crashVerdict{Report: true, Reason: crashReasonUnhealthy}, classifyDeath(due[0].facts(nil)))

	t.Run("recovering clears the unhealthy state", func(t *testing.T) {
		tr, clock := newTestCrashTracker()
		tr.observe(crashEvent("health_status: unhealthy", "c1", "web", crashT0, nil))
		tr.observe(crashEvent("health_status: healthy", "c1", "web", crashT0.Add(10*time.Second), nil))
		tr.observe(dieEvent("c1", "web", crashT0.Add(30*time.Second), 0))
		clock.Advance(crashDebounce)
		due := tr.due()
		require.Len(t, due, 1)
		assert.Equal(t, crashVerdict{Why: "clean_exit"}, classifyDeath(due[0].facts(nil)))
	})

	t.Run("a restart starts the new run healthy", func(t *testing.T) {
		tr, clock := newTestCrashTracker()
		tr.observe(crashEvent("health_status: unhealthy", "c1", "web", crashT0, nil))
		tr.observe(crashEvent("start", "c1", "web", crashT0.Add(5*time.Second), nil))
		tr.observe(dieEvent("c1", "web", crashT0.Add(30*time.Second), 0))
		clock.Advance(crashDebounce)
		due := tr.due()
		require.Len(t, due, 1)
		assert.Equal(t, crashVerdict{Why: "clean_exit"}, classifyDeath(due[0].facts(nil)))
	})
}

func TestCrashTracker_RestartLoopsProduceOneDeathPerDie(t *testing.T) {
	tr, clock := newTestCrashTracker()

	require.Empty(t, tr.observe(dieEvent("c1", "web", crashT0, 1)))
	// A restart policy brings it back within the debounce window: the start
	// closes the first death at once.
	ready := tr.observe(crashEvent("start", "c1", "web", crashT0.Add(100*time.Millisecond), nil))
	require.Len(t, ready, 1)
	assert.Equal(t, 1, ready[0].ExitCode)

	require.Empty(t, tr.observe(dieEvent("c1", "web", crashT0.Add(300*time.Millisecond), 1)))
	// A second die with no start in between (the start event was lost) also
	// closes the first one.
	ready = tr.observe(dieEvent("c1", "web", crashT0.Add(350*time.Millisecond), 2))
	require.Len(t, ready, 1)
	assert.Equal(t, 1, ready[0].ExitCode)

	clock.Advance(crashDebounce)
	due := tr.due()
	require.Len(t, due, 1)
	assert.Equal(t, 2, due[0].ExitCode)
}

func TestCrashTracker_TwoOOMDeathsInARow(t *testing.T) {
	tr, _ := newTestCrashTracker()
	tr.observe(crashEvent("oom", "c1", "web", crashT0, nil))
	tr.observe(dieEvent("c1", "web", crashT0.Add(5*time.Millisecond), 137))
	ready := tr.observe(crashEvent("oom", "c1", "web", crashT0.Add(300*time.Millisecond), nil))
	require.Len(t, ready, 1, "an oom after a complete oom+die belongs to the next death")
	assert.True(t, ready[0].OOM && ready[0].HasDie)
}

func TestCrashTracker_StartRecordsTheRunStartForUptime(t *testing.T) {
	tr, clock := newTestCrashTracker()
	tr.observe(crashEvent("start", "c1", "web", crashT0, nil))
	tr.observe(dieEvent("c1", "web", crashT0.Add(12*time.Minute), 1))
	clock.Advance(crashDebounce)
	due := tr.due()
	require.Len(t, due, 1)
	assert.Equal(t, crashT0, due[0].StartedAt)
}

func TestCrashTracker_DestroyKeepsAPendingDeathUntilItIsJudged(t *testing.T) {
	tr, clock := newTestCrashTracker()
	// docker run --rm: the container is destroyed right after it dies.
	tr.observe(dieEvent("c1", "job", crashT0, 3))
	tr.observe(crashEvent("destroy", "c1", "job", crashT0.Add(20*time.Millisecond), nil))
	require.Equal(t, 1, tr.size())

	clock.Advance(crashDebounce)
	due := tr.due()
	require.Len(t, due, 1)
	assert.Equal(t, 3, due[0].ExitCode)
	assert.Zero(t, tr.size(), "the track is gone once the death was handed out")

	tr.observe(crashEvent("destroy", "c2", "idle", crashT0, nil))
	assert.Zero(t, tr.size(), "destroying an idle container forgets it immediately")
}

func TestCrashTracker_IgnoresIrrelevantEvents(t *testing.T) {
	tr, _ := newTestCrashTracker()
	for _, ev := range []eventbus.Event{
		crashEvent("exec_start: sh", "c1", "web", crashT0, nil),
		crashEvent("create", "c1", "web", crashT0, nil),
		crashEvent("attach", "c1", "web", crashT0, nil),
		{Time: crashT0, Scope: "network", Action: "die", ActorID: "n1"},
		{Time: crashT0, Scope: "container", Action: "die", ActorID: ""},
	} {
		assert.Empty(t, tr.observe(ev))
	}
	assert.Zero(t, tr.size())
}

func TestCrashTracker_DoesNotShareTheEventsAttributeMap(t *testing.T) {
	tr, clock := newTestCrashTracker()
	attrs := map[string]string{"exitCode": "1", "com.docker.compose.project": "shop"}
	tr.observe(crashEvent("die", "c1", "web", crashT0, attrs))
	attrs["com.docker.compose.project"] = "mutated by another subscriber"

	clock.Advance(crashDebounce)
	due := tr.due()
	require.Len(t, due, 1)
	assert.Equal(t, "shop", due[0].Attrs["com.docker.compose.project"])
}

func TestCrashTracker_StaysBounded(t *testing.T) {
	tr, clock := newTestCrashTracker()
	for i := 0; i < crashMaxTracks+500; i++ {
		tr.observe(crashEvent("start", "id-"+strconv.Itoa(i), "c", crashT0, nil))
	}
	assert.LessOrEqual(t, tr.size(), crashMaxTracks)

	clock.Advance(crashTrackTTL + time.Minute)
	tr.prune()
	assert.Zero(t, tr.size(), "idle containers are forgotten after the TTL")

	// A container with an undecided death is never pruned.
	tr.observe(dieEvent("keep", "web", clock.Now(), 1))
	clock.Advance(crashTrackTTL + time.Minute)
	tr.prune()
	assert.Equal(t, 1, tr.size())
}

func TestCrashTracker_SnapshotsLiveStatsBeforeThePollerPrunesThem(t *testing.T) {
	const id = "livestats0000000000000000000000000000000000000000000000000000abcd"
	liveStatsMu.Lock()
	liveStatsCache[id] = struct {
		CPU            float64
		Memory         int64
		NetRxBytes     int64
		NetTxBytes     int64
		DiskReadBytes  int64
		DiskWriteBytes int64
	}{CPU: 87.5, Memory: 123456789}
	liveStatsMu.Unlock()
	t.Cleanup(func() {
		liveStatsMu.Lock()
		delete(liveStatsCache, id)
		liveStatsMu.Unlock()
	})

	clock := &fakeCrashClock{now: crashT0}
	tr := newCrashTracker(clock.Now) // the real snapshot function
	tr.observe(dieEvent(id, "web", crashT0, 1))

	// The stats poller prunes stopped containers on its next tick.
	liveStatsMu.Lock()
	delete(liveStatsCache, id)
	liveStatsMu.Unlock()

	clock.Advance(crashDebounce)
	due := tr.due()
	require.Len(t, due, 1)
	require.NotNil(t, due[0].Live)
	assert.InDelta(t, 87.5, due[0].Live.CPU, 0.001)
	assert.EqualValues(t, 123456789, due[0].Live.Memory)
}
