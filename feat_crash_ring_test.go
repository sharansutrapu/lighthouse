package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
	"lighthouse/eventbus"
)

func ringWrite(r *crashRing, id string, lines ...string) {
	r.write(id, []byte(strings.Join(lines, "\n")+"\n"))
}

func (r *crashRing) size() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.entries)
}

func reserveRing(t *testing.T, r *crashRing, id string) {
	t.Helper()
	require.True(t, r.reserve(id, nil, func() {}), id)
}

func TestCrashRing_KeepsTheLastHundredLines(t *testing.T) {
	r := newCrashRing(nil)
	reserveRing(t, r, "c1")
	for i := 0; i < 250; i++ {
		ringWrite(r, "c1", fmt.Sprintf("line-%03d", i))
	}
	got := r.take("c1")
	require.NotNil(t, got)
	lines := strings.Split(strings.TrimSuffix(got.Text, "\n"), "\n")
	require.Len(t, lines, crashRingLines)
	assert.Equal(t, "line-150", lines[0])
	assert.Equal(t, "line-249", lines[len(lines)-1])
	assert.True(t, got.Truncated, "older output was dropped")
	assert.True(t, strings.HasSuffix(got.Text, "\n"))
}

func TestCrashRing_ShortOutputIsNotMarkedTruncated(t *testing.T) {
	r := newCrashRing(nil)
	reserveRing(t, r, "c1")
	ringWrite(r, "c1", "one", "two")
	got := r.take("c1")
	require.NotNil(t, got)
	assert.Equal(t, "one\ntwo\n", got.Text)
	assert.False(t, got.Truncated)
}

func TestCrashRing_IsBoundedInBytesAndLineLength(t *testing.T) {
	r := newCrashRing(nil)
	reserveRing(t, r, "c1")
	for i := 0; i < 90; i++ {
		ringWrite(r, "c1", fmt.Sprintf("%02d %s", i, strings.Repeat("x", 3000)))
	}
	got := r.take("c1")
	require.NotNil(t, got)
	assert.LessOrEqual(t, len(got.Text), crashRingBytes+crashRingLines, "the byte budget holds")
	assert.True(t, got.Truncated)
	assert.Contains(t, got.Text, "89 ", "the newest lines survive")
	for _, line := range strings.Split(strings.TrimSuffix(got.Text, "\n"), "\n") {
		assert.LessOrEqual(t, len(line), crashRingLineBytes+len("…"), "every line is clipped")
	}
}

func TestCrashRing_AssemblesLinesAcrossWritesAndKeepsTheUnfinishedOne(t *testing.T) {
	r := newCrashRing(nil)
	reserveRing(t, r, "c1")
	r.write("c1", []byte("first li"))
	r.write("c1", []byte("ne\r\nsecond\nthi"))
	r.write("c1", []byte("rd"))
	got := r.take("c1")
	require.NotNil(t, got)
	assert.Equal(t, "first line\nsecond\nthird\n", got.Text, "CRLF is trimmed and the line that never ended is kept")
}

func TestCrashRing_ALineThatNeverEndsIsCut(t *testing.T) {
	r := newCrashRing(nil)
	reserveRing(t, r, "c1")
	for i := 0; i < 50; i++ {
		r.write("c1", []byte(strings.Repeat("a", 1000)))
	}
	got := r.take("c1")
	require.NotNil(t, got)
	for _, line := range strings.Split(strings.TrimSuffix(got.Text, "\n"), "\n") {
		assert.LessOrEqual(t, len(line), crashRingLineBytes+len("…"), "the text is cut into lines instead of growing without end")
	}
	assert.Less(t, len(got.Text), 50*1000)
}

func TestCrashRing_HoldsAtMostFiftyContainers(t *testing.T) {
	r := newCrashRing(nil)
	for i := 0; i < crashRingContainers; i++ {
		reserveRing(t, r, fmt.Sprintf("c%02d", i))
	}
	assert.False(t, r.reserve("one-too-many", nil, func() {}), "the ring is full")
	assert.False(t, r.reserve("c00", nil, func() {}), "a container has one slot")
	assert.Equal(t, crashRingContainers, r.size())

	r.take("c07")
	assert.True(t, r.reserve("one-too-many", nil, func() {}), "a slot was freed")
	assert.False(t, r.has("c07"))
	assert.True(t, r.has("one-too-many"))
}

func TestCrashRing_WritesToUnknownContainersAreIgnored(t *testing.T) {
	r := newCrashRing(nil)
	ringWrite(r, "nobody", "hello")
	assert.Zero(t, r.size(), "output never creates a slot")
	assert.Nil(t, r.take("nobody"))
}

func TestCrashRing_TakeDiscardsTheSlotAndStopsTheFollower(t *testing.T) {
	r := newCrashRing(nil)
	var stopped atomic.Int32
	require.True(t, r.reserve("c1", nil, func() { stopped.Add(1) }))
	ringWrite(r, "c1", "bye")

	got := r.take("c1")
	require.NotNil(t, got)
	assert.Equal(t, "bye\n", got.Text)
	assert.EqualValues(t, 1, stopped.Load(), "the follower is told to stop")
	assert.Nil(t, r.take("c1"), "a second take finds nothing")
	assert.Zero(t, r.size())

	require.True(t, r.reserve("silent", nil, func() {}))
	assert.Nil(t, r.take("silent"), "a container that printed nothing has no logs")
}

func TestCrashRing_ExpiresStoppedStreamsWhoseDeathNeverArrived(t *testing.T) {
	clock := &fakeCrashClock{now: crashT0}
	r := newCrashRing(clock.Now)
	reserveRing(t, r, "running")
	reserveRing(t, r, "ended")
	r.end("ended")

	r.expire()
	assert.Equal(t, 2, r.size(), "nothing is stale yet")

	clock.Advance(crashRingStaleAfter + time.Second)
	r.expire()
	assert.True(t, r.has("running"), "a stream that is still being followed is never dropped")
	assert.False(t, r.has("ended"))
}

func TestCrashCredentialEnv_KeepsOnlyValuesWorthMasking(t *testing.T) {
	got := crashCredentialEnv([]string{"PATH=/usr/bin", "DB_PASSWORD=hunter2hunter2", "API_TOKEN=short", "NOEQUALS", "STRIPE_SECRET=sk_live_0123456789"})
	assert.Equal(t, []string{"DB_PASSWORD=hunter2hunter2", "STRIPE_SECRET=sk_live_0123456789"}, got)
	assert.Empty(t, crashCredentialEnv(nil))
}

func TestCrashUseRing_FillsInLogsAndMasksSecrets(t *testing.T) {
	ring := &crashRingLogs{
		Text:      "2026-06-10T11:59:58Z connecting with password=hunter2hunter2\n2026-06-10T11:59:59Z token abc-very-secret-value rejected\n2026-06-10T12:00:00Z fatal: giving up\n",
		Truncated: true,
		Secrets:   []string{"API_TOKEN=abc-very-secret-value"},
	}
	r := &CrashReport{LogsUnavailable: true, LogsNote: "The container was already removed."}
	crashUseRing(r, ring)

	assert.False(t, r.LogsUnavailable)
	assert.True(t, r.LogsTruncated)
	assert.Contains(t, r.LogsNote, "--rm")
	assert.Contains(t, r.Logs, "fatal: giving up")
	assert.Contains(t, r.Logs, "password=[REDACTED]")
	assert.NotContains(t, r.Logs, "hunter2hunter2")
	assert.NotContains(t, r.Logs, "abc-very-secret-value", "values of credential variables are masked wherever they appear")
}

func TestCrashUseRing_LeavesTheReportAloneWhenThereIsNothing(t *testing.T) {
	for name, ring := range map[string]*crashRingLogs{"no ring": nil, "empty ring": {Text: ""}, "only control characters": {Text: "\x00\x07\n"}} {
		r := &CrashReport{LogsUnavailable: true, LogsNote: "gone"}
		crashUseRing(r, ring)
		assert.True(t, r.LogsUnavailable, name)
		assert.Equal(t, "gone", r.LogsNote, name)
		assert.Empty(t, r.Logs, name)
	}
}

func TestCapture_UsesTheRingWhenDockerHasNoLogs(t *testing.T) {
	ring := &crashRingLogs{Text: "2026-06-10T11:59:59Z last words\n"}

	t.Run("the container was removed", func(t *testing.T) {
		crashTestDB(t)
		docker := newCrashDocker(t) // knows no containers: inspect answers 404
		w, _ := newTestCrashWorker(docker.client())
		death := exitDeath("gone-1", "job", crashT0, 3)
		death.Ring = ring

		got, err := w.capture(context.Background(), death, exitVerdict)
		require.NoError(t, err)
		assert.True(t, got.Gone)
		assert.False(t, got.Report.LogsUnavailable)
		assert.Equal(t, "2026-06-10T11:59:59Z last words\n", got.Report.Logs)
		assert.Contains(t, got.Report.LogsNote, "--rm")
		assert.Zero(t, docker.logCalls())
	})

	t.Run("the daemon cannot be queried", func(t *testing.T) {
		crashTestDB(t)
		docker := newCrashDocker(t)
		docker.failInspect = 500
		w, _ := newTestCrashWorker(docker.client())
		death := exitDeath("c1", "job", crashT0, 3)
		death.Ring = ring

		got, err := w.capture(context.Background(), death, exitVerdict)
		require.NoError(t, err)
		assert.False(t, got.Gone)
		assert.Contains(t, got.Report.Logs, "last words")
	})

	t.Run("Docker's own logs win", func(t *testing.T) {
		crashTestDB(t)
		docker := newCrashDocker(t)
		docker.inspect["c1"] = crashInspectBody("c1", "job", nil)
		docker.logs["c1"] = dockerLogFrame(1, "2026-06-10T11:59:59Z from docker\n")
		w, _ := newTestCrashWorker(docker.client())
		death := exitDeath("c1", "job", crashT0, 3)
		death.Ring = ring

		got, err := w.capture(context.Background(), death, exitVerdict)
		require.NoError(t, err)
		assert.Contains(t, got.Report.Logs, "from docker")
		assert.NotContains(t, got.Report.Logs, "last words")
	})

	t.Run("a crash loop keeps logs only for some reports", func(t *testing.T) {
		crashTestDB(t)
		docker := newCrashDocker(t)
		w, _ := newTestCrashWorker(docker.client())
		for i := 0; i < 2; i++ {
			death := exitDeath("gone-"+fmt.Sprint(i), "job", crashT0.Add(time.Duration(i)*time.Second), 3)
			death.Ring = ring
			got, err := w.capture(context.Background(), death, exitVerdict)
			require.NoError(t, err)
			if i == 0 {
				assert.Contains(t, got.Report.Logs, "last words")
				continue
			}
			assert.Equal(t, 2, got.Report.LoopCount)
			assert.Empty(t, got.Report.Logs, "the second crash of a loop does not keep logs")
		}
	})
}

// ─── the worker following containers that remove themselves ───────────────────

func autoRemoveInspect(id, name string, mod func(state, cfg, host map[string]interface{})) string {
	return crashInspectBody(id, name, func(state, cfg, host map[string]interface{}) {
		state["Running"], state["Status"] = true, "running"
		host["AutoRemove"] = true
		if mod != nil {
			mod(state, cfg, host)
		}
	})
}

func ringText(w *crashWorker, id string) string {
	w.ring.mu.Lock()
	defer w.ring.mu.Unlock()
	e, ok := w.ring.entries[id]
	if !ok {
		return ""
	}
	return strings.Join(e.lines, "\n")
}

// writeFrames sends stdcopy frames to a follower's stream, failing the test
// instead of hanging when nobody reads them.
func writeFrames(t *testing.T, w io.Writer, frames ...[]byte) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		for _, f := range frames {
			if _, err := w.Write(f); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the log follower never read the stream")
	}
}

func followedContainer(t *testing.T, docker *crashDocker, id string) *io.PipeWriter {
	t.Helper()
	pr, pw := io.Pipe()
	docker.mu.Lock()
	docker.streams[id] = pr
	docker.mu.Unlock()
	t.Cleanup(func() { _ = pw.Close() })
	return pw
}

func TestCrashWorker_KeepsTheLastWordsOfAContainerThatRemovesItself(t *testing.T) {
	crashTestDB(t)
	const id = "c-job"
	docker := newCrashDocker(t)
	docker.inspect[id] = autoRemoveInspect(id, "job", func(state, cfg, host map[string]interface{}) {
		cfg["Env"] = []string{"PATH=/usr/bin", "API_TOKEN=abc-very-secret-value"}
	})
	stream := followedContainer(t, docker, id)
	w, alertsSink := newTestCrashWorker(docker.client())
	bus, _, _ := startCrashWorker(t, w)

	bus.Publish(liveEvent("start", id, "job", nil))
	require.Eventually(t, func() bool { return w.ring.has(id) }, 5*time.Second, 5*time.Millisecond, "the container is followed")

	writeFrames(t, stream,
		dockerLogFrame(1, "2026-06-10T11:59:57Z starting import\n"),
		dockerLogFrame(2, "2026-06-10T11:59:58Z connecting with password=hunter2hunter2\n"),
		dockerLogFrame(1, "2026-06-10T11:59:59Z token abc-very-secret-value was rejected\n"),
		dockerLogFrame(2, "2026-06-10T12:00:00Z fatal: import failed"), // no newline: it died mid-line
	)
	require.Eventually(t, func() bool { return strings.Contains(ringText(w, id), "token abc-very-secret-value was rejected") }, 5*time.Second, 5*time.Millisecond)

	// --rm: the daemon forgets the container the moment it exits.
	docker.setInspect(id, "")
	require.NoError(t, stream.Close())
	bus.Publish(liveDie(id, "job", 1))
	waitForReports(t, 1)
	require.Eventually(t, func() bool { return len(alertsSink.all()) == 1 }, 5*time.Second, 10*time.Millisecond)

	var r CrashReport
	require.NoError(t, db.GormDB.First(&r).Error)
	assert.False(t, r.LogsUnavailable)
	assert.Contains(t, r.LogsNote, "--rm")
	assert.Contains(t, r.Logs, "starting import")
	assert.Contains(t, r.Logs, "fatal: import failed", "the unfinished last line is kept")
	assert.Contains(t, r.Logs, "password=[REDACTED]")
	assert.NotContains(t, r.Logs, "hunter2hunter2")
	assert.NotContains(t, r.Logs, "abc-very-secret-value", "the credential variable's value is masked wherever it appears")
	assert.Zero(t, w.ring.size(), "the ring is discarded with the death")

	assert.Equal(t, 1, docker.followCalls())
	docker.mu.Lock()
	q := docker.logQueries[0]
	docker.mu.Unlock()
	assert.Equal(t, "1", q.Get("follow"))
	assert.Equal(t, "100", q.Get("tail"))
}

func TestCrashWorker_TheRingIsNotUsedWhileDockerStillHasTheLogs(t *testing.T) {
	crashTestDB(t)
	const id = "c-job"
	docker := newCrashDocker(t)
	docker.inspect[id] = autoRemoveInspect(id, "job", nil)
	docker.logs[id] = dockerLogFrame(1, "2026-06-10T12:00:00Z from the daemon\n")
	stream := followedContainer(t, docker, id)
	w, _ := newTestCrashWorker(docker.client())
	bus, _, _ := startCrashWorker(t, w)

	bus.Publish(liveEvent("start", id, "job", nil))
	require.Eventually(t, func() bool { return w.ring.has(id) }, 5*time.Second, 5*time.Millisecond)
	writeFrames(t, stream, dockerLogFrame(1, "2026-06-10T11:59:59Z only in the ring\n"))
	require.Eventually(t, func() bool { return ringText(w, id) != "" }, 5*time.Second, 5*time.Millisecond)

	// the container has exited but is not removed yet
	docker.setInspect(id, crashInspectBody(id, "job", nil))
	require.NoError(t, stream.Close())
	bus.Publish(liveDie(id, "job", 1))
	waitForReports(t, 1)

	var r CrashReport
	require.NoError(t, db.GormDB.First(&r).Error)
	assert.Contains(t, r.Logs, "from the daemon")
	assert.NotContains(t, r.Logs, "only in the ring")
	assert.Zero(t, w.ring.size())
}

func TestCrashWorker_TheRingIsDiscardedWithAnExpectedDeath(t *testing.T) {
	crashTestDB(t)
	const id = "c-job"
	docker := newCrashDocker(t)
	docker.inspect[id] = autoRemoveInspect(id, "job", nil)
	stream := followedContainer(t, docker, id)
	w, _ := newTestCrashWorker(docker.client())
	bus, _, _ := startCrashWorker(t, w)

	bus.Publish(liveEvent("start", id, "job", nil))
	require.Eventually(t, func() bool { return w.ring.has(id) }, 5*time.Second, 5*time.Millisecond)
	writeFrames(t, stream, dockerLogFrame(1, "2026-06-10T11:59:59Z all done\n"))
	require.NoError(t, stream.Close())

	bus.Publish(liveDie(id, "job", 0)) // a clean exit: nothing to report
	require.Eventually(t, func() bool { return w.ring.size() == 0 }, 5*time.Second, 10*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	assert.Zero(t, reportCount(t))
}

func TestCrashWorker_OnlyContainersThatRemoveThemselvesAreFollowed(t *testing.T) {
	crashTestDB(t)
	docker := newCrashDocker(t)
	docker.inspect["c-normal"] = crashInspectBody("c-normal", "web", func(state, cfg, host map[string]interface{}) {
		state["Running"], state["Status"] = true, "running"
	})
	docker.inspect["c-exited"] = autoRemoveInspect("c-exited", "quick", func(state, cfg, host map[string]interface{}) {
		state["Running"], state["Status"] = false, "exited"
	})
	docker.inspect["c-platform"] = autoRemoveInspect("c-platform", "lighthouse", nil)
	w, _ := newTestCrashWorker(docker.client())
	bus, _, _ := startCrashWorker(t, w)

	for id, name := range map[string]string{"c-normal": "web", "c-exited": "quick", "c-platform": "lighthouse", "c-gone": "ghost"} {
		bus.Publish(liveEvent("start", id, name, nil))
	}
	require.Eventually(t, func() bool { return len(docker.inspected()) >= 3 }, 5*time.Second, 5*time.Millisecond)
	time.Sleep(100 * time.Millisecond)

	assert.ElementsMatch(t, []string{"c-normal", "c-exited", "c-gone"}, docker.inspected(), "the platform container is never even inspected")
	assert.Zero(t, docker.followCalls(), "nothing is followed")
	assert.Zero(t, w.ring.size())
}

func TestCrashWorker_NoMoreThanFiftyContainersAreFollowed(t *testing.T) {
	crashTestDB(t)
	docker := newCrashDocker(t)
	w, _ := newTestCrashWorker(docker.client())
	for i := 0; i < crashRingContainers; i++ {
		reserveRing(t, w.ring, fmt.Sprintf("busy-%02d", i))
	}
	docker.inspect["c-late"] = autoRemoveInspect("c-late", "late", nil)
	w.ringConsider(context.Background(), "c-late")
	assert.False(t, w.ring.has("c-late"))
	assert.Zero(t, docker.followCalls())
	assert.Equal(t, crashRingContainers, w.ring.size())
}

func TestCrashWorker_FollowersStopWithTheWorker(t *testing.T) {
	crashTestDB(t)
	const id = "c-job"
	docker := newCrashDocker(t)
	docker.inspect[id] = autoRemoveInspect(id, "job", nil)
	followedContainer(t, docker, id) // a stream that never ends
	w, _ := newTestCrashWorker(docker.client())
	bus, cancel, done := startCrashWorker(t, w)

	bus.Publish(liveEvent("start", id, "job", nil))
	require.Eventually(t, func() bool { return docker.followCalls() == 1 }, 5*time.Second, 5*time.Millisecond)

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a worker with a follower still reading must stop when its context ends")
	}
}

func TestCrashWorker_StartEventsNeverBlockTheEventLoop(t *testing.T) {
	w, _ := newTestCrashWorker(nil)
	for i := 0; i < crashRingQueue; i++ {
		w.ringStart(liveEvent("start", fmt.Sprintf("c-%d", i), "job", nil))
	}
	require.Len(t, w.starts, crashRingQueue)

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		w.ringStart(liveEvent("start", "one-more", "job", nil)) // the queue is full: dropped, not waited for
		w.ringStart(liveEvent("die", "c-x", "job", nil))
		w.ringStart(eventbus.Event{Scope: "image", Action: "start", ActorID: "img"})
		w.ringStart(eventbus.Event{Scope: "container", Action: "start", ActorID: "remote", NodeID: "spoke-1"})
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("ringStart blocked on a full queue")
	}
	assert.Len(t, w.starts, crashRingQueue)
}

func TestCrashWorker_EventsFromOtherNodesAreIgnored(t *testing.T) {
	crashTestDB(t)
	docker := workerDocker(t, "c-remote", "c-control")
	w, alertsSink := newTestCrashWorker(docker.client())
	bus, _, _ := startCrashWorker(t, w)

	remote := liveDie("c-remote", "remote-job", 1)
	remote.NodeID = "spoke-1"
	bus.Publish(remote)
	bus.Publish(liveDie("c-control", "control", 1))
	waitForReports(t, 1)
	time.Sleep(400 * time.Millisecond)

	var names []string
	require.NoError(t, db.GormDB.Model(&CrashReport{}).Pluck("container_name", &names).Error)
	assert.Equal(t, []string{"control"}, names, "a capture reads the local daemon, which knows nothing about other nodes")
	assert.Len(t, alertsSink.all(), 1)
}
