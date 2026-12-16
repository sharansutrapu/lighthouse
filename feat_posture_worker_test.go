package main

import (
	"context"
	"testing"
	"time"

	"lighthouse/eventbus"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPostureWorkFor(t *testing.T) {
	ev := func(scope, action string) eventbus.Event {
		return eventbus.Event{Scope: scope, Action: action, ActorID: "abc123", Name: "web"}
	}
	for name, tc := range map[string]struct {
		event eventbus.Event
		want  bool
		gone  bool
	}{
		"create":                        {ev("container", "create"), true, false},
		"start":                         {ev("container", "start"), true, false},
		"update":                        {ev("container", "update"), true, false},
		"destroy forgets":               {ev("container", "destroy"), true, true},
		"die is not a configuration":    {ev("container", "die"), false, false},
		"exec is not a configuration":   {ev("container", "exec_create: sh"), false, false},
		"health status":                 {ev("container", "health_status: healthy"), false, false},
		"image events are ignored":      {ev("image", "pull"), false, false},
		"remote nodes are not ours":     {eventbus.Event{Scope: "container", Action: "start", ActorID: "x", Name: "web", NodeID: "spoke"}, false, false},
		"no id and no name":             {eventbus.Event{Scope: "container", Action: "start"}, false, false},
		"destroy needs a name to close": {eventbus.Event{Scope: "container", Action: "destroy", ActorID: "x"}, false, false},
	} {
		work, ok := postureWorkFor(tc.event)
		assert.Equal(t, tc.want, ok, name)
		if ok {
			assert.Equal(t, tc.gone, work.gone, name)
		}
	}
	work, _ := postureWorkFor(eventbus.Event{Scope: "container", Action: "start", Name: "web"})
	assert.Equal(t, "web", work.ref, "the name stands in for a missing id")
}

func startPostureWorker(t *testing.T, eng *postureEngine, cfg postureWorkerConfig) (*eventbus.Bus, func()) {
	t.Helper()
	bus := eventbus.NewBus()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runPostureWorker(ctx, eng, bus, cfg)
		close(done)
	}()
	require.Eventually(t, func() bool { _, ok := bus.Stats()["posture"]; return ok }, 2*time.Second, 5*time.Millisecond, "the worker subscribes to the event bus")
	return bus, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("the worker did not stop when its context was cancelled")
		}
	}
}

func TestPostureWorker_EvaluatesContainersOnLifecycleEvents(t *testing.T) {
	setupPostureDB(t)
	d := newPostureDaemon()
	eng := testEngine(t, d)
	bus, stop := startPostureWorker(t, eng, postureWorkerConfig{FullInterval: time.Hour, StartDelay: time.Hour, Debounce: 40 * time.Millisecond, MinGap: 5 * time.Millisecond})
	defer stop()

	d.add("web", "nginx:1.27", func(m map[string]interface{}) { setPath(m, "HostConfig.Privileged", true) })
	bus.Publish(eventbus.Event{Scope: "container", Action: "create", ActorID: fakeContainerID("web"), Name: "web"})
	require.Eventually(t, func() bool { return len(openIDs(t, "web")) == 1 }, 3*time.Second, 20*time.Millisecond)
	assert.Equal(t, []string{"PH-001"}, openIDs(t, "web"))

	// A burst of events for one container causes one inspection.
	d.mu.Lock()
	before := d.inspects
	d.mu.Unlock()
	d.add("burst", "nginx:1.27", func(m map[string]interface{}) { setPath(m, "HostConfig.Privileged", true) })
	for _, action := range []string{"create", "start", "update", "start"} {
		bus.Publish(eventbus.Event{Scope: "container", Action: action, ActorID: fakeContainerID("burst"), Name: "burst"})
	}
	require.Eventually(t, func() bool { return len(openIDs(t, "burst")) == 1 }, 3*time.Second, 20*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	d.mu.Lock()
	assert.Equal(t, before+1, d.inspects, "four events within the debounce window mean one evaluation")
	d.mu.Unlock()

	// Unrelated events cost nothing.
	bus.Publish(eventbus.Event{Scope: "container", Action: "die", ActorID: fakeContainerID("web"), Name: "web"})
	bus.Publish(eventbus.Event{Scope: "container", Action: "exec_create: sh", ActorID: fakeContainerID("web"), Name: "web"})
	bus.Publish(eventbus.Event{Scope: "image", Action: "pull", ActorID: "nginx:1.27"})
	time.Sleep(150 * time.Millisecond)
	d.mu.Lock()
	assert.Equal(t, before+1, d.inspects)
	d.mu.Unlock()

	// Destroying a container closes its findings without asking Docker.
	d.remove("web")
	bus.Publish(eventbus.Event{Scope: "container", Action: "destroy", ActorID: fakeContainerID("web"), Name: "web"})
	require.Eventually(t, func() bool { return len(openIDs(t, "web")) == 0 }, 3*time.Second, 20*time.Millisecond)
	assert.Equal(t, postureStatusFixed, oneFinding(t, "PH-001", "web").Status)
	assert.Equal(t, []string{"PH-001"}, openIDs(t, "burst"), "other containers are untouched")
}

func TestPostureWorker_RunsAFullEvaluationShortlyAfterStart(t *testing.T) {
	setupPostureDB(t)
	d := newPostureDaemon()
	d.info["LiveRestoreEnabled"] = false
	d.add("web", "nginx:1.27")
	eng := testEngine(t, d)
	_, stop := startPostureWorker(t, eng, postureWorkerConfig{FullInterval: 50 * time.Millisecond, StartDelay: 10 * time.Millisecond, Debounce: time.Second, MinGap: time.Second})
	defer stop()

	require.Eventually(t, func() bool { return len(openIDs(t, postureHostSubject)) == 1 }, 3*time.Second, 20*time.Millisecond)
	assert.Equal(t, []string{"PH-021"}, openIDs(t, postureHostSubject))

	// And it keeps going: the daemon changes, the next scheduled run notices.
	d.mu.Lock()
	d.info["LiveRestoreEnabled"] = true
	d.mu.Unlock()
	require.Eventually(t, func() bool { return len(openIDs(t, postureHostSubject)) == 0 }, 3*time.Second, 20*time.Millisecond)
}

func TestPostureWorker_SurvivesDockerFailuresAndPanics(t *testing.T) {
	setupPostureDB(t)
	d := newPostureDaemon()
	d.infoFails = true
	eng := testEngine(t, d)
	_, stop := startPostureWorker(t, eng, postureWorkerConfig{FullInterval: 20 * time.Millisecond, StartDelay: 5 * time.Millisecond, Debounce: time.Second, MinGap: time.Second})
	time.Sleep(150 * time.Millisecond)
	stop() // returns: failing evaluations did not wedge it

	assert.NotPanics(t, func() { guardPosture("test", func() { panic("boom") }) })
	assert.NotPanics(t, func() { postureWorker(context.Background(), nil) }, "a missing Docker client ends the worker quietly")
}
