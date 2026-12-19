package eventbus

import (
	"bytes"
	"context"
	"errors"
	"log"
	"testing"
	"time"

	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCov2Event_ExitCodeRejectsGarbage(t *testing.T) {
	for _, raw := range []string{"abc", "1.5", "0x1", " 1"} {
		_, ok := Event{Attributes: map[string]string{"exitCode": raw}}.ExitCode()
		assert.False(t, ok, raw)
	}
	code, ok := Event{Attributes: map[string]string{"exitCode": "-1"}}.ExitCode()
	assert.True(t, ok)
	assert.Equal(t, -1, code)
	assert.False(t, Event{Scope: "network"}.IsContainer())
}

func TestCov2Bus_SubscribeClampsBufferToOne(t *testing.T) {
	bus := NewBus()
	ch, cancel := bus.Subscribe("tiny", 0)
	defer cancel()
	assert.Equal(t, 1, cap(ch))

	bus.Publish(Event{Action: "a"})
	bus.Publish(Event{Action: "b"})
	st := bus.Stats()["tiny"]
	assert.EqualValues(t, 1, st.Delivered)
	assert.EqualValues(t, 1, st.Dropped)
	assert.Equal(t, 1, st.Queued)
	assert.Equal(t, "a", (<-ch).Action, "the oldest event is kept, not the newest")

	cancel()
	assert.NotContains(t, bus.Stats(), "tiny", "an unsubscribed consumer no longer shows up")
	bus.Publish(Event{Action: "c"})
}

func TestCov2Bus_StatsSumsSubscribersSharingAName(t *testing.T) {
	bus := NewBus()
	_, c1 := bus.Subscribe("same", 2)
	_, c2 := bus.Subscribe("same", 2)
	defer c1()
	defer c2()
	bus.Publish(Event{})
	assert.EqualValues(t, 2, bus.Stats()["same"].Delivered)
	assert.Equal(t, 2, bus.Stats()["same"].Queued)
}

func TestCov2Run_NilDependenciesReturnImmediately(t *testing.T) {
	done := make(chan struct{})
	go func() {
		Run(context.Background(), nil, NewBus())
		Run(context.Background(), &fakeSource{}, nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run must not block without a source or a bus")
	}
}

func TestCov2Run_CancelDuringBackoffReturns(t *testing.T) {
	closed := make(chan events.Message)
	close(closed)
	src := &fakeSource{streams: []client.EventsResult{{Messages: closed, Err: make(chan error)}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Run(ctx, src, NewBus()); close(done) }()
	for i := 0; i < 100; i++ {
		src.mu.Lock()
		calls := src.calls
		src.mu.Unlock()
		if calls > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run kept waiting for its backoff after cancellation")
	}
	assert.Equal(t, 1, src.calls, "no reconnect after cancellation")
}

func TestCov2StreamOnce_ErrorsAreLoggedAndCancellationIsQuiet(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	bus := NewBus()
	ch, cancel := bus.Subscribe("t", 4)
	defer cancel()

	got := streamOnce(context.Background(), &fakeSource{streams: []client.EventsResult{
		scriptedStream([]events.Message{{Type: events.ContainerEventType, Action: events.ActionStart}}, errors.New("EOF from daemon")),
	}}, bus)
	assert.True(t, got)
	assert.Contains(t, buf.String(), "EOF from daemon")
	require.Len(t, ch, 1)

	buf.Reset()
	got = streamOnce(context.Background(), &fakeSource{streams: []client.EventsResult{scriptedStream(nil, context.Canceled)}}, bus)
	assert.False(t, got)
	assert.Empty(t, buf.String(), "context.Canceled is not worth logging")

	errs := make(chan error)
	close(errs)
	got = streamOnce(context.Background(), &fakeSource{streams: []client.EventsResult{{Messages: make(chan events.Message), Err: errs}}}, bus)
	assert.False(t, got, "a closed error channel ends the stream")
	assert.Empty(t, buf.String())

	ctx, stop := context.WithCancel(context.Background())
	stop()
	got = streamOnce(ctx, &fakeSource{}, bus)
	assert.False(t, got, "a cancelled context ends the stream")
	got = streamOnce(ctx, &fakeSource{streams: []client.EventsResult{scriptedStream(nil, errors.New("late"))}}, bus)
	assert.False(t, got)
	assert.NotContains(t, buf.String(), "late", "errors after cancellation are expected noise")
}

func TestCov2FromMessage_Timestamps(t *testing.T) {
	ev := fromMessage(events.Message{Type: events.ContainerEventType, Time: 1700000000, Actor: events.Actor{ID: "x", Attributes: map[string]string{"name": "/a/b", "image": "i"}}})
	assert.Equal(t, time.Unix(1700000000, 0), ev.Time, "second resolution is used when no nanoseconds are given")
	assert.Equal(t, "a/b", ev.Name, "only one leading slash is removed")
	assert.Equal(t, "i", ev.Image)

	nano := fromMessage(events.Message{Time: 5, TimeNano: 7_000_000_123})
	assert.Equal(t, time.Unix(7, 123), nano.Time, "nanoseconds win over seconds")

	before := time.Now()
	now := fromMessage(events.Message{Type: events.VolumeEventType, Actor: events.Actor{Attributes: map[string]string{"name": "/v", "image": "i"}}})
	assert.False(t, now.Time.Before(before), "a message without a time is stamped on arrival")
	assert.Empty(t, now.Name, "name and image are only extracted for containers")
	assert.Empty(t, now.Image)
	assert.Equal(t, "volume", now.Scope)
}
