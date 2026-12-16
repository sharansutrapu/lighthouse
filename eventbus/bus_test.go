package eventbus

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBus_FansOutToEverySubscriber(t *testing.T) {
	bus := NewBus()
	a, cancelA := bus.Subscribe("a", 4)
	b, cancelB := bus.Subscribe("b", 4)
	defer cancelA()
	defer cancelB()

	bus.Publish(Event{Action: "die", Name: "web"})

	for _, ch := range []<-chan Event{a, b} {
		select {
		case ev := <-ch:
			assert.Equal(t, "die", ev.Action)
		case <-time.After(time.Second):
			t.Fatal("subscriber did not receive the event")
		}
	}
}

func TestBus_SlowSubscriberDropsInsteadOfBlocking(t *testing.T) {
	bus := NewBus()
	slow, cancelSlow := bus.Subscribe("slow", 1)
	fast, cancelFast := bus.Subscribe("fast", 10)
	defer cancelSlow()
	defer cancelFast()

	done := make(chan struct{})
	go func() {
		for i := 0; i < 5; i++ {
			bus.Publish(Event{Action: "start"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Publish blocked on a full subscriber")
	}

	assert.Len(t, slow, 1)
	assert.Len(t, fast, 5, "a slow consumer must not starve a fast one")
	stats := bus.Stats()
	assert.EqualValues(t, 4, stats["slow"].Dropped)
	assert.EqualValues(t, 0, stats["fast"].Dropped)
}

func TestBus_UnsubscribeClosesTheChannelAndIsIdempotent(t *testing.T) {
	bus := NewBus()
	ch, cancel := bus.Subscribe("x", 1)
	cancel()
	cancel()
	_, open := <-ch
	assert.False(t, open)
	assert.NotPanics(t, func() { bus.Publish(Event{}) })
}

func TestBus_ConcurrentPublishAndUnsubscribe(t *testing.T) {
	bus := NewBus()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				bus.Publish(Event{Action: "x"})
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				ch, cancel := bus.Subscribe("c", 2)
				select {
				case <-ch:
				default:
				}
				cancel()
			}
		}()
	}
	wg.Wait()
}

func TestEvent_ExitCode(t *testing.T) {
	code, ok := Event{Attributes: map[string]string{"exitCode": "137"}}.ExitCode()
	assert.True(t, ok)
	assert.Equal(t, 137, code)
	_, ok = Event{Attributes: map[string]string{"exitCode": ""}}.ExitCode()
	assert.False(t, ok)
	_, ok = Event{}.ExitCode()
	assert.False(t, ok)
}

type fakeSource struct {
	mu      sync.Mutex
	streams []client.EventsResult
	calls   int
}

func (f *fakeSource) Events(ctx context.Context, _ client.EventsListOptions) client.EventsResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.calls
	f.calls++
	if i < len(f.streams) {
		return f.streams[i]
	}
	return client.EventsResult{Messages: make(chan events.Message), Err: make(chan error)}
}

// scriptedStream behaves like the real client: messages are handed over one at
// a time (the send blocks until the reader takes it) and an error, if any, is
// only reported after every message was consumed.
func scriptedStream(msgs []events.Message, err error) client.EventsResult {
	messages := make(chan events.Message)
	errs := make(chan error, 1)
	go func() {
		for _, m := range msgs {
			messages <- m
		}
		if err != nil {
			errs <- err
		}
	}()
	return client.EventsResult{Messages: messages, Err: errs}
}

func TestRun_PublishesConvertedEventsAndReconnects(t *testing.T) {
	first := scriptedStream([]events.Message{
		{
			Type: events.ContainerEventType, Action: events.ActionDie, TimeNano: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).UnixNano(),
			Actor: events.Actor{ID: "abc", Attributes: map[string]string{"name": "/web", "image": "nginx:1", "exitCode": "1"}},
		},
		{Type: events.NetworkEventType, Action: events.ActionCreate, Actor: events.Actor{ID: "net1"}},
	}, context.DeadlineExceeded) // the stream dies, so Run must reconnect

	second := scriptedStream([]events.Message{
		{Type: events.ContainerEventType, Action: events.ActionOOM, Actor: events.Actor{ID: "def", Attributes: map[string]string{"name": "db"}}},
	}, nil)

	src := &fakeSource{streams: []client.EventsResult{first, second}}

	bus := NewBus()
	ch, cancelSub := bus.Subscribe("test", 16)
	defer cancelSub()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go Run(ctx, src, bus)

	var got []Event
	deadline := time.After(10 * time.Second)
	for len(got) < 3 {
		select {
		case ev := <-ch:
			got = append(got, ev)
		case <-deadline:
			t.Fatalf("only received %d events: %+v", len(got), got)
		}
	}

	require.Equal(t, "die", got[0].Action)
	assert.Equal(t, "web", got[0].Name, "leading slash is trimmed")
	assert.Equal(t, "nginx:1", got[0].Image)
	assert.True(t, got[0].IsContainer())
	code, _ := got[0].ExitCode()
	assert.Equal(t, 1, code)
	assert.Equal(t, 2026, got[0].Time.Year())
	assert.Equal(t, "network", got[1].Scope)
	assert.Equal(t, "oom", got[2].Action, "events after the reconnect are delivered too")
}

func TestRun_StopsWhenContextIsCancelled(t *testing.T) {
	src := &fakeSource{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Run(ctx, src, NewBus()); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
}
