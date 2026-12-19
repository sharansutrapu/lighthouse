package eventbus

import (
	"context"
	"log"
	"math/rand"
	"strings"
	"time"

	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"
)

// Source is the part of the Docker client the reader needs; *client.Client
// satisfies it, and tests supply a fake.
type Source interface {
	Events(ctx context.Context, options client.EventsListOptions) client.EventsResult
}

const (
	minBackoff = 2 * time.Second
	maxBackoff = 30 * time.Second
)

// Run reads the Docker event stream and publishes every event to bus until ctx
// is cancelled. A dropped stream is reopened with jittered exponential backoff,
// and the wait resets once a stream delivers something.
func Run(ctx context.Context, src Source, bus *Bus) {
	if src == nil || bus == nil {
		return
	}
	backoff := minBackoff
	for ctx.Err() == nil {
		if streamOnce(ctx, src, bus) {
			backoff = minBackoff
		}
		if ctx.Err() != nil {
			return
		}
		wait := backoff + time.Duration(rand.Int63n(int64(backoff)/2+1)) // #nosec G404 -- backoff jitter, not security-sensitive
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if backoff *= 2; backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// streamOnce consumes one stream until it ends and reports whether it
// delivered at least one event.
func streamOnce(ctx context.Context, src Source, bus *Bus) (gotEvents bool) {
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	res := src.Events(streamCtx, client.EventsListOptions{})
	for {
		select {
		case msg, ok := <-res.Messages:
			if !ok {
				return gotEvents
			}
			gotEvents = true
			bus.Publish(fromMessage(msg))
		case err, ok := <-res.Err:
			if ok && err != nil && err != context.Canceled && ctx.Err() == nil {
				log.Printf("[EventBus] Docker event stream error: %v", err)
			}
			return gotEvents
		case <-ctx.Done():
			return gotEvents
		}
	}
}

// fromMessage converts a Docker message into an Event.
func fromMessage(msg events.Message) Event {
	at := time.Now()
	switch {
	case msg.TimeNano > 0:
		at = time.Unix(0, msg.TimeNano)
	case msg.Time > 0:
		at = time.Unix(msg.Time, 0)
	}
	attrs := msg.Actor.Attributes
	ev := Event{
		Time:       at,
		Scope:      string(msg.Type),
		Action:     string(msg.Action),
		ActorID:    msg.Actor.ID,
		Attributes: attrs,
	}
	if msg.Type == events.ContainerEventType {
		ev.Name = strings.TrimPrefix(attrs["name"], "/")
		ev.Image = attrs["image"]
	}
	return ev
}
