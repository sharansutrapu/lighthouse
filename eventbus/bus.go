// Package eventbus fans Docker daemon events out to every feature that needs
// them (crash reports, the attention inbox, automation, detections, ...), so
// the daemon is read once and each consumer gets its own bounded queue.
//
// Publishing never blocks: a consumer that cannot keep up loses events (and the
// loss is counted) instead of stalling the daemon reader or other consumers.
package eventbus

import (
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Event is one Docker daemon event, flattened for easy consumption.
type Event struct {
	Time       time.Time
	Scope      string // "container", "image", "network", "volume", "daemon", ...
	Action     string // "die", "oom", "start", "health_status: unhealthy", ...
	ActorID    string
	Name       string // container name for container events
	Image      string // image reference for container events
	Attributes map[string]string
	NodeID     string // empty for the local daemon
}

// ExitCode returns the exit code carried by a container "die" event.
func (e Event) ExitCode() (int, bool) {
	raw, ok := e.Attributes["exitCode"]
	if !ok || raw == "" {
		return 0, false
	}
	code, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false
	}
	return code, true
}

// IsContainer reports whether the event concerns a container.
func (e Event) IsContainer() bool { return e.Scope == "container" }

// Stats describes one subscriber's delivery counters.
type Stats struct {
	Delivered int64
	Dropped   int64
	Queued    int
}

type subscriber struct {
	name      string
	ch        chan Event
	delivered atomic.Int64
	dropped   atomic.Int64
}

// Bus is an in-process publish/subscribe hub for Events.
type Bus struct {
	mu     sync.RWMutex
	subs   map[int]*subscriber
	nextID int
}

// NewBus returns an empty bus.
func NewBus() *Bus {
	return &Bus{subs: make(map[int]*subscriber)}
}

// Default is the process-wide bus the Docker reader publishes to.
var Default = NewBus()

// Subscribe registers a consumer with a queue of the given size (minimum 1).
// The returned function unsubscribes and closes the channel; it is safe to call
// more than once.
func (b *Bus) Subscribe(name string, buffer int) (<-chan Event, func()) {
	if buffer < 1 {
		buffer = 1
	}
	s := &subscriber{name: name, ch: make(chan Event, buffer)}

	b.mu.Lock()
	id := b.nextID
	b.nextID++
	b.subs[id] = s
	b.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, id)
			close(s.ch)
			b.mu.Unlock()
		})
	}
	return s.ch, cancel
}

// Publish delivers ev to every subscriber without blocking. A subscriber whose
// queue is full drops the event.
func (b *Bus) Publish(ev Event) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, s := range b.subs {
		select {
		case s.ch <- ev:
			s.delivered.Add(1)
		default:
			s.dropped.Add(1)
		}
	}
}

// Stats returns delivery counters keyed by subscriber name (names are summed
// if several subscribers share one).
func (b *Bus) Stats() map[string]Stats {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make(map[string]Stats, len(b.subs))
	for _, s := range b.subs {
		cur := out[s.name]
		cur.Delivered += s.delivered.Load()
		cur.Dropped += s.dropped.Load()
		cur.Queued += len(s.ch)
		out[s.name] = cur
	}
	return out
}
