package main

import (
	"bytes"
	"context"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"lighthouse/eventbus"
)

// A best-effort log ring for containers that remove themselves.
//
// A container started with --rm is gone a moment after it dies, and its logs go
// with it, so the capture finds nothing to read. To still have last words for
// those, the worker follows the logs of every AutoRemove container from its
// start event into a small in-memory ring (the last 100 lines) and hands the
// lines to the capture when Docker no longer has them. The ring lives in memory
// only, holds at most 50 containers and is discarded together with the death it
// belongs to. It is best effort: a container that exits before it could be
// inspected, or one that was already running when LightHouse started, has no
// ring, and its report says its logs are unavailable.

const (
	crashRingContainers = 50
	crashRingLines      = 100
	crashRingLineBytes  = 2048
	crashRingBytes      = crashMaxLogBytes
	crashRingQueue      = 256
	crashRingStarters   = 2
	// crashRingStaleAfter is how long the ring of a stopped container waits for
	// its death to be judged before it is dropped (the die event was lost).
	crashRingStaleAfter = 2 * time.Minute
)

// crashRingLogs is what the ring saw of one container.
type crashRingLogs struct {
	Text      string   // whole lines, oldest first, newline-terminated
	Truncated bool     // older output was dropped
	Secrets   []string // credential-looking KEY=value entries, only used to mask Text
}

type crashRingEntry struct {
	lines     []string
	size      int
	partial   []byte
	truncated bool
	secrets   []string
	cancel    context.CancelFunc
	endedAt   time.Time // zero while the stream is being followed
}

// crashRing keeps the tails of the logs being followed.
type crashRing struct {
	mu      sync.Mutex
	entries map[string]*crashRingEntry
	now     func() time.Time
}

func newCrashRing(now func() time.Time) *crashRing {
	if now == nil {
		now = time.Now
	}
	return &crashRing{entries: map[string]*crashRingEntry{}, now: now}
}

// reserve claims a slot for a container. It fails when the container already
// has one or the ring is full. cancel stops the follower that feeds the slot.
func (r *crashRing) reserve(id string, secrets []string, cancel context.CancelFunc) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.entries[id]; ok || len(r.entries) >= crashRingContainers {
		return false
	}
	r.entries[id] = &crashRingEntry{secrets: secrets, cancel: cancel}
	return true
}

// has reports whether the container has a slot.
func (r *crashRing) has(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.entries[id]
	return ok
}

// write appends log output, which may carry any number of lines and may end in
// the middle of one.
func (r *crashRing) write(id string, p []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[id]
	if !ok {
		return
	}
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			e.partial = append(e.partial, p...)
			if len(e.partial) > crashRingLineBytes {
				e.push(string(e.partial)) // a line that never ends is cut where it is
				e.partial = e.partial[:0]
			}
			return
		}
		e.partial = append(e.partial, p[:i]...)
		e.push(string(e.partial))
		e.partial = e.partial[:0]
		p = p[i+1:]
	}
}

// push stores one line, evicting the oldest while the ring is over its limits.
func (e *crashRingEntry) push(line string) {
	line = crashClip(strings.TrimSuffix(line, "\r"), crashRingLineBytes)
	e.lines = append(e.lines, line)
	e.size += len(line) + 1
	for len(e.lines) > crashRingLines || e.size > crashRingBytes {
		e.size -= len(e.lines[0]) + 1
		e.lines = e.lines[1:]
		e.truncated = true
	}
}

// end records that the stream finished, so the slot can be reclaimed if the
// death that explains it never arrives.
func (r *crashRing) end(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.entries[id]; ok && e.endedAt.IsZero() {
		e.endedAt = r.now()
	}
}

// take removes the container's slot (stopping its follower) and returns what it
// saw, or nil when there was nothing.
func (r *crashRing) take(id string) *crashRingLogs {
	r.mu.Lock()
	e, ok := r.entries[id]
	delete(r.entries, id)
	r.mu.Unlock()
	if !ok {
		return nil
	}
	if e.cancel != nil {
		e.cancel()
	}
	if len(e.partial) > 0 {
		e.push(string(e.partial))
	}
	if len(e.lines) == 0 {
		return nil
	}
	return &crashRingLogs{Text: strings.Join(e.lines, "\n") + "\n", Truncated: e.truncated, Secrets: e.secrets}
}

// expire drops the slots of containers whose stream ended long ago.
func (r *crashRing) expire() {
	cutoff := r.now().Add(-crashRingStaleAfter)
	r.mu.Lock()
	var stale []string
	for id, e := range r.entries {
		if !e.endedAt.IsZero() && e.endedAt.Before(cutoff) {
			stale = append(stale, id)
		}
	}
	r.mu.Unlock()
	for _, id := range stale {
		r.take(id)
	}
}

// crashRingWriter feeds demultiplexed log output into the ring.
type crashRingWriter struct {
	ring *crashRing
	id   string
}

func (w crashRingWriter) Write(p []byte) (int, error) {
	w.ring.write(w.id, p)
	return len(p), nil
}

// crashCredentialEnv keeps the environment entries whose values must be masked
// out of logs: the ring holds them only to redact what it captured.
func crashCredentialEnv(env []string) []string {
	var out []string
	for _, kv := range env {
		key, value, ok := strings.Cut(kv, "=")
		if ok && len(value) >= 6 && crashSecretKey(key) {
			out = append(out, kv)
		}
	}
	return out
}

// crashUseRing fills in a report's logs from the ring when Docker could not
// provide them: the container was already removed (it ran with --rm) or the
// daemon failed. The text goes through the same sanitising and redaction as
// logs read from Docker.
func crashUseRing(r *CrashReport, ring *crashRingLogs) {
	if ring == nil {
		return
	}
	text, cut := crashFinalizeLogs(ring.Text, false, ring.Secrets)
	if strings.TrimSpace(text) == "" {
		return
	}
	r.Logs, r.LogsTruncated = text, cut || ring.Truncated
	r.LogsUnavailable = false
	r.LogsNote = "Docker could not provide this container's logs (a container started with --rm is removed as soon as it exits), so these are the last lines LightHouse saw while it was running."
}

// ringStart queues a freshly started container to be checked for AutoRemove.
// It never blocks the event loop: when the queue is full the container is
// simply not followed.
func (w *crashWorker) ringStart(ev eventbus.Event) {
	if ev.Action != "start" || !ev.IsContainer() || ev.ActorID == "" || ev.NodeID != "" {
		return
	}
	if isLightHouseSelfContainer(ev.Name, ev.Image) || w.ring.has(ev.ActorID) {
		return
	}
	select {
	case w.starts <- ev.ActorID:
	default:
	}
}

// ringStarter checks queued containers until ctx ends. The check is one
// inspect, so a couple of goroutines keep up with any realistic start rate.
func (w *crashWorker) ringStarter(ctx context.Context) {
	defer w.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-w.starts:
			w.ringConsider(ctx, id)
		}
	}
}

// ringConsider starts following the container's logs if it removes itself
// when it exits.
func (w *crashWorker) ringConsider(ctx context.Context, id string) {
	defer crashRecover("log ring")
	if w.cli == nil || w.ring.has(id) {
		return
	}
	ictx, cancel := context.WithTimeout(ctx, crashDockerTimeout)
	res, err := w.cli.ContainerInspect(ictx, id, client.ContainerInspectOptions{})
	cancel()
	if err != nil {
		return
	}
	c := res.Container
	if c.HostConfig == nil || !c.HostConfig.AutoRemove || c.State == nil || !c.State.Running || !crashContainerRefRe.MatchString(id) {
		return
	}
	var env []string
	tty := false
	if c.Config != nil {
		env, tty = c.Config.Env, c.Config.Tty
	}

	fctx, fcancel := context.WithCancel(ctx)
	if !w.ring.reserve(id, crashCredentialEnv(env), fcancel) {
		fcancel()
		return
	}
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer crashRecover("log follow")
		defer fcancel()
		defer w.ring.end(id)
		w.ringFollow(fctx, id, tty)
	}()
}

// ringFollow copies the container's log stream into the ring until the stream
// ends (the container exited) or ctx is cancelled.
func (w *crashWorker) ringFollow(ctx context.Context, id string, tty bool) {
	stream, err := w.cli.ContainerLogs(ctx, id, client.ContainerLogsOptions{
		ShowStdout: true, ShowStderr: true, Timestamps: true, Follow: true, Tail: strconv.Itoa(crashRingLines),
	})
	if err != nil {
		return
	}
	defer stream.Close()
	out := crashRingWriter{ring: w.ring, id: id}
	if tty {
		_, _ = io.Copy(out, stream)
		return
	}
	_, _ = stdcopy.StdCopy(out, out, stream)
}
