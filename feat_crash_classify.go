package main

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"lighthouse/eventbus"
)

// Deciding which container deaths deserve a crash report.
//
// Docker emits a stream of events around every death. A deliberate stop looks
// like kill(15) -> die -> stop; a crash is a bare die with a non-zero exit code;
// an OOM kill is oom + die(137), in either order. The tracker folds those events
// into one crashDeath per death and classifyDeath (a pure function) decides
// whether it is a crash.

const (
	// crashDebounce is how long a death waits for the rest of its events
	// (oom + die, the stop event that follows a docker stop) before it is judged.
	crashDebounce = 500 * time.Millisecond
	// crashOOMWait is how long an oom event waits for its die before the oom
	// is reported on its own (the container survived the OOM kill).
	crashOOMWait = 2 * time.Second
	// crashStopWindow is how far before a die a stop request still explains it.
	crashStopWindow = 30 * time.Second
	// crashUnhealthyWindow is how long after going unhealthy a death still
	// counts as "died because it was unhealthy".
	crashUnhealthyWindow = 2 * time.Minute
	// crashActionSkew lets an audit record or operation run that LightHouse
	// wrote just after its stop still be matched to the die it caused.
	crashActionSkew = 2 * time.Second

	crashTrackTTL  = 10 * time.Minute
	crashMaxTracks = 4096
)

// crashFacts is everything classifyDeath needs to know about one death.
type crashFacts struct {
	HasDie      bool
	DieAt       time.Time
	ExitCode    int
	HasExit     bool
	OOM         bool
	KillAt      time.Time // latest stop-type kill (signal 15 or 9) before the die
	StopAt      time.Time // latest "stop" event, which docker emits after the die it caused
	UnhealthyAt time.Time // latest unhealthy health event before the die
	// ByLightHouse reports whether LightHouse itself stopped, restarted or
	// removed the container. It is consulted last and lazily because it costs
	// database reads.
	ByLightHouse func() bool
}

// crashVerdict is the outcome of classifyDeath.
type crashVerdict struct {
	Report bool
	Reason string // crashReason*, when Report
	Why    string // why a death was not reported: clean_exit, stop_requested, lighthouse_action
}

// stopRequested reports whether a deliberate stop explains the die: a stop-type
// kill signal in the previous 30 seconds, or the stop event docker sends once a
// docker stop has completed.
func (f crashFacts) stopRequested() bool {
	if !f.HasDie {
		return false
	}
	if !f.KillAt.IsZero() {
		gap := f.DieAt.Sub(f.KillAt)
		if gap >= -time.Second && gap <= crashStopWindow {
			return true
		}
	}
	if !f.StopAt.IsZero() {
		gap := f.StopAt.Sub(f.DieAt)
		if gap >= -crashStopWindow && gap <= 5*time.Second {
			return true
		}
	}
	return false
}

// recentlyUnhealthy reports whether the container went unhealthy shortly
// before the die.
func (f crashFacts) recentlyUnhealthy() bool {
	if !f.HasDie || f.UnhealthyAt.IsZero() {
		return false
	}
	gap := f.DieAt.Sub(f.UnhealthyAt)
	return gap >= 0 && gap <= crashUnhealthyWindow
}

// classifyDeath decides whether a death is an unexpected crash and why.
//
//   - an OOM kill is always reported;
//   - a non-zero exit is reported unless a deliberate stop explains it;
//   - a clean exit or a deliberate stop of a container that was failing its
//     health check is reported as "unhealthy" (a watchdog restarted it);
//   - everything else (clean exits, docker stop/kill/rm -f, LightHouse's own
//     stop/restart/remove) is expected and produces no report.
func classifyDeath(f crashFacts) crashVerdict {
	if f.OOM {
		return crashVerdict{Report: true, Reason: crashReasonOOM}
	}
	exit := 0
	if f.HasExit {
		exit = f.ExitCode
	}
	stopped := f.stopRequested()

	reason := ""
	switch {
	case exit != 0 && !stopped:
		reason = crashReasonExit
	case f.recentlyUnhealthy():
		reason = crashReasonUnhealthy
	case stopped:
		return crashVerdict{Why: "stop_requested"}
	default:
		return crashVerdict{Why: "clean_exit"}
	}
	if f.ByLightHouse != nil && f.ByLightHouse() {
		return crashVerdict{Why: "lighthouse_action"}
	}
	return crashVerdict{Report: true, Reason: reason}
}

// crashLive is the last resource reading the stats poller had for a container.
type crashLive struct {
	At     time.Time
	CPU    float64
	Memory int64
}

// crashDeath is one death collected from the event stream.
type crashDeath struct {
	ID    string
	Name  string
	Image string
	Attrs map[string]string // labels and extra attributes the die/oom event carried

	HasDie   bool
	DieAt    time.Time
	ExitCode int
	HasExit  bool
	OOM      bool

	StartedAt   time.Time // last start event seen before the death
	UnhealthyAt time.Time
	KillAt      time.Time
	StopAt      time.Time
	FirstAt     time.Time // event time of the first event of this death

	Live *crashLive     // stats cache snapshot, taken before the poller prunes it
	Ring *crashRingLogs // log tail of a container that removes itself, set by the worker when the death is judged

	deadline time.Time // wall clock moment this death is judged
}

// when is the best estimate of when the container died.
func (d *crashDeath) when() time.Time {
	if d.HasDie {
		return d.DieAt
	}
	return d.FirstAt
}

// facts turns the collected events into classifyDeath's input.
func (d *crashDeath) facts(byLightHouse func() bool) crashFacts {
	return crashFacts{
		HasDie: d.HasDie, DieAt: d.DieAt, ExitCode: d.ExitCode, HasExit: d.HasExit, OOM: d.OOM,
		KillAt: d.KillAt, StopAt: d.StopAt, UnhealthyAt: d.UnhealthyAt, ByLightHouse: byLightHouse,
	}
}

// crashTrack is what the tracker remembers about one container.
type crashTrack struct {
	startAt     time.Time
	unhealthyAt time.Time
	killAt      time.Time
	stopAt      time.Time
	lastSeen    time.Time
	pending     *crashDeath
	destroyed   bool
}

// crashTracker folds container events into crashDeaths. It is safe for
// concurrent use; every method takes the lock.
type crashTracker struct {
	mu       sync.Mutex
	now      func() time.Time
	debounce time.Duration
	oomWait  time.Duration
	tracks   map[string]*crashTrack
	live     func(id string) *crashLive
}

func newCrashTracker(now func() time.Time) *crashTracker {
	if now == nil {
		now = time.Now
	}
	return &crashTracker{now: now, debounce: crashDebounce, oomWait: crashOOMWait, tracks: map[string]*crashTrack{}, live: crashLiveSnapshot}
}

// crashStopSignal reports whether a kill event's signal is the one docker
// stop, docker kill and docker rm -f send.
func crashStopSignal(sig int) bool { return sig == 9 || sig == 15 }

// observe feeds one event to the tracker and returns the deaths that became
// ready to judge because of it (a new die or the container starting again
// closes the previous death immediately).
func (t *crashTracker) observe(ev eventbus.Event) []*crashDeath {
	if !ev.IsContainer() || ev.ActorID == "" {
		return nil
	}
	switch ev.Action {
	case "die", "oom", "kill", "stop", "start", "destroy", "health_status: unhealthy", "health_status: healthy":
	default:
		return nil
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	tr := t.trackLocked(ev)
	var ready []*crashDeath
	release := func() {
		if d := t.releaseLocked(ev.ActorID, tr); d != nil {
			ready = append(ready, d)
		}
	}

	switch ev.Action {
	case "kill":
		if sig, err := strconv.Atoi(ev.Attributes["signal"]); err == nil && crashStopSignal(sig) {
			tr.killAt = ev.Time
		}
	case "stop":
		tr.stopAt = ev.Time
	case "health_status: unhealthy":
		tr.unhealthyAt = ev.Time
	case "health_status: healthy":
		tr.unhealthyAt = time.Time{}
	case "start":
		// The container is running again: anything still pending belongs to the
		// run that just ended and anything that follows belongs to the new run.
		release()
		tr.startAt = ev.Time
		tr.unhealthyAt = time.Time{}
		tr.killAt = time.Time{}
		tr.stopAt = time.Time{}
	case "oom":
		if tr.pending != nil && tr.pending.HasDie && tr.pending.OOM {
			release() // a second death's oom event
		}
		fresh := tr.pending == nil
		d := t.pendingLocked(ev, tr)
		d.OOM = true
		if fresh {
			// The die normally follows within milliseconds; if the container
			// survived the OOM kill it never comes, so wait a little longer.
			d.deadline = t.now().Add(t.oomWait)
		}
	case "die":
		if tr.pending != nil && tr.pending.HasDie {
			release() // a second death before the first was judged
		}
		d := t.pendingLocked(ev, tr)
		d.HasDie = true
		d.DieAt = ev.Time
		d.ExitCode, d.HasExit = ev.ExitCode()
		if soon := t.now().Add(t.debounce); soon.Before(d.deadline) {
			d.deadline = soon
		}
	case "destroy":
		tr.destroyed = true
		if tr.pending == nil {
			delete(t.tracks, ev.ActorID)
		}
	}
	return ready
}

// due returns the deaths whose debounce window has elapsed.
func (t *crashTracker) due() []*crashDeath {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	var ready []*crashDeath
	for id, tr := range t.tracks {
		if tr.pending != nil && !now.Before(tr.pending.deadline) {
			if d := t.releaseLocked(id, tr); d != nil {
				ready = append(ready, d)
			}
		}
	}
	return ready
}

// prune forgets containers that have been quiet for a while so the tracker
// stays bounded however many containers come and go.
func (t *crashTracker) prune() {
	cutoff := t.now().Add(-crashTrackTTL)
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, tr := range t.tracks {
		if tr.pending == nil && tr.lastSeen.Before(cutoff) {
			delete(t.tracks, id)
		}
	}
}

// size reports how many containers are tracked (for tests and diagnostics).
func (t *crashTracker) size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.tracks)
}

func (t *crashTracker) trackLocked(ev eventbus.Event) *crashTrack {
	tr, ok := t.tracks[ev.ActorID]
	if !ok {
		if len(t.tracks) >= crashMaxTracks {
			t.evictLocked()
		}
		tr = &crashTrack{}
		t.tracks[ev.ActorID] = tr
	}
	tr.lastSeen = t.now()
	return tr
}

// evictLocked drops the quietest idle containers to make room.
func (t *crashTracker) evictLocked() {
	target := crashMaxTracks * 9 / 10
	for len(t.tracks) > target {
		oldestID := ""
		var oldest time.Time
		for id, tr := range t.tracks {
			if tr.pending != nil {
				continue
			}
			if oldestID == "" || tr.lastSeen.Before(oldest) {
				oldestID, oldest = id, tr.lastSeen
			}
		}
		if oldestID == "" {
			return
		}
		delete(t.tracks, oldestID)
	}
}

// pendingLocked returns the death being collected for the container, starting
// one (and snapshotting live stats) if there is none.
func (t *crashTracker) pendingLocked(ev eventbus.Event, tr *crashTrack) *crashDeath {
	if tr.pending != nil {
		d := tr.pending
		if d.Name == "" {
			d.Name = strings.TrimPrefix(ev.Name, "/")
		}
		return d
	}
	attrs := make(map[string]string, len(ev.Attributes))
	for k, v := range ev.Attributes {
		attrs[k] = v
	}
	d := &crashDeath{
		ID:       ev.ActorID,
		Name:     strings.TrimPrefix(ev.Name, "/"),
		Image:    ev.Image,
		Attrs:    attrs,
		FirstAt:  ev.Time,
		deadline: t.now().Add(t.debounce),
	}
	if t.live != nil {
		d.Live = t.live(ev.ActorID)
	}
	tr.pending = d
	return d
}

// releaseLocked detaches the pending death, completing it with what the
// tracker knows about the container's surrounding events.
func (t *crashTracker) releaseLocked(id string, tr *crashTrack) *crashDeath {
	d := tr.pending
	if d == nil {
		return nil
	}
	tr.pending = nil
	d.StartedAt = tr.startAt
	d.UnhealthyAt = tr.unhealthyAt
	d.KillAt = tr.killAt
	d.StopAt = tr.stopAt
	if tr.destroyed {
		delete(t.tracks, id)
	}
	return d
}

// crashLiveSnapshot copies the stats poller's latest reading for a container.
// The poller drops the entry of a stopped container on its next tick, so this
// must run as soon as the death is seen.
func crashLiveSnapshot(id string) *crashLive {
	liveStatsMu.RLock()
	defer liveStatsMu.RUnlock()
	s, ok := liveStatsCache[id]
	if !ok {
		return nil
	}
	return &crashLive{At: time.Now(), CPU: s.CPU, Memory: s.Memory}
}
