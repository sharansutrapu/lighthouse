package main

import (
	"context"
	"log"
	"time"

	"lighthouse/eventbus"

	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureWorker("posture", postureWorker)
}

// postureWorkerConfig holds the timings of the posture worker; tests shorten them.
type postureWorkerConfig struct {
	FullInterval time.Duration // between full evaluations
	StartDelay   time.Duration // before the first one, to let Docker settle
	Debounce     time.Duration // events of one container within this window cause one evaluation
	MinGap       time.Duration // least time between two evaluations of the same container
}

var defaultPostureWorkerConfig = postureWorkerConfig{
	FullInterval: 15 * time.Minute,
	StartDelay:   20 * time.Second,
	Debounce:     3 * time.Second,
	MinGap:       10 * time.Second,
}

func postureWorker(ctx context.Context, cli *client.Client) {
	if cli == nil {
		return
	}
	runPostureWorker(ctx, sharedPostureEngine(cli), eventbus.Default, defaultPostureWorkerConfig)
}

type postureWork struct {
	ref  string // container ID or name to inspect
	name string
	gone bool
	due  time.Time
}

// postureWorkFor maps a Docker event to the work it asks for: containers are
// evaluated when they are created, started or updated, and forgotten when
// destroyed.
func postureWorkFor(ev eventbus.Event) (work postureWork, ok bool) {
	if !ev.IsContainer() || ev.NodeID != "" {
		return postureWork{}, false
	}
	ref := ev.ActorID
	if ref == "" {
		ref = ev.Name
	}
	switch ev.Action {
	case "create", "start", "update":
		return postureWork{ref: ref, name: ev.Name}, ref != ""
	case "destroy":
		return postureWork{ref: ref, name: ev.Name, gone: true}, ev.Name != ""
	}
	return postureWork{}, false
}

// runPostureWorker evaluates everything every FullInterval and single
// containers shortly after their lifecycle events, until ctx is cancelled.
func runPostureWorker(ctx context.Context, eng *postureEngine, bus *eventbus.Bus, cfg postureWorkerConfig) {
	events, cancel := bus.Subscribe("posture", 512)
	defer cancel()

	full := time.NewTimer(cfg.StartDelay)
	defer full.Stop()
	tick := time.NewTicker(time.Second)
	if cfg.Debounce < time.Second {
		tick.Reset(cfg.Debounce/2 + time.Millisecond)
	}
	defer tick.Stop()

	pending := map[string]postureWork{}
	lastRun := map[string]time.Time{}

	for {
		select {
		case <-ctx.Done():
			return
		case <-full.C:
			guardPosture("full evaluation", func() {
				if _, err := eng.EvaluateAll(ctx); err != nil && ctx.Err() == nil {
					log.Printf("[Posture] full evaluation failed: %v", err)
				}
			})
			full.Reset(cfg.FullInterval)
		case ev, ok := <-events:
			if !ok {
				return
			}
			work, ok := postureWorkFor(ev)
			if !ok {
				continue
			}
			now := time.Now()
			if existing, queued := pending[work.ref]; queued && !work.gone {
				work.due = existing.due
			} else {
				work.due = now.Add(cfg.Debounce)
				if last, ran := lastRun[work.ref]; ran && last.Add(cfg.MinGap).After(work.due) {
					work.due = last.Add(cfg.MinGap)
				}
			}
			if work.gone {
				work.due = now
			}
			pending[work.ref] = work
		case now := <-tick.C:
			for ref, work := range pending {
				if work.due.After(now) {
					continue
				}
				delete(pending, ref)
				lastRun[ref] = now
				guardPosture("container evaluation", func() {
					var err error
					if work.gone {
						err = eng.ForgetContainer(work.name)
					} else {
						err = eng.EvaluateContainer(ctx, work.ref)
					}
					if err != nil && ctx.Err() == nil {
						log.Printf("[Posture] could not evaluate %s: %v", work.name, err)
					}
				})
			}
			if len(lastRun) > 4096 {
				lastRun = map[string]time.Time{}
			}
		}
	}
}

// guardPosture runs fn and turns a panic into a log line, so one bad
// container can never stop the worker.
func guardPosture(what string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[Posture] %s crashed: %v", what, r)
		}
	}()
	fn()
}
