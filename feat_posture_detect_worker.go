package main

import (
	"context"
	"log"
	"strings"
	"time"

	"lighthouse/eventbus"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureWorker("detections", detectionsWorker)
}

func detectionsWorker(ctx context.Context, cli *client.Client) {
	if cli == nil {
		return
	}
	d := newDetector()
	d.inspect = func(ctx context.Context, id string) (container.InspectResponse, error) {
		ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		res, err := cli.ContainerInspect(ictx, id, client.ContainerInspectOptions{})
		return res.Container, err
	}
	runDetectionsWorker(ctx, d, eventbus.Default, func(ctx context.Context) {
		listCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		list, err := cli.ContainerList(listCtx, client.ContainerListOptions{All: true})
		if err != nil {
			log.Printf("[Detections] could not list containers to seed baselines: %v", err)
			return
		}
		ids := make([]string, 0, len(list.Items))
		for _, c := range list.Items {
			if len(ids) < postureMaxContainers {
				ids = append(ids, c.ID)
			}
		}
		d.Seed(listCtx, ids)
	})
}

// Seed records the published ports of containers that already exist, so that a
// later change stands out, and reports containers whose ports changed while
// LightHouse was not watching.
func (d *detector) Seed(ctx context.Context, ids []string) {
	if d.inspect == nil {
		return
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		insp, err := d.inspect(ctx, id)
		if err != nil {
			continue
		}
		facts := buildContainerFacts(insp, d.now())
		if facts.Name == "" || isScannerContainer(facts.Image, &insp) {
			continue
		}
		current := publicPortKeys(&facts)
		if prior, known := loadPortBaseline(facts.Name); known {
			if added := portsAdded(current, prior); len(added) > 0 {
				d.publish(detectionCandidate{
					Rule: detectionRuleByID("DR-006"), SubjectKind: postureKindContainer, Subject: facts.Name, Image: facts.Image,
					Summary:  facts.Name + " now publishes on all interfaces: " + strings.Join(added, ", ") + " (seen at start-up).",
					Evidence: map[string]string{"new_ports": strings.Join(added, ", "), "image": facts.Image},
					At:       d.now(),
				}, false, nil)
			}
		}
		savePortBaseline(facts.Name, current)
	}
}

// runDetectionsWorker feeds Docker events to the detector, publishes queued
// candidates when their audit window has closed, and runs the hourly
// maintenance, until ctx is cancelled. seed runs once before the first event
// is read (the subscription already buffers events meanwhile).
func runDetectionsWorker(ctx context.Context, d *detector, bus *eventbus.Bus, seed func(context.Context)) {
	events, cancel := bus.Subscribe("detections", 1024)
	defer cancel()

	if seed != nil {
		guardPosture("baseline seeding", func() { seed(ctx) })
	}
	guardPosture("maintenance", func() { detectionsMaintain(time.Now()) })

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	maintenance := time.NewTicker(time.Hour)
	defer maintenance.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			guardPosture("event", func() { d.Process(ctx, ev) })
		case now := <-tick.C:
			guardPosture("queue", func() { d.Tick(now) })
		case now := <-maintenance.C:
			guardPosture("maintenance", func() { detectionsMaintain(now) })
		}
	}
}
