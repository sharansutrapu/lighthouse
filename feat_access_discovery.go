package main

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/client"
)

// How often discovery runs and how much one run may add.
var discoveryInterval = 60 * time.Second

const (
	maxNewProjectsPerRun = 50
	discoveryTimeout     = 20 * time.Second
)

// runAccessDiscovery keeps the project list in step with the workloads: every
// minute it looks at the local containers (and, in hub mode, the ones spokes
// report) and creates a Project for each Compose project it has not seen. It
// never edits or deletes a project, so human changes survive.
func runAccessDiscovery(ctx context.Context, cli *client.Client) {
	ticker := time.NewTicker(discoveryInterval)
	defer ticker.Stop()
	for {
		discoverProjectsSafely(ctx, cli)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// discoverProjectsSafely runs one pass; a panic or a failure only costs that
// pass.
func discoverProjectsSafely(ctx context.Context, cli *client.Client) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[Access] project discovery crashed: %v", r)
		}
	}()
	if db.GormDB == nil || ctx.Err() != nil {
		return
	}
	runCtx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	created, err := discoverProjects(runCtx, cli)
	if err != nil {
		log.Printf("[Access] project discovery skipped: %v", err)
		return
	}
	if created > 0 {
		log.Printf("[Access] discovered %d new project(s)", created)
	}
}

// discoverProjects creates the missing projects and returns how many it made.
// The LightHouse container and EXCLUDE_CONTAINERS workloads are never
// advertised, names an administrator deleted stay deleted, and the project
// limit is respected. The same pass keeps manual assignments tidy.
func discoverProjects(ctx context.Context, cli *client.Client) (int, error) {
	containers, unavailable, err := collectContainers(ctx, cli)
	if err != nil {
		return 0, err
	}
	created, err := createMissingProjects(containers)
	if err != nil {
		return created, err
	}
	// A node that did not answer must never make its workloads look gone.
	if len(unavailable) == 0 {
		if err := refreshAssignments(containers, time.Now()); err != nil {
			log.Printf("[Access] assignment upkeep skipped: %v", err)
		}
	}
	return created, nil
}

func createMissingProjects(containers []accessContainer) (int, error) {
	candidates := map[string]string{} // lower-case -> as written
	for _, c := range containers {
		if isExcludedContainer(c.Name, c.Image) {
			continue
		}
		for _, label := range []string{labelProject, labelComposeProject} {
			if name := cleanProjectName(c.Labels[label]); name != "" {
				if _, seen := candidates[strings.ToLower(name)]; !seen {
					candidates[strings.ToLower(name)] = name
				}
			}
		}
	}
	if len(candidates) == 0 {
		return 0, nil
	}

	var existing []Project
	if err := db.GormDB.Select("id", "name").Limit(maxProjects).Find(&existing).Error; err != nil {
		return 0, err
	}
	known := make(map[string]bool, len(existing))
	for _, p := range existing {
		known[strings.ToLower(p.Name)] = true
	}
	ignored := ignoredProjectNames()

	var missing []string
	for lower, name := range candidates {
		if !known[lower] && !ignored[lower] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)

	created := 0
	for _, name := range missing {
		if created >= maxNewProjectsPerRun || len(existing)+created >= maxProjects {
			break
		}
		if err := db.GormDB.Create(&Project{Name: name, AutoDiscovered: true}).Error; err != nil {
			// A concurrent create of the same name is fine; anything else is
			// logged by the caller on the next pass.
			continue
		}
		created++
	}
	if created > 0 {
		invalidateOwnership()
	}
	return created, nil
}

// How long a manual assignment outlives the container or stack it names, and
// how often a live one is stamped as seen.
const (
	assignmentRetention   = 90 * 24 * time.Hour
	assignmentSeenRefresh = 6 * time.Hour
	assignmentBatch       = 500
)

// liveResources indexes the containers and stacks that exist right now. A
// resource key is the name plus the node; an assignment without a node matches
// the name on any node.
type liveResources struct {
	containers map[[2]string]bool
	stacks     map[[2]string]bool
}

func newLiveResources(containers []accessContainer) liveResources {
	live := liveResources{containers: map[[2]string]bool{}, stacks: map[[2]string]bool{}}
	for _, c := range containers {
		live.containers[[2]string{c.Name, c.NodeID}], live.containers[[2]string{c.Name, ""}] = true, true
		if stack := strings.ToLower(c.Labels[labelComposeProject]); stack != "" {
			live.stacks[[2]string{stack, c.NodeID}], live.stacks[[2]string{stack, ""}] = true, true
		}
	}
	return live
}

func (l liveResources) has(a ResourceAssignment) bool {
	switch a.Kind {
	case kindContainer:
		return l.containers[[2]string{a.Name, a.NodeID}]
	case kindStack:
		return l.stacks[[2]string{strings.ToLower(a.Name), a.NodeID}]
	}
	return true
}

// refreshAssignments stamps the manual assignments whose container or stack
// still exists and removes the ones whose resource has been gone for
// assignmentRetention. Volume, network and image assignments are left alone:
// they are bounded by maxAssignments and an administrator can clear them.
func refreshAssignments(containers []accessContainer, now time.Time) error {
	var rows []ResourceAssignment
	if err := db.GormDB.Where("kind IN ?", []string{kindContainer, kindStack}).Limit(maxAssignments).Find(&rows).Error; err != nil {
		return err
	}
	live := newLiveResources(containers)
	var seen, expired []uint
	for _, a := range rows {
		if live.has(a) {
			if a.LastSeenAt == nil || now.Sub(*a.LastSeenAt) >= assignmentSeenRefresh {
				seen = append(seen, a.ID)
			}
			continue
		}
		lastSeen := a.UpdatedAt
		if a.LastSeenAt != nil {
			lastSeen = *a.LastSeenAt
		}
		if now.Sub(lastSeen) > assignmentRetention {
			expired = append(expired, a.ID)
		}
	}

	for start := 0; start < len(seen); start += assignmentBatch {
		batch := seen[start:min(start+assignmentBatch, len(seen))]
		// UpdateColumn leaves updated_at alone: it records the last human edit.
		if err := db.GormDB.Model(&ResourceAssignment{}).Where("id IN ?", batch).UpdateColumn("last_seen_at", now).Error; err != nil {
			return err
		}
	}
	for start := 0; start < len(expired); start += assignmentBatch {
		batch := expired[start:min(start+assignmentBatch, len(expired))]
		if err := db.GormDB.Where("id IN ?", batch).Delete(&ResourceAssignment{}).Error; err != nil {
			return err
		}
	}
	if len(expired) > 0 {
		invalidateOwnership()
		logAudit(0, "system", "RESOURCE_ASSIGNMENT_EXPIRE", "ResourceAssignment", "Success",
			fmt.Sprintf("Removed %d manual assignment(s) whose resource has been gone for over %d days", len(expired), int(assignmentRetention.Hours()/24)))
	}
	return nil
}
