package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/distribution/reference"
	"github.com/moby/moby/client"
)

// Built-in "Stale" detector: a running container whose image has a newer
// version in its registry.
//
// It uses the same check as the update button (pull the tag, compare the image
// ID with the one the container runs) and only looks at containers on this
// server. A pull counts against registry rate limits and downloads new layers,
// so each image is checked at most every INBOX_UPDATE_CHECK_HOURS hours (default
// 6, at least 1; 0 turns the check off) and at most a few images per run.

const (
	defaultUpdateCheckHours = 6
	maxUpdateChecksPerRun   = 20
	updatePullTimeout       = 2 * time.Minute
)

func init() {
	RegisterDetector(Detector{
		Name: "image-updates", Kind: "update", Interval: time.Hour, Timeout: 15 * time.Minute, Run: runImageUpdates,
	})
}

// updateCheckInterval reads INBOX_UPDATE_CHECK_HOURS. Zero disables the check.
func updateCheckInterval() time.Duration {
	raw := strings.TrimSpace(os.Getenv("INBOX_UPDATE_CHECK_HOURS"))
	if raw == "" {
		return defaultUpdateCheckHours * time.Hour
	}
	hours, err := strconv.Atoi(raw)
	switch {
	case err != nil || hours < 0 || hours > 24*30:
		return defaultUpdateCheckHours * time.Hour
	case hours == 0:
		return 0
	}
	return time.Duration(hours) * time.Hour
}

// imageUpdateCheck pulls ref and returns the ID of the image it now points at.
type imageUpdateCheck func(ctx context.Context, cli *client.Client, ref string) (string, error)

// pullLatestImageID is the check the update button performs: pull, then inspect.
func pullLatestImageID(ctx context.Context, cli *client.Client, ref string) (string, error) {
	if cli == nil {
		return "", errDockerUnavailable
	}
	pullCtx, cancel := context.WithTimeout(ctx, updatePullTimeout)
	defer cancel()
	pull, err := cli.ImagePull(pullCtx, ref, client.ImagePullOptions{})
	if err != nil {
		return "", err
	}
	defer pull.Close()
	if err := pull.Wait(pullCtx); err != nil {
		return "", err
	}
	insp, err := cli.ImageInspect(pullCtx, ref)
	if err != nil {
		return "", err
	}
	return insp.ID, nil
}

var imageUpdateChecker imageUpdateCheck = pullLatestImageID

// updateState is what the last check of one image reference found.
type updateState struct {
	latestID  string
	checkedAt time.Time
}

type updateTracker struct {
	mu    sync.Mutex
	byRef map[string]updateState
}

var imageUpdates = &updateTracker{byRef: map[string]updateState{}}

// due returns the references that need a check, never-checked and oldest first,
// at most limit of them.
func (t *updateTracker) due(refs []string, now time.Time, interval time.Duration, limit int) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var due []string
	for _, ref := range refs {
		if st, ok := t.byRef[ref]; !ok || now.Sub(st.checkedAt) >= interval {
			due = append(due, ref)
		}
	}
	sort.SliceStable(due, func(i, j int) bool { return t.byRef[due[i]].checkedAt.Before(t.byRef[due[j]].checkedAt) })
	if len(due) > limit {
		due = due[:limit]
	}
	return due
}

// record stores the outcome of a check. A failed check keeps the previous
// finding, so an update that was seen stays visible while the registry is down.
func (t *updateTracker) record(ref, latestID string, at time.Time, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.byRef[ref]
	st.checkedAt = at
	if err == nil {
		st.latestID = latestID
	}
	t.byRef[ref] = st
}

func (t *updateTracker) latest(ref string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.byRef[ref].latestID
}

// retain forgets images no container uses any more.
func (t *updateTracker) retain(refs []string) {
	keep := make(map[string]bool, len(refs))
	for _, r := range refs {
		keep[r] = true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for ref := range t.byRef {
		if !keep[ref] {
			delete(t.byRef, ref)
		}
	}
}

// pullableImageRef reports whether pulling ref can ever return something new:
// image IDs and digest-pinned references cannot.
func pullableImageRef(ref string) bool {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "sha256:") {
		return false
	}
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return false
	}
	_, pinned := named.(reference.Digested)
	return !pinned
}

// updateCandidates are the running containers of this server the check covers.
func updateCandidates(containers []InboxContainer) []InboxContainer {
	var out []InboxContainer
	for _, c := range containers {
		if c.State == stateRunning && !c.Remote && !c.Platform && c.ImageID != "" && pullableImageRef(c.Image) {
			out = append(out, c)
		}
	}
	return out
}

func runImageUpdates(ctx context.Context, env DetectorEnv) ([]AttentionInput, error) {
	interval := updateCheckInterval()
	if interval <= 0 {
		return nil, nil
	}
	containers, listErr := env.Containers(ctx)
	candidates := updateCandidates(containers)

	seen := map[string]bool{}
	var refs []string
	for _, c := range candidates {
		if !seen[c.Image] {
			seen[c.Image] = true
			refs = append(refs, c.Image)
		}
	}
	sort.Strings(refs)

	attempted, failed := 0, 0
	var firstErr error
	if listErr == nil {
		imageUpdates.retain(refs)
		for _, ref := range imageUpdates.due(refs, env.Now, interval, maxUpdateChecksPerRun) {
			if ctx.Err() != nil {
				break
			}
			id, err := imageUpdateChecker(ctx, env.Cli, ref)
			imageUpdates.record(ref, id, env.Now, err)
			attempted++
			if err != nil {
				failed++
				if firstErr == nil {
					firstErr = err
				}
				log.Printf("[Inbox] update check for %s failed: %s", ref, safeText(err.Error(), 200))
			}
		}
	}

	items := imageUpdateItems(candidates, imageUpdates.latest)
	if listErr != nil {
		return items, listErr
	}
	if attempted > 0 && failed == attempted {
		return items, fmt.Errorf("update check failed for every image tried (%s)", safeText(firstErr.Error(), 150))
	}
	return items, nil
}

// imageUpdateItems raises an item for each container whose image has a newer
// version than the one it runs.
func imageUpdateItems(candidates []InboxContainer, latest func(ref string) string) []AttentionInput {
	var items []AttentionInput
	for _, c := range candidates {
		newest := latest(c.Image)
		if newest == "" || newest == c.ImageID {
			continue
		}
		ev := containerEvidence(c)
		ev["running_image_id"] = shortImageID(c.ImageID)
		ev["latest_image_id"] = shortImageID(newest)
		items = append(items, containerItem(c, "stale:update", AttentionLow,
			"A newer image is available for "+c.Name,
			fmt.Sprintf("%s has a newer version in its registry than the one %s is running. Updating picks up bug and security fixes; read the release notes first, then update from the container page.", c.Image, c.Name),
			ev, openContainerAction(c)))
	}
	return items
}

func shortImageID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
