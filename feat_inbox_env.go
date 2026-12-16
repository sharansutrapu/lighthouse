package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"gorm.io/gorm"

	"lighthouse/cluster"
	"lighthouse/db"
)

const (
	inventoryTTL       = 30 * time.Second
	maxInboxInspect    = 500
	inspectConcurrency = 8
	healthStatusNone   = "none"

	// Docker container states the detectors react to.
	stateRunning    = "running"
	stateRestarting = "restarting"
	stateExited     = "exited"
	stateDead       = "dead"
)

// LiveStat is one container's latest sample from the live-stats cache.
type LiveStat struct {
	CPU         float64
	MemoryBytes int64
}

// InboxContainer is the view of a container that detectors work on. Local
// containers carry inspect detail (restart count, exit code, restart policy,
// memory limit). Containers reported by a spoke only carry what the spoke's
// list view contains, so Detailed is false for them and detectors must not
// read the inspect-only fields.
type InboxContainer struct {
	ID            string
	Name          string
	Image         string
	ImageID       string
	NodeID        string
	Remote        bool
	Platform      bool // the LightHouse container itself
	State         string
	Status        string
	Health        string // "", "starting", "healthy" or "unhealthy"
	HealthStreak  int
	Detailed      bool
	RestartCount  int
	RestartPolicy string
	ExitCode      int
	OOMKilled     bool
	StateError    string
	StartedAt     time.Time
	FinishedAt    time.Time
	MemLimit      int64 // bytes; 0 means no limit
}

func (c InboxContainer) ShortID() string { return shortContainerID(c.ID) }

// DetectorEnv is what a detector gets to work with.
type DetectorEnv struct {
	Cli   *client.Client      // may be nil, or point at an unreachable daemon
	Now   time.Time           // one consistent clock for the whole run
	Stats map[string]LiveStat // snapshot of the live-stats cache, keyed by full container ID
	DB    *gorm.DB

	// containers replaces the Docker-backed inventory in tests.
	containers func(ctx context.Context) ([]InboxContainer, error)
}

func newDetectorEnv(cli *client.Client) DetectorEnv {
	return DetectorEnv{Cli: cli, Now: time.Now(), Stats: snapshotLiveStats(), DB: db.GormDB}
}

// Containers lists the containers of this server and, in hub mode, those the
// connected spokes last reported. The error reports incomplete data (Docker
// unreachable); the containers that could be listed are still returned.
func (e DetectorEnv) Containers(ctx context.Context) ([]InboxContainer, error) {
	if e.containers != nil {
		return e.containers(ctx)
	}
	return sharedInventory.get(ctx, e.Cli)
}

func snapshotLiveStats() map[string]LiveStat {
	liveStatsMu.RLock()
	defer liveStatsMu.RUnlock()
	out := make(map[string]LiveStat, len(liveStatsCache))
	for id, s := range liveStatsCache {
		out[id] = LiveStat{CPU: s.CPU, MemoryBytes: s.Memory}
	}
	return out
}

// inventoryCache lets the detectors that run close together share one list and
// one round of inspects instead of repeating them. Failures are not cached.
type inventoryCache struct {
	mu   sync.Mutex
	cli  *client.Client
	at   time.Time
	data []InboxContainer
}

var sharedInventory inventoryCache

func (c *inventoryCache) get(ctx context.Context, cli *client.Client) ([]InboxContainer, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cli == cli && !c.at.IsZero() && time.Since(c.at) < inventoryTTL {
		return append([]InboxContainer(nil), c.data...), nil
	}
	data, err := collectInboxContainers(ctx, cli)
	if err == nil {
		c.cli, c.at, c.data = cli, time.Now(), data
	}
	return append([]InboxContainer(nil), data...), err
}

func (c *inventoryCache) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cli, c.at, c.data = nil, time.Time{}, nil
}

func collectInboxContainers(ctx context.Context, cli *client.Client) ([]InboxContainer, error) {
	var out []InboxContainer
	var err error
	if cli == nil {
		err = errDockerUnavailable
	} else if local, lerr := listLocalContainers(ctx, cli); lerr != nil {
		err = fmt.Errorf("listing containers: %w", lerr)
	} else {
		out = local
	}
	if LighthouseMode == "hub" {
		out = append(out, listRemoteContainers()...)
	}
	return out, err
}

func listLocalContainers(ctx context.Context, cli *client.Client) ([]InboxContainer, error) {
	res, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return nil, err
	}
	node := inboxLocalNode()
	out := make([]InboxContainer, 0, len(res.Items))
	for _, ctr := range res.Items {
		name := ""
		if len(ctr.Names) > 0 {
			name = strings.TrimPrefix(ctr.Names[0], "/")
		}
		if name == "" {
			name = shortContainerID(ctr.ID)
		}
		platform := isLightHouseSelfContainer(name, ctr.Image)
		if !platform && isExcludedContainer(name, ctr.Image) {
			continue
		}
		c := InboxContainer{
			ID: ctr.ID, Name: name, Image: ctr.Image, ImageID: ctr.ImageID, NodeID: node,
			Platform: platform, State: string(ctr.State), Status: ctr.Status,
		}
		if ctr.Health != nil {
			c.Health, c.HealthStreak = normalizeHealth(string(ctr.Health.Status)), ctr.Health.FailingStreak
		}
		if c.Health == "" && strings.Contains(ctr.Status, "(unhealthy)") {
			c.Health = "unhealthy"
		}
		out = append(out, c)
	}
	inspectContainers(ctx, cli, out)
	return out, nil
}

// inspectContainers fills in the inspect-only fields, a few at a time. A
// container that cannot be inspected (removed meanwhile) keeps its list data and
// stays Detailed=false.
func inspectContainers(ctx context.Context, cli *client.Client, list []InboxContainer) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, inspectConcurrency)
	for i := 0; i < len(list) && i < maxInboxInspect; i++ {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(c *InboxContainer) {
			defer wg.Done()
			defer func() { <-sem }()
			insp, err := cli.ContainerInspect(ctx, c.ID, client.ContainerInspectOptions{})
			if err != nil {
				return
			}
			applyInspect(c, insp.Container)
		}(&list[i])
	}
	wg.Wait()
}

func applyInspect(c *InboxContainer, insp container.InspectResponse) {
	c.Detailed = true
	c.RestartCount = insp.RestartCount
	if st := insp.State; st != nil {
		c.ExitCode, c.OOMKilled = st.ExitCode, st.OOMKilled
		c.StartedAt, c.FinishedAt = parseDockerTime(st.StartedAt), parseDockerTime(st.FinishedAt)
		c.StateError = safeText(st.Error, 200)
		if st.Health != nil {
			c.Health, c.HealthStreak = normalizeHealth(string(st.Health.Status)), st.Health.FailingStreak
		}
	}
	if hc := insp.HostConfig; hc != nil {
		c.RestartPolicy = string(hc.RestartPolicy.Name)
		c.MemLimit = hc.Memory
	}
}

func normalizeHealth(s string) string {
	if s == healthStatusNone {
		return ""
	}
	return s
}

// listRemoteContainers returns what connected spokes last reported. Spokes send
// the Docker list view only: state and status text, no restart counts, exit
// codes, restart policies or memory limits.
func listRemoteContainers() []InboxContainer {
	cluster.GlobalHub.RLock()
	defer cluster.GlobalHub.RUnlock()
	var out []InboxContainer
	for nodeID, list := range cluster.GlobalHub.SpokeContainers {
		for _, m := range list {
			id := mapString(m, "ID", "Id")
			if id == "" {
				continue
			}
			name := id
			if names, ok := m["Names"].([]interface{}); ok && len(names) > 0 {
				if n, ok := names[0].(string); ok && n != "" {
					name = strings.TrimPrefix(n, "/")
				}
			}
			image := mapString(m, "Image")
			platform := isLightHouseSelfContainer(name, image)
			if !platform && isExcludedContainer(name, image) {
				continue
			}
			c := InboxContainer{
				ID: id, Name: name, Image: image, ImageID: mapString(m, "ImageID"), NodeID: nodeID, Remote: true,
				Platform: platform, State: mapString(m, "State"), Status: mapString(m, "Status"),
			}
			if h, ok := m["Health"].(map[string]interface{}); ok {
				c.Health = normalizeHealth(mapString(h, "Status"))
			}
			if c.Health == "" && strings.Contains(c.Status, "(unhealthy)") {
				c.Health = "unhealthy"
			}
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NodeID != out[j].NodeID {
			return out[i].NodeID < out[j].NodeID
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func mapString(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}
