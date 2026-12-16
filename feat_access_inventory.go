package main

import (
	"context"
	"errors"
	"sort"
	"strings"

	"lighthouse/cluster"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// accessContainer is a workload as the access features see it: enough to apply
// visibility rules, to resolve ownership from its labels and to work out which
// images, volumes and networks it uses.
type accessContainer struct {
	NodeID   string
	ID       string
	Name     string
	Image    string
	ImageID  string
	State    string
	Status   string
	Labels   map[string]string
	Volumes  []string // names of the named volumes it mounts
	Networks []accessNetwork
	Remote   bool

	canonicalImage string
}

// accessNetwork is one network a container is attached to.
type accessNetwork struct {
	Name string
	ID   string
}

var errDockerUnavailable = errors.New("docker is unavailable")

// accessCanSee reports whether the caller may see a container through the
// features that list or summarise workloads (projects, image/volume/network
// lists, update status). It is the visibility model of resolveVisibleContainer
// without the Docker round trip: the LightHouse platform container is for
// administrators only, EXCLUDE_CONTAINERS hides a container from everyone, and
// everyone else needs a matching visibility pattern.
func accessCanSee(claims *UserClaims, name, image string) bool {
	if claims == nil {
		return false
	}
	if isLightHouseSelfContainer(name, image) {
		return claims.IsAdmin
	}
	if isExcludedContainer(name, image) {
		return false
	}
	return claims.IsAdmin || matchesAuthorizedContainer(claims.ID, name)
}

// collectContainers lists every container on this node and, in hub mode, on
// every connected spoke. unavailable names the nodes whose containers could not
// be listed (the local daemon failed, or a spoke is disconnected); callers must
// say so instead of presenting a partial list as complete. Outside hub mode a
// failing local daemon is an error.
func collectContainers(ctx context.Context, cli *client.Client) (containers []accessContainer, unavailable []string, err error) {
	hub := LighthouseMode == "hub"
	if cli == nil {
		if !hub {
			return nil, nil, errDockerUnavailable
		}
		unavailable = append(unavailable, NodeID)
	} else {
		res, listErr := cli.ContainerList(ctx, client.ContainerListOptions{All: true})
		if listErr != nil {
			if !hub {
				return nil, nil, listErr
			}
			unavailable = append(unavailable, NodeID)
		}
		for _, summary := range res.Items {
			containers = append(containers, containerFromSummary(NodeID, summary))
		}
	}
	if hub {
		remote, down := remoteContainers()
		containers = append(containers, remote...)
		unavailable = append(unavailable, down...)
	}
	sort.Strings(unavailable)
	return containers, compactStrings(unavailable), nil
}

func compactStrings(sorted []string) []string {
	out := sorted[:0]
	for i, s := range sorted {
		if i == 0 || s != sorted[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func containerFromSummary(nodeID string, s container.Summary) accessContainer {
	c := accessContainer{
		NodeID:  nodeID,
		ID:      s.ID,
		Image:   s.Image,
		ImageID: s.ImageID,
		State:   string(s.State),
		Status:  s.Status,
		Labels:  s.Labels,
	}
	if len(s.Names) > 0 {
		c.Name = strings.TrimPrefix(s.Names[0], "/")
	}
	for _, m := range s.Mounts {
		if string(m.Type) == "volume" && m.Name != "" {
			c.Volumes = append(c.Volumes, m.Name)
		}
	}
	if s.NetworkSettings != nil {
		for name, ep := range s.NetworkSettings.Networks {
			n := accessNetwork{Name: name}
			if ep != nil {
				n.ID = ep.NetworkID
			}
			c.Networks = append(c.Networks, n)
		}
	}
	return c
}

// remoteContainers returns the containers the connected spokes last reported,
// plus the spokes that are known but currently disconnected. The raw hub
// inventory is read (rather than cluster.ListSpokeContainers) because labels,
// mounts and networks are needed too.
func remoteContainers() (containers []accessContainer, disconnected []string) {
	cluster.GlobalHub.RLock()
	for nodeID, items := range cluster.GlobalHub.SpokeContainers {
		for _, raw := range items {
			if c, ok := containerFromMap(nodeID, raw); ok {
				containers = append(containers, c)
			}
		}
	}
	cluster.GlobalHub.RUnlock()

	for _, node := range cluster.SnapshotSpokes() {
		if !node.Connected {
			disconnected = append(disconnected, node.ID)
		}
	}
	return containers, disconnected
}

// containerFromMap reads a container summary as a spoke reported it (decoded
// JSON). Anything unexpected is ignored rather than trusted.
func containerFromMap(nodeID string, m map[string]interface{}) (accessContainer, bool) {
	id, _ := m["Id"].(string)
	if id == "" {
		id, _ = m["ID"].(string)
	}
	if id == "" {
		return accessContainer{}, false
	}
	c := accessContainer{NodeID: nodeID, ID: id, Remote: true, Name: id}
	if names, ok := m["Names"].([]interface{}); ok && len(names) > 0 {
		if n, ok := names[0].(string); ok && n != "" {
			c.Name = strings.TrimPrefix(n, "/")
		}
	}
	c.Image, _ = m["Image"].(string)
	c.ImageID, _ = m["ImageID"].(string)
	c.State, _ = m["State"].(string)
	c.Status, _ = m["Status"].(string)
	if labels, ok := m["Labels"].(map[string]interface{}); ok {
		c.Labels = make(map[string]string, len(labels))
		for k, v := range labels {
			if s, ok := v.(string); ok {
				c.Labels[k] = s
			}
		}
	}
	if mounts, ok := m["Mounts"].([]interface{}); ok {
		for _, raw := range mounts {
			mount, _ := raw.(map[string]interface{})
			if t, _ := mount["Type"].(string); t == "volume" {
				if name, _ := mount["Name"].(string); name != "" {
					c.Volumes = append(c.Volumes, name)
				}
			}
		}
	}
	if settings, ok := m["NetworkSettings"].(map[string]interface{}); ok {
		if networks, ok := settings["Networks"].(map[string]interface{}); ok {
			for name, raw := range networks {
				n := accessNetwork{Name: name}
				if ep, ok := raw.(map[string]interface{}); ok {
					n.ID, _ = ep["NetworkID"].(string)
				}
				c.Networks = append(c.Networks, n)
			}
		}
	}
	return c, true
}

// visibleContainers keeps the containers the caller may see.
func visibleContainers(claims *UserClaims, all []accessContainer) []accessContainer {
	visible := make([]accessContainer, 0, len(all))
	for _, c := range all {
		if accessCanSee(claims, c.Name, c.Image) {
			visible = append(visible, c)
		}
	}
	return visible
}
