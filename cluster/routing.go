package cluster

import (
	"errors"
	"strings"
)

// Container references arrive from browsers, API clients and AI agents as full
// 64-character ids, Docker's 12-character short ids, or anything in between.
// Routing a command to the wrong spoke is a serious fault (a stop or a shell on
// somebody else's workload), so a reference resolves only when it is exact or a
// long-enough prefix that names exactly one container across the whole fleet.
//
// The previous matcher accepted a prefix in either direction with no minimum
// length, which let a one-character id, or a spoke that reported a one-character
// container id, capture requests meant for other containers.

// minPrefixLen is the shortest abbreviation accepted: Docker's own short id.
const minPrefixLen = 12

var (
	// ErrContainerNotFound means no connected spoke reports the container.
	ErrContainerNotFound = errors.New("container not found on any connected spoke")
	// ErrContainerAmbiguous means the reference matches more than one container.
	ErrContainerAmbiguous = errors.New("container reference matches more than one container; use a longer id")
)

// SpokeContainer is one remote container resolved to its owning node.
type SpokeContainer struct {
	NodeID string
	ID     string
	Name   string
	Image  string
	State  string
}

func containerIDOf(container map[string]interface{}) string {
	id, _ := container["ID"].(string)
	if id == "" {
		id, _ = container["Id"].(string)
	}
	return id
}

func containerNameOf(container map[string]interface{}, fallback string) string {
	if names, ok := container["Names"].([]interface{}); ok && len(names) > 0 {
		if n, ok := names[0].(string); ok && n != "" {
			return strings.TrimPrefix(n, "/")
		}
	}
	return fallback
}

func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// ResolveSpokeContainer maps a container reference to the single spoke container
// it names. An exact id always matches; a shorter reference must be at least
// minPrefixLen lowercase hex characters. A reference that matches containers on
// two nodes (or twice on the same node under different ids) is ambiguous and
// resolves to nothing.
func ResolveSpokeContainer(ref string) (SpokeContainer, error) {
	GlobalHub.RLock()
	defer GlobalHub.RUnlock()
	return resolveContainerLocked(ref, "")
}

// resolveContainerLocked is ResolveSpokeContainer, optionally restricted to the
// containers one node reports (onlyNode != ""). The caller holds GlobalHub's lock.
func resolveContainerLocked(ref, onlyNode string) (SpokeContainer, error) {
	if ref == "" {
		return SpokeContainer{}, ErrContainerNotFound
	}
	prefixOK := len(ref) >= minPrefixLen && isLowerHex(ref)

	var exact, prefix []SpokeContainer
	for nodeID, containers := range GlobalHub.SpokeContainers {
		if onlyNode != "" && nodeID != onlyNode {
			continue
		}
		seen := map[string]bool{}
		for _, container := range containers {
			id := containerIDOf(container)
			if id == "" || seen[id] {
				continue
			}
			var bucket *[]SpokeContainer
			switch {
			case id == ref:
				bucket = &exact
			case prefixOK && strings.HasPrefix(id, ref):
				bucket = &prefix
			default:
				continue
			}
			seen[id] = true
			state, _ := container["State"].(string)
			image, _ := container["Image"].(string)
			*bucket = append(*bucket, SpokeContainer{NodeID: nodeID, ID: id, Name: containerNameOf(container, id), Image: image, State: state})
		}
	}
	for _, matches := range [][]SpokeContainer{exact, prefix} {
		switch len(matches) {
		case 0:
			continue
		case 1:
			return matches[0], nil
		default:
			return SpokeContainer{}, ErrContainerAmbiguous
		}
	}
	return SpokeContainer{}, ErrContainerNotFound
}

// FindSpokeContainer resolves a full or short Docker container id to its
// connected spoke and returns the fields required for authorization. An
// ambiguous or unknown reference reports found == false.
func FindSpokeContainer(containerID string) (nodeID, name, image string, found bool) {
	match, err := ResolveSpokeContainer(containerID)
	if err != nil {
		return "", "", "", false
	}
	return match.NodeID, match.Name, match.Image, true
}
