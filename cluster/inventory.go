package cluster

// ContainerRef identifies one container reported by a connected spoke.
type ContainerRef struct {
	NodeID string
	ID     string
	Name   string
	Image  string
	State  string
	Labels map[string]string
}

// ListSpokeContainers returns a flat snapshot of every container that
// connected spokes last reported. Callers use it to apply visibility rules or
// build fleet-wide views without reaching into hub internals.
func ListSpokeContainers() []ContainerRef {
	GlobalHub.RLock()
	defer GlobalHub.RUnlock()

	var refs []ContainerRef
	for nodeID, containers := range GlobalHub.SpokeContainers {
		for _, container := range containers {
			id, _ := container["ID"].(string)
			if id == "" {
				id, _ = container["Id"].(string)
			}
			if id == "" {
				continue
			}
			name := id
			if names, ok := container["Names"].([]interface{}); ok && len(names) > 0 {
				if n, ok := names[0].(string); ok && n != "" {
					name = n
				}
			}
			image, _ := container["Image"].(string)
			state, _ := container["State"].(string)
			labels := map[string]string{}
			if raw, ok := container["Labels"].(map[string]interface{}); ok {
				for key, value := range raw {
					if text, ok := value.(string); ok {
						labels[key] = text
					}
				}
			}
			refs = append(refs, ContainerRef{
				NodeID: nodeID,
				ID:     id,
				Name:   trimSlash(name),
				Image:  image,
				State:  state,
				Labels: labels,
			})
		}
	}
	return refs
}

func trimSlash(s string) string {
	if len(s) > 0 && s[0] == '/' {
		return s[1:]
	}
	return s
}
