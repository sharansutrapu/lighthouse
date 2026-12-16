package main

import (
	"net/http"
	"time"

	"lighthouse/cluster"

	"github.com/labstack/echo/v4"
)

type nodeResponse struct {
	ID             string            `json:"id"`
	Role           string            `json:"role"`
	Connected      bool              `json:"connected"`
	LastSeen       time.Time         `json:"last_seen"`
	ContainerCount int               `json:"container_count"`
	Capabilities   []string          `json:"capabilities"`
	DisplayName    string            `json:"display_name,omitempty"`
	Labels         map[string]string `json:"labels"`
	Maintenance    bool              `json:"maintenance"`
	Version        string            `json:"version,omitempty"`
	LastIP         string            `json:"last_ip,omitempty"`
	Status         string            `json:"status"`
	AuthMethod     string            `json:"auth_method,omitempty"`
	TokenEnrolled  bool              `json:"token_enrolled"`
	Policy         map[string]bool   `json:"policy,omitempty"`
}

// nodeStatusLabel is the connection state shown for a node.
func nodeStatusLabel(connected bool) string {
	if connected {
		return "online"
	}
	return "offline"
}

// enrolledNodeNames returns the nodes that have an active enrolment token.
func enrolledNodeNames() map[string]bool {
	enrolled := map[string]bool{}
	tokens, err := cluster.ListNodeTokens()
	if err != nil {
		return enrolled
	}
	for _, token := range tokens {
		if token.RevokedAt == nil {
			enrolled[token.NodeName] = true
		}
	}
	return enrolled
}

func spokeNodeResponse(spoke cluster.NodeStatus, enrolled map[string]bool) nodeResponse {
	labels := spoke.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	return nodeResponse{
		ID:             spoke.ID,
		Role:           "spoke",
		Connected:      spoke.Connected,
		LastSeen:       spoke.LastSeen,
		ContainerCount: spoke.ContainerCount,
		Capabilities:   spoke.Capabilities,
		DisplayName:    spoke.DisplayName,
		Labels:         labels,
		Maintenance:    spoke.Maintenance,
		Version:        spoke.Version,
		LastIP:         spoke.LastIP,
		Status:         nodeStatusLabel(spoke.Connected),
		AuthMethod:     spoke.AuthMethod,
		TokenEnrolled:  enrolled[spoke.ID],
		Policy:         spoke.Policy,
	}
}

// handleGETNodes returns the hub and every spoke it knows: connected ones and,
// from the node registry, the ones that are currently offline.
// It is registered under the live-admin middleware in main.
func handleGETNodes() echo.HandlerFunc {
	return func(c echo.Context) error {
		globalContainerListMu.RLock()
		localContainerCount := globalContainersCount
		globalContainerListMu.RUnlock()

		nodes := []nodeResponse{
			{
				ID:             NodeID,
				Role:           LighthouseMode,
				Connected:      true,
				LastSeen:       time.Now(),
				ContainerCount: localContainerCount,
				Capabilities:   []string{"inspect", "logs", "shell", "stats", "actions", "scan", "gitops"},
				Labels:         map[string]string{},
				Version:        Version,
				Status:         "online",
			},
		}

		if LighthouseMode == "hub" {
			enrolled := enrolledNodeNames()
			for _, spoke := range cluster.SnapshotSpokes() {
				nodes = append(nodes, spokeNodeResponse(spoke, enrolled))
			}
		}

		return c.JSON(http.StatusOK, nodes)
	}
}
