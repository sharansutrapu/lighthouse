package main

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/labstack/echo/v4"
)

type TopologyNode struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"` // container, network, volume, proxy
	Label       string `json:"label"`
	Status      string `json:"status,omitempty"`
	HiddenPeers int    `json:"hidden_peers,omitempty"`
}

type TopologyEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Kind   string `json:"kind"` // network, volume, depends_on, proxy
	Label  string `json:"label,omitempty"`
}

type TopologyGraph struct {
	Nodes []TopologyNode `json:"nodes"`
	Edges []TopologyEdge `json:"edges"`
}

type BlastRadiusReport struct {
	TargetID         string   `json:"target_id"`
	SharedNetworks   []string `json:"shared_networks"`
	SharedVolumes    []string `json:"shared_volumes"`
	AffectedPeers    []string `json:"affected_peers"`
	DependentPeers   []string `json:"dependent_peers"`
	HiddenPeerCount  int      `json:"hidden_peer_count"`
	Severity         string   `json:"severity"`
}

func init() {
	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.GET("/topology", handleGETTopology(cli))
		r.GET("/topology/impact", handleGETTopologyImpact(cli))
	})

	RegisterOpGuard(func(oc OpContext, op Operation) []Finding {
		if op.ID != "container.stop" && op.ID != "container.restart" && op.ID != "container.remove" {
			return nil
		}
		if oc.Cli == nil {
			return nil
		}
		cid := strings.TrimSpace(oc.Params["container_id"])
		if cid == "" {
			cid = strings.TrimSpace(oc.Params["id"])
		}
		if cid == "" {
			return nil
		}
		insp, err := oc.Cli.ContainerInspect(oc.Ctx, cid, client.ContainerInspectOptions{})
		if err != nil || insp.Container.NetworkSettings == nil {
			return nil
		}
		netCount := len(insp.Container.NetworkSettings.Networks)
		mountCount := len(insp.Container.Mounts)
		if netCount > 0 && mountCount > 0 {
			return []Finding{{
				Severity: SeverityWarn,
				Code:     "topology.blast_radius",
				Message:  fmt.Sprintf("Container is attached to %d network(s) and %d mount(s); dependent services may be affected", netCount, mountCount),
			}}
		}
		return nil
	})
}

func buildTopologyGraph(containers []container.Summary, inspects map[string]client.ContainerInspectResult, visibleIDs map[string]bool) TopologyGraph {
	nodeMap := make(map[string]TopologyNode)
	var edges []TopologyEdge

	netHiddenCount := make(map[string]int)
	volHiddenCount := make(map[string]int)
	netVisible := make(map[string]bool)
	volVisible := make(map[string]bool)

	serviceToNodeID := make(map[string]string)

	for _, ctr := range containers {
		name := ctr.ID
		if len(ctr.Names) > 0 {
			name = strings.TrimPrefix(ctr.Names[0], "/")
		}
		vis := visibleIDs[ctr.ID]
		if vis {
			nodeMap["ctr:"+ctr.ID] = TopologyNode{
				ID:     "ctr:" + ctr.ID,
				Kind:   "container",
				Label:  name,
				Status: string(ctr.State),
			}
			if svc := ctr.Labels["com.docker.compose.service"]; svc != "" {
				proj := ctr.Labels["com.docker.compose.project"]
				serviceToNodeID[proj+":"+svc] = "ctr:" + ctr.ID
			}
		}

		insp, hasInsp := inspects[ctr.ID]
		if hasInsp && insp.Container.NetworkSettings != nil {
			for netName := range insp.Container.NetworkSettings.Networks {
				netID := "net:" + netName
				if vis {
					netVisible[netID] = true
					nodeMap[netID] = TopologyNode{ID: netID, Kind: "network", Label: netName}
					edges = append(edges, TopologyEdge{Source: "ctr:" + ctr.ID, Target: netID, Kind: "network"})
				} else {
					netHiddenCount[netID]++
				}
			}
		}
		if hasInsp {
			for _, m := range insp.Container.Mounts {
				if m.Name == "" {
					continue
				}
				volID := "vol:" + m.Name
				if vis {
					volVisible[volID] = true
					nodeMap[volID] = TopologyNode{ID: volID, Kind: "volume", Label: m.Name}
					edges = append(edges, TopologyEdge{Source: "ctr:" + ctr.ID, Target: volID, Kind: "volume", Label: m.Destination})
				} else {
					volHiddenCount[volID]++
				}
			}
		}

		if vis {
			for k := range ctr.Labels {
				if strings.HasPrefix(k, "traefik.http.routers.") && strings.HasSuffix(k, ".rule") {
					proxyID := "proxy:" + k
					nodeMap[proxyID] = TopologyNode{ID: proxyID, Kind: "proxy", Label: ctr.Labels[k]}
					edges = append(edges, TopologyEdge{Source: proxyID, Target: "ctr:" + ctr.ID, Kind: "proxy"})
				}
			}
		}
	}

	// Wire compose depends_on edges only between visible containers.
	for _, ctr := range containers {
		if !visibleIDs[ctr.ID] {
			continue
		}
		deps := ctr.Labels["com.docker.compose.depends_on"]
		if deps == "" {
			continue
		}
		proj := ctr.Labels["com.docker.compose.project"]
		for _, part := range strings.Split(deps, ",") {
			svc := strings.SplitN(strings.TrimSpace(part), ":", 2)[0]
			if targetID, ok := serviceToNodeID[proj+":"+svc]; ok {
				edges = append(edges, TopologyEdge{
					Source: "ctr:" + ctr.ID,
					Target: targetID,
					Kind:   "depends_on",
				})
			}
		}
	}

	for id, n := range nodeMap {
		if n.Kind == "network" && netHiddenCount[id] > 0 {
			n.HiddenPeers = netHiddenCount[id]
			nodeMap[id] = n
		}
		if n.Kind == "volume" && volHiddenCount[id] > 0 {
			n.HiddenPeers = volHiddenCount[id]
			nodeMap[id] = n
		}
	}

	nodes := make([]TopologyNode, 0, len(nodeMap))
	for _, n := range nodeMap {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	if edges == nil {
		edges = []TopologyEdge{}
	}
	return TopologyGraph{Nodes: nodes, Edges: edges}
}

func computeBlastRadius(g TopologyGraph, targetCtrID string) BlastRadiusReport {
	targetNode := "ctr:" + targetCtrID
	nodeByID := make(map[string]TopologyNode, len(g.Nodes))
	for _, n := range g.Nodes {
		nodeByID[n.ID] = n
	}

	sharedNets := map[string]bool{}
	sharedVols := map[string]bool{}
	for _, e := range g.Edges {
		if e.Source == targetNode {
			if e.Kind == "network" {
				sharedNets[e.Target] = true
			}
			if e.Kind == "volume" {
				sharedVols[e.Target] = true
			}
		}
	}

	peers := map[string]bool{}
	dependents := map[string]bool{}
	for _, e := range g.Edges {
		if e.Kind == "network" && sharedNets[e.Target] && e.Source != targetNode {
			peers[e.Source] = true
		}
		if e.Kind == "volume" && sharedVols[e.Target] && e.Source != targetNode {
			peers[e.Source] = true
		}
		if e.Kind == "depends_on" && e.Target == targetNode {
			dependents[e.Source] = true
		}
	}

	hiddenCount := 0
	var netLabels, volLabels, peerLabels, depLabels []string
	for id := range sharedNets {
		if n, ok := nodeByID[id]; ok {
			netLabels = append(netLabels, n.Label)
			hiddenCount += n.HiddenPeers
		}
	}
	for id := range sharedVols {
		if n, ok := nodeByID[id]; ok {
			volLabels = append(volLabels, n.Label)
			hiddenCount += n.HiddenPeers
		}
	}
	for id := range peers {
		if n, ok := nodeByID[id]; ok {
			peerLabels = append(peerLabels, n.Label)
		}
	}
	for id := range dependents {
		if n, ok := nodeByID[id]; ok {
			depLabels = append(depLabels, n.Label)
		}
	}
	sort.Strings(netLabels)
	sort.Strings(volLabels)
	sort.Strings(peerLabels)
	sort.Strings(depLabels)

	sev := "low"
	if len(depLabels) > 0 || len(volLabels) > 0 {
		sev = "medium"
	}
	if len(depLabels) > 1 || (len(peerLabels) > 2 && len(volLabels) > 0) {
		sev = "high"
	}

	return BlastRadiusReport{
		TargetID:        targetCtrID,
		SharedNetworks:  nonNilStrings(netLabels),
		SharedVolumes:   nonNilStrings(volLabels),
		AffectedPeers:   nonNilStrings(peerLabels),
		DependentPeers:  nonNilStrings(depLabels),
		HiddenPeerCount: hiddenCount,
		Severity:        sev,
	}
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func loadVisibleTopology(ctx context.Context, cli *client.Client, user *UserClaims) (TopologyGraph, error) {
	if cli == nil {
		return TopologyGraph{Nodes: []TopologyNode{}, Edges: []TopologyEdge{}}, nil
	}
	ctrsRes, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return TopologyGraph{}, err
	}
	ctrs := ctrsRes.Items
	inspects := make(map[string]client.ContainerInspectResult, len(ctrs))
	visible := make(map[string]bool, len(ctrs))
	for _, ctr := range ctrs {
		name := ""
		if len(ctr.Names) > 0 {
			name = strings.TrimPrefix(ctr.Names[0], "/")
		}
		if isExcludedContainer(name, ctr.Image) {
			continue
		}
		if user.IsAdmin || matchesAuthorizedContainer(user.ID, name) {
			visible[ctr.ID] = true
		}
		if insp, err := cli.ContainerInspect(ctx, ctr.ID, client.ContainerInspectOptions{}); err == nil {
			inspects[ctr.ID] = insp
		}
	}
	return buildTopologyGraph(ctrs, inspects, visible), nil
}

func handleGETTopology(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		g, err := loadVisibleTopology(c.Request().Context(), cli, user)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to build topology"})
		}
		return c.JSON(http.StatusOK, g)
	}
}

func handleGETTopologyImpact(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		cid := strings.TrimSpace(c.QueryParam("id"))
		if !isValidContainerID(cid) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container id"})
		}
		if cli != nil {
			if _, aerr := resolveVisibleContainer(c.Request().Context(), cli, user.ID, user.IsAdmin, true, cid); aerr != nil {
				return c.JSON(aerr.Status, map[string]string{"error": aerr.Message})
			}
		}
		g, err := loadVisibleTopology(c.Request().Context(), cli, user)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to compute blast radius"})
		}
		return c.JSON(http.StatusOK, computeBlastRadius(g, cid))
	}
}
