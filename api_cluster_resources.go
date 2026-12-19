package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"lighthouse/cluster"
)

const unavailableNodesHeader = "X-LightHouse-Unavailable-Nodes"

const (
	resourceOpTimeout     = 90 * time.Second
	resourceDeniedMessage = "You do not have permission to delete or prune resources."
)

// resourceDeleteCaller authorizes a destructive image, volume or network
// request: administrators always, everyone else needs can_delete and the
// server's ALLOW_DELETE switch. When it returns false the response is written.
func resourceDeleteCaller(c echo.Context) (*UserClaims, bool) {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		return nil, false
	}
	if !claims.IsAdmin && !claims.CanDelete {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": resourceDeniedMessage})
		return nil, false
	}
	if !claims.IsAdmin && !CanDelete {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Host server disabled ALLOW_DELETE flag"})
		return nil, false
	}
	return claims, true
}

// resourceTargetNode reports which node a resource request addresses and
// whether that is a connected spoke rather than this host.
func resourceTargetNode(c echo.Context) (nodeID string, remote bool) {
	id := c.QueryParam("node_id")
	if LighthouseMode == "hub" && id != "" && id != NodeID {
		return id, true
	}
	return NodeID, false
}

// requireVisibleResource limits a restricted caller to resources a container
// they may see uses, the same rule that filters the resource lists. A resource
// outside that scope is reported as not found.
func requireVisibleResource(ctx context.Context, cli *client.Client, claims *UserClaims, nodeID string, visible func(scope *resourceScope, nodeID string) bool) *accessError {
	if claims.IsAdmin {
		return nil
	}
	scope, aerr := newResourceScope(ctx, cli, claims)
	if aerr != nil {
		return aerr
	}
	if !visible(scope, nodeID) {
		return &accessError{Status: http.StatusNotFound, Message: "Resource not found"}
	}
	return nil
}

// resourcePruneCaller authorizes a prune request. Pruning acts on the whole
// Docker host (unused resources belong to no container a restricted account
// can see), so it is administrator-only; restricted accounts use the scoped,
// previewed clean-up (GET /api/system/prune/preview and the system.prune
// operation). When it returns false the response is written.
func resourcePruneCaller(c echo.Context) (*UserClaims, bool) {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		return nil, false
	}
	if !claims.IsAdmin {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Only administrators can prune the Docker host; use the disk clean-up preview"})
		return nil, false
	}
	return claims, true
}

// releaseStoppedContainers deals with the stopped containers that keep
// resources in use before a prune: they are removed when remove is set,
// otherwise the returned warning says some resources may be kept. A failure to
// remove them is a warning too, the prune itself still runs.
func releaseStoppedContainers(ctx context.Context, cli *client.Client, claims *UserClaims, remove bool) string {
	if remove {
		report, err := cli.ContainerPrune(ctx, client.ContainerPruneOptions{})
		if err != nil {
			log.Printf("ERROR: Docker ContainerPrune failed: %v", err)
			return "Stopped containers could not be removed. Some resources may not have been pruned."
		}
		logAudit(claims.ID, claims.Username, "PRUNE", "Containers", "Success", fmt.Sprintf("Removed %d stopped containers before pruning", len(report.Report.ContainersDeleted)))
		return ""
	}
	stoppedFilters := make(client.Filters)
	stoppedFilters.Add("status", "exited", "created")
	stopped, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: stoppedFilters})
	if err == nil && len(stopped.Items) > 0 {
		return "Stopped containers detected. Some resources may not have been pruned."
	}
	return ""
}

func setUnavailableNodes(c echo.Context, nodes []string) {
	if len(nodes) == 0 {
		return
	}
	for index, nodeID := range nodes {
		if nodeID == "" {
			nodes[index] = "local"
		}
	}
	sort.Strings(nodes)
	encoded, _ := json.Marshal(nodes)
	c.Response().Header().Set(unavailableNodesHeader, string(encoded))
}

func writeClusterResources(c echo.Context, action string, local interface{}, localErr error) error {
	items, unavailable := aggregateClusterResources(c.Request().Context(), action, local)
	if localErr != nil {
		unavailable = append(unavailable, NodeID)
	}
	setUnavailableNodes(c, unavailable)
	return c.JSON(http.StatusOK, items)
}

func aggregateClusterResources(ctx context.Context, action string, local interface{}) ([]map[string]interface{}, []string) {
	items := tagResourceItems(resourceItems(local), NodeID, false)
	if LighthouseMode != "hub" {
		return items, nil
	}

	var unavailable []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, nodeID := range cluster.ConnectedSpokeIDs() {
		if !cluster.SpokeSupports(nodeID, "resources") {
			mu.Lock()
			unavailable = append(unavailable, nodeID)
			mu.Unlock()
			continue
		}
		nodeID := nodeID
		wg.Add(1)
		go func() {
			defer wg.Done()
			requestCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			data, err := cluster.CallSpoke(requestCtx, nodeID, action, nil)
			var decoded interface{}
			if err != nil || json.Unmarshal(data, &decoded) != nil {
				mu.Lock()
				unavailable = append(unavailable, nodeID)
				mu.Unlock()
				return
			}
			remoteItems := tagResourceItems(resourceItems(decoded), nodeID, true)
			mu.Lock()
			items = append(items, remoteItems...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return items, unavailable
}

func resourceItems(value interface{}) []map[string]interface{} {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	var decoded interface{}
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		return nil
	}
	return resourceItemsFromDecoded(decoded)
}

func resourceItemsFromDecoded(value interface{}) []map[string]interface{} {
	switch typed := value.(type) {
	case []interface{}:
		items := make([]map[string]interface{}, 0, len(typed))
		for _, item := range typed {
			if resource, ok := item.(map[string]interface{}); ok {
				items = append(items, resource)
			}
		}
		return items
	case map[string]interface{}:
		for _, key := range []string{"Items", "Volumes", "Networks", "Images"} {
			if nested, ok := typed[key]; ok {
				if items := resourceItemsFromDecoded(nested); items != nil {
					return items
				}
			}
		}
		for _, nested := range typed {
			if items := resourceItemsFromDecoded(nested); items != nil {
				return items
			}
		}
	}
	return nil
}

func tagResourceItems(items []map[string]interface{}, nodeID string, remote bool) []map[string]interface{} {
	tagged := make([]map[string]interface{}, 0, len(items))
	for _, item := range items {
		out := make(map[string]interface{}, len(item)+2)
		for key, value := range item {
			out[key] = value
		}
		out["node_id"] = nodeID
		out["is_remote"] = remote
		tagged = append(tagged, out)
	}
	return tagged
}
