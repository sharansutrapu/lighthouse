package main

import (
	"context"
	"net/http"
	"time"

	"lighthouse/cluster"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

// RegisterNetworkRoutes wires up the /api/networks endpoints: listing,
// deleting, and pruning Docker networks. Delete/prune require admin or the
// can_delete permission.
func RegisterNetworkRoutes(r *echo.Group, cli *client.Client) {
	// GET /networks lists the networks the caller's visible containers are
	// attached to, plus Docker's built-in ones (every network for administrators).
	r.GET("/networks", func(c echo.Context) error {
		ctx, cancel := context.WithTimeout(c.Request().Context(), 10*time.Second)
		defer cancel()
		scope, aerr := newResourceScope(ctx, cli, claimsFromContext(c))
		if aerr != nil {
			return c.JSON(aerr.Status, map[string]string{"error": aerr.Message})
		}
		networks, err := cli.NetworkList(ctx, client.NetworkListOptions{})
		if LighthouseMode == "hub" {
			return writeScopedClusterResources(c, scope, resourceNetworks, "list_networks", networks, err)
		}
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}
		scope.filterNetworkResult(&networks)
		return c.JSON(http.StatusOK, networks)
	})

	// DELETE /networks/:id removes one network.
	r.DELETE("/networks/:id", func(c echo.Context) error {
		userClaims, ok := resourceDeleteCaller(c)
		if !ok {
			return nil
		}

		id := c.Param("id")
		nodeID, remote := resourceTargetNode(c)
		ctx, cancel := context.WithTimeout(c.Request().Context(), resourceOpTimeout)
		defer cancel()

		if aerr := requireVisibleResource(ctx, cli, userClaims, nodeID, func(scope *resourceScope, node string) bool {
			return scope.networkVisible(node, id, id)
		}); aerr != nil {
			return c.JSON(aerr.Status, map[string]string{"error": aerr.Message})
		}

		if remote {
			if !cluster.SpokeSupports(nodeID, "resources") {
				return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Spoke upgrade required for remote resource management"})
			}
			data, err := cluster.CallSpoke(ctx, nodeID, "network_remove", map[string]string{"id": id})
			if err != nil {
				return c.JSON(http.StatusBadGateway, map[string]string{"error": err.Error()})
			}
			logAudit(userClaims.ID, userClaims.Username, "DELETE", "Network:"+id, "Success", "Deleted network on "+nodeID)
			return c.JSONBlob(http.StatusOK, data)
		}
		kept := prepareBinNetwork(ctx, cli, id)
		_, err := cli.NetworkRemove(ctx, id, client.NetworkRemoveOptions{})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}
		kept.Save(userClaims.ID, userClaims.Username)

		logAudit(userClaims.ID, userClaims.Username, "DELETE", "Network:"+id, "Success", "Deleted network")

		return c.JSON(http.StatusOK, map[string]string{"message": "Network deleted successfully"})
	})

	// POST /networks/prune removes all networks not used by at least one container.
	r.POST("/networks/prune", func(c echo.Context) error {
		userClaims, ok := resourcePruneCaller(c)
		if !ok {
			return nil
		}

		var req struct {
			RemoveContainers bool `json:"remove_containers"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid prune request"})
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), resourceOpTimeout)
		defer cancel()

		nodeID, remote := resourceTargetNode(c)
		if remote {
			if !cluster.SpokeSupports(nodeID, "resources") {
				return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Spoke upgrade required for remote resource management"})
			}
			data, err := cluster.CallSpoke(ctx, nodeID, "network_prune", req)
			if err != nil {
				return c.JSON(http.StatusBadGateway, map[string]string{"error": err.Error()})
			}
			logAudit(userClaims.ID, userClaims.Username, "PRUNE", "Networks", "Success", "Pruned unused networks on "+nodeID)
			return c.JSONBlob(http.StatusOK, data)
		}

		warning := releaseStoppedContainers(ctx, cli, userClaims, req.RemoveContainers)

		res, err := cli.NetworkPrune(ctx, client.NetworkPruneOptions{})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}

		logAudit(userClaims.ID, userClaims.Username, "PRUNE", "Networks", "Success", "Pruned unused networks")

		return c.JSON(http.StatusOK, map[string]interface{}{
			"Report":  res,
			"Warning": warning,
		})
	})
}
