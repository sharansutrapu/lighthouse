package main

import (
	"context"
	"net/http"
	"time"

	"lighthouse/cluster"

	"github.com/golang-jwt/jwt/v5"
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
		token := c.Get("user").(*jwt.Token)
		userClaims := token.Claims.(*UserClaims)
		if !userClaims.IsAdmin && !userClaims.CanDelete {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "You do not have permission to delete or prune resources."})
		}

		id := c.Param("id")
		nodeID := c.QueryParam("node_id")
		if LighthouseMode == "hub" && nodeID != "" && nodeID != NodeID {
			if !cluster.SpokeSupports(nodeID, "resources") {
				return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Spoke upgrade required for remote resource management"})
			}
			ctx, cancel := context.WithTimeout(c.Request().Context(), 90*time.Second)
			defer cancel()
			data, err := cluster.CallSpoke(ctx, nodeID, "network_remove", map[string]string{"id": id})
			if err != nil {
				return c.JSON(http.StatusBadGateway, map[string]string{"error": err.Error()})
			}
			logAudit(userClaims.ID, userClaims.Username, "DELETE", "Network:"+id, "Success", "Deleted network on "+nodeID)
			return c.JSONBlob(http.StatusOK, data)
		}
		kept := prepareBinNetwork(c.Request().Context(), cli, id)
		_, err := cli.NetworkRemove(context.Background(), id, client.NetworkRemoveOptions{})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}
		kept.Save(userClaims.ID, userClaims.Username)

		logAudit(userClaims.ID, userClaims.Username, "DELETE", "Network:"+id, "Success", "Deleted network")

		return c.JSON(http.StatusOK, map[string]string{"message": "Network deleted successfully"})
	})

	// POST /networks/prune removes all networks not used by at least one container.
	r.POST("/networks/prune", func(c echo.Context) error {
		token := c.Get("user").(*jwt.Token)
		userClaims := token.Claims.(*UserClaims)
		if !userClaims.IsAdmin && !userClaims.CanDelete {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "You do not have permission to delete or prune resources."})
		}

		var req struct {
			RemoveContainers bool `json:"remove_containers"`
		}
		_ = c.Bind(&req)

		nodeID := c.QueryParam("node_id")
		if LighthouseMode == "hub" && nodeID != "" && nodeID != NodeID {
			if !cluster.SpokeSupports(nodeID, "resources") {
				return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Spoke upgrade required for remote resource management"})
			}
			ctx, cancel := context.WithTimeout(c.Request().Context(), 90*time.Second)
			defer cancel()
			data, err := cluster.CallSpoke(ctx, nodeID, "network_prune", req)
			if err != nil {
				return c.JSON(http.StatusBadGateway, map[string]string{"error": err.Error()})
			}
			logAudit(userClaims.ID, userClaims.Username, "PRUNE", "Networks", "Success", "Pruned unused networks on "+nodeID)
			return c.JSONBlob(http.StatusOK, data)
		}

		warning := ""
		if req.RemoveContainers {
			// First, prune containers to release any held resources
			cli.ContainerPrune(context.Background(), client.ContainerPruneOptions{})
		} else {
			// Check if there are stopped containers that might be holding onto resources
			stoppedFilters := make(client.Filters)
			stoppedFilters.Add("status", "exited", "created")
			stopped, _ := cli.ContainerList(context.Background(), client.ContainerListOptions{
				All:     true,
				Filters: stoppedFilters,
			})
			if len(stopped.Items) > 0 {
				warning = "Stopped containers detected. Some resources may not have been pruned."
			}
		}

		res, err := cli.NetworkPrune(context.Background(), client.NetworkPruneOptions{})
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
