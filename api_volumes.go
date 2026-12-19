package main

import (
	"context"
	"net/http"
	"time"

	"lighthouse/cluster"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

// RegisterVolumeRoutes wires up the /api/volumes endpoints: listing,
// deleting, and pruning Docker volumes.
func RegisterVolumeRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/volumes", handleGETVolumes(cli))
	r.DELETE("/volumes/:name", handleDELETEVolumesName(cli))
	r.POST("/volumes/prune", handlePOSTVolumesPrune(cli))
}

// handleGETVolumes lists the volumes mounted by the caller's visible containers
// (every volume for administrators).
func handleGETVolumes(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		ctx, cancel := context.WithTimeout(c.Request().Context(), 10*time.Second)
		defer cancel()
		scope, aerr := newResourceScope(ctx, cli, claimsFromContext(c))
		if aerr != nil {
			return c.JSON(aerr.Status, map[string]string{"error": aerr.Message})
		}
		volumes, err := cli.VolumeList(ctx, client.VolumeListOptions{})
		if LighthouseMode == "hub" {
			return writeScopedClusterResources(c, scope, resourceVolumes, "list_volumes", volumes, err)
		}
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}
		scope.filterVolumeResult(&volumes)
		return c.JSON(http.StatusOK, volumes)
	}
}

// handleDELETEVolumesName force-removes one named volume. Requires admin or
// the can_delete permission, and for restricted accounts a volume that one of
// their visible containers mounts.
func handleDELETEVolumesName(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims, ok := resourceDeleteCaller(c)
		if !ok {
			return nil
		}

		name := c.Param("name")
		nodeID, remote := resourceTargetNode(c)
		ctx, cancel := context.WithTimeout(c.Request().Context(), resourceOpTimeout)
		defer cancel()

		if aerr := requireVisibleResource(ctx, cli, userClaims, nodeID, func(scope *resourceScope, node string) bool {
			return scope.volumeVisible(node, name)
		}); aerr != nil {
			return c.JSON(aerr.Status, map[string]string{"error": aerr.Message})
		}

		if remote {
			if !cluster.SpokeSupports(nodeID, "resources") {
				return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Spoke upgrade required for remote resource management"})
			}
			data, err := cluster.CallSpoke(ctx, nodeID, "volume_remove", map[string]string{"name": name})
			if err != nil {
				return c.JSON(http.StatusBadGateway, map[string]string{"error": err.Error()})
			}
			logAudit(userClaims.ID, userClaims.Username, "DELETE", "Volume:"+name, "Success", "Deleted volume on "+nodeID)
			return c.JSONBlob(http.StatusOK, data)
		}
		kept := prepareBinVolume(ctx, cli, name)
		_, err := cli.VolumeRemove(ctx, name, client.VolumeRemoveOptions{Force: true})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}
		kept.Save(userClaims.ID, userClaims.Username)

		logAudit(userClaims.ID, userClaims.Username, "DELETE", "Volume:"+name, "Success", "Deleted volume")

		return c.JSON(http.StatusOK, map[string]string{"message": "Volume deleted successfully"})
	}
}

// handlePOSTVolumesPrune removes all volumes not referenced by any container.
// Pruning is host-wide, so it is administrator-only.
func handlePOSTVolumesPrune(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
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
			data, err := cluster.CallSpoke(ctx, nodeID, "volume_prune", req)
			if err != nil {
				return c.JSON(http.StatusBadGateway, map[string]string{"error": err.Error()})
			}
			logAudit(userClaims.ID, userClaims.Username, "PRUNE", "Volumes", "Success", "Pruned unused volumes on "+nodeID)
			return c.JSONBlob(http.StatusOK, data)
		}

		warning := releaseStoppedContainers(ctx, cli, userClaims, req.RemoveContainers)

		res, err := cli.VolumePrune(ctx, client.VolumePruneOptions{})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}

		logAudit(userClaims.ID, userClaims.Username, "PRUNE", "Volumes", "Success", "Pruned unused volumes")

		return c.JSON(http.StatusOK, map[string]interface{}{
			"Report":  res,
			"Warning": warning,
		})
	}
}
