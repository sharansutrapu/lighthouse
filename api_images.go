package main

import (
	"context"
	"log"
	"net/http"
	"time"

	"lighthouse/cluster"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

// RegisterImageRoutes wires up the /api/images endpoints: listing, deleting,
// and pruning Docker images. Delete/prune require the caller to be an admin
// or hold the can_delete permission.
func RegisterImageRoutes(r *echo.Group, cli *client.Client) {
	// GET /images lists the images the caller's visible containers use (every
	// image for administrators).
	r.GET("/images", func(c echo.Context) error {
		ctx, cancel := context.WithTimeout(c.Request().Context(), 10*time.Second)
		defer cancel()
		scope, aerr := newResourceScope(ctx, cli, claimsFromContext(c))
		if aerr != nil {
			return c.JSON(aerr.Status, map[string]string{"error": aerr.Message})
		}
		images, err := cli.ImageList(ctx, client.ImageListOptions{All: false})
		if LighthouseMode == "hub" {
			return writeScopedClusterResources(c, scope, resourceImages, "list_images", images, err)
		}
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}
		scope.filterImageResult(&images)
		return c.JSON(http.StatusOK, images)
	})

	// DELETE /images/:id force-removes one image (and any now-unused parent layers).
	r.DELETE("/images/:id", func(c echo.Context) error {
		userClaims, ok := resourceDeleteCaller(c)
		if !ok {
			return nil
		}

		id := c.Param("id")
		nodeID, remote := resourceTargetNode(c)
		ctx, cancel := context.WithTimeout(c.Request().Context(), resourceOpTimeout)
		defer cancel()

		probe := imageProbe{ID: id, Tags: []string{id}}
		if !remote && !userClaims.IsAdmin {
			inspected, err := cli.ImageInspect(ctx, id)
			if err != nil {
				return c.JSON(http.StatusNotFound, map[string]string{"error": "Resource not found"})
			}
			probe = imageProbe{ID: inspected.ID, Tags: inspected.RepoTags, Digests: inspected.RepoDigests}
		}
		if aerr := requireVisibleResource(ctx, cli, userClaims, nodeID, func(scope *resourceScope, node string) bool {
			probe.NodeID = node
			return scope.imageUsers(probe) > 0
		}); aerr != nil {
			return c.JSON(aerr.Status, map[string]string{"error": aerr.Message})
		}

		if remote {
			if !cluster.SpokeSupports(nodeID, "resources") {
				return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Spoke upgrade required for remote resource management"})
			}
			data, err := cluster.CallSpoke(ctx, nodeID, "image_remove", map[string]string{"id": id})
			if err != nil {
				return c.JSON(http.StatusBadGateway, map[string]string{"error": err.Error()})
			}
			logAudit(userClaims.ID, userClaims.Username, "DELETE", "Image:"+id, "Success", "Deleted image on "+nodeID)
			return c.JSONBlob(http.StatusOK, data)
		}
		res, err := cli.ImageRemove(ctx, id, client.ImageRemoveOptions{Force: true, PruneChildren: true})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}

		logAudit(userClaims.ID, userClaims.Username, "DELETE", "Image:"+id, "Success", "Deleted image")

		return c.JSON(http.StatusOK, res)
	})

	// POST /images/prune removes dangling (or, if requested, all unused) images.
	r.POST("/images/prune", func(c echo.Context) error {
		userClaims, ok := resourcePruneCaller(c)
		if !ok {
			return nil
		}

		var req struct {
			AllUnused        bool `json:"all_unused"`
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
			data, err := cluster.CallSpoke(ctx, nodeID, "image_prune", req)
			if err != nil {
				return c.JSON(http.StatusBadGateway, map[string]string{"error": err.Error()})
			}
			logAudit(userClaims.ID, userClaims.Username, "PRUNE", "Images", "Success", "Pruned unused images on "+nodeID)
			return c.JSONBlob(http.StatusOK, data)
		}

		warning := releaseStoppedContainers(ctx, cli, userClaims, req.RemoveContainers)

		pruneFilters := make(client.Filters)
		if req.AllUnused {
			pruneFilters.Add("dangling", "false")
		} else {
			pruneFilters.Add("dangling", "true")
		}

		res, err := cli.ImagePrune(ctx, client.ImagePruneOptions{Filters: pruneFilters})
		if err != nil {
			log.Printf("ERROR: Docker ImagePrune failed: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}

		logAudit(userClaims.ID, userClaims.Username, "PRUNE", "Images", "Success", "Pruned unused images")

		return c.JSON(http.StatusOK, map[string]interface{}{
			"Report":  res,
			"Warning": warning,
		})
	})
}
