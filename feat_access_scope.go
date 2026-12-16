package main

import (
	"context"
	"net/http"
	"sort"
	"strings"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/api/types/image"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/api/types/volume"
	"github.com/moby/moby/client"

	"lighthouse/db"
)

// resourceKind names one of the Docker resource lists restricted users only see
// in part.
type resourceKind string

const (
	resourceImages   resourceKind = "images"
	resourceVolumes  resourceKind = "volumes"
	resourceNetworks resourceKind = "networks"
)

// builtinNetworks exist on every Docker host and say nothing about workloads,
// so they stay visible (read-only) to everyone.
var builtinNetworks = map[string]bool{"bridge": true, "host": true, "none": true}

// nodeScope is what the containers a caller may see use on one node.
type nodeScope struct {
	containers   []accessContainer
	volumes      map[string]struct{}
	networkNames map[string]struct{}
	networkIDs   map[string]struct{}
}

// resourceScope decides which images, volumes and networks a caller may see: a
// resource is visible only while a container the caller can see uses it. An
// administrator's scope is unrestricted and costs no Docker calls.
type resourceScope struct {
	admin       bool
	nodes       map[string]*nodeScope
	unavailable []string
}

// newResourceScope builds the caller's scope from the live container inventory.
// It fails closed: if visibility cannot be determined for a non-administrator,
// nothing is listed.
func newResourceScope(ctx context.Context, cli *client.Client, claims *UserClaims) (*resourceScope, *accessError) {
	if claims == nil {
		return nil, &accessError{Status: http.StatusUnauthorized, Message: "Authentication required"}
	}
	if claims.IsAdmin {
		return &resourceScope{admin: true}, nil
	}
	all, unavailable, err := collectContainers(ctx, cli)
	if err != nil {
		return nil, &accessError{Status: http.StatusInternalServerError, Message: "Failed to list containers"}
	}
	scope := &resourceScope{nodes: map[string]*nodeScope{}, unavailable: unavailable}
	for _, ctr := range visibleContainers(claims, all) {
		node := scope.nodes[ctr.NodeID]
		if node == nil {
			node = &nodeScope{
				volumes:      map[string]struct{}{},
				networkNames: map[string]struct{}{},
				networkIDs:   map[string]struct{}{},
			}
			scope.nodes[ctr.NodeID] = node
		}
		ctr.canonicalImage = canonicalImageRef(ctr.Image)
		node.containers = append(node.containers, ctr)
		for _, v := range ctr.Volumes {
			node.volumes[v] = struct{}{}
		}
		for _, n := range ctr.Networks {
			node.networkNames[n.Name] = struct{}{}
			if n.ID != "" {
				node.networkIDs[n.ID] = struct{}{}
			}
		}
	}
	return scope, nil
}

// imageProbe is the identity of an image as listed by Docker.
type imageProbe struct {
	NodeID  string
	ID      string
	Tags    []string
	Digests []string
}

// imageUsers counts the visible containers on the image's node that run it.
func (s *resourceScope) imageUsers(p imageProbe) int {
	node := s.nodes[p.NodeID]
	if node == nil {
		return 0
	}
	refs := make([]string, 0, len(p.Tags)+len(p.Digests))
	for _, r := range p.Tags {
		refs = append(refs, canonicalImageRef(r))
	}
	for _, r := range p.Digests {
		refs = append(refs, canonicalImageRef(r))
	}
	users := 0
	for i := range node.containers {
		if containerUsesImage(&node.containers[i], p.ID, refs) {
			users++
		}
	}
	return users
}

// containerUsesImage matches a container to an image by ID, by canonical
// reference (so "nginx" and "docker.io/library/nginx:latest" agree) or by the
// shortened ID Docker reports for a container whose tag has moved on.
func containerUsesImage(c *accessContainer, imageID string, canonicalRefs []string) bool {
	if imageID != "" && c.ImageID == imageID {
		return true
	}
	for _, ref := range canonicalRefs {
		if ref != "" && ref == c.canonicalImage {
			return true
		}
	}
	short := strings.TrimPrefix(c.Image, "sha256:")
	return imageID != "" && len(short) >= 12 && isLowerHex(short) && strings.HasPrefix(strings.TrimPrefix(imageID, "sha256:"), short)
}

func isLowerHex(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return s != ""
}

func (s *resourceScope) volumeVisible(nodeID, name string) bool {
	if s.admin {
		return true
	}
	node := s.nodes[nodeID]
	if node == nil {
		return false
	}
	_, ok := node.volumes[name]
	return ok
}

func (s *resourceScope) networkVisible(nodeID, name, id string) bool {
	if s.admin || builtinNetworks[name] {
		return true
	}
	node := s.nodes[nodeID]
	if node == nil {
		return false
	}
	if _, ok := node.networkNames[name]; ok {
		return true
	}
	_, ok := node.networkIDs[id]
	return id != "" && ok
}

// filterImageResult trims a local image list to the caller's scope. The per-image
// container count is recomputed from visible containers so it cannot reveal
// how many hidden ones run the same image.
func (s *resourceScope) filterImageResult(res *client.ImageListResult) {
	if s.admin {
		return
	}
	kept := make([]image.Summary, 0, len(res.Items))
	for _, img := range res.Items {
		users := s.imageUsers(imageProbe{NodeID: NodeID, ID: img.ID, Tags: img.RepoTags, Digests: img.RepoDigests})
		if users == 0 {
			continue
		}
		if img.Containers >= 0 {
			img.Containers = int64(users)
		}
		kept = append(kept, img)
	}
	res.Items = kept
}

// filterVolumeResult trims a local volume list. Usage data (reference counts
// include hidden containers) and daemon warnings (which can name other volumes)
// are dropped for restricted callers.
func (s *resourceScope) filterVolumeResult(res *client.VolumeListResult) {
	if s.admin {
		return
	}
	kept := make([]volume.Volume, 0, len(res.Items))
	for _, v := range res.Items {
		if !s.volumeVisible(NodeID, v.Name) {
			continue
		}
		v.UsageData = nil
		kept = append(kept, v)
	}
	res.Items = kept
	res.Warnings = nil
}

// filterNetworkResult trims a local network list.
func (s *resourceScope) filterNetworkResult(res *client.NetworkListResult) {
	if s.admin {
		return
	}
	kept := make([]network.Summary, 0, len(res.Items))
	for _, n := range res.Items {
		if s.networkVisible(NodeID, n.Name, n.ID) {
			kept = append(kept, n)
		}
	}
	res.Items = kept
}

// filterItems trims the aggregated hub list (items tagged with node_id) the
// same way. An item whose identity cannot be read is dropped.
func (s *resourceScope) filterItems(kind resourceKind, items []map[string]interface{}) []map[string]interface{} {
	if s.admin {
		return items
	}
	kept := make([]map[string]interface{}, 0, len(items))
	for _, item := range items {
		nodeID, _ := item["node_id"].(string)
		switch kind {
		case resourceImages:
			users := s.imageUsers(imageProbe{
				NodeID:  nodeID,
				ID:      stringValue(item["Id"]),
				Tags:    stringSlice(item["RepoTags"]),
				Digests: stringSlice(item["RepoDigests"]),
			})
			if users == 0 {
				continue
			}
			if n, ok := item["Containers"].(float64); ok && n >= 0 {
				item["Containers"] = float64(users)
			}
		case resourceVolumes:
			if !s.volumeVisible(nodeID, stringValue(item["Name"])) {
				continue
			}
			delete(item, "UsageData")
		case resourceNetworks:
			if !s.networkVisible(nodeID, stringValue(item["Name"]), stringValue(item["Id"])) {
				continue
			}
		}
		kept = append(kept, item)
	}
	return kept
}

func stringValue(v interface{}) string {
	s, _ := v.(string)
	return s
}

func stringSlice(v interface{}) []string {
	raw, _ := v.([]interface{})
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// writeScopedClusterResources is writeClusterResources for a caller with a
// visibility scope: the node-tagged items are filtered before they are sent,
// and nodes whose containers could not be listed are reported as unavailable.
func writeScopedClusterResources(c echo.Context, scope *resourceScope, kind resourceKind, action string, local interface{}, localErr error) error {
	if scope.admin {
		return writeClusterResources(c, action, local, localErr)
	}
	items, unavailable := aggregateClusterResources(c.Request().Context(), action, local)
	if localErr != nil {
		unavailable = append(unavailable, NodeID)
	}
	unavailable = append(unavailable, scope.unavailable...)
	sort.Strings(unavailable)
	setUnavailableNodes(c, compactStrings(unavailable))
	return c.JSON(http.StatusOK, scope.filterItems(kind, items))
}

// updateHistoryScanLimit bounds how many update-history rows are examined to
// find the ones a restricted caller may see.
const updateHistoryScanLimit = 2000

// visibleUpdateHistory returns the newest update and rollback records (at most
// limit) for containers the caller may see; administrators see every record.
func visibleUpdateHistory(claims *UserClaims, limit int) []db.UpdateRollbackLog {
	logs := []db.UpdateRollbackLog{}
	if claims.IsAdmin {
		db.GormDB.Order("timestamp desc").Limit(limit).Find(&logs)
		return logs
	}
	const batch = 200
	for offset := 0; offset < updateHistoryScanLimit && len(logs) < limit; offset += batch {
		var rows []db.UpdateRollbackLog
		if err := db.GormDB.Order("timestamp desc, id desc").Offset(offset).Limit(batch).Find(&rows).Error; err != nil {
			break
		}
		for _, row := range rows {
			if len(logs) < limit && accessCanSee(claims, row.ContainerName, "") {
				logs = append(logs, row)
			}
		}
		if len(rows) < batch {
			break
		}
	}
	return logs
}
