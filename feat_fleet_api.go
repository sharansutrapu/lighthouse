package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"

	"lighthouse/cluster"
	"lighthouse/db"
)

// Fleet management API (hub mode): per-node enrolment tokens, the node registry
// (labels, maintenance mode, display names) and the fleet security posture.
// Every handler is admin-only, verified against the database on each request.

func init() {
	RegisterFeatureRoutes(registerFleetRoutes)
	RegisterFeatureWorker("fleet", runFleetWorker)
}

func registerFleetRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/admin/nodes/tokens", handleGETNodeTokens())
	r.POST("/admin/nodes/tokens", handlePOSTNodeTokens())
	r.DELETE("/admin/nodes/tokens/:id", handleDELETENodeToken())
	r.GET("/admin/nodes/posture", handleGETNodePosture())
	r.PUT("/admin/nodes/:id", handlePUTNode())
	r.DELETE("/admin/nodes/:id", handleDELETENode())
	// Everything registered on this group from here on gets the remote-container
	// handling in feat_fleet_remote.go.
	r.Use(fleetRemoteMiddleware())
}

// runFleetWorker runs the hub's background duties (metric batching, last-seen
// persistence, registry pruning) and stops with ctx.
func runFleetWorker(ctx context.Context, _ *client.Client) {
	if LighthouseMode != "hub" {
		return
	}
	days := GetFeatureSettingInt("fleet.node_retention_days", 90)
	if days < 1 {
		days = 90
	}
	cluster.RunHubWorker(ctx, time.Duration(days)*24*time.Hour)
}

const fleetMaxBody = 8 << 10

// requireFleetAdmin authenticates the caller and requires an active
// administrator account according to the database, not the token. It writes the
// error response itself and reports whether the handler may continue.
func requireFleetAdmin(c echo.Context) (*UserClaims, bool) {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		return nil, false
	}
	var user db.User
	if err := db.GormDB.Select("id", "username", "is_admin", "is_active").Where("id = ? AND is_active = ?", claims.ID, true).First(&user).Error; err != nil || !user.IsAdmin {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		return nil, false
	}
	admin := *claims
	admin.IsAdmin = true
	admin.Username = user.Username
	return &admin, true
}

// requireFleetHub answers 404 outside hub mode, where there are no spokes to manage.
func requireFleetHub(c echo.Context) bool {
	if LighthouseMode == "hub" {
		return true
	}
	_ = c.JSON(http.StatusNotFound, map[string]string{"error": "Fleet management is only available when LightHouse runs in hub mode"})
	return false
}

// decodeFleetBody reads a small JSON body, rejecting unknown fields and
// anything larger than fleetMaxBody.
func decodeFleetBody(c echo.Context, dst interface{}) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(c.Response(), c.Request().Body, fleetMaxBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			_ = c.JSON(http.StatusRequestEntityTooLarge, map[string]string{"error": "Request body too large"})
		} else {
			_ = c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request body"})
		}
		return false
	}
	if decoder.More() {
		_ = c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request body"})
		return false
	}
	return true
}

type nodeTokenView struct {
	ID         uint       `json:"id"`
	NodeName   string     `json:"node_name"`
	Prefix     string     `json:"prefix"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	LastIP     string     `json:"last_ip"`
	RevokedAt  *time.Time `json:"revoked_at"`
	Note       string     `json:"note"`
	Status     string     `json:"status"`
	Connected  bool       `json:"connected"`
}

func toNodeTokenView(t cluster.NodeToken) nodeTokenView {
	status := "active"
	if t.RevokedAt != nil {
		status = "revoked"
	}
	return nodeTokenView{
		ID: t.ID, NodeName: t.NodeName, Prefix: t.Prefix, CreatedBy: t.CreatedBy, CreatedAt: t.CreatedAt,
		LastUsedAt: t.LastUsedAt, LastIP: t.LastIP, RevokedAt: t.RevokedAt, Note: t.Note, Status: status,
		Connected: status == "active" && cluster.ConnectionAuth(t.NodeName) == cluster.AuthNodeToken,
	}
}

// createdNodeToken is the one response that carries a token's plaintext.
type createdNodeToken struct {
	nodeTokenView
	Token string `json:"token"`
}

// handleGETNodeTokens lists enrolment tokens. Only a prefix and metadata are
// returned: a token cannot be read back after it is created.
func handleGETNodeTokens() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := requireFleetAdmin(c); !ok {
			return nil
		}
		if !requireFleetHub(c) {
			return nil
		}
		tokens, err := cluster.ListNodeTokens()
		if err != nil {
			log.Printf("[Fleet] listing node tokens failed: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load tokens"})
		}
		views := make([]nodeTokenView, 0, len(tokens))
		for _, token := range tokens {
			views = append(views, toNodeTokenView(token))
		}
		return c.JSON(http.StatusOK, views)
	}
}

// handlePOSTNodeTokens issues a token for one node name. The plaintext is in
// this response only; the hub keeps a hash.
func handlePOSTNodeTokens() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := requireFleetAdmin(c)
		if !ok {
			return nil
		}
		if !requireFleetHub(c) {
			return nil
		}
		var req struct {
			NodeName string `json:"node_name"`
			Note     string `json:"note"`
		}
		if !decodeFleetBody(c, &req) {
			return nil
		}
		token, record, err := cluster.CreateNodeToken(req.NodeName, req.Note, admin.Username)
		switch {
		case errors.Is(err, cluster.ErrTokenExists):
			return c.JSON(http.StatusConflict, map[string]string{"error": err.Error()})
		case errors.Is(err, cluster.ErrInvalidNodeName), errors.Is(err, cluster.ErrReservedNodeName), errors.Is(err, cluster.ErrNoteTooLong):
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		case err != nil:
			log.Printf("[Fleet] creating a node token failed: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to create the token"})
		}
		logAudit(admin.ID, admin.Username, "NODE_TOKEN_CREATE", "Node:"+record.NodeName, "Success", "Enrolment token issued (prefix "+record.Prefix+")")
		c.Response().Header().Set("Cache-Control", "no-store")
		return c.JSON(http.StatusCreated, createdNodeToken{nodeTokenView: toNodeTokenView(record), Token: token})
	}
}

// handleDELETENodeToken revokes a token, cutting the connection of a node that
// is using it. Deleting an already revoked token removes the record.
func handleDELETENodeToken() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := requireFleetAdmin(c)
		if !ok {
			return nil
		}
		if !requireFleetHub(c) {
			return nil
		}
		id, valid := parseUintParam(c.Param("id"))
		if !valid {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid token id"})
		}
		token, removed, err := cluster.RevokeNodeToken(id)
		if errors.Is(err, cluster.ErrTokenNotFound) {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Token not found"})
		}
		if err != nil {
			log.Printf("[Fleet] revoking node token %d failed: %v", id, err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to revoke the token"})
		}
		status, action := "revoked", "NODE_TOKEN_REVOKE"
		if removed {
			status, action = "removed", "NODE_TOKEN_DELETE"
		}
		logAudit(admin.ID, admin.Username, action, "Node:"+token.NodeName, "Success", "Enrolment token "+token.Prefix+" "+status)
		return c.JSON(http.StatusOK, map[string]string{"status": status, "node_name": token.NodeName})
	}
}

// hubOwnNodeID reports whether id names the hub itself.
func hubOwnNodeID(id string) bool {
	return strings.EqualFold(id, "local") || (NodeID != "" && strings.EqualFold(id, NodeID))
}

// nodeViewByID finds a spoke in the current snapshot.
func nodeViewByID(id string) (nodeResponse, bool) {
	enrolled := enrolledNodeNames()
	for _, spoke := range cluster.SnapshotSpokes() {
		if spoke.ID == id {
			return spokeNodeResponse(spoke, enrolled), true
		}
	}
	return nodeResponse{}, false
}

// handlePUTNode edits operator-controlled fields of a node: labels, maintenance
// mode and display name. Only the fields present in the body change.
func handlePUTNode() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := requireFleetAdmin(c)
		if !ok {
			return nil
		}
		if !requireFleetHub(c) {
			return nil
		}
		id := c.Param("id")
		if !cluster.ValidNodeID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid node id"})
		}
		if hubOwnNodeID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "The hub's own node cannot be edited here"})
		}
		var req struct {
			Labels      *map[string]string `json:"labels"`
			Maintenance *bool              `json:"maintenance"`
			DisplayName *string            `json:"display_name"`
		}
		if !decodeFleetBody(c, &req) {
			return nil
		}
		if req.Labels == nil && req.Maintenance == nil && req.DisplayName == nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Nothing to update"})
		}
		_, err := cluster.UpdateNode(id, cluster.NodePatch{Labels: req.Labels, Maintenance: req.Maintenance, DisplayName: req.DisplayName})
		switch {
		case errors.Is(err, cluster.ErrNodeNotFound):
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Node not found"})
		case err != nil:
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}

		var changes []string
		if req.Labels != nil {
			changes = append(changes, fmt.Sprintf("labels set (%d)", len(*req.Labels)))
		}
		if req.Maintenance != nil {
			changes = append(changes, fmt.Sprintf("maintenance %t", *req.Maintenance))
		}
		if req.DisplayName != nil {
			changes = append(changes, "display name changed")
		}
		logAudit(admin.ID, admin.Username, "NODE_UPDATE", "Node:"+id, "Success", strings.Join(changes, ", "))
		view, _ := nodeViewByID(id)
		return c.JSON(http.StatusOK, view)
	}
}

// handleDELETENode removes an offline node from the registry. Its enrolment
// token, if any, is revoked separately.
func handleDELETENode() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := requireFleetAdmin(c)
		if !ok {
			return nil
		}
		if !requireFleetHub(c) {
			return nil
		}
		id := c.Param("id")
		if !cluster.ValidNodeID(id) || hubOwnNodeID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid node id"})
		}
		switch err := cluster.ForgetNode(id); {
		case errors.Is(err, cluster.ErrNodeConnected):
			return c.JSON(http.StatusConflict, map[string]string{"error": "The node is connected; disconnect it before removing it"})
		case errors.Is(err, cluster.ErrNodeNotFound):
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Node not found"})
		case err != nil:
			log.Printf("[Fleet] removing node %s failed: %v", id, err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to remove the node"})
		}
		logAudit(admin.ID, admin.Username, "NODE_FORGET", "Node:"+id, "Success", "Node removed from the registry")
		return c.NoContent(http.StatusNoContent)
	}
}

type fleetFinding struct {
	Severity string   `json:"severity"` // "warn" or "info"
	Code     string   `json:"code"`
	Message  string   `json:"message"`
	Nodes    []string `json:"nodes,omitempty"`
}

type fleetPosture struct {
	Mode                  string         `json:"mode"`
	RequireNodeTokens     bool           `json:"require_node_tokens"`
	SharedTokenConfigured bool           `json:"shared_token_configured"`
	NodeCount             int            `json:"node_count"`
	ConnectedCount        int            `json:"connected_count"`
	EnrolledCount         int            `json:"enrolled_count"`
	SharedTokenNodes      []string       `json:"shared_token_nodes"`
	Findings              []fleetFinding `json:"findings"`
}

// buildFleetPosture summarises how the hub's spokes authenticate and which
// recommendations follow.
func buildFleetPosture() fleetPosture {
	posture := fleetPosture{
		Mode:                  LighthouseMode,
		RequireNodeTokens:     cluster.RequireNodeTokens(),
		SharedTokenConfigured: os.Getenv("HUB_TOKEN") != "",
		SharedTokenNodes:      []string{},
		Findings:              []fleetFinding{},
	}
	enrolled := enrolledNodeNames()
	posture.EnrolledCount = len(enrolled)

	var older []string
	for _, node := range cluster.SnapshotSpokes() {
		posture.NodeCount++
		method := node.AuthMethod
		if node.Connected {
			posture.ConnectedCount++
			if live := cluster.ConnectionAuth(node.ID); live != "" {
				method = live
			}
			if node.Version == "" {
				older = append(older, node.ID)
			}
		}
		if method == cluster.AuthShared {
			posture.SharedTokenNodes = append(posture.SharedTokenNodes, node.ID)
		}
	}
	sort.Strings(posture.SharedTokenNodes)
	sort.Strings(older)

	switch {
	case len(posture.SharedTokenNodes) > 0:
		posture.Findings = append(posture.Findings, fleetFinding{
			Severity: "warn", Code: "shared_token_in_use", Nodes: posture.SharedTokenNodes,
			Message: fmt.Sprintf("%d node(s) authenticate with the shared HUB_TOKEN, which any of them (or anyone who sees it) can use to impersonate the others. Enrol a token for each and set HUB_REQUIRE_NODE_TOKENS=true.", len(posture.SharedTokenNodes)),
		})
	case !posture.RequireNodeTokens && posture.NodeCount > 0:
		posture.Findings = append(posture.Findings, fleetFinding{
			Severity: "info", Code: "shared_token_still_accepted",
			Message: "Every known node uses its own token, but the shared HUB_TOKEN is still accepted for new nodes. Set HUB_REQUIRE_NODE_TOKENS=true to refuse it.",
		})
	}
	if len(older) > 0 {
		posture.Findings = append(posture.Findings, fleetFinding{
			Severity: "info", Code: "older_spokes", Nodes: older,
			Message: fmt.Sprintf("%d connected node(s) run an older spoke that reports no version: they cannot enforce local policy or forward audit events until upgraded.", len(older)),
		})
	}
	return posture
}

func handleGETNodePosture() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := requireFleetAdmin(c); !ok {
			return nil
		}
		if !requireFleetHub(c) {
			return nil
		}
		return c.JSON(http.StatusOK, buildFleetPosture())
	}
}
