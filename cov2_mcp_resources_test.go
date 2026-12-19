package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

// cov2McpResourceCall serves the image, network and volume routes the way main
// mounts them and runs one request as claims (nil for no credentials).
func cov2McpResourceCall(t *testing.T, cli *client.Client, claims *UserClaims, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	e := echo.New()
	g := e.Group("/api")
	g.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if claims != nil {
				mockClaimsContext(c, claims)
			}
			return next(c)
		}
	})
	RegisterImageRoutes(g, cli)
	RegisterNetworkRoutes(g, cli)
	RegisterVolumeRoutes(g, cli)
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func TestCov2McpResourceRoutesRemoteAndFailurePaths(t *testing.T) {
	cov2McpEnv(t)
	d, cli := cov2McpNewDocker(t)
	admin := &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true}

	type route struct {
		name, method, path, action, auditAction, auditResource string
		body                                                   string
	}
	routes := []route{
		{"image delete", http.MethodDelete, "/api/images/img1", "image_remove", "DELETE", "Image:img1", ""},
		{"image prune", http.MethodPost, "/api/images/prune", "image_prune", "PRUNE", "Images", `{}`},
		{"network delete", http.MethodDelete, "/api/networks/net1", "network_remove", "DELETE", "Network:net1", ""},
		{"network prune", http.MethodPost, "/api/networks/prune", "network_prune", "PRUNE", "Networks", `{}`},
		{"volume delete", http.MethodDelete, "/api/volumes/vol1", "volume_remove", "DELETE", "Volume:vol1", ""},
		{"volume prune", http.MethodPost, "/api/volumes/prune", "volume_prune", "PRUNE", "Volumes", `{}`},
	}

	t.Run("a malformed prune body is a 400 and prunes nothing", func(t *testing.T) {
		for _, p := range []string{"/api/images/prune", "/api/networks/prune", "/api/volumes/prune"} {
			rec := cov2McpResourceCall(t, cli, admin, http.MethodPost, p, `{"remove_containers":`)
			assert.Equal(t, http.StatusBadRequest, rec.Code, p)
			assert.Contains(t, rec.Body.String(), "Invalid prune request", p)
		}
		assert.Zero(t, d.called("/prune"))
	})

	t.Run("local daemon failures are 500s and are not audited as successes", func(t *testing.T) {
		d.fail["DELETE /images/img1"] = 409
		d.fail["DELETE /networks/net1"] = 500
		d.fail["DELETE /volumes/vol1"] = 500
		d.fail["POST /networks/prune"] = 500
		d.fail["POST /volumes/prune"] = 500
		d.fail["POST /images/prune"] = 500
		for _, r := range routes {
			rec := cov2McpResourceCall(t, cli, admin, r.method, r.path, r.body)
			assert.Equal(t, http.StatusInternalServerError, rec.Code, r.name)
			assert.Zero(t, cov2McpAuditCount(t, r.auditAction, "Success"), r.name)
		}
		d.fail = map[string]int{}
	})

	t.Run("a non-admin cannot delete an image the daemon does not know", func(t *testing.T) {
		deleter := &UserClaims{ID: mcpDeleter, Username: "deleter", CanDelete: true}
		before := d.called("DELETE /images/img1")
		d.fail["GET /images/img1/json"] = 404
		rec := cov2McpResourceCall(t, cli, deleter, http.MethodDelete, "/api/images/img1", "")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Contains(t, rec.Body.String(), "Resource not found")
		assert.Equal(t, before, d.called("DELETE /images/img1"))
	})

	t.Run("remote nodes", func(t *testing.T) {
		cov2McpHub(t)
		d.fail = map[string]int{}
		localBefore := d.called("/prune")
		conn := &cov2McpSpokeConn{}
		cov2McpSeedSpoke("node-a", map[string]bool{"resources": true}, conn)
		cov2McpSeedSpoke("node-old", map[string]bool{}, &cov2McpSpokeConn{})

		for _, r := range routes {
			rec := cov2McpResourceCall(t, cli, admin, r.method, r.path+"?node_id=node-old", r.body)
			assert.Equal(t, http.StatusServiceUnavailable, rec.Code, r.name+": a spoke without the capability")
			assert.Contains(t, rec.Body.String(), "Spoke upgrade required", r.name)
		}

		for _, r := range routes {
			rec := cov2McpResourceCall(t, cli, admin, r.method, r.path+"?node_id=node-a", r.body)
			require.Equal(t, http.StatusOK, rec.Code, r.name+": "+rec.Body.String())
			assert.JSONEq(t, `{"ok":true}`, rec.Body.String(), r.name+": the spoke's answer is relayed")
			var n int64
			require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("action = ? AND resource = ? AND status = ?", r.auditAction, r.auditResource, "Success").Count(&n).Error)
			assert.Equal(t, int64(1), n, r.name+": audited against the remote node")
		}
		assert.Contains(t, conn.actions(), "request:image_remove")
		assert.Contains(t, conn.actions(), "request:volume_prune")
		assert.Equal(t, localBefore, d.called("/prune"), "nothing ran on the local daemon")

		conn.mu.Lock()
		conn.rpcErr = "spoke exploded"
		conn.mu.Unlock()
		for _, r := range routes {
			rec := cov2McpResourceCall(t, cli, admin, r.method, r.path+"?node_id=node-a", r.body)
			assert.Equal(t, http.StatusBadGateway, rec.Code, r.name)
			assert.Contains(t, rec.Body.String(), "spoke exploded", r.name)
		}
	})
}
