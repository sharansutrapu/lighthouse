package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

func TestTopologyGraph_VisibilityIsolationAndBlastRadius(t *testing.T) {
	ctrs := []container.Summary{
		{
			ID: "c1", Names: []string{"/web"}, State: "running",
			Labels: map[string]string{
				"com.docker.compose.project":    "app",
				"com.docker.compose.service":    "web",
				"com.docker.compose.depends_on": "db:service_healthy:true",
			},
		},
		{
			ID: "c2", Names: []string{"/db"}, State: "running",
			Labels: map[string]string{
				"com.docker.compose.project": "app",
				"com.docker.compose.service": "db",
			},
		},
		{
			ID: "c3", Names: []string{"/secret-billing"}, State: "running",
		},
	}
	inspects := map[string]client.ContainerInspectResult{
		"c1": {Container: container.InspectResponse{NetworkSettings: &container.NetworkSettings{Networks: map[string]*network.EndpointSettings{"app_net": {}}}}},
		"c2": {Container: container.InspectResponse{
			NetworkSettings: &container.NetworkSettings{Networks: map[string]*network.EndpointSettings{"app_net": {}}},
			Mounts:          []container.MountPoint{{Name: "pgdata", Destination: "/var/lib/postgresql/data"}},
		}},
		"c3": {Container: container.InspectResponse{NetworkSettings: &container.NetworkSettings{Networks: map[string]*network.EndpointSettings{"app_net": {}}}}},
	}
	visible := map[string]bool{"c1": true, "c2": true, "c3": false}

	g := buildTopologyGraph(ctrs, inspects, visible)
	for _, n := range g.Nodes {
		if n.Label == "secret-billing" || n.ID == "ctr:c3" {
			t.Fatalf("restricted container leaked into topology graph: %+v", n)
		}
		if n.ID == "net:app_net" && n.HiddenPeers != 1 {
			t.Fatalf("expected hidden_peers=1 on app_net, got %d", n.HiddenPeers)
		}
	}

	br := computeBlastRadius(g, "c2")
	if br.HiddenPeerCount != 1 {
		t.Fatalf("expected hidden_peer_count=1, got %d", br.HiddenPeerCount)
	}
	if len(br.DependentPeers) != 1 || br.DependentPeers[0] != "web" {
		t.Fatalf("expected dependent peer web, got %v", br.DependentPeers)
	}
}

func TestTopologyDiagnostics_AdminOnlyAndInputValidation(t *testing.T) {
	setupTestDB()
	e := echo.New()
	u := db.User{Username: "topouser", Email: "topouser@example.com", IsAdmin: false, IsActive: true}
	_ = db.GormDB.Create(&u).Error
	admin := db.User{Username: "topoadmin", Email: "topoadmin@example.com", IsAdmin: true, IsActive: true}
	_ = db.GormDB.Create(&admin).Error

	probe := func(userID uint, isAdmin bool, body string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/diagnostics/network", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		mockUserContext(c, userID, isAdmin)
		if err := handlePOSTNetworkDiagnostic()(c); err != nil {
			t.Fatalf("diag err: %v", err)
		}
		return rec.Code
	}

	if code := probe(u.ID, false, `{"target_host":"127.0.0.1","mode":"tcp","port":22}`); code != http.StatusForbidden {
		t.Fatalf("a non-admin must not be able to probe from the server, got %d", code)
	}
	if code := probe(admin.ID, true, `{"target_host":"bad;rm -rf /","mode":"dns"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for shell-injected host, got %d", code)
	}

	if _, err := sanitizeVolumeSubpath("/etc/passwd"); err != nil {
		t.Fatalf("unexpected error for clean path: %v", err)
	}
	if got, _ := sanitizeVolumeSubpath("../../etc"); got != "/etc" {
		t.Fatalf("traversal must be confined to the volume root, got %q", got)
	}
}

func TestBlastRadius_IgnoresDefaultNetworksAndCountsHiddenPeers(t *testing.T) {
	ctrs := []container.Summary{
		{ID: "a", Names: []string{"/a"}},
		{ID: "b", Names: []string{"/b"}},
		{ID: "h", Names: []string{"/hidden"}},
	}
	bridge := map[string]*network.EndpointSettings{"bridge": {}}
	inspects := map[string]client.ContainerInspectResult{
		"a": {Container: container.InspectResponse{NetworkSettings: &container.NetworkSettings{Networks: bridge}, Mounts: []container.MountPoint{{Name: "data"}}}},
		"b": {Container: container.InspectResponse{NetworkSettings: &container.NetworkSettings{Networks: bridge}}},
		"h": {Container: container.InspectResponse{NetworkSettings: &container.NetworkSettings{Networks: bridge}, Mounts: []container.MountPoint{{Name: "data"}}}},
	}
	g := buildTopologyGraph(ctrs, inspects, map[string]bool{"a": true, "b": true})
	br := computeBlastRadius(g, "a")
	if len(br.SharedNetworks) != 0 || len(br.AffectedPeers) != 0 {
		t.Fatalf("the default bridge network must not count as coupling: %+v", br)
	}
	if br.HiddenPeerCount != 1 || br.Severity != "medium" {
		t.Fatalf("a hidden container sharing a volume must raise the radius, got %+v", br)
	}
}
