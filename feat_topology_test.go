package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"lighthouse/db"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
	"github.com/labstack/echo/v4"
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

func TestTopologyDiagnostics_InputValidation(t *testing.T) {
	setupTestDB()
	e := echo.New()
	u := db.User{Username: "topouser", IsAdmin: false, IsActive: true}
	_ = db.GormDB.Create(&u).Error

	req := httptest.NewRequest(http.MethodPost, "/api/diagnostics/network", bytes.NewBufferString(`{"target_host":"bad;rm -rf /","mode":"dns"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	mockUserContext(c, u.ID, false)
	if err := handlePOSTNetworkDiagnostic(nil)(c); err != nil {
		t.Fatalf("diag err: %v", err)
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for shell-injected host, got %d", rec.Code)
	}

	if _, err := sanitizeVolumeSubpath("/etc/passwd"); err != nil {
		t.Fatalf("unexpected error for clean path: %v", err)
	}
}
