package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const covTopologyLimited = 107 // restricted to the containers named web or db

type covTopologyCtr struct {
	ID, Name, Image, State string
	Labels                 map[string]string
	Networks               []string
	Mounts                 [][2]string // volume name, destination
}

// covTopologyDocker is a fake Docker daemon speaking just enough of the API for
// the topology, volume-browse and debug-sidecar handlers.
type covTopologyDocker struct {
	mu      sync.Mutex
	ctrs    []covTopologyCtr
	volumes map[string]bool
	images  map[string]bool // images present locally

	listStatus, pullStatus, createStatus, startStatus, logsStatus int
	createID                                                      string
	logs                                                          string

	calls   []string
	creates []map[string]interface{}
}

var (
	covTopologyInspectRe = regexp.MustCompile(`^/containers/([^/]+)/json$`)
	covTopologyImageRe   = regexp.MustCompile(`^/images/(.+)/json$`)
	covTopologyActionRe  = regexp.MustCompile(`^/containers/([^/]+)/(start|stop|logs)$`)
)

func (d *covTopologyDocker) client(t *testing.T) *client.Client {
	t.Helper()
	return mockDockerClientWithRoundTripper(t, d.handle)
}

func (d *covTopologyDocker) find(ref string) *covTopologyCtr {
	for i := range d.ctrs {
		c := &d.ctrs[i]
		if c.ID == ref || c.Name == ref || (len(ref) >= 2 && strings.HasPrefix(c.ID, ref)) {
			return c
		}
	}
	return nil
}

func covTopologyReply(status int, body interface{}) (*http.Response, error) {
	if body == nil {
		return makeResponse(status, ""), nil
	}
	b, _ := json.Marshal(body)
	return makeResponse(status, string(b)), nil
}

func (d *covTopologyDocker) handle(req *http.Request) (*http.Response, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	path := strings.TrimPrefix(req.URL.Path, "/v1.41")
	d.calls = append(d.calls, req.Method+" "+path)
	fail := func(status int) (*http.Response, error) {
		return covTopologyReply(status, map[string]string{"message": "fake daemon failure"})
	}

	switch {
	case req.Method == http.MethodGet && path == "/containers/json":
		if d.listStatus != 0 {
			return fail(d.listStatus)
		}
		list := []map[string]interface{}{}
		for _, c := range d.ctrs {
			list = append(list, map[string]interface{}{"Id": c.ID, "Names": []string{"/" + c.Name}, "Image": c.Image, "State": c.State, "Labels": c.Labels})
		}
		return covTopologyReply(200, list)

	case req.Method == http.MethodGet && covTopologyInspectRe.MatchString(path):
		c := d.find(covTopologyInspectRe.FindStringSubmatch(path)[1])
		if c == nil {
			return fail(404)
		}
		nets := map[string]interface{}{}
		for _, n := range c.Networks {
			nets[n] = map[string]interface{}{}
		}
		mounts := []map[string]interface{}{}
		for _, m := range c.Mounts {
			mounts = append(mounts, map[string]interface{}{"Type": "volume", "Name": m[0], "Destination": m[1]})
		}
		return covTopologyReply(200, map[string]interface{}{
			"Id": c.ID, "Name": "/" + c.Name, "State": map[string]interface{}{"Running": c.State == "running"},
			"Config": map[string]interface{}{"Image": c.Image}, "NetworkSettings": map[string]interface{}{"Networks": nets}, "Mounts": mounts,
		})

	case req.Method == http.MethodGet && strings.HasPrefix(path, "/volumes/"):
		name := strings.TrimPrefix(path, "/volumes/")
		if !d.volumes[name] {
			return fail(404)
		}
		return covTopologyReply(200, map[string]interface{}{"Name": name, "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/" + name})

	case req.Method == http.MethodGet && covTopologyImageRe.MatchString(path):
		if !d.images[covTopologyImageRe.FindStringSubmatch(path)[1]] {
			return fail(404)
		}
		return covTopologyReply(200, map[string]interface{}{"Id": "sha256:abc"})

	case req.Method == http.MethodPost && path == "/images/create":
		if d.pullStatus != 0 {
			return fail(d.pullStatus)
		}
		return makeResponse(200, `{"status":"Pulled"}`+"\n"), nil

	case req.Method == http.MethodPost && path == "/containers/create":
		var body map[string]interface{}
		_ = json.NewDecoder(req.Body).Decode(&body)
		d.creates = append(d.creates, body)
		if d.createStatus != 0 {
			return fail(d.createStatus)
		}
		id := d.createID
		if id == "" {
			id = fmt.Sprintf("created%d", len(d.creates))
		}
		return covTopologyReply(201, map[string]interface{}{"Id": id, "Warnings": []string{}})

	case covTopologyActionRe.MatchString(path):
		action := covTopologyActionRe.FindStringSubmatch(path)[2]
		switch action {
		case "start":
			if d.startStatus != 0 {
				return fail(d.startStatus)
			}
		case "logs":
			if d.logsStatus != 0 {
				return fail(d.logsStatus)
			}
			var buf bytes.Buffer
			header := make([]byte, 8)
			header[0] = 1
			binary.BigEndian.PutUint32(header[4:], uint32(len(d.logs)))
			buf.Write(header)
			buf.WriteString(d.logs)
			return makeResponse(200, buf.String()), nil
		}
		return covTopologyReply(204, nil)

	case req.Method == http.MethodDelete && strings.HasPrefix(path, "/containers/"):
		return covTopologyReply(204, nil)
	}
	return fail(404)
}

func (d *covTopologyDocker) called(prefix string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, c := range d.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (d *covTopologyDocker) lastCreate(t *testing.T) map[string]interface{} {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	require.NotEmpty(t, d.creates, "no container was created")
	return d.creates[len(d.creates)-1]
}

func covTopologyFleet() *covTopologyDocker {
	return &covTopologyDocker{
		volumes: map[string]bool{"pgdata": true, "scratch": true},
		images:  map[string]bool{"alpine:latest": true},
		ctrs: []covTopologyCtr{
			{
				ID: "c1", Name: "web", Image: "nginx", State: "running",
				Labels: map[string]string{
					"com.docker.compose.project":        "app",
					"com.docker.compose.service":        "web",
					"com.docker.compose.depends_on":     "db:service_healthy:true",
					"traefik.http.routers.web.rule":     "Host(`web.test`)",
					"traefik.http.routers.web.entrypts": "ignored",
				},
				Networks: []string{"app_net", "bridge"},
			},
			{
				ID: "c2", Name: "db", Image: "postgres", State: "running",
				Labels:   map[string]string{"com.docker.compose.project": "app", "com.docker.compose.service": "db"},
				Networks: []string{"app_net"},
				Mounts:   [][2]string{{"pgdata", "/var/lib/postgresql/data"}, {"", "/tmp/anonymous"}},
			},
			{ID: "c3", Name: "secret-billing", Image: "billing", State: "exited", Networks: []string{"app_net"}, Mounts: [][2]string{{"pgdata", "/shared"}, {"pgdata", "/shared2"}}},
			{ID: "c4", Name: "lighthouse", Image: "ghcr.io/acme/lighthouse:1", State: "running", Networks: []string{"app_net"}},
			{ID: "c5", Name: "internal-tool", Image: "tool", State: "running", Networks: []string{"app_net"}},
			{ID: "c6", Name: "loner", Image: "busybox", State: "running", Networks: []string{"bridge"}},
		},
	}
}

func covTopologySetup(t *testing.T) {
	t.Helper()
	covReportsSetup(t)
	require.NoError(t, db.GormDB.Create(&db.User{ID: covTopologyLimited, Username: "limited", Email: "limited@t", IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^(web|db)$"}).Error)
	patternGeneration.Add(1)
	prev := excludedContainerNames
	excludedContainerNames = []string{"internal-tool"}
	t.Cleanup(func() { excludedContainerNames = prev; patternGeneration.Add(1) })
}

func covTopologyNodes(t *testing.T, rec *httptest.ResponseRecorder) map[string]map[string]interface{} {
	t.Helper()
	require.Equal(t, 200, rec.Code, rec.Body.String())
	out := map[string]map[string]interface{}{}
	for _, n := range covReportsMap(t, rec)["nodes"].([]interface{}) {
		node := n.(map[string]interface{})
		out[node["id"].(string)] = node
	}
	return out
}

func covTopologyEdges(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	var edges []string
	for _, e := range covReportsMap(t, rec)["edges"].([]interface{}) {
		edge := e.(map[string]interface{})
		edges = append(edges, fmt.Sprintf("%s>%s:%s", edge["source"], edge["target"], edge["kind"]))
	}
	return edges
}

func TestCovTopology_RoutesRequireAuthentication(t *testing.T) {
	covTopologySetup(t)
	e := covReportsApp(covTopologyFleet().client(t))

	readers := []struct{ method, path, body string }{
		{http.MethodGet, "/api/topology", ""},
		{http.MethodGet, "/api/topology/impact?id=web", ""},
	}
	admins := []struct{ method, path, body string }{
		{http.MethodPost, "/api/diagnostics/network", `{"target_host":"127.0.0.1"}`},
		{http.MethodGet, "/api/admin/volumes/browse?volume=pgdata", ""},
		{http.MethodPost, "/api/admin/containers/web/debug-sidecar", `{}`},
		{http.MethodDelete, "/api/admin/containers/web/debug-sidecar", ""},
	}
	for _, r := range append(append(readers[:0:0], readers...), admins...) {
		for name, uid := range map[string]int{"anonymous": 0, "deleted user": covReportsUnknown} {
			rec := covReportsDo(e, r.method, r.path, r.body, uid)
			assert.Equal(t, 401, rec.Code, "%s %s as %s", r.method, r.path, name)
		}
		rec := covReportsDo(e, r.method, r.path, r.body, covReportsInactive)
		assert.Equal(t, 403, rec.Code, "%s %s for a deactivated admin", r.method, r.path)
	}
	for _, r := range admins {
		for _, uid := range []int{covReportsViewer, covReportsDeployer, covReportsEditor, covReportsOperator, covTopologyLimited} {
			rec := covReportsDo(e, r.method, r.path, r.body, uid)
			assert.Equal(t, 403, rec.Code, "%s %s as user %d", r.method, r.path, uid)
			assert.Equal(t, "Admin access required", covCatalogErr(t, rec))
		}
		req := covReportsRequest(r.method, r.path, r.body, covReportsViewer)
		req.Header.Set("X-Cov-Claim-Admin", "1")
		assert.Equal(t, 403, covReportsServe(e, req).Code, "%s %s with a forged admin claim", r.method, r.path)
	}
}

func TestCovTopology_GraphIsFilteredByVisibility(t *testing.T) {
	covTopologySetup(t)
	docker := covTopologyFleet()
	e := covReportsApp(docker.client(t))

	rec := covReportsDo(e, http.MethodGet, "/api/topology", "", covReportsAdmin)
	nodes := covTopologyNodes(t, rec)
	for _, id := range []string{"ctr:c1", "ctr:c2", "ctr:c3", "ctr:c6", "net:app_net", "net:bridge", "vol:pgdata", "proxy:c1:traefik.http.routers.web.rule"} {
		assert.Contains(t, nodes, id)
	}
	assert.NotContains(t, nodes, "ctr:c4", "the platform container is never drawn")
	assert.NotContains(t, nodes, "ctr:c5", "operator-excluded containers are never drawn")
	assert.Equal(t, "exited", nodes["ctr:c3"]["status"])
	assert.Equal(t, "Host(`web.test`)", nodes["proxy:c1:traefik.http.routers.web.rule"]["label"])
	assert.Nil(t, nodes["net:app_net"]["hidden_peers"], "nothing is hidden from an administrator")
	edges := covTopologyEdges(t, rec)
	assert.Contains(t, edges, "ctr:c1>ctr:c2:depends_on")
	assert.Contains(t, edges, "ctr:c2>vol:pgdata:volume")
	assert.Contains(t, edges, "proxy:c1:traefik.http.routers.web.rule>ctr:c1:proxy")
	assert.Contains(t, edges, "ctr:c3>net:app_net:network")
	assert.NotContains(t, strings.Join(edges, ","), "c4")

	// A restricted user sees only their own containers; the rest is reduced to a count.
	rec = covReportsDo(e, http.MethodGet, "/api/topology", "", covTopologyLimited)
	nodes = covTopologyNodes(t, rec)
	assert.ElementsMatch(t, []string{"ctr:c1", "ctr:c2", "net:app_net", "net:bridge", "vol:pgdata", "proxy:c1:traefik.http.routers.web.rule"}, func() []string {
		var ids []string
		for id := range nodes {
			ids = append(ids, id)
		}
		return ids
	}())
	assert.EqualValues(t, 1, nodes["net:app_net"]["hidden_peers"], "one hidden container shares the network")
	assert.EqualValues(t, 1, nodes["vol:pgdata"]["hidden_peers"], "a container mounting a volume twice is still one peer")
	assert.NotContains(t, rec.Body.String(), "secret-billing")
	assert.NotContains(t, rec.Body.String(), "billing")
	assert.NotContains(t, strings.Join(covTopologyEdges(t, rec), ","), "c3")

	// Without any matching container the graph is empty, not an error.
	rec = covReportsDo(e, http.MethodGet, "/api/topology", "", covReportsViewer)
	assert.Empty(t, covTopologyNodes(t, rec))
	assert.JSONEq(t, `{"nodes":[],"edges":[]}`, strings.TrimSpace(rec.Body.String()), "arrays are empty, not null")
}

func TestCovTopology_GraphWithoutOrWithBrokenDocker(t *testing.T) {
	covTopologySetup(t)

	rec := covReportsDo(covReportsApp(nil), http.MethodGet, "/api/topology", "", covReportsAdmin)
	assert.Equal(t, 200, rec.Code)
	assert.JSONEq(t, `{"nodes":[],"edges":[]}`, strings.TrimSpace(rec.Body.String()), "no Docker client yields an empty graph")

	broken := covTopologyFleet()
	broken.listStatus = 500
	rec = covReportsDo(covReportsApp(broken.client(t)), http.MethodGet, "/api/topology", "", covReportsAdmin)
	assert.Equal(t, 500, rec.Code)
	assert.Equal(t, "Failed to build topology", covCatalogErr(t, rec))
	assert.NotContains(t, rec.Body.String(), "fake daemon failure", "daemon errors are not echoed")

	down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") })
	rec = covReportsDo(covReportsApp(down), http.MethodGet, "/api/topology", "", covReportsAdmin)
	assert.Equal(t, 500, rec.Code)
}

func TestCovTopology_GraphToleratesContainersThatCannotBeInspected(t *testing.T) {
	covTopologySetup(t)
	docker := covTopologyFleet()
	// c1 is listed but its inspect now fails (removed meanwhile): it is drawn without networks.
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/containers/c1/json") {
			return makeResponse(404, `{"message":"gone"}`), nil
		}
		return docker.handle(req)
	})
	rec := covReportsDo(covReportsApp(cli), http.MethodGet, "/api/topology", "", covReportsAdmin)
	nodes := covTopologyNodes(t, rec)
	assert.Contains(t, nodes, "ctr:c1")
	assert.Contains(t, nodes, "ctr:c2")
	assert.NotContains(t, covTopologyEdges(t, rec), "ctr:c1>net:app_net:network", "c1 is drawn without networks")
}

func TestCovTopology_Impact(t *testing.T) {
	covTopologySetup(t)
	docker := covTopologyFleet()
	e := covReportsApp(docker.client(t))
	impact := func(uid int, query string) *httptest.ResponseRecorder {
		return covReportsDo(e, http.MethodGet, "/api/topology/impact"+query, "", uid)
	}
	strs := func(v interface{}) []string {
		out := []string{}
		for _, s := range v.([]interface{}) {
			out = append(out, s.(string))
		}
		return out
	}

	// An administrator sees the whole picture; a short ID or the name resolves to the same container.
	for _, id := range []string{"c2", "db"} {
		rec := impact(covReportsAdmin, "?id="+id)
		require.Equal(t, 200, rec.Code, rec.Body.String())
		rep := covReportsMap(t, rec)
		assert.Equal(t, "c2", rep["target_id"], id)
		assert.Equal(t, []string{"app_net"}, strs(rep["shared_networks"]))
		assert.Equal(t, []string{"pgdata"}, strs(rep["shared_volumes"]))
		assert.Equal(t, []string{"secret-billing", "web"}, strs(rep["affected_peers"]))
		assert.Equal(t, []string{"web"}, strs(rep["dependent_peers"]))
		assert.EqualValues(t, 0, rep["hidden_peer_count"])
		assert.Equal(t, "medium", rep["severity"])
	}

	// The restricted user sees the same target but only a count of what they cannot see:
	// secret-billing is one hidden container however many things it shares.
	rep := covReportsMap(t, impact(covTopologyLimited, "?id=db"))
	assert.Equal(t, []string{"web"}, strs(rep["affected_peers"]))
	assert.EqualValues(t, 1, rep["hidden_peer_count"])
	assert.Equal(t, "medium", rep["severity"])
	assert.NotContains(t, covCatalogJSON(t, rep), "billing")

	// A container that shares nothing but the default bridge has no blast radius.
	rep = covReportsMap(t, impact(covReportsAdmin, "?id=loner"))
	assert.Equal(t, "low", rep["severity"])
	assert.Empty(t, rep["affected_peers"])
	assert.Empty(t, rep["shared_networks"])

	// The platform container is resolvable for an administrator but has no neighbours in the graph.
	rec := impact(covReportsAdmin, "?id=lighthouse")
	require.Equal(t, 200, rec.Code)
	assert.Equal(t, "low", covReportsMap(t, rec)["severity"])

	// Visibility and malformed requests.
	rec = impact(covTopologyLimited, "?id=secret-billing")
	assert.Equal(t, 403, rec.Code)
	assert.Contains(t, covCatalogErr(t, rec), "not authorized")
	assert.Equal(t, 404, impact(covTopologyLimited, "?id=lighthouse").Code, "the platform container does not exist for others")
	assert.Equal(t, 404, impact(covTopologyLimited, "?id=internal-tool").Code, "nor do excluded containers")
	assert.Equal(t, 404, impact(covReportsAdmin, "?id=ghost").Code)
	for _, q := range []string{"", "?id=", "?id=%20%20", "?id=bad%20id", "?id=a.b", "?id=x;rm", "?id=" + strings.Repeat("a", 5) + "%00"} {
		rec = impact(covReportsAdmin, q)
		assert.Equal(t, 400, rec.Code, q)
		assert.Equal(t, "Invalid container id", covCatalogErr(t, rec), q)
	}
	assert.Equal(t, 400, impact(covReportsViewer, "?id=").Code, "validation happens before visibility")
}

func TestCovTopology_ImpactWithoutOrWithBrokenDocker(t *testing.T) {
	covTopologySetup(t)

	rec := covReportsDo(covReportsApp(nil), http.MethodGet, "/api/topology/impact?id=web", "", covReportsAdmin)
	assert.Equal(t, 503, rec.Code)
	assert.Equal(t, "Docker unavailable", covCatalogErr(t, rec))

	// The container resolves but the fleet listing fails afterwards.
	broken := covTopologyFleet()
	broken.listStatus = 500
	rec = covReportsDo(covReportsApp(broken.client(t)), http.MethodGet, "/api/topology/impact?id=web", "", covReportsAdmin)
	assert.Equal(t, 500, rec.Code)
	assert.Equal(t, "Failed to compute blast radius", covCatalogErr(t, rec))

	down := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") })
	rec = covReportsDo(covReportsApp(down), http.MethodGet, "/api/topology/impact?id=web", "", covReportsAdmin)
	assert.Equal(t, 404, rec.Code, "a container that cannot be inspected is reported as missing")
}

func TestCovTopology_BlastRadiusGuard(t *testing.T) {
	covTopologySetup(t)
	docker := covTopologyFleet()
	cli := docker.client(t)

	var findings []Finding
	run := func(opID string, cli *client.Client, claims *UserClaims, params map[string]string) []Finding {
		var out []Finding
		for _, g := range currentGuards() {
			for _, f := range g(OpContext{Ctx: context.Background(), Cli: cli, Claims: claims, Params: params}, Operation{ID: opID}) {
				if f.Code == "topology.blast_radius" {
					out = append(out, f)
				}
			}
		}
		return out
	}
	admin := &UserClaims{ID: covReportsAdmin, IsAdmin: true, IsActive: true}
	limited := &UserClaims{ID: covTopologyLimited, IsRestrictedAccess: true, IsActive: true}

	findings = run("container.stop", cli, admin, map[string]string{"container_id": "db"})
	require.Len(t, findings, 1)
	assert.Equal(t, SeverityWarn, findings[0].Severity)
	assert.Equal(t, "Blast radius medium: 1 container(s) depend on this one, 2 share its networks or volumes", findings[0].Message)

	findings = run("container.restart", cli, limited, map[string]string{"id": "db"})
	require.Len(t, findings, 1)
	assert.Equal(t, "Blast radius medium: 1 container(s) depend on this one, 1 share its networks or volumes, and 1 more you cannot see", findings[0].Message)
	assert.NotContains(t, findings[0].Message, "billing")

	assert.Len(t, run("container.remove", cli, admin, map[string]string{"container_id": "c2"}), 1)
	assert.Empty(t, run("container.start", cli, admin, map[string]string{"container_id": "db"}), "only operations that take a container down are guarded")
	assert.Empty(t, run("container.stop", cli, admin, map[string]string{"container_id": "loner"}), "no coupling, no finding")
	assert.Empty(t, run("container.stop", cli, admin, map[string]string{}), "no container, no finding")
	assert.Empty(t, run("container.stop", cli, admin, map[string]string{"container_id": "ghost"}), "an unknown container is left to the operation itself")
	assert.Empty(t, run("container.stop", nil, admin, map[string]string{"container_id": "db"}), "no Docker client")
	assert.Empty(t, run("container.stop", cli, nil, map[string]string{"container_id": "db"}), "no caller")

	docker.mu.Lock()
	docker.listStatus = 500
	docker.mu.Unlock()
	assert.Empty(t, run("container.stop", cli, admin, map[string]string{"container_id": "db"}), "a failing daemon never blocks the operation")
}

func TestCovTopology_NetworkDiagnostic(t *testing.T) {
	covTopologySetup(t)
	e := covReportsApp(nil)
	post := func(body string) *httptest.ResponseRecorder {
		return covReportsDo(e, http.MethodPost, "/api/diagnostics/network", body, covReportsAdmin)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	rec := post(`{"target_host":"127.0.0.1"}`)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	out := covReportsMap(t, rec)
	assert.Equal(t, "dns", out["mode"], "dns is the default mode")
	assert.Equal(t, "127.0.0.1", out["target_host"])
	assert.Equal(t, true, out["ok"])
	assert.Equal(t, []interface{}{"127.0.0.1"}, out["addresses"])
	assert.NotNil(t, out["latency_ms"])

	rec = post(fmt.Sprintf(`{"target_host":" 127.0.0.1 ","mode":" TCP ","port":%d}`, port))
	require.Equal(t, 200, rec.Code, rec.Body.String())
	out = covReportsMap(t, rec)
	assert.Equal(t, "tcp", out["mode"])
	assert.Equal(t, true, out["ok"])
	assert.EqualValues(t, port, out["port"])

	// An unreachable target is a result, not a request failure.
	free, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closedPort := free.Addr().(*net.TCPAddr).Port
	_ = free.Close()
	rec = post(fmt.Sprintf(`{"target_host":"127.0.0.1","mode":"tcp","port":%d}`, closedPort))
	require.Equal(t, 200, rec.Code)
	out = covReportsMap(t, rec)
	assert.Equal(t, false, out["ok"])
	assert.NotEmpty(t, out["error"])

	rec = post(`{"target_host":"name.invalid"}`)
	require.Equal(t, 200, rec.Code)
	assert.Equal(t, false, covReportsMap(t, rec)["ok"], "a name that does not resolve is reported, not an error")

	audits := covReportsAudits(t, "DIAGNOSTICS_NETWORK")
	require.Len(t, audits, 4)
	assert.Equal(t, "127.0.0.1", audits[0].Resource)
	assert.Equal(t, "root", audits[0].Username)

	bad := []struct{ name, body, msg string }{
		{"malformed JSON", `{"target_host":`, "Invalid request"},
		{"empty body", ``, "Invalid target_host"},
		{"blank host", `{"target_host":"   "}`, "Invalid target_host"},
		{"shell metacharacters", `{"target_host":"bad;rm -rf /"}`, "Invalid target_host"},
		{"command substitution", `{"target_host":"a$(id)"}`, "Invalid target_host"},
		{"host with a space", `{"target_host":"a b"}`, "Invalid target_host"},
		{"host with a path", `{"target_host":"a/b"}`, "Invalid target_host"},
		{"host with credentials", `{"target_host":"user@host"}`, "Invalid target_host"},
		{"host with an embedded port", `{"target_host":"127.0.0.1:22"}`, "Invalid target_host"},
		{"host starting with a dash", `{"target_host":"-oProxyCommand"}`, "Invalid target_host"},
		{"bracketed IPv6", `{"target_host":"[::1]"}`, "Invalid target_host"},
		{"host of 254 characters", `{"target_host":"` + strings.Repeat("a", 254) + `"}`, "Invalid target_host"},
		{"unsupported mode", `{"target_host":"127.0.0.1","mode":"udp"}`, "mode must be"},
		{"tcp without a port", `{"target_host":"127.0.0.1","mode":"tcp"}`, "port must be"},
		{"tcp with port 0", `{"target_host":"127.0.0.1","mode":"tcp","port":0}`, "port must be"},
		{"tcp with a negative port", `{"target_host":"127.0.0.1","mode":"tcp","port":-1}`, "port must be"},
		{"tcp with port 65536", `{"target_host":"127.0.0.1","mode":"tcp","port":65536}`, "port must be"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			rec := post(tc.body)
			assert.Equal(t, 400, rec.Code, rec.Body.String())
			assert.Contains(t, covCatalogErr(t, rec), tc.msg)
		})
	}
	assert.Len(t, covReportsAudits(t, "DIAGNOSTICS_NETWORK"), 4, "rejected probes are not run")

	// A host of 253 characters and the extreme ports pass validation.
	assert.Equal(t, 200, post(`{"target_host":"`+strings.Repeat("a", 253)+`"}`).Code)
	assert.Equal(t, 200, post(`{"target_host":"127.0.0.1","mode":"tcp","port":65535}`).Code)
}

func TestCovTopology_VolumeBrowse(t *testing.T) {
	covTopologySetup(t)
	docker := covTopologyFleet()
	docker.logs = "total 8\ndrwxr-xr-x 2 root root 4096 Jan  1 00:00 data\n"
	e := covReportsApp(docker.client(t))
	browse := func(query string) *httptest.ResponseRecorder {
		return covReportsDo(e, http.MethodGet, "/api/admin/volumes/browse"+query, "", covReportsAdmin)
	}

	rec := browse("?volume=pgdata&path=/data/../backups//")
	require.Equal(t, 200, rec.Code, rec.Body.String())
	out := covReportsMap(t, rec)
	assert.Equal(t, "pgdata", out["volume"])
	assert.Equal(t, "/backups", out["path"], "the path is cleaned")
	assert.Equal(t, docker.logs, out["output"])

	// The helper container is locked down and read-only, and removed afterwards.
	create := docker.lastCreate(t)
	cfg := create["HostConfig"].(map[string]interface{})
	assert.Equal(t, []interface{}{"ls", "-la", "/vol/backups"}, create["Cmd"])
	assert.Equal(t, "alpine:latest", create["Image"])
	assert.Equal(t, "none", cfg["NetworkMode"])
	assert.Equal(t, true, cfg["ReadonlyRootfs"])
	assert.Equal(t, []interface{}{"ALL"}, cfg["CapDrop"])
	assert.Equal(t, []interface{}{"no-new-privileges"}, cfg["SecurityOpt"])
	assert.EqualValues(t, 64<<20, cfg["Memory"])
	assert.EqualValues(t, 32, cfg["PidsLimit"])
	mount := cfg["Mounts"].([]interface{})[0].(map[string]interface{})
	assert.Equal(t, "pgdata", mount["Source"])
	assert.Equal(t, "/vol", mount["Target"])
	assert.Equal(t, true, mount["ReadOnly"])
	assert.Equal(t, 1, docker.called("DELETE /containers/created1"))
	assert.Equal(t, 0, docker.called("POST /images/create"), "the helper image was already present")
	audits := covReportsAudits(t, "VOLUME_BROWSE")
	require.Len(t, audits, 1)
	assert.Equal(t, "pgdata", audits[0].Resource)
	assert.Contains(t, audits[0].Message, "pgdata:/backups")

	// Traversal cannot leave the volume root; the default path is the root.
	assert.Equal(t, "/etc", covReportsMap(t, browse("?volume=scratch&path=../../etc"))["path"])
	rec = browse("?volume=scratch")
	assert.Equal(t, "/", covReportsMap(t, rec)["path"])
	assert.Equal(t, []interface{}{"ls", "-la", "/vol"}, docker.lastCreate(t)["Cmd"])

	// Output is capped.
	docker.mu.Lock()
	docker.logs = strings.Repeat("a", 100_000)
	docker.mu.Unlock()
	assert.Len(t, covReportsMap(t, browse("?volume=scratch"))["output"], 64*1024)

	// A missing helper image is pulled first.
	docker.mu.Lock()
	docker.images = map[string]bool{}
	docker.mu.Unlock()
	require.Equal(t, 200, browse("?volume=scratch").Code)
	assert.Equal(t, 1, docker.called("POST /images/create"))
}

func TestCovTopology_VolumeBrowseRejections(t *testing.T) {
	covTopologySetup(t)
	docker := covTopologyFleet()
	browse := func(cli *client.Client, query string) *httptest.ResponseRecorder {
		return covReportsDo(covReportsApp(cli), http.MethodGet, "/api/admin/volumes/browse"+query, "", covReportsAdmin)
	}

	bad := []struct{ name, query, msg string }{
		{"missing volume", "", "Invalid volume name"},
		{"blank volume", "?volume=%20", "Invalid volume name"},
		{"volume with a space", "?volume=a%20b", "Invalid volume name"},
		{"volume with traversal", "?volume=..%2Fetc", "Invalid volume name"},
		{"volume starting with a dash", "?volume=-v", "Invalid volume name"},
		{"volume with a bind path", "?volume=%2Fvar%2Frun%2Fdocker.sock", "Invalid volume name"},
		{"volume with a colon (mount option injection)", "?volume=pgdata:rw", "Invalid volume name"},
		{"volume of 129 characters", "?volume=" + strings.Repeat("a", 129), "Invalid volume name"},
		{"path with a NUL byte", "?volume=pgdata&path=a%00b", "Invalid path"},
		{"path of 300 characters", "?volume=pgdata&path=" + strings.Repeat("a", 300), "Invalid path"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			rec := browse(docker.client(t), tc.query)
			assert.Equal(t, 400, rec.Code, rec.Body.String())
			assert.Equal(t, tc.msg, covCatalogErr(t, rec))
		})
	}
	assert.Zero(t, docker.called("POST /containers/create"), "nothing was started for a rejected request")
	assert.Equal(t, 404, browse(docker.client(t), "?volume="+strings.Repeat("a", 128)).Code, "128 characters passes validation and reaches the daemon")

	rec := browse(nil, "?volume=pgdata")
	assert.Equal(t, 503, rec.Code)
	assert.Equal(t, "Docker unavailable", covCatalogErr(t, rec))

	rec = browse(docker.client(t), "?volume=missing")
	assert.Equal(t, 404, rec.Code)
	assert.Equal(t, "Volume not found", covCatalogErr(t, rec))
	assert.Zero(t, docker.called("POST /containers/create"), "browsing never creates a volume")

	type tweak func(d *covTopologyDocker)
	failures := []struct {
		name string
		tw   tweak
		want int
		msg  string
	}{
		{"helper image cannot be pulled", func(d *covTopologyDocker) { d.images = map[string]bool{}; d.pullStatus = 500 }, 502, "Helper image unavailable"},
		{"helper container cannot be created", func(d *covTopologyDocker) { d.createStatus = 500 }, 500, "Failed to browse volume"},
		{"helper container cannot be started", func(d *covTopologyDocker) { d.startStatus = 500 }, 500, "Failed to browse volume"},
		{"listing cannot be read", func(d *covTopologyDocker) { d.logsStatus = 500 }, 500, "Failed to read directory listing"},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			d := covTopologyFleet()
			tc.tw(d)
			rec := browse(d.client(t), "?volume=pgdata")
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Equal(t, tc.msg, covCatalogErr(t, rec))
			assert.NotContains(t, rec.Body.String(), "fake daemon failure")
			if d.createStatus == 0 && d.pullStatus == 0 {
				assert.Equal(t, 1, d.called("DELETE /containers/created1"), "the helper container is removed even on failure")
			}
		})
	}
	assert.Empty(t, covReportsAudits(t, "VOLUME_BROWSE"))
}

func covTopologyCreateSidecar(e *echo.Echo, target, body string) *httptest.ResponseRecorder {
	return covReportsDo(e, http.MethodPost, "/api/admin/containers/"+target+"/debug-sidecar", body, covReportsAdmin)
}

func TestCovTopology_DebugSidecarLifecycle(t *testing.T) {
	covTopologySetup(t)
	docker := covTopologyFleet()
	e := covReportsApp(docker.client(t))
	docker.createID = "sidecar-one"

	rec := covTopologyCreateSidecar(e, "db", `{"net_admin":true,"sys_ptrace":true,"ttl_minutes":30,"image":" nicolaka/netshoot:latest "}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	sess := covReportsMap(t, rec)
	assert.Equal(t, "sidecar-one", sess["sidecar_id"])
	assert.Equal(t, "c2", sess["target_container"], "the session is keyed by the full container id, not the name used")
	assert.Equal(t, "root", sess["created_by"])
	exp, err := time.Parse(time.RFC3339Nano, sess["expires_at"].(string))
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now().Add(30*time.Minute), exp, time.Minute)

	create := docker.lastCreate(t)
	cfg := create["HostConfig"].(map[string]interface{})
	assert.Equal(t, "nicolaka/netshoot:latest", create["Image"])
	assert.Equal(t, []interface{}{"sleep", "1800"}, create["Cmd"])
	assert.Equal(t, map[string]interface{}{"lighthouse.debug-sidecar": "c2"}, create["Labels"])
	assert.Equal(t, "container:c2", cfg["NetworkMode"], "the sidecar joins the target's network namespace")
	assert.Equal(t, []interface{}{"ALL"}, cfg["CapDrop"])
	var caps []string
	for _, c := range cfg["CapAdd"].([]interface{}) {
		caps = append(caps, strings.TrimPrefix(c.(string), "CAP_"))
	}
	assert.Equal(t, []string{"NET_ADMIN", "SYS_PTRACE"}, caps)
	assert.Equal(t, true, cfg["ReadonlyRootfs"])
	assert.Equal(t, true, cfg["AutoRemove"])
	assert.EqualValues(t, 256<<20, cfg["Memory"])
	assert.EqualValues(t, 128, cfg["PidsLimit"])
	assert.Equal(t, 1, docker.called("POST /images/create"), "an image that is not local is pulled")

	var row DebugSidecarSession
	require.NoError(t, db.GormDB.Where("sidecar_id = ?", "sidecar-one").First(&row).Error)
	assert.Equal(t, "c2", row.TargetContainer)
	audits := covReportsAudits(t, "DEBUG_SIDECAR_START")
	require.Len(t, audits, 1)
	assert.Equal(t, "db", audits[0].Resource)
	assert.Contains(t, audits[0].Message, "sidecar-one")
	assert.Contains(t, audits[0].Message, "30m")

	// Only one sidecar per target while the first is alive, whichever way the target is named.
	for _, ref := range []string{"db", "c2"} {
		rec = covTopologyCreateSidecar(e, ref, `{}`)
		assert.Equal(t, http.StatusConflict, rec.Code, ref)
		assert.Contains(t, covCatalogErr(t, rec), "already running")
	}
	assert.EqualValues(t, 1, covReportsCount(t, &DebugSidecarSession{}))

	// Once the session has expired a new sidecar can be started, with the defaults.
	require.NoError(t, db.GormDB.Model(&DebugSidecarSession{}).Where("sidecar_id = ?", "sidecar-one").Update("expires_at", time.Now().UTC().Add(-time.Minute)).Error)
	docker.mu.Lock()
	docker.createID = "sidecar-two"
	docker.mu.Unlock()
	rec = covTopologyCreateSidecar(e, "db", ``)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	create = docker.lastCreate(t)
	assert.Equal(t, "alpine:latest", create["Image"])
	assert.Equal(t, []interface{}{"sleep", "900"}, create["Cmd"], "15 minutes by default")
	assert.Nil(t, create["HostConfig"].(map[string]interface{})["CapAdd"], "no extra capabilities unless asked for")

	// Delete stops every sidecar of that target (by name) and nothing else.
	require.NoError(t, db.GormDB.Create(&DebugSidecarSession{SidecarID: "sidecar-other", TargetContainer: "c1", CreatedBy: "root", ExpiresAt: time.Now().UTC().Add(time.Hour)}).Error)
	rec = covReportsDo(e, http.MethodDelete, "/api/admin/containers/db/debug-sidecar", "", covReportsAdmin)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"stopped":2}`, rec.Body.String())
	assert.Equal(t, 1, docker.called("POST /containers/sidecar-one/stop"))
	assert.Equal(t, 1, docker.called("POST /containers/sidecar-two/stop"))
	assert.Zero(t, docker.called("POST /containers/sidecar-other/stop"))
	assert.EqualValues(t, 1, covReportsCount(t, &DebugSidecarSession{}))
	stops := covReportsAudits(t, "DEBUG_SIDECAR_STOP")
	require.Len(t, stops, 1)
	assert.Equal(t, "db", stops[0].Resource)

	// Stopping again, or for a target without sidecars, is a harmless no-op.
	rec = covReportsDo(e, http.MethodDelete, "/api/admin/containers/db/debug-sidecar", "", covReportsAdmin)
	assert.JSONEq(t, `{"stopped":0}`, rec.Body.String())

	// A container that no longer exists can still be cleaned up by its full id.
	rec = covReportsDo(e, http.MethodDelete, "/api/admin/containers/c1/debug-sidecar", "", covReportsAdmin)
	assert.JSONEq(t, `{"stopped":1}`, rec.Body.String())
	assert.Zero(t, covReportsCount(t, &DebugSidecarSession{}))
}

func TestCovTopology_DebugSidecarWithoutDockerClient(t *testing.T) {
	covTopologySetup(t)
	e := covReportsApp(nil)

	rec := covTopologyCreateSidecar(e, "db", `{}`)
	assert.Equal(t, 503, rec.Code)
	assert.Equal(t, "Docker unavailable", covCatalogErr(t, rec))

	// Sessions can still be removed from the database when only their id is known.
	require.NoError(t, db.GormDB.Create(&DebugSidecarSession{SidecarID: "s1", TargetContainer: "c9", CreatedBy: "root", ExpiresAt: time.Now().UTC().Add(time.Hour)}).Error)
	rec = covReportsDo(e, http.MethodDelete, "/api/admin/containers/c9/debug-sidecar", "", covReportsAdmin)
	assert.JSONEq(t, `{"stopped":1}`, rec.Body.String())
}

func TestCovTopology_DebugSidecarRejections(t *testing.T) {
	covTopologySetup(t)
	docker := covTopologyFleet()
	e := covReportsApp(docker.client(t))

	for _, id := range []string{"bad%20id", "a.b", "x;rm", "a%2Fb"} {
		assert.Equal(t, 400, covTopologyCreateSidecar(e, id, `{}`).Code, "create "+id)
		assert.Equal(t, 400, covReportsDo(e, http.MethodDelete, "/api/admin/containers/"+id+"/debug-sidecar", "", covReportsAdmin).Code, "delete "+id)
	}
	for name, image := range map[string]string{
		"space":             "alpine latest",
		"flag":              "-v",
		"shell":             "alpine;id",
		"newline":           "alpine\\nid",
		"quote":             "al'pine",
		"too long":          strings.Repeat("a", 257),
		"starts with a dot": ".alpine",
	} {
		rec := covTopologyCreateSidecar(e, "db", `{"image":"`+image+`"}`)
		assert.Equal(t, 400, rec.Code, name)
		assert.Equal(t, "Invalid image reference", covCatalogErr(t, rec), name)
	}
	assert.Equal(t, 0, docker.called("POST /containers/create"))

	rec := covTopologyCreateSidecar(e, "ghost", `{}`)
	assert.Equal(t, 404, rec.Code)
	assert.Equal(t, "Container not found", covCatalogErr(t, rec))

	// ttl outside 1..60 minutes falls back to 15; the limits themselves are honoured.
	resetSessions := func() { require.NoError(t, db.GormDB.Where("1 = 1").Delete(&DebugSidecarSession{}).Error) }
	for body, secs := range map[string]string{`{"ttl_minutes":-5}`: "900", `{"ttl_minutes":61}`: "900", `{"ttl_minutes":1}`: "60", `{"ttl_minutes":60}`: "3600"} {
		resetSessions()
		d := covTopologyFleet()
		ee := covReportsApp(d.client(t))
		require.Equal(t, 201, covTopologyCreateSidecar(ee, "db", body).Code, body)
		assert.Equal(t, []interface{}{"sleep", secs}, d.lastCreate(t)["Cmd"], body)
	}
	// An unparsable body is ignored: defaults apply.
	resetSessions()
	d := covTopologyFleet()
	require.Equal(t, 201, covTopologyCreateSidecar(covReportsApp(d.client(t)), "db", `not json`).Code)
	assert.Equal(t, []interface{}{"sleep", "900"}, d.lastCreate(t)["Cmd"])

	// Platform containers can be debugged by an administrator, but only that.
	resetSessions()
	assert.Equal(t, 201, covTopologyCreateSidecar(covReportsApp(covTopologyFleet().client(t)), "lighthouse", `{}`).Code)
}

func TestCovTopology_DebugSidecarUpstreamFailures(t *testing.T) {
	covTopologySetup(t)
	cases := []struct {
		name string
		tw   func(d *covTopologyDocker)
		want int
		msg  string
	}{
		{"image cannot be pulled", func(d *covTopologyDocker) { d.pullStatus = 500 }, 502, "Sidecar image unavailable"},
		{"container cannot be created", func(d *covTopologyDocker) { d.images["alpine:latest"] = true; d.createStatus = 500 }, 500, "Failed to launch debug sidecar"},
		{"container cannot be started", func(d *covTopologyDocker) { d.images["alpine:latest"] = true; d.startStatus = 500 }, 500, "Failed to start debug sidecar"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := covTopologyFleet()
			d.images = map[string]bool{}
			tc.tw(d)
			rec := covTopologyCreateSidecar(covReportsApp(d.client(t)), "db", `{}`)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Equal(t, tc.msg, covCatalogErr(t, rec))
			assert.NotContains(t, rec.Body.String(), "fake daemon failure")
			assert.Zero(t, covReportsCount(t, &DebugSidecarSession{}), "a failed launch leaves no session behind")
			if tc.name == "container cannot be started" {
				assert.Equal(t, 1, d.called("DELETE /containers/created1"), "the half-created sidecar is removed")
			}
		})
	}
	assert.Empty(t, covReportsAudits(t, "DEBUG_SIDECAR_START"))

	// If the session cannot be recorded the sidecar is stopped, since nothing would ever reap it.
	d := covTopologyFleet()
	d.createID = "dup-sidecar"
	require.NoError(t, db.GormDB.Create(&DebugSidecarSession{SidecarID: "dup-sidecar", TargetContainer: "c9", CreatedBy: "root", ExpiresAt: time.Now().UTC().Add(time.Hour)}).Error)
	rec := covTopologyCreateSidecar(covReportsApp(d.client(t)), "db", `{}`)
	assert.Equal(t, 500, rec.Code)
	assert.Equal(t, "Failed to record debug sidecar", covCatalogErr(t, rec))
	assert.Equal(t, 1, d.called("POST /containers/dup-sidecar/stop"))
	assert.Empty(t, covReportsAudits(t, "DEBUG_SIDECAR_START"))
}

func TestCovTopology_ReapExpiredSidecars(t *testing.T) {
	covTopologySetup(t)
	docker := covTopologyFleet()
	cli := docker.client(t)
	now := time.Now().UTC()
	for id, exp := range map[string]time.Time{"old-1": now.Add(-time.Hour), "old-2": now.Add(-time.Second), "live": now.Add(time.Hour)} {
		require.NoError(t, db.GormDB.Create(&DebugSidecarSession{SidecarID: id, TargetContainer: "t-" + id, CreatedBy: "root", ExpiresAt: exp}).Error)
	}

	reapExpiredDebugSidecars(context.Background(), cli)
	var left []DebugSidecarSession
	require.NoError(t, db.GormDB.Find(&left).Error)
	require.Len(t, left, 1)
	assert.Equal(t, "live", left[0].SidecarID)
	assert.Equal(t, 1, docker.called("POST /containers/old-1/stop"))
	assert.Equal(t, 1, docker.called("POST /containers/old-2/stop"))
	assert.Zero(t, docker.called("POST /containers/live/stop"))

	// Without a Docker client the stale rows are still dropped.
	require.NoError(t, db.GormDB.Model(&DebugSidecarSession{}).Where("1 = 1").Update("expires_at", now.Add(-time.Minute)).Error)
	reapExpiredDebugSidecars(context.Background(), nil)
	assert.Zero(t, covReportsCount(t, &DebugSidecarSession{}))

	saved := db.GormDB
	db.GormDB = nil
	defer func() { db.GormDB = saved }()
	reapExpiredDebugSidecars(context.Background(), cli) // must not panic
}

func TestCovTopology_ReaperWorkerStopsWithItsContext(t *testing.T) {
	covTopologySetup(t)
	var run FeatureWorkerFunc
	featureMu.Lock()
	for _, w := range featureWorkers {
		if w.name == "topology-sidecar-reaper" {
			run = w.run
		}
	}
	featureMu.Unlock()
	require.NotNil(t, run, "the reaper is registered as a feature worker")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { run(ctx, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("reaper did not stop when its context was cancelled")
	}
}

func TestCovTopology_BlastRadiusCountsEachHiddenContainerOnce(t *testing.T) {
	covTopologySetup(t)
	docker := covTopologyFleet()
	cli := docker.client(t)
	list, err := cli.ContainerList(context.Background(), client.ContainerListOptions{All: true})
	require.NoError(t, err)
	inspects := map[string]client.ContainerInspectResult{}
	items := list.Items[:0:0]
	for _, c := range list.Items {
		if c.ID == "c4" || c.ID == "c5" { // excluded containers are never part of the graph
			continue
		}
		items = append(items, c)
		insp, err := cli.ContainerInspect(context.Background(), c.ID, client.ContainerInspectOptions{})
		require.NoError(t, err)
		inspects[c.ID] = insp
	}
	// secret-billing (c3) is on app_net and mounts pgdata twice, yet is one hidden container.
	g := buildTopologyGraph(items, inspects, map[string]bool{"c1": true, "c2": true, "c6": true})
	br := computeBlastRadius(g, "c2")
	assert.Equal(t, 1, br.HiddenPeerCount)
	assert.Equal(t, "medium", br.Severity)
}
