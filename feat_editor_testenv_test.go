package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

// fakeDocker is a small stateful Docker daemon behind a mocked HTTP transport.
// It implements just the calls the editor makes and records every change in
// the order it happened, so tests can assert on the sequence and on the
// configuration each container was created with.
type fakeDocker struct {
	mu         sync.Mutex
	containers map[string]*container.InspectResponse
	order      []string
	networks   map[string]bool
	images     map[string]bool
	nextID     int

	log      []string
	creates  []fakeCreate
	connects []fakeConnect
	updates  []fakeUpdate

	// failOn makes a call fail: the key is the log line the call would produce
	// (with timestamps replaced by <ts>), the value an HTTP status.
	failOn map[string]int
	// failTimes makes a call fail only the first n times it is made.
	failTimes map[string]int
	// afterStart lets a test change a container the moment it starts.
	afterStart func(c *container.InspectResponse)
	// listFails makes the container list unavailable.
	listFails bool
}

type fakeCreate struct {
	Name string
	Req  container.CreateRequest
}

type fakeConnect struct {
	Network   string
	Container string
	Settings  *network.EndpointSettings
}

type fakeUpdate struct {
	ID  string
	Req container.UpdateConfig
}

var (
	versionPrefixRE = regexp.MustCompile(`^/v[0-9.]+`)
	timestampRE     = regexp.MustCompile(`-lh-(new|old)-[0-9]{9,}`)
)

func fakeID(n int) string { return fmt.Sprintf("%064x", n) }

func newFakeDocker() *fakeDocker {
	return &fakeDocker{
		containers: map[string]*container.InspectResponse{},
		networks:   map[string]bool{"bridge": true, "host": true, "none": true},
		images:     map[string]bool{},
		failOn:     map[string]int{},
		failTimes:  map[string]int{},
		nextID:     1000,
	}
}

func (f *fakeDocker) add(insp container.InspectResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := insp
	f.containers[c.ID] = &c
	f.order = append(f.order, c.ID)
}

// byName returns the container with the given name, or nil.
func (f *fakeDocker) byName(name string) *container.InspectResponse {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.findLocked(name)
}

func (f *fakeDocker) findLocked(ref string) *container.InspectResponse {
	ref = strings.TrimPrefix(ref, "/")
	if c, ok := f.containers[ref]; ok {
		return c
	}
	for _, id := range f.order {
		c := f.containers[id]
		if c == nil {
			continue
		}
		if strings.TrimPrefix(c.Name, "/") == ref || (len(ref) >= 4 && strings.HasPrefix(c.ID, ref)) {
			return c
		}
	}
	return nil
}

func (f *fakeDocker) names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, id := range f.order {
		if c := f.containers[id]; c != nil {
			out = append(out, strings.TrimPrefix(c.Name, "/"))
		}
	}
	return out
}

func (f *fakeDocker) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.log...)
}

func (f *fakeDocker) record(line string) string {
	line = timestampRE.ReplaceAllString(line, "-lh-$1-<ts>")
	f.log = append(f.log, line)
	return line
}

func editorJSONResponse(status int, v interface{}) *http.Response {
	b, _ := json.Marshal(v)
	resp := makeResponse(status, string(b))
	resp.Header.Set("Content-Type", "application/json")
	return resp
}

func errResponse(status int, msg string) *http.Response {
	return editorJSONResponse(status, map[string]string{"message": msg})
}

func (f *fakeDocker) roundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := versionPrefixRE.ReplaceAllString(req.URL.Path, "")
	q := req.URL.Query()

	failure := func(line string) *http.Response {
		if n := f.failTimes[line]; n > 0 {
			f.failTimes[line] = n - 1
			return errResponse(500, "injected failure: "+line)
		}
		if status, ok := f.failOn[line]; ok {
			return errResponse(status, "injected failure: "+line)
		}
		return nil
	}

	switch {
	case req.Method == http.MethodGet && p == "/containers/json":
		if f.listFails {
			return errResponse(500, "list unavailable"), nil
		}
		items := []container.Summary{}
		for _, id := range f.order {
			c := f.containers[id]
			if c == nil || (!c.State.Running && q.Get("all") != "1") {
				continue
			}
			s := container.Summary{ID: c.ID, Names: []string{c.Name}, State: c.State.Status}
			if c.Config != nil {
				s.Image = c.Config.Image
			}
			if c.State.Running && c.HostConfig != nil {
				for port, bindings := range c.HostConfig.PortBindings {
					for _, b := range bindings {
						var public uint16
						fmt.Sscanf(b.HostPort, "%d", &public)
						if public > 0 {
							s.Ports = append(s.Ports, container.PortSummary{IP: b.HostIP, PrivatePort: port.Num(), PublicPort: public, Type: string(port.Proto())})
						}
					}
				}
			}
			items = append(items, s)
		}
		return editorJSONResponse(200, items), nil

	case req.Method == http.MethodGet && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/json"):
		ref := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/json")
		c := f.findLocked(ref)
		if c == nil {
			return errResponse(404, "No such container: "+ref), nil
		}
		return editorJSONResponse(200, c), nil

	case req.Method == http.MethodPost && p == "/containers/create":
		name := q.Get("name")
		var body container.CreateRequest
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			return errResponse(400, "bad request: "+err.Error()), nil
		}
		line := f.record("create " + name)
		f.creates = append(f.creates, fakeCreate{Name: name, Req: body})
		if resp := failure(timestampRE.ReplaceAllString(line, "-lh-$1-<ts>")); resp != nil {
			return resp, nil
		}
		if body.Config == nil || !f.images[body.Config.Image] {
			image := ""
			if body.Config != nil {
				image = body.Config.Image
			}
			return errResponse(404, "No such image: "+image), nil
		}
		for _, id := range f.order {
			if c := f.containers[id]; c != nil && strings.TrimPrefix(c.Name, "/") == name {
				return errResponse(409, "Conflict. The container name \"/"+name+"\" is already in use"), nil
			}
		}
		f.nextID++
		id := fakeID(f.nextID)
		cfg := *body.Config
		if cfg.Hostname == "" {
			cfg.Hostname = id[:12]
		}
		created := container.InspectResponse{
			ID: id, Name: "/" + name, Image: "sha256:" + id,
			State:           &container.State{Status: container.StateCreated},
			Config:          &cfg,
			HostConfig:      body.HostConfig,
			NetworkSettings: &container.NetworkSettings{Networks: map[string]*network.EndpointSettings{}},
		}
		if body.NetworkingConfig != nil {
			for n, ep := range body.NetworkingConfig.EndpointsConfig {
				created.NetworkSettings.Networks[n] = ep
			}
		}
		f.containers[id] = &created
		f.order = append(f.order, id)
		return editorJSONResponse(201, container.CreateResponse{ID: id}), nil

	case req.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
		c := f.findLocked(strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/start"))
		if c == nil {
			return errResponse(404, "No such container"), nil
		}
		line := f.record("start " + strings.TrimPrefix(c.Name, "/"))
		if resp := failure(line); resp != nil {
			return resp, nil
		}
		if c.State.Running {
			return makeResponse(304, ``), nil
		}
		c.State = &container.State{Status: container.StateRunning, Running: true, StartedAt: time.Now().Format(time.RFC3339Nano)}
		if hasHealthcheck(c.Config) {
			c.State.Health = &container.Health{Status: container.Healthy}
		}
		if f.afterStart != nil {
			f.afterStart(c)
		}
		return makeResponse(204, ``), nil

	case req.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/stop"):
		c := f.findLocked(strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/stop"))
		if c == nil {
			return errResponse(404, "No such container"), nil
		}
		line := f.record("stop " + strings.TrimPrefix(c.Name, "/") + " t=" + q.Get("t"))
		if resp := failure(line); resp != nil {
			return resp, nil
		}
		c.State = &container.State{Status: container.StateExited}
		return makeResponse(204, ``), nil

	case req.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/rename"):
		c := f.findLocked(strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/rename"))
		if c == nil {
			return errResponse(404, "No such container"), nil
		}
		newName := q.Get("name")
		line := f.record("rename " + strings.TrimPrefix(c.Name, "/") + " -> " + newName)
		if resp := failure(line); resp != nil {
			return resp, nil
		}
		for _, id := range f.order {
			if o := f.containers[id]; o != nil && o != c && strings.TrimPrefix(o.Name, "/") == newName {
				return errResponse(409, "Conflict. The container name \"/"+newName+"\" is already in use"), nil
			}
		}
		c.Name = "/" + newName
		return makeResponse(204, ``), nil

	case req.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		c := f.findLocked(strings.TrimPrefix(p, "/containers/"))
		if c == nil {
			return errResponse(404, "No such container"), nil
		}
		line := f.record("remove " + strings.TrimPrefix(c.Name, "/"))
		if q.Get("v") == "1" {
			line += " +volumes"
		}
		if resp := failure(line); resp != nil {
			return resp, nil
		}
		delete(f.containers, c.ID)
		return makeResponse(204, ``), nil

	case req.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/update"):
		c := f.findLocked(strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/update"))
		if c == nil {
			return errResponse(404, "No such container"), nil
		}
		var body container.UpdateConfig
		_ = json.NewDecoder(req.Body).Decode(&body)
		line := f.record("update " + strings.TrimPrefix(c.Name, "/"))
		if resp := failure(line); resp != nil {
			return resp, nil
		}
		f.updates = append(f.updates, fakeUpdate{ID: c.ID, Req: body})
		return editorJSONResponse(200, container.UpdateResponse{}), nil

	case req.Method == http.MethodGet && p == "/networks":
		items := []network.Summary{}
		for name := range f.networks {
			items = append(items, network.Summary{Network: network.Network{Name: name, ID: "net-" + name}})
		}
		return editorJSONResponse(200, items), nil

	case req.Method == http.MethodPost && strings.HasPrefix(p, "/networks/") && strings.HasSuffix(p, "/connect"):
		netName := strings.TrimSuffix(strings.TrimPrefix(p, "/networks/"), "/connect")
		var body network.ConnectRequest
		_ = json.NewDecoder(req.Body).Decode(&body)
		c := f.findLocked(body.Container)
		if c == nil {
			return errResponse(404, "No such container"), nil
		}
		line := f.record("connect " + netName + " " + strings.TrimPrefix(c.Name, "/"))
		if resp := failure(line); resp != nil {
			return resp, nil
		}
		if !f.networks[netName] {
			return errResponse(404, "network "+netName+" not found"), nil
		}
		f.connects = append(f.connects, fakeConnect{Network: netName, Container: c.ID, Settings: body.EndpointConfig})
		c.NetworkSettings.Networks[netName] = body.EndpointConfig
		return makeResponse(200, ``), nil

	case req.Method == http.MethodGet && strings.HasPrefix(p, "/images/") && strings.HasSuffix(p, "/json"):
		ref := strings.TrimSuffix(strings.TrimPrefix(p, "/images/"), "/json")
		if !f.images[ref] {
			return errResponse(404, "No such image: "+ref), nil
		}
		return editorJSONResponse(200, map[string]interface{}{"Id": "sha256:" + fakeID(7), "RepoTags": []string{ref}}), nil
	}
	return errResponse(404, "not mocked: "+req.Method+" "+p), nil
}

// ─── fixtures ────────────────────────────────────────────────────────────────

func boolPtr(b bool) *bool { return &b }

func i64Ptr(n int64) *int64 { return &n }

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// richInspect is a container that uses most of what the editor can express.
func richInspect() container.InspectResponse {
	id := fakeID(1)
	webPort := network.MustParsePort("80/tcp")
	dnsPort := network.MustParsePort("53/udp")
	metricsPort := network.MustParsePort("9100/tcp")
	hc := &container.HostConfig{
		Binds:          []string{"web-data:/var/www:ro", "/srv/config:/etc/web:ro,rslave", "cache:/cache:nocopy"},
		Tmpfs:          map[string]string{"/run": "rw,noexec,nosuid,size=65536k"},
		LogConfig:      container.LogConfig{Type: "json-file", Config: map[string]string{"max-size": "10m", "max-file": "3"}},
		NetworkMode:    "frontend",
		PortBindings:   network.PortMap{webPort: {{HostPort: "8443"}, {HostIP: mustAddr("127.0.0.1"), HostPort: "8080"}}, dnsPort: {{HostPort: "5353"}}},
		RestartPolicy:  container.RestartPolicy{Name: "on-failure", MaximumRetryCount: 3},
		CapAdd:         []string{"CAP_NET_BIND_SERVICE"},
		CapDrop:        []string{"ALL"},
		DNS:            []netip.Addr{mustAddr("1.1.1.1"), mustAddr("8.8.8.8")},
		ExtraHosts:     []string{"registry.local:10.0.0.5"},
		IpcMode:        "private",
		ReadonlyRootfs: true,
		SecurityOpt:    []string{"no-new-privileges"},
		Sysctls:        map[string]string{"net.core.somaxconn": "1024"},
		Init:           boolPtr(true),
		ShmSize:        128 << 20,
	}
	hc.CgroupParent = "lighthouse.slice"
	hc.Memory = 512 << 20
	hc.MemorySwap = 1 << 30
	hc.CPUShares = 512
	hc.NanoCPUs = 1_500_000_000
	hc.PidsLimit = i64Ptr(200)
	hc.CpusetCpus = "0-1"
	hc.Devices = []container.DeviceMapping{{PathOnHost: "/dev/fuse", PathInContainer: "/dev/fuse", CgroupPermissions: "rwm"}}
	hc.Ulimits = []*container.Ulimit{{Name: "nofile", Soft: 1024, Hard: 4096}}

	return container.InspectResponse{
		ID:         id,
		Name:       "/web",
		Created:    "2026-01-01T00:00:00Z",
		State:      &container.State{Status: container.StateRunning, Running: true},
		HostConfig: hc,
		Config: &container.Config{
			Hostname: id[:12], Image: "nginx:1.25", User: "1000:1000", WorkingDir: "/app",
			Env:          []string{"LOG_LEVEL=info", "DB_PASSWORD=hunter2", "PATH=/usr/local/bin:/usr/bin", "API_TOKEN=tok-123"},
			Cmd:          []string{"nginx", "-g", "daemon off;"},
			Entrypoint:   []string{"/docker-entrypoint.sh"},
			Labels:       map[string]string{"team": "platform", "traefik.enable": "true"},
			ExposedPorts: network.PortSet{webPort: {}, dnsPort: {}, metricsPort: {}},
			Healthcheck: &container.HealthConfig{
				Test: []string{"CMD-SHELL", "curl -f http://localhost/ || exit 1"}, Interval: 30 * time.Second,
				Timeout: 5 * time.Second, StartPeriod: 10 * time.Second, Retries: 3,
			},
			StopSignal: "SIGQUIT", StopTimeout: intPtr(20), Tty: false, OpenStdin: true,
		},
		NetworkSettings: &container.NetworkSettings{Networks: map[string]*network.EndpointSettings{
			"frontend": {Aliases: []string{"web", id[:12], "www"}},
			"backend":  {Aliases: []string{id[:12]}, IPAMConfig: &network.EndpointIPAMConfig{IPv4Address: mustAddr("172.20.0.10")}},
		}},
		Mounts: []container.MountPoint{
			{Type: mount.TypeVolume, Name: "web-data", Destination: "/var/www", RW: false},
			{Type: mount.TypeBind, Source: "/srv/config", Destination: "/etc/web"},
		},
	}
}

func intPtr(n int) *int { return &n }

func editorActor(id int) Actor { return Actor{Kind: ActorUser, UserID: id} }
func mountImage(source, target string) mount.Mount {
	return mount.Mount{Type: mount.TypeImage, Source: source, Target: target}
}

func portMap(port, hostIP, hostPort string) network.PortMap {
	b := network.PortBinding{HostPort: hostPort}
	if hostIP != "" {
		b.HostIP = mustAddr(hostIP)
	}
	return network.PortMap{network.MustParsePort(port): {b}}
}

// simpleInspect is a plain running container with the given name and image.
func simpleInspect(n int, name, image string) container.InspectResponse {
	id := fakeID(n)
	return container.InspectResponse{
		ID: id, Name: "/" + name,
		State:      &container.State{Status: container.StateRunning, Running: true},
		HostConfig: &container.HostConfig{NetworkMode: "default", RestartPolicy: container.RestartPolicy{Name: "no"}},
		Config:     &container.Config{Hostname: id[:12], Image: image, Env: []string{"MODE=prod"}, Cmd: []string{"serve"}},
		NetworkSettings: &container.NetworkSettings{Networks: map[string]*network.EndpointSettings{
			"bridge": {},
		}},
	}
}

// editorEnv is a mocked daemon with the containers web (rich), db and the
// platform container, on top of the standard test users.
type editorEnv struct {
	fd  *fakeDocker
	cli *client.Client
}

func newEditorEnv(t *testing.T) *editorEnv {
	t.Helper()
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	prevMode := LighthouseMode
	LighthouseMode = "standalone"
	prevPoll, prevStable := healthPollInterval, healthStableWindow
	healthPollInterval, healthStableWindow = 2*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() {
		LighthouseMode = prevMode
		healthPollInterval, healthStableWindow = prevPoll, prevStable
	})

	fd := newFakeDocker()
	fd.networks["frontend"], fd.networks["backend"] = true, true
	for _, img := range []string{"nginx:1.25", "nginx:1.26", "postgres:16", "lighthouse:latest", "alpine:3.20"} {
		fd.images[img] = true
	}
	web := richInspect()
	fd.add(web)
	fd.add(simpleInspect(2, "db", "postgres:16"))
	fd.add(simpleInspect(3, "lighthouse", "lighthouse:latest"))
	return &editorEnv{fd: fd, cli: mockDockerClientWithRoundTripper(t, fd.roundTrip)}
}
