package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/require"
)

// postureNow is the fixed clock the posture tests use. It is in the local zone
// because the database stores times as text in the zone they carry, and the
// application only ever compares local times.
var postureNow = time.Date(2026, 6, 15, 12, 0, 0, 0, time.Local)

func fakeContainerID(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

// setPath sets a nested value in a JSON-shaped map, creating the objects on
// the way ("HostConfig.LogConfig.Type").
func setPath(m map[string]interface{}, path string, value interface{}) {
	parts := strings.Split(path, ".")
	cur := m
	for _, p := range parts[:len(parts)-1] {
		next, ok := cur[p].(map[string]interface{})
		if !ok {
			next = map[string]interface{}{}
			cur[p] = next
		}
		cur = next
	}
	cur[parts[len(parts)-1]] = value
}

// hardenedInspect is `docker inspect` output for a container that no posture
// rule objects to. Tests change one thing at a time and expect exactly the
// matching rule to fire.
func hardenedInspect(name, image string) map[string]interface{} {
	return map[string]interface{}{
		"Id":      fakeContainerID(name),
		"Name":    "/" + name,
		"Image":   "sha256:" + fakeContainerID("image:"+image),
		"Created": "2026-06-01T10:00:00Z",
		"State":   map[string]interface{}{"Status": "running", "Running": true, "StartedAt": postureNow.Add(-26 * time.Hour).Format(time.RFC3339Nano)},
		"Config": map[string]interface{}{
			"Image":       image,
			"User":        "1000:1000",
			"Env":         []string{"PATH=/usr/local/bin:/usr/bin", "LANG=C.UTF-8"},
			"Healthcheck": map[string]interface{}{"Test": []string{"CMD", "true"}},
			"Labels":      map[string]string{},
		},
		"HostConfig": map[string]interface{}{
			"Privileged":     false,
			"NetworkMode":    "bridge",
			"Memory":         536870912,
			"NanoCpus":       1000000000,
			"PidsLimit":      512,
			"ReadonlyRootfs": true,
			"RestartPolicy":  map[string]interface{}{"Name": "unless-stopped"},
			"LogConfig":      map[string]interface{}{"Type": "json-file", "Config": map[string]string{"max-size": "10m"}},
		},
		"Mounts":          []interface{}{},
		"NetworkSettings": map[string]interface{}{"Ports": map[string]interface{}{}},
	}
}

// parseInspect decodes a fixture the way the Docker client would.
func parseInspect(t *testing.T, m map[string]interface{}) container.InspectResponse {
	t.Helper()
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	var insp container.InspectResponse
	require.NoError(t, json.Unmarshal(raw, &insp))
	return insp
}

func factsOf(t *testing.T, m map[string]interface{}) ContainerFacts {
	t.Helper()
	return buildContainerFacts(parseInspect(t, m), postureNow)
}

// hardenedHostInfo is `docker info` output that no host rule objects to.
func hardenedHostInfo() map[string]interface{} {
	return map[string]interface{}{
		"Name":               "dockerhost",
		"ServerVersion":      "29.1.0",
		"LoggingDriver":      "json-file",
		"LiveRestoreEnabled": true,
		"SecurityOptions":    []string{"name=seccomp,profile=builtin", "name=rootless"},
		"Swarm":              map[string]interface{}{"LocalNodeState": "inactive"},
		"RegistryConfig": map[string]interface{}{
			"InsecureRegistryCIDRs": []string{"127.0.0.0/8"},
			"IndexConfigs":          map[string]interface{}{"docker.io": map[string]interface{}{"Name": "docker.io", "Secure": true, "Official": true}},
		},
		"Warnings": []string{},
	}
}

// postureDaemon is a mocked Docker daemon with controllable containers, images
// and failures. It records container updates.
type postureDaemon struct {
	mu           sync.Mutex
	info         map[string]interface{}
	infoFails    bool
	listFails    bool
	containers   map[string]map[string]interface{} // by name
	inspectFails map[string]bool                   // by name
	images       map[string]string                 // reference -> created timestamp
	updates      []postureUpdate
	inspects     int
}

type postureUpdate struct {
	ID   string
	Body map[string]interface{}
}

func newPostureDaemon() *postureDaemon {
	return &postureDaemon{
		info:         hardenedHostInfo(),
		containers:   map[string]map[string]interface{}{},
		inspectFails: map[string]bool{},
		images:       map[string]string{},
	}
}

// add registers a container built from hardenedInspect and returns its fixture
// so the caller can change it.
func (d *postureDaemon) add(name, image string, mutate ...func(m map[string]interface{})) map[string]interface{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	m := hardenedInspect(name, image)
	for _, f := range mutate {
		f(m)
	}
	d.containers[name] = m
	if _, ok := d.images[image]; !ok {
		d.images[image] = "2026-05-01T00:00:00Z"
	}
	return m
}

func (d *postureDaemon) remove(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.containers, name)
}

func (d *postureDaemon) names() []string {
	var out []string
	for n := range d.containers {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (d *postureDaemon) lookup(id string) (string, map[string]interface{}) {
	for _, name := range d.names() {
		m := d.containers[name]
		full, _ := m["Id"].(string)
		if full == id || name == id || (len(id) >= 8 && strings.HasPrefix(full, id)) {
			return name, m
		}
	}
	return "", nil
}

func jsonResponse(status int, v interface{}) *http.Response {
	b, _ := json.Marshal(v)
	return makeResponse(status, string(b))
}

func (d *postureDaemon) handler() func(req *http.Request) (*http.Response, error) {
	return func(req *http.Request) (*http.Response, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		p := req.URL.Path
		switch {
		case req.Method == http.MethodGet && strings.HasSuffix(p, "/info"):
			if d.infoFails {
				return makeResponse(http.StatusInternalServerError, `{"message":"daemon unavailable"}`), nil
			}
			return jsonResponse(http.StatusOK, d.info), nil
		case req.Method == http.MethodGet && strings.HasSuffix(p, "/containers/json"):
			if d.listFails {
				return makeResponse(http.StatusInternalServerError, `{"message":"cannot list"}`), nil
			}
			list := []map[string]interface{}{}
			for _, name := range d.names() {
				m := d.containers[name]
				cfg, _ := m["Config"].(map[string]interface{})
				state, _ := m["State"].(map[string]interface{})
				list = append(list, map[string]interface{}{"Id": m["Id"], "Names": []string{"/" + name}, "Image": cfg["Image"], "State": state["Status"]})
			}
			return jsonResponse(http.StatusOK, list), nil
		case req.Method == http.MethodGet && strings.Contains(p, "/containers/") && strings.HasSuffix(p, "/json"):
			id := strings.TrimSuffix(p[strings.Index(p, "/containers/")+len("/containers/"):], "/json")
			d.inspects++
			name, m := d.lookup(id)
			if m == nil {
				return makeResponse(http.StatusNotFound, `{"message":"No such container: `+id+`"}`), nil
			}
			if d.inspectFails[name] {
				return makeResponse(http.StatusInternalServerError, `{"message":"inspect failed"}`), nil
			}
			return jsonResponse(http.StatusOK, m), nil
		case req.Method == http.MethodGet && strings.Contains(p, "/images/") && strings.HasSuffix(p, "/json"):
			ref := strings.TrimSuffix(p[strings.Index(p, "/images/")+len("/images/"):], "/json")
			created, ok := d.images[ref]
			if !ok {
				return makeResponse(http.StatusNotFound, `{"message":"No such image: `+ref+`"}`), nil
			}
			return jsonResponse(http.StatusOK, map[string]interface{}{"Id": "sha256:" + fakeContainerID("image:"+ref), "Created": created}), nil
		case req.Method == http.MethodPost && strings.HasSuffix(p, "/update"):
			id := strings.TrimSuffix(p[strings.Index(p, "/containers/")+len("/containers/"):], "/update")
			var body map[string]interface{}
			_ = json.NewDecoder(req.Body).Decode(&body)
			d.updates = append(d.updates, postureUpdate{ID: id, Body: body})
			return jsonResponse(http.StatusOK, map[string]interface{}{"Warnings": []string{}}), nil
		}
		return makeResponse(http.StatusNotFound, `{"message":"not mocked: `+req.Method+" "+p+`"}`), nil
	}
}

func (d *postureDaemon) client(t *testing.T) *client.Client {
	return mockDockerClientWithRoundTripper(t, d.handler())
}

func (d *postureDaemon) updateCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.updates)
}

// setupPostureDB starts a fresh in-memory database with the MCP test accounts
// and silences the alert hooks, which tests replace when they care.
func setupPostureDB(t *testing.T) {
	t.Helper()
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	postureScanCache.Range(func(k, _ interface{}) bool { postureScanCache.Delete(k); return true })

	prevPosture, prevDetect := postureAlert, detectionAlert
	postureAlert = func(string, string, string) {}
	detectionAlert = func(string, string, string) {}
	prevMode := LighthouseMode
	LighthouseMode = "standalone"
	t.Cleanup(func() { postureAlert, detectionAlert, LighthouseMode = prevPosture, prevDetect, prevMode })
}

// testEngine builds an engine over a mocked daemon with the fixed clock.
func testEngine(t *testing.T, d *postureDaemon) *postureEngine {
	t.Helper()
	eng := newPostureEngine(d.client(t))
	eng.now = func() time.Time { return postureNow }
	return eng
}

func findingsBy(t *testing.T, where string, args ...interface{}) []PostureFinding {
	t.Helper()
	var out []PostureFinding
	require.NoError(t, db.GormDB.Where(where, args...).Order("rule_id asc").Order("subject asc").Find(&out).Error)
	return out
}

func ruleIDs(fs []PostureFinding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID)
	}
	return out
}

// hitsFor runs the container rules on a fixture and returns the IDs that fired.
func hitsFor(t *testing.T, m map[string]interface{}) []string {
	t.Helper()
	f := factsOf(t, m)
	var ids []string
	for _, h := range evaluateContainerRules(&f, postureNow) {
		ids = append(ids, h.Rule.ID)
	}
	return ids
}
