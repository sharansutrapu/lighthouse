package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/moby/moby/client"
)

// safetyDocker is a small stateful Docker daemon behind a mocked HTTP
// transport. Tests fill the exported slices with the JSON shapes the daemon
// returns, run the code under test against Client, and then look at Calls and
// the state it left behind. Anything it does not know answers 404.
type safetyDocker struct {
	mu sync.Mutex

	Containers []map[string]interface{} // GET /containers/json
	Inspects   map[string]map[string]interface{}
	Images     []map[string]interface{}
	ImageInfo  map[string]map[string]interface{}
	Networks   []map[string]interface{}
	NetInfo    map[string]map[string]interface{}
	Volumes    []map[string]interface{}
	BuildCache []map[string]interface{}
	VolumeBusy map[string]bool // volumes that cannot be removed
	Info       map[string]interface{}

	// Failing makes every request whose "METHOD /path" contains the key answer
	// with the given status (and the message in FailMsg, if any).
	Failing map[string]int
	FailMsg map[string]string

	Calls  []string
	Bodies map[string][]byte
	seq    int

	Client *client.Client
}

var dockerVersionPrefix = regexp.MustCompile(`^/v[0-9.]+`)

func newSafetyDocker(t *testing.T) *safetyDocker {
	t.Helper()
	d := &safetyDocker{
		Inspects:   map[string]map[string]interface{}{},
		ImageInfo:  map[string]map[string]interface{}{},
		NetInfo:    map[string]map[string]interface{}{},
		VolumeBusy: map[string]bool{},
		Failing:    map[string]int{},
		FailMsg:    map[string]string{},
		Bodies:     map[string][]byte{},
		Info:       map[string]interface{}{"Architecture": "x86_64", "MemTotal": 8 << 30, "NCPU": 4},
	}
	d.Client = mockDockerClientWithRoundTripper(t, d.handle)
	return d
}

// fakeContainer builds one entry of the container list.
func fakeContainer(id, name, image, state string, extra map[string]interface{}) map[string]interface{} {
	c := map[string]interface{}{
		"Id": id, "Names": []string{"/" + name}, "Image": image, "ImageID": "sha256:" + image, "State": state,
		"Status": state, "Created": 1700000000, "Labels": map[string]string{}, "Ports": []interface{}{},
	}
	for k, v := range extra {
		c[k] = v
	}
	return c
}

// fakePublished is a published port of a listed container.
func fakePublished(ip string, public, private int, proto string) map[string]interface{} {
	return map[string]interface{}{"IP": ip, "PublicPort": public, "PrivatePort": private, "Type": proto}
}

func safetyJSONResponse(status int, v interface{}) *http.Response {
	b, _ := json.Marshal(v)
	resp := makeResponse(status, string(b))
	resp.Header.Set("Content-Type", "application/json")
	return resp
}

// Reset forgets everything the daemon holds, has been asked and has been told
// to fail at, so one test can run several scenarios against the same database.
func (d *safetyDocker) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Containers, d.Images, d.Networks, d.Volumes, d.BuildCache = nil, nil, nil, nil, nil
	d.Inspects = map[string]map[string]interface{}{}
	d.ImageInfo = map[string]map[string]interface{}{}
	d.NetInfo = map[string]map[string]interface{}{}
	d.VolumeBusy = map[string]bool{}
	d.Failing = map[string]int{}
	d.FailMsg = map[string]string{}
	d.Bodies = map[string][]byte{}
	d.Calls = nil
}

func (d *safetyDocker) Called(prefix string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for _, c := range d.Calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

func (d *safetyDocker) Body(methodAndPath string) []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.Bodies[methodAndPath]
}

func (d *safetyDocker) ContainerNames() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for _, c := range d.Containers {
		out = append(out, strings.TrimPrefix(c["Names"].([]string)[0], "/"))
	}
	sort.Strings(out)
	return out
}

func (d *safetyDocker) VolumeNames() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for _, v := range d.Volumes {
		out = append(out, v["Name"].(string))
	}
	sort.Strings(out)
	return out
}

func (d *safetyDocker) nextID(prefix string) string {
	d.seq++
	return fmt.Sprintf("%s-%d", prefix, d.seq)
}

func (d *safetyDocker) findContainer(key string) (int, map[string]interface{}) {
	for i, c := range d.Containers {
		if c["Id"] == key || strings.HasPrefix(fmt.Sprint(c["Id"]), key) && len(key) >= 4 {
			return i, c
		}
		for _, n := range c["Names"].([]string) {
			if strings.TrimPrefix(n, "/") == key {
				return i, c
			}
		}
	}
	return -1, nil
}

func fieldString(m map[string]interface{}, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func (d *safetyDocker) handle(req *http.Request) (*http.Response, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	path := dockerVersionPrefix.ReplaceAllString(req.URL.Path, "")
	call := req.Method + " " + path
	record := call
	if req.URL.RawQuery != "" {
		record += "?" + req.URL.RawQuery
	}
	d.Calls = append(d.Calls, record)
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		d.Bodies[call] = body
	}
	for sub, status := range d.Failing {
		if strings.Contains(call, sub) {
			message := "mock failure for " + sub
			if custom := d.FailMsg[sub]; custom != "" {
				message = custom
			}
			return safetyJSONResponse(status, map[string]string{"message": message}), nil
		}
	}
	notFound := func(what string) (*http.Response, error) {
		return safetyJSONResponse(http.StatusNotFound, map[string]string{"message": "No such " + what}), nil
	}

	switch {
	case req.Method == http.MethodGet && path == "/info":
		return safetyJSONResponse(http.StatusOK, d.Info), nil

	case req.Method == http.MethodGet && path == "/system/df":
		return safetyJSONResponse(http.StatusOK, map[string]interface{}{
			"LayersSize": 0, "Images": d.Images, "Containers": d.Containers, "Volumes": d.Volumes, "BuildCache": d.BuildCache,
		}), nil

	// ── containers ──
	case req.Method == http.MethodGet && path == "/containers/json":
		return safetyJSONResponse(http.StatusOK, d.Containers), nil
	case req.Method == http.MethodPost && path == "/containers/create":
		var spec struct {
			Image string
		}
		_ = json.Unmarshal(body, &spec)
		name := req.URL.Query().Get("name")
		if name != "" {
			if i, _ := d.findContainer(name); i >= 0 {
				return safetyJSONResponse(http.StatusConflict, map[string]string{"message": fmt.Sprintf("Conflict. The container name \"/%s\" is already in use by container \"abc\". You have to remove (or rename) that container to be able to reuse that name.", name)}), nil
			}
		}
		id := d.nextID("created")
		if name == "" {
			name = "auto-" + id
		}
		d.Containers = append(d.Containers, fakeContainer(id, name, spec.Image, "created", nil))
		return safetyJSONResponse(http.StatusCreated, map[string]interface{}{"Id": id, "Warnings": []string{}}), nil
	case req.Method == http.MethodPost && path == "/containers/prune":
		var deleted []string
		kept := d.Containers[:0:0]
		for _, c := range d.Containers {
			if c["State"] == "running" {
				kept = append(kept, c)
			} else {
				deleted = append(deleted, fmt.Sprint(c["Id"]))
			}
		}
		d.Containers = kept
		return safetyJSONResponse(http.StatusOK, map[string]interface{}{"ContainersDeleted": deleted, "SpaceReclaimed": 1000}), nil
	case req.Method == http.MethodGet && strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/json"):
		key := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/json")
		if in, ok := d.Inspects[key]; ok {
			return safetyJSONResponse(http.StatusOK, in), nil
		}
		if _, c := d.findContainer(key); c != nil {
			name := c["Names"].([]string)[0]
			state := fmt.Sprint(c["State"])
			return safetyJSONResponse(http.StatusOK, map[string]interface{}{
				"Id": c["Id"], "Name": name, "Image": c["ImageID"],
				"State":      map[string]interface{}{"Running": state == "running", "Status": state},
				"Config":     map[string]interface{}{"Image": c["Image"], "Labels": c["Labels"]},
				"HostConfig": map[string]interface{}{},
			}), nil
		}
		return notFound("container: " + key)
	case req.Method == http.MethodDelete && strings.HasPrefix(path, "/containers/"):
		key := strings.TrimPrefix(path, "/containers/")
		i, _ := d.findContainer(key)
		if i < 0 {
			return notFound("container: " + key)
		}
		d.Containers = append(d.Containers[:i:i], d.Containers[i+1:]...)
		return makeResponse(http.StatusNoContent, ``), nil
	case req.Method == http.MethodPost && strings.HasPrefix(path, "/containers/") && (strings.HasSuffix(path, "/start") || strings.HasSuffix(path, "/stop")):
		return makeResponse(http.StatusNoContent, ``), nil

	// ── images ──
	case req.Method == http.MethodGet && path == "/images/json":
		return safetyJSONResponse(http.StatusOK, d.Images), nil
	case req.Method == http.MethodGet && strings.HasPrefix(path, "/images/") && strings.HasSuffix(path, "/json"):
		ref := strings.TrimSuffix(strings.TrimPrefix(path, "/images/"), "/json")
		if in, ok := d.ImageInfo[ref]; ok {
			return safetyJSONResponse(http.StatusOK, in), nil
		}
		return notFound("image: " + ref)
	case req.Method == http.MethodPost && path == "/images/prune":
		return safetyJSONResponse(http.StatusOK, map[string]interface{}{"ImagesDeleted": []map[string]string{{"Deleted": "sha256:pruned"}}, "SpaceReclaimed": 2000}), nil
	case req.Method == http.MethodPost && path == "/build/prune":
		return safetyJSONResponse(http.StatusOK, map[string]interface{}{"CachesDeleted": []string{"cache1"}, "SpaceReclaimed": 3000}), nil

	// ── networks ──
	case req.Method == http.MethodGet && path == "/networks":
		return safetyJSONResponse(http.StatusOK, d.Networks), nil
	case req.Method == http.MethodPost && path == "/networks/create":
		var spec struct{ Name string }
		_ = json.Unmarshal(body, &spec)
		for _, n := range d.Networks {
			if n["Name"] == spec.Name {
				return safetyJSONResponse(http.StatusConflict, map[string]string{"message": "network with name " + spec.Name + " already exists"}), nil
			}
		}
		id := d.nextID("net")
		d.Networks = append(d.Networks, map[string]interface{}{"Name": spec.Name, "Id": id, "Driver": "bridge", "Scope": "local"})
		return safetyJSONResponse(http.StatusCreated, map[string]string{"Id": id, "Warning": ""}), nil
	case req.Method == http.MethodPost && strings.HasPrefix(path, "/networks/") && strings.HasSuffix(path, "/connect"):
		key := strings.TrimSuffix(strings.TrimPrefix(path, "/networks/"), "/connect")
		for _, n := range d.Networks {
			if n["Id"] == key || n["Name"] == key {
				return makeResponse(http.StatusOK, `{}`), nil
			}
		}
		return notFound("network: " + key)
	case req.Method == http.MethodGet && strings.HasPrefix(path, "/networks/"):
		key := strings.TrimPrefix(path, "/networks/")
		if in, ok := d.NetInfo[key]; ok {
			return safetyJSONResponse(http.StatusOK, in), nil
		}
		for _, n := range d.Networks {
			if n["Id"] == key || n["Name"] == key {
				return safetyJSONResponse(http.StatusOK, n), nil
			}
		}
		return notFound("network: " + key)
	case req.Method == http.MethodDelete && strings.HasPrefix(path, "/networks/"):
		key := strings.TrimPrefix(path, "/networks/")
		for i, n := range d.Networks {
			if n["Id"] == key || n["Name"] == key {
				d.Networks = append(d.Networks[:i:i], d.Networks[i+1:]...)
				return makeResponse(http.StatusNoContent, ``), nil
			}
		}
		return notFound("network: " + key)

	// ── volumes ──
	case req.Method == http.MethodGet && path == "/volumes":
		return safetyJSONResponse(http.StatusOK, map[string]interface{}{"Volumes": d.Volumes, "Warnings": nil}), nil
	case req.Method == http.MethodPost && path == "/volumes/create":
		var spec struct{ Name string }
		_ = json.Unmarshal(body, &spec)
		for _, v := range d.Volumes {
			if v["Name"] == spec.Name {
				return safetyJSONResponse(http.StatusOK, v), nil
			}
		}
		v := map[string]interface{}{"Name": spec.Name, "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/" + spec.Name + "/_data", "Labels": map[string]string{}, "Scope": "local", "CreatedAt": "2026-01-01T00:00:00Z"}
		d.Volumes = append(d.Volumes, v)
		return safetyJSONResponse(http.StatusCreated, v), nil
	case req.Method == http.MethodPost && path == "/volumes/prune":
		return safetyJSONResponse(http.StatusOK, map[string]interface{}{"VolumesDeleted": []string{}, "SpaceReclaimed": 0}), nil
	case req.Method == http.MethodGet && strings.HasPrefix(path, "/volumes/"):
		key := strings.TrimPrefix(path, "/volumes/")
		for _, v := range d.Volumes {
			if v["Name"] == key {
				return safetyJSONResponse(http.StatusOK, v), nil
			}
		}
		return notFound("volume: " + key)
	case req.Method == http.MethodDelete && strings.HasPrefix(path, "/volumes/"):
		key := strings.TrimPrefix(path, "/volumes/")
		if d.VolumeBusy[key] {
			return safetyJSONResponse(http.StatusConflict, map[string]string{"message": "remove " + key + ": volume is in use - [abc]"}), nil
		}
		for i, v := range d.Volumes {
			if v["Name"] == key {
				d.Volumes = append(d.Volumes[:i:i], d.Volumes[i+1:]...)
				return makeResponse(http.StatusNoContent, ``), nil
			}
		}
		return notFound("volume: " + key)
	}
	return safetyJSONResponse(http.StatusNotFound, map[string]string{"message": "not mocked: " + call}), nil
}
