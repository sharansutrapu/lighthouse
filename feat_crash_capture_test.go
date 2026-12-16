package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

// crashDocker is a minimal Docker daemon for capture tests: it serves container
// inspect and logs and records what it was asked.
type crashDocker struct {
	t            *testing.T
	mu           sync.Mutex
	inspect      map[string]string
	logs         map[string][]byte
	streams      map[string]io.ReadCloser // served to follow=1 log requests instead of logs
	failInspect  int
	failLogs     int
	delay        time.Duration
	gate         chan struct{} // when set, every request waits until it is closed
	inspectCalls []string
	logQueries   []url.Values
}

func newCrashDocker(t *testing.T) *crashDocker {
	return &crashDocker{t: t, inspect: map[string]string{}, logs: map[string][]byte{}, streams: map[string]io.ReadCloser{}}
}

// setInspect changes what the daemon answers for a container while a worker
// may be talking to it; an empty body removes the container.
func (d *crashDocker) setInspect(id, body string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if body == "" {
		delete(d.inspect, id)
		return
	}
	d.inspect[id] = body
}

func (d *crashDocker) followCalls() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, q := range d.logQueries {
		if q.Get("follow") == "1" {
			n++
		}
	}
	return n
}

func (d *crashDocker) inspected() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.inspectCalls...)
}

func (d *crashDocker) client() *client.Client {
	return mockDockerClientWithRoundTripper(d.t, d.handle)
}

func crashJSONResponse(status int, body string) *http.Response {
	resp := makeResponse(status, body)
	resp.Header.Set("Content-Type", "application/json")
	return resp
}

func (d *crashDocker) handle(req *http.Request) (*http.Response, error) {
	p := req.URL.Path
	i := strings.Index(p, "/containers/")
	if i < 0 {
		return crashJSONResponse(http.StatusNotFound, `{"message":"not mocked"}`), nil
	}
	parts := strings.SplitN(p[i+len("/containers/"):], "/", 2)
	id, op := parts[0], ""
	if len(parts) == 2 {
		op = parts[1]
	}
	if d.gate != nil {
		select {
		case <-d.gate:
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}
	if d.delay > 0 {
		select {
		case <-time.After(d.delay):
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	switch op {
	case "json":
		d.inspectCalls = append(d.inspectCalls, id)
		if d.failInspect != 0 {
			return crashJSONResponse(d.failInspect, `{"message":"daemon exploded"}`), nil
		}
		body, ok := d.inspect[id]
		if !ok {
			return crashJSONResponse(http.StatusNotFound, `{"message":"No such container: `+id+`"}`), nil
		}
		return crashJSONResponse(http.StatusOK, body), nil
	case "logs":
		d.logQueries = append(d.logQueries, req.URL.Query())
		if d.failLogs != 0 {
			return crashJSONResponse(d.failLogs, `{"message":"logging driver does not support reading"}`), nil
		}
		if s, ok := d.streams[id]; ok && req.URL.Query().Get("follow") == "1" {
			return &http.Response{StatusCode: http.StatusOK, Body: s, Header: http.Header{}}, nil
		}
		body, ok := d.logs[id]
		if !ok {
			return crashJSONResponse(http.StatusNotFound, `{"message":"No such container: `+id+`"}`), nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}}, nil
	}
	return crashJSONResponse(http.StatusNotFound, `{"message":"not mocked"}`), nil
}

func (d *crashDocker) logCalls() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.logQueries)
}

// crashInspectBody builds an inspect response for a stopped container; mod can
// adjust the state, config and host config before it is encoded.
func crashInspectBody(id, name string, mod func(state, cfg, host map[string]interface{})) string {
	state := map[string]interface{}{
		"Status": "exited", "Running": false, "OOMKilled": false, "ExitCode": 1, "Error": "",
		"StartedAt": "2026-06-10T11:47:57Z", "FinishedAt": "2026-06-10T12:00:00Z",
	}
	cfg := map[string]interface{}{"Image": "shop/web:1.2", "Tty": false, "Env": []string{"PATH=/usr/bin"}, "Labels": map[string]string{}}
	host := map[string]interface{}{"Memory": 0}
	if mod != nil {
		mod(state, cfg, host)
	}
	b, _ := json.Marshal(map[string]interface{}{
		"Id": id, "Name": "/" + name, "Image": "sha256:imageid1", "RestartCount": 0,
		"State": state, "Config": cfg, "HostConfig": host,
	})
	return string(b)
}

// crashAlertSink records the alerts a worker raises.
type crashAlertSink struct {
	mu     sync.Mutex
	events [][3]string
}

func (s *crashAlertSink) record(eventType, container, details string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, [3]string{eventType, container, details})
}

func (s *crashAlertSink) all() [][3]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][3]string(nil), s.events...)
}

func newTestCrashWorker(cli *client.Client) (*crashWorker, *crashAlertSink) {
	w := newCrashWorker(cli)
	w.nodeID = func() string { return "node-a" }
	sink := &crashAlertSink{}
	w.alert = sink.record
	return w, sink
}

func crashTestDB(t *testing.T) {
	t.Helper()
	require.NoError(t, db.InitDB(":memory:"))
}

func exitDeath(id, name string, at time.Time, exit int) *crashDeath {
	return &crashDeath{
		ID: id, Name: name, Image: "shop/web:1.2", FirstAt: at, HasDie: true, DieAt: at, HasExit: true, ExitCode: exit,
		Attrs: map[string]string{"com.docker.compose.project": "shop", "com.docker.compose.service": "web"},
	}
}

var exitVerdict = crashVerdict{Report: true, Reason: crashReasonExit}

func decodeChanges(t *testing.T, r *CrashReport) []crashChange {
	t.Helper()
	var changes []crashChange
	require.NoError(t, json.Unmarshal([]byte(r.RecentChangesJSON), &changes))
	return changes
}

func TestCapture_MultiplexedLogsEnvKeysHealthAndRedaction(t *testing.T) {
	crashTestDB(t)
	const id = "c-web-1"
	docker := newCrashDocker(t)
	docker.inspect[id] = crashInspectBody(id, "web", func(state, cfg, host map[string]interface{}) {
		state["ExitCode"] = 137
		state["Error"] = ""
		var healthLog []map[string]interface{}
		for i := 1; i <= 7; i++ {
			healthLog = append(healthLog, map[string]interface{}{
				"Start": "2026-06-10T11:59:0" + string(rune('0'+i)) + "Z", "End": "2026-06-10T11:59:0" + string(rune('0'+i)) + "Z",
				"ExitCode": 1, "Output": "probe " + string(rune('0'+i)) + " failed: password=probe-secret-" + string(rune('0'+i)),
			})
		}
		state["Health"] = map[string]interface{}{"Status": "unhealthy", "FailingStreak": 7, "Log": healthLog}
		cfg["Env"] = []string{"PATH=/usr/bin", "DB_PASSWORD=hunter2hunter2", "API_KEY=abcdef123456"}
		cfg["Labels"] = map[string]string{"com.docker.compose.project": "shop", "com.docker.compose.service": "web", "com.docker.compose.config-hash": "hash-1", "traefik.basicauth.users": "admin:$apr1$secrethash"}
		host["Memory"] = 256 << 20
	})
	var logs []byte
	logs = append(logs, dockerLogFrame(1, "2026-06-10T11:59:58Z booting\n")...)
	logs = append(logs, dockerLogFrame(2, "2026-06-10T11:59:59Z connect failed password=hunter2hunter2 for app\n")...)
	logs = append(logs, dockerLogFrame(1, "2026-06-10T11:59:59Z using key abcdef123456 now\n")...)
	logs = append(logs, dockerLogFrame(2, "2026-06-10T12:00:00Z Authorization: Bearer abcdef0123456789tokenvalue\n")...)
	logs = append(logs, dockerLogFrame(2, "2026-06-10T12:00:00Z fatal: out of ideas\n")...)
	docker.logs[id] = logs

	w, _ := newTestCrashWorker(docker.client())
	death := exitDeath(id, "web", crashT0, 137)
	death.StartedAt = crashT0.Add(-723 * time.Second)
	death.Live = &crashLive{At: crashT0, CPU: 91.5, Memory: 250 << 20}

	got, err := w.capture(context.Background(), death, exitVerdict)
	require.NoError(t, err)
	r := got.Report
	assert.False(t, got.Gone)
	require.NotZero(t, r.ID)

	// identity and state
	assert.Equal(t, "node-a", r.NodeID)
	assert.Equal(t, "web", r.ContainerName)
	assert.Equal(t, id, r.ContainerID)
	assert.Equal(t, "shop/web:1.2", r.Image)
	assert.Equal(t, "sha256:imageid1", r.ImageID)
	assert.Equal(t, "shop", r.Project)
	assert.Equal(t, "web", r.Service)
	assert.Equal(t, 137, r.ExitCode)
	assert.Equal(t, "SIGKILL", r.Signal)
	assert.Equal(t, crashReasonExit, r.Reason)
	assert.EqualValues(t, 256<<20, r.MemoryLimit)
	assert.EqualValues(t, 250<<20, r.LastMemory)
	assert.InDelta(t, 91.5, r.LastCPU, 0.001)
	assert.Equal(t, "hash-1", r.ConfigHash)
	require.NotNil(t, r.UptimeSeconds)
	assert.EqualValues(t, 723, *r.UptimeSeconds)
	assert.Equal(t, 1, r.LoopCount)

	// logs: demultiplexed, redacted, bounded
	assert.False(t, r.LogsUnavailable)
	assert.False(t, r.LogsOmitted)
	assert.False(t, r.LogsTruncated)
	assert.Contains(t, r.Logs, "booting")
	assert.Contains(t, r.Logs, "fatal: out of ideas")
	assert.Contains(t, r.Logs, "password=[REDACTED]")
	for _, secret := range []string{"hunter2hunter2", "abcdef123456", "abcdef0123456789tokenvalue"} {
		assert.NotContains(t, r.Logs, secret)
	}
	assert.NotContains(t, r.Logs, "\x01", "stdcopy framing must not leak into the text")

	// environment: keys only, labels with credentials masked
	var envKeys []string
	require.NoError(t, json.Unmarshal([]byte(r.EnvKeysJSON), &envKeys))
	assert.Equal(t, []string{"API_KEY", "DB_PASSWORD", "PATH"}, envKeys)
	var labels map[string]string
	require.NoError(t, json.Unmarshal([]byte(r.LabelsJSON), &labels))
	assert.Equal(t, "shop", labels["com.docker.compose.project"])
	assert.Equal(t, crashRedacted, labels["traefik.basicauth.users"])

	// health: the last five runs, redacted
	var health crashHealth
	require.NoError(t, json.Unmarshal([]byte(r.HealthJSON), &health))
	assert.Equal(t, "unhealthy", health.Status)
	assert.Equal(t, 7, health.FailingStreak)
	require.Len(t, health.Log, 5)
	assert.Contains(t, health.Log[0].Output, "probe 3 failed")
	assert.Contains(t, health.Log[4].Output, "probe 7 failed")
	for _, e := range health.Log {
		assert.NotContains(t, e.Output, "probe-secret")
	}

	// explanation
	assert.NotEmpty(t, r.Title)
	var expl Explanation
	require.NoError(t, json.Unmarshal([]byte(r.ExplanationJSON), &expl))
	assert.Equal(t, r.Title, expl.Title)
	assert.GreaterOrEqual(t, len(expl.Steps), 2)
	assert.Contains(t, expl.Summary, "had been running for 12m 3s")

	// nothing secret anywhere in what is stored
	var stored CrashReport
	require.NoError(t, db.GormDB.First(&stored, r.ID).Error)
	all, _ := json.Marshal(stored)
	row := string(all) + stored.Logs + stored.SamplesJSON + stored.HealthJSON + stored.EnvKeysJSON + stored.LabelsJSON + stored.RecentChangesJSON + stored.ExplanationJSON + stored.DockerError
	for _, secret := range []string{"hunter2hunter2", "abcdef123456", "probe-secret", "secrethash", "abcdef0123456789tokenvalue"} {
		assert.NotContains(t, row, secret)
	}

	// the daemon was asked exactly once for each thing, with the documented options
	assert.Equal(t, []string{id}, docker.inspectCalls)
	require.Len(t, docker.logQueries, 1)
	q := docker.logQueries[0]
	assert.Equal(t, "200", q.Get("tail"))
	assert.Equal(t, "1", q.Get("stdout"))
	assert.Equal(t, "1", q.Get("stderr"))
	assert.Equal(t, "1", q.Get("timestamps"))
	assert.Empty(t, q.Get("until"), "a stopped container needs no upper bound")
}

func TestCapture_TTYLogsAreNotDemultiplexed(t *testing.T) {
	crashTestDB(t)
	const id = "c-tty"
	docker := newCrashDocker(t)
	docker.inspect[id] = crashInspectBody(id, "shell", func(state, cfg, host map[string]interface{}) { cfg["Tty"] = true })
	docker.logs[id] = []byte("2026-06-10T11:59:59Z first line\r\n2026-06-10T12:00:00Z second line\r\n")

	w, _ := newTestCrashWorker(docker.client())
	got, err := w.capture(context.Background(), exitDeath(id, "shell", crashT0, 1), exitVerdict)
	require.NoError(t, err)
	assert.False(t, got.Report.LogsUnavailable)
	assert.Equal(t, "2026-06-10T11:59:59Z first line\n2026-06-10T12:00:00Z second line\n", got.Report.Logs)
}

func TestCapture_ContainerAlreadyRemovedKeepsWhatTheEventCarried(t *testing.T) {
	crashTestDB(t)
	docker := newCrashDocker(t) // knows no containers: inspect answers 404
	w, _ := newTestCrashWorker(docker.client())

	death := exitDeath("gone-1", "job", crashT0, 3)
	death.Attrs["com.docker.compose.config-hash"] = "hash-x"
	death.Attrs["note"] = "token=abc123"
	death.Attrs["exitCode"] = "3"
	death.Attrs["name"] = "job"
	death.Attrs["image"] = "shop/web:1.2"
	death.Live = &crashLive{At: crashT0, CPU: 5, Memory: 1 << 20}

	got, err := w.capture(context.Background(), death, exitVerdict)
	require.NoError(t, err)
	r := got.Report
	assert.True(t, got.Gone)
	assert.True(t, r.LogsUnavailable)
	assert.Contains(t, r.LogsNote, "already removed")
	assert.Empty(t, r.Logs)
	assert.Equal(t, "job", r.ContainerName)
	assert.Equal(t, "shop/web:1.2", r.Image)
	assert.Equal(t, 3, r.ExitCode)
	assert.Equal(t, "shop", r.Project)
	assert.Equal(t, "hash-x", r.ConfigHash)
	assert.Empty(t, r.ImageID, "inspect data is simply absent")
	assert.Zero(t, docker.logCalls(), "there is nothing to read logs from")

	var labels map[string]string
	require.NoError(t, json.Unmarshal([]byte(r.LabelsJSON), &labels))
	assert.Equal(t, "token=[REDACTED]", labels["note"], "labels from events are masked too")
	assert.NotContains(t, labels, "exitCode", "event bookkeeping is not a label")
	assert.NotContains(t, labels, "name")
}

func TestCapture_DockerFailuresStillStoreAReport(t *testing.T) {
	t.Run("inspect error", func(t *testing.T) {
		crashTestDB(t)
		docker := newCrashDocker(t)
		docker.failInspect = http.StatusInternalServerError
		w, _ := newTestCrashWorker(docker.client())
		got, err := w.capture(context.Background(), exitDeath("c1", "web", crashT0, 1), exitVerdict)
		require.NoError(t, err)
		assert.False(t, got.Gone, "an unreachable daemon is not a removed container")
		assert.True(t, got.Report.LogsUnavailable)
		assert.Contains(t, got.Report.LogsNote, "could not be queried")
		assert.Equal(t, 1, got.Report.ExitCode)
	})

	t.Run("logs error", func(t *testing.T) {
		crashTestDB(t)
		docker := newCrashDocker(t)
		docker.inspect["c1"] = crashInspectBody("c1", "web", nil)
		docker.failLogs = http.StatusNotImplemented
		w, _ := newTestCrashWorker(docker.client())
		got, err := w.capture(context.Background(), exitDeath("c1", "web", crashT0, 1), exitVerdict)
		require.NoError(t, err)
		assert.True(t, got.Report.LogsUnavailable)
		assert.Contains(t, got.Report.LogsNote, "logs could not be read")
		assert.Equal(t, "sha256:imageid1", got.Report.ImageID, "the rest of the report is intact")
	})

	t.Run("no Docker client at all", func(t *testing.T) {
		crashTestDB(t)
		w, _ := newTestCrashWorker(nil)
		got, err := w.capture(context.Background(), exitDeath("c1", "web", crashT0, 1), exitVerdict)
		require.NoError(t, err)
		assert.True(t, got.Report.LogsUnavailable)
		assert.Contains(t, got.Report.LogsNote, "docker is unavailable")
	})

	t.Run("a slow daemon cannot stall the capture", func(t *testing.T) {
		crashTestDB(t)
		old := crashDockerTimeout
		crashDockerTimeout = 100 * time.Millisecond
		t.Cleanup(func() { crashDockerTimeout = old })
		docker := newCrashDocker(t)
		docker.inspect["c1"] = crashInspectBody("c1", "web", nil)
		docker.delay = 3 * time.Second
		w, _ := newTestCrashWorker(docker.client())

		start := time.Now()
		got, err := w.capture(context.Background(), exitDeath("c1", "web", crashT0, 1), exitVerdict)
		require.NoError(t, err)
		assert.Less(t, time.Since(start), 2500*time.Millisecond, "the capture gave up at its own deadline, not when the daemon answered")
		assert.True(t, got.Report.LogsUnavailable)
	})

	t.Run("a cancelled context stores nothing", func(t *testing.T) {
		crashTestDB(t)
		docker := newCrashDocker(t)
		docker.inspect["c1"] = crashInspectBody("c1", "web", nil)
		w, _ := newTestCrashWorker(docker.client())
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := w.capture(ctx, exitDeath("c1", "web", crashT0, 1), exitVerdict)
		require.Error(t, err)
		var n int64
		db.GormDB.Model(&CrashReport{}).Count(&n)
		assert.Zero(t, n)
	})
}

func TestCapture_HugeLogsAreCappedKeepingTheNewestLines(t *testing.T) {
	crashTestDB(t)
	const id = "c-big"
	docker := newCrashDocker(t)
	docker.inspect[id] = crashInspectBody(id, "web", nil)
	var logs []byte
	for i := 0; i < 600; i++ {
		line := fmt.Sprintf("2026-06-10T11:59:00Z line-%03d %s\n", i, strings.Repeat("x", 1000))
		logs = append(logs, dockerLogFrame(1, line)...)
	}
	docker.logs[id] = logs

	w, _ := newTestCrashWorker(docker.client())
	got, err := w.capture(context.Background(), exitDeath(id, "web", crashT0, 1), exitVerdict)
	require.NoError(t, err)
	r := got.Report
	assert.True(t, r.LogsTruncated)
	assert.LessOrEqual(t, len(r.Logs), crashMaxLogBytes)
	assert.Contains(t, r.Logs, "line-599")
	assert.NotContains(t, r.Logs, "line-000")
	assert.True(t, strings.HasPrefix(r.Logs, "2026-06-10T11:59:00Z line-"), "the text starts on a whole line")
	assert.True(t, strings.HasSuffix(r.Logs, "\n"))
}

func TestCapture_ContainerThatAlreadyRestartedKeepsTheOldRunsLogs(t *testing.T) {
	crashTestDB(t)
	const id = "c-restarted"
	docker := newCrashDocker(t)
	docker.inspect[id] = crashInspectBody(id, "web", func(state, cfg, host map[string]interface{}) {
		state["Running"] = true
		state["Status"] = "running"
		state["ExitCode"] = 0 // reset by the new run
		state["StartedAt"] = "2026-06-10T12:00:01Z"
	})
	docker.logs[id] = dockerLogFrame(1, "2026-06-10T11:59:59Z old run output\n")

	w, _ := newTestCrashWorker(docker.client())
	death := exitDeath(id, "web", crashT0, 139)
	death.StartedAt = crashT0.Add(-time.Minute)
	got, err := w.capture(context.Background(), death, exitVerdict)
	require.NoError(t, err)
	r := got.Report

	require.Len(t, docker.logQueries, 1)
	until := docker.logQueries[0].Get("until")
	require.NotEmpty(t, until, "logs after the die belong to the new run")
	// The client turns the bound into "seconds.nanoseconds".
	secs, nanos, ok := strings.Cut(until, ".")
	require.True(t, ok, until)
	sec, err := strconv.ParseInt(secs, 10, 64)
	require.NoError(t, err)
	nsec, err := strconv.ParseInt(nanos, 10, 64)
	require.NoError(t, err)
	assert.WithinDuration(t, crashT0.Add(time.Second), time.Unix(sec, nsec), time.Millisecond)

	assert.Equal(t, 139, r.ExitCode, "the exit code comes from the die event, not from the new run's state")
	require.NotNil(t, r.FinishedAt)
	assert.True(t, r.FinishedAt.Equal(crashT0))
	require.NotNil(t, r.UptimeSeconds)
	assert.EqualValues(t, 60, *r.UptimeSeconds)
	assert.Contains(t, r.Logs, "old run output")
}

func TestCapture_UsesInspectTimesForAStoppedContainer(t *testing.T) {
	crashTestDB(t)
	const id = "c-stopped"
	docker := newCrashDocker(t)
	docker.inspect[id] = crashInspectBody(id, "web", func(state, cfg, host map[string]interface{}) {
		state["StartedAt"] = "2026-06-10T11:00:00.5Z"
		state["FinishedAt"] = "2026-06-10T11:30:30.5Z"
	})
	docker.logs[id] = nil
	w, _ := newTestCrashWorker(docker.client())

	death := &crashDeath{ID: id, Name: "web", Image: "shop/web:1.2", FirstAt: crashT0, OOM: true} // an OOM event with no die
	got, err := w.capture(context.Background(), death, crashVerdict{Report: true, Reason: crashReasonOOM})
	require.NoError(t, err)
	r := got.Report
	require.NotNil(t, r.UptimeSeconds)
	assert.EqualValues(t, 30*60+30, *r.UptimeSeconds)
	assert.Equal(t, 1, r.ExitCode, "no die event: the state of the stopped container decides")
	assert.True(t, r.OOMKilled)
}

func TestCapture_OOMKilledStateUpgradesTheReason(t *testing.T) {
	crashTestDB(t)
	const id = "c-oom"
	docker := newCrashDocker(t)
	docker.inspect[id] = crashInspectBody(id, "web", func(state, cfg, host map[string]interface{}) {
		state["ExitCode"] = 137
		state["OOMKilled"] = true
		host["Memory"] = 100 << 20
	})
	docker.logs[id] = nil
	w, _ := newTestCrashWorker(docker.client())

	death := exitDeath(id, "web", crashT0, 137) // the oom event was lost; only the die arrived
	death.Live = &crashLive{At: crashT0, CPU: 3, Memory: 99 << 20}
	got, err := w.capture(context.Background(), death, exitVerdict)
	require.NoError(t, err)
	r := got.Report
	assert.True(t, r.OOMKilled)
	assert.Equal(t, crashReasonOOM, r.Reason)
	assert.Contains(t, r.Title, "Out of memory")
	var expl Explanation
	require.NoError(t, json.Unmarshal([]byte(r.ExplanationJSON), &expl))
	assert.Contains(t, expl.Summary, "memory limit was 100.0 MiB")
	assert.Contains(t, expl.Summary, "99.0 MiB in use (99%)")
}

func TestCapture_DockerErrorStringIsExplainedAndRedacted(t *testing.T) {
	crashTestDB(t)
	const id = "c-broken"
	docker := newCrashDocker(t)
	docker.inspect[id] = crashInspectBody(id, "web", func(state, cfg, host map[string]interface{}) {
		state["ExitCode"] = 127
		state["Error"] = `OCI runtime create failed: exec: "start.sh": executable file not found in $PATH (token=abc123def456)`
	})
	docker.logs[id] = nil
	w, _ := newTestCrashWorker(docker.client())
	got, err := w.capture(context.Background(), exitDeath(id, "web", crashT0, 127), exitVerdict)
	require.NoError(t, err)
	assert.Contains(t, got.Report.DockerError, "executable file not found")
	assert.NotContains(t, got.Report.DockerError, "abc123def456")
	assert.Contains(t, got.Report.Title, "command to run was not found")
}

func TestCapture_CrashLoopKeepsLogsForTheFirstAndEveryTenth(t *testing.T) {
	crashTestDB(t)
	const id = "c-loop"
	docker := newCrashDocker(t)
	docker.inspect[id] = crashInspectBody(id, "web", nil)
	docker.logs[id] = dockerLogFrame(1, "2026-06-10T11:59:59Z same failure every time\n")

	w, _ := newTestCrashWorker(docker.client())
	clock := crashT0
	w.now = func() time.Time { return clock }

	for n := 1; n <= 12; n++ {
		clock = crashT0.Add(time.Duration(n) * 20 * time.Second)
		got, err := w.capture(context.Background(), exitDeath(id, "web", clock, 1), exitVerdict)
		require.NoError(t, err)
		r := got.Report
		assert.Equal(t, n, r.LoopCount, "report %d", n)
		keep := n == 1 || n == 10
		assert.Equal(t, !keep, r.LogsOmitted, "report %d", n)
		if keep {
			assert.Contains(t, r.Logs, "same failure", "report %d", n)
		} else {
			assert.Empty(t, r.Logs, "report %d", n)
			assert.Contains(t, r.LogsNote, "first report and then every tenth")
		}
		assert.Equal(t, int64(n), countReports(t, "web"), "every report is stored, only the logs are dropped")
	}
	assert.Equal(t, 2, docker.logCalls(), "logs were only fetched for the reports that keep them")
}

func countReports(t *testing.T, name string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(&CrashReport{}).Where("container_name = ?", name).Count(&n).Error)
	return n
}

func TestCapture_LoopWindowIsTenMinutes(t *testing.T) {
	crashTestDB(t)
	docker := newCrashDocker(t)
	docker.inspect["c1"] = crashInspectBody("c1", "web", nil)
	docker.logs["c1"] = nil
	w, _ := newTestCrashWorker(docker.client())

	// two old reports, well outside the window, and one inside it
	for _, age := range []time.Duration{25 * time.Minute, 11 * time.Minute, 3 * time.Minute} {
		require.NoError(t, db.GormDB.Create(&CrashReport{ContainerName: "web", NodeID: "node-a", CreatedAt: crashT0.Add(-age), Reason: crashReasonExit}).Error)
	}
	// the same container name on another node does not count
	require.NoError(t, db.GormDB.Create(&CrashReport{ContainerName: "web", NodeID: "node-b", CreatedAt: crashT0.Add(-time.Minute), Reason: crashReasonExit}).Error)

	w.now = func() time.Time { return crashT0 }
	got, err := w.capture(context.Background(), exitDeath("c1", "web", crashT0, 1), exitVerdict)
	require.NoError(t, err)
	assert.Equal(t, 2, got.Report.LoopCount)
}

func TestCapture_ChangedSinceLastRun(t *testing.T) {
	crashTestDB(t)
	const id = "c-hash"
	docker := newCrashDocker(t)
	docker.logs[id] = nil
	w, _ := newTestCrashWorker(docker.client())
	clock := crashT0
	w.now = func() time.Time { return clock }

	set := func(hash, imageID string) {
		docker.inspect[id] = crashInspectBody(id, "web", func(state, cfg, host map[string]interface{}) {
			cfg["Labels"] = map[string]string{"com.docker.compose.config-hash": hash}
		})
		if imageID != "" {
			body := docker.inspect[id]
			docker.inspect[id] = strings.Replace(body, "sha256:imageid1", imageID, 1)
		}
	}

	steps := []struct {
		name        string
		hash, image string
		wantChanged bool
		wantPrev    string
	}{
		{"first report has nothing to compare with", "h1", "", false, ""},
		{"same configuration", "h1", "", false, "h1"},
		{"configuration changed", "h2", "", true, "h1"},
		{"stable again", "h2", "", false, "h2"},
		{"image changed, same compose hash", "h2", "sha256:imageid2", true, "h2"},
	}
	for i, st := range steps {
		clock = crashT0.Add(time.Duration(i) * time.Hour)
		set(st.hash, st.image)
		got, err := w.capture(context.Background(), exitDeath(id, "web", clock, 1), exitVerdict)
		require.NoError(t, err, st.name)
		assert.Equal(t, st.wantChanged, got.Report.ChangedSinceLastRun, st.name)
		assert.Equal(t, st.wantPrev, got.Report.PrevConfigHash, st.name)
		assert.Equal(t, st.hash, got.Report.ConfigHash, st.name)
	}
}

func TestCapture_SamplesFromStatsAndTheLiveReading(t *testing.T) {
	crashTestDB(t)
	const id = "c-samples"
	docker := newCrashDocker(t)
	docker.inspect[id] = crashInspectBody(id, "web", nil)
	docker.logs[id] = nil

	stat := func(cid string, ago time.Duration, cpu float64, mem int64) {
		require.NoError(t, db.GormDB.Create(&db.Stat{ContainerID: cid, CPU: cpu, Memory: mem, Timestamp: crashT0.Add(-ago)}).Error)
	}
	stat(id, 8*time.Minute, 1, 100) // outside the five-minute window
	stat(id, 4*time.Minute, 20, 200<<20)
	stat(id, 90*time.Second, 40, 300<<20)
	stat(id, 30*time.Second, 60, 400<<20)
	stat("someone-else", time.Minute, 99, 999) // another container

	w, _ := newTestCrashWorker(docker.client())
	death := exitDeath(id, "web", crashT0, 1)
	death.Live = &crashLive{At: crashT0.Add(-2 * time.Second), CPU: 75.5, Memory: 450 << 20}
	got, err := w.capture(context.Background(), death, exitVerdict)
	require.NoError(t, err)

	var samples []crashSample
	require.NoError(t, json.Unmarshal([]byte(got.Report.SamplesJSON), &samples))
	require.Len(t, samples, 4, "three stored samples in the window plus the live reading")
	assert.EqualValues(t, 200<<20, samples[0].Memory)
	assert.EqualValues(t, 400<<20, samples[2].Memory)
	assert.InDelta(t, 75.5, samples[3].CPU, 0.001)
	assert.InDelta(t, 75.5, got.Report.LastCPU, 0.001)
	assert.EqualValues(t, 450<<20, got.Report.LastMemory)

	t.Run("without a live reading the last stored sample stands in", func(t *testing.T) {
		death := exitDeath(id, "web", crashT0, 1)
		got, err := w.capture(context.Background(), death, exitVerdict)
		require.NoError(t, err)
		assert.EqualValues(t, 400<<20, got.Report.LastMemory)
		assert.InDelta(t, 60, got.Report.LastCPU, 0.001)
	})
}

func TestCapture_RecentChanges(t *testing.T) {
	crashTestDB(t)
	const id = "3f4a9c1b2d3e5f60718293a4b5c6d7e8f9011223344556677889900aabbccdd"
	docker := newCrashDocker(t)
	docker.inspect[id] = crashInspectBody(id, "web", func(state, cfg, host map[string]interface{}) {
		cfg["Labels"] = map[string]string{"com.docker.compose.project": "proj_5"}
	})
	docker.logs[id] = nil

	ago := func(d time.Duration) time.Time { return crashT0.Add(-d) }
	audit := func(at time.Time, user, action, resource, status, message string) {
		require.NoError(t, db.GormDB.Create(&db.AuditLog{Timestamp: at, Username: user, Action: action, Resource: resource, Status: status, Message: message}).Error)
	}
	audit(ago(20*time.Minute), "alice", "restart", "web", "Success", "Action executed successfully.")
	audit(ago(5*time.Minute), "bob", "RESOURCE_TUNING", "Container:web", "Success", "Updated limits: mem=64MB, cpu_shares=0")
	audit(ago(7*time.Minute), "bob", "UPDATE_APPLIED", "Container:db", "Success", "Updated image")
	audit(ago(45*time.Minute), "bob", "restart", "web", "Success", "too old")
	audit(ago(3*time.Minute), "bob", "FILE_READ", "Container:web File:/etc/hosts", "Success", "read")
	audit(ago(2*time.Minute), "system", crashAuditAction, "Container:web", "Success", "an earlier crash report")
	audit(ago(4*time.Minute), "mallory", "restart", "web", "Forbidden", "Security Restriction")
	audit(ago(6*time.Minute), "carol", "DEPLOY", "Stack:other", "Success", "deployed website assets")
	audit(ago(8*time.Minute), "dave", "EXEC", "3f4a9c1b2d3e", "Success", "ran a command")
	audit(ago(9*time.Minute), "erin", "DEPLOY", "Stack:proj_5", "Success", "Stack deployed successfully")
	audit(ago(11*time.Minute), "frank", "DEPLOY_FAILED", "Stack:proj_5", "Failed", "compose said:\nservice web: password=hunter2 rejected")

	require.NoError(t, db.GormDB.Create(&OperationRun{OpID: "container.restart", ActorKind: "automation", ActorName: "alice", Resource: "container:web", Status: RunSucceeded, Message: "Restart container: web", StartedAt: ago(90 * time.Second), FinishedAt: ago(89 * time.Second)}).Error)
	require.NoError(t, db.GormDB.Create(&OperationRun{OpID: "container.stop", ActorKind: "user", ActorName: "alice", Resource: "container:web", Status: RunDryRun, DryRun: true, Message: "Would stop", StartedAt: ago(80 * time.Second), FinishedAt: ago(80 * time.Second)}).Error)
	require.NoError(t, db.GormDB.Create(&OperationRun{OpID: "container.restart", ActorKind: "user", ActorName: "alice", Resource: "container:db", Status: RunSucceeded, StartedAt: ago(70 * time.Second), FinishedAt: ago(69 * time.Second)}).Error)
	require.NoError(t, db.GormDB.Create(&OperationRun{OpID: "container.restart", ActorKind: "user", ActorName: "alice", Resource: "container:web", Status: RunDenied, Message: "denied", StartedAt: ago(60 * time.Second), FinishedAt: ago(60 * time.Second)}).Error)

	require.NoError(t, db.GormDB.Create(&db.UpdateRollbackLog{ContainerName: "web", OldImageID: "aaa111", NewImageID: "bbb222", Status: "rolled_back", Message: "Canary failed", Timestamp: ago(10 * time.Minute)}).Error)
	require.NoError(t, db.GormDB.Create(&db.UpdateRollbackLog{ContainerName: "db", OldImageID: "x", NewImageID: "y", Status: "success", Timestamp: ago(10 * time.Minute)}).Error)

	project := db.GitProject{ID: 5, Name: "shop-prod", SourceType: "git"}
	require.NoError(t, db.GormDB.Create(&project).Error)
	require.NoError(t, db.GormDB.Create(&db.GitDeployment{ProjectID: 5, CommitSHA: "0123456789abcdef0123", Status: "success", Logs: "SECRET LOG OUTPUT", CreatedAt: ago(15 * time.Minute)}).Error)
	require.NoError(t, db.GormDB.Create(&db.GitDeployment{ProjectID: 9, CommitSHA: "other", Status: "success", CreatedAt: ago(15 * time.Minute)}).Error)

	w, _ := newTestCrashWorker(docker.client())
	got, err := w.capture(context.Background(), exitDeath(id, "web", crashT0, 1), exitVerdict)
	require.NoError(t, err)
	changes := decodeChanges(t, got.Report)

	type key struct{ kind, action string }
	var seen []key
	for _, c := range changes {
		seen = append(seen, key{c.Kind, c.Action})
	}
	assert.Equal(t, []key{
		{"operation", "container.restart"}, // 90 s before
		{"audit", "RESOURCE_TUNING"},       // 5 min
		{"audit", "EXEC"},                  // 8 min, by short container id
		{"audit", "DEPLOY"},                // 9 min, Stack:proj_5 = the container's compose project
		{"update", "image update"},         // 10 min
		{"audit", "DEPLOY_FAILED"},         // 11 min, its message is redacted
		{"gitops", "deployment"},           // 15 min
		{"audit", "restart"},               // 20 min
	}, seen, "newest first, and nothing about other containers, read-only actions, denied attempts, dry runs or old entries")

	for _, c := range changes {
		assert.NotContains(t, c.Summary, "SECRET LOG OUTPUT", "deployment logs never enter a report")
		assert.NotContains(t, c.Summary, "hunter2", "audit messages can quote output: they are redacted")
		assert.NotContains(t, c.Summary, "\n", "a change is one line")
		assert.True(t, c.Time.After(crashT0.Add(-31*time.Minute)))
	}
	assert.Equal(t, "alice (automation)", changes[0].Actor)
	assert.Equal(t, "Stack:proj_5 compose said: service web: password=[REDACTED] rejected", changes[5].Summary)
	assert.Contains(t, changes[6].Summary, "shop-prod deployed 0123456789ab")

	var expl Explanation
	require.NoError(t, json.Unmarshal([]byte(got.Report.ExplanationJSON), &expl))
	assert.Contains(t, expl.Summary, "most recent change before the crash")
}

func TestCrashMentions_MatchWholeWordsOnly(t *testing.T) {
	m := newCrashMentions(&CrashReport{ContainerName: "db", ContainerID: "abcdef0123456789", Project: "shop"})
	for _, text := range []string{"Container:db", "restarted db now", "db", "x db.", "Stack:shop", "abcdef012345", "Container:abcdef0123456789"} {
		assert.True(t, m.match(text), text)
	}
	for _, text := range []string{"dbus", "Container:mydb", "db-backup", "the shopping list", "xabcdef012345", ""} {
		assert.False(t, m.match(text), text)
	}
	assert.False(t, newCrashMentions(&CrashReport{}).match("anything"), "no names, no matches")
}

func TestEscapeLike(t *testing.T) {
	assert.Equal(t, `100\%\_done\\`, escapeLike(`100%_done\`))
}
