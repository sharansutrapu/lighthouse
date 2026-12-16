package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// Remote parity: what a spoke can do so that a remote container is not a
// second-class citizen in the hub's UI (live figures and limits, log history,
// limit updates). Every one of these is a capability the spoke announces; the
// hub answers "this node does not support it" instead of showing partial data.

// LiveStatSample is one container's current figures, supplied by the process
// that polls Docker (the spoke's stats poller lives in the main package).
type LiveStatSample struct {
	ID        string
	CPU       float64
	Memory    int64
	NetRx     int64
	NetTx     int64
	DiskRead  int64
	DiskWrite int64
}

var liveSource struct {
	sync.RWMutex
	fn func() []LiveStatSample
}

// SetLiveStatsSource installs the function the spoke calls to read the current
// per-container figures.
func SetLiveStatsSource(fn func() []LiveStatSample) {
	liveSource.Lock()
	liveSource.fn = fn
	liveSource.Unlock()
}

func readLiveSamples() []LiveStatSample {
	liveSource.RLock()
	fn := liveSource.fn
	liveSource.RUnlock()
	if fn == nil {
		return nil
	}
	return fn()
}

var liveStatsInterval = 5 * time.Second

// runLiveStats pushes the spoke's current figures to a hub that announced it
// understands them, every few seconds, until ctx ends.
func runLiveStats(ctx context.Context) {
	ticker := time.NewTicker(liveStatsInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pushLiveStats(ctx)
		}
	}
}

func pushLiveStats(ctx context.Context) {
	if !hubSupports(hubCapLiveStats) {
		return
	}
	samples := readLiveSamples()
	if len(samples) == 0 {
		return
	}
	if len(samples) > maxLiveStatItems {
		samples = samples[:maxLiveStatItems]
	}
	budget := maxLimitInspectsPerPush
	seen := make(map[string]bool, len(samples))
	items := make([]liveStatItem, 0, len(samples))
	for _, s := range samples {
		seen[s.ID] = true
		cpu, mem := containerLimits(ctx, s.ID, &budget)
		items = append(items, liveStatItem{
			ID: s.ID, CPU: s.CPU, Mem: s.Memory, Rx: s.NetRx, Tx: s.NetTx, Read: s.DiskRead, Write: s.DiskWrite,
			CPULimit: cpu, MemLimit: mem,
		})
	}
	pruneLimitCache(seen)
	_ = pushToHub("live_stats", map[string]interface{}{"items": items})
}

// Container limits (CPU cores, memory bytes) are not part of the container
// list, so the spoke inspects containers to learn them: lazily, a few per push,
// cached for a while.
const (
	limitTTL                = 5 * time.Minute
	maxLimitInspectsPerPush = 25
)

var limitCache = struct {
	sync.Mutex
	entries map[string]limitEntry
}{entries: map[string]limitEntry{}}

type limitEntry struct {
	cpu     float64
	mem     int64
	fetched time.Time
}

func containerLimits(ctx context.Context, id string, budget *int) (float64, int64) {
	limitCache.Lock()
	entry, ok := limitCache.entries[id]
	limitCache.Unlock()
	if ok && time.Since(entry.fetched) < limitTTL {
		return entry.cpu, entry.mem
	}
	if *budget <= 0 || dockerClient == nil {
		return entry.cpu, entry.mem
	}
	*budget--
	inspectCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	inspected, err := dockerClient.ContainerInspect(inspectCtx, id, client.ContainerInspectOptions{})
	if err != nil {
		return entry.cpu, entry.mem
	}
	var cpu float64
	var mem int64
	if inspected.Container.HostConfig != nil {
		if inspected.Container.HostConfig.NanoCPUs > 0 {
			cpu = float64(inspected.Container.HostConfig.NanoCPUs) / 1e9
		}
		mem = inspected.Container.HostConfig.Memory
	}
	limitCache.Lock()
	limitCache.entries[id] = limitEntry{cpu: cpu, mem: mem, fetched: time.Now()}
	limitCache.Unlock()
	return cpu, mem
}

func pruneLimitCache(live map[string]bool) {
	limitCache.Lock()
	for id := range limitCache.entries {
		if !live[id] {
			delete(limitCache.entries, id)
		}
	}
	limitCache.Unlock()
}

func clearLimitCache() {
	limitCache.Lock()
	limitCache.entries = map[string]limitEntry{}
	limitCache.Unlock()
}

// maxConcurrentStreams bounds the log and stats streams a spoke serves at once.
const maxConcurrentStreams = 256

// handleStatsStream relays Docker's live stats for one container to the hub as
// newline-delimited JSON, over the same stream machinery as logs (so the hub
// stops it with log_stop and the spoke drops it when the connection ends).
func handleStatsStream(streamID, containerID string) {
	if streamID == "" || containerID == "" || dockerClient == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	activeLogStreams.Lock()
	if previous := activeLogStreams.cancels[streamID]; previous != nil {
		previous()
	}
	if len(activeLogStreams.cancels) >= maxConcurrentStreams {
		activeLogStreams.Unlock()
		cancel()
		PushToHub("log_error", logStreamMessage{StreamID: streamID, Error: "Too many concurrent streams on this node"})
		PushToHub("log_end", logStreamMessage{StreamID: streamID})
		return
	}
	activeLogStreams.cancels[streamID] = cancel
	activeLogStreams.Unlock()
	defer func() {
		cancel()
		activeLogStreams.Lock()
		delete(activeLogStreams.cancels, streamID)
		activeLogStreams.Unlock()
		PushToHub("log_end", logStreamMessage{StreamID: streamID})
	}()

	stats, err := dockerClient.ContainerStats(ctx, containerID, client.ContainerStatsOptions{Stream: true})
	if err != nil {
		PushToHub("log_error", logStreamMessage{StreamID: streamID, Error: "Failed to fetch container stats"})
		return
	}
	defer stats.Body.Close()
	decoder := json.NewDecoder(stats.Body)
	for {
		var sample json.RawMessage
		if err := decoder.Decode(&sample); err != nil {
			return
		}
		PushToHub("log_output", logStreamMessage{StreamID: streamID, Data: string(sample) + "\n"})
	}
}

// handleExtendedRPC serves the requests added after the original RPC set. It
// reports false for an action it does not know.
func handleExtendedRPC(ctx context.Context, requestID, action string, data json.RawMessage) bool {
	switch action {
	case "container_logs":
		result, err := serveContainerLogs(ctx, data)
		respondToHub(requestID, result, err)
	case "container_update":
		result, err := serveContainerUpdate(ctx, data)
		respondToHub(requestID, result, err)
	case "compose_up":
		result, err := serveComposeUp(ctx, data)
		respondToHub(requestID, result, err)
	default:
		return false
	}
	return true
}

// Log request limits.
const (
	maxLogPageLines     = 500
	defaultLogPageLines = 100
	maxLogPageBytes     = 1 << 20
	maxLogDownloadLines = 20000
	defaultLogDownload  = 8 << 20
	maxLogCountBytes    = 1 << 30
)

type logsRequest struct {
	ContainerID string `json:"container_id"`
	Mode        string `json:"mode"` // "page", "count" or "download"
	Until       string `json:"until,omitempty"`
	Tail        int    `json:"tail,omitempty"`
	MaxBytes    int64  `json:"max_bytes,omitempty"`
}

type logsPage struct {
	Lines     []string `json:"lines"`
	Truncated bool     `json:"truncated"`
}

type logsCount struct {
	Total     int64 `json:"total"`
	Truncated bool  `json:"truncated"`
}

type logsDownload struct {
	Data      []byte `json:"data"` // base64 on the wire: log bytes are not always valid UTF-8
	Truncated bool   `json:"truncated"`
}

func parseLogUntil(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC().Format(time.RFC3339Nano), nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC().Format(time.RFC3339Nano), nil
	}
	if unix, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return time.Unix(unix, 0).UTC().Format(time.RFC3339Nano), nil
	}
	return "", fmt.Errorf("invalid 'until' timestamp format")
}

// readLogs returns the last keep bytes of a container's log output (stdout and
// stderr interleaved, with timestamps), demultiplexed unless the container has
// a TTY, and whether older bytes were left out. tail is Docker's "last N lines"
// option. Only about 2*keep bytes are ever held, however long the log is.
func readLogs(ctx context.Context, containerID, tail, until string, keep int64) (data []byte, cut bool, err error) {
	inspected, err := dockerClient.ContainerInspect(ctx, containerID, client.ContainerInspectOptions{})
	if err != nil {
		return nil, false, fmt.Errorf("container not found on this node")
	}
	out, err := dockerClient.ContainerLogs(ctx, containerID, client.ContainerLogsOptions{
		ShowStdout: true, ShowStderr: true, Timestamps: true, Tail: tail, Until: until,
	})
	if err != nil {
		return nil, false, fmt.Errorf("failed to fetch logs: %w", err)
	}
	defer out.Close()
	sink := &tailBuffer{keep: keep}
	source := io.LimitReader(out, maxLogReadBytes)
	if inspected.Container.Config != nil && inspected.Container.Config.Tty {
		_, err = io.Copy(sink, source)
	} else {
		_, err = stdcopy.StdCopy(sink, sink, source)
	}
	if err != nil {
		return nil, false, fmt.Errorf("failed to read logs: %w", err)
	}
	return sink.bytes(), sink.cut, nil
}

// maxLogReadBytes bounds how much log output one request may read through.
const maxLogReadBytes = 256 << 20

// tailBuffer retains the last keep bytes written to it.
type tailBuffer struct {
	keep int64
	buf  []byte
	cut  bool
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	if int64(len(b.buf)) > 2*b.keep {
		b.compact()
	}
	return len(p), nil
}

func (b *tailBuffer) compact() {
	if int64(len(b.buf)) > b.keep {
		b.cut = true
		b.buf = append([]byte(nil), b.buf[int64(len(b.buf))-b.keep:]...)
	}
}

func (b *tailBuffer) bytes() []byte {
	b.compact()
	return b.buf
}

func serveContainerLogs(ctx context.Context, data json.RawMessage) (interface{}, error) {
	var req logsRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, err
	}
	if !validContainerRef(req.ContainerID) {
		return nil, fmt.Errorf("invalid container id")
	}
	switch req.Mode {
	case "count":
		return countLogs(ctx, req.ContainerID)
	case "download":
		limit := req.MaxBytes
		if limit <= 0 || limit > defaultLogDownload {
			limit = defaultLogDownload
		}
		if hub := hubMaxMessageBytes(); hub > 0 && limit > hub/2 {
			limit = hub / 2 // base64 grows the payload by a third
		}
		raw, cut, err := readLogs(ctx, req.ContainerID, strconv.Itoa(maxLogDownloadLines+1), "", limit)
		if err != nil {
			return nil, err
		}
		return trimLogDownload(raw, cut), nil
	default:
		until, err := parseLogUntil(req.Until)
		if err != nil {
			return nil, err
		}
		tail := req.Tail
		if tail <= 0 {
			tail = defaultLogPageLines
		}
		if tail > maxLogPageLines {
			tail = maxLogPageLines
		}
		raw, cut, err := readLogs(ctx, req.ContainerID, strconv.Itoa(tail), until, maxLogPageBytes)
		if err != nil {
			return nil, err
		}
		if cut {
			raw = dropPartialLine(raw)
		}
		return logsPage{Lines: splitLogLines(raw), Truncated: cut}, nil
	}
}

func splitLogLines(raw []byte) []string {
	lines := []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// dropPartialLine removes the first line of data that was cut off at the front.
func dropPartialLine(raw []byte) []byte {
	if i := bytes.IndexByte(raw, '\n'); i >= 0 {
		return raw[i+1:]
	}
	return nil
}

// trimLogDownload keeps the newest maxLogDownloadLines whole lines, and says
// whether anything older than what it returns was left out. cut reports that
// older bytes were already dropped while reading.
func trimLogDownload(raw []byte, cut bool) logsDownload {
	truncated := cut
	if cut {
		raw = dropPartialLine(raw)
	}
	if extra := bytes.Count(raw, []byte("\n")) - maxLogDownloadLines; extra > 0 {
		truncated = true
		for ; extra > 0; extra-- {
			raw = raw[bytes.IndexByte(raw, '\n')+1:]
		}
	}
	return logsDownload{Data: raw, Truncated: truncated}
}

// countLogs counts the log lines of a container without holding them in memory.
func countLogs(ctx context.Context, containerID string) (interface{}, error) {
	inspected, err := dockerClient.ContainerInspect(ctx, containerID, client.ContainerInspectOptions{})
	if err != nil {
		return nil, fmt.Errorf("container not found on this node")
	}
	out, err := dockerClient.ContainerLogs(ctx, containerID, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true})
	if err != nil {
		return nil, fmt.Errorf("failed to fetch logs: %w", err)
	}
	defer out.Close()
	counter := &lineCounter{limit: maxLogCountBytes}
	if inspected.Container.Config != nil && inspected.Container.Config.Tty {
		_, err = io.Copy(counter, out)
	} else {
		_, err = stdcopy.StdCopy(counter, counter, out)
	}
	if err != nil && err != errLogLimit {
		return nil, fmt.Errorf("failed to read logs: %w", err)
	}
	return logsCount{Total: counter.lines, Truncated: counter.truncated}, nil
}

var errLogLimit = fmt.Errorf("log size limit reached")

type lineCounter struct {
	lines     int64
	read      int64
	limit     int64
	truncated bool
}

func (c *lineCounter) Write(p []byte) (int, error) {
	c.lines += int64(bytes.Count(p, []byte("\n")))
	c.read += int64(len(p))
	if c.read >= c.limit {
		c.truncated = true
		return len(p), errLogLimit
	}
	return len(p), nil
}

// validContainerRef accepts what a container id or name may look like.
func validContainerRef(ref string) bool {
	if ref == "" || len(ref) > 128 {
		return false
	}
	for _, r := range ref {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

var hubLimits = struct {
	sync.RWMutex
	maxMessage int64
}{}

func setHubMaxMessageBytes(n int64) {
	hubLimits.Lock()
	hubLimits.maxMessage = n
	hubLimits.Unlock()
}

func hubMaxMessageBytes() int64 {
	hubLimits.RLock()
	defer hubLimits.RUnlock()
	return hubLimits.maxMessage
}

// containerUpdateRequest mirrors the hub's resource-tuning request.
type containerUpdateRequest struct {
	ContainerID   string `json:"container_id"`
	MemoryMB      int64  `json:"memory_mb"`
	MemorySwapMB  int64  `json:"memory_swap_mb"`
	CPUShares     int64  `json:"cpu_shares"`
	NanoCPUs      int64  `json:"nano_cpus"`
	RestartPolicy string `json:"restart_policy"`
}

var validRestartPolicies = map[string]bool{"": true, "no": true, "always": true, "unless-stopped": true, "on-failure": true}

const (
	maxUpdateMemoryMB = 1 << 22 // 4 TiB
	maxUpdateNanoCPUs = 1024 * 1e9
	maxUpdateShares   = 1 << 20
)

// serveContainerUpdate applies resource limits to a container on this node.
func serveContainerUpdate(ctx context.Context, data json.RawMessage) (interface{}, error) {
	var req containerUpdateRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, err
	}
	if !validContainerRef(req.ContainerID) {
		return nil, fmt.Errorf("invalid container id")
	}
	if req.MemoryMB < 0 || req.MemoryMB > maxUpdateMemoryMB || req.MemorySwapMB < 0 || req.MemorySwapMB > maxUpdateMemoryMB ||
		req.CPUShares < 0 || req.CPUShares > maxUpdateShares || req.NanoCPUs < 0 || req.NanoCPUs > maxUpdateNanoCPUs {
		return nil, fmt.Errorf("a resource limit is out of range")
	}
	if !validRestartPolicies[req.RestartPolicy] {
		return nil, fmt.Errorf("invalid restart policy")
	}
	name, err := authorizeContainerAction(ctx, "update", req.ContainerID)
	if err != nil {
		return nil, err
	}

	resources := container.Resources{}
	if req.MemoryMB > 0 {
		resources.Memory = req.MemoryMB * 1024 * 1024
	}
	if req.MemorySwapMB > 0 {
		resources.MemorySwap = req.MemorySwapMB * 1024 * 1024
	}
	if req.CPUShares > 0 {
		resources.CPUShares = req.CPUShares
	}
	if req.NanoCPUs > 0 {
		resources.NanoCPUs = req.NanoCPUs
	}
	options := client.ContainerUpdateOptions{Resources: &resources}
	if req.RestartPolicy != "" {
		options.RestartPolicy = &container.RestartPolicy{Name: container.RestartPolicyMode(req.RestartPolicy)}
	}
	resp, err := dockerClient.ContainerUpdate(ctx, req.ContainerID, options)
	status, message := "Success", fmt.Sprintf("limits updated: memory=%dMB cpu_shares=%d nano_cpus=%d", req.MemoryMB, req.CPUShares, req.NanoCPUs)
	if err != nil {
		status, message = "Failed", logSafe(err.Error(), 300)
	}
	recordSpokeAudit("update", containerResource(req.ContainerID, name), status, message)
	if err != nil {
		return nil, err
	}
	clearLimitCache()
	return map[string]interface{}{"warnings": resp.Warnings}, nil
}
