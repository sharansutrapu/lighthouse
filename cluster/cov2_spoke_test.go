package cluster

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cov2Frame builds one Docker multiplexed log frame (1 = stdout, 2 = stderr).
func cov2Frame(stream byte, payload string) []byte {
	header := make([]byte, 8)
	header[0] = stream
	binary.BigEndian.PutUint32(header[4:], uint32(len(payload)))
	return append(header, payload...)
}

func cov2Response(body io.ReadCloser) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/vnd.docker.multiplexed-stream"}}, Body: body}
}

// cov2CtxBody blocks in Read until the request's context ends, like a followed
// log stream with nothing to say.
type cov2CtxBody struct{ ctx context.Context }

func (b cov2CtxBody) Read([]byte) (int, error) { <-b.ctx.Done(); return 0, b.ctx.Err() }
func (b cov2CtxBody) Close() error             { return nil }

// cov2BlockingLogs installs a Docker client whose log stream stays open until
// the request is cancelled; every other call goes to docker.
func cov2BlockingLogs(t *testing.T, docker *fakeDocker) {
	t.Helper()
	cli, err := client.New(client.WithHTTPClient(&http.Client{Transport: &dockerMockTransport{fn: func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/logs") {
			return cov2Response(cov2CtxBody{req.Context()}), nil
		}
		return docker.handler(req)
	}}}), client.WithAPIVersion("1.41"))
	require.NoError(t, err)
	spokeWriteMu.Lock()
	dockerClient = cli
	spokeWriteMu.Unlock()
}

func cov2StreamData(wire *wireWSConn, kind string) (joined string, errs []string) {
	for _, m := range cov2Messages(wire, kind) {
		var msg logStreamMessage
		_ = json.Unmarshal(m.Data, &msg)
		joined += msg.Data
		if msg.Error != "" {
			errs = append(errs, msg.Error)
		}
	}
	return
}

func cov2WaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func cov2LogStreamRegistered(id string) bool {
	activeLogStreams.Lock()
	defer activeLogStreams.Unlock()
	return activeLogStreams.cancels[id] != nil
}

func cov2ResetStreams(t *testing.T) {
	t.Helper()
	cancelAllLogStreams()
	cancelAllExecSessions()
	t.Cleanup(func() { cancelAllLogStreams(); cancelAllExecSessions() })
}

func TestCov2HandleLogStream_RelaysBothStreamsAndDeregisters(t *testing.T) {
	cov2ResetStreams(t)
	var query string
	docker := &fakeDocker{logs: func(path, q string) *http.Response {
		query = q
		return cov2Response(io.NopCloser(bytes.NewReader(append(cov2Frame(1, "hello\n"), cov2Frame(2, "oops\n")...))))
	}}
	wire := spokeHarness(t, docker)

	handleLogStream("s1", "web")

	out, errs := cov2StreamData(wire, "log_output")
	assert.Equal(t, "hello\noops\n", out)
	assert.Empty(t, errs)
	assert.Len(t, messagesOfType(wire, "log_end"), 1)
	assert.Empty(t, messagesOfType(wire, "log_error"))
	for _, want := range []string{"follow=1", "tail=100", "timestamps=1", "stdout=1", "stderr=1"} {
		assert.Contains(t, query, want)
	}
	assert.False(t, cov2LogStreamRegistered("s1"), "a finished stream is deregistered")
}

func TestCov2HandleLogStream_TTYContainersAreCopiedRaw(t *testing.T) {
	cov2ResetStreams(t)
	docker := &fakeDocker{tty: true, logs: func(string, string) *http.Response {
		return cov2Response(io.NopCloser(strings.NewReader("raw terminal output")))
	}}
	wire := spokeHarness(t, docker)

	handleLogStream("s-tty", "web")

	out, _ := cov2StreamData(wire, "log_output")
	assert.Equal(t, "raw terminal output", out, "a TTY has no multiplexing headers to strip")
	assert.Len(t, messagesOfType(wire, "log_end"), 1)
}

func TestCov2HandleLogStream_Failures(t *testing.T) {
	cov2ResetStreams(t)

	t.Run("unknown container", func(t *testing.T) {
		wire := spokeHarness(t, &fakeDocker{inspectErr: true})
		handleLogStream("s", "web")
		_, errs := cov2StreamData(wire, "log_error")
		assert.Equal(t, []string{"Container not found on spoke"}, errs)
		assert.Len(t, messagesOfType(wire, "log_end"), 1, "the hub is always told the stream ended")
		assert.False(t, cov2LogStreamRegistered("s"))
	})
	t.Run("logs endpoint fails", func(t *testing.T) {
		wire := spokeHarness(t, &fakeDocker{logs: func(string, string) *http.Response {
			return jsonResponse(http.StatusInternalServerError, `{"message":"boom"}`)
		}})
		handleLogStream("s", "web")
		_, errs := cov2StreamData(wire, "log_error")
		assert.Equal(t, []string{"Failed to fetch container logs"}, errs)
		assert.Len(t, messagesOfType(wire, "log_end"), 1)
	})
	t.Run("corrupt stream", func(t *testing.T) {
		wire := spokeHarness(t, &fakeDocker{logs: func(string, string) *http.Response {
			return cov2Response(io.NopCloser(bytes.NewReader(append(cov2Frame(1, "ok\n"), []byte{9, 0, 0, 0, 0, 0, 0, 1, 'x'}...))))
		}})
		handleLogStream("s", "web")
		out, _ := cov2StreamData(wire, "log_output")
		assert.Equal(t, "ok\n", out, "what arrived before the corruption is still delivered")
		_, errs := cov2StreamData(wire, "log_error")
		assert.Equal(t, []string{"Remote log stream ended unexpectedly"}, errs)
		assert.Len(t, messagesOfType(wire, "log_end"), 1)
	})
	t.Run("invalid requests are ignored silently", func(t *testing.T) {
		docker := &fakeDocker{}
		wire := spokeHarness(t, docker)
		handleLogStream("", "web")
		handleLogStream("s", "bad id;rm -rf /")
		handleLogStream("s", "")
		spokeWriteMu.Lock()
		dockerClient = nil
		spokeWriteMu.Unlock()
		handleLogStream("s", "web")
		assert.Empty(t, wire.sent)
		assert.Zero(t, docker.inspects)
	})
}

func TestCov2HandleLogStream_StopAndShutdownEndTheStreamQuietly(t *testing.T) {
	cov2ResetStreams(t)
	docker := &fakeDocker{}
	wire := spokeHarness(t, docker)
	cov2BlockingLogs(t, docker)

	var wg sync.WaitGroup
	run := func(id string) {
		wg.Add(1)
		go func() { defer wg.Done(); handleLogStream(id, "web") }()
		cov2WaitFor(t, "stream "+id, func() bool { return cov2LogStreamRegistered(id) })
	}
	run("a")
	run("b")
	stopLogStream("a")
	stopLogStream("nobody") // unknown ids are harmless
	cov2WaitFor(t, "stream a to end", func() bool { return !cov2LogStreamRegistered("a") })
	assert.True(t, cov2LogStreamRegistered("b"), "only the stopped stream ended")

	cancelAllLogStreams()
	wg.Wait()
	assert.Len(t, messagesOfType(wire, "log_end"), 2)
	assert.Empty(t, messagesOfType(wire, "log_error"), "an ended stream that was asked to stop is not an error")
	activeLogStreams.Lock()
	assert.Empty(t, activeLogStreams.cancels)
	activeLogStreams.Unlock()
}

// A second log_start with an id that is already streaming replaces the first.
// The first stream's cleanup must not deregister its replacement.
func TestCov2HandleLogStream_ReplacingAStreamKeepsTheNewOneStoppable(t *testing.T) {
	cov2ResetStreams(t)
	docker := &fakeDocker{}
	wire := spokeHarness(t, docker)
	cov2BlockingLogs(t, docker)

	var first, second sync.WaitGroup
	first.Add(1)
	go func() { defer first.Done(); handleLogStream("dup", "web") }()
	cov2WaitFor(t, "first stream", func() bool { return cov2LogStreamRegistered("dup") })

	second.Add(1)
	go func() { defer second.Done(); handleLogStream("dup", "web") }()
	first.Wait() // the replacement cancelled the first stream
	cov2WaitFor(t, "first stream's end notice", func() bool { return len(cov2Messages(wire, "log_end")) == 1 })

	assert.True(t, cov2LogStreamRegistered("dup"), "the replacement is still registered after the first stream cleaned up")
	stopLogStream("dup")
	finished := make(chan struct{})
	go func() { second.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		cancelAllLogStreams()
		t.Fatal("the replacement stream could not be stopped")
	}
}

func TestCov2SplitCompleteUTF8(t *testing.T) {
	euro := []byte("\u20ac") // e2 82 ac
	out, rest := splitCompleteUTF8(nil, []byte("ab"))
	assert.Equal(t, "ab", out)
	assert.Empty(t, rest)

	out, rest = splitCompleteUTF8(nil, append([]byte("a"), euro[:2]...))
	assert.Equal(t, "a", out)
	assert.Equal(t, euro[:2], rest, "an incomplete character is held back")

	out, rest = splitCompleteUTF8(rest, euro[2:])
	assert.Equal(t, "\u20ac", out, "and completed by the next read")
	assert.Empty(t, rest)

	out, rest = splitCompleteUTF8(nil, euro[:1])
	assert.Empty(t, out)
	assert.Equal(t, euro[:1], rest)

	out, rest = splitCompleteUTF8(nil, []byte{'x', 0xff, 'y'})
	assert.Equal(t, "x\uFFFDy", out, "invalid bytes are replaced, never passed on")
	assert.Empty(t, rest)

	out, rest = splitCompleteUTF8(nil, nil)
	assert.Empty(t, out)
	assert.Nil(t, rest)

	out, rest = splitCompleteUTF8([]byte{0xf0, 0x9f}, []byte{0x98, 0x80})
	assert.Equal(t, "\U0001F600", out, "a four byte character split two and two")
	assert.Empty(t, rest)

	out, rest = splitCompleteUTF8(nil, []byte{0x80, 0x80, 0x80})
	assert.Equal(t, "\uFFFD", out, "stray continuation bytes are replaced and not held back forever")
	assert.Empty(t, rest)
}

func TestCov2HandleHubMessage_ExecResizeValidation(t *testing.T) {
	cov2ResetStreams(t)
	execDocker := cov2NewExecDaemon(t)
	cov2UseExecDaemon(t, execDocker)

	conn := &cov2ExecConn{}
	activeExecSessions.Lock()
	activeExecSessions.sessions["e1"] = activeExecSession{execID: "exec-1", conn: conn, cancel: func() {}}
	activeExecSessions.Unlock()

	handleHubMessage([]byte(`{"type":"exec_resize","exec_id":"e1","cols":120,"rows":40}`))
	handleHubMessage([]byte(`{"type":"exec_resize","exec_id":"e1","data":{"cols":80,"rows":24}}`))
	handleHubMessage([]byte(`{"type":"exec_resize","exec_id":"e1","cols":1001,"rows":40}`))
	handleHubMessage([]byte(`{"type":"exec_resize","exec_id":"e1","cols":100,"rows":501}`))
	handleHubMessage([]byte(`{"type":"exec_resize","exec_id":"e1","cols":-5,"rows":40}`))
	handleHubMessage([]byte(`{"type":"exec_resize","exec_id":"e1","data":"not an object"}`))
	handleHubMessage([]byte(`{"type":"exec_resize","exec_id":"ghost","cols":100,"rows":40}`))
	handleHubMessage([]byte(`not json at all`))

	assert.Equal(t, []string{"h=40&w=120", "h=24&w=80"}, execDocker.resizes(), "only sane dimensions for a live session reach the daemon, both wire formats work")

	handleHubMessage([]byte(`{"type":"exec_input","exec_id":"e1","data":"bHMK"}`))
	assert.Equal(t, "ls\n", conn.written(), "base64 data is decoded as bytes")
	handleHubMessage([]byte(`{"type":"exec_input","exec_id":"e1","data":"%%%"}`))
	assert.Equal(t, "ls\n", conn.written(), "undecodable input is dropped")

	handleHubMessage([]byte(`{"type":"exec_stop","exec_id":"e1"}`))
	assert.True(t, conn.isClosed())
	execDocker.reset()
	handleHubMessage([]byte(`{"type":"exec_resize","exec_id":"e1","cols":100,"rows":40}`))
	assert.Empty(t, execDocker.resizes(), "a stopped session is not resized")
}

func TestCov2ResizeExecSession_Guards(t *testing.T) {
	cov2ResetStreams(t)
	execDocker := cov2NewExecDaemon(t)
	cov2UseExecDaemon(t, execDocker)
	activeExecSessions.Lock()
	activeExecSessions.sessions["noid"] = activeExecSession{conn: &cov2ExecConn{}, cancel: func() {}}
	activeExecSessions.sessions["ok"] = activeExecSession{execID: "exec-1", conn: &cov2ExecConn{}, cancel: func() {}}
	activeExecSessions.Unlock()

	resizeExecSession("noid", 80, 24)
	resizeExecSession("ok", 0, 24)
	resizeExecSession("ok", 80, 0)
	resizeExecSession("missing", 80, 24)
	assert.Empty(t, execDocker.resizes())

	resizeExecSession("ok", 80, 24)
	assert.Equal(t, []string{"h=24&w=80"}, execDocker.resizes())

	spokeWriteMu.Lock()
	dockerClient = nil
	spokeWriteMu.Unlock()
	resizeExecSession("ok", 90, 30)
	assert.Len(t, execDocker.resizes(), 1, "without a Docker client nothing is attempted")
}

// cov2ExecConn is a terminal connection the test can inspect.
type cov2ExecConn struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	closed bool
}

func (c *cov2ExecConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}
func (c *cov2ExecConn) Close() error { c.mu.Lock(); c.closed = true; c.mu.Unlock(); return nil }
func (c *cov2ExecConn) written() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}
func (c *cov2ExecConn) isClosed() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.closed }

// cov2ExecDaemon is a Docker daemon over real TCP, because attaching to an exec
// session hijacks the connection and cannot go through a fake RoundTripper.
type cov2ExecDaemon struct {
	srv *httptest.Server

	mu        sync.Mutex
	resizeQ   []string
	createErr bool
	attachErr bool
	created   []string // exec ids handed out
	execCount int
	script    func(conn net.Conn) // runs after the upgrade; nil closes at once
	input     chan []byte
}

func cov2NewExecDaemon(t *testing.T) *cov2ExecDaemon {
	t.Helper()
	d := &cov2ExecDaemon{input: make(chan []byte, 16)}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/v1.41")
		_, _ = io.Copy(io.Discard, r.Body)
		d.mu.Lock()
		defer d.mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(path, "/json"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Id":"web-full","Name":"/web","Config":{"Image":"nginx:1.27"}}`))
		case strings.HasSuffix(path, "/exec") && r.Method == http.MethodPost:
			if d.createErr {
				http.Error(w, `{"message":"nope"}`, http.StatusInternalServerError)
				return
			}
			d.execCount++
			id := "exec-" + string(rune('0'+d.execCount))
			d.created = append(d.created, id)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Id":"` + id + `"}`))
		case strings.HasSuffix(path, "/resize"):
			d.resizeQ = append(d.resizeQ, r.URL.RawQuery)
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(path, "/start"):
			if d.attachErr {
				http.Error(w, `{"message":"no"}`, http.StatusInternalServerError)
				return
			}
			script := d.script
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			_, _ = rw.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			_ = rw.Flush()
			go func() {
				defer conn.Close()
				go func() {
					buf := make([]byte, 1024)
					for {
						n, err := conn.Read(buf)
						if n > 0 {
							d.input <- append([]byte(nil), buf[:n]...)
						}
						if err != nil {
							return
						}
					}
				}()
				if script != nil {
					script(conn)
				}
			}()
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(d.srv.Close)
	return d
}

func (d *cov2ExecDaemon) resizes() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.resizeQ...)
}

func (d *cov2ExecDaemon) reset() {
	d.mu.Lock()
	d.resizeQ = nil
	d.mu.Unlock()
}

func (d *cov2ExecDaemon) setScript(fn func(net.Conn)) {
	d.mu.Lock()
	d.script = fn
	d.mu.Unlock()
}

// cov2UseExecDaemon points the spoke at d and gives it a recording hub connection.
func cov2UseExecDaemon(t *testing.T, d *cov2ExecDaemon) *wireWSConn {
	t.Helper()
	wire := spokeHarness(t, &fakeDocker{})
	cli, err := client.New(client.WithHost("tcp://"+d.srv.Listener.Addr().String()), client.WithAPIVersion("1.41"))
	require.NoError(t, err)
	spokeWriteMu.Lock()
	dockerClient = cli
	spokeWriteMu.Unlock()
	return wire
}

func cov2ExecOutput(wire *wireWSConn) (out string, errs []string) {
	for _, m := range cov2Messages(wire, "exec_output") {
		var msg execStreamMessage
		_ = json.Unmarshal(m.Data, &msg)
		out += msg.Data
	}
	for _, m := range cov2Messages(wire, "exec_error") {
		var msg execStreamMessage
		_ = json.Unmarshal(m.Data, &msg)
		errs = append(errs, msg.Error)
	}
	return
}

func cov2ExecRegistered(id string) bool {
	activeExecSessions.Lock()
	defer activeExecSessions.Unlock()
	_, ok := activeExecSessions.sessions[id]
	return ok
}

func TestCov2HandleExecSession_RelaysOutputAndBufferedInput(t *testing.T) {
	cov2ResetStreams(t)
	d := cov2NewExecDaemon(t)
	wire := cov2UseExecDaemon(t, d)
	d.setScript(func(conn net.Conn) {
		// "e-acute" is split across two writes: the terminal must see it whole.
		_, _ = conn.Write([]byte("h\xc3"))
		time.Sleep(5 * time.Millisecond)
		_, _ = conn.Write([]byte("\xa9llo"))
		time.Sleep(5 * time.Millisecond)
		_, _ = conn.Write([]byte("\xe2\x82")) // truncated character at the very end
	})

	writeExecInput("term", []byte("ls\n")) // typed before the shell was attached
	handleExecSession("term", "web", "/bin/sh")

	out, errs := cov2ExecOutput(wire)
	assert.Equal(t, "h\u00e9llo\uFFFD", out, "characters are never split, and a truncated one is replaced rather than lost")
	assert.Empty(t, errs, "a clean end of the shell is not an error")
	assert.Len(t, messagesOfType(wire, "exec_end"), 1)
	select {
	case got := <-d.input:
		assert.Equal(t, "ls\n", string(got), "input typed early reaches the shell first")
	case <-time.After(2 * time.Second):
		t.Fatal("the buffered input was never delivered")
	}
	assert.False(t, cov2ExecRegistered("term"), "the session is gone once the shell exits")
	activeExecSessions.Lock()
	assert.Empty(t, activeExecSessions.pending["term"])
	activeExecSessions.Unlock()

	spokeAuditLog.Lock()
	defer spokeAuditLog.Unlock()
	require.NotEmpty(t, spokeAuditLog.pending)
	last := spokeAuditLog.pending[len(spokeAuditLog.pending)-1]
	assert.Equal(t, "Success", last.Status)
	assert.Contains(t, last.Message, "/bin/sh")
}

func TestCov2HandleExecSession_InputResizeAndStopWhileRunning(t *testing.T) {
	cov2ResetStreams(t)
	d := cov2NewExecDaemon(t)
	wire := cov2UseExecDaemon(t, d)
	release := make(chan struct{})
	d.setScript(func(conn net.Conn) { <-release })
	defer close(release)

	done := make(chan struct{})
	go func() { defer close(done); handleExecSession("live", "web", "/bin/bash") }()
	cov2WaitFor(t, "the session", func() bool { return cov2ExecRegistered("live") })

	writeExecInput("live", []byte("pwd\n"))
	select {
	case got := <-d.input:
		assert.Equal(t, "pwd\n", string(got))
	case <-time.After(2 * time.Second):
		t.Fatal("input never reached the shell")
	}
	resizeExecSession("live", 132, 43)
	assert.Equal(t, []string{"h=43&w=132"}, d.resizes())

	stopExecSession("live")
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("stopping the session did not end it")
	}
	_, errs := cov2ExecOutput(wire)
	assert.Empty(t, errs, "a stop requested by the hub is not reported as a failure")
	assert.Len(t, messagesOfType(wire, "exec_end"), 1)
	assert.False(t, cov2ExecRegistered("live"))
}

func TestCov2HandleExecSession_LostConnectionIsReported(t *testing.T) {
	cov2ResetStreams(t)
	d := cov2NewExecDaemon(t)
	wire := cov2UseExecDaemon(t, d)
	d.setScript(func(conn net.Conn) {
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0) // closing now resets the connection
		}
	})

	handleExecSession("reset", "web", "/bin/ash")

	_, errs := cov2ExecOutput(wire)
	assert.Equal(t, []string{"Remote terminal session ended unexpectedly"}, errs)
	assert.Len(t, messagesOfType(wire, "exec_end"), 1)
}

func TestCov2HandleExecSession_Failures(t *testing.T) {
	cov2ResetStreams(t)
	d := cov2NewExecDaemon(t)
	wire := cov2UseExecDaemon(t, d)
	failure := func() string {
		_, errs := cov2ExecOutput(wire)
		require.NotEmpty(t, errs)
		return errs[len(errs)-1]
	}

	d.mu.Lock()
	d.createErr = true
	d.mu.Unlock()
	handleExecSession("x1", "web", "/bin/sh")
	assert.Equal(t, "Failed to create terminal session", failure())

	d.mu.Lock()
	d.createErr, d.attachErr = false, true
	d.mu.Unlock()
	handleExecSession("x2", "web", "/bin/sh")
	assert.Equal(t, "Failed to attach terminal session", failure())

	handleExecSession("x3", "web", "/bin/zsh")
	assert.Equal(t, "Invalid shell", failure())
	handleExecSession("x4", "web; reboot", "/bin/sh")
	assert.Equal(t, "Remote terminal is unavailable", failure())

	before := len(wire.sent)
	handleExecSession("", "web", "/bin/sh")
	assert.Len(t, wire.sent, before, "a request without an id gets no answer")
	assert.Len(t, messagesOfType(wire, "exec_end"), 4, "every failure ends the session on the hub side")
	assert.Empty(t, messagesOfType(wire, "exec_output"))

	spokeAuditLog.Lock()
	defer spokeAuditLog.Unlock()
	var statuses []string
	for _, e := range spokeAuditLog.pending {
		statuses = append(statuses, e.Status)
	}
	assert.Equal(t, []string{"Failed", "Failed"}, statuses, "create and attach failures are audited, malformed requests are not")
}

// A second exec_start with an id that is already open replaces the first
// session; ending the first must not deregister the second.
func TestCov2HandleExecSession_ReplacedSessionStaysReachable(t *testing.T) {
	cov2ResetStreams(t)
	d := cov2NewExecDaemon(t)
	cov2UseExecDaemon(t, d)
	release := make(chan struct{})
	d.setScript(func(conn net.Conn) { <-release })

	firstDone, secondDone := make(chan struct{}), make(chan struct{})
	go func() { defer close(firstDone); handleExecSession("dup", "web", "/bin/sh") }()
	cov2WaitFor(t, "first session", func() bool { return cov2ExecRegistered("dup") })
	go func() { defer close(secondDone); handleExecSession("dup", "web", "/bin/sh") }()

	select {
	case <-firstDone:
	case <-time.After(3 * time.Second):
		t.Fatal("the replaced session did not end")
	}
	assert.True(t, cov2ExecRegistered("dup"), "the replacement is still registered")
	activeExecSessions.Lock()
	assert.Equal(t, "exec-2", activeExecSessions.sessions["dup"].execID)
	activeExecSessions.Unlock()

	stopExecSession("dup")
	close(release)
	select {
	case <-secondDone:
	case <-time.After(3 * time.Second):
		t.Fatal("the replacement session could not be stopped")
	}
}

func TestCov2CancelAllSessionsAndStreams(t *testing.T) {
	cov2ResetStreams(t)
	cancelled := 0
	conn1, conn2 := &cov2ExecConn{}, &cov2ExecConn{}
	activeExecSessions.Lock()
	activeExecSessions.sessions["a"] = activeExecSession{conn: conn1, cancel: func() { cancelled++ }}
	activeExecSessions.sessions["b"] = activeExecSession{conn: conn2, cancel: func() { cancelled++ }}
	activeExecSessions.pending["c"] = [][]byte{[]byte("typed")}
	activeExecSessions.Unlock()
	logCancelled := 0
	activeLogStreams.Lock()
	activeLogStreams.cancels["l1"] = func() { logCancelled++ }
	activeLogStreams.cancels["l2"] = func() { logCancelled++ }
	activeLogStreams.Unlock()

	cancelAllExecSessions()
	cancelAllLogStreams()

	assert.Equal(t, 2, cancelled)
	assert.True(t, conn1.isClosed() && conn2.isClosed(), "every terminal connection is closed")
	assert.Equal(t, 2, logCancelled)
	activeExecSessions.Lock()
	assert.Empty(t, activeExecSessions.sessions)
	assert.Empty(t, activeExecSessions.pending, "early input of sessions that never attached is dropped")
	activeExecSessions.Unlock()
	activeLogStreams.Lock()
	assert.Empty(t, activeLogStreams.cancels)
	activeLogStreams.Unlock()
	cancelAllExecSessions() // idempotent
	assert.Equal(t, 2, cancelled)
}

func cov2Messages(wire *wireWSConn, kind string) []sentMessage {
	spokeWriteMu.Lock()
	defer spokeWriteMu.Unlock()
	return messagesOfType(wire, kind)
}
