package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/gorilla/websocket"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// covWSServer serves the full router over a real listener and dials a
// WebSocket path as the named user.
type covWSServer struct {
	env *covPlatEnv
	srv *httptest.Server
}

func covWSStart(t *testing.T, env *covPlatEnv) *covWSServer {
	t.Helper()
	initWSUpgrader()
	origCheck := upgrader.CheckOrigin
	upgrader.CheckOrigin = func(*http.Request) bool { return true }
	var wg sync.WaitGroup
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wg.Add(1)
		defer wg.Done()
		env.e.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		srv.Close()
		wg.Wait()
		upgrader.CheckOrigin = origCheck
	})
	return &covWSServer{env: env, srv: srv}
}

func (w *covWSServer) dial(who, path string) (*websocket.Conn, *http.Response, error) {
	header := http.Header{}
	if who != "" {
		header.Set("Authorization", "Bearer "+w.env.tokens[who])
	}
	return websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(w.srv.URL, "http")+path, header)
}

// firstMessage reads one text frame from a freshly opened connection.
func covWSFirstMessage(t *testing.T, conn *websocket.Conn) string {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, msg, err := conn.ReadMessage()
	require.NoError(t, err)
	return string(msg)
}

func covWSSetShell(t *testing.T, allow bool) {
	t.Helper()
	prev := AllowShell
	AllowShell = allow
	t.Cleanup(func() { AllowShell = prev })
}

func TestCovWS_LogsAndShellOnAHubSpoke(t *testing.T) {
	env := covPlatNewEnv(t, covMainInspectDocker().client(t))
	env.addUser("shell", false, map[string]interface{}{"can_shell": true, "allowed_containers": "^remote$"})
	env.addUser("shellweb", false, map[string]interface{}{"can_shell": true, "allowed_containers": "^web$"})
	patternGeneration.Add(1)
	covWSSetShell(t, true)
	covMainHub(t, map[string]bool{"shell": true, "logs_history": true})
	ws := covWSStart(t, env)

	reject := func(who, path string, want int, contains string) {
		t.Helper()
		conn, resp, err := ws.dial(who, path)
		if conn != nil {
			conn.Close()
		}
		require.Error(t, err, who+" "+path)
		require.NotNil(t, resp, who+" "+path)
		defer resp.Body.Close()
		assert.Equal(t, want, resp.StatusCode, who+" "+path)
		if contains != "" {
			buf := make([]byte, 512)
			n, _ := resp.Body.Read(buf)
			assert.Contains(t, string(buf[:n]), contains, who+" "+path)
		}
	}

	t.Run("logs: remote container authorisation happens before any upgrade", func(t *testing.T) {
		reject("", "/ws/logs/remote-id", http.StatusUnauthorized, "missing token")
		reject("ghost", "/ws/logs/remote-id", http.StatusUnauthorized, "")
		reject("plain", "/ws/logs/remote-id", http.StatusForbidden, "Access Denied")
		reject("admin", "/ws/logs/bad%20id", http.StatusBadRequest, "Invalid container ID format")
		orig := excludedContainerNames
		excludedContainerNames = []string{"remote"}
		reject("health", "/ws/logs/remote-id", http.StatusNotFound, "")
		excludedContainerNames = orig
	})

	t.Run("logs: an authorised user on a disconnected spoke is told so", func(t *testing.T) {
		conn, resp, err := ws.dial("admin", "/ws/logs/remote-id")
		require.NoError(t, err)
		defer resp.Body.Close()
		defer conn.Close()
		assert.Contains(t, covWSFirstMessage(t, conn), "Remote spoke is not connected")
	})

	t.Run("shell: remote container authorisation", func(t *testing.T) {
		reject("", "/ws/shell/remote-id", http.StatusUnauthorized, "missing token")
		reject("plain", "/ws/shell/remote-id", http.StatusForbidden, "Shell access is not permitted")
		reject("deleter", "/ws/shell/remote-id", http.StatusForbidden, "Shell access is not permitted")
		reject("shellweb", "/ws/shell/remote-id", http.StatusForbidden, "Access Denied")
		reject("shell", "/ws/shell/lhremote-id", http.StatusNotFound, "")
		reject("shell", "/ws/shell/bad%20id", http.StatusBadRequest, "Invalid container ID format")
		reject("shell", "/ws/shell/remote-id?shell=/bin/evil", http.StatusBadRequest, "Invalid shell")
		reject("shell", "/ws/shell/remote-id?shell=sh%3Bid", http.StatusBadRequest, "Invalid shell")

		orig := excludedContainerNames
		excludedContainerNames = []string{"remote"}
		reject("shell", "/ws/shell/remote-id", http.StatusNotFound, "")
		excludedContainerNames = orig

		covWSSetShell(t, false)
		reject("admin", "/ws/shell/remote-id", http.StatusForbidden, "Shell access is disabled")
	})

	t.Run("shell: the spoke must advertise the shell capability", func(t *testing.T) {
		covMainHub(t, map[string]bool{"logs_history": true})
		reject("shell", "/ws/shell/remote-id", http.StatusServiceUnavailable, "Spoke upgrade required")
	})

	t.Run("shell: a disconnected spoke is reported over the socket, a bad upgrade is a 400", func(t *testing.T) {
		covMainHub(t, map[string]bool{"shell": true})
		conn, resp, err := ws.dial("shell", "/ws/shell/remote-id?shell=/bin/bash")
		require.NoError(t, err)
		defer resp.Body.Close()
		defer conn.Close()
		assert.Contains(t, covWSFirstMessage(t, conn), "Remote spoke is not connected")

		rec := env.doWithHeader("GET", "/ws/shell/remote-id", map[string]string{"Authorization": "Bearer " + env.tokens["shell"]})
		assert.Equal(t, http.StatusBadRequest, rec.Code, "a plain HTTP request cannot open a terminal")
	})
}

// covWSFakeDaemon is a loopback Docker API that implements just enough of exec
// (create, hijacked start, resize) to run the terminal bridge end to end.
type covWSFakeDaemon struct {
	resized chan string
	started chan struct{}
}

func covWSStartDaemon(t *testing.T) (*client.Client, *covWSFakeDaemon) {
	t.Helper()
	d := &covWSFakeDaemon{resized: make(chan string, 4), started: make(chan struct{}, 1)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case strings.HasSuffix(path, "/containers/c1/json"):
			_, _ = w.Write([]byte(`{"Id":"c1","Name":"/target","Config":{"Image":"alpine","Tty":true},"State":{"Running":true}}`))
		case strings.HasSuffix(path, "/containers/c1/exec"):
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"exec-1"}`))
		case strings.HasSuffix(path, "/exec/exec-1/resize"):
			d.resized <- r.URL.RawQuery
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(path, "/exec/exec-1/start"):
			_, _ = io.Copy(io.Discard, r.Body)
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			// A multi-byte character split across two writes must reach the browser intact.
			_, _ = rw.Write([]byte("h\xc3"))
			_ = rw.Flush()
			_, _ = rw.Write([]byte("\xa9llo"))
			_ = rw.Flush()
			d.started <- struct{}{}
			buf := make([]byte, 256)
			for {
				n, err := rw.Read(buf)
				if n > 0 {
					_, _ = rw.WriteString("echo:" + string(buf[:n]))
					_ = rw.Flush()
				}
				if err != nil {
					return
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	cli, err := client.New(client.WithHost("tcp://"+srv.Listener.Addr().String()), client.WithAPIVersion("1.41"))
	require.NoError(t, err)
	return cli, d
}

func TestCovWS_ShellBridgesTheTerminalEndToEnd(t *testing.T) {
	cli, daemon := covWSStartDaemon(t)
	env := covPlatNewEnv(t, cli)
	env.addUser("shell", false, map[string]interface{}{"can_shell": true, "allowed_containers": ".*"})
	patternGeneration.Add(1)
	covWSSetShell(t, true)
	ws := covWSStart(t, env)

	conn, resp, err := ws.dial("shell", "/ws/shell/c1?shell=/bin/bash")
	require.NoError(t, err)
	defer resp.Body.Close()
	defer conn.Close()

	var greeting string
	for !strings.Contains(greeting, "héllo") {
		greeting += covWSFirstMessage(t, conn)
	}
	assert.Equal(t, "héllo", greeting, "UTF-8 split across reads arrives whole")

	require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte("ls\n")))
	var echoed string
	for !strings.Contains(echoed, "echo:ls") {
		echoed += covWSFirstMessage(t, conn)
	}

	require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"resize","cols":100,"rows":30}`)))
	select {
	case q := <-daemon.resized:
		assert.Contains(t, q, "h=30")
		assert.Contains(t, q, "w=100")
	case <-time.After(3 * time.Second):
		t.Fatal("the resize control frame was not forwarded to the container")
	}

	var opened db.AuditLog
	require.NoError(t, db.GormDB.Where("resource = ?", "Container:target").First(&opened).Error)
	assert.Equal(t, env.users["shell"].Username, opened.Username)
	assert.Contains(t, opened.Message, "/bin/bash", "the chosen shell is audited")
	var sessions int64
	db.GormDB.Model(&ShellSession{}).Where("container_name = ?", "target").Count(&sessions)
	assert.EqualValues(t, 1, sessions)
}
