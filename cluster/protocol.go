package cluster

import (
	"math/rand"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// Protocol notes
//
// The hub/spoke protocol is a stream of JSON envelopes {"type", "data", ...}
// over one WebSocket. Newer behaviour is always negotiated, never assumed:
//
//   - a spoke announces what it supports in its "capabilities" message;
//   - a hub that understands the newer protocol answers with a "hello" that
//     lists its own capabilities, and a spoke only uses a newer message type
//     (inventory hashes, audit forwarding, live stats) after seeing it;
//   - unknown message types are ignored by both sides, so an old hub or spoke
//     simply never sees the new ones.
const (
	protocolVersion = 2

	defaultHubReadLimit   int64 = 16 << 20 // inventory messages grow with the container count
	defaultSpokeReadLimit int64 = 4 << 20  // the hub only sends commands, requests and terminal input
	minReadLimit          int64 = 64 << 10
	maxReadLimit          int64 = 256 << 20
)

// Hub capabilities announced in the hello message.
const (
	hubCapInventoryHash = "inventory_hash"
	hubCapAudit         = "audit"
	hubCapLiveStats     = "live_stats"
)

var hubCapabilities = []string{hubCapInventoryHash, hubCapAudit, hubCapLiveStats}

// Heartbeat timing. Both sides ping and both arm a read deadline, because a
// half-open TCP connection (NAT timeout, pulled cable) is otherwise only found
// when the next write fails.
var (
	pingPeriod          = 25 * time.Second
	pongWait            = 75 * time.Second
	controlWriteTimeout = 5 * time.Second
)

// Reconnect backoff for spokes.
var (
	reconnectMaxInterval = 60 * time.Second
	stableConnection     = 30 * time.Second // a connection that lived this long resets the backoff
)

// Optional capabilities of a WSConn. The interface the protocol code uses is
// deliberately small so tests can fake it; real connections implement these.
type (
	readLimiter       interface{ SetReadLimit(int64) }
	readDeadliner     interface{ SetReadDeadline(time.Time) error }
	pongHandlerSetter interface{ SetPongHandler(func(string) error) }
	pingHandlerSetter interface{ SetPingHandler(func(string) error) }
	controlWriter     interface {
		WriteControl(int, []byte, time.Time) error
	}
)

// envBool reports whether an environment variable is set to a true value.
func envBool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// readLimitFromEnv returns the configured maximum WebSocket message size,
// clamped to a sane range so a typo cannot disable the protection.
func readLimitFromEnv(name string, def int64) int64 {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return def
	}
	if n < minReadLimit {
		return minReadLimit
	}
	if n > maxReadLimit {
		return maxReadLimit
	}
	return n
}

// hubReadLimit is the largest message the hub accepts from a spoke
// (HUB_MAX_MESSAGE_BYTES). A full container inventory is the biggest message.
func hubReadLimit() int64 { return readLimitFromEnv("HUB_MAX_MESSAGE_BYTES", defaultHubReadLimit) }

// spokeReadLimit is the largest message a spoke accepts from the hub
// (SPOKE_MAX_MESSAGE_BYTES).
func spokeReadLimit() int64 {
	return readLimitFromEnv("SPOKE_MAX_MESSAGE_BYTES", defaultSpokeReadLimit)
}

// applyReadLimit sets the per-message size cap when the connection supports it.
func applyReadLimit(ws WSConn, limit int64) {
	if l, ok := ws.(readLimiter); ok {
		l.SetReadLimit(limit)
	}
}

// startHeartbeat arms the liveness checks on one connection: a read deadline
// that every ping, pong and message pushes forward, and a goroutine that pings
// the peer. The returned function extends the deadline (call it after every
// received message); stop ends the pinger. Connections that cannot do control
// frames or deadlines (test fakes) get no-ops.
func startHeartbeat(ws WSConn) (extend func(), stop func()) {
	deadliner, canDeadline := ws.(readDeadliner)
	extend = func() {
		if canDeadline {
			_ = deadliner.SetReadDeadline(time.Now().Add(pongWait))
		}
	}
	extend()

	writer, canPing := ws.(controlWriter)
	if setter, ok := ws.(pongHandlerSetter); ok {
		setter.SetPongHandler(func(string) error { extend(); return nil })
	}
	if setter, ok := ws.(pingHandlerSetter); ok && canPing {
		setter.SetPingHandler(func(data string) error {
			extend()
			err := writer.WriteControl(websocket.PongMessage, []byte(data), time.Now().Add(controlWriteTimeout))
			if err == websocket.ErrCloseSent {
				return nil
			}
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return nil
			}
			return err
		})
	}

	done := make(chan struct{})
	if canPing {
		go func() {
			ticker := time.NewTicker(pingPeriod)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-ticker.C:
					if err := writer.WriteControl(websocket.PingMessage, nil, time.Now().Add(controlWriteTimeout)); err != nil {
						_ = ws.Close()
						return
					}
				}
			}
		}()
	}
	var once sync.Once
	return extend, func() { once.Do(func() { close(done) }) }
}

// reconnectDelay is how long a spoke waits before dial attempt number
// `attempt` (0-based): exponential from reconnectInterval up to
// reconnectMaxInterval, with +/-20% jitter so a hub restart does not make every
// spoke reconnect in the same instant.
func reconnectDelay(attempt int) time.Duration {
	base := reconnectInterval
	if base <= 0 {
		return 0
	}
	delay := base
	for i := 0; i < attempt && delay < reconnectMaxInterval; i++ {
		delay *= 2
	}
	if delay > reconnectMaxInterval && reconnectMaxInterval >= base {
		delay = reconnectMaxInterval
	}
	jitter := time.Duration((rand.Float64()*0.4 - 0.2) * float64(delay)) // #nosec G404 -- reconnect jitter, not security-sensitive
	return delay + jitter
}

// isLoopbackHost reports whether a URL host is this machine, where an
// unencrypted WebSocket never crosses a network.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// insecureHubURL reports whether the spoke would send its credential over an
// unencrypted WebSocket to a non-loopback host.
func insecureHubURL(hubURL string) bool {
	endpoint, err := url.Parse(strings.TrimSpace(hubURL))
	if err != nil {
		return false
	}
	switch strings.ToLower(endpoint.Scheme) {
	case "http", "ws":
		return !isLoopbackHost(endpoint.Hostname())
	}
	return false
}
