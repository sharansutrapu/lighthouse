package cluster

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v4"
)

// hubConnHandlers counts spoke connection handlers still running, including the
// disconnect bookkeeping they do after the socket closes. Tests wait on it
// before restoring process-wide state so that work cannot race with the reset.
var hubConnHandlers sync.WaitGroup

// presentedToken extracts the credential from a handshake. The query-string
// form is the pre-header protocol kept so a hub can be upgraded before its
// spokes; it is only honoured for the legacy shared token.
func presentedToken(c echo.Context) (token string, fromQuery bool) {
	token = strings.TrimSpace(strings.TrimPrefix(c.Request().Header.Get("Authorization"), "Bearer "))
	if token == "" {
		return strings.TrimSpace(c.QueryParam("token")), true
	}
	return token, false
}

func spokeConnectHandler(hubToken string) echo.HandlerFunc {
	return func(c echo.Context) error {
		hubConnHandlers.Add(1)
		defer hubConnHandlers.Done()
		ip := c.RealIP()
		if blocked, wait := defaultAuthLimiter.blocked(ip); blocked {
			c.Response().Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
			return c.String(http.StatusTooManyRequests, "Too many failed authentication attempts")
		}
		token, fromQuery := presentedToken(c)
		nodeID := strings.TrimSpace(c.QueryParam("node_id"))

		if !ValidNodeID(nodeID) {
			// Only a caller that proves it holds the shared token is told what is
			// wrong with its node id; anyone else just fails authentication.
			if sharedTokenValid(token, hubToken) {
				if nodeID == "" {
					return c.String(http.StatusBadRequest, "node_id required")
				}
				return c.String(http.StatusBadRequest, "invalid node_id")
			}
			recordAuthFailure(ip, nodeID, "no valid credential presented")
			return c.String(http.StatusUnauthorized, "Invalid token")
		}
		auth, fail := authenticateSpoke(nodeID, token, fromQuery, hubToken)
		if fail != nil {
			recordAuthFailure(ip, nodeID, fail.reason)
			if fail.unavailable {
				return c.String(http.StatusServiceUnavailable, "Temporarily unavailable")
			}
			return c.String(http.StatusUnauthorized, "Invalid token")
		}
		if ReservedNodeID(nodeID) {
			writeAuditEvent(nodeID, "hub", "SPOKE_AUTH", "Node:"+nodeID, "Failed", "a spoke tried to register under the hub's own node id", time.Now())
			return c.String(http.StatusConflict, "node_id is reserved")
		}
		if !registryAdmit(nodeID) {
			return c.String(http.StatusServiceUnavailable, "Node registry is full")
		}

		ws, err := upgraderFunc(c.Response(), c.Request())
		if err != nil {
			return err
		}
		defer ws.Close()
		applyReadLimit(ws, hubReadLimit())
		extend, stopHeartbeat := startHeartbeat(ws)
		defer stopHeartbeat()

		if auth.method == AuthShared {
			log.Printf("[Hub] WARNING: node %s authenticated with the shared HUB_TOKEN. Enrol a per-node token (Nodes page) and set HUB_REQUIRE_NODE_TOKENS=true to stop accepting the shared one.", nodeID)
		} else {
			touchNodeToken(auth.tokenID, ip)
		}

		GlobalHub.Lock()
		previousWS := GlobalHub.Spokes[nodeID]
		var supersededRequests []chan RPCResponse
		var supersededStreams []WSConn
		if previousWS != nil && previousWS != ws {
			supersededStreams = GlobalHub.detachStreamsLocked(nodeID)
			for requestID, requestNodeID := range GlobalHub.PendingRequestNodes {
				if requestNodeID == nodeID {
					supersededRequests = append(supersededRequests, GlobalHub.PendingRequests[requestID])
					delete(GlobalHub.PendingRequests, requestID)
					delete(GlobalHub.PendingRequestNodes, requestID)
				}
			}
		}
		GlobalHub.Spokes[nodeID] = ws
		GlobalHub.SpokeLastSeen[nodeID] = time.Now()
		delete(GlobalHub.SpokeCapabilities, nodeID)
		GlobalHub.Unlock()
		if previousWS != nil && previousWS != ws {
			_ = previousWS.Close()
		}
		for _, stream := range supersededStreams {
			_ = stream.Close()
		}
		for _, responseChan := range supersededRequests {
			select {
			case responseChan <- RPCResponse{Error: "spoke reconnected"}:
			default:
			}
		}

		log.Printf("[Hub] Spoke %s connected", nodeID)
		registryNoteConnect(nodeID, ip, auth)
		forgetInventory(nodeID)
		hydrateLiveStats(nodeID)
		sendHello(nodeID)

		for {
			_, msg, err := ws.ReadMessage()
			if err != nil {
				if errors.Is(err, websocket.ErrReadLimit) {
					log.Printf("[Hub] Spoke %s sent a message above the %d byte limit; dropping the connection", nodeID, hubReadLimit())
					writeAuditEvent(nodeID, "hub", "SPOKE_PROTOCOL", "Node:"+nodeID, "Failed", "message exceeded the size limit; connection dropped", time.Now())
				}
				log.Printf("[Hub] Spoke %s disconnected: %v", nodeID, err)
				var pending []chan RPCResponse
				var streams []WSConn
				current := false
				GlobalHub.Lock()
				if GlobalHub.Spokes[nodeID] == ws {
					current = true
					streams = GlobalHub.detachStreamsLocked(nodeID)
					delete(GlobalHub.Spokes, nodeID)
					delete(GlobalHub.SpokeContainers, nodeID)
					GlobalHub.SpokeLastSeen[nodeID] = time.Now()
					for requestID, requestNodeID := range GlobalHub.PendingRequestNodes {
						if requestNodeID == nodeID {
							pending = append(pending, GlobalHub.PendingRequests[requestID])
							delete(GlobalHub.PendingRequests, requestID)
							delete(GlobalHub.PendingRequestNodes, requestID)
						}
					}
				}
				GlobalHub.Unlock()
				for _, stream := range streams {
					_ = stream.Close()
				}
				for _, responseChan := range pending {
					select {
					case responseChan <- RPCResponse{Error: "spoke disconnected"}:
					default:
					}
				}
				if current {
					registryNoteDisconnect(nodeID)
					forgetNodeStats(nodeID)
					forgetInventory(nodeID)
				}
				break
			}
			extend()
			GlobalHub.RLock()
			current := GlobalHub.Spokes[nodeID]
			GlobalHub.RUnlock()
			if current != ws {
				break
			}
			safeHandleSpokeMessage(nodeID, msg)
		}
		return nil
	}
}

// safeHandleSpokeMessage keeps a malformed message from taking the node's
// connection state down with it: a panic is logged and the message dropped.
func safeHandleSpokeMessage(nodeID string, msg []byte) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[Hub] dropped a message from spoke %s that crashed its handler: %v", nodeID, r)
		}
	}()
	handleSpokeMessage(nodeID, msg)
}

// sendHello tells a freshly connected spoke what this hub understands. A spoke
// only uses the newer message types after it has seen this; an older hub never
// sends it, which is how a newer spoke knows to stay with the legacy protocol.
func sendHello(nodeID string) {
	_ = writeToSpoke(nodeID, map[string]interface{}{
		"type": "hello",
		"data": map[string]interface{}{
			"protocol_version":  protocolVersion,
			"capabilities":      hubCapabilities,
			"max_message_bytes": hubReadLimit(),
		},
	})
}
