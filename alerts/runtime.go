package alerts

import "time"

// Wiring points. The engine lives in its own package and cannot import package
// main or the cluster hub, so what it needs from them is injected here (the
// root package and the hub set these from init() functions). Every default is
// safe for a standalone node and for tests.
var (
	// LocalNodeID names this node in the alert history.
	LocalNodeID = func() string { return "" }

	// SettingGetter and SecretGetter read channel settings from the feature
	// settings store. Credentials are only ever read through SecretGetter.
	SettingGetter = func(key, def string) string { return def }
	SecretGetter  = func(key string) string { return "" }

	// RemoteInventory lists the containers connected spokes last reported. It is
	// nil unless this node is a hub.
	RemoteInventory func() []RemoteContainer

	// NodeStatuses reports whether each known spoke is connected. It is nil
	// unless this node is a hub.
	NodeStatuses func() []NodeStatus
)

// Timings that tests shorten.
var (
	// IncidentWindow is both the rolling window in which alerts for one target
	// join the same incident and the quiet period after which an incident with
	// no new alert resolves itself.
	IncidentWindow = 30 * time.Minute

	// NodeOfflineGrace is how long a spoke must stay disconnected before it is
	// reported offline, so a reconnect during a hub or network blip is silent.
	NodeOfflineGrace = 90 * time.Second

	// DeliberateStopWindow is how long after a kill/stop request a container
	// exit still counts as the requested stop rather than a crash.
	DeliberateStopWindow = 10 * time.Second
)

// Event names the engine itself emits.
const (
	EventNodeOffline = "node_offline"
)

// RemoteContainer is one container a spoke reported to the hub.
type RemoteContainer struct {
	NodeID string
	ID     string
	Name   string
	Image  string
	State  string
	Status string
	Labels map[string]string
}

// NodeStatus is the hub's view of one spoke.
type NodeStatus struct {
	ID        string
	Connected bool
	LastSeen  time.Time
}

func localNodeID() string {
	if LocalNodeID == nil {
		return ""
	}
	return LocalNodeID()
}
