package cluster

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

func connectNode(t *testing.T, e *echo.Echo, nodeID, remoteAddr string, messages ...string) {
	t.Helper()
	conn := &mockWSConn{}
	for _, m := range messages {
		conn.readMsgs = append(conn.readMsgs, []byte(m))
		conn.readErrs = append(conn.readErrs, nil)
	}
	useUpgrader(t, conn)
	require.Equal(t, http.StatusOK, handshake(e, "?node_id="+nodeID, testSharedToken, remoteAddr).Code, nodeID)
}

func nodeRow(t *testing.T, name string) db.Node {
	t.Helper()
	var row db.Node
	require.NoError(t, db.GormDB.Where("name = ?", name).First(&row).Error)
	return row
}

func TestRegistry_NodesSurviveAHubRestart(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	e := newHubEcho(testSharedToken)

	var statusWhileConnected string
	conn := &mockWSConn{
		readMsgs: [][]byte{[]byte(`{"type":"capabilities","data":{"capabilities":["logs","shell"],"version":"2.0.1","policy":{"start":true,"stop":false}}}`)},
		readErrs: []error{nil},
	}
	conn.onRead = func() {
		if conn.readIdx == 1 {
			statusWhileConnected = nodeRow(t, "alpha").Status
		}
	}
	useUpgrader(t, conn)
	require.Equal(t, http.StatusOK, handshake(e, "?node_id=alpha", testSharedToken, "192.0.2.77:4000").Code)
	connectNode(t, e, "beta", "192.0.2.78:4000")
	assert.Equal(t, "online", statusWhileConnected)

	patch, err := UpdateNode("alpha", NodePatch{
		Labels:      &map[string]string{"env": "prod", "region": "eu-west"},
		Maintenance: boolPtr(true),
		DisplayName: strPtr("Alpha DC"),
	})
	require.NoError(t, err)
	assert.Equal(t, "2.0.1", patch.Version)
	assert.True(t, patch.Maintenance)

	// Both nodes are offline now, and the database has what the hub knew.
	row := nodeRow(t, "alpha")
	assert.Equal(t, "offline", row.Status)
	assert.Equal(t, "2.0.1", row.Version)
	assert.Equal(t, "192.0.2.77", row.LastIP)
	assert.Equal(t, AuthShared, row.AuthMethod)
	assert.True(t, row.Maintenance)
	assert.NotNil(t, row.LastSeenAt)
	var labels map[string]string
	require.NoError(t, json.Unmarshal([]byte(row.Labels), &labels))
	assert.Equal(t, map[string]string{"env": "prod", "region": "eu-west"}, labels)

	// "Restart": a hub with an empty memory loads the registry from the database.
	freshHub(t)
	assert.Empty(t, SnapshotSpokes(), "nothing is known before the registry is loaded")
	LoadRegistry()
	nodes := SnapshotSpokes()
	require.Len(t, nodes, 2)
	alpha, beta := nodes[0], nodes[1]
	assert.Equal(t, "alpha", alpha.ID)
	assert.False(t, alpha.Connected, "an offline node stays visible")
	assert.WithinDuration(t, time.Now(), alpha.LastSeen, time.Minute, "with its last-seen time")
	assert.Equal(t, "2.0.1", alpha.Version)
	assert.Equal(t, "Alpha DC", alpha.DisplayName)
	assert.Equal(t, map[string]string{"env": "prod", "region": "eu-west"}, alpha.Labels)
	assert.True(t, alpha.Maintenance)
	assert.Equal(t, "192.0.2.77", alpha.LastIP)
	assert.Equal(t, "beta", beta.ID)
	assert.False(t, beta.Maintenance)
	assert.Empty(t, beta.Labels)

	assert.True(t, NodeInMaintenance("alpha"))
	assert.False(t, NodeInMaintenance("beta"))
	assert.False(t, NodeInMaintenance("never-heard-of-it"))
	assert.False(t, NodeInMaintenance(""))
	assert.Equal(t, map[string]string{"env": "prod", "region": "eu-west"}, NodeLabels("alpha"))
	assert.Empty(t, NodeLabels("unknown"))
}

func strPtr(s string) *string { return &s }

func TestRegistry_MaintenanceFlagSurvivesReconnects(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	e := newHubEcho(testSharedToken)
	connectNode(t, e, "gamma", "192.0.2.5:1")
	_, err := UpdateNode("gamma", NodePatch{Maintenance: boolPtr(true)})
	require.NoError(t, err)
	connectNode(t, e, "gamma", "192.0.2.5:2")
	assert.True(t, NodeInMaintenance("gamma"), "reconnecting does not clear operator state")
	assert.Equal(t, "192.0.2.5", nodeRow(t, "gamma").LastIP)
}

func TestRegistry_UpdateNodeValidation(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	connectNode(t, newHubEcho(testSharedToken), "delta", "192.0.2.9:1")

	_, err := UpdateNode("ghost", NodePatch{Maintenance: boolPtr(true)})
	assert.ErrorIs(t, err, ErrNodeNotFound)
	_, err = UpdateNode("../etc", NodePatch{Maintenance: boolPtr(true)})
	assert.ErrorIs(t, err, ErrInvalidNodeName)

	tooMany := map[string]string{}
	for i := 0; i <= maxNodeLabels; i++ {
		tooMany[fmt.Sprintf("k%d", i)] = "v"
	}
	bad := []map[string]string{
		tooMany,
		{"bad key": "v"},
		{"": "v"},
		{"-lead": "v"},
		{strings.Repeat("k", 41): "v"},
		{"k": "has space"},
		{"k": "<script>"},
		{"k": strings.Repeat("v", 64)},
		{"k": "a=b"},
	}
	for _, labels := range bad {
		labels := labels
		_, err := UpdateNode("delta", NodePatch{Labels: &labels})
		assert.Error(t, err, "%v", labels)
	}
	for _, name := range []string{strings.Repeat("n", maxDisplayNameLen+1), "two\nlines", "tab\there"} {
		name := name
		_, err := UpdateNode("delta", NodePatch{DisplayName: &name})
		assert.Error(t, err, "%q", name)
	}

	// A partial update changes only what it names.
	good := map[string]string{"env": "dev", "empty-value-ok": ""}
	_, err = UpdateNode("delta", NodePatch{Labels: &good})
	require.NoError(t, err)
	info, err := UpdateNode("delta", NodePatch{Maintenance: boolPtr(true)})
	require.NoError(t, err)
	assert.Equal(t, good, info.Labels, "labels are untouched by a maintenance toggle")
	assert.True(t, info.Maintenance)
}

func TestRegistry_ForgetAndPrune(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	e := newHubEcho(testSharedToken)
	connectNode(t, e, "live", "192.0.2.1:1")
	connectNode(t, e, "stale", "192.0.2.2:1")
	connectNode(t, e, "stale-maint", "192.0.2.3:1")
	connectNode(t, e, "stale-token", "192.0.2.4:1")
	connectNode(t, e, "recent", "192.0.2.5:1")

	_, _, err := CreateNodeToken("stale-token", "", "admin")
	require.NoError(t, err)
	_, err = UpdateNode("stale-maint", NodePatch{Maintenance: boolPtr(true)})
	require.NoError(t, err)
	old := time.Now().Add(-100 * 24 * time.Hour)
	for _, name := range []string{"stale", "stale-maint", "stale-token"} {
		require.NoError(t, db.GormDB.Model(&db.Node{}).Where("name = ?", name).Update("last_seen_at", old).Error)
	}

	// A connected node cannot be forgotten.
	GlobalHub.Lock()
	GlobalHub.Spokes["live"] = &mockWSConn{}
	GlobalHub.Unlock()
	assert.ErrorIs(t, ForgetNode("live"), ErrNodeConnected)
	assert.ErrorIs(t, ForgetNode("never-existed"), ErrNodeNotFound)
	assert.ErrorIs(t, ForgetNode("../x"), ErrInvalidNodeName)

	assert.Equal(t, 1, pruneRegistry(time.Now().Add(-90*24*time.Hour)), "only the node nobody needs any more is pruned")
	var names []string
	for _, n := range KnownNodes() {
		names = append(names, n.ID)
	}
	assert.Equal(t, []string{"live", "recent", "stale-maint", "stale-token"}, names)
	var count int64
	db.GormDB.Model(&db.Node{}).Where("name = ?", "stale").Count(&count)
	assert.Zero(t, count, "the database row goes too")

	require.NoError(t, ForgetNode("recent"))
	for _, n := range SnapshotSpokes() {
		assert.NotEqual(t, "recent", n.ID)
	}
}

func TestRegistry_LastSeenWritesAreThrottled(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	connectNode(t, newHubEcho(testSharedToken), "epsilon", "192.0.2.6:1")
	before := nodeRow(t, "epsilon").LastSeenAt
	require.NotNil(t, before)

	// A message a moment after the connection does not cost a database write...
	GlobalHub.Lock()
	GlobalHub.Spokes["epsilon"] = &mockWSConn{}
	GlobalHub.SpokeLastSeen["epsilon"] = before.Add(2 * time.Second)
	GlobalHub.Unlock()
	persistSeen()
	assert.True(t, nodeRow(t, "epsilon").LastSeenAt.Equal(*before))

	// ...until the last write is old enough.
	GlobalHub.Lock()
	GlobalHub.SpokeLastSeen["epsilon"] = before.Add(2 * lastSeenPersistGap)
	GlobalHub.Unlock()
	persistSeen()
	assert.True(t, nodeRow(t, "epsilon").LastSeenAt.After(*before))
	assert.True(t, KnownNodes()[0].LastSeenAt.After(*before))
}

func TestLabelSelectors(t *testing.T) {
	labels := map[string]string{"env": "prod", "region": "eu", "canary": ""}
	tests := []struct {
		selector string
		matches  bool
		invalid  bool
	}{
		{"", true, false},
		{"env=prod", true, false},
		{"env=prod,region=eu", true, false},
		{"env=prod, region=eu", true, false},
		{"env=prod,region=us", false, false},
		{"env!=dev", true, false},
		{"env!=prod", false, false},
		{"canary", true, false},
		{"missing", false, false},
		{"missing!=x", true, false},
		{"canary=", true, false},
		{"=x", false, true},
		{"a=b=c", false, true},
		{"env=pr od", false, true},
		{"en v=prod", false, true},
		{"env=prod,", false, true},
		{strings.Repeat("a,", maxNodeLabels+1), false, true},
	}
	for _, tc := range tests {
		sel, err := ParseLabelSelector(tc.selector)
		if tc.invalid {
			assert.Error(t, err, "%q", tc.selector)
			continue
		}
		require.NoError(t, err, "%q", tc.selector)
		assert.Equal(t, tc.matches, sel.Matches(labels), "%q", tc.selector)
		assert.Equal(t, tc.selector == "", sel.Empty())
	}
}
