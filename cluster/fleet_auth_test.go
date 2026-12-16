package cluster

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

const testSharedToken = "shared-hub-token"

func TestSpokeAuth_PerNodeTokenLifecycle(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	e := newHubEcho(testSharedToken)

	token, rec, err := CreateNodeToken("edge-1", "rack 4", "admin")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(token, "lhn_"))
	assert.Len(t, token, len("lhn_")+64, "a 256-bit token")
	assert.Equal(t, token[:12], rec.Prefix)

	var stored NodeToken
	require.NoError(t, db.GormDB.First(&stored, rec.ID).Error)
	assert.NotContains(t, stored.TokenHash, token, "only a hash is stored")
	assert.Len(t, stored.TokenHash, 64)
	encoded, _ := json.Marshal(stored)
	assert.NotContains(t, string(encoded), stored.TokenHash, "the hash never leaves through JSON")
	assert.NotContains(t, string(encoded), token)

	// A valid token for its own node connects, and the connection is marked as
	// authenticated with a node token.
	var method string
	ws := &mockWSConn{onRead: func() { method = ConnectionAuth("edge-1") }}
	useUpgrader(t, ws)
	assert.Equal(t, http.StatusOK, handshake(e, "?node_id=edge-1", token, "").Code)
	assert.Equal(t, AuthNodeToken, method)
	require.NoError(t, db.GormDB.First(&stored, rec.ID).Error)
	require.NotNil(t, stored.LastUsedAt, "first use is recorded")

	// The same token cannot claim another node's identity.
	assert.Equal(t, http.StatusUnauthorized, handshake(e, "?node_id=edge-2", token, "").Code)

	// A second active token for the node is refused until the first is revoked.
	_, _, err = CreateNodeToken("edge-1", "", "admin")
	assert.ErrorIs(t, err, ErrTokenExists)

	// Revoked tokens stop working immediately.
	_, removed, err := RevokeNodeToken(rec.ID)
	require.NoError(t, err)
	assert.False(t, removed)
	assert.Equal(t, http.StatusUnauthorized, handshake(e, "?node_id=edge-1", token, "").Code)

	// Re-issuing replaces the old token; only the new one works.
	fresh, reissued, err := CreateNodeToken("edge-1", "replacement", "admin")
	require.NoError(t, err)
	assert.Equal(t, rec.ID, reissued.ID, "the node keeps its row")
	assert.Nil(t, reissued.RevokedAt)
	assert.Nil(t, reissued.LastUsedAt)
	assert.Equal(t, http.StatusUnauthorized, handshake(e, "?node_id=edge-1", token, "").Code)
	assert.Equal(t, http.StatusOK, handshake(e, "?node_id=edge-1", fresh, "").Code)

	// Revoking a revoked token removes the record.
	_, _, err = RevokeNodeToken(rec.ID)
	require.NoError(t, err)
	_, removed, err = RevokeNodeToken(rec.ID)
	require.NoError(t, err)
	assert.True(t, removed)
	_, _, err = RevokeNodeToken(rec.ID)
	assert.ErrorIs(t, err, ErrTokenNotFound)
}

func TestSpokeAuth_RevokingCutsTheLiveConnection(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	e := newHubEcho(testSharedToken)
	token, rec, err := CreateNodeToken("edge-live", "", "admin")
	require.NoError(t, err)

	ws := &mockWSConn{}
	ws.onRead = func() {
		_, _, err := RevokeNodeToken(rec.ID)
		assert.NoError(t, err)
		assert.True(t, ws.closed, "the node's connection is closed when its token is revoked")
	}
	useUpgrader(t, ws)
	assert.Equal(t, http.StatusOK, handshake(e, "?node_id=edge-live", token, "").Code)
}

func TestSpokeAuth_LegacySharedTokenStillWorks(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	e := newHubEcho(testSharedToken)

	var method string
	useUpgrader(t, &mockWSConn{onRead: func() { method = ConnectionAuth("old-spoke") }})
	assert.Equal(t, http.StatusOK, handshake(e, "?node_id=old-spoke", testSharedToken, "").Code)
	assert.Equal(t, AuthShared, method)

	// The pre-header protocol (token in the query string) is still honoured for it.
	assert.Equal(t, http.StatusOK, handshake(e, "?node_id=older-spoke&token="+testSharedToken, "", "").Code)

	assert.Equal(t, http.StatusUnauthorized, handshake(e, "?node_id=old-spoke", "not-the-token", "").Code)
}

func TestSpokeAuth_RequireNodeTokens(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	t.Setenv("HUB_REQUIRE_NODE_TOKENS", "true")
	e := newHubEcho(testSharedToken)
	token, _, err := CreateNodeToken("strict-1", "", "admin")
	require.NoError(t, err)
	useUpgrader(t, &mockWSConn{})

	assert.Equal(t, http.StatusUnauthorized, handshake(e, "?node_id=strict-1", testSharedToken, "").Code, "the shared token is refused")
	assert.Equal(t, http.StatusUnauthorized, handshake(e, "?node_id=nobody", testSharedToken, "").Code)
	assert.Equal(t, http.StatusUnauthorized, handshake(e, "", testSharedToken, "").Code, "no node id: still just a failed authentication")
	assert.Equal(t, http.StatusOK, handshake(e, "?node_id=strict-1", token, "").Code)
	assert.True(t, RequireNodeTokens())
}

func TestSpokeAuth_NodeTokensAreHeaderOnly(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	e := newHubEcho(testSharedToken)
	token, _, err := CreateNodeToken("edge-q", "", "admin")
	require.NoError(t, err)
	useUpgrader(t, &mockWSConn{})
	assert.Equal(t, http.StatusUnauthorized, handshake(e, "?node_id=edge-q&token="+token, "", "").Code, "tokens in URLs end up in proxy logs")
	assert.Equal(t, http.StatusOK, handshake(e, "?node_id=edge-q", token, "").Code)
}

func TestSpokeAuth_EnrolledNodeNoLongerAcceptsTheSharedToken(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	e := newHubEcho(testSharedToken)
	token, _, err := CreateNodeToken("pinned-1", "", "admin")
	require.NoError(t, err)
	useUpgrader(t, &mockWSConn{})

	// Until the node has used its own token the shared one still gets it in:
	// enrolling is a no-downtime migration.
	assert.Equal(t, http.StatusOK, handshake(e, "?node_id=pinned-1", testSharedToken, "").Code)
	assert.Equal(t, http.StatusOK, handshake(e, "?node_id=pinned-1", token, "").Code)
	// From then on the shared token can no longer impersonate or evict it.
	assert.Equal(t, http.StatusUnauthorized, handshake(e, "?node_id=pinned-1", testSharedToken, "").Code)
	// Other nodes are unaffected.
	assert.Equal(t, http.StatusOK, handshake(e, "?node_id=unenrolled", testSharedToken, "").Code)
}

func TestSpokeAuth_FailedAttemptsAreRateLimitedAndAudited(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	e := newHubEcho(testSharedToken)
	useUpgrader(t, &mockWSConn{})
	const attacker = "203.0.113.9:5555"

	for i := 0; i < defaultAuthLimiter.max; i++ {
		rec := handshake(e, fmt.Sprintf("?node_id=victim-%d", i), "wrong-token-123", attacker)
		require.Equal(t, http.StatusUnauthorized, rec.Code, "attempt %d", i)
	}
	rec := handshake(e, "?node_id=victim-x", "wrong-token-123", attacker)
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.NotEmpty(t, rec.Header().Get("Retry-After"))
	// The block applies before the credential is even looked at.
	assert.Equal(t, http.StatusTooManyRequests, handshake(e, "?node_id=victim-x", testSharedToken, attacker).Code)
	// Another address is not affected.
	assert.Equal(t, http.StatusOK, handshake(e, "?node_id=fine", testSharedToken, "198.51.100.1:1000").Code)

	rows := auditRows(t)
	require.NotEmpty(t, rows)
	assert.LessOrEqual(t, len(rows), authAuditPerWindow+1, "a flood must not become a database flood")
	blocked := 0
	for _, row := range rows {
		assert.Equal(t, "SPOKE_AUTH", row.Action)
		assert.NotContains(t, row.Message, "wrong-token-123", "credentials are never written to the audit trail")
		assert.Contains(t, row.Message, "203.0.113.9")
		if row.Status == "Blocked" {
			blocked++
		}
	}
	assert.Equal(t, 1, blocked)
}

func TestSpokeAuth_AuditEntriesAreSanitised(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	e := newHubEcho(testSharedToken)
	assert.Equal(t, http.StatusUnauthorized, handshake(e, "?node_id=evil%0Aforged%20line", "nope", "").Code)
	rows := auditRows(t)
	require.Len(t, rows, 1)
	assert.NotContains(t, rows[0].Resource, "\n")
	assert.NotContains(t, rows[0].NodeID, "\n")
}

func TestSpokeAuth_RejectsOddNodeIDs(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	e := newHubEcho(testSharedToken)
	useUpgrader(t, &mockWSConn{})

	bad := []string{"a%20b", "..%2Fx", "x%2Fy", "-leading", "%C3%BCn%C3%AF", strings.Repeat("a", 64), "node%0Aid", "a%3Bb", "a%26b", "%3Cscript%3E"}
	for i, id := range bad {
		addr := fmt.Sprintf("198.51.100.%d:4000", i+1) // keep each probe under the per-address failure limit
		assert.Equal(t, http.StatusBadRequest, handshake(e, "?node_id="+id, testSharedToken, addr).Code, "authenticated callers are told: %q", id)
		assert.Equal(t, http.StatusUnauthorized, handshake(e, "?node_id="+id, "wrong", addr).Code, "unauthenticated callers learn nothing: %q", id)
	}
	assert.Equal(t, http.StatusBadRequest, handshake(e, "", testSharedToken, "").Code)
	for _, id := range []string{"edge-1", "Edge_1.local", "a", strings.Repeat("a", 63), "ip-10-0-0-5.ec2.internal"} {
		assert.Equal(t, http.StatusOK, handshake(e, "?node_id="+id, testSharedToken, "").Code, id)
	}
}

func TestSpokeAuth_CannotRegisterAsTheHub(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	SetHubNodeID(func() string { return "hub-main" })
	t.Cleanup(func() { SetHubNodeID(func() string { return "" }) })
	e := newHubEcho(testSharedToken)
	useUpgrader(t, &mockWSConn{})

	for _, id := range []string{"hub-main", "HUB-MAIN", "local", "LOCAL"} {
		assert.Equal(t, http.StatusConflict, handshake(e, "?node_id="+id, testSharedToken, "").Code, id)
		_, _, err := CreateNodeToken(id, "", "admin")
		assert.ErrorIs(t, err, ErrReservedNodeName, id)
	}
	GlobalHub.RLock()
	defer GlobalHub.RUnlock()
	assert.Empty(t, GlobalHub.Spokes)
}

func TestCreateNodeToken_Validation(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	for _, name := range []string{"", " ", "a b", "../etc", strings.Repeat("x", 64), "x/y", "-x"} {
		_, _, err := CreateNodeToken(name, "", "admin")
		assert.ErrorIs(t, err, ErrInvalidNodeName, "%q", name)
	}
	_, _, err := CreateNodeToken("ok-node", strings.Repeat("n", maxNodeNoteLen+1), "admin")
	assert.ErrorIs(t, err, ErrNoteTooLong)
	_, _, err = CreateNodeToken("ok-node", strings.Repeat("n", maxNodeNoteLen), "admin")
	assert.NoError(t, err)
	tokens, err := ListNodeTokens()
	require.NoError(t, err)
	require.Len(t, tokens, 1)
	assert.Equal(t, "ok-node", tokens[0].NodeName)
}

func TestSpokeAuth_FailsClosedWhenTheTokenStoreIsUnavailable(t *testing.T) {
	handle := newFleetDB(t)
	freshHub(t)
	e := newHubEcho(testSharedToken)
	token, _, err := CreateNodeToken("edge-db", "", "admin")
	require.NoError(t, err)
	require.NoError(t, handle.Migrator().DropTable(&NodeToken{}))
	useUpgrader(t, &mockWSConn{})

	// Neither credential is accepted while the store cannot be consulted: falling
	// back to the shared token would let a revoked or pinned node back in.
	assert.Equal(t, http.StatusServiceUnavailable, handshake(e, "?node_id=edge-db", token, "").Code)
	assert.Equal(t, http.StatusServiceUnavailable, handshake(e, "?node_id=edge-db", testSharedToken, "").Code)
}

func TestSpokeAuth_RegistryCapacityIsBounded(t *testing.T) {
	newFleetDB(t)
	freshHub(t)
	registry := reg()
	registry.load()
	registry.mu.Lock()
	for i := 0; i < maxRegisteredNodes; i++ {
		id := fmt.Sprintf("n%d", i)
		registry.nodes[id] = &NodeInfo{ID: id, Labels: map[string]string{}}
	}
	registry.mu.Unlock()
	e := newHubEcho(testSharedToken)
	useUpgrader(t, &mockWSConn{})

	assert.Equal(t, http.StatusServiceUnavailable, handshake(e, "?node_id=one-too-many", testSharedToken, "").Code)
	assert.Equal(t, http.StatusOK, handshake(e, "?node_id=n7", testSharedToken, "").Code, "a node the hub already knows can still connect")
}

func TestAuthLimiter_WindowExpiresAndIsBounded(t *testing.T) {
	limiter := newAuthLimiter(3, 50*time.Millisecond)
	for i := 0; i < 3; i++ {
		blocked, _ := limiter.blocked("10.0.0.1")
		assert.False(t, blocked)
		limiter.fail("10.0.0.1")
	}
	blocked, wait := limiter.blocked("10.0.0.1")
	assert.True(t, blocked)
	assert.Greater(t, wait, time.Duration(0))
	time.Sleep(70 * time.Millisecond)
	blocked, _ = limiter.blocked("10.0.0.1")
	assert.False(t, blocked, "the block lifts when the window has passed")

	for i := 0; i < authLimiterMaxKeys+10; i++ {
		limiter.fail(fmt.Sprintf("10.1.%d.%d", i/250, i%250))
	}
	limiter.mu.Lock()
	assert.LessOrEqual(t, len(limiter.failures), authLimiterMaxKeys+1, "the tracking table cannot grow without bound")
	limiter.mu.Unlock()
}

func TestSecretEqual(t *testing.T) {
	assert.True(t, secretEqual("abc", "abc"))
	assert.False(t, secretEqual("abc", "abd"))
	assert.False(t, secretEqual("abc", "abcd"))
	assert.False(t, secretEqual("", "abc"))
	assert.True(t, secretEqual("", ""))
}
