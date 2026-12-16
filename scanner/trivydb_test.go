package scanner

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const versionFixture = `{"Version":"0.58.0","VulnerabilityDB":{"Version":2,"NextUpdate":"2026-12-08T12:00:00.123456789Z","UpdatedAt":"2026-12-07T12:00:00.123456789Z","DownloadedAt":"2026-12-07T13:00:00Z"},"JavaDB":{"Version":1,"NextUpdate":"2026-12-09T00:00:00Z","UpdatedAt":"2026-12-08T00:00:00Z","DownloadedAt":"2026-12-08T01:00:00Z"}}`

func resetDBStateForTest(t *testing.T) {
	t.Helper()
	reset := func() {
		dbMu.Lock()
		dbCached, dbCachedAt, dbLastRefresh, dbLastAttempt = nil, time.Time{}, time.Time{}, time.Time{}
		dbMu.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

// useRealDBFuncs switches the database-metadata seams back to the real
// implementations (TestMain stubs them) for tests that drive them through the
// fake docker command.
func useRealDBFuncs(t *testing.T) {
	t.Helper()
	origEnsure, origInfo := EnsureTrivyDBFunc, trivyDBInfoFunc
	EnsureTrivyDBFunc, trivyDBInfoFunc = ensureTrivyDB, fetchTrivyDBInfo
	t.Cleanup(func() { EnsureTrivyDBFunc, trivyDBInfoFunc = origEnsure, origInfo })
}

func TestParseTrivyVersion(t *testing.T) {
	t.Run("database present", func(t *testing.T) {
		info, err := parseTrivyVersion([]byte(versionFixture))
		require.NoError(t, err)
		assert.Equal(t, 2, info.Version)
		assert.True(t, info.UpdatedAt.Equal(time.Date(2026, 12, 7, 12, 0, 0, 123456789, time.UTC)))
		assert.True(t, info.NextUpdate.Equal(time.Date(2026, 12, 8, 12, 0, 0, 123456789, time.UTC)))
		assert.True(t, info.DownloadedAt.Equal(time.Date(2026, 12, 7, 13, 0, 0, 0, time.UTC)))
	})
	t.Run("no database yet", func(t *testing.T) {
		_, err := parseTrivyVersion([]byte(`{"Version":"0.58.0"}`))
		assert.ErrorIs(t, err, errNoTrivyDB)
	})
	t.Run("database without a build time", func(t *testing.T) {
		_, err := parseTrivyVersion([]byte(`{"VulnerabilityDB":{"Version":2}}`))
		assert.ErrorIs(t, err, errNoTrivyDB)
	})
	t.Run("not json", func(t *testing.T) {
		_, err := parseTrivyVersion([]byte(`Version: 0.58.0`))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unreadable trivy version output")
	})
	t.Run("empty", func(t *testing.T) {
		_, err := parseTrivyVersion(nil)
		assert.Error(t, err)
	})
}

func TestEnsureTrivyDB_RefreshesOnceThenCaches(t *testing.T) {
	resetDBStateForTest(t)
	useRealDBFuncs(t)
	log := captureExec(t)
	t.Setenv("VERSION_JSON", versionFixture)

	info, err := EnsureTrivyDBFunc(context.Background())
	require.NoError(t, err)
	require.NotNil(t, info)
	assert.Equal(t, 2026, info.UpdatedAt.Year())

	calls := log.all()
	require.Len(t, calls, 3, "database refresh, Java database refresh, version")
	assert.Contains(t, calls[0], "--download-db-only")
	assert.Contains(t, calls[1], "--download-java-db-only")
	assert.Equal(t, []string{"version", "-f", "json"}, calls[2][len(calls[2])-3:])
	for _, c := range calls {
		assert.NotContains(t, strings.Join(c, " "), "docker.sock")
		assert.Equal(t, "ALL", optionValue(c, "--cap-drop"))
	}
	assert.Empty(t, optionValue(calls[0], "--network"), "only the refresh has network")
	assert.Empty(t, optionValue(calls[1], "--network"))
	assert.Equal(t, "none", optionValue(calls[2], "--network"))

	info2, err := EnsureTrivyDBFunc(context.Background())
	require.NoError(t, err)
	assert.Equal(t, info.UpdatedAt, info2.UpdatedAt)
	assert.Len(t, log.all(), 3, "a refresh inside the interval and a cached version cost no docker runs")
}

func TestEnsureTrivyDB_FailureIsNonFatalAndRetriesAreSpaced(t *testing.T) {
	resetDBStateForTest(t)
	useRealDBFuncs(t)
	log := captureExec(t)
	t.Setenv("FAIL_RUN", "1")

	info, err := EnsureTrivyDBFunc(context.Background())
	require.Error(t, err)
	assert.Nil(t, info)
	assert.Contains(t, err.Error(), "trivy database update failed")

	refreshes := func() int {
		n := 0
		for _, c := range log.all() {
			if strings.Contains(strings.Join(c, " "), "--download-db-only") {
				n++
			}
		}
		return n
	}
	assert.Equal(t, 1, refreshes())

	_, _ = EnsureTrivyDBFunc(context.Background())
	assert.Equal(t, 1, refreshes(), "an offline host is not hammered: the next attempt waits")

	dbMu.Lock()
	dbLastAttempt = time.Now().Add(-dbRetryInterval - time.Minute)
	dbMu.Unlock()
	_, _ = EnsureTrivyDBFunc(context.Background())
	assert.Equal(t, 2, refreshes(), "after the retry interval it tries again")
}

func TestEnsureTrivyDB_JavaDBFailureDoesNotFailTheRefresh(t *testing.T) {
	resetDBStateForTest(t)
	useRealDBFuncs(t)
	t.Setenv("VERSION_JSON", versionFixture)

	var n atomic.Int32
	orig := execCommandContext
	t.Cleanup(func() { execCommandContext = orig })
	execCommandContext = func(ctx context.Context, command string, args ...string) *exec.Cmd {
		cmd := mockExecCommandContext(ctx, command, args...)
		if strings.Contains(strings.Join(args, " "), "--download-java-db-only") {
			n.Add(1)
			cmd.Env = append(os.Environ(), "FAIL_RUN=1")
		}
		return cmd
	}

	info, err := EnsureTrivyDBFunc(context.Background())
	assert.NoError(t, err)
	assert.NotNil(t, info)
	assert.EqualValues(t, 1, n.Load())
}

func TestEnsureTrivyDB_HonoursCancellationWhileQueued(t *testing.T) {
	resetDBStateForTest(t)
	dbGate <- struct{}{}
	defer func() { <-dbGate }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := ensureTrivyDB(ctx)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestForceTrivyDBRefreshIgnoresTheInterval(t *testing.T) {
	resetDBStateForTest(t)
	useRealDBFuncs(t)
	log := captureExec(t)
	t.Setenv("VERSION_JSON", versionFixture)

	_, err := EnsureTrivyDBFunc(context.Background())
	require.NoError(t, err)
	before := len(log.all())

	_, err = forceTrivyDBRefresh(context.Background())
	require.NoError(t, err)
	assert.Greater(t, len(log.all()), before, "a forced refresh runs even though one just happened")
}

func TestCurrentTrivyDB_CachesAndExpires(t *testing.T) {
	resetDBStateForTest(t)
	orig := trivyDBInfoFunc
	t.Cleanup(func() { trivyDBInfoFunc = orig })
	var calls atomic.Int32
	want := &TrivyDBInfo{Version: 2, UpdatedAt: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)}
	trivyDBInfoFunc = func(context.Context) (*TrivyDBInfo, error) { calls.Add(1); c := *want; return &c, nil }

	for i := 0; i < 3; i++ {
		info, err := CurrentTrivyDB(context.Background())
		require.NoError(t, err)
		assert.True(t, info.UpdatedAt.Equal(want.UpdatedAt))
	}
	assert.EqualValues(t, 1, calls.Load())

	dbMu.Lock()
	dbCachedAt = time.Now().Add(-dbInfoTTL - time.Second)
	dbMu.Unlock()
	_, err := CurrentTrivyDB(context.Background())
	require.NoError(t, err)
	assert.EqualValues(t, 2, calls.Load())

	trivyDBInfoFunc = func(context.Context) (*TrivyDBInfo, error) { return nil, errNoTrivyDB }
	dbMu.Lock()
	dbCached = nil
	dbMu.Unlock()
	_, err = CurrentTrivyDB(context.Background())
	assert.ErrorIs(t, err, errNoTrivyDB)
}
