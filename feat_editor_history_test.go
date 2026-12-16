package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSpecRevisions_AreSealedPrunedAndFollowTheName(t *testing.T) {
	newEditorEnv(t)
	prevSeal, prevOpen := sealSecret, openSecret
	t.Cleanup(func() { sealSecret, openSecret = prevSeal, prevOpen })
	sealSecret = func(p string) (string, error) { return "sealed:" + p, nil }
	openSecret = func(s string) (string, error) { return strings.TrimPrefix(s, "sealed:"), nil }

	spec := baseSpec()
	id, err := saveSpecRevision("web", revisionApply, "  first\nedit  ", mcpAdmin, "admin", spec, []Change{{Path: "image", Kind: changeChanged, Risk: riskMedium, Old: "SECRET-OLD", New: "SECRET-NEW"}})
	require.NoError(t, err)

	var row ContainerSpecRevision
	require.NoError(t, db.GormDB.First(&row, id).Error)
	assert.True(t, strings.HasPrefix(row.SpecSealed, "sealed:"), "the spec goes through the sealer")
	assert.Equal(t, "first edit", row.Note, "notes are trimmed and lose control characters")
	assert.NotContains(t, row.ChangesJSON, "SECRET", "history keeps where something changed, not what")

	loaded, rev, err := loadSpecRevision(id, "web")
	require.NoError(t, err)
	assert.Equal(t, spec, loaded, "the real values (including secrets) come back for a revert")
	assert.Equal(t, "admin", rev.ActorName)

	views, err := listSpecRevisions("web")
	require.NoError(t, err)
	require.Len(t, views, 1)
	assert.Equal(t, []changeSummary{{Path: "image", Kind: changeChanged, Risk: riskMedium}}, views[0].Changes)

	_, _, err = loadSpecRevision(id, "db")
	assert.ErrorIs(t, err, errRevisionNotFound, "a revision of another container is reported as missing")
	_, _, err = loadSpecRevision(id+99, "web")
	assert.ErrorIs(t, err, errRevisionNotFound)

	for i := 0; i < maxRevisionsPerContainer+7; i++ {
		_, err := saveSpecRevision("web", revisionApply, fmt.Sprintf("n%d", i), mcpAdmin, "admin", spec, nil)
		require.NoError(t, err)
	}
	assert.EqualValues(t, maxRevisionsPerContainer, countSpecRevisions("web"), "only the newest 20 are kept")
	views, _ = listSpecRevisions("web")
	assert.Equal(t, fmt.Sprintf("n%d", maxRevisionsPerContainer+6), views[0].Note, "newest first")
	_, err = saveSpecRevision("db", revisionApply, "other", mcpAdmin, "admin", spec, nil)
	require.NoError(t, err)
	assert.EqualValues(t, maxRevisionsPerContainer, countSpecRevisions("web"), "pruning one container leaves the others alone")

	moveSpecRevisions("web", "frontend")
	assert.EqualValues(t, 0, countSpecRevisions("web"))
	assert.EqualValues(t, maxRevisionsPerContainer, countSpecRevisions("frontend"))
	moveSpecRevisions("", "x")
	moveSpecRevisions("frontend", "frontend")
	assert.EqualValues(t, maxRevisionsPerContainer, countSpecRevisions("frontend"))
}

func TestSpecRevisions_OldRowsExpireAndSealingFailureStoresNothing(t *testing.T) {
	newEditorEnv(t)
	old := ContainerSpecRevision{ContainerName: "ghost", Kind: revisionApply, SpecSealed: "{}", CreatedAt: time.Now().Add(-revisionRetention - time.Hour)}
	require.NoError(t, db.GormDB.Create(&old).Error)
	_, err := saveSpecRevision("web", revisionApply, "", mcpAdmin, "admin", baseSpec(), nil)
	require.NoError(t, err)
	assert.EqualValues(t, 0, countSpecRevisions("ghost"), "revisions past the retention period are pruned")

	prevSeal := sealSecret
	t.Cleanup(func() { sealSecret = prevSeal })
	sealSecret = func(string) (string, error) { return "", fmt.Errorf("vault is locked") }
	before := countSpecRevisions("web")
	_, err = saveSpecRevision("web", revisionApply, "", mcpAdmin, "admin", baseSpec(), nil)
	require.Error(t, err)
	assert.Equal(t, before, countSpecRevisions("web"), "a spec is never stored unsealed")
}

func TestCleanNote(t *testing.T) {
	assert.Equal(t, "a b", cleanNote("a\r\nb"))
	assert.Equal(t, "", cleanNote("   "))
	long := cleanNote(strings.Repeat("é", 600))
	assert.LessOrEqual(t, len(long), maxNoteLength)
	assert.True(t, strings.HasSuffix(long, "é"), "truncation never splits a character")
}

func TestPendingSpecs_AreBoundedExpiringAndUnguessable(t *testing.T) {
	ref := putPendingSpec(pendingSpec{UserID: 7, Container: "web", Spec: baseSpec(), Kind: revisionApply})
	assert.Len(t, ref, 64, "references are 256 random bits")
	p, ok := peekPendingSpec(ref)
	require.True(t, ok)
	assert.Equal(t, 7, p.UserID)
	_, ok = peekPendingSpec(ref)
	assert.True(t, ok, "peeking does not consume the reference: a dry run may precede the real one")
	dropPendingSpec(ref)
	_, ok = peekPendingSpec(ref)
	assert.False(t, ok)
	_, ok = peekPendingSpec("0000")
	assert.False(t, ok)

	expired := putPendingSpec(pendingSpec{UserID: 7, Container: "web"})
	pendingSpecs.Lock()
	e := pendingSpecs.m[expired]
	e.Expires = time.Now().Add(-time.Second)
	pendingSpecs.m[expired] = e
	pendingSpecs.Unlock()
	_, ok = peekPendingSpec(expired)
	assert.False(t, ok, "references expire")

	for i := 0; i < maxPendingSpecs+50; i++ {
		putPendingSpec(pendingSpec{UserID: i})
	}
	pendingSpecs.Lock()
	n := len(pendingSpecs.m)
	pendingSpecs.Unlock()
	assert.LessOrEqual(t, n, maxPendingSpecs, "the store cannot be grown without limit")
}

func TestTryLockEdit(t *testing.T) {
	release, ok := tryLockEdit("c1")
	require.True(t, ok)
	_, again := tryLockEdit("c1")
	assert.False(t, again, "a second edit of the same container is refused")
	other, ok := tryLockEdit("c2")
	assert.True(t, ok)
	other()
	release()
	release2, ok := tryLockEdit("c1")
	assert.True(t, ok, "released locks can be taken again")
	release2()

	var wg sync.WaitGroup
	var mu sync.Mutex
	winners := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rel, ok := tryLockEdit("race"); ok {
				mu.Lock()
				winners++
				mu.Unlock()
				time.Sleep(5 * time.Millisecond)
				rel()
			}
		}()
	}
	wg.Wait()
	assert.GreaterOrEqual(t, winners, 1)
}

// ─── the health gate ─────────────────────────────────────────────────────────

func healthEnv(t *testing.T) (*editorEnv, string) {
	env := newEditorEnv(t)
	return env, env.fd.byName("db").ID
}

func TestWaitForHealthy(t *testing.T) {
	ctx := context.Background()

	t.Run("a container without a healthcheck must stay running for the stable window", func(t *testing.T) {
		env, id := healthEnv(t)
		health, err := waitForHealthy(ctx, env.cli, id, 5*time.Second)
		assert.NoError(t, err)
		assert.Empty(t, health)
	})

	t.Run("a crash right after start is caught", func(t *testing.T) {
		env, id := healthEnv(t)
		go func() {
			time.Sleep(3 * time.Millisecond)
			env.fd.mu.Lock()
			c := env.fd.containers[id]
			c.State = &container.State{Status: container.StateExited, ExitCode: 137, Error: "oom"}
			env.fd.mu.Unlock()
		}()
		prev := healthStableWindow
		healthStableWindow = time.Second
		t.Cleanup(func() { healthStableWindow = prev })
		_, err := waitForHealthy(ctx, env.cli, id, 5*time.Second)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exit code 137")
		assert.Contains(t, err.Error(), "oom")
	})

	t.Run("a restart loop is not healthy", func(t *testing.T) {
		env, id := healthEnv(t)
		env.fd.mu.Lock()
		env.fd.containers[id].RestartCount = 2
		env.fd.mu.Unlock()
		_, err := waitForHealthy(ctx, env.cli, id, time.Second)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "restarting")
	})

	withHealthcheck := func(t *testing.T, status container.HealthStatus, output string) (*editorEnv, string) {
		env, id := healthEnv(t)
		env.fd.mu.Lock()
		c := env.fd.containers[id]
		c.Config.Healthcheck = &container.HealthConfig{Test: []string{"CMD", "true"}}
		c.State.Health = &container.Health{Status: status, Log: []*container.HealthcheckResult{{Output: output}}}
		env.fd.mu.Unlock()
		return env, id
	}

	t.Run("healthy", func(t *testing.T) {
		env, id := withHealthcheck(t, container.Healthy, "")
		_, err := waitForHealthy(ctx, env.cli, id, time.Second)
		assert.NoError(t, err)
	})
	t.Run("unhealthy reports the probe output separately from the error", func(t *testing.T) {
		env, id := withHealthcheck(t, container.Unhealthy, "curl: (7) Failed\n to connect")
		out, err := waitForHealthy(ctx, env.cli, id, time.Second)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unhealthy")
		assert.NotContains(t, err.Error(), "curl", "probe output can hold anything; it travels only in the result")
		assert.Equal(t, "curl: (7) Failed to connect", out)
	})
	t.Run("still starting at the deadline", func(t *testing.T) {
		env, id := withHealthcheck(t, container.Starting, "")
		_, err := waitForHealthy(ctx, env.cli, id, 30*time.Millisecond)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "did not become healthy within")
	})
	t.Run("a cancelled context stops waiting", func(t *testing.T) {
		env, id := withHealthcheck(t, container.Starting, "")
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		_, err := waitForHealthy(cctx, env.cli, id, time.Minute)
		assert.Error(t, err)
	})
	t.Run("an unknown container", func(t *testing.T) {
		env, _ := healthEnv(t)
		_, err := waitForHealthy(ctx, env.cli, fakeID(999), time.Second)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "could not be inspected")
	})
}

func TestHasHealthcheck(t *testing.T) {
	assert.False(t, hasHealthcheck(nil))
	assert.False(t, hasHealthcheck(&container.Config{}))
	assert.False(t, hasHealthcheck(&container.Config{Healthcheck: &container.HealthConfig{Test: []string{"NONE"}}}))
	assert.False(t, hasHealthcheck(&container.Config{Healthcheck: &container.HealthConfig{Interval: time.Second}}), "an inherited command means the image's; only an explicit test counts here")
	assert.True(t, hasHealthcheck(&container.Config{Healthcheck: &container.HealthConfig{Test: []string{"CMD", "true"}}}))
}

func TestImageRepoAndIPOverlap(t *testing.T) {
	for in, want := range map[string]string{
		"nginx": "nginx", "nginx:1.25": "nginx", "reg.io:5000/a/b:1": "reg.io:5000/a/b", "reg.io:5000/a/b": "reg.io:5000/a/b",
		"a/b@sha256:abc": "a/b", "a/b:1@sha256:abc": "a/b",
	} {
		assert.Equal(t, want, imageRepo(in), in)
	}
	assert.True(t, ipsOverlap("", "10.0.0.1"))
	assert.True(t, ipsOverlap("0.0.0.0", "10.0.0.1"))
	assert.True(t, ipsOverlap("10.0.0.1", "10.0.0.1"))
	assert.False(t, ipsOverlap("10.0.0.1", "10.0.0.2"))
	assert.False(t, ipsOverlap("127.0.0.1", "::1"))
	assert.True(t, isNotFoundErr(fmt.Errorf("Error response from daemon: No such image: x")))
	assert.False(t, isNotFoundErr(fmt.Errorf("connection refused")))
	assert.False(t, isNotFoundErr(nil))
}

func TestRecreateOptions(t *testing.T) {
	opts, err := recreateOptions(map[string]string{"spec_ref": "r", "health_timeout": "90", "accept_anonymous_volume_loss": "true"})
	require.NoError(t, err)
	assert.Equal(t, 90*time.Second, opts.HealthTimeout)
	assert.True(t, opts.AcceptAnonymousLoss)
	assert.False(t, opts.ForceRecreate, "a prepared change may be applied in place")

	opts, err = recreateOptions(map[string]string{})
	require.NoError(t, err)
	assert.True(t, opts.ForceRecreate, "without a prepared change the operation recreates with the current configuration")
	assert.Equal(t, defaultHealthTimeout, opts.HealthTimeout)

	opts, _ = recreateOptions(map[string]string{"spec_ref": "r", "mode": "recreate"})
	assert.True(t, opts.ForceRecreate)

	for _, bad := range []map[string]string{{"health_timeout": "0"}, {"health_timeout": "601"}, {"health_timeout": "abc"}, {"stop_timeout": "-1"}, {"stop_timeout": "601"}} {
		_, err := recreateOptions(bad)
		assert.Error(t, err, "%v", bad)
	}
}

func TestEditorStatusMapping(t *testing.T) {
	mk := func(status string, data map[string]interface{}) *RunReport {
		r := &RunReport{Result: OpResult{Data: data}}
		r.Run.Status = status
		return r
	}
	tests := []struct {
		name   string
		report *RunReport
		err    error
		code   int
		word   string
	}{
		{"applied", mk(RunSucceeded, map[string]interface{}{"status": "applied"}), nil, http.StatusOK, "applied"},
		{"no data", mk(RunSucceeded, nil), nil, http.StatusOK, "applied"},
		{"noop", mk(RunSucceeded, map[string]interface{}{"status": "noop"}), nil, http.StatusOK, "noop"},
		{"dry run", mk(RunDryRun, nil), nil, http.StatusOK, "dry_run"},
		{"blocked", mk(RunBlocked, nil), nil, http.StatusConflict, "blocked"},
		{"rolled back", mk(RunFailed, map[string]interface{}{"status": outcomeRolledBack}), fmt.Errorf("x"), http.StatusUnprocessableEntity, outcomeRolledBack},
		{"rollback failed", mk(RunFailed, map[string]interface{}{"status": outcomeRollbackFailed}), fmt.Errorf("x"), http.StatusInternalServerError, outcomeRollbackFailed},
		{"nothing changed", mk(RunFailed, map[string]interface{}{"status": outcomeFailed}), fmt.Errorf("x"), http.StatusUnprocessableEntity, "failed"},
		{"busy", mk(RunFailed, nil), errEditInProgress, http.StatusConflict, "failed"},
		{"invalid parameters", mk(RunFailed, nil), fmt.Errorf("%w: x", ErrInvalidParams), http.StatusBadRequest, "failed"},
		{"unknown failure", mk(RunFailed, nil), fmt.Errorf("boom"), http.StatusInternalServerError, "failed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, word := editorRunStatus(tc.report, tc.err)
			assert.Equal(t, tc.code, code)
			assert.Equal(t, tc.word, word)
		})
	}
	denied := mk(RunDenied, nil)
	denied.Denial = &accessError{Status: http.StatusNotImplemented}
	code, word := editorRunStatus(denied, nil)
	assert.Equal(t, http.StatusNotImplemented, code)
	assert.Equal(t, "denied", word)
}
