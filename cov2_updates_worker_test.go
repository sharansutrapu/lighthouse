package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cov2UpdatesFakeRegistry answers digest checks from a table and records calls.
type cov2UpdatesFakeRegistry struct {
	mu      sync.Mutex
	results map[string]updatesRegistryResult
	errs    map[string]error
	calls   []string
}

func (f *cov2UpdatesFakeRegistry) CheckDigest(_ context.Context, ref string) (updatesRegistryResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, ref)
	if err := f.errs[ref]; err != nil {
		return updatesRegistryResult{}, err
	}
	if r, ok := f.results[ref]; ok {
		return r, nil
	}
	return updatesRegistryResult{}, errors.New("no such image in fake registry")
}

func (f *cov2UpdatesFakeRegistry) called(ref string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == ref {
			return true
		}
	}
	return false
}

type cov2UpdatesAutoCall struct {
	Actor  Actor
	OpID   string
	Params map[string]string
}

type cov2UpdatesEngineEnv struct {
	*cov2UpdatesEnv
	eng    *updatesEngine
	reg    *cov2UpdatesFakeRegistry
	now    time.Time
	emits  []string
	autos  []cov2UpdatesAutoCall
	autoFn func() error
}

const (
	cov2UpdatesDigWebNew = "sha256:" + "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"
	cov2UpdatesDigDBOld  = "sha256:olddbdigest"
)

func cov2UpdatesNewEngineEnv(t *testing.T) *cov2UpdatesEngineEnv {
	t.Helper()
	base := cov2UpdatesNewEnv(t)
	ee := &cov2UpdatesEngineEnv{
		cov2UpdatesEnv: base,
		reg: &cov2UpdatesFakeRegistry{
			results: map[string]updatesRegistryResult{
				"nginx:1.25":  {Digest: cov2UpdatesDigWebNew},
				"postgres:16": {Digest: cov2UpdatesDigDBOld},
			},
			errs: map[string]error{},
		},
		now: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
	}
	eng := newUpdatesEngine(base.cli)
	eng.registry = ee.reg
	eng.now = func() time.Time { return ee.now }
	eng.emit = func(ev, subj, _ string) { ee.emits = append(ee.emits, ev+":"+subj) }
	eng.evalGate = nil
	eng.runOp = func(_ context.Context, _ *client.Client, actor Actor, opID string, params map[string]string, _ RunOptions) (*RunReport, error) {
		ee.autos = append(ee.autos, cov2UpdatesAutoCall{Actor: actor, OpID: opID, Params: params})
		if ee.autoFn != nil {
			return nil, ee.autoFn()
		}
		return &RunReport{}, nil
	}
	ee.eng = eng
	// The default policy has a 24h cooldown; start from explicit no-cooldown policies.
	ee.policy(t, UpdatePolicy{Subject: "web", Mode: updatesModeNotify})
	ee.policy(t, UpdatePolicy{Subject: "db", Mode: updatesModeNotify})
	return ee
}

func (ee *cov2UpdatesEngineEnv) policy(t *testing.T, p UpdatePolicy) {
	t.Helper()
	if p.Scope == "" {
		p.Scope = updatesScopeContainer
	}
	if p.Pin == "" {
		p.Pin = updatesPinNone
	}
	require.NoError(t, db.GormDB.Where("scope = ? AND subject = ?", p.Scope, p.Subject).Delete(&UpdatePolicy{}).Error)
	require.NoError(t, db.GormDB.Create(&p).Error)
}

func (ee *cov2UpdatesEngineEnv) cand(t *testing.T, subject string) UpdateCandidate {
	t.Helper()
	var c UpdateCandidate
	require.NoError(t, db.GormDB.Where("subject = ?", subject).First(&c).Error)
	return c
}

func (ee *cov2UpdatesEngineEnv) check(t *testing.T, subject string, apply bool) []UpdateCandidate {
	t.Helper()
	out, err := ee.eng.CheckSubject(context.Background(), subject, apply)
	require.NoError(t, err)
	return out
}

// ─── interval, worker loop and shared engine ─────────────────────────────────

func TestCov2UpdatesWorkerInterval(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	require.NoError(t, db.GormDB.AutoMigrate(&FeatureSetting{}))
	setEnv := func(v string) { t.Setenv("UPDATES_CHECK_HOURS", v) }

	setEnv("12")
	assert.Equal(t, 12*time.Hour, updatesWorkerInterval())
	setEnv(" 720 ")
	assert.Equal(t, 720*time.Hour, updatesWorkerInterval(), "30 days is the largest accepted interval")
	setEnv("0")
	assert.Zero(t, updatesWorkerInterval(), "0 disables the worker")
	setEnv("-4")
	assert.Zero(t, updatesWorkerInterval())

	// Out-of-range or unparsable values fall back to the stored setting, then the default.
	for _, bad := range []string{"721", "abc", "1.5", ""} {
		setEnv(bad)
		assert.Equal(t, updatesDefaultCheckHours*time.Hour, updatesWorkerInterval(), "env=%q", bad)
	}
	require.NoError(t, SetFeatureSetting("updates.check_interval_hours", "8"))
	assert.Equal(t, 8*time.Hour, updatesWorkerInterval())
	setEnv("3")
	assert.Equal(t, 3*time.Hour, updatesWorkerInterval(), "the environment wins over the stored setting")
	setEnv("")
	require.NoError(t, SetFeatureSetting("updates.check_interval_hours", "0"))
	assert.Zero(t, updatesWorkerInterval())
	for _, bad := range []string{"721", "-2", "x"} {
		require.NoError(t, SetFeatureSetting("updates.check_interval_hours", bad))
		assert.Equal(t, updatesDefaultCheckHours*time.Hour, updatesWorkerInterval(), "setting=%q", bad)
	}
}

func TestCov2UpdatesWorkerLifecycleAndSharedEngine(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	sharedUpdatesEngineMu.Lock()
	prevShared := sharedUpdatesEngine
	sharedUpdatesEngine = nil
	sharedUpdatesEngineMu.Unlock()
	t.Cleanup(func() {
		sharedUpdatesEngineMu.Lock()
		sharedUpdatesEngine = prevShared
		sharedUpdatesEngineMu.Unlock()
	})

	// Disabled: returns at once and creates no engine.
	t.Setenv("UPDATES_CHECK_HOURS", "0")
	done := make(chan struct{})
	go func() { updatesWorker(context.Background(), nil); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a disabled worker must return immediately")
	}
	sharedUpdatesEngineMu.Lock()
	assert.Nil(t, sharedUpdatesEngine)
	sharedUpdatesEngineMu.Unlock()

	// Enabled but cancelled during the startup jitter: returns without running a cycle.
	t.Setenv("UPDATES_CHECK_HOURS", "1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cli := mockDockerClientWithRoundTripper(t, newFakeDocker().roundTrip)
	done = make(chan struct{})
	go func() { updatesWorker(ctx, cli); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a cancelled worker must stop")
	}

	// The shared engine is created once, and upgraded when a client first becomes available.
	sharedUpdatesEngineMu.Lock()
	sharedUpdatesEngine = nil
	sharedUpdatesEngineMu.Unlock()
	noCLI := getSharedUpdatesEngine(nil)
	require.NotNil(t, noCLI)
	assert.Nil(t, noCLI.cli)
	assert.Same(t, noCLI, getSharedUpdatesEngine(nil))
	withCLI := getSharedUpdatesEngine(cli)
	assert.NotSame(t, noCLI, withCLI)
	assert.Same(t, cli, withCLI.cli)
	assert.Same(t, withCLI, getSharedUpdatesEngine(nil), "an engine with a client is kept")
	assert.Same(t, withCLI, getSharedUpdatesEngine(mockDockerClientWithRoundTripper(t, newFakeDocker().roundTrip)))
}

func TestCov2UpdatesRunUpdatesCycleLogsFailures(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	var buf bytes.Buffer
	prevW, prevF := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prevW); log.SetFlags(prevF) })

	broken := newUpdatesEngine(nil)
	runUpdatesCycle(context.Background(), broken)
	assert.Contains(t, buf.String(), "[Updates] check cycle failed")
	assert.Contains(t, buf.String(), "docker is unavailable")

	// A failure caused by shutdown is not worth a log line.
	buf.Reset()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runUpdatesCycle(ctx, broken)
	assert.Empty(t, buf.String())

	fd := newFakeDocker()
	fd.add(simpleInspect(1, "solo", "busybox:1"))
	good := newUpdatesEngine(mockDockerClientWithRoundTripper(t, fd.roundTrip))
	good.registry = &cov2UpdatesFakeRegistry{results: map[string]updatesRegistryResult{"busybox:1": {Digest: "sha256:x"}}, errs: map[string]error{}}
	runUpdatesCycle(context.Background(), good)
	assert.NotContains(t, buf.String(), "check cycle failed")
	assert.EqualValues(t, 1, cov2UpdatesCount(t, &UpdateCandidate{}, "subject = ?", "solo"))
}

// ─── probes ──────────────────────────────────────────────────────────────────

func TestCov2UpdatesCollectProbes(t *testing.T) {
	e := cov2UpdatesNewEnv(t)
	ctx := context.Background()

	_, err := collectUpdatesProbes(ctx, nil, "")
	assert.ErrorIs(t, err, errDockerUnavailable)

	add := func(n int, name, image string, labels map[string]string) container.InspectResponse {
		c := simpleInspect(n, name, image)
		c.Config.Labels = labels
		e.h.fd.add(c)
		return c
	}
	add(50, "stacked", "redis:7", map[string]string{"com.docker.compose.project": "cache"})
	add(51, "noimage", "", nil)
	add(52, "badref", "sha256:"+strings.Repeat("a", 64), nil)
	add(53, "Skipped", "busybox:1", nil)
	add(54, "stopped", "busybox:1", nil)
	e.h.fd.byName("stopped").State = &container.State{Status: container.StateExited}
	anon := add(55, "", "busybox:2", nil)
	prevExcluded := excludedContainerNames
	excludedContainerNames = []string{"skipped"}
	t.Cleanup(func() { excludedContainerNames = prevExcluded })

	probes, err := collectUpdatesProbes(ctx, e.cli, "")
	require.NoError(t, err)
	var names []string
	byName := map[string]updatesContainerProbe{}
	for _, p := range probes {
		names = append(names, p.Name)
		byName[p.Name] = p
	}
	assert.Equal(t, []string{shortUpdateID(anon.ID), "db", "stacked", "web"}, names,
		"platform, excluded, stopped, image-less and unparsable containers are not probed; names are sorted")
	assert.Equal(t, "cache", byName["stacked"].StackName)
	assert.Equal(t, []string{"docker.io/library/nginx@sha256:olddigest1111"}, byName["web"].RepoDigests)
	assert.Equal(t, "https://github.com/nginx/nginx", byName["web"].ImageLabels["org.opencontainers.image.source"])
	assert.Equal(t, "sha256:oldweb1111", byName["web"].ImageID)
	assert.Equal(t, "platform", byName["web"].Labels["team"], "labels come from the full inspect")

	// Restricting to one subject: by name (any case), full ID, or ID prefix; unknown matches nothing.
	for _, subject := range []string{"WEB", fakeID(1)} {
		probes, err = collectUpdatesProbes(ctx, e.cli, subject)
		require.NoError(t, err)
		require.Len(t, probes, 1, subject)
		assert.Equal(t, "web", probes[0].Name)
	}
	probes, err = collectUpdatesProbes(ctx, e.cli, fakeID(55)[:63])
	require.NoError(t, err)
	require.Len(t, probes, 2, "an ID prefix matches every container whose ID starts with it")
	probes, err = collectUpdatesProbes(ctx, e.cli, "nonexistent")
	require.NoError(t, err)
	assert.Empty(t, probes)

	e.h.fd.listFails = true
	_, err = collectUpdatesProbes(ctx, e.cli, "")
	assert.Error(t, err)
	e.h.fd.listFails = false

	// A single check cycle never looks at more than updatesMaxContainersTick containers.
	for i := 0; i < updatesMaxContainersTick+5; i++ {
		add(100+i, fmt.Sprintf("bulk-%03d", i), "busybox:1", nil)
	}
	probes, err = collectUpdatesProbes(ctx, e.cli, "")
	require.NoError(t, err)
	assert.Len(t, probes, updatesMaxContainersTick)
	assert.Equal(t, "bulk-098", probes[len(probes)-1].Name, "the list is sorted by name before it is cut")
}

// ─── candidate evaluation ────────────────────────────────────────────────────

func TestCov2UpdatesEvaluateOffAndPinnedAreDismissed(t *testing.T) {
	ee := cov2UpdatesNewEngineEnv(t)
	ee.policy(t, UpdatePolicy{Subject: "web", Mode: updatesModeOff})
	_, err := RaiseAttention(AttentionInput{Key: "update:web", Kind: "update", Source: "updates", Severity: AttentionLow, Title: "stale"})
	require.NoError(t, err)
	pinned := simpleInspect(60, "pinned", "nginx@sha256:"+strings.Repeat("e", 64))
	ee.h.fd.add(pinned)

	cands := ee.check(t, "", true)
	require.Len(t, cands, 3, "web, db and pinned")

	web := ee.cand(t, "web")
	assert.Equal(t, updatesCandDismissed, web.Status)
	assert.Equal(t, updatesModeOff, web.PolicyMode)
	assert.Equal(t, "policy:container:web", web.PolicySource)
	assert.False(t, ee.reg.called("nginx:1.25"), "an off policy never contacts the registry")
	var att AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", "update:web").First(&att).Error)
	assert.Equal(t, AttentionResolved, att.Status)

	pin := ee.cand(t, "pinned")
	assert.Equal(t, updatesCandDismissed, pin.Status)
	for _, c := range ee.reg.calls {
		assert.NotContains(t, c, "@sha256", "digest-pinned images are never checked")
	}
	assert.Empty(t, ee.emits)
}

func TestCov2UpdatesEvaluateRegistryErrorKeepsPriorState(t *testing.T) {
	ee := cov2UpdatesNewEngineEnv(t)
	first := ee.now.Add(-3 * time.Hour)
	require.NoError(t, db.GormDB.Create(&UpdateCandidate{
		Subject: "web", NodeID: NodeID, Image: "nginx:1.25", NewDigest: "sha256:prevnew", FirstSeenAt: first,
		SemverJump: "minor", ReleaseNotesURL: "https://example.org/notes", Status: updatesCandAvailable, LastCheckedAt: first,
	}).Error)
	ee.reg.errs["nginx:1.25"] = errors.New(strings.Repeat("rate limited ", 60))

	ee.check(t, "web", true)
	c := ee.cand(t, "web")
	assert.Equal(t, updatesCandError, c.Status)
	assert.LessOrEqual(t, len(c.LastError), 453, "the error text is bounded")
	assert.True(t, strings.HasPrefix(c.LastError, "rate limited"))
	assert.Equal(t, "sha256:olddigest1111", c.CurrentDigest, "the running digest comes from the local image")
	assert.Equal(t, "sha256:prevnew", c.NewDigest)
	assert.True(t, c.FirstSeenAt.Equal(first))
	assert.Equal(t, "minor", c.SemverJump)
	assert.Equal(t, "https://example.org/notes", c.ReleaseNotesURL)
	assert.Empty(t, ee.emits)
	assert.Empty(t, ee.autos)

	// Recovery clears the error.
	delete(ee.reg.errs, "nginx:1.25")
	ee.check(t, "web", true)
	c = ee.cand(t, "web")
	assert.Equal(t, updatesCandAvailable, c.Status)
	assert.Empty(t, c.LastError)
	assert.Equal(t, cov2UpdatesDigWebNew, c.NewDigest)
}

func TestCov2UpdatesEvaluateUpToDateSupersedesApprovals(t *testing.T) {
	ee := cov2UpdatesNewEngineEnv(t)
	mk := func(newDigest, status string) uint {
		a := UpdateApproval{Subject: "db", NodeID: NodeID, NewDigest: newDigest, Status: status, CreatedAt: ee.now}
		require.NoError(t, db.GormDB.Create(&a).Error)
		return a.ID
	}
	stale := mk("sha256:older-candidate", updatesApprovalPending)
	same := mk(cov2UpdatesDigDBOld, updatesApprovalPending)
	approved := mk("sha256:other", updatesApprovalApproved)
	_, err := RaiseAttention(AttentionInput{Key: "update:db", Kind: "update", Source: "updates", Severity: AttentionLow, Title: "x"})
	require.NoError(t, err)

	ee.check(t, "db", true)
	c := ee.cand(t, "db")
	assert.Equal(t, updatesCandUpToDate, c.Status)
	assert.Equal(t, cov2UpdatesDigDBOld, c.CurrentDigest)
	assert.Empty(t, c.SemverJump)
	assert.True(t, c.FirstSeenAt.IsZero())

	status := func(id uint) string {
		var a UpdateApproval
		require.NoError(t, db.GormDB.First(&a, id).Error)
		return a.Status
	}
	assert.Equal(t, updatesApprovalSuperseded, status(stale), "an approval for a digest that is no longer the latest is superseded")
	assert.Equal(t, updatesApprovalPending, status(same))
	assert.Equal(t, updatesApprovalApproved, status(approved), "only pending approvals are superseded")
	var att AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", "update:db").First(&att).Error)
	assert.Equal(t, AttentionResolved, att.Status)
	assert.Empty(t, ee.emits)
}

func TestCov2UpdatesEvaluateNotifyAndFirstSeen(t *testing.T) {
	ee := cov2UpdatesNewEngineEnv(t)
	ee.check(t, "web", true)
	c := ee.cand(t, "web")
	assert.Equal(t, updatesCandAvailable, c.Status)
	assert.Equal(t, cov2UpdatesDigWebNew, c.NewDigest)
	assert.Equal(t, "sha256:olddigest1111", c.CurrentDigest)
	assert.Equal(t, "1.25", c.CurrentVersion)
	assert.Equal(t, "1.25", c.NewVersion)
	assert.Equal(t, "digest", c.SemverJump)
	assert.Equal(t, "https://github.com/nginx/nginx/releases/tag/1.25", c.ReleaseNotesURL)
	assert.Equal(t, shortUpdateID(fakeID(1)), c.ContainerID)
	assert.True(t, c.FirstSeenAt.Equal(ee.now))
	assert.Equal(t, []string{"update_available:web"}, ee.emits)

	var att AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", "update:web").First(&att).Error)
	assert.Equal(t, AttentionOpen, att.Status)
	assert.Contains(t, att.Detail, "Release notes: https://github.com/nginx/nginx/releases/tag/1.25")
	assert.Contains(t, att.ActionsJSON, updatesOpContainerUpdate)

	// Same digest later: first-seen is kept and no second alert goes out.
	ee.now = ee.now.Add(2 * time.Hour)
	ee.check(t, "web", true)
	c = ee.cand(t, "web")
	assert.True(t, c.FirstSeenAt.Equal(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)))
	assert.Len(t, ee.emits, 1)

	// A newer digest restarts the clock and alerts again.
	ee.reg.results["nginx:1.25"] = updatesRegistryResult{Digest: "sha256:" + strings.Repeat("d", 64)}
	ee.check(t, "web", true)
	c = ee.cand(t, "web")
	assert.True(t, c.FirstSeenAt.Equal(ee.now))
	assert.Len(t, ee.emits, 2)
}

func TestCov2UpdatesEvaluatePinGateAndDryCycle(t *testing.T) {
	ee := cov2UpdatesNewEngineEnv(t)
	major := simpleInspect(61, "pinme", "app:2.1")
	major.Config.Labels = map[string]string{"org.opencontainers.image.version": "1.0.0"}
	ee.h.fd.add(major)
	ee.reg.results["app:2.1"] = updatesRegistryResult{Digest: cov2UpdatesDigWebNew}
	ee.policy(t, UpdatePolicy{Subject: "pinme", Mode: updatesModeAuto, Pin: updatesPinMajorLock})

	ee.check(t, "pinme", true)
	c := ee.cand(t, "pinme")
	assert.Equal(t, "major", c.SemverJump)
	assert.Equal(t, updatesCandPinned, c.Status, "a major jump is held back by a major-lock pin")
	assert.Empty(t, ee.autos, "a pinned update is never applied automatically")
	assert.Empty(t, ee.emits)

	// A gate that blocks only matters when the policy requires a scan.
	gateCalls := 0
	ee.eng.evalGate = func(_ context.Context, newImage, curImage, newDigest string, requireScan, _ bool) updatesGateSummary {
		gateCalls++
		assert.Equal(t, "nginx:1.25", newImage)
		assert.Equal(t, newImage, curImage)
		assert.Equal(t, cov2UpdatesDigWebNew, newDigest)
		return updatesGateSummary{Allowed: false, Image: newImage, Decision: GateDecision{Allowed: false, Reasons: []GateReason{{Code: "critical_fixable", Message: "1 critical"}}}}
	}
	ee.check(t, "web", true)
	c = ee.cand(t, "web")
	assert.Equal(t, updatesCandAvailable, c.Status, "scan not required: the verdict is informational")
	require.NotNil(t, c.GateAllowed)
	assert.False(t, *c.GateAllowed)
	assert.Contains(t, c.GateDecisionJSON, "critical_fixable")
	assert.Equal(t, 1, gateCalls)

	ee.policy(t, UpdatePolicy{Subject: "web", Mode: updatesModeNotify, RequireScan: true})
	ee.emits = nil
	ee.check(t, "web", true)
	c = ee.cand(t, "web")
	assert.Equal(t, updatesCandBlockedGate, c.Status)
	assert.Empty(t, ee.emits, "a gate-blocked update raises no availability alert")

	// Evaluate-only cycles (no policy application) mark the update available and do nothing else.
	ee.policy(t, UpdatePolicy{Subject: "web", Mode: updatesModeApproval})
	ee.eng.evalGate = nil
	before := cov2UpdatesCount(t, &UpdateApproval{}, "1 = 1")
	ee.check(t, "web", false)
	assert.Equal(t, updatesCandAvailable, ee.cand(t, "web").Status)
	assert.Nil(t, ee.cand(t, "web").GateAllowed)
	assert.Equal(t, before, cov2UpdatesCount(t, &UpdateApproval{}, "1 = 1"))
	assert.Empty(t, ee.emits)
	assert.Empty(t, ee.autos)
}

func TestCov2UpdatesEvaluateCooldownBoundary(t *testing.T) {
	ee := cov2UpdatesNewEngineEnv(t)
	ee.policy(t, UpdatePolicy{Subject: "web", Mode: updatesModeNotify, CooldownHours: 2})
	ee.check(t, "web", true)
	assert.Equal(t, updatesCandCooldown, ee.cand(t, "web").Status)
	ee.now = ee.now.Add(2*time.Hour - time.Second)
	ee.check(t, "web", true)
	assert.Equal(t, updatesCandCooldown, ee.cand(t, "web").Status, "one second before the cooldown ends")
	assert.Empty(t, ee.emits)
	ee.now = ee.now.Add(time.Second)
	ee.check(t, "web", true)
	assert.Equal(t, updatesCandAvailable, ee.cand(t, "web").Status, "exactly at the cooldown boundary")
	assert.Equal(t, []string{"update_available:web"}, ee.emits)
}

func TestCov2UpdatesAutoModeTriggersUpdates(t *testing.T) {
	ee := cov2UpdatesNewEngineEnv(t)
	ee.policy(t, UpdatePolicy{Subject: "web", Mode: updatesModeAuto, HealthTimeoutSeconds: 90, OwnerUserID: 7, Window: "0 2 * * *|60|UTC"})

	// Outside the maintenance window: available, but not applied.
	ee.now = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	ee.check(t, "web", true)
	assert.Equal(t, updatesCandAvailable, ee.cand(t, "web").Status)
	assert.Empty(t, ee.autos)

	// Inside the window: applied on behalf of the policy owner.
	ee.now = time.Date(2026, 12, 17, 2, 30, 0, 0, time.UTC)
	ee.autoFn = func() error { return errors.New("update blew up") }
	ee.check(t, "web", true)
	require.Len(t, ee.autos, 1)
	call := ee.autos[0]
	assert.Equal(t, updatesOpContainerUpdate, call.OpID)
	assert.Equal(t, Actor{Kind: ActorSchedule, UserID: 7, Via: "policy:container:web"}, call.Actor)
	assert.Equal(t, map[string]string{"container": "web", "digest": cov2UpdatesDigWebNew, "health_timeout": "90", "trigger": "schedule"}, call.Params)
	assert.Equal(t, updatesCandAvailable, ee.cand(t, "web").Status, "a failing auto-update does not corrupt the candidate")

	// An ownerless policy runs as the system scheduler.
	require.NoError(t, db.GormDB.Model(&UpdatePolicy{}).Where("subject = ?", "web").Updates(map[string]interface{}{"owner_user_id": 0, "window": ""}).Error)
	ee.autoFn = nil
	ee.check(t, "web", true)
	require.Len(t, ee.autos, 2)
	assert.Equal(t, Actor{Kind: ActorSystem, UserID: 0, Username: "updates-scheduler", Via: "policy:container:web"}, ee.autos[1].Actor)
	assert.Empty(t, ee.emits, "auto mode does not send availability alerts")
}

func TestCov2UpdatesApprovalQueueing(t *testing.T) {
	ee := cov2UpdatesNewEngineEnv(t)
	ee.policy(t, UpdatePolicy{Subject: "web", Mode: updatesModeApproval})

	ee.check(t, "web", true)
	assert.Equal(t, updatesCandPendingApproval, ee.cand(t, "web").Status)
	var apps []UpdateApproval
	require.NoError(t, db.GormDB.Where("subject = ?", "web").Find(&apps).Error)
	require.Len(t, apps, 1)
	a := apps[0]
	assert.Equal(t, updatesApprovalPending, a.Status)
	assert.Equal(t, cov2UpdatesDigWebNew, a.NewDigest)
	assert.Equal(t, "sha256:olddigest1111", a.CurrentDigest)
	assert.Equal(t, "nginx:1.25", a.Image)
	assert.Equal(t, "updates-scheduler", a.RequestedBy)
	assert.Zero(t, a.RequestedByID)
	assert.Equal(t, ee.cand(t, "web").ID, a.CandidateID)
	var att AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", "update:web").First(&att).Error)
	assert.Contains(t, att.Title, "Update approval needed for web")
	assert.Empty(t, ee.autos, "nothing is applied before approval")

	// Re-checking does not queue the same digest twice, even after it was denied.
	ee.check(t, "web", true)
	assert.EqualValues(t, 1, cov2UpdatesCount(t, &UpdateApproval{}, "subject = ?", "web"))
	require.NoError(t, db.GormDB.Model(&UpdateApproval{}).Where("id = ?", a.ID).Update("status", updatesApprovalDenied).Error)
	ee.check(t, "web", true)
	assert.EqualValues(t, 1, cov2UpdatesCount(t, &UpdateApproval{}, "subject = ?", "web"), "a denied digest is not nagged about again")

	// A different digest is a new request.
	ee.reg.results["nginx:1.25"] = updatesRegistryResult{Digest: "sha256:" + strings.Repeat("f", 64)}
	ee.check(t, "web", true)
	assert.EqualValues(t, 2, cov2UpdatesCount(t, &UpdateApproval{}, "subject = ?", "web"))

	// A database failure while queueing is contained.
	require.NoError(t, db.GormDB.Migrator().DropTable(&UpdateApproval{}))
	ee.reg.results["nginx:1.25"] = updatesRegistryResult{Digest: "sha256:" + strings.Repeat("1", 64)}
	ee.check(t, "web", true)
	assert.Equal(t, updatesCandPendingApproval, ee.cand(t, "web").Status)
}

func TestCov2UpdatesEngineWithoutDatabase(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })

	eng := newUpdatesEngine(nil)
	assert.Equal(t, UpdateCandidate{}, eng.loadCandidate("web", NodeID))
	c := UpdateCandidate{Subject: "web"}
	eng.saveCandidate(&c)
	assert.Zero(t, c.UpdatedAt, "nothing is stamped when nothing is stored")
	eng.supersedePendingApprovals("web", "sha256:x")
	eng.ensureApprovalQueued(UpdateCandidate{Subject: "web", NewDigest: "sha256:x"})
	pruneUpdateTables(time.Now())
	pruneUpdateRuns(time.Now())
	assert.Empty(t, loadAllUpdatePolicies())
	_, held := updatesIsHeldAt("web", "", time.Now())
	assert.False(t, held)
}

// ─── retention ───────────────────────────────────────────────────────────────

func TestCov2UpdatesPruneTables(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	runs := []UpdateRun{{Subject: "ancient", Kind: "container", Status: "success", StartedAt: now.Add(-updatesRunRetention - time.Hour)}}
	for i := 0; i < updatesMaxRuns+5; i++ {
		runs = append(runs, UpdateRun{Subject: fmt.Sprintf("r%04d", i), Kind: "container", Status: "success", StartedAt: now.Add(-time.Duration(i) * time.Minute)})
	}
	require.NoError(t, db.GormDB.CreateInBatches(&runs, 200).Error)

	old := now.Add(-updatesApprovalRetention - time.Hour)
	for _, a := range []UpdateApproval{
		{Subject: "a-old-applied", Status: updatesApprovalApplied, CreatedAt: old},
		{Subject: "a-old-pending", Status: updatesApprovalPending, CreatedAt: old},
		{Subject: "a-new-applied", Status: updatesApprovalApplied, CreatedAt: now},
	} {
		a := a
		require.NoError(t, db.GormDB.Create(&a).Error)
	}
	for _, c := range []UpdateCandidate{
		{Subject: "c-stale", NodeID: "n", Image: "i", LastCheckedAt: now.Add(-updatesCandidateRetention - time.Hour)},
		{Subject: "c-fresh", NodeID: "n", Image: "i", LastCheckedAt: now.Add(-time.Hour)},
	} {
		c := c
		require.NoError(t, db.GormDB.Create(&c).Error)
	}

	pruneUpdateTables(now)

	assert.Zero(t, cov2UpdatesCount(t, &UpdateRun{}, "subject = ?", "ancient"), "runs past retention are removed")
	assert.EqualValues(t, updatesMaxRuns, cov2UpdatesCount(t, &UpdateRun{}, "1 = 1"), "history is capped")
	assert.EqualValues(t, 1, cov2UpdatesCount(t, &UpdateRun{}, "subject = ?", "r0000"), "the newest runs survive")
	assert.Zero(t, cov2UpdatesCount(t, &UpdateRun{}, "subject = ?", fmt.Sprintf("r%04d", updatesMaxRuns+4)), "the oldest overflow is removed")

	assert.Zero(t, cov2UpdatesCount(t, &UpdateApproval{}, "subject = ?", "a-old-applied"))
	assert.EqualValues(t, 1, cov2UpdatesCount(t, &UpdateApproval{}, "subject = ?", "a-old-pending"), "pending approvals are never expired by retention")
	assert.EqualValues(t, 1, cov2UpdatesCount(t, &UpdateApproval{}, "subject = ?", "a-new-applied"))
	assert.Zero(t, cov2UpdatesCount(t, &UpdateCandidate{}, "subject = ?", "c-stale"))
	assert.EqualValues(t, 1, cov2UpdatesCount(t, &UpdateCandidate{}, "subject = ?", "c-fresh"))
}
