package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	cov2UpdatesNewImageID  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cov2UpdatesNewImageID2 = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

type cov2UpdatesComposeCall struct {
	Project, YAML, Env string
	Args               []string
}

// cov2UpdatesEnv wraps the updates docker harness with a daemon view that
// exposes container labels, records pulls and compose calls, and can inject
// pull and inspect failures.
type cov2UpdatesEnv struct {
	h   *updatesDockerHarness
	cli *client.Client

	mu          sync.Mutex
	failPull    map[string]string // substring of the pulled image -> HTTP error message
	streamPull  map[string]string // substring of the pulled image -> error reported in the stream
	pulls       []string
	pullAuth    []string
	failCtrFrom map[string]int // container ref -> nth inspect call from which inspects fail
	ctrCalls    map[string]int

	composeCalls []cov2UpdatesComposeCall
	composeFn    func(call cov2UpdatesComposeCall) ([]byte, error)
	alerts       []string
	backups      []string
	backupErr    error
	listMounts   bool // include container mounts in the container list, as Docker does
}

func cov2UpdatesNewEnv(t *testing.T) *cov2UpdatesEnv {
	t.Helper()
	h := newUpdatesDockerHarness(t)
	e := &cov2UpdatesEnv{
		h: h, failPull: map[string]string{}, streamPull: map[string]string{},
		failCtrFrom: map[string]int{}, ctrCalls: map[string]int{},
	}
	prevBackup, prevAlert, prevRunner, prevNow := updatesBackupBeforeChange, updatesEmitAlert, composeRunner, updatesNow
	prevCLI := supplyCLI.Load()
	supplyCLI.Store(nil)
	t.Cleanup(func() {
		updatesBackupBeforeChange, updatesEmitAlert, composeRunner, updatesNow = prevBackup, prevAlert, prevRunner, prevNow
		supplyCLI.Store(prevCLI)
	})
	updatesBackupBeforeChange = func(_ context.Context, reason string) error {
		e.backups = append(e.backups, reason)
		return e.backupErr
	}
	updatesEmitAlert = func(ev, subj, _ string) { e.alerts = append(e.alerts, ev+":"+subj) }
	composeRunner = func(project, yaml, env string, args ...string) ([]byte, error) {
		call := cov2UpdatesComposeCall{Project: project, YAML: yaml, Env: env, Args: args}
		e.composeCalls = append(e.composeCalls, call)
		if e.composeFn != nil {
			return e.composeFn(call)
		}
		return []byte("ok"), nil
	}
	e.cli = mockDockerClientWithRoundTripper(t, e.roundTrip)
	return e
}

func (e *cov2UpdatesEnv) roundTrip(req *http.Request) (*http.Response, error) {
	p := versionPrefixRE.ReplaceAllString(req.URL.Path, "")
	q := req.URL.Query()
	switch {
	case req.Method == http.MethodGet && p == "/containers/json":
		fd := e.h.fd
		fd.mu.Lock()
		defer fd.mu.Unlock()
		if fd.listFails {
			return errResponse(500, "list unavailable"), nil
		}
		items := []container.Summary{}
		for _, id := range fd.order {
			c := fd.containers[id]
			if c == nil || (!c.State.Running && q.Get("all") != "1") {
				continue
			}
			s := container.Summary{ID: c.ID, Names: []string{c.Name}, State: c.State.Status, ImageID: c.Image}
			if c.Config != nil {
				s.Image, s.Labels = c.Config.Image, c.Config.Labels
			}
			if e.listMounts {
				s.Mounts = c.Mounts
			}
			items = append(items, s)
		}
		return editorJSONResponse(200, items), nil

	case req.Method == http.MethodPost && p == "/images/create":
		from := q.Get("fromImage")
		e.mu.Lock()
		e.pulls = append(e.pulls, from+":"+q.Get("tag"))
		e.pullAuth = append(e.pullAuth, req.Header.Get("X-Registry-Auth"))
		var httpMsg, streamMsg string
		for k, v := range e.failPull {
			if strings.Contains(from, k) {
				httpMsg = v
			}
		}
		for k, v := range e.streamPull {
			if strings.Contains(from, k) {
				streamMsg = v
			}
		}
		e.mu.Unlock()
		if httpMsg != "" {
			return errResponse(500, httpMsg), nil
		}
		if streamMsg != "" {
			return makeResponse(200, `{"status":"Pulling"}`+"\n"+`{"error":"`+streamMsg+`"}`), nil
		}

	case req.Method == http.MethodGet && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/json"):
		ref := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/json")
		if c := e.h.fd.byName(ref); c != nil {
			ref = strings.TrimPrefix(c.Name, "/")
		}
		e.mu.Lock()
		e.ctrCalls[ref]++
		from := e.failCtrFrom[ref]
		n := e.ctrCalls[ref]
		e.mu.Unlock()
		if from > 0 && n >= from {
			return errResponse(500, "inspect unavailable"), nil
		}
	}
	return e.delegate(req, p)
}

// delegate mirrors the harness daemon: pulls swap in the configured target
// image, image inspects read the harness image table, everything else is the
// fake daemon.
func (e *cov2UpdatesEnv) delegate(req *http.Request, p string) (*http.Response, error) {
	h := e.h
	if req.Method == http.MethodPost && p == "/images/create" {
		fromImage, tag := req.URL.Query().Get("fromImage"), req.URL.Query().Get("tag")
		ref := fromImage
		if tag != "" && !strings.Contains(fromImage, ":") {
			ref = fromImage + ":" + tag
		}
		h.mu.Lock()
		h.pullCount++
		shortRef := strings.TrimPrefix(ref, "docker.io/library/")
		next, ok := h.pullTarget[ref]
		if !ok && shortRef != ref {
			next, ok = h.pullTarget[shortRef]
		}
		if ok {
			h.imageMeta[ref], h.imageMeta[shortRef], h.imageMeta[next.ID] = next, next, next
			h.fd.mu.Lock()
			h.fd.images[ref], h.fd.images[shortRef], h.fd.images[next.ID] = true, true, true
			h.fd.mu.Unlock()
		}
		h.mu.Unlock()
		return makeResponse(http.StatusOK, `{"status":"Downloaded"}`), nil
	}
	if req.Method == http.MethodGet && strings.HasPrefix(p, "/images/") && strings.HasSuffix(p, "/json") {
		ref := strings.TrimSuffix(strings.TrimPrefix(p, "/images/"), "/json")
		ref, _ = url.PathUnescape(ref)
		h.mu.Lock()
		meta, ok := h.imageMeta[ref]
		h.mu.Unlock()
		if ok {
			return editorJSONResponse(200, map[string]interface{}{
				"Id": meta.ID, "RepoTags": []string{ref}, "RepoDigests": meta.RepoDigests,
				"Config": map[string]interface{}{"Labels": meta.Labels},
			}), nil
		}
	}
	return h.fd.roundTrip(req)
}

// failInspect makes the nth and later inspections of a container (by name) fail.
func (e *cov2UpdatesEnv) failInspect(name string, nth int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ctrCalls[name] = 0
	e.failCtrFrom[name] = nth
}

func (e *cov2UpdatesEnv) clearInspectFail(name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.failCtrFrom, name)
}

func (e *cov2UpdatesEnv) addStackContainers(t *testing.T, project string) {
	t.Helper()
	for i, spec := range []struct{ name, image string }{{project + "-web-1", "nginx:1.25"}, {project + "-db-1", "postgres:16"}} {
		c := simpleInspect(10+i, spec.name, spec.image)
		c.Config.Labels = map[string]string{"com.docker.compose.project": project}
		c.Image = "sha256:old" + spec.name
		e.h.fd.add(c)
		e.h.fd.mu.Lock()
		e.h.fd.images[c.Image] = true
		e.h.fd.mu.Unlock()
	}
	require.NoError(t, db.GormDB.Create(&db.Stack{
		Name: project, ComposeContent: "services:\n  web:\n    image: nginx:1.25\n", EnvContent: "A=1\n", Status: "running",
	}).Error)
}

func cov2UpdatesAdmin() Actor { return Actor{Kind: ActorUser, UserID: mcpAdmin, Username: "admin"} }

func cov2UpdatesRun(t *testing.T, e *cov2UpdatesEnv, actor Actor, op string, params map[string]string, opts RunOptions) (*RunReport, error) {
	t.Helper()
	rep, err := RunOperation(context.Background(), e.cli, actor, op, params, opts)
	require.NotNil(t, rep)
	return rep, err
}

// cov2UpdatesStubScanner replaces the Trivy scan and SBOM hooks and restores them.
func cov2UpdatesStubScanner(t *testing.T, scan func(image string) (map[string]interface{}, error)) *int {
	t.Helper()
	prevScan, prevSBOM := scanner.ScanImageFunc, scanner.GenerateSBOMFunc
	t.Cleanup(func() { scanner.ScanImageFunc, scanner.GenerateSBOMFunc = prevScan, prevSBOM })
	calls := 0
	scanner.ScanImageFunc = func(_ context.Context, _ *client.Client, image string) (map[string]interface{}, error) {
		calls++
		return scan(image)
	}
	scanner.GenerateSBOMFunc = func(context.Context, *client.Client, string) ([]byte, error) {
		return nil, assert.AnError
	}
	return &calls
}

func cov2UpdatesVulnReport(vulns ...map[string]interface{}) map[string]interface{} {
	list := make([]interface{}, len(vulns))
	for i, v := range vulns {
		list[i] = v
	}
	return map[string]interface{}{"Results": []interface{}{map[string]interface{}{"Target": "t", "Vulnerabilities": list}}}
}

func cov2UpdatesCritical() map[string]interface{} {
	return map[string]interface{}{"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "CRITICAL"}
}

func cov2UpdatesLastRun(t *testing.T, subject string) UpdateRun {
	t.Helper()
	var r UpdateRun
	require.NoError(t, db.GormDB.Where("subject = ?", subject).Order("id desc").First(&r).Error)
	return r
}

func cov2UpdatesCount(t *testing.T, model interface{}, where string, args ...interface{}) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(model).Where(where, args...).Count(&n).Error)
	return n
}

// ─── authorization ───────────────────────────────────────────────────────────

func TestCov2UpdatesAuthorizeContainerUpdate(t *testing.T) {
	e := cov2UpdatesNewEnv(t)
	live := func(id int) *UserClaims { return liveClaims(t, id) }
	mk := func(claims *UserClaims, params map[string]string) OpContext {
		return OpContext{Ctx: context.Background(), Cli: e.cli, Claims: claims, Params: params}
	}

	// updatesCanRunContainerUpdate
	aerr := updatesCanRunContainerUpdate(nil)
	require.NotNil(t, aerr)
	assert.Equal(t, http.StatusUnauthorized, aerr.Status)
	aerr = updatesCanRunContainerUpdate(live(mcpObserver))
	require.NotNil(t, aerr)
	assert.Equal(t, http.StatusForbidden, aerr.Status)
	assert.NoError(t, errOrNil(updatesCanRunContainerUpdate(live(mcpAdmin))))
	assert.NoError(t, errOrNil(updatesCanRunContainerUpdate(live(mcpStarter))))

	// Server-wide ALLOW_START=false stops non-admins but not administrators.
	prevStart := CanStart
	CanStart = false
	t.Cleanup(func() { CanStart = prevStart })
	aerr = updatesCanRunContainerUpdate(live(mcpStarter))
	require.NotNil(t, aerr)
	assert.Equal(t, http.StatusForbidden, aerr.Status)
	assert.Contains(t, aerr.Message, "ALLOW_START=false")
	assert.NoError(t, errOrNil(updatesCanRunContainerUpdate(live(mcpAdmin))))
	CanStart = true

	// authorizeContainerUpdate propagates the permission error first.
	aerr = authorizeContainerUpdate(mk(live(mcpObserver), map[string]string{"container": "web"}))
	require.NotNil(t, aerr)
	assert.Equal(t, http.StatusForbidden, aerr.Status)

	// Container outside the caller's visibility is refused.
	aerr = authorizeContainerUpdate(mk(live(mcpStarter), map[string]string{"container": "db"}))
	require.NotNil(t, aerr)
	assert.Equal(t, http.StatusForbidden, aerr.Status)
	aerr = authorizeContainerUpdate(mk(live(mcpAdmin), map[string]string{"container": "no-such"}))
	require.NotNil(t, aerr)
	assert.Equal(t, http.StatusNotFound, aerr.Status)

	// The platform container is never updatable, even by an administrator.
	aerr = authorizeContainerUpdate(mk(live(mcpAdmin), map[string]string{"container": "lighthouse"}))
	require.NotNil(t, aerr)
	assert.Contains(t, aerr.Message, "platform container")

	// Parameter boundaries.
	for _, tc := range []struct {
		params map[string]string
		ok     bool
	}{
		{map[string]string{"container": "web", "health_timeout": "4"}, false},
		{map[string]string{"container": "web", "health_timeout": "5"}, true},
		{map[string]string{"container": "web", "health_timeout": "600"}, true},
		{map[string]string{"container": "web", "health_timeout": "601"}, false},
		{map[string]string{"container": "web", "stop_timeout": "-1"}, false},
		{map[string]string{"container": "web", "stop_timeout": "0"}, true},
		{map[string]string{"container": "web", "stop_timeout": "601"}, false},
		{map[string]string{"container": "web", "health_timeout": "abc"}, false},
	} {
		aerr = authorizeContainerUpdate(mk(live(mcpAdmin), tc.params))
		if tc.ok {
			assert.Nil(t, aerr, "%v", tc.params)
		} else {
			require.NotNil(t, aerr, "%v", tc.params)
			assert.Equal(t, http.StatusBadRequest, aerr.Status, "%v", tc.params)
		}
	}

	// Only administrators may bypass the vulnerability gate.
	aerr = authorizeContainerUpdate(mk(live(mcpStarter), map[string]string{"container": "web", "ignore_gate": "true"}))
	require.NotNil(t, aerr)
	assert.Equal(t, http.StatusForbidden, aerr.Status)
	assert.Contains(t, aerr.Message, "administrator")
	assert.Nil(t, authorizeContainerUpdate(mk(live(mcpAdmin), map[string]string{"container": "web", "ignore_gate": "true"})))
	assert.Nil(t, authorizeContainerUpdate(mk(live(mcpStarter), map[string]string{"container": "web"})))

	// Hub mode: containers living on a spoke cannot be updated from here.
	// (covered by remoteEditingError in the editor tests; the platform/visibility checks above run first)
}

func errOrNil(a *accessError) error {
	if a == nil {
		return nil
	}
	return a
}

// ─── preflight and plan ──────────────────────────────────────────────────────

func TestCov2UpdatesPreflightAndPlanContainer(t *testing.T) {
	e := cov2UpdatesNewEnv(t)
	ctx := context.Background()
	admin := liveClaims(t, mcpAdmin)
	mk := func(params map[string]string) OpContext {
		return OpContext{Ctx: ctx, Cli: e.cli, Claims: admin, Params: params}
	}
	codes := func(fs []Finding) []string {
		var out []string
		for _, f := range fs {
			out = append(out, f.Code)
		}
		return out
	}

	// Unknown / platform containers produce blocking findings, never a panic.
	fs := preflightContainerUpdate(mk(map[string]string{"container": "ghost"}))
	require.Len(t, fs, 1)
	assert.Equal(t, "unavailable", fs[0].Code)
	assert.Equal(t, SeverityBlock, fs[0].Severity)
	fs = preflightContainerUpdate(mk(map[string]string{"container": "lighthouse"}))
	require.Len(t, fs, 1)
	assert.Equal(t, "platform_container", fs[0].Code)

	// Inspect failing after the target resolved.
	e.failInspect("web", 2)
	fs = preflightContainerUpdate(mk(map[string]string{"container": "web"}))
	require.Len(t, fs, 1)
	assert.Equal(t, "unavailable", fs[0].Code)
	e.clearInspectFail("web")
	e.failInspect("web", 2)
	_, err := planContainerUpdate(mk(map[string]string{"container": "web"}))
	assert.EqualError(t, err, "container not found")
	e.clearInspectFail("web")
	_, err = planContainerUpdate(mk(map[string]string{"container": "ghost"}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Container not found")

	// Maintenance-window hold is an overridable block.
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	updatesNow = func() time.Time { return now }
	start, end := now.Add(-time.Hour), now.Add(time.Hour)
	require.NoError(t, db.GormDB.Create(&MaintenanceWindow{
		Name: "freeze", ScopeKind: maintScopeAll, StartsAt: &start, EndsAt: &end, HoldUpdates: true,
	}).Error)
	fs = preflightContainerUpdate(mk(map[string]string{"container": "web"}))
	var held *Finding
	for i := range fs {
		if fs[i].Code == "updates_held" {
			held = &fs[i]
		}
	}
	require.NotNil(t, held)
	assert.Equal(t, SeverityBlock, held.Severity)
	assert.True(t, held.Overridable)
	assert.Contains(t, held.Message, `"freeze"`)
	updatesNow = func() time.Time { return now.Add(3 * time.Hour) }
	assert.NotContains(t, codes(preflightContainerUpdate(mk(map[string]string{"container": "web"}))), "updates_held")

	// Plan: standalone container vs. compose-managed container, with timeout override.
	plan, err := planContainerUpdate(mk(map[string]string{"container": "web", "health_timeout": "120"}))
	require.NoError(t, err)
	assert.Contains(t, plan, "recreate container web")
	assert.Contains(t, plan, "within 120s")
	e.addStackContainers(t, "myapp")
	plan, err = planContainerUpdate(mk(map[string]string{"container": "myapp-web-1"}))
	require.NoError(t, err)
	assert.Contains(t, plan, "redeploy stack myapp")
	fs = preflightContainerUpdate(mk(map[string]string{"container": "myapp-web-1"}))
	assert.Contains(t, codes(fs), "compose_stack_redeploy")
	assert.NotContains(t, codes(fs), "compose_managed", "stack-managed containers skip the recreate guards")

	// Structural guards apply to unmanaged containers: a compose label without a stack row is overridable.
	ext := simpleInspect(30, "external-1", "redis:7")
	ext.Config.Labels = map[string]string{"com.docker.compose.project": "external"}
	e.h.fd.add(ext)
	fs = preflightContainerUpdate(mk(map[string]string{"container": "external-1"}))
	require.Contains(t, codes(fs), "compose_managed")
	for _, f := range fs {
		if f.Code == "compose_managed" {
			assert.True(t, f.Overridable)
		}
	}
	anon := simpleInspect(31, "anon", "redis:7")
	anon.Mounts = []container.MountPoint{{Type: "volume", Name: strings.Repeat("a", 64), Destination: "/data"}}
	e.h.fd.add(anon)
	fs = preflightContainerUpdate(mk(map[string]string{"container": "anon"}))
	require.Contains(t, codes(fs), "anonymous_volumes")
	fs = preflightContainerUpdate(mk(map[string]string{"container": "anon", "accept_anonymous_volume_loss": "true"}))
	assert.NotContains(t, codes(fs), "anonymous_volumes")
}

func TestCov2UpdatesPreflightVulnerabilityGate(t *testing.T) {
	e := cov2UpdatesNewEnv(t)
	admin := liveClaims(t, mcpAdmin)
	mk := func(params map[string]string) OpContext {
		return OpContext{Ctx: context.Background(), Cli: e.cli, Claims: admin, Params: params}
	}
	require.NoError(t, db.GormDB.Create(&UpdatePolicy{
		Scope: updatesScopeContainer, Subject: "web", Mode: updatesModeNotify, RequireScan: true, Pin: updatesPinNone,
	}).Error)

	// Never scanned and no target digest: only a warning (scan happens after the pull).
	fs := preflightContainerUpdate(mk(map[string]string{"container": "web"}))
	var scanReq *Finding
	for i := range fs {
		if fs[i].Code == "scan_required" {
			scanReq = &fs[i]
		}
	}
	require.NotNil(t, scanReq)
	assert.Equal(t, SeverityWarn, scanReq.Severity)

	// With a target digest the missing scan is a (overridable) block.
	fs = preflightContainerUpdate(mk(map[string]string{"container": "web", "digest": "sha256:unknown"}))
	var blocked *Finding
	for i := range fs {
		if fs[i].Code == "vulnerability_gate:not_scanned" {
			blocked = &fs[i]
		}
	}
	require.NotNil(t, blocked)
	assert.Equal(t, SeverityBlock, blocked.Severity)
	assert.True(t, blocked.Overridable)

	// A stored scan with a critical fixable CVE blocks; ignore_gate skips the check.
	supplySeedScan(t, "nginx:1.25", cov2UpdatesNewImageID, time.Minute, trivyJSON(tv{"CVE-2024-0001", "openssl", "1", "2", "CRITICAL"}))
	fs = preflightContainerUpdate(mk(map[string]string{"container": "web"}))
	var crit *Finding
	for i := range fs {
		if fs[i].Code == "vulnerability_gate:critical_fixable" {
			crit = &fs[i]
		}
	}
	require.NotNil(t, crit)
	assert.Equal(t, SeverityBlock, crit.Severity)
	fs = preflightContainerUpdate(mk(map[string]string{"container": "web", "ignore_gate": "true"}))
	for _, f := range fs {
		assert.False(t, strings.HasPrefix(f.Code, "vulnerability_gate"), f.Code)
	}

	// Through the operation pipeline the block stops the run; Force by an admin overrides it.
	e.h.pullTarget["nginx:1.25"] = updatesMockImage{ID: cov2UpdatesNewImageID, RepoDigests: []string{"docker.io/library/nginx@sha256:newdig"}}
	rep, _ := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "web"}, RunOptions{})
	assert.Equal(t, RunBlocked, rep.Run.Status)
	assert.Zero(t, e.h.pullCount, "a blocked update must not pull")
	assert.Empty(t, e.h.fd.creates)
}

// ─── pulling ─────────────────────────────────────────────────────────────────

func TestCov2UpdatesPullImageWithAuth(t *testing.T) {
	e := cov2UpdatesNewEnv(t)
	ctx := context.Background()
	require.NoError(t, db.GormDB.Create(&db.Registry{Name: "hub", URL: "https://index.docker.io/v1/", Username: "hubuser", Password: "hubpass"}).Error)
	require.NoError(t, db.GormDB.Create(&db.Registry{Name: "evil", URL: "https://docker.io.evil.net", Username: "evil", Password: "x"}).Error)
	require.NoError(t, db.GormDB.Create(&db.Registry{Name: "anon", URL: "https://quay.io"}).Error)

	require.NoError(t, updatesPullImageWithAuth(ctx, e.cli, "nginx:1.25"))
	require.Len(t, e.pullAuth, 1)
	raw, err := base64.URLEncoding.DecodeString(e.pullAuth[0])
	require.NoError(t, err)
	var auth map[string]string
	require.NoError(t, json.Unmarshal(raw, &auth))
	assert.Equal(t, "hubuser", auth["username"])
	assert.Equal(t, "hubpass", auth["password"])

	// An image from another registry never receives Docker Hub's credentials;
	// a registry entry without a username sends none at all.
	require.NoError(t, updatesPullImageWithAuth(ctx, e.cli, "ghcr.io/acme/app:1"))
	require.NoError(t, updatesPullImageWithAuth(ctx, e.cli, "quay.io/acme/app:1"))
	assert.Empty(t, e.pullAuth[1])
	assert.Empty(t, e.pullAuth[2])

	// HTTP failure, in-stream failure, and a garbled stream all fail the pull.
	e.failPull["denied"] = "pull access denied"
	err = updatesPullImageWithAuth(ctx, e.cli, "ghcr.io/acme/denied:1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pull access denied")
	e.streamPull["broken"] = "unauthorized: access denied"
	err = updatesPullImageWithAuth(ctx, e.cli, "ghcr.io/acme/broken:1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unauthorized")
	garbled := mockDockerClientWithRoundTripper(t, func(*http.Request) (*http.Response, error) {
		return makeResponse(200, `{"status":"ok"}`+"\n"+`<<not json>>`), nil
	})
	assert.Error(t, updatesPullImageWithAuth(ctx, garbled, "nginx:1.25"))
}

// ─── runContainerUpdate ──────────────────────────────────────────────────────

func TestCov2UpdatesRunContainerGuards(t *testing.T) {
	e := cov2UpdatesNewEnv(t)
	ctx := context.Background()
	admin := liveClaims(t, mcpAdmin)
	oc := func(params map[string]string) OpContext {
		return OpContext{Ctx: ctx, Cli: e.cli, Claims: admin, Actor: cov2UpdatesAdmin(), Params: params}
	}

	_, err := runContainerUpdate(OpContext{Ctx: ctx, Claims: admin, Params: map[string]string{"container": "web"}})
	assert.EqualError(t, err, "docker is unavailable")

	_, err = runContainerUpdate(oc(map[string]string{"container": "ghost"}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Container not found")

	_, err = runContainerUpdate(oc(map[string]string{"container": "lighthouse"}))
	assert.EqualError(t, err, "the LightHouse platform container cannot be updated here")

	// A change already in progress on the same container is refused.
	release, ok := tryLockEdit(fakeID(1))
	require.True(t, ok)
	_, err = runContainerUpdate(oc(map[string]string{"container": "web"}))
	release()
	assert.ErrorIs(t, err, errEditInProgress)
	assert.Zero(t, e.h.pullCount)

	e.failInspect("web", 2)
	_, err = runContainerUpdate(oc(map[string]string{"container": "web"}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to inspect container web")
	e.clearInspectFail("web")
	assert.Zero(t, e.h.pullCount)
	assert.Zero(t, cov2UpdatesCount(t, &UpdateRun{}, "1 = 1"))
}

func TestCov2UpdatesRunContainerPullFailureAndPostPullInspect(t *testing.T) {
	e := cov2UpdatesNewEnv(t)
	e.backupErr = assert.AnError

	// Pull failure: alert, a failed run with the previous image kept, nothing recreated.
	e.failPull["nginx"] = "registry unreachable"
	rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "web"}, RunOptions{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed pulling image nginx:1.25")
	assert.Equal(t, RunFailed, rep.Run.Status)
	assert.Contains(t, e.alerts, "image_pull_error:web")
	assert.NotContains(t, e.alerts, "update_applied:web")
	run := cov2UpdatesLastRun(t, "web")
	assert.Equal(t, "failed", run.Status)
	assert.Equal(t, "manual", run.Trigger)
	assert.Equal(t, mcpAdmin, run.ActorUserID)
	assert.Equal(t, "sha256:oldweb1111", run.PreviousImageID)
	assert.Equal(t, "sha256:olddigest1111", run.PreviousDigest)
	assert.Contains(t, run.Message, "Failed pulling image")
	assert.False(t, run.CanRollback)
	assert.Contains(t, run.WarningsJSON, "Safety backup before update failed", "a failing backup is surfaced but does not stop the update attempt")
	assert.Empty(t, e.h.fd.creates)
	assert.Equal(t, int64(0), cov2UpdatesCount(t, &db.UpdateRollbackLog{}, "1 = 1"))

	// The image cannot be inspected after the pull: the update stops before touching the container.
	delete(e.failPull, "nginx")
	failing := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		p := versionPrefixRE.ReplaceAllString(req.URL.Path, "")
		if req.Method == http.MethodGet && p == "/images/nginx:1.25/json" && len(e.pulls) > 1 {
			return errResponse(500, "image store offline"), nil
		}
		return e.roundTrip(req)
	})
	e.cli = failing
	_, err = cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "web"}, RunOptions{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed inspecting pulled image nginx:1.25")
	assert.Empty(t, e.h.fd.creates)
	assert.Equal(t, "web", e.h.fd.byName("web").Name[1:])
}

func TestCov2UpdatesRunContainerUpToDate(t *testing.T) {
	e := cov2UpdatesNewEnv(t)
	require.NoError(t, db.GormDB.Create(&UpdateCandidate{
		Subject: "web", NodeID: NodeID, Image: "nginx:1.25", CurrentDigest: "sha256:stale", NewDigest: "sha256:olddigest1111",
		Status: updatesCandAvailable, LastCheckedAt: time.Now(),
	}).Error)

	rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "web"}, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, RunSucceeded, rep.Run.Status)
	assert.Equal(t, "web is already up to date", rep.Result.Message)
	assert.Equal(t, "up_to_date", rep.Result.Data["status"])
	assert.Empty(t, e.h.fd.creates, "an unchanged image must not recreate the container")
	assert.Empty(t, e.backups[1:], "only the pre-change safety backup ran")

	run := cov2UpdatesLastRun(t, "web")
	assert.Equal(t, "up_to_date", run.Status)
	assert.False(t, run.CanRollback)
	var cand UpdateCandidate
	require.NoError(t, db.GormDB.Where("subject = ?", "web").First(&cand).Error)
	assert.Equal(t, updatesCandUpToDate, cand.Status)
	assert.Equal(t, "sha256:olddigest1111", cand.CurrentDigest)
	assert.NotContains(t, e.alerts, "update_applied:web")

	// A scheduled run records its trigger from the actor kind.
	_, err = cov2UpdatesRun(t, e, Actor{Kind: ActorSchedule, UserID: mcpAdmin}, updatesOpContainerUpdate, map[string]string{"container": "web"}, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, "schedule", cov2UpdatesLastRun(t, "web").Trigger)
	_, err = cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "web", "trigger": "approval"}, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, "approval", cov2UpdatesLastRun(t, "web").Trigger)
}

func TestCov2UpdatesRunContainerVulnerabilityGate(t *testing.T) {
	newPolicy := func(t *testing.T) {
		require.NoError(t, db.GormDB.Create(&UpdatePolicy{
			Scope: updatesScopeContainer, Subject: "web", Mode: updatesModeNotify, RequireScan: true, Pin: updatesPinNone, HealthTimeoutSeconds: 5,
		}).Error)
	}
	pull := func(e *cov2UpdatesEnv) {
		e.h.pullTarget["nginx:1.25"] = updatesMockImage{ID: cov2UpdatesNewImageID, RepoDigests: []string{"docker.io/library/nginx@sha256:newdig"}}
	}

	t.Run("blocked after the pull when the new image has a fixable critical", func(t *testing.T) {
		e := cov2UpdatesNewEnv(t)
		newPolicy(t)
		pull(e)
		scans := cov2UpdatesStubScanner(t, func(string) (map[string]interface{}, error) {
			return cov2UpdatesVulnReport(cov2UpdatesCritical()), nil
		})
		require.NoError(t, db.GormDB.Create(&UpdateCandidate{
			Subject: "web", NodeID: NodeID, Image: "nginx:1.25", Status: updatesCandAvailable, LastCheckedAt: time.Now(),
		}).Error)

		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "web"}, RunOptions{})
		require.Error(t, err)
		assert.Equal(t, RunFailed, rep.Run.Status)
		assert.Contains(t, err.Error(), "critical vulnerabilit")
		assert.Equal(t, "blocked", rep.Result.Data["status"])
		assert.Equal(t, 1, *scans, "the unscanned pulled image is scanned once")
		assert.Empty(t, e.h.fd.creates, "the container must be left untouched")
		assert.NotContains(t, e.alerts, "update_applied:web")

		run := cov2UpdatesLastRun(t, "web")
		assert.Equal(t, "blocked", run.Status)
		assert.Equal(t, cov2UpdatesNewImageID, run.NewImageID)
		assert.Contains(t, run.GateDecisionJSON, "critical_fixable")
		assert.False(t, run.CanRollback)
		assert.Equal(t, int64(0), cov2UpdatesCount(t, &db.UpdateRollbackLog{}, "1 = 1"))

		var cand UpdateCandidate
		require.NoError(t, db.GormDB.Where("subject = ?", "web").First(&cand).Error)
		assert.Equal(t, updatesCandBlockedGate, cand.Status)
		require.NotNil(t, cand.GateAllowed)
		assert.False(t, *cand.GateAllowed)
		assert.Contains(t, cand.GateDecisionJSON, "critical_fixable")

		// A non-admin cannot bypass the gate; an admin can, and then no scan is needed.
		rep, _ = cov2UpdatesRun(t, e, Actor{Kind: ActorUser, UserID: mcpStarter, Username: "starter"}, updatesOpContainerUpdate,
			map[string]string{"container": "web", "ignore_gate": "true"}, RunOptions{})
		assert.Equal(t, RunDenied, rep.Run.Status)
		require.NotNil(t, rep.Denial)
		assert.Equal(t, http.StatusForbidden, rep.Denial.Status)
		assert.Empty(t, e.h.fd.creates)

		rep, err = cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "web", "ignore_gate": "true"}, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, rep.Run.Status)
		assert.Equal(t, 1, *scans)
		require.Len(t, e.h.fd.creates, 1)
		assert.Equal(t, "nginx:1.25", e.h.fd.creates[0].Req.Config.Image)
		run = cov2UpdatesLastRun(t, "web")
		assert.Equal(t, "success", run.Status)
		assert.Empty(t, run.GateDecisionJSON, "a bypassed gate records no verdict")
		assert.Contains(t, e.alerts, "update_applied:web")
	})

	t.Run("allowed when the scan is clean and the verdict is recorded", func(t *testing.T) {
		e := cov2UpdatesNewEnv(t)
		newPolicy(t)
		pull(e)
		cov2UpdatesStubScanner(t, func(string) (map[string]interface{}, error) {
			return cov2UpdatesVulnReport(map[string]interface{}{"VulnerabilityID": "CVE-2024-5", "PkgName": "zlib", "InstalledVersion": "1", "Severity": "LOW"}), nil
		})
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "web"}, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, rep.Run.Status)
		run := cov2UpdatesLastRun(t, "web")
		assert.Equal(t, "success", run.Status)
		assert.True(t, run.CanRollback)
		assert.Contains(t, run.GateDecisionJSON, `"allowed":true`)
		assert.Equal(t, cov2UpdatesNewImageID, run.NewImageID)
		assert.Equal(t, "sha256:newdig", run.NewDigest)
	})

	t.Run("a failing scan with scans required blocks the update", func(t *testing.T) {
		e := cov2UpdatesNewEnv(t)
		newPolicy(t)
		pull(e)
		cov2UpdatesStubScanner(t, func(string) (map[string]interface{}, error) { return nil, assert.AnError })
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "web"}, RunOptions{})
		require.Error(t, err)
		assert.Equal(t, RunFailed, rep.Run.Status)
		assert.Equal(t, "blocked", rep.Result.Data["status"])
		assert.Empty(t, e.h.fd.creates)
		assert.Contains(t, cov2UpdatesLastRun(t, "web").GateDecisionJSON, "not_scanned")
	})
}

func TestCov2UpdatesRunContainerStandaloneFailures(t *testing.T) {
	pull := func(e *cov2UpdatesEnv) {
		e.h.pullTarget["nginx:1.25"] = updatesMockImage{ID: cov2UpdatesNewImageID2, RepoDigests: []string{"docker.io/library/nginx@sha256:newdig2"}}
	}

	t.Run("creation failure leaves the container untouched and records a failed run", func(t *testing.T) {
		e := cov2UpdatesNewEnv(t)
		pull(e)
		e.h.fd.failOn["create web-lh-new-<ts>"] = 500
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "web"}, RunOptions{})
		require.Error(t, err)
		assert.Equal(t, RunFailed, rep.Run.Status)
		assert.Equal(t, "failed", rep.Result.Data["status"])
		run := cov2UpdatesLastRun(t, "web")
		assert.Equal(t, "failed", run.Status)
		assert.False(t, run.CanRollback)
		assert.Contains(t, run.Message, "could not create the new container")
		var legacy db.UpdateRollbackLog
		require.NoError(t, db.GormDB.Where("container_name = ?", "web").First(&legacy).Error)
		assert.Equal(t, "failed", legacy.Status)
		assert.NotContains(t, e.alerts, "update_applied:web")
		assert.NotContains(t, e.alerts, "update_rolled_back:web")
		assert.Equal(t, fakeID(1), e.h.fd.byName("web").ID, "the original container is still in place")
		assert.True(t, e.h.fd.byName("web").State.Running)
	})

	t.Run("unhealthy replacement is rolled back and reported", func(t *testing.T) {
		e := cov2UpdatesNewEnv(t)
		pull(e)
		e.h.fd.afterStart = func(c *container.InspectResponse) {
			if strings.HasPrefix(c.Name, "/web") && c.ID != fakeID(1) {
				c.State.Health = &container.Health{Status: container.Unhealthy}
			}
		}
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "web", "health_timeout": "5"}, RunOptions{})
		require.Error(t, err)
		assert.Equal(t, "rolled_back", rep.Result.Data["status"])
		run := cov2UpdatesLastRun(t, "web")
		assert.Equal(t, "rolled_back", run.Status)
		assert.False(t, run.CanRollback)
		assert.Contains(t, e.alerts, "update_rolled_back:web")
		assert.NotContains(t, e.alerts, "update_applied:web")
		var legacy db.UpdateRollbackLog
		require.NoError(t, db.GormDB.Where("container_name = ? AND status = ?", "web", "rolled_back").First(&legacy).Error)
		restored := e.h.fd.byName("web")
		require.NotNil(t, restored)
		assert.Equal(t, fakeID(1), restored.ID, "the original container was restored under its name")
		assert.True(t, restored.State.Running)
	})

	t.Run("a rollback that also fails raises attention", func(t *testing.T) {
		e := cov2UpdatesNewEnv(t)
		pull(e)
		e.h.fd.afterStart = func(c *container.InspectResponse) {
			if strings.HasPrefix(c.Name, "/web") && c.ID != fakeID(1) {
				c.State.Health = &container.Health{Status: container.Unhealthy}
			}
		}
		e.h.fd.failOn["rename web-lh-old-<ts> -> web"] = 500
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "web", "health_timeout": "5"}, RunOptions{})
		require.Error(t, err)
		assert.Equal(t, "rollback_failed", rep.Result.Data["status"])
		assert.Equal(t, "rollback_failed", cov2UpdatesLastRun(t, "web").Status)
		assert.Contains(t, e.alerts, "update_rolled_back:web")
		assert.EqualValues(t, 1, cov2UpdatesCount(t, &AttentionItem{}, "item_key = ?", rollbackAttentionKey("web")))
	})

	t.Run("compose-labelled container without a stack is guarded unless an admin forces it", func(t *testing.T) {
		e := cov2UpdatesNewEnv(t)
		ext := simpleInspect(30, "external-1", "redis:7")
		ext.Config.Labels = map[string]string{"com.docker.compose.project": "external"}
		e.h.fd.add(ext)
		e.h.imageMeta["redis:7"] = updatesMockImage{ID: "sha256:oldredis", RepoDigests: []string{"docker.io/library/redis@sha256:olddigest"}}
		e.h.fd.images["redis:7"] = true
		e.h.pullTarget["redis:7"] = updatesMockImage{ID: cov2UpdatesNewImageID, RepoDigests: []string{"docker.io/library/redis@sha256:newdigest"}}

		// Blocked by preflight without Force; nothing is pulled.
		rep, _ := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "external-1"}, RunOptions{})
		assert.Equal(t, RunBlocked, rep.Run.Status)
		assert.Zero(t, e.h.pullCount)

		// A non-admin reaching the run directly hits the same guard inside the run.
		require.NoError(t, db.GormDB.Create(&db.User{ID: 22, Username: "opstart", Email: "op@t", IsActive: true, CanStart: true}).Error)
		patternGeneration.Add(1)
		opUser := liveClaims(t, 22)
		_, err := runContainerUpdate(OpContext{Ctx: context.Background(), Cli: e.cli, Claims: opUser, Actor: Actor{Kind: ActorUser, UserID: 22},
			Params: map[string]string{"container": "external-1"}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "managed by compose project external")
		assert.Empty(t, e.h.fd.creates)
		// The direct run already pulled; restore the old image so the forced run has an update to apply.
		e.h.imageMeta["redis:7"] = updatesMockImage{ID: "sha256:oldredis", RepoDigests: []string{"docker.io/library/redis@sha256:olddigest"}}
		rep, err = cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, map[string]string{"container": "external-1"}, RunOptions{Force: true})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, rep.Run.Status)
		require.Len(t, e.h.fd.creates, 1)
	})

	t.Run("anonymous volumes block the run itself", func(t *testing.T) {
		e := cov2UpdatesNewEnv(t)
		anon := simpleInspect(31, "anon", "redis:7")
		anon.Mounts = []container.MountPoint{{Type: "volume", Name: strings.Repeat("a", 64), Destination: "/data"}}
		e.h.fd.add(anon)
		e.h.imageMeta["redis:7"] = updatesMockImage{ID: "sha256:oldredis", RepoDigests: []string{"docker.io/library/redis@sha256:olddigest"}}
		e.h.fd.images["redis:7"] = true
		e.h.pullTarget["redis:7"] = updatesMockImage{ID: cov2UpdatesNewImageID, RepoDigests: []string{"docker.io/library/redis@sha256:newdigest"}}
		admin := liveClaims(t, mcpAdmin)
		res, err := runContainerUpdate(OpContext{Ctx: context.Background(), Cli: e.cli, Claims: admin, Actor: cov2UpdatesAdmin(),
			Params: map[string]string{"container": "anon"}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "anonymous volumes")
		assert.Equal(t, "failed", res.Data["status"])
		assert.Empty(t, e.h.fd.creates, "data in anonymous volumes must not be orphaned")
	})
}

// ─── compose-managed container updates ──────────────────────────────────────

func TestCov2UpdatesRunContainerComposeManaged(t *testing.T) {
	newEnv := func(t *testing.T) *cov2UpdatesEnv {
		e := cov2UpdatesNewEnv(t)
		e.addStackContainers(t, "myapp")
		e.h.pullTarget["nginx:1.25"] = updatesMockImage{ID: cov2UpdatesNewImageID, RepoDigests: []string{"docker.io/library/nginx@sha256:composenew"}}
		return e
	}
	params := map[string]string{"container": "myapp-web-1", "health_timeout": "5"}

	t.Run("compose failure is reported without touching the container", func(t *testing.T) {
		e := newEnv(t)
		e.composeFn = func(cov2UpdatesComposeCall) ([]byte, error) {
			return []byte("pull access denied for nginx"), assert.AnError
		}
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, params, RunOptions{})
		require.ErrorIs(t, err, assert.AnError)
		assert.Equal(t, RunFailed, rep.Run.Status)
		run := cov2UpdatesLastRun(t, "myapp-web-1")
		assert.Equal(t, "failed", run.Status)
		assert.Contains(t, run.Message, "compose redeploy failed for stack myapp")
		assert.Contains(t, run.Message, "pull access denied")
		assert.Equal(t, "myapp", run.StackName)
		assert.Equal(t, "failed", cov2UpdatesLastLegacy(t, "myapp-web-1").Status)
		assert.Empty(t, e.h.fd.creates)
		assert.NotContains(t, e.alerts, "update_applied:myapp-web-1")
	})

	t.Run("success redeploys through compose, records stack state and a rollback point", func(t *testing.T) {
		e := newEnv(t)
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, params, RunOptions{})
		require.NoError(t, err)
		assert.Equal(t, RunSucceeded, rep.Run.Status)
		require.Len(t, e.composeCalls, 1)
		call := e.composeCalls[0]
		assert.Equal(t, "myapp", call.Project)
		assert.Equal(t, []string{"up", "-d", "--remove-orphans"}, call.Args)
		assert.Equal(t, "A=1\n", call.Env)
		assert.Empty(t, e.h.fd.creates, "compose, not the recreate engine, replaces the container")
		run := cov2UpdatesLastRun(t, "myapp-web-1")
		assert.Equal(t, "success", run.Status)
		assert.True(t, run.CanRollback)
		assert.Contains(t, run.Message, "Redeployed stack myapp")
		var stack db.Stack
		require.NoError(t, db.GormDB.Where("name = ?", "myapp").First(&stack).Error)
		assert.Equal(t, "running", stack.Status)
		assert.GreaterOrEqual(t, cov2UpdatesCount(t, &StackRevision{}, "stack_id = ?", stack.ID), int64(1))
	})

	t.Run("container missing after compose is a failure", func(t *testing.T) {
		e := newEnv(t)
		e.composeFn = func(cov2UpdatesComposeCall) ([]byte, error) {
			e.failInspect("myapp-web-1", 1)
			return []byte("ok"), nil
		}
		_, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, params, RunOptions{})
		require.Error(t, err)
		run := cov2UpdatesLastRun(t, "myapp-web-1")
		assert.Equal(t, "failed", run.Status)
		assert.Contains(t, run.Message, "could not be inspected")
	})

	unhealthy := func(e *cov2UpdatesEnv) func(cov2UpdatesComposeCall) ([]byte, error) {
		return func(cov2UpdatesComposeCall) ([]byte, error) {
			c := e.h.fd.byName("myapp-web-1")
			c.Config.Healthcheck = &container.HealthConfig{Test: []string{"CMD-SHELL", "false"}}
			c.State.Health = &container.Health{Status: container.Unhealthy, Log: []*container.HealthcheckResult{{Output: "connection refused"}}}
			return []byte("ok"), nil
		}
	}

	t.Run("health failure rolls the container back to the previous image", func(t *testing.T) {
		e := newEnv(t)
		e.composeFn = unhealthy(e)
		rep, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, params, RunOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rolled back")
		assert.Equal(t, RunFailed, rep.Run.Status)
		run := cov2UpdatesLastRun(t, "myapp-web-1")
		assert.Equal(t, "rolled_back", run.Status)
		assert.Contains(t, run.Message, "connection refused")
		assert.Contains(t, run.Message, "rolled back to previous image")
		assert.Contains(t, e.alerts, "update_rolled_back:myapp-web-1")
		require.Len(t, e.h.fd.creates, 1, "the previous image is recreated")
		assert.Equal(t, "sha256:oldmyapp-web-1", e.h.fd.creates[0].Req.Config.Image)
		var stack db.Stack
		require.NoError(t, db.GormDB.Where("name = ?", "myapp").First(&stack).Error)
		assert.Equal(t, int64(0), cov2UpdatesCount(t, &StackRevision{}, "stack_id = ? AND source = ?", stack.ID, RevisionSourceDeploy), "a rolled back update is not recorded as a deploy")
	})

	t.Run("a failed rollback is escalated", func(t *testing.T) {
		e := newEnv(t)
		e.composeFn = unhealthy(e)
		e.h.fd.failOn["create myapp-web-1-lh-new-<ts>"] = 500
		_, err := cov2UpdatesRun(t, e, cov2UpdatesAdmin(), updatesOpContainerUpdate, params, RunOptions{})
		require.Error(t, err)
		run := cov2UpdatesLastRun(t, "myapp-web-1")
		assert.Equal(t, "rollback_failed", run.Status)
		assert.Contains(t, run.Message, "rollback failed")
		assert.Contains(t, e.alerts, "update_rolled_back:myapp-web-1")
		assert.EqualValues(t, 1, cov2UpdatesCount(t, &AttentionItem{}, "item_key = ?", rollbackAttentionKey("myapp-web-1")))
	})
}

func cov2UpdatesLastLegacy(t *testing.T, name string) db.UpdateRollbackLog {
	t.Helper()
	var l db.UpdateRollbackLog
	require.NoError(t, db.GormDB.Where("container_name = ?", name).Order("id desc").First(&l).Error)
	return l
}

// ─── persistence helpers ─────────────────────────────────────────────────────

func TestCov2UpdatesRecordHelpers(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	updatesNow = func() time.Time { return now }

	long := strings.Repeat("x", 600)
	r := recordUpdateRun(UpdateRun{Subject: "a", Kind: "container", Status: "success", CanRollback: false, Message: long, StartedAt: now.Add(-2 * time.Second)}, []string{"w1", "w2"})
	assert.Len(t, r.Message, 490)
	assert.EqualValues(t, 2000, r.DurationMs)
	assert.Equal(t, `["w1","w2"]`, r.WarningsJSON)
	var stored UpdateRun
	require.NoError(t, db.GormDB.First(&stored, r.ID).Error)
	assert.False(t, stored.CanRollback)

	r2 := recordUpdateRun(UpdateRun{Subject: "b", Kind: "container", Status: "success", CanRollback: true}, nil)
	stored = UpdateRun{}
	require.NoError(t, db.GormDB.First(&stored, r2.ID).Error)
	assert.True(t, stored.CanRollback)
	assert.Equal(t, now, stored.StartedAt.UTC(), "an unset start time defaults to now")
	assert.Empty(t, stored.WarningsJSON)

	recordLegacyRollbackLog("a", "sha256:"+strings.Repeat("1", 64), "short", "success", long)
	var legacy db.UpdateRollbackLog
	require.NoError(t, db.GormDB.Where("container_name = ?", "a").First(&legacy).Error)
	assert.Equal(t, strings.Repeat("1", 12), legacy.OldImageID)
	assert.Equal(t, "short", legacy.NewImageID)
	assert.LessOrEqual(t, len(legacy.Message), 454)

	require.NoError(t, db.GormDB.Create(&UpdateCandidate{Subject: "a", NodeID: NodeID, Image: "i", CurrentDigest: "sha256:old", Status: updatesCandAvailable, LastCheckedAt: now}).Error)
	updatesMarkCandidateApplied("a", "", updatesCandApplied)
	var cand UpdateCandidate
	require.NoError(t, db.GormDB.Where("subject = ?", "a").First(&cand).Error)
	assert.Equal(t, updatesCandApplied, cand.Status)
	assert.Equal(t, "sha256:old", cand.CurrentDigest, "an empty digest keeps the stored one")
	updatesMarkCandidateApplied("a", "sha256:new", updatesCandUpToDate)
	require.NoError(t, db.GormDB.Where("subject = ?", "a").First(&cand).Error)
	assert.Equal(t, "sha256:new", cand.CurrentDigest)
	updatesMarkCandidateApplied("unknown", "sha256:x", updatesCandApplied) // no row: no effect, no panic

	updatesUpdateCandidateGate("a", updatesGateSummary{Allowed: false, Image: "i"}, updatesCandBlockedGate)
	require.NoError(t, db.GormDB.Where("subject = ?", "a").First(&cand).Error)
	assert.Equal(t, updatesCandBlockedGate, cand.Status)
	require.NotNil(t, cand.GateAllowed)
	assert.False(t, *cand.GateAllowed)
	assert.Contains(t, cand.GateDecisionJSON, `"allowed":false`)

	assert.Equal(t, "", shortUpdateID(""))
	assert.Equal(t, "abc", shortUpdateID("sha256:abc"))
	assert.Equal(t, strings.Repeat("f", 12), shortUpdateID("sha256:"+strings.Repeat("f", 64)))

	// Without a database every helper is a harmless no-op.
	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })
	nr := recordUpdateRun(UpdateRun{Subject: "z", Kind: "container", Status: "success"}, nil)
	assert.Zero(t, nr.ID)
	recordLegacyRollbackLog("z", "a", "b", "success", "m")
	updatesMarkCandidateApplied("z", "d", "s")
	updatesUpdateCandidateGate("z", updatesGateSummary{}, "s")
	assert.Nil(t, updatesFindScanByDigest("sha256:x"))
	_, found := findManagedStack("anything")
	assert.False(t, found)
}

func TestCov2UpdatesFindManagedStack(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	s := db.Stack{Name: "MyApp", ComposeContent: "x"}
	require.NoError(t, db.GormDB.Create(&s).Error)

	got, ok := findManagedStack("myapp")
	require.True(t, ok)
	assert.Equal(t, s.ID, got.ID, "names match case-insensitively")
	got, ok = findManagedStack("  MYAPP ")
	require.True(t, ok)
	assert.Equal(t, s.ID, got.ID)
	got, ok = findManagedStack(strings.TrimSpace(" 1"))
	require.True(t, ok, "numeric IDs resolve too")
	assert.Equal(t, "MyApp", got.Name)
	_, ok = findManagedStack("999")
	assert.False(t, ok)
	_, ok = findManagedStack("")
	assert.False(t, ok)
	_, ok = findManagedStack("   ")
	assert.False(t, ok)
	_, ok = findManagedStack("other")
	assert.False(t, ok)
}

// ─── rollback of an applied update ───────────────────────────────────────────

func TestCov2UpdatesRollbackRunRefusals(t *testing.T) {
	e := cov2UpdatesNewEnv(t)
	ctx := context.Background()
	admin := liveClaims(t, mcpAdmin)
	starter := liveClaims(t, mcpStarter)
	mkRun := func(r UpdateRun) uint {
		r.StartedAt = time.Now()
		if r.Kind == "" {
			r.Kind = "container"
		}
		require.NoError(t, db.GormDB.Create(&r).Error)
		return r.ID
	}
	good := UpdateRun{Subject: "web", Image: "nginx:1.25", Status: "success", PreviousImageID: "sha256:oldweb1111", NewImageID: "sha256:new", CanRollback: true}

	check := func(claims *UserClaims, cli *client.Client, id uint, wantStatus int, wantMsg string) {
		t.Helper()
		rb, status, err := updatesRollbackRun(ctx, cli, claims, id)
		require.Error(t, err, wantMsg)
		assert.Equal(t, wantStatus, status, wantMsg)
		assert.Contains(t, err.Error(), wantMsg)
		_ = rb
	}

	goodID := mkRun(good)
	check(admin, nil, goodID, http.StatusServiceUnavailable, "docker is unavailable")
	check(liveClaims(t, mcpObserver), e.cli, goodID, http.StatusForbidden, "not permitted")
	check(admin, e.cli, 9999, http.StatusNotFound, "update run not found")
	check(starter, e.cli, mkRun(UpdateRun{Subject: "db", Image: "postgres:16", Status: "success", PreviousImageID: "sha256:x"}), http.StatusNotFound, "update run not found")

	failed := good
	failed.Status = "failed"
	check(admin, e.cli, mkRun(failed), http.StatusConflict, "no previous image")
	noPrev := good
	noPrev.PreviousImageID = ""
	check(admin, e.cli, mkRun(noPrev), http.StatusConflict, "no previous image")
	done := good
	done.RolledBackByRunID = 5
	check(admin, e.cli, mkRun(done), http.StatusConflict, "already been rolled back")
	plat := UpdateRun{Subject: "lighthouse", Image: "lighthouse:latest", Status: "success", PreviousImageID: "sha256:x"}
	check(admin, e.cli, mkRun(plat), http.StatusForbidden, "platform container")
	check(admin, e.cli, mkRun(UpdateRun{Subject: "ghost", Image: "x:1", Status: "success", PreviousImageID: "sha256:x"}), http.StatusNotFound, "not found")

	gone := good
	gone.PreviousImageID = "sha256:pruned0000000000"
	check(admin, e.cli, mkRun(gone), http.StatusConflict, "no longer present")

	// Concurrent change on the container.
	release, ok := tryLockEdit(fakeID(1))
	require.True(t, ok)
	check(admin, e.cli, goodID, http.StatusConflict, "already in progress")
	release()

	// Inspect failing after the image check.
	e.failInspect("web", 2)
	check(admin, e.cli, goodID, http.StatusNotFound, "container not found")
	e.clearInspectFail("web")

	// None of the refusals changed the container or the run.
	assert.Empty(t, e.h.fd.creates)
	var orig UpdateRun
	require.NoError(t, db.GormDB.First(&orig, goodID).Error)
	assert.True(t, orig.CanRollback)
	assert.Zero(t, orig.RolledBackByRunID)
}

func TestCov2UpdatesRollbackRunRecreateFailureAndSuccess(t *testing.T) {
	e := cov2UpdatesNewEnv(t)
	ctx := context.Background()
	admin := liveClaims(t, mcpAdmin)
	e.backupErr = assert.AnError
	orig := UpdateRun{Subject: "web", Kind: "container", Image: "nginx:1.25", Status: "success", PreviousImageID: "sha256:oldweb1111",
		PreviousDigest: "sha256:pd", NewDigest: "sha256:nd", NewImageID: "sha256:new", CanRollback: true, StartedAt: time.Now()}
	require.NoError(t, db.GormDB.Create(&orig).Error)

	// Recreating from the previous image fails: a failed rollback run is recorded, the original stays rollback-able.
	e.h.fd.failOn["create web-lh-new-<ts>"] = 500
	rb, status, err := updatesRollbackRun(ctx, e.cli, admin, orig.ID)
	require.Error(t, err)
	assert.Equal(t, http.StatusUnprocessableEntity, status)
	require.NotNil(t, rb)
	assert.Equal(t, "failed", rb.Status)
	assert.Equal(t, orig.ID, rb.RollbackOfRunID)
	var stored UpdateRun
	require.NoError(t, db.GormDB.First(&stored, orig.ID).Error)
	assert.True(t, stored.CanRollback)
	assert.Zero(t, stored.RolledBackByRunID)
	assert.Contains(t, rb.WarningsJSON, "Safety backup before rollback failed")

	// Retry succeeds, links both runs, audits and alerts.
	delete(e.h.fd.failOn, "create web-lh-new-<ts>")
	rb, status, err = updatesRollbackRun(ctx, e.cli, admin, orig.ID)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "success", rb.Status)
	assert.Equal(t, "sha256:oldweb1111", rb.NewImageID)
	assert.Equal(t, "sha256:nd", rb.PreviousDigest)
	assert.Equal(t, "sha256:pd", rb.NewDigest)
	stored = UpdateRun{}
	require.NoError(t, db.GormDB.First(&stored, orig.ID).Error)
	assert.False(t, stored.CanRollback)
	assert.Equal(t, rb.ID, stored.RolledBackByRunID)
	assert.Contains(t, e.alerts, "update_rolled_back:web")
	assert.EqualValues(t, 1, cov2UpdatesCount(t, &db.AuditLog{}, "action = ?", "UPDATE_ROLLBACK"))

	// A second rollback of the same run is refused.
	_, status, err = updatesRollbackRun(ctx, e.cli, admin, orig.ID)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, status)
}
