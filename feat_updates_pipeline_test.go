package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type updatesMockImage struct {
	ID          string
	RepoDigests []string
	Labels      map[string]string
}

type updatesDockerHarness struct {
	fd         *fakeDocker
	cli        *client.Client
	mu         sync.Mutex
	imageMeta  map[string]updatesMockImage
	pullTarget map[string]updatesMockImage
	pullCount  int
}

func newUpdatesDockerHarness(t *testing.T) *updatesDockerHarness {
	t.Helper()
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	prevMode := LighthouseMode
	LighthouseMode = "standalone"
	prevPoll, prevStable := healthPollInterval, healthStableWindow
	healthPollInterval, healthStableWindow = 2*time.Millisecond, 10*time.Millisecond
	prevSkip := updatesSkipSSRFCheck
	prevHTTP := updatesAllowInsecureHTTP
	prevEmitAlert := updatesEmitAlert
	updatesSkipSSRFCheck = true
	updatesAllowInsecureHTTP = true
	t.Cleanup(func() {
		LighthouseMode = prevMode
		healthPollInterval, healthStableWindow = prevPoll, prevStable
		updatesSkipSSRFCheck = prevSkip
		updatesAllowInsecureHTTP = prevHTTP
		updatesNow = time.Now
		updatesBackupBeforeChange = BackupBeforeChange
		updatesEmitAlert = prevEmitAlert
		composeRunner = runComposeCommand
	})

	fd := newFakeDocker()
	fd.networks["frontend"] = true
	fd.networks["backend"] = true

	web := richInspect()
	web.Image = "sha256:oldweb1111"
	web.Config.Image = "nginx:1.25"
	fd.add(web)
	fd.add(simpleInspect(2, "db", "postgres:16"))
	fd.add(simpleInspect(3, "lighthouse", "lighthouse:latest"))

	h := &updatesDockerHarness{
		fd: fd,
		imageMeta: map[string]updatesMockImage{
			"nginx:1.25": {
				ID:          "sha256:oldweb1111",
				RepoDigests: []string{"docker.io/library/nginx@sha256:olddigest1111"},
				Labels:      map[string]string{"org.opencontainers.image.source": "https://github.com/nginx/nginx"},
			},
			"sha256:oldweb1111": {
				ID:          "sha256:oldweb1111",
				RepoDigests: []string{"docker.io/library/nginx@sha256:olddigest1111"},
			},
			"postgres:16": {
				ID:          "sha256:olddb2222",
				RepoDigests: []string{"docker.io/library/postgres@sha256:olddbdigest"},
			},
			"lighthouse:latest": {
				ID:          "sha256:lh3333",
				RepoDigests: []string{"ghcr.io/lighthouse/lighthouse@sha256:lhdigest"},
			},
		},
		pullTarget: map[string]updatesMockImage{},
	}
	for k := range h.imageMeta {
		fd.images[k] = true
	}

	h.cli = mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		p := versionPrefixRE.ReplaceAllString(req.URL.Path, "")
		if req.Method == http.MethodPost && p == "/images/create" {
			fromImage := req.URL.Query().Get("fromImage")
			tag := req.URL.Query().Get("tag")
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
				h.imageMeta[ref] = next
				h.imageMeta[shortRef] = next
				h.imageMeta[next.ID] = next
				h.fd.mu.Lock()
				h.fd.images[ref] = true
				h.fd.images[shortRef] = true
				h.fd.images[next.ID] = true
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
					"Id":          meta.ID,
					"RepoTags":    []string{ref},
					"RepoDigests": meta.RepoDigests,
					"Config":      map[string]interface{}{"Labels": meta.Labels},
				}), nil
			}
		}
		return fd.roundTrip(req)
	})
	return h
}

func updatesRequest(t *testing.T, cli *client.Client, userID int, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	e := echo.New()
	g := e.Group("/api")
	g.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if userID > 0 {
				var u db.User
				if err := db.GormDB.First(&u, userID).Error; err == nil {
					mockClaimsContext(c, &UserClaims{
						ID:       int(u.ID),
						Username: u.Username,
						IsAdmin:  u.IsAdmin,
					})
				} else {
					mockClaimsContext(c, &UserClaims{ID: userID, Username: "ghost"})
				}
			}
			return next(c)
		}
	})
	RegisterUpdateRoutes(g, cli)
	registerUpdatesFeatureRoutes(g, cli)

	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func TestUpdatesWorker_CooldownWindowHoldNotifyAndApproval(t *testing.T) {
	h := newUpdatesDockerHarness(t)

	// Add a second admin for separation-of-duties approval tests.
	require.NoError(t, db.GormDB.Create(&db.User{
		ID: 11, Username: "admin2", Email: "admin2@t", IsAdmin: true, IsActive: true,
	}).Error)

	const (
		digNewWeb = "sha256:newwebdigest9999999999999999999999999999999999999999999999999999"
		digSameDB = "sha256:olddbdigest"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/library/nginx/manifests/1.25":
			w.Header().Set("Content-Type", updatesMediaOCIManifestV1)
			w.Header().Set("Docker-Content-Digest", digNewWeb)
			w.WriteHeader(http.StatusOK)
		case "/v2/library/postgres/manifests/16":
			w.Header().Set("Content-Type", updatesMediaOCIManifestV1)
			w.Header().Set("Docker-Content-Digest", digSameDB)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL, _ := url.Parse(srv.URL)

	rc := newUpdatesRegistryClient()
	rc.endpointForHost = func(parsed updatesParsedRef, reg *db.Registry) (string, string) {
		return srvURL.Scheme, srvURL.Host
	}

	fakeNow := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	updatesNow = func() time.Time { return fakeNow }

	var emittedAlerts []string
	eng := newUpdatesEngine(h.cli)
	eng.now = func() time.Time { return fakeNow }
	eng.registry = rc
	eng.emit = func(ev, subj, det string) {
		emittedAlerts = append(emittedAlerts, ev+":"+subj)
	}

	// Policy for web: notify mode with 24h cooldown.
	require.NoError(t, db.GormDB.Create(&UpdatePolicy{
		Scope: updatesScopeContainer, Subject: "web", Mode: updatesModeNotify, CooldownHours: 24,
	}).Error)

	// 1. At t0, update is newly seen -> enters cooldown (alert NOT emitted yet).
	cands, err := eng.RunCycle(context.Background(), true)
	require.NoError(t, err)
	require.Len(t, cands, 2) // web + db (lighthouse platform skipped)

	var webCand UpdateCandidate
	require.NoError(t, db.GormDB.Where("subject = ?", "web").First(&webCand).Error)
	assert.Equal(t, updatesCandCooldown, webCand.Status)
	assert.Empty(t, emittedAlerts)

	// 2. Advance 12h while an active UpdatesHeld maintenance window covers web -> held.
	fakeNow = fakeNow.Add(12 * time.Hour)
	mStart := fakeNow.Add(-5 * time.Minute)
	mEnd := fakeNow.Add(30 * time.Minute)
	require.NoError(t, db.GormDB.Create(&MaintenanceWindow{
		Name: "day-freeze", ScopeKind: maintScopeAll, StartsAt: &mStart, EndsAt: &mEnd, HoldUpdates: true,
	}).Error)
	_, err = eng.RunCycle(context.Background(), true)
	require.NoError(t, err)
	require.NoError(t, db.GormDB.Where("subject = ?", "web").First(&webCand).Error)
	assert.Equal(t, updatesCandHeld, webCand.Status)

	// 3. Advance past cooldown (t0 + 25h, after freeze ends) -> notify raises attention + emits alert once.
	fakeNow = fakeNow.Add(13 * time.Hour)
	_, err = eng.RunCycle(context.Background(), true)
	require.NoError(t, err)
	require.NoError(t, db.GormDB.Where("subject = ?", "web").First(&webCand).Error)
	assert.Equal(t, updatesCandAvailable, webCand.Status)
	assert.Equal(t, []string{"update_available:web"}, emittedAlerts)

	var att AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", "update:web").First(&att).Error)
	assert.Equal(t, AttentionOpen, att.Status)

	// Second tick does NOT duplicate the alert.
	_, err = eng.RunCycle(context.Background(), true)
	require.NoError(t, err)
	assert.Len(t, emittedAlerts, 1)

	// 4. Switch web to approval mode -> creates UpdateApproval; self-approval is rejected!
	require.NoError(t, db.GormDB.Model(&UpdatePolicy{}).Where("subject = ?", "web").Update("mode", updatesModeApproval).Error)
	_, err = eng.RunCycle(context.Background(), true)
	require.NoError(t, err)
	require.NoError(t, db.GormDB.Where("subject = ?", "web").First(&webCand).Error)
	assert.Equal(t, updatesCandPendingApproval, webCand.Status)

	// Request an approval as admin 1 (mcpAdmin), then verify admin 1 cannot self-approve.
	reqAppRec := updatesRequest(t, h.cli, mcpAdmin, http.MethodPost, "/api/updates/approvals", `{"subject":"web","note":"please approve"}`)
	require.Equal(t, http.StatusCreated, reqAppRec.Code)
	var createdApp UpdateApproval
	require.NoError(t, json.Unmarshal(reqAppRec.Body.Bytes(), &createdApp))

	selfRec := updatesRequest(t, h.cli, mcpAdmin, http.MethodPost, "/api/updates/approvals/"+strconv.Itoa(int(createdApp.ID))+"/approve", `{}`)
	assert.Equal(t, http.StatusForbidden, selfRec.Code, "self-approval must be rejected")

	// Prepare pulled image in harness so admin2's approval applies cleanly.
	h.pullTarget["nginx:1.25"] = updatesMockImage{
		ID:          "sha256:newweb2222",
		RepoDigests: []string{"docker.io/library/nginx@" + digNewWeb},
	}
	otherRec := updatesRequest(t, h.cli, 11, http.MethodPost, "/api/updates/approvals/"+strconv.Itoa(int(createdApp.ID))+"/approve", `{"note":"LGTM"}`)
	require.Equal(t, http.StatusOK, otherRec.Code, otherRec.Body.String())

	var updatedApp UpdateApproval
	require.NoError(t, db.GormDB.First(&updatedApp, createdApp.ID).Error)
	assert.Equal(t, updatesApprovalApplied, updatedApp.Status)
	assert.Equal(t, 11, updatedApp.DecidedByID)
}

func TestUpdatesApply_StandaloneRecreateGateRollbackComposeAndPlatformRefusal(t *testing.T) {
	h := newUpdatesDockerHarness(t)

	var backupCalls int
	updatesBackupBeforeChange = func(_ context.Context, reason string) error {
		backupCalls++
		return nil
	}
	var alertsSeen []string
	updatesEmitAlert = func(ev, subj, det string) {
		alertsSeen = append(alertsSeen, ev+":"+subj)
	}

	// 1. VulnerabilityGate blocks when require_scan=true and new image has critical fixable CVE.
	require.NoError(t, db.GormDB.Create(&UpdatePolicy{
		Scope: updatesScopeContainer, Subject: "web", Mode: updatesModeNotify, RequireScan: true, HealthTimeoutSeconds: 5,
	}).Error)
	supplySeedScan(t, "nginx:1.25", "sha256:oldweb1111", time.Hour, trivyJSON(
		tv{"CVE-2024-0001", "openssl", "1.0", "1.1", "CRITICAL"},
		tv{"CVE-2024-9999", "zlib", "1.0", "", "LOW"},
	))
	supplySeedScan(t, "nginx:1.25-new", "sha256:newdig2222", 10*time.Minute, trivyJSON(
		tv{"CVE-2024-0001", "openssl", "1.0", "1.1", "CRITICAL"},
		tv{"CVE-2024-0002", "curl", "1.0", "1.1", "CRITICAL"},
	))

	// Check gate diff directly.
	gs := updatesEvaluateGate(context.Background(), "nginx:1.25", "nginx:1.25", "sha256:newdig2222", true, false)
	assert.False(t, gs.Allowed)
	require.NotNil(t, gs.Diff)
	assert.True(t, gs.Diff.Available)
	assert.Equal(t, 1, gs.Diff.NewCount)
	assert.Equal(t, 1, gs.Diff.FixedCount)
	assert.Equal(t, 1, gs.Diff.UnchangedCount)

	// Switch require_scan=false to test full apply + networks preserved + backup hook + rollback.
	require.NoError(t, db.GormDB.Model(&UpdatePolicy{}).Where("subject = ?", "web").Update("require_scan", false).Error)

	h.pullTarget["nginx:1.25"] = updatesMockImage{
		ID:          "sha256:newweb2222",
		RepoDigests: []string{"docker.io/library/nginx@sha256:newdig2222"},
	}

	// 2. Dry-run returns plan without pulling or recreating.
	dryRec := updatesRequest(t, h.cli, mcpAdmin, http.MethodPost, "/api/updates/apply", `{"subject":"web","dry_run":true}`)
	require.Equal(t, http.StatusOK, dryRec.Code)
	assert.Contains(t, dryRec.Body.String(), "Would pull nginx:1.25")
	assert.Equal(t, 0, h.pullCount)

	// 3. Apply succeeds, calls backup hook, preserves both frontend & backend networks, keeps previous image ID!
	applyRec := updatesRequest(t, h.cli, mcpAdmin, http.MethodPost, "/api/updates/apply", `{"subject":"web"}`)
	require.Equal(t, http.StatusOK, applyRec.Code, applyRec.Body.String())
	assert.Equal(t, 1, backupCalls)
	assert.Equal(t, 1, h.pullCount)
	assert.Contains(t, alertsSeen, "update_applied:web")

	require.Len(t, h.fd.creates, 1, applyRec.Body.String())
	assert.Equal(t, "nginx:1.25", h.fd.creates[0].Req.Config.Image)
	require.NotEmpty(t, h.fd.connects, "extra network (backend) must be re-attached")
	assert.Equal(t, "backend", h.fd.connects[0].Network)

	var run UpdateRun
	require.NoError(t, db.GormDB.Where("subject = ? AND status = ?", "web", "success").First(&run).Error)
	assert.Equal(t, "sha256:oldweb1111", run.PreviousImageID)
	assert.Equal(t, "sha256:newweb2222", run.NewImageID)
	assert.True(t, run.CanRollback)

	var legacyLog db.UpdateRollbackLog
	require.NoError(t, db.GormDB.Where("container_name = ? AND status = ?", "web", "success").First(&legacyLog).Error)

	// 4. One-click rollback restores previous image ID.
	rbBody, _ := json.Marshal(map[string]uint{"run_id": run.ID})
	rbRec := updatesRequest(t, h.cli, mcpAdmin, http.MethodPost, "/api/updates/rollback", string(rbBody))
	require.Equal(t, http.StatusOK, rbRec.Code, rbRec.Body.String())
	assert.Contains(t, alertsSeen, "update_rolled_back:web")

	var updatedOrig UpdateRun
	require.NoError(t, db.GormDB.First(&updatedOrig, run.ID).Error)
	assert.False(t, updatedOrig.CanRollback)
	assert.NotZero(t, updatedOrig.RolledBackByRunID)

	// 5. Health-gate failure triggers automatic rollback.
	h.pullTarget["nginx:1.25"] = updatesMockImage{
		ID:          "sha256:brokenweb3333",
		RepoDigests: []string{"docker.io/library/nginx@sha256:brokendigest"},
	}
	h.fd.afterStart = func(c *container.InspectResponse) {
		if strings.HasPrefix(c.Name, "/web") {
			c.State.Health = &container.Health{Status: container.Unhealthy}
		}
	}
	failApplyRec := updatesRequest(t, h.cli, mcpAdmin, http.MethodPost, "/api/updates/apply", `{"subject":"web"}`)
	require.Equal(t, http.StatusOK, failApplyRec.Code)
	assert.Contains(t, failApplyRec.Body.String(), `"rolled_back"`)
	h.fd.afterStart = nil

	// 6. Platform container is always refused.
	platRec := updatesRequest(t, h.cli, mcpAdmin, http.MethodPost, "/api/updates/apply", `{"subject":"lighthouse"}`)
	assert.Equal(t, http.StatusForbidden, platRec.Code)

	// 7. Compose-managed container uses composeRunner stack path.
	stackCtr := simpleInspect(4, "app_web_1", "nginx:1.25")
	stackCtr.Image = "sha256:oldweb1111"
	stackCtr.Config.Labels = map[string]string{"com.docker.compose.project": "myapp"}
	h.fd.add(stackCtr)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "myapp", ComposeContent: "services:\n  web:\n    image: nginx:1.25\n"}).Error)

	h.pullTarget["nginx:1.25"] = updatesMockImage{
		ID:          "sha256:compose4444",
		RepoDigests: []string{"docker.io/library/nginx@sha256:composedigest"},
	}
	composeCalled := false
	composeRunner = func(projectName, composeYAML, envContent string, args ...string) ([]byte, error) {
		composeCalled = true
		assert.Equal(t, "myapp", projectName)
		return []byte("ok"), nil
	}
	composeRec := updatesRequest(t, h.cli, mcpAdmin, http.MethodPost, "/api/updates/apply", `{"subject":"app_web_1"}`)
	require.Equal(t, http.StatusOK, composeRec.Code, composeRec.Body.String())
	assert.True(t, composeCalled)
}

func TestUpdatesPermissionsVisibilityAndMCP(t *testing.T) {
	h := newUpdatesDockerHarness(t)
	setMCPGlobals(t, true, true, true, true)

	// Seed two candidates: web (visible to mcpStarter ^web$) and db (hidden from mcpStarter).
	require.NoError(t, db.GormDB.Create(&UpdateCandidate{
		Subject: "web", NodeID: NodeID, ContainerID: "0001", Image: "nginx:1.25",
		CurrentDigest: "sha256:old", NewDigest: "sha256:new", Status: updatesCandAvailable, LastCheckedAt: time.Now(),
	}).Error)
	require.NoError(t, db.GormDB.Create(&UpdateCandidate{
		Subject: "db", NodeID: NodeID, ContainerID: "0002", Image: "postgres:16",
		CurrentDigest: "sha256:old", NewDigest: "sha256:new", Status: updatesCandAvailable, LastCheckedAt: time.Now(),
	}).Error)
	require.NoError(t, db.GormDB.Create(&UpdateCandidate{
		Subject: "lighthouse", NodeID: NodeID, ContainerID: "0003", Image: "lighthouse:latest",
		CurrentDigest: "sha256:old", NewDigest: "sha256:new", Status: updatesCandAvailable, LastCheckedAt: time.Now(),
	}).Error)

	// Observer (no CanStart) cannot apply.
	obsApply := updatesRequest(t, h.cli, mcpObserver, http.MethodPost, "/api/updates/apply", `{"subject":"web"}`)
	assert.Equal(t, http.StatusForbidden, obsApply.Code)

	// Starter (CanStart, ^web$) cannot access policies or approvals (admin only).
	polRec := updatesRequest(t, h.cli, mcpStarter, http.MethodGet, "/api/updates/policies", "")
	assert.Equal(t, http.StatusForbidden, polRec.Code)
	appRec := updatesRequest(t, h.cli, mcpStarter, http.MethodGet, "/api/updates/approvals", "")
	assert.Equal(t, http.StatusForbidden, appRec.Code)

	// Starter cannot apply update to db (outside visibility).
	dbApply := updatesRequest(t, h.cli, mcpStarter, http.MethodPost, "/api/updates/apply", `{"subject":"db"}`)
	assert.Equal(t, http.StatusForbidden, dbApply.Code)

	// Starter sees only web in /api/updates/candidates (not db, not lighthouse).
	candRec := updatesRequest(t, h.cli, mcpStarter, http.MethodGet, "/api/updates/candidates", "")
	require.Equal(t, http.StatusOK, candRec.Code)
	var cands []updateCandidateView
	require.NoError(t, json.Unmarshal(candRec.Body.Bytes(), &cands))
	require.Len(t, cands, 1)
	assert.Equal(t, "web", cands[0].Subject)

	// MCP list_update_candidates enforces identical visibility scoping.
	ctx := context.WithValue(context.Background(), "userClaims", &UserClaims{ID: mcpStarter, Username: "starter"})
	res, err := mcpListUpdateCandidatesHandler()(ctx, mcp.CallToolRequest{})
	require.NoError(t, err)
	require.False(t, res.IsError)
	txt := res.Content[0].(mcp.TextContent).Text
	assert.Contains(t, txt, `"web"`)
	assert.NotContains(t, txt, `"db"`)
	assert.NotContains(t, txt, `"lighthouse"`)

	// GET /api/updates/check?remote=true returns update_available (B-06) without calling ImagePull.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", updatesMediaOCIManifestV1)
		if strings.Contains(r.URL.Path, "nginx") {
			w.Header().Set("Docker-Content-Digest", "sha256:remotenew")
		} else {
			w.Header().Set("Docker-Content-Digest", "sha256:olddbdigest")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	srvURL, _ := url.Parse(srv.URL)
	sharedUpdatesEngineMu.Lock()
	sharedUpdatesEngine = newUpdatesEngine(h.cli)
	sharedUpdatesEngine.registry = func() updatesRegistryChecker {
		rc := newUpdatesRegistryClient()
		rc.endpointForHost = func(parsed updatesParsedRef, reg *db.Registry) (string, string) {
			return srvURL.Scheme, srvURL.Host
		}
		return rc
	}()
	sharedUpdatesEngineMu.Unlock()

	chkRec := updatesRequest(t, h.cli, mcpStarter, http.MethodGet, "/api/updates/check?remote=true", "")
	require.Equal(t, http.StatusOK, chkRec.Code)
	var chkItems []UpdateCheckItem
	require.NoError(t, json.Unmarshal(chkRec.Body.Bytes(), &chkItems))
	require.Len(t, chkItems, 1)
	assert.Equal(t, "web", chkItems[0].ContainerName)
	assert.True(t, chkItems[0].UpdateAvailable)
	assert.Equal(t, 0, h.pullCount, "remote check must not pull images")
}
