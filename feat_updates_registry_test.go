package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setupUpdatesTestEnv(t *testing.T) {
	t.Helper()
	require.NoError(t, db.InitDB(":memory:"))

	prevSkip := updatesSkipSSRFCheck
	prevHTTP := updatesAllowInsecureHTTP
	updatesSkipSSRFCheck = true
	updatesAllowInsecureHTTP = true
	t.Cleanup(func() {
		updatesSkipSSRFCheck = prevSkip
		updatesAllowInsecureHTTP = prevHTTP
		updatesNow = time.Now
		updatesBackupBeforeChange = BackupBeforeChange
	})
}

func TestUpdatesExactRegistryHostMatching(t *testing.T) {
	setupUpdatesTestEnv(t)

	regs := []db.Registry{
		{Name: "ghcr", URL: "https://ghcr.io", Username: "gh-user", Password: "secret-gh-token"},
		{Name: "hub", URL: "https://index.docker.io/v1/", Username: "hub-user", Password: "hub-password"},
		{Name: "private", URL: "registry.local:5000", Username: "priv-user", Password: "priv-password"},
	}

	assert.NotNil(t, updatesMatchRegistry("ghcr.io/acme/api:1.2.3", regs))
	assert.Equal(t, "gh-user", updatesMatchRegistry("ghcr.io/acme/api:1.2.3", regs).Username)

	// S-08 regression: prefix match must NEVER match ghcr.io against ghcr.io.evil.net.
	assert.Nil(t, updatesMatchRegistry("ghcr.io.evil.net/acme/api:1.2.3", regs))
	assert.Nil(t, updatesMatchRegistry("evil-ghcr.io/acme/api:1.2.3", regs))

	// Docker Hub aliases normalize to docker.io.
	mHub := updatesMatchRegistry("nginx:1.27", regs)
	require.NotNil(t, mHub)
	assert.Equal(t, "hub-user", mHub.Username)

	mPriv := updatesMatchRegistry("registry.local:5000/team/app:v2", regs)
	require.NotNil(t, mPriv)
	assert.Equal(t, "priv-user", mPriv.Username)
}

func TestUpdatesRegistry_BearerAuthETagRateLimitAndEvilHost(t *testing.T) {
	setupUpdatesTestEnv(t)

	require.NoError(t, db.GormDB.Create(&db.Registry{
		Name: "ghcr", URL: "https://ghcr.io", Username: "alice", Password: "top-secret-password",
	}).Error)

	const (
		digV1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
		digV2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	)

	var (
		tokenAuthSeen atomic.Value
		headCalls     atomic.Int32
		rateLimitOnce atomic.Bool
		currentDigest atomic.Value
		currentETag   atomic.Value
	)
	currentDigest.Store(digV1)
	currentETag.Store(`"etag-1"`)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			tokenAuthSeen.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok-abc"})
			return
		}
		if r.URL.Path == "/v2/org/app/manifests/latest" {
			headCalls.Add(1)
			if r.Header.Get("Authorization") != "Bearer tok-abc" {
				w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/token",service="ghcr.io",scope="repository:org/app:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if rateLimitOnce.Swap(false) {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			etag := currentETag.Load().(string)
			if r.Header.Get("If-None-Match") == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", updatesMediaOCIManifestV1)
			w.Header().Set("ETag", etag)
			w.Header().Set("Docker-Content-Digest", currentDigest.Load().(string))
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path == "/v2/evil/app/manifests/latest" {
			// For ghcr.io.evil.net, challenge asks for token; verify ghcr.io credentials are NOT sent!
			if r.Header.Get("Authorization") != "Bearer evil-tok" {
				w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/evil-token",service="ghcr.io.evil.net",scope="repository:evil/app:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", updatesMediaOCIManifestV1)
			w.Header().Set("Docker-Content-Digest", digV1)
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path == "/evil-token" {
			tokenAuthSeen.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "evil-tok"})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	srvURL, err := url.Parse(srv.URL)
	require.NoError(t, err)

	fakeClock := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	rc := newUpdatesRegistryClient()
	rc.now = func() time.Time { return fakeClock }
	rc.endpointForHost = func(parsed updatesParsedRef, reg *db.Registry) (string, string) {
		return srvURL.Scheme, srvURL.Host
	}

	prevSleep := updatesSleep
	var slept []time.Duration
	updatesSleep = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		fakeClock = fakeClock.Add(d)
		return nil
	}
	defer func() { updatesSleep = prevSleep }()

	// 1. Bearer auth dance with exact ghcr.io credentials.
	res, err := rc.CheckDigest(context.Background(), "ghcr.io/org/app:latest")
	require.NoError(t, err)
	assert.Equal(t, digV1, res.Digest)
	assert.False(t, res.FromCache)
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:top-secret-password"))
	assert.Equal(t, wantBasic, tokenAuthSeen.Load())

	// 2. ETag 304 Not Modified returns cached digest.
	res2, err := rc.CheckDigest(context.Background(), "ghcr.io/org/app:latest")
	require.NoError(t, err)
	assert.True(t, res2.FromCache)
	assert.Equal(t, digV1, res2.Digest)

	// 3. Digest changes + 429 Retry-After backoff recovers after inline sleep.
	currentDigest.Store(digV2)
	currentETag.Store(`"etag-2"`)
	rateLimitOnce.Store(true)
	res3, err := rc.CheckDigest(context.Background(), "ghcr.io/org/app:latest")
	require.NoError(t, err)
	assert.Equal(t, digV2, res3.Digest)
	assert.Equal(t, []time.Duration{time.Second}, slept)

	// 4. ghcr.io.evil.net MUST NOT receive ghcr.io's Basic credentials!
	tokenAuthSeen.Store("")
	resEvil, err := rc.CheckDigest(context.Background(), "ghcr.io.evil.net/evil/app:latest")
	require.NoError(t, err)
	assert.Equal(t, digV1, resEvil.Digest)
	assert.Empty(t, tokenAuthSeen.Load(), "ghcr.io credentials must never be sent to ghcr.io.evil.net")
}

func TestUpdatesRegistry_MultiArchResolutionAndSSRF(t *testing.T) {
	setupUpdatesTestEnv(t)

	const (
		indexDigest = "sha256:aaaa000000000000000000000000000000000000000000000000000000000000"
		amd64Digest = "sha256:bbbb000000000000000000000000000000000000000000000000000000000000"
		arm64Digest = "sha256:cccc000000000000000000000000000000000000000000000000000000000000"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/library/nginx/manifests/1.27" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", updatesMediaOCIIndexV1)
		w.Header().Set("Docker-Content-Digest", indexDigest)
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"manifests": []map[string]interface{}{
				{"digest": amd64Digest, "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
				{"digest": arm64Digest, "platform": map[string]string{"os": "linux", "architecture": "arm64"}},
			},
		})
	}))
	defer srv.Close()

	srvURL, err := url.Parse(srv.URL)
	require.NoError(t, err)

	rc := newUpdatesRegistryClient()
	rc.osName = "linux"
	rc.archName = "arm64"
	rc.endpointForHost = func(parsed updatesParsedRef, reg *db.Registry) (string, string) {
		return srvURL.Scheme, srvURL.Host
	}

	res, err := rc.CheckDigest(context.Background(), "nginx:1.27")
	require.NoError(t, err)
	assert.Equal(t, arm64Digest, res.Digest)
	assert.Equal(t, indexDigest, res.IndexDigest)

	// SSRF guard blocks loopback and metadata targets when enabled.
	updatesSkipSSRFCheck = false
	updatesAllowInsecureHTTP = false
	assert.Error(t, updatesIsAllowedURL("https://127.0.0.1/v2/"))
	assert.Error(t, updatesIsAllowedURL("https://169.254.169.254/latest/meta-data"))
	assert.Error(t, updatesIsAllowedURL("https://10.0.0.5/v2/"))
	assert.Error(t, updatesIsAllowedURL("http://ghcr.io/v2/"))
	assert.NoError(t, updatesIsAllowedURL("https://ghcr.io/v2/"))
}

func TestUpdatesSameSiteAndStreamedPullErrors(t *testing.T) {
	assert.True(t, updatesSameSite("registry-1.docker.io", "auth.docker.io"))
	assert.True(t, updatesSameSite("ghcr.io", "ghcr.io"))
	assert.True(t, updatesSameSite("registry.gitlab.com", "gitlab.com"))
	assert.False(t, updatesSameSite("ghcr.io", "evil.example.net"))
	assert.False(t, updatesSameSite("10.0.0.1", "10.0.0.2"))
	assert.False(t, updatesSameSite("", "ghcr.io"))

	pull := func(body string) error {
		cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
			return makeResponse(http.StatusOK, body), nil
		})
		return updatesPullImageWithAuth(context.Background(), cli, "nginx:1.25")
	}
	assert.NoError(t, pull(`{"status":"Pulling"}`+"\n"+`{"status":"Downloaded"}`))
	err := pull(`{"status":"Pulling"}` + "\n" + `{"errorDetail":{"message":"boom"},"error":"unauthorized: access denied"}`)
	require.Error(t, err, "a failure reported inside the pull stream must fail the pull")
	assert.Contains(t, err.Error(), "access denied")
}

func TestUpdatesSemverAndReleaseNotes(t *testing.T) {
	assert.Equal(t, "patch", updatesClassifyJump("1.25.3", "1.25.4"))
	assert.Equal(t, "minor", updatesClassifyJump("v1.25.3", "v1.26.0"))
	assert.Equal(t, "major", updatesClassifyJump("1.25.3", "2.0.0"))
	assert.Equal(t, "digest", updatesClassifyJump("latest", "latest"))
	assert.Equal(t, "digest", updatesClassifyJump("1.25.3", "1.25.3"))

	labels := map[string]string{"org.opencontainers.image.source": "https://github.com/nginx/nginx.git"}
	assert.Equal(t, "https://github.com/nginx/nginx/releases/tag/1.27.1", updatesReleaseNotesURL(labels, "1.27.1"))
	assert.Equal(t, "https://github.com/nginx/nginx/releases", updatesReleaseNotesURL(labels, "latest"))
	assert.Equal(t, "", updatesReleaseNotesURL(map[string]string{"org.opencontainers.image.source": "javascript:alert(1)"}, "1.0.0"))
}

func TestUpdatesPolicyPrecedencePinWindowCooldownAndHold(t *testing.T) {
	setupUpdatesTestEnv(t)

	policies := []UpdatePolicy{
		{Scope: updatesScopeLabel, Subject: "tier=prod", Mode: updatesModeApproval, Pin: updatesPinMinor, CooldownHours: 48},
		{Scope: updatesScopeStack, Subject: "webstack", Mode: updatesModeAuto, Pin: updatesPinMajorLock, CooldownHours: 12},
		{Scope: updatesScopeContainer, Subject: "api", Mode: updatesModeOff},
	}

	// 1. DB container overrides DB stack, label, and container labels.
	p1 := resolveUpdatePolicy("api", "webstack", map[string]string{"tier": "prod", updatesLabelMode: "auto"}, policies)
	assert.Equal(t, updatesModeOff, p1.Mode)

	// 2. DB stack overrides DB label & container labels.
	p2 := resolveUpdatePolicy("worker", "webstack", map[string]string{"tier": "prod", updatesLabelMode: "notify"}, policies)
	assert.Equal(t, updatesModeAuto, p2.Mode)
	assert.Equal(t, updatesPinMajorLock, p2.Pin)
	assert.Equal(t, 12, p2.CooldownHours)

	// 3. DB label overrides container labels.
	p3 := resolveUpdatePolicy("worker", "other", map[string]string{"tier": "prod", updatesLabelMode: "auto"}, policies)
	assert.Equal(t, updatesModeApproval, p3.Mode)

	// 4. LightHouse labels override Watchtower labels.
	p4 := resolveUpdatePolicy("web", "", map[string]string{
		updatesLabelMode:       "auto",
		updatesLabelCooldown:   "6",
		updatesLabelPin:        "patch",
		updatesLabelWatchtower: "false",
	}, nil)
	assert.Equal(t, updatesModeAuto, p4.Mode)
	assert.Equal(t, 6, p4.CooldownHours)
	assert.Equal(t, updatesPinPatch, p4.Pin)

	// 5. Watchtower enable=false sets off when no LightHouse label or DB policy exists.
	p5 := resolveUpdatePolicy("legacy", "", map[string]string{updatesLabelWatchtower: "false"}, nil)
	assert.Equal(t, updatesModeOff, p5.Mode)

	// 6. Default is notify with 24h cooldown.
	p6 := resolveUpdatePolicy("plain", "", nil, nil)
	assert.Equal(t, updatesModeNotify, p6.Mode)
	assert.Equal(t, 24, p6.CooldownHours)

	// Pinning rules.
	assert.True(t, updatesPinAllows(updatesPinNone, "major"))
	assert.False(t, updatesPinAllows(updatesPinMajorLock, "major"))
	assert.True(t, updatesPinAllows(updatesPinMajorLock, "minor"))
	assert.False(t, updatesPinAllows(updatesPinMinor, "minor"))
	assert.True(t, updatesPinAllows(updatesPinMinor, "patch"))
	assert.False(t, updatesPinAllows(updatesPinPatch, "patch"))
	assert.True(t, updatesPinAllows(updatesPinPatch, "digest"))

	// Cron window & MaintenanceWindow hold.
	inWin := time.Date(2026, 12, 16, 2, 15, 0, 0, time.UTC)
	outWin := time.Date(2026, 12, 16, 5, 15, 0, 0, time.UTC)
	assert.True(t, updatesInPolicyWindow("0 2 * * *|60|UTC", inWin))
	assert.False(t, updatesInPolicyWindow("0 2 * * *|60|UTC", outWin))

	start := inWin.Add(-10 * time.Minute)
	end := inWin.Add(30 * time.Minute)
	require.NoError(t, db.GormDB.Create(&MaintenanceWindow{
		Name: "freeze", ScopeKind: maintScopeAll, StartsAt: &start, EndsAt: &end, HoldUpdates: true,
	}).Error)
	_, held := updatesIsHeldAt("web", "", inWin)
	assert.True(t, held)
	_, heldLater := updatesIsHeldAt("web", "", outWin)
	assert.False(t, heldLater)
}
