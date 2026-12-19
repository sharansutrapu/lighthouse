package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cov2UpdatesRegistryEnv initialises an in-memory DB and restores every
// registry-related package hook to its previous value on cleanup.
func cov2UpdatesRegistryEnv(t *testing.T) {
	t.Helper()
	require.NoError(t, db.InitDB(":memory:"))
	prevSkip, prevHTTP := updatesSkipSSRFCheck, updatesAllowInsecureHTTP
	prevLookup, prevDial, prevSleep := updatesLookupIPAddr, updatesRawDialContext, updatesSleep
	prevNow := updatesNow
	updatesSkipSSRFCheck, updatesAllowInsecureHTTP = true, true
	t.Cleanup(func() {
		updatesSkipSSRFCheck, updatesAllowInsecureHTTP = prevSkip, prevHTTP
		updatesLookupIPAddr, updatesRawDialContext, updatesSleep = prevLookup, prevDial, prevSleep
		updatesNow = prevNow
	})
}

// cov2UpdatesRegistryClient returns a client whose endpoint is the test server.
func cov2UpdatesRegistryClient(t *testing.T, srv *httptest.Server) *updatesRegistryClient {
	t.Helper()
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	rc := newUpdatesRegistryClient()
	rc.osName, rc.archName = "linux", "amd64"
	rc.endpointForHost = func(updatesParsedRef, *db.Registry) (string, string) { return u.Scheme, u.Host }
	return rc
}

func TestCov2UpdatesIsSafeIP(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8":              true,
		"2001:4860:4860::8888": true,
		"127.0.0.1":            false,
		"::1":                  false,
		"10.1.2.3":             false,
		"192.168.0.1":          false,
		"172.16.5.5":           false,
		"169.254.169.254":      false,
		"224.0.0.1":            false,
		"0.0.0.0":              false,
		"100.64.1.1":           false, // CGNAT
		"198.18.0.1":           false, // benchmarking
		"240.0.0.1":            false, // reserved
		"0.1.2.3":              false,
		"fe80::1":              false,
		"ff02::1":              false,
	}
	for ip, want := range cases {
		assert.Equal(t, want, updatesIsSafeIP(net.ParseIP(ip)), ip)
	}
	assert.False(t, updatesIsSafeIP(nil))
}

func TestCov2UpdatesSafeDialContext(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	updatesSkipSSRFCheck = false

	var dialed []string
	updatesRawDialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return nil, errors.New("dial stubbed")
	}
	lookup := func(addrs ...string) {
		updatesLookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
			var out []net.IPAddr
			for _, a := range addrs {
				out = append(out, net.IPAddr{IP: net.ParseIP(a)})
			}
			return out, nil
		}
	}
	ctx := context.Background()

	_, err := updatesSafeDialContext(ctx, "tcp", "no-port-here")
	require.Error(t, err)
	assert.Empty(t, dialed)

	// Literal private IP is blocked before any dial.
	_, err = updatesSafeDialContext(ctx, "tcp", "10.0.0.5:443")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blocked non-public registry address")
	assert.Empty(t, dialed)

	// Literal public IP dials the pinned address.
	_, err = updatesSafeDialContext(ctx, "tcp", "8.8.8.8:443")
	assert.EqualError(t, err, "dial stubbed")
	assert.Equal(t, []string{"8.8.8.8:443"}, dialed)

	// DNS answers: any private record blocks the dial (rebinding protection).
	dialed = nil
	lookup("8.8.4.4", "127.0.0.1")
	_, err = updatesSafeDialContext(ctx, "tcp", "registry.example.com:443")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blocked non-public registry address 127.0.0.1")
	assert.Empty(t, dialed)

	// All-public answers dial the first resolved address, not the hostname.
	lookup("8.8.4.4", "1.1.1.1")
	_, err = updatesSafeDialContext(ctx, "tcp", "registry.example.com:5000")
	assert.EqualError(t, err, "dial stubbed")
	assert.Equal(t, []string{"8.8.4.4:5000"}, dialed)

	// Lookup failure and empty answers are errors.
	updatesLookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) { return nil, errors.New("nxdomain") }
	_, err = updatesSafeDialContext(ctx, "tcp", "nope.example.com:443")
	assert.ErrorContains(t, err, "registry dns lookup failed for nope.example.com")
	lookup()
	_, err = updatesSafeDialContext(ctx, "tcp", "empty.example.com:443")
	assert.ErrorContains(t, err, "registry dns lookup failed")

	// With the SSRF guard disabled (tests only) private addresses are dialled.
	updatesSkipSSRFCheck = true
	dialed = nil
	_, err = updatesSafeDialContext(ctx, "tcp", "127.0.0.1:5000")
	assert.EqualError(t, err, "dial stubbed")
	lookup("10.0.0.9")
	_, err = updatesSafeDialContext(ctx, "tcp", "internal.example.com:5000")
	assert.EqualError(t, err, "dial stubbed")
	assert.Equal(t, []string{"127.0.0.1:5000", "10.0.0.9:5000"}, dialed)
}

func TestCov2UpdatesIsAllowedURL(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	updatesSkipSSRFCheck, updatesAllowInsecureHTTP = false, false

	for _, bad := range []string{
		"http://%zz",                        // unparsable
		"https:///v2/",                      // empty host
		"ftp://ghcr.io/v2/",                 // bad scheme
		"http://ghcr.io/v2/",                // plain http without opt-in
		"https://localhost/v2/",             // localhost
		"https://metadata.google.internal/", // cloud metadata
		"https://[::1]/v2/",                 // loopback v6
		"https://100.64.0.1/v2/",            // CGNAT
	} {
		assert.Error(t, updatesIsAllowedURL(bad), bad)
	}
	assert.NoError(t, updatesIsAllowedURL("https://registry-1.docker.io/v2/"))
	assert.NoError(t, updatesIsAllowedURL("https://8.8.8.8:5000/v2/"))

	updatesAllowInsecureHTTP = true
	assert.NoError(t, updatesIsAllowedURL("http://ghcr.io/v2/"))
	assert.Error(t, updatesIsAllowedURL("http://127.0.0.1/v2/"), "insecure http does not lift the SSRF guard")
	updatesSkipSSRFCheck = true
	assert.NoError(t, updatesIsAllowedURL("http://127.0.0.1/v2/"))
}

func TestCov2UpdatesHTTPClientRedirectPolicy(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	cli := newUpdatesHTTPClient()
	require.NotNil(t, cli.CheckRedirect)

	mk := func(rawURL string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, rawURL, nil)
		require.NoError(t, err)
		r.Header.Set("Authorization", "Bearer secret")
		return r
	}
	via := func(n int, host string) []*http.Request {
		out := make([]*http.Request, n)
		for i := range out {
			out[i] = mk("https://" + host + "/v2/")
		}
		return out
	}

	// Same host keeps credentials.
	same := mk("https://ghcr.io/v2/x")
	require.NoError(t, cli.CheckRedirect(same, via(1, "ghcr.io")))
	assert.Equal(t, "Bearer secret", same.Header.Get("Authorization"))

	// Cross-host redirect strips the Authorization header.
	cross := mk("https://cdn.example.net/blob")
	require.NoError(t, cli.CheckRedirect(cross, via(1, "ghcr.io")))
	assert.Empty(t, cross.Header.Get("Authorization"))

	// Redirect chain length limit.
	err := cli.CheckRedirect(mk("https://ghcr.io/v2/"), via(updatesMaxRedirects, "ghcr.io"))
	assert.EqualError(t, err, "too many registry redirects")

	// Redirects into disallowed schemes/hosts are refused.
	updatesSkipSSRFCheck, updatesAllowInsecureHTTP = false, false
	assert.Error(t, cli.CheckRedirect(mk("http://ghcr.io/v2/"), via(1, "ghcr.io")))
	assert.Error(t, cli.CheckRedirect(mk("https://169.254.169.254/latest"), via(1, "ghcr.io")))
}

func TestCov2UpdatesParseImageRef(t *testing.T) {
	for _, bad := range []string{"", "   ", "sha256:abcdef", "UPPER/Case::bad@@"} {
		_, err := updatesParseImageRef(bad)
		assert.Error(t, err, bad)
	}

	p, err := updatesParseImageRef("nginx")
	require.NoError(t, err)
	assert.Equal(t, "docker.io", p.Domain)
	assert.Equal(t, "registry-1.docker.io", p.APIHost)
	assert.Equal(t, "library/nginx", p.Path)
	assert.Equal(t, "latest", p.Tag)
	assert.False(t, p.Pinned)
	assert.Equal(t, "docker.io/library/nginx", p.RepoOnly)

	p, err = updatesParseImageRef("index.docker.io/acme/app:2.0")
	require.NoError(t, err)
	assert.Equal(t, "docker.io", p.Domain)
	assert.Equal(t, "2.0", p.Tag)

	p, err = updatesParseImageRef("Registry.Local:5000/team/app:v1")
	require.NoError(t, err)
	assert.Equal(t, "registry.local:5000", p.Domain)
	assert.Equal(t, "registry.local:5000", p.APIHost)

	p, err = updatesParseImageRef("ghcr.io/acme/app@sha256:" + strings.Repeat("a", 64))
	require.NoError(t, err)
	assert.True(t, p.Pinned)
}

func TestCov2UpdatesNormalizeRegistryHostAndMatch(t *testing.T) {
	cases := map[string]string{
		"":                            "",
		"   ":                         "",
		"https://GHCR.io":             "ghcr.io",
		"ghcr.io:443":                 "ghcr.io",
		"https://ghcr.io:443/":        "ghcr.io",
		"http://reg.local:80":         "reg.local",
		"http://reg.local:443":        "reg.local:443",
		"https://reg.local:80":        "reg.local:80",
		"registry.local:5000":         "registry.local:5000",
		"https://index.docker.io/v1/": "docker.io",
		"registry-1.docker.io":        "docker.io",
		"/just/a/path":                "",
		"https://%zz":                 "",
	}
	for in, want := range cases {
		assert.Equal(t, want, updatesNormalizeRegistryHost(in), in)
	}

	regs := []db.Registry{
		{Name: "bad", URL: "/nohost", Username: "x"},
		{Name: "hub", URL: "https://registry-1.docker.io", Username: "hub"},
	}
	m := updatesMatchRegistry("acme/app:1", regs)
	require.NotNil(t, m)
	assert.Equal(t, "hub", m.Username)
	assert.Nil(t, updatesMatchRegistry("", regs))
	assert.Nil(t, updatesMatchRegistry("quay.io/acme/app:1", regs))
	assert.Nil(t, updatesMatchRegistry("acme/app:1", nil))
}

func TestCov2UpdatesDigestCacheEvictsWhenFull(t *testing.T) {
	c := newUpdatesDigestCache()
	for i := 0; i < 2001; i++ {
		c.put(strings.Repeat("k", 1)+time.Duration(i).String(), updatesCacheEntry{Digest: "d"})
	}
	assert.Len(t, c.entries, 2001)
	c.put("overflow", updatesCacheEntry{Digest: "new"})
	assert.Len(t, c.entries, 2001, "one entry is evicted to make room")
	e, ok := c.get("overflow")
	require.True(t, ok)
	assert.Equal(t, "new", e.Digest)
}

func TestCov2UpdatesResolveEndpointAndLoadRegistries(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	rc := newUpdatesRegistryClient()
	hub, _ := updatesParseImageRef("nginx")
	priv, _ := updatesParseImageRef("registry.local:5000/team/app")

	scheme, host := rc.resolveEndpoint(priv, nil)
	assert.Equal(t, "https", scheme)
	assert.Equal(t, "registry.local:5000", host)

	// An http:// registry entry is honoured only when insecure HTTP is allowed.
	reg := &db.Registry{URL: "http://10.9.8.7:5000"}
	scheme, host = rc.resolveEndpoint(priv, reg)
	assert.Equal(t, "http", scheme)
	assert.Equal(t, "10.9.8.7:5000", host)

	// Docker Hub always talks to its fixed API host regardless of the stored URL.
	scheme, host = rc.resolveEndpoint(hub, reg)
	assert.Equal(t, "http", scheme)
	assert.Equal(t, "registry-1.docker.io", host)

	updatesAllowInsecureHTTP = false
	scheme, host = rc.resolveEndpoint(priv, reg)
	assert.Equal(t, "https", scheme)
	assert.Equal(t, "10.9.8.7:5000", host)

	// Custom mapping hook wins.
	rc.endpointForHost = func(updatesParsedRef, *db.Registry) (string, string) { return "http", "mapped:1" }
	scheme, host = rc.resolveEndpoint(priv, reg)
	assert.Equal(t, "http", scheme)
	assert.Equal(t, "mapped:1", host)

	require.NoError(t, db.GormDB.Create(&db.Registry{Name: "r", URL: "https://ghcr.io", Username: "u"}).Error)
	assert.Len(t, rc.loadRegistries(), 1)
	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })
	assert.Nil(t, rc.loadRegistries())
}

func TestCov2UpdatesCheckDigestInputValidation(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	rc := newUpdatesRegistryClient()
	ctx := context.Background()

	_, err := rc.CheckDigest(ctx, "")
	assert.Error(t, err)
	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/app@sha256:"+strings.Repeat("b", 64))
	assert.EqualError(t, err, "image reference is pinned to a digest")

	// SSRF guard on: a registry pointing at loopback is refused before any request.
	updatesSkipSSRFCheck, updatesAllowInsecureHTTP = false, false
	rc.endpointForHost = func(updatesParsedRef, *db.Registry) (string, string) { return "https", "127.0.0.1:5000" }
	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/app:1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blocked non-public registry IP")
}

func TestCov2UpdatesCheckDigestStatusAndDigestHandling(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	const dig = "sha256:" + "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1"
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/v2/acme/missing/manifests/1":
			w.WriteHeader(http.StatusNotFound)
		case "/v2/acme/broken/manifests/1":
			w.WriteHeader(http.StatusServiceUnavailable) // no Retry-After: plain failure
		case "/v2/acme/etagonly/manifests/1":
			w.Header().Set("Content-Type", updatesMediaDockerManifestV2+"; charset=utf-8")
			w.Header().Set("ETag", `"`+dig+`"`)
		case "/v2/acme/nodigest/manifests/1":
			w.Header().Set("Content-Type", updatesMediaDockerManifestV2)
		}
	}))
	defer srv.Close()
	rc := cov2UpdatesRegistryClient(t, srv)
	rc.osName, rc.archName = "", "" // fall back to runtime platform
	ctx := context.Background()

	_, err := rc.CheckDigest(ctx, "ghcr.io/acme/missing:1")
	assert.EqualError(t, err, "registry returned HTTP 404 for ghcr.io/acme/missing")
	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/broken:1")
	assert.EqualError(t, err, "registry returned HTTP 503 for ghcr.io/acme/broken")

	res, err := rc.CheckDigest(ctx, "ghcr.io/acme/etagonly:1")
	require.NoError(t, err)
	assert.Equal(t, dig, res.Digest, "a sha256 ETag is used when the digest header is absent")
	assert.Equal(t, updatesMediaDockerManifestV2, res.ContentType)
	assert.Empty(t, res.IndexDigest)

	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/nodigest:1")
	assert.EqualError(t, err, "registry did not return a manifest digest")

	// An unreachable registry surfaces the transport error.
	srv.Close()
	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/missing:1")
	assert.Error(t, err)
}

func TestCov2UpdatesCheckDigestRateLimitBackoff(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/v2/acme/long/manifests/1":
			w.Header().Set("Retry-After", "600")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/v2/acme/svc/manifests/1":
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/v2/acme/short/manifests/1", "/v2/acme/short2/manifests/1":
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	defer srv.Close()
	rc := cov2UpdatesRegistryClient(t, srv)
	clock := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	rc.now = func() time.Time { return clock }
	var slept []time.Duration
	updatesSleep = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		return nil
	}
	ctx := context.Background()

	// A long Retry-After is not slept on; it is recorded and short-circuits later checks.
	_, err := rc.CheckDigest(ctx, "ghcr.io/acme/long:1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "registry returned 429; backing off for 10m0s")
	assert.Empty(t, slept)
	before := hits.Load()
	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/long:1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "registry rate-limited; retry after 10m0s")
	assert.Equal(t, before, hits.Load(), "no request is made while backing off")

	// Once the window has passed the registry is contacted again.
	clock = clock.Add(11 * time.Minute)
	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/long:1")
	assert.Contains(t, err.Error(), "backing off")
	assert.Greater(t, hits.Load(), before)

	// 503 + Retry-After above the inline cap also backs off.
	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/svc:1")
	assert.Contains(t, err.Error(), "registry returned 503; backing off for 5s")

	// Persistent short 429s are retried inline, then give up after the retry budget.
	slept = nil
	hits.Store(0)
	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/short:1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "backing off for 1s")
	assert.Len(t, slept, updatesMaxRateLimitRetries)
	assert.EqualValues(t, updatesMaxRateLimitRetries+1, hits.Load())

	// Cancellation during the inline sleep aborts the check.
	updatesSleep = func(context.Context, time.Duration) error { return context.Canceled }
	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/short2:1")
	assert.ErrorIs(t, err, context.Canceled)
}

func TestCov2UpdatesSleep(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	prev := updatesSleep
	// The default implementation is captured by cov2UpdatesRegistryEnv's restore; use it directly.
	require.NoError(t, prev(context.Background(), 0))
	require.NoError(t, prev(context.Background(), -time.Second))
	require.NoError(t, prev(context.Background(), time.Millisecond))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.ErrorIs(t, prev(ctx, time.Hour), context.Canceled)
}

func TestCov2UpdatesMultiArchFailureModes(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	const (
		idx   = "sha256:" + "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0"
		amd64 = "sha256:" + "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", updatesMediaDockerListV2)
		w.Header().Set("Docker-Content-Digest", idx)
		if r.Method == http.MethodHead {
			return
		}
		switch r.URL.Path {
		case "/v2/acme/getfail/manifests/1":
			w.WriteHeader(http.StatusInternalServerError)
		case "/v2/acme/badjson/manifests/1":
			_, _ = w.Write([]byte("{not json"))
		case "/v2/acme/noplat/manifests/1":
			_, _ = w.Write([]byte(`{"manifests":[{"digest":"` + amd64 + `","platform":{"os":"linux","architecture":"s390x"}}]}`))
		case "/v2/acme/skipempty/manifests/1":
			_, _ = w.Write([]byte(`{"manifests":[{"digest":"","platform":{"os":"linux","architecture":"amd64"}},{"digest":"` + amd64 + `","platform":{"os":"LINUX","architecture":"AMD64"}}]}`))
		}
	}))
	defer srv.Close()
	rc := cov2UpdatesRegistryClient(t, srv)
	ctx := context.Background()

	_, err := rc.CheckDigest(ctx, "ghcr.io/acme/getfail:1")
	assert.EqualError(t, err, "failed fetching multi-arch manifest list: HTTP 500")
	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/badjson:1")
	assert.ErrorContains(t, err, "invalid manifest list JSON")
	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/noplat:1")
	assert.EqualError(t, err, "no manifest found for platform linux/amd64")

	res, err := rc.CheckDigest(ctx, "ghcr.io/acme/skipempty:1")
	require.NoError(t, err)
	assert.Equal(t, amd64, res.Digest, "platform match is case-insensitive and empty digests are skipped")
	assert.Equal(t, idx, res.IndexDigest)

	// Direct helper error paths: bad URL and transport failure.
	_, err = rc.resolvePlatformDigest(ctx, "http://[::1", "", "linux", "amd64")
	assert.Error(t, err)
	_, err = rc.doManifestReq(ctx, http.MethodHead, "http://[::1", "", "")
	assert.Error(t, err)
	srv.Close()
	_, err = rc.resolvePlatformDigest(ctx, srv.URL+"/v2/acme/x/manifests/1", "Bearer t", "linux", "amd64")
	assert.Error(t, err)
}

func TestCov2UpdatesAuthenticateChallenges(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	var tokenAuth atomic.Value
	tokenAuth.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenAuth.Store(r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/tok-access":
			_, _ = w.Write([]byte(`{"access_token":"acc-1"}`))
		case "/tok-empty":
			_, _ = w.Write([]byte(`{}`))
		case "/tok-badjson":
			_, _ = w.Write([]byte(`nope`))
		case "/tok-denied":
			w.WriteHeader(http.StatusForbidden)
		case "/tok-ok":
			assert.Equal(t, "reg.example.com", r.URL.Query().Get("service"))
			assert.Equal(t, "repository:a/b:pull", r.URL.Query().Get("scope"))
			_, _ = w.Write([]byte(`{"token":"t-1"}`))
		}
	}))
	defer srv.Close()
	rc := cov2UpdatesRegistryClient(t, srv)
	ctx := context.Background()
	creds := &db.Registry{Username: "bob", Password: "pw"}

	_, err := rc.authenticate(ctx, "   ", creds, "reg.example.com")
	assert.EqualError(t, err, "registry authentication required")

	_, err = rc.authenticate(ctx, `Basic realm="x"`, nil, "reg.example.com")
	assert.EqualError(t, err, "registry requires credentials")
	_, err = rc.authenticate(ctx, `basic realm="x"`, &db.Registry{}, "reg.example.com")
	assert.EqualError(t, err, "registry requires credentials")
	hdr, err := rc.authenticate(ctx, `Basic realm="x"`, creds, "reg.example.com")
	require.NoError(t, err)
	assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("bob:pw")), hdr)

	_, err = rc.authenticate(ctx, `Digest realm="x"`, creds, "reg.example.com")
	assert.EqualError(t, err, "unsupported registry auth challenge")
	_, err = rc.authenticate(ctx, `Bearer service="x"`, creds, "reg.example.com")
	assert.EqualError(t, err, "registry bearer challenge missing realm")

	// Token realm is subject to the SSRF guard.
	updatesSkipSSRFCheck = false
	_, err = rc.authenticate(ctx, `Bearer realm="https://169.254.169.254/token"`, creds, "reg.example.com")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsafe registry token realm")
	updatesSkipSSRFCheck = true

	_, err = rc.authenticate(ctx, `Bearer realm="http://[::1/token"`, creds, "reg.example.com")
	assert.Error(t, err)

	bearer := func(path string) string {
		return `Bearer realm="` + srv.URL + path + `",service="reg.example.com",scope="repository:a/b:pull"`
	}
	hdr, err = rc.authenticate(ctx, bearer("/tok-ok"), nil, "reg.example.com")
	require.NoError(t, err)
	assert.Equal(t, "Bearer t-1", hdr)
	assert.Empty(t, tokenAuth.Load(), "anonymous token request carries no credentials")

	// access_token is accepted when token is absent.
	hdr, err = rc.authenticate(ctx, `Bearer realm="`+srv.URL+`/tok-access"`, nil, "reg.example.com")
	require.NoError(t, err)
	assert.Equal(t, "Bearer acc-1", hdr)

	_, err = rc.authenticate(ctx, bearer("/tok-denied"), nil, "reg.example.com")
	assert.EqualError(t, err, "registry token endpoint returned HTTP 403")
	_, err = rc.authenticate(ctx, bearer("/tok-empty"), nil, "reg.example.com")
	assert.EqualError(t, err, "registry token response was empty")
	_, err = rc.authenticate(ctx, bearer("/tok-badjson"), nil, "reg.example.com")
	assert.Error(t, err)

	// Credentials are sent only when the token host is the same site as the registry.
	srvHost := updatesHostOnly(strings.TrimPrefix(srv.URL, "http://")) // 127.0.0.1
	tokenAuth.Store("")
	_, err = rc.authenticate(ctx, `Bearer realm="`+srv.URL+`/tok-access"`, creds, srvHost)
	require.NoError(t, err)
	assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("bob:pw")), tokenAuth.Load())
	tokenAuth.Store("")
	_, err = rc.authenticate(ctx, `Bearer realm="`+srv.URL+`/tok-access"`, creds, "other-registry.example.org")
	require.NoError(t, err)
	assert.Empty(t, tokenAuth.Load(), "credentials must not leak to a foreign token endpoint")

	// Transport failure to the token endpoint.
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	_, err = rc.authenticate(ctx, `Bearer realm="`+deadURL+`/token"`, creds, "reg.example.com")
	assert.Error(t, err)
}

func TestCov2UpdatesCheckDigestAuthFlows(t *testing.T) {
	cov2UpdatesRegistryEnv(t)
	const dig = "sha256:" + "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/acme/nochallenge/manifests/1":
			w.WriteHeader(http.StatusUnauthorized)
		case "/v2/acme/basic/manifests/1":
			if u, p, ok := r.BasicAuth(); !ok || u != "bob" || p != "pw" {
				w.Header().Set("Www-Authenticate", `Basic realm="r"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Docker-Content-Digest", dig)
		case "/v2/acme/stillunauth/manifests/1":
			w.Header().Set("Www-Authenticate", `Basic realm="r"`)
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	rc := cov2UpdatesRegistryClient(t, srv)
	ctx := context.Background()

	_, err := rc.CheckDigest(ctx, "ghcr.io/acme/nochallenge:1")
	assert.EqualError(t, err, "registry authentication required")

	// No stored credentials: Basic challenge cannot be satisfied.
	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/basic:1")
	assert.EqualError(t, err, "registry requires credentials")

	require.NoError(t, db.GormDB.Create(&db.Registry{Name: "gh", URL: "https://ghcr.io", Username: "bob", Password: "pw"}).Error)
	res, err := rc.CheckDigest(ctx, "ghcr.io/acme/basic:1")
	require.NoError(t, err)
	assert.Equal(t, dig, res.Digest)

	// Wrong credentials: the second 401 is reported as an HTTP failure, not retried forever.
	_, err = rc.CheckDigest(ctx, "ghcr.io/acme/stillunauth:1")
	assert.EqualError(t, err, "registry returned HTTP 401 for ghcr.io/acme/stillunauth")
}

func TestCov2UpdatesParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	assert.Equal(t, updatesDefaultRetryWait, updatesParseRetryAfter("", now))
	assert.Equal(t, updatesDefaultRetryWait, updatesParseRetryAfter("  ", now))
	assert.Equal(t, updatesDefaultRetryWait, updatesParseRetryAfter("soon", now))
	assert.Equal(t, 30*time.Second, updatesParseRetryAfter("30", now))
	assert.Equal(t, time.Second, updatesParseRetryAfter("0", now))
	assert.Equal(t, time.Second, updatesParseRetryAfter("-5", now))
	assert.Equal(t, updatesMaxRetryCap, updatesParseRetryAfter("999999", now))
	assert.Equal(t, 90*time.Second, updatesParseRetryAfter(now.Add(90*time.Second).UTC().Format(http.TimeFormat), now))
	assert.Equal(t, time.Second, updatesParseRetryAfter(now.Add(-time.Hour).UTC().Format(http.TimeFormat), now))
	assert.Equal(t, updatesMaxRetryCap, updatesParseRetryAfter(now.Add(48*time.Hour).UTC().Format(http.TimeFormat), now))
}

func TestCov2UpdatesHostOnlyDigestMatchesSemverAndNotes(t *testing.T) {
	assert.Equal(t, "reg.local", updatesHostOnly("reg.local:5000"))
	assert.Equal(t, "reg.local", updatesHostOnly("reg.local"))
	assert.Equal(t, "::1", updatesHostOnly("[::1]:5000"))
	assert.Equal(t, "::1", updatesHostOnly("[::1]"))

	cur, ok := updatesDigestMatches([]string{"no-at-sign", "repo@sha256:aaa", "repo2@sha256:bbb"}, updatesRegistryResult{Digest: "sha256:bbb"})
	assert.True(t, ok)
	assert.Equal(t, "sha256:bbb", cur)
	cur, ok = updatesDigestMatches([]string{"repo@sha256:aaa"}, updatesRegistryResult{Digest: "sha256:zzz", IndexDigest: "sha256:aaa"})
	assert.True(t, ok, "matching the index digest counts as up to date")
	assert.Equal(t, "sha256:aaa", cur)
	cur, ok = updatesDigestMatches([]string{"junk", "repo@sha256:aaa"}, updatesRegistryResult{Digest: "sha256:zzz"})
	assert.False(t, ok)
	assert.Equal(t, "sha256:aaa", cur)
	cur, ok = updatesDigestMatches(nil, updatesRegistryResult{Digest: "sha256:zzz"})
	assert.False(t, ok)
	assert.Empty(t, cur)

	assert.False(t, updatesParseSemver("latest").Valid)
	assert.False(t, updatesParseSemver("99999999999999999999.1.0").Valid, "major overflow")
	assert.False(t, updatesParseSemver("1.99999999999999999999").Valid, "minor overflow")
	assert.False(t, updatesParseSemver("1.2.99999999999999999999").Valid, "patch overflow")
	sv := updatesParseSemver(" v1.2-alpine ")
	assert.True(t, sv.Valid)
	assert.Equal(t, updatesSemver{Major: 1, Minor: 2, Patch: 0, Valid: true}, sv)

	assert.Equal(t, "", updatesReleaseNotesURL(nil, "1.0.0"))
	assert.Equal(t, "", updatesReleaseNotesURL(map[string]string{"other": "x"}, "1.0.0"))
	assert.Equal(t, "", updatesReleaseNotesURL(map[string]string{"org.opencontainers.image.source": "https://"}, "1.0.0"))
	assert.Equal(t, "https://gitlab.com/grp/proj/-/releases",
		updatesReleaseNotesURL(map[string]string{"org.opencontainers.image.url": "https://gitlab.com/grp/proj.git"}, "1.0.0"))
	assert.Equal(t, "https://example.org/project",
		updatesReleaseNotesURL(map[string]string{"org.label-schema.vcs-url": "https://example.org/project"}, "1.0.0"))
}
