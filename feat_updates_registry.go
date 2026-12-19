package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"lighthouse/db"

	"github.com/distribution/reference"
)

const (
	updatesRegistryTimeout       = 15 * time.Second
	updatesMaxBodyBytes          = 2 << 20
	updatesMaxRedirects          = 5
	updatesDefaultRetryWait      = 60 * time.Second
	updatesMaxRetryCap           = 1 * time.Hour
	updatesMaxInlineRetryWait    = 2 * time.Second
	updatesMaxRateLimitRetries   = 2
	updatesMediaDockerManifestV2 = "application/vnd.docker.distribution.manifest.v2+json"
	updatesMediaDockerListV2     = "application/vnd.docker.distribution.manifest.list.v2+json"
	updatesMediaOCIManifestV1    = "application/vnd.oci.image.manifest.v1+json"
	updatesMediaOCIIndexV1       = "application/vnd.oci.image.index.v1+json"
)

var updatesManifestAccept = strings.Join([]string{
	updatesMediaOCIIndexV1,
	updatesMediaDockerListV2,
	updatesMediaOCIManifestV1,
	updatesMediaDockerManifestV2,
}, ", ")

// Test hooks for SSRF, DNS lookup, HTTP transport, clock, and backoff sleep.
var (
	updatesSkipSSRFCheck     bool
	updatesAllowInsecureHTTP bool
	updatesLookupIPAddr      = net.DefaultResolver.LookupIPAddr
	updatesRawDialContext    = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	updatesSleep             = func(ctx context.Context, d time.Duration) error {
		if d <= 0 {
			return nil
		}
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return nil
		}
	}
)

var updatesNonPublicIPv4Nets = func() []*net.IPNet {
	var nets []*net.IPNet
	for _, cidr := range []string{"100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "0.0.0.0/8", "240.0.0.0/4"} {
		_, n, err := net.ParseCIDR(cidr)
		if err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}()

func updatesIsSafeIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, n := range updatesNonPublicIPv4Nets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

func updatesSafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		addrs, lookupErr := updatesLookupIPAddr(ctx, host)
		if lookupErr != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("registry dns lookup failed for %s", host)
		}
		for _, a := range addrs {
			if !updatesSkipSSRFCheck && !updatesIsSafeIP(a.IP) {
				return nil, fmt.Errorf("blocked non-public registry address %s", a.IP)
			}
		}
		ip = addrs[0].IP
	} else if !updatesSkipSSRFCheck && !updatesIsSafeIP(ip) {
		return nil, fmt.Errorf("blocked non-public registry address %s", ip)
	}
	return updatesRawDialContext(ctx, network, net.JoinHostPort(ip.String(), port))
}

func updatesIsAllowedURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid registry URL: %w", err)
	}
	if u.Scheme != "https" && !(updatesAllowInsecureHTTP && u.Scheme == "http") {
		return fmt.Errorf("unsupported registry scheme %q", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errors.New("registry host is empty")
	}
	if !updatesSkipSSRFCheck {
		if host == "169.254.169.254" || host == "metadata.google.internal" || host == "localhost" {
			return fmt.Errorf("blocked registry host %q", host)
		}
		if ip := net.ParseIP(host); ip != nil && !updatesIsSafeIP(ip) {
			return fmt.Errorf("blocked non-public registry IP %s", ip)
		}
	}
	return nil
}

func newUpdatesHTTPClient() *http.Client {
	return &http.Client{
		Timeout: updatesRegistryTimeout,
		Transport: &http.Transport{
			DialContext: updatesSafeDialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= updatesMaxRedirects {
				return errors.New("too many registry redirects")
			}
			if err := updatesIsAllowedURL(req.URL.String()); err != nil {
				return err
			}
			// Never leak registry credentials or bearer tokens across hosts on redirect.
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}
}

// ─── Image ref & exact registry host matching (fixes S-08 HasPrefix bug) ────

type updatesParsedRef struct {
	Raw      string
	Domain   string // normalized registry domain, e.g. "docker.io", "ghcr.io", "localhost:5000"
	APIHost  string // registry API host, e.g. "registry-1.docker.io" for docker.io
	Path     string // repository path, e.g. "library/nginx", "org/app"
	Tag      string // tag, e.g. "latest", "1.25"
	Pinned   bool   // true if reference already carries a @sha256:... digest
	RepoOnly string // domain/path without tag or digest
}

func updatesParseImageRef(ref string) (updatesParsedRef, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "sha256:") {
		return updatesParsedRef{}, fmt.Errorf("not a pullable image reference: %q", ref)
	}
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return updatesParsedRef{}, err
	}
	domain := strings.ToLower(reference.Domain(named))
	path := reference.Path(named)
	tagged := reference.TagNameOnly(named)
	tag := "latest"
	if t, ok := tagged.(reference.Tagged); ok {
		tag = t.Tag()
	}
	_, pinned := named.(reference.Digested)
	apiHost := domain
	if domain == "docker.io" || domain == "index.docker.io" {
		domain = "docker.io"
		apiHost = "registry-1.docker.io"
	}
	return updatesParsedRef{
		Raw:      ref,
		Domain:   domain,
		APIHost:  apiHost,
		Path:     path,
		Tag:      tag,
		Pinned:   pinned,
		RepoOnly: domain + "/" + path,
	}, nil
}

// updatesNormalizeRegistryHost extracts and canonicalizes a registry host
// (hostname[:port]) from a stored db.Registry URL or domain string.
func updatesNormalizeRegistryHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	toParse := raw
	if !strings.Contains(toParse, "://") {
		toParse = "https://" + toParse
	}
	u, err := url.Parse(toParse)
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Host)
	if strings.HasSuffix(host, ":443") && u.Scheme == "https" {
		host = strings.TrimSuffix(host, ":443")
	} else if strings.HasSuffix(host, ":80") && u.Scheme == "http" {
		host = strings.TrimSuffix(host, ":80")
	}
	switch host {
	case "index.docker.io", "registry-1.docker.io", "docker.io":
		return "docker.io"
	}
	return host
}

// updatesMatchRegistry finds the stored registry credentials whose normalized
// host matches the image's registry host EXACTLY (never a prefix match like
// ghcr.io matching ghcr.io.evil.net).
func updatesMatchRegistry(imageRef string, registries []db.Registry) *db.Registry {
	parsed, err := updatesParseImageRef(imageRef)
	if err != nil {
		return nil
	}
	targetHost := updatesNormalizeRegistryHost(parsed.Domain)
	if targetHost == "" {
		return nil
	}
	for i := range registries {
		regHost := updatesNormalizeRegistryHost(registries[i].URL)
		if regHost != "" && regHost == targetHost {
			r := registries[i]
			return &r
		}
	}
	return nil
}

// ─── Digest cache with ETag and Retry-After state ────────────────────────────

type updatesCacheEntry struct {
	ETag            string
	Digest          string
	IndexDigest     string
	ContentType     string
	CheckedAt       time.Time
	RetryAfterUntil time.Time
}

type updatesRegistryResult struct {
	Digest          string
	IndexDigest     string
	ETag            string
	FromCache       bool
	ContentType     string
	ReleaseNotesURL string
}

type updatesDigestCache struct {
	mu      sync.Mutex
	entries map[string]updatesCacheEntry
}

func newUpdatesDigestCache() *updatesDigestCache {
	return &updatesDigestCache{entries: map[string]updatesCacheEntry{}}
}

func (c *updatesDigestCache) get(key string) (updatesCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	return e, ok
}

func (c *updatesDigestCache) put(key string, e updatesCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) > 2000 {
		for k := range c.entries {
			delete(c.entries, k)
			break
		}
	}
	c.entries[key] = e
}

// ─── Registry HTTP API v2 client ─────────────────────────────────────────────

type updatesRegistryClient struct {
	httpClient *http.Client
	cache      *updatesDigestCache
	now        func() time.Time
	osName     string
	archName   string
	// endpointForHost lets tests map a registry domain (e.g. "ghcr.io",
	// "docker.io") to an httptest server URL.
	endpointForHost func(parsed updatesParsedRef, reg *db.Registry) (scheme, host string)
}

func newUpdatesRegistryClient() *updatesRegistryClient {
	return &updatesRegistryClient{
		httpClient: newUpdatesHTTPClient(),
		cache:      newUpdatesDigestCache(),
		now:        time.Now,
		osName:     runtime.GOOS,
		archName:   runtime.GOARCH,
	}
}

var defaultUpdatesRegistry = newUpdatesRegistryClient()

func (rc *updatesRegistryClient) resolveEndpoint(parsed updatesParsedRef, reg *db.Registry) (string, string) {
	if rc.endpointForHost != nil {
		return rc.endpointForHost(parsed, reg)
	}
	scheme := "https"
	host := parsed.APIHost
	if reg != nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(reg.URL)), "http://") {
		if updatesAllowInsecureHTTP {
			scheme = "http"
		}
		if u, err := url.Parse(strings.TrimSpace(reg.URL)); err == nil && u.Host != "" && parsed.Domain != "docker.io" {
			host = u.Host
		}
	}
	return scheme, host
}

func (rc *updatesRegistryClient) loadRegistries() []db.Registry {
	if db.GormDB == nil {
		return nil
	}
	var regs []db.Registry
	_ = db.GormDB.Find(&regs).Error
	return regs
}

// CheckDigest queries the remote registry manifest digest without pulling layers.
func (rc *updatesRegistryClient) CheckDigest(ctx context.Context, imageRef string) (updatesRegistryResult, error) {
	parsed, err := updatesParseImageRef(imageRef)
	if err != nil {
		return updatesRegistryResult{}, err
	}
	if parsed.Pinned {
		return updatesRegistryResult{}, errors.New("image reference is pinned to a digest")
	}

	reg := updatesMatchRegistry(imageRef, rc.loadRegistries())
	scheme, apiHost := rc.resolveEndpoint(parsed, reg)
	manifestURL := fmt.Sprintf("%s://%s/v2/%s/manifests/%s", scheme, apiHost, parsed.Path, url.PathEscape(parsed.Tag))
	if err := updatesIsAllowedURL(manifestURL); err != nil {
		return updatesRegistryResult{}, err
	}

	osName, archName := rc.osName, rc.archName
	if osName == "" {
		osName = runtime.GOOS
	}
	if archName == "" {
		archName = runtime.GOARCH
	}
	cacheKey := fmt.Sprintf("%s/%s:%s|%s/%s", apiHost, parsed.Path, parsed.Tag, osName, archName)

	now := rc.now()
	cached, hasCached := rc.cache.get(cacheKey)
	if hasCached && now.Before(cached.RetryAfterUntil) {
		wait := cached.RetryAfterUntil.Sub(now)
		return updatesRegistryResult{}, fmt.Errorf("registry rate-limited; retry after %s", wait.Round(time.Second))
	}

	var authHeader string
	for attempt := 0; attempt <= updatesMaxRateLimitRetries; attempt++ {
		resp, err := rc.doManifestReq(ctx, http.MethodHead, manifestURL, authHeader, cached.ETag)
		if err != nil {
			return updatesRegistryResult{}, err
		}

		// Handle 401 WWW-Authenticate Bearer or Basic auth challenge once.
		if resp.StatusCode == http.StatusUnauthorized && authHeader == "" {
			challenge := resp.Header.Get("Www-Authenticate")
			_ = resp.Body.Close()
			tokHeader, authErr := rc.authenticate(ctx, challenge, reg, updatesHostOnly(apiHost))
			if authErr != nil {
				return updatesRegistryResult{}, authErr
			}
			authHeader = tokHeader
			resp, err = rc.doManifestReq(ctx, http.MethodHead, manifestURL, authHeader, cached.ETag)
			if err != nil {
				return updatesRegistryResult{}, err
			}
		}

		if resp.StatusCode == http.StatusNotModified && hasCached && cached.Digest != "" {
			_ = resp.Body.Close()
			cached.CheckedAt = rc.now()
			rc.cache.put(cacheKey, cached)
			return updatesRegistryResult{
				Digest:      cached.Digest,
				IndexDigest: cached.IndexDigest,
				ETag:        cached.ETag,
				FromCache:   true,
				ContentType: cached.ContentType,
			}, nil
		}

		if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get("Retry-After") != "") {
			delay := updatesParseRetryAfter(resp.Header.Get("Retry-After"), rc.now())
			_ = resp.Body.Close()
			if attempt < updatesMaxRateLimitRetries && delay <= updatesMaxInlineRetryWait {
				if sleepErr := updatesSleep(ctx, delay); sleepErr != nil {
					return updatesRegistryResult{}, sleepErr
				}
				continue
			}
			entry := cached
			entry.RetryAfterUntil = rc.now().Add(delay)
			rc.cache.put(cacheKey, entry)
			return updatesRegistryResult{}, fmt.Errorf("registry returned %d; backing off for %s", resp.StatusCode, delay.Round(time.Second))
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			status := resp.StatusCode
			_ = resp.Body.Close()
			return updatesRegistryResult{}, fmt.Errorf("registry returned HTTP %d for %s", status, parsed.RepoOnly)
		}

		ct := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
		etag := strings.TrimSpace(resp.Header.Get("ETag"))
		digest := strings.TrimSpace(resp.Header.Get("Docker-Content-Digest"))
		_ = resp.Body.Close()

		if digest == "" && strings.HasPrefix(strings.Trim(etag, `"`), "sha256:") {
			digest = strings.Trim(etag, `"`)
		}

		indexDigest := ""
		if ct == updatesMediaDockerListV2 || ct == updatesMediaOCIIndexV1 {
			indexDigest = digest
			platDigest, resolveErr := rc.resolvePlatformDigest(ctx, manifestURL, authHeader, osName, archName)
			if resolveErr != nil {
				return updatesRegistryResult{}, resolveErr
			}
			if platDigest != "" {
				digest = platDigest
			}
		}

		if digest == "" {
			return updatesRegistryResult{}, errors.New("registry did not return a manifest digest")
		}

		rc.cache.put(cacheKey, updatesCacheEntry{
			ETag:        etag,
			Digest:      digest,
			IndexDigest: indexDigest,
			ContentType: ct,
			CheckedAt:   rc.now(),
		})
		return updatesRegistryResult{
			Digest:      digest,
			IndexDigest: indexDigest,
			ETag:        etag,
			ContentType: ct,
		}, nil
	}

	return updatesRegistryResult{}, errors.New("registry check exhausted retries")
}

func (rc *updatesRegistryClient) doManifestReq(ctx context.Context, method, rawURL, authHeader, etag string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", updatesManifestAccept)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	return rc.httpClient.Do(req)
}

func (rc *updatesRegistryClient) resolvePlatformDigest(ctx context.Context, manifestURL, authHeader, osName, archName string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", updatesManifestAccept)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	resp, err := rc.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("failed fetching multi-arch manifest list: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, updatesMaxBodyBytes))
	if err != nil {
		return "", err
	}
	var idx struct {
		Manifests []struct {
			Digest    string `json:"digest"`
			MediaType string `json:"mediaType"`
			Platform  struct {
				OS           string `json:"os"`
				Architecture string `json:"architecture"`
				Variant      string `json:"variant"`
			} `json:"platform"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(body, &idx); err != nil {
		return "", fmt.Errorf("invalid manifest list JSON: %w", err)
	}
	for _, m := range idx.Manifests {
		if m.Digest == "" {
			continue
		}
		if strings.EqualFold(m.Platform.OS, osName) && strings.EqualFold(m.Platform.Architecture, archName) {
			return m.Digest, nil
		}
	}
	return "", fmt.Errorf("no manifest found for platform %s/%s", osName, archName)
}

var updatesAuthParamRE = regexp.MustCompile(`([a-zA-Z0-9_]+)="([^"]*)"`)

func updatesHostOnly(hostPort string) string {
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		return h
	}
	return strings.Trim(hostPort, "[]")
}

// updatesSameSite reports whether two hostnames belong to the same site: equal,
// one a subdomain of the other, or sharing their last two labels
// (registry-1.docker.io and auth.docker.io). Registry credentials are only
// sent to a token endpoint that passes this check.
func updatesSameSite(a, b string) bool {
	a, b = strings.ToLower(strings.TrimSuffix(a, ".")), strings.ToLower(strings.TrimSuffix(b, "."))
	if a == "" || b == "" {
		return false
	}
	if a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a) {
		return true
	}
	if net.ParseIP(a) != nil || net.ParseIP(b) != nil {
		return false
	}
	la, lb := strings.Split(a, "."), strings.Split(b, ".")
	return len(la) >= 2 && len(lb) >= 2 &&
		la[len(la)-1] == lb[len(lb)-1] && la[len(la)-2] == lb[len(lb)-2]
}

func (rc *updatesRegistryClient) authenticate(ctx context.Context, challenge string, reg *db.Registry, registryHost string) (string, error) {
	challenge = strings.TrimSpace(challenge)
	if challenge == "" {
		return "", errors.New("registry authentication required")
	}
	lower := strings.ToLower(challenge)
	if strings.HasPrefix(lower, "basic") {
		if reg == nil || reg.Username == "" {
			return "", errors.New("registry requires credentials")
		}
		req, _ := http.NewRequest(http.MethodGet, "https://example.invalid", nil)
		req.SetBasicAuth(reg.Username, reg.Password)
		return req.Header.Get("Authorization"), nil
	}
	if !strings.HasPrefix(lower, "bearer ") {
		return "", fmt.Errorf("unsupported registry auth challenge")
	}
	params := map[string]string{}
	for _, m := range updatesAuthParamRE.FindAllStringSubmatch(challenge, -1) {
		params[strings.ToLower(m[1])] = m[2]
	}
	realm := params["realm"]
	if realm == "" {
		return "", errors.New("registry bearer challenge missing realm")
	}
	if err := updatesIsAllowedURL(realm); err != nil {
		return "", fmt.Errorf("unsafe registry token realm: %w", err)
	}
	u, err := url.Parse(realm)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if params["service"] != "" {
		q.Set("service", params["service"])
	}
	if params["scope"] != "" {
		q.Set("scope", params["scope"])
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	// Attach credentials ONLY when the stored registry matches the image host
	// and the token endpoint belongs to the same site as the registry.
	if reg != nil && reg.Username != "" && updatesSameSite(u.Hostname(), registryHost) {
		req.SetBasicAuth(reg.Username, reg.Password)
	}
	resp, err := rc.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("registry token endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return "", err
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", err
	}
	secret := tok.Token
	if secret == "" {
		secret = tok.AccessToken
	}
	if secret == "" {
		return "", errors.New("registry token response was empty")
	}
	return "Bearer " + secret, nil
}

func updatesParseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return updatesDefaultRetryWait
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs <= 0 {
			return time.Second
		}
		d := time.Duration(secs) * time.Second
		if d > updatesMaxRetryCap {
			return updatesMaxRetryCap
		}
		return d
	}
	if t, err := http.ParseTime(raw); err == nil {
		d := t.Sub(now)
		if d <= 0 {
			return time.Second
		}
		if d > updatesMaxRetryCap {
			return updatesMaxRetryCap
		}
		return d
	}
	return updatesDefaultRetryWait
}

// updatesDigestMatches checks whether any of the running image's RepoDigests
// matches either the resolved platform digest or the manifest index digest.
func updatesDigestMatches(repoDigests []string, res updatesRegistryResult) (currentDigest string, upToDate bool) {
	for _, rd := range repoDigests {
		_, dig, ok := strings.Cut(rd, "@")
		if !ok {
			continue
		}
		if currentDigest == "" {
			currentDigest = dig
		}
		if dig == res.Digest || (res.IndexDigest != "" && dig == res.IndexDigest) {
			return dig, true
		}
	}
	return currentDigest, false
}

// ─── Semver classification & OCI release-notes heuristic ────────────────────

type updatesSemver struct {
	Major int
	Minor int
	Patch int
	Valid bool
}

var updatesSemverRE = regexp.MustCompile(`^v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-+._].*)?$`)

func updatesParseSemver(raw string) updatesSemver {
	raw = strings.TrimSpace(raw)
	m := updatesSemverRE.FindStringSubmatch(raw)
	if len(m) == 0 {
		return updatesSemver{}
	}
	maj, err1 := strconv.Atoi(m[1])
	minV, err2 := strconv.Atoi(m[2])
	pat := 0
	if m[3] != "" {
		p, err3 := strconv.Atoi(m[3])
		if err3 != nil {
			return updatesSemver{}
		}
		pat = p
	}
	if err1 != nil || err2 != nil {
		return updatesSemver{}
	}
	return updatesSemver{Major: maj, Minor: minV, Patch: pat, Valid: true}
}

func updatesClassifyJump(currentVer, newVer string) string {
	a := updatesParseSemver(currentVer)
	b := updatesParseSemver(newVer)
	if !a.Valid || !b.Valid {
		return "digest"
	}
	switch {
	case b.Major > a.Major:
		return "major"
	case b.Major == a.Major && b.Minor > a.Minor:
		return "minor"
	case b.Major == a.Major && b.Minor == a.Minor && b.Patch > a.Patch:
		return "patch"
	default:
		return "digest"
	}
}

// updatesReleaseNotesURL derives a safe HTTP/HTTPS release notes URL from OCI
// image labels (org.opencontainers.image.source, etc.).
func updatesReleaseNotesURL(labels map[string]string, newTag string) string {
	if len(labels) == 0 {
		return ""
	}
	var raw string
	for _, key := range []string{
		"org.opencontainers.image.source",
		"org.opencontainers.image.url",
		"org.label-schema.vcs-url",
	} {
		if v := strings.TrimSpace(labels[key]); v != "" {
			raw = v
			break
		}
	}
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	cleanPath := strings.TrimSuffix(strings.TrimSuffix(u.Path, "/"), ".git")
	segs := strings.Split(strings.TrimPrefix(cleanPath, "/"), "/")
	if host == "github.com" && len(segs) >= 2 {
		base := fmt.Sprintf("https://github.com/%s/%s/releases", segs[0], segs[1])
		if updatesParseSemver(newTag).Valid {
			return base + "/tag/" + url.PathEscape(newTag)
		}
		return base
	}
	if host == "gitlab.com" && len(segs) >= 2 {
		return fmt.Sprintf("https://gitlab.com/%s/%s/-/releases", segs[0], segs[1])
	}
	return u.String()
}
