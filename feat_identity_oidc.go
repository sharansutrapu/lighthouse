package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Generic OpenID Connect (authorization code flow with PKCE) for Authentik,
// Keycloak, Entra ID, Okta and the like. This file holds the protocol side:
// configuration, discovery, JWKS, the code exchange and ID token verification.

const (
	settingOIDCEnabled       = "identity.oidc.enabled"
	settingOIDCName          = "identity.oidc.name"
	settingOIDCIssuer        = "identity.oidc.issuer"
	settingOIDCClientID      = "identity.oidc.client_id"
	settingOIDCClientSecret  = "identity.oidc.client_secret"
	settingOIDCScopes        = "identity.oidc.scopes"
	settingOIDCGroupsClaim   = "identity.oidc.groups_claim"
	settingOIDCEmailDomains  = "identity.oidc.allowed_email_domains"
	settingOIDCAutoProvision = "identity.oidc.auto_provision"
	settingOIDCDefaultRole   = "identity.oidc.default_role_template"
	settingOIDCGroupTeamMap  = "identity.oidc.group_team_map"
	settingPublicURL         = "identity.public_url"

	defaultOIDCName        = "Single sign-on"
	defaultOIDCScopes      = "openid email profile"
	defaultOIDCGroupsClaim = "groups"

	oidcHTTPTimeout     = 10 * time.Second
	oidcMaxResponse     = 1 << 20
	oidcDiscoveryTTL    = time.Hour
	oidcJWKSTTL         = time.Hour
	oidcJWKSRefetchGap  = 30 * time.Second
	oidcClockSkew       = time.Minute
	oidcMaxGroups       = 500
	oidcMaxClaimLen     = 255
	oidcMinRSAKeyBits   = 2048
	oidcTokenAuthBasic  = "client_secret_basic"
	oidcTokenAuthPost   = "client_secret_post"
	oidcSigningRS256    = "RS256"
	oidcSigningES256    = "ES256"
	oidcMaxScopes       = 20
	oidcMaxMappings     = 50
	oidcMaxEmailDomains = 20
)

// oidcGroupMapping sends members of an identity provider group to a team.
type oidcGroupMapping struct {
	Group  string `json:"group"`
	TeamID uint   `json:"team_id"`
}

type oidcConfig struct {
	Enabled             bool
	Name                string
	Issuer              string
	ClientID            string
	ClientSecret        string
	Scopes              []string
	GroupsClaim         string
	AllowedDomains      []string
	AutoProvision       bool
	DefaultRoleTemplate uint
	GroupTeamMap        []oidcGroupMapping
	PublicURL           string
}

// usable reports whether single sign-on is switched on and complete enough to
// start a login.
func (c oidcConfig) usable() bool {
	return c.Enabled && c.Issuer != "" && c.ClientID != ""
}

func splitList(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func loadOIDCConfig() oidcConfig {
	cfg := oidcConfig{
		Enabled:       GetFeatureSettingBool(settingOIDCEnabled, false),
		Name:          GetFeatureSetting(settingOIDCName, defaultOIDCName),
		Issuer:        strings.TrimSpace(GetFeatureSetting(settingOIDCIssuer, "")),
		ClientID:      strings.TrimSpace(GetFeatureSetting(settingOIDCClientID, "")),
		ClientSecret:  GetFeatureSecret(settingOIDCClientSecret),
		Scopes:        splitList(GetFeatureSetting(settingOIDCScopes, defaultOIDCScopes)),
		GroupsClaim:   strings.TrimSpace(GetFeatureSetting(settingOIDCGroupsClaim, defaultOIDCGroupsClaim)),
		AutoProvision: GetFeatureSettingBool(settingOIDCAutoProvision, false),
		PublicURL:     strings.TrimRight(strings.TrimSpace(GetFeatureSetting(settingPublicURL, "")), "/"),
	}
	if cfg.Name == "" {
		cfg.Name = defaultOIDCName
	}
	for _, d := range splitList(GetFeatureSetting(settingOIDCEmailDomains, "")) {
		cfg.AllowedDomains = append(cfg.AllowedDomains, strings.ToLower(d))
	}
	if id := GetFeatureSettingInt(settingOIDCDefaultRole, 0); id > 0 {
		cfg.DefaultRoleTemplate = uint(id)
	}
	GetFeatureSettingJSON(settingOIDCGroupTeamMap, &cfg.GroupTeamMap)
	return cfg
}

// requestScopes returns the scopes to ask for, always including openid.
func (c oidcConfig) requestScopes() []string {
	scopes := []string{"openid"}
	for _, s := range c.Scopes {
		if s != "openid" {
			scopes = append(scopes, s)
		}
	}
	return scopes
}

// validateOIDCURL accepts an https URL, or an http URL for a loopback host
// (local development and tests), with a host and no credentials or fragment.
func validateOIDCURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("must be an absolute URL without credentials or fragment")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if addr, err := netip.ParseAddr(host); err == nil && addr.IsLoopback() {
			return nil
		}
	}
	return errors.New("must use https")
}

// oidcProvider is the part of the discovery document the flow needs.
type oidcProvider struct {
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	JWKSURI               string
	UserinfoEndpoint      string
	TokenAuthMethods      []string
}

type oidcDiscoveryDocument struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	TokenAuthMethods      []string `json:"token_endpoint_auth_methods_supported"`
}

type oidcKeySet struct {
	keys        map[string]crypto.PublicKey
	fetchedAt   time.Time
	lastRefetch time.Time
}

// oidcState caches discovery documents and signing keys per issuer.
var oidcState = struct {
	sync.Mutex
	providers map[string]*oidcProviderEntry
	keys      map[string]*oidcKeySet
}{providers: map[string]*oidcProviderEntry{}, keys: map[string]*oidcKeySet{}}

type oidcProviderEntry struct {
	provider  *oidcProvider
	fetchedAt time.Time
}

func resetOIDCCaches() {
	oidcState.Lock()
	defer oidcState.Unlock()
	oidcState.providers = map[string]*oidcProviderEntry{}
	oidcState.keys = map[string]*oidcKeySet{}
}

// oidcHTTPClient talks to the identity provider. It never follows redirects:
// an endpoint that redirects is treated as misconfigured rather than trusted.
var oidcHTTPClient = &http.Client{
	Timeout:       oidcHTTPTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// oidcGetJSON fetches a small JSON document.
func oidcGetJSON(ctx context.Context, target string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := oidcHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return decodeLimitedJSON(resp.Body, out)
}

func decodeLimitedJSON(r io.Reader, out interface{}) error {
	body, err := io.ReadAll(io.LimitReader(r, oidcMaxResponse+1))
	if err != nil {
		return err
	}
	if len(body) > oidcMaxResponse {
		return errors.New("response too large")
	}
	if err := json.Unmarshal(body, out); err != nil {
		return errors.New("response is not valid JSON")
	}
	return nil
}

// discoverOIDC returns the provider's endpoints, fetching and validating its
// discovery document when the cached copy is missing or stale (or force is set).
func discoverOIDC(ctx context.Context, issuer string, force bool) (*oidcProvider, error) {
	if err := validateOIDCURL(issuer); err != nil {
		return nil, fmt.Errorf("issuer %s", err)
	}
	if !force {
		oidcState.Lock()
		entry := oidcState.providers[issuer]
		oidcState.Unlock()
		if entry != nil && time.Since(entry.fetchedAt) < oidcDiscoveryTTL {
			return entry.provider, nil
		}
	}

	var doc oidcDiscoveryDocument
	if err := oidcGetJSON(ctx, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", &doc); err != nil {
		return nil, fmt.Errorf("discovery failed: %w", err)
	}
	// The issuer the provider reports must be the one that was configured,
	// otherwise a different provider could be answering for it.
	if strings.TrimRight(doc.Issuer, "/") != strings.TrimRight(issuer, "/") {
		return nil, errors.New("discovery document names a different issuer")
	}
	for label, endpoint := range map[string]string{
		"authorization_endpoint": doc.AuthorizationEndpoint,
		"token_endpoint":         doc.TokenEndpoint,
		"jwks_uri":               doc.JWKSURI,
	} {
		if endpoint == "" {
			return nil, fmt.Errorf("discovery document has no %s", label)
		}
		if err := validateOIDCURL(endpoint); err != nil {
			return nil, fmt.Errorf("%s %s", label, err)
		}
	}
	if doc.UserinfoEndpoint != "" && validateOIDCURL(doc.UserinfoEndpoint) != nil {
		doc.UserinfoEndpoint = ""
	}
	p := &oidcProvider{
		Issuer: doc.Issuer, AuthorizationEndpoint: doc.AuthorizationEndpoint, TokenEndpoint: doc.TokenEndpoint,
		JWKSURI: doc.JWKSURI, UserinfoEndpoint: doc.UserinfoEndpoint, TokenAuthMethods: doc.TokenAuthMethods,
	}
	oidcState.Lock()
	oidcState.providers[issuer] = &oidcProviderEntry{provider: p, fetchedAt: time.Now()}
	oidcState.Unlock()
	return p, nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func b64urlInt(s string) (*big.Int, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil || len(raw) == 0 {
		return nil, errors.New("bad base64url")
	}
	return new(big.Int).SetBytes(raw), nil
}

// parseJWK turns a signing key from a JWKS into a public key, or reports that
// it is not one this server accepts (encryption keys, weak or unsupported keys).
func parseJWK(k jwk) (crypto.PublicKey, bool) {
	if k.Use != "" && k.Use != "sig" {
		return nil, false
	}
	switch k.Kty {
	case "RSA":
		if k.Alg != "" && k.Alg != oidcSigningRS256 {
			return nil, false
		}
		n, err1 := b64urlInt(k.N)
		e, err2 := b64urlInt(k.E)
		if err1 != nil || err2 != nil || n.BitLen() < oidcMinRSAKeyBits || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || e.Int64()%2 == 0 {
			return nil, false
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, true
	case "EC":
		if k.Alg != "" && k.Alg != oidcSigningES256 {
			return nil, false
		}
		if k.Crv != "P-256" {
			return nil, false
		}
		x, err1 := b64urlInt(k.X)
		y, err2 := b64urlInt(k.Y)
		if err1 != nil || err2 != nil || x.BitLen() > 256 || y.BitLen() > 256 {
			return nil, false
		}
		point := make([]byte, 65)
		point[0] = 4
		x.FillBytes(point[1:33])
		y.FillBytes(point[33:])
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
		if err != nil {
			return nil, false
		}
		return pub, true
	}
	return nil, false
}

func fetchOIDCKeys(ctx context.Context, jwksURI string) (map[string]crypto.PublicKey, error) {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := oidcGetJSON(ctx, jwksURI, &set); err != nil {
		return nil, fmt.Errorf("fetching signing keys failed: %w", err)
	}
	keys := map[string]crypto.PublicKey{}
	for i, k := range set.Keys {
		if pub, ok := parseJWK(k); ok {
			id := k.Kid
			if id == "" {
				id = fmt.Sprintf("#%d", i) // keys without a kid can only be matched when unambiguous
			}
			keys[id] = pub
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("the provider published no usable signing keys")
	}
	return keys, nil
}

// signingKey finds the key for a token header. Keys are cached; an unknown kid
// triggers at most one re-fetch per oidcJWKSRefetchGap, so key rotation works
// without letting garbage kids turn into a request flood.
func signingKey(ctx context.Context, p *oidcProvider, kid string, now time.Time) (crypto.PublicKey, error) {
	lookup := func(set *oidcKeySet) (crypto.PublicKey, bool) {
		if kid != "" {
			k, ok := set.keys[kid]
			return k, ok
		}
		if len(set.keys) == 1 {
			for _, k := range set.keys {
				return k, true
			}
		}
		return nil, false
	}

	oidcState.Lock()
	set := oidcState.keys[p.JWKSURI]
	oidcState.Unlock()
	if set != nil && now.Sub(set.fetchedAt) < oidcJWKSTTL {
		if k, ok := lookup(set); ok {
			return k, nil
		}
		if now.Sub(set.lastRefetch) < oidcJWKSRefetchGap {
			return nil, errors.New("unknown signing key")
		}
	}

	keys, err := fetchOIDCKeys(ctx, p.JWKSURI)
	if err != nil {
		return nil, err
	}
	fresh := &oidcKeySet{keys: keys, fetchedAt: now, lastRefetch: now}
	oidcState.Lock()
	oidcState.keys[p.JWKSURI] = fresh
	oidcState.Unlock()
	if k, ok := lookup(fresh); ok {
		return k, nil
	}
	return nil, errors.New("unknown signing key")
}

// oidcIdentity is what the ID token tells us about the person.
type oidcIdentity struct {
	Subject       string
	Email         string
	EmailVerified bool
	Username      string
	Name          string
	Groups        []string
}

// claimString reads a string claim, tolerating its absence.
func claimString(claims jwt.MapClaims, key string) string {
	if v, ok := claims[key].(string); ok {
		return v
	}
	return ""
}

// claimBool reads a boolean claim. Some providers send "true" as a string.
func claimBool(claims map[string]interface{}, key string) bool {
	switch v := claims[key].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true")
	}
	return false
}

// extractGroups reads the groups claim, which may be a nested path
// ("realm_access.roles"), a list, or a single string.
func extractGroups(claims map[string]interface{}, path string) []string {
	var cur interface{} = claims
	// A claim whose own name contains dots (a URL-style namespaced claim) wins
	// over reading the same text as a nested path.
	if v, ok := claims[path]; ok {
		cur = v
	} else {
		for _, part := range strings.Split(path, ".") {
			m, ok := cur.(map[string]interface{})
			if !ok {
				return nil
			}
			if cur, ok = m[part]; !ok {
				return nil
			}
		}
	}
	var raw []string
	switch v := cur.(type) {
	case string:
		raw = []string{v}
	case []interface{}:
		for _, item := range v {
			if s, ok := item.(string); ok {
				raw = append(raw, s)
			}
		}
	}
	var groups []string
	for _, g := range raw {
		if g = identitySanitize(g, oidcMaxClaimLen); g != "" && len(groups) < oidcMaxGroups {
			groups = append(groups, g)
		}
	}
	return groups
}

// verifyIDToken validates an ID token as OpenID Connect Core 3.1.3.7 requires:
// signature (RS256 or ES256 only, so "none" and HMAC algorithms are refused),
// issuer, audience (and azp for several audiences), expiry, and the nonce that
// ties it to this login attempt.
func verifyIDToken(ctx context.Context, p *oidcProvider, cfg oidcConfig, raw, nonce string, now time.Time) (*oidcIdentity, error) {
	claims := jwt.MapClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{oidcSigningRS256, oidcSigningES256}),
		jwt.WithIssuer(p.Issuer),
		jwt.WithAudience(cfg.ClientID),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(oidcClockSkew),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	token, err := parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (interface{}, error) {
		kid, _ := t.Header["kid"].(string)
		return signingKey(ctx, p, kid, now)
	})
	if err != nil || !token.Valid {
		return nil, fmt.Errorf("id token rejected: %w", err)
	}

	if got := claimString(claims, "nonce"); got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
		return nil, errors.New("id token nonce does not match")
	}
	if auds, _ := claims.GetAudience(); len(auds) > 1 && claimString(claims, "azp") != cfg.ClientID {
		return nil, errors.New("id token has several audiences and is not authorized for this client")
	}
	if azp := claimString(claims, "azp"); azp != "" && azp != cfg.ClientID {
		return nil, errors.New("id token was issued to a different client")
	}
	sub := claimString(claims, "sub")
	if sub == "" || len(sub) > oidcMaxClaimLen {
		return nil, errors.New("id token has no usable subject")
	}

	return &oidcIdentity{
		Subject:       sub,
		Email:         strings.ToLower(strings.TrimSpace(claimString(claims, "email"))),
		EmailVerified: claimBool(claims, "email_verified"),
		Username:      claimString(claims, "preferred_username"),
		Name:          claimString(claims, "name"),
		Groups:        extractGroups(claims, cfg.GroupsClaim),
	}, nil
}

type oidcTokenResponse struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
}

// exchangeOIDCCode redeems the authorization code at the token endpoint,
// proving possession of the PKCE verifier. The client authenticates with its
// secret when it has one (HTTP Basic unless the provider only offers POST).
func exchangeOIDCCode(ctx context.Context, p *oidcProvider, cfg oidcConfig, code, redirectURI, verifier string) (*oidcTokenResponse, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	useBasic := false
	if cfg.ClientSecret != "" {
		useBasic = len(p.TokenAuthMethods) == 0
		for _, m := range p.TokenAuthMethods {
			useBasic = useBasic || m == oidcTokenAuthBasic
		}
		if !useBasic {
			form.Set("client_secret", cfg.ClientSecret)
		}
	}
	if !useBasic {
		form.Set("client_id", cfg.ClientID)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if useBasic {
		req.SetBasicAuth(url.QueryEscape(cfg.ClientID), url.QueryEscape(cfg.ClientSecret))
	}
	resp, err := oidcHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token endpoint answered HTTP %d", resp.StatusCode)
	}
	var out oidcTokenResponse
	if err := decodeLimitedJSON(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("token response: %w", err)
	}
	if out.IDToken == "" {
		return nil, errors.New("token response has no id_token")
	}
	return &out, nil
}

// fetchUserinfoGroups asks the userinfo endpoint for the groups claim when the
// ID token did not carry it. The subject must match the ID token's.
func fetchUserinfoGroups(ctx context.Context, p *oidcProvider, cfg oidcConfig, accessToken, subject string) []string {
	if p.UserinfoEndpoint == "" || accessToken == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.UserinfoEndpoint, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := oidcHTTPClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var info map[string]interface{}
	if decodeLimitedJSON(resp.Body, &info) != nil {
		return nil
	}
	if sub, _ := info["sub"].(string); sub != subject {
		return nil
	}
	return extractGroups(info, cfg.GroupsClaim)
}
