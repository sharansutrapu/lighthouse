package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"lighthouse/db"
)

const (
	fakeClientID     = "lighthouse-test"
	fakeClientSecret = "s3cr3t-client-secret"
)

var (
	idpKeysOnce sync.Once
	idpRSA      *rsa.PrivateKey
	idpOtherRSA *rsa.PrivateKey
	idpRotated  *rsa.PrivateKey
)

func loadIdPKeys(t *testing.T) {
	t.Helper()
	idpKeysOnce.Do(func() {
		var err error
		for _, k := range []**rsa.PrivateKey{&idpRSA, &idpOtherRSA, &idpRotated} {
			if *k, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
				t.Fatalf("generating a test key: %v", err)
			}
		}
	})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// fakeGrant is an authorization code the fake provider has issued.
type fakeGrant struct {
	challenge, nonce, redirectURI string
	claims                        jwt.MapClaims // overrides; a nil value deletes the default claim
	signWith                      string
}

// fakeIdP is a small OpenID Connect provider: discovery, JWKS, token and
// userinfo endpoints over httptest, with knobs for every hostile behaviour the
// tests need.
type fakeIdP struct {
	t        *testing.T
	srv      *httptest.Server
	ecKey    *ecdsa.PrivateKey
	mu       sync.Mutex
	codes    map[string]*fakeGrant
	jwksHits int

	publishRotated   bool
	authMethods      []string
	issuerOverride   string
	missingEndpoint  string
	insecureEndpoint bool
	discoveryStatus  int
	oversize         bool
	userinfo         map[string]map[string]interface{}
	usedBasic        bool
	tokenCalls       int
}

func newFakeIdP(t *testing.T) *fakeIdP {
	loadIdPKeys(t)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	f := &fakeIdP{t: t, ecKey: ec, codes: map[string]*fakeGrant{}, userinfo: map[string]map[string]interface{}{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

// set changes the provider's behaviour while no request is being served.
func (f *fakeIdP) set(change func(*fakeIdP)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

func (f *fakeIdP) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		f.discovery(w)
	case "/jwks":
		f.jwksHits++
		f.jwks(w)
	case "/token":
		f.token(w, r)
	case "/userinfo":
		f.userinfoHandler(w, r)
	case "/redirect":
		http.Redirect(w, r, f.srv.URL+"/jwks", http.StatusFound)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeIdP) discovery(w http.ResponseWriter) {
	if f.discoveryStatus != 0 {
		w.WriteHeader(f.discoveryStatus)
		return
	}
	if f.oversize {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":%q,"padding":"%s"}`, f.srv.URL, strings.Repeat("x", oidcMaxResponse+10))
		return
	}
	issuer := f.srv.URL
	if f.issuerOverride != "" {
		issuer = f.issuerOverride
	}
	doc := map[string]interface{}{
		"issuer":                 issuer,
		"authorization_endpoint": f.srv.URL + "/authorize",
		"token_endpoint":         f.srv.URL + "/token",
		"jwks_uri":               f.srv.URL + "/jwks",
		"userinfo_endpoint":      f.srv.URL + "/userinfo",
	}
	if f.authMethods != nil {
		doc["token_endpoint_auth_methods_supported"] = f.authMethods
	}
	if f.missingEndpoint != "" {
		delete(doc, f.missingEndpoint)
	}
	if f.insecureEndpoint {
		doc["token_endpoint"] = "http://idp.example.com/token"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}

func rsaJWK(kid string, pub *rsa.PublicKey) map[string]interface{} {
	return map[string]interface{}{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": b64(pub.N.Bytes()), "e": b64(big.NewInt(int64(pub.E)).Bytes())}
}

func (f *fakeIdP) jwks(w http.ResponseWriter) {
	pad := func(b *big.Int) []byte { return b.FillBytes(make([]byte, 32)) }
	keys := []interface{}{
		rsaJWK("rsa-1", &idpRSA.PublicKey),
		map[string]interface{}{"kty": "EC", "kid": "ec-1", "use": "sig", "alg": "ES256", "crv": "P-256", "x": b64(pad(f.ecKey.X)), "y": b64(pad(f.ecKey.Y))},
		map[string]interface{}{"kty": "RSA", "kid": "enc-1", "use": "enc", "alg": "RSA-OAEP", "n": b64(idpRSA.N.Bytes()), "e": "AQAB"},
		map[string]interface{}{"kty": "oct", "kid": "sym-1", "k": "c2VjcmV0"},
	}
	if f.publishRotated {
		keys = append(keys, rsaJWK("rsa-2", &idpRotated.PublicKey))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"keys": keys})
}

func (f *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	f.tokenCalls++
	_ = r.ParseForm()
	user, pass, basic := r.BasicAuth()
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if basic {
		id, _ = url.QueryUnescape(user)
		secret, _ = url.QueryUnescape(pass)
	}
	f.usedBasic = basic
	if id != fakeClientID || secret != fakeClientSecret {
		http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
		return
	}
	g, ok := f.codes[r.PostForm.Get("code")]
	delete(f.codes, r.PostForm.Get("code")) // codes are single use
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != g.redirectURI ||
		pkceChallenge(r.PostForm.Get("code_verifier")) != g.challenge {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	now := time.Now()
	claims := jwt.MapClaims{
		"iss": f.srv.URL, "aud": fakeClientID, "sub": "sub-alice", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"nonce": g.nonce, "email": "alice@example.test", "email_verified": true, "preferred_username": "alice", "name": "Alice A.",
	}
	for k, v := range g.claims {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"access_token": "at-" + r.PostForm.Get("code"), "token_type": "Bearer", "id_token": f.sign(g.signWith, claims)})
}

func (f *fakeIdP) userinfoHandler(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer at-")
	info, ok := f.userinfo[code]
	if !ok {
		http.Error(w, "{}", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(info)
}

func (f *fakeIdP) sign(mode string, claims jwt.MapClaims) string {
	t := f.t
	var tok *jwt.Token
	var key interface{}
	switch mode {
	case "", "rsa":
		tok, key = jwt.NewWithClaims(jwt.SigningMethodRS256, claims), idpRSA
		tok.Header["kid"] = "rsa-1"
	case "ec":
		tok, key = jwt.NewWithClaims(jwt.SigningMethodES256, claims), f.ecKey
		tok.Header["kid"] = "ec-1"
	case "none":
		tok, key = jwt.NewWithClaims(jwt.SigningMethodNone, claims), jwt.UnsafeAllowNoneSignatureType
		tok.Header["kid"] = "rsa-1"
	case "hs256-client-secret":
		tok, key = jwt.NewWithClaims(jwt.SigningMethodHS256, claims), []byte(fakeClientSecret)
		tok.Header["kid"] = "rsa-1"
	case "hs256-public-key":
		der, err := x509.MarshalPKIXPublicKey(&idpRSA.PublicKey)
		require.NoError(t, err)
		tok, key = jwt.NewWithClaims(jwt.SigningMethodHS256, claims), der
		tok.Header["kid"] = "rsa-1"
	case "other-key":
		tok, key = jwt.NewWithClaims(jwt.SigningMethodRS256, claims), idpOtherRSA
		tok.Header["kid"] = "rsa-1"
	case "unknown-kid":
		tok, key = jwt.NewWithClaims(jwt.SigningMethodRS256, claims), idpRSA
		tok.Header["kid"] = "no-such-key"
	case "rotated":
		tok, key = jwt.NewWithClaims(jwt.SigningMethodRS256, claims), idpRotated
		tok.Header["kid"] = "rsa-2"
	case "encryption-key":
		tok, key = jwt.NewWithClaims(jwt.SigningMethodRS256, claims), idpRSA
		tok.Header["kid"] = "enc-1"
	default:
		t.Fatalf("unknown signing mode %q", mode)
	}
	signed, err := tok.SignedString(key)
	require.NoError(t, err)
	return signed
}

// oidcFixture is an echo server wired like main() plus a configured fake provider.
type oidcFixture struct {
	t   *testing.T
	e   *echo.Echo
	idp *fakeIdP
}

func setupOIDC(t *testing.T) *oidcFixture {
	setupIdentityDB(t)
	resetOIDCCaches()
	idp := newFakeIdP(t)
	fx := &oidcFixture{t: t, e: newIdentityTestEcho(), idp: idp}
	require.NoError(t, SetFeatureSetting(settingOIDCEnabled, "true"))
	require.NoError(t, SetFeatureSetting(settingOIDCIssuer, idp.srv.URL))
	require.NoError(t, SetFeatureSetting(settingOIDCClientID, fakeClientID))
	require.NoError(t, SetFeatureSecret(settingOIDCClientSecret, fakeClientSecret))
	return fx
}

type oidcAttempt struct {
	loc    *url.URL
	cookie *http.Cookie
}

func (fx *oidcFixture) request(path, ip string, cookie *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = ip + ":4321"
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	fx.e.ServeHTTP(rec, req)
	return rec
}

func (fx *oidcFixture) start(ip string) oidcAttempt {
	rec := fx.request(oidcLoginPath, ip, nil)
	require.Equal(fx.t, http.StatusFound, rec.Code)
	loc, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(fx.t, err)
	require.Equal(fx.t, fx.idp.srv.URL, loc.Scheme+"://"+loc.Host, "redirected to the provider: %s", loc)
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == oidcFlowCookie {
			cookie = c
		}
	}
	require.NotNil(fx.t, cookie)
	return oidcAttempt{loc: loc, cookie: cookie}
}

// grant plays the provider's authorization step: it issues a code for what the
// login request asked for.
func (fx *oidcFixture) grant(a oidcAttempt, signWith string, claims jwt.MapClaims) string {
	q := a.loc.Query()
	raw := make([]byte, 8)
	_, _ = rand.Read(raw)
	code := hex.EncodeToString(raw)
	fx.idp.mu.Lock()
	fx.idp.codes[code] = &fakeGrant{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), redirectURI: q.Get("redirect_uri"), claims: claims, signWith: signWith}
	fx.idp.mu.Unlock()
	return code
}

func (fx *oidcFixture) callback(a oidcAttempt, code, ip string) *httptest.ResponseRecorder {
	return fx.request(oidcCallbackPath+"?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(a.loc.Query().Get("state")), ip, a.cookie)
}

// signIn runs a whole login and returns the callback response.
func (fx *oidcFixture) signIn(ip, signWith string, claims jwt.MapClaims) *httptest.ResponseRecorder {
	a := fx.start(ip)
	return fx.callback(a, fx.grant(a, signWith, claims), ip)
}

func loginSucceeded(rec *httptest.ResponseRecorder) (string, bool) {
	loc := rec.Header().Get("Location")
	if code, ok := strings.CutPrefix(loc, "/?code="); ok {
		return code, true
	}
	return "", false
}

func (fx *oidcFixture) exchange(code, ip string) identityResponse {
	return identityServe(fx.e, identityForm("/api/token/exchange", url.Values{"code": {code}}, ip))
}

func countRows(t *testing.T, model interface{}) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(model).Count(&n).Error)
	return n
}

func TestOIDCLoginRedirectsWithPKCEStateAndNonce(t *testing.T) {
	fx := setupOIDC(t)
	a := fx.start("198.18.0.1")
	q := a.loc.Query()
	assert.Equal(t, "/authorize", a.loc.Path)
	assert.Equal(t, "code", q.Get("response_type"))
	assert.Equal(t, fakeClientID, q.Get("client_id"))
	assert.Equal(t, "S256", q.Get("code_challenge_method"))
	assert.Equal(t, "openid email profile", q.Get("scope"))
	assert.Equal(t, "http://example.com"+oidcCallbackPath, q.Get("redirect_uri"))
	assert.GreaterOrEqual(t, len(q.Get("state")), 40)
	assert.GreaterOrEqual(t, len(q.Get("nonce")), 40)
	assert.GreaterOrEqual(t, len(q.Get("code_challenge")), 40)

	assert.True(t, a.cookie.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, a.cookie.SameSite, "Lax so the cookie survives the redirect back from the provider")
	assert.Equal(t, "/auth/oidc", a.cookie.Path)
	assert.False(t, a.cookie.Secure, "plain http in this test")
	assert.NotContains(t, a.cookie.Value, q.Get("state"), "the cookie is signed, not the raw state")

	b := fx.start("198.18.0.1")
	assert.NotEqual(t, q.Get("state"), b.loc.Query().Get("state"))
	assert.NotEqual(t, q.Get("nonce"), b.loc.Query().Get("nonce"))
	assert.NotEqual(t, q.Get("code_challenge"), b.loc.Query().Get("code_challenge"))

	// A public URL setting overrides the address the request arrived on, and
	// extra scopes are appended after openid.
	require.NoError(t, SetFeatureSetting(settingPublicURL, "https://lighthouse.example.com"))
	require.NoError(t, SetFeatureSetting(settingOIDCScopes, "openid groups offline_access"))
	c := fx.start("198.18.0.1")
	assert.Equal(t, "https://lighthouse.example.com"+oidcCallbackPath, c.loc.Query().Get("redirect_uri"))
	assert.Equal(t, "openid groups offline_access", c.loc.Query().Get("scope"))
	assert.True(t, c.cookie.Secure, "an https public URL makes the flow cookie Secure even when the proxy hides the scheme")
}

func TestOIDCHappyPathLinksByVerifiedEmail(t *testing.T) {
	fx := setupOIDC(t)
	user := createIdentityUser(t, "alice-local", false)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", user.ID).Update("email", "Alice@Example.test").Error)

	rec := fx.signIn("198.18.0.2", "", nil)
	code, ok := loginSucceeded(rec)
	require.True(t, ok, "redirected to %s", rec.Header().Get("Location"))
	cleared := false
	for _, c := range rec.Result().Cookies() {
		cleared = cleared || (c.Name == oidcFlowCookie && c.MaxAge < 0)
	}
	assert.True(t, cleared, "the flow cookie is single use")

	ex := fx.exchange(code, "198.18.0.2")
	require.Equal(t, http.StatusOK, ex.Code, ex.Raw)
	claims, err := parseUserToken(identityStr(ex.Body, "access_token"))
	require.NoError(t, err)
	assert.Equal(t, authMethodOIDC, claims.AuthMethod)
	assert.Equal(t, int(user.ID), claims.ID, "linked by the verified email, case-insensitively")
	assert.NotEmpty(t, claims.SessionID)
	assert.Equal(t, http.StatusUnauthorized, fx.exchange(code, "198.18.0.2").Code, "the one-time code works once")

	var link UserIdentity
	require.NoError(t, db.GormDB.First(&link).Error)
	assert.Equal(t, user.ID, link.UserID)
	assert.Equal(t, fx.idp.srv.URL, link.Issuer)
	assert.Equal(t, "sub-alice", link.Subject)
	assert.EqualValues(t, 1, identityAuditCount(t, "LOGIN"))

	// Later logins follow the subject even if the email at the provider changed.
	rec = fx.signIn("198.18.0.2", "", jwt.MapClaims{"email": "renamed@example.test"})
	_, ok = loginSucceeded(rec)
	assert.True(t, ok)
	assert.EqualValues(t, 1, countRows(t, &UserIdentity{}))
}

func TestOIDCTokenEndpointClientAuthentication(t *testing.T) {
	fx := setupOIDC(t)
	createIdentityUser(t, "alice", false)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("username = ?", "alice").Update("email", "alice@example.test").Error)

	_, ok := loginSucceeded(fx.signIn("198.18.0.3", "", nil))
	assert.True(t, ok)
	assert.True(t, fx.idp.usedBasic, "client_secret_basic is the default")

	resetOIDCCaches()
	fx.idp.authMethods = []string{"client_secret_post"}
	_, ok = loginSucceeded(fx.signIn("198.18.0.3", "", nil))
	assert.True(t, ok)
	assert.False(t, fx.idp.usedBasic, "a provider that only offers client_secret_post gets the secret in the form")
}

func TestOIDCRejectsHostileIDTokens(t *testing.T) {
	fx := setupOIDC(t)
	now := time.Now()
	cases := []struct {
		name     string
		signWith string
		claims   jwt.MapClaims
	}{
		{"wrong nonce", "", jwt.MapClaims{"nonce": "someone-elses-nonce"}},
		{"missing nonce", "", jwt.MapClaims{"nonce": nil}},
		{"wrong audience", "", jwt.MapClaims{"aud": "another-client"}},
		{"several audiences without azp", "", jwt.MapClaims{"aud": []string{fakeClientID, "another-client"}}},
		{"azp of a different client", "", jwt.MapClaims{"azp": "another-client"}},
		{"wrong issuer", "", jwt.MapClaims{"iss": "https://evil.example.com"}},
		{"expired", "", jwt.MapClaims{"exp": now.Add(-10 * time.Minute).Unix()}},
		{"no expiry", "", jwt.MapClaims{"exp": nil}},
		{"issued in the future", "", jwt.MapClaims{"iat": now.Add(time.Hour).Unix()}},
		{"not valid yet", "", jwt.MapClaims{"nbf": now.Add(time.Hour).Unix()}},
		{"no subject", "", jwt.MapClaims{"sub": nil}},
		{"algorithm none", "none", nil},
		{"HS256 keyed with the client secret", "hs256-client-secret", nil},
		{"HS256 keyed with the provider's public key", "hs256-public-key", nil},
		{"signed by a different key", "other-key", nil},
		{"unknown key id", "unknown-kid", nil},
		{"signed by an encryption-only key", "encryption-key", nil},
	}
	createIdentityUser(t, "alice", false)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("username = ?", "alice").Update("email", "alice@example.test").Error)

	for i, tc := range cases {
		rec := fx.signIn(fmt.Sprintf("198.18.1.%d", i+1), tc.signWith, tc.claims)
		_, ok := loginSucceeded(rec)
		assert.False(t, ok, "%s must be refused", tc.name)
		assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), "/login?error="), "%s: %s", tc.name, rec.Header().Get("Location"))
	}
	assert.EqualValues(t, 0, countRows(t, &UserIdentity{}), "nothing was linked")
	assert.EqualValues(t, 0, countRows(t, &UserSession{}), "and no session was opened")
	assert.EqualValues(t, len(cases), identityAuditCount(t, "LOGIN_FAILED"))

	// The same provider and keys do work for a well-formed token, with either algorithm.
	_, ok := loginSucceeded(fx.signIn("198.18.2.1", "", nil))
	assert.True(t, ok, "RS256")
	_, ok = loginSucceeded(fx.signIn("198.18.2.2", "ec", nil))
	assert.True(t, ok, "ES256")
	_, ok = loginSucceeded(fx.signIn("198.18.2.3", "", jwt.MapClaims{"aud": []string{fakeClientID, "other"}, "azp": fakeClientID}))
	assert.True(t, ok, "several audiences are fine when azp names this client")
}

func TestOIDCSigningKeyRotationAndRefetchThrottle(t *testing.T) {
	fx := setupOIDC(t)
	createIdentityUser(t, "alice", false)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("username = ?", "alice").Update("email", "alice@example.test").Error)

	_, ok := loginSucceeded(fx.signIn("198.18.3.1", "", nil))
	require.True(t, ok)
	hits := fx.idp.jwksHits

	// A key the provider has not published yet is refused, without a re-fetch
	// storm, however many attempts arrive within the throttle window.
	for i := 0; i < 5; i++ {
		_, ok = loginSucceeded(fx.signIn(fmt.Sprintf("198.18.3.%d", 10+i), "rotated", nil))
		assert.False(t, ok)
	}
	assert.LessOrEqual(t, fx.idp.jwksHits-hits, 1, "unknown key ids cause at most one re-fetch per window")

	// Once the provider publishes the new key (and the window has passed) it is picked up.
	fx.idp.mu.Lock()
	fx.idp.publishRotated = true
	fx.idp.mu.Unlock()
	oidcState.Lock()
	for _, set := range oidcState.keys {
		set.lastRefetch = time.Now().Add(-time.Hour)
	}
	oidcState.Unlock()
	_, ok = loginSucceeded(fx.signIn("198.18.3.20", "rotated", nil))
	assert.True(t, ok, "key rotation is followed")
}

func TestOIDCStateAndCookieProtections(t *testing.T) {
	fx := setupOIDC(t)
	createIdentityUser(t, "alice", false)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("username = ?", "alice").Update("email", "alice@example.test").Error)
	refused := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		_, ok := loginSucceeded(rec)
		assert.False(t, ok, name)
		assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), "/login?error="), "%s: %s", name, rec.Header().Get("Location"))
	}

	a := fx.start("198.18.4.1")
	code := fx.grant(a, "", nil)
	refused("no cookie", fx.request(oidcCallbackPath+"?code="+code+"&state="+a.loc.Query().Get("state"), "198.18.4.1", nil))

	a = fx.start("198.18.4.2")
	code = fx.grant(a, "", nil)
	refused("state from another login", fx.request(oidcCallbackPath+"?code="+code+"&state=forged", "198.18.4.2", a.cookie))
	refused("no state at all", fx.request(oidcCallbackPath+"?code="+code, "198.18.4.2", a.cookie))

	a = fx.start("198.18.4.3")
	code = fx.grant(a, "", nil)
	garbage := *a.cookie
	garbage.Value = "not-a-jwt"
	refused("garbage cookie", fx.callback(oidcAttempt{loc: a.loc, cookie: &garbage}, code, "198.18.4.3"))

	// A cookie signed with the session key rather than the flow key is a forgery.
	forged := &oidcFlowClaims{State: "s", Nonce: "n", Verifier: "v", RegisteredClaims: jwt.RegisteredClaims{ID: "x", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute))}}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, forged).SignedString(SECRET_KEY)
	require.NoError(t, err)
	refused("cookie signed with the wrong key", fx.request(oidcCallbackPath+"?code=x&state=s", "198.18.4.3", &http.Cookie{Name: oidcFlowCookie, Value: signed}))

	expired := &oidcFlowClaims{State: "s", Nonce: "n", Verifier: "v", RegisteredClaims: jwt.RegisteredClaims{ID: "y", ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Minute))}}
	signed, err = jwt.NewWithClaims(jwt.SigningMethodHS256, expired).SignedString(identityKey("oidc-flow"))
	require.NoError(t, err)
	refused("expired cookie", fx.request(oidcCallbackPath+"?code=x&state=s", "198.18.4.3", &http.Cookie{Name: oidcFlowCookie, Value: signed}))

	a = fx.start("198.18.4.4")
	refused("provider error", fx.request(oidcCallbackPath+"?error=access_denied&error_description=%3Cscript%3E&state="+a.loc.Query().Get("state"), "198.18.4.4", a.cookie))
	a = fx.start("198.18.4.5")
	refused("missing code", fx.request(oidcCallbackPath+"?state="+a.loc.Query().Get("state"), "198.18.4.5", a.cookie))
	a = fx.start("198.18.4.6")
	refused("oversized code", fx.request(oidcCallbackPath+"?code="+strings.Repeat("a", 5000)+"&state="+a.loc.Query().Get("state"), "198.18.4.6", a.cookie))

	// The error shown to the user never echoes provider-supplied text.
	a = fx.start("198.18.4.7")
	rec := fx.request(oidcCallbackPath+"?error=access_denied&error_description=%3Cscript%3Ealert(1)%3C%2Fscript%3E&state="+a.loc.Query().Get("state"), "198.18.4.7", a.cookie)
	assert.NotContains(t, rec.Header().Get("Location"), "script")

	// A good login, then the very same callback again.
	a = fx.start("198.18.4.8")
	code = fx.grant(a, "", nil)
	first := fx.callback(a, code, "198.18.4.8")
	_, ok := loginSucceeded(first)
	require.True(t, ok)
	refused("replayed callback", fx.callback(a, code, "198.18.4.8"))
	assert.Equal(t, 1, fx.idp.tokenCalls, "every refused attempt, replays included, is stopped before the provider is contacted")
}

func TestOIDCAccountPolicy(t *testing.T) {
	fx := setupOIDC(t)
	ip := func(n int) string { return fmt.Sprintf("198.18.5.%d", n) }
	succeeds := func(rec *httptest.ResponseRecorder) bool { _, ok := loginSucceeded(rec); return ok }

	t.Run("unverified or missing email is never linked or provisioned", func(t *testing.T) {
		createIdentityUser(t, "alice", false)
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("username = ?", "alice").Update("email", "alice@example.test").Error)
		require.NoError(t, SetFeatureSetting(settingOIDCAutoProvision, "true"))
		assert.False(t, succeeds(fx.signIn(ip(1), "", jwt.MapClaims{"email_verified": false})))
		assert.False(t, succeeds(fx.signIn(ip(2), "", jwt.MapClaims{"email_verified": nil})))
		assert.False(t, succeeds(fx.signIn(ip(3), "", jwt.MapClaims{"email": nil})))
		assert.EqualValues(t, 0, countRows(t, &UserIdentity{}))
		assert.EqualValues(t, 1, countRows(t, &db.User{}))
		assert.True(t, succeeds(fx.signIn(ip(4), "", jwt.MapClaims{"email_verified": "true"})), "some providers send the flag as a string")
	})

	t.Run("an unknown person is only provisioned when that is switched on", func(t *testing.T) {
		require.NoError(t, SetFeatureSetting(settingOIDCAutoProvision, "false"))
		claims := jwt.MapClaims{"sub": "sub-newbie", "email": "newbie@example.test", "preferred_username": "newbie"}
		assert.False(t, succeeds(fx.signIn(ip(10), "", claims)))
		assert.EqualValues(t, 1, countRows(t, &db.User{}), "refused without creating anything")
		require.NoError(t, SetFeatureSetting(settingOIDCAutoProvision, "true"))
		rec := fx.signIn(ip(11), "", claims)
		require.True(t, succeeds(rec), rec.Header().Get("Location"))

		var u db.User
		require.NoError(t, db.GormDB.Where("email = ?", "newbie@example.test").First(&u).Error)
		assert.Equal(t, "newbie", u.Username)
		assert.False(t, u.IsAdmin, "provisioning never grants administrator rights")
		assert.True(t, u.IsRestrictedAccess)
		assert.Equal(t, "^$", u.AllowedContainers, "no role template: the account sees no containers")
		assert.Empty(t, u.Password, "no local password")
		assert.True(t, u.PasswordChanged)
		assert.False(t, u.CanStart || u.CanStop || u.CanRestart || u.CanDelete || u.CanShell)
		patterns := getAuthorizedPatterns(int(u.ID))
		require.Len(t, patterns, 1)
		assert.False(t, patterns[0].MatchString("web"))
		assert.EqualValues(t, 2, countRows(t, &UserIdentity{}), "alice from the previous case and the new account")
	})

	t.Run("a role template supplies permissions, including unrestricted access", func(t *testing.T) {
		require.NoError(t, db.GormDB.Create(&db.RoleTemplate{Name: "ops", CanStart: true, CanRestart: true, AllowedContainers: ".*"}).Error)
		var rt db.RoleTemplate
		require.NoError(t, db.GormDB.Where("name = ?", "ops").First(&rt).Error)
		require.NoError(t, db.GormDB.Model(&rt).Update("is_restricted_access", false).Error)
		require.NoError(t, SetFeatureSetting(settingOIDCDefaultRole, fmt.Sprint(rt.ID)))

		rec := fx.signIn(ip(20), "", jwt.MapClaims{"sub": "sub-ops", "email": "ops@example.test", "preferred_username": "ops"})
		require.True(t, succeeds(rec))
		var u db.User
		require.NoError(t, db.GormDB.Where("email = ?", "ops@example.test").First(&u).Error)
		assert.True(t, u.CanStart && u.CanRestart && !u.CanDelete)
		assert.False(t, u.IsRestrictedAccess, "a template that is not restricted must not be turned into a restricted account by column defaults")
		assert.Equal(t, ".*", u.AllowedContainers)
		require.NotNil(t, u.RoleTemplateID)
		assert.Equal(t, rt.ID, *u.RoleTemplateID)
	})

	t.Run("usernames stay unique", func(t *testing.T) {
		rec := fx.signIn(ip(30), "", jwt.MapClaims{"sub": "sub-clash", "email": "clash@example.test", "preferred_username": "alice"})
		require.True(t, succeeds(rec))
		var u db.User
		require.NoError(t, db.GormDB.Where("email = ?", "clash@example.test").First(&u).Error)
		assert.Equal(t, "alice-2", u.Username)
		assert.Equal(t, "evil_name", uniqueUsername("evil name"))
		assert.Equal(t, "user", uniqueUsername("   ", ""))
	})

	t.Run("a second identity for an already linked account is refused", func(t *testing.T) {
		assert.False(t, succeeds(fx.signIn(ip(40), "", jwt.MapClaims{"sub": "sub-impostor", "email": "alice@example.test"})))
	})

	t.Run("allowed email domains apply to every login", func(t *testing.T) {
		require.NoError(t, SetFeatureSetting(settingOIDCEmailDomains, "corp.example,example.test"))
		assert.True(t, succeeds(fx.signIn(ip(50), "", jwt.MapClaims{"sub": "sub-ops", "email": "ops@example.test"})))
		assert.False(t, succeeds(fx.signIn(ip(51), "", jwt.MapClaims{"sub": "sub-ops", "email": "ops@elsewhere.test"})), "even an already linked identity")
		assert.False(t, succeeds(fx.signIn(ip(52), "", jwt.MapClaims{"sub": "sub-ops", "email": "ops@sub.example.test"})), "subdomains are not implied")
		assert.False(t, succeeds(fx.signIn(ip(53), "", jwt.MapClaims{"sub": "sub-ops", "email": nil})), "no email, no way to check the domain")
		require.NoError(t, SetFeatureSetting(settingOIDCEmailDomains, ""))
	})

	t.Run("deactivated accounts cannot sign in", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("email = ?", "ops@example.test").Update("is_active", false).Error)
		rec := fx.signIn(ip(60), "", jwt.MapClaims{"sub": "sub-ops", "email": "ops@example.test"})
		assert.False(t, succeeds(rec))
		assert.Contains(t, rec.Header().Get("Location"), "deactivated")
	})
}

func TestOIDCGroupsMapToTeams(t *testing.T) {
	fx := setupOIDC(t)
	ops := db.Team{Name: "ops", CanRestart: true}
	dev := db.Team{Name: "dev", AllowedContainers: "dev-.*"}
	manual := db.Team{Name: "manual"}
	for _, team := range []*db.Team{&ops, &dev, &manual} {
		require.NoError(t, db.GormDB.Create(team).Error)
	}
	require.NoError(t, SetFeatureSettingJSON(settingOIDCGroupTeamMap, []oidcGroupMapping{{Group: "lh-ops", TeamID: ops.ID}, {Group: "lh-dev", TeamID: dev.ID}}))
	require.NoError(t, SetFeatureSetting(settingOIDCAutoProvision, "true"))
	team := func() *uint {
		var u db.User
		require.NoError(t, db.GormDB.Where("email = ?", "alice@example.test").First(&u).Error)
		return u.TeamID
	}
	login := func(n int, claims jwt.MapClaims) {
		t.Helper()
		_, ok := loginSucceeded(fx.signIn(fmt.Sprintf("198.18.6.%d", n), "", claims))
		require.True(t, ok)
	}

	login(1, jwt.MapClaims{"groups": []string{"lh-ops", "unrelated"}})
	require.NotNil(t, team())
	assert.Equal(t, ops.ID, *team(), "joined the team of a mapped group")

	login(2, jwt.MapClaims{"groups": []string{"lh-dev", "lh-ops"}})
	assert.Equal(t, ops.ID, *team(), "the first mapping in configured order wins")

	login(3, jwt.MapClaims{"groups": []string{"lh-dev"}})
	assert.Equal(t, dev.ID, *team(), "mapping is re-applied on every login")

	login(4, jwt.MapClaims{"groups": []string{"nothing-mapped"}})
	assert.Nil(t, team(), "leaving every mapped group removes a mapped team")
	assert.GreaterOrEqual(t, identityAuditCount(t, "OIDC_TEAM_SYNC"), int64(3))

	var u db.User
	require.NoError(t, db.GormDB.Where("email = ?", "alice@example.test").First(&u).Error)
	require.NoError(t, db.GormDB.Model(&u).Update("team_id", manual.ID).Error)
	login(5, jwt.MapClaims{"groups": []string{"nothing-mapped"}})
	require.NotNil(t, team())
	assert.Equal(t, manual.ID, *team(), "a team the mapping does not manage is left alone")

	t.Run("nested claim path and a single string", func(t *testing.T) {
		require.NoError(t, SetFeatureSetting(settingOIDCGroupsClaim, "realm_access.roles"))
		login(6, jwt.MapClaims{"realm_access": map[string]interface{}{"roles": []string{"lh-ops"}}})
		assert.Equal(t, ops.ID, *team())
		require.NoError(t, SetFeatureSetting(settingOIDCGroupsClaim, "memberOf"))
		login(7, jwt.MapClaims{"memberOf": "lh-dev"})
		assert.Equal(t, dev.ID, *team())
		require.NoError(t, SetFeatureSetting(settingOIDCGroupsClaim, "groups"))
	})

	t.Run("groups from the userinfo endpoint when the id token has none", func(t *testing.T) {
		a := fx.start("198.18.6.50")
		code := fx.grant(a, "", nil)
		fx.idp.mu.Lock()
		fx.idp.userinfo[code] = map[string]interface{}{"sub": "sub-alice", "groups": []string{"lh-ops"}}
		fx.idp.mu.Unlock()
		_, ok := loginSucceeded(fx.callback(a, code, "198.18.6.50"))
		require.True(t, ok)
		assert.Equal(t, ops.ID, *team())

		// Userinfo for a different subject is ignored.
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", u.ID).Update("team_id", nil).Error)
		a = fx.start("198.18.6.51")
		code = fx.grant(a, "", nil)
		fx.idp.mu.Lock()
		fx.idp.userinfo[code] = map[string]interface{}{"sub": "someone-else", "groups": []string{"lh-ops"}}
		fx.idp.mu.Unlock()
		_, ok = loginSucceeded(fx.callback(a, code, "198.18.6.51"))
		require.True(t, ok)
		assert.Nil(t, team())
	})

	t.Run("a deleted team is skipped", func(t *testing.T) {
		require.NoError(t, db.GormDB.Delete(&db.Team{}, dev.ID).Error)
		require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", u.ID).Update("team_id", nil).Error)
		login(8, jwt.MapClaims{"groups": []string{"lh-dev"}})
		assert.Nil(t, team())
	})
}

func TestOIDCDiscoveryIsValidated(t *testing.T) {
	fx := setupOIDC(t)
	createIdentityUser(t, "alice", false)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("username = ?", "alice").Update("email", "alice@example.test").Error)
	attempt := func(n int) bool {
		_, ok := loginSucceeded(fx.signIn(fmt.Sprintf("198.18.7.%d", n), "", nil))
		return ok
	}
	loginRedirect := func(n int) string {
		return fx.request(oidcLoginPath, fmt.Sprintf("198.18.7.%d", n), nil).Header().Get("Location")
	}

	healthy := func() {
		resetOIDCCaches()
		fx.idp.set(func(f *fakeIdP) {
			f.issuerOverride, f.missingEndpoint, f.insecureEndpoint, f.discoveryStatus, f.oversize = "", "", false, 0, false
		})
	}
	for name, mutate := range map[string]func(*fakeIdP){
		"issuer that differs from the configured one": func(f *fakeIdP) { f.issuerOverride = "https://other.example.com" },
		"no token endpoint":                           func(f *fakeIdP) { f.missingEndpoint = "token_endpoint" },
		"no jwks uri":                                 func(f *fakeIdP) { f.missingEndpoint = "jwks_uri" },
		"plain http endpoint on another host":         func(f *fakeIdP) { f.insecureEndpoint = true },
		"server error":                                func(f *fakeIdP) { f.discoveryStatus = http.StatusInternalServerError },
		"oversized document":                          func(f *fakeIdP) { f.oversize = true },
	} {
		healthy()
		fx.idp.set(mutate)
		assert.True(t, strings.HasPrefix(loginRedirect(1), "/login?error="), name)
	}
	healthy()
	assert.True(t, attempt(9), "and it works again once the provider is healthy")

	for raw, ok := range map[string]bool{
		"https://idp.example.com":           true,
		"https://idp.example.com/realms/a":  true,
		"http://localhost:8080":             true,
		"http://127.0.0.1:9000/x":           true,
		"http://[::1]:9000":                 true,
		"http://idp.example.com":            false,
		"http://10.0.0.5":                   false,
		"ftp://idp.example.com":             false,
		"https://user:pass@idp.example.com": false,
		"https://idp.example.com/#frag":     false,
		"https://":                          false,
		"/relative":                         false,
		"":                                  false,
	} {
		assert.Equal(t, ok, validateOIDCURL(raw) == nil, raw)
	}
}

func TestOIDCDoesNotFollowRedirectsFromTheProvider(t *testing.T) {
	setupIdentityDB(t)
	resetOIDCCaches()
	idp := newFakeIdP(t)
	var out map[string]interface{}
	err := oidcGetJSON(t.Context(), idp.srv.URL+"/redirect", &out)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "302")
}

func TestOIDCNotConfigured(t *testing.T) {
	setupIdentityDB(t)
	resetOIDCCaches()
	e := newIdentityTestEcho()
	for _, path := range []string{oidcLoginPath, oidcCallbackPath + "?code=x&state=y"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusFound, rec.Code, path)
		assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), "/login?error="), path)
	}
	res := identityServe(e, httptest.NewRequest(http.MethodGet, "/api/auth/providers", nil))
	require.Equal(t, http.StatusOK, res.Code)
	assert.Equal(t, true, res.Body["local_login"])
	assert.Equal(t, false, res.Body["oidc"].(map[string]interface{})["enabled"])
}

func TestOIDCLoginAttemptsAreRateLimited(t *testing.T) {
	fx := setupOIDC(t)
	for i := 0; i < 30; i++ {
		assert.Equal(t, "/authorize", mustLocation(t, fx.request(oidcLoginPath, "198.18.8.1", nil)).Path)
	}
	rec := fx.request(oidcLoginPath, "198.18.8.1", nil)
	assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), "/login?error="))
	assert.Contains(t, rec.Header().Get("Location"), "Too+many")
	assert.Equal(t, "/authorize", mustLocation(t, fx.request(oidcLoginPath, "198.18.8.2", nil)).Path, "another address is unaffected")
}

func TestExtractGroupsNestedAndNamespacedClaims(t *testing.T) {
	claims := map[string]interface{}{
		"realm_access":              map[string]interface{}{"roles": []interface{}{"ops", "dev"}},
		"https://example.test/team": []interface{}{"blue"},
	}
	assert.Equal(t, []string{"ops", "dev"}, extractGroups(claims, "realm_access.roles"))
	assert.Equal(t, []string{"blue"}, extractGroups(claims, "https://example.test/team"), "a claim name that contains dots is read as one name")
	assert.Nil(t, extractGroups(claims, "missing.path"))
}

func mustLocation(t *testing.T, rec *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	u, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	return u
}

func TestIdentitySettingsAPI(t *testing.T) {
	fx := setupOIDC(t)
	e := fx.e
	root := createIdentityUser(t, "root", true)
	createIdentityUser(t, "plain", false)
	ip := "198.18.9.1"
	admin := identityAccess(t, e, "root", ip)
	plain := identityAccess(t, e, "plain", ip)
	team := db.Team{Name: "ops"}
	require.NoError(t, db.GormDB.Create(&team).Error)
	rt := db.RoleTemplate{Name: "tmpl"}
	require.NoError(t, db.GormDB.Create(&rt).Error)

	get := identityServe(e, identityJSON(http.MethodGet, "/api/admin/identity/settings", "", admin, ip))
	require.Equal(t, http.StatusOK, get.Code, get.Raw)
	assert.NotContains(t, get.Raw, fakeClientSecret, "the client secret is never returned")
	oidc := get.Body["oidc"].(map[string]interface{})
	assert.Equal(t, true, oidc["has_client_secret"])
	assert.Equal(t, fx.idp.srv.URL, oidc["issuer"])
	assert.Equal(t, "http://example.com"+oidcCallbackPath, oidc["redirect_url"])

	assert.Equal(t, http.StatusForbidden, identityServe(e, identityJSON(http.MethodGet, "/api/admin/identity/settings", "", plain, ip)).Code)
	assert.Equal(t, http.StatusForbidden, identityServe(e, identityJSON(http.MethodPut, "/api/admin/identity/settings", `{}`, plain, ip)).Code)
	assert.Equal(t, http.StatusForbidden, identityServe(e, identityJSON(http.MethodPost, "/api/admin/identity/oidc/test", ``, plain, ip)).Code)
	assert.Contains(t, []int{http.StatusBadRequest, http.StatusUnauthorized}, identityServe(e, identityJSON(http.MethodGet, "/api/admin/identity/settings", "", "", ip)).Code, "no credentials")

	put := func(body string) identityResponse {
		return identityServe(e, identityJSON(http.MethodPut, "/api/admin/identity/settings", body, admin, ip))
	}
	base := func(oidcJSON string) string {
		return `{"require_mfa_for_admins":false,"local_login_disabled":false,"oidc":` + oidcJSON + `}`
	}
	invalid := map[string]string{
		"insecure issuer":                base(`{"enabled":true,"issuer":"http://idp.example.com","client_id":"x"}`),
		"enabled without a client":       base(`{"enabled":true,"issuer":"https://idp.example.com"}`),
		"scope with a quote":             base(`{"issuer":"https://idp.example.com","client_id":"x","scopes":"openid \"x\""}`),
		"bad groups claim":               base(`{"issuer":"https://idp.example.com","client_id":"x","groups_claim":"a b;c"}`),
		"bad email domain":               base(`{"issuer":"https://idp.example.com","client_id":"x","allowed_email_domains":["not a domain"]}`),
		"unknown role template":          base(`{"issuer":"https://idp.example.com","client_id":"x","default_role_template":9999}`),
		"unknown team":                   base(`{"issuer":"https://idp.example.com","client_id":"x","group_team_map":[{"group":"g","team_id":9999}]}`),
		"blank group":                    base(`{"issuer":"https://idp.example.com","client_id":"x","group_team_map":[{"group":"  ","team_id":` + fmt.Sprint(team.ID) + `}]}`),
		"overlong name":                  base(`{"name":"` + strings.Repeat("n", 41) + `","issuer":"https://idp.example.com","client_id":"x"}`),
		"public url with a path":         `{"public_url":"https://lh.example.com/app","oidc":{}}`,
		"public url over http":           `{"public_url":"http://lh.example.com","oidc":{}}`,
		"password login off without sso": `{"local_login_disabled":true,"oidc":{"enabled":false}}`,
		"malformed":                      `{"oidc":`,
	}
	for name, body := range invalid {
		res := put(body)
		assert.Equal(t, http.StatusBadRequest, res.Code, "%s: %s", name, res.Raw)
	}
	assert.Equal(t, fx.idp.srv.URL, GetFeatureSetting(settingOIDCIssuer, ""), "rejected updates change nothing")

	ok := put(`{"require_mfa_for_admins":true,"local_login_disabled":true,"public_url":"https://lh.example.com/","oidc":{
		"enabled":true,"name":"Authentik","issuer":"` + fx.idp.srv.URL + `","client_id":"new-client","scopes":"openid, email groups",
		"groups_claim":"roles","allowed_email_domains":["Example.Test","corp.example"],"auto_provision":true,
		"default_role_template":` + fmt.Sprint(rt.ID) + `,"group_team_map":[{"group":"lh-ops","team_id":` + fmt.Sprint(team.ID) + `}]}}`)
	require.Equal(t, http.StatusOK, ok.Code, ok.Raw)
	cfg := loadOIDCConfig()
	assert.True(t, cfg.usable())
	assert.Equal(t, "Authentik", cfg.Name)
	assert.Equal(t, "new-client", cfg.ClientID)
	assert.Equal(t, []string{"openid", "email", "groups"}, cfg.Scopes)
	assert.Equal(t, []string{"example.test", "corp.example"}, cfg.AllowedDomains)
	assert.Equal(t, "https://lh.example.com", cfg.PublicURL)
	assert.True(t, cfg.AutoProvision)
	assert.Equal(t, fakeClientSecret, cfg.ClientSecret, "an empty client secret keeps the stored one")
	assert.Equal(t, rt.ID, cfg.DefaultRoleTemplate)
	assert.Equal(t, []oidcGroupMapping{{Group: "lh-ops", TeamID: team.ID}}, cfg.GroupTeamMap)
	assert.True(t, identityRequireMFAForAdmins())
	assert.True(t, identityLocalLoginDisabled())
	assert.Empty(t, GetFeatureSetting(settingOIDCClientSecret, ""), "the secret is not readable as a plain setting")
	assert.EqualValues(t, 1, identityAuditCount(t, "IDENTITY_SETTINGS_UPDATED"))
	var logged db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "IDENTITY_SETTINGS_UPDATED").First(&logged).Error)
	assert.NotContains(t, logged.Message, fakeClientSecret)

	// Password sign-in is now off for everyone, until the operator override is set.
	assert.Equal(t, http.StatusForbidden, identityLogin(e, "plain", ip).Code)
	t.Setenv("LIGHTHOUSE_FORCE_LOCAL_LOGIN", "true")
	assert.Equal(t, http.StatusOK, identityLogin(e, "plain", "198.18.9.2").Code)
	t.Setenv("LIGHTHOUSE_FORCE_LOCAL_LOGIN", "")

	providers := identityServe(e, httptest.NewRequest(http.MethodGet, "/api/auth/providers", nil))
	assert.Equal(t, false, providers.Body["local_login"])
	assert.Equal(t, "Authentik", providers.Body["oidc"].(map[string]interface{})["name"])
	assert.NotContains(t, providers.Raw, "new-client", "the public endpoint exposes no configuration")

	// A secret can be replaced and cleared. (The administrator who just turned
	// MFA on for admins has to enrol before doing anything else, so enrol.)
	identityEnableMFA(t, root.ID)
	require.Equal(t, http.StatusOK, put(`{"oidc":{"enabled":false,"client_secret":"another-secret"}}`).Code)
	assert.Equal(t, "another-secret", GetFeatureSecret(settingOIDCClientSecret))
	require.Equal(t, http.StatusOK, put(`{"oidc":{"enabled":false,"clear_client_secret":true}}`).Code)
	assert.False(t, HasFeatureSecret(settingOIDCClientSecret))
}

func TestIdentitySettingsConnectionTest(t *testing.T) {
	fx := setupOIDC(t)
	createIdentityUser(t, "root", true)
	admin := identityAccess(t, fx.e, "root", "198.18.9.10")
	test := func() identityResponse {
		return identityServe(fx.e, identityJSON(http.MethodPost, "/api/admin/identity/oidc/test", "", admin, "198.18.9.10"))
	}

	ok := test()
	require.Equal(t, http.StatusOK, ok.Code, ok.Raw)
	assert.Equal(t, true, ok.Body["ok"])
	assert.EqualValues(t, 2, ok.Body["signing_keys"], "only RSA and EC signing keys count")
	assert.Equal(t, fx.idp.srv.URL+"/token", ok.Body["token_endpoint"])

	fx.idp.mu.Lock()
	fx.idp.issuerOverride = "https://other.example.com"
	fx.idp.mu.Unlock()
	bad := test()
	assert.Equal(t, http.StatusOK, bad.Code)
	assert.Equal(t, false, bad.Body["ok"])
	assert.Contains(t, identityStr(bad.Body, "error"), "different issuer")

	require.NoError(t, SetFeatureSetting(settingOIDCIssuer, ""))
	assert.Equal(t, http.StatusBadRequest, test().Code)
}
