package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
	"lighthouse/db"
)

const (
	oidcLoginPath    = "/auth/oidc/login"
	oidcCallbackPath = "/auth/oidc/callback"
	oidcFlowCookie   = "lh_oidc"
	oidcFlowTTL      = 10 * time.Minute
	oidcFlowTimeout  = 20 * time.Second
	oidcCodeTTL      = 60 * time.Second
)

// oidcFlowClaims is the signed, short-lived record kept in the browser between
// redirecting to the provider and coming back: it binds the callback to the
// browser that started the login (the state), and carries the nonce and PKCE
// verifier the callback needs.
type oidcFlowClaims struct {
	State    string `json:"st"`
	Nonce    string `json:"no"`
	Verifier string `json:"cv"`
	jwt.RegisteredClaims
}

func randomURLToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func newOIDCFlow(now time.Time) (*oidcFlowClaims, string, error) {
	var parts [3]string
	for i := range parts {
		v, err := randomURLToken(32)
		if err != nil {
			return nil, "", err
		}
		parts[i] = v
	}
	flow := &oidcFlowClaims{
		State: parts[0], Nonce: parts[1], Verifier: parts[2],
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        identityNewUUID(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(oidcFlowTTL)),
		},
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, flow).SignedString(identityKey("oidc-flow"))
	return flow, signed, err
}

func parseOIDCFlow(token string) (*oidcFlowClaims, error) {
	flow := &oidcFlowClaims{}
	parsed, err := jwt.ParseWithClaims(token, flow, func(*jwt.Token) (interface{}, error) {
		return identityKey("oidc-flow"), nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
	if err != nil || !parsed.Valid || flow.State == "" || flow.Nonce == "" || flow.Verifier == "" || flow.ID == "" {
		return nil, errors.New("invalid sign-in state")
	}
	return flow, nil
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// oidcRedirectURI is the callback URL registered with the provider: the
// configured public URL, or the address this request arrived on.
func oidcRedirectURI(c echo.Context, cfg oidcConfig) string {
	base := cfg.PublicURL
	if base == "" {
		base = requestScheme(c.Request()) + "://" + requestHost(c.Request())
	}
	return base + oidcCallbackPath
}

func oidcFail(c echo.Context, message string) error {
	return c.Redirect(http.StatusFound, "/login?error="+url.QueryEscape(message))
}

// oidcCookieSecure reports whether the flow cookie must carry the Secure
// attribute: the request arrived over https, or the configured public URL is
// https (a TLS-terminating proxy that does not forward the scheme).
func oidcCookieSecure(c echo.Context) bool {
	if requestScheme(c.Request()) == "https" {
		return true
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(GetFeatureSetting(settingPublicURL, ""))), "https://")
}

func setOIDCCookie(c echo.Context, value string, maxAge int) {
	c.SetCookie(&http.Cookie{
		Name: oidcFlowCookie, Value: value, Path: "/auth/oidc", MaxAge: maxAge,
		HttpOnly: true, Secure: oidcCookieSecure(c), SameSite: http.SameSiteLaxMode,
	})
}

// handleGETOIDCLogin starts a single sign-on login: it remembers a fresh
// state, nonce and PKCE verifier in a signed cookie and sends the browser to
// the provider's authorization endpoint.
func handleGETOIDCLogin() echo.HandlerFunc {
	return func(c echo.Context) error {
		cfg := loadOIDCConfig()
		if !cfg.usable() {
			return oidcFail(c, "Single sign-on is not configured.")
		}
		rateKey := "oidc:" + c.RealIP()
		if loginRateLimit.isLimited(rateKey, 30, 5*time.Minute) {
			return oidcFail(c, "Too many sign-in attempts. Try again in a few minutes.")
		}
		loginRateLimit.recordFailure(rateKey)

		ctx, cancel := context.WithTimeout(c.Request().Context(), oidcFlowTimeout)
		defer cancel()
		provider, err := discoverOIDC(ctx, cfg.Issuer, false)
		if err != nil {
			log.Printf("[identity] OIDC discovery failed: %v", err)
			return oidcFail(c, "Single sign-on is currently unavailable.")
		}
		flow, signed, err := newOIDCFlow(time.Now())
		if err != nil {
			return oidcFail(c, "Single sign-on failed. Please try again.")
		}
		target, err := url.Parse(provider.AuthorizationEndpoint)
		if err != nil {
			return oidcFail(c, "Single sign-on is currently unavailable.")
		}
		q := target.Query()
		q.Set("response_type", "code")
		q.Set("client_id", cfg.ClientID)
		q.Set("redirect_uri", oidcRedirectURI(c, cfg))
		q.Set("scope", strings.Join(cfg.requestScopes(), " "))
		q.Set("state", flow.State)
		q.Set("nonce", flow.Nonce)
		q.Set("code_challenge", pkceChallenge(flow.Verifier))
		q.Set("code_challenge_method", "S256")
		target.RawQuery = q.Encode()

		setOIDCCookie(c, signed, int(oidcFlowTTL.Seconds()))
		return c.Redirect(http.StatusFound, target.String())
	}
}

// oidcDenial is a refused sign-in: what the person is told and what is audited.
type oidcDenial struct {
	message string
	audit   string
}

func (d *oidcDenial) Error() string { return d.audit }

func emailDomainAllowed(email string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	addr, err := mail.ParseAddress(email)
	if err != nil {
		return false
	}
	at := strings.LastIndex(addr.Address, "@")
	if at < 0 {
		return false
	}
	domain := strings.ToLower(addr.Address[at+1:])
	for _, d := range allowed {
		if domain == d {
			return true
		}
	}
	return false
}

var usernameUnsafe = regexp.MustCompile(`[^A-Za-z0-9._@+-]`)

// uniqueUsername derives a free username from what the provider told us.
func uniqueUsername(candidates ...string) string {
	base := "user"
	for _, c := range candidates {
		if c = usernameUnsafe.ReplaceAllString(strings.TrimSpace(c), "_"); c != "" {
			base = c
			break
		}
	}
	if len(base) > 60 {
		base = base[:60]
	}
	name := base
	for i := 2; i < 1000; i++ {
		var n int64
		db.GormDB.Model(&db.User{}).Where("username = ?", name).Count(&n)
		if n == 0 {
			return name
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return base + "-" + identityShortID(identityNewUUID())
}

// provisionOIDCUser creates a local account for a first-time single sign-on
// user. It never grants administrator rights; permissions come from the
// configured role template, and without one the account can see no containers
// until a team (via group mapping) or an administrator grants access.
func provisionOIDCUser(cfg oidcConfig, id *oidcIdentity) (*db.User, error) {
	u := db.User{
		Username:           uniqueUsername(id.Username, strings.SplitN(id.Email, "@", 2)[0], id.Name),
		Email:              id.Email,
		IsActive:           true,
		PasswordChanged:    true, // no local password: nothing to change
		PasswordVersion:    1,
		IsRestrictedAccess: true,
		AllowedContainers:  "^$",
	}
	restricted, allowed := true, "^$"
	if cfg.DefaultRoleTemplate != 0 {
		var rt db.RoleTemplate
		if err := db.GormDB.First(&rt, cfg.DefaultRoleTemplate).Error; err == nil {
			u.RoleTemplateID = &rt.ID
			u.CanStart, u.CanStop, u.CanRestart, u.CanDelete, u.CanShell = rt.CanStart, rt.CanStop, rt.CanRestart, rt.CanDelete, rt.CanShell
			u.CanViewSystemHealth, u.CanRunScans = rt.CanViewSystemHealth, rt.CanRunScans
			u.CanCreateDeployments, u.CanEditDeployments, u.CanDeleteDeployments = rt.CanCreateDeployments, rt.CanEditDeployments, rt.CanDeleteDeployments
			restricted, allowed = rt.IsRestrictedAccess, rt.AllowedContainers
		}
	}
	if err := db.GormDB.Create(&u).Error; err != nil {
		return nil, err
	}
	// Create replaces a false boolean or an empty string with the column
	// default, which for these two columns is the permissive value.
	if err := db.GormDB.Model(&db.User{}).Where("id = ?", u.ID).Updates(map[string]interface{}{
		"is_restricted_access": restricted, "allowed_containers": allowed,
	}).Error; err != nil {
		return nil, err
	}
	patternGeneration.Add(1)
	return &u, nil
}

// resolveOIDCUser maps a verified identity to a local account: an existing
// link first, then a verified email address, then (if enabled) a new account.
func resolveOIDCUser(cfg oidcConfig, issuer string, id *oidcIdentity) (*db.User, *oidcDenial) {
	verifiedEmail := id.EmailVerified && id.Email != ""
	if len(cfg.AllowedDomains) > 0 && (!verifiedEmail || !emailDomainAllowed(id.Email, cfg.AllowedDomains)) {
		return nil, &oidcDenial{"Your email domain is not allowed to sign in.", "email domain not allowed or email unverified: " + identitySanitize(id.Email, 80)}
	}

	var link UserIdentity
	if err := db.GormDB.Where("issuer = ? AND subject = ?", issuer, id.Subject).First(&link).Error; err == nil {
		var user db.User
		if err := db.GormDB.Preload("Team").First(&user, link.UserID).Error; err != nil {
			return nil, &oidcDenial{"Single sign-on failed. Please try again.", "linked account no longer exists"}
		}
		return &user, nil
	}

	if !verifiedEmail {
		return nil, &oidcDenial{"Your identity provider did not supply a verified email address.", "no verified email for subject " + identitySanitize(id.Subject, 40)}
	}

	var user db.User
	err := db.GormDB.Preload("Team").Where("LOWER(email) = ?", id.Email).First(&user).Error
	switch {
	case err == nil:
		var existing int64
		db.GormDB.Model(&UserIdentity{}).Where("user_id = ? AND issuer = ?", user.ID, issuer).Count(&existing)
		if existing > 0 {
			return nil, &oidcDenial{"This account is already linked to a different single sign-on identity.", "account " + user.Username + " is linked to another subject"}
		}
	case errors.Is(err, gorm.ErrRecordNotFound):
		if !cfg.AutoProvision {
			return nil, &oidcDenial{"No LightHouse account exists for this identity. Ask an administrator to invite you.", "no account for " + identitySanitize(id.Email, 80) + " and auto-provisioning is off"}
		}
		created, perr := provisionOIDCUser(cfg, id)
		if perr != nil {
			log.Printf("[identity] provisioning failed: %v", perr)
			return nil, &oidcDenial{"Single sign-on failed. Please try again.", "provisioning failed"}
		}
		if err := db.GormDB.Preload("Team").First(&user, created.ID).Error; err != nil {
			return nil, &oidcDenial{"Single sign-on failed. Please try again.", "provisioned account vanished"}
		}
	default:
		return nil, &oidcDenial{"Single sign-on failed. Please try again.", "database error looking up the account"}
	}

	now := time.Now()
	if err := db.GormDB.Create(&UserIdentity{UserID: user.ID, Issuer: issuer, Subject: id.Subject, Email: id.Email, CreatedAt: now, LastLoginAt: now}).Error; err != nil {
		return nil, &oidcDenial{"Single sign-on failed. Please try again.", "could not link the identity"}
	}
	return &user, nil
}

// syncOIDCTeam applies the group-to-team mapping on every login. The first
// mapping (in configured order) whose group the user belongs to wins. A user
// who no longer belongs to any mapped group loses a team that came from the
// mapping, while a team the mapping does not manage is left alone.
func syncOIDCTeam(user *db.User, cfg oidcConfig, groups []string) {
	if len(cfg.GroupTeamMap) == 0 {
		return
	}
	member := map[string]bool{}
	for _, g := range groups {
		member[g] = true
	}
	managed := map[uint]bool{}
	var target uint
	for _, m := range cfg.GroupTeamMap {
		managed[m.TeamID] = true
		if target == 0 && member[m.Group] {
			target = m.TeamID
		}
	}

	switch {
	case target != 0:
		if user.TeamID != nil && *user.TeamID == target {
			return
		}
		var team db.Team
		if err := db.GormDB.First(&team, target).Error; err != nil {
			return // mapped team was deleted
		}
		db.GormDB.Model(&db.User{}).Where("id = ?", user.ID).Update("team_id", target)
		logAudit(int(user.ID), user.Username, "OIDC_TEAM_SYNC", "User:"+user.Username, "Success", "Joined team "+identitySanitize(team.Name, 80)+" from identity provider groups")
	case user.TeamID != nil && managed[*user.TeamID]:
		db.GormDB.Model(&db.User{}).Where("id = ?", user.ID).Update("team_id", nil)
		logAudit(int(user.ID), user.Username, "OIDC_TEAM_SYNC", "User:"+user.Username, "Success", "Left a mapped team: no longer in its identity provider group")
	default:
		return
	}
	patternGeneration.Add(1)
}

// handleGETOIDCCallback completes a single sign-on login. It checks the state
// against the browser's cookie, redeems the code with the PKCE verifier,
// verifies the ID token, resolves the local account, syncs teams, opens a
// session and hands the tokens to the SPA through the same one-time code that
// the Google flow uses.
func handleGETOIDCCallback() echo.HandlerFunc {
	return func(c echo.Context) error {
		ip := identitySanitize(c.RealIP(), 64)
		rateKey := "oidc:" + c.RealIP()
		if loginRateLimit.isLimited(rateKey, 30, 5*time.Minute) {
			return oidcFail(c, "Too many sign-in attempts. Try again in a few minutes.")
		}
		loginRateLimit.recordFailure(rateKey)

		cookie, cookieErr := c.Cookie(oidcFlowCookie)
		setOIDCCookie(c, "", -1)
		fail := func(message, reason string) error {
			logAudit(0, "sso", "LOGIN_FAILED", "Auth", "Failed", "Single sign-on: "+reason+"; from "+ip)
			return oidcFail(c, message)
		}
		const generic = "Single sign-on failed. Please try again."

		cfg := loadOIDCConfig()
		if !cfg.usable() {
			return fail("Single sign-on is not configured.", "not configured")
		}
		if cookieErr != nil || cookie.Value == "" {
			return fail("Your sign-in session expired. Please try again.", "missing flow cookie")
		}
		flow, err := parseOIDCFlow(cookie.Value)
		if err != nil {
			return fail("Your sign-in session expired. Please try again.", "invalid flow cookie")
		}
		state := c.QueryParam("state")
		if len(state) > 256 || subtle.ConstantTimeCompare([]byte(state), []byte(flow.State)) != 1 {
			return fail(generic, "state mismatch")
		}
		if !identitySpendOnce("oidc:"+flow.ID, flow.ExpiresAt.Time) {
			return fail(generic, "callback replayed")
		}
		if e := c.QueryParam("error"); e != "" {
			return fail("The identity provider did not complete the sign-in.", "provider returned error "+identitySanitize(e, 40))
		}
		code := c.QueryParam("code")
		if code == "" || len(code) > 4096 {
			return fail(generic, "missing authorization code")
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), oidcFlowTimeout)
		defer cancel()
		provider, err := discoverOIDC(ctx, cfg.Issuer, false)
		if err != nil {
			log.Printf("[identity] OIDC discovery failed: %v", err)
			return fail("Single sign-on is currently unavailable.", "discovery failed")
		}
		tokens, err := exchangeOIDCCode(ctx, provider, cfg, code, oidcRedirectURI(c, cfg), flow.Verifier)
		if err != nil {
			log.Printf("[identity] OIDC code exchange failed: %v", err)
			return fail(generic, "code exchange failed")
		}
		ident, err := verifyIDToken(ctx, provider, cfg, tokens.IDToken, flow.Nonce, time.Now())
		if err != nil {
			log.Printf("[identity] OIDC ID token rejected: %v", err)
			return fail(generic, "id token verification failed")
		}
		if len(cfg.GroupTeamMap) > 0 && ident.Groups == nil {
			ident.Groups = fetchUserinfoGroups(ctx, provider, cfg, tokens.AccessToken, ident.Subject)
		}

		user, denial := resolveOIDCUser(cfg, provider.Issuer, ident)
		if denial != nil {
			return fail(denial.message, denial.audit)
		}
		if !user.IsActive {
			logAudit(int(user.ID), user.Username, "LOGIN_FAILED", "Auth", "Denied", "Single sign-on: account is deactivated; from "+ip)
			return oidcFail(c, "Account deactivated. Please contact administrator.")
		}
		db.GormDB.Model(&UserIdentity{}).Where("issuer = ? AND subject = ?", provider.Issuer, ident.Subject).Update("last_login_at", time.Now())
		syncOIDCTeam(user, cfg, ident.Groups)

		body, err := identityCompleteLogin(c, user, authMethodOIDC, "single sign-on")
		if err != nil {
			log.Printf("[identity] failed to open a session after single sign-on: %v", err)
			return oidcFail(c, generic)
		}
		oneTime := generateSecureCode()
		pendingAuthCodes.Store(oneTime, body)
		time.AfterFunc(oidcCodeTTL, func() { pendingAuthCodes.Delete(oneTime) })
		return c.Redirect(http.StatusFound, "/?code="+oneTime)
	}
}

type authProvidersResponse struct {
	LocalLogin bool `json:"local_login"`
	OIDC       struct {
		Enabled  bool   `json:"enabled"`
		Name     string `json:"name"`
		LoginURL string `json:"login_url"`
	} `json:"oidc"`
}

// handleGETAuthProviders tells the login page how people can sign in. It is
// public and exposes nothing but the display name.
func handleGETAuthProviders() echo.HandlerFunc {
	return func(c echo.Context) error {
		cfg := loadOIDCConfig()
		var out authProvidersResponse
		out.LocalLogin = !identityLocalLoginDisabled()
		out.OIDC.Enabled = cfg.usable()
		out.OIDC.Name = cfg.Name
		out.OIDC.LoginURL = oidcLoginPath
		return c.JSON(http.StatusOK, out)
	}
}
