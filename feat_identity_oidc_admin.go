package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/labstack/echo/v4"
	"lighthouse/db"
)

var (
	oidcScopePattern   = regexp.MustCompile(`^[A-Za-z0-9:_./-]{1,100}$`)
	groupsClaimPattern = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,100}$`)
	emailDomainPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

type oidcSettingsView struct {
	Enabled             bool               `json:"enabled"`
	Name                string             `json:"name"`
	Issuer              string             `json:"issuer"`
	ClientID            string             `json:"client_id"`
	HasClientSecret     bool               `json:"has_client_secret"`
	Scopes              string             `json:"scopes"`
	GroupsClaim         string             `json:"groups_claim"`
	AllowedEmailDomains []string           `json:"allowed_email_domains"`
	AutoProvision       bool               `json:"auto_provision"`
	DefaultRoleTemplate uint               `json:"default_role_template"`
	GroupTeamMap        []oidcGroupMapping `json:"group_team_map"`
	RedirectURL         string             `json:"redirect_url"`
}

type identitySettingsView struct {
	RequireMFAForAdmins   bool             `json:"require_mfa_for_admins"`
	LocalLoginDisabled    bool             `json:"local_login_disabled"`
	LocalLoginForcedByEnv bool             `json:"local_login_forced_by_env"`
	PublicURL             string           `json:"public_url"`
	OIDC                  oidcSettingsView `json:"oidc"`
}

// handleGETIdentitySettings returns the identity configuration. The client
// secret is never returned, only whether one is stored.
func handleGETIdentitySettings() echo.HandlerFunc {
	return func(c echo.Context) error {
		if identityRequireAdmin(c) == nil {
			return nil
		}
		cfg := loadOIDCConfig()
		if cfg.GroupTeamMap == nil {
			cfg.GroupTeamMap = []oidcGroupMapping{}
		}
		if cfg.AllowedDomains == nil {
			cfg.AllowedDomains = []string{}
		}
		return c.JSON(http.StatusOK, identitySettingsView{
			RequireMFAForAdmins:   identityRequireMFAForAdmins(),
			LocalLoginDisabled:    GetFeatureSettingBool(settingLocalLoginDisabled, false),
			LocalLoginForcedByEnv: strings.EqualFold(envOrDefault("LIGHTHOUSE_FORCE_LOCAL_LOGIN", ""), "true"),
			PublicURL:             cfg.PublicURL,
			OIDC: oidcSettingsView{
				Enabled: cfg.Enabled, Name: cfg.Name, Issuer: cfg.Issuer, ClientID: cfg.ClientID,
				HasClientSecret: HasFeatureSecret(settingOIDCClientSecret),
				Scopes:          strings.Join(cfg.Scopes, " "), GroupsClaim: cfg.GroupsClaim,
				AllowedEmailDomains: cfg.AllowedDomains, AutoProvision: cfg.AutoProvision,
				DefaultRoleTemplate: cfg.DefaultRoleTemplate, GroupTeamMap: cfg.GroupTeamMap,
				RedirectURL: oidcRedirectURI(c, cfg),
			},
		})
	}
}

type oidcSettingsRequest struct {
	Enabled             bool               `json:"enabled"`
	Name                string             `json:"name"`
	Issuer              string             `json:"issuer"`
	ClientID            string             `json:"client_id"`
	ClientSecret        string             `json:"client_secret"`
	ClearClientSecret   bool               `json:"clear_client_secret"`
	Scopes              string             `json:"scopes"`
	GroupsClaim         string             `json:"groups_claim"`
	AllowedEmailDomains []string           `json:"allowed_email_domains"`
	AutoProvision       bool               `json:"auto_provision"`
	DefaultRoleTemplate uint               `json:"default_role_template"`
	GroupTeamMap        []oidcGroupMapping `json:"group_team_map"`
}

type identitySettingsRequest struct {
	RequireMFAForAdmins bool                `json:"require_mfa_for_admins"`
	LocalLoginDisabled  bool                `json:"local_login_disabled"`
	PublicURL           string              `json:"public_url"`
	OIDC                oidcSettingsRequest `json:"oidc"`
}

func hasControlChars(s string) bool {
	return strings.ContainsFunc(s, unicode.IsControl)
}

// validateIdentitySettings checks a settings update and returns the OIDC
// configuration it would result in, or the first problem found.
func validateIdentitySettings(req *identitySettingsRequest) (oidcConfig, error) {
	o := &req.OIDC
	cfg := oidcConfig{
		Enabled: o.Enabled, Name: strings.TrimSpace(o.Name), Issuer: strings.TrimSpace(o.Issuer),
		ClientID: strings.TrimSpace(o.ClientID), GroupsClaim: strings.TrimSpace(o.GroupsClaim),
		AutoProvision: o.AutoProvision, DefaultRoleTemplate: o.DefaultRoleTemplate,
		PublicURL: strings.TrimRight(strings.TrimSpace(req.PublicURL), "/"),
	}
	if cfg.Name == "" {
		cfg.Name = defaultOIDCName
	}
	if len(cfg.Name) > 40 || hasControlChars(cfg.Name) {
		return cfg, errors.New("display name must be at most 40 characters")
	}
	if cfg.PublicURL != "" {
		if err := validateOIDCURL(cfg.PublicURL); err != nil {
			return cfg, fmt.Errorf("public URL %s", err)
		}
		if u, _ := url.Parse(cfg.PublicURL); u.Path != "" || u.RawQuery != "" {
			return cfg, errors.New("public URL must be just the scheme and host, for example https://lighthouse.example.com")
		}
	}
	if cfg.Issuer != "" {
		if len(cfg.Issuer) > 255 {
			return cfg, errors.New("issuer is too long")
		}
		if err := validateOIDCURL(cfg.Issuer); err != nil {
			return cfg, fmt.Errorf("issuer %s", err)
		}
	}
	if len(cfg.ClientID) > 255 || hasControlChars(cfg.ClientID) {
		return cfg, errors.New("client id must be at most 255 characters")
	}
	if len(o.ClientSecret) > 1024 || hasControlChars(o.ClientSecret) {
		return cfg, errors.New("client secret is invalid")
	}
	if o.Enabled && (cfg.Issuer == "" || cfg.ClientID == "") {
		return cfg, errors.New("issuer and client id are required to enable single sign-on")
	}

	cfg.Scopes = splitList(o.Scopes)
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = splitList(defaultOIDCScopes)
	}
	if len(cfg.Scopes) > oidcMaxScopes {
		return cfg, fmt.Errorf("at most %d scopes", oidcMaxScopes)
	}
	for _, s := range cfg.Scopes {
		if !oidcScopePattern.MatchString(s) {
			return cfg, fmt.Errorf("invalid scope %q", identitySanitize(s, 40))
		}
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = defaultOIDCGroupsClaim
	}
	if !groupsClaimPattern.MatchString(cfg.GroupsClaim) {
		return cfg, errors.New("groups claim may only contain letters, digits and . _ : / -")
	}

	if len(o.AllowedEmailDomains) > oidcMaxEmailDomains {
		return cfg, fmt.Errorf("at most %d allowed email domains", oidcMaxEmailDomains)
	}
	for _, d := range o.AllowedEmailDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		if !emailDomainPattern.MatchString(d) {
			return cfg, fmt.Errorf("invalid email domain %q", identitySanitize(d, 60))
		}
		cfg.AllowedDomains = append(cfg.AllowedDomains, d)
	}

	if cfg.DefaultRoleTemplate != 0 {
		var n int64
		db.GormDB.Model(&db.RoleTemplate{}).Where("id = ?", cfg.DefaultRoleTemplate).Count(&n)
		if n == 0 {
			return cfg, errors.New("the default role template does not exist")
		}
	}
	if len(o.GroupTeamMap) > oidcMaxMappings {
		return cfg, fmt.Errorf("at most %d group mappings", oidcMaxMappings)
	}
	for _, m := range o.GroupTeamMap {
		group := strings.TrimSpace(m.Group)
		if group == "" || len(group) > oidcMaxClaimLen || hasControlChars(group) {
			return cfg, errors.New("every group mapping needs a group name of at most 255 characters")
		}
		var n int64
		db.GormDB.Model(&db.Team{}).Where("id = ?", m.TeamID).Count(&n)
		if m.TeamID == 0 || n == 0 {
			return cfg, fmt.Errorf("team %d does not exist", m.TeamID)
		}
		cfg.GroupTeamMap = append(cfg.GroupTeamMap, oidcGroupMapping{Group: group, TeamID: m.TeamID})
	}

	if req.LocalLoginDisabled && !cfg.usable() {
		return cfg, errors.New("enable and configure single sign-on before disabling password sign-in")
	}
	return cfg, nil
}

// handlePUTIdentitySettings saves the identity configuration. Credentials go
// through SetFeatureSecret, an empty client secret keeps the stored one, and
// the audit entry names what changed but never a value.
func handlePUTIdentitySettings() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin := identityRequireAdmin(c)
		if admin == nil {
			return nil
		}
		var req identitySettingsRequest
		if err := bindIdentityJSON(c, &req); err != nil {
			return identityError(c, http.StatusBadRequest, "Invalid request payload", "")
		}
		cfg, err := validateIdentitySettings(&req)
		if err != nil {
			return identityError(c, http.StatusBadRequest, err.Error(), "")
		}

		var failed error
		set := func(key, value string) {
			if failed == nil {
				failed = SetFeatureSetting(key, value)
			}
		}
		setBool := func(key string, v bool) { set(key, fmt.Sprint(v)) }
		setBool(settingRequireMFAForAdmins, req.RequireMFAForAdmins)
		setBool(settingLocalLoginDisabled, req.LocalLoginDisabled)
		set(settingPublicURL, cfg.PublicURL)
		setBool(settingOIDCEnabled, cfg.Enabled)
		set(settingOIDCName, cfg.Name)
		set(settingOIDCIssuer, cfg.Issuer)
		set(settingOIDCClientID, cfg.ClientID)
		set(settingOIDCScopes, strings.Join(cfg.Scopes, " "))
		set(settingOIDCGroupsClaim, cfg.GroupsClaim)
		set(settingOIDCEmailDomains, strings.Join(cfg.AllowedDomains, ","))
		setBool(settingOIDCAutoProvision, cfg.AutoProvision)
		set(settingOIDCDefaultRole, fmt.Sprint(cfg.DefaultRoleTemplate))
		if failed == nil {
			if cfg.GroupTeamMap == nil {
				cfg.GroupTeamMap = []oidcGroupMapping{}
			}
			failed = SetFeatureSettingJSON(settingOIDCGroupTeamMap, cfg.GroupTeamMap)
		}
		secretNote := ""
		switch {
		case failed != nil:
		case req.OIDC.ClearClientSecret:
			failed = DeleteFeatureSetting(settingOIDCClientSecret)
			secretNote = ", client secret removed"
		case req.OIDC.ClientSecret != "":
			failed = SetFeatureSecret(settingOIDCClientSecret, req.OIDC.ClientSecret)
			secretNote = ", client secret replaced"
		}
		if failed != nil {
			return identityError(c, http.StatusInternalServerError, "Failed to save settings", "")
		}
		resetOIDCCaches()
		logAudit(admin.ID, admin.Username, "IDENTITY_SETTINGS_UPDATED", "Identity", "Success",
			fmt.Sprintf("Identity settings saved (single sign-on %s, MFA for admins %s, password sign-in %s%s)",
				onOff(cfg.Enabled), onOff(req.RequireMFAForAdmins), map[bool]string{true: "disabled", false: "enabled"}[req.LocalLoginDisabled], secretNote))
		return c.JSON(http.StatusOK, map[string]string{"message": "Settings saved"})
	}
}

func onOff(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

// handlePOSTOIDCTest checks the saved single sign-on configuration by running
// discovery and fetching the signing keys, so an administrator learns about a
// typo before users do.
func handlePOSTOIDCTest() echo.HandlerFunc {
	return func(c echo.Context) error {
		if identityRequireAdmin(c) == nil {
			return nil
		}
		cfg := loadOIDCConfig()
		if cfg.Issuer == "" {
			return identityError(c, http.StatusBadRequest, "Save an issuer first.", "")
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), oidcFlowTimeout)
		defer cancel()
		provider, err := discoverOIDC(ctx, cfg.Issuer, true)
		if err != nil {
			return c.JSON(http.StatusOK, map[string]interface{}{"ok": false, "error": identitySanitize(err.Error(), 300)})
		}
		keys, err := fetchOIDCKeys(ctx, provider.JWKSURI)
		if err != nil {
			return c.JSON(http.StatusOK, map[string]interface{}{"ok": false, "error": identitySanitize(err.Error(), 300)})
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"ok": true, "issuer": provider.Issuer, "authorization_endpoint": provider.AuthorizationEndpoint,
			"token_endpoint": provider.TokenEndpoint, "signing_keys": len(keys),
		})
	}
}
