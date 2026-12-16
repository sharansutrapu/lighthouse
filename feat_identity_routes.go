package main

import (
	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureRoutes(registerIdentityRoutes)
	RegisterFeaturePublicRoutes(registerIdentityPublicRoutes)
}

// registerIdentityRoutes mounts the authenticated identity endpoints: a user's
// own MFA and sessions, and the administrator's controls over other accounts.
// Administrator handlers verify the role against the database themselves.
func registerIdentityRoutes(r *echo.Group, _ *client.Client) {
	r.GET("/user/mfa", handleGETUserMFA())
	r.POST("/user/mfa/setup", handlePOSTUserMFASetup())
	r.POST("/user/mfa/enable", handlePOSTUserMFAEnable())
	r.POST("/user/mfa/disable", handlePOSTUserMFADisable())

	r.GET("/user/sessions", handleGETUserSessions())
	r.DELETE("/user/sessions", handleDELETEUserSessions())
	r.DELETE("/user/sessions/:id", handleDELETEUserSession())
	r.POST("/user/logout", handlePOSTUserLogout())

	r.GET("/admin/identity/users", handleGETAdminIdentityUsers())
	r.GET("/admin/identity/settings", handleGETIdentitySettings())
	r.PUT("/admin/identity/settings", handlePUTIdentitySettings())
	r.POST("/admin/identity/oidc/test", handlePOSTOIDCTest())
	r.POST("/admin/users/:id/mfa/reset", handlePOSTAdminUserMFAReset())
	r.POST("/admin/users/:id/unlock", handlePOSTAdminUserUnlock())
	r.DELETE("/admin/users/:id/sessions", handleDELETEAdminUserSessions())
}

// registerIdentityPublicRoutes mounts the sign-in endpoints that cannot require
// a session. They authenticate themselves (password, MFA challenge, OIDC state
// and ID token) and are rate limited per IP and, for passwords, per account.
func registerIdentityPublicRoutes(e *echo.Echo, _ *client.Client) {
	e.POST("/api/token/mfa", handlePOSTApiTokenMFA())
	e.GET("/api/auth/providers", handleGETAuthProviders())
	e.GET(oidcLoginPath, handleGETOIDCLogin())
	e.GET(oidcCallbackPath, handleGETOIDCCallback())
}
