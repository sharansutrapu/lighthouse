package main

import (
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
)

// claimsFromContext returns the authenticated caller's claims, or nil when the
// request carries no verified JWT.
func claimsFromContext(c echo.Context) *UserClaims {
	token, ok := c.Get("user").(*jwt.Token)
	if !ok || token == nil {
		return nil
	}
	claims, _ := token.Claims.(*UserClaims)
	return claims
}
