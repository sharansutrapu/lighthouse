package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
)

func TestFeaturePublicRoutes_AreMountedOnTheRootRouterWithoutAuth(t *testing.T) {
	featureMu.Lock()
	saved := featurePublicRoutes
	featurePublicRoutes = nil
	featureMu.Unlock()
	t.Cleanup(func() {
		featureMu.Lock()
		featurePublicRoutes = saved
		featureMu.Unlock()
	})

	RegisterFeaturePublicRoutes(func(e *echo.Echo, cli *client.Client) {
		e.POST("/hooks/test", func(c echo.Context) error { return c.String(http.StatusAccepted, "ok") })
	})

	e := echo.New()
	mountFeaturePublicRoutes(e, nil)

	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/hooks/test", nil))
	assert.Equal(t, http.StatusAccepted, rec.Code)
}
