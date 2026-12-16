package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
)

// The editor's routes are mounted by the feature registry, exactly as main()
// does, and every handler authenticates for itself: with no caller on the
// request each one answers 401 before it looks at the body or Docker.
func TestEditorRoutes_AreMountedAndRefuseAnonymousCallers(t *testing.T) {
	e := echo.New()
	mountFeatureRoutes(e.Group("/api"), nil)

	routes := []struct{ method, path, target string }{
		{http.MethodGet, "/api/containers/:id/spec", "/api/containers/web/spec"},
		{http.MethodPost, "/api/containers/:id/spec/plan", "/api/containers/web/spec/plan"},
		{http.MethodPost, "/api/containers/:id/spec/apply", "/api/containers/web/spec/apply"},
		{http.MethodGet, "/api/containers/:id/spec/history", "/api/containers/web/spec/history"},
		{http.MethodPost, "/api/containers/:id/spec/revert", "/api/containers/web/spec/revert"},
		{http.MethodPost, "/api/containers/:id/duplicate", "/api/containers/web/duplicate"},
		{http.MethodPost, "/api/containers/:id/rename", "/api/containers/web/rename"},
		{http.MethodGet, "/api/containers/:id/compose", "/api/containers/web/compose"},
		{http.MethodPost, "/api/containers/parse-run", "/api/containers/parse-run"},
	}
	mounted := map[string]bool{}
	for _, r := range e.Routes() {
		mounted[r.Method+" "+r.Path] = true
	}
	for _, r := range routes {
		assert.True(t, mounted[r.method+" "+r.path], "%s %s is not mounted", r.method, r.path)

		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, httptest.NewRequest(r.method, r.target, strings.NewReader(`{"command":"docker run nginx","name":"copy-x"}`)))
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "%s %s must not answer an anonymous caller", r.method, r.target)
	}
}
