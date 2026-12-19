package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const covStaticNoCache = "no-cache, no-store, must-revalidate"

// covStaticEnv serves a small frontend build next to a file that must never be
// reachable (a sibling of the web root).
func covStaticEnv(t *testing.T) (*covPlatEnv, string) {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "dist")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "assets"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "index.html"), []byte(`<html><body><div id="app">SPA-SHELL</div></body></html>`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "assets", "app.abc123.js"), []byte("console.log('app')"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "favicon.ico"), []byte("ICON"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(base, "secret.txt"), []byte("TOP-SECRET-OUTSIDE-ROOT"), 0o644))
	env := covPlatNewEnv(t, nil)
	registerFrontendRoutesFrom(env.e, root)
	return env, root
}

func TestCovStatic_SPAFallbackAndAssets(t *testing.T) {
	env, _ := covStaticEnv(t)

	t.Run("the shell is served for the root and for client-side routes, never cached", func(t *testing.T) {
		for _, path := range []string{"/", "/dashboard", "/containers/abc/logs", "/stacks/3/edit", "/dashboard?tab=1", "/a/b/c/d/e/f", "/containers/with.dot/x"} {
			rec := env.do("", "GET", path, "")
			assert.Equal(t, http.StatusOK, rec.Code, path)
			assert.Contains(t, rec.Body.String(), "SPA-SHELL", path)
			assert.Equal(t, covStaticNoCache, rec.Header().Get("Cache-Control"), path)
			assert.Equal(t, "no-cache", rec.Header().Get("Pragma"), path)
			assert.Equal(t, "0", rec.Header().Get("Expires"), path)
			assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"), path)
			assert.Equal(t, "DENY", rec.Header().Get("X-Frame-Options"), path)
			assert.Contains(t, rec.Header().Get("Content-Security-Policy"), "default-src 'self'", path)
		}
	})

	t.Run("hashed assets are immutable", func(t *testing.T) {
		rec := env.do("", "GET", "/assets/app.abc123.js", "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "console.log('app')", rec.Body.String())
		assert.Equal(t, "public, max-age=31536000, immutable", rec.Header().Get("Cache-Control"))
		assert.Contains(t, rec.Header().Get("Content-Type"), "javascript")
	})

	t.Run("other static files are served and revalidated", func(t *testing.T) {
		rec := env.do("", "GET", "/favicon.ico", "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "ICON", rec.Body.String())
		assert.Equal(t, covStaticNoCache, rec.Header().Get("Cache-Control"))
	})

	t.Run("missing files with an extension are real 404s, not the SPA shell", func(t *testing.T) {
		for _, path := range []string{"/assets/removed.css", "/assets/app.OLD.js", "/missing.png", "/robots.txt", "/containers/x/file.map"} {
			rec := env.do("", "GET", path, "")
			assert.Equal(t, http.StatusNotFound, rec.Code, path)
			assert.NotContains(t, rec.Body.String(), "SPA-SHELL", path)
			assert.NotContains(t, rec.Body.String(), "<html", path)
		}
		assert.Equal(t, covStaticNoCache, env.do("", "GET", "/missing.png", "").Header().Get("Cache-Control"), "a 404 must not be cached")
	})

	t.Run("unknown API and WebSocket paths are 404/401, never the SPA shell", func(t *testing.T) {
		for _, path := range []string{"/api/nope", "/api/nope/deeper", "/api", "/ws/nope", "/ws"} {
			rec := env.do("", "GET", path, "")
			assert.Contains(t, []int{http.StatusNotFound, http.StatusUnauthorized}, rec.Code, path)
			assert.NotContains(t, rec.Body.String(), "SPA-SHELL", path)
		}
		for _, path := range []string{"/api/nope", "/api/nope/deeper", "/ws/nope"} {
			rec := env.do("admin", "GET", path, "")
			assert.Equal(t, http.StatusNotFound, rec.Code, path)
			assert.NotContains(t, rec.Body.String(), "SPA-SHELL", path)
			assert.NotContains(t, rec.Body.String(), "<html", path)
		}
	})

	t.Run("real routes win over the fallback", func(t *testing.T) {
		rec := env.do("", "GET", "/health", "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.NotContains(t, rec.Body.String(), "SPA-SHELL")
		assert.Contains(t, rec.Body.String(), `"status"`)
		rec = env.do("", "GET", "/metrics", "")
		assert.Contains(t, rec.Body.String(), "lighthouse_goroutines")
		rec = env.do("admin", "GET", "/api/config", "")
		assert.NotContains(t, rec.Body.String(), "SPA-SHELL")
	})

	t.Run("directories are not listed", func(t *testing.T) {
		rec := env.do("", "GET", "/assets/", "")
		assert.NotContains(t, rec.Body.String(), "app.abc123.js")
		assert.NotContains(t, rec.Body.String(), "favicon.ico")
		rec = env.do("", "GET", "/assets", "")
		assert.NotContains(t, rec.Body.String(), "app.abc123.js")
	})

	t.Run("state-changing requests to API paths are never answered with the shell", func(t *testing.T) {
		for _, method := range []string{"POST", "PUT", "DELETE"} {
			rec := env.do("", method, "/api/nope", "")
			assert.Contains(t, []int{http.StatusNotFound, http.StatusUnauthorized, http.StatusMethodNotAllowed}, rec.Code, method)
			assert.NotContains(t, rec.Body.String(), "SPA-SHELL", method)
		}
	})
}

func TestCovStatic_PathTraversalIsRejected(t *testing.T) {
	env, _ := covStaticEnv(t)
	attacks := []string{
		"/../secret.txt",
		"/../../secret.txt",
		"/../../../../../../etc/passwd",
		"/assets/../../secret.txt",
		"/%2e%2e/secret.txt",
		"/%2e%2e/%2e%2e/secret.txt",
		"/..%2fsecret.txt",
		"/%2e%2e%2fsecret.txt",
		"/assets/%2e%2e/%2e%2e/secret.txt",
		"/assets/..%5c..%5csecret.txt",
		"/..%5csecret.txt",
		"/%c0%ae%c0%ae/secret.txt",
		"/....//secret.txt",
		"//secret.txt",
		"/assets//..//..//secret.txt",
		"/./../secret.txt",
		"/.git/config",
		"/%00secret.txt",
		"/secret.txt%00.html",
	}
	for _, path := range attacks {
		t.Run(path, func(t *testing.T) {
			// Build the request by hand so encodings are sent exactly as written.
			req, err := http.NewRequest(http.MethodGet, "http://example.com"+path, nil)
			if err != nil {
				t.Skipf("not a representable URL: %v", err)
			}
			rec := httptest.NewRecorder()
			env.e.ServeHTTP(rec, req)
			body := rec.Body.String()
			assert.NotContains(t, body, "TOP-SECRET-OUTSIDE-ROOT")
			assert.NotContains(t, body, "root:x:")
			assert.NotContains(t, body, "[core]")
			assert.Less(t, rec.Code, 500, "hostile paths must never crash the handler")
		})
	}

	t.Run("an over-long path is a client error, not a server error", func(t *testing.T) {
		rec := env.do("", "GET", "/"+strings.Repeat("a", 8000), "")
		assert.Equal(t, http.StatusOK, rec.Code, "an unknown client-side route gets the shell")
		assert.Contains(t, rec.Body.String(), "SPA-SHELL")
		rec = env.do("", "GET", "/"+strings.Repeat("a", 8000)+".js", "")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		rec = env.do("", "GET", "/"+strings.Repeat("a/", 3000), "")
		assert.Equal(t, http.StatusOK, rec.Code)
	})
}

func TestCovStatic_MissingBuildIsA404NotAPanic(t *testing.T) {
	e := echo.New()
	registerFrontendRoutesFrom(e, filepath.Join(t.TempDir(), "does-not-exist"))
	for _, path := range []string{"/", "/dashboard", "/assets/x.js"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusNotFound, rec.Code, path)
	}
}
