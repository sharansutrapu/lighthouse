package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBodyLimitMiddleware(t *testing.T) {
	e := echo.New()
	e.Use(bodyLimitMiddleware())
	e.POST("/api/anything", func(c echo.Context) error {
		n, err := io.Copy(io.Discard, c.Request().Body)
		if err != nil {
			return c.String(http.StatusRequestEntityTooLarge, err.Error())
		}
		return c.String(http.StatusOK, string(rune('0'+n%10)))
	})

	t.Run("small body passes", func(t *testing.T) {
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/anything", strings.NewReader("hello")))
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("declared oversize is refused before reading", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/anything", strings.NewReader("x"))
		req.ContentLength = defaultMaxBodyBytes + 1
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	})

	t.Run("undeclared oversize stream is cut off", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/anything", io.LimitReader(zeroReader{}, defaultMaxBodyBytes+10))
		req.ContentLength = -1
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	})
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

func TestBodyLimitFor_AllowsLargeBodiesOnlyForUploads(t *testing.T) {
	assert.Equal(t, defaultMaxBodyBytes, bodyLimitFor("/api/stacks"))
	assert.Equal(t, defaultMaxBodyBytes, bodyLimitFor("/api/containers/abc/files/content"))
	assert.Equal(t, int64(maxFileUploadBytes)+uploadBodyOverhead, bodyLimitFor("/api/containers/abc/files/upload"))
}

func TestMetricsTokenMiddleware(t *testing.T) {
	e := echo.New()
	e.GET("/metrics", func(c echo.Context) error { return c.String(http.StatusOK, "ok") }, metricsTokenMiddleware())
	get := func(auth string) int {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		return rec.Code
	}

	t.Setenv("METRICS_TOKEN", "")
	assert.Equal(t, http.StatusOK, get(""), "stays open when no token is configured")

	t.Setenv("METRICS_TOKEN", "scrape-secret")
	assert.Equal(t, http.StatusUnauthorized, get(""))
	assert.Equal(t, http.StatusUnauthorized, get("Bearer wrong"))
	assert.Equal(t, http.StatusUnauthorized, get("scrape-secret"), "must use the Bearer scheme")
	assert.Equal(t, http.StatusOK, get("Bearer scrape-secret"))
}

func TestConfigureServerTimeouts(t *testing.T) {
	e := echo.New()
	configureServerTimeouts(e)
	require.NotNil(t, e.Server)
	assert.Equal(t, 10*time.Second, e.Server.ReadHeaderTimeout)
	assert.Equal(t, 2*time.Minute, e.Server.IdleTimeout)
	assert.Zero(t, e.Server.WriteTimeout, "a write timeout would sever log streams and shells")
}
