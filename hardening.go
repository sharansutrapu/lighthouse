package main

import (
	"crypto/subtle"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
)

// defaultMaxBodyBytes caps ordinary request bodies. Every JSON/form endpoint
// in the API carries a few KiB; this is generous headroom, not a target.
const defaultMaxBodyBytes int64 = 4 << 20

// uploadBodyOverhead is added to the file-upload limit to cover multipart
// framing around the file itself.
const uploadBodyOverhead int64 = 1 << 20

// bodyLimitFor returns the largest request body accepted for a path. Container
// file uploads are the only endpoint that legitimately carries a large body.
func bodyLimitFor(path string) int64 {
	if strings.HasSuffix(path, "/files/upload") {
		return maxFileUploadBytes + uploadBodyOverhead
	}
	return defaultMaxBodyBytes
}

// bodyLimitMiddleware rejects oversized request bodies up front (413 from the
// declared Content-Length) and caps streamed bodies, so a single request can
// not exhaust memory or disk.
func bodyLimitMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			req := c.Request()
			limit := bodyLimitFor(req.URL.Path)
			if req.ContentLength > limit {
				return c.JSON(http.StatusRequestEntityTooLarge, map[string]string{"error": "Request body too large"})
			}
			if req.Body != nil {
				req.Body = http.MaxBytesReader(c.Response(), req.Body, limit)
			}
			return next(c)
		}
	}
}

// metricsTokenMiddleware protects /metrics with a bearer token when
// METRICS_TOKEN is set. Without it the endpoint stays open, as Prometheus
// setups on a trusted network expect, but it exposes container names and
// resource usage, so the token is recommended on any reachable deployment.
func metricsTokenMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			want := strings.TrimSpace(os.Getenv("METRICS_TOKEN"))
			if want == "" {
				return next(c)
			}
			auth := c.Request().Header.Get("Authorization")
			got, hasScheme := strings.CutPrefix(auth, "Bearer ")
			if !hasScheme || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
				c.Response().Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
				return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Metrics token required"})
			}
			return next(c)
		}
	}
}

// configureServerTimeouts bounds how long a client may take to send request
// headers and how long idle keep-alive connections linger. Read and write
// timeouts are deliberately left unset: log streams, shells and MCP sessions
// are long-lived responses that a write timeout would sever.
func configureServerTimeouts(e *echo.Echo) {
	e.Server.ReadHeaderTimeout = 10 * time.Second
	e.Server.IdleTimeout = 2 * time.Minute
}
