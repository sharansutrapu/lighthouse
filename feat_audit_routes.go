package main

import (
	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureRoutes(registerAuditRoutes)
}

func registerAuditRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/admin/audit/verify", handleGETAuditVerify())
	r.GET("/admin/audit/export", handleGETAuditExport())
	r.GET("/admin/audit/settings", handleGETAuditSettings())
	r.PUT("/admin/audit/settings", handlePUTAuditSettings())

	r.GET("/admin/shell-sessions", handleGETShellSessions())
	r.POST("/admin/shell-sessions/:id/terminate", handlePOSTShellSessionTerminate())
	r.GET("/admin/shell-sessions/:id/cast", handleGETShellSessionCast())

	r.GET("/admin/access-review", handleGETAccessReview(cli))
	r.GET("/admin/access-review/export", handleGETAccessReviewExport(cli))
	r.GET("/admin/access-review/diff", handleGETAccessReviewDiff(cli))
	r.GET("/admin/access-review/snapshots", handleGETAccessReviewSnapshots())
	r.POST("/admin/access-review/snapshots", handlePOSTAccessReviewSnapshot(cli))
}
