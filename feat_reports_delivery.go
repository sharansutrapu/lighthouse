package main

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/client"
	"github.com/labstack/echo/v4"
)

type ReportSubscription struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Name      string    `gorm:"size:128;not null" json:"name"`
	Window    string    `gorm:"size:16;default:'7d'" json:"window"`
	Schedule  string    `gorm:"size:32;default:'weekly'" json:"schedule"` // daily, weekly, monthly
	Channel   string    `gorm:"size:32;default:'email'" json:"channel"`   // email, slack, discord, webhook
	Recipient string    `gorm:"size:256" json:"recipient"`
	Enabled   bool      `gorm:"default:true" json:"enabled"`
	CreatedBy string    `gorm:"size:128" json:"created_by"`
	CreatedAt time.Time `gorm:"autoCreateTime" json:"created_at"`
}

type ReportRun struct {
	ID             uint      `gorm:"primaryKey" json:"id"`
	SubscriptionID uint      `gorm:"index" json:"subscription_id"`
	Window         string    `gorm:"size:16" json:"window"`
	Format         string    `gorm:"size:16" json:"format"`
	Status         string    `gorm:"size:32" json:"status"`
	TriggeredBy    string    `gorm:"size:128" json:"triggered_by"`
	CreatedAt      time.Time `gorm:"autoCreateTime" json:"created_at"`
}

func init() {
	db.RegisterModels(&ReportSubscription{}, &ReportRun{})

	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.GET("/reports/preview", handleGETReportPreview(cli))
		r.GET("/reports/subscriptions", handleGETReportSubscriptions())
		r.POST("/reports/subscriptions", handlePOSTReportSubscription())
		r.DELETE("/reports/subscriptions/:id", handleDELETEReportSubscription())
		r.POST("/reports/send", handlePOSTReportSend(cli))
		r.GET("/reports/runs", handleGETReportRuns())
	})
}

func handleGETReportPreview(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		window := c.QueryParam("window")
		format := strings.ToLower(strings.TrimSpace(c.QueryParam("format")))
		rep := buildOpsReport(c.Request().Context(), cli, window, "")
		switch format {
		case "html":
			return c.HTML(http.StatusOK, renderOpsReportHTML(rep))
		case "csv":
			c.Response().Header().Set("Content-Disposition", `attachment; filename="lighthouse-report.csv"`)
			return c.String(http.StatusOK, renderOpsReportCSV(rep))
		default:
			return c.JSON(http.StatusOK, rep)
		}
	}
}

func handleGETReportSubscriptions() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var subs []ReportSubscription
		_ = db.GormDB.Order("id DESC").Find(&subs).Error
		return c.JSON(http.StatusOK, map[string]interface{}{"subscriptions": subs})
	}
}

func handlePOSTReportSubscription() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var req ReportSubscription
		if err := c.Bind(&req); err != nil || strings.TrimSpace(req.Name) == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Subscription name is required"})
		}
		req.ID = 0
		req.CreatedBy = admin.Username
		if req.Window == "" {
			req.Window = "7d"
		}
		if req.Schedule == "" {
			req.Schedule = "weekly"
		}
		if err := db.GormDB.Create(&req).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to create subscription"})
		}
		logAuditCtx(c, admin.ID, admin.Username, "REPORT_SUBSCRIPTION_SAVE", fmt.Sprintf("%d", req.ID), "success", "Created report subscription "+req.Name)
		return c.JSON(http.StatusCreated, req)
	}
}

func handleDELETEReportSubscription() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid id"})
		}
		_ = db.GormDB.Delete(&ReportSubscription{}, id).Error
		logAuditCtx(c, admin.ID, admin.Username, "REPORT_SUBSCRIPTION_DELETE", fmt.Sprintf("%d", id), "success", "Deleted report subscription")
		return c.JSON(http.StatusOK, map[string]uint{"deleted": id})
	}
}

func handlePOSTReportSend(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var req struct {
			SubscriptionID uint   `json:"subscription_id"`
			Window         string `json:"window"`
			Format         string `json:"format"`
		}
		_ = c.Bind(&req)
		rep := buildOpsReport(c.Request().Context(), cli, req.Window, "")
		run := ReportRun{
			SubscriptionID: req.SubscriptionID,
			Window:         rep.Window,
			Format:         defaultString(req.Format, "json"),
			Status:         "completed",
			TriggeredBy:    admin.Username,
		}
		_ = db.GormDB.Create(&run).Error
		logAuditCtx(c, admin.ID, admin.Username, "REPORT_SEND", fmt.Sprintf("%d", run.ID), "success", "Generated ops report run")
		return c.JSON(http.StatusOK, map[string]interface{}{"run": run, "report": rep})
	}
}

func handleGETReportRuns() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var runs []ReportRun
		_ = db.GormDB.Order("id DESC").Limit(50).Find(&runs).Error
		return c.JSON(http.StatusOK, map[string]interface{}{"runs": runs})
	}
}

func defaultString(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
