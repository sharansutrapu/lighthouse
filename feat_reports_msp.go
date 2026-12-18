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

// Tenant represents an organizational grouping for Scoped MSP Mode.
// NOTE: LightHouse is single-tenant per instance; Tenants are admin-only
// organizational labels for fleet grouping and reporting, not hard multi-tenant isolation.
type Tenant struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	Slug        string    `gorm:"uniqueIndex;size:64;not null" json:"slug"`
	Name        string    `gorm:"size:128;not null" json:"name"`
	Description string    `gorm:"size:512" json:"description"`
	CreatedAt   time.Time `gorm:"autoCreateTime" json:"created_at"`
}

type TenantNode struct {
	ID       uint   `gorm:"primaryKey" json:"id"`
	TenantID uint   `gorm:"index;not null" json:"tenant_id"`
	NodeID   string `gorm:"size:128;not null" json:"node_id"`
}

type TenantMember struct {
	ID       uint `gorm:"primaryKey" json:"id"`
	TenantID uint `gorm:"index;not null" json:"tenant_id"`
	UserID   uint `gorm:"index;not null" json:"user_id"`
}

func init() {
	db.RegisterModels(&Tenant{}, &TenantNode{}, &TenantMember{})

	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.GET("/msp/summary", handleGETMspSummary())
		r.GET("/msp/tenants", handleGETMspTenants())
		r.POST("/msp/tenants", handlePOSTMspTenant())
		r.DELETE("/msp/tenants/:id", handleDELETEMspTenant())
		r.GET("/msp/tenants/:id/report", handleGETMspTenantReport(cli))
	})
}

func handleGETMspSummary() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var tenants []Tenant
		_ = db.GormDB.Order("name ASC").Find(&tenants).Error
		return c.JSON(http.StatusOK, map[string]interface{}{
			"isolation":    "organizational_only",
			"note":         "Tenants provide organizational grouping and reporting only within this LightHouse instance.",
			"tenant_count": len(tenants),
			"tenants":      tenants,
		})
	}
}

func handleGETMspTenants() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var tenants []Tenant
		_ = db.GormDB.Order("name ASC").Find(&tenants).Error
		return c.JSON(http.StatusOK, map[string]interface{}{"tenants": tenants})
	}
}

func handlePOSTMspTenant() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var req Tenant
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		req.Slug = strings.TrimSpace(strings.ToLower(req.Slug))
		if !isValidCatalogSlug(req.Slug) || strings.TrimSpace(req.Name) == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Valid slug and name are required"})
		}
		req.ID = 0
		if err := db.GormDB.Create(&req).Error; err != nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Tenant slug already exists"})
		}
		logAuditCtx(c, admin.ID, admin.Username, "MSP_TENANT_SAVE", req.Slug, "success", "Created tenant "+req.Name)
		return c.JSON(http.StatusCreated, req)
	}
}

func handleDELETEMspTenant() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid tenant id"})
		}
		_ = db.GormDB.Where("tenant_id = ?", id).Delete(&TenantNode{}).Error
		_ = db.GormDB.Where("tenant_id = ?", id).Delete(&TenantMember{}).Error
		_ = db.GormDB.Delete(&Tenant{}, id).Error
		logAuditCtx(c, admin.ID, admin.Username, "MSP_TENANT_DELETE", fmt.Sprintf("%d", id), "success", "Deleted tenant")
		return c.JSON(http.StatusOK, map[string]uint{"deleted": id})
	}
}

func handleGETMspTenantReport(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid tenant id"})
		}
		var t Tenant
		if err := db.GormDB.First(&t, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Tenant not found"})
		}
		rep := buildOpsReport(c.Request().Context(), cli, c.QueryParam("window"), t.Name)
		return c.JSON(http.StatusOK, map[string]interface{}{
			"isolation": "organizational_only",
			"tenant":    t,
			"report":    rep,
		})
	}
}
