package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"lighthouse/db"
	"lighthouse/gitops"

	"github.com/moby/moby/client"
	"github.com/labstack/echo/v4"
	"go.yaml.in/yaml/v3"
)

func init() {
	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.GET("/catalog", handleGETCatalog())
		r.GET("/catalog/:slug", handleGETCatalogItem())
		r.POST("/catalog/:slug/plan", handlePOSTCatalogPlan())
		r.POST("/catalog/:slug/deploy", handlePOSTCatalogDeploy())
		r.POST("/admin/catalog", handlePOSTAdminCatalogCreate())
		r.DELETE("/admin/catalog/:slug", handleDELETEAdminCatalog())
		r.POST("/admin/catalog/import", handlePOSTAdminCatalogImport())

		r.POST("/stacks/:id/save-as-template", handlePOSTStackSaveAsTemplate())
		r.POST("/stacks/:id/clone", handlePOSTStackClone())
		r.POST("/stacks/:id/move-plan", handlePOSTStackMovePlan())
	})
}

func handleGETCatalog() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveCaller(c); !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		ensureCatalogSeeded()

		q := strings.ToLower(strings.TrimSpace(c.QueryParam("q")))
		cat := strings.ToLower(strings.TrimSpace(c.QueryParam("category")))
		var list []AppTemplate
		if err := db.GormDB.Order("builtin DESC, name ASC").Find(&list).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load catalog"})
		}
		var out []AppTemplate
		for _, item := range list {
			if cat != "" && strings.ToLower(item.Category) != cat {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(item.Name+" "+item.Description+" "+item.Slug), q) {
				continue
			}
			out = append(out, item)
		}
		if out == nil {
			out = []AppTemplate{}
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"templates": out})
	}
}

func handleGETCatalogItem() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveCaller(c); !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		ensureCatalogSeeded()
		slug := strings.TrimSpace(c.Param("slug"))
		if !isValidCatalogSlug(slug) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid template slug"})
		}
		var tpl AppTemplate
		if err := db.GormDB.Where("slug = ?", slug).First(&tpl).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Template not found"})
		}
		return c.JSON(http.StatusOK, tpl)
	}
}

type catalogRenderReq struct {
	StackName string            `json:"stack_name"`
	Params    map[string]string `json:"params"`
}

func parseTemplateParams(paramsJSON string) []TemplateParam {
	var params []TemplateParam
	if strings.TrimSpace(paramsJSON) != "" {
		_ = json.Unmarshal([]byte(paramsJSON), &params)
	}
	return params
}

func handlePOSTCatalogPlan() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveCaller(c); !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		ensureCatalogSeeded()
		slug := strings.TrimSpace(c.Param("slug"))
		if !isValidCatalogSlug(slug) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid template slug"})
		}
		var tpl AppTemplate
		if err := db.GormDB.Where("slug = ?", slug).First(&tpl).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Template not found"})
		}
		var req catalogRenderReq
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		rendered, resolved, err := renderCatalogTemplate(tpl.ComposeTemplate, parseTemplateParams(tpl.ParamsJSON), req.Params)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		stackName := strings.TrimSpace(req.StackName)
		if stackName == "" {
			stackName = tpl.Slug
		}
		var existing db.Stack
		nameConflict := db.GormDB.Where("name = ?", stackName).First(&existing).Error == nil
		return c.JSON(http.StatusOK, map[string]interface{}{
			"stack_name":      stackName,
			"name_conflict":   nameConflict,
			"compose_content": rendered,
			"resolved_params": resolved,
		})
	}
}

func catalogStacksDir() string {
	if d := strings.TrimSpace(os.Getenv("STACKS_DIR")); d != "" {
		return d
	}
	return "/app/stacks"
}

func handlePOSTCatalogDeploy() echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		if !user.IsAdmin && !user.CanCreateDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Create permission required"})
		}
		ensureCatalogSeeded()
		slug := strings.TrimSpace(c.Param("slug"))
		if !isValidCatalogSlug(slug) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid template slug"})
		}
		var tpl AppTemplate
		if err := db.GormDB.Where("slug = ?", slug).First(&tpl).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Template not found"})
		}
		var req catalogRenderReq
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		stackName := strings.TrimSpace(req.StackName)
		if stackName == "" {
			stackName = tpl.Slug
		}
		if !isValidStackName(stackName) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid stack name"})
		}
		rendered, _, err := renderCatalogTemplate(tpl.ComposeTemplate, parseTemplateParams(tpl.ParamsJSON), req.Params)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}

		var existing db.Stack
		if db.GormDB.Where("name = ?", stackName).First(&existing).Error == nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Stack with that name already exists"})
		}

		stack := db.Stack{
			Name:           stackName,
			ComposeContent: rendered,
			Status:         "pending",
		}
		if err := db.GormDB.Create(&stack).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to save stack"})
		}
		dir := filepath.Join(catalogStacksDir(), stackName)
		if err := os.MkdirAll(dir, 0o750); err == nil {
			_ = os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(rendered), 0o640)
		}
		logAuditCtx(c, user.ID, user.Username, "CATALOG_DEPLOY", stackName, "success", fmt.Sprintf("Created stack %s from catalog template %s", stackName, tpl.Slug))
		return c.JSON(http.StatusCreated, stack)
	}
}

func handlePOSTAdminCatalogCreate() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var req AppTemplate
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		req.Slug = strings.TrimSpace(strings.ToLower(req.Slug))
		if !isValidCatalogSlug(req.Slug) || strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.ComposeTemplate) == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Valid slug, name, and compose_template are required"})
		}
		req.Builtin = false
		req.CreatedBy = admin.Username
		if req.Category == "" {
			req.Category = "Custom"
		}
		if err := db.GormDB.Create(&req).Error; err != nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Template slug already exists or invalid"})
		}
		logAuditCtx(c, admin.ID, admin.Username, "CATALOG_TEMPLATE_SAVE", req.Slug, "success", "Created catalog template "+req.Slug)
		return c.JSON(http.StatusCreated, req)
	}
}

func handleDELETEAdminCatalog() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		slug := strings.TrimSpace(c.Param("slug"))
		if !isValidCatalogSlug(slug) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid slug"})
		}
		var tpl AppTemplate
		if err := db.GormDB.Where("slug = ?", slug).First(&tpl).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Template not found"})
		}
		if tpl.Builtin {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Built-in templates cannot be deleted"})
		}
		if err := db.GormDB.Delete(&tpl).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Delete failed"})
		}
		logAuditCtx(c, admin.ID, admin.Username, "CATALOG_TEMPLATE_DELETE", slug, "success", "Deleted catalog template "+slug)
		return c.JSON(http.StatusOK, map[string]string{"deleted": slug})
	}
}

type portainerTemplateFile struct {
	Version   string `json:"version"`
	Templates []struct {
		Title       string `json:"title"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Image       string `json:"image"`
		Categories  []string `json:"categories"`
		Ports       []string `json:"ports"`
	} `json:"templates"`
}

func handlePOSTAdminCatalogImport() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var req struct {
			URL     string `json:"url"`
			Payload string `json:"payload"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		var raw []byte
		if strings.TrimSpace(req.URL) != "" {
			if err := gitops.ValidateRepoURL(req.URL); err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("Blocked import URL: %v", err)})
			}
			hc := &http.Client{Timeout: 8 * time.Second}
			resp, err := hc.Get(req.URL)
			if err != nil {
				return c.JSON(http.StatusBadGateway, map[string]string{"error": "Failed to fetch template URL"})
			}
			defer resp.Body.Close()
			raw, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		} else {
			raw = []byte(req.Payload)
		}
		var pf portainerTemplateFile
		if err := json.Unmarshal(raw, &pf); err != nil || len(pf.Templates) == 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid Portainer v2 templates JSON"})
		}
		imported := 0
		for _, item := range pf.Templates {
			slug := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(item.Title), " ", "-"))
			if !isValidCatalogSlug(slug) || strings.TrimSpace(item.Image) == "" {
				continue
			}
			cat := "Imported"
			if len(item.Categories) > 0 && item.Categories[0] != "" {
				cat = item.Categories[0]
			}
			compose := fmt.Sprintf("services:\n  app:\n    image: %s\n    restart: unless-stopped\n", item.Image)
			tpl := AppTemplate{
				Slug: slug, Name: item.Title, Category: cat, Description: item.Description,
				ComposeTemplate: compose, Builtin: false, SourceURL: req.URL, CreatedBy: admin.Username,
			}
			var ex AppTemplate
			if db.GormDB.Where("slug = ?", slug).First(&ex).Error != nil {
				if db.GormDB.Create(&tpl).Error == nil {
					imported++
				}
			}
		}
		logAuditCtx(c, admin.ID, admin.Username, "CATALOG_IMPORT", "import", "success", fmt.Sprintf("Imported %d catalog templates", imported))
		return c.JSON(http.StatusOK, map[string]int{"imported": imported})
	}
}

func handlePOSTStackSaveAsTemplate() echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		if !user.IsAdmin && !user.CanCreateDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Create permission required"})
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid stack ID"})
		}
		var stack db.Stack
		if err := db.GormDB.First(&stack, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		var req struct {
			Slug        string `json:"slug"`
			Name        string `json:"name"`
			Category    string `json:"category"`
			Description string `json:"description"`
		}
		_ = c.Bind(&req)
		slug := strings.TrimSpace(strings.ToLower(req.Slug))
		if slug == "" {
			slug = strings.ToLower(stack.Name) + "-tpl"
		}
		if !isValidCatalogSlug(slug) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid template slug"})
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = stack.Name
		}
		cat := strings.TrimSpace(req.Category)
		if cat == "" {
			cat = "Custom"
		}
		tpl := AppTemplate{
			Slug: slug, Name: name, Category: cat, Description: req.Description,
			ComposeTemplate: stack.ComposeContent, Builtin: false, CreatedBy: user.Username,
		}
		if err := db.GormDB.Create(&tpl).Error; err != nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Template slug already exists"})
		}
		logAuditCtx(c, user.ID, user.Username, "CATALOG_TEMPLATE_SAVE", slug, "success", "Saved stack "+stack.Name+" as template")
		return c.JSON(http.StatusCreated, tpl)
	}
}

func handlePOSTStackClone() echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		if !user.IsAdmin && !user.CanCreateDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Create permission required"})
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid stack ID"})
		}
		var src db.Stack
		if err := db.GormDB.First(&src, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		var req struct {
			NewName string `json:"new_name"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		newName := strings.TrimSpace(req.NewName)
		if !isValidStackName(newName) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid target stack name"})
		}
		var ex db.Stack
		if db.GormDB.Where("name = ?", newName).First(&ex).Error == nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Target stack name already exists"})
		}
		cloned := db.Stack{
			Name:           newName,
			ComposeContent: src.ComposeContent,
			EnvContent:     src.EnvContent,
			Status:         "stopped",
		}
		if err := db.GormDB.Create(&cloned).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to clone stack"})
		}
		logAuditCtx(c, user.ID, user.Username, "STACK_CLONE", newName, "success", fmt.Sprintf("Cloned stack %s -> %s", src.Name, newName))
		return c.JSON(http.StatusCreated, cloned)
	}
}

// handlePOSTStackMovePlan generates a strictly read-only migration checklist
// (executable: false) for moving a stack to another host or node.
func handlePOSTStackMovePlan() echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid stack ID"})
		}
		var src db.Stack
		if err := db.GormDB.First(&src, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		var req struct {
			TargetHost string `json:"target_host"`
		}
		_ = c.Bind(&req)

		var parsed struct {
			Services map[string]interface{} `yaml:"services"`
			Volumes  map[string]interface{} `yaml:"volumes"`
			Networks map[string]interface{} `yaml:"networks"`
		}
		_ = yaml.Unmarshal([]byte(src.ComposeContent), &parsed)

		services := make([]string, 0, len(parsed.Services))
		for k := range parsed.Services {
			services = append(services, k)
		}
		volumes := make([]string, 0, len(parsed.Volumes))
		for k := range parsed.Volumes {
			volumes = append(volumes, k)
		}
		_ = user

		return c.JSON(http.StatusOK, map[string]interface{}{
			"executable":  false,
			"stack_name":  src.Name,
			"target_host": req.TargetHost,
			"services":    services,
			"volumes":     volumes,
			"steps": []string{
				"1. Stop stack on source host to quiesce writes.",
				"2. Export named volumes with `docker run --rm -v <vol>:/data alpine tar czf - /data`.",
				"3. Copy docker-compose.yml (and redacted/vaulted .env separately) to target host.",
				"4. Restore volume archives on target host and run `docker compose up -d`.",
			},
			"compose_content": src.ComposeContent,
		})
	}
}
