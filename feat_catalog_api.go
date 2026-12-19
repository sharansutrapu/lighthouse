package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"lighthouse/db"
	"lighthouse/gitops"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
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
			return nil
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
			return nil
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
			return nil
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

func handlePOSTCatalogDeploy() echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return nil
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
		stackName := strings.ToLower(strings.TrimSpace(req.StackName))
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
		if stackContentTooLarge(rendered, "") {
			return c.JSON(http.StatusRequestEntityTooLarge, map[string]string{"error": "Rendered compose is too large"})
		}

		var existing db.Stack
		if db.GormDB.Where("name = ?", stackName).First(&existing).Error == nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Stack with that name already exists"})
		}
		if policyRes, _, policyStatus, policyErr := policyEnforceStackCompose(c.Request().Context(), nil, user, stackName, rendered, "", policyActionCompose, false, 0); policyStatus != http.StatusOK {
			return c.JSON(policyStatus, map[string]interface{}{"error": policyErr, "policy": policyRes})
		}

		stack := db.Stack{
			Name:           stackName,
			ComposeContent: rendered,
			Status:         "stopped",
		}
		if err := db.GormDB.Create(&stack).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to save stack"})
		}
		recordStackRevision(stack, RevisionSourceCreate, "Created from catalog template "+tpl.Slug, user.ID, user.Username)
		logAuditCtx(c, user.ID, user.Username, "CATALOG_DEPLOY", stackName, "Success", fmt.Sprintf("Created stack %s from catalog template %s", stackName, tpl.Slug))
		return c.JSON(http.StatusCreated, stack)
	}
}

var catalogParamNameRe = regexp.MustCompile(`^[a-zA-Z0-9_]{1,64}$`)

// validateCatalogTemplate checks a template an administrator submits: bounded
// text fields, well-formed parameter definitions, and a compose file that
// renders to valid YAML once every parameter has a value.
func validateCatalogTemplate(tpl *AppTemplate) string {
	tpl.Name = strings.TrimSpace(tpl.Name)
	tpl.Category = strings.TrimSpace(tpl.Category)
	if tpl.Category == "" {
		tpl.Category = "Custom"
	}
	if tpl.Name == "" || strings.TrimSpace(tpl.ComposeTemplate) == "" {
		return "Valid slug, name, and compose_template are required"
	}
	if len(tpl.Name) > 128 || len(tpl.Category) > 64 || len(tpl.Icon) > 64 || len(tpl.Description) > 2048 {
		return "name, category, icon or description is too long"
	}
	if stackContentTooLarge(tpl.ComposeTemplate, "") || len(tpl.ParamsJSON) > 64<<10 {
		return "Template is too large"
	}
	var params []TemplateParam
	if strings.TrimSpace(tpl.ParamsJSON) != "" {
		if err := json.Unmarshal([]byte(tpl.ParamsJSON), &params); err != nil {
			return "params_json must be a JSON array of parameter definitions"
		}
	}
	sample := map[string]string{}
	for _, p := range params {
		if !catalogParamNameRe.MatchString(p.Name) {
			return "invalid parameter name " + fmt.Sprintf("%q", p.Name)
		}
		switch p.Type {
		case "", "string", "number", "port", "secret":
		default:
			return fmt.Sprintf("parameter %s has unsupported type %q", p.Name, p.Type)
		}
		switch p.Type {
		case "port", "number":
			sample[p.Name] = "8080"
		default:
			sample[p.Name] = "sample"
		}
		if p.Default != "" {
			sample[p.Name] = p.Default
		}
	}
	if _, _, err := renderCatalogTemplate(tpl.ComposeTemplate, params, sample); err != nil {
		return "Template does not render: " + err.Error()
	}
	return ""
}

func handlePOSTAdminCatalogCreate() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var req AppTemplate
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		req.Slug = strings.TrimSpace(strings.ToLower(req.Slug))
		if !isValidCatalogSlug(req.Slug) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Valid slug, name, and compose_template are required"})
		}
		if msg := validateCatalogTemplate(&req); msg != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": msg})
		}
		ensureCatalogSeeded()
		req.ID = 0
		req.Builtin = false
		req.SourceURL = ""
		req.CreatedAt, req.UpdatedAt = time.Time{}, time.Time{}
		req.CreatedBy = admin.Username
		if err := db.GormDB.Create(&req).Error; err != nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Template slug already exists or invalid"})
		}
		logAuditCtx(c, admin.ID, admin.Username, "CATALOG_TEMPLATE_SAVE", req.Slug, "Success", "Created catalog template "+req.Slug)
		return c.JSON(http.StatusCreated, req)
	}
}

func handleDELETEAdminCatalog() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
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
		logAuditCtx(c, admin.ID, admin.Username, "CATALOG_TEMPLATE_DELETE", slug, "Success", "Deleted catalog template "+slug)
		return c.JSON(http.StatusOK, map[string]string{"deleted": slug})
	}
}

type portainerTemplateFile struct {
	Version   string `json:"version"`
	Templates []struct {
		Title       string   `json:"title"`
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Image       string   `json:"image"`
		Categories  []string `json:"categories"`
		Ports       []string `json:"ports"`
	} `json:"templates"`
}

const catalogImportMaxTemplates = 500

var catalogImageRefRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,255}$`)

func clipRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func handlePOSTAdminCatalogImport() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var req struct {
			URL     string `json:"url"`
			Payload string `json:"payload"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		var raw []byte
		sourceURL := strings.TrimSpace(req.URL)
		if sourceURL != "" {
			if err := validateCatalogImportURL(sourceURL); err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("Blocked import URL: %v", err)})
			}
			hc := newPublicHTTPClient(8 * time.Second)
			resp, err := hc.Get(sourceURL)
			if err != nil {
				return c.JSON(http.StatusBadGateway, map[string]string{"error": "Failed to fetch template URL"})
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return c.JSON(http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("Template URL returned HTTP %d", resp.StatusCode)})
			}
			raw, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		} else {
			raw = []byte(req.Payload)
		}
		var pf portainerTemplateFile
		if err := json.Unmarshal(raw, &pf); err != nil || len(pf.Templates) == 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid Portainer v2 templates JSON"})
		}
		if len(pf.Templates) > catalogImportMaxTemplates {
			pf.Templates = pf.Templates[:catalogImportMaxTemplates]
		}
		ensureCatalogSeeded() // an imported title must not take over a built-in slug
		imported := 0
		for _, item := range pf.Templates {
			title := strings.TrimSpace(item.Title)
			slug := strings.ToLower(strings.ReplaceAll(title, " ", "-"))
			image := strings.TrimSpace(item.Image)
			// The image is written into compose YAML, so only a plain image reference is accepted.
			if !isValidCatalogSlug(slug) || !catalogImageRefRe.MatchString(image) {
				continue
			}
			cat := "Imported"
			if len(item.Categories) > 0 && strings.TrimSpace(item.Categories[0]) != "" {
				cat = clipRunes(strings.TrimSpace(item.Categories[0]), 64)
			}
			tpl := AppTemplate{
				Slug: slug, Name: clipRunes(title, 128), Category: cat, Description: clipRunes(item.Description, 2048),
				ComposeTemplate: fmt.Sprintf("services:\n  app:\n    image: %s\n    restart: unless-stopped\n", image),
				Builtin:         false, SourceURL: clipRunes(sourceURL, 512), CreatedBy: admin.Username,
			}
			var ex AppTemplate
			if db.GormDB.Where("slug = ?", slug).First(&ex).Error != nil {
				if db.GormDB.Create(&tpl).Error == nil {
					imported++
				}
			}
		}
		logAuditCtx(c, admin.ID, admin.Username, "CATALOG_IMPORT", "import", "Success", fmt.Sprintf("Imported %d catalog templates", imported))
		return c.JSON(http.StatusOK, map[string]int{"imported": imported})
	}
}

// validateCatalogImportURL accepts only public http(s) URLs; the fetch itself
// re-checks the address it connects to.
func validateCatalogImportURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return fmt.Errorf("an http:// or https:// URL is required")
	}
	return gitops.ValidateRepoURL(raw)
}

// authorizeStackForCatalog loads the stack named by :id for a stack-derived
// catalog action. The caller must be able to see stacks, and a restricted
// caller only the stacks matching their container patterns. On failure the
// response has been written.
func authorizeStackForCatalog(c echo.Context, user *UserClaims) (*db.Stack, bool) {
	id, ok := parseUintParam(c.Param("id"))
	if !ok {
		_ = jsonError(c, http.StatusBadRequest, "Invalid stack ID")
		return nil, false
	}
	if !canViewStacks(user) {
		_ = jsonError(c, http.StatusForbidden, "Permission denied")
		return nil, false
	}
	var stack db.Stack
	if err := db.GormDB.First(&stack, id).Error; err != nil {
		_ = jsonError(c, http.StatusNotFound, "Stack not found")
		return nil, false
	}
	if !user.IsAdmin && !matchesAuthorizedContainer(user.ID, stack.Name) {
		_ = jsonError(c, http.StatusForbidden, "Access denied to this stack")
		return nil, false
	}
	return &stack, true
}

func handlePOSTStackSaveAsTemplate() echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !user.IsAdmin && !user.CanCreateDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Create permission required"})
		}
		stack, ok := authorizeStackForCatalog(c, user)
		if !ok {
			return nil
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
		tpl := AppTemplate{
			Slug: slug, Name: name, Category: strings.TrimSpace(req.Category), Description: req.Description,
			ComposeTemplate: stack.ComposeContent, Builtin: false, CreatedBy: user.Username,
		}
		if msg := validateCatalogTemplate(&tpl); msg != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": msg})
		}
		// Seeding first keeps a user-saved template from taking over a built-in slug.
		ensureCatalogSeeded()
		if err := db.GormDB.Create(&tpl).Error; err != nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Template slug already exists"})
		}
		logAuditCtx(c, user.ID, user.Username, "CATALOG_TEMPLATE_SAVE", slug, "Success", "Saved stack "+stack.Name+" as template")
		return c.JSON(http.StatusCreated, tpl)
	}
}

func handlePOSTStackClone() echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !user.IsAdmin && !user.CanCreateDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Create permission required"})
		}
		src, ok := authorizeStackForCatalog(c, user)
		if !ok {
			return nil
		}
		var req struct {
			NewName string `json:"new_name"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		newName := strings.ToLower(strings.TrimSpace(req.NewName))
		if !isValidStackName(newName) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid target stack name"})
		}
		var ex db.Stack
		if db.GormDB.Where("name = ?", newName).First(&ex).Error == nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Target stack name already exists"})
		}
		// The .env of a stack routinely holds credentials; only callers who may read it get a copy.
		env := ""
		if canReadStackSecrets(user) {
			env = src.EnvContent
		}
		if policyRes, _, policyStatus, policyErr := policyEnforceStackCompose(c.Request().Context(), nil, user, newName, src.ComposeContent, env, policyActionCompose, false, 0); policyStatus != http.StatusOK {
			return c.JSON(policyStatus, map[string]interface{}{"error": policyErr, "policy": policyRes})
		}
		cloned := db.Stack{
			Name:           newName,
			ComposeContent: src.ComposeContent,
			EnvContent:     env,
			Status:         "stopped",
		}
		if err := db.GormDB.Create(&cloned).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to clone stack"})
		}
		recordStackRevision(cloned, RevisionSourceCreate, "Cloned from "+src.Name, user.ID, user.Username)
		logAuditCtx(c, user.ID, user.Username, "STACK_CLONE", newName, "Success", fmt.Sprintf("Cloned stack %s -> %s", src.Name, newName))
		if !canReadStackSecrets(user) {
			cloned.EnvContent = ""
		}
		return c.JSON(http.StatusCreated, cloned)
	}
}

// handlePOSTStackMovePlan generates a strictly read-only migration checklist
// (executable: false) for moving a stack to another host or node.
func handlePOSTStackMovePlan() echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return nil
		}
		src, ok := authorizeStackForCatalog(c, user)
		if !ok {
			return nil
		}
		var req struct {
			TargetHost string `json:"target_host"`
		}
		_ = c.Bind(&req)

		var parsed struct {
			Services map[string]interface{} `yaml:"services"`
			Volumes  map[string]interface{} `yaml:"volumes"`
		}
		_ = yaml.Unmarshal([]byte(src.ComposeContent), &parsed)

		services := make([]string, 0, len(parsed.Services))
		for k := range parsed.Services {
			services = append(services, k)
		}
		sort.Strings(services)
		volumes := make([]string, 0, len(parsed.Volumes))
		for k := range parsed.Volumes {
			volumes = append(volumes, k)
		}
		sort.Strings(volumes)

		return c.JSON(http.StatusOK, map[string]interface{}{
			"executable":  false,
			"stack_name":  src.Name,
			"target_host": clipRunes(strings.TrimSpace(req.TargetHost), 256),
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
