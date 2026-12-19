package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
)

func TestCatalogTemplateRenderer_SecurityAndSecrets(t *testing.T) {
	tpl := "services:\n  app:\n    image: nginx:alpine\n    environment:\n      PW: \"{{secret 16}}\"\n      MSG: \"{{msg}}\"\n    ports:\n      - \"{{port 8080}}:80\"\n"
	params := []TemplateParam{
		{Name: "msg", Type: "string", Required: true},
		{Name: "port", Type: "port", Default: "8080"},
	}

	rendered, _, err := renderCatalogTemplate(tpl, params, map[string]string{"msg": "hello", "port": "9090"})
	if err != nil {
		t.Fatalf("unexpected render error: %v", err)
	}
	if !strings.Contains(rendered, "9090:80") || strings.Contains(rendered, "{{secret") {
		t.Fatalf("unexpected rendered output:\n%s", rendered)
	}

	// Reject newline YAML injection in parameter value.
	_, _, err = renderCatalogTemplate(tpl, params, map[string]string{"msg": "bad\n    privileged: true"})
	if err == nil {
		t.Fatalf("expected error on newline YAML injection in param")
	}
}

func TestCatalogImport_RejectsYAMLInjectionAndTypedParams(t *testing.T) {
	setupTestDB()
	e := echo.New()
	admin := db.User{Username: "impadmin", IsAdmin: true, IsActive: true}
	_ = db.GormDB.Create(&admin).Error
	payload := `{"templates":[{"title":"Evil App","image":"nginx\n    privileged: true"},{"title":"Good App","image":"ghcr.io/acme/app:1.2"}]}`
	body, _ := json.Marshal(map[string]string{"payload": payload})
	req := httptest.NewRequest(http.MethodPost, "/api/admin/catalog/import", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	mockUserContext(c, admin.ID, true)
	if err := handlePOSTAdminCatalogImport()(c); err != nil {
		t.Fatalf("import err: %v", err)
	}
	var out map[string]int
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["imported"] != 1 {
		t.Fatalf("only the plain image reference may be imported, got %v", out)
	}

	tpl := "services:\n  app:\n    image: nginx\n    ports:\n      - \"{{port 80}}:80\"\n"
	params := []TemplateParam{{Name: "port", Type: "port", Default: "80"}}
	if _, _, err := renderCatalogTemplate(tpl, params, map[string]string{"port": "80:80\" #"}); err == nil {
		t.Fatalf("a non-numeric port must be rejected")
	}
	if _, _, err := renderCatalogTemplate(tpl, params, map[string]string{"port": "70000"}); err == nil {
		t.Fatalf("an out-of-range port must be rejected")
	}
}

func TestCatalogAPI_PlanDeployCloneMovePlan(t *testing.T) {
	setupTestDB()
	ensureCatalogSeeded()

	var count int64
	db.GormDB.Model(&AppTemplate{}).Count(&count)
	if count < 12 {
		t.Fatalf("expected >= 12 builtin templates, got %d", count)
	}

	e := echo.New()
	admin := db.User{Username: "catadmin", IsAdmin: true, IsActive: true}
	_ = db.GormDB.Create(&admin).Error

	// Plan nginx
	req := httptest.NewRequest(http.MethodPost, "/api/catalog/nginx/plan", bytes.NewBufferString(`{"stack_name":"web-1","params":{"port":"8081"}}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("slug")
	c.SetParamValues("nginx")
	mockUserContext(c, admin.ID, true)
	if err := handlePOSTCatalogPlan()(c); err != nil {
		t.Fatalf("plan err: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Deploy nginx as web-1
	req2 := httptest.NewRequest(http.MethodPost, "/api/catalog/nginx/deploy", bytes.NewBufferString(`{"stack_name":"web-1","params":{"port":"8081"}}`))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	c2 := e.NewContext(req2, rec2)
	c2.SetParamNames("slug")
	c2.SetParamValues("nginx")
	mockUserContext(c2, admin.ID, true)
	if err := handlePOSTCatalogDeploy()(c2); err != nil {
		t.Fatalf("deploy err: %v", err)
	}
	if rec2.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec2.Code, rec2.Body.String())
	}

	// Clone stack
	req3 := httptest.NewRequest(http.MethodPost, "/api/stacks/1/clone", bytes.NewBufferString(`{"new_name":"web-2"}`))
	req3.Header.Set("Content-Type", "application/json")
	rec3 := httptest.NewRecorder()
	c3 := e.NewContext(req3, rec3)
	c3.SetParamNames("id")
	c3.SetParamValues("1")
	mockUserContext(c3, admin.ID, true)
	if err := handlePOSTStackClone()(c3); err != nil {
		t.Fatalf("clone err: %v", err)
	}
	if rec3.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec3.Code, rec3.Body.String())
	}

	// Move plan is strictly read-only (executable: false)
	req4 := httptest.NewRequest(http.MethodPost, "/api/stacks/1/move-plan", bytes.NewBufferString(`{"target_host":"node-b"}`))
	req4.Header.Set("Content-Type", "application/json")
	rec4 := httptest.NewRecorder()
	c4 := e.NewContext(req4, rec4)
	c4.SetParamNames("id")
	c4.SetParamValues("1")
	mockUserContext(c4, admin.ID, true)
	if err := handlePOSTStackMovePlan()(c4); err != nil {
		t.Fatalf("move-plan err: %v", err)
	}
	var mp map[string]interface{}
	_ = json.Unmarshal(rec4.Body.Bytes(), &mp)
	if mp["executable"] != false {
		t.Fatalf("expected executable=false, got %v", mp["executable"])
	}

	// SSRF guard on catalog import
	req5 := httptest.NewRequest(http.MethodPost, "/api/admin/catalog/import", bytes.NewBufferString(`{"url":"http://127.0.0.1:8080/templates.json"}`))
	req5.Header.Set("Content-Type", "application/json")
	rec5 := httptest.NewRecorder()
	c5 := e.NewContext(req5, rec5)
	mockUserContext(c5, admin.ID, true)
	if err := handlePOSTAdminCatalogImport()(c5); err != nil {
		t.Fatalf("import err: %v", err)
	}
	if rec5.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 SSRF block, got %d", rec5.Code)
	}
}
