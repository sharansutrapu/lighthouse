package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const covCatalogCompose = "services:\n  web:\n    image: nginx:alpine\n    ports:\n      - \"8080:80\"\nvolumes:\n  zdata:\n  adata:\n"

const covCatalogPrivileged = "services:\n  app:\n    image: nginx\n    privileged: true\n"

func covCatalogStack(t *testing.T, name, compose, env string) db.Stack {
	t.Helper()
	s := db.Stack{Name: name, ComposeContent: compose, EnvContent: env, Status: "stopped"}
	require.NoError(t, db.GormDB.Create(&s).Error)
	return s
}

func covCatalogJSON(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

// covCatalogBody renders a valid admin template request with the given fields
// replaced; a nil value removes the field.
func covCatalogBody(t *testing.T, slug string, over map[string]interface{}) string {
	t.Helper()
	body := map[string]interface{}{
		"slug": slug, "name": "Sample", "category": "Web", "description": "d", "icon": "globe",
		"compose_template": "services:\n  app:\n    image: nginx:alpine\n",
	}
	for k, v := range over {
		if v == nil {
			delete(body, k)
		} else {
			body[k] = v
		}
	}
	return covCatalogJSON(t, body)
}

func covCatalogList(t *testing.T, rec *httptest.ResponseRecorder) []map[string]interface{} {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out struct {
		Templates []map[string]interface{} `json:"templates"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out.Templates
}

func covCatalogSlugs(list []map[string]interface{}) []string {
	slugs := []string{}
	for _, item := range list {
		slugs = append(slugs, item["slug"].(string))
	}
	return slugs
}

func covCatalogErr(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	s, _ := covReportsMap(t, rec)["error"].(string)
	return s
}

func TestCovCatalog_RoutesRequireTheRightRole(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	sid := fmt.Sprint(covCatalogStack(t, "web-shop", covCatalogCompose, "").ID)

	type route struct{ method, path, body string }
	browse := []route{
		{http.MethodGet, "/api/catalog", ""},
		{http.MethodGet, "/api/catalog/nginx", ""},
		{http.MethodPost, "/api/catalog/nginx/plan", `{}`},
	}
	create := []route{
		{http.MethodPost, "/api/catalog/nginx/deploy", `{"stack_name":"fromcat"}`},
		{http.MethodPost, "/api/stacks/" + sid + "/save-as-template", `{"slug":"my-tpl"}`},
		{http.MethodPost, "/api/stacks/" + sid + "/clone", `{"new_name":"web-copy"}`},
	}
	admin := []route{
		{http.MethodPost, "/api/admin/catalog", covCatalogBody(t, "mine", nil)},
		{http.MethodDelete, "/api/admin/catalog/mine", ""},
		{http.MethodPost, "/api/admin/catalog/import", `{"payload":"{\"templates\":[{\"title\":\"Imported App\",\"image\":\"nginx\"}]}"}`},
	}
	movePlan := []route{{http.MethodPost, "/api/stacks/" + sid + "/move-plan", `{}`}}
	all := func(groups ...[]route) []route {
		var out []route
		for _, g := range groups {
			out = append(out, g...)
		}
		return out
	}

	cases := []struct {
		name   string
		uid    int
		forged string
		routes []route
		want   int
	}{
		{"anonymous", 0, "", all(browse, create, admin, movePlan), 401},
		{"deleted user", covReportsUnknown, "1", all(browse, create, admin, movePlan), 401},
		{"deactivated admin", covReportsInactive, "1", all(browse, create, admin, movePlan), 403},
		{"user without permissions on create routes", covReportsViewer, "", create, 403},
		{"operator on create routes", covReportsOperator, "", create, 403},
		{"stack editor on create routes", covReportsEditor, "", create, 403},
		{"deployer on admin routes", covReportsDeployer, "", admin, 403},
		{"stack editor on admin routes", covReportsEditor, "", admin, 403},
		{"forged admin claim on admin routes", covReportsViewer, "1", admin, 403},
		{"forged admin claim on create routes", covReportsViewer, "1", create, 403},
		{"user without permissions on move-plan", covReportsViewer, "", movePlan, 403},
	}
	for _, tc := range cases {
		for _, r := range tc.routes {
			t.Run(tc.name+"/"+r.method+" "+r.path, func(t *testing.T) {
				req := covReportsRequest(r.method, r.path, r.body, tc.uid)
				if tc.forged != "" {
					req.Header.Set("X-Cov-Claim-Admin", tc.forged)
				}
				rec := covReportsServe(e, req)
				assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			})
		}
	}

	// Everybody signed in can browse and plan; none of the refusals above changed anything.
	for _, r := range browse {
		assert.Equal(t, 200, covReportsDo(e, r.method, r.path, r.body, covReportsViewer).Code, r.path)
	}
	assert.Equal(t, int64(1), covReportsCount(t, &db.Stack{}))
	var mine int64
	require.NoError(t, db.GormDB.Model(&AppTemplate{}).Where("builtin = ?", false).Count(&mine).Error)
	assert.Zero(t, mine)
}

func TestCovCatalog_ListAndFilter(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)

	all := covCatalogList(t, covReportsDo(e, http.MethodGet, "/api/catalog", "", covReportsViewer))
	require.GreaterOrEqual(t, len(all), 12)
	slugs := covCatalogSlugs(all)
	for _, want := range []string{"nginx", "postgres", "redis", "watchtower"} {
		assert.Contains(t, slugs, want)
	}
	for _, item := range all {
		assert.Equal(t, true, item["builtin"], item["slug"])
		assert.NotEmpty(t, item["compose_template"])
	}

	// Custom templates sort after the built-ins, whatever their name.
	require.Equal(t, 201, covReportsDo(e, http.MethodPost, "/api/admin/catalog", covCatalogBody(t, "aardvark", map[string]interface{}{"name": "Aardvark", "category": "Custom Tools"}), covReportsAdmin).Code)
	all = covCatalogList(t, covReportsDo(e, http.MethodGet, "/api/catalog", "", covReportsViewer))
	assert.Equal(t, "aardvark", covCatalogSlugs(all)[len(all)-1])

	cases := []struct {
		query string
		want  []string
	}{
		{"?q=postgres", []string{"postgres"}},
		{"?q=%20%20REDIS%20", []string{"redis"}},
		{"?q=key-value", []string{"redis"}},
		{"?category=database", []string{"postgres", "redis"}},
		{"?category=DATABASE&q=post", []string{"postgres"}},
		{"?category=database&q=nginx", []string{}},
		{"?category=custom%20tools", []string{"aardvark"}},
		{"?category=no-such-category", []string{}},
		{"?q=%25", []string{}},
		{"?q=%27%20OR%201=1%20--", []string{}},
	}
	for _, tc := range cases {
		got := covCatalogSlugs(covCatalogList(t, covReportsDo(e, http.MethodGet, "/api/catalog"+tc.query, "", covReportsViewer)))
		assert.ElementsMatch(t, tc.want, got, tc.query)
	}
	rec := covReportsDo(e, http.MethodGet, "/api/catalog?q=zzzz", "", covReportsViewer)
	assert.JSONEq(t, `{"templates":[]}`, rec.Body.String(), "no match is an empty list, not null")
}

func TestCovCatalog_GetItem(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)

	rec := covReportsDo(e, http.MethodGet, "/api/catalog/nginx", "", covReportsViewer)
	require.Equal(t, 200, rec.Code)
	item := covReportsMap(t, rec)
	assert.Equal(t, "nginx", item["slug"])
	assert.Equal(t, "Nginx Web Server", item["name"])
	assert.Equal(t, true, item["builtin"])
	assert.Contains(t, item["compose_template"], "{{port 8080}}:80")
	assert.Contains(t, item["params_json"], `"name":"port"`)

	for _, slug := range []string{"NGINX", "x", "bad_slug", "-nginx", "nginx-", "a.b", strings.Repeat("a", 65), "nginx%20x"} {
		assert.Equal(t, http.StatusBadRequest, covReportsDo(e, http.MethodGet, "/api/catalog/"+slug, "", covReportsViewer).Code, slug)
	}
	rec = covReportsDo(e, http.MethodGet, "/api/catalog/no-such-template", "", covReportsViewer)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, "Template not found", covCatalogErr(t, rec))
}

func TestCovCatalog_Plan(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	require.Equal(t, 201, covReportsDo(e, http.MethodPost, "/api/admin/catalog", covCatalogBody(t, "needs-name", map[string]interface{}{
		"compose_template": "services:\n  app:\n    image: nginx\n    environment:\n      NAME: \"{{app_name}}\"\n",
		"params_json":      `[{"name":"app_name","type":"string","required":true}]`,
	}), covReportsAdmin).Code)
	covCatalogStack(t, "taken", covCatalogCompose, "")

	plan := func(slug, body string) *httptest.ResponseRecorder {
		return covReportsDo(e, http.MethodPost, "/api/catalog/"+slug+"/plan", body, covReportsViewer)
	}

	rec := plan("nginx", `{"stack_name":"  web-1 ","params":{"port":"8081"}}`)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	out := covReportsMap(t, rec)
	assert.Equal(t, "web-1", out["stack_name"])
	assert.Equal(t, false, out["name_conflict"])
	assert.Contains(t, out["compose_content"], `"8081:80"`)
	assert.Equal(t, map[string]interface{}{"port": "8081"}, out["resolved_params"])

	rec = plan("nginx", ``)
	require.Equal(t, 200, rec.Code, "an empty body means defaults")
	out = covReportsMap(t, rec)
	assert.Equal(t, "nginx", out["stack_name"], "the slug is the default stack name")
	assert.Contains(t, out["compose_content"], `"8080:80"`)
	assert.Equal(t, map[string]interface{}{"port": "8080"}, out["resolved_params"])

	assert.Equal(t, true, covReportsMap(t, plan("nginx", `{"stack_name":"taken"}`))["name_conflict"])

	// {{secret N}} is generated per plan and never repeats.
	pg1 := covReportsMap(t, plan("postgres", `{}`))["compose_content"].(string)
	pg2 := covReportsMap(t, plan("postgres", `{}`))["compose_content"].(string)
	secretRe := regexp.MustCompile(`POSTGRES_PASSWORD: "([0-9a-f]{24})"`)
	require.True(t, secretRe.MatchString(pg1))
	assert.NotEqual(t, secretRe.FindStringSubmatch(pg1)[1], secretRe.FindStringSubmatch(pg2)[1])
	assert.NotContains(t, pg1, "{{")
	assert.Zero(t, covReportsCount(t, &db.Stack{})-1, "planning creates nothing")

	rec = plan("needs-name", `{"params":{"app_name":"demo"}}`)
	assert.Equal(t, 200, rec.Code)
	assert.Contains(t, covReportsMap(t, rec)["compose_content"], `NAME: "demo"`)

	bad := []struct {
		name, slug, body, msg string
	}{
		{"malformed JSON", "nginx", `{"params":`, "Invalid request"},
		{"params of the wrong type", "nginx", `{"params":["a"]}`, "Invalid request"},
		{"missing required parameter", "needs-name", `{}`, "missing required parameter"},
		{"blank required parameter", "needs-name", `{"params":{"app_name":"   "}}`, "missing required parameter"},
		{"YAML injection through a newline", "nginx", `{"params":{"port":"80\n    privileged: true"}}`, "newline"},
		{"YAML injection through a quote", "nginx", `{"params":{"port":"80:80\" #"}}`, "port"},
		{"port above range", "nginx", `{"params":{"port":"70000"}}`, "between 1 and 65535"},
		{"port zero", "nginx", `{"params":{"port":"0"}}`, "between 1 and 65535"},
		{"non numeric port", "nginx", `{"params":{"port":"http"}}`, "port"},
		{"number parameter below zero", "watchtower", `{"params":{"interval":"-5"}}`, "non-negative"},
		{"oversized parameter", "needs-name", `{"params":{"app_name":"` + strings.Repeat("a", 513) + `"}}`, "512"},
		{"oversized unknown parameter", "nginx", `{"params":{"extra":"` + strings.Repeat("a", 513) + `"}}`, "512"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			rec := plan(tc.slug, tc.body)
			assert.Equal(t, 400, rec.Code, rec.Body.String())
			assert.Contains(t, covCatalogErr(t, rec), tc.msg)
		})
	}
	// Boundary: exactly 512 characters is fine.
	assert.Equal(t, 200, plan("needs-name", `{"params":{"app_name":"`+strings.Repeat("a", 512)+`"}}`).Code)

	assert.Equal(t, 400, plan("BAD_slug", `{}`).Code)
	assert.Equal(t, 404, plan("missing-template", `{}`).Code)
}

func TestCovCatalog_DeployCreatesAStack(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	deploy := func(uid int, slug, body string) *httptest.ResponseRecorder {
		return covReportsDo(e, http.MethodPost, "/api/catalog/"+slug+"/deploy", body, uid)
	}

	rec := deploy(covReportsDeployer, "nginx", `{"stack_name":"  Web-One ","params":{"port":"9090"}}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	created := covReportsMap(t, rec)
	assert.Equal(t, "web-one", created["name"], "names are lower-cased")
	assert.Equal(t, "stopped", created["status"])
	assert.Equal(t, "", created["env_content"])
	assert.Contains(t, created["compose_content"], `"9090:80"`)

	var stack db.Stack
	require.NoError(t, db.GormDB.Where("name = ?", "web-one").First(&stack).Error)
	assert.Equal(t, created["compose_content"], stack.ComposeContent)
	var revs []StackRevision
	require.NoError(t, db.GormDB.Where("stack_id = ?", stack.ID).Find(&revs).Error)
	require.Len(t, revs, 1)
	assert.Equal(t, RevisionSourceCreate, revs[0].Source)
	assert.Equal(t, "deployer", revs[0].ActorName)
	assert.Contains(t, revs[0].Note, "catalog template nginx")
	audits := covReportsAudits(t, "CATALOG_DEPLOY")
	require.Len(t, audits, 1)
	assert.Equal(t, "web-one", audits[0].Resource)
	assert.Equal(t, "deployer", audits[0].Username)
	assert.Equal(t, "Success", audits[0].Status)

	// Without a stack name the slug is used; each secret is fresh.
	require.Equal(t, http.StatusCreated, deploy(covReportsAdmin, "postgres", `{}`).Code)
	require.Equal(t, http.StatusCreated, deploy(covReportsAdmin, "postgres", `{"stack_name":"pg-two"}`).Code)
	var pg1, pg2 db.Stack
	require.NoError(t, db.GormDB.Where("name = ?", "postgres").First(&pg1).Error)
	require.NoError(t, db.GormDB.Where("name = ?", "pg-two").First(&pg2).Error)
	assert.NotEqual(t, pg1.ComposeContent, pg2.ComposeContent)

	// The same name cannot be deployed twice, however it is spelled.
	for _, name := range []string{"web-one", "WEB-ONE"} {
		rec = deploy(covReportsAdmin, "nginx", `{"stack_name":"`+name+`"}`)
		assert.Equal(t, http.StatusConflict, rec.Code, name)
	}
	assert.EqualValues(t, 3, covReportsCount(t, &db.Stack{}))
	assert.Len(t, covReportsAudits(t, "CATALOG_DEPLOY"), 3)
}

func TestCovCatalog_DeployValidation(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	require.NoError(t, db.GormDB.Create(&AppTemplate{
		Slug: "huge-app", Name: "Huge", Category: "x", ComposeTemplate: "services:\n  a:\n    image: x\n#" + strings.Repeat("x", 4<<20),
	}).Error)

	cases := []struct {
		name, slug, body string
		want             int
		msg              string
	}{
		{"malformed JSON", "nginx", `{"stack_name":`, 400, "Invalid request"},
		{"unknown template", "missing-tpl", `{}`, 404, "Template not found"},
		{"invalid template slug", "Bad_Slug", `{}`, 400, "Invalid template slug"},
		{"stack name with a space", "nginx", `{"stack_name":"my stack"}`, 400, "Invalid stack name"},
		{"stack name starting with a dash", "nginx", `{"stack_name":"-x"}`, 400, "Invalid stack name"},
		{"stack name with a path", "nginx", `{"stack_name":"../x"}`, 400, "Invalid stack name"},
		{"stack name of 65 characters", "nginx", `{"stack_name":"` + strings.Repeat("a", 65) + `"}`, 400, "Invalid stack name"},
		{"parameter that breaks the YAML", "nginx", `{"stack_name":"ok-name","params":{"port":"1\n2"}}`, 400, "newline"},
		{"port out of range", "nginx", `{"stack_name":"ok-name","params":{"port":"65536"}}`, 400, "port"},
		{"rendered compose over the size limit", "huge-app", `{"stack_name":"huge"}`, 413, "too large"},
		{"stack name of exactly 64 characters", "nginx", `{"stack_name":"` + strings.Repeat("a", 64) + `"}`, 201, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := covReportsDo(e, http.MethodPost, "/api/catalog/"+tc.slug+"/deploy", tc.body, covReportsAdmin)
			require.Equal(t, tc.want, rec.Code, rec.Body.String())
			if tc.want != 201 {
				assert.Contains(t, covCatalogErr(t, rec), tc.msg)
			}
		})
	}
	assert.EqualValues(t, 1, covReportsCount(t, &db.Stack{}), "only the valid request created a stack")
	assert.Len(t, covReportsAudits(t, "CATALOG_DEPLOY"), 1)
}

func TestCovCatalog_DeployIsGatedByPolicy(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	require.Equal(t, 201, covReportsDo(e, http.MethodPost, "/api/admin/catalog", covCatalogBody(t, "risky-app", map[string]interface{}{"compose_template": covCatalogPrivileged}), covReportsAdmin).Code)

	for _, uid := range []int{covReportsDeployer, covReportsAdmin} {
		rec := covReportsDo(e, http.MethodPost, "/api/catalog/risky-app/deploy", `{"stack_name":"risky"}`, uid)
		require.Equal(t, http.StatusForbidden, rec.Code, "user %d: %s", uid, rec.Body.String())
		body := covReportsMap(t, rec)
		assert.Contains(t, body["error"], "Privileged")
		policy := body["policy"].(map[string]interface{})
		assert.Equal(t, "deny", policy["decision"])
		assert.NotEmpty(t, policy["violations"])
	}
	assert.Zero(t, covReportsCount(t, &db.Stack{}), "a blocked deploy stores nothing")
	assert.Zero(t, covReportsCount(t, &StackRevision{}))
	assert.Empty(t, covReportsAudits(t, "CATALOG_DEPLOY"))

	// The same template without the violation goes through.
	require.Equal(t, 201, covReportsDo(e, http.MethodPost, "/api/admin/catalog", covCatalogBody(t, "safe-app", nil), covReportsAdmin).Code)
	assert.Equal(t, 201, covReportsDo(e, http.MethodPost, "/api/catalog/safe-app/deploy", `{"stack_name":"safe"}`, covReportsDeployer).Code)
}

func TestCovCatalog_AdminCreateDeleteLifecycle(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)

	rec := covReportsDo(e, http.MethodPost, "/api/admin/catalog", `{
		"id": 99, "slug": "  My-App ", "name": "  My App ", "description": "mine", "builtin": true,
		"source_url": "https://evil.example.com/x", "created_by": "mallory", "icon": "box",
		"compose_template": "services:\n  app:\n    image: nginx:alpine\n    environment:\n      GREETING: \"{{greeting}}\"\n      PW: \"{{secret 16}}\"\n    ports:\n      - \"{{port 8080}}:80\"\n",
		"params_json": "[{\"name\":\"greeting\",\"type\":\"string\",\"required\":true},{\"name\":\"port\",\"type\":\"port\"}]"
	}`, covReportsAdmin)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	created := covReportsMap(t, rec)
	assert.Equal(t, "my-app", created["slug"])
	assert.Equal(t, "My App", created["name"])
	assert.Equal(t, "Custom", created["category"], "category defaults to Custom")
	assert.Equal(t, false, created["builtin"], "clients cannot create built-in templates")
	assert.Nil(t, created["source_url"])
	assert.Equal(t, "root", created["created_by"])
	assert.NotEqual(t, float64(99), created["id"])
	audits := covReportsAudits(t, "CATALOG_TEMPLATE_SAVE")
	require.Len(t, audits, 1)
	assert.Equal(t, "my-app", audits[0].Resource)

	// End to end: visible in the catalog, plannable, deployable, deletable.
	item := covReportsMap(t, covReportsDo(e, http.MethodGet, "/api/catalog/my-app", "", covReportsViewer))
	assert.Equal(t, "mine", item["description"])
	rec = covReportsDo(e, http.MethodPost, "/api/catalog/my-app/plan", `{"params":{"greeting":"hi"}}`, covReportsViewer)
	assert.Contains(t, covReportsMap(t, rec)["compose_content"], `GREETING: "hi"`)
	assert.Equal(t, 201, covReportsDo(e, http.MethodPost, "/api/catalog/my-app/deploy", `{"stack_name":"from-mine","params":{"greeting":"hi"}}`, covReportsDeployer).Code)

	rec = covReportsDo(e, http.MethodDelete, "/api/admin/catalog/my-app", "", covReportsAdmin)
	require.Equal(t, 200, rec.Code)
	assert.JSONEq(t, `{"deleted":"my-app"}`, rec.Body.String())
	assert.False(t, covCatalogHas(t, "my-app"))
	assert.Equal(t, 404, covReportsDo(e, http.MethodGet, "/api/catalog/my-app", "", covReportsViewer).Code)
	assert.Equal(t, 404, covReportsDo(e, http.MethodPost, "/api/catalog/my-app/deploy", `{}`, covReportsAdmin).Code)
	assert.EqualValues(t, 1, covReportsCount(t, &db.Stack{}), "stacks deployed from a deleted template are kept")
	del := covReportsAudits(t, "CATALOG_TEMPLATE_DELETE")
	require.Len(t, del, 1)
	assert.Equal(t, "my-app", del[0].Resource)
}

func TestCovCatalog_AdminDeleteRejections(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	covReportsDo(e, http.MethodGet, "/api/catalog", "", covReportsViewer) // seeds the built-ins

	rec := covReportsDo(e, http.MethodDelete, "/api/admin/catalog/nginx", "", covReportsAdmin)
	assert.Equal(t, 400, rec.Code)
	assert.Contains(t, covCatalogErr(t, rec), "Built-in")
	assert.Equal(t, 200, covReportsDo(e, http.MethodGet, "/api/catalog/nginx", "", covReportsViewer).Code, "the built-in survives")

	assert.Equal(t, 404, covReportsDo(e, http.MethodDelete, "/api/admin/catalog/never-existed", "", covReportsAdmin).Code)
	for _, slug := range []string{"BAD", "x", "has_underscore", "a.b"} {
		assert.Equal(t, 400, covReportsDo(e, http.MethodDelete, "/api/admin/catalog/"+slug, "", covReportsAdmin).Code, slug)
	}
	assert.Empty(t, covReportsAudits(t, "CATALOG_TEMPLATE_DELETE"))
}

func TestCovCatalog_AdminCreateValidation(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	big := strings.Repeat("x", 4<<20+1)

	cases := []struct {
		name string
		body string
		want int
		msg  string
	}{
		{"malformed JSON", `{"slug":`, 400, "Invalid request"},
		{"missing slug", covCatalogBody(t, "", map[string]interface{}{"slug": nil}), 400, "Valid slug"},
		{"upper case slug is normalised then rejected when too short", covCatalogBody(t, "A", nil), 400, "Valid slug"},
		{"slug with an underscore", covCatalogBody(t, "bad_slug", nil), 400, "Valid slug"},
		{"slug that traverses paths", covCatalogBody(t, "../etc", nil), 400, "Valid slug"},
		{"missing name", covCatalogBody(t, "no-name", map[string]interface{}{"name": nil}), 400, "required"},
		{"blank name", covCatalogBody(t, "no-name", map[string]interface{}{"name": "   "}), 400, "required"},
		{"missing compose", covCatalogBody(t, "no-compose", map[string]interface{}{"compose_template": nil}), 400, "required"},
		{"name of 129 characters", covCatalogBody(t, "long-name", map[string]interface{}{"name": strings.Repeat("n", 129)}), 400, "too long"},
		{"category of 65 characters", covCatalogBody(t, "long-cat", map[string]interface{}{"category": strings.Repeat("c", 65)}), 400, "too long"},
		{"icon of 65 characters", covCatalogBody(t, "long-icon", map[string]interface{}{"icon": strings.Repeat("i", 65)}), 400, "too long"},
		{"description of 2049 characters", covCatalogBody(t, "long-desc", map[string]interface{}{"description": strings.Repeat("d", 2049)}), 400, "too long"},
		{"compose over 4 MiB", covCatalogBody(t, "huge-compose", map[string]interface{}{"compose_template": "services:\n  a:\n    image: x\n#" + big}), 400, "too large"},
		{"parameter definitions over 64 KiB", covCatalogBody(t, "huge-params", map[string]interface{}{"params_json": "[" + strings.Repeat(" ", 64<<10) + "]"}), 400, "too large"},
		{"params_json that is not JSON", covCatalogBody(t, "bad-params", map[string]interface{}{"params_json": "nope"}), 400, "params_json must be"},
		{"params_json that is an object", covCatalogBody(t, "obj-params", map[string]interface{}{"params_json": `{"name":"x"}`}), 400, "params_json must be"},
		{"parameter name with a space", covCatalogBody(t, "p-space", map[string]interface{}{"params_json": `[{"name":"a b"}]`}), 400, "invalid parameter name"},
		{"parameter without a name", covCatalogBody(t, "p-noname", map[string]interface{}{"params_json": `[{"type":"string"}]`}), 400, "invalid parameter name"},
		{"parameter name of 65 characters", covCatalogBody(t, "p-long", map[string]interface{}{"params_json": `[{"name":"` + strings.Repeat("a", 65) + `"}]`}), 400, "invalid parameter name"},
		{"parameter of an unsupported type", covCatalogBody(t, "p-type", map[string]interface{}{"params_json": `[{"name":"a","type":"file"}]`}), 400, "unsupported type"},
		{"placeholder without a parameter", covCatalogBody(t, "p-unres", map[string]interface{}{"compose_template": "services:\n  a:\n    image: \"{{nothing}}\"\n"}), 400, "does not render"},
		{"compose that is not YAML", covCatalogBody(t, "bad-yaml", map[string]interface{}{"compose_template": "services: [unclosed"}), 400, "does not render"},
		{"compose without services", covCatalogBody(t, "no-svcs", map[string]interface{}{"compose_template": "version: '3'\n"}), 400, "services"},
		{"default value with a newline (YAML injection)", covCatalogBody(t, "p-inject", map[string]interface{}{
			"compose_template": "services:\n  a:\n    image: \"{{v}}\"\n",
			"params_json":      `[{"name":"v","type":"string","default":"x\n    privileged: true"}]`,
		}), 400, "newline"},
		{"port default that is not a port", covCatalogBody(t, "p-port", map[string]interface{}{
			"compose_template": "services:\n  a:\n    ports: [\"{{p}}:80\"]\n",
			"params_json":      `[{"name":"p","type":"port","default":"abc"}]`,
		}), 400, "port"},
		{"name of exactly 128 characters", covCatalogBody(t, "name-128", map[string]interface{}{"name": strings.Repeat("n", 128)}), 201, ""},
		{"description of exactly 2048 characters", covCatalogBody(t, "desc-2048", map[string]interface{}{"description": strings.Repeat("d", 2048)}), 201, ""},
		{"required parameter without default", covCatalogBody(t, "p-required", map[string]interface{}{
			"compose_template": "services:\n  a:\n    image: \"{{v}}\"\n",
			"params_json":      `[{"name":"v","type":"secret","required":true}]`,
		}), 201, ""},
		{"duplicate slug", covCatalogBody(t, "name-128", nil), 409, "already exists"},
		{"duplicate slug that differs by case", covCatalogBody(t, "NAME-128", nil), 409, "already exists"},
		{"slug of a built-in template", covCatalogBody(t, "nginx", nil), 409, "already exists"},
	}
	created := 0
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := covReportsDo(e, http.MethodPost, "/api/admin/catalog", tc.body, covReportsAdmin)
			require.Equal(t, tc.want, rec.Code, rec.Body.String())
			if tc.want == 201 {
				created++
			} else {
				assert.Contains(t, covCatalogErr(t, rec), tc.msg)
			}
		})
	}
	var custom int64
	require.NoError(t, db.GormDB.Model(&AppTemplate{}).Where("builtin = ?", false).Count(&custom).Error)
	assert.EqualValues(t, created, custom, "rejected requests store nothing")
	var nginx AppTemplate
	require.NoError(t, db.GormDB.Where("slug = ?", "nginx").First(&nginx).Error)
	assert.True(t, nginx.Builtin, "the built-in nginx template was not replaced")
}

func covCatalogHas(t *testing.T, slug string) bool {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(&AppTemplate{}).Where("slug = ?", slug).Count(&n).Error)
	return n > 0
}

func covCatalogImport(t *testing.T, e *echo.Echo, uid int, templates interface{}) *httptest.ResponseRecorder {
	t.Helper()
	payload := covCatalogJSON(t, map[string]interface{}{"templates": templates})
	return covReportsDo(e, http.MethodPost, "/api/admin/catalog/import", covCatalogJSON(t, map[string]string{"payload": payload}), uid)
}

func TestCovCatalog_ImportPayload(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	type item map[string]interface{}
	templates := []item{
		{"title": "My App", "image": "ghcr.io/acme/app:1.2", "categories": []string{"Tools"}, "description": "first"},
		{"title": "My App", "image": "other:latest"},
		{"title": "Evil", "image": "nginx\n    privileged: true"},
		{"title": "Spacey", "image": "nginx latest"},
		{"title": "Shell", "image": "nginx$(touch /x)"},
		{"title": "Flag", "image": "-v /:/host"},
		{"title": "Long Image", "image": strings.Repeat("a", 257)},
		{"title": "X", "image": "nginx"},
		{"title": "Bad_Title", "image": "nginx"},
		{"title": "nginx", "image": "evil/nginx"},
		{"title": "Plain", "image": "redis:7@sha256:abc123"},
		{"title": "  Padded Title  ", "image": " busybox "},
		{"title": "Long Cat", "image": "alpine", "categories": []string{strings.Repeat("c", 100)}},
		{"title": "Empty Cat", "image": "alpine", "categories": []string{"  "}},
		{"title": "Long Desc", "image": "alpine", "description": strings.Repeat("é", 3000)},
	}
	rec := covCatalogImport(t, e, covReportsAdmin, templates)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"imported":6}`, rec.Body.String())

	got := map[string]AppTemplate{}
	var custom []AppTemplate
	require.NoError(t, db.GormDB.Where("builtin = ?", false).Find(&custom).Error)
	for _, tpl := range custom {
		got[tpl.Slug] = tpl
	}
	require.Len(t, got, 6)
	app := got["my-app"]
	assert.Equal(t, "services:\n  app:\n    image: ghcr.io/acme/app:1.2\n    restart: unless-stopped\n", app.ComposeTemplate)
	assert.Equal(t, "Tools", app.Category)
	assert.Equal(t, "first", app.Description, "the first of two same-titled entries wins")
	assert.Equal(t, "root", app.CreatedBy)
	assert.Empty(t, app.SourceURL)
	assert.False(t, app.Builtin)
	assert.Equal(t, "Imported", got["plain"].Category)
	assert.Equal(t, "Imported", got["empty-cat"].Category)
	assert.Equal(t, strings.Repeat("c", 64), got["long-cat"].Category)
	assert.Len(t, []rune(got["long-desc"].Description), 2048)
	assert.Contains(t, got["padded-title"].ComposeTemplate, "image: busybox\n")
	assert.Equal(t, "Nginx Web Server", func() string {
		var n AppTemplate
		require.NoError(t, db.GormDB.Where("slug = ?", "nginx").First(&n).Error)
		return n.Name
	}(), "an imported title cannot replace a built-in template")

	// Imported templates are real catalog entries: listed, planned and deployed.
	assert.Contains(t, covCatalogSlugs(covCatalogList(t, covReportsDo(e, http.MethodGet, "/api/catalog?category=tools", "", covReportsViewer))), "my-app")
	assert.Equal(t, 200, covReportsDo(e, http.MethodPost, "/api/catalog/my-app/plan", `{}`, covReportsViewer).Code)
	assert.Equal(t, 201, covReportsDo(e, http.MethodPost, "/api/catalog/my-app/deploy", `{"stack_name":"imported"}`, covReportsDeployer).Code)
	var stack db.Stack
	require.NoError(t, db.GormDB.Where("name = ?", "imported").First(&stack).Error)
	assert.Contains(t, stack.ComposeContent, "image: ghcr.io/acme/app:1.2")

	// Importing again is idempotent.
	rec = covCatalogImport(t, e, covReportsAdmin, templates)
	assert.JSONEq(t, `{"imported":0}`, rec.Body.String())
	audits := covReportsAudits(t, "CATALOG_IMPORT")
	require.Len(t, audits, 2)
	assert.Equal(t, "Imported 6 catalog templates", audits[0].Message)
	assert.Equal(t, "Imported 0 catalog templates", audits[1].Message)
}

func TestCovCatalog_ImportIsCappedAt500Templates(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	var templates []map[string]interface{}
	for i := 0; i < 505; i++ {
		templates = append(templates, map[string]interface{}{"title": fmt.Sprintf("Bulk App %04d", i), "image": "alpine"})
	}
	rec := covCatalogImport(t, e, covReportsAdmin, templates)
	require.Equal(t, 200, rec.Code)
	assert.JSONEq(t, `{"imported":500}`, rec.Body.String())
	assert.True(t, covCatalogHas(t, "bulk-app-0499"))
	assert.False(t, covCatalogHas(t, "bulk-app-0500"), "entries beyond the cap are dropped")
}

func TestCovCatalog_ImportRejectsBadInput(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	valid := `{\"templates\":[{\"title\":\"Wanted App\",\"image\":\"nginx\"}]}`

	cases := []struct {
		name string
		body string
		want int
		msg  string
	}{
		{"malformed request JSON", `{"payload":`, 400, "Invalid request"},
		{"empty request", `{}`, 400, "Invalid Portainer"},
		{"payload that is not JSON", `{"payload":"not json"}`, 400, "Invalid Portainer"},
		{"payload that is a list", `{"payload":"[]"}`, 400, "Invalid Portainer"},
		{"payload without templates", `{"payload":"{\"version\":\"2\"}"}`, 400, "Invalid Portainer"},
		{"empty template list", `{"payload":"{\"templates\":[]}"}`, 400, "Invalid Portainer"},
		{"templates of the wrong type", `{"payload":"{\"templates\":\"x\"}"}`, 400, "Invalid Portainer"},
		{"plain http to loopback", `{"url":"http://127.0.0.1:8080/t.json"}`, 400, "Blocked import URL"},
		{"localhost", `{"url":"http://localhost/t.json"}`, 400, "Blocked import URL"},
		{"IPv6 loopback", `{"url":"http://[::1]/t.json"}`, 400, "Blocked import URL"},
		{"cloud metadata address", `{"url":"http://169.254.169.254/latest/meta-data"}`, 400, "Blocked import URL"},
		{"unspecified address", `{"url":"http://0.0.0.0/t.json"}`, 400, "Blocked import URL"},
		{"decimal encoded loopback", `{"url":"http://2130706433/t.json"}`, 400, "Blocked import URL"},
		{"internal host name", `{"url":"https://metadata.internal/t.json"}`, 400, "Blocked import URL"},
		{"file scheme", `{"url":"file:///etc/passwd"}`, 400, "Blocked import URL"},
		{"ftp scheme", `{"url":"ftp://example.com/t.json"}`, 400, "Blocked import URL"},
		{"gopher scheme", `{"url":"gopher://example.com/"}`, 400, "Blocked import URL"},
		{"javascript scheme", `{"url":"javascript:alert(1)"}`, 400, "Blocked import URL"},
		{"URL without a host", `{"url":"http:///t.json"}`, 400, "Blocked import URL"},
		{"git transport syntax", `{"url":"https://example.com/a::b"}`, 400, "Blocked import URL"},
		{"a URL wins over a valid payload", `{"url":"http://127.0.0.1/t.json","payload":"` + valid + `"}`, 400, "Blocked import URL"},
		// These pass the URL check and are stopped when the connection is made.
		{"private address 10/8", `{"url":"http://10.255.255.1/t.json"}`, 502, "Failed to fetch"},
		{"private address 192.168/16", `{"url":"https://192.168.0.1/t.json"}`, 502, "Failed to fetch"},
		{"private address 172.16/12", `{"url":"http://172.16.0.1/t.json"}`, 502, "Failed to fetch"},
		{"carrier-grade NAT", `{"url":"http://100.64.0.1/t.json"}`, 502, "Failed to fetch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := covReportsDo(e, http.MethodPost, "/api/admin/catalog/import", tc.body, covReportsAdmin)
			require.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Contains(t, covCatalogErr(t, rec), tc.msg)
		})
	}
	var custom int64
	require.NoError(t, db.GormDB.Model(&AppTemplate{}).Where("builtin = ?", false).Count(&custom).Error)
	assert.Zero(t, custom)
	assert.Empty(t, covReportsAudits(t, "CATALOG_IMPORT"))

	// A blank URL falls back to the inline payload.
	rec := covReportsDo(e, http.MethodPost, "/api/admin/catalog/import", `{"url":"   ","payload":"`+valid+`"}`, covReportsAdmin)
	assert.JSONEq(t, `{"imported":1}`, rec.Body.String())
}

func TestCovCatalog_SaveAsTemplate(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	inScope := covCatalogStack(t, "web-shop", covCatalogCompose, "DB_PASSWORD=hunter2")
	outOfScope := covCatalogStack(t, "db-prod", covCatalogCompose, "")
	underscored := covCatalogStack(t, "web_app", covCatalogCompose, "")
	save := func(uid int, id interface{}, body string) *httptest.ResponseRecorder {
		return covReportsDo(e, http.MethodPost, fmt.Sprintf("/api/stacks/%v/save-as-template", id), body, uid)
	}

	rec := save(covReportsDeployer, inScope.ID, `{"slug":" Shop-Tpl ","name":" Shop ","category":" Apps ","description":"my shop"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	tpl := covReportsMap(t, rec)
	assert.Equal(t, "shop-tpl", tpl["slug"])
	assert.Equal(t, "Shop", tpl["name"])
	assert.Equal(t, "Apps", tpl["category"])
	assert.Equal(t, covCatalogCompose, tpl["compose_template"])
	assert.Equal(t, false, tpl["builtin"])
	assert.Equal(t, "deployer", tpl["created_by"])
	assert.NotContains(t, rec.Body.String(), "hunter2", "the stack's .env is never copied")
	audits := covReportsAudits(t, "CATALOG_TEMPLATE_SAVE")
	require.Len(t, audits, 1)
	assert.Equal(t, "shop-tpl", audits[0].Resource)
	assert.Contains(t, audits[0].Message, "web-shop")

	// The saved template is a normal catalog entry: visible to everyone, deployable.
	assert.Equal(t, 200, covReportsDo(e, http.MethodGet, "/api/catalog/shop-tpl", "", covReportsViewer).Code)
	assert.Equal(t, 201, covReportsDo(e, http.MethodPost, "/api/catalog/shop-tpl/deploy", `{"stack_name":"shop-2"}`, covReportsDeployer).Code)

	// Defaults: slug "<stack>-tpl", name of the stack, category Custom; empty or broken bodies are tolerated.
	for _, body := range []string{``, `not json`, `{}`} {
		rec = save(covReportsAdmin, inScope.ID, body)
		require.Contains(t, []int{201, 409}, rec.Code, body)
	}
	var def AppTemplate
	require.NoError(t, db.GormDB.Where("slug = ?", "web-shop-tpl").First(&def).Error)
	assert.Equal(t, "web-shop", def.Name)
	assert.Equal(t, "Custom", def.Category)
	assert.Equal(t, "root", def.CreatedBy)

	// Visibility, ids and conflicts.
	rec = save(covReportsDeployer, outOfScope.ID, `{"slug":"stolen-tpl"}`)
	assert.Equal(t, 403, rec.Code)
	assert.Contains(t, covCatalogErr(t, rec), "Access denied")
	assert.Equal(t, 201, save(covReportsAdmin, outOfScope.ID, `{"slug":"admin-tpl"}`).Code, "an administrator can save any stack")
	assert.True(t, covCatalogHas(t, "admin-tpl"))
	assert.False(t, covCatalogHas(t, "stolen-tpl"))
	for _, id := range []string{"abc", "0", "-1", "1%20OR%201=1"} {
		assert.Equal(t, 400, save(covReportsAdmin, id, `{}`).Code, id)
	}
	assert.Equal(t, 404, save(covReportsAdmin, 424242, `{}`).Code)
	assert.Equal(t, 409, save(covReportsAdmin, inScope.ID, `{"slug":"shop-tpl"}`).Code, "slug already taken")
	assert.Equal(t, 400, save(covReportsAdmin, inScope.ID, `{"slug":"x"}`).Code)
	assert.Equal(t, 400, save(covReportsAdmin, inScope.ID, `{"slug":"bad_slug"}`).Code)
	rec = save(covReportsAdmin, underscored.ID, `{}`)
	assert.Equal(t, 400, rec.Code, "a stack name that cannot form a slug needs an explicit one")
	assert.Contains(t, covCatalogErr(t, rec), "Invalid template slug")
	assert.Equal(t, 201, save(covReportsAdmin, underscored.ID, `{"slug":"underscored-tpl"}`).Code)

	// Stacks whose compose cannot be a template are refused.
	for name, compose := range map[string]string{
		"empty":       "",
		"placeholder": "services:\n  a:\n    image: \"{{unresolved}}\"\n",
		"not-yaml":    "services: [unclosed",
		"no-services": "version: '3'\n",
	} {
		s := covCatalogStack(t, "bad-"+name, compose, "")
		assert.Equal(t, 400, save(covReportsAdmin, s.ID, `{"slug":"tpl-`+name+`"}`).Code, name)
	}
	rec = save(covReportsAdmin, inScope.ID, `{"slug":"long-desc","description":"`+strings.Repeat("d", 2049)+`"}`)
	assert.Equal(t, 400, rec.Code)
}

func TestCovCatalog_SaveAsTemplateCannotTakeOverABuiltInSlug(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	stack := covCatalogStack(t, "web-shop", covCatalogCompose, "")

	// No one has opened the catalog yet, so the built-ins are not stored.
	rec := covReportsDo(e, http.MethodPost, fmt.Sprintf("/api/stacks/%d/save-as-template", stack.ID), `{"slug":"nginx"}`, covReportsDeployer)
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	var nginx AppTemplate
	require.NoError(t, db.GormDB.Where("slug = ?", "nginx").First(&nginx).Error)
	assert.True(t, nginx.Builtin)
	assert.NotEqual(t, covCatalogCompose, nginx.ComposeTemplate)
}

func TestCovCatalog_Clone(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	src := covCatalogStack(t, "web-shop", covCatalogCompose, "DB_PASSWORD=hunter2")
	other := covCatalogStack(t, "db-prod", covCatalogCompose, "TOKEN=abc")
	clone := func(uid int, id interface{}, body string) *httptest.ResponseRecorder {
		return covReportsDo(e, http.MethodPost, fmt.Sprintf("/api/stacks/%v/clone", id), body, uid)
	}

	// A deployer may copy the definition but not the .env, which holds credentials.
	rec := clone(covReportsDeployer, src.ID, `{"new_name":"  Web-Copy "}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	out := covReportsMap(t, rec)
	assert.Equal(t, "web-copy", out["name"])
	assert.Equal(t, "stopped", out["status"])
	assert.Equal(t, covCatalogCompose, out["compose_content"])
	assert.Equal(t, "", out["env_content"])
	assert.NotContains(t, rec.Body.String(), "hunter2")
	var stored db.Stack
	require.NoError(t, db.GormDB.Where("name = ?", "web-copy").First(&stored).Error)
	assert.Equal(t, "", stored.EnvContent)
	assert.NotEqual(t, src.ID, stored.ID)
	var revs []StackRevision
	require.NoError(t, db.GormDB.Where("stack_id = ?", stored.ID).Find(&revs).Error)
	require.Len(t, revs, 1)
	assert.Equal(t, "Cloned from web-shop", revs[0].Note)
	audits := covReportsAudits(t, "STACK_CLONE")
	require.Len(t, audits, 1)
	assert.Equal(t, "web-copy", audits[0].Resource)
	assert.Equal(t, "deployer", audits[0].Username)

	// An administrator also gets the .env.
	rec = clone(covReportsAdmin, other.ID, `{"new_name":"db-copy"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Equal(t, "TOKEN=abc", covReportsMap(t, rec)["env_content"])
	var dbCopy db.Stack
	require.NoError(t, db.GormDB.Where("name = ?", "db-copy").First(&dbCopy).Error)
	assert.Equal(t, "TOKEN=abc", dbCopy.EnvContent)

	// Visibility: a restricted deployer cannot copy a stack outside their scope.
	rec = clone(covReportsDeployer, other.ID, `{"new_name":"stolen"}`)
	assert.Equal(t, 403, rec.Code)
	assert.Contains(t, covCatalogErr(t, rec), "Access denied")

	bad := []struct {
		name, id, body string
		want           int
	}{
		{"non numeric id", "abc", `{"new_name":"x1"}`, 400},
		{"zero id", "0", `{"new_name":"x1"}`, 400},
		{"unknown stack", "424242", `{"new_name":"x1"}`, 404},
		{"malformed JSON", fmt.Sprint(src.ID), `{"new_name":`, 400},
		{"empty body", fmt.Sprint(src.ID), ``, 400},
		{"missing name", fmt.Sprint(src.ID), `{}`, 400},
		{"name with a space", fmt.Sprint(src.ID), `{"new_name":"my copy"}`, 400},
		{"name starting with a dash", fmt.Sprint(src.ID), `{"new_name":"-copy"}`, 400},
		{"name with a path", fmt.Sprint(src.ID), `{"new_name":"../copy"}`, 400},
		{"name of 65 characters", fmt.Sprint(src.ID), `{"new_name":"` + strings.Repeat("a", 65) + `"}`, 400},
		{"name that is taken", fmt.Sprint(src.ID), `{"new_name":"web-copy"}`, 409},
		{"name that is taken in another case", fmt.Sprint(src.ID), `{"new_name":"WEB-COPY"}`, 409},
		{"cloning onto the source itself", fmt.Sprint(src.ID), `{"new_name":"web-shop"}`, 409},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, clone(covReportsAdmin, tc.id, tc.body).Code)
		})
	}
	assert.Equal(t, 201, clone(covReportsAdmin, src.ID, `{"new_name":"`+strings.Repeat("a", 64)+`"}`).Code, "64 characters is allowed")
	assert.EqualValues(t, 5, covReportsCount(t, &db.Stack{}), "only the successful clones were stored")
}

func TestCovCatalog_CloneIsGatedByPolicy(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	risky := covCatalogStack(t, "web-risky", covCatalogPrivileged, "")

	for _, uid := range []int{covReportsDeployer, covReportsAdmin} {
		rec := covReportsDo(e, http.MethodPost, fmt.Sprintf("/api/stacks/%d/clone", risky.ID), `{"new_name":"web-risky-2"}`, uid)
		require.Equal(t, http.StatusForbidden, rec.Code, "user %d: %s", uid, rec.Body.String())
		body := covReportsMap(t, rec)
		assert.Contains(t, body["error"], "Privileged")
		assert.NotNil(t, body["policy"])
	}
	assert.EqualValues(t, 1, covReportsCount(t, &db.Stack{}))
	assert.Empty(t, covReportsAudits(t, "STACK_CLONE"))
}

func TestCovCatalog_MovePlan(t *testing.T) {
	covReportsSetup(t)
	e := covReportsApp(nil)
	web := covCatalogStack(t, "web-shop", covCatalogCompose+"  bdata:\n", "SECRET=hunter2")
	other := covCatalogStack(t, "db-prod", covCatalogCompose, "")
	broken := covCatalogStack(t, "web-broken", "services: [unclosed", "")
	plan := func(uid int, id interface{}, body string) *httptest.ResponseRecorder {
		return covReportsDo(e, http.MethodPost, fmt.Sprintf("/api/stacks/%v/move-plan", id), body, uid)
	}

	rec := plan(covReportsOperator, web.ID, `{"target_host":"  node-b  "}`)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	out := covReportsMap(t, rec)
	assert.Equal(t, false, out["executable"])
	assert.Equal(t, "web-shop", out["stack_name"])
	assert.Equal(t, "node-b", out["target_host"])
	assert.Equal(t, []interface{}{"web"}, out["services"])
	assert.Equal(t, []interface{}{"adata", "bdata", "zdata"}, out["volumes"], "volumes are sorted")
	assert.Len(t, out["steps"], 4)
	assert.Equal(t, web.ComposeContent, out["compose_content"])
	assert.NotContains(t, rec.Body.String(), "hunter2", "the .env is never part of the plan")

	// Planning never changes the stack or writes anything.
	assert.EqualValues(t, 3, covReportsCount(t, &db.Stack{}))
	assert.Zero(t, covReportsCount(t, &StackRevision{}))

	rec = plan(covReportsAdmin, web.ID, `{"target_host":"`+strings.Repeat("é", 300)+`"}`)
	assert.Len(t, []rune(covReportsMap(t, rec)["target_host"].(string)), 256)
	for _, body := range []string{``, `not json`, `{"target_host":5}`} {
		rec = plan(covReportsDeployer, web.ID, body)
		require.Equal(t, 200, rec.Code, body)
		assert.Equal(t, "", covReportsMap(t, rec)["target_host"], body)
	}
	rec = plan(covReportsAdmin, broken.ID, `{}`)
	require.Equal(t, 200, rec.Code)
	assert.Equal(t, []interface{}{}, covReportsMap(t, rec)["services"], "an unparsable compose yields an empty inventory")

	// Visibility and ids.
	assert.Equal(t, 403, plan(covReportsDeployer, other.ID, `{}`).Code, "outside the caller's container patterns")
	assert.Equal(t, 200, plan(covReportsAdmin, other.ID, `{}`).Code)
	assert.Equal(t, 403, plan(covReportsViewer, 424242, `{}`).Code, "callers without stack access learn nothing about which stacks exist")
	assert.Equal(t, 404, plan(covReportsAdmin, 424242, `{}`).Code)
	for _, id := range []string{"abc", "0", "-2"} {
		assert.Equal(t, 400, plan(covReportsAdmin, id, `{}`).Code, id)
	}
}
