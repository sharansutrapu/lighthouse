package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"lighthouse/alerts"
	"lighthouse/db"
)

func TestParseUintParam(t *testing.T) {
	tests := []struct {
		in     string
		want   uint
		wantOK bool
	}{
		{"1", 1, true},
		{"42", 42, true},
		{"4294967295", 4294967295, true},
		{"0", 0, false},
		{"", 0, false},
		{"-1", 0, false},
		{"+1", 0, false},
		{" 1", 0, false},
		{"1 ", 0, false},
		{"1.5", 0, false},
		{"abc", 0, false},
		{"1 OR 1=1", 0, false},
		{"1;DROP TABLE stacks", 0, false},
		{"4294967296", 0, false},
		{"99999999999999999999", 0, false},
	}
	for _, tc := range tests {
		got, ok := parseUintParam(tc.in)
		assert.Equal(t, tc.wantOK, ok, "input %q", tc.in)
		assert.Equal(t, tc.want, got, "input %q", tc.in)
	}
}

// idInjectionPayloads are values that GORM would interpret as a raw SQL
// condition if they ever reached First/Delete as a "primary key".
var idInjectionPayloads = []string{
	"1 OR 1=1",
	"1 AND 1=2",
	"1 AND 1=1",
	"x' OR '1'='1",
	"1;DROP TABLE stacks",
	"1 UNION SELECT 1",
	"abc",
	"-1",
	"0",
}

func newIDRequestContext(method, id string, claims *UserClaims) (echo.Context, *httptest.ResponseRecorder) {
	e := echo.New()
	req := httptest.NewRequest(method, "/x", strings.NewReader(""))
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("id")
	c.SetParamValues(id)
	mockClaimsContext(c, claims)
	return c, rec
}

func TestStackAndRegistryHandlers_RejectNonNumericIDs(t *testing.T) {
	prevCanStart := CanStart
	CanStart = true
	defer func() { CanStart = prevCanStart }()

	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		return makeResponse(http.StatusOK, `[]`), nil
	})

	type handlerCase struct {
		name    string
		method  string
		handler echo.HandlerFunc
	}
	handlers := []handlerCase{
		{"GET stack", http.MethodGet, handleGETStackByID(cli)},
		{"PUT stack", http.MethodPut, handlePUTUpdateStack()},
		{"DELETE stack", http.MethodDelete, handleDELETEStack(cli)},
		{"deploy stack", http.MethodPost, handlePOSTDeployStack(cli)},
		{"stop stack", http.MethodPost, handlePOSTStopStack(cli)},
		{"down stack", http.MethodPost, handlePOSTDownStack(cli)},
		{"restart stack", http.MethodPost, handlePOSTRestartStack(cli)},
		{"PUT registry", http.MethodPut, handlePUTRegistries()},
		{"DELETE registry", http.MethodDelete, handleDELETERegistries()},
	}

	admin := &UserClaims{ID: 1, Username: "admin", IsAdmin: true, IsActive: true}

	for _, hc := range handlers {
		for _, payload := range idInjectionPayloads {
			hc, payload := hc, payload
			t.Run(hc.name+"/"+payload, func(t *testing.T) {
				assert.NoError(t, db.InitDB(":memory:"))
				assert.NoError(t, db.GormDB.Create(&db.Stack{Name: "s1", ComposeContent: "services: {}"}).Error)
				assert.NoError(t, db.GormDB.Create(&db.Registry{Name: "r1", URL: "example.com"}).Error)

				c, rec := newIDRequestContext(hc.method, payload, admin)
				assert.NoError(t, hc.handler(c))
				assert.Equal(t, http.StatusNotFound, rec.Code, "payload must be treated as an unknown ID, got %s", rec.Body.String())

				var stacks, registries int64
				db.GormDB.Model(&db.Stack{}).Count(&stacks)
				db.GormDB.Model(&db.Registry{}).Count(&registries)
				assert.Equal(t, int64(1), stacks, "no stack may be changed or removed")
				assert.Equal(t, int64(1), registries, "no registry may be changed or removed")
			})
		}
	}
}

func TestGetStackByID_ValidIDStillWorks(t *testing.T) {
	assert.NoError(t, db.InitDB(":memory:"))
	assert.NoError(t, db.GormDB.Create(&db.Stack{Name: "s1", ComposeContent: "services: {}"}).Error)
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		return makeResponse(http.StatusOK, `[]`), nil
	})

	c, rec := newIDRequestContext(http.MethodGet, "1", &UserClaims{ID: 1, Username: "admin", IsAdmin: true, IsActive: true})
	assert.NoError(t, handleGETStackByID(cli)(c))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"s1"`)
}

// The alert-rule and GitOps handlers already reject hostile characters with
// 400; these cover charset-valid but non-numeric IDs ("abc", "enabled"), which
// used to reach GORM as a bare column expression.
func TestAlertRuleAndGitopsHandlers_RejectNonNumericIDs(t *testing.T) {
	admin := &UserClaims{ID: 1, Username: "admin", IsAdmin: true, IsActive: true}

	type handlerCase struct {
		name    string
		method  string
		handler func(t *testing.T) echo.HandlerFunc
	}
	handlers := []handlerCase{
		{"GET rule", http.MethodGet, func(t *testing.T) echo.HandlerFunc { return handleGETAlertsRulesId() }},
		{"PUT rule", http.MethodPut, func(t *testing.T) echo.HandlerFunc { return handlePUTAlertsRulesId(newTestAlertManager(t)) }},
		{"DELETE rule", http.MethodDelete, func(t *testing.T) echo.HandlerFunc { return handleDELETEAlertsRulesId(newTestAlertManager(t)) }},
		{"PUT gitops", http.MethodPut, func(t *testing.T) echo.HandlerFunc { return handlePUTGitopsProjectsId() }},
		{"sync gitops", http.MethodPost, func(t *testing.T) echo.HandlerFunc { return handlePOSTGitopsProjectsIdSync() }},
		{"DELETE gitops", http.MethodDelete, func(t *testing.T) echo.HandlerFunc { return handleDELETEGitopsProjectsId() }},
		{"deployments gitops", http.MethodGet, func(t *testing.T) echo.HandlerFunc { return handleGETGitopsProjectsIdDeployments() }},
	}

	for _, hc := range handlers {
		for _, payload := range []string{"abc", "enabled", "id-0", "_1"} {
			hc, payload := hc, payload
			t.Run(hc.name+"/"+payload, func(t *testing.T) {
				assert.NoError(t, db.InitDB(":memory:"))
				assert.NoError(t, db.GormDB.Create(&alerts.AlertRule{Name: "rule-1", Enabled: true}).Error)
				assert.NoError(t, db.GormDB.Create(&db.GitProject{Name: "p1", SourceType: "inline"}).Error)
				var rulesBefore, projectsBefore int64
				db.GormDB.Model(&alerts.AlertRule{}).Count(&rulesBefore)
				db.GormDB.Model(&db.GitProject{}).Count(&projectsBefore)

				c, rec := newIDRequestContext(hc.method, payload, admin)
				assert.NoError(t, hc.handler(t)(c))
				assert.Equal(t, http.StatusNotFound, rec.Code, "body: %s", rec.Body.String())

				var rules, projects int64
				db.GormDB.Model(&alerts.AlertRule{}).Count(&rules)
				db.GormDB.Model(&db.GitProject{}).Count(&projects)
				assert.Equal(t, rulesBefore, rules)
				assert.Equal(t, projectsBefore, projects)
			})
		}
	}
}
