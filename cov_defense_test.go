package main

import (
	"fmt"
	"net/http"
	"testing"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The routes sit behind middleware that already refuses anonymous and
// deactivated callers; these tests prove the handlers themselves also fail
// closed when they are reached without a usable identity.
func TestCovDefense_HandlersRefuseUnusableIdentities(t *testing.T) {
	env := covPlatNewEnv(t, nil)
	ghost := int(env.users["ghost"].ID)

	handlers := []struct {
		name   string
		h      echo.HandlerFunc
		method string
		params []string
	}{
		{"GET checks", handleGETMetricsChecks(), "GET", nil},
		{"POST checks", handlePOSTMetricsChecks(nil), "POST", nil},
		{"PUT check", handlePUTMetricsCheck(nil), "PUT", []string{"id", "1"}},
		{"DELETE check", handleDELETEMetricsCheck(), "DELETE", []string{"id", "1"}},
		{"GET check results", handleGETMetricsCheckResults(), "GET", []string{"id", "1"}},
		{"POST check run", handlePOSTMetricsCheckRun(nil), "POST", []string{"id", "1"}},
		{"GET capacity summary", handleGETMetricsCapacitySummary(nil), "GET", nil},
		{"GET capacity containers", handleGETMetricsCapacityContainers(nil), "GET", nil},
		{"GET capacity forecast", handleGETMetricsCapacityForecast(), "GET", nil},
		{"GET timeline", handleGETMetricsTimeline(), "GET", nil},
		{"GET log views", handleGETLogsViews(nil), "GET", nil},
		{"GET log view", handleGETLogsViewByID(nil), "GET", []string{"id", "1"}},
		{"POST log view", handlePOSTLogsViews(), "POST", nil},
		{"PUT log view", handlePUTLogsViewByID(), "PUT", []string{"id", "1"}},
		{"DELETE log view", handleDELETELogsViewByID(), "DELETE", []string{"id", "1"}},
		{"GET container log search", handleGETContainersIdLogsSearch(nil), "GET", []string{"id", "web"}},
		{"POST cross log search", handlePOSTLogsCrossSearch(nil), "POST", nil},
		{"GET setup status", handleGETSetupStatus(nil), "GET", nil},
		{"POST setup dismiss", handlePOSTSetupDismiss(true), "POST", nil},
		{"GET doctor", handleGETAdminDoctor(nil), "GET", nil},
		{"GET snapshots", handleGETUpgradeSnapshots(), "GET", nil},
		{"POST snapshot", handlePOSTUpgradeSnapshot(), "POST", nil},
	}
	for _, tc := range handlers {
		t.Run(tc.name, func(t *testing.T) {
			rec := callHandler(t, tc.h, tc.method, "/x", "", 0, tc.params...)
			assert.Equal(t, http.StatusUnauthorized, rec.Code, "no identity at all")

			rec = callHandler(t, tc.h, tc.method, "/x", "", mcpUnknown, tc.params...)
			assert.Equal(t, http.StatusUnauthorized, rec.Code, "a token for a user that no longer exists")

			rec = callHandler(t, tc.h, tc.method, "/x", "", ghost, tc.params...)
			assert.Equal(t, http.StatusForbidden, rec.Code, "a deactivated account")
		})
	}

	t.Run("a non-admin identity is refused by the admin handlers", func(t *testing.T) {
		plain := int(env.users["plain"].ID)
		adminOnly := map[string]bool{
			"POST checks": true, "PUT check": true, "DELETE check": true, "POST check run": true,
			"POST setup dismiss": true, "GET doctor": true, "GET snapshots": true, "POST snapshot": true,
		}
		for _, tc := range handlers {
			if !adminOnly[tc.name] {
				continue
			}
			// callHandler's claims claim admin; the handler must trust the database instead.
			rec := callHandler(t, tc.h, tc.method, "/x", "", plain, tc.params...)
			assert.Equal(t, http.StatusForbidden, rec.Code, tc.name)
		}
	})
}

// A storage failure surfaces as a clean 500 and never as a stack trace or a
// partial success.
func TestCovDefense_StorageFailuresAreReportedAsServerErrors(t *testing.T) {
	t.Setenv("METRICS_CHECK_ALLOWED_HOSTS", "10.9.9.9")
	env := covPlatNewEnv(t, nil)
	covMetricsSeedCheck(t, MetricsCheck{Name: "c", Target: "http://10.9.9.9/"})

	drop := func(model interface{}) {
		require.NoError(t, db.GormDB.Migrator().DropTable(model))
	}
	call := func(who, method, path, body string, want int, contains string) {
		t.Helper()
		rec := env.do(who, method, path, body)
		assert.Equal(t, want, rec.Code, "%s %s: %s", method, path, rec.Body.String())
		assert.Contains(t, rec.Body.String(), contains, "%s %s", method, path)
	}

	drop(&HostSample{})
	call("admin", "GET", "/api/capacity/forecast", "", http.StatusInternalServerError, "Failed to load host samples")
	call("admin", "GET", "/api/capacity/summary", "", http.StatusOK, "insufficient_data")

	drop(&TimelineEvent{})
	call("admin", "GET", "/api/timeline", "", http.StatusInternalServerError, "Failed to query timeline")

	drop(&LogView{})
	call("admin", "GET", "/api/logs/views", "", http.StatusInternalServerError, "Failed to load saved views")
	call("admin", "POST", "/api/logs/views", `{"name":"x"}`, http.StatusInternalServerError, "Failed to save log view")

	drop(&OnboardingState{})
	call("admin", "POST", "/api/setup/dismiss", "", http.StatusInternalServerError, "Failed to save setup state")

	drop(&MetricsCheckResult{})
	call("admin", "GET", "/api/checks", "", http.StatusOK, "uptime_24h")

	drop(&MetricsCheck{})
	call("admin", "GET", "/api/checks", "", http.StatusInternalServerError, "Failed to load uptime checks")
	call("admin", "POST", "/api/checks", `{"name":"x","kind":"tcp","target":"10.9.9.9:80"}`, http.StatusInternalServerError, "Failed to create check")
	call("admin", "PUT", "/api/checks/1", `{}`, http.StatusNotFound, "Check not found")
}

// The GitOps handlers resolve the caller themselves; they must fail closed too.
func TestCovDefense_GitopsHandlersFailClosedAndReportStorageErrors(t *testing.T) {
	env := covGitopsCRUDEnv(t)
	project := covGitopsCRUDCreate(t, env, "admin", `{"name":"web-x","source_type":"inline"}`)
	id := fmt.Sprint(project["id"])
	ghost := int(env.users["ghost"].ID)

	for _, tc := range []struct {
		name   string
		h      echo.HandlerFunc
		method string
		params []string
	}{
		{"list", handleGETGitopsProjects(), "GET", nil},
		{"create", handlePOSTGitopsProjects(), "POST", nil},
		{"update", handlePUTGitopsProjectsId(), "PUT", []string{"id", id}},
		{"sync", handlePOSTGitopsProjectsIdSync(), "POST", []string{"id", id}},
		{"delete", handleDELETEGitopsProjectsId(), "DELETE", []string{"id", id}},
		{"deployments", handleGETGitopsProjectsIdDeployments(), "GET", []string{"id", id}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, http.StatusUnauthorized, callHandler(t, tc.h, tc.method, "/x", "", 0, tc.params...).Code, "no identity")
			assert.Equal(t, http.StatusUnauthorized, callHandler(t, tc.h, tc.method, "/x", "", ghost, tc.params...).Code, "a deactivated account")
		})
	}
	var n int64
	db.GormDB.Model(&db.GitProject{}).Count(&n)
	assert.EqualValues(t, 1, n)

	require.NoError(t, db.GormDB.Migrator().DropTable(&db.GitDeployment{}))
	rec := env.do("admin", "GET", "/api/gitops/projects/"+id+"/deployments", "")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "Failed to fetch deployments")

	require.NoError(t, db.GormDB.Migrator().DropTable(&db.GitProject{}))
	rec = env.do("admin", "GET", "/api/gitops/projects", "")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "Failed to fetch projects")
	rec = env.do("admin", "POST", "/api/gitops/projects", `{"name":"x","source_type":"inline"}`)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "Failed to create project")
}
