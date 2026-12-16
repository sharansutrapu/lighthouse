package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	adminClaims    = &UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true}
	observerClaims = &UserClaims{ID: mcpObserver, Username: "observer"}
	healthClaims   = &UserClaims{ID: mcpHealth, Username: "health", CanViewSystemHealth: true}
	starterClaims  = &UserClaims{ID: mcpStarter, Username: "starter", CanStart: true}
	// staleAdmin is a token that still says admin for an account that no longer is one.
	staleAdmin = &UserClaims{ID: mcpObserver, Username: "observer", IsAdmin: true, CanViewSystemHealth: true, CanStart: true}
)

func postureREST(t *testing.T, h echo.HandlerFunc, method, target, body string, claims *UserClaims, id string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	if id != "" {
		c.SetParamNames("id")
		c.SetParamValues(id)
	}
	if claims != nil {
		mockClaimsContext(c, claims)
	}
	require.NoError(t, h(c))
	return rec
}

// postureScenario evaluates a host with a visible web container, a hidden db
// container, the LightHouse platform container and a host-level problem.
func postureScenario(t *testing.T) (*postureEngine, *postureDaemon) {
	t.Helper()
	setupPostureDB(t)
	d := newPostureDaemon()
	d.info["LiveRestoreEnabled"] = false
	d.add("web", "nginx:1.27", func(m map[string]interface{}) {
		setPath(m, "HostConfig.Privileged", true)
		setPath(m, "Config.Labels", map[string]string{composeProjectLabel: "shop"})
	})
	d.add("db", "postgres:16", func(m map[string]interface{}) {
		setPath(m, "Config.User", "")
		setPath(m, "Config.Env", []string{"POSTGRES_PASSWORD=hunter2-supersecret"})
		setPath(m, "Config.Labels", map[string]string{composeProjectLabel: "shop"})
	})
	d.add("lighthouse", "lighthouse:latest", func(m map[string]interface{}) {
		setBind(m, "/var/run/docker.sock", "/var/run/docker.sock", true)
	})
	eng := testEngine(t, d)
	_, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)
	return eng, d
}

type findingsBody struct {
	Findings  []PostureFindingView `json:"findings"`
	Total     int                  `json:"total"`
	Truncated bool                 `json:"truncated"`
}

func listFindings(t *testing.T, target string, claims *UserClaims) (int, findingsBody) {
	t.Helper()
	rec := postureREST(t, handleGETPostureFindings(), http.MethodGet, target, "", claims, "")
	var body findingsBody
	if rec.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	}
	return rec.Code, body
}

func subjectsOf(b findingsBody) []string {
	seen := map[string]bool{}
	for _, f := range b.Findings {
		seen[f.Subject] = true
	}
	var out []string
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func TestPostureAPI_EveryEndpointNeedsAnActiveAccount(t *testing.T) {
	eng, _ := postureScenario(t)
	handlers := map[string]echo.HandlerFunc{
		"summary":  handleGETPostureSummary(eng),
		"findings": handleGETPostureFindings(),
		"rules":    handleGETPostureRules(),
		"scan":     handlePOSTPostureScan(eng),
		"accept":   handlePOSTPostureAccept(),
		"unaccept": handlePOSTPostureUnaccept(),
	}
	deactivated := &UserClaims{ID: mcpDeactivated, Username: "gone", IsAdmin: true}
	unknown := &UserClaims{ID: mcpUnknown, Username: "ghost", IsAdmin: true}
	for name, h := range handlers {
		assert.Equal(t, http.StatusUnauthorized, postureREST(t, h, http.MethodGet, "/x", "", nil, "1").Code, name+": no token")
		assert.Equal(t, http.StatusForbidden, postureREST(t, h, http.MethodGet, "/x", "", deactivated, "1").Code, name+": deactivated account, even with an admin token")
		assert.Equal(t, http.StatusForbidden, postureREST(t, h, http.MethodGet, "/x", "", unknown, "1").Code, name+": unknown account")
	}
}

func TestPostureAPI_FindingsFollowContainerVisibility(t *testing.T) {
	postureScenario(t)

	_, admin := listFindings(t, "/posture/findings", adminClaims)
	assert.Equal(t, []string{"db", "docker-host", "lighthouse", "lighthouse:latest", "nginx:1.27", "postgres:16", "web"}, subjectsOf(admin), "an administrator sees everything, including the platform container")

	_, observer := listFindings(t, "/posture/findings", observerClaims)
	assert.Equal(t, []string{"nginx:1.27", "web"}, subjectsOf(observer), "a restricted user sees their container and the image it runs, nothing else")
	for _, f := range observer.Findings {
		if f.SubjectKind == postureKindImage {
			assert.Equal(t, []string{"web"}, f.Related, "related containers are filtered the same way")
		}
	}

	_, health := listFindings(t, "/posture/findings", healthClaims)
	assert.Equal(t, []string{"docker-host", "nginx:1.27", "web"}, subjectsOf(health), "the system-health permission adds host findings but not other people's containers")

	_, starter := listFindings(t, "/posture/findings", starterClaims)
	assert.Equal(t, []string{"nginx:1.27", "web"}, subjectsOf(starter), "action rights do not widen visibility")

	// A stale admin token cannot widen what the account may see.
	_, stale := listFindings(t, "/posture/findings", staleAdmin)
	assert.Equal(t, []string{"nginx:1.27", "web"}, subjectsOf(stale), "permissions come from the database, not the token")
}

func TestPostureAPI_HiddenContainersAreIndistinguishableFromMissingOnes(t *testing.T) {
	postureScenario(t)
	_, hidden := listFindings(t, "/posture/findings?subject=db", observerClaims)
	_, missing := listFindings(t, "/posture/findings?subject=no-such-container", observerClaims)
	_, platform := listFindings(t, "/posture/findings?subject=lighthouse", observerClaims)
	a, _ := json.Marshal(hidden)
	b, _ := json.Marshal(missing)
	c, _ := json.Marshal(platform)
	assert.JSONEq(t, string(a), string(b))
	assert.JSONEq(t, string(a), string(c))
	assert.Equal(t, 0, hidden.Total)

	// An operator-excluded container is hidden even from a user whose pattern matches it.
	excludedContainerNames = []string{"web"}
	_, none := listFindings(t, "/posture/findings", observerClaims)
	assert.Empty(t, none.Findings, "EXCLUDE_CONTAINERS applies")
	_, admin := listFindings(t, "/posture/findings?subject=web", adminClaims)
	assert.NotEmpty(t, admin.Findings, "administrators still see excluded containers")
}

func TestPostureAPI_FindingsFiltersOrderAndValidation(t *testing.T) {
	postureScenario(t)

	_, all := listFindings(t, "/posture/findings", adminClaims)
	require.NotEmpty(t, all.Findings)
	for i := 1; i < len(all.Findings); i++ {
		assert.GreaterOrEqual(t, postureSeverityRank(all.Findings[i-1].Severity), postureSeverityRank(all.Findings[i].Severity), "most serious first")
	}
	assert.Equal(t, postureCritical, all.Findings[0].Severity)

	_, critical := listFindings(t, "/posture/findings?severity=critical", adminClaims)
	require.NotEmpty(t, critical.Findings)
	for _, f := range critical.Findings {
		assert.Equal(t, postureCritical, f.Severity)
	}
	_, hosts := listFindings(t, "/posture/findings?category=host", adminClaims)
	assert.Equal(t, []string{"docker-host"}, subjectsOf(hosts))
	_, one := listFindings(t, "/posture/findings?subject=web&severity=critical", adminClaims)
	require.Len(t, one.Findings, 1)
	assert.Equal(t, "PH-001", one.Findings[0].RuleID)
	assert.Equal(t, "Privileged container", one.Findings[0].Title)
	assert.NotEmpty(t, one.Findings[0].Remediation)
	require.NotNil(t, one.Findings[0].Fix)

	_, limited := listFindings(t, "/posture/findings?limit=2", adminClaims)
	assert.Len(t, limited.Findings, 2)
	assert.True(t, limited.Truncated)
	assert.Equal(t, all.Total, limited.Total)
	_, absurd := listFindings(t, "/posture/findings?limit=100000", adminClaims)
	assert.Equal(t, all.Total, len(absurd.Findings), "an out-of-range limit falls back to the default")

	for _, bad := range []string{"status=bogus", "severity=urgent", "category=network", "subject=" + strings.Repeat("a", 300), "subject=a%0Ab"} {
		code, _ := listFindings(t, "/posture/findings?"+bad, adminClaims)
		assert.Equal(t, http.StatusBadRequest, code, bad)
	}
	_, none := listFindings(t, "/posture/findings?status=fixed", adminClaims)
	assert.Empty(t, none.Findings)
	_, injection := listFindings(t, "/posture/findings?subject=web%27%20OR%20%271%27%3D%271", adminClaims)
	assert.Empty(t, injection.Findings, "request strings are bound as parameters")
}

func TestPostureAPI_SummaryScoreIsForAdminsAndHealthUsersOnly(t *testing.T) {
	eng, _ := postureScenario(t)
	summary := func(claims *UserClaims) postureSummaryView {
		rec := postureREST(t, handleGETPostureSummary(eng), http.MethodGet, "/posture/summary", "", claims, "")
		require.Equal(t, http.StatusOK, rec.Code)
		var s postureSummaryView
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &s))
		return s
	}

	admin := summary(adminClaims)
	require.NotNil(t, admin.Score)
	open, _ := postureOpenFindings(postureLocalNode)
	assert.Equal(t, postureScore(postureScoreItems(open)), *admin.Score)
	assert.Equal(t, postureGrade(*admin.Score), admin.Grade)
	assert.True(t, admin.HostVisible)
	assert.Equal(t, "standalone", admin.Scope.Mode)
	assert.Equal(t, 2, admin.Counts[postureCritical], "web privileged and the platform container's docker.sock")
	assert.Equal(t, 1, admin.ByCategory[postureKindHost][postureLow])
	require.Len(t, admin.Trend, 1)
	assert.Equal(t, *admin.Score, admin.Trend[0].Score)
	assert.True(t, admin.Changes.Baseline, "there is nothing to compare with after the first evaluation")
	require.Len(t, admin.Projects, 1)
	assert.Equal(t, "shop", admin.Projects[0].Name)
	assert.Equal(t, postureScore([]postureScoreItem{{RuleID: "PH-001", Severity: postureCritical}, {RuleID: "PH-004", Severity: postureMedium}, {RuleID: "PH-013", Severity: postureMedium}}), admin.Projects[0].Score)

	observer := summary(observerClaims)
	assert.Nil(t, observer.Score, "no global score without the system-health permission")
	assert.False(t, observer.HostVisible)
	assert.Empty(t, observer.Trend)
	assert.Equal(t, 1, observer.Counts[postureCritical], "counts only cover what the user can see")
	assert.Equal(t, 0, observer.ByCategory[postureKindHost][postureLow])
	require.Len(t, observer.Projects, 1)
	assert.Equal(t, postureScore([]postureScoreItem{{RuleID: "PH-001", Severity: postureCritical}}), observer.Projects[0].Score, "a project score only reflects visible containers")

	health := summary(healthClaims)
	require.NotNil(t, health.Score, "the system-health permission includes the global score")
	assert.True(t, health.HostVisible)
	assert.Equal(t, 1, health.Counts[postureCritical], "but not other people's containers")
	assert.Equal(t, 1, health.ByCategory[postureKindHost][postureLow])

	stale := summary(staleAdmin)
	assert.Nil(t, stale.Score, "a stale admin token does not unlock the score")
}

func TestPostureAPI_SummaryChangesSincePreviousEvaluation(t *testing.T) {
	eng, d := postureScenario(t)

	setPath(d.containers["web"], "HostConfig.Privileged", false)
	setPath(d.containers["db"], "HostConfig.Privileged", true)
	d.add("cache", "redis:7.2", func(m map[string]interface{}) { setPath(m, "Config.User", "") })
	eng.now = func() time.Time { return postureNow.Add(15 * time.Minute) }
	_, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)

	changes := func(claims *UserClaims) postureChangesView {
		rec := postureREST(t, handleGETPostureSummary(eng), http.MethodGet, "/posture/summary", "", claims, "")
		var s postureSummaryView
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &s))
		return s.Changes
	}
	describe := func(cs []postureChangeView) []string {
		var out []string
		for _, c := range cs {
			out = append(out, c.RuleID+"@"+c.Subject)
		}
		sort.Strings(out)
		return out
	}

	admin := changes(adminClaims)
	assert.False(t, admin.Baseline)
	require.NotNil(t, admin.Since)
	assert.Equal(t, []string{"PH-001@db", "PH-004@cache", "PH-027@redis:7.2"}, describe(admin.New))
	assert.Equal(t, []string{"PH-001@web"}, describe(admin.Resolved))
	assert.Equal(t, 3, admin.NewTotal)

	observer := changes(observerClaims)
	assert.Empty(t, observer.New, "findings about containers the user cannot see are not announced")
	assert.Equal(t, []string{"PH-001@web"}, describe(observer.Resolved))

	rec := postureREST(t, handleGETPostureSummary(eng), http.MethodGet, "/posture/summary", "", adminClaims, "")
	var s postureSummaryView
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &s))
	require.Len(t, s.Trend, 2)
	require.NotNil(t, s.Delta)
	assert.Equal(t, s.Trend[1].Score-s.Trend[0].Score, *s.Delta)
}

func TestPostureAPI_SummaryNamesRemoteContainersItDidNotEvaluate(t *testing.T) {
	eng, _ := postureScenario(t)
	LighthouseMode = "hub"
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers["edge-1"] = []map[string]interface{}{
		{"ID": "r1", "Names": []interface{}{"/web"}, "Image": "nginx", "State": "running"},
		{"ID": "r2", "Names": []interface{}{"/billing"}, "Image": "billing:1", "State": "running"},
		{"ID": "r3", "Names": []interface{}{"/lighthouse"}, "Image": "lighthouse:latest", "State": "running"},
	}
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeContainers, "edge-1")
		cluster.GlobalHub.Unlock()
	})

	remote := func(claims *UserClaims) int {
		rec := postureREST(t, handleGETPostureSummary(eng), http.MethodGet, "/posture/summary", "", claims, "")
		var s postureSummaryView
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &s))
		assert.Equal(t, "hub", s.Scope.Mode)
		return s.Scope.RemoteContainers
	}
	assert.Equal(t, 3, remote(adminClaims), "the UI says how many remote containers are not covered")
	assert.Equal(t, 1, remote(observerClaims), "and only counts the ones the user could see")
}

func TestPostureAPI_RulesCatalogue(t *testing.T) {
	setupPostureDB(t)
	rec := postureREST(t, handleGETPostureRules(), http.MethodGet, "/posture/rules", "", observerClaims, "")
	require.Equal(t, http.StatusOK, rec.Code)
	var rules []PostureRuleView
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rules))
	assert.Len(t, rules, len(postureRules))
	assert.Equal(t, "PH-001", rules[0].ID)
	byID := map[string]PostureRuleView{}
	for _, r := range rules {
		byID[r.ID] = r
		assert.NotEmpty(t, r.Remediation, r.ID)
	}
	assert.True(t, byID["PH-008"].HasFix)
	assert.False(t, byID["PH-019"].HasFix)
}

func TestPostureAPI_Scan(t *testing.T) {
	eng, d := postureScenario(t)
	eng.lastRun.Store(0)
	scan := handlePOSTPostureScan(eng)

	rec := postureREST(t, scan, http.MethodPost, "/posture/scan", "", observerClaims, "")
	assert.Equal(t, http.StatusForbidden, rec.Code, "scanning needs administrator or system-health access")
	var denied db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "POSTURE_SCAN", "Forbidden").First(&denied).Error, "the refusal is audited")
	assert.Equal(t, "observer", denied.Username)
	assert.Equal(t, http.StatusForbidden, postureREST(t, scan, http.MethodPost, "/posture/scan", "", starterClaims, "").Code)
	assert.Equal(t, http.StatusForbidden, postureREST(t, scan, http.MethodPost, "/posture/scan", "", staleAdmin, "").Code, "a stale admin token cannot scan")

	d.add("late", "busybox:1.36", func(m map[string]interface{}) { setPath(m, "HostConfig.Privileged", true) })
	rec = postureREST(t, scan, http.MethodPost, "/posture/scan", "", healthClaims, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var ev PostureEvaluation
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &ev))
	assert.Equal(t, 4, ev.Containers)
	assert.Contains(t, openIDs(t, "late"), "PH-001")
	var ok db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "POSTURE_SCAN", "Success").First(&ok).Error)
	assert.Equal(t, "health", ok.Username)

	rec = postureREST(t, scan, http.MethodPost, "/posture/scan", "", adminClaims, "")
	assert.Equal(t, http.StatusTooManyRequests, rec.Code, "scans are debounced")
	assert.NotEmpty(t, rec.Header().Get("Retry-After"))

	eng.now = func() time.Time { return postureNow.Add(2 * postureScanDebounce) }
	assert.Equal(t, http.StatusOK, postureREST(t, scan, http.MethodPost, "/posture/scan", "", adminClaims, "").Code)

	eng.now = func() time.Time { return postureNow.Add(10 * postureScanDebounce) }
	eng.run.Lock()
	rec = postureREST(t, scan, http.MethodPost, "/posture/scan", "", adminClaims, "")
	eng.run.Unlock()
	assert.Equal(t, http.StatusConflict, rec.Code, "a scan already in progress is not queued behind")

	eng.now = func() time.Time { return postureNow.Add(20 * postureScanDebounce) }
	d.infoFails = true
	rec = postureREST(t, scan, http.MethodPost, "/posture/scan", "", adminClaims, "")
	assert.Equal(t, http.StatusBadGateway, rec.Code)
	assert.NotContains(t, rec.Body.String(), "daemon unavailable", "internal error text stays out of the response")

	assert.Equal(t, http.StatusServiceUnavailable, postureREST(t, handlePOSTPostureScan(newPostureEngine(nil)), http.MethodPost, "/posture/scan", "", adminClaims, "").Code)
}

func TestPostureAPI_NoSecretValuesInAnyResponse(t *testing.T) {
	eng, _ := postureScenario(t)
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"findings": postureREST(t, handleGETPostureFindings(), http.MethodGet, "/posture/findings?status=all&limit=500", "", adminClaims, ""),
		"summary":  postureREST(t, handleGETPostureSummary(eng), http.MethodGet, "/posture/summary", "", adminClaims, ""),
		"rules":    postureREST(t, handleGETPostureRules(), http.MethodGet, "/posture/rules", "", adminClaims, ""),
	} {
		assert.Equal(t, http.StatusOK, rec.Code, name)
		assert.NotContains(t, rec.Body.String(), "hunter2", name)
		assert.NotContains(t, rec.Body.String(), "supersecret", name)
	}
	_, admin := listFindings(t, "/posture/findings?subject=db", adminClaims)
	var names string
	for _, f := range admin.Findings {
		names += f.Detail
	}
	assert.Contains(t, names, "POSTGRES_PASSWORD", "the finding says which variable, never what it holds")
}

func openFindingID(t *testing.T, rule, subject string) string {
	t.Helper()
	return jsonNumber(oneFinding(t, rule, subject).ID)
}

func jsonNumber(id uint) string {
	b, _ := json.Marshal(id)
	return string(b)
}

func TestPostureAPI_AcceptIsAdminOnlyAndValidated(t *testing.T) {
	postureScenario(t)
	accept := handlePOSTPostureAccept()
	id := openFindingID(t, "PH-001", "web")

	// Everyone but an administrator is refused, whatever else they may do.
	for name, claims := range map[string]*UserClaims{"observer": observerClaims, "starter": starterClaims, "health": healthClaims, "stale admin token": staleAdmin} {
		rec := postureREST(t, accept, http.MethodPost, "/x", `{"reason":"because","days":5}`, claims, id)
		assert.Equal(t, http.StatusForbidden, rec.Code, name)
	}
	assert.Equal(t, postureStatusOpen, oneFinding(t, "PH-001", "web").Status)
	var forbidden db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "POSTURE_ACCEPT", "Forbidden").First(&forbidden).Error, "refusals are audited")

	// Hostile or malformed input.
	for name, tc := range map[string]struct {
		id, body string
		want     int
	}{
		"non-numeric id":      {"abc", `{"reason":"r","days":5}`, http.StatusBadRequest},
		"zero id":             {"0", `{"reason":"r","days":5}`, http.StatusBadRequest},
		"negative id":         {"-1", `{"reason":"r","days":5}`, http.StatusBadRequest},
		"sql in the id":       {"1 OR 1=1", `{"reason":"r","days":5}`, http.StatusBadRequest},
		"id overflow":         {"99999999999999999999", `{"reason":"r","days":5}`, http.StatusBadRequest},
		"unknown finding":     {"424242", `{"reason":"r","days":5}`, http.StatusNotFound},
		"empty reason":        {id, `{"reason":"","days":5}`, http.StatusBadRequest},
		"blank reason":        {id, `{"reason":"   ","days":5}`, http.StatusBadRequest},
		"missing reason":      {id, `{"days":5}`, http.StatusBadRequest},
		"reason too long":     {id, `{"reason":"` + strings.Repeat("x", 501) + `","days":5}`, http.StatusBadRequest},
		"control characters":  {id, `{"reason":"a\u0000b","days":5}`, http.StatusBadRequest},
		"more than 90 days":   {id, `{"reason":"r","days":91}`, http.StatusBadRequest},
		"negative days":       {id, `{"reason":"r","days":-5}`, http.StatusBadRequest},
		"days as text":        {id, `{"reason":"r","days":"5"}`, http.StatusBadRequest},
		"not json":            {id, `reason=r`, http.StatusBadRequest},
		"oversized body":      {id, `{"reason":"r","days":5,"pad":"` + strings.Repeat("x", 20000) + `"}`, http.StatusRequestEntityTooLarge},
		"unicode reason fits": {id, `{"reason":"` + strings.Repeat("é", 500) + `","days":5}`, http.StatusOK},
	} {
		rec := postureREST(t, accept, http.MethodPost, "/x", tc.body, adminClaims, tc.id)
		assert.Equal(t, tc.want, rec.Code, name+": "+rec.Body.String())
		if tc.want == http.StatusOK {
			_, err := postureUnaccept(oneFinding(t, "PH-001", "web").ID) // leave it open for the next case
			require.NoError(t, err)
		}
	}
}

func TestPostureAPI_AcceptLifecycleAuditAndAttention(t *testing.T) {
	postureScenario(t)
	accept, unaccept := handlePOSTPostureAccept(), handlePOSTPostureUnaccept()
	id := openFindingID(t, "PH-001", "web")
	require.Len(t, attentionItems(t, "item_key = ? AND status = ?", "posture:PH-001:web", AttentionOpen), 1)

	rec := postureREST(t, accept, http.MethodPost, "/x", `{"reason":"GPU workload needs it","days":14}`, adminClaims, id)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var view PostureFindingView
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &view))
	assert.Equal(t, postureStatusAccepted, view.Status)
	assert.Equal(t, "admin", view.AcceptedBy)
	assert.Equal(t, "GPU workload needs it", view.AcceptedReason)
	require.NotNil(t, view.AcceptedUntil)
	assert.InDelta(t, 14*24, time.Until(*view.AcceptedUntil).Hours(), 1)

	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "POSTURE_ACCEPT", "Success").First(&audit).Error)
	assert.Equal(t, "Posture:PH-001:web", audit.Resource)
	assert.Contains(t, audit.Message, "GPU workload needs it")
	assert.Empty(t, attentionItems(t, "item_key = ? AND status = ?", "posture:PH-001:web", AttentionOpen), "an accepted risk leaves the inbox")

	// Replaying the request does not overwrite the first acceptance.
	rec = postureREST(t, accept, http.MethodPost, "/x", `{"reason":"someone else","days":90}`, adminClaims, id)
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Equal(t, "GPU workload needs it", oneFinding(t, "PH-001", "web").AcceptedReason)

	// The default listing no longer shows it, the accepted listing does, and the summary counts it apart.
	_, open := listFindings(t, "/posture/findings?subject=web", adminClaims)
	for _, f := range open.Findings {
		assert.NotEqual(t, "PH-001", f.RuleID)
	}
	_, accepted := listFindings(t, "/posture/findings?status=accepted", adminClaims)
	require.Len(t, accepted.Findings, 1)
	assert.Equal(t, "PH-001", accepted.Findings[0].RuleID)

	// Reopening is admin-only and brings the attention item back.
	assert.Equal(t, http.StatusForbidden, postureREST(t, unaccept, http.MethodPost, "/x", "", starterClaims, id).Code)
	assert.Equal(t, http.StatusBadRequest, postureREST(t, unaccept, http.MethodPost, "/x", "", adminClaims, "nope").Code)
	assert.Equal(t, http.StatusNotFound, postureREST(t, unaccept, http.MethodPost, "/x", "", adminClaims, "424242").Code)
	rec = postureREST(t, unaccept, http.MethodPost, "/x", "", adminClaims, id)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, postureStatusOpen, oneFinding(t, "PH-001", "web").Status)
	assert.Len(t, attentionItems(t, "item_key = ? AND status = ?", "posture:PH-001:web", AttentionOpen), 1)
	assert.Equal(t, http.StatusConflict, postureREST(t, unaccept, http.MethodPost, "/x", "", adminClaims, id).Code, "only accepted findings can be reopened")
	var reopened db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "POSTURE_UNACCEPT", "Success").First(&reopened).Error)
}

func TestPostureAPI_AcceptedFindingsExpireOnRead(t *testing.T) {
	postureScenario(t)
	id := openFindingID(t, "PH-004", "db")
	rec := postureREST(t, handlePOSTPostureAccept(), http.MethodPost, "/x", `{"reason":"legacy image","days":1}`, adminClaims, id)
	require.Equal(t, http.StatusOK, rec.Code)

	// Wind the clock forward by editing the stored expiry into the past.
	require.NoError(t, db.GormDB.Model(&PostureFinding{}).Where("rule_id = ? AND subject = ?", "PH-004", "db").Update("accepted_until", time.Now().Add(-time.Hour)).Error)
	_, open := listFindings(t, "/posture/findings?subject=db", adminClaims)
	var rules []string
	for _, f := range open.Findings {
		rules = append(rules, f.RuleID)
	}
	assert.Contains(t, rules, "PH-004", "an expired acceptance is open again")
	_, accepted := listFindings(t, "/posture/findings?status=accepted", adminClaims)
	assert.Empty(t, accepted.Findings)
}

func TestPostureAPI_AcceptingAHiddenContainersFindingIsAnAdminDecision(t *testing.T) {
	postureScenario(t)
	// The platform container's finding is visible to, and acceptable by, administrators only.
	id := openFindingID(t, "PH-002", "lighthouse")
	assert.Equal(t, http.StatusForbidden, postureREST(t, handlePOSTPostureAccept(), http.MethodPost, "/x", `{"reason":"r","days":5}`, observerClaims, id).Code)
	assert.Equal(t, http.StatusOK, postureREST(t, handlePOSTPostureAccept(), http.MethodPost, "/x", `{"reason":"LightHouse needs the Docker API","days":90}`, adminClaims, id).Code)
}
