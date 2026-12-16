package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

// crashFixture is a database with reports for visible and hidden containers.
type crashFixture struct {
	web, web2, dbase, platform, platformImg, excluded uint
}

func crashAPIEnv(t *testing.T) crashFixture {
	t.Helper()
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	excludedContainerNames = []string{"secret-internal"}
	prevMode := LighthouseMode
	prevNode := NodeID
	LighthouseMode, NodeID = "standalone", "node-a"
	t.Cleanup(func() { LighthouseMode, NodeID = prevMode, prevNode })

	var f crashFixture
	f.web = seedAPIReport(t, "web", "nginx:alpine", func(r *CrashReport) {
		r.ContainerID = "3f4a9c1b2d3e5f60718293a4b5c6d7e8f9011223344556677889900aabbccdd"
		r.Reason = crashReasonOOM
		r.ExitCode = 137
		r.Signal = "SIGKILL"
		r.OOMKilled = true
		r.Title = "Out of memory: the kernel killed the container"
		r.Logs = "2026-06-10T11:59:59Z fatal: out of memory\n"
		r.SamplesJSON = `[{"t":"2026-06-10T11:58:00Z","cpu":12.5,"memory":1048576}]`
		r.EnvKeysJSON = `["API_KEY","PATH"]`
		r.LabelsJSON = `{"com.docker.compose.project":"shop"}`
		r.HealthJSON = `{"status":"unhealthy","failing_streak":3,"log":[]}`
		r.RecentChangesJSON = `[{"time":"2026-06-10T11:50:00Z","kind":"audit","action":"RESOURCE_TUNING","actor":"alice","summary":"Container:web"}]`
		r.ExplanationJSON = `{"title":"Out of memory: the kernel killed the container","summary":"It ran out of memory.","steps":["Raise the limit","Find the leak"]}`
		r.MemoryLimit = 256 << 20
		r.LoopCount = 1
	})
	f.dbase = seedAPIReport(t, "db", "postgres:16", nil)
	f.web2 = seedAPIReport(t, "web", "nginx:alpine", func(r *CrashReport) { r.ExitCode = 1; r.Title = "second" })
	f.platform = seedAPIReport(t, "lighthouse", "lighthouse:latest", nil)
	f.platformImg = seedAPIReport(t, "ui", "ghcr.io/acme/lighthouse:1.0", nil)
	f.excluded = seedAPIReport(t, "secret-internal", "alpine:3", nil)
	return f
}

var seededReportCount int

func seedAPIReport(t *testing.T, name, image string, mod func(*CrashReport)) uint {
	t.Helper()
	seededReportCount++
	r := CrashReport{
		CreatedAt: time.Now().Add(time.Duration(seededReportCount) * time.Second), NodeID: "node-a", ContainerID: "id-" + name + strconv.Itoa(seededReportCount),
		ContainerName: name, Image: image, Reason: crashReasonExit, ExitCode: 1, Title: "title of " + name,
		ExplanationJSON: `{"title":"title","summary":"summary","steps":["a","b"]}`,
	}
	if mod != nil {
		mod(&r)
	}
	require.NoError(t, db.GormDB.Create(&r).Error)
	return r.ID
}

func claimsFor(id int, admin bool) *UserClaims {
	return &UserClaims{ID: id, Username: "u" + strconv.Itoa(id), IsAdmin: admin, IsActive: true}
}

func crashCall(t *testing.T, h echo.HandlerFunc, method, target string, claims *UserClaims, params map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	e := echo.New()
	rec := httptest.NewRecorder()
	c := e.NewContext(httptest.NewRequest(method, target, nil), rec)
	if claims != nil {
		mockClaimsContext(c, claims)
	}
	var names, values []string
	for k, v := range params {
		names, values = append(names, k), append(values, v)
	}
	c.SetParamNames(names...)
	c.SetParamValues(values...)
	require.NoError(t, h(c))
	return rec
}

func decodeList(t *testing.T, rec *httptest.ResponseRecorder) crashListResponse {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp crashListResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp
}

func listedNames(resp crashListResponse) []string {
	names := []string{}
	for _, r := range resp.Reports {
		names = append(names, r.ContainerName)
	}
	return names
}

func listedIDs(resp crashListResponse) []uint {
	ids := []uint{}
	for _, r := range resp.Reports {
		ids = append(ids, r.ID)
	}
	return ids
}

func TestCrashAPI_EveryEndpointNeedsAuthentication(t *testing.T) {
	f := crashAPIEnv(t)
	id := strconv.Itoa(int(f.web))
	endpoints := []struct {
		name   string
		h      echo.HandlerFunc
		method string
		target string
		params map[string]string
	}{
		{"list", handleGETCrashes(), http.MethodGet, "/api/crashes", nil},
		{"detail", handleGETCrash(), http.MethodGet, "/api/crashes/" + id, map[string]string{"id": id}},
		{"container list", handleGETContainerCrashes(), http.MethodGet, "/api/containers/web/crashes", map[string]string{"id": "web"}},
		{"delete", handleDELETECrash(), http.MethodDelete, "/api/crashes/" + id, map[string]string{"id": id}},
	}
	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			rec := crashCall(t, ep.h, ep.method, ep.target, nil, ep.params)
			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			assert.NotContains(t, rec.Body.String(), "nginx")

			// a deactivated account and an unknown account are refused, whatever the token claims
			for _, uid := range []int{mcpDeactivated, mcpUnknown} {
				rec = crashCall(t, ep.h, ep.method, ep.target, claimsFor(uid, true), ep.params)
				assert.Equal(t, http.StatusForbidden, rec.Code, "user %d", uid)
			}
		})
	}
	assert.EqualValues(t, 6, countAllReports(t), "nothing was deleted along the way")
}

func countAllReports(t *testing.T) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(&CrashReport{}).Count(&n).Error)
	return n
}

func TestCrashAPI_ListIsFilteredByVisibility(t *testing.T) {
	crashAPIEnv(t)

	admin := decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes", claimsFor(mcpAdmin, true), nil))
	assert.ElementsMatch(t, []string{"web", "web", "db", "lighthouse", "ui", "secret-internal"}, listedNames(admin), "administrators see everything, like the rest of the UI")

	observer := decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes", claimsFor(mcpObserver, false), nil))
	assert.Equal(t, []string{"web", "web"}, listedNames(observer), "a restricted user only sees containers matching their pattern")
	assert.False(t, observer.HasMore)

	// A non-restricted, non-admin user matches every pattern but still never sees
	// the platform container or excluded containers.
	require.NoError(t, db.GormDB.Create(&db.User{ID: 77, Username: "broad", Email: "broad@t", IsActive: true}).Error)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", 77).Update("is_restricted_access", false).Error) // Create would turn false back into the column default
	patternGeneration.Add(1)
	broad := decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes", claimsFor(77, false), nil))
	assert.ElementsMatch(t, []string{"web", "web", "db"}, listedNames(broad))
}

func TestCrashAPI_TheDatabaseDecidesNotTheTokenClaims(t *testing.T) {
	f := crashAPIEnv(t)
	// The token claims administrator rights; the live account is a restricted observer.
	overPrivileged := claimsFor(mcpObserver, true)

	list := decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes", overPrivileged, nil))
	assert.Equal(t, []string{"web", "web"}, listedNames(list))

	rec := crashCall(t, handleGETCrash(), http.MethodGet, "/", overPrivileged, map[string]string{"id": strconv.Itoa(int(f.dbase))})
	assert.Equal(t, http.StatusNotFound, rec.Code)

	rec = crashCall(t, handleDELETECrash(), http.MethodDelete, "/", overPrivileged, map[string]string{"id": strconv.Itoa(int(f.web))})
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.EqualValues(t, 6, countAllReports(t))

	// and the other way round: demoting an admin takes effect at once
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpAdmin).Update("is_admin", false).Error)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpAdmin).Updates(map[string]interface{}{"is_restricted_access": true, "allowed_containers": "^db$"}).Error)
	patternGeneration.Add(1)
	demoted := decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes", claimsFor(mcpAdmin, true), nil))
	assert.Equal(t, []string{"db"}, listedNames(demoted))
}

func TestCrashAPI_DetailIsFullForVisibleAndNotFoundForHidden(t *testing.T) {
	f := crashAPIEnv(t)
	get := func(claims *UserClaims, id uint) *httptest.ResponseRecorder {
		return crashCall(t, handleGETCrash(), http.MethodGet, "/api/crashes/"+strconv.Itoa(int(id)), claims, map[string]string{"id": strconv.Itoa(int(id))})
	}
	observer := claimsFor(mcpObserver, false)

	rec := get(observer, f.web)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	var detail crashDetailView
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &detail))
	assert.Equal(t, f.web, detail.ID)
	assert.Equal(t, "web", detail.ContainerName)
	assert.True(t, detail.OOMKilled)
	assert.Equal(t, "SIGKILL", detail.Signal)
	assert.Contains(t, detail.Logs, "out of memory")
	assert.Equal(t, []string{"API_KEY", "PATH"}, detail.EnvKeys)
	require.Len(t, detail.Samples, 1)
	assert.EqualValues(t, 1048576, detail.Samples[0].Memory)
	require.NotNil(t, detail.Health)
	assert.Equal(t, 3, detail.Health.FailingStreak)
	require.Len(t, detail.RecentChanges, 1)
	assert.Equal(t, "RESOURCE_TUNING", detail.RecentChanges[0].Action)
	assert.Empty(t, detail.RecentChanges[0].Actor, "the audit log is an administrators' record: users do not learn who acted")
	assert.Equal(t, []string{"Raise the limit", "Find the leak"}, detail.Explanation.Steps)
	assert.Equal(t, "shop", detail.Labels["com.docker.compose.project"])
	assert.EqualValues(t, 256<<20, detail.MemoryLimit)

	var raw map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	assert.NotContains(t, raw, "env", "environment values are never exposed")
	assert.NotContains(t, raw, "samples_json", "storage columns are not part of the API")

	// hidden reports are indistinguishable from reports that do not exist
	missing := get(observer, 999999)
	assert.Equal(t, http.StatusNotFound, missing.Code)
	for name, id := range map[string]uint{"another container": f.dbase, "platform container": f.platform, "platform container by image": f.platformImg, "excluded container": f.excluded} {
		hidden := get(observer, id)
		assert.Equal(t, http.StatusNotFound, hidden.Code, name)
		assert.Equal(t, missing.Body.String(), hidden.Body.String(), "%s: same answer as for a missing report", name)
	}

	// administrators open the platform container's report from the UI and see who acted
	adminView := get(claimsFor(mcpAdmin, true), f.platform)
	assert.Equal(t, http.StatusOK, adminView.Code)
	assert.Equal(t, http.StatusOK, get(claimsFor(mcpAdmin, true), f.excluded).Code)
	var adminDetail crashDetailView
	adminWeb := get(claimsFor(mcpAdmin, true), f.web)
	require.Equal(t, http.StatusOK, adminWeb.Code)
	require.NoError(t, json.Unmarshal(adminWeb.Body.Bytes(), &adminDetail))
	require.Len(t, adminDetail.RecentChanges, 1)
	assert.Equal(t, "alice", adminDetail.RecentChanges[0].Actor)
}

func TestCrashAPI_MalformedIdsAreRejected(t *testing.T) {
	crashAPIEnv(t)
	for _, bad := range []string{"abc", "0", "-1", "1.5", "1e3", "99999999999999999999", "4294967296", "1 OR 1=1", "1;DROP TABLE crash_reports", "' OR '1'='1", "%00", " 7", ""} {
		for name, h := range map[string]echo.HandlerFunc{"detail": handleGETCrash(), "delete": handleDELETECrash()} {
			method := http.MethodGet
			if name == "delete" {
				method = http.MethodDelete
			}
			rec := crashCall(t, h, method, "/api/crashes/x", claimsFor(mcpAdmin, true), map[string]string{"id": bad})
			assert.Equal(t, http.StatusBadRequest, rec.Code, "%s id %q", name, bad)
		}
	}
	assert.EqualValues(t, 6, countAllReports(t), "no hostile id may delete anything")
}

func TestCrashAPI_ListQueryValidation(t *testing.T) {
	crashAPIEnv(t)
	admin := claimsFor(mcpAdmin, true)
	list := func(query string) *httptest.ResponseRecorder {
		return crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes?"+query, admin, nil)
	}
	for _, bad := range []string{
		"limit=abc", "limit=0", "limit=-3", "limit=1.5", "limit=",
		"before_id=abc", "before_id=0", "before_id=-1", "before_id=99999999999999999999",
		"container=web%27%20OR%201%3D1--", "container=%2E%2E%2Fetc", "container=a%20b", "container=-web",
	} {
		if bad == "limit=" { // an empty value means "not given"
			assert.Equal(t, http.StatusOK, list(bad).Code, bad)
			continue
		}
		assert.Equal(t, http.StatusBadRequest, list(bad).Code, bad)
	}
	assert.Equal(t, http.StatusBadRequest, list("container="+strings.Repeat("a", 256)).Code, "overlong names")

	resp := decodeList(t, list("limit=100000"))
	assert.Len(t, resp.Reports, 6, "an oversized limit is clamped, not rejected")
	resp = decodeList(t, list("limit=2"))
	assert.Len(t, resp.Reports, 2)
	assert.True(t, resp.HasMore)
}

func TestCrashAPI_PaginationNeverLeaksHiddenReports(t *testing.T) {
	crashAPIEnv(t)
	// Interleave visible and hidden reports so that every page of the
	// restricted user's view is surrounded by reports they must not see.
	for i := 0; i < 30; i++ {
		name := "web"
		if i%2 == 1 {
			name = "db"
		}
		seedAPIReport(t, name, "img", nil)
	}
	observer := claimsFor(mcpObserver, false)

	var seen []uint
	before := ""
	for pages := 0; pages < 50; pages++ {
		target := "/api/crashes?limit=4"
		if before != "" {
			target += "&before_id=" + before
		}
		resp := decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, target, observer, nil))
		for _, name := range listedNames(resp) {
			assert.Equal(t, "web", name, "a hidden container's report slipped into a page")
		}
		seen = append(seen, listedIDs(resp)...)
		if !resp.HasMore {
			assert.Zero(t, resp.NextBeforeID)
			break
		}
		require.Len(t, resp.Reports, 4, "a page is full whenever more follow")
		require.NotZero(t, resp.NextBeforeID)
		assert.Equal(t, resp.Reports[3].ID, resp.NextBeforeID, "paging continues from the last report the caller was shown")
		before = strconv.Itoa(int(resp.NextBeforeID))
	}
	assert.Len(t, seen, 15+2, "all visible reports (15 new + 2 fixtures), each exactly once")
	unique := map[uint]bool{}
	for _, id := range seen {
		assert.False(t, unique[id], "report %d listed twice", id)
		unique[id] = true
	}
	for i := 1; i < len(seen); i++ {
		assert.Greater(t, seen[i-1], seen[i], "newest first")
	}

	// the administrator's pages cover everything
	admin := decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes?limit=200", claimsFor(mcpAdmin, true), nil))
	assert.Len(t, admin.Reports, 36)
}

func TestCrashAPI_ContainerFilters(t *testing.T) {
	f := crashAPIEnv(t)
	observer := claimsFor(mcpObserver, false)
	admin := claimsFor(mcpAdmin, true)

	byName := decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes?container=web", observer, nil))
	assert.Equal(t, []uint{f.web2, f.web}, listedIDs(byName))

	byID := decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes?container=3f4a9c1b2d3e", observer, nil))
	assert.Equal(t, []uint{f.web}, listedIDs(byID), "a short container id finds its reports")

	hidden := decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes?container=db", observer, nil))
	assert.Empty(t, hidden.Reports, "filtering by a hidden container reveals nothing")
	assert.NotNil(t, hidden.Reports, "and answers like a container without reports")
	unknown := decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes?container=no-such-container", observer, nil))
	assert.Equal(t, hidden, unknown)

	adminDB := decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes?container=db", admin, nil))
	assert.Equal(t, []uint{f.dbase}, listedIDs(adminDB))
}

func TestCrashAPI_ContainerEndpoint(t *testing.T) {
	f := crashAPIEnv(t)
	seedAPIReport(t, "web.1", "nginx:alpine", nil)
	get := func(claims *UserClaims, ref string) *httptest.ResponseRecorder {
		return crashCall(t, handleGETContainerCrashes(), http.MethodGet, "/api/containers/"+ref+"/crashes", claims, map[string]string{"id": ref})
	}
	observer := claimsFor(mcpObserver, false)

	assert.Equal(t, []uint{f.web2, f.web}, listedIDs(decodeList(t, get(observer, "web"))))
	assert.Equal(t, []uint{f.web}, listedIDs(decodeList(t, get(observer, "3f4a9c1b2d3e5f60718293a4b5c6d7e8"))), "by (long) id")
	assert.Empty(t, decodeList(t, get(observer, "web.1")).Reports, "names with dots are valid but this user may not see that container")
	assert.Equal(t, 1, len(decodeList(t, get(claimsFor(mcpAdmin, true), "web.1")).Reports))
	assert.Empty(t, decodeList(t, get(observer, "db")).Reports)
	assert.Empty(t, decodeList(t, get(observer, "lighthouse")).Reports)
	assert.Empty(t, decodeList(t, get(observer, "secret-internal")).Reports)
	assert.Equal(t, http.StatusBadRequest, get(observer, "../etc/passwd").Code)
	assert.Equal(t, http.StatusBadRequest, get(observer, "web;rm").Code)

	// an administrator may look at the platform container's history
	assert.Equal(t, []uint{f.platform}, listedIDs(decodeList(t, get(claimsFor(mcpAdmin, true), "lighthouse"))))
}

func TestCrashAPI_ScopeStatesWhatIsCovered(t *testing.T) {
	crashAPIEnv(t)
	admin := claimsFor(mcpAdmin, true)

	resp := decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes", admin, nil))
	assert.Equal(t, "standalone", resp.Scope.Mode)
	assert.Equal(t, "node-a", resp.Scope.NodeID)
	assert.False(t, resp.Scope.RemoteNodesIncluded)
	assert.Empty(t, resp.Scope.Note)

	LighthouseMode = "hub"
	resp = decodeList(t, crashCall(t, handleGETCrashes(), http.MethodGet, "/api/crashes", admin, nil))
	assert.Equal(t, "hub", resp.Scope.Mode)
	assert.False(t, resp.Scope.RemoteNodesIncluded, "spoke containers are not covered and the API says so")
	assert.Contains(t, resp.Scope.Note, "remote nodes are not collected")
}

func TestCrashAPI_DeleteIsAdminOnlyAndAudited(t *testing.T) {
	f := crashAPIEnv(t)
	del := func(claims *UserClaims, id string) *httptest.ResponseRecorder {
		return crashCall(t, handleDELETECrash(), http.MethodDelete, "/api/crashes/"+id, claims, map[string]string{"id": id})
	}
	id := strconv.Itoa(int(f.web))

	rec := del(claimsFor(mcpObserver, false), id)
	assert.Equal(t, http.StatusForbidden, rec.Code, "even the owner of a visible container may not delete")
	rec = del(claimsFor(mcpObserver, false), strconv.Itoa(int(f.dbase)))
	assert.Equal(t, http.StatusForbidden, rec.Code, "the answer does not depend on the report")
	assert.EqualValues(t, 6, countAllReports(t))

	rec = del(claimsFor(mcpAdmin, true), id)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.EqualValues(t, 5, countAllReports(t))
	var gone int64
	db.GormDB.Model(&CrashReport{}).Where("id = ?", f.web).Count(&gone)
	assert.Zero(t, gone)

	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "CRASH_REPORT_DELETE").First(&audit).Error)
	assert.Equal(t, uint(mcpAdmin), audit.UserID)
	assert.Equal(t, "Container:web", audit.Resource)
	assert.Equal(t, "Success", audit.Status)

	rec = del(claimsFor(mcpAdmin, true), id)
	assert.Equal(t, http.StatusNotFound, rec.Code, "a replayed delete finds nothing")
	assert.EqualValues(t, 5, countAllReports(t))

	var audits int64
	db.GormDB.Model(&db.AuditLog{}).Where("action = ?", "CRASH_REPORT_DELETE").Count(&audits)
	assert.EqualValues(t, 1, audits, "only the real deletion was audited")
}

func TestCrashAPI_ThroughTheRouter(t *testing.T) {
	f := crashAPIEnv(t)
	serve := func(claims *UserClaims, method, target string) *httptest.ResponseRecorder {
		e, g, _, _ := setupEchoWithClaimsHelper(claims)
		registerCrashRoutes(g, nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
		return rec
	}
	admin := claimsFor(mcpAdmin, true)

	assert.Equal(t, http.StatusUnauthorized, serve(nil, http.MethodGet, "/api/crashes").Code)
	assert.Equal(t, http.StatusUnauthorized, serve(nil, http.MethodGet, "/api/containers/web/crashes").Code)
	assert.Equal(t, http.StatusUnauthorized, serve(nil, http.MethodDelete, "/api/crashes/1").Code)

	assert.Len(t, decodeList(t, serve(admin, http.MethodGet, "/api/crashes?limit=3")).Reports, 3)
	assert.Len(t, decodeList(t, serve(admin, http.MethodGet, "/api/containers/web/crashes")).Reports, 2)
	assert.Equal(t, http.StatusOK, serve(admin, http.MethodGet, "/api/crashes/"+strconv.Itoa(int(f.web))).Code)
	assert.Equal(t, http.StatusBadRequest, serve(admin, http.MethodGet, "/api/crashes/not-a-number").Code)
	assert.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, serve(admin, http.MethodPost, "/api/crashes").Code, "reports cannot be created through the API")
	assert.Equal(t, http.StatusOK, serve(admin, http.MethodDelete, "/api/crashes/"+strconv.Itoa(int(f.web))).Code)
	assert.Equal(t, http.StatusForbidden, serve(claimsFor(mcpObserver, false), http.MethodDelete, "/api/crashes/"+strconv.Itoa(int(f.web2))).Code)
}

func TestCrashViewer_CanSee(t *testing.T) {
	crashAPIEnv(t)
	rest := func(claims *UserClaims) crashViewer { return newCrashViewer(claims, true) }
	agent := func(claims *UserClaims) crashViewer { return newCrashViewer(claims, false) }
	admin := &UserClaims{ID: mcpAdmin, IsAdmin: true}
	observer := &UserClaims{ID: mcpObserver}

	tests := []struct {
		name         string
		viewer       crashViewer
		container    string
		image        string
		want, seeAll bool
	}{
		{"rest admin sees a normal container", rest(admin), "db", "postgres", true, true},
		{"rest admin sees the platform container", rest(admin), "lighthouse", "lighthouse:1", true, true},
		{"rest admin sees excluded containers", rest(admin), "secret-internal", "x", true, true},
		{"agent admin never sees the platform container", agent(admin), "lighthouse", "lighthouse:1", false, false},
		{"agent admin never sees a platform container found by image", agent(admin), "ui", "ghcr.io/x/lighthouse", false, false},
		{"agent admin sees excluded containers like the REST API", agent(admin), "secret-internal", "x", true, false},
		{"observer sees a matching container", rest(observer), "web", "nginx", true, false},
		{"observer does not see a non-matching container", rest(observer), "db", "postgres", false, false},
		{"observer never sees the platform container", rest(observer), "lighthouse", "lighthouse", false, false},
		{"pattern ^web$ does not match web-2", rest(observer), "web-2", "nginx", false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.viewer.canSee(tc.container, tc.image))
			assert.Equal(t, tc.seeAll, tc.viewer.seesAll())
		})
	}
}

// ─── MCP ──────────────────────────────────────────────────────────────────────

func callCrashMCP(t *testing.T, ctx context.Context, tool string, args map[string]interface{}) *mcp.CallToolResult {
	t.Helper()
	handler := mcpListCrashReportsHandler()
	if tool == "get_crash_report" {
		handler = mcpGetCrashReportHandler()
	}
	res, err := handler(ctx, mockMCPRequestWithMap(tool, args))
	require.NoError(t, err)
	require.NotNil(t, res)
	return res
}

func mcpListed(t *testing.T, ctx context.Context, args map[string]interface{}) crashListResponse {
	t.Helper()
	res := callCrashMCP(t, ctx, "list_crash_reports", args)
	require.False(t, res.IsError, resultText(res))
	var resp crashListResponse
	require.NoError(t, json.Unmarshal([]byte(resultText(res)), &resp))
	return resp
}

func TestCrashMCP_UnauthenticatedCallersAreRefused(t *testing.T) {
	f := crashAPIEnv(t)
	calls := []struct {
		tool string
		args map[string]interface{}
	}{
		{"list_crash_reports", nil},
		{"get_crash_report", map[string]interface{}{"id": float64(f.web)}},
	}
	for name, ctx := range map[string]context.Context{
		"no claims":        context.Background(),
		"unknown user":     mcpCtx(mcpUnknown),
		"deactivated user": mcpCtx(mcpDeactivated),
	} {
		for _, call := range calls {
			res := callCrashMCP(t, ctx, call.tool, call.args)
			assert.True(t, res.IsError, "%s / %s", name, call.tool)
			assert.Contains(t, resultText(res), "Unauthorized", "%s / %s", name, call.tool)
			assert.NotContains(t, resultText(res), "nginx")
			assert.NotContains(t, resultText(res), "out of memory")
		}
	}
}

func TestCrashMCP_AgentsSeeWhatTheirTokenOwnerMaySee(t *testing.T) {
	f := crashAPIEnv(t)

	observer := mcpListed(t, mcpCtx(mcpObserver), nil)
	assert.Equal(t, []string{"web", "web"}, listedNames(observer), "mcpCtx claims are over-privileged: the database record decides")

	admin := mcpListed(t, mcpCtx(mcpAdmin), nil)
	assert.ElementsMatch(t, []string{"web", "web", "db", "secret-internal"}, listedNames(admin), "agents never see the platform container, not even an administrator's")

	one := mcpListed(t, mcpCtx(mcpAdmin), map[string]interface{}{"limit": float64(1)})
	assert.Len(t, one.Reports, 1)
	assert.True(t, one.HasMore)
	assert.Len(t, mcpListed(t, mcpCtx(mcpAdmin), map[string]interface{}{"limit": "2"}).Reports, 2, "a limit given as text still works")
	assert.LessOrEqual(t, len(mcpListed(t, mcpCtx(mcpAdmin), map[string]interface{}{"limit": float64(100000)}).Reports), crashMCPMaxLimit)
	assert.Len(t, mcpListed(t, mcpCtx(mcpAdmin), map[string]interface{}{"limit": float64(-5)}).Reports, 4, "junk limits fall back to the default")

	byName := mcpListed(t, mcpCtx(mcpObserver), map[string]interface{}{"container": "web"})
	assert.Equal(t, []uint{f.web2, f.web}, listedIDs(byName))
	assert.Empty(t, mcpListed(t, mcpCtx(mcpObserver), map[string]interface{}{"container": "db"}).Reports)
	assert.Empty(t, mcpListed(t, mcpCtx(mcpAdmin), map[string]interface{}{"container": "lighthouse"}).Reports)

	res := callCrashMCP(t, mcpCtx(mcpAdmin), "list_crash_reports", map[string]interface{}{"container": "web'; DROP TABLE crash_reports;--"})
	assert.True(t, res.IsError)
	assert.Contains(t, resultText(res), "Invalid container")
	assert.EqualValues(t, 6, countAllReports(t))
}

func TestCrashMCP_GetReport(t *testing.T) {
	f := crashAPIEnv(t)
	get := func(uid int, id interface{}) *mcp.CallToolResult {
		return callCrashMCP(t, mcpCtx(uid), "get_crash_report", map[string]interface{}{"id": id})
	}

	res := get(mcpObserver, float64(f.web))
	require.False(t, res.IsError, resultText(res))
	var detail crashDetailView
	require.NoError(t, json.Unmarshal([]byte(resultText(res)), &detail))
	assert.Equal(t, "web", detail.ContainerName)
	assert.Contains(t, detail.Logs, "out of memory")
	assert.Equal(t, []string{"Raise the limit", "Find the leak"}, detail.Explanation.Steps)
	assert.Equal(t, []string{"API_KEY", "PATH"}, detail.EnvKeys)

	missing := get(mcpObserver, float64(999999))
	assert.True(t, missing.IsError)
	for name, id := range map[string]uint{"another container": f.dbase, "platform": f.platform, "platform by image": f.platformImg, "excluded": f.excluded} {
		hidden := get(mcpObserver, float64(id))
		assert.True(t, hidden.IsError, name)
		assert.Equal(t, resultText(missing), resultText(hidden), "%s: hidden looks like missing", name)
	}
	assert.True(t, get(mcpAdmin, float64(f.platform)).IsError, "agents never read the platform container's reports")
	assert.True(t, get(mcpAdmin, float64(f.platformImg)).IsError)
	assert.False(t, get(mcpAdmin, float64(f.excluded)).IsError)
	assert.False(t, get(mcpAdmin, float64(f.dbase)).IsError)

	for _, bad := range []interface{}{nil, float64(0), float64(-4), "abc", "", float64(1e12), true} {
		args := map[string]interface{}{}
		if bad != nil {
			args["id"] = bad
		}
		res := callCrashMCP(t, mcpCtx(mcpAdmin), "get_crash_report", args)
		assert.True(t, res.IsError, "id %v", bad)
	}
	assert.False(t, get(mcpAdmin, strconv.Itoa(int(f.web))).IsError, "an id given as text works")
}

func TestCrashMCP_LogsAreCappedForAgents(t *testing.T) {
	crashAPIEnv(t)
	big := strings.Repeat("0123456789abcdef\n", 7000) // ~119 KB, more than a report ever stores
	id := seedAPIReport(t, "web", "nginx:alpine", func(r *CrashReport) { r.Logs = big + "the last line\n" })

	res := callCrashMCP(t, mcpCtx(mcpObserver), "get_crash_report", map[string]interface{}{"id": float64(id)})
	require.False(t, res.IsError)
	var detail crashDetailView
	require.NoError(t, json.Unmarshal([]byte(resultText(res)), &detail))
	assert.LessOrEqual(t, len(detail.Logs), crashMCPMaxLogs)
	assert.True(t, detail.LogsTruncated)
	assert.True(t, strings.HasSuffix(detail.Logs, "the last line\n"), "the newest lines are kept")
}
