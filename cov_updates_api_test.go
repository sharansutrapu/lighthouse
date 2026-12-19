package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"lighthouse/db"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const (
	covUpdatesAnon     = 0 // updatesRequest attaches no claims for user id 0
	covUpdatesAdmin2   = 11
	covUpdatesNewDig   = "sha256:newwebdigest9999999999999999999999999999999999999999999999999999"
	covUpdatesOldDBDig = "sha256:olddbdigest"
)

func covUpdatesDo(t *testing.T, h *updatesDockerHarness, user int, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return updatesRequest(t, h.cli, user, method, path, body)
}

func covUpdatesJSON(t *testing.T, rec *httptest.ResponseRecorder, out interface{}) {
	t.Helper()
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), out), rec.Body.String())
}

func covUpdatesErr(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e map[string]string
	covUpdatesJSON(t, rec, &e)
	return e["error"]
}

func covUpdatesSeedAdmin2(t *testing.T) {
	t.Helper()
	require.NoError(t, db.GormDB.Create(&db.User{ID: covUpdatesAdmin2, Username: "admin2", Email: "admin2@t", IsAdmin: true, IsActive: true}).Error)
}

func covUpdatesCandidate(t *testing.T, c UpdateCandidate) UpdateCandidate {
	t.Helper()
	if c.NodeID == "" {
		c.NodeID = NodeID
	}
	if c.Image == "" {
		c.Image = "nginx:1.25"
	}
	if c.Status == "" {
		c.Status = updatesCandAvailable
	}
	if c.LastCheckedAt.IsZero() {
		c.LastCheckedAt = time.Now()
	}
	require.NoError(t, db.GormDB.Create(&c).Error)
	return c
}

func covUpdatesAuditCount(t *testing.T, action, resource, status string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("action = ? AND resource = ? AND status = ?", action, resource, status).Count(&n).Error)
	return n
}

// covUpdatesInstallEngine points the shared check engine at a fake registry
// and restores the previous engine and the full-check debounce afterwards.
func covUpdatesInstallEngine(t *testing.T, h *updatesDockerHarness) *int32 {
	t.Helper()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", updatesMediaOCIManifestV1)
		switch {
		case strings.Contains(r.URL.Path, "nginx"):
			w.Header().Set("Docker-Content-Digest", covUpdatesNewDig)
		case strings.Contains(r.URL.Path, "postgres"):
			w.Header().Set("Docker-Content-Digest", covUpdatesOldDBDig)
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	srvURL, _ := url.Parse(srv.URL)

	rc := newUpdatesRegistryClient()
	rc.endpointForHost = func(updatesParsedRef, *db.Registry) (string, string) { return srvURL.Scheme, srvURL.Host }

	sharedUpdatesEngineMu.Lock()
	prevEngine := sharedUpdatesEngine
	eng := newUpdatesEngine(h.cli)
	eng.registry = rc
	sharedUpdatesEngine = eng
	sharedUpdatesEngineMu.Unlock()

	updatesFullCheckMu.Lock()
	prevLast := updatesLastFullCheck
	updatesLastFullCheck = time.Time{}
	updatesFullCheckMu.Unlock()

	t.Cleanup(func() {
		sharedUpdatesEngineMu.Lock()
		sharedUpdatesEngine = prevEngine
		sharedUpdatesEngineMu.Unlock()
		updatesFullCheckMu.Lock()
		updatesLastFullCheck = prevLast
		updatesFullCheckMu.Unlock()
	})
	return &hits
}

func TestCovUpdates_AuthenticationAndRoles(t *testing.T) {
	h := newUpdatesDockerHarness(t)
	routes := []struct {
		method, path string
		adminOnly    bool
	}{
		{http.MethodPost, "/api/updates/check", false},
		{http.MethodGet, "/api/updates/candidates", false},
		{http.MethodGet, "/api/updates/policies", true},
		{http.MethodPost, "/api/updates/policies", true},
		{http.MethodPut, "/api/updates/policies/1", true},
		{http.MethodDelete, "/api/updates/policies/1", true},
		{http.MethodGet, "/api/updates/approvals", true},
		{http.MethodPost, "/api/updates/approvals", false},
		{http.MethodPost, "/api/updates/approvals/1/approve", true},
		{http.MethodPost, "/api/updates/approvals/1/deny", true},
		{http.MethodGet, "/api/updates/runs", false},
		{http.MethodPost, "/api/updates/rollback", false},
	}
	for _, rt := range routes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			rec := covUpdatesDo(t, h, covUpdatesAnon, rt.method, rt.path, `{}`)
			assert.Equal(t, http.StatusUnauthorized, rec.Code, "no claims")
			assert.Equal(t, "Authentication required", covUpdatesErr(t, rec))

			rec = covUpdatesDo(t, h, mcpUnknown, rt.method, rt.path, `{}`)
			assert.Equal(t, http.StatusForbidden, rec.Code, "token for a user that no longer exists")
			rec = covUpdatesDo(t, h, mcpDeactivated, rt.method, rt.path, `{}`)
			assert.Equal(t, http.StatusForbidden, rec.Code, "deactivated account")
			assert.Equal(t, "Account is not active", covUpdatesErr(t, rec))

			if rt.adminOnly {
				for _, user := range []int{mcpObserver, mcpDeployer, mcpEditor, mcpStarter} {
					rec = covUpdatesDo(t, h, user, rt.method, rt.path, `{}`)
					assert.Equal(t, http.StatusForbidden, rec.Code, "user %d", user)
					assert.Equal(t, "Admin permission required", covUpdatesErr(t, rec))
				}
			}
		})
	}
	assert.Zero(t, covUpdatesAuditCount(t, "UPDATE_POLICY_CREATE", "container:web", "Success"))
}

func TestCovUpdates_PolicyCreateValidation(t *testing.T) {
	h := newUpdatesDockerHarness(t)
	require.NoError(t, db.GormDB.Create(&MaintenanceWindow{Name: "Nightly", ScopeKind: maintScopeAll, HoldUpdates: false}).Error)
	long := strings.Repeat("a", 256)

	cases := []struct {
		name    string
		body    string
		want    int
		wantErr string
	}{
		{"malformed json", `{"scope":`, 400, "Invalid policy payload"},
		{"wrong field type", `{"scope":"container","subject":"web","mode":"auto","cooldown_hours":"soon"}`, 400, "Invalid policy payload"},
		{"empty body", ``, 400, "scope must be"},
		{"missing scope", `{"subject":"web","mode":"auto"}`, 400, "scope must be"},
		{"unknown scope", `{"scope":"cluster","subject":"web","mode":"auto"}`, 400, "scope must be"},
		{"missing subject", `{"scope":"container","mode":"auto"}`, 400, "subject is required"},
		{"blank subject", `{"scope":"container","subject":"   ","mode":"auto"}`, 400, "subject is required"},
		{"subject too long", `{"scope":"container","subject":"` + long + `","mode":"auto"}`, 400, "at most 255"},
		{"missing mode", `{"scope":"container","subject":"web"}`, 400, "mode must be"},
		{"unknown mode", `{"scope":"container","subject":"web","mode":"yolo"}`, 400, "mode must be"},
		{"unknown pin", `{"scope":"container","subject":"web","mode":"auto","pin":"exact"}`, 400, "pin must be"},
		{"negative cooldown", `{"scope":"container","subject":"web","mode":"auto","cooldown_hours":-1}`, 400, "cooldown_hours"},
		{"cooldown above maximum", `{"scope":"container","subject":"web","mode":"auto","cooldown_hours":721}`, 400, "cooldown_hours"},
		{"health timeout below minimum", `{"scope":"container","subject":"web","mode":"auto","health_timeout_seconds":4}`, 400, "health_timeout_seconds"},
		{"health timeout above maximum", `{"scope":"container","subject":"web","mode":"auto","health_timeout_seconds":601}`, 400, "health_timeout_seconds"},
		{"negative health timeout", `{"scope":"container","subject":"web","mode":"auto","health_timeout_seconds":-5}`, 400, "health_timeout_seconds"},
		{"invalid window", `{"scope":"container","subject":"web","mode":"auto","window":"whenever"}`, 400, "cron"},
		{"window duration zero", `{"scope":"container","subject":"web","mode":"auto","window":"0 3 * * *|0"}`, 400, "1..1440"},
		{"window duration too long", `{"scope":"container","subject":"web","mode":"auto","window":"0 3 * * *|1441"}`, 400, "1..1440"},
		{"window duration not a number", `{"scope":"container","subject":"web","mode":"auto","window":"0 3 * * *|abc"}`, 400, "1..1440"},
		{"window unknown timezone", `{"scope":"container","subject":"web","mode":"auto","window":"0 3 * * *|60|Mars/Base"}`, 400, ""},
		{"window with too many parts", `{"scope":"container","subject":"web","mode":"auto","window":"0 3 * * *|60|UTC|x"}`, 400, "invalid window format"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := covUpdatesDo(t, h, mcpAdmin, http.MethodPost, "/api/updates/policies", tc.body)
			require.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Contains(t, covUpdatesErr(t, rec), tc.wantErr)
		})
	}
	var n int64
	require.NoError(t, db.GormDB.Model(&UpdatePolicy{}).Count(&n).Error)
	assert.Zero(t, n, "rejected requests must not create policies")

	accepted := []struct {
		name, body string
	}{
		{"cooldown zero", `{"scope":"container","subject":"a1","mode":"auto","cooldown_hours":0}`},
		{"cooldown maximum", `{"scope":"container","subject":"a2","mode":"auto","cooldown_hours":720}`},
		{"health timeout minimum", `{"scope":"container","subject":"a3","mode":"auto","health_timeout_seconds":5}`},
		{"health timeout maximum", `{"scope":"container","subject":"a4","mode":"auto","health_timeout_seconds":600}`},
		{"subject of 255 characters", `{"scope":"container","subject":"` + long[:255] + `","mode":"off"}`},
		{"cron window with duration and zone", `{"scope":"stack","subject":"a6","mode":"approval","window":"0 3 * * *|90|Europe/Berlin"}`},
		{"window naming a maintenance window", `{"scope":"label","subject":"a7=1","mode":"notify","window":"nightly"}`},
		{"every pin strategy", `{"scope":"container","subject":"a8","mode":"auto","pin":"major-lock"}`},
	}
	for _, tc := range accepted {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			rec := covUpdatesDo(t, h, mcpAdmin, http.MethodPost, "/api/updates/policies", tc.body)
			assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		})
	}
}

func TestCovUpdates_PolicyLifecycle(t *testing.T) {
	h := newUpdatesDockerHarness(t)
	covUpdatesSeedAdmin2(t)

	var list []UpdatePolicy
	rec := covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/policies", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `[]`, rec.Body.String(), "an empty list is [] rather than null")

	// Create with normalisation, defaults and ignored unknown fields.
	rec = covUpdatesDo(t, h, mcpAdmin, http.MethodPost, "/api/updates/policies",
		`{"scope":" Container ","subject":" web ","mode":"AUTO","pin":"","owner_user_id":99,"id":77,"bogus":true}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var created UpdatePolicy
	covUpdatesJSON(t, rec, &created)
	assert.Equal(t, "container", created.Scope)
	assert.Equal(t, "web", created.Subject)
	assert.Equal(t, updatesModeAuto, created.Mode)
	assert.Equal(t, updatesPinNone, created.Pin)
	assert.Equal(t, updatesDefaultCooldownHours, created.CooldownHours)
	assert.Equal(t, updatesDefaultHealthTimeout, created.HealthTimeoutSeconds)
	assert.False(t, created.RequireScan)
	assert.Equal(t, uint(mcpAdmin), created.OwnerUserID, "the owner comes from the session, never from the body")
	assert.Equal(t, "admin", created.CreatedBy)
	assert.NotEqual(t, uint(77), created.ID)
	assert.False(t, created.CreatedAt.IsZero())
	assert.EqualValues(t, 1, covUpdatesAuditCount(t, "UPDATE_POLICY_CREATE", "container:web", "Success"))

	var stored UpdatePolicy
	require.NoError(t, db.GormDB.First(&stored, created.ID).Error)
	assert.False(t, stored.RequireScan, "require_scan=false must survive the column default")

	// A second policy with require_scan, an explicit zero cooldown and another scope.
	rec = covUpdatesDo(t, h, mcpAdmin, http.MethodPost, "/api/updates/policies",
		`{"scope":"stack","subject":"web","mode":"approval","require_scan":true,"cooldown_hours":0,"window":"0 3 * * *|30","pin":"minor"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var stack UpdatePolicy
	covUpdatesJSON(t, rec, &stack)
	assert.True(t, stack.RequireScan)
	assert.Zero(t, stack.CooldownHours, "an explicit 0 is not replaced by the default")
	var storedStack UpdatePolicy
	require.NoError(t, db.GormDB.First(&storedStack, stack.ID).Error)
	assert.True(t, storedStack.RequireScan)

	// Duplicate scope+subject conflicts, and the first policy is untouched.
	rec = covUpdatesDo(t, h, mcpAdmin, http.MethodPost, "/api/updates/policies", `{"scope":"container","subject":"web","mode":"off"}`)
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Contains(t, covUpdatesErr(t, rec), "already exists")
	require.NoError(t, db.GormDB.First(&stored, created.ID).Error)
	assert.Equal(t, updatesModeAuto, stored.Mode)
	assert.EqualValues(t, 2, covUpdatesAuditCount(t, "UPDATE_POLICY_CREATE", "stack:web", "Success")+covUpdatesAuditCount(t, "UPDATE_POLICY_CREATE", "container:web", "Success"))

	// The list is ordered by scope then subject.
	rec = covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/policies", "")
	require.Equal(t, http.StatusOK, rec.Code)
	covUpdatesJSON(t, rec, &list)
	require.Len(t, list, 2)
	assert.Equal(t, "container", list[0].Scope)
	assert.Equal(t, "stack", list[1].Scope)

	id := strconv.Itoa(int(created.ID))
	t.Run("update", func(t *testing.T) {
		rec := covUpdatesDo(t, h, covUpdatesAdmin2, http.MethodPut, "/api/updates/policies/"+id,
			`{"mode":"approval","window":"0 2 * * *","cooldown_hours":6,"pin":"patch","require_scan":true,"health_timeout_seconds":90}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got UpdatePolicy
		covUpdatesJSON(t, rec, &got)
		assert.Equal(t, created.ID, got.ID)
		assert.Equal(t, "container", got.Scope, "omitted scope is kept")
		assert.Equal(t, "web", got.Subject, "omitted subject is kept")
		assert.Equal(t, updatesModeApproval, got.Mode)
		assert.Equal(t, "0 2 * * *", got.Window)
		assert.Equal(t, 6, got.CooldownHours)
		assert.Equal(t, updatesPinPatch, got.Pin)
		assert.True(t, got.RequireScan)
		assert.Equal(t, 90, got.HealthTimeoutSeconds)
		assert.Equal(t, uint(covUpdatesAdmin2), got.OwnerUserID)

		var row UpdatePolicy
		require.NoError(t, db.GormDB.First(&row, created.ID).Error)
		assert.Equal(t, got.Mode, row.Mode)
		assert.True(t, row.RequireScan)
		assert.EqualValues(t, 1, covUpdatesAuditCount(t, "UPDATE_POLICY_UPDATE", "container:web", "Success"))

		// A follow-up PUT carrying only the mode keeps scalar settings but, like the
		// UI's full-form submit, replaces window and require_scan.
		rec = covUpdatesDo(t, h, mcpAdmin, http.MethodPut, "/api/updates/policies/"+id, `{"mode":"notify","cooldown_hours":0}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.NoError(t, db.GormDB.First(&row, created.ID).Error)
		assert.Equal(t, updatesModeNotify, row.Mode)
		assert.Zero(t, row.CooldownHours)
		assert.Equal(t, updatesPinPatch, row.Pin)
		assert.Equal(t, 90, row.HealthTimeoutSeconds)
	})

	t.Run("update validation leaves the row untouched", func(t *testing.T) {
		var before UpdatePolicy
		require.NoError(t, db.GormDB.First(&before, created.ID).Error)
		for name, body := range map[string]string{
			"bad json":        `{"mode":`,
			"bad mode":        `{"mode":"yolo"}`,
			"bad scope":       `{"scope":"cluster"}`,
			"bad pin":         `{"pin":"exact"}`,
			"bad cooldown":    `{"cooldown_hours":9999}`,
			"bad window":      `{"window":"never"}`,
			"wrong type":      `{"cooldown_hours":"x"}`,
			"overlong target": `{"subject":"` + strings.Repeat("s", 300) + `"}`,
		} {
			rec := covUpdatesDo(t, h, mcpAdmin, http.MethodPut, "/api/updates/policies/"+id, body)
			assert.Equal(t, http.StatusBadRequest, rec.Code, name)
		}
		var after UpdatePolicy
		require.NoError(t, db.GormDB.First(&after, created.ID).Error)
		assert.Equal(t, before.Mode, after.Mode)
		assert.Equal(t, before.Subject, after.Subject)
		assert.Equal(t, before.CooldownHours, after.CooldownHours)
	})

	t.Run("update conflicts with another policy", func(t *testing.T) {
		rec := covUpdatesDo(t, h, mcpAdmin, http.MethodPut, "/api/updates/policies/"+id, `{"scope":"stack"}`)
		assert.Equal(t, http.StatusConflict, rec.Code)
	})

	t.Run("update and delete of bad ids", func(t *testing.T) {
		for _, bad := range []string{"abc", "0", "-3", "99999", "1;DROP"} {
			assert.Equal(t, http.StatusNotFound, covUpdatesDo(t, h, mcpAdmin, http.MethodPut, "/api/updates/policies/"+bad, `{"mode":"auto"}`).Code, bad)
			assert.Equal(t, http.StatusNotFound, covUpdatesDo(t, h, mcpAdmin, http.MethodDelete, "/api/updates/policies/"+bad, "").Code, bad)
		}
	})

	t.Run("delete", func(t *testing.T) {
		rec := covUpdatesDo(t, h, mcpAdmin, http.MethodDelete, "/api/updates/policies/"+id, "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.JSONEq(t, `{"message":"Policy deleted"}`, rec.Body.String())
		var n int64
		require.NoError(t, db.GormDB.Model(&UpdatePolicy{}).Where("id = ?", created.ID).Count(&n).Error)
		assert.Zero(t, n)
		assert.EqualValues(t, 1, covUpdatesAuditCount(t, "UPDATE_POLICY_DELETE", "container:web", "Success"))
		assert.Equal(t, http.StatusNotFound, covUpdatesDo(t, h, mcpAdmin, http.MethodDelete, "/api/updates/policies/"+id, "").Code, "second delete")
		assert.Equal(t, http.StatusNotFound, covUpdatesDo(t, h, mcpAdmin, http.MethodPut, "/api/updates/policies/"+id, `{"mode":"auto"}`).Code)

		rec = covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/policies", "")
		covUpdatesJSON(t, rec, &list)
		require.Len(t, list, 1)
		assert.Equal(t, "stack", list[0].Scope)

		// The freed scope+subject can be created again.
		rec = covUpdatesDo(t, h, mcpAdmin, http.MethodPost, "/api/updates/policies", `{"scope":"container","subject":"web","mode":"off"}`)
		assert.Equal(t, http.StatusCreated, rec.Code)
	})
}

func TestCovUpdates_Candidates(t *testing.T) {
	h := newUpdatesDockerHarness(t)
	base := time.Now()
	gate := `{"allowed":false,"image":"nginx:1.25","decision":{}}`
	covUpdatesCandidate(t, UpdateCandidate{Subject: "web", CurrentDigest: "sha256:old", NewDigest: "sha256:new", LastCheckedAt: base, GateDecisionJSON: gate})
	covUpdatesCandidate(t, UpdateCandidate{Subject: "db", Image: "postgres:16", CurrentDigest: "sha256:same", NewDigest: "sha256:same", Status: updatesCandUpToDate, LastCheckedAt: base.Add(-time.Minute)})
	covUpdatesCandidate(t, UpdateCandidate{Subject: "cache", Image: "redis:7", CurrentDigest: "sha256:a", NewDigest: "sha256:b", Status: updatesCandCooldown, LastCheckedAt: base.Add(-2 * time.Minute)})
	covUpdatesCandidate(t, UpdateCandidate{Subject: "lighthouse", Image: "lighthouse:latest", NewDigest: "sha256:z", LastCheckedAt: base.Add(-3 * time.Minute)})

	get := func(user int, query string) []updateCandidateView {
		t.Helper()
		rec := covUpdatesDo(t, h, user, http.MethodGet, "/api/updates/candidates"+query, "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out []updateCandidateView
		covUpdatesJSON(t, rec, &out)
		return out
	}
	subjects := func(v []updateCandidateView) []string {
		var s []string
		for _, c := range v {
			s = append(s, c.Subject)
		}
		return s
	}

	all := get(mcpAdmin, "")
	assert.Equal(t, []string{"web", "db", "cache", "lighthouse"}, subjects(all), "admins see everything, newest check first")
	assert.True(t, all[0].UpdateAvailable)
	assert.False(t, all[1].UpdateAvailable, "an up-to-date candidate is never flagged")
	assert.True(t, all[2].UpdateAvailable)
	require.NotNil(t, all[0].GateSummary)
	assert.False(t, all[0].GateSummary.Allowed)
	assert.Equal(t, "nginx:1.25", all[0].GateSummary.Image)
	assert.Nil(t, all[1].GateSummary)

	assert.Equal(t, []string{"cache"}, subjects(get(mcpAdmin, "?status=cooldown")))
	assert.Equal(t, []string{"web", "lighthouse"}, subjects(get(mcpAdmin, "?status=available")))
	assert.Equal(t, []string{"cache"}, subjects(get(mcpAdmin, "?status=%20cooldown%20")), "status is trimmed")
	assert.Empty(t, get(mcpAdmin, "?status=nonsense"))
	assert.Equal(t, []string{"web", "db"}, subjects(get(mcpAdmin, "?limit=2")))
	assert.Len(t, get(mcpAdmin, "?limit=500"), 4, "the maximum limit is accepted")
	for _, bad := range []string{"?limit=0", "?limit=501", "?limit=abc", "?limit=-1"} {
		assert.Len(t, get(mcpAdmin, bad), 4, "%s falls back to the default limit", bad)
	}

	assert.Equal(t, []string{"web"}, subjects(get(mcpStarter, "")), "non-admins only see their containers and never the platform")
	assert.Empty(t, get(mcpStarter, "?status=cooldown"))
	assert.Empty(t, get(mcpObserver, "?status=up_to_date"))
	assert.Equal(t, []string{"web"}, subjects(get(mcpObserver, "")))

	t.Run("empty result is an empty array", func(t *testing.T) {
		require.NoError(t, db.GormDB.Where("1 = 1").Delete(&UpdateCandidate{}).Error)
		rec := covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/candidates", "")
		assert.JSONEq(t, `[]`, rec.Body.String())
	})
}

func TestCovUpdates_Check(t *testing.T) {
	h := newUpdatesDockerHarness(t)
	hits := covUpdatesInstallEngine(t, h)
	fake := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	updatesNow = func() time.Time { return fake }

	type checkResp struct {
		Checked          int                   `json:"checked"`
		UpdatesAvailable int                   `json:"updates_available"`
		Candidates       []updateCandidateView `json:"candidates"`
	}
	check := func(user int, body string) (*httptest.ResponseRecorder, checkResp) {
		t.Helper()
		rec := covUpdatesDo(t, h, user, http.MethodPost, "/api/updates/check", body)
		var out checkResp
		if rec.Code == http.StatusOK {
			covUpdatesJSON(t, rec, &out)
		}
		return rec, out
	}

	t.Run("cached read before any check is empty", func(t *testing.T) {
		rec, out := check(mcpAdmin, `{"remote":false}`)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Zero(t, out.Checked)
		assert.Zero(t, out.UpdatesAvailable)
		assert.Contains(t, rec.Body.String(), `"candidates":[]`)
		assert.Zero(t, atomic.LoadInt32(hits))
	})

	t.Run("full check queries registries and persists candidates", func(t *testing.T) {
		rec, out := check(mcpAdmin, `{}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 2, out.Checked, "web and db; the platform container is never checked")
		assert.Equal(t, 1, out.UpdatesAvailable)
		assert.EqualValues(t, 2, atomic.LoadInt32(hits))
		var web UpdateCandidate
		require.NoError(t, db.GormDB.Where("subject = ?", "web").First(&web).Error)
		assert.Equal(t, covUpdatesNewDig, web.NewDigest)
		assert.Equal(t, "sha256:olddigest1111", web.CurrentDigest)

		// Data flow: the persisted candidate is what GET /candidates returns.
		var cands []updateCandidateView
		covUpdatesJSON(t, covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/candidates", ""), &cands)
		require.Len(t, cands, 2)
		for _, c := range cands {
			assert.Equal(t, c.Subject == "web", c.UpdateAvailable, c.Subject)
		}
	})

	t.Run("a repeated full check inside the debounce window reuses the stored result", func(t *testing.T) {
		before := atomic.LoadInt32(hits)
		fake = fake.Add(updatesFullCheckGap - time.Second)
		rec, out := check(mcpAdmin, `{"remote":true}`)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 2, out.Checked)
		assert.Equal(t, 1, out.UpdatesAvailable)
		assert.Equal(t, before, atomic.LoadInt32(hits), "no registry traffic while debounced")

		_, _ = check(mcpAdmin, `{not json`)
		assert.Equal(t, before, atomic.LoadInt32(hits), "a malformed body behaves like a default request")

		fake = fake.Add(2 * time.Second)
		rec, _ = check(mcpAdmin, `{}`)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, before+2, atomic.LoadInt32(hits), "after the gap a full check runs again")
	})

	t.Run("a subject check bypasses the debounce", func(t *testing.T) {
		before := atomic.LoadInt32(hits)
		rec, out := check(mcpAdmin, `{"subject":" web "}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Len(t, out.Candidates, 1)
		assert.Equal(t, "web", out.Candidates[0].Subject)
		assert.Equal(t, 1, out.UpdatesAvailable)
		assert.EqualValues(t, before+1, atomic.LoadInt32(hits))

		rec, out = check(mcpAdmin, `{"subject":"does-not-exist"}`)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Zero(t, out.Checked)
	})

	t.Run("non-admins only see containers they may access", func(t *testing.T) {
		fake = fake.Add(time.Hour)
		rec, out := check(mcpStarter, `{}`)
		require.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, out.Candidates, 1)
		assert.Equal(t, "web", out.Candidates[0].Subject)
		assert.NotContains(t, rec.Body.String(), `"db"`)

		rec, out = check(mcpStarter, `{"subject":"db"}`)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Zero(t, out.Checked, "an out-of-scope subject is checked but never revealed")
		assert.NotContains(t, rec.Body.String(), "postgres")

		rec, out = check(mcpStarter, `{"remote":false}`)
		require.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, out.Candidates, 1)
		assert.Equal(t, "web", out.Candidates[0].Subject)
	})

	t.Run("docker unavailable", func(t *testing.T) {
		fake = fake.Add(time.Hour)
		h.fd.listFails = true
		defer func() { h.fd.listFails = false }()
		rec, _ := check(mcpAdmin, `{}`)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, covUpdatesErr(t, rec), "Failed checking updates")
	})

	t.Run("no docker client", func(t *testing.T) {
		sharedUpdatesEngineMu.Lock()
		sharedUpdatesEngine = nil
		sharedUpdatesEngineMu.Unlock()
		fake = fake.Add(time.Hour)
		rec := updatesRequest(t, nil, mcpAdmin, http.MethodPost, "/api/updates/check", `{}`)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, covUpdatesErr(t, rec), "Failed checking updates")
	})
}

func TestCovUpdates_ApprovalRequestAndList(t *testing.T) {
	h := newUpdatesDockerHarness(t)
	covUpdatesCandidate(t, UpdateCandidate{Subject: "web", CurrentDigest: "sha256:old", NewDigest: "sha256:new", StackName: "shop", SemverJump: "minor", ReleaseNotesURL: "https://example.com/notes"})
	covUpdatesCandidate(t, UpdateCandidate{Subject: "db", Image: "postgres:16", NewDigest: "sha256:newdb"})
	covUpdatesCandidate(t, UpdateCandidate{Subject: "lighthouse", Image: "lighthouse:latest", NewDigest: "sha256:lh"})
	post := func(user int, body string) *httptest.ResponseRecorder {
		return covUpdatesDo(t, h, user, http.MethodPost, "/api/updates/approvals", body)
	}

	t.Run("validation", func(t *testing.T) {
		for name, body := range map[string]string{
			"malformed json": `{"subject":`,
			"missing":        `{}`,
			"blank":          `{"subject":"   "}`,
			"wrong type":     `{"subject":42}`,
		} {
			rec := post(mcpAdmin, body)
			assert.Equal(t, http.StatusBadRequest, rec.Code, name)
			assert.Equal(t, "subject is required", covUpdatesErr(t, rec), name)
		}
		rec := post(mcpAdmin, `{"subject":"ghost"}`)
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "Update candidate not found", covUpdatesErr(t, rec))
	})

	t.Run("non-admins cannot request approvals for hidden subjects", func(t *testing.T) {
		for _, subject := range []string{"db", "lighthouse"} {
			rec := post(mcpStarter, `{"subject":"`+subject+`"}`)
			assert.Equal(t, http.StatusNotFound, rec.Code, subject)
			assert.Equal(t, "Candidate not found", covUpdatesErr(t, rec))
		}
		var n int64
		require.NoError(t, db.GormDB.Model(&UpdateApproval{}).Count(&n).Error)
		assert.Zero(t, n)
	})

	t.Run("request is stored and listed", func(t *testing.T) {
		note := strings.Repeat("n", 500)
		rec := post(mcpStarter, `{"subject":" web ","note":"  `+note+`  "}`)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var view updateApprovalView
		covUpdatesJSON(t, rec, &view)
		assert.Equal(t, "web", view.Subject)
		assert.Equal(t, updatesApprovalPending, view.Status)
		assert.Equal(t, mcpStarter, view.RequestedByID)
		assert.Equal(t, "starter", view.RequestedBy)
		assert.Equal(t, "sha256:new", view.NewDigest)
		assert.Equal(t, "minor", view.SemverJump)
		assert.Equal(t, "shop", view.StackName)
		assert.Equal(t, "https://example.com/notes", view.ReleaseNotesURL)
		assert.Equal(t, 400, utf8.RuneCountInString(view.DecisionNote), "the note is capped to the column width")
		assert.NotZero(t, view.CandidateID)
		assert.False(t, view.CreatedAt.IsZero())

		var cand UpdateCandidate
		require.NoError(t, db.GormDB.Where("subject = ?", "web").First(&cand).Error)
		assert.Equal(t, updatesCandPendingApproval, cand.Status)
		assert.EqualValues(t, 1, covUpdatesAuditCount(t, "UPDATE_APPROVAL_REQUEST", "Container:web", "Success"))

		rec = post(mcpAdmin, `{"subject":"db"}`)
		require.Equal(t, http.StatusCreated, rec.Code)

		var list []updateApprovalView
		rec = covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/approvals", "")
		require.Equal(t, http.StatusOK, rec.Code)
		covUpdatesJSON(t, rec, &list)
		require.Len(t, list, 2)
		assert.Equal(t, "db", list[0].Subject, "newest pending first")
		assert.Equal(t, "web", list[1].Subject)
	})

	t.Run("list puts pending before decided and caps at 200", func(t *testing.T) {
		require.NoError(t, db.GormDB.Where("1 = 1").Delete(&UpdateApproval{}).Error)
		base := time.Now().Add(-24 * time.Hour)
		rows := make([]UpdateApproval, 0, 205)
		for i := 0; i < 205; i++ {
			status := updatesApprovalDenied
			if i == 0 {
				status = updatesApprovalPending // the oldest one is pending
			}
			rows = append(rows, UpdateApproval{Subject: fmt.Sprintf("s%d", i), Status: status, CreatedAt: base.Add(time.Duration(i) * time.Minute),
				GateDecisionJSON: `{"allowed":true,"image":"nginx:1.25","decision":{}}`})
		}
		require.NoError(t, db.GormDB.CreateInBatches(&rows, 50).Error)
		var list []updateApprovalView
		covUpdatesJSON(t, covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/approvals", ""), &list)
		require.Len(t, list, 200)
		assert.Equal(t, "s0", list[0].Subject)
		assert.Equal(t, "s204", list[1].Subject)
		require.NotNil(t, list[0].GateSummary)
		assert.True(t, list[0].GateSummary.Allowed)
	})
}

func TestCovUpdates_ApprovalDecisions(t *testing.T) {
	h := newUpdatesDockerHarness(t)
	covUpdatesSeedAdmin2(t)
	webCand := covUpdatesCandidate(t, UpdateCandidate{Subject: "web", CurrentDigest: "sha256:olddigest1111", NewDigest: covUpdatesNewDig, Status: updatesCandPendingApproval})
	seed := func(a UpdateApproval) UpdateApproval {
		t.Helper()
		if a.Subject == "" {
			a.Subject = "web"
		}
		if a.Status == "" {
			a.Status = updatesApprovalPending
		}
		if a.NewDigest == "" {
			a.NewDigest = covUpdatesNewDig
		}
		if a.RequestedByID == 0 {
			a.RequestedByID = mcpAdmin
			a.RequestedBy = "admin"
		}
		a.CreatedAt = time.Now()
		require.NoError(t, db.GormDB.Create(&a).Error)
		return a
	}
	path := func(a UpdateApproval, action string) string {
		return "/api/updates/approvals/" + strconv.Itoa(int(a.ID)) + "/" + action
	}
	reload := func(a UpdateApproval) UpdateApproval {
		t.Helper()
		var out UpdateApproval
		require.NoError(t, db.GormDB.First(&out, a.ID).Error)
		return out
	}

	t.Run("bad ids", func(t *testing.T) {
		for _, action := range []string{"approve", "deny"} {
			for _, bad := range []string{"abc", "0", "424242", "-1"} {
				rec := covUpdatesDo(t, h, mcpAdmin, http.MethodPost, "/api/updates/approvals/"+bad+"/"+action, `{}`)
				assert.Equal(t, http.StatusNotFound, rec.Code, action+" "+bad)
				assert.Equal(t, "Approval request not found", covUpdatesErr(t, rec))
			}
		}
	})

	t.Run("deny", func(t *testing.T) {
		_, err := RaiseAttention(AttentionInput{Key: updatesAlertKeyPrefix + "web", Title: "web update", Severity: AttentionHigh})
		require.NoError(t, err)
		app := seed(UpdateApproval{CandidateID: webCand.ID})
		note := strings.Repeat("d", 450)
		rec := covUpdatesDo(t, h, mcpAdmin, http.MethodPost, path(app, "deny"), `{"note":"  `+note+` "}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var view updateApprovalView
		covUpdatesJSON(t, rec, &view)
		assert.Equal(t, updatesApprovalDenied, view.Status)
		assert.Equal(t, mcpAdmin, view.DecidedByID, "a requester may withdraw their own request")
		assert.Equal(t, "admin", view.DecidedBy)
		assert.Equal(t, 400, utf8.RuneCountInString(view.DecisionNote))
		require.NotNil(t, view.DecidedAt)

		stored := reload(app)
		assert.Equal(t, updatesApprovalDenied, stored.Status)
		var cand UpdateCandidate
		require.NoError(t, db.GormDB.First(&cand, webCand.ID).Error)
		assert.Equal(t, updatesCandDismissed, cand.Status)
		var att AttentionItem
		require.NoError(t, db.GormDB.Where("item_key = ?", updatesAlertKeyPrefix+"web").First(&att).Error)
		assert.Equal(t, AttentionResolved, att.Status)
		assert.EqualValues(t, 1, covUpdatesAuditCount(t, "UPDATE_DENY", "Container:web", "Success"))

		// A decision is final.
		rec = covUpdatesDo(t, h, covUpdatesAdmin2, http.MethodPost, path(app, "deny"), `{}`)
		assert.Equal(t, http.StatusConflict, rec.Code)
		assert.Equal(t, "Approval request is already denied", covUpdatesErr(t, rec))
		rec = covUpdatesDo(t, h, covUpdatesAdmin2, http.MethodPost, path(app, "approve"), `{}`)
		assert.Equal(t, http.StatusConflict, rec.Code)
		assert.Equal(t, updatesApprovalDenied, reload(app).Status)
		assert.Equal(t, mcpAdmin, reload(app).DecidedByID)
	})

	t.Run("deny with malformed body and no candidate", func(t *testing.T) {
		app := seed(UpdateApproval{})
		rec := covUpdatesDo(t, h, covUpdatesAdmin2, http.MethodPost, path(app, "deny"), `{broken`)
		require.Equal(t, http.StatusOK, rec.Code)
		stored := reload(app)
		assert.Equal(t, updatesApprovalDenied, stored.Status)
		assert.Equal(t, covUpdatesAdmin2, stored.DecidedByID)
		assert.Empty(t, stored.DecisionNote)
	})

	t.Run("self approval is rejected and audited", func(t *testing.T) {
		app := seed(UpdateApproval{})
		rec := covUpdatesDo(t, h, mcpAdmin, http.MethodPost, path(app, "approve"), `{}`)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, covUpdatesErr(t, rec), "self-approval")
		assert.Equal(t, updatesApprovalPending, reload(app).Status)
		assert.EqualValues(t, 1, covUpdatesAuditCount(t, "UPDATE_APPROVE", "Container:web", "Forbidden"))
		assert.Zero(t, h.pullCount)
	})

	t.Run("dry run reports the plan and keeps the approval pending", func(t *testing.T) {
		app := seed(UpdateApproval{})
		rec := covUpdatesDo(t, h, covUpdatesAdmin2, http.MethodPost, path(app, "approve"), `{"dry_run":true,"note":"just looking"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "Would pull nginx:1.25")
		stored := reload(app)
		assert.Equal(t, updatesApprovalPending, stored.Status)
		assert.Zero(t, stored.DecidedByID)
		assert.Zero(t, h.pullCount)
	})

	t.Run("dry run for an unknown container is a client error", func(t *testing.T) {
		app := seed(UpdateApproval{Subject: "ghost"})
		rec := covUpdatesDo(t, h, covUpdatesAdmin2, http.MethodPost, path(app, "approve"), `{"dry_run":true}`)
		assert.GreaterOrEqual(t, rec.Code, 400)
		assert.Less(t, rec.Code, 500)
		assert.Equal(t, updatesApprovalPending, reload(app).Status)
	})

	t.Run("approving the platform container is refused and recorded as failed", func(t *testing.T) {
		app := seed(UpdateApproval{Subject: "lighthouse"})
		rec := covUpdatesDo(t, h, covUpdatesAdmin2, http.MethodPost, path(app, "approve"), `{}`)
		assert.GreaterOrEqual(t, rec.Code, 400, rec.Body.String())
		stored := reload(app)
		assert.Equal(t, updatesApprovalFailed, stored.Status)
		assert.Equal(t, covUpdatesAdmin2, stored.DecidedByID)
		assert.Zero(t, h.pullCount)
	})

	t.Run("approval applies the update end to end", func(t *testing.T) {
		h.pullTarget["nginx:1.25"] = updatesMockImage{ID: "sha256:newweb2222", RepoDigests: []string{"docker.io/library/nginx@" + covUpdatesNewDig}}
		app := seed(UpdateApproval{CandidateID: webCand.ID})
		rec := covUpdatesDo(t, h, covUpdatesAdmin2, http.MethodPost, path(app, "approve"), `{"note":"LGTM"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var body struct {
			Approval updateApprovalView `json:"approval"`
			Report   map[string]interface{}
		}
		covUpdatesJSON(t, rec, &body)
		assert.Equal(t, updatesApprovalApplied, body.Approval.Status)
		assert.Equal(t, covUpdatesAdmin2, body.Approval.DecidedByID)
		assert.Equal(t, "LGTM", body.Approval.DecisionNote)
		assert.NotNil(t, body.Report)
		assert.Equal(t, 1, h.pullCount)
		assert.EqualValues(t, 1, covUpdatesAuditCount(t, "UPDATE_APPROVE", "Container:web", updatesApprovalApplied))

		stored := reload(app)
		assert.Equal(t, updatesApprovalApplied, stored.Status)
		require.NotNil(t, stored.DecidedAt)

		// Data flow: the applied update shows up as a run, and the approval cannot be reused.
		var runs []updateRunView
		covUpdatesJSON(t, covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/runs", ""), &runs)
		require.NotEmpty(t, runs)
		assert.Equal(t, "web", runs[0].Subject)
		assert.Equal(t, "success", runs[0].Status)
		assert.Equal(t, "approval", runs[0].Trigger)
		assert.Equal(t, covUpdatesAdmin2, runs[0].ActorUserID)
		assert.Equal(t, http.StatusConflict, covUpdatesDo(t, h, mcpAdmin, http.MethodPost, path(app, "approve"), `{}`).Code)
	})
}

func TestCovUpdates_DatabaseFailures(t *testing.T) {
	h := newUpdatesDockerHarness(t)
	covUpdatesCandidate(t, UpdateCandidate{Subject: "web", NewDigest: "sha256:new"})
	policy := UpdatePolicy{Scope: "container", Subject: "web", Mode: "auto", Pin: "none", HealthTimeoutSeconds: 60}
	require.NoError(t, db.GormDB.Create(&policy).Error)

	failDelete := false
	require.NoError(t, db.GormDB.Callback().Delete().Before("gorm:delete").Register("cov:fail-delete", func(tx *gorm.DB) {
		if failDelete {
			_ = tx.AddError(errors.New("forced delete failure"))
		}
	}))
	failDelete = true
	rec := covUpdatesDo(t, h, mcpAdmin, http.MethodDelete, fmt.Sprintf("/api/updates/policies/%d", policy.ID), "")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, "Failed to delete policy", covUpdatesErr(t, rec))
	failDelete = false
	var n int64
	require.NoError(t, db.GormDB.Model(&UpdatePolicy{}).Count(&n).Error)
	assert.EqualValues(t, 1, n, "a failed delete keeps the policy")
	assert.Zero(t, covUpdatesAuditCount(t, "UPDATE_POLICY_DELETE", "container:web", "Success"))

	require.NoError(t, db.GormDB.Migrator().DropTable(&UpdateApproval{}))
	rec = covUpdatesDo(t, h, mcpAdmin, http.MethodPost, "/api/updates/approvals", `{"subject":"web"}`)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, "Failed to create approval request", covUpdatesErr(t, rec))
	rec = covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/approvals", "")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, "Failed to load approval queue", covUpdatesErr(t, rec))

	require.NoError(t, db.GormDB.Migrator().DropTable(&UpdateRun{}))
	rec = covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/runs", "")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, "Failed to load update runs", covUpdatesErr(t, rec))

	require.NoError(t, db.GormDB.Migrator().DropTable(&UpdatePolicy{}))
	rec = covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/policies", "")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, "Failed to load update policies", covUpdatesErr(t, rec))

	require.NoError(t, db.GormDB.Migrator().DropTable(&UpdateCandidate{}))
	rec = covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/candidates", "")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `[]`, rec.Body.String(), "an unreadable candidate table degrades to an empty list")
}

func TestCovUpdates_DecisionNoteFitsColumn(t *testing.T) {
	cases := []struct {
		name, in string
		wantRune int
	}{
		{"short note is trimmed only", "  ok  ", 2},
		{"exactly at the limit is untouched", strings.Repeat("a", 400), 400},
		{"one over the limit", strings.Repeat("a", 401), 400},
		{"multi-byte runes are never split", strings.Repeat("é", 450), 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := updatesDecisionNote(tc.in)
			assert.Equal(t, tc.wantRune, utf8.RuneCountInString(got))
			assert.True(t, utf8.ValidString(got))
		})
	}
}

func TestCovUpdates_Runs(t *testing.T) {
	h := newUpdatesDockerHarness(t)
	base := time.Now().Add(-48 * time.Hour)
	mk := func(i int, subject, image string) {
		t.Helper()
		require.NoError(t, db.GormDB.Create(&UpdateRun{
			Subject: subject, Kind: "update", Image: image, Status: "success", Trigger: "manual",
			Message: fmt.Sprintf("run %d", i), StartedAt: base.Add(time.Duration(i) * time.Minute),
			WarningsJSON: `["backup skipped"]`, GateDecisionJSON: `{"allowed":true,"image":"` + image + `","decision":{}}`,
		}).Error)
	}
	for i := 0; i < 130; i++ {
		mk(i, "web", "nginx:1.25")
	}
	mk(130, "db", "postgres:16")
	mk(131, "lighthouse", "lighthouse:latest")

	get := func(user int, query string) []updateRunView {
		t.Helper()
		rec := covUpdatesDo(t, h, user, http.MethodGet, "/api/updates/runs"+query, "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out []updateRunView
		covUpdatesJSON(t, rec, &out)
		return out
	}

	all := get(mcpAdmin, "")
	require.Len(t, all, 100, "default limit")
	assert.Equal(t, "lighthouse", all[0].Subject, "newest first")
	assert.Equal(t, "db", all[1].Subject)
	assert.Equal(t, []string{"backup skipped"}, all[0].Warnings)
	require.NotNil(t, all[0].GateSummary)
	assert.True(t, all[0].GateSummary.Allowed)

	assert.Len(t, get(mcpAdmin, "?limit=3"), 3)
	assert.Len(t, get(mcpAdmin, "?limit=200"), 132, "the maximum limit is accepted")
	for _, bad := range []string{"?limit=0", "?limit=201", "?limit=abc", "?limit=-4"} {
		assert.Len(t, get(mcpAdmin, bad), 100, bad)
	}

	scoped := get(mcpStarter, "?limit=200")
	require.Len(t, scoped, 130)
	for _, r := range scoped {
		assert.Equal(t, "web", r.Subject, "non-admins never see other containers or the platform")
	}
	assert.Len(t, get(mcpObserver, ""), 100)

	t.Run("none", func(t *testing.T) {
		require.NoError(t, db.GormDB.Where("1 = 1").Delete(&UpdateRun{}).Error)
		assert.JSONEq(t, `[]`, covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/runs", "").Body.String())
	})
}

func TestCovUpdates_Rollback(t *testing.T) {
	h := newUpdatesDockerHarness(t)
	var backups int
	updatesBackupBeforeChange = func(_ context.Context, _ string) error { backups++; return nil }
	updatesEmitAlert = func(string, string, string) {}

	seed := func(r UpdateRun) UpdateRun {
		t.Helper()
		if r.Subject == "" {
			r.Subject = "web"
		}
		if r.Image == "" {
			r.Image = "nginx:1.25"
		}
		if r.Kind == "" {
			r.Kind = "update"
		}
		if r.Status == "" {
			r.Status = "success"
		}
		if r.PreviousImageID == "" {
			r.PreviousImageID = "sha256:oldweb1111"
		}
		r.NewImageID = "sha256:newweb2222"
		r.CanRollback = true
		r.StartedAt = time.Now()
		require.NoError(t, db.GormDB.Create(&r).Error)
		return r
	}
	rollback := func(user int, body string) *httptest.ResponseRecorder {
		return covUpdatesDo(t, h, user, http.MethodPost, "/api/updates/rollback", body)
	}
	byID := func(r UpdateRun) *httptest.ResponseRecorder {
		return rollback(mcpAdmin, fmt.Sprintf(`{"run_id":%d}`, r.ID))
	}

	t.Run("run_id validation", func(t *testing.T) {
		for name, body := range map[string]string{
			"malformed json": `{"run_id":`,
			"empty body":     ``,
			"missing":        `{}`,
			"zero":           `{"run_id":0}`,
			"negative":       `{"run_id":-1}`,
			"string":         `{"run_id":"7"}`,
		} {
			rec := rollback(mcpAdmin, body)
			assert.Equal(t, http.StatusBadRequest, rec.Code, name)
			assert.Equal(t, "run_id is required", covUpdatesErr(t, rec), name)
		}
	})

	t.Run("docker unavailable", func(t *testing.T) {
		run := seed(UpdateRun{})
		rec := updatesRequest(t, nil, mcpAdmin, http.MethodPost, "/api/updates/rollback", fmt.Sprintf(`{"run_id":%d}`, run.ID))
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Contains(t, covUpdatesErr(t, rec), "docker is unavailable")
	})

	t.Run("users without start permission", func(t *testing.T) {
		run := seed(UpdateRun{})
		for _, user := range []int{mcpObserver, mcpDeployer, mcpEditor} {
			rec := rollback(user, fmt.Sprintf(`{"run_id":%d}`, run.ID))
			assert.Equal(t, http.StatusForbidden, rec.Code, "user %d", user)
		}
	})

	t.Run("not found and hidden runs", func(t *testing.T) {
		rec := rollback(mcpAdmin, `{"run_id":424242}`)
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "update run not found", covUpdatesErr(t, rec))
		hidden := seed(UpdateRun{Subject: "db", Image: "postgres:16"})
		rec = rollback(mcpStarter, fmt.Sprintf(`{"run_id":%d}`, hidden.ID))
		assert.Equal(t, http.StatusNotFound, rec.Code, "an out-of-scope run looks like a missing one")
		assert.Equal(t, "update run not found", covUpdatesErr(t, rec))
	})

	t.Run("runs that cannot be rolled back", func(t *testing.T) {
		for name, r := range map[string]UpdateRun{
			"failed run":          {Status: "failed"},
			"rolled back already": {RolledBackByRunID: 5},
		} {
			rec := byID(seed(r))
			assert.Equal(t, http.StatusConflict, rec.Code, name)
		}
		noPrev := UpdateRun{Subject: "web", Image: "nginx:1.25", Kind: "update", Status: "success", StartedAt: time.Now()}
		require.NoError(t, db.GormDB.Create(&noPrev).Error)
		rec := byID(noPrev)
		assert.Equal(t, http.StatusConflict, rec.Code)
		assert.Contains(t, covUpdatesErr(t, rec), "no previous image")
	})

	t.Run("platform container is protected", func(t *testing.T) {
		rec := byID(seed(UpdateRun{Subject: "lighthouse", Image: "lighthouse:latest"}))
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, covUpdatesErr(t, rec), "platform")
	})

	t.Run("previous image is gone", func(t *testing.T) {
		rec := byID(seed(UpdateRun{PreviousImageID: "sha256:pruned9999"}))
		assert.Equal(t, http.StatusConflict, rec.Code)
		assert.Contains(t, covUpdatesErr(t, rec), "no longer present")
	})

	t.Run("container no longer exists", func(t *testing.T) {
		rec := byID(seed(UpdateRun{Subject: "vanished"}))
		assert.GreaterOrEqual(t, rec.Code, 400)
		assert.Less(t, rec.Code, 500)
	})

	t.Run("concurrent edit of the container", func(t *testing.T) {
		run := seed(UpdateRun{})
		release, ok := tryLockEdit(h.fd.byName("web").ID)
		require.True(t, ok)
		rec := byID(run)
		release()
		assert.Equal(t, http.StatusConflict, rec.Code)
		assert.Equal(t, errEditInProgress.Error(), covUpdatesErr(t, rec))
		var stored UpdateRun
		require.NoError(t, db.GormDB.First(&stored, run.ID).Error)
		assert.Zero(t, stored.RolledBackByRunID)
	})

	t.Run("unhealthy rollback target fails", func(t *testing.T) {
		run := seed(UpdateRun{})
		h.fd.afterStart = func(c *container.InspectResponse) {
			if strings.HasPrefix(c.Name, "/web") {
				c.State.Health = &container.Health{Status: container.Unhealthy}
			}
		}
		defer func() { h.fd.afterStart = nil }()
		rec := byID(run)
		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
		var stored UpdateRun
		require.NoError(t, db.GormDB.First(&stored, run.ID).Error)
		assert.True(t, stored.CanRollback, "a failed rollback leaves the original run rollbackable")
		assert.Zero(t, stored.RolledBackByRunID)
		var failed UpdateRun
		require.NoError(t, db.GormDB.Where("kind = ? AND rollback_of_run_id = ?", "rollback", run.ID).First(&failed).Error)
		assert.NotEqual(t, "success", failed.Status)
	})

	t.Run("successful rollback by a permitted non-admin", func(t *testing.T) {
		run := seed(UpdateRun{PreviousDigest: "sha256:olddigest1111", NewDigest: covUpdatesNewDig})
		backupsBefore := backups
		rec := rollback(mcpStarter, fmt.Sprintf(`{"run_id":%d}`, run.ID))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var body struct {
			Status  string        `json:"status"`
			Message string        `json:"message"`
			Run     updateRunView `json:"run"`
		}
		covUpdatesJSON(t, rec, &body)
		assert.Equal(t, "success", body.Status)
		assert.Contains(t, body.Message, "Rolled back web to previous image")
		assert.Equal(t, "rollback", body.Run.Kind)
		assert.Equal(t, run.ID, body.Run.RollbackOfRunID)
		assert.Equal(t, mcpStarter, body.Run.ActorUserID)
		assert.Equal(t, "sha256:oldweb1111", body.Run.NewImageID)
		assert.Equal(t, backupsBefore+1, backups, "a safety backup is taken first")

		var orig UpdateRun
		require.NoError(t, db.GormDB.First(&orig, run.ID).Error)
		assert.False(t, orig.CanRollback)
		assert.Equal(t, body.Run.ID, orig.RolledBackByRunID)
		assert.EqualValues(t, 1, covUpdatesAuditCount(t, "UPDATE_ROLLBACK", "Container:web", "Success"))
		var legacy int64
		require.NoError(t, db.GormDB.Model(&db.UpdateRollbackLog{}).Where("container_name = ? AND status = ?", "web", "rolled_back").Count(&legacy).Error)
		assert.EqualValues(t, 1, legacy)

		// Data flow: the rollback appears in the run history and cannot be repeated.
		var runs []updateRunView
		covUpdatesJSON(t, covUpdatesDo(t, h, mcpAdmin, http.MethodGet, "/api/updates/runs", ""), &runs)
		require.NotEmpty(t, runs)
		assert.Equal(t, body.Run.ID, runs[0].ID)
		again := byID(orig)
		assert.Equal(t, http.StatusConflict, again.Code)
		assert.Contains(t, covUpdatesErr(t, again), "already been rolled back")
	})
}
