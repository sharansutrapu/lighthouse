package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type echoHandlerSource struct {
	create, update, remove, list func() echo.HandlerFunc
}

func suppressionHandlers(t *testing.T) echoHandlerSource {
	cli := supplyTestSetup(t)
	return echoHandlerSource{
		create: func() echo.HandlerFunc { return handleSupplyCreateSuppression(cli) },
		update: func() echo.HandlerFunc { return handleSupplyUpdateSuppression(cli) },
		remove: func() echo.HandlerFunc { return handleSupplyDeleteSuppression(cli) },
		list:   func() echo.HandlerFunc { return handleSupplyListSuppressions(cli) },
	}
}

func postSuppression(t *testing.T, h echoHandlerSource, userID int, body string) (int, map[string]interface{}) {
	t.Helper()
	rec := callHandler(t, h.create(), http.MethodPost, "/scans/suppressions", body, userID)
	var out map[string]interface{}
	if strings.HasPrefix(strings.TrimSpace(rec.Body.String()), "{") {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec.Code, out
}

func countSuppressions(t *testing.T) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.GormDB.Model(&scanner.VulnSuppression{}).Count(&n).Error)
	return n
}

func TestCreateSuppression_Permissions(t *testing.T) {
	h := suppressionHandlers(t)
	grantScans(t, mcpObserver) // restricted to ^web$, may run scans
	// mcpStarter is restricted to ^web$ and may NOT run scans.

	body := func(scope, image string) string {
		extra := ""
		if image != "" {
			extra = fmt.Sprintf(`,"image":%q`, image)
		}
		return fmt.Sprintf(`{"vuln_id":"CVE-2024-1111","scope":%q%s,"reason":"accepted by the owner","expires_in_days":30}`, scope, extra)
	}

	t.Run("an administrator may create any scope", func(t *testing.T) {
		code, out := postSuppression(t, h, mcpAdmin, body("global", ""))
		require.Equal(t, http.StatusCreated, code, out)
		assert.Equal(t, "CVE-2024-1111", out["vuln_id"])
		assert.Equal(t, "global", out["scope"])
		assert.Equal(t, true, out["can_edit"])
		code, _ = postSuppression(t, h, mcpAdmin, body("image", "postgres:16"))
		assert.Equal(t, http.StatusCreated, code, "admins may name any image")
		code, _ = postSuppression(t, h, mcpAdmin, `{"vuln_id":"CVE-2024-2222","scope":"team","team_id":1,"reason":"team accepts","expires_in_days":10}`)
		assert.Equal(t, http.StatusCreated, code)
	})
	t.Run("a user who may run scans: image scope on a visible image only", func(t *testing.T) {
		code, out := postSuppression(t, h, mcpObserver, body("", "nginx:alpine"))
		require.Equal(t, http.StatusCreated, code, out)
		assert.Equal(t, "image", out["scope"], "image is the default scope")
		assert.Equal(t, "docker.io/library/nginx:alpine", out["image"], "stored canonically")

		code, _ = postSuppression(t, h, mcpObserver, body("global", ""))
		assert.Equal(t, http.StatusForbidden, code)
		code, _ = postSuppression(t, h, mcpObserver, `{"vuln_id":"CVE-2024-3333","scope":"team","team_id":1,"reason":"nope","expires_in_days":1}`)
		assert.Equal(t, http.StatusForbidden, code)
		code, _ = postSuppression(t, h, mcpObserver, body("image", "postgres:16"))
		assert.Equal(t, http.StatusNotFound, code, "a hidden container's image does not exist for them")
		code, _ = postSuppression(t, h, mcpObserver, body("image", "never-heard-of:1"))
		assert.Equal(t, http.StatusNotFound, code)
	})
	t.Run("a user without scan permission may not suppress at all", func(t *testing.T) {
		code, _ := postSuppression(t, h, mcpStarter, body("image", "nginx:alpine"))
		assert.Equal(t, http.StatusForbidden, code)
	})
	t.Run("the token's claims do not matter, the database does", func(t *testing.T) {
		// callHandler sends admin claims for every user; the observer is not one.
		code, _ := postSuppression(t, h, mcpObserver, body("global", ""))
		assert.Equal(t, http.StatusForbidden, code)
	})
	t.Run("authentication", func(t *testing.T) {
		code, _ := postSuppression(t, h, 0, body("global", ""))
		assert.Equal(t, http.StatusUnauthorized, code)
		code, _ = postSuppression(t, h, mcpDeactivated, body("global", ""))
		assert.Equal(t, http.StatusForbidden, code)
	})
}

func TestCreateSuppression_Validation(t *testing.T) {
	h := suppressionHandlers(t)
	ok := func(overrides ...string) string {
		fields := map[string]string{
			"vuln_id": `"CVE-2024-4444"`, "scope": `"global"`, "reason": `"a good reason"`, "expires_in_days": `30`,
		}
		for _, o := range overrides {
			k, v, _ := strings.Cut(o, "=")
			if v == "-" {
				delete(fields, k)
			} else {
				fields[k] = v
			}
		}
		var parts []string
		for k, v := range fields {
			parts = append(parts, fmt.Sprintf("%q:%s", k, v))
		}
		return "{" + strings.Join(parts, ",") + "}"
	}

	tests := []struct {
		name string
		body string
		want int
	}{
		{"valid", ok(), http.StatusCreated},
		{"a reason is required", ok("reason=-"), http.StatusBadRequest},
		{"a blank reason is not a reason", ok(`reason="   \n  "`), http.StatusBadRequest},
		{"a very short reason", ok(`reason="ab"`), http.StatusBadRequest},
		{"an over-long reason", ok(`reason="` + strings.Repeat("x", 501) + `"`), http.StatusBadRequest},
		{"an expiry is required", ok("expires_in_days=-"), http.StatusBadRequest},
		{"zero days", ok("expires_in_days=0"), http.StatusBadRequest},
		{"negative days", ok("expires_in_days=-5"), http.StatusBadRequest},
		{"366 days is too long", ok("expires_in_days=366"), http.StatusBadRequest},
		{"365 days is the maximum", ok("expires_in_days=365", `vuln_id="CVE-2024-5555"`), http.StatusCreated},
		{"an expiry in the past", ok("expires_in_days=-", `expires_at="2020-01-01T00:00:00Z"`), http.StatusBadRequest},
		{"an expiry beyond a year", ok("expires_in_days=-", fmt.Sprintf(`expires_at=%q`, time.Now().AddDate(2, 0, 0).Format(time.RFC3339))), http.StatusBadRequest},
		{"an explicit expiry within a year", ok("expires_in_days=-", fmt.Sprintf(`expires_at=%q`, time.Now().AddDate(0, 6, 0).Format(time.RFC3339)), `vuln_id="CVE-2024-6666"`), http.StatusCreated},
		{"a malformed expiry", ok("expires_in_days=-", `expires_at="tomorrow"`), http.StatusBadRequest},
		{"vuln id: empty", ok(`vuln_id=""`), http.StatusBadRequest},
		{"vuln id: too short", ok(`vuln_id="ab"`), http.StatusBadRequest},
		{"vuln id: spaces", ok(`vuln_id="CVE 2024 1"`), http.StatusBadRequest},
		{"vuln id: traversal", ok(`vuln_id="../../etc/passwd"`), http.StatusBadRequest},
		{"vuln id: injection", ok(`vuln_id="CVE-2024-1'; DROP TABLE vuln_suppressions;--"`), http.StatusBadRequest},
		{"vuln id: too long", ok(`vuln_id="` + strings.Repeat("A", 65) + `"`), http.StatusBadRequest},
		{"vuln id: other advisory schemes are fine", ok(`vuln_id="ghsa-35jh-r3h4-6jhm"`), http.StatusCreated},
		{"unknown scope", ok(`scope="everyone"`), http.StatusBadRequest},
		{"image scope needs an image", ok(`scope="image"`), http.StatusBadRequest},
		{"image scope with a flag-like image", ok(`scope="image"`, `image="--privileged"`), http.StatusBadRequest},
		{"team scope needs a team", ok(`scope="team"`), http.StatusBadRequest},
		{"team scope with an unknown team", ok(`scope="team"`, `team_id=999`), http.StatusBadRequest},
		{"owner too long", ok(`owner="` + strings.Repeat("o", 101) + `"`), http.StatusBadRequest},
		{"not json", `{ nope`, http.StatusBadRequest},
		{"wrong types", `{"vuln_id":5,"reason":[],"expires_in_days":"soon"}`, http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Each case starts from a clean table so cases cannot influence each other.
			require.NoError(t, db.GormDB.Where("1 = 1").Delete(&scanner.VulnSuppression{}).Error)
			code, out := postSuppression(t, h, mcpAdmin, tc.body)
			assert.Equal(t, tc.want, code, "%v", out)
			if tc.want == http.StatusBadRequest {
				assert.EqualValues(t, 0, countSuppressions(t), "nothing is stored for a rejected request")
			}
		})
	}

	t.Run("the stored values are normalised", func(t *testing.T) {
		require.NoError(t, db.GormDB.Where("1 = 1").Delete(&scanner.VulnSuppression{}).Error)
		code, _ := postSuppression(t, h, mcpAdmin, `{"vuln_id":" cve-2024-7777 ","scope":"global","reason":"line one\nline two\t\ttabbed","owner":"  Alice\nB ","expires_in_days":7}`)
		require.Equal(t, http.StatusCreated, code)
		var s scanner.VulnSuppression
		require.NoError(t, db.GormDB.First(&s).Error)
		assert.Equal(t, "CVE-2024-7777", s.VulnID)
		assert.Equal(t, "line one line two tabbed", s.Reason, "line breaks cannot reach logs, CSV or documents")
		assert.Equal(t, "Alice B", s.Owner)
		assert.WithinDuration(t, time.Now().Add(7*24*time.Hour), s.ExpiresAt, time.Minute)
		assert.Equal(t, "u", s.CreatedBy)
	})
	t.Run("the owner defaults to the creator", func(t *testing.T) {
		require.NoError(t, db.GormDB.Where("1 = 1").Delete(&scanner.VulnSuppression{}).Error)
		_, _ = postSuppression(t, h, mcpAdmin, ok(`scope="global"`))
		var s scanner.VulnSuppression
		require.NoError(t, db.GormDB.First(&s).Error)
		assert.Equal(t, "u", s.Owner)
	})
	t.Run("an oversized body is refused", func(t *testing.T) {
		big := `{"vuln_id":"CVE-2024-1","reason":"` + strings.Repeat("x", 20<<10) + `","expires_in_days":1}`
		code, _ := postSuppression(t, h, mcpAdmin, big)
		assert.Equal(t, http.StatusBadRequest, code)
	})
}

func TestCreateSuppression_ReplayAndDuplicates(t *testing.T) {
	h := suppressionHandlers(t)
	body := `{"vuln_id":"CVE-2024-8888","scope":"global","reason":"accepted","expires_in_days":30}`
	code, _ := postSuppression(t, h, mcpAdmin, body)
	require.Equal(t, http.StatusCreated, code)
	code, out := postSuppression(t, h, mcpAdmin, body)
	assert.Equal(t, http.StatusConflict, code, "a replayed request does not create a second one: %v", out)
	assert.EqualValues(t, 1, countSuppressions(t))

	code, _ = postSuppression(t, h, mcpAdmin, `{"vuln_id":"CVE-2024-8888","scope":"image","image":"nginx:alpine","reason":"accepted","expires_in_days":30}`)
	assert.Equal(t, http.StatusCreated, code, "another scope is a different suppression")
	code, _ = postSuppression(t, h, mcpAdmin, `{"vuln_id":"CVE-2024-8888","scope":"image","image":"docker.io/library/nginx:alpine","reason":"again","expires_in_days":30}`)
	assert.Equal(t, http.StatusConflict, code, "the same image under another spelling is the same image")

	require.NoError(t, db.GormDB.Model(&scanner.VulnSuppression{}).Where("scope = ?", "global").Update("expires_at", time.Now().Add(-time.Hour)).Error)
	code, _ = postSuppression(t, h, mcpAdmin, body)
	assert.Equal(t, http.StatusCreated, code, "once the old one has expired it can be renewed")
}

func TestCreateSuppression_IsAudited(t *testing.T) {
	h := suppressionHandlers(t)
	code, _ := postSuppression(t, h, mcpAdmin, `{"vuln_id":"CVE-2024-9999","scope":"global","reason":"audit me","expires_in_days":5}`)
	require.Equal(t, http.StatusCreated, code)
	var entry db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "SUPPRESS_VULN").First(&entry).Error)
	assert.Equal(t, "Vuln:CVE-2024-9999", entry.Resource)
	assert.Contains(t, entry.Message, "audit me")
	assert.Contains(t, entry.Message, "scope=global")
}

func TestUpdateAndDeleteSuppression(t *testing.T) {
	h := suppressionHandlers(t)
	grantScans(t, mcpObserver)
	global := suppress(t, "CVE-2024-0001", scanner.ScopeGlobal, "", time.Hour)
	visibleImage := suppress(t, "CVE-2024-0002", scanner.ScopeImage, scanner.CanonicalRef("nginx:alpine"), time.Hour)
	hiddenImage := suppress(t, "CVE-2024-0003", scanner.ScopeImage, scanner.CanonicalRef("postgres:16"), time.Hour)
	put := func(user int, id, body string) int {
		return callHandler(t, h.update(), http.MethodPut, "/scans/suppressions/"+url.PathEscape(id), body, user, "id", id).Code
	}
	del := func(user int, id string) int {
		return callHandler(t, h.remove(), http.MethodDelete, "/scans/suppressions/"+url.PathEscape(id), "", user, "id", id).Code
	}

	t.Run("update", func(t *testing.T) {
		assert.Equal(t, http.StatusOK, put(mcpAdmin, itoa(int(global.ID)), `{"reason":"new reason","owner":"bob","expires_in_days":90,"vuln_id":"CVE-9999-9999","scope":"image"}`))
		var s scanner.VulnSuppression
		require.NoError(t, db.GormDB.First(&s, global.ID).Error)
		assert.Equal(t, "new reason", s.Reason)
		assert.Equal(t, "bob", s.Owner)
		assert.WithinDuration(t, time.Now().Add(90*24*time.Hour), s.ExpiresAt, time.Minute)
		assert.Equal(t, "CVE-2024-0001", s.VulnID, "what it applies to cannot be changed")
		assert.Equal(t, "global", s.Scope)

		assert.Equal(t, http.StatusOK, put(mcpObserver, itoa(int(visibleImage.ID)), `{"expires_in_days":10}`), "a scan user may change an image suppression they can see")
		assert.Equal(t, http.StatusNotFound, put(mcpObserver, itoa(int(global.ID)), `{"reason":"hijack"}`), "global ones are not theirs: they look nonexistent")
		assert.Equal(t, http.StatusNotFound, put(mcpObserver, itoa(int(hiddenImage.ID)), `{"reason":"hijack"}`), "an image they cannot see looks nonexistent")
		assert.Equal(t, http.StatusForbidden, put(mcpStarter, itoa(int(visibleImage.ID)), `{"reason":"hijack"}`), "visible but without scan permission")

		assert.Equal(t, http.StatusBadRequest, put(mcpAdmin, itoa(int(global.ID)), `{"expires_in_days":400}`))
		assert.Equal(t, http.StatusBadRequest, put(mcpAdmin, itoa(int(global.ID)), `{"expires_at":"2001-01-01T00:00:00Z"}`))
		assert.Equal(t, http.StatusBadRequest, put(mcpAdmin, itoa(int(global.ID)), `{"reason":"`+strings.Repeat("x", 501)+`"}`))
		assert.Equal(t, http.StatusBadRequest, put(mcpAdmin, itoa(int(global.ID)), `{ nope`))
		assert.Equal(t, http.StatusUnauthorized, put(0, itoa(int(global.ID)), `{}`))
	})
	t.Run("hostile ids", func(t *testing.T) {
		for _, bad := range []string{"abc", "0", "-1", "1 OR 1=1", "1;DELETE FROM vuln_suppressions", "99999999999999999999"} {
			assert.Equal(t, http.StatusBadRequest, put(mcpAdmin, bad, `{"reason":"x1x"}`), bad)
			assert.Equal(t, http.StatusBadRequest, del(mcpAdmin, bad), bad)
		}
		assert.Equal(t, http.StatusNotFound, put(mcpAdmin, "424242", `{"reason":"xxx"}`))
		assert.Equal(t, http.StatusNotFound, del(mcpAdmin, "424242"))
		assert.EqualValues(t, 3, countSuppressions(t))
	})
	t.Run("delete", func(t *testing.T) {
		assert.Equal(t, http.StatusNotFound, del(mcpObserver, itoa(int(global.ID))))
		assert.Equal(t, http.StatusNotFound, del(mcpObserver, itoa(int(hiddenImage.ID))))
		assert.Equal(t, http.StatusForbidden, del(mcpStarter, itoa(int(visibleImage.ID))))
		assert.EqualValues(t, 3, countSuppressions(t), "nothing was removed by the refused attempts")

		assert.Equal(t, http.StatusNoContent, del(mcpObserver, itoa(int(visibleImage.ID))))
		assert.Equal(t, http.StatusNotFound, del(mcpObserver, itoa(int(visibleImage.ID))), "a replayed delete finds nothing")
		assert.Equal(t, http.StatusNoContent, del(mcpAdmin, itoa(int(global.ID))))
		assert.Equal(t, http.StatusNoContent, del(mcpAdmin, itoa(int(hiddenImage.ID))))
		assert.EqualValues(t, 0, countSuppressions(t))
		assert.Equal(t, http.StatusUnauthorized, del(0, "1"))
	})
	t.Run("both are audited", func(t *testing.T) {
		var n int64
		require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("action IN ?", []string{"UPDATE_SUPPRESSION", "REMOVE_SUPPRESSION"}).Count(&n).Error)
		assert.GreaterOrEqual(t, n, int64(4))
	})
}

func TestListSuppressions(t *testing.T) {
	h := suppressionHandlers(t)
	grantScans(t, mcpObserver)
	restrictedTeam(t, 7, "^web$")
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpObserver).Update("team_id", 7).Error)
	patternGeneration.Add(1)
	suppress(t, "CVE-2024-0001", scanner.ScopeGlobal, "", time.Hour)
	suppress(t, "CVE-2024-0002", scanner.ScopeImage, scanner.CanonicalRef("nginx:alpine"), time.Hour)
	suppress(t, "CVE-2024-0003", scanner.ScopeImage, scanner.CanonicalRef("postgres:16"), time.Hour)
	suppress(t, "CVE-2024-0004", scanner.ScopeGlobal, "", -time.Hour)
	mine := suppress(t, "CVE-2024-0005", scanner.ScopeTeam, "", time.Hour)
	other := suppress(t, "CVE-2024-0006", scanner.ScopeTeam, "", time.Hour)
	team1, team2 := uint(7), uint(8)
	require.NoError(t, db.GormDB.Model(&scanner.VulnSuppression{}).Where("id = ?", mine.ID).Update("team_id", team1).Error)
	require.NoError(t, db.GormDB.Model(&scanner.VulnSuppression{}).Where("id = ?", other.ID).Update("team_id", team2).Error)

	list := func(user int, query string) (ids []string, out map[string]interface{}) {
		rec := callHandler(t, h.list(), http.MethodGet, "/scans/suppressions"+query, "", user)
		require.Equal(t, http.StatusOK, rec.Code)
		decodeBody(t, rec, &out)
		for _, s := range out["suppressions"].([]interface{}) {
			ids = append(ids, s.(map[string]interface{})["vuln_id"].(string))
		}
		return ids, out
	}

	ids, out := list(mcpAdmin, "")
	assert.ElementsMatch(t, []string{"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0005", "CVE-2024-0006"}, ids, "admin sees everything active")
	assert.Equal(t, true, out["can_global"])
	assert.EqualValues(t, 365, out["max_days"])

	ids, _ = list(mcpAdmin, "?include_expired=1")
	assert.Contains(t, ids, "CVE-2024-0004")

	ids, out = list(mcpObserver, "")
	assert.ElementsMatch(t, []string{"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0005"}, ids,
		"global, their own container's image and their team's; not another image, not another team")
	assert.Equal(t, false, out["can_global"])
	assert.Equal(t, true, out["can_create"])
	for _, s := range out["suppressions"].([]interface{}) {
		m := s.(map[string]interface{})
		assert.Equal(t, m["scope"] == "image", m["can_edit"], "only image suppressions are theirs to edit: %v", m)
	}

	ids, out = list(mcpStarter, "")
	assert.ElementsMatch(t, []string{"CVE-2024-0001", "CVE-2024-0002"}, ids, "without a team they see the global ones and their container's image")
	assert.Equal(t, false, out["can_create"])
	for _, s := range out["suppressions"].([]interface{}) {
		assert.Equal(t, false, s.(map[string]interface{})["can_edit"], "and may change none of them")
	}

	ids, _ = list(mcpAdmin, "?vuln_id=cve-2024-0002")
	assert.Equal(t, []string{"CVE-2024-0002"}, ids)
	ids, _ = list(mcpAdmin, "?vuln_id="+url.QueryEscape("' OR '1'='1"))
	assert.Empty(t, ids, "filters are bound parameters")

	assert.Equal(t, http.StatusUnauthorized, callHandler(t, h.list(), http.MethodGet, "/scans/suppressions", "", 0).Code)
}

// ─── OpenVEX ─────────────────────────────────────────────────────────────────

func TestSupplyTruncateKeepsValidUTF8(t *testing.T) {
	got := supplyTruncate(strings.Repeat("é", 10), 5)
	assert.True(t, utf8.ValidString(got), "a cut inside a multi-byte character must not leave invalid UTF-8")
	assert.Equal(t, "éé", got)
	assert.Equal(t, "abc", supplyTruncate("abc", 5))
}

func TestVEXExportAndImport(t *testing.T) {
	cli := supplyTestSetup(t)
	grantScans(t, mcpObserver)
	export, importer := handleSupplyExportVEX(), handleSupplyImportVEX(cli)

	suppress(t, "CVE-2024-0001", scanner.ScopeImage, scanner.CanonicalRef("nginx:alpine"), time.Hour)
	suppress(t, "CVE-2024-0002", scanner.ScopeGlobal, "", time.Hour)
	suppress(t, "CVE-2024-0003", scanner.ScopeGlobal, "", -time.Hour) // expired: not exported

	t.Run("export is administrator only", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden, callHandler(t, export, http.MethodGet, "/scans/vex", "", mcpObserver).Code)
		assert.Equal(t, http.StatusUnauthorized, callHandler(t, export, http.MethodGet, "/scans/vex", "", 0).Code)
		rec := callHandler(t, export, http.MethodGet, "/scans/vex", "", mcpAdmin)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Header().Get("Content-Disposition"), "openvex")
		var doc scanner.VEXDocument
		decodeBody(t, rec, &doc)
		assert.Equal(t, "https://openvex.dev/ns/v0.2.0", doc.Context)
		require.Len(t, doc.Statements, 2, "only active suppressions")
		assert.Equal(t, "not_affected", doc.Statements[0].Status)
	})

	doc := func(statements string) string {
		return `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","author":"Security Team\nwith newline","timestamp":"2026-12-01T00:00:00Z","version":1,"statements":[` + statements + `]}`
	}
	imp := func(user int, query, body string) (int, map[string]interface{}) {
		rec := callHandler(t, importer, http.MethodPost, "/scans/vex"+query, body, user)
		var out map[string]interface{}
		if rec.Code == http.StatusOK {
			decodeBody(t, rec, &out)
		}
		return rec.Code, out
	}

	t.Run("import is administrator only", func(t *testing.T) {
		code, _ := imp(mcpObserver, "", doc(""))
		assert.Equal(t, http.StatusForbidden, code)
		code, _ = imp(0, "", doc(""))
		assert.Equal(t, http.StatusUnauthorized, code)
		assert.EqualValues(t, 3, countSuppressions(t))
	})
	t.Run("statements become image suppressions", func(t *testing.T) {
		code, out := imp(mcpAdmin, "?expires_in_days=30", doc(`
			{"vulnerability":{"name":"CVE-2024-1001"},"products":[{"@id":"redis:7"},{"@id":"pkg:oci/nginx?repository_url=docker.io%2Flibrary%2Fnginx&tag=1.27"}],"status":"not_affected","impact_statement":"not reachable"},
			{"vulnerability":"CVE-2024-1002","products":[{"@id":"redis:7"}],"status":"fixed","justification":"component_not_present"},
			{"vulnerability":{"name":"CVE-2024-1003"},"products":[{"@id":"redis:7"}],"status":"affected"},
			{"vulnerability":{"name":"CVE-2024-1004"},"products":[{"@id":"pkg:npm/lodash@4"}],"status":"not_affected"},
			{"vulnerability":{"name":"not a vuln id!"},"products":[{"@id":"redis:7"}],"status":"not_affected"},
			{"vulnerability":{"@id":"https://nvd.nist.gov/vuln/detail/CVE-2024-1005"},"products":[{"@id":"redis:7"}],"status":"not_affected"}`))
		require.Equal(t, http.StatusOK, code)
		assert.EqualValues(t, 4, out["created"], "1001 x2 images, 1002, 1005")
		skipped := out["skipped"].([]interface{})
		assert.Len(t, skipped, 3, "affected, non-image product, junk id")

		var s scanner.VulnSuppression
		require.NoError(t, db.GormDB.Where("vuln_id = ? AND image = ?", "CVE-2024-1001", "docker.io/library/nginx:1.27").First(&s).Error)
		assert.Equal(t, "image", s.Scope)
		assert.Equal(t, "not reachable", s.Reason)
		assert.Equal(t, "Security Team with newline", s.Owner)
		assert.WithinDuration(t, time.Now().Add(30*24*time.Hour), s.ExpiresAt, time.Minute)
		var second, third scanner.VulnSuppression // First() would reuse a populated struct's id as a condition
		require.NoError(t, db.GormDB.Where("vuln_id = ?", "CVE-2024-1002").First(&second).Error)
		assert.Equal(t, "component not present", second.Reason)
		require.NoError(t, db.GormDB.Where("vuln_id = ?", "CVE-2024-1005").First(&third).Error)
		assert.Equal(t, "docker.io/library/redis:7", third.Image)
	})
	t.Run("a replayed import creates nothing new", func(t *testing.T) {
		before := countSuppressions(t)
		code, out := imp(mcpAdmin, "", doc(`{"vulnerability":{"name":"CVE-2024-1002"},"products":[{"@id":"redis:7"}],"status":"fixed"}`))
		require.Equal(t, http.StatusOK, code)
		assert.EqualValues(t, 0, out["created"])
		assert.Equal(t, before, countSuppressions(t))
	})
	t.Run("the expiry is clamped to the maximum", func(t *testing.T) {
		code, _ := imp(mcpAdmin, "?expires_in_days=9999", doc(`{"vulnerability":{"name":"CVE-2024-2001"},"products":[{"@id":"redis:7"}],"status":"fixed"}`))
		require.Equal(t, http.StatusOK, code)
		var s scanner.VulnSuppression
		require.NoError(t, db.GormDB.Where("vuln_id = ?", "CVE-2024-2001").First(&s).Error)
		assert.WithinDuration(t, time.Now().Add(365*24*time.Hour), s.ExpiresAt, time.Minute)
	})
	t.Run("bad documents", func(t *testing.T) {
		for name, body := range map[string]string{
			"not json":    "{ nope",
			"not openvex": `{"@context":"https://example.com/x","statements":[]}`,
			"empty":       "",
			"too many":    doc(strings.TrimSuffix(strings.Repeat(`{"vulnerability":{"name":"CVE-2024-1"},"products":[],"status":"fixed"},`, 501), ",")),
		} {
			code, _ := imp(mcpAdmin, "", body)
			assert.Equal(t, http.StatusBadRequest, code, name)
		}
		code, _ := imp(mcpAdmin, "", strings.Repeat("a", 2<<20))
		assert.Equal(t, http.StatusRequestEntityTooLarge, code, "documents above 1 MiB are refused")
	})
	t.Run("imports are audited", func(t *testing.T) {
		var n int64
		require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("action = ?", "VEX_IMPORT").Count(&n).Error)
		assert.GreaterOrEqual(t, n, int64(3))
	})
}

// ─── intel endpoints ─────────────────────────────────────────────────────────

func TestIntelEndpoints(t *testing.T) {
	cli := supplyTestSetup(t)
	grantScans(t, mcpObserver)
	orig := scanner.RefreshIntelFunc
	t.Cleanup(func() { scanner.RefreshIntelFunc = orig })
	refreshes := 0
	scanner.RefreshIntelFunc = func(context.Context) scanner.IntelRefresh {
		refreshes++
		return scanner.IntelRefresh{EPSS: scanner.FeedResult{OK: true, Count: 3}, KEV: scanner.FeedResult{Error: "download failed: HTTP 503"}}
	}
	supplyLastManualIntel = time.Time{}
	t.Cleanup(func() { supplyLastManualIntel = time.Time{} })

	state, refresh := handleSupplyIntel(), handleSupplyRefreshIntel(cli)

	t.Run("the state is readable by anyone signed in", func(t *testing.T) {
		require.NoError(t, db.GormDB.Create(&scanner.VulnIntel{CVE: "CVE-2024-1", EPSS: 0.1, KEV: true}).Error)
		rec := callHandler(t, state, http.MethodGet, "/scans/intel", "", mcpObserver)
		require.Equal(t, http.StatusOK, rec.Code)
		var out map[string]interface{}
		decodeBody(t, rec, &out)
		assert.EqualValues(t, 1, out["entries"])
		assert.EqualValues(t, 1, out["kev_entries"])
		assert.Equal(t, http.StatusUnauthorized, callHandler(t, state, http.MethodGet, "/scans/intel", "", 0).Code)
	})
	t.Run("refreshing is administrator only", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden, callHandler(t, refresh, http.MethodPost, "/scans/intel/refresh", "", mcpObserver).Code)
		assert.Equal(t, http.StatusUnauthorized, callHandler(t, refresh, http.MethodPost, "/scans/intel/refresh", "", 0).Code)
		assert.Zero(t, refreshes)
	})
	t.Run("a refresh runs once, then is rate limited", func(t *testing.T) {
		rec := callHandler(t, refresh, http.MethodPost, "/scans/intel/refresh", "", mcpAdmin)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), `"count":3`)
		assert.Equal(t, 1, refreshes)

		rec = callHandler(t, refresh, http.MethodPost, "/scans/intel/refresh", "", mcpAdmin)
		assert.Equal(t, http.StatusTooManyRequests, rec.Code, "a replayed or hammered refresh does not reach the feeds")
		assert.NotEmpty(t, rec.Header().Get("Retry-After"))
		assert.Equal(t, 1, refreshes)

		supplyLastManualIntel = time.Now().Add(-supplyIntelRefreshGap - time.Second)
		assert.Equal(t, http.StatusOK, callHandler(t, refresh, http.MethodPost, "/scans/intel/refresh", "", mcpAdmin).Code)
		assert.Equal(t, 2, refreshes)

		var n int64
		require.NoError(t, db.GormDB.Model(&db.AuditLog{}).Where("action = ?", "REFRESH_INTEL").Count(&n).Error)
		assert.EqualValues(t, 2, n)
	})
}
