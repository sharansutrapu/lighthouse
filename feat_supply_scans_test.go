package main

import (
	"encoding/csv"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	digA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	digC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

var twoFindings = trivyJSON(
	tv{"CVE-2023-0001", "openssl", "1.0", "1.1", "CRITICAL"},
	tv{"CVE-2023-0002", "zlib", "2.0", "", "LOW"},
)

// ─── GET /api/images/scans ───────────────────────────────────────────────────

func TestImagesScans_KeepsItsShapeAndAppliesSuppressions(t *testing.T) {
	cli := supplyTestSetup(t)
	supplySeedScan(t, "nginx:alpine", digA, time.Hour, twoFindings)
	suppress(t, "CVE-2023-0001", scanner.ScopeGlobal, "", 24*time.Hour)
	get := func(query string) map[string]interface{} {
		rec := callHandlerAs(t, handleGETImagesScans(cli), http.MethodGet, "/images/scans?image=nginx:alpine"+query, mcpAdmin)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out map[string]interface{}
		decodeBody(t, rec, &out)
		return out
	}

	out := get("")
	for _, key := range []string{"id", "image", "result", "created_at"} {
		assert.Contains(t, out, key, "the response shape every existing consumer relies on")
	}
	assert.Equal(t, "nginx:alpine", out["image"])
	result := out["result"].(string)
	assert.NotContains(t, result, "CVE-2023-0001", "a suppressed finding is hidden by default")
	assert.Contains(t, result, "CVE-2023-0002")
	assert.EqualValues(t, 1, out["suppressed_count"])
	suppressed := out["suppressed"].([]interface{})
	require.Len(t, suppressed, 1)
	first := suppressed[0].(map[string]interface{})
	assert.Equal(t, "CVE-2023-0001", first["vulnerability_id"])
	assert.Equal(t, "because", first["suppression"].(map[string]interface{})["reason"], "listed with the reason")
	assert.EqualValues(t, 1, out["counts"].(map[string]interface{})["total"])

	t.Run("include_suppressed keeps and flags them", func(t *testing.T) {
		out := get("&include_suppressed=1")
		assert.Contains(t, out["result"].(string), "CVE-2023-0001")
		assert.Contains(t, out["result"].(string), `"suppressed":true`)
		assert.EqualValues(t, 1, out["suppressed_count"])
		assert.NotContains(t, out, "suppressed")
	})
	t.Run("fixable=1 keeps findings that have a fix", func(t *testing.T) {
		out := get("&include_suppressed=1&fixable=1")
		assert.Contains(t, out["result"].(string), "CVE-2023-0001")
		assert.NotContains(t, out["result"].(string), "CVE-2023-0002")
	})
	t.Run("enrich=1 adds epss, kev, fix_available and priority", func(t *testing.T) {
		require.NoError(t, db.GormDB.Create(&scanner.VulnIntel{CVE: "CVE-2023-0002", EPSS: 0.42, Percentile: 0.9, KEV: true}).Error)
		out := get("&enrich=1")
		result := out["result"].(string)
		assert.Contains(t, result, `"epss":0.42`)
		assert.Contains(t, result, `"kev":true`)
		assert.Contains(t, result, `"fix_available":false`)
		assert.Contains(t, result, `"priority":`)
	})
}

func TestImagesScans_OnlyActiveAndApplicableSuppressionsApply(t *testing.T) {
	cli := supplyTestSetup(t)
	restrictedTeam(t, 7, "^web$")
	supplySeedScan(t, "nginx:alpine", digA, time.Hour, twoFindings)
	suppress(t, "CVE-2023-0001", scanner.ScopeGlobal, "", -time.Minute)                              // expired
	suppress(t, "CVE-2023-0002", scanner.ScopeImage, scanner.CanonicalRef("postgres:16"), time.Hour) // another image
	team := suppress(t, "CVE-2023-0001", scanner.ScopeTeam, "", time.Hour)
	require.NoError(t, db.GormDB.Model(&scanner.VulnSuppression{}).Where("id = ?", team.ID).Update("team_id", 7).Error)

	rec := callHandlerAs(t, handleGETImagesScans(cli), http.MethodGet, "/images/scans?image=nginx:alpine", mcpAdmin)
	var out map[string]interface{}
	decodeBody(t, rec, &out)
	assert.Contains(t, out["result"], "CVE-2023-0001", "an expired suppression stops applying by itself")
	assert.Contains(t, out["result"], "CVE-2023-0002", "an image suppression applies to that image only")
	assert.EqualValues(t, 0, out["suppressed_count"])

	// The team suppression only changes what that team's members see.
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpObserver).Update("team_id", 7).Error)
	patternGeneration.Add(1)
	rec = callHandlerAs(t, handleGETImagesScans(cli), http.MethodGet, "/images/scans?image=nginx:alpine", mcpObserver)
	decodeBody(t, rec, &out)
	assert.NotContains(t, out["result"], "CVE-2023-0001", "the member of the team does not see it")
	rec = callHandlerAs(t, handleGETImagesScans(cli), http.MethodGet, "/images/scans?image=nginx:alpine", mcpAdmin)
	decodeBody(t, rec, &out)
	assert.Contains(t, out["result"], "CVE-2023-0001", "everyone else still does")
}

func TestImagesScans_PlainResultsAndFailureMarkersPassThrough(t *testing.T) {
	cli := supplyTestSetup(t)
	supplySeedScan(t, "nginx:alpine", "", time.Hour, `{}`)
	rec := callHandlerAs(t, handleGETImagesScans(cli), http.MethodGet, "/images/scans?image=nginx:alpine", mcpAdmin)
	require.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	decodeBody(t, rec, &out)
	assert.Equal(t, "{}", out["result"])

	supplySeedScan(t, "nginx:alpine", "", 0, `{"Error":"trivy scan failed: boom"}`)
	rec = callHandlerAs(t, handleGETImagesScans(cli), http.MethodGet, "/images/scans?image=nginx:alpine", mcpAdmin)
	decodeBody(t, rec, &out)
	assert.Equal(t, `{"Error":"trivy scan failed: boom"}`, out["result"])

	supplySeedScan(t, "nginx:alpine", "", -time.Minute, `not json at all`)
	suppress(t, "CVE-1", scanner.ScopeGlobal, "", time.Hour)
	rec = callHandlerAs(t, handleGETImagesScans(cli), http.MethodGet, "/images/scans?image=nginx:alpine&enrich=1", mcpAdmin)
	assert.Equal(t, http.StatusOK, rec.Code, "an unreadable stored result is returned as stored, not as a server error")
}

// ─── GET /api/scans/history ──────────────────────────────────────────────────

func TestScanHistory(t *testing.T) {
	cli := supplyTestSetup(t)
	supplySeedScan(t, "nginx:alpine", digA, 3*time.Hour, trivyJSON(tv{"CVE-2023-0001", "openssl", "1.0", "1.1", "CRITICAL"}))
	supplySeedScan(t, "nginx:alpine", digA, 2*time.Hour, `{"Error":"trivy scan failed: registry down"}`)
	supplySeedScan(t, "nginx:alpine", digB, time.Hour, twoFindings)
	supplySeedScan(t, "postgres:16", digC, time.Hour, twoFindings)
	suppress(t, "CVE-2023-0002", scanner.ScopeGlobal, "", time.Hour)
	h := handleSupplyHistory(cli)

	rec := callHandler(t, h, http.MethodGet, "/scans/history?image=nginx:alpine", "", mcpAdmin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out struct {
		Image string `json:"image"`
		Scans []struct {
			ID              int            `json:"id"`
			ImageDigest     string         `json:"image_digest"`
			Status          string         `json:"status"`
			Error           string         `json:"error"`
			Counts          scanner.Counts `json:"counts"`
			SuppressedCount int            `json:"suppressed_count"`
		} `json:"scans"`
	}
	decodeBody(t, rec, &out)
	require.Len(t, out.Scans, 3)
	assert.Equal(t, digB, out.Scans[0].ImageDigest, "newest first")
	assert.Equal(t, "ok", out.Scans[0].Status)
	assert.Equal(t, 1, out.Scans[0].Counts.Total, "counted after the suppression")
	assert.Equal(t, 1, out.Scans[0].Counts.Critical)
	assert.Equal(t, 1, out.Scans[0].SuppressedCount)
	assert.Equal(t, "error", out.Scans[1].Status)
	assert.Contains(t, out.Scans[1].Error, "registry down")
	assert.Equal(t, "ok", out.Scans[2].Status)
	assert.Equal(t, 1, out.Scans[2].Counts.Critical)

	t.Run("limit", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/scans/history?image=nginx:alpine&limit=1", "", mcpAdmin)
		decodeBody(t, rec, &out)
		assert.Len(t, out.Scans, 1)
		rec = callHandler(t, h, http.MethodGet, "/scans/history?image=nginx:alpine&limit=9999", "", mcpAdmin)
		decodeBody(t, rec, &out)
		assert.Len(t, out.Scans, 3, "an excessive limit is clamped, not an error")
	})
	t.Run("a restricted user sees history only for images of containers they can see", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/scans/history?image=nginx:alpine", "", mcpObserver)
		decodeBody(t, rec, &out)
		assert.Len(t, out.Scans, 3)
		rec = callHandler(t, h, http.MethodGet, "/scans/history?image=postgres:16", "", mcpObserver)
		require.Equal(t, http.StatusOK, rec.Code)
		decodeBody(t, rec, &out)
		assert.Empty(t, out.Scans, "a hidden image looks exactly like one that was never scanned")
		rec = callHandler(t, h, http.MethodGet, "/scans/history?image=never-scanned:1", "", mcpObserver)
		decodeBody(t, rec, &out)
		assert.Empty(t, out.Scans)
	})
	t.Run("authentication and input", func(t *testing.T) {
		assert.Equal(t, http.StatusUnauthorized, callHandler(t, h, http.MethodGet, "/scans/history?image=nginx:alpine", "", 0).Code)
		assert.Equal(t, http.StatusForbidden, callHandler(t, h, http.MethodGet, "/scans/history?image=nginx:alpine", "", mcpDeactivated).Code,
			"a deactivated account is refused even with an admin token")
		for _, bad := range []string{"", "--server=http://169.254.169.254", "a%20b", strings.Repeat("a", 600), "nginx;rm", "UPPER:Case:x"} {
			rec := callHandler(t, h, http.MethodGet, "/scans/history?image="+url.QueryEscape(bad), "", mcpAdmin)
			assert.Equal(t, http.StatusBadRequest, rec.Code, bad)
		}
	})
}

// ─── GET /api/scans/diff ─────────────────────────────────────────────────────

func TestScanDiff(t *testing.T) {
	cli := supplyTestSetup(t)
	before := supplySeedScan(t, "nginx:alpine", digA, 3*time.Hour, trivyJSON(
		tv{"CVE-2023-0001", "openssl", "1.0", "1.1", "CRITICAL"},
		tv{"CVE-2023-0002", "zlib", "2.0", "", "LOW"},
		tv{"CVE-2023-0003", "curl", "7.0", "7.1", "HIGH"},
	))
	failed := supplySeedScan(t, "nginx:alpine", digA, 2*time.Hour, `{"Error":"trivy scan failed"}`)
	after := supplySeedScan(t, "nginx:alpine", digB, time.Hour, trivyJSON(
		tv{"CVE-2023-0002", "zlib", "2.0", "", "LOW"},
		tv{"CVE-2023-0004", "busybox", "1.0", "1.2", "HIGH"},
	))
	other := supplySeedScan(t, "postgres:16", digC, time.Hour, twoFindings)
	h := handleSupplyDiff(cli)

	type finding struct {
		ID       string `json:"vulnerability_id"`
		Pkg      string `json:"package"`
		Priority int    `json:"priority"`
		Fix      bool   `json:"fix_available"`
	}
	var out struct {
		From          struct{ ID int } `json:"from"`
		To            struct{ ID int } `json:"to"`
		DigestChanged bool             `json:"digest_changed"`
		Counts        map[string]int   `json:"counts"`
		New           []finding        `json:"new"`
		Fixed         []finding        `json:"fixed"`
		Unchanged     []finding        `json:"unchanged"`
	}
	ids := func(fs []finding) []string {
		var r []string
		for _, f := range fs {
			r = append(r, f.ID)
		}
		return r
	}

	t.Run("by default the two newest successful scans, skipping failure markers", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/scans/diff?image=nginx:alpine", "", mcpAdmin)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		decodeBody(t, rec, &out)
		assert.Equal(t, before.ID, out.From.ID)
		assert.Equal(t, after.ID, out.To.ID)
		assert.True(t, out.DigestChanged)
		assert.Equal(t, []string{"CVE-2023-0004"}, ids(out.New))
		assert.Equal(t, []string{"CVE-2023-0001", "CVE-2023-0003"}, ids(out.Fixed))
		assert.Equal(t, []string{"CVE-2023-0002"}, ids(out.Unchanged))
		assert.Equal(t, map[string]int{"new": 1, "fixed": 2, "unchanged": 1}, out.Counts)
		assert.Greater(t, out.New[0].Priority, 0, "entries carry the priority")
		assert.True(t, out.New[0].Fix)
	})
	t.Run("explicit ids, either order", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/scans/diff?image=nginx:alpine&from="+itoa(after.ID)+"&to="+itoa(before.ID), "", mcpAdmin)
		require.Equal(t, http.StatusOK, rec.Code)
		decodeBody(t, rec, &out)
		assert.Equal(t, []string{"CVE-2023-0001", "CVE-2023-0003"}, ids(out.New), "reversed: what the older scan has is 'new'")
	})
	t.Run("only to: compares against the previous successful scan", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/scans/diff?image=nginx:alpine&to="+itoa(after.ID), "", mcpAdmin)
		require.Equal(t, http.StatusOK, rec.Code)
		decodeBody(t, rec, &out)
		assert.Equal(t, before.ID, out.From.ID)
	})
	t.Run("suppressed findings are left out of both sides", func(t *testing.T) {
		s := suppress(t, "CVE-2023-0004", scanner.ScopeGlobal, "", time.Hour)
		rec := callHandler(t, h, http.MethodGet, "/scans/diff?image=nginx:alpine", "", mcpAdmin)
		decodeBody(t, rec, &out)
		assert.Empty(t, out.New)
		rec = callHandler(t, h, http.MethodGet, "/scans/diff?image=nginx:alpine&include_suppressed=1", "", mcpAdmin)
		decodeBody(t, rec, &out)
		assert.Equal(t, []string{"CVE-2023-0004"}, ids(out.New))
		require.NoError(t, db.GormDB.Delete(&s).Error)
	})
	t.Run("hostile ids", func(t *testing.T) {
		for _, bad := range []string{"abc", "-1", "0", "1 OR 1=1", "1;DROP TABLE image_scan_results", "99999999999999999999", "%00"} {
			rec := callHandler(t, h, http.MethodGet, "/scans/diff?image=nginx:alpine&from="+url.QueryEscape(bad), "", mcpAdmin)
			assert.Equal(t, http.StatusBadRequest, rec.Code, bad)
		}
		var n int64
		require.NoError(t, db.GormDB.Model(&db.ImageScanResult{}).Count(&n).Error)
		assert.EqualValues(t, 4, n, "nothing was damaged")
	})
	t.Run("a scan of another image cannot be smuggled in", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/scans/diff?image=nginx:alpine&from="+itoa(other.ID)+"&to="+itoa(after.ID), "", mcpAdmin)
		assert.Equal(t, http.StatusNotFound, rec.Code)
		rec = callHandler(t, h, http.MethodGet, "/scans/diff?image=nginx:alpine&from=424242&to="+itoa(after.ID), "", mcpAdmin)
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})
	t.Run("a failed scan cannot be compared", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/scans/diff?image=nginx:alpine&from="+itoa(failed.ID)+"&to="+itoa(after.ID), "", mcpAdmin)
		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		assert.Contains(t, rec.Body.String(), "cannot be compared")
	})
	t.Run("a restricted user", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/scans/diff?image=nginx:alpine", "", mcpObserver)
		assert.Equal(t, http.StatusOK, rec.Code, "their own container's image")
		rec = callHandler(t, h, http.MethodGet, "/scans/diff?image=postgres:16&from="+itoa(other.ID)+"&to="+itoa(other.ID), "", mcpObserver)
		assert.Equal(t, http.StatusNotFound, rec.Code, "a hidden image's scans do not exist for them")
	})
	t.Run("needs two scans", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/scans/diff?image=postgres:16", "", mcpAdmin)
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Contains(t, rec.Body.String(), "At least two")
		rec = callHandler(t, h, http.MethodGet, "/scans/diff?image=unknown:1", "", mcpAdmin)
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})
	t.Run("authentication and input", func(t *testing.T) {
		assert.Equal(t, http.StatusUnauthorized, callHandler(t, h, http.MethodGet, "/scans/diff?image=nginx:alpine", "", 0).Code)
		assert.Equal(t, http.StatusBadRequest, callHandler(t, h, http.MethodGet, "/scans/diff", "", mcpAdmin).Code)
	})
}

func itoa(n int) string { return strconv.Itoa(n) }

// ─── GET /api/scans/report ───────────────────────────────────────────────────

func TestScanReport(t *testing.T) {
	cli := supplyTestSetup(t)
	supplySeedScan(t, "nginx:alpine", digA, time.Hour, trivyJSON(
		tv{"CVE-2023-0001", "openssl", "1.0", "1.1", "CRITICAL"},
		tv{"CVE-2023-0002", "=cmd|' /C calc'!A0", "2.0", "", "LOW"},
		tv{"CVE-2023-0003", "curl", "-7.0", "", "MEDIUM"},
	))
	supplySeedScan(t, "postgres:16", digC, time.Hour, trivyJSON(tv{"CVE-2099-9999", "secret-lib", "1", "2", "CRITICAL"}))
	suppress(t, "CVE-2023-0003", scanner.ScopeGlobal, "", time.Hour)
	require.NoError(t, db.GormDB.Create(&scanner.VulnIntel{CVE: "CVE-2023-0001", EPSS: 0.9, Percentile: 0.99, KEV: true}).Error)
	h := handleSupplyReport(cli)

	type row struct {
		Image      string  `json:"image"`
		ID         string  `json:"vulnerability_id"`
		Priority   int     `json:"priority"`
		KEV        bool    `json:"kev"`
		EPSS       float64 `json:"epss"`
		Suppressed bool    `json:"suppressed"`
	}
	var out struct {
		Truncated bool  `json:"truncated"`
		Findings  []row `json:"findings"`
	}
	ids := func() []string {
		var r []string
		for _, f := range out.Findings {
			r = append(r, f.ID)
		}
		return r
	}

	t.Run("admin sees every image, ordered by priority, suppressed hidden", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/scans/report?format=json", "", mcpAdmin)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Header().Get("Content-Disposition"), "attachment")
		decodeBody(t, rec, &out)
		assert.Equal(t, []string{"CVE-2023-0001", "CVE-2099-9999", "CVE-2023-0002"}, ids())
		assert.True(t, out.Findings[0].KEV)
		assert.InDelta(t, 0.9, out.Findings[0].EPSS, 1e-9)
	})
	t.Run("include_suppressed and fixable", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/scans/report?include_suppressed=1", "", mcpAdmin)
		decodeBody(t, rec, &out)
		assert.Contains(t, ids(), "CVE-2023-0003")
		rec = callHandler(t, h, http.MethodGet, "/scans/report?fixable=1", "", mcpAdmin)
		decodeBody(t, rec, &out)
		assert.Equal(t, []string{"CVE-2023-0001", "CVE-2099-9999"}, ids())
	})
	t.Run("a restricted user never sees a hidden image's findings", func(t *testing.T) {
		for _, format := range []string{"json", "csv"} {
			rec := callHandler(t, h, http.MethodGet, "/scans/report?format="+format, "", mcpObserver)
			require.Equal(t, http.StatusOK, rec.Code)
			assert.NotContains(t, rec.Body.String(), "CVE-2099-9999", format)
			assert.NotContains(t, rec.Body.String(), "secret-lib", format)
			assert.NotContains(t, rec.Body.String(), "postgres", format)
			assert.Contains(t, rec.Body.String(), "CVE-2023-0001", format)
		}
		rec := callHandler(t, h, http.MethodGet, "/scans/report?image=postgres:16", "", mcpObserver)
		decodeBody(t, rec, &out)
		assert.Empty(t, out.Findings)
	})
	t.Run("csv", func(t *testing.T) {
		rec := callHandler(t, h, http.MethodGet, "/scans/report?format=csv&include_suppressed=1", "", mcpAdmin)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.True(t, strings.HasPrefix(rec.Header().Get("Content-Type"), "text/csv"))
		records, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
		require.NoError(t, err)
		assert.Equal(t, supplyCSVHeader, records[0])
		col := map[string]int{}
		for i, name := range records[0] {
			col[name] = i
		}
		byID := map[string][]string{}
		for _, r := range records[1:] {
			byID[r[col["vulnerability_id"]]] = r
		}
		assert.Len(t, records, 5)
		assert.Equal(t, "'=cmd|' /C calc'!A0", byID["CVE-2023-0002"][col["package"]], "a formula is defused")
		assert.Equal(t, "'-7.0", byID["CVE-2023-0003"][col["installed_version"]])
		assert.Equal(t, "true", byID["CVE-2023-0003"][col["suppressed"]])
		assert.Equal(t, "because", byID["CVE-2023-0003"][col["suppression_reason"]])
		assert.Equal(t, "true", byID["CVE-2023-0001"][col["kev"]])
		assert.Equal(t, "0.90000", byID["CVE-2023-0001"][col["epss"]])
	})
	t.Run("input and authentication", func(t *testing.T) {
		assert.Equal(t, http.StatusBadRequest, callHandler(t, h, http.MethodGet, "/scans/report?format=xml", "", mcpAdmin).Code)
		assert.Equal(t, http.StatusBadRequest, callHandler(t, h, http.MethodGet, "/scans/report?image=--evil", "", mcpAdmin).Code)
		assert.Equal(t, http.StatusUnauthorized, callHandler(t, h, http.MethodGet, "/scans/report", "", 0).Code)
		assert.Equal(t, http.StatusForbidden, callHandler(t, h, http.MethodGet, "/scans/report", "", mcpDeactivated).Code)
	})
}

func TestSupplyCSVSafe(t *testing.T) {
	for in, want := range map[string]string{
		"":                "",
		"plain":           "plain",
		"=1+1":            "'=1+1",
		"+cmd":            "'+cmd",
		"-2+3":            "'-2+3",
		"@SUM(A1)":        "'@SUM(A1)",
		"\t=1":            "'\t=1",
		"\r=1":            "'\r=1",
		"\n=1":            "'\n=1",
		"ends=":           "ends=",
		"1.2.3-r0":        "1.2.3-r0",
		"  =spaces-first": "  =spaces-first",
	} {
		assert.Equal(t, want, supplyCSVSafe(in), "%q", in)
	}
}
