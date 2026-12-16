package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decodeView(t *testing.T, rec *httptest.ResponseRecorder) attentionView {
	t.Helper()
	var v attentionView
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &v), rec.Body.String())
	return v
}

func errorOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
	return body["error"]
}

// The id travels as a route parameter, so the request URL itself stays fixed:
// a hostile id must not be able to break the request before the handler sees it.
func ack(t *testing.T, claims *UserClaims, id string) *httptest.ResponseRecorder {
	return inboxCall(t, handlePOSTAttentionAck(), http.MethodPost, "/api/attention/x/ack", "", claims, id)
}

func snooze(t *testing.T, claims *UserClaims, id, body string) *httptest.ResponseRecorder {
	return inboxCall(t, handlePOSTAttentionSnooze(), http.MethodPost, "/api/attention/x/snooze", body, claims, id)
}

func unsnooze(t *testing.T, claims *UserClaims, id string) *httptest.ResponseRecorder {
	return inboxCall(t, handlePOSTAttentionUnsnooze(), http.MethodPost, "/api/attention/x/unsnooze", "", claims, id)
}

func resolve(t *testing.T, claims *UserClaims, id, body string) *httptest.ResponseRecorder {
	return inboxCall(t, handlePOSTAttentionResolve(), http.MethodPost, "/api/attention/x/resolve", body, claims, id)
}

func TestAttentionLifecycle_AckSnoozeResolveAndReopen(t *testing.T) {
	inboxAPISetup(t)
	item := raiseItem(t, "web", AttentionHigh, "container", "web")
	id := idOf(item)
	observer := claimsOf(mcpObserver)

	// Acknowledge: stays on the books, but is no longer "open".
	rec := ack(t, observer, id)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	view := decodeView(t, rec)
	assert.Equal(t, AttentionAcked, view.Status)
	assert.Equal(t, "observer", view.AckedBy)
	assert.Equal(t, AttentionAcked, itemStatus(t, "web"))
	assert.EqualValues(t, 1, countAudit("ATTENTION_ACK"))
	var entry db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "ATTENTION_ACK").First(&entry).Error)
	assert.Equal(t, "observer", entry.Username)
	assert.Equal(t, "Attention:web", entry.Resource)
	assert.Equal(t, "Success", entry.Status)
	assert.Contains(t, entry.Message, "Title of web")

	// A replayed request changes nothing and is not audited twice.
	rec = ack(t, observer, id)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, AttentionAcked, decodeView(t, rec).Status)
	assert.EqualValues(t, 1, countAudit("ATTENTION_ACK"))

	// The detector keeps seeing the problem: an acknowledged item stays acknowledged.
	again := raiseItem(t, "web", AttentionHigh, "container", "web")
	assert.Equal(t, AttentionAcked, again.Status)
	assert.Equal(t, 2, again.Occurrences)

	// Snooze.
	rec = snooze(t, observer, id, `{"minutes": 60}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	view = decodeView(t, rec)
	assert.Equal(t, AttentionSnoozed, view.Status)
	require.NotNil(t, view.SnoozedUntil)
	assert.WithinDuration(t, time.Now().Add(time.Hour), *view.SnoozedUntil, 10*time.Second)
	assert.Equal(t, []string{}, listKeys(t, observer, "?status=open"), "a snoozed item leaves the open list")
	assert.Equal(t, []string{"web"}, listKeys(t, observer, "?status=snoozed"))
	assert.Equal(t, 0, summaryFor(t, mcpObserver).OpenTotal)

	// Snoozing again just moves the deadline; each change is audited.
	rec = snooze(t, observer, id, `{"minutes": 5}`)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.WithinDuration(t, time.Now().Add(5*time.Minute), *decodeView(t, rec).SnoozedUntil, 10*time.Second)
	assert.EqualValues(t, 2, countAudit("ATTENTION_SNOOZE"))

	// A detector re-raising a snoozed item does not wake it early.
	assert.Equal(t, AttentionSnoozed, raiseItem(t, "web", AttentionHigh, "container", "web").Status)

	// Wake it by hand.
	rec = unsnooze(t, observer, id)
	require.Equal(t, http.StatusOK, rec.Code)
	view = decodeView(t, rec)
	assert.Equal(t, AttentionOpen, view.Status)
	assert.Nil(t, view.SnoozedUntil)
	assert.EqualValues(t, 1, countAudit("ATTENTION_UNSNOOZE"))
	rec = unsnooze(t, observer, id)
	assert.Equal(t, http.StatusOK, rec.Code, "unsnoozing an item that is not snoozed is a harmless no-op")
	assert.EqualValues(t, 1, countAudit("ATTENTION_UNSNOOZE"))

	// Resolve with a note.
	rec = resolve(t, observer, id, `{"note": "  restarted the pool  "}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	view = decodeView(t, rec)
	assert.Equal(t, AttentionResolved, view.Status)
	assert.Equal(t, "restarted the pool", view.ResolveNote)
	require.NotNil(t, view.ResolvedAt)
	assert.EqualValues(t, 1, countAudit("ATTENTION_RESOLVE"))
	assert.Equal(t, []string{"web"}, listKeys(t, observer, "?status=resolved"))
	rec = resolve(t, observer, id, `{"note": "again"}`)
	assert.Equal(t, http.StatusOK, rec.Code, "resolving twice is a no-op")
	assert.Equal(t, "restarted the pool", decodeView(t, rec).ResolveNote, "the first note stands")
	assert.EqualValues(t, 1, countAudit("ATTENTION_RESOLVE"))

	// A resolved item cannot be acknowledged, snoozed or unsnoozed.
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"ack":      ack(t, observer, id),
		"snooze":   snooze(t, observer, id, `{"minutes": 5}`),
		"unsnooze": unsnooze(t, observer, id),
	} {
		assert.Equal(t, http.StatusConflict, rec.Code, name)
		assert.Contains(t, errorOf(t, rec), "already resolved", name)
	}
	assert.Equal(t, AttentionResolved, itemStatus(t, "web"))

	// If the problem comes back the item reopens by itself.
	reopened := raiseItem(t, "web", AttentionHigh, "container", "web")
	assert.Equal(t, AttentionOpen, reopened.Status)
	assert.Equal(t, 1, reopened.Occurrences)
	assert.Equal(t, []string{"web"}, listKeys(t, observer, "?status=open"))
}

func TestAttentionAck_AnItemSnoozedEarlierBecomesAcknowledged(t *testing.T) {
	inboxAPISetup(t)
	item := raiseItem(t, "s", AttentionHigh, "system", "s")
	admin := claimsOf(mcpAdmin)
	require.Equal(t, http.StatusOK, snooze(t, admin, idOf(item), `{"minutes": 30}`).Code)

	view := decodeView(t, ack(t, admin, idOf(item)))
	assert.Equal(t, AttentionAcked, view.Status)
	assert.Nil(t, view.SnoozedUntil, "the snooze no longer applies once the item is acknowledged")
}

func TestAttentionSnooze_ABoundedTimeIsRequired(t *testing.T) {
	inboxAPISetup(t)
	item := raiseItem(t, "s", AttentionHigh, "system", "s")
	id := idOf(item)
	admin := claimsOf(mcpAdmin)

	for name, body := range map[string]string{
		"missing minutes":       `{}`,
		"empty body":            ``,
		"null":                  `{"minutes": null}`,
		"zero":                  `{"minutes": 0}`,
		"negative":              `{"minutes": -5}`,
		"one minute too long":   `{"minutes": 43201}`,
		"a year":                `{"minutes": 525600}`,
		"enormous":              `{"minutes": 99999999999999999999}`,
		"float":                 `{"minutes": 60.5}`,
		"scientific":            `{"minutes": 1e9}`,
		"string":                `{"minutes": "60"}`,
		"boolean":               `{"minutes": true}`,
		"array":                 `{"minutes": [60]}`,
		"not json":              `minutes=60`,
		"json array body":       `[60]`,
		"truncated json":        `{"minutes": 6`,
		"minutes under a field": `{"snooze": {"minutes": 60}}`,
	} {
		rec := snooze(t, admin, id, body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, AttentionOpen, itemStatus(t, "s"), "%s must not change the item", name)
	}
	assert.Zero(t, countAudit("ATTENTION_SNOOZE"))

	for name, minutes := range map[string]string{"the shortest": "1", "an hour": "60", "the longest": "43200"} {
		rec := snooze(t, admin, id, `{"minutes": `+minutes+`}`)
		assert.Equal(t, http.StatusOK, rec.Code, "%s: %s", name, rec.Body.String())
	}
	view := decodeView(t, snooze(t, admin, id, `{"minutes": 43200}`))
	assert.WithinDuration(t, time.Now().Add(30*24*time.Hour), *view.SnoozedUntil, 10*time.Second, "thirty days is the limit")
}

func TestAttentionResolve_ValidatesTheNote(t *testing.T) {
	inboxAPISetup(t)
	admin := claimsOf(mcpAdmin)

	for name, body := range map[string]string{
		"too long":             `{"note": "` + strings.Repeat("a", maxResolveNoteRunes+1) + `"}`,
		"too long in unicode":  `{"note": "` + strings.Repeat("é", maxResolveNoteRunes+1) + `"}`,
		"a NUL character":      `{"note": "bad\u0000note"}`,
		"a number":             `{"note": 5}`,
		"an object":            `{"note": {"a": 1}}`,
		"broken json":          `{"note": "x`,
		"a json array":         `["note"]`,
		"whitespace padded up": `{"note": "` + strings.Repeat("a", maxResolveNoteRunes) + ` ` + strings.Repeat("b", 5) + `"}`,
	} {
		item := raiseItem(t, "r-"+strings.ReplaceAll(name, " ", "-"), AttentionHigh, "system", "s")
		rec := resolve(t, admin, idOf(item), body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, AttentionOpen, itemStatus(t, item.Key), name)
	}

	for name, body := range map[string]string{
		"no body":             ``,
		"an empty object":     `{}`,
		"the longest note":    `{"note": "` + strings.Repeat("é", maxResolveNoteRunes) + `"}`,
		"unknown extra field": `{"note": "ok", "status": "open"}`,
	} {
		item := raiseItem(t, "ok-"+strings.ReplaceAll(name, " ", "-"), AttentionHigh, "system", "s")
		rec := resolve(t, admin, idOf(item), body)
		assert.Equal(t, http.StatusOK, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, AttentionResolved, itemStatus(t, item.Key), name)
	}
}

func TestAttentionMutations_RejectOversizedBodies(t *testing.T) {
	inboxAPISetup(t)
	item := raiseItem(t, "s", AttentionHigh, "system", "s")
	id := idOf(item)
	admin := claimsOf(mcpAdmin)
	huge := `{"minutes": 60, "padding": "` + strings.Repeat("x", attentionBodyLimit*2) + `"}`

	assert.Equal(t, http.StatusRequestEntityTooLarge, snooze(t, admin, id, huge).Code)
	assert.Equal(t, http.StatusRequestEntityTooLarge, resolve(t, admin, id, `{"note": "`+strings.Repeat("x", attentionBodyLimit*2)+`"}`).Code)
	assert.Equal(t, AttentionOpen, itemStatus(t, "s"))
}

func TestAttentionMutations_HiddenAndMissingItemsAreNotFound(t *testing.T) {
	inboxAPISetup(t)
	items := seedInbox(t)
	observer := claimsOf(mcpObserver)

	missing := ack(t, observer, "424242")
	require.Equal(t, http.StatusNotFound, missing.Code)

	for _, key := range []string{"db", "platform-by-name", "platform-by-image", "excluded", "node", "system", "stack"} {
		id := idOf(items[key])
		for name, rec := range map[string]*httptest.ResponseRecorder{
			"ack":      ack(t, observer, id),
			"snooze":   snooze(t, observer, id, `{"minutes": 60}`),
			"unsnooze": unsnooze(t, observer, id),
			"resolve":  resolve(t, observer, id, `{"note": "mine now"}`),
		} {
			assert.Equal(t, http.StatusNotFound, rec.Code, "%s %s", name, key)
			assert.Equal(t, missing.Body.String(), rec.Body.String(), "%s %s: a hidden item must look exactly like a missing one", name, key)
		}
		assert.Equal(t, AttentionOpen, itemStatus(t, key), "%s must not have changed", key)
	}
	assert.Zero(t, countAudit("ATTENTION_ACK")+countAudit("ATTENTION_SNOOZE")+countAudit("ATTENTION_UNSNOOZE")+countAudit("ATTENTION_RESOLVE"), "hidden items leave no trace")

	// What they may see, they may act on.
	assert.Equal(t, http.StatusOK, ack(t, observer, idOf(items["web"])).Code)
}

func TestAttentionMutations_SystemItemsNeedTheSystemHealthPermission(t *testing.T) {
	inboxAPISetup(t)
	items := seedInbox(t)
	node, system := idOf(items["node"]), idOf(items["system"])

	assert.Equal(t, http.StatusNotFound, ack(t, claimsOf(mcpDeployer), node).Code, "a user without the permission")
	assert.Equal(t, http.StatusOK, ack(t, claimsOf(mcpHealth), node).Code)
	assert.Equal(t, http.StatusOK, snooze(t, claimsOf(mcpHealth), system, `{"minutes": 10}`).Code)
	assert.Equal(t, http.StatusOK, resolve(t, claimsOf(mcpAdmin), idOf(items["platform-by-name"]), "").Code, "only an admin may deal with the platform container's items")
	assert.Equal(t, http.StatusNotFound, ack(t, claimsOf(mcpHealth), idOf(items["platform-by-image"])).Code, "the system-health permission does not unlock container items")
}

func TestAttentionMutations_RefuseAnAccountThatHasBeenDeactivated(t *testing.T) {
	inboxAPISetup(t)
	item := raiseItem(t, "web", AttentionHigh, "container", "web")
	id := idOf(item)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpObserver).Update("is_active", false).Error)
	observer := claimsOf(mcpObserver) // the token is still valid

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"ack": ack(t, observer, id), "snooze": snooze(t, observer, id, `{"minutes": 5}`),
		"unsnooze": unsnooze(t, observer, id), "resolve": resolve(t, observer, id, ""),
	} {
		assert.Equal(t, http.StatusForbidden, rec.Code, name)
	}
	assert.Equal(t, AttentionOpen, itemStatus(t, "web"))
}

func TestAttentionMutations_RejectMalformedIds(t *testing.T) {
	inboxAPISetup(t)
	seedInbox(t)
	admin := claimsOf(mcpAdmin)
	for _, id := range []string{"abc", "0", "-1", "1.5", "0x10", "1e3", " 1", "1 OR 1=1", "1;DROP TABLE attention_items", "99999999999999999999", "../1", "%00"} {
		for name, rec := range map[string]*httptest.ResponseRecorder{
			"ack": ack(t, admin, id), "snooze": snooze(t, admin, id, `{"minutes": 5}`),
			"unsnooze": unsnooze(t, admin, id), "resolve": resolve(t, admin, id, ""),
		} {
			assert.Equal(t, http.StatusBadRequest, rec.Code, "%s %q", name, id)
		}
	}
	var n int64
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("status <> ?", AttentionOpen).Count(&n).Error)
	assert.Zero(t, n, "no id may reach the database as anything but a number")
}

func TestAttentionMutations_WakeAnExpiredSnoozeBeforeActing(t *testing.T) {
	inboxAPISetup(t)
	item := raiseItem(t, "s", AttentionHigh, "system", "s")
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("id = ?", item.ID).
		Updates(map[string]interface{}{"status": AttentionSnoozed, "snoozed_until": time.Now().Add(-time.Minute)}).Error)

	rec := unsnooze(t, claimsOf(mcpAdmin), idOf(item))
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, AttentionOpen, decodeView(t, rec).Status)
	assert.EqualValues(t, 0, countAudit("ATTENTION_UNSNOOZE"), "the snooze had already ended; nothing was changed by this request")
}

func TestTransitionAttention_DoesNotOverwriteAChangeMadeMeanwhile(t *testing.T) {
	inboxAPISetup(t)
	item := raiseItem(t, "s", AttentionHigh, "system", "s")
	stale := item // what a request loaded before someone else resolved it
	_, err := ResolveAttention("s", "fixed by someone else")
	require.NoError(t, err)

	_, c, rec := newJSONRequestG(http.MethodPost, "/api/attention/1/ack", "")
	require.NoError(t, transitionAttention(c, claimsOf(mcpAdmin), stale, []string{AttentionOpen, AttentionSnoozed},
		map[string]interface{}{"status": AttentionAcked, "acked_by": "late"}, "ATTENTION_ACK", "Acknowledged"))
	assert.Equal(t, http.StatusConflict, rec.Code)
	got := loadItem(t, "s")
	assert.Equal(t, AttentionResolved, got.Status, "the earlier resolution stands")
	assert.Empty(t, got.AckedBy)
	assert.Zero(t, countAudit("ATTENTION_ACK"))
}

func TestAttentionViews_OnlyOfferActionsTheCallerCanUse(t *testing.T) {
	inboxAPISetup(t)
	raiseItem(t, "ops", AttentionHigh, "container", "web", func(in *AttentionInput) {
		in.Actions = []AttentionAction{
			{Label: "Restart", OpID: "container.restart", Params: map[string]string{"container": "web"}},
			{Label: "Start", OpID: "container.start", Params: map[string]string{"container": "web"}},
			{Label: "Imaginary", OpID: "does.not.exist"},
		}
	})
	raiseItem(t, "links", AttentionHigh, "container", "web", func(in *AttentionInput) {
		in.Actions = []AttentionAction{
			{Label: "Open container", URL: "/containers/web"},
			{Label: "Backup settings", URL: "/admin"},
			{Label: "System health", URL: "/health?tab=disk"},
			{Label: "Nodes", URL: "/nodes/edge"},
			{Label: "Elsewhere", URL: "https://evil.example/phish"},
			{Label: "Protocol relative", URL: "//evil.example"},
			{Label: "Script", URL: "javascript:alert(1)"},
			{Label: "Backslash", URL: `/\evil.example`},
			{Label: "Space", URL: "/a b"},
			{Label: "", URL: "/unlabelled"},
			{Label: "Neither"},
		}
	})
	actionsOf := func(uid int, key string) map[string]attentionActionView {
		rec := inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention", "", claimsOf(uid), "")
		require.Equal(t, http.StatusOK, rec.Code)
		out := map[string]attentionActionView{}
		for _, v := range decodeViews(t, rec) {
			if v.Key == key {
				for _, a := range v.Actions {
					out[a.Label] = a
				}
			}
		}
		return out
	}

	admin := actionsOf(mcpAdmin, "ops")
	require.Len(t, admin, 3)
	assert.True(t, *admin["Restart"].CanRun)
	assert.True(t, *admin["Start"].CanRun)
	assert.False(t, *admin["Imaginary"].CanRun, "an unknown operation can never be run")

	// mcpStarter may start containers but not restart them.
	starter := actionsOf(mcpStarter, "ops")
	assert.False(t, *starter["Restart"].CanRun)
	assert.True(t, *starter["Start"].CanRun)
	assert.Equal(t, map[string]string{"container": "web"}, starter["Start"].Params)

	adminLinks := actionsOf(mcpAdmin, "links")
	assert.ElementsMatch(t, []string{"Open container", "Backup settings", "System health", "Nodes"}, mapKeys(adminLinks),
		"an admin gets the admin pages; hostile or malformed links are dropped for everyone")
	starterLinks := actionsOf(mcpStarter, "links")
	assert.ElementsMatch(t, []string{"Open container"}, mapKeys(starterLinks), "pages a non-admin would be bounced from are not offered")
	assert.Equal(t, "/containers/web", starterLinks["Open container"].URL)
	assert.Nil(t, starterLinks["Open container"].CanRun)
}

func mapKeys(m map[string]attentionActionView) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func TestAttentionViews_LimitTheNumberOfActionsShown(t *testing.T) {
	inboxAPISetup(t)
	raiseItem(t, "web", AttentionHigh, "container", "web", func(in *AttentionInput) {
		for i := 0; i < 10; i++ {
			in.Actions = append(in.Actions, AttentionAction{Label: "Link " + strconv.Itoa(i), URL: "/containers/" + strconv.Itoa(i)})
		}
	})
	rec := inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention", "", claimsOf(mcpAdmin), "")
	assert.Len(t, decodeViews(t, rec)[0].Actions, maxActionsShown)
}

func TestAttentionViews_ScrubSecretsFromWhatOtherFeaturesWrote(t *testing.T) {
	inboxAPISetup(t)
	long := map[string]interface{}{}
	for i := 0; i < 60; i++ {
		long["k"+strconv.Itoa(1000+i)] = i
	}
	raiseItem(t, "leaky", AttentionHigh, "system", "s", func(in *AttentionInput) {
		in.Title = "Login failed with token=abcd1234"
		in.Detail = "Calling https://deploy:hunter2@registry.example/v2 failed"
		in.Evidence = map[string]interface{}{
			"api_token": "tok-abc", "DB_PASSWORD": "hunter2", "note": "see https://u:p4ss@host/x?access_token=zq9tok", "count": 5, "ok": true,
			"nested":        map[string]interface{}{"client_secret": "s3cret", "fine": "yes", "deeper": map[string]interface{}{"x": map[string]interface{}{"y": 1}}},
			"list":          []interface{}{"https://a:b@c.example/", "plain", 3},
			"long":          strings.Repeat("L", 2000),
			"authorization": "Bearer abcdefghijklmnop",
		}
	})
	rec := inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention", "", claimsOf(mcpAdmin), "")
	body := rec.Body.String()
	for _, secret := range []string{"abcd1234", "hunter2", "tok-abc", "p4ss", "zq9tok", "s3cret", "abcdefghijklmnop", "a:b@"} {
		assert.NotContains(t, body, secret, "%q must not be served", secret)
	}

	view := decodeViews(t, rec)[0]
	assert.Equal(t, "[redacted]", view.Evidence["api_token"])
	assert.Equal(t, "[redacted]", view.Evidence["DB_PASSWORD"])
	assert.Equal(t, "[redacted]", view.Evidence["authorization"])
	assert.Equal(t, "see https://***@host/x?access_token=***", view.Evidence["note"])
	assert.EqualValues(t, 5, view.Evidence["count"])
	assert.Equal(t, true, view.Evidence["ok"])
	nested := view.Evidence["nested"].(map[string]interface{})
	assert.Equal(t, "[redacted]", nested["client_secret"])
	assert.Equal(t, "yes", nested["fine"])
	assert.Equal(t, "[omitted]", nested["deeper"].(map[string]interface{})["x"], "deep nesting is flattened away")
	assert.Equal(t, []interface{}{"https://***@c.example/", "plain", float64(3)}, view.Evidence["list"])
	assert.LessOrEqual(t, len([]rune(view.Evidence["long"].(string))), 500)

	raiseItem(t, "wide", AttentionHigh, "system", "s", func(in *AttentionInput) { in.Evidence = long })
	for _, v := range decodeViews(t, inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention", "", claimsOf(mcpAdmin), "")) {
		if v.Key == "wide" {
			assert.Len(t, v.Evidence, maxEvidenceEntries, "evidence is bounded")
		}
	}
}

func TestInboxRoutes_AreMountedOnTheAuthenticatedGroup(t *testing.T) {
	inboxAPISetup(t)
	items := seedInbox(t)
	e := echo.New()
	g := e.Group("/api")
	g.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			mockClaimsContext(c, claimsOf(mcpAdmin))
			return next(c)
		}
	})
	registerInboxRoutes(g, nil)

	do := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		return rec
	}
	id := idOf(items["web"])

	assert.Equal(t, http.StatusOK, do(http.MethodGet, "/api/attention", "").Code)
	rec := do(http.MethodGet, "/api/attention/summary", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, 8, decodeSummary(t, rec).OpenTotal, "summary is not mistaken for an item id")
	assert.Equal(t, http.StatusOK, do(http.MethodPost, "/api/attention/"+id+"/ack", "").Code)
	assert.Equal(t, http.StatusOK, do(http.MethodPost, "/api/attention/"+id+"/snooze", `{"minutes": 15}`).Code)
	assert.Equal(t, http.StatusOK, do(http.MethodPost, "/api/attention/"+id+"/unsnooze", "").Code)
	assert.Equal(t, http.StatusOK, do(http.MethodPost, "/api/attention/"+id+"/resolve", `{"note":"done"}`).Code)

	// Echo answers 404 rather than 405 inside a group that has middleware; what
	// matters is that none of these is served.
	notServed := []int{http.StatusNotFound, http.StatusMethodNotAllowed}
	assert.Contains(t, notServed, do(http.MethodGet, "/api/attention/"+id+"/ack", "").Code, "state changes are POST only")
	assert.Contains(t, notServed, do(http.MethodPost, "/api/attention", "").Code)
	assert.Contains(t, notServed, do(http.MethodPost, "/api/attention/summary", "").Code)
	assert.Contains(t, notServed, do(http.MethodDelete, "/api/attention/"+id, "").Code, "items cannot be deleted through the API")
	assert.Equal(t, AttentionResolved, itemStatus(t, "web"))
	assert.Equal(t, AttentionOpen, itemStatus(t, "db"), "only the one item was touched")
}
