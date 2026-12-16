package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const mcpUnrestricted = 31 // a signed-in user who may see every ordinary container

func inboxAPISetup(t *testing.T) {
	t.Helper()
	isolateInboxState(t)
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	require.NoError(t, db.GormDB.Create(&db.User{ID: mcpUnrestricted, Username: "wide", Email: "wide@t", IsActive: true, IsRestrictedAccess: false, AllowedContainers: ".*"}).Error)
	patternGeneration.Add(1)
}

func raiseItem(t *testing.T, key, severity, subjectKind, subject string, mutate ...func(*AttentionInput)) AttentionItem {
	t.Helper()
	in := AttentionInput{
		Key: key, Kind: "test", Source: "test", Severity: severity, Title: "Title of " + key, Detail: "Why " + key,
		Evidence: map[string]interface{}{"note": "evidence of " + key}, SubjectKind: subjectKind, Subject: subject,
	}
	for _, m := range mutate {
		m(&in)
	}
	item, err := RaiseAttention(in)
	require.NoError(t, err)
	return *item
}

// seedInbox raises one item per visibility situation and returns them by key.
func seedInbox(t *testing.T) map[string]AttentionItem {
	t.Helper()
	excludedContainerNames = []string{"internal-tool"}
	items := map[string]AttentionItem{}
	add := func(it AttentionItem) { items[it.Key] = it }
	add(raiseItem(t, "web", AttentionCritical, "container", "web"))
	add(raiseItem(t, "db", AttentionHigh, "container", "db"))
	add(raiseItem(t, "platform-by-name", AttentionHigh, "container", "lighthouse"))
	add(raiseItem(t, "platform-by-image", AttentionMedium, "container", "lh-hub", func(in *AttentionInput) {
		in.Evidence = map[string]interface{}{"image": "ghcr.io/example/lighthouse:1.0"}
	}))
	add(raiseItem(t, "excluded", AttentionLow, "container", "internal-tool"))
	add(raiseItem(t, "node", AttentionHigh, "node", "edge-1"))
	add(raiseItem(t, "system", AttentionMedium, "system", "backup"))
	add(raiseItem(t, "stack", AttentionLow, "stack", "shop"))
	return items
}

// claimsOf builds the claims a signed token would carry for a seeded account.
func claimsOf(uid int) *UserClaims {
	var u db.User
	if err := db.GormDB.Where("id = ?", uid).First(&u).Error; err != nil {
		return &UserClaims{ID: uid, Username: "nobody"}
	}
	return &UserClaims{ID: uid, Username: u.Username}
}

func inboxCall(t *testing.T, h echo.HandlerFunc, method, target, body string, claims *UserClaims, id string) *httptest.ResponseRecorder {
	t.Helper()
	_, c, rec := newJSONRequestG(method, target, body)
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

func decodeViews(t *testing.T, rec *httptest.ResponseRecorder) []attentionView {
	t.Helper()
	var views []attentionView
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &views), rec.Body.String())
	return views
}

func viewKeys(views []attentionView) []string {
	keys := make([]string, 0, len(views))
	for _, v := range views {
		keys = append(keys, v.Key)
	}
	return keys
}

func listKeys(t *testing.T, claims *UserClaims, query string) []string {
	t.Helper()
	rec := inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention"+query, "", claims, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return viewKeys(decodeViews(t, rec))
}

func idOf(it AttentionItem) string { return strconv.FormatUint(uint64(it.ID), 10) }

func countAudit(action string) int64 {
	var n int64
	db.GormDB.Model(&db.AuditLog{}).Where("action = ?", action).Count(&n)
	return n
}

// ─── authentication ──────────────────────────────────────────────────────────

func TestInboxEndpoints_RequireASignedInActiveAccount(t *testing.T) {
	inboxAPISetup(t)
	items := seedInbox(t)
	id := idOf(items["web"])

	for who, tc := range map[string]struct {
		claims *UserClaims
		want   int
	}{
		"no token":         {nil, http.StatusUnauthorized},
		"deactivated user": {claimsOf(mcpDeactivated), http.StatusForbidden},
		"unknown user":     {claimsOf(mcpUnknown), http.StatusForbidden},
	} {
		calls := map[string]*httptest.ResponseRecorder{
			"list":     inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention", "", tc.claims, ""),
			"summary":  inboxCall(t, handleGETAttentionSummary(), http.MethodGet, "/api/attention/summary", "", tc.claims, ""),
			"ack":      inboxCall(t, handlePOSTAttentionAck(), http.MethodPost, "/api/attention/x/ack", "", tc.claims, id),
			"snooze":   inboxCall(t, handlePOSTAttentionSnooze(), http.MethodPost, "/api/attention/x/snooze", `{"minutes":60}`, tc.claims, id),
			"unsnooze": inboxCall(t, handlePOSTAttentionUnsnooze(), http.MethodPost, "/api/attention/x/unsnooze", "", tc.claims, id),
			"resolve":  inboxCall(t, handlePOSTAttentionResolve(), http.MethodPost, "/api/attention/x/resolve", `{"note":"x"}`, tc.claims, id),
		}
		for name, rec := range calls {
			assert.Equal(t, tc.want, rec.Code, "%s as %s", name, who)
			assert.NotContains(t, rec.Body.String(), "Title of", "%s as %s must not leak an item", name, who)
		}
	}
	assert.Equal(t, AttentionOpen, itemStatus(t, "web"), "nothing may change for a caller who is not allowed in")
	assert.Zero(t, countAudit("ATTENTION_ACK")+countAudit("ATTENTION_SNOOZE")+countAudit("ATTENTION_RESOLVE"))
}

func TestInboxEndpoints_TrustTheDatabaseNotTheToken(t *testing.T) {
	inboxAPISetup(t)
	seedInbox(t)

	// A token that claims admin rights for an account the database says is not an admin.
	inflated := &UserClaims{ID: mcpObserver, Username: "observer", IsAdmin: true, CanViewSystemHealth: true, AllowedContainers: ".*"}
	assert.Equal(t, []string{"web"}, listKeys(t, inflated, ""), "an inflated token buys nothing")

	// A token with a stale, smaller view of an account that has since become an admin.
	stale := &UserClaims{ID: mcpAdmin, Username: "admin"}
	assert.Len(t, listKeys(t, stale, ""), 8, "the current permissions apply at once")
}

// ─── visibility ──────────────────────────────────────────────────────────────

func TestAttentionList_ShowsEachCallerOnlyWhatTheyMaySee(t *testing.T) {
	inboxAPISetup(t)
	seedInbox(t)

	tests := []struct {
		who  string
		uid  int
		want []string
	}{
		{"admin sees everything, even the platform container", mcpAdmin,
			[]string{"web", "db", "platform-by-name", "node", "platform-by-image", "system", "excluded", "stack"}},
		{"a restricted user sees only containers matching their patterns", mcpObserver, []string{"web"}},
		{"system-health permission adds node, system and other items but no more containers", mcpHealth,
			[]string{"web", "node", "system", "stack"}},
		{"an unrestricted user still never sees the platform or excluded containers or system items", mcpUnrestricted, []string{"web", "db"}},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.who, func(t *testing.T) {
			assert.ElementsMatch(t, tc.want, listKeys(t, claimsOf(tc.uid), "?status=open"))
		})
	}
}

func TestAttentionList_VisibilityFollowsChangesToTheAccount(t *testing.T) {
	inboxAPISetup(t)
	seedInbox(t)
	assert.Equal(t, []string{"web"}, listKeys(t, claimsOf(mcpObserver), ""))

	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpObserver).Updates(map[string]interface{}{"allowed_containers": "^db$"}).Error)
	patternGeneration.Add(1)
	assert.Equal(t, []string{"db"}, listKeys(t, claimsOf(mcpObserver), ""), "a new pattern applies at once")

	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpObserver).Update("can_view_system_health", true).Error)
	assert.ElementsMatch(t, []string{"db", "node", "system", "stack"}, listKeys(t, claimsOf(mcpObserver), ""), "so does a new permission")

	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpObserver).Update("is_active", false).Error)
	rec := inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention", "", claimsOf(mcpObserver), "")
	assert.Equal(t, http.StatusForbidden, rec.Code, "a deactivated account is shut out immediately")
}

func TestAttentionVisibleTo_PlatformContainerIsRecognisedByNameAndByImage(t *testing.T) {
	inboxAPISetup(t)
	wide := &UserClaims{ID: mcpUnrestricted}
	visible := func(subject, image string) bool {
		item := AttentionItem{SubjectKind: "container", Subject: subject}
		if image != "" {
			b, _ := json.Marshal(map[string]string{"image": image})
			item.EvidenceJSON = string(b)
		}
		return attentionVisibleTo(wide, item)
	}
	assert.True(t, visible("web", "nginx:1"))
	assert.False(t, visible("lighthouse", ""))
	assert.False(t, visible("LightHouse", ""), "the name check ignores case")
	assert.False(t, visible("lh-hub", "ghcr.io/x/lighthouse:1"), "a renamed platform container is found through its image")
	assert.False(t, visible("", "nginx:1"), "an item without a subject is never shown to a restricted viewer")
	assert.False(t, attentionVisibleTo(nil, AttentionItem{SubjectKind: "container", Subject: "web"}))
	assert.True(t, attentionVisibleTo(&UserClaims{ID: mcpAdmin, IsAdmin: true}, AttentionItem{SubjectKind: "container", Subject: "lighthouse"}))
}

func TestRegisterAttentionSubjectRule(t *testing.T) {
	inboxAPISetup(t)
	item := AttentionItem{SubjectKind: "stack", Subject: "shop"}
	deployer := &UserClaims{ID: mcpDeployer, CanCreateDeployments: true}
	assert.False(t, attentionVisibleTo(deployer, item), "unknown kinds default to admins and system-health users")

	t.Cleanup(func() {
		attentionRulesMu.Lock()
		delete(attentionRules, "stack")
		attentionRulesMu.Unlock()
	})
	RegisterAttentionSubjectRule("stack", func(c *UserClaims, it AttentionItem) bool { return hasAnyDeploymentPermission(c) })
	assert.True(t, attentionVisibleTo(deployer, item), "a feature can widen visibility for its own kind of item")
	assert.False(t, attentionVisibleTo(&UserClaims{ID: mcpObserver}, item))

	for _, kind := range []string{"", "container", "node", "system"} {
		assert.Panics(t, func() { RegisterAttentionSubjectRule(kind, func(*UserClaims, AttentionItem) bool { return true }) }, "%q is the inbox's own", kind)
	}
}

// ─── listing ─────────────────────────────────────────────────────────────────

func TestAttentionList_SortsBySeverityThenMostRecentlySeen(t *testing.T) {
	inboxAPISetup(t)
	base := inboxNow
	setSeen := func(key string, at time.Time) {
		require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("item_key = ?", key).Update("last_seen", at).Error)
	}
	for _, k := range []struct{ key, sev string }{
		{"low-new", AttentionLow}, {"crit-old", AttentionCritical}, {"info-x", AttentionInfo}, {"high-new", AttentionHigh},
		{"crit-new", AttentionCritical}, {"med-x", AttentionMedium}, {"high-old", AttentionHigh}, {"low-old", AttentionLow},
	} {
		raiseItem(t, k.key, k.sev, "system", "s")
	}
	setSeen("crit-old", base.Add(-5*time.Hour))
	setSeen("crit-new", base.Add(-1*time.Hour))
	setSeen("high-old", base.Add(-4*time.Hour))
	setSeen("high-new", base.Add(-2*time.Hour))
	setSeen("med-x", base)
	setSeen("low-new", base.Add(-1*time.Hour))
	setSeen("low-old", base.Add(-9*time.Hour))
	setSeen("info-x", base.Add(time.Hour))

	assert.Equal(t, []string{"crit-new", "crit-old", "high-new", "high-old", "med-x", "low-new", "low-old", "info-x"},
		listKeys(t, claimsOf(mcpAdmin), ""))
}

func TestAttentionList_FiltersByStatusAndSeverity(t *testing.T) {
	inboxAPISetup(t)
	items := map[string]AttentionItem{}
	for _, k := range []struct{ key, sev string }{{"open-crit", AttentionCritical}, {"open-low", AttentionLow}, {"acked", AttentionHigh}, {"snoozed", AttentionHigh}, {"resolved", AttentionMedium}} {
		items[k.key] = raiseItem(t, k.key, k.sev, "system", "s")
	}
	future := time.Now().Add(time.Hour)
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("item_key = ?", "acked").Update("status", AttentionAcked).Error)
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("item_key = ?", "snoozed").Updates(map[string]interface{}{"status": AttentionSnoozed, "snoozed_until": future}).Error)
	_, err := ResolveAttention("resolved", "done")
	require.NoError(t, err)
	admin := claimsOf(mcpAdmin)

	assert.Equal(t, []string{"open-crit", "open-low"}, listKeys(t, admin, ""), "open is the default")
	assert.Equal(t, []string{"open-crit", "open-low"}, listKeys(t, admin, "?status=open"))
	assert.Equal(t, []string{"acked"}, listKeys(t, admin, "?status=acked"))
	assert.Equal(t, []string{"snoozed"}, listKeys(t, admin, "?status=snoozed"))
	assert.Equal(t, []string{"resolved"}, listKeys(t, admin, "?status=resolved"))
	assert.Equal(t, []string{"open-crit", "acked", "open-low"}, listKeys(t, admin, "?status=open,acked"), "a list of statuses serves the Open tab, most urgent first")
	assert.Equal(t, []string{"open-crit"}, listKeys(t, admin, "?severity=critical"))
	assert.Equal(t, []string{"snoozed"}, listKeys(t, admin, "?status=acked,snoozed&severity=high&limit=1"), "limit applies after sorting; the newer of two equal items comes first")
	assert.Equal(t, []string{}, listKeys(t, admin, "?status=resolved&severity=critical"))
}

func TestAttentionList_ReturnsTheDocumentedFields(t *testing.T) {
	inboxAPISetup(t)
	raiseItem(t, "web", AttentionCritical, "container", "web", func(in *AttentionInput) {
		in.NodeID, in.Project, in.Environment, in.Owner = "node-a", "shop", "prod", "maya"
		in.Evidence = map[string]interface{}{"memory_percent": 93.5, "container": "web"}
		in.Actions = []AttentionAction{{Label: "Restart", OpID: "container.restart", Params: map[string]string{"container": "abc123"}}, {Label: "Open", URL: "/containers/abc123"}}
	})
	rec := inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention", "", claimsOf(mcpAdmin), "")
	require.Equal(t, http.StatusOK, rec.Code)

	var raw []map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	require.Len(t, raw, 1)
	for _, field := range []string{"id", "key", "kind", "source", "severity", "status", "title", "detail", "evidence", "actions", "subject_kind", "subject", "node_id", "occurrences", "first_seen", "last_seen", "snoozed_until", "resolved_at", "acked_by", "resolve_note"} {
		assert.Contains(t, raw[0], field)
	}
	assert.NotContains(t, raw[0], "evidence_json", "evidence and actions are structured, not raw JSON strings")
	assert.NotContains(t, raw[0], "actions_json")

	view := decodeViews(t, rec)[0]
	assert.Equal(t, AttentionOpen, view.Status)
	assert.Equal(t, 1, view.Occurrences)
	assert.Equal(t, "node-a", view.NodeID)
	assert.Equal(t, 93.5, view.Evidence["memory_percent"])
	require.Len(t, view.Actions, 2)
	assert.Equal(t, "container.restart", view.Actions[0].OpID)
	require.NotNil(t, view.Actions[0].CanRun)
	assert.True(t, *view.Actions[0].CanRun, "an admin may restart")
	assert.Nil(t, view.Actions[1].CanRun, "links carry no can_run")
	assert.Equal(t, "/containers/abc123", view.Actions[1].URL)
}

func TestAttentionList_EmptyInboxIsAnEmptyArray(t *testing.T) {
	inboxAPISetup(t)
	rec := inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention", "", claimsOf(mcpAdmin), "")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `[]`, rec.Body.String())
}

func TestAttentionList_Pagination(t *testing.T) {
	inboxAPISetup(t)
	// Nine visible items for the observer, interleaved with ones they cannot see.
	for i, sev := range []string{AttentionLow, AttentionCritical, AttentionMedium, AttentionHigh, AttentionCritical, AttentionLow, AttentionHigh, AttentionMedium, AttentionInfo} {
		raiseItem(t, "web-"+strconv.Itoa(i), sev, "container", "web")
		raiseItem(t, "hidden-"+strconv.Itoa(i), sev, "container", "db")
	}
	observer := claimsOf(mcpObserver)
	all := listKeys(t, observer, "")
	require.Len(t, all, 9)

	var paged []string
	cursor := ""
	for page := 0; page < 10; page++ {
		query := "?limit=4"
		if cursor != "" {
			query += "&before_id=" + cursor
		}
		rec := inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention"+query, "", observer, "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		views := decodeViews(t, rec)
		if len(views) == 0 {
			break
		}
		assert.LessOrEqual(t, len(views), 4)
		paged = append(paged, viewKeys(views)...)
		cursor = strconv.FormatUint(uint64(views[len(views)-1].ID), 10)
		if len(views) < 4 {
			break
		}
	}
	assert.Equal(t, all, paged, "following the cursor yields the whole list once, in order")
}

func TestAttentionList_ACursorThatIsNotVisibleIsRejectedLikeAMissingOne(t *testing.T) {
	inboxAPISetup(t)
	items := seedInbox(t)
	observer := claimsOf(mcpObserver)

	hidden := inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention?before_id="+idOf(items["db"]), "", observer, "")
	missing := inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention?before_id=99999", "", observer, "")
	assert.Equal(t, http.StatusBadRequest, hidden.Code)
	assert.Equal(t, http.StatusBadRequest, missing.Code)
	assert.Equal(t, hidden.Body.String(), missing.Body.String(), "a hidden item and a missing one look the same")

	// Visible but not part of this list (it is not open): also rejected.
	_, err := ResolveAttention("web", "")
	require.NoError(t, err)
	rec := inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention?status=open&before_id="+idOf(items["web"]), "", claimsOf(mcpAdmin), "")
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestAttentionList_ValidatesItsParameters(t *testing.T) {
	inboxAPISetup(t)
	seedInbox(t)
	admin := claimsOf(mcpAdmin)
	for name, query := range map[string]string{
		"unknown status":         "?status=done",
		"status injection":       "?status=open'%20OR%201=1--",
		"empty status in a list": "?status=open,",
		"unknown severity":       "?severity=urgent",
		"severity injection":     "?severity=high'%20OR%20'1'='1",
		"limit not a number":     "?limit=many",
		"limit zero":             "?limit=0",
		"limit negative":         "?limit=-5",
		"before_id not a number": "?before_id=abc",
		"before_id zero":         "?before_id=0",
		"before_id negative":     "?before_id=-1",
		"before_id sql":          "?before_id=1%20OR%201=1",
		"before_id huge":         "?before_id=99999999999999999999",
	} {
		rec := inboxCall(t, handleGETAttention(), http.MethodGet, "/api/attention"+query, "", admin, "")
		assert.Equal(t, http.StatusBadRequest, rec.Code, name)
		assert.NotContains(t, rec.Body.String(), "Title of", name)
	}
	assert.Len(t, listKeys(t, admin, "?limit=100000"), 8, "an oversized limit is clamped, not rejected")
}

func TestAttentionList_CapsTheNumberOfItemsReturned(t *testing.T) {
	inboxAPISetup(t)
	for i := 0; i < attentionListMax+30; i++ {
		raiseItem(t, "bulk-"+strconv.Itoa(i), AttentionLow, "system", "s")
	}
	admin := claimsOf(mcpAdmin)
	assert.Len(t, listKeys(t, admin, ""), attentionListDefault)
	assert.Len(t, listKeys(t, admin, "?limit=1000000"), attentionListMax)
}

func TestAttentionList_ListsSnoozedItemsWhoseTimeIsUpAsOpen(t *testing.T) {
	inboxAPISetup(t)
	raiseItem(t, "woken", AttentionHigh, "system", "s")
	raiseItem(t, "sleeping", AttentionHigh, "system", "s")
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("item_key = ?", "woken").
		Updates(map[string]interface{}{"status": AttentionSnoozed, "snoozed_until": time.Now().Add(-time.Minute)}).Error)
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("item_key = ?", "sleeping").
		Updates(map[string]interface{}{"status": AttentionSnoozed, "snoozed_until": time.Now().Add(time.Hour)}).Error)
	admin := claimsOf(mcpAdmin)

	assert.Equal(t, []string{"woken"}, listKeys(t, admin, "?status=open"), "an ended snooze brings the item back without waiting for a detector")
	assert.Equal(t, []string{"sleeping"}, listKeys(t, admin, "?status=snoozed"))
}

// ─── summary ─────────────────────────────────────────────────────────────────

func decodeSummary(t *testing.T, rec *httptest.ResponseRecorder) attentionSummary {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var sum attentionSummary
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &sum))
	return sum
}

func summaryFor(t *testing.T, uid int) attentionSummary {
	t.Helper()
	return decodeSummary(t, inboxCall(t, handleGETAttentionSummary(), http.MethodGet, "/api/attention/summary", "", claimsOf(uid), ""))
}

func TestAttentionSummary_CountsOnlyWhatTheCallerMaySee(t *testing.T) {
	inboxAPISetup(t)
	seedInbox(t)

	admin := summaryFor(t, mcpAdmin)
	assert.Equal(t, 8, admin.OpenTotal)
	assert.Equal(t, map[string]int{AttentionCritical: 1, AttentionHigh: 3, AttentionMedium: 2, AttentionLow: 2, AttentionInfo: 0}, admin.BySeverity)

	observer := summaryFor(t, mcpObserver)
	assert.Equal(t, 1, observer.OpenTotal, "the restricted user's totals never include hidden items")
	assert.Equal(t, map[string]int{AttentionCritical: 1, AttentionHigh: 0, AttentionMedium: 0, AttentionLow: 0, AttentionInfo: 0}, observer.BySeverity)
	require.Len(t, observer.Top, 1)
	assert.Equal(t, "web", observer.Top[0].Key)

	health := summaryFor(t, mcpHealth)
	assert.Equal(t, 4, health.OpenTotal)
	assert.Equal(t, map[string]int{AttentionCritical: 1, AttentionHigh: 1, AttentionMedium: 1, AttentionLow: 1, AttentionInfo: 0}, health.BySeverity)

	wide := summaryFor(t, mcpUnrestricted)
	assert.Equal(t, 2, wide.OpenTotal)
	for _, v := range wide.Top {
		assert.NotContains(t, []string{"platform-by-name", "platform-by-image", "excluded", "node", "system"}, v.Key)
	}
}

func TestAttentionSummary_TopFiveIsRankedAndBySeverityIsAlwaysComplete(t *testing.T) {
	inboxAPISetup(t)
	empty := summaryFor(t, mcpAdmin)
	assert.Equal(t, 0, empty.OpenTotal)
	assert.Equal(t, map[string]int{AttentionCritical: 0, AttentionHigh: 0, AttentionMedium: 0, AttentionLow: 0, AttentionInfo: 0}, empty.BySeverity, "all five severities are always present")
	assert.NotNil(t, empty.Top)
	assert.Empty(t, empty.Top)

	for i, sev := range []string{AttentionLow, AttentionHigh, AttentionInfo, AttentionCritical, AttentionMedium, AttentionHigh, AttentionLow, AttentionCritical} {
		raiseItem(t, "s-"+strconv.Itoa(i), sev, "system", "s")
	}
	sum := summaryFor(t, mcpAdmin)
	assert.Equal(t, 8, sum.OpenTotal)
	require.Len(t, sum.Top, attentionTopCount)
	var sevs []string
	for _, v := range sum.Top {
		sevs = append(sevs, v.Severity)
	}
	assert.Equal(t, []string{AttentionCritical, AttentionCritical, AttentionHigh, AttentionHigh, AttentionMedium}, sevs)
}

func TestAttentionSummary_LeavesOutItemsThatAreNotOpen(t *testing.T) {
	inboxAPISetup(t)
	for _, k := range []string{"a", "b", "c", "d"} {
		raiseItem(t, k, AttentionHigh, "system", "s")
	}
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("item_key = ?", "b").Update("status", AttentionAcked).Error)
	require.NoError(t, db.GormDB.Model(&AttentionItem{}).Where("item_key = ?", "c").
		Updates(map[string]interface{}{"status": AttentionSnoozed, "snoozed_until": time.Now().Add(time.Hour)}).Error)
	_, err := ResolveAttention("d", "")
	require.NoError(t, err)

	sum := summaryFor(t, mcpAdmin)
	assert.Equal(t, 1, sum.OpenTotal, "acknowledged, snoozed and resolved items do not count towards what needs a human")
	assert.Equal(t, 1, sum.BySeverity[AttentionHigh])
}

func TestAttentionSummary_DetectorStatusHidesFailureTextFromPeopleWhoMaySeeNoSystemDetail(t *testing.T) {
	inboxAPISetup(t)
	isolateDetectorRegistry(t)
	noop := func(context.Context, DetectorEnv) ([]AttentionInput, error) { return nil, nil }
	RegisterDetector(Detector{Name: "alpha", Run: noop})
	RegisterDetector(Detector{Name: "beta", Run: noop})
	recordDetectorRun("alpha", inboxNow, nil)
	recordDetectorRun("beta", inboxNow, errors.New("inspect failed for db-prod: connection refused"))

	find := func(sum attentionSummary, name string) DetectorStatus {
		for _, d := range sum.Detectors {
			if d.Name == name {
				return d
			}
		}
		t.Fatalf("detector %s missing", name)
		return DetectorStatus{}
	}
	for _, uid := range []int{mcpAdmin, mcpHealth} {
		sum := summaryFor(t, uid)
		require.Len(t, sum.Detectors, 2)
		assert.Contains(t, find(sum, "beta").LastError, "db-prod", "operators see the real error")
		assert.Empty(t, find(sum, "alpha").LastError)
		assert.NotNil(t, find(sum, "alpha").LastRun)
	}
	sum := summaryFor(t, mcpObserver)
	require.Len(t, sum.Detectors, 2)
	assert.NotContains(t, find(sum, "beta").LastError, "db-prod", "a restricted user must not learn the names of containers they cannot see")
	assert.NotEmpty(t, find(sum, "beta").LastError, "but they can tell that a check is failing")
	assert.Empty(t, find(sum, "alpha").LastError)
}
