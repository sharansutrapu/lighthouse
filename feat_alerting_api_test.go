package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"lighthouse/alerts"
	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// alertCall runs a handler as one of the users from setupMCPAuthzDB. The claims
// are deliberately over-privileged: the live database record must decide.
// userID 0 sends no credentials at all. params are name/value pairs for the
// route's path parameters.
func alertCall(t *testing.T, h echo.HandlerFunc, method, target, body string, userID int, params ...string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	var names, values []string
	for i := 0; i+1 < len(params); i += 2 {
		names, values = append(names, params[i]), append(values, params[i+1])
	}
	c.SetParamNames(names...)
	c.SetParamValues(values...)
	if userID != 0 {
		var user db.User
		db.GormDB.Limit(1).Find(&user, userID)
		mockClaimsContext(c, &UserClaims{ID: userID, Username: user.Username, IsAdmin: true, CanViewSystemHealth: true})
	}
	require.NoError(t, h(c))
	return rec
}

func jsonBody(t *testing.T, rec *httptest.ResponseRecorder, into interface{}) {
	t.Helper()
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), into), rec.Body.String())
}

// ─── Authorisation ───────────────────────────────────────────────────────────

func TestAlertingAdminEndpoints_AreAdminOnlyAndCheckTheLiveAccount(t *testing.T) {
	setupMCPAuthzDB(t)
	ruleID := uint(1)
	require.NoError(t, db.GormDB.Create(&db.AlertHistory{RuleID: &ruleID, RuleName: "r", ContainerName: "web"}).Error)

	endpoints := map[string]struct {
		h      echo.HandlerFunc
		method string
		body   string
		params []string
	}{
		"list silences":     {handleGETAlertSilences(), http.MethodGet, "", nil},
		"create silence":    {handlePOSTAlertSilences(), http.MethodPost, `{"name":"x","matcher":{"container":"web"},"duration_minutes":5}`, nil},
		"delete silence":    {handleDELETEAlertSilence(), http.MethodDelete, "", []string{"id", "1"}},
		"silence a history": {handlePOSTAlertHistorySilence(), http.MethodPost, `{"minutes":5}`, []string{"id", "1"}},
		"deliveries":        {handleGETAlertHistoryDeliveries(), http.MethodGet, "", []string{"id", "1"}},
		"list channels":     {handleGETAlertChannels(), http.MethodGet, "", nil},
		"set channel":       {handlePUTAlertChannel(), http.MethodPut, `{"values":{"chat_id":"1"}}`, []string{"channel", "telegram"}},
		"clear channel":     {handleDELETEAlertChannel(), http.MethodDelete, "", []string{"channel", "telegram"}},
		"test channel":      {handlePOSTAlertChannelTest(), http.MethodPost, "", []string{"channel", "slack"}},
	}
	for name, e := range endpoints {
		anonymous := alertCall(t, e.h, e.method, "/x", e.body, 0, e.params...)
		assert.Equal(t, http.StatusUnauthorized, anonymous.Code, name+": no credentials")
		for _, userID := range []int{mcpObserver, mcpHealth, mcpDeployer} {
			rec := alertCall(t, e.h, e.method, "/x", e.body, userID, e.params...)
			assert.Equal(t, http.StatusForbidden, rec.Code, "%s: user %d is not an admin", name, userID)
		}
		gone := alertCall(t, e.h, e.method, "/x", e.body, mcpDeactivated, e.params...)
		assert.Equal(t, http.StatusForbidden, gone.Code, name+": a deactivated admin")
		unknown := alertCall(t, e.h, e.method, "/x", e.body, mcpUnknown, e.params...)
		assert.Equal(t, http.StatusForbidden, unknown.Code, name+": a token for a user that no longer exists")
	}
	var silences int64
	require.NoError(t, db.GormDB.Model(&alerts.AlertSilence{}).Count(&silences).Error)
	assert.Zero(t, silences, "none of the refused requests changed anything")
}

// ─── Silences ────────────────────────────────────────────────────────────────

func TestSilencesAPI_Lifecycle(t *testing.T) {
	setupMCPAuthzDB(t)

	rec := alertCall(t, handlePOSTAlertSilences(), http.MethodPost, "/x",
		`{"name":"Planned upgrade","matcher":{"container":"^web$","labels":{"env":"prod"}},"duration_minutes":60,"reason":"db migration"}`, mcpAdmin)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var created alerts.AlertSilence
	jsonBody(t, rec, &created)
	assert.Equal(t, "Planned upgrade", created.Name)
	assert.Equal(t, "admin", created.CreatedBy, "the creator comes from the account, not from the request")
	assert.Equal(t, "^web$", created.Matcher.Container)
	assert.WithinDuration(t, time.Now().Add(time.Hour), created.EndsAt, 5*time.Second)

	rec = alertCall(t, handleGETAlertSilences(), http.MethodGet, "/x?state=active", "", mcpAdmin)
	require.Equal(t, http.StatusOK, rec.Code)
	var listed []alerts.AlertSilence
	jsonBody(t, rec, &listed)
	require.Len(t, listed, 1)
	assert.Equal(t, created.ID, listed[0].ID)

	rec = alertCall(t, handleGETAlertSilences(), http.MethodGet, "/x?state=expired", "", mcpAdmin)
	assert.JSONEq(t, `[]`, rec.Body.String(), "an empty list is [] and not null")
	assert.Equal(t, http.StatusBadRequest, alertCall(t, handleGETAlertSilences(), http.MethodGet, "/x?state=bogus", "", mcpAdmin).Code)

	id := strconv.Itoa(int(created.ID))
	assert.Equal(t, http.StatusNoContent, alertCall(t, handleDELETEAlertSilence(), http.MethodDelete, "/x", "", mcpAdmin, "id", id).Code)
	assert.Equal(t, http.StatusNotFound, alertCall(t, handleDELETEAlertSilence(), http.MethodDelete, "/x", "", mcpAdmin, "id", id).Code, "a replayed delete")

	var audit int64
	db.GormDB.Model(&db.AuditLog{}).Where("action IN ?", []string{"CREATE_ALERT_SILENCE", "DELETE_ALERT_SILENCE"}).Count(&audit)
	assert.EqualValues(t, 2, audit, "creating and removing a silence is audited")
}

func TestSilencesAPI_RejectsHostileInput(t *testing.T) {
	setupMCPAuthzDB(t)
	post := func(body string) int {
		return alertCall(t, handlePOSTAlertSilences(), http.MethodPost, "/x", body, mcpAdmin).Code
	}
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	far := time.Now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339)

	assert.Equal(t, http.StatusBadRequest, post(`not json`))
	assert.Equal(t, http.StatusBadRequest, post(`{"name":"x","matcher":{},"duration_minutes":5}`), "a silence must match something")
	assert.Equal(t, http.StatusBadRequest, post(`{"name":"x","matcher":{"container":"(bad"},"duration_minutes":5}`))
	assert.Equal(t, http.StatusBadRequest, post(`{"name":"","matcher":{"container":"web"},"duration_minutes":5}`))
	assert.Equal(t, http.StatusBadRequest, post(`{"name":"x","matcher":{"container":"web"}}`), "no end given")
	assert.Equal(t, http.StatusBadRequest, post(`{"name":"x","matcher":{"container":"web"},"duration_minutes":999999}`))
	assert.Equal(t, http.StatusBadRequest, post(`{"name":"x","matcher":{"container":"web"},"ends_at":"`+past+`"}`), "already over")
	assert.Equal(t, http.StatusBadRequest, post(`{"name":"x","matcher":{"container":"web"},"ends_at":"`+far+`"}`), "longer than 30 days")
	assert.Equal(t, http.StatusBadRequest, post(`{"name":"x","matcher":{"container":"`+strings.Repeat("a", 5000)+`"},"duration_minutes":5}`))
	assert.Equal(t, http.StatusBadRequest, post(`{"name":"x","matcher":{"container":"web"},"duration_minutes":5,"reason":"`+strings.Repeat("r", 100<<10)+`"}`), "an oversized body is refused")

	for _, id := range []string{"abc", "0", "-1", "../x", "99999999999999999999", "1; DROP TABLE alert_silences"} {
		assert.Equal(t, http.StatusNotFound, alertCall(t, handleDELETEAlertSilence(), http.MethodDelete, "/x", "", mcpAdmin, "id", id).Code, id)
	}
	var n int64
	db.GormDB.Model(&alerts.AlertSilence{}).Count(&n)
	assert.Zero(t, n)
}

func TestSilenceFromAHistoryRow(t *testing.T) {
	setupMCPAuthzDB(t)
	ruleID := uint(4)
	h := db.AlertHistory{RuleID: &ruleID, RuleName: "Crash", ContainerName: "web", NodeID: "n1"}
	require.NoError(t, db.GormDB.Create(&h).Error)
	call := func(id, body string) *httptest.ResponseRecorder {
		return alertCall(t, handlePOSTAlertHistorySilence(), http.MethodPost, "/x", body, mcpAdmin, "id", id)
	}

	rec := call(strconv.Itoa(int(h.ID)), `{"minutes":30}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var s alerts.AlertSilence
	jsonBody(t, rec, &s)
	assert.Equal(t, []int64{4}, s.Matcher.RuleIDs)
	assert.Equal(t, "^web$", s.Matcher.Container)
	assert.WithinDuration(t, time.Now().Add(30*time.Minute), s.EndsAt, 5*time.Second)

	assert.Equal(t, http.StatusCreated, call(strconv.Itoa(int(h.ID)), ``).Code, "minutes defaults to an hour")
	assert.Equal(t, http.StatusBadRequest, call(strconv.Itoa(int(h.ID)), `{"minutes":-4}`).Code)
	assert.Equal(t, http.StatusBadRequest, call(strconv.Itoa(int(h.ID)), `{"minutes":99999999}`).Code)
	assert.Equal(t, http.StatusBadRequest, call(strconv.Itoa(int(h.ID)), `{broken`).Code)
	assert.Equal(t, http.StatusNotFound, call("987654", `{"minutes":5}`).Code)
	assert.Equal(t, http.StatusNotFound, call("abc", `{"minutes":5}`).Code)
}

func TestDeliveriesEndpoint(t *testing.T) {
	setupMCPAuthzDB(t)
	h := db.AlertHistory{RuleName: "r", ContainerName: "web"}
	require.NoError(t, db.GormDB.Create(&h).Error)
	now := time.Now()
	require.NoError(t, db.GormDB.Create(&alerts.AlertDelivery{HistoryID: h.ID, Channel: "slack", TargetLabel: "hooks.slack.com", Status: alerts.DeliveryDelivered, Attempts: 1, DeliveredAt: &now}).Error)
	require.NoError(t, db.GormDB.Create(&alerts.AlertDelivery{HistoryID: h.ID + 1, Channel: "other"}).Error)

	rec := alertCall(t, handleGETAlertHistoryDeliveries(), http.MethodGet, "/x", "", mcpAdmin, "id", strconv.Itoa(int(h.ID)))
	require.Equal(t, http.StatusOK, rec.Code)
	var rows []alerts.AlertDelivery
	jsonBody(t, rec, &rows)
	require.Len(t, rows, 1, "only this alert's deliveries")
	assert.Equal(t, "hooks.slack.com", rows[0].TargetLabel)

	assert.Equal(t, http.StatusNotFound, alertCall(t, handleGETAlertHistoryDeliveries(), http.MethodGet, "/x", "", mcpAdmin, "id", "424242").Code)
	assert.Equal(t, http.StatusNotFound, alertCall(t, handleGETAlertHistoryDeliveries(), http.MethodGet, "/x", "", mcpAdmin, "id", "x' OR 1=1").Code)
}

// ─── Incidents ───────────────────────────────────────────────────────────────

func seedIncidents(t *testing.T) map[string]uint {
	t.Helper()
	now := time.Now().UTC()
	ids := map[string]uint{}
	for i, c := range []string{"web", "db", "lighthouse", "System"} {
		inc := alerts.AlertIncident{Key: c, Title: "crash on " + c, ContainerName: c, Status: alerts.IncidentOpen,
			FirstAt: now.Add(-time.Hour), LastAt: now.Add(time.Duration(-i) * time.Minute), AlertCount: 2}
		require.NoError(t, db.GormDB.Create(&inc).Error)
		ids[c] = inc.ID
	}
	return ids
}

func TestIncidentsAPI_ArePermissionedAndFilteredByVisibility(t *testing.T) {
	setupMCPAuthzDB(t)
	setMCPGlobals(t, true, true, true, true)
	ids := seedIncidents(t)
	names := func(rec *httptest.ResponseRecorder) []string {
		var incs []alerts.AlertIncident
		jsonBody(t, rec, &incs)
		var out []string
		for _, i := range incs {
			out = append(out, i.ContainerName)
		}
		return out
	}

	// A user without the system-health permission sees none of it.
	assert.Equal(t, http.StatusForbidden, alertCall(t, handleGETAlertIncidents(), http.MethodGet, "/x", "", mcpObserver).Code)
	assert.Equal(t, http.StatusUnauthorized, alertCall(t, handleGETAlertIncidents(), http.MethodGet, "/x", "", 0).Code)
	assert.Equal(t, http.StatusForbidden, alertCall(t, handleGETAlertIncidents(), http.MethodGet, "/x", "", mcpDeactivated).Code)

	// The admin sees everything; a restricted health user only their containers.
	rec := alertCall(t, handleGETAlertIncidents(), http.MethodGet, "/x", "", mcpAdmin)
	assert.ElementsMatch(t, []string{"web", "db", "lighthouse", "System"}, names(rec))
	rec = alertCall(t, handleGETAlertIncidents(), http.MethodGet, "/x?status=active&limit=10", "", mcpHealth)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, []string{"web"}, names(rec), "the hidden container, the platform container and the host are not listed")
	assert.Equal(t, http.StatusBadRequest, alertCall(t, handleGETAlertIncidents(), http.MethodGet, "/x?status=nope", "", mcpAdmin).Code)

	// A hidden incident answers exactly like a missing one.
	for _, hidden := range []string{"db", "lighthouse", "System"} {
		id := strconv.Itoa(int(ids[hidden]))
		got := alertCall(t, handleGETAlertIncident(), http.MethodGet, "/x", "", mcpHealth, "id", id)
		assert.Equal(t, http.StatusNotFound, got.Code, hidden)
		assert.NotContains(t, got.Body.String(), hidden)
		assert.Equal(t, http.StatusNotFound, alertCall(t, handlePOSTAlertIncidentAck(), http.MethodPost, "/x", "", mcpHealth, "id", id).Code, hidden)
		assert.Equal(t, http.StatusNotFound, alertCall(t, handlePOSTAlertIncidentResolve(), http.MethodPost, "/x", "", mcpHealth, "id", id).Code, hidden)
	}
	assert.Equal(t, http.StatusNotFound, alertCall(t, handleGETAlertIncident(), http.MethodGet, "/x", "", mcpHealth, "id", "99999").Code)
	for _, bad := range []string{"abc", "0", "-3", "1 OR 1=1"} {
		assert.Equal(t, http.StatusNotFound, alertCall(t, handleGETAlertIncident(), http.MethodGet, "/x", "", mcpAdmin, "id", bad).Code, bad)
	}
	var untouched alerts.AlertIncident
	require.NoError(t, db.GormDB.First(&untouched, ids["db"]).Error)
	assert.Equal(t, alerts.IncidentOpen, untouched.Status, "the refused requests changed nothing")
}

func TestIncidentsAPI_AckAndResolveFollowTheirLifecycle(t *testing.T) {
	setupMCPAuthzDB(t)
	ids := seedIncidents(t)
	id := strconv.Itoa(int(ids["web"]))
	state := func(rec *httptest.ResponseRecorder) alerts.AlertIncident {
		var inc alerts.AlertIncident
		jsonBody(t, rec, &inc)
		return inc
	}

	rec := alertCall(t, handlePOSTAlertIncidentAck(), http.MethodPost, "/x", "", mcpHealth, "id", id)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, alerts.IncidentAcknowledged, state(rec).Status)
	assert.Equal(t, "health", state(rec).AckedBy, "the account that asked, not a claim")

	// A replayed ack changes nothing and adds no second audit entry.
	rec = alertCall(t, handlePOSTAlertIncidentAck(), http.MethodPost, "/x", "", mcpAdmin, "id", id)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "health", state(rec).AckedBy)
	var acks int64
	db.GormDB.Model(&db.AuditLog{}).Where("action = ?", "ACK_ALERT_INCIDENT").Count(&acks)
	assert.EqualValues(t, 1, acks)

	rec = alertCall(t, handlePOSTAlertIncidentResolve(), http.MethodPost, "/x", "", mcpHealth, "id", id)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, alerts.IncidentResolved, state(rec).Status)
	assert.Equal(t, http.StatusOK, alertCall(t, handlePOSTAlertIncidentResolve(), http.MethodPost, "/x", "", mcpHealth, "id", id).Code, "resolving twice is harmless")
	assert.Equal(t, http.StatusConflict, alertCall(t, handlePOSTAlertIncidentAck(), http.MethodPost, "/x", "", mcpHealth, "id", id).Code)

	rec = alertCall(t, handleGETAlertIncident(), http.MethodGet, "/x", "", mcpHealth, "id", id)
	var detail struct {
		Incident alerts.AlertIncident        `json:"incident"`
		Timeline []alerts.AlertIncidentEvent `json:"timeline"`
	}
	jsonBody(t, rec, &detail)
	require.Len(t, detail.Timeline, 2)
	assert.Equal(t, "ack", detail.Timeline[0].Kind)
	assert.Equal(t, "resolve", detail.Timeline[1].Kind)
}

// ─── Channels ────────────────────────────────────────────────────────────────

func putChannel(t *testing.T, channel, values string) *httptest.ResponseRecorder {
	t.Helper()
	return alertCall(t, handlePUTAlertChannel(), http.MethodPut, "/x", `{"values":`+values+`}`, mcpAdmin, "channel", channel)
}

func TestChannelsAPI_SecretsAreStoredSealedAndNeverReturned(t *testing.T) {
	setupMCPAuthzDB(t)
	const topic, token = "super-secret-topic", "tk_very_secret_token"

	rec := putChannel(t, "ntfy", `{"server":"https://ntfy.example.com","topic":"`+topic+`","token":"`+token+`","priority":"4"}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), topic)
	assert.NotContains(t, rec.Body.String(), token)

	assert.Equal(t, topic, GetFeatureSecret("alerting.ntfy.topic"), "stored through the secret store")
	assert.True(t, HasFeatureSecret("alerting.ntfy.token"))
	assert.Equal(t, "", GetFeatureSetting("alerting.ntfy.topic", ""), "never stored as a plain setting")
	assert.Equal(t, "https://ntfy.example.com", GetFeatureSetting("alerting.ntfy.server", ""))

	rec = alertCall(t, handleGETAlertChannels(), http.MethodGet, "/x", "", mcpAdmin)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), topic)
	assert.NotContains(t, rec.Body.String(), token)
	var channels []channelView
	jsonBody(t, rec, &channels)
	byID := map[string]channelView{}
	for _, c := range channels {
		byID[c.ID] = c
	}
	for _, id := range []string{"slack", "msteams", "gchat", "generic_webhook", "email", "ntfy", "telegram", "discord", "pushover"} {
		assert.Contains(t, byID, id)
	}
	assert.True(t, byID["ntfy"].Configured)
	assert.False(t, byID["telegram"].Configured)
	for _, f := range byID["ntfy"].Fields {
		switch f.Name {
		case "topic", "token":
			assert.True(t, f.HasValue, f.Name)
			assert.Empty(t, f.Value, f.Name+" is a secret and has no value in the response")
		case "server":
			assert.Equal(t, "https://ntfy.example.com", f.Value)
		}
	}

	// The masked placeholder, or an empty value, leaves a secret alone.
	assert.Equal(t, http.StatusOK, putChannel(t, "ntfy", `{"topic":"********","token":""}`).Code)
	assert.Equal(t, topic, GetFeatureSecret("alerting.ntfy.topic"))
	assert.Equal(t, token, GetFeatureSecret("alerting.ntfy.token"))
	// A plain setting is cleared with an empty value.
	assert.Equal(t, http.StatusOK, putChannel(t, "ntfy", `{"server":""}`).Code)
	assert.Equal(t, "", GetFeatureSetting("alerting.ntfy.server", ""))

	var audits []db.AuditLog
	db.GormDB.Where("action = ?", "UPDATE_ALERT_CHANNEL").Find(&audits)
	require.NotEmpty(t, audits)
	for _, a := range audits {
		assert.NotContains(t, a.Message+a.Details+a.Resource, topic)
		assert.NotContains(t, a.Message+a.Details+a.Resource, token)
	}

	// Clearing the channel removes every field.
	rec = alertCall(t, handleDELETEAlertChannel(), http.MethodDelete, "/x", "", mcpAdmin, "channel", "ntfy")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.False(t, HasFeatureSecret("alerting.ntfy.topic"))
	assert.False(t, HasFeatureSecret("alerting.ntfy.token"))
}

func TestChannelsAPI_ValidatesEverythingBeforeStoringAnything(t *testing.T) {
	setupMCPAuthzDB(t)
	cases := map[string][2]string{
		"unknown channel":        {"carrier-pigeon", `{"x":"1"}`},
		"unknown field":          {"ntfy", `{"colour":"red"}`},
		"bad topic":              {"ntfy", `{"topic":"../../etc/passwd"}`},
		"bad server":             {"ntfy", `{"server":"ftp://x"}`},
		"bad telegram token":     {"telegram", `{"token":"nope"}`},
		"bad chat":               {"telegram", `{"chat_id":"drop table"}`},
		"discord wrong host":     {"discord", `{"webhook_url":"https://evil.example.com/api/webhooks/1/x"}`},
		"pushover short key":     {"pushover", `{"app_token":"short"}`},
		"slack is not a channel": {"slack", `{"url":"https://hooks.slack.com/x"}`},
	}
	for name, c := range cases {
		rec := putChannel(t, c[0], c[1])
		want := http.StatusBadRequest
		if name == "unknown channel" || name == "slack is not a channel" {
			want = http.StatusNotFound
		}
		assert.Equal(t, want, rec.Code, name)
	}
	assert.Equal(t, http.StatusBadRequest, alertCall(t, handlePUTAlertChannel(), http.MethodPut, "/x", `not json`, mcpAdmin, "channel", "ntfy").Code)
	assert.Equal(t, http.StatusBadRequest, alertCall(t, handlePUTAlertChannel(), http.MethodPut, "/x", `{"values":{}}`, mcpAdmin, "channel", "ntfy").Code)

	// One bad field means nothing was written, not even the good one.
	rec := putChannel(t, "telegram", `{"chat_id":"4242","token":"nope"}`)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "", GetFeatureSetting("alerting.telegram.chat_id", ""))
	assert.Equal(t, http.StatusNotFound, alertCall(t, handleDELETEAlertChannel(), http.MethodDelete, "/x", "", mcpAdmin, "channel", "slack").Code)
}

func TestChannelsAPI_TestButtonReportsTheOutcomeWithoutLeakingSecrets(t *testing.T) {
	setupMCPAuthzDB(t)
	prevSkip, prevInterval := alerts.SkipSSRFCheck, alertChannelTestInterval
	alerts.SkipSSRFCheck, alertChannelTestInterval = true, 0
	t.Cleanup(func() { alerts.SkipSSRFCheck, alertChannelTestInterval = prevSkip, prevInterval })
	test := func(channel string) *httptest.ResponseRecorder {
		return alertCall(t, handlePOSTAlertChannelTest(), http.MethodPost, "/x", "", mcpAdmin, "channel", channel)
	}

	assert.Equal(t, http.StatusNotFound, test("carrier-pigeon").Code)
	assert.Equal(t, http.StatusBadRequest, test("ntfy").Code, "not configured yet")
	assert.Equal(t, http.StatusBadRequest, test("slack").Code)

	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	require.Equal(t, http.StatusOK, putChannel(t, "ntfy", `{"server":"`+srv.URL+`","topic":"topic-secret"}`).Code)

	rec := test("ntfy")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"ok":true,"target":"`+strings.TrimPrefix(srv.URL, "http://")+`"}`, rec.Body.String())

	rec = test("ntfy")
	assert.Equal(t, http.StatusBadGateway, rec.Code)
	assert.Contains(t, rec.Body.String(), "500")
	assert.NotContains(t, rec.Body.String(), "topic-secret")

	// Settings for the webhook channels live in the global settings.
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Update("generic_webhook_url", srv.URL+"/hook").Error)
	assert.Equal(t, http.StatusBadGateway, test("generic_webhook").Code, "the fake now answers 500")

	// The button cannot be used to hammer a destination.
	alertChannelTestInterval = time.Hour
	alertChannelTestMu.Lock()
	alertChannelTestLast = map[string]time.Time{}
	alertChannelTestMu.Unlock()
	test("ntfy")
	assert.Equal(t, http.StatusTooManyRequests, test("ntfy").Code)
}

// ─── Rule fields ─────────────────────────────────────────────────────────────

func ruleForm(kv ...string) url.Values {
	v := url.Values{"name": {"v2 rule"}, "event_types": {"die"}, "enabled": {"true"}}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

func postRule(t *testing.T, form url.Values) (*httptest.ResponseRecorder, error) {
	t.Helper()
	_, c, rec := newFormRequest(http.MethodPost, "/alerts/rules", form)
	mockUserContext(c, 1, true)
	return rec, handlePOSTAlertsRules(newTestAlertManager(t))(c)
}

// createRule posts a rule form and expects it to be accepted.
func createRule(t *testing.T, form url.Values) {
	t.Helper()
	rec, err := postRule(t, form)
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
}

func ruleByName(t *testing.T, name string) alerts.AlertRule {
	t.Helper()
	var r alerts.AlertRule
	require.NoError(t, db.GormDB.Where("name = ?", name).First(&r).Error)
	return r
}

func TestRuleCreate_StoresTheV2FieldsAndClassifiesLegacyMemoryNumbers(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	db.GormDB.Save(&db.User{ID: 1, IsAdmin: true})

	rec, err := postRule(t, ruleForm("metric_storage_threshold", "95", "metric_mem_threshold", "512", "metric_mem_unit", "mb",
		"exit_code_filter", "nonzero", "enable_ntfy", "true", "enable_discord", "true", "container_pattern", "^web$"))
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var created struct {
		ID uint `json:"id"`
	}
	jsonBody(t, rec, &created)
	assert.NotZero(t, created.ID)
	r := ruleByName(t, "v2 rule")
	assert.EqualValues(t, 95, r.MetricStorageThreshold, "the storage threshold can finally be set")
	assert.Equal(t, "mb", r.MetricMemUnit)
	assert.Equal(t, "nonzero", r.ExitCodeFilter)
	assert.True(t, r.EnableNtfy && r.EnableDiscord)
	assert.False(t, r.EnableTelegram || r.EnablePushover)

	// A client that does not know about units is classified like old rows.
	createRule(t, ruleForm("name", "legacy mb", "metric_mem_threshold", "512"))
	assert.Equal(t, "mb", ruleByName(t, "legacy mb").MetricMemUnit)
	createRule(t, ruleForm("name", "legacy pct", "metric_mem_threshold", "80"))
	assert.Equal(t, "percent", ruleByName(t, "legacy pct").MetricMemUnit)
	assert.Equal(t, "any", ruleByName(t, "legacy pct").ExitCodeFilter, "the default keeps today's behaviour")
	createRule(t, ruleForm("name", "legacy host", "container_pattern", "system", "metric_mem_threshold", "90"))
	assert.Equal(t, "percent", ruleByName(t, "legacy host").MetricMemUnit, "host memory rules are percentages")
	rec, err = postRule(t, ruleForm("name", "bad host", "container_pattern", "system", "metric_mem_threshold", "512"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "512 percent of the host's memory is not a threshold")
}

func TestRuleCreate_RejectsInvalidV2FieldsAndDuplicateNames(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	db.GormDB.Save(&db.User{ID: 1, IsAdmin: true})

	for name, form := range map[string]url.Values{
		"unknown unit":          ruleForm("metric_mem_unit", "gigabytes"),
		"percent over 100":      ruleForm("metric_mem_unit", "percent", "metric_mem_threshold", "150"),
		"negative memory":       ruleForm("metric_mem_threshold", "-5"),
		"storage above 100":     ruleForm("metric_storage_threshold", "101"),
		"storage not a number":  ruleForm("metric_storage_threshold", "lots"),
		"unknown exit filter":   ruleForm("exit_code_filter", "sometimes"),
		"injection in the unit": ruleForm("metric_mem_unit", "mb'; DROP TABLE alert_rules;--"),
	} {
		rec, err := postRule(t, form)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, rec.Code, name)
	}
	var n int64
	db.GormDB.Model(&alerts.AlertRule{}).Where("name = ?", "v2 rule").Count(&n)
	assert.Zero(t, n, "no rule was created by the refused requests")

	rec, err := postRule(t, ruleForm())
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, rec.Code)
	rec, err = postRule(t, ruleForm())
	require.NoError(t, err)
	assert.Equal(t, http.StatusConflict, rec.Code, "a duplicate name used to answer 201 with id 0")
	assert.NotContains(t, rec.Body.String(), `"id":0`)
}

func TestRuleUpdate_LeavesFieldsAnOldClientDoesNotSendAlone(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	db.GormDB.Save(&db.User{ID: 1, IsAdmin: true})
	createRule(t, ruleForm("metric_storage_threshold", "90", "metric_mem_unit", "mb", "metric_mem_threshold", "256",
		"exit_code_filter", "nonzero", "enable_telegram", "true"))
	r := ruleByName(t, "v2 rule")
	put := func(form url.Values) (*httptest.ResponseRecorder, error) {
		_, c, rec := newFormRequest(http.MethodPut, "/alerts/rules/x", form)
		c.SetParamNames("id")
		c.SetParamValues(strconv.Itoa(int(r.ID)))
		mockUserContext(c, 1, true)
		return rec, handlePUTAlertsRulesId(newTestAlertManager(t))(c)
	}

	// The form an older UI sends: no storage threshold, unit, exit filter or new channels.
	rec, err := put(ruleForm("cooldown_seconds", "120", "metric_mem_threshold", "256"))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, rec.Code)
	after := ruleByName(t, "v2 rule")
	assert.EqualValues(t, 90, after.MetricStorageThreshold)
	assert.Equal(t, "nonzero", after.ExitCodeFilter)
	assert.True(t, after.EnableTelegram)
	assert.Equal(t, "mb", after.MetricMemUnit, "256 from a client without units reads as megabytes")
	assert.Equal(t, 120, after.CooldownSeconds)

	rec, err = put(ruleForm("metric_storage_threshold", "0", "metric_mem_unit", "percent", "metric_mem_threshold", "70", "exit_code_filter", "any", "enable_telegram", "false"))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, rec.Code)
	after = ruleByName(t, "v2 rule")
	assert.EqualValues(t, 0, after.MetricStorageThreshold)
	assert.Equal(t, "percent", after.MetricMemUnit)
	assert.Equal(t, "any", after.ExitCodeFilter)
	assert.False(t, after.EnableTelegram)

	rec, err = put(ruleForm("metric_mem_unit", "percent", "metric_mem_threshold", "700"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	createRule(t, ruleForm("name", "other rule"))
	rec, err = put(ruleForm("name", "other rule"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusConflict, rec.Code, "renaming onto another rule's name")
}

func TestBulkChannels_LeaveTheNativeChannelsAloneWhenTheClientDoesNotKnowThem(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	db.GormDB.Save(&db.User{ID: 1, IsAdmin: true})
	r := alerts.AlertRule{Name: "bulk", EnableNtfy: true, EnableDiscord: true}
	require.NoError(t, db.GormDB.Create(&r).Error)
	bulk := func(body string) {
		_, c, rec := newJSONRequestG(http.MethodPost, "/x", body)
		mockUserContext(c, 1, true)
		require.NoError(t, handlePOSTAlertsRulesBulkChannels(newTestAlertManager(t))(c))
		require.Equal(t, http.StatusOK, rec.Code)
	}

	bulk(`{"rule_ids":[` + strconv.Itoa(int(r.ID)) + `],"enable_slack":true}`)
	got := ruleByName(t, "bulk")
	assert.True(t, got.EnableSlack)
	assert.True(t, got.EnableNtfy && got.EnableDiscord, "an older client must not switch them off")

	bulk(`{"rule_ids":[` + strconv.Itoa(int(r.ID)) + `],"enable_ntfy":false,"enable_pushover":true}`)
	got = ruleByName(t, "bulk")
	assert.False(t, got.EnableNtfy)
	assert.True(t, got.EnableDiscord && got.EnablePushover)
}

func TestClearingHistoryAlsoClearsItsDeliveryRows(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	h := db.AlertHistory{RuleName: "r"}
	require.NoError(t, db.GormDB.Create(&h).Error)
	require.NoError(t, db.GormDB.Create(&alerts.AlertDelivery{HistoryID: h.ID, Channel: "slack"}).Error)

	_, c, rec := newFormRequest(http.MethodDelete, "/alerts/history", nil)
	mockUserContext(c, 1, true)
	require.NoError(t, handleDELETEAlertsHistory()(c))
	require.Equal(t, http.StatusOK, rec.Code)

	var n int64
	db.GormDB.Model(&alerts.AlertDelivery{}).Count(&n)
	assert.Zero(t, n)
}

// ─── Emitters ────────────────────────────────────────────────────────────────

// waitForAlert polls the history for an alert about container.
func waitForAlert(t *testing.T, container string) db.AlertHistory {
	t.Helper()
	var h []db.AlertHistory
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		db.GormDB.Where("container_name = ?", container).Find(&h)
		if len(h) > 0 {
			return h[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no alert was recorded for %q", container)
	return db.AlertHistory{}
}

func alertingRuleFor(t *testing.T, event string) *alerts.AlertManager {
	t.Helper()
	prev := alerts.SetGroupingWindow(10 * time.Millisecond)
	t.Cleanup(func() { alerts.SetGroupingWindow(prev) })
	require.NoError(t, db.GormDB.Create(&db.AlertRule{Name: "rule " + event, ContainerPattern: ".*", EventTypes: event, Enabled: true}).Error)
	am := newTestAlertManager(t)
	t.Cleanup(am.Stop)
	am.ReloadRules()
	return am
}

func TestStackDeployFailureRaisesDeploymentFailedWithoutLeakingSecrets(t *testing.T) {
	setupMCPAuthzDB(t)
	setMCPGlobals(t, true, true, true, true)
	alertingRuleFor(t, "deployment_failed")
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "shop", ComposeContent: "services: {}"}).Error)
	prevRunner := composeRunner
	composeRunner = func(string, string, string, ...string) ([]byte, error) {
		return []byte("pull failed for https://ci:hunter2@registry.example.com/shop password=hunter2"), errors.New("exit status 1")
	}
	t.Cleanup(func() { composeRunner = prevRunner })

	rec := alertCall(t, handlePOSTDeployStack(nil), http.MethodPost, "/x", "", mcpAdmin, "id", "1")
	require.Equal(t, http.StatusInternalServerError, rec.Code)

	h := waitForAlert(t, "shop")
	assert.Contains(t, h.Details, "Stack shop failed to deploy: exit status 1")
	assert.Contains(t, h.Details, "pull failed for")
	assert.NotContains(t, h.Details, "hunter2", "credentials in compose output never reach an alert")
}

func TestImagePullFailureRaisesImagePullError(t *testing.T) {
	setupMCPAuthzDB(t)
	alertingRuleFor(t, "image_pull_error")
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		return makeResponse(http.StatusInternalServerError, `{"message":"pull access denied for nope"}`), nil
	})

	rec := alertCall(t, handlePOSTImagePull(cli), http.MethodPost, "/x", `{"image":"registry.example.com/nope:latest"}`, mcpAdmin)
	require.Equal(t, http.StatusInternalServerError, rec.Code)

	h := waitForAlert(t, "System")
	assert.Contains(t, h.Details, "Failed to pull image registry.example.com/nope:latest")
}

func TestContainerCreateWithAFailedPullRaisesImagePullError(t *testing.T) {
	setupMCPAuthzDB(t)
	setMCPGlobals(t, true, true, true, true)
	alertingRuleFor(t, "image_pull_error")
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/containers/create") {
			return makeResponse(http.StatusNotFound, `{"message":"No such image: registry.example.com/nope:latest"}`), nil
		}
		return makeResponse(http.StatusInternalServerError, `{"message":"pull access denied"}`), nil
	})

	named := alertCall(t, handlePOSTContainersCreate(cli), http.MethodPost, "/x", `{"name":"newsvc","image":"registry.example.com/nope:latest"}`, mcpAdmin)
	require.Equal(t, http.StatusInternalServerError, named.Code)
	assert.Contains(t, waitForAlert(t, "newsvc").Details, "Failed to pull image registry.example.com/nope:latest")

	unnamed := alertCall(t, handlePOSTContainersCreate(cli), http.MethodPost, "/x", `{"image":"registry.example.com/nope:latest"}`, mcpAdmin)
	require.Equal(t, http.StatusInternalServerError, unnamed.Code)
	assert.Contains(t, waitForAlert(t, "registry.example.com/nope:latest").Details, "Failed to pull image", "a container without a name is reported under its image")
}

func TestApplyUpdateWithAFailedPullRaisesImagePullError(t *testing.T) {
	setupMCPAuthzDB(t)
	alertingRuleFor(t, "image_pull_error")
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/json") {
			return makeResponse(http.StatusOK, `{"Id":"full-web","Name":"/web","Image":"sha256:old","Config":{"Image":"nginx:alpine"}}`), nil
		}
		return makeResponse(http.StatusInternalServerError, `{"message":"toomanyrequests: rate limit"}`), nil
	})

	rec := alertCall(t, handlePOSTApplyUpdateWithRollback(cli), http.MethodPost, "/x", `{"container_id":"web"}`, mcpAdmin)
	require.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, waitForAlert(t, "web").Details, "Failed pulling latest image nginx:alpine")
}

func TestDeploymentFailureDetails(t *testing.T) {
	text := deploymentFailureDetails("Stack", "web", errors.New("exit status 1"), []byte(strings.Repeat("x", 1000)+"THE END"))
	assert.True(t, strings.HasPrefix(text, "Stack web failed to deploy: exit status 1\n"))
	assert.True(t, strings.HasSuffix(text, "THE END"), "the tail of the output is kept, where compose says why")
	assert.Less(t, len(text), 500)
	assert.Equal(t, "Stack web failed to deploy: boom", deploymentFailureDetails("Stack", "web", errors.New("boom"), nil))
}

// ─── Hub wiring ──────────────────────────────────────────────────────────────

func TestHubWiringExposesSpokeInventoryAndNodeStatesToTheEngine(t *testing.T) {
	origMode := LighthouseMode
	t.Cleanup(func() { LighthouseMode = origMode })

	LighthouseMode = "standalone"
	assert.Nil(t, alertingRemoteInventory())
	assert.Nil(t, alertingNodeStatuses())

	LighthouseMode = "hub"
	seen := time.Now().Add(-time.Minute)
	cluster.GlobalHub.Lock()
	cluster.GlobalHub.SpokeContainers["edge-wiring"] = []map[string]interface{}{
		{"Id": "abc123", "Names": []interface{}{"/api"}, "Image": "api:1", "State": "running", "Status": "Up 2 hours (unhealthy)",
			"Labels": map[string]interface{}{"env": "prod", "n": 5}},
		{"Names": []interface{}{"/no-id"}},
	}
	cluster.GlobalHub.SpokeLastSeen["edge-wiring"] = seen
	cluster.GlobalHub.Unlock()
	t.Cleanup(func() {
		cluster.GlobalHub.Lock()
		delete(cluster.GlobalHub.SpokeContainers, "edge-wiring")
		delete(cluster.GlobalHub.SpokeLastSeen, "edge-wiring")
		cluster.GlobalHub.Unlock()
	})

	var mine []alerts.RemoteContainer
	for _, rc := range alertingRemoteInventory() {
		if rc.NodeID == "edge-wiring" {
			mine = append(mine, rc)
		}
	}
	require.Len(t, mine, 2)
	var api alerts.RemoteContainer
	for _, rc := range mine {
		if rc.ID == "abc123" {
			api = rc
		}
	}
	assert.Equal(t, "api", api.Name, "the leading slash is trimmed")
	assert.Equal(t, "running", api.State)
	assert.Equal(t, "Up 2 hours (unhealthy)", api.Status)
	assert.Equal(t, map[string]string{"env": "prod"}, api.Labels, "only string labels are kept")

	var node *alerts.NodeStatus
	for _, n := range alertingNodeStatuses() {
		if n.ID == "edge-wiring" {
			n := n
			node = &n
		}
	}
	require.NotNil(t, node)
	assert.False(t, node.Connected, "no socket is registered for it")
	assert.WithinDuration(t, seen, node.LastSeen, time.Second)

	assert.Equal(t, NodeID, alerts.LocalNodeID())
}

// ─── MCP ─────────────────────────────────────────────────────────────────────

func TestMCPAlertIncidentTools(t *testing.T) {
	setupMCPAuthzDB(t)
	ids := seedIncidents(t)
	list := mcpListAlertIncidentsHandler()
	ack := mcpAckAlertIncidentHandler()

	// Needs the permission, whatever the session's claims say.
	res, _ := list(mcpCtx(mcpObserver), mockMCPRequestWithMap("list_alert_incidents", nil))
	assert.True(t, isDenied(res))
	res, _ = list(mcpCtx(mcpUnknown), mockMCPRequestWithMap("list_alert_incidents", nil))
	assert.True(t, isDenied(res))

	res, _ = list(mcpCtx(mcpHealth), mockMCPRequestWithMap("list_alert_incidents", nil))
	require.False(t, res.IsError, resultText(res))
	assert.Contains(t, resultText(res), "crash on web")
	for _, hidden := range []string{"crash on db", "crash on lighthouse", "crash on System"} {
		assert.NotContains(t, resultText(res), hidden)
	}
	res, _ = list(mcpCtx(mcpAdmin), mockMCPRequestWithMap("list_alert_incidents", map[string]interface{}{"status": "all", "limit": 100}))
	assert.Contains(t, resultText(res), "crash on db")
	res, _ = list(mcpCtx(mcpAdmin), mockMCPRequestWithMap("list_alert_incidents", map[string]interface{}{"status": "bogus"}))
	assert.True(t, res.IsError)

	res, _ = ack(mcpCtx(mcpHealth), mockMCPRequestWithMap("acknowledge_alert_incident", map[string]interface{}{"incident_id": float64(ids["db"])}))
	assert.True(t, res.IsError, "a hidden incident cannot be acknowledged")
	assert.Equal(t, "Incident not found", resultText(res))
	res, _ = ack(mcpCtx(mcpObserver), mockMCPRequestWithMap("acknowledge_alert_incident", map[string]interface{}{"incident_id": float64(ids["web"])}))
	assert.True(t, isDenied(res))
	res, _ = ack(mcpCtx(mcpHealth), mockMCPRequestWithMap("acknowledge_alert_incident", map[string]interface{}{"incident_id": float64(-4)}))
	assert.True(t, res.IsError)

	res, _ = ack(mcpCtx(mcpHealth), mockMCPRequestWithMap("acknowledge_alert_incident", map[string]interface{}{"incident_id": float64(ids["web"])}))
	require.False(t, res.IsError, resultText(res))
	assert.Contains(t, resultText(res), alerts.IncidentAcknowledged)
	var inc alerts.AlertIncident
	require.NoError(t, db.GormDB.First(&inc, ids["web"]).Error)
	assert.Equal(t, "u (MCP)", inc.AckedBy, "the acknowledgement says it came through MCP")
	var audited int64
	db.GormDB.Model(&db.AuditLog{}).Where("action = ? AND message LIKE ?", "ACK_ALERT_INCIDENT", "via MCP:%").Count(&audited)
	assert.EqualValues(t, 1, audited)
}

// The older get_alert_history tool lists alerts, so it follows the same
// visibility rule as incidents: a restricted caller sees only their containers.
func TestMCPGetAlertHistory_IsFilteredByVisibilityBeforeTheLimit(t *testing.T) {
	setupMCPAuthzDB(t)
	// The hidden alerts are the newest, so a limit applied first would hide the visible ones.
	base := time.Now().Add(-time.Hour)
	for i, container := range []string{"web", "web", "db", "lighthouse", "System", "db"} {
		h := db.AlertHistory{RuleName: "Crash", ContainerName: container, AlertType: "event", Details: "details of " + container,
			Timestamp: base.Add(time.Duration(i) * time.Minute)}
		require.NoError(t, db.GormDB.Create(&h).Error)
	}
	history := mcpGetAlertHistoryHandler()
	containersOf := func(res *mcp.CallToolResult) []string {
		var rows []db.AlertHistory
		require.NoError(t, json.Unmarshal([]byte(resultText(res)), &rows), resultText(res))
		var names []string
		for _, r := range rows {
			names = append(names, r.ContainerName)
		}
		return names
	}

	res, _ := history(mcpCtx(mcpHealth), mockMCPRequestWithMap("get_alert_history", map[string]interface{}{"limit": 2}))
	require.False(t, res.IsError, resultText(res))
	assert.Equal(t, []string{"web", "web"}, containersOf(res))
	for _, hidden := range []string{"details of db", "details of lighthouse", "details of System"} {
		assert.NotContains(t, resultText(res), hidden)
	}
	res, _ = history(mcpCtx(mcpHealth), mockMCPRequestWithMap("get_alert_history", map[string]interface{}{"container_name": "db"}))
	assert.Equal(t, "[]", resultText(res), "asking for a hidden container's alerts finds nothing")

	res, _ = history(mcpCtx(mcpAdmin), mockMCPRequestWithMap("get_alert_history", map[string]interface{}{"limit": 10}))
	assert.Len(t, containersOf(res), 6, "the administrator sees all of it")
	res, _ = history(mcpCtx(mcpObserver), mockMCPRequestWithMap("get_alert_history", nil))
	assert.True(t, isDenied(res))
}
