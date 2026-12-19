package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReportsEngine_RenderEscapesHTML(t *testing.T) {
	setupTestDB()
	rep := buildOpsReport(t.Context(), nil, "7d", `<script>alert(1)</script>`)
	if len(rep.Sections) < 8 {
		t.Fatalf("expected >= 8 report sections, got %d", len(rep.Sections))
	}
	htmlOut := renderOpsReportHTML(rep)
	if strings.Contains(htmlOut, "<script>alert(1)</script>") {
		t.Fatalf("HTML report did not escape tenant label!")
	}
	csvOut := renderOpsReportCSV(rep)
	if !strings.Contains(csvOut, "availability") {
		t.Fatalf("CSV report missing availability row")
	}
}

func TestReportsEngine_CountsAlertsAndAuditRowsInWindow(t *testing.T) {
	setupTestDB()
	require.NoError(t, db.GormDB.Create(&db.AlertHistory{RuleName: "noisy", ContainerName: "web", Timestamp: time.Now()}).Error)
	require.NoError(t, db.GormDB.Create(&db.AlertHistory{RuleName: "noisy", ContainerName: "web", Timestamp: time.Now()}).Error)
	require.NoError(t, db.GormDB.Create(&db.AlertHistory{RuleName: "old", ContainerName: "web", Timestamp: time.Now().Add(-72 * time.Hour)}).Error)
	require.NoError(t, db.GormDB.Create(&db.AuditLog{Username: "a", Action: "X", Timestamp: time.Now()}).Error)

	rep := buildOpsReport(t.Context(), nil, "24h", "")
	byID := map[string]ReportSectionData{}
	for _, s := range rep.Sections {
		byID[s.ID] = s
	}
	assert.EqualValues(t, 2, byID["incidents"].Metrics["alert_events"])
	assert.GreaterOrEqual(t, byID["changes"].Metrics["audit_events"], int64(1))
	assert.Contains(t, byID["noisy_alerts"].Summary, "noisy (2)")
	assert.NotContains(t, byID["noisy_alerts"].Summary, "old")
}

func TestReportSubscriptions_ValidationAndSchedule(t *testing.T) {
	sub := ReportSubscription{Name: "weekly", Channel: "email", Recipient: "ops@example.com"}
	assert.Empty(t, validateReportSubscription(&sub))
	assert.Equal(t, "7d", sub.Window)
	assert.Equal(t, "weekly", sub.Schedule)

	for _, bad := range []ReportSubscription{
		{Name: "x", Channel: "email", Recipient: "not-an-email"},
		{Name: "x", Channel: "slack", Recipient: "http://10.0.0.1/hook"},
		{Name: "x", Channel: "fax", Recipient: "1"},
		{Name: "x", Channel: "email", Recipient: "a@b.co", Schedule: "hourly"},
		{Name: "x", Channel: "email", Recipient: "a@b.co", Window: "1y"},
	} {
		bad := bad
		assert.NotEmpty(t, validateReportSubscription(&bad), "%+v", bad)
	}

	created := time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)
	assert.Equal(t, created.AddDate(0, 0, 1), reportNextDue(ReportSubscription{Schedule: "daily", CreatedAt: created}))
	sent := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	assert.Equal(t, sent.AddDate(0, 1, 0), reportNextDue(ReportSubscription{Schedule: "monthly", CreatedAt: created, LastSentAt: &sent}))
}

func TestOnCallAck_AcknowledgesTheIncidentAndEscapesResponder(t *testing.T) {
	setupTestDB()
	inc := alerts.AlertIncident{ContainerName: "web", Title: "web down", Status: alerts.IncidentOpen}
	require.NoError(t, db.GormDB.Create(&inc).Error)
	hist := db.AlertHistory{RuleName: "r", ContainerName: "web", IncidentID: &inc.ID, Timestamp: time.Now()}
	require.NoError(t, db.GormDB.Create(&hist).Error)

	tok := signOnCallAckToken(hist.ID, "<b>bob</b>", time.Now().Add(time.Hour).Unix())
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/ack/oncall/"+tok, nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("token")
	c.SetParamValues(tok)
	require.NoError(t, handleGETPublicOnCallAck()(c))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), "<b>bob</b>")

	var after alerts.AlertIncident
	require.NoError(t, db.GormDB.First(&after, inc.ID).Error)
	assert.Equal(t, alerts.IncidentAcknowledged, after.Status)

	// A signature minted for another purpose with the same key never verifies.
	_, _, ok := verifyOnCallAckToken(strings.Replace(tok, ".", "A.", 1), time.Now())
	assert.False(t, ok)
}

func TestOnCallAck_RotationHandlerRejectsBadCadence(t *testing.T) {
	setupTestDB()
	admin := db.User{Username: "ocadmin", IsAdmin: true, IsActive: true}
	require.NoError(t, db.GormDB.Create(&admin).Error)
	req := httptest.NewRequest(http.MethodPost, "/api/oncall/rotations", strings.NewReader(`{"name":"p","cadence":"hourly","members_csv":"a,b"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	mockUserContext(c, admin.ID, true)
	require.NoError(t, handlePOSTOnCallRotation()(c))
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestOnCallRotationAndSignedAck(t *testing.T) {
	setupTestDB()
	anchor := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rot := OnCallRotation{
		Name:       "primary",
		Cadence:    "daily",
		MembersCSV: "alice, bob, carol",
		AnchorTime: anchor,
	}
	if got := resolveCurrentOnCall(rot, anchor); got != "alice" {
		t.Fatalf("day 0 expected alice, got %s", got)
	}
	if got := resolveCurrentOnCall(rot, anchor.Add(25*time.Hour)); got != "bob" {
		t.Fatalf("day 1 expected bob, got %s", got)
	}
	if got := resolveCurrentOnCall(rot, anchor.Add(49*time.Hour)); got != "carol" {
		t.Fatalf("day 2 expected carol, got %s", got)
	}

	tok := signOnCallAckToken(42, "alice", time.Now().UTC().Add(1*time.Hour).Unix())
	id, who, ok := verifyOnCallAckToken(tok, time.Now().UTC())
	if !ok || id != 42 || who != "alice" {
		t.Fatalf("expected valid signed ack token, got ok=%v id=%d who=%s", ok, id, who)
	}

	// Tampered token rejected
	if _, _, ok := verifyOnCallAckToken(tok+"x", time.Now().UTC()); ok {
		t.Fatalf("expected tampered ack token to fail")
	}

	// Admin-only MSP summary rejects viewer
	e := echo.New()
	viewer := db.User{Username: "mspviewer", IsAdmin: false, IsActive: true}
	_ = db.GormDB.Create(&viewer).Error
	req := httptest.NewRequest(http.MethodGet, "/api/msp/summary", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	mockUserContext(c, viewer.ID, false)
	if err := handleGETMspSummary()(c); err != nil {
		t.Fatalf("msp err: %v", err)
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin MSP summary, got %d", rec.Code)
	}
}
