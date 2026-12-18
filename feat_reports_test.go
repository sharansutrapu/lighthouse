package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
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
