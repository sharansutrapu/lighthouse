package alerts

import (
	"fmt"
	"testing"
	"time"

	"lighthouse/db"
)

// maintenanceStatus is the delivery status of an alert a maintenance window muted.
const maintenanceStatus = "suppressed (maintenance window)"

func waitForAlertRows(t *testing.T, container string, want int, settled func(db.AlertHistory) bool) []db.AlertHistory {
	t.Helper()
	var rows []db.AlertHistory
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rows = nil
		db.GormDB.Where("container_name = ?", container).Order("id").Find(&rows)
		if len(rows) >= want && (settled == nil || settled(rows[len(rows)-1])) {
			return rows
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected %d alert history rows for %s, got %+v", want, container, rows)
	return nil
}

func TestMaintenanceCheckSilencesAlertsWithoutStartingTheCooldown(t *testing.T) {
	setupTestDBExtra(t)
	db.GormDB.Where("id = ?", 1).FirstOrCreate(&db.Setting{ID: 1})
	origWindow := groupingWindow
	groupingWindow = 20 * time.Millisecond
	t.Cleanup(func() { groupingWindow = origWindow })

	suffix := time.Now().Format("150405.000000000")
	quiet, other := "quiet-"+suffix, "other-"+suffix
	MaintenanceCheck = func(name string) bool { return name == quiet }
	t.Cleanup(func() { MaintenanceCheck = nil })

	am := newTestAlertManager(t, nil)
	rule := &AlertRule{ID: 7701, Name: "Window Rule", CooldownSeconds: 3600}

	am.triggerAlert(rule, quiet, "event", "Docker event: die (exit code 1)")
	rows := waitForAlertRows(t, quiet, 1, nil)
	if rows[0].DeliveryStatus != maintenanceStatus || rows[0].DeliveryChannel != "None" {
		t.Fatalf("a silenced alert is kept in the history as suppressed, got status %q channel %q", rows[0].DeliveryStatus, rows[0].DeliveryChannel)
	}
	if rows[0].Details != "Docker event: die (exit code 1)" || rows[0].AlertType != "event" || rows[0].RuleID == nil || *rows[0].RuleID != 7701 {
		t.Fatalf("the suppressed row must keep what the alert said, got %+v", rows[0])
	}
	am.ltMu.Lock()
	_, cooling := am.lastTriggered[fmt.Sprintf("%d-%s", rule.ID, quiet)]
	am.ltMu.Unlock()
	if cooling {
		t.Fatal("a suppressed alert must not start the rule cooldown")
	}

	// A container the window does not cover is delivered as usual.
	am.triggerAlert(rule, other, "event", "Docker event: die")
	delivered := waitForAlertRows(t, other, 1, func(h db.AlertHistory) bool { return h.DeliveryStatus != "" })
	if delivered[0].DeliveryStatus == maintenanceStatus {
		t.Fatalf("alerts outside the window must not be suppressed, got %q", delivered[0].DeliveryStatus)
	}

	// After the window the first alert goes out at once, although the cooldown is an hour.
	MaintenanceCheck = func(string) bool { return false }
	am.triggerAlert(rule, quiet, "event", "Docker event: die")
	rows = waitForAlertRows(t, quiet, 2, func(h db.AlertHistory) bool { return h.DeliveryStatus != "" })
	if rows[1].DeliveryStatus == maintenanceStatus {
		t.Fatalf("the alert after the window must be delivered, got %q", rows[1].DeliveryStatus)
	}
}

func TestMaintenanceActiveToleratesAMissingOrBrokenHook(t *testing.T) {
	t.Cleanup(func() { MaintenanceCheck = nil })

	MaintenanceCheck = nil
	if maintenanceActive("web") {
		t.Fatal("without a hook nothing is suppressed")
	}
	MaintenanceCheck = func(string) bool { panic("window lookup failed") }
	if maintenanceActive("web") {
		t.Fatal("a failing hook must not silence alerts")
	}
	MaintenanceCheck = func(name string) bool { return name == "System" }
	if !maintenanceActive("System") || maintenanceActive("web") {
		t.Fatal("the hook's answer must be used as is")
	}
}
