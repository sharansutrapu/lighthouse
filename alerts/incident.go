package alerts

import (
	"errors"
	"fmt"
	"log"
	"time"

	"lighthouse/db"

	"gorm.io/gorm"
)

// Errors of the incident API.
var (
	ErrIncidentClosed = errors.New("incident is already resolved")
)

const (
	maxIncidentEventMessage = 500
	incidentScanPage        = 200
	incidentScanCap         = 2000
	maxIncidentList         = 500
)

// recordIncident files a notified alert under the target's open incident,
// opening one when there is none within the rolling window, and links the
// history row to it.
func (am *AlertManager) recordIncident(h *db.AlertHistory, rule *AlertRule, container, nodeID, displayNode string, now time.Time) {
	if db.GormDB == nil {
		return
	}
	now = now.UTC() // times are compared as text; keep them all in one zone
	am.incidentMu.Lock()
	defer am.incidentMu.Unlock()

	key := groupKey(nodeID, container)
	var open []AlertIncident
	if err := db.GormDB.Where("incident_key = ? AND status IN ? AND last_at >= ?",
		key, []string{IncidentOpen, IncidentAcknowledged}, now.Add(-IncidentWindow)).
		Order("last_at DESC").Limit(1).Find(&open).Error; err != nil {
		log.Printf("[Alerts] incident lookup for %q: %v", key, err)
		return
	}

	var inc AlertIncident
	if len(open) == 0 {
		inc = AlertIncident{
			Key: key, Title: incidentTitle(rule.Name, container, nodeID), ContainerName: container, NodeID: displayNode,
			Status: IncidentOpen, FirstAt: now, LastAt: now, AlertCount: 1,
		}
		if err := db.GormDB.Create(&inc).Error; err != nil {
			log.Printf("[Alerts] could not open an incident for %q: %v", key, err)
			return
		}
	} else {
		inc = open[0]
		inc.AlertCount++
		inc.LastAt = now
		if err := db.GormDB.Model(&AlertIncident{}).Where("id = ?", inc.ID).
			Updates(map[string]interface{}{"alert_count": inc.AlertCount, "last_at": now}).Error; err != nil {
			log.Printf("[Alerts] could not update incident %d: %v", inc.ID, err)
			return
		}
	}

	addIncidentEvent(inc.ID, "alert", rule.Name, h.ID, h.Details, "", now)
	if err := db.GormDB.Model(&db.AlertHistory{}).Where("id = ?", h.ID).Update("incident_id", inc.ID).Error; err != nil {
		log.Printf("[Alerts] could not link alert %d to incident %d: %v", h.ID, inc.ID, err)
	}
	h.IncidentID = &inc.ID
}

func incidentTitle(rule, container, nodeID string) string {
	title := rule + " on " + container
	if container == "System" || container == "system" {
		title = rule
	}
	if nodeID != "" {
		title += " (" + nodeID + ")"
	}
	return clipText(title, 200)
}

func addIncidentEvent(incidentID uint, kind, ruleName string, historyID uint, message, actor string, now time.Time) {
	ev := AlertIncidentEvent{
		IncidentID: incidentID, Timestamp: now.UTC(), Kind: kind, RuleName: ruleName,
		Message: clipText(message, maxIncidentEventMessage), Actor: actor,
	}
	if historyID != 0 {
		ev.HistoryID = &historyID
	}
	if err := db.GormDB.Create(&ev).Error; err != nil {
		log.Printf("[Alerts] incident %d timeline: %v", incidentID, err)
	}
}

// resolveIncidents closes the target's open incidents because it recovered.
func (am *AlertManager) resolveIncidents(container, nodeID, ruleName string, historyID uint, message string, now time.Time) {
	if db.GormDB == nil {
		return
	}
	am.incidentMu.Lock()
	defer am.incidentMu.Unlock()
	var open []AlertIncident
	if err := db.GormDB.Where("incident_key = ? AND status IN ?", groupKey(nodeID, container),
		[]string{IncidentOpen, IncidentAcknowledged}).Limit(20).Find(&open).Error; err != nil {
		log.Printf("[Alerts] incident lookup for recovery of %q: %v", container, err)
		return
	}
	for _, inc := range open {
		am.closeIncident(inc.ID, "recovery", "system", "recovery", ruleName, historyID, message, now)
	}
}

// closeIncident marks one incident resolved and adds the closing timeline entry.
func (am *AlertManager) closeIncident(id uint, reason, by, kind, ruleName string, historyID uint, message string, now time.Time) {
	now = now.UTC()
	res := db.GormDB.Model(&AlertIncident{}).Where("id = ? AND status <> ?", id, IncidentResolved).
		Updates(map[string]interface{}{
			"status": IncidentResolved, "resolved_at": now, "resolved_by": by, "resolve_reason": reason, "last_at": now,
		})
	if res.Error != nil {
		log.Printf("[Alerts] could not resolve incident %d: %v", id, res.Error)
		return
	}
	if res.RowsAffected > 0 {
		addIncidentEvent(id, kind, ruleName, historyID, message, by, now)
	}
}

// sweepIncidents resolves incidents that have had no new alert for a whole
// IncidentWindow.
func (am *AlertManager) sweepIncidents(now time.Time) {
	if db.GormDB == nil {
		return
	}
	now = now.UTC()
	am.incidentMu.Lock()
	defer am.incidentMu.Unlock()
	var stale []AlertIncident
	if err := db.GormDB.Where("status IN ? AND last_at < ?", []string{IncidentOpen, IncidentAcknowledged}, now.Add(-IncidentWindow)).
		Limit(500).Find(&stale).Error; err != nil {
		log.Printf("[Alerts] incident sweep: %v", err)
		return
	}
	for _, inc := range stale {
		am.closeIncident(inc.ID, "quiet period", "system", "resolve", "",
			0, fmt.Sprintf("No new alert for %s; resolved automatically.", IncidentWindow), now)
	}
}

// ─── API used by the REST layer ───────────────────────────────────────────────

// IncidentQuery narrows ListIncidents.
type IncidentQuery struct {
	// Status is open, acknowledged, resolved, active (open or acknowledged) or
	// empty for every status.
	Status string
	Limit  int
	// Visible reports whether the caller may see incidents of a container;
	// nil means everything.
	Visible func(container string) bool
}

// ListIncidents returns incidents most recently active first. When a
// visibility filter is given the result is filtered before it is limited, so
// the caller never learns that hidden incidents exist.
func ListIncidents(q IncidentQuery) ([]AlertIncident, error) {
	limit := q.Limit
	if limit < 1 || limit > maxIncidentList {
		limit = 100
	}
	base := db.GormDB.Model(&AlertIncident{})
	switch q.Status {
	case "active":
		base = base.Where("status IN ?", []string{IncidentOpen, IncidentAcknowledged})
	case IncidentOpen, IncidentAcknowledged, IncidentResolved:
		base = base.Where("status = ?", q.Status)
	}

	out := make([]AlertIncident, 0, limit)
	for offset := 0; offset < incidentScanCap && len(out) < limit; offset += incidentScanPage {
		var page []AlertIncident
		if err := base.Session(&gorm.Session{}).Order("last_at DESC, id DESC").Offset(offset).Limit(incidentScanPage).Find(&page).Error; err != nil {
			return nil, err
		}
		for _, inc := range page {
			if q.Visible == nil || q.Visible(inc.ContainerName) {
				out = append(out, inc)
				if len(out) == limit {
					break
				}
			}
		}
		if len(page) < incidentScanPage {
			break
		}
	}
	return out, nil
}

// GetIncident returns one incident with its timeline, oldest entry first.
func GetIncident(id uint) (*AlertIncident, []AlertIncidentEvent, error) {
	var rows []AlertIncident
	if err := db.GormDB.Where("id = ?", id).Limit(1).Find(&rows).Error; err != nil {
		return nil, nil, err
	}
	if len(rows) == 0 {
		return nil, nil, ErrNotFound
	}
	var events []AlertIncidentEvent
	if err := db.GormDB.Where("incident_id = ?", id).Order("timestamp ASC, id ASC").Limit(1000).Find(&events).Error; err != nil {
		return nil, nil, err
	}
	return &rows[0], events, nil
}

// AckIncident marks an open incident acknowledged. Repeating it is harmless.
func AckIncident(id uint, by string, now time.Time) (*AlertIncident, error) {
	now = now.UTC()
	inc, _, err := GetIncident(id)
	if err != nil {
		return nil, err
	}
	switch inc.Status {
	case IncidentResolved:
		return inc, ErrIncidentClosed
	case IncidentAcknowledged:
		return inc, nil
	}
	res := db.GormDB.Model(&AlertIncident{}).Where("id = ? AND status = ?", id, IncidentOpen).
		Updates(map[string]interface{}{"status": IncidentAcknowledged, "acked_by": by, "acked_at": now})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected > 0 {
		addIncidentEvent(id, "ack", "", 0, "Acknowledged", by, now)
	}
	inc, _, err = GetIncident(id)
	return inc, err
}

// ResolveIncident closes an incident by hand. Repeating it is harmless.
func ResolveIncident(id uint, by string, now time.Time) (*AlertIncident, error) {
	now = now.UTC()
	inc, _, err := GetIncident(id)
	if err != nil {
		return nil, err
	}
	if inc.Status == IncidentResolved {
		return inc, nil
	}
	res := db.GormDB.Model(&AlertIncident{}).Where("id = ? AND status <> ?", id, IncidentResolved).
		Updates(map[string]interface{}{
			"status": IncidentResolved, "resolved_at": now, "resolved_by": by, "resolve_reason": "manual",
		})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected > 0 {
		addIncidentEvent(id, "resolve", "", 0, "Resolved manually", by, now)
	}
	inc, _, err = GetIncident(id)
	return inc, err
}
