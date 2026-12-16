package main

import (
	"encoding/json"
	"fmt"
	"log"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Detection statuses.
const (
	detectionNew   = "new"
	detectionAcked = "acked"

	detectionRateLimit         = 10 * time.Minute
	detectionRetention         = 30 * 24 * time.Hour
	detectionMaxRows           = 5000
	detectionBaselineRetention = 30 * 24 * time.Hour
	detectionAttentionQuiet    = 24 * time.Hour
)

// Detection is one rule match on the event stream. Evidence holds a few small
// facts (never a command line, environment or credential).
type Detection struct {
	ID           uint       `gorm:"primaryKey" json:"id"`
	Time         time.Time  `gorm:"index" json:"time"`
	LastSeen     time.Time  `json:"last_seen"`
	RuleID       string     `gorm:"size:16;index" json:"rule_id"`
	Mitre        string     `gorm:"size:16" json:"mitre"`
	Severity     string     `gorm:"size:16;index" json:"severity"`
	SubjectKind  string     `gorm:"size:16" json:"subject_kind"`
	Subject      string     `gorm:"size:255;index" json:"subject"`
	Image        string     `gorm:"size:512" json:"image"`
	NodeID       string     `gorm:"size:128" json:"node_id"`
	Summary      string     `gorm:"type:text" json:"summary"`
	EvidenceJSON string     `gorm:"type:text" json:"evidence_json"`
	Attributed   bool       `json:"attributed"` // LightHouse's own audit log accounts for it
	Status       string     `gorm:"size:16;index" json:"status"`
	AckedBy      string     `json:"acked_by"`
	AckedAt      *time.Time `json:"acked_at"`
	Occurrences  int        `json:"occurrences"`
}

// DetectionBaseline remembers which ports a container name last published on
// all interfaces, so a recreated container that opens a new one stands out.
type DetectionBaseline struct {
	ID        uint      `gorm:"primaryKey"`
	NodeID    string    `gorm:"size:128;uniqueIndex:idx_detection_baseline"`
	Container string    `gorm:"size:255;uniqueIndex:idx_detection_baseline"`
	Ports     string    `gorm:"type:text"`
	UpdatedAt time.Time `gorm:"index"`
}

func init() {
	db.RegisterModels(&Detection{}, &DetectionBaseline{})
	db.RegisterAlertRuleSeeds(db.AlertRule{
		Name: "Runtime Detection", ContainerPattern: ".*", EventTypes: "detection",
		CooldownSeconds: 60, EnableGenericWebhook: true, Enabled: false,
	})
}

func loadPortBaseline(name string) ([]string, bool) {
	var b DetectionBaseline
	if err := db.GormDB.Where("node_id = ? AND container = ?", postureLocalNode, name).Limit(1).Find(&b).Error; err != nil || b.ID == 0 {
		return nil, false
	}
	var ports []string
	_ = json.Unmarshal([]byte(b.Ports), &ports)
	return ports, true
}

func savePortBaseline(name string, ports []string) {
	raw, _ := json.Marshal(ports)
	row := DetectionBaseline{NodeID: postureLocalNode, Container: name, Ports: string(raw), UpdatedAt: time.Now()}
	db.GormDB.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "node_id"}, {Name: "container"}},
		DoUpdates: clause.AssignmentColumns([]string{"ports", "updated_at"}),
	}).Create(&row)
}

// recordDetection stores a detection unless an identical one (same rule and
// subject) was stored in the last ten minutes; then that one just counts the
// repeat. It reports whether a new row was created.
func recordDetection(d Detection) (Detection, bool, error) {
	var prior Detection
	err := db.GormDB.Where("rule_id = ? AND subject_kind = ? AND subject = ? AND node_id = ? AND time > ?",
		d.RuleID, d.SubjectKind, d.Subject, d.NodeID, d.Time.Add(-detectionRateLimit)).
		Order("time desc").Limit(1).Find(&prior).Error
	if err != nil {
		return d, false, err
	}
	if prior.ID != 0 {
		err = db.GormDB.Model(&Detection{}).Where("id = ?", prior.ID).
			Updates(map[string]interface{}{"occurrences": gorm.Expr("occurrences + 1"), "last_seen": d.Time}).Error
		return prior, false, err
	}
	d.Status, d.Occurrences, d.LastSeen = detectionNew, 1, d.Time
	return d, true, db.GormDB.Create(&d).Error
}

// detectionAlert delivers an alert event; a variable so tests can observe it.
var detectionAlert = func(eventType, subject, details string) {
	if alerts.Global != nil {
		alerts.Global.TriggerContainerEvent(eventType, subject, details)
	}
}

func detectionAttentionKey(d Detection) string {
	return "detection:" + d.RuleID + ":" + d.Subject
}

func detectionAuditResource(d Detection) string {
	if d.SubjectKind == postureKindImage {
		return "Image:" + d.Subject
	}
	return "Container:" + d.Subject
}

// publishDetection stores a candidate and, when it is new, announces it.
func publishDetection(c detectionCandidate, attributed bool, by *AuditEntry) {
	evidence := copyEvidence(c.Evidence, nil)
	if by != nil {
		evidence["lighthouse_user"] = by.Username
		evidence["lighthouse_action"] = by.Action
	}
	raw, _ := json.Marshal(evidence)
	stored, created, err := recordDetection(Detection{
		Time: c.At, RuleID: c.Rule.ID, Mitre: c.Rule.Mitre, Severity: c.Rule.Severity, SubjectKind: c.SubjectKind,
		Subject: postureTruncateRunes(c.Subject, 255), Image: postureTruncateRunes(c.Image, 512), NodeID: postureLocalNode,
		Summary: c.Summary, EvidenceJSON: string(raw), Attributed: attributed,
	})
	if err != nil {
		log.Printf("[Detections] could not store %s for %s: %v", c.Rule.ID, c.Subject, err)
		return
	}
	if created {
		announceDetection(stored)
	}
}

// announceDetection tells the rest of LightHouse about a new detection: the
// audit log (as the system), the alert engine, and, for high severities, the
// attention inbox.
func announceDetection(d Detection) {
	rule := detectionRuleByID(d.RuleID)
	title := d.RuleID
	if rule != nil {
		title = rule.Title
	}
	text := fmt.Sprintf("[%s] %s (%s): %s", d.RuleID, title, d.Mitre, d.Summary)
	logAudit(0, "system", "DETECTION", detectionAuditResource(d), "Detected", text)
	detectionAlert("detection", d.Subject, text)

	if postureSeverityRank(d.Severity) < postureSeverityRank(postureHigh) {
		return
	}
	severity := AttentionHigh
	if d.Severity == postureCritical {
		severity = AttentionCritical
	}
	evidence := map[string]interface{}{"rule": d.RuleID, "mitre": d.Mitre, "attributed": d.Attributed, "detection_id": d.ID}
	var facts map[string]string
	if json.Unmarshal([]byte(d.EvidenceJSON), &facts) == nil {
		for k, v := range facts {
			evidence[k] = v
		}
	}
	_, _ = RaiseAttention(AttentionInput{
		Key: detectionAttentionKey(d), Kind: "detection", Source: "posture", Severity: severity,
		Title: title + ": " + d.Subject, Detail: d.Summary, Evidence: evidence,
		Actions:     []AttentionAction{{Label: "Review detections", URL: "/detections"}},
		SubjectKind: d.SubjectKind, Subject: d.Subject, NodeID: d.NodeID,
	})
}

// detectionsMaintain enforces the retention (30 days and 5000 rows for
// detections, 30 days for port baselines) and retires the attention items of
// detections that are acknowledged or have not recurred for a day.
func detectionsMaintain(now time.Time) {
	db.GormDB.Where("time < ?", now.Add(-detectionRetention)).Delete(&Detection{})
	var total int64
	db.GormDB.Model(&Detection{}).Count(&total)
	if over := int(total) - detectionMaxRows; over > 0 {
		var ids []uint
		db.GormDB.Model(&Detection{}).Order("time asc").Limit(over).Pluck("id", &ids)
		if len(ids) > 0 {
			db.GormDB.Where("id IN ?", ids).Delete(&Detection{})
		}
	}
	db.GormDB.Where("updated_at < ?", now.Add(-detectionBaselineRetention)).Delete(&DetectionBaseline{})

	var live []Detection
	db.GormDB.Where("status = ? AND severity IN ? AND last_seen > ?", detectionNew, []string{postureCritical, postureHigh}, now.Add(-detectionAttentionQuiet)).Find(&live)
	keep := make([]string, 0, len(live))
	for _, d := range live {
		keep = append(keep, detectionAttentionKey(d))
	}
	_, _ = ResolveAttentionExcept("posture", "detection", keep, "no recurrence in 24 hours")
}
