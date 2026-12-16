package alerts

import (
	"time"

	"lighthouse/db"
)

// Statuses of an AlertIncident.
const (
	IncidentOpen         = "open"
	IncidentAcknowledged = "acknowledged"
	IncidentResolved     = "resolved"
)

// Outcomes of one delivery attempt series to one target.
const (
	DeliveryDelivered = "delivered"
	DeliveryFailed    = "failed"
	DeliverySkipped   = "skipped"
)

// AlertSilence mutes the alerts that match its matcher between StartsAt and
// EndsAt. A silenced alert is still recorded in the history, marked as
// suppressed with the silence's id, but nothing is delivered.
type AlertSilence struct {
	ID          uint           `gorm:"primaryKey" json:"id"`
	Name        string         `gorm:"not null" json:"name"`
	MatcherJSON string         `gorm:"type:text;not null" json:"-"`
	Matcher     SilenceMatcher `gorm:"-" json:"matcher"`
	StartsAt    time.Time      `gorm:"index" json:"starts_at"`
	EndsAt      time.Time      `gorm:"index" json:"ends_at"`
	Reason      string         `json:"reason"`
	CreatedBy   string         `json:"created_by"`
	CreatedByID uint           `json:"created_by_id"`
	CreatedAt   time.Time      `gorm:"autoCreateTime" json:"created_at"`
}

// AlertIncident groups the alerts one container (or one system component)
// raised within a rolling window, so a crash loop is one thing to look at
// instead of fifty rows.
type AlertIncident struct {
	ID            uint       `gorm:"primaryKey" json:"id"`
	Key           string     `gorm:"column:incident_key;index" json:"key"`
	Title         string     `json:"title"`
	ContainerName string     `gorm:"index" json:"container_name"`
	NodeID        string     `json:"node_id"`
	Status        string     `gorm:"index" json:"status"`
	FirstAt       time.Time  `json:"first_at"`
	LastAt        time.Time  `gorm:"index" json:"last_at"`
	AlertCount    int        `json:"alert_count"`
	AckedBy       string     `json:"acked_by"`
	AckedAt       *time.Time `json:"acked_at"`
	ResolvedAt    *time.Time `json:"resolved_at"`
	ResolvedBy    string     `json:"resolved_by"`
	ResolveReason string     `json:"resolve_reason"`
}

// AlertIncidentEvent is one entry on an incident's timeline.
type AlertIncidentEvent struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	IncidentID uint      `gorm:"index" json:"incident_id"`
	Timestamp  time.Time `gorm:"index" json:"timestamp"`
	Kind       string    `json:"kind"` // alert | recovery | ack | resolve
	RuleName   string    `json:"rule_name"`
	HistoryID  *uint     `json:"history_id"`
	Message    string    `json:"message"`
	Actor      string    `json:"actor"`
}

// AlertDelivery is the outcome of sending one alert to one target. TargetLabel
// is the host only (never a path or token), Error is redacted.
type AlertDelivery struct {
	ID          uint       `gorm:"primaryKey" json:"id"`
	HistoryID   uint       `gorm:"index" json:"history_id"`
	Channel     string     `json:"channel"`
	TargetLabel string     `json:"target_label"`
	Status      string     `json:"status"`
	Error       string     `json:"error"`
	Attempts    int        `json:"attempts"`
	DeliveredAt *time.Time `json:"delivered_at"`
	CreatedAt   time.Time  `gorm:"autoCreateTime;index" json:"created_at"`
}

func init() {
	db.RegisterModels(&AlertSilence{}, &AlertIncident{}, &AlertIncidentEvent{}, &AlertDelivery{})
	db.RegisterAlertRuleSeeds(db.AlertRule{
		Name:                 "Node Offline",
		ContainerPattern:     "system",
		EventTypes:           EventNodeOffline,
		CooldownSeconds:      300,
		MetricMemUnit:        db.MemUnitPercent,
		EnableGenericWebhook: true,
		Enabled:              false,
	})
}
