package alerts

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"lighthouse/db"
)

// SilenceMatcher selects the alerts a silence mutes. Every field that is set
// must match; RuleIDs match any of the listed rules.
type SilenceMatcher struct {
	RuleIDs   []int64           `json:"rule_ids,omitempty"`
	RuleName  string            `json:"rule_name,omitempty"` // regular expression on the rule's name
	Container string            `json:"container,omitempty"` // regular expression on the container name
	NodeID    string            `json:"node_id,omitempty"`   // exact node
	Labels    map[string]string `json:"labels,omitempty"`    // exact container labels, e.g. {"env": "prod"}
}

// Limits that keep a silence cheap to evaluate and hard to abuse.
const (
	maxMatcherRuleIDs  = 50
	maxMatcherPattern  = 256
	maxMatcherLabels   = 8
	maxMatcherLabelLen = 256
	maxSilenceName     = 120
	maxSilenceReason   = 500
	// MaxSilenceDuration is the longest a silence may last.
	MaxSilenceDuration = 30 * 24 * time.Hour
	maxActiveSilences  = 500
)

// ErrInvalidSilence wraps every validation failure of a silence.
var ErrInvalidSilence = errors.New("invalid silence")

func invalidSilence(format string, args ...interface{}) error {
	return fmt.Errorf("%w: %s", ErrInvalidSilence, fmt.Sprintf(format, args...))
}

// Validate checks the matcher is non-empty, bounded and compiles.
func (m SilenceMatcher) Validate() error {
	if len(m.RuleIDs) == 0 && m.RuleName == "" && m.Container == "" && m.NodeID == "" && len(m.Labels) == 0 {
		return invalidSilence("add at least one matcher (rule, container, node or label)")
	}
	if len(m.RuleIDs) > maxMatcherRuleIDs {
		return invalidSilence("at most %d rule ids", maxMatcherRuleIDs)
	}
	for _, id := range m.RuleIDs {
		if id <= 0 {
			return invalidSilence("rule ids must be positive")
		}
	}
	if len(m.Labels) > maxMatcherLabels {
		return invalidSilence("at most %d labels", maxMatcherLabels)
	}
	for k, v := range m.Labels {
		if k == "" || len(k) > 128 || len(v) > maxMatcherLabelLen {
			return invalidSilence("label keys must be 1-128 characters and values at most %d", maxMatcherLabelLen)
		}
	}
	if len(m.NodeID) > 128 {
		return invalidSilence("node id is too long")
	}
	_, err := m.compile()
	return err
}

type compiledMatcher struct {
	SilenceMatcher
	ruleRe      *regexp.Regexp
	containerRe *regexp.Regexp
}

func (m SilenceMatcher) compile() (*compiledMatcher, error) {
	c := &compiledMatcher{SilenceMatcher: m}
	var err error
	if m.RuleName != "" {
		if len(m.RuleName) > maxMatcherPattern {
			return nil, invalidSilence("rule name pattern is longer than %d characters", maxMatcherPattern)
		}
		if c.ruleRe, err = regexp.Compile(m.RuleName); err != nil {
			return nil, invalidSilence("rule name pattern does not compile")
		}
	}
	if m.Container != "" {
		if len(m.Container) > maxMatcherPattern {
			return nil, invalidSilence("container pattern is longer than %d characters", maxMatcherPattern)
		}
		if c.containerRe, err = regexp.Compile(m.Container); err != nil {
			return nil, invalidSilence("container pattern does not compile")
		}
	}
	return c, nil
}

// matches reports whether an alert from rule about container on nodeID is
// muted. labels is only called when a label matcher needs it.
func (c *compiledMatcher) matches(rule *AlertRule, container, nodeID string, labels func() map[string]string) bool {
	if len(c.RuleIDs) > 0 {
		found := false
		for _, id := range c.RuleIDs {
			if rule != nil && id == rule.ID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if c.ruleRe != nil && (rule == nil || !c.ruleRe.MatchString(rule.Name)) {
		return false
	}
	if c.containerRe != nil && !c.containerRe.MatchString(container) {
		return false
	}
	if c.NodeID != "" && c.NodeID != nodeID {
		return false
	}
	if len(c.Labels) > 0 {
		have := labels()
		for k, v := range c.Labels {
			if got, ok := have[k]; !ok || got != v {
				return false
			}
		}
	}
	return true
}

func (s *AlertSilence) hydrate() {
	_ = json.Unmarshal([]byte(s.MatcherJSON), &s.Matcher)
}

// CreateSilence validates and stores a silence. A zero startsAt means now. All
// times are stored in UTC: the database compares them as text, so mixed zones
// would compare wrongly.
func CreateSilence(name string, m SilenceMatcher, startsAt, endsAt time.Time, reason, createdBy string, createdByID uint, now time.Time) (*AlertSilence, error) {
	now, startsAt, endsAt = now.UTC(), startsAt.UTC(), endsAt.UTC()
	name = strings.TrimSpace(name)
	reason = strings.TrimSpace(reason)
	if name == "" || len(name) > maxSilenceName {
		return nil, invalidSilence("name is required and at most %d characters", maxSilenceName)
	}
	if len(reason) > maxSilenceReason {
		return nil, invalidSilence("reason is at most %d characters", maxSilenceReason)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if startsAt.IsZero() || startsAt.Year() < 2000 {
		startsAt = now
	}
	if !endsAt.After(startsAt) {
		return nil, invalidSilence("it must end after it starts")
	}
	if !endsAt.After(now) {
		return nil, invalidSilence("it must end in the future")
	}
	if endsAt.Sub(startsAt) > MaxSilenceDuration {
		return nil, invalidSilence("it may last at most %d days", int(MaxSilenceDuration.Hours()/24))
	}
	if startsAt.Before(now.Add(-time.Hour)) {
		startsAt = now
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	s := &AlertSilence{
		Name: name, MatcherJSON: string(raw), StartsAt: startsAt, EndsAt: endsAt,
		Reason: reason, CreatedBy: createdBy, CreatedByID: createdByID, CreatedAt: now,
	}
	if err := db.GormDB.Create(s).Error; err != nil {
		return nil, err
	}
	s.Matcher = m
	return s, nil
}

// SilenceForHistory silences the rule and container of one history row for the
// given number of minutes: the "silence this" shortcut.
func SilenceForHistory(historyID uint, minutes int, createdBy string, createdByID uint, now time.Time) (*AlertSilence, error) {
	if minutes < 1 || time.Duration(minutes)*time.Minute > MaxSilenceDuration {
		return nil, invalidSilence("minutes must be between 1 and %d", int(MaxSilenceDuration/time.Minute))
	}
	var rows []db.AlertHistory
	if err := db.GormDB.Where("id = ?", historyID).Limit(1).Find(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	h := rows[0]
	m := SilenceMatcher{Container: "^" + regexp.QuoteMeta(h.ContainerName) + "$", NodeID: h.NodeID}
	if h.RuleID != nil {
		m.RuleIDs = []int64{int64(*h.RuleID)}
	}
	name := fmt.Sprintf("Silenced from alert #%d", h.ID)
	reason := clipText(fmt.Sprintf("%s on %s", h.RuleName, h.ContainerName), maxSilenceReason)
	return CreateSilence(name, m, now, now.Add(time.Duration(minutes)*time.Minute), reason, createdBy, createdByID, now)
}

// ErrNotFound is returned when a silence, incident or history row does not exist.
var ErrNotFound = errors.New("not found")

// ListSilences returns silences newest first. state is "active", "pending",
// "expired" or "" for all.
func ListSilences(state string, limit int, now time.Time) ([]AlertSilence, error) {
	now = now.UTC()
	if limit < 1 || limit > 500 {
		limit = 200
	}
	q := db.GormDB.Model(&AlertSilence{})
	switch state {
	case "active":
		q = q.Where("starts_at <= ? AND ends_at > ?", now, now)
	case "pending":
		q = q.Where("starts_at > ?", now)
	case "expired":
		q = q.Where("ends_at <= ?", now)
	}
	var out []AlertSilence
	if err := q.Order("ends_at DESC").Limit(limit).Find(&out).Error; err != nil {
		return nil, err
	}
	for i := range out {
		out[i].hydrate()
	}
	return out, nil
}

// DeleteSilence removes a silence, reporting whether it existed.
func DeleteSilence(id uint) (bool, error) {
	res := db.GormDB.Where("id = ?", id).Delete(&AlertSilence{})
	return res.RowsAffected > 0, res.Error
}

// activeSilences returns what is muting alerts right now.
func activeSilences(now time.Time) []AlertSilence {
	if db.GormDB == nil {
		return nil
	}
	now = now.UTC()
	var out []AlertSilence
	if err := db.GormDB.Where("starts_at <= ? AND ends_at > ?", now, now).Order("id").Limit(maxActiveSilences).Find(&out).Error; err != nil {
		log.Printf("[Alerts] could not load the active silences, alerts are not silenced this time: %v", err)
		return nil
	}
	for i := range out {
		out[i].hydrate()
	}
	return out
}

// findSilence returns the first active silence muting this alert.
func findSilence(silences []AlertSilence, rule *AlertRule, container, nodeID string, labels func() map[string]string) *AlertSilence {
	for i := range silences {
		c, err := silences[i].Matcher.compile()
		if err != nil {
			continue
		}
		if c.matches(rule, container, nodeID, labels) {
			return &silences[i]
		}
	}
	return nil
}

// pruneSilences deletes silences that ended before cutoff.
func pruneSilences(cutoff time.Time) {
	if err := db.GormDB.Where("ends_at < ?", cutoff.UTC()).Delete(&AlertSilence{}).Error; err != nil {
		log.Printf("[Alerts] retention: pruning silences failed: %v", err)
	}
}
