package main

import (
	"encoding/json"
	"errors"
	"sort"
	"time"

	"lighthouse/db"

	"gorm.io/gorm"
)

// Finding lifecycle: a rule hit opens a finding; when the hit goes away the
// finding becomes fixed; an admin can accept an open finding for a limited time
// (it then stays accepted until it expires or stops matching).
const (
	postureStatusOpen     = "open"
	postureStatusFixed    = "fixed"
	postureStatusAccepted = "accepted"

	postureFixedRetention   = 30 * 24 * time.Hour
	postureMaxFixedRows     = 5000
	postureSnapshotRetained = 180 * 24 * time.Hour
	postureMaxAcceptDays    = 90
)

// PostureFinding is one rule violation on one subject. It is identified by
// (rule, subject kind, subject, node) and reopened if it comes back.
type PostureFinding struct {
	ID             uint       `gorm:"primaryKey" json:"id"`
	RuleID         string     `gorm:"size:16;not null;uniqueIndex:idx_posture_finding_key" json:"rule_id"`
	SubjectKind    string     `gorm:"size:16;not null;uniqueIndex:idx_posture_finding_key" json:"subject_kind"`
	Subject        string     `gorm:"size:255;not null;uniqueIndex:idx_posture_finding_key" json:"subject"`
	NodeID         string     `gorm:"size:128;uniqueIndex:idx_posture_finding_key" json:"node_id"`
	Severity       string     `gorm:"size:16;index" json:"severity"`
	Status         string     `gorm:"size:16;index" json:"status"`
	Detail         string     `gorm:"type:text" json:"detail"`
	Remediation    string     `gorm:"type:text" json:"remediation"`
	FixOp          string     `gorm:"size:64" json:"fix_op"`
	FixParamsJSON  string     `gorm:"type:text" json:"fix_params_json"`
	FixLabel       string     `json:"fix_label"`
	FixURL         string     `json:"fix_url"`
	Project        string     `gorm:"size:128;index" json:"project"`
	Image          string     `gorm:"size:512" json:"image"`
	RelatedJSON    string     `gorm:"type:text" json:"related_json"`
	EvidenceJSON   string     `gorm:"type:text" json:"evidence_json"`
	FirstSeen      time.Time  `json:"first_seen"`
	LastSeen       time.Time  `gorm:"index" json:"last_seen"`
	FixedAt        *time.Time `gorm:"index" json:"fixed_at"`
	AcceptedBy     string     `json:"accepted_by"`
	AcceptedReason string     `gorm:"type:text" json:"accepted_reason"`
	AcceptedUntil  *time.Time `json:"accepted_until"`
}

// PostureSnapshot records the score of a node: once a day and whenever the
// score or the counts change. It feeds the trend sparkline.
type PostureSnapshot struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	Time       time.Time `gorm:"index" json:"time"`
	NodeID     string    `gorm:"size:128;index" json:"node_id"`
	Score      int       `json:"score"`
	CountsJSON string    `gorm:"type:text" json:"counts_json"`
}

func init() {
	db.RegisterModels(&PostureFinding{}, &PostureSnapshot{})
}

// postureHit is a rule violation found by one evaluation, ready to persist.
type postureHit struct {
	Rule        *PostureRule
	SubjectKind string
	Subject     string
	Hit         RuleHit
	Project     string
	Image       string
	Related     []string
	Fix         *FixSuggestion
}

func postureKey(ruleID, kind, subject string) string {
	return ruleID + "\x00" + kind + "\x00" + subject
}

// postureScope says which stored findings an evaluation is allowed to close.
type postureScope struct {
	NodeID   string
	Kinds    []string
	Subjects []string        // empty: every subject of those kinds
	Skip     map[string]bool // "kind\x00subject" pairs that could not be read this time; their findings are left alone
}

// postureTransition is a status change made by an evaluation.
type postureTransition struct {
	Finding PostureFinding
	From    string // "" for a finding seen for the first time
	To      string
}

func evaluateContainerRules(c *ContainerFacts, now time.Time) []postureHit {
	var hits []postureHit
	for _, r := range postureRulesFor(postureKindContainer) {
		if h := r.Check(RuleFacts{Container: c, Now: now}); h != nil {
			ph := postureHit{Rule: r, SubjectKind: postureKindContainer, Subject: c.Name, Hit: *h, Project: c.Project, Image: c.Image}
			if r.Fix != nil {
				ph.Fix = r.Fix(FixSubject{Container: c})
			}
			hits = append(hits, ph)
		}
	}
	return hits
}

func evaluateImageRules(i *ImageFacts, now time.Time) []postureHit {
	var hits []postureHit
	for _, r := range postureRulesFor(postureKindImage) {
		if h := r.Check(RuleFacts{Image: i, Now: now}); h != nil {
			ph := postureHit{Rule: r, SubjectKind: postureKindImage, Subject: i.Ref, Hit: *h, Image: i.Ref, Related: i.Containers}
			if r.Fix != nil {
				ph.Fix = r.Fix(FixSubject{Image: i})
			}
			hits = append(hits, ph)
		}
	}
	return hits
}

func evaluateHostRules(h *HostFacts, now time.Time) []postureHit {
	var hits []postureHit
	for _, r := range postureRulesFor(postureKindHost) {
		if hit := r.Check(RuleFacts{Host: h, Now: now}); hit != nil {
			hits = append(hits, postureHit{Rule: r, SubjectKind: postureKindHost, Subject: postureHostSubject, Hit: *hit})
		}
	}
	return hits
}

func marshalCompact(v interface{}) string {
	if v == nil {
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	if s := string(b); s != "null" && s != "{}" && s != "[]" {
		return s
	}
	return ""
}

// fillFinding copies what an evaluation learned onto a stored finding.
func fillFinding(f *PostureFinding, h postureHit, now time.Time) {
	f.Severity = h.Rule.Severity
	f.Detail = h.Hit.Detail
	f.Remediation = h.Rule.Remediation
	f.Project = h.Project
	f.Image = h.Image
	f.EvidenceJSON = marshalCompact(h.Hit.Evidence)
	f.RelatedJSON = ""
	if len(h.Related) > 0 {
		related := h.Related
		if len(related) > 50 {
			related = related[:50]
		}
		f.RelatedJSON = marshalCompact(related)
	}
	f.FixOp, f.FixParamsJSON, f.FixLabel, f.FixURL = "", "", "", ""
	if h.Fix != nil {
		f.FixOp, f.FixLabel, f.FixURL = h.Fix.OpID, h.Fix.Label, h.Fix.URL
		f.FixParamsJSON = marshalCompact(h.Fix.Params)
	}
	f.LastSeen = now
}

func clearAcceptance(f *PostureFinding) {
	f.AcceptedBy, f.AcceptedReason, f.AcceptedUntil = "", "", nil
}

// posturePersist reconciles the stored findings in scope with what an
// evaluation found, in one transaction: new hits open findings, findings that
// reappear are reopened, acceptances that expired reopen, and findings whose
// hit is gone become fixed. It returns the status changes so the caller can
// raise or resolve attention items after the transaction (the database has a
// single connection, so nothing else may run inside it).
func posturePersist(scope postureScope, hits []postureHit, now time.Time) ([]postureTransition, error) {
	var transitions []postureTransition
	err := db.GormDB.Transaction(func(tx *gorm.DB) error {
		q := tx.Where("node_id = ? AND subject_kind IN ?", scope.NodeID, scope.Kinds)
		if len(scope.Subjects) > 0 {
			q = q.Where("subject IN ?", scope.Subjects)
		}
		var existing []PostureFinding
		if err := q.Find(&existing).Error; err != nil {
			return err
		}
		byKey := make(map[string]*PostureFinding, len(existing))
		for i := range existing {
			byKey[postureKey(existing[i].RuleID, existing[i].SubjectKind, existing[i].Subject)] = &existing[i]
		}

		seen := make(map[string]bool, len(hits))
		for _, h := range hits {
			key := postureKey(h.Rule.ID, h.SubjectKind, h.Subject)
			if seen[key] {
				continue
			}
			seen[key] = true

			cur, found := byKey[key]
			if !found {
				f := PostureFinding{RuleID: h.Rule.ID, SubjectKind: h.SubjectKind, Subject: h.Subject, NodeID: scope.NodeID, Status: postureStatusOpen, FirstSeen: now}
				fillFinding(&f, h, now)
				if err := tx.Create(&f).Error; err != nil {
					return err
				}
				transitions = append(transitions, postureTransition{Finding: f, To: postureStatusOpen})
				continue
			}

			from := cur.Status
			fillFinding(cur, h, now)
			switch cur.Status {
			case postureStatusFixed:
				cur.Status, cur.FixedAt, cur.FirstSeen = postureStatusOpen, nil, now
				clearAcceptance(cur)
			case postureStatusAccepted:
				if cur.AcceptedUntil == nil || !cur.AcceptedUntil.After(now) {
					cur.Status = postureStatusOpen
					clearAcceptance(cur)
				}
			}
			if err := tx.Save(cur).Error; err != nil {
				return err
			}
			if cur.Status != from {
				transitions = append(transitions, postureTransition{Finding: *cur, From: from, To: cur.Status})
			}
		}

		for i := range existing {
			cur := &existing[i]
			key := postureKey(cur.RuleID, cur.SubjectKind, cur.Subject)
			if seen[key] || cur.Status == postureStatusFixed || scope.Skip[cur.SubjectKind+"\x00"+cur.Subject] {
				continue
			}
			from := cur.Status
			cur.Status, cur.FixedAt = postureStatusFixed, &now
			if err := tx.Save(cur).Error; err != nil {
				return err
			}
			transitions = append(transitions, postureTransition{Finding: *cur, From: from, To: postureStatusFixed})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return transitions, nil
}

var (
	errPostureNotFound = errors.New("finding not found")
	errPostureState    = errors.New("finding is not open")
)

// postureAccept marks an open finding accepted for days days.
func postureAccept(id uint, by, reason string, days int, now time.Time) (*PostureFinding, error) {
	until := now.Add(time.Duration(days) * 24 * time.Hour)
	res := db.GormDB.Model(&PostureFinding{}).Where("id = ? AND status = ?", id, postureStatusOpen).
		Updates(map[string]interface{}{"status": postureStatusAccepted, "accepted_by": by, "accepted_reason": reason, "accepted_until": until})
	return postureAfterChange(id, res)
}

// postureUnaccept reopens an accepted finding.
func postureUnaccept(id uint) (*PostureFinding, error) {
	res := db.GormDB.Model(&PostureFinding{}).Where("id = ? AND status = ?", id, postureStatusAccepted).
		Updates(map[string]interface{}{"status": postureStatusOpen, "accepted_by": "", "accepted_reason": "", "accepted_until": nil})
	return postureAfterChange(id, res)
}

func postureAfterChange(id uint, res *gorm.DB) (*PostureFinding, error) {
	if res.Error != nil {
		return nil, res.Error
	}
	var f PostureFinding
	if err := db.GormDB.Where("id = ?", id).First(&f).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, errPostureNotFound
		}
		return nil, err
	}
	if res.RowsAffected == 0 {
		return &f, errPostureState
	}
	return &f, nil
}

// postureExpireAcceptances reopens accepted findings whose acceptance ran out
// and returns them.
func postureExpireAcceptances(now time.Time) []PostureFinding {
	var expired []PostureFinding
	if err := db.GormDB.Where("status = ? AND accepted_until IS NOT NULL AND accepted_until <= ?", postureStatusAccepted, now).Find(&expired).Error; err != nil || len(expired) == 0 {
		return nil
	}
	db.GormDB.Model(&PostureFinding{}).Where("status = ? AND accepted_until IS NOT NULL AND accepted_until <= ?", postureStatusAccepted, now).
		Updates(map[string]interface{}{"status": postureStatusOpen, "accepted_by": "", "accepted_reason": "", "accepted_until": nil})
	for i := range expired {
		expired[i].Status = postureStatusOpen
		clearAcceptance(&expired[i])
	}
	return expired
}

// postureRecordSnapshot stores the score when it is the first of the day or
// when the score or the counts changed since the last snapshot.
func postureRecordSnapshot(node string, score int, counts map[string]int, now time.Time) (bool, error) {
	countsJSON, _ := json.Marshal(counts)
	var last PostureSnapshot
	if err := db.GormDB.Where("node_id = ?", node).Order("time desc").Limit(1).Find(&last).Error; err != nil {
		return false, err
	}
	sameDay := last.Time.In(now.Location()).Format("2006-01-02") == now.Format("2006-01-02")
	if last.ID != 0 && sameDay && last.Score == score && last.CountsJSON == string(countsJSON) {
		return false, nil
	}
	return true, db.GormDB.Create(&PostureSnapshot{Time: now, NodeID: node, Score: score, CountsJSON: string(countsJSON)}).Error
}

// postureTrend returns the newest snapshots of a node, oldest first.
func postureTrend(node string, limit int) []PostureSnapshot {
	var snaps []PostureSnapshot
	db.GormDB.Where("node_id = ?", node).Order("time desc").Limit(limit).Find(&snaps)
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Time.Before(snaps[j].Time) })
	return snaps
}

// posturePrune enforces the retention of both tables: fixed findings are kept
// for 30 days (and at most 5000), snapshots for 180 days.
func posturePrune(now time.Time) {
	db.GormDB.Where("status = ? AND fixed_at IS NOT NULL AND fixed_at < ?", postureStatusFixed, now.Add(-postureFixedRetention)).Delete(&PostureFinding{})
	var fixed int64
	db.GormDB.Model(&PostureFinding{}).Where("status = ?", postureStatusFixed).Count(&fixed)
	if over := int(fixed) - postureMaxFixedRows; over > 0 {
		var ids []uint
		db.GormDB.Model(&PostureFinding{}).Where("status = ?", postureStatusFixed).Order("fixed_at asc").Limit(over).Pluck("id", &ids)
		if len(ids) > 0 {
			db.GormDB.Where("id IN ?", ids).Delete(&PostureFinding{})
		}
	}
	db.GormDB.Where("time < ?", now.Add(-postureSnapshotRetained)).Delete(&PostureSnapshot{})
}

const (
	postureEvalLastKey = "posture.eval.last"
	postureEvalPrevKey = "posture.eval.prev"
)

// postureMarkEvaluation remembers when the last two full evaluations ran.
func postureMarkEvaluation(now time.Time) {
	if last := GetFeatureSetting(postureEvalLastKey, ""); last != "" {
		_ = SetFeatureSetting(postureEvalPrevKey, last)
	}
	_ = SetFeatureSetting(postureEvalLastKey, now.UTC().Format(time.RFC3339Nano))
}

// postureEvalTimes returns when the last and the previous full evaluation ran;
// either is the zero time when it has not happened.
func postureEvalTimes() (last, prev time.Time) {
	last, _ = time.Parse(time.RFC3339Nano, GetFeatureSetting(postureEvalLastKey, ""))
	prev, _ = time.Parse(time.RFC3339Nano, GetFeatureSetting(postureEvalPrevKey, ""))
	return last, prev
}

// postureCountsOf tallies findings by severity.
func postureCountsOf(findings []PostureFinding) map[string]int {
	counts := map[string]int{postureCritical: 0, postureHigh: 0, postureMedium: 0, postureLow: 0, postureInfo: 0}
	for _, f := range findings {
		counts[f.Severity]++
	}
	return counts
}

func postureScoreItems(findings []PostureFinding) []postureScoreItem {
	items := make([]postureScoreItem, 0, len(findings))
	for _, f := range findings {
		items = append(items, postureScoreItem{RuleID: f.RuleID, Severity: f.Severity})
	}
	return items
}

// postureOpenFindings loads the open findings of a node.
func postureOpenFindings(node string) ([]PostureFinding, error) {
	var out []PostureFinding
	err := db.GormDB.Where("node_id = ? AND status = ?", node, postureStatusOpen).Find(&out).Error
	return out, err
}
