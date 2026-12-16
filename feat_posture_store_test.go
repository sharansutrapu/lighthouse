package main

import (
	"fmt"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testHit(ruleID, kind, subject string) postureHit {
	return postureHit{Rule: postureRuleByID(ruleID), SubjectKind: kind, Subject: subject, Hit: RuleHit{Detail: "detail of " + ruleID}}
}

func containerScope(subjects ...string) postureScope {
	return postureScope{NodeID: postureLocalNode, Kinds: []string{postureKindContainer}, Subjects: subjects}
}

func oneFinding(t *testing.T, ruleID, subject string) PostureFinding {
	t.Helper()
	var f PostureFinding
	require.NoError(t, db.GormDB.Where("rule_id = ? AND subject = ?", ruleID, subject).First(&f).Error)
	return f
}

func TestPosturePersist_OpenFixedReopenedLifecycle(t *testing.T) {
	setupPostureDB(t)
	t0 := postureNow
	hits := []postureHit{testHit("PH-001", postureKindContainer, "web")}

	tr, err := posturePersist(containerScope(), hits, t0)
	require.NoError(t, err)
	require.Len(t, tr, 1)
	assert.Equal(t, postureStatusOpen, tr[0].To)
	assert.Equal(t, "", tr[0].From)
	f := oneFinding(t, "PH-001", "web")
	assert.Equal(t, postureStatusOpen, f.Status)
	assert.Equal(t, postureCritical, f.Severity)
	assert.True(t, f.FirstSeen.Equal(t0))
	assert.Equal(t, "detail of PH-001", f.Detail)
	assert.Equal(t, postureRuleByID("PH-001").Remediation, f.Remediation, "the remediation text is stored with the finding")

	// Seen again: nothing changes except LastSeen.
	t1 := t0.Add(15 * time.Minute)
	tr, err = posturePersist(containerScope(), hits, t1)
	require.NoError(t, err)
	assert.Empty(t, tr)
	f = oneFinding(t, "PH-001", "web")
	assert.True(t, f.FirstSeen.Equal(t0))
	assert.True(t, f.LastSeen.Equal(t1))

	// The hit goes away: the finding is fixed.
	t2 := t1.Add(15 * time.Minute)
	tr, err = posturePersist(containerScope(), nil, t2)
	require.NoError(t, err)
	require.Len(t, tr, 1)
	assert.Equal(t, postureStatusOpen, tr[0].From)
	assert.Equal(t, postureStatusFixed, tr[0].To)
	f = oneFinding(t, "PH-001", "web")
	assert.Equal(t, postureStatusFixed, f.Status)
	require.NotNil(t, f.FixedAt)
	assert.True(t, f.FixedAt.Equal(t2))

	// A fixed finding that is still gone stays fixed without further transitions.
	tr, err = posturePersist(containerScope(), nil, t2.Add(time.Minute))
	require.NoError(t, err)
	assert.Empty(t, tr)

	// The problem comes back: the same row is reopened with a fresh first-seen.
	t3 := t2.Add(time.Hour)
	tr, err = posturePersist(containerScope(), hits, t3)
	require.NoError(t, err)
	require.Len(t, tr, 1)
	assert.Equal(t, postureStatusFixed, tr[0].From)
	assert.Equal(t, postureStatusOpen, tr[0].To)
	f = oneFinding(t, "PH-001", "web")
	assert.Equal(t, postureStatusOpen, f.Status)
	assert.Nil(t, f.FixedAt)
	assert.True(t, f.FirstSeen.Equal(t3))

	var rows int64
	db.GormDB.Model(&PostureFinding{}).Count(&rows)
	assert.EqualValues(t, 1, rows, "one row per rule and subject, however often it flaps")
}

func TestPosturePersist_AcceptedStaysAcceptedUntilItExpires(t *testing.T) {
	setupPostureDB(t)
	t0 := postureNow
	hits := []postureHit{testHit("PH-001", postureKindContainer, "web")}
	_, err := posturePersist(containerScope(), hits, t0)
	require.NoError(t, err)

	f := oneFinding(t, "PH-001", "web")
	_, err = postureAccept(f.ID, "admin", "needs privileged for GPU access", 30, t0)
	require.NoError(t, err)

	tr, err := posturePersist(containerScope(), hits, t0.Add(24*time.Hour))
	require.NoError(t, err)
	assert.Empty(t, tr, "an accepted finding stays accepted while it still matches")
	f = oneFinding(t, "PH-001", "web")
	assert.Equal(t, postureStatusAccepted, f.Status)
	assert.Equal(t, "admin", f.AcceptedBy)
	assert.True(t, f.LastSeen.Equal(t0.Add(24*time.Hour)), "but it is still refreshed")

	tr, err = posturePersist(containerScope(), hits, t0.Add(31*24*time.Hour))
	require.NoError(t, err)
	require.Len(t, tr, 1)
	assert.Equal(t, postureStatusAccepted, tr[0].From)
	assert.Equal(t, postureStatusOpen, tr[0].To)
	f = oneFinding(t, "PH-001", "web")
	assert.Equal(t, postureStatusOpen, f.Status, "an expired acceptance reopens the finding")
	assert.Empty(t, f.AcceptedBy)
	assert.Nil(t, f.AcceptedUntil)

	// An accepted finding whose cause is fixed is simply fixed.
	_, err = postureAccept(f.ID, "admin", "again", 10, t0.Add(32*24*time.Hour))
	require.NoError(t, err)
	tr, err = posturePersist(containerScope(), nil, t0.Add(33*24*time.Hour))
	require.NoError(t, err)
	require.Len(t, tr, 1)
	assert.Equal(t, postureStatusFixed, tr[0].To)
}

func TestPosturePersist_ScopeNodeSkipAndKinds(t *testing.T) {
	setupPostureDB(t)
	all := []postureHit{
		testHit("PH-001", postureKindContainer, "web"),
		testHit("PH-001", postureKindContainer, "db"),
		testHit("PH-021", postureKindHost, postureHostSubject),
	}
	_, err := posturePersist(postureScope{NodeID: postureLocalNode, Kinds: []string{postureKindContainer, postureKindHost}}, all, postureNow)
	require.NoError(t, err)
	other := testHit("PH-001", postureKindContainer, "web")
	_, err = posturePersist(postureScope{NodeID: "spoke-1", Kinds: []string{postureKindContainer}}, []postureHit{other}, postureNow)
	require.NoError(t, err)

	// Evaluating only "web" must not close "db", the host finding or another node's finding.
	_, err = posturePersist(containerScope("web"), nil, postureNow.Add(time.Minute))
	require.NoError(t, err)
	assert.Equal(t, postureStatusFixed, oneFinding(t, "PH-001", "web").Status)
	assert.Equal(t, postureStatusOpen, oneFinding(t, "PH-001", "db").Status)
	assert.Equal(t, postureStatusOpen, oneFinding(t, "PH-021", postureHostSubject).Status)
	var remote PostureFinding
	require.NoError(t, db.GormDB.Where("node_id = ?", "spoke-1").First(&remote).Error)
	assert.Equal(t, postureStatusOpen, remote.Status)

	// A container that could not be read this time keeps its findings.
	skip := map[string]bool{postureKindContainer + "\x00db": true}
	_, err = posturePersist(postureScope{NodeID: postureLocalNode, Kinds: []string{postureKindContainer}, Skip: skip}, nil, postureNow.Add(2*time.Minute))
	require.NoError(t, err)
	assert.Equal(t, postureStatusOpen, oneFinding(t, "PH-001", "db").Status)

	// Duplicate hits make one row.
	dup := []postureHit{testHit("PH-004", postureKindContainer, "api"), testHit("PH-004", postureKindContainer, "api")}
	tr, err := posturePersist(containerScope("api"), dup, postureNow)
	require.NoError(t, err)
	assert.Len(t, tr, 1)
}

func TestPostureAcceptAndUnaccept(t *testing.T) {
	setupPostureDB(t)
	_, err := posturePersist(containerScope(), []postureHit{testHit("PH-001", postureKindContainer, "web")}, postureNow)
	require.NoError(t, err)
	f := oneFinding(t, "PH-001", "web")

	_, err = postureAccept(99999, "admin", "r", 5, postureNow)
	assert.ErrorIs(t, err, errPostureNotFound)
	_, err = postureUnaccept(f.ID)
	assert.ErrorIs(t, err, errPostureState, "only accepted findings can be reopened")

	got, err := postureAccept(f.ID, "admin", "documented exception", 7, postureNow)
	require.NoError(t, err)
	assert.Equal(t, postureStatusAccepted, got.Status)
	require.NotNil(t, got.AcceptedUntil)
	assert.True(t, got.AcceptedUntil.Equal(postureNow.Add(7*24*time.Hour)))

	_, err = postureAccept(f.ID, "other", "replay", 7, postureNow)
	assert.ErrorIs(t, err, errPostureState, "a second accept is refused rather than overwriting the first")
	assert.Equal(t, "admin", oneFinding(t, "PH-001", "web").AcceptedBy)

	got, err = postureUnaccept(f.ID)
	require.NoError(t, err)
	assert.Equal(t, postureStatusOpen, got.Status)
	assert.Empty(t, got.AcceptedReason)

	// Fixed findings cannot be accepted.
	_, err = posturePersist(containerScope(), nil, postureNow.Add(time.Hour))
	require.NoError(t, err)
	_, err = postureAccept(f.ID, "admin", "too late", 5, postureNow)
	assert.ErrorIs(t, err, errPostureState)
}

func TestPostureExpireAcceptances(t *testing.T) {
	setupPostureDB(t)
	_, err := posturePersist(containerScope(), []postureHit{testHit("PH-001", postureKindContainer, "web"), testHit("PH-004", postureKindContainer, "web")}, postureNow)
	require.NoError(t, err)
	a, b := oneFinding(t, "PH-001", "web"), oneFinding(t, "PH-004", "web")
	_, _ = postureAccept(a.ID, "admin", "short", 1, postureNow)
	_, _ = postureAccept(b.ID, "admin", "long", 60, postureNow)

	assert.Empty(t, postureExpireAcceptances(postureNow.Add(12*time.Hour)))
	expired := postureExpireAcceptances(postureNow.Add(2 * 24 * time.Hour))
	require.Len(t, expired, 1)
	assert.Equal(t, "PH-001", expired[0].RuleID)
	assert.Equal(t, postureStatusOpen, oneFinding(t, "PH-001", "web").Status)
	assert.Equal(t, postureStatusAccepted, oneFinding(t, "PH-004", "web").Status)
}

func TestPostureSnapshots_DailyAndOnChange(t *testing.T) {
	setupPostureDB(t)
	counts := map[string]int{"critical": 1}
	wrote, err := postureRecordSnapshot(postureLocalNode, 72, counts, postureNow)
	require.NoError(t, err)
	assert.True(t, wrote, "the first snapshot is always written")

	wrote, _ = postureRecordSnapshot(postureLocalNode, 72, counts, postureNow.Add(2*time.Hour))
	assert.False(t, wrote, "nothing changed the same day")
	wrote, _ = postureRecordSnapshot(postureLocalNode, 85, map[string]int{"high": 1}, postureNow.Add(3*time.Hour))
	assert.True(t, wrote, "a change is recorded straight away")
	wrote, _ = postureRecordSnapshot(postureLocalNode, 85, map[string]int{"high": 1}, postureNow.Add(26*time.Hour))
	assert.True(t, wrote, "and the first evaluation of a new day is recorded even without change")

	wrote, _ = postureRecordSnapshot("spoke-1", 50, counts, postureNow)
	assert.True(t, wrote, "snapshots are per node")

	trend := postureTrend(postureLocalNode, 10)
	require.Len(t, trend, 3)
	assert.Equal(t, []int{72, 85, 85}, []int{trend[0].Score, trend[1].Score, trend[2].Score}, "oldest first")
	assert.Len(t, postureTrend(postureLocalNode, 2), 2, "the limit keeps the newest")
	assert.Equal(t, 85, postureTrend(postureLocalNode, 2)[1].Score)
}

func TestPosturePrune_RetentionAndCap(t *testing.T) {
	setupPostureDB(t)
	old := postureNow.Add(-200 * 24 * time.Hour)
	require.NoError(t, db.GormDB.Create(&PostureSnapshot{Time: old, Score: 50}).Error)
	require.NoError(t, db.GormDB.Create(&PostureSnapshot{Time: postureNow.Add(-170 * 24 * time.Hour), Score: 60}).Error)

	fixedLong := postureNow.Add(-40 * 24 * time.Hour)
	fixedRecent := postureNow.Add(-5 * 24 * time.Hour)
	rows := []PostureFinding{
		{RuleID: "PH-001", SubjectKind: "container", Subject: "gone-long", Status: postureStatusFixed, FixedAt: &fixedLong},
		{RuleID: "PH-001", SubjectKind: "container", Subject: "gone-recent", Status: postureStatusFixed, FixedAt: &fixedRecent},
		{RuleID: "PH-001", SubjectKind: "container", Subject: "still-open", Status: postureStatusOpen},
	}
	require.NoError(t, db.GormDB.Create(&rows).Error)
	posturePrune(postureNow)

	var subjects []string
	db.GormDB.Model(&PostureFinding{}).Order("subject").Pluck("subject", &subjects)
	assert.Equal(t, []string{"gone-recent", "still-open"}, subjects, "fixed findings are kept for 30 days, open ones for as long as they match")
	var scores []int
	db.GormDB.Model(&PostureSnapshot{}).Order("score").Pluck("score", &scores)
	assert.Equal(t, []int{60}, scores, "snapshots are kept for 180 days")

	// Even within 30 days the number of fixed rows is bounded.
	bulk := make([]PostureFinding, 0, postureMaxFixedRows+20)
	for i := 0; i < postureMaxFixedRows+20; i++ {
		at := postureNow.Add(-time.Duration(i+1) * time.Minute)
		bulk = append(bulk, PostureFinding{RuleID: "PH-004", SubjectKind: "container", Subject: fmt.Sprintf("churn-%05d", i), Status: postureStatusFixed, FixedAt: &at})
	}
	require.NoError(t, db.GormDB.CreateInBatches(&bulk, 200).Error)
	posturePrune(postureNow)
	var fixedCount int64
	db.GormDB.Model(&PostureFinding{}).Where("status = ?", postureStatusFixed).Count(&fixedCount)
	assert.EqualValues(t, postureMaxFixedRows, fixedCount)
	var survivor PostureFinding
	require.NoError(t, db.GormDB.Where("subject = ?", "churn-00000").First(&survivor).Error, "the newest are kept")
	assert.Error(t, db.GormDB.Where("subject = ?", fmt.Sprintf("churn-%05d", postureMaxFixedRows+19)).First(&survivor).Error, "the oldest are dropped")
}

func TestPostureEvaluationTimes(t *testing.T) {
	setupPostureDB(t)
	last, prev := postureEvalTimes()
	assert.True(t, last.IsZero() && prev.IsZero())

	postureMarkEvaluation(postureNow)
	last, prev = postureEvalTimes()
	assert.True(t, last.Equal(postureNow))
	assert.True(t, prev.IsZero(), "there is nothing to compare with yet")

	postureMarkEvaluation(postureNow.Add(15 * time.Minute))
	last, prev = postureEvalTimes()
	assert.True(t, last.Equal(postureNow.Add(15*time.Minute)))
	assert.True(t, prev.Equal(postureNow))
}

func TestPostureCountsAndItems(t *testing.T) {
	fs := []PostureFinding{{RuleID: "PH-001", Severity: "critical"}, {RuleID: "PH-004", Severity: "medium"}, {RuleID: "PH-004", Severity: "medium"}}
	assert.Equal(t, map[string]int{"critical": 1, "high": 0, "medium": 2, "low": 0, "info": 0}, postureCountsOf(fs))
	assert.Len(t, postureScoreItems(fs), 3)
}
