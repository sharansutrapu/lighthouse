package alerts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/shirou/gopsutil/v3/mem"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type cov2LogBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *cov2LogBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *cov2LogBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// cov2CaptureLog redirects the standard logger for the test.
func cov2CaptureLog(t *testing.T) *cov2LogBuf {
	t.Helper()
	buf := &cov2LogBuf{}
	prev := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return buf
}

func cov2TableName(t *testing.T, model interface{}) string {
	t.Helper()
	stmt := &gorm.Statement{DB: db.GormDB}
	require.NoError(t, stmt.Parse(model))
	return stmt.Schema.Table
}

// cov2Block makes every write of the given kind on the model's table fail.
func cov2Block(t *testing.T, model interface{}, op string) {
	t.Helper()
	table := cov2TableName(t, model)
	sql := fmt.Sprintf(`CREATE TRIGGER cov2_block_%s_%s BEFORE %s ON %q BEGIN SELECT RAISE(ABORT, 'blocked by test'); END`, table, strings.ToLower(op), op, table)
	require.NoError(t, db.GormDB.Exec(sql).Error)
}

func cov2Drop(t *testing.T, model interface{}) {
	t.Helper()
	require.NoError(t, db.GormDB.Migrator().DropTable(model))
}

func cov2NoDB(t *testing.T) {
	t.Helper()
	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })
}

// ─── state.go ────────────────────────────────────────────────────────────────

func TestCov2State_FiredLifecycle(t *testing.T) {
	am := NewAlertManager(nil)
	defer am.Stop()

	am.markNotified("web", 1, causeDown) // unknown: must be a no-op
	assert.False(t, am.takeFired("web", 1, causeDown))

	am.noteFire("web", 1, causeDown)
	am.noteFire("web", 1, causeUnhealthy)
	am.noteFire("web", 2, causeMetric+"cpu")
	assert.Equal(t, 3, am.firedCount)
	assert.True(t, am.hasFired("web", 1, causeDown))
	assert.False(t, am.hasFired("db", 1, causeDown))

	am.fired["web"][firedKey{1, causeDown}].At = time.Now().Add(-time.Hour)
	am.noteFire("web", 1, causeDown)
	assert.Equal(t, 3, am.firedCount, "refiring is not a new entry")
	assert.WithinDuration(t, time.Now(), am.fired["web"][firedKey{1, causeDown}].At, time.Minute, "refiring refreshes the timestamp")

	assert.ElementsMatch(t, []firedKey{{1, causeDown}, {1, causeUnhealthy}}, am.firedFor("web", causeDown, causeUnhealthy))
	assert.Empty(t, am.firedFor("web", "other"))
	assert.Empty(t, am.firedFor("nobody", causeDown))

	am.markNotified("web", 1, causeDown)
	assert.True(t, am.takeFired("web", 1, causeDown), "a notified fire reports it")
	assert.False(t, am.takeFired("web", 1, causeDown), "a recovery is only ever owed once")
	assert.False(t, am.takeFired("web", 1, causeUnhealthy), "a fire that never notified owes no recovery")
	assert.Equal(t, 1, am.firedCount)
	assert.True(t, am.takeFired("web", 2, causeMetric+"cpu") == false)
	_, stillThere := am.fired["web"]
	assert.False(t, stillThere, "empty targets are dropped")
	assert.Equal(t, 0, am.firedCount)
}

func TestCov2State_FiredTableIsBounded(t *testing.T) {
	am := NewAlertManager(nil)
	defer am.Stop()
	am.noteFire("a", 1, causeDown)
	am.firedCount = maxFiredEntries

	am.noteFire("b", 1, causeDown)
	assert.False(t, am.hasFired("b", 1, causeDown), "a full table refuses new targets")
	assert.Equal(t, maxFiredEntries, am.firedCount)

	am.fired["a"][firedKey{1, causeDown}].At = time.Now().Add(-time.Hour)
	am.noteFire("a", 1, causeDown)
	assert.True(t, am.hasFired("a", 1, causeDown), "existing entries still refresh when full")
	assert.WithinDuration(t, time.Now(), am.fired["a"][firedKey{1, causeDown}].At, time.Minute)
}

func TestCov2State_KillWindow(t *testing.T) {
	am := NewAlertManager(nil)
	defer am.Stop()
	assert.False(t, am.recentlyKilled("web"))
	am.noteKill("web")
	assert.True(t, am.recentlyKilled("web"))
	am.recentKill["web"] = time.Now().Add(-DeliberateStopWindow - time.Second)
	assert.False(t, am.recentlyKilled("web"), "an old kill request no longer excuses an exit")
}

func TestCov2State_IsDownAction(t *testing.T) {
	for _, a := range []string{"die", "oom", "kill", "stop", "health_status: unhealthy"} {
		assert.True(t, isDownAction(a), a)
	}
	for _, a := range []string{"start", "health_status: healthy", "restart", ""} {
		assert.False(t, isDownAction(a), a)
	}
	assert.Equal(t, "web", groupKey("", "web"))
	assert.Equal(t, "n1/web", groupKey("n1", "web"))
}

func TestCov2State_LabelsFromEventsAreCachedWithoutReservedAttributes(t *testing.T) {
	am := NewAlertManager(nil)
	defer am.Stop()
	am.noteLabels("web", map[string]string{"name": "web", "image": "i", "exitCode": "1", "signal": "9", "execDuration": "1", "container": "x", "env": "prod"})
	assert.Equal(t, map[string]string{"env": "prod"}, am.labelsFor(context.Background(), "", "web"))

	am.labels["web"] = labelEntry{Labels: map[string]string{"env": "old"}, At: time.Now().Add(-labelTTL - time.Second)}
	assert.Nil(t, am.labelsFor(context.Background(), "", "web"), "a stale cache entry without a daemon to ask yields nothing")
	assert.Nil(t, am.labelsFor(context.Background(), "", ""))
}

func TestCov2State_LabelsForRemoteContainersComeFromTheInventory(t *testing.T) {
	am := NewAlertManager(nil)
	defer am.Stop()
	prev := RemoteInventory
	t.Cleanup(func() { RemoteInventory = prev })

	RemoteInventory = nil
	assert.Nil(t, am.labelsFor(context.Background(), "n1", "web"))

	RemoteInventory = func() []RemoteContainer {
		return []RemoteContainer{
			{NodeID: "n2", Name: "web", Labels: map[string]string{"env": "wrong-node"}},
			{NodeID: "n1", Name: "other", Labels: map[string]string{"env": "wrong-name"}},
			{NodeID: "n1", Name: "web", Labels: map[string]string{"env": "prod"}},
		}
	}
	assert.Equal(t, map[string]string{"env": "prod"}, am.labelsFor(context.Background(), "n1", "web"))
	assert.Nil(t, am.labelsFor(context.Background(), "n1", "missing"))
	assert.Nil(t, am.labelsFor(context.Background(), "n3", "web"))
}

func TestCov2State_LabelsForInspectsAndCaches(t *testing.T) {
	cli := metricsDocker(t, map[string]dockerBox{"web": {name: "web", labels: map[string]string{"env": "prod"}}})
	am := NewAlertManager(cli)
	defer am.Stop()

	got := am.labelsFor(context.Background(), "", "web")
	assert.Equal(t, map[string]string{"env": "prod"}, got)
	am.cli = nil
	assert.Equal(t, map[string]string{"env": "prod"}, am.labelsFor(context.Background(), "", "web"), "second lookup is served from the cache")

	am.cli = cli
	missing := am.labelsFor(context.Background(), "", "ghost")
	assert.NotNil(t, missing)
	assert.Empty(t, missing, "an unknown container has no labels, and that is cached too")
	assert.Contains(t, am.labels, "ghost")
}

func TestCov2State_LabelCacheIsBounded(t *testing.T) {
	am := NewAlertManager(nil)
	defer am.Stop()
	for i := 0; i < maxLabelEntries; i++ {
		am.storeLabels(fmt.Sprintf("c%d", i), map[string]string{"k": "v"})
	}
	am.storeLabels("overflow", map[string]string{"k": "v"})
	assert.NotContains(t, am.labels, "overflow", "a full cache of fresh entries takes no more targets")
	assert.Len(t, am.labels, maxLabelEntries)

	am.storeLabels("c0", map[string]string{"k": "updated"})
	assert.Equal(t, "updated", am.labels["c0"].Labels["k"], "known targets are still refreshed")

	stale := am.labels["c1"]
	stale.At = time.Now().Add(-labelTTL - time.Minute)
	am.labels["c1"] = stale
	am.storeLabels("fresh", map[string]string{"k": "v"})
	assert.Contains(t, am.labels, "fresh", "stale entries make room")
	assert.NotContains(t, am.labels, "c1")
	assert.Len(t, am.labels, maxLabelEntries)
}

func TestCov2State_PruneStateDropsOnlyWhatIsOld(t *testing.T) {
	am := NewAlertManager(nil)
	defer am.Stop()
	now := time.Now()
	old, fresh := now.Add(-72*time.Hour), now

	am.fired = map[string]map[firedKey]*firedState{
		"gone": {{1, causeDown}: {At: old}},
		"mix":  {{1, causeDown}: {At: old}, {2, causeDown}: {At: fresh}},
	}
	am.firedCount = 3
	am.recentKill = map[string]time.Time{"old": now.Add(-2 * time.Minute), "new": now}
	am.labels = map[string]labelEntry{"old": {At: now.Add(-time.Hour)}, "new": {At: now}}
	am.lastTriggered = map[string]time.Time{"old": old, "new": fresh}
	am.startedAt = map[string]time.Time{"old": now.Add(-25 * time.Hour), "new": fresh}
	am.activeScans = map[string]time.Time{"old": now.Add(-25 * time.Hour), "new": fresh}

	am.pruneState(now)

	assert.NotContains(t, am.fired, "gone")
	assert.Len(t, am.fired["mix"], 1)
	assert.Contains(t, am.fired["mix"], firedKey{2, causeDown})
	assert.Equal(t, 1, am.firedCount)
	for name, m := range map[string]map[string]time.Time{"kill": am.recentKill, "triggered": am.lastTriggered, "started": am.startedAt, "scans": am.activeScans} {
		assert.Len(t, m, 1, name)
		assert.Contains(t, m, "new", name)
	}
	assert.Len(t, am.labels, 1)
	assert.Contains(t, am.labels, "new")
}

// ─── silence.go ──────────────────────────────────────────────────────────────

func TestCov2Silence_ListDeleteAndPrune(t *testing.T) {
	newEngine(t)
	now := time.Now().UTC()
	mk := func(name string, from, to time.Duration) *AlertSilence {
		s := &AlertSilence{Name: name, MatcherJSON: `{"container":"^web$"}`, StartsAt: now.Add(from), EndsAt: now.Add(to)}
		require.NoError(t, db.GormDB.Create(s).Error)
		return s
	}
	active := mk("active", -time.Hour, time.Hour)
	pending := mk("pending", time.Hour, 2*time.Hour)
	expired := mk("expired", -3*time.Hour, -2*time.Hour)
	ancient := mk("ancient", -30*24*time.Hour, -29*24*time.Hour)

	names := func(state string, limit int) []string {
		list, err := ListSilences(state, limit, now)
		require.NoError(t, err)
		var out []string
		for _, s := range list {
			out = append(out, s.Name)
			assert.Equal(t, "^web$", s.Matcher.Container, "matchers are hydrated from their JSON")
		}
		return out
	}
	assert.Equal(t, []string{"active"}, names("active", 0))
	assert.Equal(t, []string{"pending"}, names("pending", 0))
	assert.Equal(t, []string{"expired", "ancient"}, names("expired", 0), "newest end first")
	assert.Len(t, names("", 0), 4)
	assert.Len(t, names("", 2), 2)
	assert.Len(t, names("", 1000), 4, "an oversized limit falls back to the default")
	assert.Len(t, names("bogus", -5), 4, "an unknown state means all")

	found, err := DeleteSilence(pending.ID)
	require.NoError(t, err)
	assert.True(t, found)
	found, err = DeleteSilence(pending.ID)
	require.NoError(t, err)
	assert.False(t, found, "deleting twice reports that nothing was there")
	found, err = DeleteSilence(99999)
	require.NoError(t, err)
	assert.False(t, found)

	pruneSilences(now.AddDate(0, 0, -7))
	var left []AlertSilence
	require.NoError(t, db.GormDB.Order("id").Find(&left).Error)
	require.Len(t, left, 2)
	assert.Equal(t, []uint{active.ID, expired.ID}, []uint{left[0].ID, left[1].ID})
	assert.NotContains(t, []uint{left[0].ID, left[1].ID}, ancient.ID)

	cov2Drop(t, &AlertSilence{})
	buf := cov2CaptureLog(t)
	pruneSilences(now)
	assert.Contains(t, buf.String(), "pruning silences failed")
	_, err = ListSilences("", 0, now)
	assert.Error(t, err)
	_, err = DeleteSilence(1)
	assert.Error(t, err)
	assert.Nil(t, activeSilences(now), "a broken store mutes nothing")
	assert.Contains(t, buf.String(), "alerts are not silenced this time")
}

func TestCov2Silence_ValidationLimits(t *testing.T) {
	long := strings.Repeat("a", maxMatcherPattern+1)
	for name, m := range map[string]SilenceMatcher{
		"empty":             {},
		"too many rule ids": {RuleIDs: make([]int64, maxMatcherRuleIDs+1)},
		"non positive id":   {RuleIDs: []int64{1, 0}},
		"too many labels":   {Labels: map[string]string{"1": "", "2": "", "3": "", "4": "", "5": "", "6": "", "7": "", "8": "", "9": ""}},
		"empty label key":   {Labels: map[string]string{"": "v"}},
		"long label value":  {Labels: map[string]string{"k": strings.Repeat("v", maxMatcherLabelLen+1)}},
		"long node":         {NodeID: strings.Repeat("n", 129)},
		"long rule regexp":  {RuleName: long},
		"bad rule regexp":   {RuleName: "("},
		"long container":    {Container: long},
		"bad container":     {Container: "[a-"},
	} {
		err := m.Validate()
		require.Error(t, err, name)
		assert.ErrorIs(t, err, ErrInvalidSilence, name)
	}
	require.NoError(t, SilenceMatcher{RuleName: "^crash", Container: "web.*", NodeID: "n1", Labels: map[string]string{"env": "prod"}, RuleIDs: []int64{3}}.Validate())
}

func TestCov2Silence_CreateAndHistoryShortcutValidation(t *testing.T) {
	newEngine(t)
	now := time.Now()
	m := SilenceMatcher{Container: "^web$"}

	_, err := CreateSilence("x", m, now, now.Add(time.Hour), strings.Repeat("r", maxSilenceReason+1), "u", 1, now)
	assert.ErrorIs(t, err, ErrInvalidSilence, "reason too long")
	_, err = CreateSilence(strings.Repeat("n", maxSilenceName+1), m, now, now.Add(time.Hour), "", "u", 1, now)
	assert.ErrorIs(t, err, ErrInvalidSilence, "name too long")
	_, err = CreateSilence("  ", m, now, now.Add(time.Hour), "", "u", 1, now)
	assert.ErrorIs(t, err, ErrInvalidSilence, "blank name")
	_, err = CreateSilence("x", SilenceMatcher{}, now, now.Add(time.Hour), "", "u", 1, now)
	assert.ErrorIs(t, err, ErrInvalidSilence, "empty matcher")
	_, err = CreateSilence("x", m, now, now, "", "u", 1, now)
	assert.ErrorIs(t, err, ErrInvalidSilence, "ends when it starts")
	_, err = CreateSilence("x", m, now.Add(-2*time.Hour), now.Add(-time.Hour), "", "u", 1, now)
	assert.ErrorIs(t, err, ErrInvalidSilence, "already over")
	_, err = CreateSilence("x", m, now, now.Add(MaxSilenceDuration+time.Hour), "", "u", 1, now)
	assert.ErrorIs(t, err, ErrInvalidSilence, "too long")

	s, err := CreateSilence(" ok ", m, time.Time{}, now.Add(MaxSilenceDuration), " why ", "u", 7, now)
	require.NoError(t, err, "exactly the maximum duration is allowed")
	assert.Equal(t, "ok", s.Name)
	assert.Equal(t, "why", s.Reason)
	assert.WithinDuration(t, now, s.StartsAt, time.Second, "a zero start means now")
	assert.Equal(t, time.UTC, s.EndsAt.Location())

	s, err = CreateSilence("past", m, now.Add(-5*time.Hour), now.Add(time.Hour), "", "u", 1, now)
	require.NoError(t, err)
	assert.WithinDuration(t, now, s.StartsAt, time.Second, "a start more than an hour ago is moved to now")

	cov2Drop(t, &AlertSilence{})
	_, err = CreateSilence("x", m, now, now.Add(time.Hour), "", "u", 1, now)
	assert.Error(t, err)
	assert.NotErrorIs(t, err, ErrInvalidSilence, "a storage failure is not the caller's fault")

	_, err = SilenceForHistory(1, 0, "u", 1, now)
	assert.ErrorIs(t, err, ErrInvalidSilence)
	_, err = SilenceForHistory(1, int(MaxSilenceDuration/time.Minute)+1, "u", 1, now)
	assert.ErrorIs(t, err, ErrInvalidSilence)
	_, err = SilenceForHistory(424242, 10, "u", 1, now)
	assert.ErrorIs(t, err, ErrNotFound)
	cov2Drop(t, &db.AlertHistory{})
	_, err = SilenceForHistory(1, 10, "u", 1, now)
	assert.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotFound)
}

func TestCov2Silence_FindSkipsBrokenAndNonMatchingSilences(t *testing.T) {
	rule := &AlertRule{ID: 5, Name: "Crash loop"}
	noLabels := func() map[string]string { t.Error("labels must not be loaded without a label matcher"); return nil }
	silences := []AlertSilence{
		{ID: 1, Matcher: SilenceMatcher{Container: "("}},
		{ID: 2, Matcher: SilenceMatcher{RuleName: "("}},
		{ID: 3, Matcher: SilenceMatcher{RuleIDs: []int64{9}}},
		{ID: 4, Matcher: SilenceMatcher{RuleName: "^other"}},
		{ID: 5, Matcher: SilenceMatcher{NodeID: "n2"}},
		{ID: 6, Matcher: SilenceMatcher{RuleIDs: []int64{5}, RuleName: "loop$", Container: "^web", NodeID: "n1"}},
	}
	got := findSilence(silences, rule, "web-1", "n1", noLabels)
	require.NotNil(t, got)
	assert.EqualValues(t, 6, got.ID)

	assert.Nil(t, findSilence(silences, rule, "db-1", "n1", noLabels))
	assert.Nil(t, findSilence(silences[:1], rule, "web", "", noLabels), "an uncompilable matcher mutes nothing")
	assert.Nil(t, findSilence(nil, rule, "web", "", noLabels))
	assert.Nil(t, findSilence(silences[5:], nil, "web", "n1", noLabels), "a matcher on rules cannot match a rule-less alert")

	labelled := []AlertSilence{{ID: 7, Matcher: SilenceMatcher{Labels: map[string]string{"env": "prod", "tier": "db"}}}}
	assert.Nil(t, findSilence(labelled, rule, "web", "", func() map[string]string { return map[string]string{"env": "prod"} }), "every label must match")
	assert.Nil(t, findSilence(labelled, rule, "web", "", func() map[string]string { return map[string]string{"env": "prod", "tier": "web"} }))
	assert.NotNil(t, findSilence(labelled, rule, "web", "", func() map[string]string { return map[string]string{"env": "prod", "tier": "db", "x": "y"} }))
	assert.Nil(t, findSilence(labelled, rule, "web", "", func() map[string]string { return nil }))
}

// ─── incident.go ─────────────────────────────────────────────────────────────

func cov2Incident(t *testing.T, status string) *AlertIncident {
	t.Helper()
	now := time.Now().UTC()
	inc := &AlertIncident{Key: "web", Title: "t", ContainerName: "web", Status: status, FirstAt: now, LastAt: now, AlertCount: 1}
	require.NoError(t, db.GormDB.Create(inc).Error)
	return inc
}

func TestCov2Incident_UnknownIDsAreNotFoundAndFailuresAreReported(t *testing.T) {
	newEngine(t)
	now := time.Now()
	_, _, err := GetIncident(999)
	assert.ErrorIs(t, err, ErrNotFound)
	_, err = AckIncident(999, "u", now)
	assert.ErrorIs(t, err, ErrNotFound)
	_, err = ResolveIncident(999, "u", now)
	assert.ErrorIs(t, err, ErrNotFound)

	resolved := cov2Incident(t, IncidentResolved)
	got, err := AckIncident(resolved.ID, "u", now)
	assert.ErrorIs(t, err, ErrIncidentClosed)
	assert.Equal(t, IncidentResolved, got.Status, "the closed incident is still returned")

	open := cov2Incident(t, IncidentOpen)
	cov2Block(t, &AlertIncident{}, "UPDATE")
	_, err = AckIncident(open.ID, "u", now)
	assert.Error(t, err)
	_, err = ResolveIncident(open.ID, "u", now)
	assert.Error(t, err)
	inc, events, err := GetIncident(open.ID)
	require.NoError(t, err)
	assert.Equal(t, IncidentOpen, inc.Status, "a failed update changes nothing")
	assert.Empty(t, events, "and writes no timeline entry")

	cov2Drop(t, &AlertIncidentEvent{})
	_, _, err = GetIncident(open.ID)
	assert.Error(t, err, "a broken timeline is an error, not an empty list")
	cov2Drop(t, &AlertIncident{})
	_, _, err = GetIncident(open.ID)
	assert.Error(t, err)
	_, err = ListIncidents(IncidentQuery{})
	assert.Error(t, err)
}

func TestCov2Incident_RecordingFailuresAreLoggedAndNeverPanic(t *testing.T) {
	env := newEngine(t)
	am := env.am
	now := time.Now()
	rule := &AlertRule{Name: "Crash"}
	buf := cov2CaptureLog(t)
	newHistory := func() *db.AlertHistory {
		h := &db.AlertHistory{RuleName: "Crash", ContainerName: "web", Details: "boom"}
		require.NoError(t, db.GormDB.Create(h).Error)
		return h
	}

	cov2Block(t, &AlertIncident{}, "INSERT")
	h := newHistory()
	am.recordIncident(h, rule, "web", "", "", now)
	assert.Contains(t, buf.String(), "could not open an incident")
	assert.Nil(t, h.IncidentID)
	require.NoError(t, db.GormDB.Exec(fmt.Sprintf("DROP TRIGGER cov2_block_%s_insert", cov2TableName(t, &AlertIncident{}))).Error)

	am.recordIncident(h, rule, "web", "", "", now)
	require.NotNil(t, h.IncidentID)
	first := *h.IncidentID

	cov2Block(t, &AlertIncident{}, "UPDATE")
	h2 := newHistory()
	am.recordIncident(h2, rule, "web", "", "", now.Add(time.Minute))
	assert.Contains(t, buf.String(), fmt.Sprintf("could not update incident %d", first))
	assert.Nil(t, h2.IncidentID, "an alert that could not be filed is not linked")
	var inc AlertIncident
	require.NoError(t, db.GormDB.First(&inc, first).Error)
	assert.Equal(t, 1, inc.AlertCount)

	cov2Block(t, &AlertIncidentEvent{}, "INSERT")
	cov2Block(t, &db.AlertHistory{}, "UPDATE")
	h3 := newHistory()
	am.recordIncident(h3, rule, "other", "", "", now)
	assert.Contains(t, buf.String(), "timeline")
	assert.Contains(t, buf.String(), "could not link alert")

	cov2Drop(t, &AlertIncident{})
	am.recordIncident(h3, rule, "web", "", "", now)
	assert.Contains(t, buf.String(), `incident lookup for "web"`)
	am.resolveIncidents("web", "", "Crash", 0, "back", now)
	assert.Contains(t, buf.String(), "incident lookup for recovery")
	am.sweepIncidents(now.Add(24 * time.Hour))
	assert.Contains(t, buf.String(), "incident sweep")
}

func TestCov2Incident_ClosingFailureLeavesTheIncidentOpen(t *testing.T) {
	env := newEngine(t)
	now := time.Now()
	inc := cov2Incident(t, IncidentOpen)
	inc2 := cov2Incident(t, IncidentAcknowledged)
	buf := cov2CaptureLog(t)
	cov2Block(t, &AlertIncident{}, "UPDATE")

	env.am.resolveIncidents("web", "", "Crash", 0, "recovered", now)
	env.am.sweepIncidents(now.Add(2 * IncidentWindow))
	assert.Contains(t, buf.String(), "could not resolve incident")
	for _, id := range []uint{inc.ID, inc2.ID} {
		got, events, err := GetIncident(id)
		require.NoError(t, err)
		assert.NotEqual(t, IncidentResolved, got.Status)
		assert.Empty(t, events)
	}
}

func TestCov2Incident_NoDatabaseIsHarmless(t *testing.T) {
	env := newEngine(t)
	cov2NoDB(t)
	now := time.Now()
	env.am.recordIncident(&db.AlertHistory{}, &AlertRule{Name: "r"}, "web", "", "", now)
	env.am.resolveIncidents("web", "", "r", 0, "m", now)
	env.am.sweepIncidents(now)
	pruneAlertTables(now)
}

func TestCov2Incident_TitleForSystemAlertsAndNodes(t *testing.T) {
	assert.Equal(t, "Disk full", incidentTitle("Disk full", "System", ""))
	assert.Equal(t, "Disk full (n1)", incidentTitle("Disk full", "system", "n1"))
	assert.Equal(t, "Crash on web (n2)", incidentTitle("Crash", "web", "n2"))
	assert.LessOrEqual(t, len(incidentTitle(strings.Repeat("x", 500), "web", "")), 203, "titles are clipped")
}

// ─── retention.go ────────────────────────────────────────────────────────────

func TestCov2Retention_FailuresAreLoggedAndPruningContinues(t *testing.T) {
	newEngine(t)
	buf := cov2CaptureLog(t)
	cov2Drop(t, &AlertDelivery{})
	cov2Drop(t, &AlertSilence{})
	pruneAlertTables(time.Now())
	for _, want := range []string{"pruning alert deliveries failed", "pruning orphaned alert deliveries failed", "pruning silences failed"} {
		assert.Contains(t, buf.String(), want)
	}
}

func TestCov2Retention_IncidentFailuresStopTheBatch(t *testing.T) {
	newEngine(t)
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -400)
	inc := &AlertIncident{Key: "web", Status: IncidentResolved, FirstAt: old, LastAt: old}
	require.NoError(t, db.GormDB.Create(inc).Error)
	require.NoError(t, db.GormDB.Create(&AlertIncidentEvent{IncidentID: inc.ID, Timestamp: old}).Error)
	buf := cov2CaptureLog(t)

	cov2Block(t, &AlertIncidentEvent{}, "DELETE")
	pruneAlertTables(now)
	assert.Contains(t, buf.String(), "incident timelines")
	var n int64
	db.GormDB.Model(&AlertIncident{}).Count(&n)
	assert.EqualValues(t, 1, n, "an incident whose timeline cannot be removed is kept")

	require.NoError(t, db.GormDB.Exec(fmt.Sprintf("DROP TRIGGER cov2_block_%s_delete", cov2TableName(t, &AlertIncidentEvent{}))).Error)
	cov2Block(t, &AlertIncident{}, "DELETE")
	pruneAlertTables(now)
	assert.Contains(t, buf.String(), "pruning resolved incidents failed")

	cov2Drop(t, &AlertIncident{})
	buf2 := cov2CaptureLog(t)
	pruneAlertTables(now)
	assert.Contains(t, buf2.String(), "resolved incidents")
}

func TestCov2Retention_HonoursTheConfiguredMetricsRetention(t *testing.T) {
	newEngine(t)
	now := time.Now().UTC()
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Update("metrics_retention_days", 10).Error)
	mk := func(age int) *AlertIncident {
		at := now.AddDate(0, 0, -age)
		inc := &AlertIncident{Key: "k", Status: IncidentResolved, FirstAt: at, LastAt: at}
		require.NoError(t, db.GormDB.Create(inc).Error)
		return inc
	}
	kept, dropped := mk(29), mk(31)
	active := &AlertIncident{Key: "k", Status: IncidentOpen, FirstAt: now.AddDate(0, 0, -100), LastAt: now.AddDate(0, 0, -100)}
	require.NoError(t, db.GormDB.Create(active).Error)

	pruneAlertTables(now)

	var ids []uint
	db.GormDB.Model(&AlertIncident{}).Order("id").Pluck("id", &ids)
	assert.Equal(t, []uint{kept.ID, active.ID}, ids, "history is kept for three times the retention; open incidents are never pruned")
	assert.NotContains(t, ids, dropped.ID)
}

// ─── retry.go / redact.go / runtime.go ───────────────────────────────────────

type cov2NetErr struct{ timeout bool }

func (e cov2NetErr) Error() string   { return "net error" }
func (e cov2NetErr) Timeout() bool   { return e.timeout }
func (e cov2NetErr) Temporary() bool { return false }

func TestCov2Retry_DefaultSleepHonoursTheContext(t *testing.T) {
	assert.True(t, sleepFn(context.Background(), time.Millisecond))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.False(t, sleepFn(ctx, time.Hour), "a cancelled context ends the wait at once")
}

func TestCov2Retry_PolicyEdges(t *testing.T) {
	origAttempts, origDelays, origSleep := retryAttempts, retryDelays, sleepFn
	t.Cleanup(func() { retryAttempts, retryDelays, sleepFn = origAttempts, origDelays, origSleep })
	var waits []time.Duration
	sleepFn = func(_ context.Context, d time.Duration) bool { waits = append(waits, d); return true }

	retryAttempts, retryDelays = 5, []time.Duration{time.Second, 3 * time.Second}
	calls := 0
	var noContext context.Context // sendWithRetry must tolerate a nil context
	out := sendWithRetry(noContext, func() error { calls++; return &httpStatusError{Code: 503} }, nil)
	assert.Equal(t, 5, out.Attempts)
	assert.Equal(t, 5, calls)
	require.Error(t, out.Err)
	assert.True(t, out.DeliveredAt.IsZero())
	assert.Equal(t, []time.Duration{time.Second, 3 * time.Second, 3 * time.Second, 3 * time.Second}, waits, "the last delay repeats")

	waits, calls = nil, 0
	out = sendWithRetry(context.Background(), func() error {
		calls++
		if calls < 3 {
			return &httpStatusError{Code: 429}
		}
		return nil
	}, nil)
	require.NoError(t, out.Err)
	assert.Equal(t, 3, out.Attempts)
	assert.False(t, out.DeliveredAt.IsZero())

	waits, calls = nil, 0
	out = sendWithRetry(context.Background(), func() error { calls++; return &httpStatusError{Code: 400} }, nil)
	assert.Equal(t, 1, calls, "a rejected request is not repeated")
	assert.Equal(t, 1, out.Attempts)
	assert.Empty(t, waits)

	sleepFn = func(context.Context, time.Duration) bool { return false }
	calls = 0
	out = sendWithRetry(context.Background(), func() error { calls++; return &httpStatusError{Code: 500} }, nil)
	assert.Equal(t, 1, calls, "a cancelled wait gives up with the last error")
	require.Error(t, out.Err)

	calls = 0
	sendWithRetry(context.Background(), func() error { calls++; return errors.New("x") }, func(error) bool { return false })
	assert.Equal(t, 1, calls, "a custom classifier overrides the default")
}

func TestCov2Retry_Classification(t *testing.T) {
	dnsMissing := &net.OpError{Op: "dial", Err: &net.DNSError{IsNotFound: true}}
	dnsTemp := &net.OpError{Op: "dial", Err: &net.DNSError{IsTemporary: true}}
	refused := &net.OpError{Op: "dial", Err: errors.New("connection refused")}
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"nil":                   {nil, false},
		"500":                   {&httpStatusError{Code: 500}, true},
		"429":                   {&httpStatusError{Code: 429}, true},
		"408":                   {&httpStatusError{Code: http.StatusRequestTimeout}, true},
		"404":                   {&httpStatusError{Code: 404}, false},
		"wrapped 502":           {fmt.Errorf("wrap: %w", &httpStatusError{Code: 502}), true},
		"smtp 450":              {&textproto.Error{Code: 450}, true},
		"smtp 550":              {&textproto.Error{Code: 550}, false},
		"deadline":              {context.DeadlineExceeded, true},
		"eof":                   {io.EOF, true},
		"unexpected eof":        {io.ErrUnexpectedEOF, true},
		"timeout":               {cov2NetErr{timeout: true}, true},
		"non timeout net error": {cov2NetErr{}, false},
		"dns not found":         {dnsMissing, false},
		"dns temporary":         {dnsTemp, true},
		"connection refused":    {refused, true},
		"plain":                 {errors.New("nope"), false},
	} {
		assert.Equal(t, tc.want, isTransient(tc.err), name)
	}
	assert.True(t, isTransientSMTP(&textproto.Error{Code: 421}))
	assert.False(t, isTransientSMTP(&textproto.Error{Code: 535}))
	assert.False(t, isTransientSMTP(errors.New("dial tcp: refused")))
	assert.False(t, isTransientSMTP(nil))
}

func TestCov2Redact_ClipTextAndHostLabel(t *testing.T) {
	assert.Equal(t, "abc", clipText("abc", 0), "a zero limit means no limit")
	assert.Equal(t, "abc", clipText("abc", 3))
	assert.Equal(t, "ab…", clipText("abcdef", 2))
	// "é" is two bytes; cutting inside it must back up to the character start.
	assert.Equal(t, "a…", clipText("aé", 2))
	assert.Equal(t, "aé…", clipText("aéb", 3))
	assert.True(t, strings.HasPrefix(clipText(strings.Repeat("日", 10), 4), "日"))

	for in, want := range map[string]string{
		"":                                       "",
		"   ":                                    "",
		"https://hooks.example.com/services/T/B": "hooks.example.com",
		"https://user:pw@host.example:8443/x?y":  "host.example:8443",
		"host.example/path":                      "host.example",
		"https://h.example?token=abc":            "h.example",
		"https://h.example#frag":                 "h.example",
		"a@b@c.example/p":                        "c.example",
	} {
		assert.Equal(t, want, hostLabel(in), in)
	}
}

func TestCov2Runtime_LocalNodeIDFallsBackWhenUnwired(t *testing.T) {
	orig := LocalNodeID
	t.Cleanup(func() { LocalNodeID = orig })
	LocalNodeID = nil
	assert.Equal(t, "", localNodeID())
	LocalNodeID = func() string { return "hub-1" }
	assert.Equal(t, "hub-1", localNodeID())
}

func TestCov2Manager_SetGroupingWindowReturnsPrevious(t *testing.T) {
	orig := groupingWindow
	t.Cleanup(func() { groupingWindow = orig })
	prev := SetGroupingWindow(7 * time.Millisecond)
	assert.Equal(t, orig, prev)
	assert.Equal(t, 7*time.Millisecond, groupingWindow)
	assert.Equal(t, 7*time.Millisecond, SetGroupingWindow(prev))
	assert.Equal(t, orig, groupingWindow)
	assert.Equal(t, "short", shortID("short"))
	assert.Equal(t, "123456789012", shortID("1234567890123456"))
	assert.Equal(t, "123456789012", shortID("123456789012"))
}

// ─── nodes.go ────────────────────────────────────────────────────────────────

func TestCov2Nodes_WithoutWiringNothingHappens(t *testing.T) {
	env := newEngine(t)
	origInv, origStat := RemoteInventory, NodeStatuses
	t.Cleanup(func() { RemoteInventory, NodeStatuses = origInv, origStat })
	RemoteInventory, NodeStatuses = nil, nil
	env.am.observeRemote()
	env.am.checkNodes(time.Now())
	assert.Empty(t, env.am.remoteSeen)
	assert.Empty(t, env.am.nodeOffline)
}

func TestCov2Nodes_ObserveRemoteIgnoresIncompleteRowsAndReadsExitCodes(t *testing.T) {
	env := newEngine(t)
	origInv := RemoteInventory
	t.Cleanup(func() { RemoteInventory = origInv })
	hook := newHookRecorder(t)
	setGenericWebhook(t, hook.srv.URL)
	env.addRule(t, db.AlertRule{Name: "Remote crash", ContainerPattern: ".*", EventTypes: "die", CooldownSeconds: 0, EnableGenericWebhook: true, Enabled: true})

	state := "running"
	status := "Up 3 minutes"
	RemoteInventory = func() []RemoteContainer {
		return []RemoteContainer{
			{NodeID: "n1", ID: "", Name: "nameless-id", State: "running"},
			{NodeID: "n1", ID: "x", Name: "", State: "running"},
			{NodeID: "n1", ID: "c1", Name: "web", State: state, Status: status},
		}
	}
	env.am.observeRemote() // baseline
	assert.Len(t, env.am.remoteSeen, 1, "rows without id or name are skipped")
	assert.Equal(t, 0, hook.count())

	state, status = "Exited", "Exited (137) 2 seconds ago"
	env.am.observeRemote()
	eventually(t, 3*time.Second, "the remote crash alert", func() bool { return hook.count() == 1 })
	p := hook.payloads(t)[0]
	assert.Equal(t, "web", p.ContainerName)
	assert.Equal(t, "n1", p.NodeID)
	require.NotNil(t, p.ExitCode)
	assert.Equal(t, 137, *p.ExitCode)

	env.am.observeRemote()
	settle()
	assert.Equal(t, 1, hook.count(), "an unchanged inventory raises nothing")
}

func TestCov2Nodes_ParseExitCode(t *testing.T) {
	assert.Nil(t, parseExitCode(nil))
	assert.Nil(t, parseExitCode(map[string]string{"exitCode": "  "}))
	assert.Nil(t, parseExitCode(map[string]string{"exitCode": "abc"}))
	require.NotNil(t, parseExitCode(map[string]string{"exitCode": " 137 "}))
	assert.Equal(t, 137, *parseExitCode(map[string]string{"exitCode": " 137 "}))
	assert.Equal(t, -1, *parseExitCode(map[string]string{"exitCode": "-1"}))
}

// ─── metrics.go: host memory ─────────────────────────────────────────────────

func TestCov2HostMemory_MegabyteThresholdsAndReadFailures(t *testing.T) {
	env := newEngine(t)
	origMem := memVirtualMemory
	t.Cleanup(func() { memVirtualMemory = origMem })
	memVirtualMemory = func() (*mem.VirtualMemoryStat, error) {
		return &mem.VirtualMemoryStat{Total: 8 << 30, Used: 2048 << 20, UsedPercent: 25}, nil
	}
	over := env.addRule(t, db.AlertRule{Name: "Mem over 1G", ContainerPattern: "system", MetricMemThreshold: 1024, MetricMemUnit: db.MemUnitMB, Enabled: true})
	under := env.addRule(t, db.AlertRule{Name: "Mem over 4G", ContainerPattern: "system", MetricMemThreshold: 4096, MetricMemUnit: db.MemUnitMB, Enabled: true})

	env.am.checkHostMemory(over, "", db.SystemStat{})
	env.am.checkHostMemory(under, "", db.SystemStat{})
	eventually(t, 3*time.Second, "one alert", func() bool { return len(historyOf("System")) == 1 })
	settle()
	rows := historyOf("System")
	require.Len(t, rows, 1, "only the rule whose threshold is exceeded fires")
	assert.Equal(t, "Mem over 1G", rows[0].RuleName)
	assert.Contains(t, rows[0].Details, "High System Memory: 2048 MB used (Threshold: 1024 MB)")

	// A spoke reports usage only, so a megabyte rule works there but a percentage rule cannot.
	env.am.checkHostMemory(over, "n9", db.SystemStat{Memory: 3000 << 20})
	eventually(t, 3*time.Second, "the spoke alert", func() bool { return len(historyOf("System")) == 2 })
	assert.Equal(t, "n9", historyOf("System")[1].NodeID)
	pct := env.addRule(t, db.AlertRule{Name: "Mem pct", ContainerPattern: "system", MetricMemThreshold: 1, MetricMemUnit: db.MemUnitPercent, Enabled: true})
	env.am.checkHostMemory(pct, "n9", db.SystemStat{Memory: 3000 << 20})
	settle()
	assert.Len(t, historyOf("System"), 2, "no total memory is known for a spoke, so a percentage cannot be judged")

	buf := cov2CaptureLog(t)
	memVirtualMemory = func() (*mem.VirtualMemoryStat, error) { return nil, errors.New("no /proc") }
	env.am.checkHostMemory(over, "", db.SystemStat{})
	env.am.checkHostMemory(pct, "", db.SystemStat{})
	assert.Equal(t, 2, strings.Count(buf.String(), "host memory: no /proc"))
	settle()
	assert.Len(t, historyOf("System"), 2, "an unreadable host is not an alert")
}

func TestCov2HostLoad_SkipsUnknownAndStaleNodes(t *testing.T) {
	env := newEngine(t)
	origStat, origID := NodeStatuses, LocalNodeID
	t.Cleanup(func() { NodeStatuses, LocalNodeID = origStat, origID })
	LocalNodeID = func() string { return "hub" }
	NodeStatuses = func() []NodeStatus { return []NodeStatus{{ID: "spoke1", Connected: true}} }
	rule := env.addRule(t, db.AlertRule{Name: "CPU", ContainerPattern: "system", MetricCpuThreshold: 90, Enabled: true})
	require.NotNil(t, rule)
	now := time.Now()
	for _, s := range []db.SystemStat{
		{NodeID: "stranger", CPU: 99, Timestamp: now},
		{NodeID: "spoke1", CPU: 99, Timestamp: now.Add(-time.Hour)},
		{NodeID: "spoke1", CPU: 97, Timestamp: now},
	} {
		require.NoError(t, db.GormDB.Create(&s).Error)
	}

	env.am.evaluateHostLoad([]*AlertRule{rule})
	eventually(t, 3*time.Second, "the spoke alert", func() bool { return len(historyOf("System")) == 1 })
	settle()
	rows := historyOf("System")
	require.Len(t, rows, 1, "a node that is not a known spoke is ignored, and so is a stale sample")
	assert.Equal(t, "spoke1", rows[0].NodeID)
	assert.Contains(t, rows[0].Details, "97.0%")

	cov2Drop(t, &db.SystemStat{})
	buf := cov2CaptureLog(t)
	env.am.evaluateHostLoad([]*AlertRule{rule})
	assert.Contains(t, buf.String(), "failed to query system stats")
}
