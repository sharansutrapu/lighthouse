package alerts

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ─── Silences ────────────────────────────────────────────────────────────────

func TestSilenceMatcher_Validate(t *testing.T) {
	valid := []SilenceMatcher{
		{Container: "^web$"},
		{RuleIDs: []int64{1, 2}},
		{RuleName: "Crash.*"},
		{NodeID: "edge-1"},
		{Labels: map[string]string{"env": "prod"}},
	}
	for _, m := range valid {
		assert.NoError(t, m.Validate(), "%+v", m)
	}

	manyIDs := make([]int64, maxMatcherRuleIDs+1)
	for i := range manyIDs {
		manyIDs[i] = int64(i + 1)
	}
	tooManyLabels := map[string]string{}
	for i := 0; i < maxMatcherLabels+1; i++ {
		tooManyLabels[strings.Repeat("k", i+1)] = "v"
	}
	invalid := map[string]SilenceMatcher{
		"empty":               {},
		"bad container regex": {Container: "(unclosed"},
		"bad rule regex":      {RuleName: "[a-"},
		"huge pattern":        {Container: strings.Repeat("a", maxMatcherPattern+1)},
		"too many rule ids":   {RuleIDs: manyIDs},
		"negative rule id":    {RuleIDs: []int64{-3}},
		"empty label key":     {Labels: map[string]string{"": "v"}},
		"huge label value":    {Labels: map[string]string{"k": strings.Repeat("v", maxMatcherLabelLen+1)}},
		"too many labels":     {Labels: tooManyLabels},
		"huge node id":        {NodeID: strings.Repeat("n", 200)},
	}
	for name, m := range invalid {
		assert.ErrorIs(t, m.Validate(), ErrInvalidSilence, name)
	}
}

func TestSilenceMatcher_Matches(t *testing.T) {
	rule := &AlertRule{ID: 7, Name: "Container Crash"}
	labelCalls := 0
	labels := func() map[string]string {
		labelCalls++
		return map[string]string{"env": "prod", "tier": "web"}
	}
	match := func(m SilenceMatcher, container, node string) bool {
		c, err := m.compile()
		require.NoError(t, err)
		return c.matches(rule, container, node, labels)
	}

	assert.True(t, match(SilenceMatcher{RuleIDs: []int64{3, 7}}, "web", ""))
	assert.False(t, match(SilenceMatcher{RuleIDs: []int64{3, 4}}, "web", ""))
	assert.True(t, match(SilenceMatcher{RuleName: "^Container "}, "web", ""))
	assert.False(t, match(SilenceMatcher{RuleName: "^OOM"}, "web", ""))
	assert.True(t, match(SilenceMatcher{Container: "^web-\\d+$"}, "web-12", ""))
	assert.False(t, match(SilenceMatcher{Container: "^web-\\d+$"}, "db", ""))
	assert.True(t, match(SilenceMatcher{NodeID: "edge-1"}, "web", "edge-1"))
	assert.False(t, match(SilenceMatcher{NodeID: "edge-1"}, "web", "edge-2"))

	assert.Equal(t, 0, labelCalls, "labels are only looked up when a matcher needs them")
	assert.True(t, match(SilenceMatcher{Labels: map[string]string{"env": "prod"}}, "web", ""))
	assert.False(t, match(SilenceMatcher{Labels: map[string]string{"env": "staging"}}, "web", ""))
	assert.False(t, match(SilenceMatcher{Labels: map[string]string{"missing": "x"}}, "web", ""))

	// Every set field must match.
	assert.True(t, match(SilenceMatcher{RuleIDs: []int64{7}, Container: "^web$", Labels: map[string]string{"env": "prod"}}, "web", ""))
	assert.False(t, match(SilenceMatcher{RuleIDs: []int64{7}, Container: "^db$"}, "web", ""))
}

func TestCreateSilence_Validation(t *testing.T) {
	newEngine(t)
	now := time.Now()
	m := SilenceMatcher{Container: "^web$"}
	hour := now.Add(time.Hour)

	for name, tc := range map[string]struct {
		name       string
		matcher    SilenceMatcher
		start, end time.Time
		reason     string
	}{
		"no name":               {"", m, time.Time{}, hour, ""},
		"name too long":         {strings.Repeat("n", maxSilenceName+1), m, time.Time{}, hour, ""},
		"reason too long":       {"x", m, time.Time{}, hour, strings.Repeat("r", maxSilenceReason+1)},
		"no matcher":            {"x", SilenceMatcher{}, time.Time{}, hour, ""},
		"ends before it starts": {"x", m, now.Add(2 * time.Hour), hour, ""},
		"already over":          {"x", m, now.Add(-3 * time.Hour), now.Add(-time.Hour), ""},
		"too long":              {"x", m, time.Time{}, now.Add(MaxSilenceDuration + 24*time.Hour), ""},
	} {
		_, err := CreateSilence(tc.name, tc.matcher, tc.start, tc.end, tc.reason, "admin", 1, now)
		assert.ErrorIs(t, err, ErrInvalidSilence, name)
	}

	s, err := CreateSilence("  Planned upgrade ", m, time.Time{}, hour, " db migration ", "admin", 1, now)
	require.NoError(t, err)
	assert.Equal(t, "Planned upgrade", s.Name)
	assert.Equal(t, "db migration", s.Reason)
	assert.Equal(t, "^web$", s.Matcher.Container)

	// A start far in the past is clamped to now instead of silencing history.
	s2, err := CreateSilence("old start", m, now.Add(-48*time.Hour), hour, "", "admin", 1, now)
	require.NoError(t, err)
	assert.WithinDuration(t, now, s2.StartsAt, time.Second)

	listed, err := ListSilences("active", 10, now)
	require.NoError(t, err)
	require.Len(t, listed, 2)
	assert.Equal(t, "^web$", listed[0].Matcher.Container, "stored matchers come back parsed")
}

func TestSilence_MutesMatchingAlertsAndRecordsThemAsSuppressed(t *testing.T) {
	env := newEngine(t)
	hook := newHookRecorder(t)
	setGenericWebhook(t, hook.srv.URL)
	rule := env.addRule(t, db.AlertRule{Name: "sil crash", ContainerPattern: "^sil-.*", EventTypes: "die", EnableGenericWebhook: true, Enabled: true})
	s, err := CreateSilence("Planned upgrade", SilenceMatcher{RuleIDs: []int64{rule.ID}, Container: "^sil-web$"}, time.Time{}, time.Now().Add(time.Hour), "upgrading", "admin", 1, time.Now())
	require.NoError(t, err)

	env.am.processContainerEvent(dieEvent("sil-web", "1"))
	env.am.processContainerEvent(dieEvent("sil-db", "1"))

	eventually(t, 3*time.Second, "both records", func() bool {
		db1 := historyOf("sil-db")
		return len(historyOf("sil-web")) == 1 && len(db1) == 1 && db1[0].DeliveryStatus != ""
	})
	muted := historyOf("sil-web")[0]
	assert.Equal(t, "suppressed (silence #"+strconv.FormatUint(uint64(s.ID), 10)+": Planned upgrade)", muted.DeliveryStatus)
	require.NotNil(t, muted.SilenceID)
	assert.Equal(t, s.ID, *muted.SilenceID)
	assert.Equal(t, "None", muted.DeliveryChannel)
	assert.Empty(t, deliveriesOf(muted.ID))
	assert.Nil(t, historyOf("sil-db")[0].SilenceID)
	assert.Equal(t, 1, hook.count(), "only the container the silence does not cover was notified")

	var incidents int64
	db.GormDB.Model(&AlertIncident{}).Where("container_name = ?", "sil-web").Count(&incidents)
	assert.Zero(t, incidents, "a silenced alert does not open an incident")
}

func TestSilence_ExpiredAndPendingSilencesAreIgnoredAndPrunedLater(t *testing.T) {
	env := newEngine(t)
	env.addRule(t, db.AlertRule{Name: "sil timing", ContainerPattern: "^sil-time$", EventTypes: "die", Enabled: true})
	now := time.Now().UTC()
	for _, s := range []AlertSilence{
		{Name: "expired", MatcherJSON: `{"container":"^sil-time$"}`, StartsAt: now.Add(-2 * time.Hour), EndsAt: now.Add(-time.Hour)},
		{Name: "pending", MatcherJSON: `{"container":"^sil-time$"}`, StartsAt: now.Add(time.Hour), EndsAt: now.Add(2 * time.Hour)},
		{Name: "long gone", MatcherJSON: `{"container":"^x$"}`, StartsAt: now.Add(-200 * time.Hour), EndsAt: now.Add(-199 * time.Hour)},
	} {
		require.NoError(t, db.GormDB.Create(&s).Error)
	}

	env.am.processContainerEvent(dieEvent("sil-time", "1"))
	eventually(t, 3*time.Second, "the alert", func() bool {
		rows := historyOf("sil-time")
		return len(rows) == 1 && rows[0].DeliveryStatus != ""
	})
	assert.NotContains(t, historyOf("sil-time")[0].DeliveryStatus, "suppressed", "silences that are over or not begun do not mute")

	pruneAlertTables(time.Now())
	var names []string
	db.GormDB.Model(&AlertSilence{}).Order("name").Pluck("name", &names)
	assert.Equal(t, []string{"expired", "pending"}, names, "only silences that ended over a week ago are removed")
}

func TestSilence_LabelMatcherUsesTheLabelsOnTheEvent(t *testing.T) {
	env := newEngine(t)
	env.addRule(t, db.AlertRule{Name: "sil labels", ContainerPattern: "^sil-env-.*", EventTypes: "die", Enabled: true})
	_, err := CreateSilence("prod only", SilenceMatcher{Labels: map[string]string{"env": "prod"}}, time.Time{}, time.Now().Add(time.Hour), "", "admin", 1, time.Now())
	require.NoError(t, err)

	env.am.processContainerEvent(actionEvent("sil-env-a", "die", map[string]string{"env": "prod", "exitCode": "1"}))
	env.am.processContainerEvent(actionEvent("sil-env-b", "die", map[string]string{"env": "staging", "exitCode": "1"}))

	eventually(t, 3*time.Second, "both records", func() bool {
		a, b := historyOf("sil-env-a"), historyOf("sil-env-b")
		return len(a) == 1 && len(b) == 1 && b[0].DeliveryStatus != ""
	})
	assert.Contains(t, historyOf("sil-env-a")[0].DeliveryStatus, "suppressed")
	assert.NotContains(t, historyOf("sil-env-b")[0].DeliveryStatus, "suppressed")
}

func TestSilenceForHistory(t *testing.T) {
	newEngine(t)
	ruleID := uint(9)
	h := db.AlertHistory{RuleID: &ruleID, RuleName: "Crash", ContainerName: "web.1", NodeID: "edge-1", AlertType: "event"}
	require.NoError(t, db.GormDB.Create(&h).Error)

	s, err := SilenceForHistory(h.ID, 30, "admin", 1, time.Now())
	require.NoError(t, err)
	assert.Equal(t, []int64{9}, s.Matcher.RuleIDs)
	assert.Equal(t, `^web\.1$`, s.Matcher.Container, "the container name is matched literally")
	assert.Equal(t, "edge-1", s.Matcher.NodeID)
	assert.WithinDuration(t, time.Now().Add(30*time.Minute), s.EndsAt, 5*time.Second)

	for _, minutes := range []int{0, -5, int(MaxSilenceDuration/time.Minute) + 1} {
		_, err := SilenceForHistory(h.ID, minutes, "admin", 1, time.Now())
		assert.ErrorIs(t, err, ErrInvalidSilence, "%d minutes", minutes)
	}
	_, err = SilenceForHistory(99999, 30, "admin", 1, time.Now())
	assert.ErrorIs(t, err, ErrNotFound)
}

// ─── Incidents ───────────────────────────────────────────────────────────────

func incidentsOf(container string) []AlertIncident {
	var rows []AlertIncident
	db.GormDB.Where("container_name = ?", container).Order("id ASC").Find(&rows)
	return rows
}

func TestIncidents_AlertsForOneContainerShareAnIncidentWithATimeline(t *testing.T) {
	env := newEngine(t)
	env.addRule(t, db.AlertRule{Name: "inc crash", ContainerPattern: "^inc-.*", EventTypes: "die", CooldownSeconds: 1, Enabled: true})
	env.addRule(t, db.AlertRule{Name: "inc oom", ContainerPattern: "^inc-.*", EventTypes: "oom", Enabled: true})

	env.am.processContainerEvent(dieEvent("inc-web", "1"))
	eventually(t, 3*time.Second, "first alert", func() bool { return len(incidentsOf("inc-web")) == 1 })
	env.am.processContainerEvent(actionEvent("inc-web", "oom", nil))
	env.am.processContainerEvent(dieEvent("inc-db", "1"))

	eventually(t, 3*time.Second, "both containers", func() bool {
		w := incidentsOf("inc-web")
		return len(w) == 1 && w[0].AlertCount == 2 && len(incidentsOf("inc-db")) == 1
	})
	inc := incidentsOf("inc-web")[0]
	assert.Equal(t, IncidentOpen, inc.Status)
	assert.Equal(t, "inc crash on inc-web", inc.Title)
	assert.Equal(t, "inc-web", inc.Key)

	got, timeline, err := GetIncident(inc.ID)
	require.NoError(t, err)
	assert.Equal(t, 2, got.AlertCount)
	require.Len(t, timeline, 2)
	assert.Equal(t, "alert", timeline[0].Kind)
	assert.Equal(t, "inc crash", timeline[0].RuleName)
	assert.Equal(t, "inc oom", timeline[1].RuleName)

	for _, h := range historyOf("inc-web") {
		require.NotNil(t, h.IncidentID)
		assert.Equal(t, inc.ID, *h.IncidentID)
	}
	assert.NotEqual(t, inc.ID, incidentsOf("inc-db")[0].ID, "another container has its own incident")
}

func TestIncidents_TheWindowRolls(t *testing.T) {
	env := newEngine(t)
	IncidentWindow = 500 * time.Millisecond
	t.Cleanup(func() { IncidentWindow = 30 * time.Minute })
	env.addRule(t, db.AlertRule{Name: "inc roll", ContainerPattern: "^inc-roll$", EventTypes: "die", CooldownSeconds: 1, Enabled: true})

	env.am.processContainerEvent(dieEvent("inc-roll", "1"))
	eventually(t, 3*time.Second, "first incident", func() bool { return len(incidentsOf("inc-roll")) == 1 })
	time.Sleep(1100 * time.Millisecond) // past both the window and the rule's 1 s cooldown
	env.am.processContainerEvent(dieEvent("inc-roll", "1"))
	eventually(t, 3*time.Second, "a second incident", func() bool { return len(incidentsOf("inc-roll")) == 2 })
}

func TestIncidents_ResolveOnRecoveryAndAfterAQuietPeriod(t *testing.T) {
	env := newEngine(t)
	env.addRule(t, db.AlertRule{Name: "inc recover", ContainerPattern: "^inc-rec.*", EventTypes: "die", CooldownSeconds: 1, Enabled: true})

	env.am.processContainerEvent(dieEvent("inc-rec1", "1"))
	eventually(t, 3*time.Second, "incident opens", func() bool { return len(incidentsOf("inc-rec1")) == 1 })
	env.am.processContainerEvent(actionEvent("inc-rec1", "start", nil))
	eventually(t, 3*time.Second, "incident resolves", func() bool {
		i := incidentsOf("inc-rec1")
		return len(i) == 1 && i[0].Status == IncidentResolved
	})
	inc := incidentsOf("inc-rec1")[0]
	assert.Equal(t, "recovery", inc.ResolveReason)
	assert.Equal(t, "system", inc.ResolvedBy)
	_, timeline, _ := GetIncident(inc.ID)
	require.Len(t, timeline, 2)
	assert.Equal(t, "recovery", timeline[1].Kind)

	// No recovery ever comes for this one; the quiet period closes it.
	env.am.processContainerEvent(dieEvent("inc-rec2", "1"))
	eventually(t, 3*time.Second, "second incident opens", func() bool { return len(incidentsOf("inc-rec2")) == 1 })
	env.am.sweepIncidents(time.Now().Add(IncidentWindow / 2))
	assert.Equal(t, IncidentOpen, incidentsOf("inc-rec2")[0].Status, "not yet quiet for a whole window")
	env.am.sweepIncidents(time.Now().Add(IncidentWindow + time.Minute))
	swept := incidentsOf("inc-rec2")[0]
	assert.Equal(t, IncidentResolved, swept.Status)
	assert.Equal(t, "quiet period", swept.ResolveReason)
}

func TestIncidents_AckAndResolveAreIdempotent(t *testing.T) {
	newEngine(t)
	now := time.Now().UTC()
	inc := AlertIncident{Key: "web", Title: "t", ContainerName: "web", Status: IncidentOpen, FirstAt: now, LastAt: now, AlertCount: 1}
	require.NoError(t, db.GormDB.Create(&inc).Error)

	got, err := AckIncident(inc.ID, "alice", time.Now())
	require.NoError(t, err)
	assert.Equal(t, IncidentAcknowledged, got.Status)
	assert.Equal(t, "alice", got.AckedBy)
	require.NotNil(t, got.AckedAt)

	// A replayed request changes nothing and adds no second timeline entry.
	got, err = AckIncident(inc.ID, "mallory", time.Now())
	require.NoError(t, err)
	assert.Equal(t, "alice", got.AckedBy)
	_, timeline, _ := GetIncident(inc.ID)
	assert.Len(t, timeline, 1)

	got, err = ResolveIncident(inc.ID, "alice", time.Now())
	require.NoError(t, err)
	assert.Equal(t, IncidentResolved, got.Status)
	assert.Equal(t, "manual", got.ResolveReason)
	_, err = ResolveIncident(inc.ID, "bob", time.Now())
	require.NoError(t, err)
	_, timeline, _ = GetIncident(inc.ID)
	assert.Len(t, timeline, 2, "ack + resolve, once each")

	_, err = AckIncident(inc.ID, "alice", time.Now())
	assert.ErrorIs(t, err, ErrIncidentClosed, "a resolved incident cannot be acknowledged")

	_, err = AckIncident(424242, "alice", time.Now())
	assert.ErrorIs(t, err, ErrNotFound)
	_, _, err = GetIncident(424242)
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestListIncidents_VisibilityIsAppliedBeforeTheLimit(t *testing.T) {
	newEngine(t)
	base := time.Now().UTC()
	for i, name := range []string{"pub-1", "hidden-1", "hidden-2", "pub-2", "hidden-3"} {
		last := base.Add(time.Duration(i) * time.Minute)
		require.NoError(t, db.GormDB.Create(&AlertIncident{Key: name, Title: name, ContainerName: name, Status: IncidentOpen, FirstAt: last, LastAt: last, AlertCount: 1}).Error)
	}
	require.NoError(t, db.GormDB.Create(&AlertIncident{Key: "pub-0", Title: "old", ContainerName: "pub-0", Status: IncidentResolved, FirstAt: base, LastAt: base.Add(-time.Hour), AlertCount: 1}).Error)
	onlyPub := func(c string) bool { return strings.HasPrefix(c, "pub-") }

	names := func(q IncidentQuery) []string {
		got, err := ListIncidents(q)
		require.NoError(t, err)
		var out []string
		for _, i := range got {
			out = append(out, i.ContainerName)
		}
		return out
	}
	assert.Equal(t, []string{"pub-2", "pub-1"}, names(IncidentQuery{Status: "active", Visible: onlyPub, Limit: 10}))
	assert.Equal(t, []string{"pub-2"}, names(IncidentQuery{Status: "active", Visible: onlyPub, Limit: 1}),
		"hidden incidents are skipped, not counted against the limit")
	assert.Equal(t, []string{"pub-0"}, names(IncidentQuery{Status: IncidentResolved, Visible: onlyPub}))
	assert.Len(t, names(IncidentQuery{Status: ""}), 6)
	assert.Len(t, names(IncidentQuery{Status: "active"}), 5)
}

func TestIncidents_MaintenanceSuppressedAlertsOpenNoIncident(t *testing.T) {
	env := newEngine(t)
	env.addRule(t, db.AlertRule{Name: "inc maint", ContainerPattern: "^inc-maint$", EventTypes: "die", Enabled: true})
	MaintenanceCheck = func(string) bool { return true }

	env.am.processContainerEvent(dieEvent("inc-maint", "1"))
	eventually(t, 3*time.Second, "the suppressed record", func() bool { return len(historyOf("inc-maint")) == 1 })
	settle()
	assert.Empty(t, incidentsOf("inc-maint"))
}

func TestPruneAlertTables_RemovesWhatHistoryNoLongerBacks(t *testing.T) {
	newEngine(t)
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -400)

	keep := db.AlertHistory{RuleName: "keep", ContainerName: "keep"}
	require.NoError(t, db.GormDB.Create(&keep).Error)
	require.NoError(t, db.GormDB.Create(&AlertDelivery{HistoryID: keep.ID, Channel: "slack", Status: DeliveryDelivered, CreatedAt: now}).Error)
	require.NoError(t, db.GormDB.Create(&AlertDelivery{HistoryID: keep.ID, Channel: "slack", Status: DeliveryDelivered, CreatedAt: old}).Error)
	require.NoError(t, db.GormDB.Create(&AlertDelivery{HistoryID: 99999, Channel: "slack", Status: DeliveryDelivered, CreatedAt: now}).Error)

	stale := AlertIncident{Key: "s", ContainerName: "s", Status: IncidentResolved, FirstAt: old, LastAt: old}
	open := AlertIncident{Key: "o", ContainerName: "o", Status: IncidentOpen, FirstAt: old, LastAt: old}
	require.NoError(t, db.GormDB.Create(&stale).Error)
	require.NoError(t, db.GormDB.Create(&open).Error)
	require.NoError(t, db.GormDB.Create(&AlertIncidentEvent{IncidentID: stale.ID, Timestamp: old, Kind: "alert"}).Error)

	pruneAlertTables(now)

	assert.Len(t, deliveriesOf(keep.ID), 1, "old deliveries and those of vanished alerts go; the live one stays")
	var orphan int64
	db.GormDB.Model(&AlertDelivery{}).Where("history_id = ?", 99999).Count(&orphan)
	assert.Zero(t, orphan)
	var incidents, events int64
	db.GormDB.Model(&AlertIncident{}).Count(&incidents)
	db.GormDB.Model(&AlertIncidentEvent{}).Count(&events)
	assert.EqualValues(t, 1, incidents, "the long-resolved incident is pruned; the open one is never pruned")
	assert.Zero(t, events)
}

func TestHousekeep_SweepsTheAlertTablesOncePerInterval(t *testing.T) {
	env := newEngine(t)
	orphan := func() {
		require.NoError(t, db.GormDB.Create(&AlertDelivery{HistoryID: 424242, Channel: "slack", Status: DeliveryDelivered, CreatedAt: time.Now()}).Error)
	}
	count := func() int64 {
		var n int64
		db.GormDB.Model(&AlertDelivery{}).Count(&n)
		return n
	}

	orphan()
	env.am.housekeep()
	assert.Zero(t, count(), "the first sweep runs at once")

	orphan()
	env.am.housekeep()
	assert.EqualValues(t, 1, count(), "the next one waits for the interval: the sweep scans whole tables")

	env.am.lastPrune = time.Now().Add(-pruneInterval - time.Minute)
	env.am.housekeep()
	assert.Zero(t, count())
}
