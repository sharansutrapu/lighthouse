package main

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

func seedCrashReports(t *testing.T, node, name string, ages ...time.Duration) []uint {
	t.Helper()
	ids := make([]uint, 0, len(ages))
	for _, age := range ages {
		r := CrashReport{NodeID: node, ContainerName: name, ContainerID: "id-" + name, Reason: crashReasonExit, CreatedAt: time.Now().Add(-age)}
		require.NoError(t, db.GormDB.Create(&r).Error)
		ids = append(ids, r.ID)
	}
	return ids
}

func remainingIDs(t *testing.T, node, name string) []uint {
	t.Helper()
	var ids []uint
	require.NoError(t, db.GormDB.Model(&CrashReport{}).Where("node_id = ? AND container_name = ?", node, name).Order("id asc").Pluck("id", &ids).Error)
	return ids
}

func TestCrashRetention_SettingsDefaultsAndClamping(t *testing.T) {
	crashTestDB(t)
	days, per := crashRetention()
	assert.Equal(t, 30, days)
	assert.Equal(t, 50, per)
	assert.Equal(t, 5000, crashMaxTotalReports)

	require.NoError(t, SetFeatureSetting(crashSettingRetentionDays, "7"))
	require.NoError(t, SetFeatureSetting(crashSettingMaxPerContainer, "3"))
	days, per = crashRetention()
	assert.Equal(t, 7, days)
	assert.Equal(t, 3, per)

	for raw, want := range map[string]int{"abc": crashDefaultRetentionDays, "0": 1, "-5": 1, "99999": 3650} {
		require.NoError(t, SetFeatureSetting(crashSettingRetentionDays, raw))
		days, _ = crashRetention()
		assert.Equal(t, want, days, "retention_days=%q", raw)
	}
	for raw, want := range map[string]int{"": crashDefaultMaxPerContainer, "0": 1, "-1": 1, "100000": 1000} {
		require.NoError(t, SetFeatureSetting(crashSettingMaxPerContainer, raw))
		_, per = crashRetention()
		assert.Equal(t, want, per, "max_per_container=%q", raw)
	}
}

func TestPruneCrashReports_ByAge(t *testing.T) {
	crashTestDB(t)
	day := 24 * time.Hour
	ids := seedCrashReports(t, "n", "web", 31*day, 29*day, time.Hour)

	assert.EqualValues(t, 1, pruneCrashReports(time.Now()))
	assert.Equal(t, ids[1:], remainingIDs(t, "n", "web"), "only the report older than 30 days goes")

	require.NoError(t, SetFeatureSetting(crashSettingRetentionDays, "7"))
	assert.EqualValues(t, 1, pruneCrashReports(time.Now()))
	assert.Equal(t, ids[2:], remainingIDs(t, "n", "web"), "the age limit is configurable")

	assert.Zero(t, pruneCrashReports(time.Now()), "nothing left to prune")
}

func TestPruneCrashReports_PerContainerCap(t *testing.T) {
	crashTestDB(t)
	require.NoError(t, SetFeatureSetting(crashSettingMaxPerContainer, "3"))
	hour := time.Hour
	a := seedCrashReports(t, "n1", "a", 6*hour, 5*hour, 4*hour, 3*hour, 2*hour, hour)
	b := seedCrashReports(t, "n1", "b", 2*hour, hour)
	other := seedCrashReports(t, "n2", "a", 6*hour, 5*hour, 4*hour, 3*hour)

	assert.EqualValues(t, 3+0+1, pruneCrashReports(time.Now()))
	assert.Equal(t, a[3:], remainingIDs(t, "n1", "a"), "the newest three of the container are kept")
	assert.Equal(t, b, remainingIDs(t, "n1", "b"), "containers under the cap are untouched")
	assert.Equal(t, other[1:], remainingIDs(t, "n2", "a"), "the same name on another node is capped on its own")
}

func TestPruneCrashReports_GlobalCap(t *testing.T) {
	crashTestDB(t)
	rows := make([]CrashReport, 0, crashMaxTotalReports+25)
	for i := 0; i < crashMaxTotalReports+25; i++ {
		rows = append(rows, CrashReport{NodeID: "n", ContainerName: fmt.Sprintf("c%05d", i), Reason: crashReasonExit, CreatedAt: time.Now()})
	}
	require.NoError(t, db.GormDB.CreateInBatches(&rows, 200).Error)

	assert.EqualValues(t, 25, pruneCrashReports(time.Now()))
	var total int64
	require.NoError(t, db.GormDB.Model(&CrashReport{}).Count(&total).Error)
	assert.EqualValues(t, crashMaxTotalReports, total)
	assert.Zero(t, countReports(t, "c00000"), "the oldest are the ones that go")
	assert.EqualValues(t, 1, countReports(t, fmt.Sprintf("c%05d", crashMaxTotalReports+24)))
}

func TestPruneCrashTotal_KeepsTheNewest(t *testing.T) {
	crashTestDB(t)
	ids := seedCrashReports(t, "n", "a", 9*time.Hour, 8*time.Hour, 7*time.Hour, 6*time.Hour, 5*time.Hour, 4*time.Hour)
	assert.EqualValues(t, 3, pruneCrashTotal(3))
	assert.Equal(t, ids[3:], remainingIDs(t, "n", "a"))
	assert.Zero(t, pruneCrashTotal(3))
	assert.Zero(t, pruneCrashTotal(100), "under the cap nothing happens")
}

func TestCrashEnforceRetention_TrimsTheContainerRightAway(t *testing.T) {
	crashTestDB(t)
	require.NoError(t, SetFeatureSetting(crashSettingMaxPerContainer, "2"))
	ids := seedCrashReports(t, "n", "web", 3*time.Hour, 2*time.Hour, time.Hour)
	other := seedCrashReports(t, "n", "db", 3*time.Hour, 2*time.Hour, time.Hour)

	crashEnforceRetention("n", "web")
	assert.Equal(t, ids[1:], remainingIDs(t, "n", "web"))
	assert.Equal(t, other, remainingIDs(t, "n", "db"), "only the container that just crashed is trimmed")
}

func TestCrashWorker_LoopCountKeepsCountingPastTheRetentionCap(t *testing.T) {
	crashTestDB(t)
	require.NoError(t, SetFeatureSetting(crashSettingMaxPerContainer, "5"))
	docker := workerDocker(t, "c-web")
	w, _ := newTestCrashWorker(docker.client())

	for i := 0; i < 25; i++ {
		w.process(context.Background(), exitDeath("c-web", "web", time.Now(), 1))
	}
	assert.EqualValues(t, 5, countReports(t, "web"), "retention keeps the newest five")
	var newest CrashReport
	require.NoError(t, db.GormDB.Order("id desc").First(&newest).Error)
	assert.Equal(t, 25, newest.LoopCount, "trimmed reports still count towards the crash loop")
	assert.Equal(t, 3, docker.logCalls(), "logs were fetched for crashes 1, 10 and 20 only")
}

func TestCrashWorker_LoopCountSurvivesARestartThroughTheStoredReports(t *testing.T) {
	crashTestDB(t)
	for i := 0; i < 7; i++ {
		require.NoError(t, db.GormDB.Create(&CrashReport{NodeID: "node-a", ContainerName: "web", Reason: crashReasonExit, CreatedAt: time.Now().Add(-time.Duration(i+1) * time.Minute)}).Error)
	}
	w, _ := newTestCrashWorker(nil) // a fresh worker remembers nothing
	assert.Equal(t, 8, w.loopCount("node-a", "web", time.Now()))
	assert.Equal(t, 8, w.loopCount("node-a", "web", time.Now().Add(time.Second)), "and then counts on its own, never below the stored count")
	assert.Equal(t, 1, w.loopCount("node-a", "db", time.Now()), "other containers are separate")
	assert.Equal(t, 1, w.loopCount("node-b", "web", time.Now()), "so are other nodes")
}

func TestCrashWorker_LoopHistoryIsBoundedAndPruned(t *testing.T) {
	crashTestDB(t)
	w, _ := newTestCrashWorker(nil)
	start := time.Now()
	w.loops["n/web"] = make([]time.Time, crashMaxLoopHistory)
	for i := range w.loops["n/web"] {
		w.loops["n/web"][i] = start
	}
	assert.Equal(t, crashMaxLoopHistory, w.loopCount("n", "web", start.Add(time.Second)))
	assert.Len(t, w.loops["n/web"], crashMaxLoopHistory, "the history never grows past its bound")

	w.loopCount("n", "old", start.Add(-time.Hour))
	w.pruneLoops(start.Add(time.Minute))
	assert.NotContains(t, w.loops, "n/old", "containers quiet for longer than the window are forgotten")
	assert.Contains(t, w.loops, "n/web")

	w.pruneLoops(start.Add(time.Hour))
	assert.Empty(t, w.loops)
}

func TestCrashWorker_NewReportsRespectThePerContainerCap(t *testing.T) {
	crashTestDB(t)
	require.NoError(t, SetFeatureSetting(crashSettingMaxPerContainer, "2"))
	docker := workerDocker(t, "c-web")
	w, _ := newTestCrashWorker(docker.client())

	for i := 0; i < 4; i++ {
		d := exitDeath("c-web", "web", time.Now(), 1)
		w.process(context.Background(), d)
	}
	assert.EqualValues(t, 2, countReports(t, "web"))
	var newest CrashReport
	require.NoError(t, db.GormDB.Order("id desc").First(&newest).Error)
	assert.Equal(t, 4, newest.LoopCount, "the newest report survived")
}
