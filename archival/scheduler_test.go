package archival

import (
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func resetSchedulerState() {
	schedMu.Lock()
	defer schedMu.Unlock()
	if scheduler != nil {
		scheduler.Stop()
	}
	scheduler = nil
	currentEntryID = 0
}

// B-01: main used to call ReloadSchedule without InitScheduler, so enabling
// archival with a cron expression dereferenced a nil scheduler.
func TestReloadSchedule_WorksWithoutInitScheduler(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cron      string
		scheduled bool
	}{
		{"five-field cron as the UI documents it", "0 * * * *", true},
		{"six-field cron with seconds", "*/30 * * * * *", true},
		{"descriptor", "@hourly", true},
		{"invalid expression is rejected, not fatal", "not a cron", false},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, db.InitDB(":memory:"))
			require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).
				Updates(map[string]interface{}{"archival_enabled": true, "archival_cron": tc.cron}).Error)
			resetSchedulerState()
			t.Cleanup(resetSchedulerState)

			assert.NotPanics(t, ReloadSchedule)
			assert.Equal(t, tc.scheduled, currentEntryID != 0)
		})
	}
}

func TestLoadLastArchivalTime_ResumesFromPersistedWindow(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))

	before := time.Now()
	assert.WithinDuration(t, before.Add(-time.Hour), loadLastArchivalTime(), 5*time.Second, "first run defaults to the last hour")

	last := time.Now().Add(-6 * time.Hour).Truncate(time.Second)
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Update("archival_last_run", last).Error)
	assert.WithinDuration(t, last, loadLastArchivalTime(), time.Second, "a restart must resume from the last archived window")
}
