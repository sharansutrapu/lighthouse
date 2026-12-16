package db

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigrateAlertRules_ClassifiesLegacyMemoryUnits(t *testing.T) {
	require.NoError(t, InitDB(":memory:"))

	// Rows as an older version stored them: a threshold and no unit.
	legacy := []AlertRule{
		{Name: "legacy container mb", ContainerPattern: ".*", MetricMemThreshold: 512},
		{Name: "legacy container percent", ContainerPattern: "^web$", MetricMemThreshold: 80},
		{Name: "legacy edge 100", ContainerPattern: ".*", MetricMemThreshold: 100},
		{Name: "legacy edge 101", ContainerPattern: ".*", MetricMemThreshold: 101},
		{Name: "legacy system", ContainerPattern: "system", MetricMemThreshold: 512},
		{Name: "legacy anchored system", ContainerPattern: "^system$", MetricMemThreshold: 90},
		{Name: "legacy no threshold", ContainerPattern: ".*"},
	}
	for i := range legacy {
		require.NoError(t, GormDB.Create(&legacy[i]).Error)
	}
	// A unit an admin chose must survive the migration, whatever the number.
	chosen := AlertRule{Name: "explicit mb", ContainerPattern: ".*", MetricMemThreshold: 50, MetricMemUnit: MemUnitMB}
	require.NoError(t, GormDB.Create(&chosen).Error)

	migrateAlertRules()
	migrateAlertRules() // safe to repeat on every start

	unit := func(name string) string {
		var r AlertRule
		require.NoError(t, GormDB.Where("name = ?", name).First(&r).Error)
		return r.MetricMemUnit
	}
	assert.Equal(t, MemUnitMB, unit("legacy container mb"))
	assert.Equal(t, MemUnitPercent, unit("legacy container percent"))
	assert.Equal(t, MemUnitPercent, unit("legacy edge 100"))
	assert.Equal(t, MemUnitMB, unit("legacy edge 101"))
	assert.Equal(t, MemUnitPercent, unit("legacy system"), "host rules are always percentages")
	assert.Equal(t, MemUnitPercent, unit("legacy anchored system"))
	assert.Equal(t, MemUnitPercent, unit("legacy no threshold"))
	assert.Equal(t, MemUnitMB, unit("explicit mb"))
}

func TestSeedDefaults_CrashRulesIgnoreCleanExitsAndMemoryUnitsAreExplicit(t *testing.T) {
	require.NoError(t, InitDB(":memory:"))

	byName := map[string]AlertRule{}
	var rules []AlertRule
	require.NoError(t, GormDB.Find(&rules).Error)
	for _, r := range rules {
		byName[r.Name] = r
		assert.NotEmpty(t, r.MetricMemUnit, "%s should have an explicit memory unit after seeding", r.Name)
	}

	for _, name := range []string{"Container Crash", "Container Restart Loop", "Container Flapping / CrashLoop"} {
		assert.Equal(t, ExitCodeNonzero, byName[name].ExitCodeFilter, name)
		assert.False(t, byName[name].Enabled, "%s keeps its Enabled flag", name)
	}
	assert.Empty(t, byName["OOM Killed"].ExitCodeFilter)
	assert.Equal(t, MemUnitMB, byName["Container High Memory"].MetricMemUnit)
	assert.EqualValues(t, 1024, byName["Container High Memory"].MetricMemThreshold)
	assert.Equal(t, MemUnitPercent, byName["System High Memory"].MetricMemUnit)
}

func TestIsSystemPattern(t *testing.T) {
	for pattern, want := range map[string]bool{
		"system": true, "^system$": true, " system ": true, "^system": true,
		".*": false, "systemd": false, "sys.*": false, "^web$": false, "": false,
	} {
		assert.Equal(t, want, IsSystemPattern(pattern), pattern)
	}
}
