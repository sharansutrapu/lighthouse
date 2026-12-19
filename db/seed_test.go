package db

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSeedDefaults_AlertRuleEnabledFlagsAreHonoured(t *testing.T) {
	require.NoError(t, InitDB(":memory:"))

	enabled := map[string]bool{}
	var rules []AlertRule
	require.NoError(t, GormDB.Find(&rules).Error)
	for _, r := range rules {
		enabled[r.Name] = r.Enabled
	}

	// A small core set starts on...
	for _, name := range []string{"OOM Killed", "Container Health Check Failed", "Backup Failed", "GitOps Sync Failed", "High Vulnerability Detected", "System Storage Critical"} {
		assert.True(t, enabled[name], "%s should start enabled", name)
	}
	// ...and the noisy or overlapping ones start off (they used to be stored enabled).
	for _, name := range []string{"Container Stopped", "Container Killed", "System Audit Event", "Authentication Failed", "Container Crash", "Container Flapping / CrashLoop", "Container Restart Loop"} {
		assert.False(t, enabled[name], "%s should start disabled", name)
	}
}

func TestSeedDefaults_RoleTemplates(t *testing.T) {
	require.NoError(t, InitDB(":memory:"))

	var admin, observer RoleTemplate
	require.NoError(t, GormDB.Where("name = ?", "Full Admin").First(&admin).Error)
	require.NoError(t, GormDB.Where("name = ?", "Read-Only Observer").First(&observer).Error)

	for name, granted := range map[string]bool{
		"start": admin.CanStart, "stop": admin.CanStop, "restart": admin.CanRestart, "delete": admin.CanDelete, "shell": admin.CanShell,
		"health": admin.CanViewSystemHealth, "scans": admin.CanRunScans, "deploy create": admin.CanCreateDeployments,
		"deploy edit": admin.CanEditDeployments, "deploy delete": admin.CanDeleteDeployments,
	} {
		assert.True(t, granted, "Full Admin must be able to %s", name)
	}
	assert.False(t, admin.IsRestrictedAccess, "the column default must not turn an unrestricted template into a restricted one")
	assert.False(t, observer.IsRestrictedAccess)
	assert.False(t, observer.CanStart || observer.CanStop || observer.CanRestart || observer.CanDelete || observer.CanShell ||
		observer.CanCreateDeployments || observer.CanEditDeployments || observer.CanDeleteDeployments || observer.CanRunScans)
}

func TestRegisterAlertRuleSeeds_FeaturesShipTheirOwnDefaults(t *testing.T) {
	prev := extraAlertRuleSeeds
	t.Cleanup(func() { extraAlertRuleSeeds = prev })
	RegisterAlertRuleSeeds(
		AlertRule{Name: "Feature On", ContainerPattern: "system", EventTypes: "feature_event", Enabled: true},
		AlertRule{Name: "Feature Off", ContainerPattern: "system", EventTypes: "feature_other", Enabled: false},
	)
	require.NoError(t, InitDB(":memory:"))

	var on, off AlertRule
	require.NoError(t, GormDB.Where("name = ?", "Feature On").First(&on).Error)
	require.NoError(t, GormDB.Where("name = ?", "Feature Off").First(&off).Error)
	assert.True(t, on.Enabled)
	assert.False(t, off.Enabled)

	// Seeding twice must not duplicate or flip anything.
	seedDefaults()
	var count int64
	GormDB.Model(&AlertRule{}).Where("name IN ?", []string{"Feature On", "Feature Off"}).Count(&count)
	assert.EqualValues(t, 2, count)
}
