package db

import (
	"log"
	"strings"
)

// Units of AlertRule.MetricMemThreshold.
const (
	MemUnitPercent = "percent"
	MemUnitMB      = "mb"
)

// Values of AlertRule.ExitCodeFilter. "any" is also what an empty value means.
const (
	ExitCodeAny     = "any"
	ExitCodeNonzero = "nonzero"
)

// IsSystemPattern reports whether a rule's container pattern names the host
// itself ("system") instead of containers.
func IsSystemPattern(pattern string) bool {
	p := strings.TrimSpace(pattern)
	p = strings.TrimPrefix(p, "^")
	p = strings.TrimSuffix(p, "$")
	return p == "system"
}

// ClassifyMemUnit decides what a memory threshold meant before rules had an
// explicit unit: host rules are percentages, a container rule above 100 can only
// be megabytes, and anything else was read as a percentage.
func ClassifyMemUnit(containerPattern string, threshold int64) string {
	if IsSystemPattern(containerPattern) {
		return MemUnitPercent
	}
	if threshold > 100 {
		return MemUnitMB
	}
	return MemUnitPercent
}

// migrateAlertRules brings rules written by older versions up to date. It only
// touches rows that still lack the new values, so a unit chosen by an admin is
// never overwritten and running it on every start is harmless.
func migrateAlertRules() {
	var legacy []AlertRule
	if err := GormDB.Select("id", "container_pattern", "metric_mem_threshold").
		Where("metric_mem_unit = ?", "").Find(&legacy).Error; err != nil {
		log.Printf("[DB] alert rule unit migration: %v", err)
		return
	}
	for _, r := range legacy {
		unit := ClassifyMemUnit(r.ContainerPattern, r.MetricMemThreshold)
		if err := GormDB.Model(&AlertRule{}).Where("id = ?", r.ID).Update("metric_mem_unit", unit).Error; err != nil {
			log.Printf("[DB] alert rule %d unit migration: %v", r.ID, err)
		}
	}
}
