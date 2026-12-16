package db

import "sync"

var (
	extraModelsMu sync.Mutex
	extraModels   []interface{}
)

// RegisterModels adds GORM models that InitDB must auto-migrate in addition to
// the built-in ones. Feature packages call it from an init() function, so a
// feature's tables exist wherever the feature is compiled in without anyone
// having to edit InitDB.
func RegisterModels(models ...interface{}) {
	extraModelsMu.Lock()
	defer extraModelsMu.Unlock()
	extraModels = append(extraModels, models...)
}

func registeredModels() []interface{} {
	extraModelsMu.Lock()
	defer extraModelsMu.Unlock()
	return append([]interface{}(nil), extraModels...)
}

var extraAlertRuleSeeds []AlertRule

// RegisterAlertRuleSeeds lets a feature ship default alert rules for the events
// it emits. They are created on first start like the built-in defaults (only if
// no rule of that name exists) and honour the Enabled flag. Call from init().
func RegisterAlertRuleSeeds(rules ...AlertRule) {
	extraModelsMu.Lock()
	defer extraModelsMu.Unlock()
	extraAlertRuleSeeds = append(extraAlertRuleSeeds, rules...)
}

func registeredAlertRuleSeeds() []AlertRule {
	extraModelsMu.Lock()
	defer extraModelsMu.Unlock()
	return append([]AlertRule(nil), extraAlertRuleSeeds...)
}
