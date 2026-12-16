package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func items(ruleIDs ...string) []postureScoreItem {
	var out []postureScoreItem
	for _, id := range ruleIDs {
		sev := postureLow
		if r := postureRuleByID(id); r != nil {
			sev = r.Severity
		}
		out = append(out, postureScoreItem{RuleID: id, Severity: sev})
	}
	return out
}

func TestPostureScore_Formula(t *testing.T) {
	// score = round(100 * e^(-points/60)); weights come from the rules.
	assert.Equal(t, 100, postureScore(nil), "nothing wrong")
	assert.Equal(t, 85, postureScore(items("PH-003")), "one high finding: 10 points")
	assert.Equal(t, 72, postureScore(items("PH-001")), "one critical finding: 20 points")
	assert.Equal(t, 92, postureScore(items("PH-004")), "one medium finding: 5 points")
	assert.Equal(t, 98, postureScore(items("PH-009")), "a one-point finding")
	assert.Equal(t, 37, postureScore(items("PH-001", "PH-001", "PH-001")), "60 points")

	assert.Equal(t, 10, posturePenaltyPoints(items("PH-003")))
	assert.Equal(t, 35, posturePenaltyPoints(items("PH-001", "PH-003", "PH-004")))
}

func TestPostureScore_OneRuleCannotDominate(t *testing.T) {
	three := postureScore(items("PH-004", "PH-004", "PH-004"))
	assert.Equal(t, three, postureScore(items("PH-004", "PH-004", "PH-004", "PH-004", "PH-004", "PH-004")), "only the first three findings of a rule count")
	assert.Equal(t, 15, posturePenaltyPoints(items("PH-004", "PH-004", "PH-004", "PH-004")))
	assert.Greater(t, postureScore(items("PH-004", "PH-004", "PH-004", "PH-004", "PH-004")), 0)
}

func TestPostureScore_NeverLeavesZeroToHundredAndAlwaysMoves(t *testing.T) {
	var all []postureScoreItem
	for _, r := range postureRules {
		all = append(all, postureScoreItem{RuleID: r.ID, Severity: r.Severity}, postureScoreItem{RuleID: r.ID, Severity: r.Severity}, postureScoreItem{RuleID: r.ID, Severity: r.Severity})
	}
	prev := 100
	for i := range all {
		s := postureScore(all[:i+1])
		assert.GreaterOrEqual(t, s, 0)
		assert.LessOrEqual(t, s, prev, "adding a finding never raises the score")
		prev = s
	}
	assert.Less(t, postureScore(all), 10, "everything wrong scores very low")
	assert.GreaterOrEqual(t, postureScore(all), 0)
}

func TestPostureScore_UnknownRulesFallBackToSeverityPoints(t *testing.T) {
	retired := []postureScoreItem{{RuleID: "PH-999", Severity: postureHigh}}
	assert.Equal(t, 10, posturePenaltyPoints(retired))
	assert.Equal(t, 0, posturePenaltyPoints([]postureScoreItem{{RuleID: "PH-998", Severity: postureInfo}}))
}

func TestPostureGrade(t *testing.T) {
	for score, want := range map[int]string{100: "good", 85: "good", 84: "fair", 60: "fair", 59: "poor", 35: "poor", 34: "critical", 0: "critical"} {
		assert.Equal(t, want, postureGrade(score), "%d", score)
	}
}
