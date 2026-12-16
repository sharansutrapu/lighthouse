package main

import (
	"math"
)

// The posture score. A host starts at 100 and every open finding adds risk
// points: the rule's Weight (critical 20, high 10, medium 5, low 1-2). When a
// rule fires on several subjects only the first postureCountedPerRule of them
// count, so one noisy rule cannot dominate. The score is
//
//	round(100 * e^(-points / 60))
//
// so it is always between 0 and 100, never reaches 0, and removing any risk
// always raises it: 10 points (one high finding) scores 85, 20 points (one
// critical) 72, 60 points 37. Accepted and fixed findings count for nothing.
const (
	posturePointsScale    = 60.0
	postureCountedPerRule = 3
)

// postureSeverityPoints are the weights used for a finding whose rule is no
// longer registered (an older release's rule) and as the defaults for rules.
var postureSeverityPoints = map[string]int{
	postureCritical: 20,
	postureHigh:     10,
	postureMedium:   5,
	postureLow:      2,
	postureInfo:     0,
}

// postureScoreItem is one open finding as far as the score is concerned.
type postureScoreItem struct {
	RuleID   string
	Severity string
}

func postureRuleWeight(item postureScoreItem) int {
	if r := postureRuleByID(item.RuleID); r != nil {
		return r.Weight
	}
	return postureSeverityPoints[item.Severity]
}

// posturePenaltyPoints totals the risk points of a set of open findings.
func posturePenaltyPoints(items []postureScoreItem) int {
	counts := map[string]int{}
	weights := map[string]int{}
	for _, it := range items {
		counts[it.RuleID]++
		weights[it.RuleID] = postureRuleWeight(it)
	}
	total := 0
	for rule, n := range counts {
		if n > postureCountedPerRule {
			n = postureCountedPerRule
		}
		total += weights[rule] * n
	}
	return total
}

// postureScore turns open findings into a 0-100 score.
func postureScore(items []postureScoreItem) int {
	return int(math.Round(100 * math.Exp(-float64(posturePenaltyPoints(items))/posturePointsScale)))
}

// postureGrade names a score band; the UI colours them.
func postureGrade(score int) string {
	switch {
	case score >= 85:
		return "good"
	case score >= 60:
		return "fair"
	case score >= 35:
		return "poor"
	}
	return "critical"
}
