package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAutoNormalizeTrigger(t *testing.T) {
	tests := []struct {
		name    string
		typ     string
		in      autoTriggerParams
		want    autoTriggerParams
		wantErr string
	}{
		{"defaults are filled in", trigUnhealthyFor, autoTriggerParams{}, autoTriggerParams{Minutes: 3}, ""},
		{"a given value is kept", trigUnhealthyFor, autoTriggerParams{Minutes: 10}, autoTriggerParams{Minutes: 10}, ""},
		{"parameters of other types are dropped", trigUnhealthyFor, autoTriggerParams{Minutes: 5, Deaths: 9, Percent: 90}, autoTriggerParams{Minutes: 5}, ""},
		{"minutes too small", trigUnhealthyFor, autoTriggerParams{Minutes: -1}, autoTriggerParams{}, "minutes"},
		{"minutes beyond a day", trigNodeOffline, autoTriggerParams{Minutes: 1441}, autoTriggerParams{}, "minutes"},
		{"restart loop defaults", trigRestartLoop, autoTriggerParams{}, autoTriggerParams{Deaths: 3, WindowMinutes: 10}, ""},
		{"restart loop with one death is not a loop", trigRestartLoop, autoTriggerParams{Deaths: 1}, autoTriggerParams{}, "deaths"},
		{"restart loop with an absurd count", trigRestartLoop, autoTriggerParams{Deaths: 51}, autoTriggerParams{}, "deaths"},
		{"restart loop with a bad window", trigRestartLoop, autoTriggerParams{Deaths: 3, WindowMinutes: 5000}, autoTriggerParams{}, "window_minutes"},
		{"oom takes no parameters", trigOOM, autoTriggerParams{Minutes: 4}, autoTriggerParams{}, ""},
		{"exit_nonzero takes no parameters", trigExitNonzero, autoTriggerParams{}, autoTriggerParams{}, ""},
		{"disk default", trigDiskHigh, autoTriggerParams{}, autoTriggerParams{Percent: 85}, ""},
		{"disk limit too low to be meaningful", trigDiskHigh, autoTriggerParams{Percent: 10}, autoTriggerParams{}, "percent"},
		{"disk limit above 99", trigDiskHigh, autoTriggerParams{Percent: 100}, autoTriggerParams{}, "percent"},
		{"unknown type", "schedule", autoTriggerParams{}, autoTriggerParams{}, "unknown trigger type"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := autoNormalizeTrigger(tc.typ, tc.in)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestEvalUnhealthyFor(t *testing.T) {
	now := autoUTC(2024, 6, 1, 12, 0)
	p := autoTriggerParams{Minutes: 3}
	tests := []struct {
		name  string
		since time.Time
		want  bool
	}{
		{"not unhealthy", time.Time{}, false},
		{"just became unhealthy", now.Add(-10 * time.Second), false},
		{"two minutes 59 seconds", now.Add(-179 * time.Second), false},
		{"exactly three minutes", now.Add(-3 * time.Minute), true},
		{"an hour", now.Add(-time.Hour), true},
		{"a timestamp in the future never fires", now.Add(time.Minute), false},
	}
	for _, tc := range tests {
		got, reason := evalUnhealthyFor(p, tc.since, now)
		assert.Equal(t, tc.want, got, tc.name)
		assert.Equal(t, tc.want, reason != "", tc.name)
	}
	_, reason := evalUnhealthyFor(p, now.Add(-90*time.Minute), now)
	assert.Equal(t, "unhealthy for 1h30m", reason)
}

func TestEvalRestartLoop(t *testing.T) {
	now := autoUTC(2024, 6, 1, 12, 0)
	p := autoTriggerParams{Deaths: 3, WindowMinutes: 10}
	minutesAgo := func(m ...int) []time.Time {
		var out []time.Time
		for _, v := range m {
			out = append(out, now.Add(-time.Duration(v)*time.Minute))
		}
		return out
	}
	tests := []struct {
		name   string
		deaths []time.Time
		fire   bool
		count  int
	}{
		{"none", nil, false, 0},
		{"two is not enough", minutesAgo(1, 2), false, 2},
		{"three inside the window", minutesAgo(1, 4, 9), true, 3},
		{"the boundary minute counts", minutesAgo(0, 5, 10), true, 3},
		{"old deaths slide out of the window", minutesAgo(1, 2, 11, 30), false, 2},
		{"deaths from the future are ignored", append(minutesAgo(1, 2), now.Add(time.Minute)), false, 2},
		{"many", minutesAgo(1, 2, 3, 4, 5), true, 5},
	}
	for _, tc := range tests {
		fire, count, reason := evalRestartLoop(p, tc.deaths, now)
		assert.Equal(t, tc.fire, fire, tc.name)
		assert.Equal(t, tc.count, count, tc.name)
		assert.Equal(t, tc.fire, reason != "", tc.name)
	}
	_, _, reason := evalRestartLoop(p, minutesAgo(1, 2, 3), now)
	assert.Equal(t, "3 deaths within 10 minutes", reason)
}

func TestEvalEventTriggers(t *testing.T) {
	ok, _ := evalOOM("oom")
	assert.True(t, ok)
	for _, action := range []string{"die", "kill", "start", "", "health_status: unhealthy"} {
		ok, _ := evalOOM(action)
		assert.False(t, ok, action)
	}

	tests := []struct {
		name       string
		action     string
		code       int
		hasCode    bool
		deliberate bool
		want       bool
	}{
		{"crash", "die", 1, true, false, true},
		{"killed by a signal", "die", 137, true, false, true},
		{"clean exit", "die", 0, true, false, false},
		{"no exit code on the event", "die", 0, false, false, false},
		{"a deliberate stop", "die", 143, true, true, false},
		{"another event type", "oom", 137, true, false, false},
		{"start", "start", 1, true, false, false},
	}
	for _, tc := range tests {
		got, reason := evalExitNonzero(tc.action, tc.code, tc.hasCode, tc.deliberate)
		assert.Equal(t, tc.want, got, tc.name)
		assert.Equal(t, tc.want, reason != "", tc.name)
	}
	_, reason := evalExitNonzero("die", 2, true, false)
	assert.Equal(t, "exited with code 2", reason)
}

func TestEvalDiskHigh(t *testing.T) {
	p := autoTriggerParams{Percent: 85}
	const gb = int64(1) << 30
	tests := []struct {
		name        string
		total, used int64
		want        bool
	}{
		{"plenty of space", 100 * gb, 40 * gb, false},
		{"just below", 100 * gb, 84*gb + gb/2, false},
		{"exactly at the limit", 100 * gb, 85 * gb, true},
		{"full", 100 * gb, 100 * gb, true},
		{"unknown total", 0, 10, false},
		{"negative usage", 100 * gb, -1, false},
	}
	for _, tc := range tests {
		got, _, reason := evalDiskHigh(p, tc.total, tc.used)
		assert.Equal(t, tc.want, got, tc.name)
		assert.Equal(t, tc.want, reason != "", tc.name)
	}
	_, percent, reason := evalDiskHigh(p, 200*gb, 180*gb)
	assert.InDelta(t, 90.0, percent, 0.001)
	assert.Equal(t, "disk is 90.0% full (limit 85%)", reason)
}

func TestEvalNodeOffline(t *testing.T) {
	now := autoUTC(2024, 6, 1, 12, 0)
	p := autoTriggerParams{Minutes: 2}
	tests := []struct {
		name      string
		connected bool
		lastSeen  time.Time
		want      bool
	}{
		{"connected", true, now.Add(-time.Hour), false},
		{"never seen", false, time.Time{}, false},
		{"just dropped", false, now.Add(-30 * time.Second), false},
		{"offline for two minutes", false, now.Add(-2 * time.Minute), true},
		{"offline for a day", false, now.Add(-24 * time.Hour), true},
	}
	for _, tc := range tests {
		got, reason := evalNodeOffline(p, tc.connected, tc.lastSeen, now)
		assert.Equal(t, tc.want, got, tc.name)
		assert.Equal(t, tc.want, reason != "", tc.name)
	}
}

func TestAutoTriggerCatalogue(t *testing.T) {
	seen := map[string]bool{}
	for _, info := range autoTriggerTypes {
		assert.False(t, seen[info.Type], "duplicate "+info.Type)
		seen[info.Type] = true
		assert.Contains(t, []string{"event", "state"}, info.Kind, info.Type)
		assert.Contains(t, []string{targetContainer, targetSystem, targetNode}, info.Target, info.Type)
		_, err := autoNormalizeTrigger(info.Type, autoTriggerParams{})
		assert.NoError(t, err, "every trigger must be creatable with its defaults: "+info.Type)
	}
	for _, want := range []string{trigUnhealthyFor, trigRestartLoop, trigOOM, trigExitNonzero, trigDiskHigh, trigNodeOffline} {
		assert.True(t, seen[want], want)
	}
	assert.True(t, autoTargetsContainer(trigOOM))
	assert.False(t, autoTargetsContainer(trigDiskHigh))
	assert.False(t, autoTargetsContainer("nope"))
}
