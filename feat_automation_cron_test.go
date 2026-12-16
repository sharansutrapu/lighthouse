package main

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func autoUTC(year int, month time.Month, day, hour, min int) time.Time {
	return time.Date(year, month, day, hour, min, 0, 0, time.UTC)
}

func autoMustZone(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := cronLoadZone(name)
	require.NoError(t, err)
	return loc
}

func autoNextRun(t *testing.T, expr, zone string, after time.Time) time.Time {
	t.Helper()
	c, err := parseCronExpr(expr)
	require.NoError(t, err)
	return c.next(after, autoMustZone(t, zone)).UTC()
}

func TestParseCronExpr(t *testing.T) {
	valid := []string{"* * * * *", "*/5 * * * *", "0 3 * * 1-5", "@hourly", "@daily", "@weekly", "0 0 1 jan *", "30 2 * * mon", "  0 0 * * *  "}
	for _, expr := range valid {
		_, err := parseCronExpr(expr)
		assert.NoError(t, err, expr)
	}

	invalid := map[string]string{
		"":                                     "required",
		"* * * *":                              "expected exactly 5 fields",
		"* * * * * *":                          "expected exactly 5 fields",
		"61 * * * *":                           "above maximum",
		"0 0 * * 7":                            "above maximum",
		"*/0 * * * *":                          "step",
		"@every 5m":                            "@every",
		"@reboot":                              "unrecognized descriptor",
		"CRON_TZ=Europe/Paris 0 1 * * *":       "time zone",
		"TZ=UTC * * * * *":                     "time zone",
		strings.Repeat("1,", 80) + "1 * * * *": "longer than",
	}
	for expr, want := range invalid {
		_, err := parseCronExpr(expr)
		require.Error(t, err, expr)
		assert.Contains(t, err.Error(), want, expr)
	}
}

func TestLoadTimezone(t *testing.T) {
	loc, err := cronLoadZone("")
	require.NoError(t, err)
	assert.Equal(t, time.UTC, loc)

	for _, ok := range []string{"UTC", "America/New_York", "Europe/Paris", "Asia/Kolkata", "America/Argentina/Buenos_Aires", "Etc/GMT+5"} {
		_, err := cronLoadZone(ok)
		assert.NoError(t, err, ok)
	}
	for _, bad := range []string{"Local", "local", "../etc/passwd", "/etc/localtime", "Mars/Olympus", "America\\New_York", strings.Repeat("a", 80), "UTC; rm -rf /"} {
		_, err := cronLoadZone(bad)
		assert.Error(t, err, bad)
	}
}

func TestCronNext_PlainSchedules(t *testing.T) {
	tests := []struct {
		name  string
		expr  string
		zone  string
		after time.Time
		want  time.Time
	}{
		{"every minute rounds up to the next minute", "* * * * *", "UTC", time.Date(2024, 6, 1, 12, 0, 30, 500, time.UTC), autoUTC(2024, 6, 1, 12, 1)},
		{"strictly after the instant itself", "0 12 * * *", "UTC", autoUTC(2024, 6, 1, 12, 0), autoUTC(2024, 6, 2, 12, 0)},
		{"weekday schedule skips the weekend", "0 9 * * 1-5", "UTC", autoUTC(2024, 6, 1, 0, 0), autoUTC(2024, 6, 3, 9, 0)},
		{"descriptor", "@daily", "UTC", autoUTC(2024, 6, 1, 12, 0), autoUTC(2024, 6, 2, 0, 0)},
		{"zone without daylight saving", "30 2 * * *", "Asia/Kolkata", autoUTC(2024, 6, 1, 0, 0), autoUTC(2024, 6, 1, 21, 0)},
		{"zone ahead of UTC crosses the UTC date", "0 1 * * *", "Pacific/Auckland", autoUTC(2024, 7, 10, 0, 0), autoUTC(2024, 7, 10, 13, 0)},
		{"day of month and weekday are alternatives", "0 0 13 * 5", "UTC", autoUTC(2024, 9, 1, 0, 0), autoUTC(2024, 9, 6, 0, 0)},
		{"leap day", "0 0 29 2 *", "UTC", autoUTC(2024, 3, 1, 0, 0), autoUTC(2028, 2, 29, 0, 0)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, autoNextRun(t, tc.expr, tc.zone, tc.after))
		})
	}
}

func TestCronNext_NeverFires(t *testing.T) {
	c, err := parseCronExpr("0 0 30 2 *")
	require.NoError(t, err)
	assert.True(t, c.next(autoUTC(2024, 1, 1, 0, 0), time.UTC).IsZero())

	_, err = cronUpcoming("0 0 30 2 *", "UTC", autoUTC(2024, 1, 1, 0, 0), 5)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "never fires")
}

// New York: clocks jumped from 02:00 to 03:00 EST->EDT at 07:00 UTC on 2024-03-10.
func TestCronNext_SpringForwardGap(t *testing.T) {
	ny := "America/New_York"

	t.Run("a daily job inside the skipped hour runs right after the jump, once", func(t *testing.T) {
		first := autoNextRun(t, "30 2 * * *", ny, autoUTC(2024, 3, 9, 12, 0))
		assert.Equal(t, autoUTC(2024, 3, 10, 7, 0), first, "02:30 does not exist; run at 03:00 EDT")
		second := autoNextRun(t, "30 2 * * *", ny, first)
		assert.Equal(t, autoUTC(2024, 3, 11, 6, 30), second, "back to 02:30 EDT the next day, no extra run")
	})

	t.Run("several skipped times collapse into one run", func(t *testing.T) {
		c, err := parseCronExpr("*/15 2 * * *")
		require.NoError(t, err)
		loc := autoMustZone(t, ny)
		first := c.next(autoUTC(2024, 3, 10, 6, 0), loc).UTC()
		assert.Equal(t, autoUTC(2024, 3, 10, 7, 0), first)
		assert.Equal(t, autoUTC(2024, 3, 11, 6, 0), c.next(first, loc).UTC(), "02:15, 02:30 and 02:45 must not run after 03:00")
	})

	t.Run("a job at 03:00 is unaffected and not duplicated by the jump", func(t *testing.T) {
		first := autoNextRun(t, "0 3 * * *", ny, autoUTC(2024, 3, 9, 12, 0))
		assert.Equal(t, autoUTC(2024, 3, 10, 7, 0), first)
		assert.Equal(t, autoUTC(2024, 3, 11, 7, 0), autoNextRun(t, "0 3 * * *", ny, first))
	})

	t.Run("a job before the gap keeps its time", func(t *testing.T) {
		assert.Equal(t, autoUTC(2024, 3, 10, 6, 30), autoNextRun(t, "30 1 * * *", ny, autoUTC(2024, 3, 9, 12, 0)))
	})

	t.Run("an hourly job skips the hour that does not exist", func(t *testing.T) {
		c, err := parseCronExpr("0 * * * *")
		require.NoError(t, err)
		loc := autoMustZone(t, ny)
		var got []time.Time
		cursor := autoUTC(2024, 3, 10, 5, 30)
		for i := 0; i < 3; i++ {
			cursor = c.next(cursor, loc)
			got = append(got, cursor.UTC())
		}
		assert.Equal(t, []time.Time{autoUTC(2024, 3, 10, 6, 0), autoUTC(2024, 3, 10, 7, 0), autoUTC(2024, 3, 10, 8, 0)}, got)
	})

	t.Run("southern hemisphere", func(t *testing.T) {
		got := autoNextRun(t, "30 2 * * *", "Australia/Sydney", autoUTC(2024, 10, 4, 20, 0))
		assert.Equal(t, autoUTC(2024, 10, 5, 16, 0), got, "03:00 AEDT, the first instant after the jump")
	})
}

// New York: clocks fell back from 02:00 EDT to 01:00 EST at 06:00 UTC on 2024-11-03.
func TestCronNext_FallBackRepeat(t *testing.T) {
	ny := "America/New_York"

	t.Run("a daily job in the repeated hour runs once, in the first pass", func(t *testing.T) {
		first := autoNextRun(t, "30 1 * * *", ny, autoUTC(2024, 11, 2, 12, 0))
		assert.Equal(t, autoUTC(2024, 11, 3, 5, 30), first, "01:30 EDT")
		second := autoNextRun(t, "30 1 * * *", ny, first)
		assert.Equal(t, autoUTC(2024, 11, 4, 6, 30), second, "01:30 EST on the 4th, not 06:30 UTC on the 3rd")
	})

	t.Run("restarting inside the second pass does not run the job again", func(t *testing.T) {
		got := autoNextRun(t, "30 1 * * *", ny, autoUTC(2024, 11, 3, 6, 10)) // 01:10 EST
		assert.Equal(t, autoUTC(2024, 11, 4, 6, 30), got)
	})

	t.Run("skipping the whole second pass stays cheap", func(t *testing.T) {
		got := autoNextRun(t, "*/1 1 * * *", ny, autoUTC(2024, 11, 3, 6, 10))
		assert.Equal(t, autoUTC(2024, 11, 4, 6, 0), got)
	})

	t.Run("a job after the repeated hour is unaffected", func(t *testing.T) {
		assert.Equal(t, autoUTC(2024, 11, 3, 7, 0), autoNextRun(t, "0 2 * * *", ny, autoUTC(2024, 11, 2, 12, 0)), "02:00 EST")
	})

	t.Run("an every-30-minutes job runs in both passes", func(t *testing.T) {
		c, err := parseCronExpr("*/30 * * * *")
		require.NoError(t, err)
		loc := autoMustZone(t, ny)
		var got []time.Time
		cursor := autoUTC(2024, 11, 3, 4, 45)
		for i := 0; i < 5; i++ {
			cursor = c.next(cursor, loc)
			got = append(got, cursor.UTC())
		}
		assert.Equal(t, []time.Time{
			autoUTC(2024, 11, 3, 5, 0), autoUTC(2024, 11, 3, 5, 30), // 01:00 and 01:30 EDT
			autoUTC(2024, 11, 3, 6, 0), autoUTC(2024, 11, 3, 6, 30), // 01:00 and 01:30 EST
			autoUTC(2024, 11, 3, 7, 0),
		}, got)
	})

	t.Run("southern hemisphere", func(t *testing.T) {
		first := autoNextRun(t, "30 2 * * *", "Australia/Sydney", autoUTC(2024, 4, 5, 20, 0))
		assert.Equal(t, autoUTC(2024, 4, 6, 15, 30), first, "02:30 AEDT")
		assert.Equal(t, autoUTC(2024, 4, 7, 16, 30), autoNextRun(t, "30 2 * * *", "Australia/Sydney", first), "02:30 AEST the next day")
	})
}

func TestUpcomingRuns_AcrossAClockChange(t *testing.T) {
	runs, err := cronUpcoming("30 2 * * *", "America/New_York", autoUTC(2024, 3, 8, 0, 0), 5)
	require.NoError(t, err)
	var got []time.Time
	for _, r := range runs {
		got = append(got, r.UTC())
	}
	assert.Equal(t, []time.Time{
		autoUTC(2024, 3, 8, 7, 30), autoUTC(2024, 3, 9, 7, 30), autoUTC(2024, 3, 10, 7, 0), autoUTC(2024, 3, 11, 6, 30), autoUTC(2024, 3, 12, 6, 30),
	}, got)
	assert.Equal(t, "America/New_York", runs[0].Location().String(), "results are expressed in the schedule's own zone")
	assert.Equal(t, 3, runs[2].Hour(), "03:00 EDT on the day of the jump")

	_, err = cronUpcoming("30 2 * * *", "Nowhere/Land", time.Now(), 3)
	assert.Error(t, err)
}

func TestDescribeCron(t *testing.T) {
	tests := map[string]string{
		"* * * * *":       "Every minute",
		"*/5 * * * *":     "Every 5 minutes",
		"0,30 * * * *":    "Every 30 minutes",
		"0 * * * *":       "Every hour, on the hour",
		"15 * * * *":      "Every hour at minute 15",
		"5,35 * * * *":    "Every hour at minutes 5 and 35",
		"30 2 * * *":      "At 02:30 every day",
		"0 0,12 * * *":    "At 00:00 and 12:00 every day",
		"0 9 * * 1-5":     "At 09:00 on Monday through Friday",
		"0 9 * * 1,3,5":   "At 09:00 on Monday, Wednesday and Friday",
		"0 9 * * 6,0":     "At 09:00 on Saturday and Sunday",
		"0 0 1 * *":       "At 00:00 on day 1 of the month",
		"0 0 1,15 * *":    "At 00:00 on days 1 and 15 of the month",
		"0 0 1 */3 *":     "At 00:00 on day 1 of the month in January, April, July and October",
		"0 0 13 * 5":      "At 00:00 on day 13 of the month and on Friday",
		"*/15 9-17 * * *": "Every 15 minutes between 09:00 and 17:59",
		"* 9-17 * * *":    "Every minute between 09:00 and 17:59",
		"0 9-17 * * *":    "At minute 0 between 09:00 and 17:59 every day",
		"0 */2 * * *":     "Every 2 hours, on the hour",
		"@weekly":         "At 00:00 on Sunday",
		"@monthly":        "At 00:00 on day 1 of the month",
		"@daily":          "At 00:00 every day",
		"@hourly":         "Every hour, on the hour",
		"0 0 * * 0-6":     "At 00:00 every day",
		"bogus":           "",
	}
	for expr, want := range tests {
		assert.Equal(t, want, describeCron(expr), expr)
	}
}
