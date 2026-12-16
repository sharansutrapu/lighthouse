package main

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	_ "time/tzdata" // the runtime image ships no /usr/share/zoneinfo, so bundle the zone database

	"github.com/robfig/cron/v3"
)

// Cron helpers shared by schedules and recurring maintenance windows.
//
// Expressions are the classic five fields (minute hour day-of-month month
// day-of-week) or one of the @hourly/@daily/... descriptors, always evaluated in
// an explicit IANA time zone that is stored next to the expression. "TZ=" and
// "CRON_TZ=" prefixes and "@every" are refused: the first would let the
// expression and the zone field disagree, the second is not wall-clock time.
//
// Daylight-saving changes follow the convention of Vixie cron:
//   - A job that runs in every hour of the day (for example "*/10 * * * *")
//     follows elapsed time: it runs in both passes of a repeated hour and not at
//     all in a skipped one.
//   - A job pinned to particular hours (for example "30 2 * * *") runs once per
//     wall-clock occurrence. When the clock goes back, only the first pass of the
//     repeated hour counts, so it never runs twice. When the clock jumps
//     forward over its time, it runs at the first instant after the jump
//     instead of being lost for the day.

const (
	cronMaxLen       = 100
	tzMaxLen         = 64
	cronSearchLimit  = 400 // wall-clock candidates examined per lookup; a repeated hour holds at most a few hundred
	cronStarBit      = uint64(1) << 63
	cronAllHoursMask = uint64(1)<<24 - 1
)

var (
	cronParser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)
	tzNameRe   = regexp.MustCompile(`^[A-Za-z0-9_+\-]+(/[A-Za-z0-9_+\-]+){0,2}$`)
)

// cronSchedule is a parsed expression.
type cronSchedule struct {
	spec *cron.SpecSchedule
	// everyHour is true when the expression fires in every hour of the day.
	everyHour bool
}

// parseCronExpr validates and parses a five-field expression or descriptor.
func parseCronExpr(expr string) (*cronSchedule, error) {
	expr = strings.TrimSpace(expr)
	switch {
	case expr == "":
		return nil, errors.New("cron expression is required")
	case len(expr) > cronMaxLen:
		return nil, fmt.Errorf("cron expression is longer than %d characters", cronMaxLen)
	case strings.HasPrefix(expr, "TZ=") || strings.HasPrefix(expr, "CRON_TZ="):
		return nil, errors.New("set the time zone in the time zone field, not inside the expression")
	case strings.HasPrefix(strings.ToLower(expr), "@every"):
		return nil, errors.New("@every is not supported; use a five-field expression")
	}
	parsed, err := cronParser.Parse(expr)
	if err != nil {
		return nil, fmt.Errorf("invalid cron expression: %v", err)
	}
	spec, ok := parsed.(*cron.SpecSchedule)
	if !ok {
		return nil, errors.New("unsupported cron expression")
	}
	return &cronSchedule{spec: spec, everyHour: spec.Hour&cronAllHoursMask == cronAllHoursMask}, nil
}

// cronLoadZone resolves an IANA zone name. An empty name means UTC; "Local" is
// refused because it would tie a schedule to the server's host settings.
func cronLoadZone(name string) (*time.Location, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return time.UTC, nil
	}
	if len(name) > tzMaxLen || !tzNameRe.MatchString(name) || strings.EqualFold(name, "local") {
		return nil, errors.New("unknown time zone")
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("unknown time zone %q", name)
	}
	return loc, nil
}

// next returns the first run strictly after `after`, or the zero time when the
// expression cannot fire (for example 30 February).
func (c *cronSchedule) next(after time.Time, loc *time.Location) time.Time {
	if c.everyHour {
		return c.spec.Next(after.In(loc))
	}
	wall := cronWallClock(after.In(loc))
	for i := 0; i < cronSearchLimit; i++ {
		w := c.spec.Next(wall)
		if w.IsZero() {
			return time.Time{}
		}
		if run := cronFirstInstant(w, loc); run.After(after) {
			return run
		}
		wall = w
	}
	return time.Time{}
}

// cronWallClock drops the zone: the returned time carries the wall-clock
// reading of t but is labelled UTC, so cron arithmetic on it ignores clock changes.
func cronWallClock(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC)
}

// cronNearbyOffsets lists the UTC offsets (seconds, ascending) that can apply
// around a wall-clock reading, so a clock change within a day is noticed.
func cronNearbyOffsets(wall time.Time, loc *time.Location) []int {
	seen := map[int]bool{}
	var offsets []int
	for _, probe := range []time.Duration{-26 * time.Hour, 0, 26 * time.Hour} {
		_, off := wall.Add(probe).In(loc).Zone()
		if !seen[off] {
			seen[off] = true
			offsets = append(offsets, off)
		}
	}
	sort.Ints(offsets)
	return offsets
}

// cronFirstInstant maps a wall-clock reading in loc to a real instant: the
// earliest one when the reading occurs twice, and the first instant after the
// clock jump when it does not occur at all.
func cronFirstInstant(wall time.Time, loc *time.Location) time.Time {
	offsets := cronNearbyOffsets(wall, loc)
	var first time.Time
	for _, off := range offsets {
		candidate := wall.Add(-time.Duration(off) * time.Second)
		if _, got := candidate.In(loc).Zone(); got != off {
			continue
		}
		if first.IsZero() || candidate.Before(first) {
			first = candidate
		}
	}
	if !first.IsZero() {
		return first
	}
	// Skipped reading: interpreted with the larger offset it lands just before
	// the jump, and the end of that zone period is the first instant after it.
	beforeJump := wall.Add(-time.Duration(offsets[len(offsets)-1]) * time.Second).In(loc)
	if _, end := beforeJump.ZoneBounds(); !end.IsZero() {
		return end
	}
	return wall.Add(-time.Duration(offsets[0]) * time.Second)
}

// cronUpcoming returns up to n run times after `from`, expressed in tz.
func cronUpcoming(expr, tz string, from time.Time, n int) ([]time.Time, error) {
	c, err := parseCronExpr(expr)
	if err != nil {
		return nil, err
	}
	loc, err := cronLoadZone(tz)
	if err != nil {
		return nil, err
	}
	runs := make([]time.Time, 0, n)
	cursor := from
	for len(runs) < n {
		next := c.next(cursor, loc)
		if next.IsZero() {
			break
		}
		runs = append(runs, next.In(loc))
		cursor = next
	}
	if len(runs) == 0 {
		return nil, errors.New("this expression never fires")
	}
	return runs, nil
}

// ─── human-readable descriptions ─────────────────────────────────────────────

var (
	cronWeekdayNames = [7]string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}
	cronMonthNames   = [13]string{"", "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"}
)

// describeCron explains an expression in plain English ("At 02:30 on Monday
// through Friday"). It returns "" for an invalid expression.
func describeCron(expr string) string {
	c, err := parseCronExpr(expr)
	if err != nil {
		return ""
	}
	s := c.spec
	minutes := cronBitList(s.Minute, 0, 59)
	hours := cronBitList(s.Hour, 0, 23)
	doms := cronBitList(s.Dom, 1, 31)
	months := cronBitList(s.Month, 1, 12)
	dows := cronBitList(s.Dow, 0, 6)
	domStar, dowStar := s.Dom&cronStarBit != 0, s.Dow&cronStarBit != 0

	when := cronDescribeTime(minutes, hours)
	var days string
	switch {
	case domStar && (dowStar || len(dows) == 7):
		if strings.HasPrefix(when, "At ") {
			days = "every day"
		}
	case domStar:
		days = "on " + cronDescribeWeekdays(dows)
	case dowStar:
		days = "on " + cronDescribeMonthDays(doms)
	default:
		days = "on " + cronDescribeMonthDays(doms) + " and on " + cronDescribeWeekdays(dows)
	}
	var in string
	if len(months) < 12 {
		in = "in " + cronDescribeMonths(months)
	}
	parts := []string{when}
	for _, p := range []string{days, in} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, " ")
}

func cronBitList(bits uint64, lo, hi int) []int {
	var out []int
	for i := lo; i <= hi; i++ {
		if bits>>uint(i)&1 == 1 {
			out = append(out, i)
		}
	}
	return out
}

// cronStep reports the step of a list that is exactly lo, lo+step, lo+2*step, ...
func cronStep(list []int, lo, hi int) (int, bool) {
	if len(list) < 2 || list[0] != lo {
		return 0, false
	}
	step := list[1] - list[0]
	if step < 2 {
		return 0, false
	}
	for i, v := range list {
		if v != lo+i*step {
			return 0, false
		}
	}
	return step, list[len(list)-1]+step > hi
}

func cronDescribeTime(minutes, hours []int) string {
	allMinutes, allHours := len(minutes) == 60, len(hours) == 24
	switch {
	case allMinutes && allHours:
		return "Every minute"
	case allHours:
		if step, ok := cronStep(minutes, 0, 59); ok {
			return fmt.Sprintf("Every %d minutes", step)
		}
		if len(minutes) == 1 {
			if minutes[0] == 0 {
				return "Every hour, on the hour"
			}
			return fmt.Sprintf("Every hour at minute %d", minutes[0])
		}
		return "Every hour at minutes " + cronJoinNatural(cronIntStrings(minutes))
	case allMinutes:
		return "Every minute " + cronDescribeHours(hours)
	}
	if len(minutes)*len(hours) <= 8 {
		var times []string
		for _, h := range hours {
			for _, m := range minutes {
				times = append(times, fmt.Sprintf("%02d:%02d", h, m))
			}
		}
		return "At " + cronJoinNatural(times)
	}
	if step, ok := cronStep(minutes, 0, 59); ok {
		return fmt.Sprintf("Every %d minutes %s", step, cronDescribeHours(hours))
	}
	if len(minutes) == 1 {
		if step, ok := cronStep(hours, 0, 23); ok {
			if minutes[0] == 0 {
				return fmt.Sprintf("Every %d hours, on the hour", step)
			}
			return fmt.Sprintf("Every %d hours at minute %d", step, minutes[0])
		}
		return fmt.Sprintf("At minute %d %s", minutes[0], cronDescribeHours(hours))
	}
	return fmt.Sprintf("At minutes %s %s", cronJoinNatural(cronIntStrings(minutes)), cronDescribeHours(hours))
}

// cronDescribeHours phrases a set of hours: "between 09:00 and 17:59" for a
// contiguous range, "during hours 1, 5 and 9" otherwise.
func cronDescribeHours(hours []int) string {
	if len(hours) > 1 && hours[len(hours)-1]-hours[0] == len(hours)-1 {
		return fmt.Sprintf("between %02d:00 and %02d:59", hours[0], hours[len(hours)-1])
	}
	if len(hours) == 1 {
		return fmt.Sprintf("during hour %d", hours[0])
	}
	return "during hours " + cronJoinNatural(cronIntStrings(hours))
}

func cronDescribeWeekdays(dows []int) string {
	// Monday-first so that weekdays form one run and Sunday closes the week.
	order := make([]int, 0, len(dows))
	for _, d := range dows {
		order = append(order, (d+6)%7)
	}
	sort.Ints(order)
	return cronJoinRuns(order, func(i int) string { return cronWeekdayNames[(i+1)%7] })
}

func cronDescribeMonthDays(doms []int) string {
	if len(doms) == 1 {
		return fmt.Sprintf("day %d of the month", doms[0])
	}
	return "days " + cronJoinRuns(doms, func(i int) string { return fmt.Sprint(i) }) + " of the month"
}

func cronDescribeMonths(months []int) string {
	return cronJoinRuns(months, func(i int) string { return cronMonthNames[i] })
}

// cronJoinRuns renders sorted ints, collapsing runs of three or more into
// "first through last".
func cronJoinRuns(values []int, name func(int) string) string {
	var parts []string
	for i := 0; i < len(values); {
		j := i
		for j+1 < len(values) && values[j+1] == values[j]+1 {
			j++
		}
		if j-i >= 2 {
			parts = append(parts, name(values[i])+" through "+name(values[j]))
		} else {
			for k := i; k <= j; k++ {
				parts = append(parts, name(values[k]))
			}
		}
		i = j + 1
	}
	return cronJoinNatural(parts)
}

func cronJoinNatural(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

func cronIntStrings(values []int) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = fmt.Sprint(v)
	}
	return out
}
