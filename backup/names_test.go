package backup

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestObjectName_RoundTripsThroughParse(t *testing.T) {
	when := time.Date(2026, 3, 9, 14, 5, 7, 123_000_000, time.UTC)
	for _, tc := range []struct {
		kind      string
		encrypted bool
		want      string
	}{
		{KindBackup, false, "lighthouse_backup_20260309T140507.123Z.tar.gz"},
		{KindBackup, true, "lighthouse_backup_20260309T140507.123Z.tar.gz.enc"},
		{KindPreChange, false, "lighthouse_prechange_20260309T140507.123Z.tar.gz"},
		{KindPreRestore, true, "lighthouse_prerestore_20260309T140507.123Z.tar.gz.enc"},
	} {
		name := ObjectName(tc.kind, when, tc.encrypted)
		assert.Equal(t, tc.want, name)
		e, ok := ParseObjectName(name)
		require.True(t, ok, name)
		assert.Equal(t, tc.kind, e.Kind)
		assert.Equal(t, tc.encrypted, e.Encrypted)
		assert.True(t, e.Time.Equal(when), "%s -> %s", name, e.Time)
	}
	assert.Equal(t, "lighthouse_backup_20260309T140507.123Z.tar.gz", ObjectName("nonsense", when, false), "an unknown kind falls back to a plain backup")
}

func TestParseObjectName_AcceptsLegacyNamesAndPrefixes(t *testing.T) {
	e, ok := ParseObjectName("lighthouse_backup_2026-01-02_03-04-05.tar.gz")
	require.True(t, ok)
	assert.Equal(t, KindBackup, e.Kind)
	local := time.Date(2026, 1, 2, 3, 4, 5, 0, time.Local)
	assert.True(t, e.Time.Equal(local), "legacy names carry the server's local time")

	e, ok = ParseObjectName("nightly/lighthouse_backup_20260102T030405.000Z.tar.gz.enc")
	require.True(t, ok)
	assert.Equal(t, "nightly/lighthouse_backup_20260102T030405.000Z.tar.gz.enc", e.Key)
	assert.True(t, e.Encrypted)
}

func TestParseObjectName_IgnoresEverythingElse(t *testing.T) {
	for _, key := range []string{
		"", "readme.txt", "lighthouse.db", "lighthouse_backup_.tar.gz", "lighthouse_backup_20261301T000000.000Z.tar.gz",
		"lighthouse_backup_20260102T030405.000Z.zip", "lighthouse_other_20260102T030405.000Z.tar.gz",
		"xlighthouse_backup_20260102T030405.000Z.tar.gz", "lighthouse_backup_20260102T030405.000Z.tar.gz.enc.bak",
		"lighthouse_backup_2026-13-45_99-99-99.tar.gz", "../lighthouse_backup_20260102T030405.000Z.tar.gz/..",
	} {
		_, ok := ParseObjectName(key)
		assert.False(t, ok, "%q must not be mistaken for a backup", key)
	}
}

// day returns a backup entry at 02:00 UTC, n days after 2026-01-01.
func day(n int) Entry {
	t := time.Date(2026, 1, 1, 2, 0, 0, 0, time.UTC).AddDate(0, 0, n)
	return Entry{Key: fmt.Sprintf("b-%03d", n), Kind: KindBackup, Time: t}
}

func TestSelectForDeletion_KeepLast(t *testing.T) {
	var entries []Entry
	for i := 0; i < 10; i++ {
		entries = append(entries, day(i))
	}
	doomed := SelectForDeletion(entries, Policy{KeepLast: 3})
	assert.ElementsMatch(t, []string{"b-000", "b-001", "b-002", "b-003", "b-004", "b-005", "b-006"}, doomed, "the 3 newest survive")

	assert.Empty(t, SelectForDeletion(entries, Policy{KeepLast: 10}))
	assert.Empty(t, SelectForDeletion(entries, Policy{KeepLast: 50}), "fewer backups than the limit deletes nothing")
}

func TestSelectForDeletion_NoPolicyDeletesNothing(t *testing.T) {
	entries := []Entry{day(0), day(1), day(2)}
	assert.Empty(t, SelectForDeletion(entries, Policy{}))
	assert.Empty(t, SelectForDeletion(nil, Policy{KeepLast: 1}))
	assert.False(t, Policy{}.Enabled())
	assert.True(t, Policy{KeepMonthly: 1}.Enabled())
}

func TestSelectForDeletion_NewestIsNeverDeletedAndInputOrderDoesNotMatter(t *testing.T) {
	entries := []Entry{day(3), day(9), day(1), day(7), day(5)}
	doomed := SelectForDeletion(entries, Policy{KeepWeekly: 1})
	assert.NotContains(t, doomed, "b-009")

	// Whatever the policy keeps, the newest backup is safe: a policy that
	// selects only old buckets must not leave the user with nothing recent.
	doomed = SelectForDeletion(entries, Policy{KeepDaily: 1, KeepLast: 0})
	assert.Equal(t, []string{"b-007", "b-005", "b-003", "b-001"}, doomed, "sorted newest first")
}

func TestSelectForDeletion_DailyKeepsTheNewestOfEachDay(t *testing.T) {
	var entries []Entry
	// Three backups a day for 5 days.
	for d := 0; d < 5; d++ {
		for h := 0; h < 3; h++ {
			at := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, d).Add(time.Duration(h*6) * time.Hour)
			entries = append(entries, Entry{Key: fmt.Sprintf("d%d-h%d", d, h), Kind: KindBackup, Time: at})
		}
	}
	doomed := SelectForDeletion(entries, Policy{KeepDaily: 3})
	kept := map[string]bool{}
	for _, e := range entries {
		kept[e.Key] = true
	}
	for _, k := range doomed {
		delete(kept, k)
	}
	assert.Equal(t, map[string]bool{"d4-h2": true, "d3-h2": true, "d2-h2": true}, kept, "one backup per day for the last 3 days: the newest of each")
}

func TestSelectForDeletion_WeeklyAndMonthlyBuckets(t *testing.T) {
	var entries []Entry
	for d := 0; d < 120; d++ {
		entries = append(entries, day(d))
	}
	doomed := map[string]bool{}
	for _, k := range SelectForDeletion(entries, Policy{KeepWeekly: 2, KeepMonthly: 2}) {
		doomed[k] = true
	}
	var kept []string
	for _, e := range entries {
		if !doomed[e.Key] {
			kept = append(kept, e.Key)
		}
	}
	// 2026-01-01 + 119 days = 2026-04-30 (a Thursday, ISO week 18). The newest
	// entry of the last two ISO weeks and of the last two months survive.
	newest := day(119).Time
	assert.Equal(t, time.Thursday, newest.Weekday())
	assert.ElementsMatch(t, []string{"b-119", "b-115", "b-089"}, kept,
		"Apr 30 (newest of April and of week 18), Apr 26 (Sunday, newest of week 17), Mar 31 (newest of March)")
}

func TestSelectForDeletion_PoliciesCombineAsAUnion(t *testing.T) {
	var entries []Entry
	for d := 0; d < 40; d++ {
		entries = append(entries, day(d))
	}
	doomed := map[string]bool{}
	for _, k := range SelectForDeletion(entries, Policy{KeepLast: 2, KeepDaily: 4, KeepMonthly: 2}) {
		doomed[k] = true
	}
	for _, k := range []string{"b-039", "b-038", "b-037", "b-036", "b-030"} {
		assert.False(t, doomed[k], "%s is kept by at least one rule", k)
	}
	assert.True(t, doomed["b-020"])
	assert.Len(t, doomed, 35, "kept: the 4 newest days (which include the 2 newest) and January's newest, Jan 31")
}

func TestSelectForDeletion_ProtectedKeysSurviveWhateverThePolicy(t *testing.T) {
	var entries []Entry
	for d := 0; d < 10; d++ {
		entries = append(entries, day(d))
	}
	doomed := SelectForDeletion(entries, Policy{KeepLast: 2}, "b-002", "not-in-the-list")
	assert.NotContains(t, doomed, "b-002", "the newest verified backup is never deleted")
	assert.Len(t, doomed, 10-2-1)
}

func TestSelectForDeletion_ISOWeekAcrossYearBoundary(t *testing.T) {
	entries := []Entry{
		{Key: "dec-31", Time: time.Date(2025, 12, 31, 12, 0, 0, 0, time.UTC)}, // ISO week 1 of 2026
		{Key: "jan-01", Time: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)},   // same ISO week
		{Key: "dec-24", Time: time.Date(2025, 12, 24, 12, 0, 0, 0, time.UTC)}, // ISO week 52 of 2025
	}
	doomed := SelectForDeletion(entries, Policy{KeepWeekly: 1})
	assert.ElementsMatch(t, []string{"dec-31", "dec-24"}, doomed, "Dec 31 and Jan 1 share a week; only the newest of it is kept")
}

func TestSelectForDeletion_UsesUTCCalendarDays(t *testing.T) {
	plusFive := time.FixedZone("UTC+5", 5*3600)
	entries := []Entry{
		{Key: "late", Time: time.Date(2026, 3, 2, 3, 0, 0, 0, plusFive)},   // 2026-03-01 22:00 UTC
		{Key: "early", Time: time.Date(2026, 3, 1, 20, 0, 0, 0, time.UTC)}, // same UTC day
	}
	assert.Equal(t, []string{"early"}, SelectForDeletion(entries, Policy{KeepDaily: 1}))
}
