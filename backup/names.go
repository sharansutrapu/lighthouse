package backup

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Backup kinds. They share one naming scheme and one bucket, but each kind is
// pruned on its own so a burst of safety snapshots never pushes scheduled
// backups out of retention.
const (
	KindBackup     = "backup"      // scheduled or manual
	KindPreChange  = "pre-change"  // taken before an update or deploy
	KindPreRestore = "pre-restore" // safety copy of the database a restore replaces
)

var kindWord = map[string]string{
	KindBackup:     "backup",
	KindPreChange:  "prechange",
	KindPreRestore: "prerestore",
}

// objectPrefix is shared by every object LightHouse writes. Listing, retention
// and restore only ever touch keys that start with it.
const objectPrefix = "lighthouse_"

const (
	nameTimeLayout   = "20060102T150405.000Z"
	legacyTimeLayout = "2006-01-02_15-04-05"
)

var nameRe = regexp.MustCompile(`^lighthouse_(backup|prechange|prerestore)_(\d{8}T\d{6}\.\d{3}Z|\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})\.tar\.gz(\.enc)?$`)

// ObjectName builds the key of a backup: lighthouse_<kind>_<UTC time>.tar.gz,
// plus ".enc" when the archive is encrypted.
func ObjectName(kind string, t time.Time, encrypted bool) string {
	word, ok := kindWord[kind]
	if !ok {
		word = kindWord[KindBackup]
	}
	name := fmt.Sprintf("%s%s_%s.tar.gz", objectPrefix, word, t.UTC().Format(nameTimeLayout))
	if encrypted {
		name += ".enc"
	}
	return name
}

// Entry is one backup found in a store.
type Entry struct {
	Key       string    `json:"key"`
	Kind      string    `json:"kind"`
	Time      time.Time `json:"created_at"`
	Size      int64     `json:"size"`
	Encrypted bool      `json:"encrypted"`
}

// ParseObjectName recognises the keys LightHouse writes: the current scheme and
// the "lighthouse_backup_2006-01-02_15-04-05.tar.gz" names earlier versions
// used (written in the server's local time zone). A key may sit under a
// prefix such as "lighthouse/".
func ParseObjectName(key string) (Entry, bool) {
	base := key
	if i := strings.LastIndex(key, "/"); i >= 0 {
		base = key[i+1:]
	}
	m := nameRe.FindStringSubmatch(base)
	if m == nil {
		return Entry{}, false
	}
	var kind string
	for k, word := range kindWord {
		if word == m[1] {
			kind = k
		}
	}
	var t time.Time
	var err error
	if strings.Contains(m[2], "T") {
		t, err = time.Parse(nameTimeLayout, m[2])
	} else {
		t, err = time.ParseInLocation(legacyTimeLayout, m[2], time.Local)
	}
	if err != nil {
		return Entry{}, false
	}
	return Entry{Key: key, Kind: kind, Time: t.UTC(), Encrypted: m[3] != ""}, true
}

// Policy says which backups of one kind to keep. All limits are optional; with
// none set, nothing is ever deleted. Calendar buckets are in UTC.
type Policy struct {
	KeepLast    int `json:"keep_last"`
	KeepDaily   int `json:"keep_daily"`
	KeepWeekly  int `json:"keep_weekly"`
	KeepMonthly int `json:"keep_monthly"`
}

// Enabled reports whether the policy keeps anything back at all.
func (p Policy) Enabled() bool {
	return p.KeepLast > 0 || p.KeepDaily > 0 || p.KeepWeekly > 0 || p.KeepMonthly > 0
}

// SelectForDeletion returns the keys retention would delete: everything outside
// the newest KeepLast backups and the newest backup of each of the last
// KeepDaily days, KeepWeekly ISO weeks and KeepMonthly months. The newest
// backup and every key in protect (the newest verified backup) are never
// deleted, whatever the policy says.
func SelectForDeletion(entries []Entry, p Policy, protect ...string) []string {
	if !p.Enabled() || len(entries) == 0 {
		return nil
	}
	sorted := append([]Entry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Time.After(sorted[j].Time) })

	keep := map[string]bool{sorted[0].Key: true}
	for _, k := range protect {
		keep[k] = true
	}
	for i := 0; i < p.KeepLast && i < len(sorted); i++ {
		keep[sorted[i].Key] = true
	}
	keepNewestPer := func(n int, bucket func(time.Time) string) {
		if n <= 0 {
			return
		}
		seen := map[string]bool{}
		for _, e := range sorted {
			b := bucket(e.Time)
			if seen[b] {
				continue
			}
			if len(seen) >= n {
				return
			}
			seen[b] = true
			keep[e.Key] = true
		}
	}
	keepNewestPer(p.KeepDaily, func(t time.Time) string { return t.UTC().Format("2006-01-02") })
	keepNewestPer(p.KeepWeekly, func(t time.Time) string {
		year, week := t.UTC().ISOWeek()
		return fmt.Sprintf("%d-W%02d", year, week)
	})
	keepNewestPer(p.KeepMonthly, func(t time.Time) string { return t.UTC().Format("2006-01") })

	var doomed []string
	for _, e := range sorted {
		if !keep[e.Key] {
			doomed = append(doomed, e.Key)
		}
	}
	return doomed
}
