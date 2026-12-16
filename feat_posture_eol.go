package main

import (
	"regexp"
	"strconv"
	"time"
)

// dockerEngineEOL is a small embedded table of Docker Engine release cycles and
// the date upstream stopped (or will stop) shipping fixes for them, taken from
// endoflife.date on 2026-11-28. An empty date means the cycle is still
// supported. Cycles are "major.minor" for the old numbering and "major" from
// 26.1 on; anything older than 20.10 is treated as ended. Versions newer than
// the newest listed cycle are never reported.
var dockerEngineEOL = []struct{ cycle, eol string }{
	{"29", ""},
	{"28", "2026-05-13"},
	{"27", "2025-05-03"},
	{"26.1", "2025-02-17"},
	{"26.0", "2024-06-08"},
	{"25.0", "2026-12-04"},
	{"24.0", "2024-06-08"},
	{"23.0", "2025-05-19"},
	{"20.10", "2023-12-10"},
	{"19.03", "2021-01-08"},
}

var engineVersion = regexp.MustCompile(`^v?(\d+)\.(\d+)`)

// engineLifecycle is what the table says about one engine version.
type engineLifecycle struct {
	Cycle string
	EOL   time.Time // zero when the cycle is supported or the date is unknown
	Ended bool
}

// dockerEngineLifecycle looks a ServerVersion up. known is false when the
// version cannot be placed (unparsable, or newer than the table).
func dockerEngineLifecycle(version string, now time.Time) (lc engineLifecycle, known bool) {
	m := engineVersion.FindStringSubmatch(version)
	if m == nil {
		return engineLifecycle{}, false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major < 19 || (major == 19 && minor < 3) {
		return engineLifecycle{Cycle: m[1] + "." + m[2], Ended: true}, true
	}
	for _, cycle := range []string{m[1] + "." + m[2], m[1]} {
		for _, row := range dockerEngineEOL {
			if row.cycle != cycle {
				continue
			}
			lc = engineLifecycle{Cycle: cycle}
			if row.eol != "" {
				if t, err := time.Parse("2006-01-02", row.eol); err == nil {
					lc.EOL = t
					lc.Ended = !t.After(now)
				}
			}
			return lc, true
		}
	}
	return engineLifecycle{}, false
}
