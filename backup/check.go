package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// keyTables are the tables whose row counts go into the manifest and are
// compared again when a backup is restore-tested.
var keyTables = []string{
	"alert_rules", "api_tokens", "feature_settings", "git_projects", "registries",
	"role_templates", "settings", "stacks", "teams", "users",
}

// requiredTables must exist in any database LightHouse can start from.
var requiredTables = []string{"settings", "users"}

// SQLiteReport is the outcome of inspecting a SQLite database file.
type SQLiteReport struct {
	// IntegrityOK is true when PRAGMA integrity_check reported "ok".
	IntegrityOK bool
	// Integrity is "ok" or the first problems the check found.
	Integrity string
	// Tables holds row counts of the key tables that exist.
	Tables map[string]int64
	// SchemaMarker hashes the table definitions.
	SchemaMarker string
	// Missing lists required tables that the database lacks.
	Missing []string
}

// openReadOnly opens a SQLite file for inspection only. immutable=1 tells
// SQLite the file will not change, so it takes no locks and creates no -wal or
// -shm files beside it.
func openReadOnly(path string) (*gorm.DB, func(), error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, err
	}
	slashed := filepath.ToSlash(abs)
	if runtime.GOOS == "windows" && !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	u := url.URL{Scheme: "file", Path: slashed, RawQuery: "mode=ro&immutable=1"}
	g, err := gorm.Open(sqlite.Open(u.String()), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		return nil, nil, err
	}
	sqlDB, err := g.DB()
	if err != nil {
		return nil, nil, err
	}
	sqlDB.SetMaxOpenConns(1)
	return g, func() { _ = sqlDB.Close() }, nil
}

// InspectSQLite opens path read-only and runs PRAGMA integrity_check, the
// schema check and the key-table row counts. An error means the file could not
// be inspected at all (not a database, unreadable); a database that opens but
// is damaged is reported in the result.
func InspectSQLite(path string) (*SQLiteReport, error) {
	g, closeDB, err := openReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer closeDB()

	var integrity []string
	if err := g.Raw("PRAGMA integrity_check").Scan(&integrity).Error; err != nil {
		return nil, fmt.Errorf("not a usable SQLite database: %w", err)
	}
	rep := &SQLiteReport{Integrity: strings.Join(firstN(integrity, 5), "; ")}
	rep.IntegrityOK = len(integrity) == 1 && integrity[0] == "ok"
	if !rep.IntegrityOK {
		return rep, nil
	}

	type tableDef struct {
		Name string
		SQL  string
	}
	var defs []tableDef
	if err := g.Raw("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").Scan(&defs).Error; err != nil {
		return nil, err
	}
	present := map[string]bool{}
	h := sha256.New()
	for _, d := range defs {
		present[d.Name] = true
		h.Write([]byte(d.Name + "\x00" + d.SQL + "\x00"))
	}
	rep.SchemaMarker = hex.EncodeToString(h.Sum(nil))

	for _, t := range requiredTables {
		if !present[t] {
			rep.Missing = append(rep.Missing, t)
		}
	}
	rep.Tables = map[string]int64{}
	for _, t := range keyTables {
		if !present[t] {
			continue
		}
		var n int64
		// t comes from keyTables above, never from input.
		if err := g.Raw(`SELECT COUNT(*) FROM "` + t + `"`).Scan(&n).Error; err != nil {
			return nil, fmt.Errorf("counting %s: %w", t, err)
		}
		rep.Tables[t] = n
	}
	return rep, nil
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// compareTables lists the key tables whose row count differs from the manifest.
func compareTables(want, got map[string]int64) []string {
	var diffs []string
	for t, n := range want {
		if g, ok := got[t]; !ok {
			diffs = append(diffs, fmt.Sprintf("%s: table is missing (expected %d rows)", t, n))
		} else if g != n {
			diffs = append(diffs, fmt.Sprintf("%s: %d rows, expected %d", t, g, n))
		}
	}
	sort.Strings(diffs)
	return diffs
}

// errNotPostgresDump is returned for a PostgreSQL archive whose dump does not
// carry the custom-format header.
var errNotPostgresDump = errors.New("the PostgreSQL dump does not start with the pg_dump custom-format header")
