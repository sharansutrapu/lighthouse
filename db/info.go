package db

import (
	"strings"
	"sync/atomic"
)

var (
	sqliteFile atomic.Value // string: filesystem path of the open SQLite database, "" if none
	usingPG    atomic.Bool
)

// recordConnection remembers what InitDB opened so other packages (backups,
// the doctor, restore tooling) can find the real database file instead of
// guessing from the working directory.
func recordConnection(dbType, dsn string) {
	usingPG.Store(dbType == "postgres")
	if dbType == "postgres" {
		sqliteFile.Store("")
		return
	}
	sqliteFile.Store(sqliteFilePath(dsn))
}

// SQLitePath returns the file path of the open SQLite database, or "" when the
// database is in memory or PostgreSQL.
func SQLitePath() string {
	p, _ := sqliteFile.Load().(string)
	return p
}

// IsPostgres reports whether the open database is PostgreSQL.
func IsPostgres() bool { return usingPG.Load() }

// sqliteFilePath extracts the file path from a SQLite DSN ("path",
// "file:path?_pragma=...") and returns "" for in-memory databases.
func sqliteFilePath(dsn string) string {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" || dsn == ":memory:" || strings.Contains(dsn, "mode=memory") {
		return ""
	}
	dsn = strings.TrimPrefix(dsn, "file:")
	if i := strings.IndexByte(dsn, '?'); i >= 0 {
		dsn = dsn[:i]
	}
	if dsn == ":memory:" {
		return ""
	}
	return dsn
}
