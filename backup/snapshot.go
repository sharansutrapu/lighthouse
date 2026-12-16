package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"lighthouse/db"
)

// legacyDBPath is where older releases assumed the database lived (relative to
// the working directory). It is only used when the live database is not a
// SQLite file LightHouse can locate itself.
const legacyDBPath = "lighthouse.db"

// snapshot is a private copy of the database, ready to archive.
type snapshot struct {
	Path   string
	DBType string // "sqlite" or "postgres"
	// Consistent is true for VACUUM INTO and pg_dump output, false for a plain
	// copy of the database file.
	Consistent bool
}

// takeSnapshot copies the database into dir: pg_dump for PostgreSQL, a
// transactionally consistent VACUUM INTO for SQLite.
func takeSnapshot(ctx context.Context, dir string) (snapshot, error) {
	if db.IsPostgres() {
		path := filepath.Join(dir, PostgresEntry)
		if err := dumpPostgres(ctx, path); err != nil {
			return snapshot{}, err
		}
		return snapshot{Path: path, DBType: "postgres", Consistent: true}, nil
	}
	path, consistent, err := snapshotSQLite(ctx, dir)
	if err != nil {
		return snapshot{}, err
	}
	return snapshot{Path: path, DBType: "sqlite", Consistent: consistent}, nil
}

// snapshotSQLite writes a copy of the database into dir. For a file-backed
// SQLite database it uses VACUUM INTO, which produces a transactionally
// consistent snapshot of a live WAL-mode database (a plain file copy can miss
// committed pages that still sit in the -wal file). If that is not possible it
// checkpoints the WAL and copies the file, which is reported as not consistent.
// The copy is always private to dir, so what is hashed and archived cannot
// change underneath the caller.
func snapshotSQLite(ctx context.Context, dir string) (path string, consistent bool, err error) {
	live := db.SQLitePath()
	if live == "" || db.GormDB == nil {
		live = legacyDBPath
		if _, statErr := os.Stat(live); os.IsNotExist(statErr) {
			return "", false, fmt.Errorf("database file %s not found", live)
		}
		path, err = copyIntoDir(live, dir)
		return path, false, err
	}
	if _, statErr := os.Stat(live); statErr != nil {
		return "", false, fmt.Errorf("database file %s not found", live)
	}

	target := filepath.Join(dir, DatabaseEntry)
	execErr := db.GormDB.WithContext(ctx).Exec("VACUUM INTO ?", target).Error
	if execErr == nil {
		return target, true, nil
	}
	log.Printf("[Backup] VACUUM INTO failed (%v); falling back to a checkpointed file copy", execErr)
	_ = os.Remove(target)

	_ = db.GormDB.WithContext(ctx).Exec("PRAGMA wal_checkpoint(TRUNCATE)").Error
	path, err = copyIntoDir(live, dir)
	return path, false, err
}

// copyIntoDir copies src to dir/lighthouse.db (mode 0600).
func copyIntoDir(src, dir string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	dst := filepath.Join(dir, DatabaseEntry)
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(out, in)
	if serr := out.Sync(); err == nil {
		err = serr
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dst)
		return "", err
	}
	return dst, nil
}

// PGDump runs pg_dump. It is a variable so tests can replace the binary: env
// carries the connection (PGHOST, PGUSER, PGPASSWORD ...) so no password ever
// appears on a command line, and dst is the file to write in custom format.
// The container image does not ship pg_dump; install postgresql-client to back
// up a PostgreSQL deployment.
var PGDump = func(ctx context.Context, env []string, dst string) error {
	cmd := exec.CommandContext(ctx, "pg_dump", "--format=custom", "--no-owner", "--no-privileges", "--file", dst)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 400 {
			msg = msg[:400]
		}
		return fmt.Errorf("pg_dump failed: %v: %s", err, msg)
	}
	return nil
}

func dumpPostgres(ctx context.Context, dst string) error {
	env, err := pgEnvFromDSN(os.Getenv("DB_DSN"))
	if err != nil {
		return err
	}
	if err := PGDump(ctx, env, dst); err != nil {
		_ = os.Remove(dst)
		return err
	}
	st, err := os.Stat(dst)
	if err != nil || st.Size() == 0 {
		return errors.New("pg_dump produced no output")
	}
	return nil
}

// pgEnvFromDSN turns DB_DSN (a postgres:// URL or key=value pairs) into the
// libpq environment variables pg_dump reads.
func pgEnvFromDSN(dsn string) ([]string, error) {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return nil, errors.New("DB_DSN is not set")
	}
	params := map[string]string{}
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return nil, errors.New("DB_DSN is not a valid postgres:// URL")
		}
		params["host"], params["port"] = u.Hostname(), u.Port()
		params["dbname"] = strings.TrimPrefix(u.Path, "/")
		if u.User != nil {
			params["user"] = u.User.Username()
			params["password"], _ = u.User.Password()
		}
		for k, v := range u.Query() {
			if len(v) > 0 {
				params[k] = v[0]
			}
		}
	} else {
		for _, pair := range splitKeyValueDSN(dsn) {
			k, v, ok := strings.Cut(pair, "=")
			if ok {
				params[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), "'")
			}
		}
	}

	var env []string
	for param, name := range map[string]string{
		"host": "PGHOST", "port": "PGPORT", "dbname": "PGDATABASE", "user": "PGUSER",
		"password": "PGPASSWORD", "sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT",
	} {
		if v := params[param]; v != "" {
			env = append(env, name+"="+v)
		}
	}
	if len(env) == 0 {
		return nil, errors.New("DB_DSN holds no connection parameters")
	}
	return env, nil
}

// splitKeyValueDSN splits "host=db user='a b' password=x" on spaces that are
// not inside single quotes.
func splitKeyValueDSN(dsn string) []string {
	var parts []string
	var cur strings.Builder
	quoted := false
	for _, r := range dsn {
		switch {
		case r == '\'':
			quoted = !quoted
			cur.WriteRune(r)
		case r == ' ' && !quoted:
			if cur.Len() > 0 {
				parts = append(parts, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}
