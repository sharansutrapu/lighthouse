package db

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
)

// clearDBEnv unsets DB_TYPE/DB_DSN so InitDB exercises its own defaulting
// logic instead of the values every other test in this package pins.
func clearDBEnv(t *testing.T) {
	t.Helper()
	origType, hadType := os.LookupEnv("DB_TYPE")
	origDSN, hadDSN := os.LookupEnv("DB_DSN")
	os.Unsetenv("DB_TYPE")
	os.Unsetenv("DB_DSN")
	t.Cleanup(func() {
		if hadType {
			os.Setenv("DB_TYPE", origType)
		} else {
			os.Unsetenv("DB_TYPE")
		}
		if hadDSN {
			os.Setenv("DB_DSN", origDSN)
		} else {
			os.Unsetenv("DB_DSN")
		}
	})
}

// TestInitDB_DefaultsWhenEnvUnset covers the "DB_TYPE/DB_DSN default to
// sqlite/dataSourceName" branches — every other test in this package pins
// both env vars explicitly, which was leaving these defaulting branches at
// 0% coverage.
func TestInitDB_DefaultsWhenEnvUnset(t *testing.T) {
	clearDBEnv(t)

	if err := InitDB(":memory:"); err != nil {
		t.Fatalf("InitDB with unset DB_TYPE/DB_DSN should default to sqlite :memory:, got error: %v", err)
	}
	if GormDB == nil || DB == nil {
		t.Fatal("expected GormDB/DB to be initialized via the default sqlite path")
	}
}

// TestInitDB_OpenError covers the gorm.Open error branch: an invalid target
// path (inside a directory that does not exist) makes the sqlite driver fail
// to open the file.
func TestInitDB_OpenError(t *testing.T) {
	os.Setenv("DB_TYPE", "sqlite")
	badPath := filepath.Join(t.TempDir(), "does-not-exist", "nested", "impossible.db")
	os.Setenv("DB_DSN", badPath)
	defer func() {
		os.Setenv("DB_TYPE", "sqlite")
		os.Setenv("DB_DSN", ":memory:")
	}()

	if err := InitDB(badPath); err == nil {
		t.Fatal("InitDB with an unwritable nested path should fail, got nil error")
	}
}

// TestInitDB_AutoMigrateError covers the AutoMigrate failure branch: pointing
// at a file that exists but is not a valid SQLite database makes the first
// DDL statement AutoMigrate issues fail.
func TestInitDB_AutoMigrateError(t *testing.T) {
	corrupt := filepath.Join(t.TempDir(), "corrupt.db")
	if err := os.WriteFile(corrupt, []byte("this is not a sqlite database file"), 0644); err != nil {
		t.Fatalf("failed to write corrupt db file: %v", err)
	}

	os.Setenv("DB_TYPE", "sqlite")
	os.Setenv("DB_DSN", corrupt)
	defer func() {
		os.Setenv("DB_TYPE", "sqlite")
		os.Setenv("DB_DSN", ":memory:")
	}()

	if err := InitDB(corrupt); err == nil {
		t.Fatal("InitDB against a corrupted sqlite file should fail during AutoMigrate, got nil error")
	}
}

func TestInitDB_CreatesTheDatabaseFilePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
	dir := t.TempDir()
	fresh := filepath.Join(dir, "fresh.db")
	loose := filepath.Join(dir, "loose.db")
	if err := os.WriteFile(loose, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	defer func() {
		os.Setenv("DB_TYPE", "sqlite")
		os.Setenv("DB_DSN", ":memory:")
	}()
	for _, path := range []string{fresh, loose} {
		os.Setenv("DB_TYPE", "sqlite")
		os.Setenv("DB_DSN", path)
		if err := InitDB(path); err != nil {
			t.Fatal(err)
		}
		_ = DB.Close()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %04o, want 0600", filepath.Base(path), info.Mode().Perm())
		}
	}
}

func TestGormLogger_IgnoresRecordNotFoundButReportsRealErrors(t *testing.T) {
	var out bytes.Buffer
	l := newGormLogger(&out)
	sql := func() (string, int64) { return "SELECT * FROM users", 0 }

	l.Trace(context.Background(), time.Now(), sql, gorm.ErrRecordNotFound)
	if out.Len() != 0 {
		t.Fatalf("an expected miss must be silent, got %q", out.String())
	}
	l.Trace(context.Background(), time.Now(), sql, errors.New("disk I/O error"))
	if !strings.Contains(out.String(), "disk I/O error") {
		t.Fatalf("a real error must be logged, got %q", out.String())
	}
}

func TestInitDB_BlanksLegacyPlaintextNodeTokens(t *testing.T) {
	if err := InitDB(":memory:"); err != nil {
		t.Fatal(err)
	}
	if err := GormDB.Exec("ALTER TABLE nodes ADD COLUMN token text").Error; err != nil {
		t.Fatal(err)
	}
	if err := GormDB.Exec("INSERT INTO nodes (name, token) VALUES ('legacy', 'secret-token')").Error; err != nil {
		t.Fatal(err)
	}
	scrubLegacyNodeCredentials()

	var token string
	if err := GormDB.Raw("SELECT token FROM nodes WHERE name = 'legacy'").Row().Scan(&token); err != nil {
		t.Fatal(err)
	}
	if token != "" {
		t.Fatalf("legacy node token was not cleared: %q", token)
	}
}
