package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

const onboardingRetainSnapshots = 5

type SnapshotInfo struct {
	Filename  string `json:"filename"`
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	CreatedAt string `json:"created_at"`
}

func init() {
	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.GET("/admin/upgrade/snapshots", handleGETUpgradeSnapshots())
		r.POST("/admin/upgrade/snapshot", handlePOSTUpgradeSnapshot())
	})
}

func onboardingSnapshotDir() string {
	return filepath.Join(onboardingDataDir(), "snapshots")
}

// createUpgradeSnapshot creates an atomic SQLite snapshot in
// <dataDir>/snapshots/ and prunes older snapshots beyond onboardingRetainSnapshots.
func createUpgradeSnapshot() (SnapshotInfo, error) {
	if db.GormDB == nil {
		return SnapshotInfo{}, fmt.Errorf("database not initialized")
	}
	dir := onboardingSnapshotDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return SnapshotInfo{}, err
	}
	name := fmt.Sprintf("lighthouse-snapshot-%s.db", time.Now().UTC().Format("20060102-150405"))
	dest := filepath.Join(dir, name)
	// Ensure unique filename if called twice in the same second.
	if _, err := os.Stat(dest); err == nil {
		name = fmt.Sprintf("lighthouse-snapshot-%s-%d.db", time.Now().UTC().Format("20060102-150405"), time.Now().UnixNano()%10000)
		dest = filepath.Join(dir, name)
	}

	escaped := strings.ReplaceAll(dest, "'", "''")
	if err := db.GormDB.Exec(fmt.Sprintf("VACUUM INTO '%s'", escaped)).Error; err != nil {
		// Fallback for SQLite builds/modes without VACUUM INTO support.
		src := resolveDBPathForCLI()
		if src == ":memory:" {
			return SnapshotInfo{}, err
		}
		if copyErr := copyFileAtomic(src, dest); copyErr != nil {
			return SnapshotInfo{}, fmt.Errorf("snapshot failed: %w (fallback: %v)", err, copyErr)
		}
	}

	st, err := os.Stat(dest)
	if err != nil {
		return SnapshotInfo{}, err
	}
	// VACUUM INTO creates the file with the process umask; a snapshot holds the
	// same secrets as the live database.
	_ = os.Chmod(dest, 0o600)
	pruneUpgradeSnapshots(dir, onboardingRetainSnapshots)
	return SnapshotInfo{
		Filename:  name,
		Path:      dest,
		SizeBytes: st.Size(),
		CreatedAt: st.ModTime().UTC().Format(time.RFC3339),
	}, nil
}

func copyFileAtomic(src, dst string) error {
	// src and dst come from the operator (DB_PATH, the CLI arguments or the data
	// directory), never from a request.
	in, err := os.Open(src) // #nosec G304 G703
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func listUpgradeSnapshots(dir string) ([]SnapshotInfo, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return []SnapshotInfo{}, nil
	}
	if err != nil {
		return nil, err
	}
	var out []SnapshotInfo
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".db") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, SnapshotInfo{
			Filename:  e.Name(),
			Path:      filepath.Join(dir, e.Name()),
			SizeBytes: info.Size(),
			CreatedAt: info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].Filename > out[j].Filename
	})
	return out, nil
}

func pruneUpgradeSnapshots(dir string, keep int) {
	list, err := listUpgradeSnapshots(dir)
	if err != nil || len(list) <= keep {
		return
	}
	for _, old := range list[keep:] {
		_ = os.Remove(old.Path)
	}
}

func handleGETUpgradeSnapshots() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return nil
		}
		list, err := listUpgradeSnapshots(onboardingSnapshotDir())
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to list snapshots"})
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"snapshots": list,
			"retained":  onboardingRetainSnapshots,
		})
	}
}

func handlePOSTUpgradeSnapshot() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		snap, err := createUpgradeSnapshot()
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("Failed to create snapshot: %v", err)})
		}
		logAuditCtx(c, admin.ID, admin.Username, "UPGRADE_SNAPSHOT", snap.Filename, "success", "Created pre-upgrade database snapshot")
		return c.JSON(http.StatusOK, snap)
	}
}

func runSnapshotCLI(args []string) error {
	dbPath := resolveDBPathForCLI()
	if dbPath == ":memory:" {
		return fmt.Errorf("snapshot requires an on-disk database")
	}
	if err := db.InitDB(dbPath); err != nil {
		return err
	}
	snap, err := createUpgradeSnapshot()
	if err != nil {
		return err
	}
	fmt.Printf("Created snapshot: %s (%d bytes)\n", snap.Path, snap.SizeBytes)
	return nil
}

func runRollbackDBCLI(args []string) error {
	if len(args) < 1 || strings.TrimSpace(args[0]) == "" {
		return fmt.Errorf("usage: lighthouse rollback-db <snapshot-file>")
	}
	snapPath := filepath.Clean(args[0])
	f, err := os.Open(snapPath) // #nosec G304 G703 -- the snapshot path is the operator's CLI argument
	if err != nil {
		return fmt.Errorf("open snapshot: %w", err)
	}
	hdr := make([]byte, 16)
	_, err = io.ReadFull(f, hdr)
	_ = f.Close()
	if err != nil || string(hdr) != "SQLite format 3\x00" {
		return fmt.Errorf("%s is not a valid SQLite 3 database file", snapPath)
	}

	dbPath := resolveDBPathForCLI()
	if dbPath == ":memory:" {
		return fmt.Errorf("rollback-db requires DB_PATH to point to an on-disk database")
	}
	if _, err := os.Stat(dbPath); err == nil {
		backupPath := dbPath + ".pre-rollback-" + time.Now().UTC().Format("20060102-150405")
		if err := copyFileAtomic(dbPath, backupPath); err != nil {
			return fmt.Errorf("backup current DB before rollback: %w", err)
		}
		fmt.Printf("Saved current DB to %s\n", backupPath)
	}
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")
	if err := copyFileAtomic(snapPath, dbPath); err != nil {
		return fmt.Errorf("restore snapshot: %w", err)
	}
	fmt.Printf("Rolled back %s from %s\n", dbPath, snapPath)
	return nil
}
