package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"lighthouse/db"
	"lighthouse/vault"
)

const (
	pendingSuffix       = ".restore-pending"
	pendingMarkerSuffix = ".restore-pending.json"
	preRestoreInfix     = ".pre-restore-"
	preRestoreKeep      = 3
)

// PendingRestore describes a verified database waiting to replace the live one
// when LightHouse next starts.
type PendingRestore struct {
	BackupKey  string    `json:"backup_key"`
	SHA256     string    `json:"sha256"`
	Bytes      int64     `json:"bytes"`
	StagedAt   time.Time `json:"staged_at"`
	BackupTime time.Time `json:"backup_created_at"`
	SafetyKey  string    `json:"safety_key,omitempty"`
	AppVersion string    `json:"app_version,omitempty"`
	Encrypted  bool      `json:"encrypted"`
}

func pendingPaths(live string) (staged, marker string) {
	return live + pendingSuffix, live + pendingMarkerSuffix
}

// RestoreOptions describes one restore.
type RestoreOptions struct {
	Store  ObjectStore
	Bucket string
	Key    string
	Vault  *vault.Vault // nil means the active vault
	// DryRun stops after verification: nothing is staged or backed up.
	DryRun bool
	// LivePath is the SQLite file the next start replaces; "" means the open database.
	LivePath string
	// SafetyStore receives a backup of the current database before anything is
	// staged. nil skips it, which is only right when there is nothing to lose.
	SafetyStore   ObjectStore
	SafetyBucket  string
	SafetyEncrypt bool
	// ExportPath is where a verified PostgreSQL dump is written (PostgreSQL
	// backups are restored with pg_restore, not staged).
	ExportPath string
	Now        func() time.Time
}

// RestoreResult describes what a restore did.
type RestoreResult struct {
	Report     *VerifyReport   `json:"report"`
	DryRun     bool            `json:"dry_run"`
	Staged     bool            `json:"staged"`
	SafetyKey  string          `json:"safety_key,omitempty"`
	Pending    *PendingRestore `json:"pending,omitempty"`
	ExportedTo string          `json:"exported_to,omitempty"`
}

// Restore fetches a backup, proves it restorable (checksum, decryption,
// integrity check, schema check), takes a safety backup of the database it
// would replace, and stages the restored file next to the live one. A live
// SQLite file is never overwritten in place: the swap happens at the next
// start (ApplyPending), before the database is opened.
func Restore(ctx context.Context, o RestoreOptions) (*RestoreResult, error) {
	if !opMu.TryLock() {
		return nil, ErrBusy
	}
	defer opMu.Unlock()

	now := o.Now
	if now == nil {
		now = time.Now
	}
	started := now()
	res := &RestoreResult{DryRun: o.DryRun}

	work, err := os.MkdirTemp("", "lighthouse-restore-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)

	ck, err := fetchAndCheck(ctx, o.Store, o.Bucket, o.Key, o.Vault, work)
	res.Report = reportFor(o.Key, ck, err, started, now())
	if err != nil {
		return res, err
	}
	if o.DryRun {
		return res, nil
	}

	if ck.DBType == "postgres" {
		if o.ExportPath == "" {
			return res, errors.New("PostgreSQL backups are verified here but restored with pg_restore: export the verified dump with --output and run pg_restore against it")
		}
		if err := copyFileTo(ck.DBPath, o.ExportPath); err != nil {
			return res, fmt.Errorf("writing the dump: %w", err)
		}
		res.ExportedTo = o.ExportPath
		return res, nil
	}

	live := o.LivePath
	if live == "" {
		live = db.SQLitePath()
	}
	if live == "" {
		return res, errors.New("a restore needs a file-backed SQLite database (DB_PATH); this server uses an in-memory or PostgreSQL database")
	}

	if _, statErr := os.Stat(live); statErr == nil && o.SafetyStore != nil {
		safety, err := run(ctx, RunOptions{
			Store: o.SafetyStore, Bucket: o.SafetyBucket, Kind: KindPreRestore,
			Reason: "safety backup before restoring " + o.Key, Encrypt: o.SafetyEncrypt, Vault: o.Vault,
			Retention: Policy{KeepLast: preRestoreKeep}, Now: o.Now,
		})
		if err != nil {
			return res, fmt.Errorf("the safety backup of the current database failed, nothing was staged: %w", err)
		}
		res.SafetyKey = safety.Key
	}

	pending := &PendingRestore{
		BackupKey: o.Key, SHA256: ck.SHA256, StagedAt: now().UTC(), SafetyKey: res.SafetyKey, Encrypted: ck.Encrypted,
	}
	if m := ck.Manifest; m != nil {
		pending.BackupTime, pending.AppVersion = m.CreatedAt, m.AppVersion
	}
	if st, err := os.Stat(ck.DBPath); err == nil {
		pending.Bytes = st.Size()
	}
	if err := stageRestore(ck.DBPath, live, pending); err != nil {
		return res, fmt.Errorf("staging the restore: %w", err)
	}
	res.Staged, res.Pending = true, pending
	return res, nil
}

func reportFor(key string, ck *checked, err error, started, ended time.Time) *VerifyReport {
	rep := &VerifyReport{Key: key, DurationSeconds: ended.Sub(started).Seconds()}
	if ck != nil {
		rep.Checks, rep.Encrypted, rep.KeyID, rep.Manifest = ck.Checks, ck.Encrypted, ck.KeyID, ck.Manifest
	}
	if err != nil {
		rep.Result, rep.Detail = ResultFailed, err.Error()
	} else {
		rep.Result, rep.Detail = ResultOK, strings.Join(rep.Checks, "; ")
	}
	return rep
}

// stageRestore copies the verified database beside the live one, then writes
// the marker that tells the next start to swap it in. The marker comes last, so
// a half-staged restore is never applied.
func stageRestore(verified, live string, p *PendingRestore) error {
	staged, marker := pendingPaths(live)
	if err := os.MkdirAll(filepath.Dir(live), 0o700); err != nil {
		return err
	}
	_ = os.Remove(marker)
	if err := copyFileTo(verified, staged); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := marker + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, marker)
}

// copyFileTo copies src to dst atomically (temporary file in dst's directory,
// then rename) with mode 0600.
func copyFileTo(src, dst string) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".restore-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err = io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dst)
}

// ReadPending returns the restore staged for the next start, or nil.
func ReadPending(live string) (*PendingRestore, error) {
	staged, marker := pendingPaths(live)
	data, err := os.ReadFile(marker)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(staged); err != nil {
		return nil, nil
	}
	var p PendingRestore
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("the pending-restore marker is damaged: %w", err)
	}
	return &p, nil
}

// CancelPending discards a staged restore.
func CancelPending(live string) error {
	staged, marker := pendingPaths(live)
	for _, p := range []string{marker, staged} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// ApplyPending swaps a staged restore in. It must run before the database is
// opened. The staged file is re-verified first (checksum and integrity check);
// the database being replaced, with its -wal and -shm files, is kept beside the
// new one as <db>.pre-restore-<time> (the last few are retained). If the swap
// fails midway the old database is put back. It returns nil when nothing is
// staged.
func ApplyPending(live string, now time.Time) (*PendingRestore, error) {
	p, err := ReadPending(live)
	if err != nil || p == nil {
		return nil, err
	}
	staged, marker := pendingPaths(live)

	sum, _, err := hashFile(staged)
	if err != nil {
		return nil, fmt.Errorf("staged restore: %w", err)
	}
	if sum != p.SHA256 {
		return nil, errors.New("the staged restore does not match its checksum; it was not applied (cancel it and stage the restore again)")
	}
	rep, err := InspectSQLite(staged)
	if err != nil || !rep.IntegrityOK {
		return nil, errors.New("the staged restore failed its integrity check; it was not applied")
	}

	previous := ""
	if _, err := os.Stat(live); err == nil {
		previous = live + preRestoreInfix + now.UTC().Format("20060102T150405")
		if err := os.Rename(live, previous); err != nil {
			return nil, fmt.Errorf("moving the current database aside: %w", err)
		}
		// A leftover write-ahead log belongs to the old database; applying it to
		// the restored one would corrupt it.
		for _, ext := range []string{"-wal", "-shm"} {
			if _, err := os.Stat(live + ext); err == nil {
				if err := os.Rename(live+ext, previous+ext); err != nil {
					putBack(live, previous)
					return nil, fmt.Errorf("moving %s aside: %w", live+ext, err)
				}
			}
		}
	} else {
		// Orphaned journal files of a database that is gone must not meet the new one.
		_ = os.Remove(live + "-wal")
		_ = os.Remove(live + "-shm")
	}
	if err := os.Rename(staged, live); err != nil {
		if previous != "" {
			putBack(live, previous)
		}
		return nil, fmt.Errorf("putting the restored database in place: %w", err)
	}
	_ = os.Remove(marker)
	prunePreRestore(live, preRestoreKeep)
	return p, nil
}

// putBack undoes the move of a database (and its -wal and -shm files) aside.
func putBack(live, previous string) {
	_ = os.Rename(previous, live)
	for _, ext := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(previous + ext); err == nil {
			_ = os.Rename(previous+ext, live+ext)
		}
	}
}

// prunePreRestore deletes all but the newest keep database copies a restore
// moved aside.
func prunePreRestore(live string, keep int) {
	matches, err := filepath.Glob(live + preRestoreInfix + "*")
	if err != nil {
		return
	}
	var copies []string
	for _, m := range matches {
		if !strings.HasSuffix(m, "-wal") && !strings.HasSuffix(m, "-shm") {
			copies = append(copies, m)
		}
	}
	sort.Strings(copies) // the timestamp sorts chronologically
	if len(copies) <= keep {
		return
	}
	for _, old := range copies[:len(copies)-keep] {
		for _, ext := range []string{"", "-wal", "-shm"} {
			_ = os.Remove(old + ext)
		}
	}
}
