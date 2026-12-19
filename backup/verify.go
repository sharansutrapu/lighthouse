package backup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lighthouse/db"
	"lighthouse/vault"
)

// Verification results.
const (
	ResultOK     = "ok"
	ResultFailed = "failed"
)

// BackupVerification is the record of one restore test: the newest backup was
// downloaded, decrypted, unpacked and inspected as if it were being restored.
// DurationSeconds is the measured recovery time (RTO) of that exercise.
type BackupVerification struct {
	ID              uint      `gorm:"primaryKey" json:"id"`
	BackupKey       string    `gorm:"index" json:"backup_key"`
	Result          string    `gorm:"index" json:"result"`
	DurationSeconds float64   `json:"duration_seconds"`
	Detail          string    `gorm:"type:text" json:"detail"`
	CheckedAt       time.Time `gorm:"index" json:"checked_at"`
}

func init() {
	db.RegisterModels(&BackupVerification{})
}

const maxDetailLen = 4000

// RecordVerification stores the outcome of a restore test.
func RecordVerification(v *BackupVerification) error {
	if len(v.Detail) > maxDetailLen {
		v.Detail = strings.ToValidUTF8(v.Detail[:maxDetailLen], "")
	}
	return db.GormDB.Create(v).Error
}

// LatestVerifications returns the most recent restore test of every backup key
// that has one. It looks at the last 1000 records only.
func LatestVerifications() (map[string]BackupVerification, error) {
	var rows []BackupVerification
	if err := db.GormDB.Order("checked_at desc, id desc").Limit(1000).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := map[string]BackupVerification{}
	for _, r := range rows {
		if _, seen := out[r.BackupKey]; !seen {
			out[r.BackupKey] = r
		}
	}
	return out, nil
}

// LastVerification returns the most recent restore test, or nil.
func LastVerification() *BackupVerification {
	var rows []BackupVerification
	if err := db.GormDB.Order("checked_at desc, id desc").Limit(1).Find(&rows).Error; err != nil || len(rows) == 0 {
		return nil
	}
	return &rows[0]
}

// NewestVerifiedKey is the backup the most recent successful restore test
// proved restorable ("" if none). Retention never deletes it.
func NewestVerifiedKey() string {
	if db.GormDB == nil {
		return ""
	}
	var rows []BackupVerification
	if err := db.GormDB.Where("result = ?", ResultOK).Order("checked_at desc, id desc").Limit(1).Find(&rows).Error; err != nil || len(rows) == 0 {
		return ""
	}
	return rows[0].BackupKey
}

// PruneVerifications keeps at most keep records and none older than maxAge.
func PruneVerifications(keep int, maxAge time.Duration, now time.Time) error {
	if err := db.GormDB.Where("checked_at < ?", now.Add(-maxAge)).Delete(&BackupVerification{}).Error; err != nil {
		return err
	}
	if keep <= 0 {
		return nil
	}
	var newest []uint
	if err := db.GormDB.Model(&BackupVerification{}).Order("checked_at desc, id desc").Limit(keep).Pluck("id", &newest).Error; err != nil {
		return err
	}
	if len(newest) < keep {
		return nil
	}
	return db.GormDB.Where("id NOT IN ?", newest).Delete(&BackupVerification{}).Error
}

// VerifyOptions describes one restore test.
type VerifyOptions struct {
	Store  ObjectStore
	Bucket string
	Key    string
	Vault  *vault.Vault // nil means the active vault
	Now    func() time.Time
}

// VerifyReport is the outcome of a restore test.
type VerifyReport struct {
	Key             string    `json:"key"`
	Result          string    `json:"result"`
	Detail          string    `json:"detail"`
	Checks          []string  `json:"checks"`
	Encrypted       bool      `json:"encrypted"`
	KeyID           string    `json:"key_id,omitempty"`
	Manifest        *Manifest `json:"manifest,omitempty"`
	DurationSeconds float64   `json:"duration_seconds"`
	// Busy is true when the test did not run because another one was in
	// progress; such a report says nothing about the backup.
	Busy bool `json:"busy,omitempty"`
}

// verifyMu keeps restore tests from overlapping (each downloads a whole backup).
var verifyMu sync.Mutex

// VerifyBackup downloads a backup into a private temporary directory and checks
// everything a restore would rely on: the transfer, the decryption, the
// checksum in the manifest, SQLite's integrity check, the schema and the row
// counts of the key tables. It always returns a report; a failure is a
// "failed" result with the reason, not an error. The duration covers the whole
// exercise and is the measured recovery time.
func VerifyBackup(ctx context.Context, o VerifyOptions) *VerifyReport {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	started := now()
	if !verifyMu.TryLock() {
		rep := reportFor(o.Key, nil, ErrBusy, started, now())
		rep.Busy = true
		return rep
	}
	defer verifyMu.Unlock()

	work, err := os.MkdirTemp("", "lighthouse-verify-")
	if err != nil {
		return reportFor(o.Key, nil, err, started, now())
	}
	defer os.RemoveAll(work)

	ck, err := fetchAndCheck(ctx, o.Store, o.Bucket, o.Key, o.Vault, work)
	return reportFor(o.Key, ck, err, started, now())
}

// checked is a downloaded, decrypted and inspected backup.
type checked struct {
	Manifest  *Manifest
	DBPath    string
	DBType    string
	SHA256    string
	Encrypted bool
	KeyID     string
	Checks    []string
}

// fetchAndCheck downloads key into workDir, decrypts and unpacks it, and runs
// the checks. On a failed check it still returns what it learned together with
// the error.
func fetchAndCheck(ctx context.Context, store ObjectStore, bucket, key string, v *vault.Vault, workDir string) (*checked, error) {
	ck := &checked{}
	if store == nil {
		return ck, errors.New("no backup destination is configured")
	}
	entry, ok := ParseObjectName(key)
	if !ok {
		return ck, fmt.Errorf("%q is not a LightHouse backup", key)
	}
	if v == nil {
		v = vault.Active()
	}

	archive := filepath.Join(workDir, "download")
	if err := store.Download(ctx, bucket, key, archive); err != nil {
		return ck, fmt.Errorf("download failed: %w", err)
	}
	st, err := os.Stat(archive)
	if err != nil {
		return ck, err
	}
	ck.Checks = append(ck.Checks, fmt.Sprintf("downloaded %d bytes", st.Size()))

	f, err := os.Open(archive)
	if err != nil {
		return ck, err
	}
	defer f.Close()
	br := bufio.NewReader(f)
	head, _ := br.Peek(8)

	var plain io.Reader = br
	if entry.Encrypted && !vault.HasStreamMagic(head) {
		// An encrypted backup swapped for a plain archive would otherwise be
		// accepted without any authentication.
		return ck, errors.New("the backup is named as encrypted but its content is not: it may have been replaced")
	}
	if vault.HasStreamMagic(head) {
		ck.Encrypted = true
		if v == nil {
			return ck, errors.New("the backup is encrypted and there is no master key to open it: set LIGHTHOUSE_MASTER_KEY or MASTER_KEY_FILE")
		}
		dr, id, err := v.NewDecryptReader(br)
		if err != nil {
			if errors.Is(err, vault.ErrUnknownKey) {
				return ck, fmt.Errorf("the backup is encrypted with key id %s, which is not in the key ring: add that key (LIGHTHOUSE_MASTER_KEY_PREVIOUS) to open it", id)
			}
			return ck, fmt.Errorf("opening the encrypted backup: %w", err)
		}
		plain, ck.KeyID = dr, id
		ck.Checks = append(ck.Checks, "decrypted with key id "+id)
	}

	ex, err := readArchive(plain, workDir)
	if err != nil {
		return ck, readError(err)
	}
	// readArchive stops at the end of the tar data; reading on to the end of the
	// stream makes the decryption authenticate its final chunk.
	if _, err := io.Copy(io.Discard, plain); err != nil {
		return ck, readError(err)
	}
	ck.Manifest, ck.DBPath, ck.DBType, ck.SHA256 = ex.Manifest, ex.DBPath, ex.DBType, ex.SHA256
	if ex.Manifest != nil {
		ck.Checks = append(ck.Checks, "checksum matches the manifest")
	} else {
		ck.Checks = append(ck.Checks, "no manifest (backup from an older version): checksum not available")
	}

	switch ex.DBType {
	case "postgres":
		if err := checkPostgresDump(ex.DBPath); err != nil {
			return ck, err
		}
		ck.Checks = append(ck.Checks, "PostgreSQL dump header present (restore it with pg_restore)")
	default:
		if err := checkSQLite(ex, ck); err != nil {
			return ck, err
		}
	}
	return ck, nil
}

func readError(err error) error {
	switch {
	case errors.Is(err, vault.ErrStreamCorrupt):
		return fmt.Errorf("%w: the backup is damaged, was cut short, or was encrypted with a different key", err)
	case errors.Is(err, ErrChecksum):
		return err
	}
	return fmt.Errorf("unpacking the backup: %w", err)
}

func checkSQLite(ex *extracted, ck *checked) error {
	rep, err := InspectSQLite(ex.DBPath)
	if err != nil {
		return fmt.Errorf("the restored database cannot be opened: %w", err)
	}
	if !rep.IntegrityOK {
		return fmt.Errorf("the restored database failed PRAGMA integrity_check: %s", rep.Integrity)
	}
	ck.Checks = append(ck.Checks, "PRAGMA integrity_check ok")
	if len(rep.Missing) > 0 {
		return fmt.Errorf("the restored database lacks required tables: %s", strings.Join(rep.Missing, ", "))
	}
	ck.Checks = append(ck.Checks, "schema check ok")
	if m := ex.Manifest; m != nil && len(m.Tables) > 0 {
		if diffs := compareTables(m.Tables, rep.Tables); len(diffs) > 0 {
			return fmt.Errorf("row counts differ from the manifest: %s", strings.Join(diffs, "; "))
		}
		ck.Checks = append(ck.Checks, fmt.Sprintf("row counts of %d key tables match the manifest", len(m.Tables)))
	} else {
		ck.Checks = append(ck.Checks, fmt.Sprintf("%d users", rep.Tables["users"]))
	}
	if m := ex.Manifest; m != nil && m.SchemaMarker != "" && m.SchemaMarker != rep.SchemaMarker {
		return errors.New("the table definitions differ from the manifest")
	}
	return nil
}

// checkPostgresDump checks for the "PGDMP" header every custom-format dump has.
func checkPostgresDump(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, 5)
	if _, err := io.ReadFull(f, head); err != nil || string(head) != "PGDMP" {
		return errNotPostgresDump
	}
	return nil
}
