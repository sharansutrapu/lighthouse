package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"lighthouse/db"
	"lighthouse/vault"
)

// AppVersion and NodeName are stamped into every manifest; main sets them at
// start-up.
var (
	AppVersion = "dev"
	NodeName   = ""
)

// Config holds the backup settings that are not columns of db.Setting. The
// application supplies them through ConfigSource (they live in feature
// settings, see feat_vault_backup_config.go).
type Config struct {
	// Encrypt seals backup archives with the vault key.
	Encrypt bool
	// Retention applies to scheduled and manual backups; PreChangeKeep is how
	// many "before an update/deploy" backups to keep.
	Retention     Policy
	PreChangeKeep int
	// VerifyEnabled and VerifyInterval drive the scheduled restore tests.
	VerifyEnabled  bool
	VerifyInterval time.Duration
	// LocalDir is the directory of the local provider.
	LocalDir string
}

// DefaultConfig is what an installation gets before anyone changes a setting:
// unencrypted (a key kept on the same volume as the backups protects nothing,
// so encryption is an explicit choice), the last 30 backups kept, and a weekly
// restore test.
func DefaultConfig() Config {
	return Config{
		Retention:      Policy{KeepLast: 30},
		PreChangeKeep:  5,
		VerifyEnabled:  true,
		VerifyInterval: 7 * 24 * time.Hour,
		LocalDir:       DefaultLocalDir(),
	}
}

// ConfigSource returns the current Config. The application replaces it with a
// reader of its settings.
var ConfigSource = DefaultConfig

// DefaultLocalDir is where the local provider keeps backups: LIGHTHOUSE_BACKUP_DIR,
// else a "backups" directory beside the database. It is deployment
// configuration on purpose: letting the UI choose a server path would let an
// administrator write files anywhere the process can.
func DefaultLocalDir() string {
	if d := strings.TrimSpace(os.Getenv("LIGHTHOUSE_BACKUP_DIR")); d != "" {
		return d
	}
	if p := db.SQLitePath(); p != "" {
		return filepath.Join(filepath.Dir(p), "backups")
	}
	if p := strings.TrimSpace(os.Getenv("DB_PATH")); p != "" && p != ":memory:" {
		return filepath.Join(filepath.Dir(p), "backups")
	}
	if st, err := os.Stat("/app/data"); err == nil && st.IsDir() {
		return "/app/data/backups"
	}
	return ""
}

// StoreFromSettings builds the object store the backup settings point at and
// the bucket to use with it. The messages match what RunBackup always said.
func StoreFromSettings(ctx context.Context, s db.Setting, localDir string) (ObjectStore, string, error) {
	var store ObjectStore
	var err error
	switch s.BackupProvider {
	case "s3":
		store, err = NewS3Provider(s.BackupEndpoint, s.BackupAuth1, s.BackupAuth2, s.BackupRegion)
	case "gcs":
		store, err = NewGCSProvider(ctx, s.BackupAuth1)
	case "azure":
		store, err = NewAzureProvider(s.BackupAuth1, s.BackupAuth2)
	case "local":
		var local *LocalProvider
		if local, err = NewLocalProvider(localDir); err == nil {
			store = local
		}
		s.BackupBucket = ""
	default:
		return nil, "", fmt.Errorf("unknown backup provider: %s", s.BackupProvider)
	}
	if err != nil {
		return nil, "", fmt.Errorf("failed to initialize provider %s: %v", s.BackupProvider, err)
	}
	return store, s.BackupBucket, nil
}

// ErrBusy is returned when a backup, restore or restore test is already running.
var ErrBusy = errors.New("another backup or restore is already running")

// opMu serialises everything that snapshots, uploads, downloads or replaces the
// database, so a scheduled run, a manual run and a restore never overlap.
var opMu sync.Mutex

// RunOptions describes one backup.
type RunOptions struct {
	Store  ObjectStore
	Bucket string
	// Kind is KindBackup (default), KindPreChange or KindPreRestore.
	Kind   string
	Reason string
	// Encrypt seals the archive with Vault (default: the active vault).
	Encrypt bool
	Vault   *vault.Vault
	// Retention is applied to backups of the same kind after a successful upload.
	Retention Policy
	// SkipUpload builds the archive but does not store it (test hook).
	SkipUpload bool
	Now        func() time.Time
}

// Result describes a finished backup.
type Result struct {
	Key             string   `json:"key"`
	Kind            string   `json:"kind"`
	Size            int64    `json:"size"`
	SHA256          string   `json:"sha256"`
	Encrypted       bool     `json:"encrypted"`
	KeyID           string   `json:"key_id,omitempty"`
	DurationSeconds float64  `json:"duration_seconds"`
	Pruned          []string `json:"pruned,omitempty"`
	PruneError      string   `json:"prune_error,omitempty"`
	Manifest        Manifest `json:"manifest"`
}

// Run takes one backup: snapshot, manifest, tar.gz, optional encryption,
// upload, then retention. It returns ErrBusy instead of waiting when another
// backup or restore is in progress.
func Run(ctx context.Context, o RunOptions) (*Result, error) {
	if !opMu.TryLock() {
		return nil, ErrBusy
	}
	defer opMu.Unlock()
	return run(ctx, o)
}

func run(ctx context.Context, o RunOptions) (*Result, error) {
	start := time.Now()
	now := o.Now
	if now == nil {
		now = time.Now
	}
	kind := o.Kind
	if kind == "" {
		kind = KindBackup
	}
	v := o.Vault
	if v == nil {
		v = vault.Active()
	}
	if o.Encrypt && v == nil {
		return nil, errors.New("backup encryption is on but there is no master key: set LIGHTHOUSE_MASTER_KEY or MASTER_KEY_FILE, or switch encryption off")
	}
	if o.Store == nil && !o.SkipUpload {
		return nil, errors.New("no backup destination is configured")
	}

	// Everything lives in one private directory that is removed on every exit.
	work, err := os.MkdirTemp("", "lighthouse-backup-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)

	snap, err := takeSnapshot(ctx, work)
	if err != nil {
		return nil, err
	}
	sum, size, err := hashFile(snap.Path)
	if err != nil {
		return nil, err
	}

	m := Manifest{
		Format: manifestFormat, App: "lighthouse", AppVersion: AppVersion, CreatedAt: now().UTC(),
		Reason: o.Reason, Node: NodeName, DBType: snap.DBType, DBFile: DatabaseEntry,
		DBSHA256: sum, DBBytes: size, Consistent: snap.Consistent, Encrypted: o.Encrypt,
	}
	if snap.DBType == "postgres" {
		m.DBFile = PostgresEntry
	}
	if v != nil {
		m.KeyID = v.KeyID()
	}
	if snap.DBType == "sqlite" {
		rep, inspectErr := InspectSQLite(snap.Path)
		switch {
		case inspectErr == nil && rep.IntegrityOK:
			m.SchemaMarker, m.Tables = rep.SchemaMarker, rep.Tables
		case snap.Consistent:
			// VACUUM INTO writes a fresh, valid database: a bad one means trouble.
			if inspectErr == nil {
				inspectErr = fmt.Errorf("integrity check: %s", rep.Integrity)
			}
			return nil, fmt.Errorf("the database snapshot failed verification: %w", inspectErr)
		default:
			log.Printf("[Backup] The copied database file could not be verified (%v); archiving it as is", inspectErr)
		}
	}

	manifestJSON, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	archive := filepath.Join(work, "archive.tar.gz")
	if err := writeArchive(archive, []archiveEntry{
		{name: ManifestName, data: manifestJSON},
		{name: m.DBFile, src: snap.Path},
	}); err != nil {
		return nil, fmt.Errorf("failed to compress database: %v", err)
	}

	upload := archive
	if o.Encrypt {
		upload = archive + ".enc"
		if err := encryptFile(v, archive, upload); err != nil {
			return nil, fmt.Errorf("failed to encrypt the backup: %w", err)
		}
		_ = os.Remove(archive)
	}
	uploadSum, uploadSize, err := hashFile(upload)
	if err != nil {
		return nil, err
	}

	key := ObjectName(kind, m.CreatedAt, o.Encrypt)
	if !o.SkipUpload {
		if err := o.Store.Upload(ctx, o.Bucket, key, upload); err != nil {
			return nil, fmt.Errorf("upload failed: %v", err)
		}
	}

	res := &Result{
		Key: key, Kind: kind, Size: uploadSize, SHA256: uploadSum, Encrypted: o.Encrypt, KeyID: m.KeyID, Manifest: m,
	}
	if !o.SkipUpload && o.Retention.Enabled() {
		pruned, pruneErr := prune(ctx, o.Store, o.Bucket, kind, o.Retention, key)
		res.Pruned = pruned
		if pruneErr != nil {
			res.PruneError = pruneErr.Error()
			log.Printf("[Backup] Retention could not delete everything it wanted to: %v", pruneErr)
		}
	}
	res.DurationSeconds = time.Since(start).Seconds()
	return res, nil
}

func hashFile(path string) (sum string, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := newHashingWriter(io.Discard)
	if _, err := io.Copy(h, f); err != nil {
		return "", 0, err
	}
	return h.Sum(), h.n, nil
}

// encryptFile writes src to dst through the vault's stream cipher.
func encryptFile(v *vault.Vault, src, dst string) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(dst)
		}
	}()
	w, err := v.NewEncryptWriter(out)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, in); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return out.Sync()
}

// ListBackups returns every LightHouse backup in the store, newest first.
// Objects that do not follow the naming scheme are ignored, so a shared bucket
// is never misread (or pruned).
func ListBackups(ctx context.Context, store ObjectStore, bucket string) ([]Entry, error) {
	objects, err := store.List(ctx, bucket, objectPrefix)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	for _, o := range objects {
		e, ok := ParseObjectName(o.Key)
		if !ok {
			continue
		}
		e.Size = o.Size
		entries = append(entries, e)
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Time.After(entries[j].Time) })
	return entries, nil
}

// Prune applies the retention policy to the backups of one kind and returns
// the keys it deleted. The newest backup and the newest backup that passed a
// restore test are never deleted. A failed listing deletes nothing.
func Prune(ctx context.Context, store ObjectStore, bucket, kind string, p Policy) ([]string, error) {
	return prune(ctx, store, bucket, kind, p)
}

func prune(ctx context.Context, store ObjectStore, bucket, kind string, p Policy, protect ...string) ([]string, error) {
	entries, err := ListBackups(ctx, store, bucket)
	if err != nil {
		return nil, fmt.Errorf("listing backups: %w", err)
	}
	var ofKind []Entry
	for _, e := range entries {
		if e.Kind == kind {
			ofKind = append(ofKind, e)
		}
	}
	if verified := NewestVerifiedKey(); verified != "" {
		protect = append(protect, verified)
	}

	var deleted []string
	var failures []string
	for _, key := range SelectForDeletion(ofKind, p, protect...) {
		if err := store.Delete(ctx, bucket, key); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", key, err))
			continue
		}
		deleted = append(deleted, key)
	}
	if len(failures) > 0 {
		return deleted, errors.New(strings.Join(failures, "; "))
	}
	return deleted, nil
}
