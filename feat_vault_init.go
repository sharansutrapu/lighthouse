package main

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"time"

	"lighthouse/backup"
	"lighthouse/db"
	"lighthouse/vault"
)

// featureSecretAAD binds secrets sealed through SetFeatureSecret to their column.
const featureSecretAAD = "feature_settings.value"

func init() {
	// Every secret stored with SetFeatureSecret is sealed by the vault from
	// here on (see featureconfig.go); rows holding secrets are part of
	// migration, rotation and status like any tagged column.
	sealSecret = sealFeatureSecret
	openSecret = openFeatureSecret
	db.RegisterProtectedColumn(db.ProtectedColumn{
		Table: "feature_settings", Column: "value", PrimaryKey: "setting_key",
		Filter: "secret = ?", FilterArgs: []interface{}{true},
	})
}

func sealFeatureSecret(plain string) (string, error) {
	v := vault.Active()
	if v == nil {
		return plain, nil
	}
	return v.Seal(plain, featureSecretAAD)
}

func openFeatureSecret(stored string) (string, error) {
	v := vault.Active()
	if v == nil {
		if vault.IsSealed(stored) {
			return "", errors.New("the secret is encrypted but the secrets vault is not initialised")
		}
		return stored, nil
	}
	return v.Open(stored, featureSecretAAD)
}

// masterKeyFilePath is where a generated master key is kept: beside the
// database, like the signing key. In-memory databases have no such place.
func masterKeyFilePath(dbPath string) string {
	if dbPath == "" || dbPath == ":memory:" {
		return ""
	}
	return filepath.Join(filepath.Dir(dbPath), "master.key")
}

// applyPendingRestoreAtStart swaps in a restore that was staged by the admin
// API or `lighthouse restore`. It must run before the database is opened: a
// live SQLite file is never replaced while something has it open. A staged
// restore that fails its checks is left where it is and the server starts on
// the current database, so a bad restore can never lock anyone out.
func applyPendingRestoreAtStart(dbPath string) {
	backup.NodeName = NodeID
	if dbPath == ":memory:" || os.Getenv("DB_TYPE") == "postgres" {
		return
	}
	applied, err := backup.ApplyPending(dbPath, time.Now())
	switch {
	case err != nil:
		log.Printf("[Restore] A staged restore could not be applied and was left in place (starting on the current database): %q", err.Error())
	case applied != nil:
		log.Printf("[Restore] Applied the staged restore of %q; the previous database was kept beside it as %q", applied.BackupKey, dbPath+".pre-restore-*")
	}
}

// initVault finds or creates the master key, verifies that it opens every
// encrypted value, encrypts legacy plaintext and activates the vault. It must
// run right after the database is opened and before anything reads a secret.
// An error means the server must not start: the alternative is silently
// running with secrets it cannot read, or with a freshly generated key.
func initVault(dbPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	src := vault.SourcesFromEnv(masterKeyFilePath(dbPath))
	v, report, err := vault.Init(ctx, db.GormDB, src, vault.InitOptions{Ephemeral: dbPath == ":memory:"})
	if err != nil {
		return err
	}
	if v == nil {
		log.Printf("[Vault] No persistent location for a master key (set LIGHTHOUSE_MASTER_KEY or MASTER_KEY_FILE): secrets are stored unencrypted")
		return nil
	}
	vault.Activate(v)

	if report.KeyCreated {
		log.Printf("[Vault] Generated a new master key at %s (key id %s). Back it up separately from the data volume: without it, encrypted secrets and backups cannot be read. `lighthouse secrets export-key` prints it.", report.KeyFile, report.KeyID)
	}
	log.Printf("[Vault] Encryption at rest is on (key id %s, source: %s): %d secret values encrypted, %d of them by this start",
		report.KeyID, report.Source, report.Status.Sealed, report.Migrated.Sealed)
	return nil
}
