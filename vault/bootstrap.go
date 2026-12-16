package vault

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"

	"lighthouse/db"
)

// ErrKeyUnavailable means the database holds encrypted values that the
// available keys cannot open. Starting anyway would either fail on every read
// or, worse, tempt a caller into generating a replacement key.
var ErrKeyUnavailable = errors.New("encrypted data cannot be opened with the available master key")

// InitOptions tunes Init.
type InitOptions struct {
	// Ephemeral allows a throwaway in-memory key. Only sensible when the
	// database itself is in memory.
	Ephemeral bool
}

// InitReport describes how the vault came up.
type InitReport struct {
	// Enabled is false when there was nowhere to keep a key, so secrets stay
	// as they are rather than being encrypted with a key that would be lost.
	Enabled    bool          `json:"enabled"`
	KeyID      string        `json:"key_id"`
	Source     string        `json:"source"`
	KeyCreated bool          `json:"key_created"`
	KeyFile    string        `json:"key_file"`
	Migrated   MigrateReport `json:"migrated"`
	Status     *Status       `json:"status"`
}

// Init finds the master key (environment, key file, or a new key file), checks
// that it opens everything that is already encrypted, and encrypts legacy
// plaintext. It never replaces or re-creates a key when encrypted data exists:
// a missing or wrong key is reported, not papered over. The caller activates
// the returned vault.
func Init(ctx context.Context, g *gorm.DB, src Sources, opts InitOptions) (*Vault, *InitReport, error) {
	cols := db.ProtectedColumns()
	report := &InitReport{}

	ring, err := src.Load()
	switch {
	case err == nil:
	case errors.Is(err, ErrNoKey):
		sealed, countErr := CountSealed(ctx, g, cols)
		if countErr != nil {
			return nil, nil, countErr
		}
		if sealed > 0 {
			return nil, nil, fmt.Errorf("%w: the database holds %d encrypted values but no master key was found. Provide it with LIGHTHOUSE_MASTER_KEY or MASTER_KEY_FILE (or restore the key file%s). LightHouse will not generate a new key, because that would make those values permanently unreadable",
				ErrKeyUnavailable, sealed, keyFileHint(src))
		}
		switch file := src.KeyFile(); {
		case file != "":
			key, createErr := CreateKeyFile(file)
			if createErr != nil {
				return nil, nil, fmt.Errorf("creating the master key file: %w", createErr)
			}
			source := "generated key file"
			if src.File != "" {
				source = "MASTER_KEY_FILE"
			}
			ring = &Ring{Keys: [][]byte{key}, Source: source, File: file}
			report.KeyCreated = true
		case opts.Ephemeral:
			key, genErr := GenerateKey()
			if genErr != nil {
				return nil, nil, genErr
			}
			ring = &Ring{Keys: [][]byte{key}, Source: "in-memory (ephemeral)"}
		default:
			return nil, report, nil
		}
	default:
		return nil, nil, err
	}

	v, err := New(ring.Keys...)
	if err != nil {
		return nil, nil, err
	}
	v.SetSource(ring.Source)
	if ring.File != "" {
		v.SetReloader(func() ([][]byte, error) {
			r, err := src.Load()
			if err != nil {
				return nil, err
			}
			return r.Keys, nil
		})
	}
	report.Enabled, report.KeyID, report.Source, report.KeyFile = true, v.KeyID(), ring.Source, ring.File

	status, err := Inspect(ctx, g, v, cols)
	if err != nil {
		return nil, nil, err
	}
	if len(status.MissingKeys) > 0 {
		return nil, nil, fmt.Errorf("%w: values are sealed with key id(s) %v but the key ring holds %v. Add the missing key(s) with LIGHTHOUSE_MASTER_KEY_PREVIOUS or to the key file",
			ErrKeyUnavailable, status.MissingKeys, v.KeyIDs())
	}

	if report.Migrated, err = Migrate(ctx, g, v, cols); err != nil {
		return nil, nil, fmt.Errorf("encrypting existing secrets: %w", err)
	}
	if report.Status, err = Inspect(ctx, g, v, cols); err != nil {
		return nil, nil, err
	}
	return v, report, nil
}

func keyFileHint(src Sources) string {
	if file := src.KeyFile(); file != "" {
		return " " + file
	}
	return ""
}
