package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"lighthouse/backup"
	"lighthouse/db"
	"lighthouse/vault"
)

const restoreUsage = `usage: lighthouse restore <backup-name|latest> [options]

Downloads a backup, decrypts it, checks its checksum, integrity and schema, takes a
safety backup of the current database and stages the restored one next to it. The swap
happens the next time LightHouse starts; the live database file is never overwritten.

Options:
  --provider <local|s3|gcs|azure>  where the backups are (default: the provider in the backup settings, else local)
  --bucket <name>                  bucket or container
  --endpoint <url> --region <r>    S3 endpoint and region
  --dir <path>                     directory for the local provider (default: LIGHTHOUSE_BACKUP_DIR or <data dir>/backups)
  --dry-run                        only download and verify; change nothing
  --yes                            do not ask for confirmation
  --output <file>                  PostgreSQL backups: write the verified dump here (restore it with pg_restore)

With --provider, credentials come from LIGHTHOUSE_BACKUP_AUTH1 and LIGHTHOUSE_BACKUP_AUTH2
(access key and secret key, the GCS service-account JSON, or the Azure account name and key).
An encrypted backup needs the master key: LIGHTHOUSE_MASTER_KEY, MASTER_KEY_FILE or master.key beside the database.`

// parseInterspersed parses flags that may come before or after the positional
// arguments ("restore latest --dry-run").
func parseInterspersed(flags *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := flags.Parse(args); err != nil {
			return nil, err
		}
		args = flags.Args()
		if len(args) == 0 {
			return positional, nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

// stdinIsTerminal reports whether a person is at the keyboard; tests replace it.
var stdinIsTerminal = func() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// runRestoreCLI implements `lighthouse restore <backup|latest>`.
func runRestoreCLI(args []string) error {
	flags := cliFlagSet("restore")
	provider := flags.String("provider", "", "")
	bucket := flags.String("bucket", "", "")
	endpoint := flags.String("endpoint", "", "")
	region := flags.String("region", "", "")
	dir := flags.String("dir", "", "")
	dryRun := flags.Bool("dry-run", false, "")
	yes := flags.Bool("yes", false, "")
	output := flags.String("output", "", "")
	positional, err := parseInterspersed(flags, args)
	if err != nil {
		return fmt.Errorf("%v\n\n%s", err, restoreUsage)
	}
	if len(positional) != 1 {
		return errors.New(restoreUsage)
	}
	target := strings.TrimSpace(positional[0])

	dbPath := cliDatabasePath()
	if dbPath == ":memory:" {
		return errors.New("an in-memory database has nothing to restore into; set DB_PATH to the database file")
	}
	postgres := os.Getenv("DB_TYPE") == "postgres"
	if postgres && *output == "" && !*dryRun {
		return errors.New("PostgreSQL backups are restored with pg_restore: add --output <file> to write the verified dump, or --dry-run to only verify")
	}
	_, statErr := os.Stat(dbPath)
	liveExists := statErr == nil

	// The database is opened when there is one: it holds the backup settings
	// (provider and credentials) and is what the safety backup copies. With
	// --provider and no database (a fresh volume after a disaster) none is needed.
	var v *vault.Vault
	ring, ringErr := vault.SourcesFromEnv(masterKeyFilePath(dbPath)).Load()
	switch {
	case ringErr == nil:
		if v, err = vault.New(ring.Keys...); err != nil {
			return err
		}
	case errors.Is(ringErr, vault.ErrNoKey):
	default:
		return ringErr
	}

	opened := false
	var settings db.Setting
	cfg := backup.DefaultConfig()
	if liveExists || postgres {
		if err := db.InitDB(dbPath); err != nil {
			return fmt.Errorf("open database: %w", err)
		}
		opened = true
		defer func() { _ = db.DB.Close() }()
		vault.Activate(v)
		defer vault.Activate(nil)
		cfg = backupV2Config()
		if *provider == "" {
			if err := db.GormDB.First(&settings, 1).Error; err != nil {
				return fmt.Errorf("could not read the backup settings (%v): pass --provider and the credentials in LIGHTHOUSE_BACKUP_AUTH1/2 instead", err)
			}
		}
	}
	if *dir != "" {
		cfg.LocalDir = *dir
	}
	if *provider != "" {
		settings = db.Setting{BackupProvider: *provider, BackupAuth1: os.Getenv("LIGHTHOUSE_BACKUP_AUTH1"), BackupAuth2: os.Getenv("LIGHTHOUSE_BACKUP_AUTH2")}
	}
	for _, o := range []struct {
		flag string
		dst  *string
	}{{*bucket, &settings.BackupBucket}, {*endpoint, &settings.BackupEndpoint}, {*region, &settings.BackupRegion}} {
		if o.flag != "" {
			*o.dst = o.flag
		}
	}
	if settings.BackupProvider == "" {
		settings.BackupProvider = "local"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	store, storeBucket, err := backup.StoreFromSettings(ctx, settings, cfg.LocalDir)
	if err != nil {
		return err
	}

	key := target
	if target == "latest" {
		entries, err := backup.ListBackups(ctx, store, storeBucket)
		if err != nil {
			return fmt.Errorf("listing backups: %s", backupSafeError(err))
		}
		key = ""
		for _, e := range entries {
			if e.Kind == backup.KindBackup {
				key = e.Key
				break
			}
		}
		if key == "" {
			return errors.New("there is no backup to restore")
		}
	} else if _, ok := backup.ParseObjectName(target); !ok {
		return fmt.Errorf("%q is not a LightHouse backup name (use `latest` or a name such as lighthouse_backup_20260101T020000.000Z.tar.gz)", target)
	}

	if !*dryRun && !*yes {
		if !stdinIsTerminal() {
			return errors.New("refusing to stage a restore without --yes (or use --dry-run to only verify)")
		}
		fmt.Printf("Stage a restore of %s? The current database is backed up first and replaced at the next start. Type yes to continue: ", key)
		answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(strings.ToLower(answer)) != "yes" {
			return errors.New("cancelled")
		}
	}

	opts := backup.RestoreOptions{Store: store, Bucket: storeBucket, Key: key, Vault: v, DryRun: *dryRun, LivePath: dbPath, ExportPath: *output}
	if postgres {
		opts.LivePath = ""
	} else if liveExists && opened && !*dryRun {
		safety, err := backup.NewLocalProvider(cfg.LocalDir)
		if err != nil {
			return fmt.Errorf("the safety backup needs a local directory: %w", err)
		}
		opts.SafetyStore, opts.SafetyEncrypt = safety, cfg.Encrypt && v != nil
	}

	res, err := backup.Restore(ctx, opts)
	if res != nil && res.Report != nil {
		fmt.Printf("Backup %s\n", key)
		for _, check := range res.Report.Checks {
			fmt.Printf("  ✓ %s\n", check)
		}
		if res.Report.Result == backup.ResultOK {
			fmt.Printf("Verified in %.1fs: that is how long getting this backup into a restorable state takes on this machine.\n", res.Report.DurationSeconds)
		}
	}
	if err != nil {
		return errors.New(backupSafeError(err))
	}
	switch {
	case res.ExportedTo != "":
		fmt.Printf("The verified dump was written to %s. Restore it with: pg_restore --clean --if-exists --no-owner -d <database> %s\n", res.ExportedTo, res.ExportedTo)
	case res.DryRun:
		fmt.Println("Dry run: nothing was changed.")
	default:
		if res.SafetyKey != "" {
			fmt.Printf("Safety backup of the current database: %s (in %s)\n", res.SafetyKey, cfg.LocalDir)
		}
		fmt.Printf("Restore staged next to the database (%s.restore-pending). It is applied the next time LightHouse starts: restart it now. The replaced database is kept as %s.pre-restore-<time>.\n", dbPath, dbPath)
	}
	return nil
}
