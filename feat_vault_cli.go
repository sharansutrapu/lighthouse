package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"

	"lighthouse/db"
	"lighthouse/vault"
)

const secretsUsage = `usage: lighthouse secrets <command>

Commands:
  status                           Show the master key id and how many secrets are encrypted (never prints a secret)
  migrate                          Encrypt secrets that are still stored in plaintext (idempotent)
  rotate --new-key-file <file>     Re-encrypt every secret under a new master key; the old key stays readable
  export-key [--all]               Print the master key once so it can be stored away from the data volume`

// cliDatabasePath resolves the database the CLI works on the same way the
// server does: DB_PATH, else the container's data volume, else ./lighthouse.db.
func cliDatabasePath() string {
	if p := strings.TrimSpace(os.Getenv("DB_PATH")); p != "" {
		return p
	}
	if st, err := os.Stat("/app/data"); err == nil && st.IsDir() {
		return "/app/data/lighthouse.db"
	}
	return "lighthouse.db"
}

// openCLIDatabase opens the on-disk database for a CLI command and returns the
// function that releases it.
func openCLIDatabase() (path string, closeFn func(), err error) {
	path = cliDatabasePath()
	if path == ":memory:" {
		return "", nil, errors.New("an in-memory database has nothing to work on; set DB_PATH to the database file")
	}
	if err := db.InitDB(path); err != nil {
		return "", nil, fmt.Errorf("open database: %w", err)
	}
	return path, func() {
		if db.DB != nil {
			_ = db.DB.Close()
		}
	}, nil
}

// runSecretsCLI implements `lighthouse secrets <status|migrate|rotate|export-key>`.
func runSecretsCLI(args []string) error {
	if len(args) == 0 {
		return errors.New(secretsUsage)
	}
	switch args[0] {
	case "status":
		return secretsStatusCLI(args[1:])
	case "migrate":
		return secretsMigrateCLI(args[1:])
	case "rotate":
		return secretsRotateCLI(args[1:])
	case "export-key":
		return secretsExportKeyCLI(args[1:])
	case "help", "-h", "--help":
		fmt.Println(secretsUsage)
		return nil
	}
	return fmt.Errorf("unknown secrets command %q\n\n%s", args[0], secretsUsage)
}

func cliFlagSet(name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

func printVaultStatus(w io.Writer, st *vault.Status, v *vault.Vault) {
	fmt.Fprintf(w, "  encrypted values   %d\n", st.Sealed)
	fmt.Fprintf(w, "  plaintext values   %d\n", st.Plain)
	fmt.Fprintf(w, "  empty              %d\n", st.Empty)
	ids := make([]string, 0, len(st.ByKey))
	for id := range st.ByKey {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		marker := ""
		if v != nil && id == v.KeyID() {
			marker = " (current)"
		}
		fmt.Fprintf(w, "  sealed with key    %s%s: %d\n", id, marker, st.ByKey[id])
	}
	if len(st.MissingKeys) > 0 {
		fmt.Fprintf(w, "  PROBLEM            values sealed with key(s) %s that are not in the key ring\n", strings.Join(st.MissingKeys, ", "))
	}
	if st.Unreadable > 0 {
		fmt.Fprintf(w, "  PROBLEM            %d value(s) cannot be opened (altered, corrupt or moved between fields)\n", st.Unreadable)
	}
	fmt.Fprintln(w, "  columns:")
	for _, c := range st.Columns {
		fmt.Fprintf(w, "    %-44s encrypted %-3d plaintext %-3d empty %d\n", c.Table+"."+c.Column, c.Sealed, c.Plain, c.Empty)
	}
}

func secretsStatusCLI(args []string) error {
	if err := cliFlagSet("status").Parse(args); err != nil {
		return err
	}
	dbPath, closeDB, err := openCLIDatabase()
	if err != nil {
		return err
	}
	defer closeDB()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cols := db.ProtectedColumns()

	fmt.Println("Secrets vault")
	fmt.Printf("  database           %s\n", dbPath)
	ring, err := vault.SourcesFromEnv(masterKeyFilePath(dbPath)).Load()
	switch {
	case errors.Is(err, vault.ErrNoKey):
		fmt.Println("  master key         none found: new secrets are stored in plaintext until one is created (`lighthouse secrets migrate`)")
		st, inspectErr := vault.Inspect(ctx, db.GormDB, nil, cols)
		if inspectErr != nil {
			return inspectErr
		}
		printVaultStatus(os.Stdout, st, nil)
		if st.Sealed > 0 {
			return fmt.Errorf("the database holds %d encrypted values but no master key is available", st.Sealed)
		}
		return nil
	case err != nil:
		return err
	}
	v, err := vault.New(ring.Keys...)
	if err != nil {
		return err
	}
	where := ring.Source
	if ring.File != "" {
		where += " " + ring.File
	}
	fmt.Printf("  master key         key id %s (source: %s)\n", v.KeyID(), where)
	fmt.Printf("  key ring           %s\n", strings.Join(v.KeyIDs(), ", "))
	st, err := vault.Inspect(ctx, db.GormDB, v, cols)
	if err != nil {
		return err
	}
	printVaultStatus(os.Stdout, st, v)
	if len(st.MissingKeys) > 0 || st.Unreadable > 0 {
		return errors.New("some encrypted values cannot be opened with the key ring")
	}
	return nil
}

func secretsMigrateCLI(args []string) error {
	if err := cliFlagSet("migrate").Parse(args); err != nil {
		return err
	}
	dbPath, closeDB, err := openCLIDatabase()
	if err != nil {
		return err
	}
	defer closeDB()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	v, report, err := vault.Init(ctx, db.GormDB, vault.SourcesFromEnv(masterKeyFilePath(dbPath)), vault.InitOptions{})
	if err != nil {
		return err
	}
	if v == nil {
		return errors.New("there is no place to keep a master key: set LIGHTHOUSE_MASTER_KEY or MASTER_KEY_FILE")
	}
	if report.KeyCreated {
		fmt.Printf("Created a master key at %s (key id %s). Back it up away from the data volume: `lighthouse secrets export-key`.\n", report.KeyFile, report.KeyID)
	}
	fmt.Printf("Encrypted %d plaintext value(s); %d value(s) were already encrypted with key id %s.\n", report.Migrated.Sealed, report.Migrated.Current, report.KeyID)
	return nil
}

func secretsExportKeyCLI(args []string) error {
	flags := cliFlagSet("export-key")
	all := flags.Bool("all", false, "also print previous keys")
	if err := flags.Parse(args); err != nil {
		return err
	}
	ring, err := vault.SourcesFromEnv(masterKeyFilePath(cliDatabasePath())).Load()
	if errors.Is(err, vault.ErrNoKey) {
		return errors.New("no master key found; nothing to export")
	}
	if err != nil {
		return err
	}
	keys := ring.Keys[:1]
	if *all {
		keys = ring.Keys
	}
	for _, k := range keys {
		fmt.Println(vault.EncodeKey(k))
	}
	fmt.Fprintf(os.Stderr, "Master key id %s (%s). Store it away from the data volume, for example in a password manager: backups and the secrets in the database cannot be read without it.\n",
		vault.KeyID(ring.Keys[0]), ring.Source)
	return nil
}

func secretsRotateCLI(args []string) error {
	flags := cliFlagSet("rotate")
	newKeyFile := flags.String("new-key-file", "", "file holding the new key (created with a random key if it does not exist)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*newKeyFile) == "" {
		return errors.New("usage: lighthouse secrets rotate --new-key-file <file>")
	}
	dbPath, closeDB, err := openCLIDatabase()
	if err != nil {
		return err
	}
	defer closeDB()

	ring, err := vault.SourcesFromEnv(masterKeyFilePath(dbPath)).Load()
	if errors.Is(err, vault.ErrNoKey) {
		return errors.New("nothing to rotate: no master key exists yet (run `lighthouse secrets migrate` first)")
	}
	if err != nil {
		return err
	}

	var newKey []byte
	if keys, readErr := vault.ReadKeyFile(*newKeyFile); readErr == nil {
		newKey = keys[0]
	} else if errors.Is(readErr, fs.ErrNotExist) {
		if newKey, err = vault.CreateKeyFile(*newKeyFile); err != nil {
			return err
		}
		fmt.Printf("Generated a new master key in %s (key id %s).\n", *newKeyFile, vault.KeyID(newKey))
	} else {
		return readErr
	}
	newID := vault.KeyID(newKey)
	// A key that is already the current one means an earlier run was interrupted
	// after it installed the key: finish the re-encryption instead of refusing.
	resume := newID == vault.KeyID(ring.Keys[0])
	if !resume {
		for _, k := range ring.Keys {
			if vault.KeyID(k) == newID {
				return fmt.Errorf("key id %s is an older key of this installation, not a new one; choose a different key", newID)
			}
		}
	}

	rotated := ring.Keys
	if !resume {
		rotated = append([][]byte{newKey}, ring.Keys...)
	}
	rotatedVault, err := vault.New(rotated...)
	if err != nil {
		return err
	}
	// The key file is rewritten first, with the new key current and the old
	// ones kept, so a crash half-way through re-encryption leaves a ring that
	// opens every value; running the command again simply finishes the job.
	persisted := ring.File != ""
	if !resume && persisted {
		if err := vault.WriteKeyFile(ring.File, rotatedVault.Keys()); err != nil {
			return fmt.Errorf("updating key file %s: %w", ring.File, err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	report, err := vault.Rotate(ctx, db.GormDB, rotatedVault, db.ProtectedColumns())
	if err != nil {
		return fmt.Errorf("re-encryption stopped (run the command again to resume): %w", err)
	}
	fmt.Printf("Re-encrypted %d value(s) under key id %s; %d were already current.\n", report.Resealed+report.Sealed, rotatedVault.KeyID(), report.Current)
	for _, problem := range report.Unreadable {
		fmt.Printf("  left untouched, cannot be opened: %s\n", problem)
	}

	st, err := vault.Inspect(ctx, db.GormDB, rotatedVault, db.ProtectedColumns())
	if err != nil {
		return err
	}
	if len(report.Unreadable) > 0 || st.Unreadable > 0 || len(st.MissingKeys) > 0 {
		return errors.New("rotation finished with values that could not be re-encrypted")
	}

	switch {
	case persisted && ring.Source == "environment":
		fmt.Printf("%s was updated, but LIGHTHOUSE_MASTER_KEY is set in the environment and takes precedence: set it to the new key and move the old one to LIGHTHOUSE_MASTER_KEY_PREVIOUS.\n", ring.File)
	case persisted:
		fmt.Printf("%s now lists the new key first and keeps the old one so older backups stay readable.\n", ring.File)
	default:
		fmt.Printf("LIGHTHOUSE_MASTER_KEY comes from the environment, so it could not be updated here. Set LIGHTHOUSE_MASTER_KEY to the key in %s and put the old key in LIGHTHOUSE_MASTER_KEY_PREVIOUS before restarting.\n", *newKeyFile)
	}
	fmt.Println("Restart LightHouse so new secrets and backups use the new key. Keep the old key until every backup made with it has expired.")
	return nil
}
