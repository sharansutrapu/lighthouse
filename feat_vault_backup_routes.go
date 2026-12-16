package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"

	"lighthouse/backup"
	"lighthouse/db"
	"lighthouse/vault"
)

// Locations backups live in. The primary one is the provider named in the
// backup settings (a local directory while none is chosen); the local directory
// is also searched when the primary is remote, because "before a change" and
// "before a restore" safety copies are kept there.
const (
	locationPrimary = "primary"
	locationLocal   = "local"
)

type backupLocation struct {
	ID     string
	Label  string
	Store  backup.ObjectStore
	Bucket string
}

func init() {
	RegisterFeatureRoutes(registerBackupRoutes)
}

// registerBackupRoutes mounts backup & restore v2 and the vault status under
// /api/admin. They sit on the authenticated group, not the admin sub-group, so
// every handler verifies administrator rights against the database itself.
func registerBackupRoutes(r *echo.Group, _ *client.Client) {
	r.GET("/admin/backups", handleVaultBackupsList)
	r.POST("/admin/backups/run", handleVaultBackupsRun)
	r.POST("/admin/backups/verify", handleVaultBackupsVerify)
	r.POST("/admin/backups/restore", handleVaultBackupsRestore)
	r.DELETE("/admin/backups/restore", handleVaultBackupsCancelRestore)
	r.GET("/admin/backups/config", handleVaultBackupsConfigGet)
	r.PUT("/admin/backups/config", handleVaultBackupsConfigPut)
	r.GET("/admin/vault", handleVaultStatus)
	r.POST("/admin/vault/migrate", handleVaultMigrate)
}

// vaultRequireAdmin authenticates the caller and confirms from the database
// that they are an active administrator, never trusting the token's snapshot.
// When it returns false the response has been written.
func vaultRequireAdmin(c echo.Context) (*UserClaims, bool) {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		return nil, false
	}
	fresh := *claims
	if err := refreshClaimsFromDBOpts(&fresh, false); err != nil {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Account is not active"})
		return nil, false
	}
	if !fresh.IsAdmin {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		return nil, false
	}
	return &fresh, true
}

func apiError(c echo.Context, status int, msg string) error {
	return c.JSON(status, map[string]string{"error": msg})
}

// backupLocations resolves where this node keeps backups. problem describes a
// location that could not be set up; the others are still returned.
func backupLocations(ctx context.Context) (locs []backupLocation, problem error) {
	cfg := backupV2Config()
	var s db.Setting
	if err := db.GormDB.First(&s, 1).Error; err != nil {
		return nil, fmt.Errorf("could not read the backup settings: %w", err)
	}
	provider := s.BackupProvider
	if provider == "" {
		s.BackupProvider = "local"
	}
	store, bucket, err := backup.StoreFromSettings(ctx, s, cfg.LocalDir)
	if err != nil {
		problem = err
	} else {
		locs = append(locs, backupLocation{ID: locationPrimary, Label: backupLocationLabel(s, cfg.LocalDir), Store: store, Bucket: bucket})
	}
	if provider != "" && provider != "local" && cfg.LocalDir != "" {
		if local, lerr := backup.NewLocalProvider(cfg.LocalDir); lerr == nil {
			locs = append(locs, backupLocation{ID: locationLocal, Label: "Local directory " + local.Dir, Store: local})
		}
	}
	return locs, problem
}

func backupLocationLabel(s db.Setting, localDir string) string {
	switch s.BackupProvider {
	case "s3":
		return "S3 bucket " + s.BackupBucket
	case "gcs":
		return "Google Cloud Storage bucket " + s.BackupBucket
	case "azure":
		return "Azure container " + s.BackupBucket
	}
	return "Local directory " + localDir
}

func findBackupLocation(locs []backupLocation, id string) (backupLocation, bool) {
	if id == "" {
		id = locationPrimary
	}
	for _, l := range locs {
		if l.ID == id {
			return l, true
		}
	}
	return backupLocation{}, false
}

type backupVerificationView struct {
	Result          string    `json:"result"`
	CheckedAt       time.Time `json:"checked_at"`
	DurationSeconds float64   `json:"duration_seconds"`
	Detail          string    `json:"detail"`
}

type backupEntryView struct {
	backup.Entry
	Store        string                  `json:"store"`
	Verification *backupVerificationView `json:"verification"`
}

const maxBackupsListed = 200

// handleVaultBackupsList lists the backups of this node with their latest
// restore-test result. It covers this node's database only: in hub mode each
// spoke keeps (and lists) its own backups.
func handleVaultBackupsList(c echo.Context) error {
	if _, ok := vaultRequireAdmin(c); !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(c.Request().Context(), 45*time.Second)
	defer cancel()

	locs, problem := backupLocations(ctx)
	var problems []string
	if problem != nil {
		problems = append(problems, backupSafeError(problem))
	}

	verifications, _ := backup.LatestVerifications()
	entries := []backupEntryView{}
	for _, loc := range locs {
		listed, err := backup.ListBackups(ctx, loc.Store, loc.Bucket)
		if err != nil {
			problems = append(problems, loc.Label+": "+backupSafeError(err))
			continue
		}
		for _, e := range listed {
			view := backupEntryView{Entry: e, Store: loc.ID}
			if v, ok := verifications[e.Key]; ok {
				view.Verification = &backupVerificationView{Result: v.Result, CheckedAt: v.CheckedAt, DurationSeconds: v.DurationSeconds, Detail: v.Detail}
			}
			entries = append(entries, view)
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Time.After(entries[j].Time) })
	truncated := len(entries) > maxBackupsListed
	if truncated {
		entries = entries[:maxBackupsListed]
	}

	var settings db.Setting
	db.GormDB.First(&settings, 1)
	resp := map[string]interface{}{
		"node":              NodeID,
		"provider":          settings.BackupProvider,
		"scheduled":         settings.BackupEnabled && settings.BackupCron != "",
		"cron":              settings.BackupCron,
		"locations":         locationViews(locs),
		"backups":           entries,
		"truncated":         truncated,
		"problems":          problems,
		"config":            currentBackupConfigView(),
		"vault":             vaultSummary(),
		"restore_supported": db.SQLitePath() != "",
		"pending_restore":   nil,
		"last_verification": nil,
		"local_directory":   backupV2Config().LocalDir,
		"postgres":          db.IsPostgres(),
	}
	if p := db.SQLitePath(); p != "" {
		if pending, err := backup.ReadPending(p); err == nil && pending != nil {
			resp["pending_restore"] = pending
		}
	}
	if last := backup.LastVerification(); last != nil {
		resp["last_verification"] = backupVerificationView{Result: last.Result, CheckedAt: last.CheckedAt, DurationSeconds: last.DurationSeconds, Detail: last.Detail}
	}
	return c.JSON(http.StatusOK, resp)
}

func locationViews(locs []backupLocation) []map[string]string {
	out := []map[string]string{}
	for _, l := range locs {
		out = append(out, map[string]string{"id": l.ID, "label": l.Label})
	}
	return out
}

// vaultSummary is the key status shown next to the encryption switch. It never
// contains key material.
func vaultSummary() map[string]interface{} {
	v := vault.Active()
	if v == nil {
		return map[string]interface{}{"enabled": false}
	}
	return map[string]interface{}{"enabled": true, "key_id": v.KeyID(), "source": v.Source(), "key_ids": v.KeyIDs()}
}

func backupAudit(admin *UserClaims, action, resource string, err error, ok string) {
	status, msg := "Success", ok
	if err != nil {
		status, msg = "Failed", backupSafeError(err)
	}
	logAudit(admin.ID, admin.Username, action, resource, status, msg)
}

// backupOperationContext detaches long operations from the HTTP request, so a
// closed browser tab cannot abort a backup halfway through an upload.
func backupOperationContext(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func handleVaultBackupsRun(c echo.Context) error {
	admin, ok := vaultRequireAdmin(c)
	if !ok {
		return nil
	}
	ctx, cancel := backupOperationContext(20 * time.Minute)
	defer cancel()

	locs, problem := backupLocations(ctx)
	loc, found := findBackupLocation(locs, locationPrimary)
	if !found {
		err := problem
		if err == nil {
			err = errors.New("no backup location is configured")
		}
		return apiError(c, http.StatusBadRequest, "Backup location is not usable: "+backupSafeError(err))
	}

	cfg := backupV2Config()
	res, err := backup.Run(ctx, backup.RunOptions{
		Store: loc.Store, Bucket: loc.Bucket, Kind: backup.KindBackup, Reason: "manual",
		Encrypt: cfg.Encrypt, Retention: cfg.Retention,
	})
	if err != nil {
		backupAudit(admin, "BACKUP_RUN", "Backup", err, "")
		if errors.Is(err, backup.ErrBusy) {
			return apiError(c, http.StatusConflict, err.Error())
		}
		log.Printf("[Backup] Manual backup failed: %v", backupSafeError(err))
		return apiError(c, http.StatusInternalServerError, "Backup failed: "+backupSafeError(err))
	}
	backupAudit(admin, "BACKUP_RUN", "Backup:"+res.Key, nil, fmt.Sprintf("Backup taken to %s (%d bytes, encrypted=%t)", loc.Label, res.Size, res.Encrypted))
	return c.JSON(http.StatusOK, res)
}

type backupTargetRequest struct {
	Name    string `json:"name"`
	Store   string `json:"store"`
	DryRun  bool   `json:"dry_run"`
	Confirm string `json:"confirm"`
}

// resolveBackupTarget finds the backup a request names: it must follow the
// backup naming scheme and exist in the chosen location. An empty name means
// the newest scheduled/manual backup in the primary location.
func resolveBackupTarget(ctx context.Context, req backupTargetRequest, allowNewest bool) (backupLocation, string, int, string) {
	locs, problem := backupLocations(ctx)
	storeID := req.Store
	if storeID != "" && storeID != locationPrimary && storeID != locationLocal {
		return backupLocation{}, "", http.StatusBadRequest, "Unknown backup location"
	}
	loc, found := findBackupLocation(locs, storeID)
	if !found {
		msg := "Backup location is not available"
		if problem != nil {
			msg += ": " + backupSafeError(problem)
		}
		return backupLocation{}, "", http.StatusBadRequest, msg
	}
	listed, err := backup.ListBackups(ctx, loc.Store, loc.Bucket)
	if err != nil {
		return backupLocation{}, "", http.StatusBadGateway, "Could not list backups: " + backupSafeError(err)
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		if !allowNewest {
			return backupLocation{}, "", http.StatusBadRequest, "A backup name is required"
		}
		for _, e := range listed {
			if e.Kind == backup.KindBackup {
				return loc, e.Key, 0, ""
			}
		}
		return backupLocation{}, "", http.StatusNotFound, "There is no backup to test yet"
	}
	if len(name) > 256 {
		return backupLocation{}, "", http.StatusBadRequest, "Invalid backup name"
	}
	if _, ok := backup.ParseObjectName(name); !ok {
		return backupLocation{}, "", http.StatusBadRequest, "That is not a LightHouse backup name"
	}
	for _, e := range listed {
		if e.Key == name {
			return loc, name, 0, ""
		}
	}
	return backupLocation{}, "", http.StatusNotFound, "Backup not found"
}

func handleVaultBackupsVerify(c echo.Context) error {
	admin, ok := vaultRequireAdmin(c)
	if !ok {
		return nil
	}
	var req backupTargetRequest
	if err := c.Bind(&req); err != nil {
		return apiError(c, http.StatusBadRequest, "Invalid request")
	}
	ctx, cancel := backupOperationContext(30 * time.Minute)
	defer cancel()

	loc, key, status, msg := resolveBackupTarget(ctx, req, true)
	if status != 0 {
		return apiError(c, status, msg)
	}
	rep := backup.VerifyBackup(ctx, backup.VerifyOptions{Store: loc.Store, Bucket: loc.Bucket, Key: key})
	if rep.Busy {
		return apiError(c, http.StatusConflict, rep.Detail)
	}
	recordBackupVerification(rep, time.Now())
	var auditErr error
	if rep.Result != backup.ResultOK {
		auditErr = errors.New(rep.Detail)
	}
	backupAudit(admin, "BACKUP_VERIFY", "Backup:"+key, auditErr, "Restore test passed in "+fmt.Sprintf("%.1fs", rep.DurationSeconds))
	return c.JSON(http.StatusOK, rep)
}

func handleVaultBackupsRestore(c echo.Context) error {
	admin, ok := vaultRequireAdmin(c)
	if !ok {
		return nil
	}
	var req backupTargetRequest
	if err := c.Bind(&req); err != nil {
		return apiError(c, http.StatusBadRequest, "Invalid request")
	}
	if !req.DryRun && req.Confirm != "RESTORE" {
		return apiError(c, http.StatusBadRequest, `Restoring replaces the database on the next start. Send "confirm": "RESTORE" to proceed, or "dry_run": true to only verify.`)
	}
	livePath := db.SQLitePath()
	if !req.DryRun && livePath == "" {
		return apiError(c, http.StatusBadRequest, "Restore needs a file-backed SQLite database; restore PostgreSQL backups with pg_restore")
	}
	ctx, cancel := backupOperationContext(45 * time.Minute)
	defer cancel()

	loc, key, status, msg := resolveBackupTarget(ctx, req, false)
	if status != 0 {
		return apiError(c, status, msg)
	}

	opts := backup.RestoreOptions{Store: loc.Store, Bucket: loc.Bucket, Key: key, DryRun: req.DryRun, LivePath: livePath}
	if !req.DryRun {
		cfg := backupV2Config()
		if cfg.LocalDir == "" {
			return apiError(c, http.StatusBadRequest, "A local backup directory is needed for the safety copy of the current database (set LIGHTHOUSE_BACKUP_DIR)")
		}
		safety, err := backup.NewLocalProvider(cfg.LocalDir)
		if err != nil {
			return apiError(c, http.StatusBadRequest, backupSafeError(err))
		}
		opts.SafetyStore, opts.SafetyEncrypt = safety, cfg.Encrypt
	}

	res, err := backup.Restore(ctx, opts)
	action := "BACKUP_RESTORE_STAGE"
	if req.DryRun {
		action = "BACKUP_RESTORE_DRYRUN"
	}
	if err != nil {
		backupAudit(admin, action, "Backup:"+key, err, "")
		switch {
		case errors.Is(err, backup.ErrBusy):
			return apiError(c, http.StatusConflict, err.Error())
		case res != nil && res.Report != nil && res.Report.Result == backup.ResultFailed:
			// The backup did not pass verification: report why, with the checks that did run.
			return c.JSON(http.StatusUnprocessableEntity, map[string]interface{}{"error": "The backup failed verification: " + backupSafeError(err), "report": res.Report})
		}
		return apiError(c, http.StatusInternalServerError, "Restore failed: "+backupSafeError(err))
	}
	msgOK := "Restore verified (dry run)"
	if res.Staged {
		msgOK = fmt.Sprintf("Restore staged; safety backup %s; applies at the next start", res.SafetyKey)
	}
	backupAudit(admin, action, "Backup:"+key, nil, msgOK)
	return c.JSON(http.StatusOK, res)
}

func handleVaultBackupsCancelRestore(c echo.Context) error {
	admin, ok := vaultRequireAdmin(c)
	if !ok {
		return nil
	}
	livePath := db.SQLitePath()
	if livePath == "" {
		return apiError(c, http.StatusBadRequest, "No restore can be pending on this database")
	}
	pending, err := backup.ReadPending(livePath)
	if err != nil {
		return apiError(c, http.StatusInternalServerError, "Could not read the pending restore: "+backupSafeError(err))
	}
	if pending == nil {
		return apiError(c, http.StatusNotFound, "No restore is pending")
	}
	if err := backup.CancelPending(livePath); err != nil {
		backupAudit(admin, "BACKUP_RESTORE_CANCEL", "Backup:"+pending.BackupKey, err, "")
		return apiError(c, http.StatusInternalServerError, "Could not cancel the restore: "+backupSafeError(err))
	}
	backupAudit(admin, "BACKUP_RESTORE_CANCEL", "Backup:"+pending.BackupKey, nil, "Pending restore cancelled")
	return c.NoContent(http.StatusNoContent)
}

func handleVaultBackupsConfigGet(c echo.Context) error {
	if _, ok := vaultRequireAdmin(c); !ok {
		return nil
	}
	return c.JSON(http.StatusOK, map[string]interface{}{"config": currentBackupConfigView(), "vault": vaultSummary()})
}

func handleVaultBackupsConfigPut(c echo.Context) error {
	admin, ok := vaultRequireAdmin(c)
	if !ok {
		return nil
	}
	cfg := currentBackupConfigView()
	if err := c.Bind(&cfg); err != nil {
		return apiError(c, http.StatusBadRequest, "Invalid request")
	}
	if err := cfg.validate(); err != nil {
		return apiError(c, http.StatusBadRequest, err.Error())
	}
	if cfg.Encrypt && vault.Active() == nil {
		return apiError(c, http.StatusBadRequest, "Backup encryption needs a master key: set LIGHTHOUSE_MASTER_KEY or MASTER_KEY_FILE (the key is created automatically when the data directory is writable)")
	}
	if err := cfg.save(); err != nil {
		log.Printf("[Backup] Saving the backup settings failed: %v", err)
		return apiError(c, http.StatusInternalServerError, "Failed to save the backup settings")
	}
	logAudit(admin.ID, admin.Username, "UPDATE_BACKUP_SETTINGS", "BackupSettings", "Success",
		fmt.Sprintf("encrypt=%t keep_last=%d daily=%d weekly=%d monthly=%d verify_every=%dh", cfg.Encrypt, cfg.KeepLast, cfg.KeepDaily, cfg.KeepWeekly, cfg.KeepMonthly, cfg.VerifyIntervalHours))
	return c.JSON(http.StatusOK, map[string]interface{}{"config": currentBackupConfigView(), "vault": vaultSummary()})
}

// handleVaultStatus reports whether secrets are encrypted and how many are,
// without any key material or secret value.
func handleVaultStatus(c echo.Context) error {
	if _, ok := vaultRequireAdmin(c); !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(c.Request().Context(), 30*time.Second)
	defer cancel()
	resp := map[string]interface{}{"vault": vaultSummary()}
	status, err := vault.Inspect(ctx, db.GormDB, vault.Active(), db.ProtectedColumns())
	if err != nil {
		log.Printf("[Vault] Status failed: %v", err)
		return apiError(c, http.StatusInternalServerError, "Could not read the vault status")
	}
	resp["status"] = status
	return c.JSON(http.StatusOK, resp)
}

// handleVaultMigrate encrypts secrets that are still stored in plaintext, for
// example rows written by tooling that bypassed the application.
func handleVaultMigrate(c echo.Context) error {
	admin, ok := vaultRequireAdmin(c)
	if !ok {
		return nil
	}
	v := vault.Active()
	if v == nil {
		return apiError(c, http.StatusConflict, "The secrets vault is not active: there is no master key")
	}
	ctx, cancel := context.WithTimeout(c.Request().Context(), 5*time.Minute)
	defer cancel()
	report, err := vault.Migrate(ctx, db.GormDB, v, db.ProtectedColumns())
	if err != nil {
		log.Printf("[Vault] Migration failed: %v", err)
		logAudit(admin.ID, admin.Username, "VAULT_MIGRATE", "Vault", "Failed", "Encrypting stored secrets failed")
		return apiError(c, http.StatusInternalServerError, "Encrypting the stored secrets failed")
	}
	logAudit(admin.ID, admin.Username, "VAULT_MIGRATE", "Vault", "Success", fmt.Sprintf("Encrypted %d plaintext secret(s)", report.Sealed))
	return c.JSON(http.StatusOK, report)
}
