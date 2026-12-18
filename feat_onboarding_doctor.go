package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/client"
	"github.com/labstack/echo/v4"
)

// DoctorStatus represents the health outcome of a single doctor check.
type DoctorStatus string

const (
	DoctorPass DoctorStatus = "pass"
	DoctorWarn DoctorStatus = "warn"
	DoctorFail DoctorStatus = "fail"
	DoctorInfo DoctorStatus = "info"
)

// DoctorResult is the structured output of one DoctorCheck.
type DoctorResult struct {
	ID       string       `json:"id"`
	Category string       `json:"category"`
	Title    string       `json:"title"`
	Status   DoctorStatus `json:"status"`
	Detail   string       `json:"detail"`
	FixHint  string       `json:"fix_hint,omitempty"`
}

// DoctorCheck defines an extensible diagnostic check for `lighthouse doctor`
// and GET /api/admin/doctor.
type DoctorCheck struct {
	ID       string
	Category string
	Title    string
	Run      func(ctx context.Context, cli *client.Client) DoctorResult
}

var (
	doctorChecksMu sync.RWMutex
	doctorChecks   []DoctorCheck
)

// RegisterDoctorCheck registers a diagnostic check (deduplicating by ID).
func RegisterDoctorCheck(c DoctorCheck) {
	doctorChecksMu.Lock()
	defer doctorChecksMu.Unlock()
	for i := range doctorChecks {
		if doctorChecks[i].ID == c.ID {
			doctorChecks[i] = c
			return
		}
	}
	doctorChecks = append(doctorChecks, c)
}

func init() {
	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.GET("/admin/doctor", handleGETAdminDoctor(cli))
		r.GET("/admin/support-bundle", handleGETAdminSupportBundle(cli))
	})

	RegisterDoctorCheck(DoctorCheck{
		ID:       "docker_socket",
		Category: "runtime",
		Title:    "Docker Engine Reachable",
		Run: func(ctx context.Context, cli *client.Client) DoctorResult {
			res := DoctorResult{ID: "docker_socket", Category: "runtime", Title: "Docker Engine Reachable"}
			if cli == nil {
				res.Status = DoctorFail
				res.Detail = "Docker client is not initialized"
				res.FixHint = "Mount /var/run/docker.sock or set DOCKER_HOST"
				return res
			}
			ping, err := cli.Ping(ctx, client.PingOptions{})
			if err != nil {
				res.Status = DoctorFail
				res.Detail = fmt.Sprintf("Docker ping failed: %v", err)
				res.FixHint = "Verify Docker daemon is running and socket permissions allow access"
				return res
			}
			res.Status = DoctorPass
			res.Detail = fmt.Sprintf("Connected (API v%s)", ping.APIVersion)
			return res
		},
	})

	RegisterDoctorCheck(DoctorCheck{
		ID:       "secret_key",
		Category: "security",
		Title:    "JWT Signing Key Strength",
		Run: func(ctx context.Context, cli *client.Client) DoctorResult {
			res := DoctorResult{ID: "secret_key", Category: "security", Title: "JWT Signing Key Strength"}
			keyStr := string(SECRET_KEY)
			if len(SECRET_KEY) == 0 || isPlaceholderSecretKey(keyStr) {
				res.Status = DoctorFail
				res.Detail = "SECRET_KEY is missing or uses a known placeholder"
				res.FixHint = "Set SECRET_KEY to a random 32+ character value or persist secret.key"
				return res
			}
			if len(SECRET_KEY) < minSecretKeyLen {
				res.Status = DoctorWarn
				res.Detail = fmt.Sprintf("SECRET_KEY is short (%d bytes; recommend >= %d)", len(SECRET_KEY), minSecretKeyLen)
				res.FixHint = "Rotate SECRET_KEY to at least 32 random bytes"
				return res
			}
			res.Status = DoctorPass
			res.Detail = fmt.Sprintf("Configured (%d bytes)", len(SECRET_KEY))
			return res
		},
	})

	RegisterDoctorCheck(DoctorCheck{
		ID:       "vault_key",
		Category: "security",
		Title:    "Secrets Vault Status",
		Run: func(ctx context.Context, cli *client.Client) DoctorResult {
			res := DoctorResult{ID: "vault_key", Category: "security", Title: "Secrets Vault Status"}
			sum := vaultSummary()
			if init, ok := sum["initialized"].(bool); ok && init {
				res.Status = DoctorPass
				res.Detail = fmt.Sprintf("Vault initialized (key source: %v)", sum["key_source"])
				return res
			}
			res.Status = DoctorWarn
			res.Detail = "Secrets vault is not initialized"
			res.FixHint = "Set LIGHTHOUSE_MASTER_KEY or ensure /app/data is writable for master.key"
			return res
		},
	})

	RegisterDoctorCheck(DoctorCheck{
		ID:       "sqlite_db",
		Category: "storage",
		Title:    "SQLite Database Health",
		Run: func(ctx context.Context, cli *client.Client) DoctorResult {
			res := DoctorResult{ID: "sqlite_db", Category: "storage", Title: "SQLite Database Health"}
			if db.GormDB == nil {
				res.Status = DoctorFail
				res.Detail = "Database is not initialized"
				return res
			}
			var journalMode string
			if err := db.GormDB.Raw("PRAGMA journal_mode").Scan(&journalMode).Error; err != nil {
				res.Status = DoctorFail
				res.Detail = fmt.Sprintf("Database query failed: %v", err)
				return res
			}
			if strings.EqualFold(journalMode, "wal") || strings.EqualFold(journalMode, "memory") {
				res.Status = DoctorPass
				res.Detail = fmt.Sprintf("Writable (journal_mode=%s)", journalMode)
			} else {
				res.Status = DoctorWarn
				res.Detail = fmt.Sprintf("Writable, but journal_mode=%s (recommend WAL)", journalMode)
				res.FixHint = "Ensure SQLite file resides on a local filesystem supporting WAL"
			}
			return res
		},
	})

	RegisterDoctorCheck(DoctorCheck{
		ID:       "disk_space",
		Category: "storage",
		Title:    "Data Directory Free Disk Space",
		Run: func(ctx context.Context, cli *client.Client) DoctorResult {
			res := DoctorResult{ID: "disk_space", Category: "storage", Title: "Data Directory Free Disk Space"}
			dir := onboardingDataDir()
			free, err := onboardingFreeBytes(dir)
			if err != nil {
				res.Status = DoctorWarn
				res.Detail = fmt.Sprintf("Unable to inspect free space for %s: %v", dir, err)
				return res
			}
			mb := free / (1024 * 1024)
			if mb < 500 {
				res.Status = DoctorFail
				res.Detail = fmt.Sprintf("Critically low disk space on %s: %d MB free", dir, mb)
				res.FixHint = "Free up disk space or prune unused Docker images/volumes"
				return res
			}
			if mb < 2048 {
				res.Status = DoctorWarn
				res.Detail = fmt.Sprintf("Low disk space on %s: %d MB free", dir, mb)
				res.FixHint = "Consider pruning unused Docker artifacts"
				return res
			}
			res.Status = DoctorPass
			res.Detail = fmt.Sprintf("%.1f GB free on %s", float64(mb)/1024.0, dir)
			return res
		},
	})

	RegisterDoctorCheck(DoctorCheck{
		ID:       "backup_config",
		Category: "backups",
		Title:    "Backup Configuration",
		Run: func(ctx context.Context, cli *client.Client) DoctorResult {
			res := DoctorResult{ID: "backup_config", Category: "backups", Title: "Backup Configuration"}
			if db.GormDB == nil {
				res.Status = DoctorWarn
				res.Detail = "Database unavailable"
				return res
			}
			var s db.Setting
			if err := db.GormDB.First(&s).Error; err != nil {
				res.Status = DoctorWarn
				res.Detail = "No settings row found"
				return res
			}
			if s.BackupEnabled || strings.TrimSpace(s.BackupBucket) != "" || strings.TrimSpace(s.BackupEndpoint) != "" || strings.TrimSpace(s.BackupProvider) != "" {
				res.Status = DoctorPass
				res.Detail = "Backup destination configured"
				return res
			}
			res.Status = DoctorWarn
			res.Detail = "No off-host backup destination configured"
			res.FixHint = "Configure local or S3 backup destination in Settings -> Backups"
			return res
		},
	})

	RegisterDoctorCheck(DoctorCheck{
		ID:       "notification_channels",
		Category: "alerts",
		Title:    "Alert Notification Channels",
		Run: func(ctx context.Context, cli *client.Client) DoctorResult {
			res := DoctorResult{ID: "notification_channels", Category: "alerts", Title: "Alert Notification Channels"}
			if db.GormDB == nil {
				res.Status = DoctorWarn
				res.Detail = "Database unavailable"
				return res
			}
			var s db.Setting
			_ = db.GormDB.First(&s).Error
			configured := strings.TrimSpace(s.SlackWebhookUrl) != "" ||
				strings.TrimSpace(s.MSTeamsWebhookUrl) != "" ||
				strings.TrimSpace(s.GChatWebhookUrl) != "" ||
				strings.TrimSpace(s.GenericWebhookUrl) != "" ||
				strings.TrimSpace(s.SmtpHost) != ""
			if configured {
				res.Status = DoctorPass
				res.Detail = "At least one alert notification channel is configured"
				return res
			}
			res.Status = DoctorWarn
			res.Detail = "No alert notification channels configured"
			res.FixHint = "Configure Slack, Discord, Email, Telegram, or ntfy in Settings -> Notifications"
			return res
		},
	})

	RegisterDoctorCheck(DoctorCheck{
		ID:       "proxy_origins",
		Category: "security",
		Title:    "Reverse Proxy & CORS Consistency",
		Run: func(ctx context.Context, cli *client.Client) DoctorResult {
			res := DoctorResult{ID: "proxy_origins", Category: "security", Title: "Reverse Proxy & CORS Consistency"}
			origins := strings.TrimSpace(os.Getenv("ALLOWED_ORIGINS"))
			if TrustProxy && origins == "" {
				res.Status = DoctorWarn
				res.Detail = "TRUST_PROXY=true without ALLOWED_ORIGINS; cross-origin browser requests may be rejected"
				res.FixHint = "Set ALLOWED_ORIGINS to your canonical dashboard URL"
				return res
			}
			res.Status = DoctorPass
			res.Detail = fmt.Sprintf("TRUST_PROXY=%v, ALLOWED_ORIGINS configured=%v", TrustProxy, origins != "")
			return res
		},
	})

	RegisterDoctorCheck(DoctorCheck{
		ID:       "demo_mode",
		Category: "mode",
		Title:    "Runtime Mode",
		Run: func(ctx context.Context, cli *client.Client) DoctorResult {
			res := DoctorResult{ID: "demo_mode", Category: "mode", Title: "Runtime Mode"}
			if isDemoMode() {
				res.Status = DoctorInfo
				res.Detail = "DEMO_MODE=true (mutating API endpoints are disabled)"
				return res
			}
			res.Status = DoctorPass
			res.Detail = fmt.Sprintf("Standard mode (%s)", LighthouseMode)
			return res
		},
	})
}

func onboardingDataDir() string {
	dbPath := strings.TrimSpace(os.Getenv("DB_PATH"))
	if dbPath == "" || dbPath == ":memory:" {
		if st, err := os.Stat("/app/data"); err == nil && st.IsDir() {
			return "/app/data"
		}
		if wd, err := os.Getwd(); err == nil {
			return wd
		}
		return "."
	}
	return filepath.Dir(dbPath)
}

// runDoctorChecks executes all registered checks with a bounded per-check
// timeout and panic recovery so one broken probe never crashes the endpoint.
func runDoctorChecks(ctx context.Context, cli *client.Client) []DoctorResult {
	doctorChecksMu.RLock()
	checks := append([]DoctorCheck(nil), doctorChecks...)
	doctorChecksMu.RUnlock()

	results := make([]DoctorResult, len(checks))
	var wg sync.WaitGroup
	for i, chk := range checks {
		wg.Add(1)
		go func(idx int, c DoctorCheck) {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					results[idx] = DoctorResult{
						ID:       c.ID,
						Category: c.Category,
						Title:    c.Title,
						Status:   DoctorFail,
						Detail:   fmt.Sprintf("Check panicked: %v", rec),
					}
				}
			}()
			cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			results[idx] = c.Run(cctx, cli)
		}(i, chk)
	}
	wg.Wait()
	return results
}

func doctorSummaryCounts(results []DoctorResult) map[string]int {
	counts := map[string]int{
		"pass":  0,
		"warn":  0,
		"fail":  0,
		"info":  0,
		"total": len(results),
	}
	for _, r := range results {
		counts[string(r.Status)]++
	}
	return counts
}

// onboardingDoctorAttentionItems returns attention-style summaries for any
// failing or warning doctor checks (keyed as doctor:<id>).
func onboardingDoctorAttentionItems(ctx context.Context, cli *client.Client) []map[string]interface{} {
	results := runDoctorChecks(ctx, cli)
	var items []map[string]interface{}
	for _, r := range results {
		if r.Status != DoctorFail && r.Status != DoctorWarn {
			continue
		}
		items = append(items, map[string]interface{}{
			"id":       "doctor:" + r.ID,
			"severity": string(r.Status),
			"title":    r.Title,
			"detail":   r.Detail,
			"fix_hint": r.FixHint,
		})
	}
	return items
}

func handleGETAdminDoctor(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		results := runDoctorChecks(c.Request().Context(), cli)
		return c.JSON(http.StatusOK, map[string]interface{}{
			"checks":     results,
			"summary":    doctorSummaryCounts(results),
			"checked_at": time.Now().UTC().Format(time.RFC3339),
		})
	}
}

var supportBundleSafeEnvKeys = []string{
	"LIGHTHOUSE_MODE", "PORT", "DB_PATH", "TRUST_PROXY", "ALLOWED_ORIGINS",
	"ALLOW_START", "ALLOW_STOP", "ALLOW_RESTART", "ALLOW_DELETE", "ALLOW_SHELL",
	"DEMO_MODE", "NODE_ID", "OIDC_ISSUER", "DOCKER_HOST",
}

func redactedConfigSnapshot() map[string]string {
	out := make(map[string]string)
	for _, k := range supportBundleSafeEnvKeys {
		if v := os.Getenv(k); v != "" {
			out[k] = v
		}
	}
	// Indicate presence of sensitive keys without ever exposing values.
	for _, secretKey := range []string{"SECRET_KEY", "LIGHTHOUSE_MASTER_KEY", "HUB_TOKEN", "OIDC_CLIENT_SECRET", "GITHUB_WEBHOOK_SECRET"} {
		if strings.TrimSpace(os.Getenv(secretKey)) != "" {
			out[secretKey] = "[REDACTED:SET]"
		} else {
			out[secretKey] = "[UNSET]"
		}
	}
	// Sort determinism is handled by json.Marshal on maps, but keys are fixed.
	return out
}

func handleGETAdminSupportBundle(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}

		ctx := c.Request().Context()
		results := runDoctorChecks(ctx, cli)

		var auditRows []db.AuditLog
		if db.GormDB != nil {
			_ = db.GormDB.Order("created_at DESC").Limit(200).Find(&auditRows).Error
		}
		var opRows []OperationRun
		if db.GormDB != nil {
			_ = db.GormDB.Order("started_at DESC").Limit(50).Find(&opRows).Error
		}

		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)

		writeJSONEntry := func(name string, v interface{}) error {
			w, err := zw.Create(name)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(v)
		}

		_ = writeJSONEntry("doctor.json", map[string]interface{}{
			"checks":     results,
			"summary":    doctorSummaryCounts(results),
			"checked_at": time.Now().UTC().Format(time.RFC3339),
		})
		_ = writeJSONEntry("version.json", map[string]interface{}{
			"version":    Version,
			"go_version": runtime.Version(),
			"os":         runtime.GOOS,
			"arch":       runtime.GOARCH,
			"mode":       LighthouseMode,
		})
		_ = writeJSONEntry("config_redacted.json", redactedConfigSnapshot())
		_ = writeJSONEntry("recent_audit.json", auditRows)
		_ = writeJSONEntry("recent_ops.json", opRows)

		if err := zw.Close(); err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to build support bundle"})
		}

		logAuditCtx(c, admin.ID, admin.Username, "SUPPORT_BUNDLE_EXPORT", "support-bundle", "success", "Exported diagnostic support bundle")

		filename := fmt.Sprintf("lighthouse-support-%s.zip", time.Now().UTC().Format("20060102-150405"))
		c.Response().Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		c.Response().Header().Set("Cache-Control", "no-store")
		return c.Blob(http.StatusOK, "application/zip", buf.Bytes())
	}
}

// runDoctorCLI runs all registered doctor checks from the CLI and prints a report.
func runDoctorCLI(args []string) error {
	dbPath := resolveDBPathForCLI()
	if dbPath != ":memory:" {
		if _, err := os.Stat(dbPath); err == nil {
			_ = db.InitDB(dbPath)
		}
	}
	cli, _ := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	results := runDoctorChecks(context.Background(), cli)
	sort.SliceStable(results, func(i, j int) bool { return results[i].Category < results[j].Category })

	fails := 0
	for _, r := range results {
		fmt.Printf("[%s] (%s) %s: %s\n", strings.ToUpper(string(r.Status)), r.Category, r.Title, r.Detail)
		if r.FixHint != "" {
			fmt.Printf("       fix: %s\n", r.FixHint)
		}
		if r.Status == DoctorFail {
			fails++
		}
	}
	if fails > 0 {
		return fmt.Errorf("%d doctor check(s) failed", fails)
	}
	return nil
}

func resolveDBPathForCLI() string {
	if p := strings.TrimSpace(os.Getenv("DB_PATH")); p != "" {
		return p
	}
	if _, err := os.Stat("/app/data/lighthouse.db"); err == nil {
		return "/app/data/lighthouse.db"
	}
	return "./lighthouse.db"
}
