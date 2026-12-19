package main

import (
	"context"
	"net/http"
	"os"
	"strings"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"golang.org/x/crypto/bcrypt"
)

const setupWizardDismissedKey = "setup_wizard_dismissed"

// isDemoMode returns true when DEMO_MODE=true is set in the environment.
func isDemoMode() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("DEMO_MODE")), "true")
}

// demoReadOnlyMiddleware blocks mutating API requests when DEMO_MODE=true,
// except auth login/refresh/logout endpoints so visitors can sign in and explore.
func demoReadOnlyMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if !isDemoMode() {
				return next(c)
			}
			m := c.Request().Method
			if m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions {
				return next(c)
			}
			p := c.Request().URL.Path
			if p == "/api/token" || p == "/api/token/refresh" || p == "/api/token/exchange" || p == "/api/logout" {
				return next(c)
			}
			return c.JSON(http.StatusForbidden, map[string]interface{}{
				"error":     "Demo mode is read-only",
				"demo_mode": true,
			})
		}
	}
}

func init() {
	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.GET("/setup/status", handleGETSetupStatus(cli))
		r.POST("/setup/dismiss", handlePOSTSetupDismiss(true))
		r.POST("/setup/reopen", handlePOSTSetupDismiss(false))
	})
}

type SetupStep struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Done     bool   `json:"done"`
	Detail   string `json:"detail"`
	Route    string `json:"route,omitempty"`
	Required bool   `json:"required"`
}

func computeSetupStatus(ctx context.Context, cli *client.Client) map[string]interface{} {
	var adminCount int64
	var pwdChanged bool
	if db.GormDB != nil {
		var admins []db.User
		_ = db.GormDB.Where("is_admin = ? AND is_active = ?", true, true).Find(&admins).Error
		adminCount = int64(len(admins))
		for _, u := range admins {
			if u.PasswordChanged {
				pwdChanged = true
				break
			}
		}
	}

	secretOK := len(SECRET_KEY) >= minSecretKeyLen && !isPlaceholderSecretKey(string(SECRET_KEY))
	dockerOK := false
	hasContainer := false
	if cli != nil {
		if _, err := cli.Ping(ctx, client.PingOptions{}); err == nil {
			dockerOK = true
		}
		if list, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true, Limit: 1}); err == nil && len(list.Items) > 0 {
			hasContainer = true
		}
	}

	var stackCount int64
	var s db.Setting
	if db.GormDB != nil {
		_ = db.GormDB.Model(&db.Stack{}).Count(&stackCount).Error
		_ = db.GormDB.First(&s).Error
	}

	backupOK := s.BackupEnabled || strings.TrimSpace(s.BackupBucket) != "" || strings.TrimSpace(s.BackupEndpoint) != "" || strings.TrimSpace(s.BackupProvider) != ""
	alertOK := alertChannelConfigured(s)

	dismissed := false
	if db.GormDB != nil {
		var st OnboardingState
		if err := db.GormDB.Where("key = ?", setupWizardDismissedKey).First(&st).Error; err == nil {
			dismissed = st.Value == "true"
		}
	}

	steps := []SetupStep{
		{ID: "admin_account", Title: "Secure Admin Account", Done: adminCount > 0 && pwdChanged, Detail: "Change default admin password", Route: "/account", Required: true},
		{ID: "secret_key", Title: "Persistent Signing Key", Done: secretOK, Detail: "Configure SECRET_KEY (>= 32 bytes)", Route: "/doctor", Required: true},
		{ID: "docker_connected", Title: "Docker Engine Connected", Done: dockerOK, Detail: "Reachable Docker daemon", Route: "/doctor", Required: true},
		{ID: "alert_channel", Title: "Alert Notification Channel", Done: alertOK, Detail: "Configure Slack, Discord, Email, or ntfy", Route: "/admin", Required: false},
		{ID: "backup_configured", Title: "Off-host Backups", Done: backupOK, Detail: "Configure backup destination or S3", Route: "/admin", Required: false},
		{ID: "first_workload", Title: "Deploy First Workload", Done: hasContainer || stackCount > 0, Detail: "Run a container or deploy from Catalog", Route: "/catalog", Required: false},
	}

	completed := 0
	for _, st := range steps {
		if st.Done {
			completed++
		}
	}

	return map[string]interface{}{
		"steps":     steps,
		"completed": completed,
		"total":     len(steps),
		"dismissed": dismissed,
		"demo_mode": isDemoMode(),
	}
}

// alertChannelConfigured reports whether any alert channel (global webhook/SMTP
// settings or a native channel such as ntfy/Telegram/Discord/Pushover) is set up.
func alertChannelConfigured(s db.Setting) bool {
	if strings.TrimSpace(s.SlackWebhookUrl) != "" ||
		strings.TrimSpace(s.MSTeamsWebhookUrl) != "" ||
		strings.TrimSpace(s.GChatWebhookUrl) != "" ||
		strings.TrimSpace(s.GenericWebhookUrl) != "" ||
		strings.TrimSpace(s.SmtpHost) != "" {
		return true
	}
	for _, ch := range alerts.NativeChannels() {
		if alerts.ChannelConfigured(ch.ID) {
			return true
		}
	}
	return false
}

// OnboardingState persists lightweight setup wizard flags.
type OnboardingState struct {
	Key   string `gorm:"primaryKey;size:128" json:"key"`
	Value string `json:"value"`
}

func init() {
	db.RegisterModels(&OnboardingState{})
}

func handleGETSetupStatus(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveCaller(c); !ok {
			return nil
		}
		return c.JSON(http.StatusOK, computeSetupStatus(c.Request().Context(), cli))
	}
}

func handlePOSTSetupDismiss(dismiss bool) echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		val := "false"
		if dismiss {
			val = "true"
		}
		if err := db.GormDB.Save(&OnboardingState{Key: setupWizardDismissedKey, Value: val}).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to save setup state"})
		}
		logAuditCtx(c, admin.ID, admin.Username, "SETUP_WIZARD_UPDATED", "setup-wizard", "success", "Updated setup wizard dismissed="+val)
		return c.JSON(http.StatusOK, map[string]interface{}{"dismissed": dismiss})
	}
}

// seedDemoData seeds idempotent read-only demo records when DEMO_MODE=true.
func seedDemoData() {
	if !isDemoMode() || db.GormDB == nil {
		return
	}
	var demo db.User
	if err := db.GormDB.Where("username = ?", "demo").First(&demo).Error; err != nil {
		hash, _ := bcrypt.GenerateFromPassword([]byte("DemoReadOnly!2026"), bcrypt.DefaultCost)
		_ = db.GormDB.Create(&db.User{
			Username:        "demo",
			Password:        string(hash),
			IsAdmin:         false,
			PasswordChanged: true,
			IsActive:        true,
		}).Error
	}
}
