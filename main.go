// Package main implements the LightHouse server: a Docker management dashboard
// with a Go/Echo REST + WebSocket API and an embedded Vue 3 single-page app.
//
// It covers user authentication (JWT + API tokens + Google OAuth), role-based
// access control, live container inspection/control, real-time log and shell
// streaming over WebSockets, system metrics collection, and wiring for the
// alerts, backup, archival, GitOps, scanner and cluster (hub/spoke) subsystems
// that live in their own packages under this module.
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"golang.org/x/sync/singleflight"
	"gorm.io/gorm"

	"lighthouse/alerts"
	"lighthouse/archival"
	"lighthouse/backup"
	"lighthouse/cluster"
	"lighthouse/db"
	"lighthouse/gitops"
	"lighthouse/scanner"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"
	"github.com/robfig/cron/v3"
	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/net"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/time/rate"
)

var (
	SECRET_KEY []byte // set by initSecretKey() from SECRET_KEY env var; never hardcoded
	// archivalCronParser mirrors the archival scheduler, which also accepts an
	// optional leading seconds field.
	archivalCronParser = cron.NewParser(cron.SecondOptional | cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)
	// maxPasswordLength is bcrypt's hard input limit in bytes; longer passwords
	// cannot be hashed.
	maxPasswordLength    = 72
	upgrader             = websocket.Upgrader{CheckOrigin: isWSAccessAllowed}
	CanStart             bool
	CanStop              bool
	CanRestart           bool
	CanDelete            bool
	AllowShell           bool
	pendingAuthCodes     sync.Map
	LighthouseMode       string
	apiContainersCache   []map[string]interface{}
	apiContainersCacheMu sync.RWMutex
	apiContainersCacheTS time.Time
	NodeID               string
	containerListGroup   singleflight.Group
)

// generateSecureCode returns a random 64-character hex string, used for
// one-off secrets such as OAuth state values. Panics if the OS CSPRNG fails,
// since continuing with a weak/predictable value would be unsafe.
func generateSecureCode() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// Container is the API-facing shape of a Docker container returned to the
// frontend, combining Docker inspect data with live CPU/Memory usage.
type Container struct {
	ID           string                `json:"id"`
	Name         string                `json:"name"`
	Image        string                `json:"image"`
	ImageID      string                `json:"image_id"`
	NodeID       string                `json:"node_id"`
	IsRemote     bool                  `json:"is_remote"`
	Capabilities ContainerCapabilities `json:"capabilities"`
	State        string                `json:"state"`
	Created      int64                 `json:"created"`
	Status       string                `json:"status"`
	CPULimit     float64               `json:"cpu_limit"`
	MemLimit     int64                 `json:"mem_limit"`
	CPU          float64               `json:"cpu"`
	Memory       int64                 `json:"memory"`
	SizeRw       int64                 `json:"size_rw"`
	SizeRootFs   int64                 `json:"size_root_fs"`
	IsPlatform   bool                  `json:"is_platform"`
	Mounts       interface{}           `json:"mounts,omitempty"`
	Networks     interface{}           `json:"networks,omitempty"`
}

// ContainerCapabilities describes which detail operations the current node
// can serve for a listed container. User permissions remain a separate check.
type ContainerCapabilities struct {
	Inspect bool `json:"inspect"`
	Logs    bool `json:"logs"`
	Shell   bool `json:"shell"`
	Stats   bool `json:"stats"`
	Actions bool `json:"actions"`
	Scan    bool `json:"scan"`
}

// UserClaims is the JWT payload used to authenticate every API/WebSocket
// request. It carries a snapshot of the user's RBAC permissions so most
// requests can be authorized without a database round-trip.
type UserClaims struct {
	ID                   int    `json:"id"`
	Username             string `json:"username"`
	IsAdmin              bool   `json:"is_admin"`
	IsRestrictedAccess   bool   `json:"is_restricted_access"`
	CanStart             bool   `json:"can_start"`
	CanStop              bool   `json:"can_stop"`
	CanRestart           bool   `json:"can_restart"`
	CanDelete            bool   `json:"can_delete"`
	CanShell             bool   `json:"can_shell"`
	CanViewSystemHealth  bool   `json:"can_view_system_health"`
	CanRunScans          bool   `json:"can_run_scans"`
	CanCreateDeployments bool   `json:"can_create_deployments"`
	CanEditDeployments   bool   `json:"can_edit_deployments"`
	CanDeleteDeployments bool   `json:"can_delete_deployments"`
	AllowedContainers    string `json:"allowed_containers"`
	IsActive             bool   `json:"is_active"`
	PasswordChanged      bool   `json:"password_changed"`
	PasswordVersion      int    `json:"password_version"`
	TokenType            string `json:"token_type,omitempty"`
	// SessionID ("sid") ties a token to a server-side UserSession; tokens issued
	// before sessions existed have none and stay valid until they expire.
	SessionID  string `json:"sid,omitempty"`
	AuthMethod string `json:"amr,omitempty"`
	// PAT is set only for requests authenticated with a personal access token
	// and is never serialised.
	PAT *patContext `json:"-"`
	jwt.RegisteredClaims
}

// User is a trimmed-down, JSON-serializable view of db.User used in API
// responses that should not expose internal-only fields.
type User struct {
	ID                 int    `json:"id"`
	Username           string `json:"username"`
	IsAdmin            bool   `json:"is_admin"`
	PasswordChanged    bool   `json:"password_changed"`
	CanStart           bool   `json:"can_start"`
	CanStop            bool   `json:"can_stop"`
	CanRestart         bool   `json:"can_restart"`
	CanDelete          bool   `json:"can_delete"`
	CanShell           bool   `json:"can_shell"`
	IsRestrictedAccess bool   `json:"is_restricted_access"`
	AllowedContainers  string `json:"allowed_containers"`
	IsActive           bool   `json:"is_active"`
}

// logAudit records a permanent audit-trail entry for a sensitive action
// (login, container start/stop, settings change, etc). Failures to write are
// logged but never block the caller's request.
func logAudit(userID int, username, action, resource, status, message string) {
	if userID < 0 {
		userID = 0
	}
	entry := db.AuditLog{
		UserID:   uint(userID),
		Username: username,
		Action:   action,
		Resource: resource,
		Status:   status,
		Message:  message,
	}
	if err := writeAuditEntry(&entry); err != nil {
		log.Printf("Failed to write audit log: %v", err)
	}

	if db.OnAuditLogged != nil {
		db.OnAuditLogged(action, resource, status, message)
	}
}

// cachedPattern holds a user's compiled container-visibility regexes plus an
// expiry, so repeated requests from the same user skip DB + regex-compile work.
type cachedPattern struct {
	patterns   []*regexp.Regexp
	expiry     time.Time
	generation uint64
}

// patternCache stores compiled visibility patterns; permission mutations
// advance the generation so in-flight stale fills cannot restore old grants.
var patternCache sync.Map
var patternGeneration atomic.Uint64

// getAuthorizedPatterns returns the compiled regex patterns that decide which
// container names a user is allowed to see, merging the user's own
// AllowedContainers with their team's (if any). Admins/unrestricted users get
// a match-everything pattern; on any lookup failure it fails closed to a
// match-nothing pattern rather than over-exposing containers.
func getAuthorizedPatterns(userID int) []*regexp.Regexp {
	generation := patternGeneration.Load()
	if cached, ok := patternCache.Load(userID); ok {
		cp := cached.(cachedPattern)
		if cp.generation == generation && time.Now().Before(cp.expiry) {
			return cp.patterns
		}
	}

	var user db.User
	if err := db.GormDB.Preload("Team").First(&user, userID).Error; err != nil {
		return []*regexp.Regexp{regexp.MustCompile("^$")}
	}
	// The merge, glob translation and anchoring rules live in
	// buildVisibilityPatterns so the access explainer reports what runs here.
	res := compileVisibilityPatterns(user.IsRestrictedAccess, user.AllowedContainers, user.Team)
	patternCache.Store(userID, cachedPattern{patterns: res, expiry: time.Now().Add(30 * time.Second), generation: generation})
	return res
}

// appendValidatedPattern compiles regP and appends it to patterns, silently
// skipping (with a log line) anything too long or that fails to compile so a
// single bad pattern can't break visibility filtering for the whole request.
func appendValidatedPattern(patterns []*regexp.Regexp, regP string) []*regexp.Regexp {
	compiled, problem := checkVisibilityRegex(regP)
	if problem != "" {
		log.Printf("Skipping container pattern: %s", problem)
		return patterns
	}
	return append(patterns, compiled)
}

// invalidAllowedContainers returns a user-facing reason when a comma-separated
// container visibility list holds a pattern enforcement would silently skip,
// or "" when every entry is usable.
func invalidAllowedContainers(patterns string) string {
	for _, raw := range strings.Split(patterns, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, problem := checkVisibilityRegex(visibilityRegexSource(raw)); problem != "" {
			return fmt.Sprintf("Invalid container pattern %q: %s", raw, problem)
		}
	}
	return ""
}

// main is the process entry point. It first hands off to the CLI dispatcher
// (for subcommands like `reset-password`); if no CLI subcommand matched, it
// boots the full LightHouse server: DB init, background schedulers/collectors,
// the Echo HTTP/WebSocket router, and (depending on LIGHTHOUSE_MODE) the
// hub/spoke clustering agent.
func main() {
	if exit, code := dispatchCLI(os.Args); exit {
		os.Exit(code)
	}

	// Tune GC aggressiveness: fire collection when live heap grows by 50% instead of
	// the default 100%. This keeps steady-state memory ~halved (target: <120 MB)
	// at the cost of marginally more frequent (but very short) GC pauses.
	debug.SetGCPercent(50)

	LighthouseMode = os.Getenv("LIGHTHOUSE_MODE")
	if LighthouseMode == "" {
		LighthouseMode = "standalone"
	}
	NodeID = os.Getenv("NODE_NAME")
	if NodeID == "" {
		host, _ := os.Hostname()
		NodeID = host
	}

	logRunMode()
	initSecretKey()
	initClientAccess()
	initWSUpgrader()

	CanStart = envBool("ALLOW_START", false)
	CanStop = envBool("ALLOW_STOP", false)
	CanRestart = envBool("ALLOW_RESTART", false)
	CanDelete = envBool("ALLOW_DELETE", false)
	AllowShell = envBool("ALLOW_SHELL", false) || envBool("ALLOW_BASH", false)
	initExcludedContainers()

	// DB Init
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = defaultDBPath
	}

	if dbPath != ":memory:" {
		dir := filepath.Dir(dbPath)
		if dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				log.Fatalf("Failed to create database directory: %v", err)
			}
		}
	}

	applyPendingRestoreAtStart(dbPath)
	if err := db.InitDB(dbPath); err != nil {
		log.Fatalf("Failed to init DB: %v", err)
	}
	if err := initVault(dbPath); err != nil {
		log.Fatalf("Secrets vault: %v", err)
	}

	// Migrate any existing bad memory thresholds (from bytes to MB)
	// If a threshold is > 1,000,000, it's virtually impossible to be Megabytes (>1 Terabyte),
	// so it was likely saved in bytes by the old default seeding script.
	db.GormDB.Exec("UPDATE alert_rules SET metric_mem_threshold = metric_mem_threshold / (1024*1024) WHERE metric_mem_threshold > 1000000")

	// Seed Admin
	seedAdmin()
	seedDemoData()
	cleanupStaleAlerts()

	// Docker Client
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		log.Fatalf("Failed to create Docker client: %v", err)
	}

	// Start Background Collector
	startStatsCollector(cli)

	// Start Alerting Engine
	alertMgr := alerts.NewAlertManager(cli)
	alertMgr.Start()

	// Start background backup scheduler
	backup.InitScheduler()

	// Start archival scheduler
	archival.InitScheduler()

	// Setup scanner alert callback and start scheduler. Scan notifications (one
	// grouped alert per image and new CVE, attention items) live in the supply
	// feature.
	scanner.AlertCallback = supplyOnScanComplete
	scanner.ReloadSchedule(cli)

	gitops.StartManager()
	defer alertMgr.Stop()

	if LighthouseMode == "spoke" {
		hubURL := os.Getenv("HUB_URL")
		hubToken := os.Getenv("HUB_TOKEN")
		if hubURL == "" || hubToken == "" {
			log.Fatalf("Spoke mode requires HUB_URL and HUB_TOKEN")
		}

		// In spoke mode, the API server doesn't run, we just connect to hub and wait
		log.Printf("Starting Spoke mode connected to %q", hubURL)

		cluster.StartSpokeAgent(hubURL, hubToken, NodeID, cli)
		return
	}

	featureCtx, stopFeatures := context.WithCancel(context.Background())
	defer stopFeatures()
	startFeatureWorkers(featureCtx, cli)

	e := buildRouter(cli, alertMgr, serveFrontend)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8000"
	}
	if !strings.HasPrefix(port, ":") {
		port = ":" + port
	}

	log.Printf("LightHouse %s listening on %q\n", Version, port)
	configureServerTimeouts(e)

	serverErr := make(chan error, 1)
	go func() { serverErr <- e.Start(port) }()

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	select {
	case err := <-serverErr:
		e.Logger.Fatal(err)
	case <-sigCtx.Done():
		log.Println("Shutdown signal received; draining connections")
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelShutdown()
	if err := e.Shutdown(shutdownCtx); err != nil {
		log.Printf("Graceful shutdown incomplete: %v", err)
	}
}

func buildRouter(cli *client.Client, alertMgr *alerts.AlertManager, includeFrontend bool) *echo.Echo {
	e := echo.New()
	if TrustProxy {
		e.IPExtractor = echo.ExtractIPFromXFFHeader()
	} else {
		e.IPExtractor = echo.ExtractIPDirect()
	}
	// Skip request logging for high-frequency polling routes to avoid allocating
	// a log-line string on every 4-5 second frontend poll.
	e.Use(middleware.LoggerWithConfig(middleware.LoggerConfig{
		Skipper: func(c echo.Context) bool {
			p := c.Path()
			return p == "/api/containers" ||
				p == "/api/system/stats" ||
				p == "/api/spoke/connect" ||
				strings.HasPrefix(p, "/ws/")
		},
	}))
	e.Use(middleware.Recover())
	e.Use(auditRequestIDMiddleware())
	e.Use(securityHeadersMiddleware())
	e.Use(bodyLimitMiddleware())
	e.Use(demoReadOnlyMiddleware())
	e.Use(middleware.RateLimiterWithConfig(middleware.RateLimiterConfig{
		Skipper: func(c echo.Context) bool {
			p := c.Request().URL.Path
			return strings.HasPrefix(p, "/assets/") || strings.HasPrefix(p, "/favicon") || p == "/" || p == "/health"
		},
		Store: middleware.NewRateLimiterMemoryStoreWithConfig(middleware.RateLimiterMemoryStoreConfig{
			Rate:      rate.Limit(100),
			Burst:     200,
			ExpiresIn: 3 * time.Minute,
		}),
	}))
	e.Use(middleware.CORSWithConfig(middleware.CORSConfig{
		AllowOriginFunc: func(origin string) (bool, error) {
			return corsOriginAllowed(origin), nil
		},
		AllowMethods: []string{
			http.MethodGet,
			http.MethodPost,
			http.MethodPut,
			http.MethodDelete,
			http.MethodOptions,
		},
		AllowHeaders: []string{
			echo.HeaderAuthorization,
			echo.HeaderContentType,
			headerLightHouseClient,
		},
	}))
	e.Use(clientAccessMiddleware())
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			p := c.Path()
			if strings.HasPrefix(p, "/api") || strings.HasPrefix(p, "/ws") {
				atomic.StoreInt64(&lastAPIActivityUnix, time.Now().Unix())
			}
			return next(c)
		}
	})

	if LighthouseMode == "hub" {
		hubToken := os.Getenv("HUB_TOKEN")
		if hubToken == "" && !cluster.RequireNodeTokens() {
			log.Fatalf("Hub mode requires HUB_TOKEN (or HUB_REQUIRE_NODE_TOKENS=true to accept only enrolled per-node tokens)")
		}
		cluster.RegisterHubRoutes(e, hubToken)
	}

	// Auth Endpoints
	e.GET("/auth/google", handleGETAuthGoogle())

	e.GET("/auth/google/callback", handleGETAuthGoogleCallback())
	e.POST("/api/token/exchange", handlePOSTApiTokenExchange())

	e.POST("/api/token", handlePOSTApiToken())

	e.POST("/api/token/refresh", handlePOSTApiTokenRefresh())

	// Public configuration route
	e.GET("/api/config", handleGETApiConfig())
	e.GET("/health", handleGETHealth(cli))
	e.GET("/metrics", handleGETMetrics(cli), metricsTokenMiddleware())
	mountFeaturePublicRoutes(e, cli)

	// Restricted Group
	r := e.Group("/api")
	r.Use(echojwt.WithConfig(echojwt.Config{
		NewClaimsFunc: func(c echo.Context) jwt.Claims {
			return new(UserClaims)
		},
		SigningKey: SECRET_KEY,
		// Personal access tokens (lh_pat_...) are authenticated by patAuthSkipper
		// (feat_identity_pat.go); everything else is a JWT.
		Skipper: patAuthSkipper,
	}))

	// Reject tokens that belong to a revoked or expired session.
	r.Use(identitySessionGate())

	// Password change enforcement & session validation middleware
	r.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			token := c.Get("user").(*jwt.Token)
			claims := token.Claims.(*UserClaims)

			if claims.TokenType == tokenTypeRefresh {
				return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Invalid token"})
			}

			if err := refreshClaimsFromDB(claims); err != nil {
				switch errMsg := err.Error(); errMsg {
				case "account deactivated":
					return c.JSON(http.StatusForbidden, map[string]string{
						"error": "Account deactivated. Please contact administrator.",
						"code":  "ACCOUNT_DEACTIVATED",
					})
				case "session invalidated":
					return c.JSON(http.StatusUnauthorized, map[string]string{
						"error": "Session invalidated. Password was changed. Please re-login.",
						"code":  "SESSION_INVALIDATED",
					})
				case "user not found":
					return c.JSON(http.StatusUnauthorized, map[string]string{"error": "User not found."})
				default:
					// Transient DB errors or "database is locked" shouldn't log out the user
					return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Internal server error during session validation"})
				}
			}

			// Allow profile and password-change endpoints to proceed after active-state validation.
			if c.Path() == "/api/user/change-password" || c.Path() == "/api/user/me" {
				return next(c)
			}

			if !claims.PasswordChanged {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Password change required", "code": "FORCE_PASSWORD_CHANGE"})
			}

			return next(c)
		}
	})

	// Identity policy: personal access token scopes and forced MFA enrolment.
	r.Use(identityPolicyGates()...)

	RegisterImageRoutes(r, cli)
	RegisterVolumeRoutes(r, cli)
	RegisterNetworkRoutes(r, cli)
	RegisterStackRoutes(r, cli)
	RegisterContainerExtraRoutes(r, cli)
	RegisterRegistryRoutes(r, cli)
	RegisterUpdateRoutes(r, cli)
	RegisterSystemPruneRoutes(r, cli)
	registerApiTokenRoutes(r)
	registerMCPRoutes(r, cli)
	mountFeatureRoutes(r, cli)

	r.GET("/containers", handleGETContainers(cli))

	r.GET("/containers/:id/inspect", handleGETContainersIdInspect(cli))

	r.POST("/containers/:id/action", handlePOSTContainersIdAction(cli))

	r.POST("/containers/:id/scan", handlePOSTContainersIdScan(cli))

	r.GET("/images/scans", handleGETImagesScans(cli))

	r.GET("/containers/:id/logs/download", handleGETContainersIdLogsDownload(cli))

	r.GET("/containers/:id/logs", handleGETContainersIdLogs(cli))

	r.GET("/containers/:id/logs/count", handleGETContainersIdLogsCount(cli))

	r.GET("/containers/:id/stats", handleGETContainersIdStats(cli))

	r.GET("/containers/:id/stats-now", handleGETContainersIdStatsNow(cli))

	r.GET("/containers/:id/history", handleGETContainersIdHistory(cli))

	r.GET("/system/storage", handleGETSystemStorage(), requireSystemHealthAccess())

	r.GET("/system/history", handleGETSystemHistory(), requireSystemHealthAccess())

	r.GET("/system/stats", handleGETSystemStats())

	r.GET("/system/info", handleGETSystemInfo(cli), requireSystemHealthAccess())

	r.GET("/system/diagnostics", handleGETSystemDiagnostics(cli), requireSystemHealthAccess())

	r.GET("/containers/efficiency", handleGETContainersEfficiency(cli), requireSystemHealthAccess())

	r.POST("/user/change-password", handlePOSTUserChangePassword())

	r.GET("/user/me", handleGETUserMe())

	// Admin Only Routes
	admin := r.Group("/admin")
	admin.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			token := c.Get("user").(*jwt.Token)
			user := token.Claims.(*UserClaims)
			var activeAdmin db.User
			err := db.GormDB.Select("is_admin").Where("id = ? AND is_active = ?", user.ID, true).First(&activeAdmin).Error
			if err != nil || !activeAdmin.IsAdmin {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
			}
			user.IsAdmin = true
			return next(c)
		}
	})
	admin.GET("/teams", handleGETTeams())

	admin.POST("/teams", handlePOSTTeams())

	admin.PUT("/teams/:id", handlePUTTeamsId())

	admin.DELETE("/teams/:id", handleDELETETeamsId())

	admin.GET("/users", handleGETUsers())

	admin.GET("/nodes", handleGETNodes())

	admin.PUT("/users/:id/active", handlePUTUsersIdActive())

	admin.POST("/users", handlePOSTUsers())

	admin.PUT("/users/:id/permissions", handlePUTUsersIdPermissions())

	admin.PUT("/users/:id/password", handlePUTUsersIdPassword())

	admin.DELETE("/users/:id", handleDELETEUsersId())

	admin.GET("/audit", handleGETAudit())

	// ── Alert Rules CRUD (admin-only, under /api/admin/alerts) ────────────────

	// LIST all rules
	admin.GET("/role_templates", handleGETRoleTemplates())

	admin.POST("/role_templates", handlePOSTRoleTemplates())

	admin.DELETE("/role_templates/:id", handleDELETERoleTemplatesId())

	admin.GET("/alerts/rules", handleGETAlertsRules())

	// GET single rule
	admin.GET("/settings", handleGETSettings())

	admin.PUT("/settings", handlePUTSettings(cli))

	admin.POST("/settings/backup/test", handlePOSTSettingsBackupTest())

	admin.POST("/settings/archival/test", handlePOSTSettingsArchivalTest())

	admin.GET("/alerts/rules/:id", handleGETAlertsRulesId())

	// CREATE rule
	admin.POST("/alerts/rules", handlePOSTAlertsRules(alertMgr))

	// GitOps API
	r.GET("/gitops/projects", handleGETGitopsProjects())

	r.POST("/gitops/projects", handlePOSTGitopsProjects())

	r.PUT("/gitops/projects/:id", handlePUTGitopsProjectsId())

	r.POST("/gitops/projects/:id/sync", handlePOSTGitopsProjectsIdSync())

	r.DELETE("/gitops/projects/:id", handleDELETEGitopsProjectsId())

	r.GET("/gitops/projects/:id/deployments", handleGETGitopsProjectsIdDeployments())

	// UPDATE rule
	admin.PUT("/alerts/rules/:id", handlePUTAlertsRulesId(alertMgr))

	// DELETE rule
	admin.DELETE("/alerts/rules/:id", handleDELETEAlertsRulesId(alertMgr))

	// TOGGLE enabled/disabled without full PUT
	admin.PUT("/alerts/rules/:id/toggle", handlePUTAlertsRulesIdToggle(alertMgr))

	// BULK update channels
	admin.POST("/alerts/rules/bulk-channels", handlePOSTAlertsRulesBulkChannels(alertMgr))

	// LIST alert history
	// DELETE all alert history
	admin.DELETE("/alerts/history", handleDELETEAlertsHistory())
	admin.GET("/alerts/history", handleGETAlertsHistory())

	e.GET("/ws/system-stats", handleGETWsSystemStats())

	e.GET("/ws/events", handleGETWsEvents(cli))

	e.GET("/ws/logs/:id", handleGETWsLogsId(cli))

	e.GET("/ws/shell/:id", handleGETWsShellId(cli))

	// Serve Frontend (skipped in agent-only mode)
	if includeFrontend {
		registerFrontendRoutes(e)
	}
	return e
}

func registerFrontendRoutes(e *echo.Echo) {
	registerFrontendRoutesFrom(e, "frontend/dist")
}

// maxFrontendPathLen is the longest request path looked up as a static file. No
// real asset or SPA route comes close; an over-long name makes the file system
// fail with "name too long", which the static handler would turn into a 500.
const maxFrontendPathLen = 1024

func registerFrontendRoutesFrom(e *echo.Echo, frontendRoot string) {
	e.Use(frontendCacheHeadersMiddleware())
	e.Use(middleware.StaticWithConfig(middleware.StaticConfig{
		Root:   frontendRoot,
		Browse: false,
		HTML5:  false,
		Skipper: func(c echo.Context) bool {
			p := c.Request().URL.Path
			return strings.HasPrefix(c.Path(), "/api") || strings.HasPrefix(c.Path(), "/ws") ||
				len(p) > maxFrontendPathLen || strings.ContainsRune(p, '\x00')
		},
	}))
	e.GET("/*", func(c echo.Context) error {
		requestPath := c.Request().URL.Path
		if strings.ContainsRune(requestPath, '\x00') {
			return c.NoContent(http.StatusBadRequest)
		}
		if strings.HasPrefix(requestPath, "/api") || strings.HasPrefix(requestPath, "/ws") || filepath.Ext(requestPath) != "" {
			c.Response().Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
			return c.NoContent(http.StatusNotFound)
		}
		return c.File(filepath.Join(frontendRoot, "index.html"))
	})
}

// extractContainers normalizes a Docker SDK list response into a slice of
// plain maps, tolerating both the common bare-array shape and API versions
// that wrap the array inside a top-level object. The typed slice is marshalled
// once and decoded straight into []map; no intermediate bytes are retained.
func extractContainers(res interface{}) []map[string]interface{} {
	b, err := json.Marshal(res)
	if err != nil {
		return nil
	}
	var out []map[string]interface{}
	if err := json.Unmarshal(b, &out); err == nil && out != nil {
		return out
	}
	// Fallback: some API versions wrap the list inside a top-level object.
	var wrapper map[string]json.RawMessage
	if err := json.Unmarshal(b, &wrapper); err != nil {
		return nil
	}
	for _, raw := range wrapper {
		var inner []map[string]interface{}
		if err := json.Unmarshal(raw, &inner); err == nil {
			return inner
		}
	}
	return nil
}

// systemStatsSnapshot is a zero-allocation holder for the latest host metrics.
// Fields are updated in-place under sysStatsMu — the struct itself is never re-allocated.
type systemStatsSnapshot struct {
	CPU               float64 `json:"cpu"`
	Memory            uint64  `json:"memory"`
	TotalMemory       uint64  `json:"total_memory"`
	Cores             int     `json:"cores"`
	RunningContainers int     `json:"running_containers"`
	TotalContainers   int     `json:"total_containers"`
}

var (
	latestSystemStats *systemStatsSnapshot // pointer; nil until first tick
	sysStatsMu        sync.RWMutex

	// Live stats cache for the /api/containers endpoint and historical DB metrics
	liveStatsCache = make(map[string]struct {
		CPU            float64
		Memory         int64
		NetRxBytes     int64
		NetTxBytes     int64
		DiskReadBytes  int64
		DiskWriteBytes int64
	})
	liveStatsMu sync.RWMutex

	// Cache for container limits (avoid N+1 inspects)
	containerLimitsCache = make(map[string]struct {
		CPULimit float64
		MemLimit int64
		Fetched  time.Time
	})
	containerLimitsMu sync.RWMutex
)

// globalContainersCount and globalRunningCount hold the latest container totals
// published by statPollLoop (guarded by globalContainerListMu).
var (
	globalContainerListMu sync.RWMutex
	globalContainersCount int
	globalRunningCount    int
)

// pollHealth tracks whether the background poller is keeping up so callers
// (e.g. /api/system/stats) can tell "healthy" apart from "stuck / stale".
var (
	lastPollErrorUnix      int64               // atomic; unix seconds of the most recent poll failure, 0 = none
	lastPollSuccessUnix    int64               // atomic; unix seconds of the most recent successful poll
	statPollInFlight       int32               // atomic; guards against overlapping ticks
	statPollMaxConcurrency = 20                // bounded worker pool size for per-container stat fetches
	activeWSConnections    int64               // atomic; count of open WebSocket connections
	lastAPIActivityUnix    = time.Now().Unix() // atomic; unix timestamp of recent API/WS activity
)

// cpuTracker holds the previous CPU sample per container behind a mutex so it
// can be safely read/written from the bounded worker-pool goroutines in
// statPollLoop (a bare map is not safe for concurrent access).
type cpuTracker struct {
	mu   sync.Mutex
	prev map[string][2]uint64
}

// newCPUTracker creates an empty, ready-to-use cpuTracker.
func newCPUTracker() *cpuTracker {
	return &cpuTracker{prev: make(map[string][2]uint64)}
}

// get returns the previously recorded CPU sample for id, if any.
func (t *cpuTracker) get(id string) ([2]uint64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	v, ok := t.prev[id]
	return v, ok
}

// set stores the latest CPU sample for id.
func (t *cpuTracker) set(id string, v [2]uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prev[id] = v
}

// delete removes id's tracked CPU sample, called once its container stops.
func (t *cpuTracker) delete(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.prev, id)
}

// statPollLoop is the background goroutine (started once at boot) that keeps
// per-container CPU/memory/network/disk stats fresh. It uses an adaptive cadence:
// 2 seconds during active sessions (connected WebSockets or recent API calls within 60s),
// backing off to 10 seconds during idle periods to slash background CPU and Docker daemon round trips.
func statPollLoop(cli *client.Client) {
	pollInterval := 2 * time.Second
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	cpuT := newCPUTracker()

	for range ticker.C {
		if cli == nil {
			continue
		}

		// Adaptive interval check: if no active WebSockets and idle for >60s, slow down to 10s
		isActive := atomic.LoadInt64(&activeWSConnections) > 0 || (time.Now().Unix()-atomic.LoadInt64(&lastAPIActivityUnix)) < 60
		targetInterval := 10 * time.Second
		if isActive {
			targetInterval = 2 * time.Second
		}
		if targetInterval != pollInterval {
			pollInterval = targetInterval
			ticker.Reset(pollInterval)
		}

		// A single stuck/overloaded tick must never queue up behind the next
		// one — that would make the whole loop fall further and further
		// behind under load (e.g. thousands of containers). Skip instead.
		if !atomic.CompareAndSwapInt32(&statPollInFlight, 0, 1) {
			log.Printf("statPollLoop: previous poll still running, skipping this tick")
			continue
		}

		go func() {
			defer atomic.StoreInt32(&statPollInFlight, 0)

			res, err := cli.ContainerList(context.Background(), client.ContainerListOptions{All: true})
			if err != nil {
				log.Printf("statPollLoop: ContainerList failed, live stats may be stale: %v", err)
				atomic.StoreInt64(&lastPollErrorUnix, time.Now().Unix())
				return
			}
			atomic.StoreInt64(&lastPollSuccessUnix, time.Now().Unix())

			// Build set of currently running IDs so we can prune stale cache entries.
			running := make(map[string]bool)
			runCount := 0
			totalCount := len(res.Items)

			for _, ctr := range res.Items {
				if ctr.State == "running" {
					running[ctr.ID] = true
					runCount++
				}
			}

			globalContainerListMu.Lock()
			globalContainersCount = totalCount
			globalRunningCount = runCount
			globalContainerListMu.Unlock()

			// Remove stale entries for stopped containers.
			known := make(map[string]struct{}, totalCount)
			for _, ctr := range res.Items {
				known[ctr.ID] = struct{}{}
			}
			containerLimitsMu.Lock()
			for id := range containerLimitsCache {
				if _, ok := known[id]; !ok {
					delete(containerLimitsCache, id)
				}
			}
			containerLimitsMu.Unlock()
			liveStatsMu.Lock()
			for id := range liveStatsCache {
				if !running[id] {
					delete(liveStatsCache, id)
					cpuT.delete(id)
				}
			}
			liveStatsMu.Unlock()

			// Poll containers concurrently through a bounded worker pool — a plain
			// sequential loop here cannot keep the 2-second cadence once the fleet
			// grows into the hundreds/thousands, since each call blocks on its own
			// HTTP round-trip (up to the 3s per-call timeout in pollOneStat).
			sem := make(chan struct{}, statPollMaxConcurrency)
			var wg sync.WaitGroup
			for id := range running {
				wg.Add(1)
				sem <- struct{}{}
				go func(id string) {
					defer wg.Done()
					defer func() { <-sem }()
					pollOneStat(cli, id, cpuT)
				}(id)
			}
			wg.Wait()
		}()
	}
}

// pollOneStat fetches a single one-shot stats snapshot for one container and
// updates liveStatsCache. cpuT tracks the previous sample to compute accurate
// CPU deltas across polls and is safe for concurrent use by the worker pool.
func pollOneStat(cli *client.Client, id string, cpuT *cpuTracker) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	s, err := cli.ContainerStats(ctx, id, client.ContainerStatsOptions{Stream: false})
	if err != nil {
		log.Printf("pollOneStat: ContainerStats failed for %s: %v", id, err)
		return
	}
	defer s.Body.Close()

	var stat struct {
		CPUStats struct {
			CPUUsage struct {
				TotalUsage uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
			SystemUsage uint64 `json:"system_cpu_usage"`
			OnlineCPUs  uint32 `json:"online_cpus"`
		} `json:"cpu_stats"`
		MemoryStats struct {
			Usage uint64            `json:"usage"`
			Stats map[string]uint64 `json:"stats"`
		} `json:"memory_stats"`
		Networks map[string]struct {
			RxBytes uint64 `json:"rx_bytes"`
			TxBytes uint64 `json:"tx_bytes"`
		} `json:"networks"`
		BlkioStats struct {
			IoServiceBytesRecursive []struct {
				Op    string `json:"op"`
				Value uint64 `json:"value"`
			} `json:"io_service_bytes_recursive"`
		} `json:"blkio_stats"`
	}

	if err := json.NewDecoder(s.Body).Decode(&stat); err != nil {
		log.Printf("pollOneStat: failed to decode stats for %s: %v", id, err)
		return
	}

	// CPU %: compute delta manually across the 2-second polling interval.
	cpuPercent := 0.0
	curTotal := stat.CPUStats.CPUUsage.TotalUsage
	curSystem := stat.CPUStats.SystemUsage

	if prev, ok := cpuT.get(id); ok {
		prevTotal := prev[0]
		prevSys := prev[1]

		if curSystem > prevSys && curTotal > prevTotal {
			cpuDelta := float64(curTotal - prevTotal)
			sysDelta := float64(curSystem - prevSys)
			onlineCPUs := float64(stat.CPUStats.OnlineCPUs)
			if onlineCPUs == 0 {
				onlineCPUs = float64(runtime.NumCPU())
			}
			cpuPercent = (cpuDelta / sysDelta) * onlineCPUs * 100.0
		}
	}
	// Store current for next tick
	cpuT.set(id, [2]uint64{curTotal, curSystem})

	// Memory: subtract inactive_file (cgroups v2) or total_inactive_file (cgroups v1) for working-set usage.
	memUsed := stat.MemoryStats.Usage
	if v, ok := stat.MemoryStats.Stats["inactive_file"]; ok && v < memUsed {
		memUsed -= v
	} else if v, ok := stat.MemoryStats.Stats["total_inactive_file"]; ok && v < memUsed {
		memUsed -= v
	} else if v, ok := stat.MemoryStats.Stats["cache"]; ok && v < memUsed {
		memUsed -= v
	}

	// Network / disk totals.
	var curRx, curTx, curRead, curWrite uint64
	for _, netIf := range stat.Networks {
		curRx += netIf.RxBytes
		curTx += netIf.TxBytes
	}
	for _, io := range stat.BlkioStats.IoServiceBytesRecursive {
		switch strings.ToLower(io.Op) {
		case "read":
			curRead += io.Value
		case "write":
			curWrite += io.Value
		}
	}

	liveStatsMu.Lock()
	liveStatsCache[id] = struct {
		CPU            float64
		Memory         int64
		NetRxBytes     int64
		NetTxBytes     int64
		DiskReadBytes  int64
		DiskWriteBytes int64
	}{
		CPU:            cpuPercent,
		Memory:         int64(memUsed),
		NetRxBytes:     int64(curRx),
		NetTxBytes:     int64(curTx),
		DiskReadBytes:  int64(curRead),
		DiskWriteBytes: int64(curWrite),
	}
	liveStatsMu.Unlock()
}

// systemStatsBroadcaster is the background goroutine that keeps
// latestSystemStats fresh (host CPU/memory + running/total container counts)
// for handleGETSystemStats and handleGETWsSystemStats to read.
func systemStatsBroadcaster(cli *client.Client) {
	// Pre-compute core count once — it essentially never changes at runtime.
	cores, err := cpu.Counts(true)
	if err != nil || cores == 0 {
		cores = runtime.NumCPU()
	}

	// Seed the very first CPU reading in the background so it's ready after 1s.
	var latestCPU float64
	var cpuMu sync.Mutex
	go func() {
		for {
			// cpu.Percent(interval, false) blocks for `interval` while measuring.
			// Run it in this dedicated goroutine so the ticker loop never stalls.
			cp, err := cpu.Percent(2*time.Second, false)
			if err != nil {
				// Percent returns immediately on failure; back off instead of spinning.
				time.Sleep(5 * time.Second)
				continue
			}
			cpuMu.Lock()
			if len(cp) > 0 {
				latestCPU = cp[0]
			}
			cpuMu.Unlock()
		}
	}()

	// Tick every 2 seconds — fast enough for the UI, lightweight on the CPU.
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		var memUsed, memTotal uint64
		if v, err := mem.VirtualMemory(); err == nil && v != nil {
			memUsed, memTotal = v.Used, v.Total
		}

		cpuMu.Lock()
		cpuVal := latestCPU
		cpuMu.Unlock()

		// Container counts come from the poller's in-memory cache (no API call).
		globalContainerListMu.RLock()
		totalContainers := globalContainersCount
		runningContainers := globalRunningCount
		globalContainerListMu.RUnlock()

		snap := &systemStatsSnapshot{
			CPU:               cpuVal,
			Memory:            memUsed,
			TotalMemory:       memTotal,
			Cores:             cores,
			RunningContainers: runningContainers,
			TotalContainers:   totalContainers,
		}
		sysStatsMu.Lock()
		latestSystemStats = snap
		sysStatsMu.Unlock()
	}
}

// getRetentionDays reads the configured metrics retention window from
// settings, defaulting to 30 days if unset or invalid.
func getRetentionDays() int {
	var days int
	err := db.DB.QueryRow("SELECT metrics_retention_days FROM settings WHERE id = 1").Scan(&days)
	if err != nil || days <= 0 {
		return 30
	}
	return days
}

// startStatsCollector launches the three background loops that keep the
// dashboard's metrics fresh: the system-stats broadcaster, the per-container
// stat poller, and a 30-second ticker that persists stats and periodically
// prunes old rows.
func startStatsCollector(cli *client.Client) {
	go systemStatsBroadcaster(cli)
	go statPollLoop(cli)
	// Initial collection (runs once synchronously to seed the DB immediately)
	collectStats(cli)

	ticker := time.NewTicker(30 * time.Second)
	go func() {
		tickCount := 0
		for range ticker.C {
			collectStats(cli)
			tickCount++
			// Run pruning every 10 ticks (10 * 30s = 5 minutes)
			if tickCount%10 == 0 {
				pruneOldStats()
			}
		}
	}()
}

// pruneOldStats deletes metrics older than the configured retention period.
// Uses a Go time.Time cutoff value so it works correctly with both SQLite and PostgreSQL.
func pruneOldStats() {
	retentionDays := getRetentionDays()
	cutoff := time.Now().AddDate(0, 0, -retentionDays)
	for _, model := range []interface{}{&db.Stat{}, &db.SystemStat{}} {
		if err := db.GormDB.Where("timestamp < ?", cutoff).Delete(model).Error; err != nil {
			log.Printf("Failed to prune old metrics: %v", err)
		}
	}

	// Alert history keeps three times the metrics window; audit logs are pruned
	// on their own retention schedule with signed prune checkpoints.
	alertCutoff := time.Now().AddDate(0, 0, -(retentionDays * 3))
	if err := db.GormDB.Where("timestamp < ?", alertCutoff).Delete(&db.AlertHistory{}).Error; err != nil {
		log.Printf("Failed to prune old alert history: %v", err)
	}
}

var (
	prevStats = make(map[string]struct {
		TotalUsage  uint64
		SystemUsage uint64
		NetRx       uint64
		NetTx       uint64
		DiskRead    uint64
		DiskWrite   uint64
	})
	prevStatsMu sync.Mutex
)

// collectStats snapshots current host + per-container CPU/memory/network/disk
// usage into db.Stat/db.SystemStat rows (computing network/disk deltas since
// the last call), and persists them — locally, or by forwarding to the Hub if
// this node is running in spoke mode.
func collectStats(cli *client.Client) {
	// System Stats
	v, memErr := mem.VirtualMemory()
	var memUsed int64
	if memErr == nil && v != nil {
		memUsed = int64(v.Used)
	}
	// Use interval=0 to return the last measured CPU value instantly.
	// collectStats runs every 30s — there's no need to block for 1s here.
	// The dedicated cpu-sampling goroutine in systemStatsBroadcaster keeps the value fresh.
	cp, _ := cpu.Percent(0, false)
	netStats, _ := net.IOCounters(false)
	diskStats, _ := disk.IOCounters()

	var hostNetRx, hostNetTx, hostDiskRead, hostDiskWrite uint64
	if len(netStats) > 0 {
		hostNetRx = netStats[0].BytesRecv
		hostNetTx = netStats[0].BytesSent
	}
	for _, stat := range diskStats {
		hostDiskRead += stat.ReadBytes
		hostDiskWrite += stat.WriteBytes
	}

	var cpVal float64
	if len(cp) > 0 {
		cpVal = cp[0]
	}

	var sysRxDelta, sysTxDelta, sysReadDelta, sysWriteDelta uint64
	prevStatsMu.Lock()
	prevHost, ok := prevStats["__HOST__"]
	if ok {
		if hostNetRx > prevHost.NetRx {
			sysRxDelta = hostNetRx - prevHost.NetRx
		}
		if hostNetTx > prevHost.NetTx {
			sysTxDelta = hostNetTx - prevHost.NetTx
		}
		if hostDiskRead > prevHost.DiskRead {
			sysReadDelta = hostDiskRead - prevHost.DiskRead
		}
		if hostDiskWrite > prevHost.DiskWrite {
			sysWriteDelta = hostDiskWrite - prevHost.DiskWrite
		}
	}
	prevStats["__HOST__"] = struct {
		TotalUsage  uint64
		SystemUsage uint64
		NetRx       uint64
		NetTx       uint64
		DiskRead    uint64
		DiskWrite   uint64
	}{
		NetRx:     hostNetRx,
		NetTx:     hostNetTx,
		DiskRead:  hostDiskRead,
		DiskWrite: hostDiskWrite,
	}
	prevStatsMu.Unlock()

	sysStat := db.SystemStat{
		NodeID:         NodeID,
		CPU:            cpVal,
		Memory:         memUsed,
		NetRxBytes:     int64(sysRxDelta),
		NetTxBytes:     int64(sysTxDelta),
		DiskReadBytes:  int64(sysReadDelta),
		DiskWriteBytes: int64(sysWriteDelta),
	}
	var statsToInsert []db.Stat
	liveSeen := make(map[string]struct{})
	liveStatsMu.RLock()
	for id, stats := range liveStatsCache {
		liveSeen[id] = struct{}{}
		var rxDelta, txDelta, readDelta, writeDelta uint64

		prevStatsMu.Lock()
		prev, ok := prevStats[id]
		if ok {
			if uint64(stats.NetRxBytes) > prev.NetRx {
				rxDelta = uint64(stats.NetRxBytes) - prev.NetRx
			}
			if uint64(stats.NetTxBytes) > prev.NetTx {
				txDelta = uint64(stats.NetTxBytes) - prev.NetTx
			}
			if uint64(stats.DiskReadBytes) > prev.DiskRead {
				readDelta = uint64(stats.DiskReadBytes) - prev.DiskRead
			}
			if uint64(stats.DiskWriteBytes) > prev.DiskWrite {
				writeDelta = uint64(stats.DiskWriteBytes) - prev.DiskWrite
			}
		}
		prevStats[id] = struct {
			TotalUsage  uint64
			SystemUsage uint64
			NetRx       uint64
			NetTx       uint64
			DiskRead    uint64
			DiskWrite   uint64
		}{
			TotalUsage:  0, // Handled continuously in stream
			SystemUsage: 0,
			NetRx:       uint64(stats.NetRxBytes),
			NetTx:       uint64(stats.NetTxBytes),
			DiskRead:    uint64(stats.DiskReadBytes),
			DiskWrite:   uint64(stats.DiskWriteBytes),
		}
		prevStatsMu.Unlock()

		stat := db.Stat{
			NodeID:         NodeID,
			ContainerID:    id,
			CPU:            stats.CPU,
			Memory:         stats.Memory,
			NetRxBytes:     int64(rxDelta),
			NetTxBytes:     int64(txDelta),
			DiskReadBytes:  int64(readDelta),
			DiskWriteBytes: int64(writeDelta),
		}
		statsToInsert = append(statsToInsert, stat)
	}
	liveStatsMu.RUnlock()

	// Forget counters of containers that no longer exist so the map cannot
	// grow without bound as containers come and go.
	prevStatsMu.Lock()
	for id := range prevStats {
		if id == "__HOST__" {
			continue
		}
		if _, live := liveSeen[id]; !live {
			delete(prevStats, id)
		}
	}
	prevStatsMu.Unlock()

	if LighthouseMode == "spoke" {
		cluster.PushToHub("system_stat", sysStat)
		for _, stat := range statsToInsert {
			cluster.PushToHub("container_stat", stat)
		}
	} else {
		err := db.GormDB.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&sysStat).Error; err != nil {
				return err
			}
			if len(statsToInsert) > 0 {
				if err := tx.Create(&statsToInsert).Error; err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			log.Printf("collectStats: failed to persist metrics: %v", err)
		}
	}
}

// seedAdmin ensures an admin account exists on first boot, and re-asserts the
// standard action permissions on every admin account (so a permissions bug or
// manual DB edit can't accidentally lock admins out).
//
// There is no well-known default password: the initial password is taken from
// ADMIN_PASSWORD when set, otherwise a random one is generated and printed once
// to the log. Either way the account must change it at first login.
func seedAdmin() {
	var count int64
	db.GormDB.Model(&db.User{}).Where("username = ?", "admin").Count(&count)
	if count == 0 {
		plain := strings.TrimSpace(os.Getenv("ADMIN_PASSWORD"))
		if plain == "" {
			generated, err := generatePassword(20)
			if err != nil {
				log.Fatalf("Failed to generate the initial admin password: %v", err)
			}
			plain = generated
			log.Printf("Admin account created. Username: admin  One-time password: %s  (you must change it at first login; set ADMIN_PASSWORD to choose the initial password yourself).", plain)
		} else {
			if len(plain) < minPasswordLength {
				log.Fatalf("ADMIN_PASSWORD must be at least %d characters", minPasswordLength)
			}
			if len(plain) > maxPasswordLength {
				log.Fatalf("ADMIN_PASSWORD must not exceed %d bytes", maxPasswordLength)
			}
			log.Println("Admin account created from ADMIN_PASSWORD (username: admin). You must change the password at first login.")
		}

		h, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
		if err != nil {
			log.Fatalf("Failed to hash the initial admin password: %v", err)
		}

		adminUser := db.User{
			Username:        "admin",
			Password:        string(h),
			IsAdmin:         true,
			CanStart:        true,
			CanStop:         true,
			CanRestart:      true,
			CanDelete:       true,
			CanShell:        true,
			PasswordChanged: false,
		}
		if err := db.GormDB.Create(&adminUser).Error; err != nil {
			log.Fatalf("Failed to create default admin: %v", err)
		}
	}

	db.GormDB.Model(&db.User{}).Where("is_admin = ?", true).Updates(map[string]interface{}{
		"can_start": true, "can_stop": true, "can_restart": true, "can_delete": true, "can_shell": true,
	})
}

// validIDRegex restricts container IDs/names accepted from URL params to a
// safe charset, blocking path-traversal or command-injection attempts.
var validIDRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// isValidContainerID reports whether id is safe to interpolate into file
// paths, exec.Command args, or shell/log output.
func isValidContainerID(id string) bool {
	return validIDRegex.MatchString(id)
}

// cleanupStaleAlerts marks any alert-history rows that never got a delivery
// outcome recorded (e.g. the process crashed mid-send) as failed, so they
// don't sit in an ambiguous "pending" state forever.
func cleanupStaleAlerts() {
	res := db.GormDB.Model(&db.AlertHistory{}).
		Where("delivery_status = ?", "").
		Update("delivery_status", "Failed (Stale)")
	if res.Error != nil {
		log.Printf("Failed to cleanup stale alerts: %v", res.Error)
	} else if res.RowsAffected > 0 {
		log.Printf("Cleaned up %d stale pending alerts.", res.RowsAffected)
	}
}

// triggerRetroactiveScans runs once when auto-scan is first enabled: it scans
// every currently-running container's image that has no existing scan result
// yet, so users don't have to wait for the next scheduled sweep to see results.
func triggerRetroactiveScans(cli *client.Client) {
	log.Println("Starting retroactive vulnerability scan sweep...")
	containers, err := cli.ContainerList(context.Background(), client.ContainerListOptions{All: false})
	if err != nil {
		log.Printf("Failed to list containers for retroactive scan: %v", err)
		return
	}

	for _, c := range containers.Items {
		imageName := c.Image
		if imageName == "" {
			continue
		}

		var count int64
		db.GormDB.Model(&db.ImageScanResult{}).Where("image = ?", imageName).Count(&count)
		if count == 0 {
			log.Printf("No previous scan found for %s, executing retroactive scan...", imageName)
			scanCtx, cancelScan := context.WithTimeout(context.Background(), 10*time.Minute)
			_, _ = scanner.ExecuteAndSaveScan(scanCtx, cli, imageName)
			cancelScan()
		}
	}
	log.Println("Retroactive vulnerability scan sweep complete.")
}

// handleGETAuthGoogle starts the Google OAuth login flow: it stores a random
// CSRF state value (optionally carrying an invite token) in an HttpOnly
// cookie, then redirects the browser to Google's consent screen.
func handleGETAuthGoogle() echo.HandlerFunc {
	return func(c echo.Context) error {
		var setting db.Setting
		db.GormDB.Select("google_client_id", "google_client_secret").First(&setting, 1)
		clientID := setting.GoogleClientID
		clientSecret := setting.GoogleClientSecret
		if clientID == "" || clientSecret == "" {
			return c.String(http.StatusInternalServerError, "Google OAuth is not configured")
		}
		inviteToken := c.QueryParam("invite_token")
		if len(inviteToken) > 128 || strings.ContainsAny(inviteToken, ":;, \t\r\n\"\\") {
			return c.String(http.StatusBadRequest, "Invalid invite token")
		}
		stateBytes := make([]byte, 16)
		if _, err := rand.Read(stateBytes); err != nil {
			return c.String(http.StatusInternalServerError, "Failed to generate OAuth state")
		}
		state := hex.EncodeToString(stateBytes)
		if inviteToken != "" {
			state = state + ":" + inviteToken
		}

		// Set cookie for state validation
		c.SetCookie(&http.Cookie{
			Name:     "oauth_state",
			Value:    state,
			Expires:  time.Now().Add(10 * time.Minute),
			HttpOnly: true,
			Secure:   requestScheme(c.Request()) == "https",
			SameSite: http.SameSiteLaxMode,
			Path:     "/",
		})

		conf := &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  fmt.Sprintf("%s://%s/auth/google/callback", requestScheme(c.Request()), requestHost(c.Request())),
			Scopes:       []string{"https://www.googleapis.com/auth/userinfo.email", "https://www.googleapis.com/auth/userinfo.profile"},
			Endpoint:     google.Endpoint,
		}
		return c.Redirect(http.StatusTemporaryRedirect, conf.AuthCodeURL(state))
	}
}

// handleGETAuthGoogleCallback completes the Google OAuth flow: validates the
// CSRF state cookie, exchanges the auth code for a token, fetches the user's
// Google profile, then either binds it to an invited/existing account or
// bootstraps the very first user as admin. On success it stashes a short-lived
// one-time code (redeemed via handlePOSTApiTokenExchange) rather than putting
// the JWTs directly in the redirect URL.
func handleGETAuthGoogleCallback() echo.HandlerFunc {
	return func(c echo.Context) error {
		stateCookie, err := c.Cookie("oauth_state")
		secureCookie := requestScheme(c.Request()) == "https"
		c.SetCookie(&http.Cookie{Name: "oauth_state", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secureCookie, SameSite: http.SameSiteLaxMode})
		if err != nil || stateCookie.Value == "" || subtle.ConstantTimeCompare([]byte(c.QueryParam("state")), []byte(stateCookie.Value)) != 1 {
			return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("Invalid OAuth state. Please try again."))
		}
		stateParts := strings.Split(stateCookie.Value, ":")
		inviteToken := ""
		if len(stateParts) == 2 {
			inviteToken = stateParts[1]
		}

		var setting db.Setting
		db.GormDB.Select("google_client_id", "google_client_secret").First(&setting, 1)
		clientID := setting.GoogleClientID
		clientSecret := setting.GoogleClientSecret
		conf := &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  fmt.Sprintf("%s://%s/auth/google/callback", requestScheme(c.Request()), requestHost(c.Request())),
			Endpoint:     google.Endpoint,
		}

		// Bound every outbound call to Google so a stalled upstream cannot pin the request.
		ctx, cancel := context.WithTimeout(c.Request().Context(), 20*time.Second)
		defer cancel()

		tok, err := conf.Exchange(ctx, c.QueryParam("code"))
		if err != nil {
			return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("Failed to exchange token with Google."))
		}

		infoReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.googleapis.com/oauth2/v2/userinfo", nil)
		if err != nil {
			return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("Failed to get user info from Google."))
		}
		resp, err := conf.Client(ctx, tok).Do(infoReq)
		if err != nil {
			return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("Failed to get user info from Google."))
		}
		defer resp.Body.Close()

		var userInfo struct {
			Id            string `json:"id"`
			Email         string `json:"email"`
			Name          string `json:"name"`
			VerifiedEmail *bool  `json:"verified_email"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&userInfo); err != nil || resp.StatusCode != http.StatusOK || userInfo.Id == "" {
			return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("Failed to parse user info from Google."))
		}
		if (userInfo.VerifiedEmail != nil && !*userInfo.VerifiedEmail) || strings.TrimSpace(userInfo.Email) == "" {
			return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("Google account email must be verified."))
		}

		nameToUse := userInfo.Name
		if nameToUse == "" {
			nameToUse = userInfo.Email
		}

		// Look up user by email
		var user db.User
		err = db.GormDB.Preload("Team").Where("LOWER(email) = ?", strings.ToLower(strings.TrimSpace(userInfo.Email))).First(&user).Error

		if errors.Is(err, gorm.ErrRecordNotFound) {
			// Check if this is the first user (bootstrap Admin)
			var count int64
			db.GormDB.Model(&db.User{}).Count(&count)
			isFirstUser := (count == 0)

			if !isFirstUser {
				return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("Unauthorized: You must be invited to join LightHouse."))
			}

			newUser := db.User{
				Username:           nameToUse,
				Email:              userInfo.Email,
				GoogleID:           userInfo.Id,
				IsAdmin:            isFirstUser,
				IsActive:           true,
				CanStart:           isFirstUser,
				CanStop:            isFirstUser,
				CanRestart:         isFirstUser,
				CanDelete:          isFirstUser,
				CanShell:           isFirstUser,
				IsRestrictedAccess: !isFirstUser,
			}
			err = db.GormDB.Create(&newUser).Error

			if err == nil {
				user = newUser
			} else {
				return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("Failed to bootstrap admin user."))
			}
		} else if err != nil {
			return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("Internal database error."))
		}

		isAdmin := user.IsAdmin
		isActive := user.IsActive
		dbInviteToken := user.InviteToken
		dbExpiresAt := user.InviteExpiresAt
		dbGoogleID := user.GoogleID
		id := int(user.ID)

		// A deactivated account must not consume an invite or bind a Google identity.
		if !isActive {
			return c.String(http.StatusForbidden, "Account deactivated")
		}

		// bindGoogle records the Google identity; the display name is applied on a
		// best-effort basis because usernames are unique and may already be taken.
		bindGoogle := func(extra map[string]interface{}) error {
			updates := map[string]interface{}{"google_id": userInfo.Id}
			for k, v := range extra {
				updates[k] = v
			}
			if err := db.GormDB.Model(&user).Updates(updates).Error; err != nil {
				return err
			}
			if nameToUse != user.Username {
				if err := db.GormDB.Model(&user).Update("username", nameToUse).Error; err != nil {
					log.Printf("Google sign-in: keeping existing username for user %d: %v", user.ID, err)
				}
			}
			return nil
		}

		// Handle invite logic
		if dbInviteToken != "" {
			if subtle.ConstantTimeCompare([]byte(inviteToken), []byte(dbInviteToken)) != 1 {
				return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("Invalid invite token."))
			}
			if dbExpiresAt != nil && time.Now().After(*dbExpiresAt) {
				return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("Your invite link has expired."))
			}
			// Mark invite as used and bind the Google identity
			if err := bindGoogle(map[string]interface{}{"invite_token": nil, "invite_expires_at": nil}); err != nil {
				return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("Internal database error."))
			}
		} else if dbGoogleID != userInfo.Id {
			// Existing user, update google id and username if empty
			if dbGoogleID == "" {
				if err := bindGoogle(nil); err != nil {
					return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("Internal database error."))
				}
			} else {
				// Mismatch google ID
				return c.Redirect(http.StatusTemporaryRedirect, "/?error="+url.QueryEscape("This Google account does not match the one registered with your profile."))
			}
		}

		allowedContainers := user.AllowedContainers
		if user.Team != nil && user.Team.AllowedContainers != "" {
			if allowedContainers == "" || allowedContainers == ".*" {
				allowedContainers = user.Team.AllowedContainers
			} else {
				allowedContainers = allowedContainers + "," + user.Team.AllowedContainers
			}
		}

		canStart, canStop, canRestart, canDelete, canShell := user.CanStart, user.CanStop, user.CanRestart, user.CanDelete, user.CanShell
		canViewHealth, canRunScans := user.CanViewSystemHealth, user.CanRunScans
		canCreateDep, canEditDep, canDeleteDep := user.CanCreateDeployments, user.CanEditDeployments, user.CanDeleteDeployments

		if user.Team != nil {
			canStart = canStart || user.Team.CanStart
			canStop = canStop || user.Team.CanStop
			canRestart = canRestart || user.Team.CanRestart
			canDelete = canDelete || user.Team.CanDelete
			canShell = canShell || user.Team.CanShell
			canViewHealth = canViewHealth || user.Team.CanViewSystemHealth
			canRunScans = canRunScans || user.Team.CanRunScans
			canCreateDep = canCreateDep || user.Team.CanCreateDeployments
			canEditDep = canEditDep || user.Team.CanEditDeployments
			canDeleteDep = canDeleteDep || user.Team.CanDeleteDeployments
		}

		claims := &UserClaims{
			ID:                   id,
			Username:             userInfo.Email, // Store email as username
			IsAdmin:              user.IsAdmin,
			CanStart:             canStart,
			CanStop:              canStop,
			CanRestart:           canRestart,
			CanDelete:            canDelete,
			CanShell:             canShell,
			CanViewSystemHealth:  canViewHealth,
			CanRunScans:          canRunScans,
			CanCreateDeployments: canCreateDep,
			CanEditDeployments:   canEditDep,
			CanDeleteDeployments: canDeleteDep,
			IsRestrictedAccess:   user.IsRestrictedAccess,
			AllowedContainers:    allowedContainers,
			PasswordVersion:      user.PasswordVersion,
			IsActive:             isActive,
		}

		accessToken, refreshToken, err := identityStartSession(c, claims, authMethodGoogle)
		if err != nil {
			return c.String(http.StatusInternalServerError, "Failed to generate token")
		}

		code := generateSecureCode()
		pendingAuthCodes.Store(code, map[string]interface{}{
			"access_token":     accessToken,
			"refresh_token":    refreshToken,
			"is_admin":         isAdmin,
			"password_changed": true, // Assume OAuth users don't need to change local password
		})

		go func(c string) {
			time.Sleep(60 * time.Second)
			pendingAuthCodes.Delete(c)
		}(code)

		return c.Redirect(http.StatusTemporaryRedirect, fmt.Sprintf("/?code=%s", code))
	}
}

// handlePOSTApiTokenExchange redeems the one-time code minted at the end of
// the OAuth callback for the actual access/refresh token pair. Codes are
// single-use (LoadAndDelete) and expire after 60 seconds.
func handlePOSTApiTokenExchange() echo.HandlerFunc {
	return func(c echo.Context) error {
		code := c.FormValue("code")
		if code == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Missing code"})
		}
		data, ok := pendingAuthCodes.LoadAndDelete(code)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Invalid or expired code"})
		}
		return c.JSON(http.StatusOK, data)
	}
}

// handlePOSTApiToken, handlePOSTApiTokenMFA and handlePOSTApiTokenRefresh (the
// login, MFA and token-refresh endpoints) live in feat_identity_login.go.

// handleGETApiConfig exposes the server's global action-permission flags
// (ALLOW_START/STOP/etc.) so the frontend can hide controls that are
// server-disabled before even checking the user's own permissions.
func handleGETApiConfig() echo.HandlerFunc {
	return func(c echo.Context) error {
		return c.JSON(http.StatusOK, map[string]interface{}{
			"allow_start":   CanStart,
			"allow_stop":    CanStop,
			"allow_restart": CanRestart,
			"allow_delete":  CanDelete,
			"allow_shell":   AllowShell,
			"mode":          LighthouseMode,
			"node_id":       NodeID,
			"client_access": clientAccessConfig(),
			"demo_mode":     isDemoMode(),
		})
	}
}

// handleGETContainers lists all Docker containers visible to the caller,
// applying the user's AllowedContainers regex filter and merging in live
// CPU/memory stats and cached resource limits. Results are cached briefly
// (see apiContainersCache) to absorb bursts of dashboard polling.
func handleGETContainers(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		token := c.Get("user").(*jwt.Token)
		user := token.Claims.(*UserClaims)

		// Always check DB for current admin status (not stale JWT)
		var u db.User
		db.GormDB.Select("is_admin").First(&u, user.ID)
		dbIsAdmin := u.IsAdmin

		apiContainersCacheMu.RLock()
		cachedAge := time.Since(apiContainersCacheTS)
		var baseContainers []map[string]interface{}

		if cachedAge < 4*time.Second && len(apiContainersCache) > 0 {
			baseContainers = apiContainersCache
			apiContainersCacheMu.RUnlock()
		} else {
			apiContainersCacheMu.RUnlock()

			// singleflight collapses concurrent cache-miss requests (e.g. many
			// dashboard tabs refreshing at once) into a single ContainerList call
			// instead of one Docker API round-trip per in-flight request.
			v, err, _ := containerListGroup.Do("container_list", func() (interface{}, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				res, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true})
				if err != nil {
					return nil, err
				}
				extracted := extractContainers(res.Items)

				apiContainersCacheMu.Lock()
				apiContainersCache = extracted
				apiContainersCacheTS = time.Now()
				apiContainersCacheMu.Unlock()

				return extracted, nil
			})
			if err != nil {
				if LighthouseMode != "hub" {
					log.Printf("ContainerList error: %v", err)
					return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to list containers"})
				}
				setUnavailableNodes(c, []string{NodeID})
			} else {
				baseContainers = v.([]map[string]interface{})
			}
		}

		// In hub mode we must inject NodeID into spoke containers — use a copy only
		// for those entries so the shared cache is never mutated.
		var containers []map[string]interface{}

		if LighthouseMode == "hub" {
			containers = make([]map[string]interface{}, len(baseContainers))
			copy(containers, baseContainers)
			cluster.GlobalHub.RLock()
			for nodeID, spContainers := range cluster.GlobalHub.SpokeContainers {
				for _, ctr := range spContainers {
					spoke := make(map[string]interface{}, len(ctr)+1)
					for k, v := range ctr {
						spoke[k] = v
					}
					spoke["NodeID"] = nodeID
					containers = append(containers, spoke)
				}
			}
			cluster.GlobalHub.RUnlock()
		} else {
			// Non-hub: read directly from cache — no copy needed.
			containers = baseContainers
		}

		var patterns []*regexp.Regexp
		if !dbIsAdmin {
			patterns = getAuthorizedPatterns(user.ID)
		}
		// Patterns are intentionally not logged to avoid leaking org structure

		var visibleContainers []map[string]interface{}
		for _, ctr := range containers {
			name := "unknown"
			names, _ := ctr["Names"].([]interface{})
			if len(names) > 0 {
				if rawName, ok := names[0].(string); ok && rawName != "" {
					name = strings.TrimPrefix(rawName, "/")
				}
			}

			image, _ := ctr["Image"].(string)
			imageID, _ := ctr["ImageID"].(string)

			id, ok := ctr["ID"].(string)
			if !ok {
				id, _ = ctr["Id"].(string)
			}
			if id == "" {
				continue
			}

			isPlatform := isLightHouseSelfContainer(name, image)
			if !isPlatform && isExcludedContainer(name, image) {
				continue
			}

			visible := dbIsAdmin
			if !visible {
				for _, p := range patterns {
					if p.MatchString(name) {
						visible = true
						break
					}
				}
			}

			if visible {
				// Copy instead of mutating ctr in place: ctr may be a
				// reference shared with other concurrent requests (the
				// container-list cache and the singleflight-deduped refill
				// both return the same underlying map objects to every
				// caller), so writing "_parsed_*" keys directly into it is a
				// data race the moment two requests overlap.
				parsed := make(map[string]interface{}, len(ctr)+7)
				for k, v := range ctr {
					parsed[k] = v
				}
				nodeID, _ := ctr["NodeID"].(string)
				if nodeID == "" {
					nodeID = NodeID
				}
				parsed["_parsed_name"] = name
				parsed["_parsed_image"] = image
				parsed["_parsed_image_id"] = imageID
				parsed["_parsed_id"] = id
				parsed["_is_platform"] = isPlatform
				parsed["_node_id"] = nodeID
				parsed["_is_remote"] = LighthouseMode == "hub" && nodeID != "" && nodeID != NodeID
				visibleContainers = append(visibleContainers, parsed)
			}
		}

		reqCtx := c.Request().Context()
		list := make([]Container, len(visibleContainers))
		var wg sync.WaitGroup
		// Cold-cache inspects hit the Docker daemon; bound how many run at once.
		inspectSem := make(chan struct{}, 16)

		for idx, ctr := range visibleContainers {
			wg.Add(1)
			go func(idx int, c map[string]interface{}) {
				defer wg.Done()

				id := c["_parsed_id"].(string)
				name := c["_parsed_name"].(string)
				image := c["_parsed_image"].(string)
				imageID := c["_parsed_image_id"].(string)
				isPlatform := c["_is_platform"].(bool)
				nodeID := c["_node_id"].(string)
				isRemote := c["_is_remote"].(bool)

				shortID := id
				if len(id) > 12 {
					shortID = id[:12]
				}

				state, _ := c["State"].(string)
				createdVal, _ := c["Created"].(float64)
				statusVal, _ := c["Status"].(string)

				// Concurrent Inspect with 5-minute TTL cache
				cpuLimit := 0.0
				memLimit := int64(0)
				needsFetch := false

				containerLimitsMu.RLock()
				if limits, ok := containerLimitsCache[id]; ok && time.Since(limits.Fetched) < 5*time.Minute {
					cpuLimit = limits.CPULimit
					memLimit = limits.MemLimit
				} else {
					needsFetch = true
				}
				containerLimitsMu.RUnlock()

				if needsFetch && !isRemote {
					inspectSem <- struct{}{}
					inspectCtx, inspectCancel := context.WithTimeout(reqCtx, 5*time.Second)
					inspect, inspectErr := cli.ContainerInspect(inspectCtx, id, client.ContainerInspectOptions{})
					inspectCancel()
					<-inspectSem
					if inspectErr == nil {
						if inspect.Container.HostConfig != nil {
							if inspect.Container.HostConfig.NanoCPUs > 0 {
								cpuLimit = float64(inspect.Container.HostConfig.NanoCPUs) / 1e9
							}
							memLimit = inspect.Container.HostConfig.Memory
						}
						containerLimitsMu.Lock()
						containerLimitsCache[id] = struct {
							CPULimit float64
							MemLimit int64
							Fetched  time.Time
						}{
							CPULimit: cpuLimit,
							MemLimit: memLimit,
							Fetched:  time.Now(),
						}
						containerLimitsMu.Unlock()
					}
				}

				// Live Memory Cache Fetch
				var lastCPU float64
				var lastMem float64
				liveStatsMu.RLock()
				st, hasLiveStats := liveStatsCache[id]
				liveStatsMu.RUnlock()
				if hasLiveStats && !isRemote {
					lastCPU = st.CPU
					lastMem = float64(st.Memory)
				} else if isRemote {
					// The hub keeps the latest figures of every remote container in
					// memory (pushed by the spoke, seeded from the last persisted
					// samples), so listing a large fleet costs no query per container.
					if live, ok := cluster.LatestStat(nodeID, id); ok {
						lastCPU = live.CPU
						lastMem = float64(live.Memory)
						if cpuLimit == 0 {
							cpuLimit = live.CPULimit
						}
						if memLimit == 0 {
							memLimit = live.MemLimit
						}
					}
				} else {
					// Local metrics use the database only until the in-memory poller
					// has produced a sample.
					var stat db.Stat
					if err := db.GormDB.Where("container_id = ?", id).Order("timestamp DESC").Limit(1).Find(&stat).Error; err == nil {
						lastCPU = stat.CPU
						lastMem = float64(stat.Memory)
					}
				}

				sizeRwVal, _ := c["SizeRw"].(int64)
				sizeRootFsVal, _ := c["SizeRootFs"].(int64)
				if sizeRwVal == 0 {
					if f, ok := c["SizeRw"].(float64); ok {
						sizeRwVal = int64(f)
					}
				}
				if sizeRootFsVal == 0 {
					if f, ok := c["SizeRootFs"].(float64); ok {
						sizeRootFsVal = int64(f)
					}
				}

				list[idx] = Container{
					ID:       shortID,
					Name:     name,
					Image:    image,
					ImageID:  imageID,
					NodeID:   nodeID,
					IsRemote: isRemote,
					Capabilities: ContainerCapabilities{
						Inspect: !isRemote || cluster.SpokeSupports(nodeID, "inspect"),
						Logs:    !isRemote || cluster.SpokeSupports(nodeID, "logs"),
						Shell:   !isRemote || cluster.SpokeSupports(nodeID, "shell"),
						Stats:   !isRemote || cluster.SpokeSupports(nodeID, "live_stats"),
						Actions: !isRemote || cluster.SpokeSupports(nodeID, "actions"),
						Scan:    !isRemote || cluster.SpokeSupports(nodeID, "scan"),
					},
					State:      state,
					Created:    int64(createdVal),
					Status:     statusVal,
					CPULimit:   cpuLimit,
					MemLimit:   memLimit,
					CPU:        lastCPU,
					Memory:     int64(lastMem),
					SizeRw:     sizeRwVal,
					SizeRootFs: sizeRootFsVal,
					IsPlatform: isPlatform,
					Mounts:     c["Mounts"],
					Networks:   c["NetworkSettings"],
				}
			}(idx, ctr)
		}

		wg.Wait()

		return c.JSON(http.StatusOK, list)
	}
}

// handleGETContainersIdInspect returns full Docker inspect data for one
// container, enforcing the caller's visibility rules and stripping
// sensitive-looking environment variables before returning it.
func handleGETContainersIdInspect(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		if !isValidContainerID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container ID format"})
		}
		token := c.Get("user").(*jwt.Token)
		userClaims := token.Claims.(*UserClaims)

		// Always check DB for current admin status (not stale JWT)
		var u db.User
		db.GormDB.Select("is_admin").First(&u, userClaims.ID)
		dbIsAdmin := u.IsAdmin

		if LighthouseMode == "hub" {
			nodeID, containerName, containerImage, remote := cluster.FindSpokeContainer(id)
			if remote {
				if inspectContainerExcluded(dbIsAdmin, containerName, containerImage) {
					return c.JSON(http.StatusNotFound, map[string]string{"error": "Container not found"})
				}
				if !dbIsAdmin && !matchesAuthorizedContainer(userClaims.ID, containerName) {
					return c.JSON(http.StatusForbidden, map[string]string{"error": "Access Denied"})
				}
				if !cluster.SpokeSupports(nodeID, "inspect") {
					return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Spoke upgrade required for remote inspection"})
				}
				ctx, cancel := context.WithTimeout(c.Request().Context(), 20*time.Second)
				defer cancel()
				data, err := cluster.CallSpoke(ctx, nodeID, "container_inspect", map[string]string{"container_id": id})
				if err != nil {
					return c.JSON(http.StatusBadGateway, map[string]string{"error": err.Error()})
				}
				var result map[string]interface{}
				if err := json.Unmarshal(data, &result); err != nil {
					return c.JSON(http.StatusBadGateway, map[string]string{"error": "Invalid response from spoke"})
				}
				sanitizeInspectMap(result)
				return c.JSON(http.StatusOK, result)
			}
		}

		inspectCtx, inspectCancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer inspectCancel()
		container, err := cli.ContainerInspect(inspectCtx, id, client.ContainerInspectOptions{Size: true})
		if err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Container not found"})
		}

		if !dbIsAdmin {
			containerName := strings.TrimPrefix(container.Container.Name, "/")
			patterns := getAuthorizedPatterns(userClaims.ID)
			authorized := false
			for _, p := range patterns {
				if p.MatchString(containerName) {
					authorized = true
					break
				}
			}
			if !authorized {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Access Denied"})
			}
		}

		containerName := strings.TrimPrefix(container.Container.Name, "/")
		containerImage := ""
		if container.Container.Config != nil {
			containerImage = container.Container.Config.Image
		}

		// The platform (LightHouse self) container is accessible for inspect/logs
		// but we never treat it as an excluded user container.
		if !isLightHouseSelfContainer(containerName, containerImage) && isExcludedContainer(containerName, containerImage) {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Container not found"})
		}

		sanitizeContainerInspect(&container)

		return c.JSON(http.StatusOK, container)
	}
}

// handlePOSTContainersIdAction performs start/stop/restart/remove on a
// container after checking the server-wide env toggle, the user's specific
// can_* permission, and their container-visibility regex. In hub mode, the
// action is transparently forwarded to whichever Spoke actually owns the
// container instead of the (nonexistent) local Docker daemon.
func handlePOSTContainersIdAction(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		if !isValidContainerID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container ID format"})
		}
		action := c.FormValue("action")
		token := c.Get("user").(*jwt.Token)
		userClaims := token.Claims.(*UserClaims)

		if action != "start" && action != "stop" && action != "restart" && action != "remove" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid action specified."})
		}

		var currentUser db.User
		db.GormDB.Select("is_admin").First(&currentUser, userClaims.ID)
		dbIsAdmin := currentUser.IsAdmin

		// Admins always bypass the env-level action gate and the per-user
		// permission check — those restrictions are for non-admin staff only.
		if !dbIsAdmin && !containerActionEnvAllowed(action) {
			detail := "This action is disabled on this server."
			logAudit(userClaims.ID, userClaims.Username, action, id, "Forbidden", detail)
			return c.JSON(http.StatusForbidden, map[string]string{"error": detail})
		}

		if !dbIsAdmin {
			can, err := staffHasContainerActionPermission(action, userClaims.ID)
			if err != nil || !can {
				detail := "This action is not permitted for this account."
				logAudit(userClaims.ID, userClaims.Username, action, id, "Forbidden", detail)
				return c.JSON(http.StatusForbidden, map[string]string{"error": detail})
			}
		}

		if LighthouseMode == "hub" {
			nodeID, targetName, targetImage, remote := cluster.FindSpokeContainer(id)
			if remote {
				if isLightHouseSelfContainer(targetName, targetImage) && (action == "stop" || action == "remove") {
					return c.JSON(http.StatusForbidden, map[string]string{"error": "Cannot stop or remove the LightHouse platform container."})
				}
				if !isLightHouseSelfContainer(targetName, targetImage) && inspectContainerExcluded(dbIsAdmin, targetName, targetImage) {
					return c.JSON(http.StatusNotFound, map[string]string{"error": "Target container not found."})
				}
				// Only administrators may operate the platform container, as in the operation pipeline.
				if !dbIsAdmin && isLightHouseSelfContainer(targetName, targetImage) {
					return c.JSON(http.StatusNotFound, map[string]string{"error": "Target container not found."})
				}
				if !dbIsAdmin && !matchesAuthorizedContainer(userClaims.ID, targetName) {
					logAudit(userClaims.ID, userClaims.Username, action, targetName, "Forbidden", "Security Restriction: Regex level rights missing.")
					return c.JSON(http.StatusForbidden, map[string]string{"error": "Security Restriction: You are not authorized to interact with this container resource."})
				}
				if !cluster.SpokeSupports(nodeID, "actions") {
					return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Spoke upgrade required for remote actions"})
				}
				ctx, cancel := context.WithTimeout(c.Request().Context(), 75*time.Second)
				defer cancel()
				_, err := cluster.CallSpoke(ctx, nodeID, "container_action", map[string]string{"container_id": id, "action": action})
				if err != nil {
					logAudit(userClaims.ID, userClaims.Username, action, id, "Error", "Spoke Error: "+err.Error())
					return c.JSON(http.StatusBadGateway, map[string]string{"error": err.Error()})
				}
				logAudit(userClaims.ID, userClaims.Username, action, id, "Success", "Action executed successfully on "+nodeID+".")
				return c.NoContent(http.StatusOK)
			}
		}

		target, err := cli.ContainerInspect(c.Request().Context(), id, client.ContainerInspectOptions{})
		if err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Target container not found."})
		}
		targetImage := ""
		if target.Container.Config != nil {
			targetImage = target.Container.Config.Image
		}
		targetName := strings.TrimPrefix(target.Container.Name, "/")
		// Platform container: administrators may inspect and restart it, nobody may
		// stop or remove it, and everyone else is told it does not exist.
		if isLightHouseSelfContainer(targetName, targetImage) {
			if action == "stop" || action == "remove" {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Cannot stop or remove the LightHouse platform container."})
			}
			if !dbIsAdmin {
				return c.JSON(http.StatusNotFound, map[string]string{"error": "Target container not found."})
			}
		} else if inspectContainerExcluded(dbIsAdmin, target.Container.Name, targetImage) {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Target container not found."})
		}

		if !dbIsAdmin {
			patterns := getAuthorizedPatterns(userClaims.ID)
			authorized := false
			for _, p := range patterns {
				if p.MatchString(targetName) {
					authorized = true
					break
				}
			}

			if !authorized {
				logAudit(userClaims.ID, userClaims.Username, action, targetName, "Forbidden", "Security Restriction: Regex level rights missing.")
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Security Restriction: You are not authorized to interact with this container resource."})
			}
		}

		ctx, cancelAction := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancelAction()
		timeout := 60
		switch action {
		case "start":
			_, err = cli.ContainerStart(ctx, id, client.ContainerStartOptions{})
		case "stop":
			_, err = cli.ContainerStop(ctx, id, client.ContainerStopOptions{Timeout: &timeout})
		case "restart":
			_, err = cli.ContainerRestart(ctx, id, client.ContainerRestartOptions{Timeout: &timeout})
		case "remove":
			_, err = cli.ContainerRemove(ctx, id, client.ContainerRemoveOptions{Force: true})
		}

		if err != nil {
			logAudit(userClaims.ID, userClaims.Username, action, id, "Error", "System Error: "+err.Error())
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to execute container action"})
		}

		if action == "remove" {
			newBinContainer(target.Container).Save(userClaims.ID, userClaims.Username)
		}
		logAudit(userClaims.ID, userClaims.Username, action, id, "Success", "Action executed successfully.")
		return c.NoContent(http.StatusOK)
	}
}

func matchesAuthorizedContainer(userID int, containerName string) bool {
	for _, pattern := range getAuthorizedPatterns(userID) {
		if pattern.MatchString(containerName) {
			return true
		}
	}
	return false
}

func sanitizeContainerInspect(result *client.ContainerInspectResult) {
	if result.Container.Config != nil {
		result.Container.Config.Env = sanitizeContainerEnv(result.Container.Config.Env)
	}
	if len(result.Raw) > 0 {
		var raw map[string]interface{}
		if json.Unmarshal(result.Raw, &raw) != nil {
			result.Raw = nil
			return
		}
		sanitizeInspectMap(raw)
		result.Raw, _ = json.Marshal(raw)
	}
}

func sanitizeInspectMap(result map[string]interface{}) {
	for _, key := range []string{"Container", "Raw"} {
		if nested, ok := result[key].(map[string]interface{}); ok {
			sanitizeInspectMap(nested)
		} else if key == "Raw" && result[key] != nil {
			result[key] = nil
		}
	}
	config, ok := result["Config"].(map[string]interface{})
	if !ok {
		return
	}
	rawEnv, ok := config["Env"].([]interface{})
	if !ok {
		return
	}
	env := make([]string, 0, len(rawEnv))
	for _, value := range rawEnv {
		if entry, ok := value.(string); ok {
			env = append(env, entry)
		}
	}
	config["Env"] = sanitizeContainerEnv(env)
}

// handlePOSTContainersIdScan triggers a Trivy vulnerability scan for a
// container's image, either dispatching it to the owning Spoke (hub mode) or
// running it locally in the background so the request returns immediately.
func handlePOSTContainersIdScan(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		token := c.Get("user").(*jwt.Token)
		userClaims := token.Claims.(*UserClaims)
		if !userClaims.IsAdmin && !userClaims.CanRunScans {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Access Denied"})
		}

		id := c.Param("id")
		if !isValidContainerID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container ID format"})
		}

		if LighthouseMode == "hub" {
			nodeID, containerName, containerImage, remote := cluster.FindSpokeContainer(id)
			if remote {
				if inspectContainerExcluded(userClaims.IsAdmin, containerName, containerImage) {
					return c.JSON(http.StatusNotFound, map[string]string{"error": "Container not found"})
				}
				if !userClaims.IsAdmin && !matchesAuthorizedContainer(userClaims.ID, containerName) {
					return c.JSON(http.StatusForbidden, map[string]string{"error": "Access Denied"})
				}
				if !cluster.SpokeSupports(nodeID, "scan") {
					return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Spoke upgrade required for remote scans"})
				}
				if err := cluster.SendCommandToSpoke(nodeID, "scan", id); err != nil {
					return c.JSON(http.StatusBadGateway, map[string]string{"error": err.Error()})
				}
				logAudit(userClaims.ID, userClaims.Username, "SCAN", "Container:"+id, "Success", "Triggered vulnerability scan on Spoke node")
				return c.JSON(http.StatusOK, map[string]string{"status": "scanning", "message": "Scan dispatched to Spoke node"})
			}
		}

		imageParam := c.QueryParam("image")
		if imageParam != "" {
			if err := scanner.ValidateImageName(imageParam); err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid image reference"})
			}
		}

		inspectCtx, inspectCancel := context.WithTimeout(c.Request().Context(), 10*time.Second)
		defer inspectCancel()
		container, err := cli.ContainerInspect(inspectCtx, id, client.ContainerInspectOptions{})
		if err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Container not found"})
		}
		containerName := strings.TrimPrefix(container.Container.Name, "/")
		containerImage := ""
		if container.Container.Config != nil {
			containerImage = container.Container.Config.Image
		}
		if inspectContainerExcluded(userClaims.IsAdmin, containerName, containerImage) {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Container not found"})
		}
		if !userClaims.IsAdmin && !matchesAuthorizedContainer(userClaims.ID, containerName) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Access Denied"})
		}
		imageName := imageParam
		if imageName == "" {
			imageName = containerImage
		} else if !userClaims.IsAdmin && !imageRefsMatch(imageParam, containerImage) && !imageRefsMatch(imageParam, container.Container.Image) {
			// A scan makes the scanner pull the image, so a non-admin may only
			// name the image the authorised container actually runs.
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Access Denied: the image does not belong to this container"})
		}
		if err := scanner.ValidateImageName(imageName); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid image reference"})
		}

		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			log.Printf("Scanning image %s...", imageName)
			_, err := scanner.ExecuteAndSaveScan(ctx, cli, imageName)
			if err != nil {
				log.Printf("scan error: %v", err)
				return
			}
			log.Printf("Scan complete for %s", imageName)
		}()

		logAudit(userClaims.ID, userClaims.Username, "SCAN", "Container:"+id, "Success", fmt.Sprintf("Triggered vulnerability scan for container %s (image: %s)", id, imageName))
		return c.JSON(http.StatusOK, map[string]string{"status": "scanning", "message": "Scan started in background"})
	}
}

// handleGETImagesScans returns the most recent stored vulnerability scan
// result for the given image name (query param), if one exists. Non-admins
// only see results for images their visible containers use; anything else is
// reported exactly like an image that was never scanned.
func handleGETImagesScans(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		imageName := c.QueryParam("image")
		if imageName == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "image required"})
		}
		if !imageVisibleToUser(c.Request().Context(), cli, claims, imageName) {
			return c.NoContent(http.StatusNoContent)
		}
		var result db.ImageScanResult
		if err := db.GormDB.Where("image = ?", imageName).Order("created_at desc").First(&result).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				return c.NoContent(http.StatusNoContent)
			}
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to query scan results"})
		}
		return c.JSON(http.StatusOK, supplyScanView(c, claims, result))
	}
}

// handleGETContainersIdLogsDownload streams a container's stdout/stderr
// history back as a downloadable `.log` attachment (bounded by logsMaxDownloadBytes).
func handleGETContainersIdLogsDownload(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		userClaims := claimsFromContext(c)
		if userClaims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		if _, accessErr := resolveVisibleContainer(c.Request().Context(), cli, userClaims.ID, userClaims.IsAdmin, true, id); accessErr != nil {
			if accessErr.Status == http.StatusForbidden {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission Denied: Download restricted for this resource."})
			}
			if accessErr.Status == http.StatusNotFound {
				return c.NoContent(http.StatusNotFound)
			}
			return c.JSON(accessErr.Status, map[string]string{"error": accessErr.Message})
		}

		logAudit(userClaims.ID, userClaims.Username, "DOWNLOAD_LOGS", id, "Success", "Full log archive exported")
		if err := logsHandleBoundedDownload(c, cli, id); err != nil {
			log.Printf("Failed to fetch container logs for %s: %v", id, err)
			if !c.Response().Committed {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch logs"})
			}
			return err
		}
		return nil
	}
}

func logsAuthorizeContainer(ctx context.Context, cli *client.Client, claims *UserClaims, id string) (bool, int, string) {
	if !isValidContainerID(id) {
		return false, http.StatusBadRequest, "Invalid container ID"
	}
	insp, err := cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil {
		return false, http.StatusNotFound, "Container not found"
	}
	name := strings.TrimPrefix(strings.TrimSpace(insp.Container.Name), "/")
	img := ""
	isTTY := false
	if insp.Container.Config != nil {
		img = insp.Container.Config.Image
		isTTY = insp.Container.Config.Tty
	}
	if inspectContainerExcluded(claims.IsAdmin, name, img) {
		return false, http.StatusNotFound, "Container not found"
	}
	if !claims.IsAdmin && !matchesAuthorizedContainer(claims.ID, name) {
		return false, http.StatusForbidden, "Permission Denied: You are not authorized to view logs for this container."
	}
	return isTTY, http.StatusOK, ""
}

// handleGETContainersIdLogs returns a bounded page of container log lines for the
// in-app viewer, supporting tail/limit and before/until/after/since cursor paging.
func handleGETContainersIdLogs(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		userClaims := claimsFromContext(c)
		if userClaims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		isTTY, status, msg := logsAuthorizeContainer(c.Request().Context(), cli, userClaims, id)
		if status != http.StatusOK {
			return c.JSON(status, map[string]string{"error": msg})
		}

		q, err := logsParsePageQuery(c)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}

		lines, truncated, nextCursor, prevCursor, err := logsReadPage(c.Request().Context(), cli, id, isTTY, q)
		if err != nil {
			log.Printf("Failed to fetch container logs: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch logs"})
		}

		if truncated {
			c.Response().Header().Set(logsHeaderTruncated, "true")
		}
		if nextCursor != "" {
			c.Response().Header().Set(logsHeaderNextCursor, nextCursor)
		}
		if prevCursor != "" {
			c.Response().Header().Set(logsHeaderPrevCursor, prevCursor)
		}
		return c.JSON(http.StatusOK, lines)
	}
}

// handleGETContainersIdLogsCount returns the total number of log lines
// currently available for a container, streamed with a byte cap so huge logs
// cannot exhaust memory.
func handleGETContainersIdLogsCount(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		userClaims := claimsFromContext(c)
		if userClaims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		isTTY, status, msg := logsAuthorizeContainer(c.Request().Context(), cli, userClaims, id)
		if status != http.StatusOK {
			return c.JSON(status, map[string]string{"error": msg})
		}

		count, truncated, err := logsCountLines(c.Request().Context(), cli, id, isTTY)
		if err != nil {
			log.Printf("Failed to fetch container logs: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch logs"})
		}
		if truncated {
			c.Response().Header().Set(logsHeaderTruncated, "true")
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"total": count, "truncated": truncated})
	}
}

// handleGETContainersIdStats proxies Docker's live streaming stats endpoint
// (`docker stats`) to the client as newline-delimited JSON, bounding the
// stream's lifetime to the request context so an abandoned client can't leak
// a Docker daemon connection forever.
func handleGETContainersIdStats(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		if !isValidContainerID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container ID format"})
		}
		token := c.Get("user").(*jwt.Token)
		userClaims := token.Claims.(*UserClaims)

		container, err := cli.ContainerInspect(c.Request().Context(), id, client.ContainerInspectOptions{})
		if err != nil {
			return c.NoContent(http.StatusNotFound)
		}
		statsImage := ""
		if container.Container.Config != nil {
			statsImage = container.Container.Config.Image
		}
		if inspectContainerExcluded(userClaims.IsAdmin, container.Container.Name, statsImage) {
			return c.NoContent(http.StatusNotFound)
		}
		containerName := strings.TrimPrefix(container.Container.Name, "/")

		if !userClaims.IsAdmin {
			patterns := getAuthorizedPatterns(userClaims.ID)
			authorized := false
			for _, p := range patterns {
				if p.MatchString(containerName) {
					authorized = true
					break
				}
			}
			if !authorized {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Unauthorized resource access."})
			}
		}

		// Bind the Docker stream's lifetime to the actual HTTP client connection
		// (with an outer safety cap) instead of context.Background(). Otherwise an
		// abandoned/disconnected client (closed tab, dropped proxy, sleeping phone)
		// leaves the goroutine and the underlying Docker daemon connection open
		// indefinitely — a slow connection-pool/fd leak under normal usage.
		streamCtx, cancel := context.WithTimeout(c.Request().Context(), 2*time.Hour)
		defer cancel()

		stats, err := cli.ContainerStats(streamCtx, id, client.ContainerStatsOptions{Stream: true})
		if err != nil {
			log.Printf("ContainerStats error: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch container stats"})
		}
		defer stats.Body.Close()

		c.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		c.Response().WriteHeader(http.StatusOK)

		enc := json.NewEncoder(c.Response())
		dec := json.NewDecoder(stats.Body)
		for {
			select {
			case <-streamCtx.Done():
				return nil
			default:
			}
			var data interface{}
			if err := dec.Decode(&data); err != nil {
				break
			}
			if err := enc.Encode(data); err != nil {
				break
			}
			c.Response().Flush()
		}
		return nil
	}
}

// handleGETContainersIdStatsNow returns the single most recent cached
// CPU/memory/network/disk sample for a container (from liveStatsCache),
// cheaper than opening a new Docker stats stream for a one-off read.
func handleGETContainersIdStatsNow(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		if !isValidContainerID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container ID format"})
		}
		token := c.Get("user").(*jwt.Token)
		userClaims := token.Claims.(*UserClaims)

		container, err := cli.ContainerInspect(c.Request().Context(), id, client.ContainerInspectOptions{})
		if err != nil {
			return c.NoContent(http.StatusNotFound)
		}
		nowImage := ""
		if container.Container.Config != nil {
			nowImage = container.Container.Config.Image
		}
		if inspectContainerExcluded(userClaims.IsAdmin, container.Container.Name, nowImage) {
			return c.NoContent(http.StatusNotFound)
		}
		containerName := strings.TrimPrefix(container.Container.Name, "/")

		if !userClaims.IsAdmin {
			patterns := getAuthorizedPatterns(userClaims.ID)
			authorized := false
			for _, p := range patterns {
				if p.MatchString(containerName) {
					authorized = true
					break
				}
			}
			if !authorized {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Unauthorized resource access."})
			}
		}

		liveStatsMu.RLock()
		cached, ok := liveStatsCache[id]
		liveStatsMu.RUnlock()

		if !ok {
			return c.JSON(http.StatusOK, map[string]interface{}{
				"cpu":        0,
				"memory":     0,
				"net_rx":     0,
				"net_tx":     0,
				"disk_read":  0,
				"disk_write": 0,
				"pids":       0,
			})
		}

		return c.JSON(http.StatusOK, map[string]interface{}{
			"cpu":        cached.CPU,
			"memory":     cached.Memory,
			"net_rx":     cached.NetRxBytes,
			"net_tx":     cached.NetTxBytes,
			"disk_read":  cached.DiskReadBytes,
			"disk_write": cached.DiskWriteBytes,
			"pids":       0, // pids not currently tracked in liveStatsCache
		})
	}
}

// handleGETContainersIdHistory returns up to 200 historical db.Stat rows for
// a container, filterable by an explicit from/to range or a relative
// `duration` (e.g. "6h").
func handleGETContainersIdHistory(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		if !isValidContainerID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container ID format"})
		}
		token := c.Get("user").(*jwt.Token)
		userClaims := token.Claims.(*UserClaims)

		container, err := cli.ContainerInspect(c.Request().Context(), id, client.ContainerInspectOptions{})
		if err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Container not found"})
		}
		historyImage := ""
		if container.Container.Config != nil {
			historyImage = container.Container.Config.Image
		}
		if inspectContainerExcluded(userClaims.IsAdmin, container.Container.Name, historyImage) {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Container not found"})
		}

		longID := container.Container.ID
		if longID == "" {
			longID = id
		}

		if !userClaims.IsAdmin {
			containerName := strings.TrimPrefix(container.Container.Name, "/")

			patterns := getAuthorizedPatterns(userClaims.ID)
			authorized := false
			for _, p := range patterns {
				if p.MatchString(containerName) {
					authorized = true
					break
				}
			}
			if !authorized {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Unauthorized resource access."})
			}
		}

		duration := c.QueryParam("duration")
		from := c.QueryParam("from")
		to := c.QueryParam("to")

		var window time.Duration
		fromTime, fromErr := time.Parse(time.RFC3339Nano, from)
		toTime, toErr := time.Parse(time.RFC3339Nano, to)
		hasRange := fromErr == nil && toErr == nil
		if !hasRange {
			if w, err := time.ParseDuration(duration); err == nil && w > 0 {
				window = w
			}
		}

		results, err := metricsQueryContainerHistory(longID, NodeID, LighthouseMode == "hub", fromTime, toTime, hasRange, window)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to query container history"})
		}
		return c.JSON(http.StatusOK, results)
	}
}

// systemStorageUsage is the filesystem probe behind GET /system/storage; a
// variable so tests can simulate a failing statfs.
var systemStorageUsage = rootFilesystemUsage

// handleGETSystemStorage reports total/used disk space for the host's root
// filesystem via a raw statfs syscall.
func handleGETSystemStorage() echo.HandlerFunc {
	return func(c echo.Context) error {
		totalSize, usedSize, err := systemStorageUsage()
		if err != nil {
			log.Printf("Failed to get storage stats: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to query storage"})
		}

		return c.JSON(http.StatusOK, map[string]interface{}{
			"total_bytes": totalSize,
			"used_bytes":  usedSize,
		})
	}
}

// handleGETSystemHistory returns historical host-level (not per-container)
// metrics, filterable by from/to range, relative duration, or a day count.
func handleGETSystemHistory() echo.HandlerFunc {
	return func(c echo.Context) error {
		duration := c.QueryParam("duration")
		from := c.QueryParam("from")
		to := c.QueryParam("to")
		daysStr := c.QueryParam("days")
		targetNodeID := c.QueryParam("node_id")

		fromTime, fromErr := time.Parse(time.RFC3339Nano, from)
		toTime, toErr := time.Parse(time.RFC3339Nano, to)
		hasRange := fromErr == nil && toErr == nil
		var since time.Time
		if !hasRange {
			days := 30
			if d, err := strconv.Atoi(daysStr); err == nil && d > 0 && d <= 106751 {
				days = d
			}
			since = time.Now().UTC().AddDate(0, 0, -days)
			if window, err := time.ParseDuration(duration); err == nil && window > 0 {
				since = time.Now().UTC().Add(-window)
			}
		}

		isLocal := targetNodeID == "" || targetNodeID == NodeID
		nodeFilter := NodeID
		if !isLocal {
			nodeFilter = targetNodeID
		}
		history, err := metricsQuerySystemHistory(nodeFilter, LighthouseMode == "hub", isLocal, fromTime, toTime, hasRange, since)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to query DB"})
		}
		return c.JSON(http.StatusOK, history)
	}
}

// handleGETSystemStats returns the latest in-memory host metrics snapshot
// plus a poll-health flag so the UI can distinguish "live" from "stale" data
// during a Docker daemon outage.
func handleGETSystemStats() echo.HandlerFunc {
	return func(c echo.Context) error {
		sysStatsMu.RLock()
		snapshot := latestSystemStats
		sysStatsMu.RUnlock()
		if snapshot == nil {
			return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Stats not ready"})
		}

		// Surface poll health so a Docker-daemon outage shows up as "stale/error"
		// in the UI instead of silently repeating the last good numbers forever.
		errTs := atomic.LoadInt64(&lastPollErrorUnix)
		okTs := atomic.LoadInt64(&lastPollSuccessUnix)
		resp := struct {
			*systemStatsSnapshot
			PollHealthy            bool   `json:"poll_healthy"`
			LastPollError          string `json:"last_poll_error,omitempty"`
			SecondsSinceLastPollOK int64  `json:"seconds_since_last_poll_ok,omitempty"`
		}{systemStatsSnapshot: snapshot}

		resp.PollHealthy = errTs == 0 || okTs > errTs
		if okTs > 0 {
			resp.SecondsSinceLastPollOK = time.Now().Unix() - okTs
		}
		if !resp.PollHealthy {
			resp.LastPollError = fmt.Sprintf("container stat polling has been failing since %s", time.Unix(errTs, 0).UTC().Format(time.RFC3339))
		}
		return c.JSON(http.StatusOK, resp)
	}
}

// handleGETSystemInfo reports the Docker Engine and docker-compose/compose
// plugin versions installed on the host, for display in the Admin panel.
func handleGETSystemInfo(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		ctx, cancel := context.WithTimeout(c.Request().Context(), 10*time.Second)
		defer cancel()

		dockerVer := "Unknown"
		if v, err := cli.ServerVersion(ctx, client.ServerVersionOptions{}); err == nil {
			dockerVer = v.Version
		}

		composeVer := "Unknown"
		out, err := exec.CommandContext(ctx, "docker", "compose", "version", "--short").Output()
		if err == nil {
			composeVer = strings.TrimSpace(string(out))
		} else {
			out, err = exec.CommandContext(ctx, "docker-compose", "version", "--short").Output()
			if err == nil {
				composeVer = strings.TrimSpace(string(out))
			}
		}

		return c.JSON(http.StatusOK, map[string]interface{}{
			"docker_version":  dockerVer,
			"compose_version": composeVer,
		})
	}
}

// handleGETHealth returns basic service and Docker daemon health status.
func handleGETHealth(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		if strings.Contains(c.Request().Header.Get("Accept"), "text/html") {
			indexPath := filepath.Join("frontend", "dist", "index.html")
			if _, err := os.Stat(indexPath); err == nil {
				return c.File(indexPath)
			}
		}
		dockerHealthy := true
		if cli != nil {
			if _, err := cli.Ping(c.Request().Context(), client.PingOptions{}); err != nil {
				dockerHealthy = false
			}
		}
		status := "ok"
		code := http.StatusOK
		if !dockerHealthy {
			status = "degraded"
		}
		return c.JSON(code, map[string]interface{}{
			"status":         status,
			"docker_healthy": dockerHealthy,
			"timestamp":      time.Now().UTC().Format(time.RFC3339),
		})
	}
}

// handleGETMetrics exports Prometheus-compatible plain-text metrics covering
// goroutine count, memory allocations, garbage collection pauses, active WebSockets,
// and discovered containers.
func handleGETMetrics(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		var memStats runtime.MemStats
		runtime.ReadMemStats(&memStats)

		globalContainerListMu.RLock()
		total := globalContainersCount
		running := globalRunningCount
		globalContainerListMu.RUnlock()

		activeWS := atomic.LoadInt64(&activeWSConnections)
		goroutines := runtime.NumGoroutine()

		var b strings.Builder
		b.WriteString("# HELP lighthouse_goroutines Current number of active goroutines\n")
		b.WriteString("# TYPE lighthouse_goroutines gauge\n")
		fmt.Fprintf(&b, "lighthouse_goroutines %d\n", goroutines)

		b.WriteString("# HELP lighthouse_mem_alloc_bytes Number of bytes allocated and currently in use\n")
		b.WriteString("# TYPE lighthouse_mem_alloc_bytes gauge\n")
		fmt.Fprintf(&b, "lighthouse_mem_alloc_bytes %d\n", memStats.Alloc)

		b.WriteString("# HELP lighthouse_mem_sys_bytes Total bytes obtained from the OS\n")
		b.WriteString("# TYPE lighthouse_mem_sys_bytes gauge\n")
		fmt.Fprintf(&b, "lighthouse_mem_sys_bytes %d\n", memStats.Sys)

		b.WriteString("# HELP lighthouse_gc_pause_total_ns Total GC pause duration in nanoseconds\n")
		b.WriteString("# TYPE lighthouse_gc_pause_total_ns counter\n")
		fmt.Fprintf(&b, "lighthouse_gc_pause_total_ns %d\n", memStats.PauseTotalNs)

		b.WriteString("# HELP lighthouse_active_websockets Number of open WebSocket client streams\n")
		b.WriteString("# TYPE lighthouse_active_websockets gauge\n")
		fmt.Fprintf(&b, "lighthouse_active_websockets %d\n", activeWS)

		b.WriteString("# HELP lighthouse_containers_total Discovered Docker containers on host\n")
		b.WriteString("# TYPE lighthouse_containers_total gauge\n")
		fmt.Fprintf(&b, "lighthouse_containers_total %d\n", total)

		b.WriteString("# HELP lighthouse_containers_running Currently running Docker containers\n")
		b.WriteString("# TYPE lighthouse_containers_running gauge\n")
		fmt.Fprintf(&b, "lighthouse_containers_running %d\n", running)

		metricsAppendContainerPrometheus(c.Request().Context(), cli, &b)

		return c.String(http.StatusOK, b.String())
	}
}

// handleGETSystemDiagnostics reports deep runtime telemetry for LightHouse itself,
// including memory allocation, GC cycles, goroutine counts, adaptive polling status,
// and database file metrics.
func handleGETSystemDiagnostics(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		var memStats runtime.MemStats
		runtime.ReadMemStats(&memStats)

		globalContainerListMu.RLock()
		totalCtrs := globalContainersCount
		runningCtrs := globalRunningCount
		globalContainerListMu.RUnlock()

		liveStatsMu.RLock()
		cachedStatsCount := len(liveStatsCache)
		liveStatsMu.RUnlock()

		var dbSizeBytes int64
		dbPath := os.Getenv("DB_PATH")
		if dbPath == "" {
			dbPath = defaultDBPath
		}
		if fi, err := os.Stat(dbPath); err == nil {
			dbSizeBytes = fi.Size()
		}

		data := map[string]interface{}{
			"go_version":             runtime.Version(),
			"num_cpu":                runtime.NumCPU(),
			"goroutines":             runtime.NumGoroutine(),
			"memory_alloc_mb":        float64(memStats.Alloc) / 1024 / 1024,
			"memory_sys_mb":          float64(memStats.Sys) / 1024 / 1024,
			"gc_cycles":              memStats.NumGC,
			"active_websockets":      atomic.LoadInt64(&activeWSConnections),
			"last_api_activity_unix": atomic.LoadInt64(&lastAPIActivityUnix),
			"polling_mode": func() string {
				if atomic.LoadInt64(&activeWSConnections) > 0 || (time.Now().Unix()-atomic.LoadInt64(&lastAPIActivityUnix)) < 60 {
					return "active (2s)"
				}
				return "idle_adaptive (10s)"
			}(),
			"monitored_containers":   runningCtrs,
			"total_containers":       totalCtrs,
			"cached_container_stats": cachedStatsCount,
			"database_size_mb":       float64(dbSizeBytes) / 1024 / 1024,
			"poll_healthy":           atomic.LoadInt64(&lastPollErrorUnix) == 0 || atomic.LoadInt64(&lastPollSuccessUnix) > atomic.LoadInt64(&lastPollErrorUnix),
		}
		return c.JSON(http.StatusOK, data)
	}
}

// ContainerEfficiencyReport summarizes resource limits and working-set utilization for a container.
type ContainerEfficiencyReport struct {
	ContainerID        string  `json:"container_id"`
	Name               string  `json:"name"`
	Image              string  `json:"image"`
	Status             string  `json:"status"`
	MemoryLimitMB      float64 `json:"memory_limit_mb"`
	MemoryUsedMB       float64 `json:"memory_used_mb"`
	MemoryUsagePercent float64 `json:"memory_usage_percent"`
	CPUPercent         float64 `json:"cpu_percent"`
	CPULimitCores      float64 `json:"cpu_limit_cores"`
	Flag               string  `json:"flag"`
	Recommendation     string  `json:"recommendation"`
}

// handleGETContainersEfficiency audits all running containers for resource waste,
// over-allocation, and cgroup throttling risks.
func handleGETContainersEfficiency(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		if cli == nil {
			return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Docker unavailable"})
		}

		res, err := cli.ContainerList(c.Request().Context(), client.ContainerListOptions{All: false})
		if err != nil {
			log.Printf("Efficiency report: ContainerList failed: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to list containers"})
		}

		reports := []ContainerEfficiencyReport{}
		totalAllocatedRAM := int64(0)
		totalUsedRAM := int64(0)
		reclaimableRAM := int64(0)
		unboundedCount := 0
		optimalCount := 0

		liveStatsMu.RLock()
		statsCopy := make(map[string]struct {
			CPU            float64
			Memory         int64
			NetRxBytes     int64
			NetTxBytes     int64
			DiskReadBytes  int64
			DiskWriteBytes int64
		}, len(liveStatsCache))
		for k, v := range liveStatsCache {
			statsCopy[k] = v
		}
		liveStatsMu.RUnlock()

		for _, ctr := range res.Items {
			name := ""
			if len(ctr.Names) > 0 {
				name = strings.TrimPrefix(ctr.Names[0], "/")
			}
			if isExcludedContainer(name, ctr.Image) {
				continue
			}
			if !claims.IsAdmin && !matchesAuthorizedContainer(claims.ID, name) {
				continue
			}

			st, hasStat := statsCopy[ctr.ID]
			memUsedBytes := int64(0)
			cpuPct := 0.0
			if hasStat {
				memUsedBytes = st.Memory
				cpuPct = st.CPU
			}

			totalUsedRAM += memUsedBytes

			insp, err := cli.ContainerInspect(c.Request().Context(), ctr.ID, client.ContainerInspectOptions{})
			memLimitBytes := int64(0)
			nanoCPUs := int64(0)
			if err == nil && insp.Container.HostConfig != nil {
				memLimitBytes = insp.Container.HostConfig.Memory
				nanoCPUs = insp.Container.HostConfig.NanoCPUs
			}

			cid := ctr.ID
			if len(cid) > 12 {
				cid = cid[:12]
			}

			report := ContainerEfficiencyReport{
				ContainerID:  cid,
				Name:         name,
				Image:        ctr.Image,
				Status:       string(ctr.State),
				MemoryUsedMB: float64(memUsedBytes) / 1024 / 1024,
				CPUPercent:   cpuPct,
			}

			if nanoCPUs > 0 {
				report.CPULimitCores = float64(nanoCPUs) / 1e9
			}

			if memLimitBytes > 0 {
				totalAllocatedRAM += memLimitBytes
				report.MemoryLimitMB = float64(memLimitBytes) / 1024 / 1024
				report.MemoryUsagePercent = (float64(memUsedBytes) / float64(memLimitBytes)) * 100.0

				if report.MemoryUsagePercent > 90.0 {
					report.Flag = "near_oom_risk"
					report.Recommendation = fmt.Sprintf("Container is using %.1f%% of its memory limit. Increase memory ceiling to prevent OOMKill.", report.MemoryUsagePercent)
				} else if report.MemoryLimitMB >= 512 && report.MemoryUsagePercent < 15.0 {
					report.Flag = "over_provisioned"
					suggestedMB := report.MemoryUsedMB * 2.5
					if suggestedMB < 128 {
						suggestedMB = 128
					}
					savedMB := report.MemoryLimitMB - suggestedMB
					if savedMB > 0 {
						reclaimableRAM += int64(savedMB * 1024 * 1024)
					}
					report.Recommendation = fmt.Sprintf("Allocated %.0f MB but only using %.0f MB (%.1f%%). Consider downsizing limit to %.0f MB.", report.MemoryLimitMB, report.MemoryUsedMB, report.MemoryUsagePercent, suggestedMB)
				} else {
					report.Flag = "optimal"
					report.Recommendation = "Resource allocation is well-balanced for current workload."
					optimalCount++
				}
			} else {
				unboundedCount++
				report.Flag = "unbounded"
				report.Recommendation = "No memory ceiling set. Set a memory limit (e.g. docker run -m) to prevent runaway processes from starving host RAM."
			}

			if report.CPULimitCores > 0 && report.CPUPercent > (report.CPULimitCores*90.0) {
				if report.Flag == "optimal" {
					optimalCount--
				}
				report.Flag = "cpu_throttling_risk"
				report.Recommendation = fmt.Sprintf("CPU usage (%.1f%%) is near quota limit (%.1f cores). Container is at risk of cgroup throttling.", report.CPUPercent, report.CPULimitCores)
			}

			reports = append(reports, report)
		}

		efficiencyScore := 100
		if len(reports) > 0 {
			penalty := unboundedCount * 10
			efficiencyScore = 100 - penalty
			if efficiencyScore < 20 {
				efficiencyScore = 20
			}
		}

		return c.JSON(http.StatusOK, map[string]interface{}{
			"efficiency_score":          efficiencyScore,
			"containers_analyzed":       len(reports),
			"optimal_containers":        optimalCount,
			"unbounded_containers":      unboundedCount,
			"total_used_memory_mb":      float64(totalUsedRAM) / 1024 / 1024,
			"total_allocated_memory_mb": float64(totalAllocatedRAM) / 1024 / 1024,
			"reclaimable_memory_mb":     float64(reclaimableRAM) / 1024 / 1024,
			"containers":                reports,
		})
	}
}

// handlePOSTUserChangePassword lets the logged-in user set a new password. If
// they've already completed their mandatory first-login change, it requires
// re-entering the current password so a hijacked session token alone can't be
// used to lock the real owner out.
func handlePOSTUserChangePassword() echo.HandlerFunc {
	return func(c echo.Context) error {
		token := c.Get("user").(*jwt.Token)
		userClaims := token.Claims.(*UserClaims)

		ip := c.RealIP()
		rateKey := fmt.Sprintf("pwd_change:%d:%s", userClaims.ID, ip)
		if loginRateLimit.isLimited(rateKey, 5, 15*time.Minute) {
			return c.JSON(http.StatusTooManyRequests, map[string]string{"error": "Too many password change attempts. Try again later."})
		}

		newPassword := c.FormValue("password")

		if len(newPassword) < minPasswordLength {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("Password must be at least %d characters", minPasswordLength)})
		}
		if len(newPassword) > maxPasswordLength {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("Password must not exceed %d characters", maxPasswordLength)})
		}

		var user db.User
		if err := db.GormDB.First(&user, userClaims.ID).Error; err != nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "User not found"})
		}
		if !user.IsActive {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Account has been deactivated"})
		}

		if user.PasswordChanged {
			currentPassword := c.FormValue("current_password")
			if currentPassword == "" {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Current password is required"})
			}
			if bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(currentPassword)) != nil {
				loginRateLimit.recordFailure(rateKey)
				logAuditCtx(c, userClaims.ID, userClaims.Username, auditActionPasswordChanged, "User:"+userClaims.Username, "Failed", "Current password is incorrect")
				return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Current password is incorrect"})
			}
		}

		h, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Password is too long or invalid. Please use a shorter password."})
		}
		if err := db.GormDB.Model(&user).Updates(map[string]interface{}{
			"password":         string(h),
			"password_changed": true,
			"password_version": gorm.Expr("COALESCE(password_version, 1) + 1"),
		}).Error; err != nil {
			log.Printf("Failed to update password for user %d: %v", user.ID, err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to update password"})
		}
		loginRateLimit.clear(rateKey)
		identityRevokeAllAudited(user.ID, "password changed")
		logAuditCtx(c, userClaims.ID, userClaims.Username, auditActionPasswordChanged, "User:"+userClaims.Username, "Success", "User changed their password; every session was signed out")

		log.Printf("Password successfully updated for user %d", user.ID)
		return c.NoContent(http.StatusOK)
	}
}

// handleGETUserMe returns the current user's profile and effective
// permissions (own permissions OR'd with their team's), used by the frontend
// to decide which UI controls to show.
func handleGETUserMe() echo.HandlerFunc {
	return func(c echo.Context) error {
		token := c.Get("user").(*jwt.Token)
		claims := token.Claims.(*UserClaims)
		var dbUser db.User
		err := db.GormDB.Preload("Team").First(&dbUser, claims.ID).Error
		if err != nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "User not found"})
		}
		if !dbUser.IsActive {
			return c.JSON(http.StatusForbidden, map[string]string{
				"error": "Account deactivated",
				"code":  "ACCOUNT_DEACTIVATED",
			})
		}

		response := map[string]interface{}{
			"id":                     dbUser.ID,
			"username":               dbUser.Username,
			"is_admin":               dbUser.IsAdmin,
			"can_start":              dbUser.CanStart || (dbUser.Team != nil && dbUser.Team.CanStart),
			"can_stop":               dbUser.CanStop || (dbUser.Team != nil && dbUser.Team.CanStop),
			"can_restart":            dbUser.CanRestart || (dbUser.Team != nil && dbUser.Team.CanRestart),
			"can_delete":             dbUser.CanDelete || (dbUser.Team != nil && dbUser.Team.CanDelete),
			"can_shell":              dbUser.CanShell || (dbUser.Team != nil && dbUser.Team.CanShell),
			"can_view_system_health": dbUser.CanViewSystemHealth || (dbUser.Team != nil && dbUser.Team.CanViewSystemHealth),
			"can_run_scans":          dbUser.CanRunScans || (dbUser.Team != nil && dbUser.Team.CanRunScans),
			"can_create_deployments": dbUser.CanCreateDeployments || (dbUser.Team != nil && dbUser.Team.CanCreateDeployments),
			"can_edit_deployments":   dbUser.CanEditDeployments || (dbUser.Team != nil && dbUser.Team.CanEditDeployments),
			"can_delete_deployments": dbUser.CanDeleteDeployments || (dbUser.Team != nil && dbUser.Team.CanDeleteDeployments),
			"is_restricted_access":   dbUser.IsRestrictedAccess || (dbUser.Team != nil),
			"allowed_containers":     dbUser.AllowedContainers, // this is raw, frontend doesn't need to merge it for UI display
			"password_changed":       dbUser.PasswordChanged,
			"is_active":              dbUser.IsActive,
			"team_id":                dbUser.TeamID,
		}

		return c.JSON(http.StatusOK, response)
	}
}

// handleGETTeams lists all teams with their permission flags. Webhook URLs are
// never returned (they embed bearer-equivalent secrets, see docs/SECURITY.md):
// each is an empty string plus a has_<field> flag.
func handleGETTeams() echo.HandlerFunc {
	return func(c echo.Context) error {
		var teams []db.Team
		if err := db.GormDB.Find(&teams).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch teams"})
		}
		res := make([]map[string]interface{}, 0, len(teams))
		for _, t := range teams {
			team := map[string]interface{}{
				"id":                     t.ID,
				"name":                   t.Name,
				"description":            t.Description,
				"allowed_containers":     t.AllowedContainers,
				"role_template_id":       t.RoleTemplateID,
				"can_start":              t.CanStart,
				"can_stop":               t.CanStop,
				"can_restart":            t.CanRestart,
				"can_delete":             t.CanDelete,
				"can_shell":              t.CanShell,
				"can_view_system_health": t.CanViewSystemHealth,
				"can_run_scans":          t.CanRunScans,
				"can_create_deployments": t.CanCreateDeployments,
				"can_edit_deployments":   t.CanEditDeployments,
				"can_delete_deployments": t.CanDeleteDeployments,
				"alerts_email_address":   t.AlertsEmailAddress,
				"slack_webhook_url":      "",
				"msteams_webhook_url":    "",
				"gchat_webhook_url":      "",
				"generic_webhook_url":    "",
				"created_at":             t.CreatedAt,
				"updated_at":             t.UpdatedAt,
			}
			for k, v := range vaultTeamHasFlags(t) {
				team[k] = v
			}
			res = append(res, team)
		}
		return c.JSON(http.StatusOK, res)
	}
}

// handlePOSTTeams creates a new team with the given permissions, visibility
// pattern, and alert routing (webhooks/email). Team names must be unique.
func handlePOSTTeams() echo.HandlerFunc {
	return func(c echo.Context) error {
		name := strings.TrimSpace(c.FormValue("name"))
		description := c.FormValue("description")
		allowedContainers := c.FormValue("allowed_containers")
		if allowedContainers == "" {
			allowedContainers = ".*"
		}
		if name == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Team name is required"})
		}
		if len(name) > 100 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Team name must not exceed 100 characters"})
		}
		if problem := invalidAllowedContainers(allowedContainers); problem != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": problem})
		}
		team := db.Team{
			Name: name, Description: description, AllowedContainers: allowedContainers,
			CanStart:             c.FormValue("can_start") == "true",
			CanStop:              c.FormValue("can_stop") == "true",
			CanRestart:           c.FormValue("can_restart") == "true",
			CanDelete:            c.FormValue("can_delete") == "true",
			CanShell:             c.FormValue("can_shell") == "true",
			CanViewSystemHealth:  c.FormValue("can_view_system_health") == "true",
			CanRunScans:          c.FormValue("can_run_scans") == "true",
			CanCreateDeployments: c.FormValue("can_create_deployments") == "true",
			CanEditDeployments:   c.FormValue("can_edit_deployments") == "true",
			CanDeleteDeployments: c.FormValue("can_delete_deployments") == "true",
			AlertsEmailAddress:   c.FormValue("alerts_email_address"),
			SlackWebhookUrl:      c.FormValue("slack_webhook_url"),
			MSTeamsWebhookUrl:    c.FormValue("msteams_webhook_url"),
			GChatWebhookUrl:      c.FormValue("gchat_webhook_url"),
			GenericWebhookUrl:    c.FormValue("generic_webhook_url"),
		}

		roleTmpl := c.FormValue("role_template_id")
		if roleTmpl != "" && roleTmpl != "null" {
			idUint, err := strconv.ParseUint(roleTmpl, 10, 32)
			if err == nil {
				parsedID := uint(idUint)
				team.RoleTemplateID = &parsedID
			}
		}

		if err := db.GormDB.Create(&team).Error; err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Failed to create team, maybe name already exists"})
		}
		uid, uname := auditActorFromContext(c)
		logAuditCtx(c, uid, uname, auditActionTeamCreate, "Team:"+team.Name, "Success", "Created team: "+team.Name)
		return c.NoContent(http.StatusCreated)
	}
}

// handlePUTTeamsId updates a team's permissions/visibility/alert settings. A
// webhook URL that is blank (or the legacy "********" placeholder) keeps the
// stored one, a new URL replaces it, and clear_<field>=true removes it.
func handlePUTTeamsId() echo.HandlerFunc {
	return func(c echo.Context) error {
		idParam := c.Param("id")
		id, err := strconv.Atoi(idParam)
		if err != nil || id <= 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid team ID format"})
		}
		name := strings.TrimSpace(c.FormValue("name"))
		if name == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Team name is required"})
		}
		if len(name) > 100 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Team name must not exceed 100 characters"})
		}
		description := c.FormValue("description")
		allowedContainers := c.FormValue("allowed_containers")
		if allowedContainers == "" {
			allowedContainers = ".*"
		}
		if problem := invalidAllowedContainers(allowedContainers); problem != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": problem})
		}

		updates := map[string]interface{}{
			"name": name, "description": description, "allowed_containers": allowedContainers,
			"can_start":              c.FormValue("can_start") == "true",
			"can_stop":               c.FormValue("can_stop") == "true",
			"can_restart":            c.FormValue("can_restart") == "true",
			"can_delete":             c.FormValue("can_delete") == "true",
			"can_shell":              c.FormValue("can_shell") == "true",
			"can_view_system_health": c.FormValue("can_view_system_health") == "true",
			"can_run_scans":          c.FormValue("can_run_scans") == "true",
			"can_create_deployments": c.FormValue("can_create_deployments") == "true",
			"can_edit_deployments":   c.FormValue("can_edit_deployments") == "true",
			"can_delete_deployments": c.FormValue("can_delete_deployments") == "true",
			"alerts_email_address":   c.FormValue("alerts_email_address"),
			"role_template_id":       nil,
		}
		for column, value := range vaultSecretUpdates(map[string]vaultSecretInput{
			"slack_webhook_url":    {c.FormValue("slack_webhook_url"), c.FormValue("clear_slack_webhook_url") == "true"},
			"ms_teams_webhook_url": {c.FormValue("msteams_webhook_url"), c.FormValue("clear_msteams_webhook_url") == "true"},
			"g_chat_webhook_url":   {c.FormValue("gchat_webhook_url"), c.FormValue("clear_gchat_webhook_url") == "true"},
			"generic_webhook_url":  {c.FormValue("generic_webhook_url"), c.FormValue("clear_generic_webhook_url") == "true"},
		}) {
			updates[column] = value
		}

		roleTmpl := c.FormValue("role_template_id")
		if roleTmpl != "" && roleTmpl != "null" {
			idUint, err := strconv.ParseUint(roleTmpl, 10, 32)
			if err == nil {
				parsedID := uint(idUint)
				updates["role_template_id"] = &parsedID
			}
		}

		result := db.GormDB.Model(&db.Team{}).Where("id = ?", id).Updates(updates)
		if result.Error != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to update team"})
		}
		if result.RowsAffected == 0 {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Team not found"})
		}
		patternGeneration.Add(1)
		uid, uname := auditActorFromContext(c)
		logAuditCtx(c, uid, uname, auditActionTeamUpdate, "Team:"+name, "Success", "Updated team ID: "+idParam)
		return c.NoContent(http.StatusOK)
	}
}

// handleDELETETeamsId deletes a team. Members keep their individual
// permissions but lose the team's additional (OR'd) grants.
func handleDELETETeamsId() echo.HandlerFunc {
	return func(c echo.Context) error {
		idParam := c.Param("id")
		id, err := strconv.Atoi(idParam)
		if err != nil || id <= 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid team ID format"})
		}
		var existingTeam db.Team
		_ = db.GormDB.Select("name").Where("id = ?", id).First(&existingTeam).Error
		if err := db.GormDB.Where("id = ?", id).Delete(&db.Team{}).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to delete team"})
		}
		patternGeneration.Add(1)
		uid, uname := auditActorFromContext(c)
		teamLabel := idParam
		if existingTeam.Name != "" {
			teamLabel = existingTeam.Name
		}
		logAuditCtx(c, uid, uname, auditActionTeamDelete, "Team:"+teamLabel, "Success", "Deleted team: "+teamLabel)
		return c.NoContent(http.StatusOK)
	}
}

// handleGETUsers returns a paginated (10 per page) list of user accounts with
// their effective (user OR team) permissions, for the Admin > Users panel.
func handleGETUsers() echo.HandlerFunc {
	return func(c echo.Context) error {
		page, _ := strconv.Atoi(c.QueryParam("page"))
		if page < 1 {
			page = 1
		}
		limit := 10
		offset := (page - 1) * limit

		var total int64
		db.GormDB.Model(&db.User{}).Count(&total)

		var dbUsers []db.User
		if err := db.GormDB.Preload("Team").Order("id ASC").Limit(limit).Offset(offset).Find(&dbUsers).Error; err != nil {
			log.Printf("Failed to query users: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch users"})
		}

		users := make([]map[string]interface{}, 0, len(dbUsers))
		for _, u := range dbUsers {
			users = append(users, map[string]interface{}{
				"id":                     u.ID,
				"username":               u.Username,
				"is_admin":               u.IsAdmin,
				"can_start":              u.CanStart || (u.Team != nil && u.Team.CanStart),
				"can_stop":               u.CanStop || (u.Team != nil && u.Team.CanStop),
				"can_restart":            u.CanRestart || (u.Team != nil && u.Team.CanRestart),
				"can_delete":             u.CanDelete || (u.Team != nil && u.Team.CanDelete),
				"can_shell":              u.CanShell || (u.Team != nil && u.Team.CanShell),
				"can_view_system_health": u.CanViewSystemHealth || (u.Team != nil && u.Team.CanViewSystemHealth),
				"can_run_scans":          u.CanRunScans || (u.Team != nil && u.Team.CanRunScans),
				"can_create_deployments": u.CanCreateDeployments || (u.Team != nil && u.Team.CanCreateDeployments),
				"can_edit_deployments":   u.CanEditDeployments || (u.Team != nil && u.Team.CanEditDeployments),
				"can_delete_deployments": u.CanDeleteDeployments || (u.Team != nil && u.Team.CanDeleteDeployments),
				"is_restricted_access":   u.IsRestrictedAccess || (u.Team != nil),
				"allowed_containers":     u.AllowedContainers,
				"is_active":              u.IsActive,
				"team_id":                u.TeamID,
			})
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"users": users,
			"total": total,
			"page":  page,
			"pages": (int(total) + limit - 1) / limit,
		})
	}
}

// handlePUTUsersIdActive enables or disables a user account. User ID 1 (the
// bootstrap admin) is excluded from the update to guarantee there's always at
// least one account that can never be locked out.
func handlePUTUsersIdActive() echo.HandlerFunc {
	return func(c echo.Context) error {
		uid, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid user ID format"})
		}
		id := strconv.FormatUint(uint64(uid), 10)
		isActive := c.FormValue("is_active") == "true"
		db.GormDB.Model(&db.User{}).Where("id = ? AND id != 1", uid).Update("is_active", isActive)
		if !isActive && uid != 1 {
			identityRevokeAllAudited(uid, "account deactivated")
		}

		token := c.Get("user").(*jwt.Token)
		claims := token.Claims.(*UserClaims)
		status := "Disabled"
		if isActive {
			status = "Enabled"
		}
		logAudit(claims.ID, claims.Username, "UPDATE_USER_STATUS", "User:"+id, "Success", "Administrator changed user status to: "+status)

		return c.NoContent(http.StatusOK)
	}
}

// handlePOSTUsers creates a new user account, either with a local
// username/password or via an email invite (a time-limited token emailed to
// the user, redeemed through Google OAuth sign-in).
func handlePOSTUsers() echo.HandlerFunc {
	return func(c echo.Context) error {
		authMethod := c.FormValue("authMethod")
		roleTemplateID := c.FormValue("role_template_id")

		teamIDStr := c.FormValue("team_id")
		var teamID *uint
		if teamIDStr != "" {
			if id, err := strconv.ParseUint(teamIDStr, 10, 32); err == nil {
				tid := uint(id)
				teamID = &tid
			}
		}

		isAdminValue := c.FormValue("is_admin") == "true"

		if teamID != nil {
			var teamCount int64
			db.GormDB.Model(&db.Team{}).Where("id = ?", *teamID).Count(&teamCount)
			if teamCount == 0 {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Team not found"})
			}
		}

		if !isAdminValue && teamID == nil && (roleTemplateID == "" || authMethod == "") {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Role Template and Auth Method are required"})
		}
		if isAdminValue && authMethod == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Auth Method is required"})
		}

		// Load role template if team is not assigned and not an admin
		var rt db.RoleTemplate
		var rtID *uint
		if isAdminValue {
			// Administrators carry every action permission, as the seeded admin does,
			// so features that read the flags (shell access) work for them too.
			rt = db.RoleTemplate{
				CanStart: true, CanStop: true, CanRestart: true, CanDelete: true, CanShell: true,
				CanViewSystemHealth: true, CanRunScans: true,
				CanCreateDeployments: true, CanEditDeployments: true, CanDeleteDeployments: true,
			}
		} else if teamID == nil {
			rtParsed, ok := parseUintParam(roleTemplateID)
			if !ok {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid Role Template"})
			}
			if err := db.GormDB.First(&rt, rtParsed).Error; err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid Role Template"})
			}
			rtID = func(i uint) *uint { return &i }(rt.ID)
		}

		isRestricted := c.FormValue("is_restricted") == "true"
		allowedContainers := c.FormValue("allowed_containers")
		if allowedContainers == "" {
			allowedContainers = ".*"
		}
		if problem := invalidAllowedContainers(allowedContainers); problem != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": problem})
		}

		switch authMethod {
		case "local":
			username := strings.TrimSpace(c.FormValue("username"))
			password := c.FormValue("password")
			if username == "" || password == "" {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Username and Password required for local auth"})
			}
			if len(username) > 100 {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Username must not exceed 100 characters"})
			}
			if !isPasswordStrongEnough(password) {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("Password must be at least %d characters", minPasswordLength)})
			}
			if len(password) > maxPasswordLength {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("Password must not exceed %d characters", maxPasswordLength)})
			}

			h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
			if err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Could not hash password"})
			}

			user := db.User{
				Username: username, Password: string(h), Email: username + "@local", RoleTemplateID: rtID,
				CanStart: rt.CanStart, CanStop: rt.CanStop, CanRestart: rt.CanRestart, CanDelete: rt.CanDelete, CanShell: rt.CanShell,
				CanViewSystemHealth: rt.CanViewSystemHealth, CanRunScans: rt.CanRunScans,
				CanCreateDeployments: rt.CanCreateDeployments, CanEditDeployments: rt.CanEditDeployments, CanDeleteDeployments: rt.CanDeleteDeployments,
				IsRestrictedAccess: isRestricted, AllowedContainers: allowedContainers, TeamID: teamID,
				PasswordChanged: false, IsActive: true, IsAdmin: c.FormValue("is_admin") == "true",
			}
			if err := db.GormDB.Create(&user).Error; err != nil {
				log.Printf("Failed to create local user: %v", err)
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Failed to create user. Username may already exist."})
			}

			token := c.Get("user").(*jwt.Token)
			claims := token.Claims.(*UserClaims)
			logAudit(claims.ID, claims.Username, "CREATE_USER", "User:"+user.Username, "Success", "Administrator created local user: "+user.Username)

			return c.NoContent(http.StatusCreated)
		case "invite":
			email := strings.TrimSpace(c.FormValue("email"))
			if email == "" {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Email is required for invite auth"})
			}
			addr, err := mail.ParseAddress(email)
			if err != nil || strings.ContainsAny(email, "\r\n") {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid email address format"})
			}
			email = strings.ToLower(addr.Address)

			// Generate invite token
			b := make([]byte, 32)
			if _, err := rand.Read(b); err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Could not generate token"})
			}
			inviteToken := hex.EncodeToString(b)
			expiresAt := time.Now().Add(24 * time.Hour)

			user := db.User{
				Username: email, Email: email, InviteToken: inviteToken, InviteExpiresAt: &expiresAt,
				RoleTemplateID: rtID,
				CanStart:       rt.CanStart, CanStop: rt.CanStop, CanRestart: rt.CanRestart, CanDelete: rt.CanDelete, CanShell: rt.CanShell,
				CanViewSystemHealth: rt.CanViewSystemHealth, CanRunScans: rt.CanRunScans,
				CanCreateDeployments: rt.CanCreateDeployments, CanEditDeployments: rt.CanEditDeployments, CanDeleteDeployments: rt.CanDeleteDeployments,
				IsRestrictedAccess: isRestricted, AllowedContainers: allowedContainers, TeamID: teamID,
				PasswordChanged: false, IsActive: true, IsAdmin: c.FormValue("is_admin") == "true",
			}
			if err := db.GormDB.Create(&user).Error; err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "User already exists"})
			}

			// Send email via SMTP
			var settings db.Setting
			db.GormDB.First(&settings, 1)
			smtpHost, smtpPort, smtpUser, smtpPass := settings.SmtpHost, settings.SmtpPort, settings.SmtpUser, settings.SmtpPass

			inviteURL := fmt.Sprintf("%s://%s/auth/google?invite_token=%s", requestScheme(c.Request()), requestHost(c.Request()), inviteToken)
			if smtpHost != "" {
				body := fmt.Sprintf(`<html>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #f8fafc; padding: 40px 20px; margin: 0;">
  <div style="max-width: 500px; margin: 0 auto; background: #ffffff; padding: 32px; border-radius: 12px; box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06); text-align: center;">
    <h2 style="color: #0f172a; margin-top: 0; font-size: 24px;">Welcome to LightHouse</h2>
    <p style="color: #475569; font-size: 16px; line-height: 1.6; margin-bottom: 32px;">
      You have been invited to join <strong>LightHouse</strong>, your comprehensive container management platform. Click the button below to accept your invitation and get started.
    </p>
    <a href="%s" style="background-color: #1554D2; color: #ffffff; text-decoration: none; padding: 14px 28px; border-radius: 8px; font-weight: 600; font-size: 16px; display: inline-block; transition: background-color 0.2s;">
      Accept Invitation
    </a>
    <div style="margin-top: 32px; padding-top: 24px; border-top: 1px solid #e2e8f0; text-align: left;">
      <p style="color: #64748b; font-size: 13px; margin: 0; line-height: 1.5;">
        If the button doesn't work, copy and paste this link into your browser:<br>
        <a href="%s" style="color: #1554D2; word-break: break-all; margin-top: 4px; display: inline-block;">%s</a>
      </p>
    </div>
  </div>
</body>
</html>`, inviteURL, inviteURL, inviteURL)

				msg := []byte(fmt.Sprintf("To: %s\r\nSubject: You've been invited to LightHouse\r\nMIME-version: 1.0;\r\nContent-Type: text/html; charset=\"UTF-8\";\r\n\r\n%s", email, body))
				go func(e string, m []byte) {
					err := alerts.SendRawEmail(smtpHost, smtpPort, smtpUser, smtpPass, smtpUser, []string{e}, m)
					if err != nil {
						log.Printf("Failed to send invite email: %v", err)
					}
				}(email, msg)
			}

			token := c.Get("user").(*jwt.Token)
			claims := token.Claims.(*UserClaims)
			logAudit(claims.ID, claims.Username, "CREATE_USER_INVITE", "User:"+email, "Success", "Administrator invited user: "+email)

			if smtpHost == "" {
				// No SMTP server is configured, so the link is handed to the administrator to pass on.
				return c.JSON(http.StatusCreated, map[string]interface{}{"email_sent": false, "invite_url": inviteURL})
			}
			return c.NoContent(http.StatusCreated)
		default:
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid auth method"})
		}
	}
}

// handlePUTUsersIdPermissions updates one user's action permissions,
// visibility pattern, and team assignment. Action flags are clamped against
// the server's global ALLOW_* toggles so a user can never be granted more
// than the deployment allows.
func handlePUTUsersIdPermissions() echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		uid, err := strconv.Atoi(id)
		if err != nil || uid <= 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid user ID format"})
		}
		canStart, canStop, canRestart, canDelete, canShell := clampStaffActionPermissions(
			c.FormValue("can_start") == "true",
			c.FormValue("can_stop") == "true",
			c.FormValue("can_restart") == "true",
			c.FormValue("can_delete") == "true",
			c.FormValue("can_shell") == "true",
		)
		isRestricted := c.FormValue("is_restricted_access") == "true"
		allowedContainers := c.FormValue("allowed_containers")
		if problem := invalidAllowedContainers(allowedContainers); problem != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": problem})
		}
		teamIDStr := c.FormValue("team_id")
		var teamID *uint
		if teamIDStr != "" {
			if id, err := strconv.ParseUint(teamIDStr, 10, 32); err == nil {
				tid := uint(id)
				teamID = &tid
			}
		}
		if teamID != nil {
			var teamCount int64
			db.GormDB.Model(&db.Team{}).Where("id = ?", *teamID).Count(&teamCount)
			if teamCount == 0 {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Team not found"})
			}
		}

		result := db.GormDB.Model(&db.User{}).Where("id = ?", uid).Updates(map[string]interface{}{
			"can_start": canStart, "can_stop": canStop, "can_restart": canRestart,
			"can_delete": canDelete, "can_shell": canShell, "is_restricted_access": isRestricted,
			"can_view_system_health": c.FormValue("can_view_system_health") == "true",
			"can_run_scans":          c.FormValue("can_run_scans") == "true",
			"can_create_deployments": c.FormValue("can_create_deployments") == "true",
			"can_edit_deployments":   c.FormValue("can_edit_deployments") == "true",
			"can_delete_deployments": c.FormValue("can_delete_deployments") == "true",
			"allowed_containers":     allowedContainers, "team_id": teamID,
		})
		if result.Error != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to update user permissions"})
		}
		if result.RowsAffected == 0 {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "User not found"})
		}
		patternGeneration.Add(1)

		token := c.Get("user").(*jwt.Token)
		claims := token.Claims.(*UserClaims)
		logAudit(claims.ID, claims.Username, "UPDATE_USER_PERMISSIONS", "User:"+id, "Success", "Administrator updated user permissions")

		return c.NoContent(http.StatusOK)
	}
}

// handlePUTUsersIdPassword lets an administrator forcibly set a user's
// password (e.g. after a lockout), marking it as changed so the user isn't
// prompted to change it again on next login.
func handlePUTUsersIdPassword() echo.HandlerFunc {
	return func(c echo.Context) error {
		uid, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid user ID format"})
		}
		id := strconv.FormatUint(uint64(uid), 10)
		newPassword := c.FormValue("password")
		if !isPasswordStrongEnough(newPassword) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("Password must be at least %d characters", minPasswordLength)})
		}
		if len(newPassword) > maxPasswordLength {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("Password must not exceed %d characters", maxPasswordLength)})
		}

		h, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Password is too long or invalid. Please use a shorter password."})
		}
		result := db.GormDB.Model(&db.User{}).Where("id = ?", uid).Updates(map[string]interface{}{
			"password": string(h), "password_changed": true, "password_version": gorm.Expr("COALESCE(password_version, 1) + 1"),
		})
		if result.Error != nil {
			log.Printf("Failed to reset password for user %s: %v", id, result.Error)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to reset password"})
		}
		if result.RowsAffected == 0 {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "User not found"})
		}
		identityRevokeAllAudited(uid, "administrator reset the password")

		token := c.Get("user").(*jwt.Token)
		claims := token.Claims.(*UserClaims)
		logAudit(claims.ID, claims.Username, "RESET_PASSWORD", "User:"+id, "Success", "Administrator reset user password")

		return c.NoContent(http.StatusOK)
	}
}

// handleDELETEUsersId deletes a user account. User ID 1 (the bootstrap
// admin) can never be deleted, guaranteeing the deployment always has at
// least one recoverable administrator.
func handleDELETEUsersId() echo.HandlerFunc {
	return func(c echo.Context) error {
		uid, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid user ID format"})
		}
		id := strconv.FormatUint(uint64(uid), 10)
		res := db.GormDB.Where("id = ? AND id != 1", uid).Delete(&db.User{})
		if res.Error != nil {
			log.Printf("Failed to delete user %s: %v", id, res.Error)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to delete user"})
		}
		if res.RowsAffected == 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Cannot delete primary admin user or user not found"})
		}
		purgeUserIdentity(uid)

		token := c.Get("user").(*jwt.Token)
		claims := token.Claims.(*UserClaims)
		logAudit(claims.ID, claims.Username, "DELETE_USER", "User:"+id, "Success", "Administrator deleted user")

		return c.JSON(http.StatusOK, map[string]string{"message": "deleted"})
	}
}

// handleGETAudit returns audit-log entries, supporting legacy array responses
// and Audit v2 cursor pagination + server-side filters (see feat_audit_query.go).
func handleGETAudit() echo.HandlerFunc {
	return func(c echo.Context) error {
		return handleGETAuditV2(c)
	}
}

// handleGETRoleTemplates lists the reusable permission presets (role
// templates) administrators can assign to new local/invited users.
func handleGETRoleTemplates() echo.HandlerFunc {
	return func(c echo.Context) error {
		templates := []db.RoleTemplate{}
		db.GormDB.Order("id ASC").Find(&templates)

		res := make([]map[string]interface{}, 0, len(templates))
		for _, t := range templates {
			res = append(res, map[string]interface{}{
				"id":                     t.ID,
				"name":                   t.Name,
				"can_start":              t.CanStart,
				"can_stop":               t.CanStop,
				"can_restart":            t.CanRestart,
				"can_delete":             t.CanDelete,
				"can_shell":              t.CanShell,
				"can_view_system_health": t.CanViewSystemHealth,
				"can_run_scans":          t.CanRunScans,
				"can_create_deployments": t.CanCreateDeployments,
				"can_edit_deployments":   t.CanEditDeployments,
				"can_delete_deployments": t.CanDeleteDeployments,
				"is_restricted_access":   t.IsRestrictedAccess,
				"allowed_containers":     t.AllowedContainers,
			})
		}
		return c.JSON(http.StatusOK, res)
	}
}

// handlePOSTRoleTemplates creates a new permission preset.
func handlePOSTRoleTemplates() echo.HandlerFunc {
	return func(c echo.Context) error {
		var rt db.RoleTemplate
		if err := c.Bind(&rt); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
		}
		rt.ID = 0
		rt.Name = strings.TrimSpace(rt.Name)
		if rt.Name == "" || len(rt.Name) > 100 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Role template name is required (up to 100 characters)"})
		}
		if rt.AllowedContainers == "" {
			rt.AllowedContainers = ".*"
		}
		if problem := invalidAllowedContainers(rt.AllowedContainers); problem != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": problem})
		}
		var sameName int64
		db.GormDB.Model(&db.RoleTemplate{}).Where("name = ?", rt.Name).Count(&sameName)
		if sameName > 0 {
			return c.JSON(http.StatusConflict, map[string]string{"error": "A role template with this name already exists"})
		}
		if err := db.GormDB.Create(&rt).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to create role template"})
		}
		uid, uname := auditActorFromContext(c)
		logAuditCtx(c, uid, uname, auditActionRoleTemplateCreate, "RoleTemplate:"+rt.Name, "Success", "Created role template: "+rt.Name)
		return c.NoContent(http.StatusCreated)
	}
}

// handleDELETERoleTemplatesId deletes a role template. Users already
// assigned to it keep their current permission values (the FK is not
// cascaded), only the reusable preset itself is removed.
func handleDELETERoleTemplatesId() echo.HandlerFunc {
	return func(c echo.Context) error {
		idParam := c.Param("id")
		id, err := strconv.Atoi(idParam)
		if err != nil || id <= 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid role template ID format"})
		}
		var existingRT db.RoleTemplate
		_ = db.GormDB.Select("name").Where("id = ?", id).First(&existingRT).Error
		db.GormDB.Delete(&db.RoleTemplate{}, id)
		uid, uname := auditActorFromContext(c)
		rtLabel := idParam
		if existingRT.Name != "" {
			rtLabel = existingRT.Name
		}
		logAuditCtx(c, uid, uname, auditActionRoleTemplateDelete, "RoleTemplate:"+rtLabel, "Success", "Deleted role template: "+rtLabel)
		return c.NoContent(http.StatusOK)
	}
}

// handleGETAlertsRules lists all configured alert rules, newest first.
func handleGETAlertsRules() echo.HandlerFunc {
	return func(c echo.Context) error {
		var rules []alerts.AlertRule
		db.GormDB.Order("id DESC").Find(&rules)
		return c.JSON(http.StatusOK, rules)
	}
}

// handleGETSettings returns the global application settings (SMTP, OAuth,
// backup/archival, scanning). Secrets are never returned: each secret field is
// an empty string (kept so older clients still find the key) and a has_<field>
// flag says whether one is stored. See docs/SECURITY.md.
func handleGETSettings() echo.HandlerFunc {
	return func(c echo.Context) error {
		var settings db.Setting
		db.GormDB.FirstOrCreate(&settings, db.Setting{ID: 1})

		resp := map[string]interface{}{
			"metrics_retention_days": settings.MetricsRetentionDays,
			"smtp_host":              settings.SmtpHost,
			"smtp_port":              settings.SmtpPort,
			"smtp_user":              settings.SmtpUser,
			"smtp_pass":              "",
			"google_client_id":       settings.GoogleClientID,
			"google_client_secret":   "",
			// Webhook URLs embed bearer-equivalent secrets in their path (e.g. Slack's
			// /services/T../B../XXXX segment), so they are treated like any credential.
			"slack_webhook_url":      "",
			"msteams_webhook_url":    "",
			"gchat_webhook_url":      "",
			"generic_webhook_url":    "",
			"alerts_email_address":   settings.AlertsEmailAddress,
			"backup_enabled":         settings.BackupEnabled,
			"backup_provider":        settings.BackupProvider,
			"backup_cron":            settings.BackupCron,
			"backup_bucket":          settings.BackupBucket,
			"backup_region":          settings.BackupRegion,
			"backup_endpoint":        settings.BackupEndpoint,
			"backup_auth1":           "", // can hold a full GCS service-account JSON key
			"backup_auth2":           "",
			"archival_enabled":       settings.ArchivalEnabled,
			"archive_metrics":        settings.ArchiveMetrics,
			"archive_logs":           settings.ArchiveLogs,
			"archival_provider":      settings.ArchivalProvider,
			"archival_cron":          settings.ArchivalCron,
			"archival_bucket":        settings.ArchivalBucket,
			"archival_region":        settings.ArchivalRegion,
			"archival_endpoint":      settings.ArchivalEndpoint,
			"archival_auth1":         "",
			"archival_auth2":         "",
			"auto_scan_enabled":      settings.AutoScanEnabled,
			"scheduled_scan_enabled": settings.ScheduledScanEnabled,
			"scheduled_scan_cron":    settings.ScheduledScanCron,
		}
		for k, v := range vaultSettingsHasFlags(settings) {
			resp[k] = v
		}
		return c.JSON(http.StatusOK, resp)
	}
}

// handlePUTSettings saves the global application settings. A secret field that
// is absent or blank keeps the stored value, a new value replaces it, and
// clear_<field>: true removes it (the legacy "********" placeholder is also
// read as "unchanged").
func handlePUTSettings(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		var payload struct {
			MetricsRetentionDays int    `json:"metrics_retention_days"`
			SmtpHost             string `json:"smtp_host"`
			SmtpPort             int    `json:"smtp_port"`
			SmtpUser             string `json:"smtp_user"`
			SmtpPass             string `json:"smtp_pass"`
			GoogleClientID       string `json:"google_client_id"`
			GoogleClientSecret   string `json:"google_client_secret"`
			SlackWebhookUrl      string `json:"slack_webhook_url"`
			MSTeamsWebhookUrl    string `json:"msteams_webhook_url"`
			GChatWebhookUrl      string `json:"gchat_webhook_url"`
			GenericWebhookUrl    string `json:"generic_webhook_url"`
			AlertsEmailAddress   string `json:"alerts_email_address"`
			BackupEnabled        bool   `json:"backup_enabled"`
			BackupProvider       string `json:"backup_provider"`
			BackupCron           string `json:"backup_cron"`
			BackupBucket         string `json:"backup_bucket"`
			BackupRegion         string `json:"backup_region"`
			BackupEndpoint       string `json:"backup_endpoint"`
			BackupAuth1          string `json:"backup_auth1"`
			BackupAuth2          string `json:"backup_auth2"`
			ArchivalEnabled      bool   `json:"archival_enabled"`
			ArchiveMetrics       bool   `json:"archive_metrics"`
			ArchiveLogs          bool   `json:"archive_logs"`
			ArchivalProvider     string `json:"archival_provider"`
			ArchivalCron         string `json:"archival_cron"`
			ArchivalBucket       string `json:"archival_bucket"`
			ArchivalRegion       string `json:"archival_region"`
			ArchivalEndpoint     string `json:"archival_endpoint"`
			ArchivalAuth1        string `json:"archival_auth1"`
			ArchivalAuth2        string `json:"archival_auth2"`
			AutoScanEnabled      bool   `json:"auto_scan_enabled"`
			ScheduledScanEnabled bool   `json:"scheduled_scan_enabled"`
			ScheduledScanCron    string `json:"scheduled_scan_cron"`

			ClearSmtpPass           bool `json:"clear_smtp_pass"`
			ClearGoogleClientSecret bool `json:"clear_google_client_secret"`
			ClearSlackWebhookUrl    bool `json:"clear_slack_webhook_url"`
			ClearMSTeamsWebhookUrl  bool `json:"clear_msteams_webhook_url"`
			ClearGChatWebhookUrl    bool `json:"clear_gchat_webhook_url"`
			ClearGenericWebhookUrl  bool `json:"clear_generic_webhook_url"`
			ClearBackupAuth1        bool `json:"clear_backup_auth1"`
			ClearBackupAuth2        bool `json:"clear_backup_auth2"`
			ClearArchivalAuth1      bool `json:"clear_archival_auth1"`
			ClearArchivalAuth2      bool `json:"clear_archival_auth2"`
		}
		if err := c.Bind(&payload); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		if payload.MetricsRetentionDays < 0 || payload.MetricsRetentionDays > 3650 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "metrics_retention_days must be between 1 and 3650"})
		}
		if payload.SmtpPort < 0 || payload.SmtpPort > 65535 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "smtp_port must be between 1 and 65535"})
		}
		for _, sched := range []struct {
			label   string
			enabled bool
			spec    string
			parse   func(string) (cron.Schedule, error)
		}{
			{"backup_cron", payload.BackupEnabled, payload.BackupCron, cron.ParseStandard},
			{"archival_cron", payload.ArchivalEnabled, payload.ArchivalCron, archivalCronParser.Parse},
			{"scheduled_scan_cron", payload.ScheduledScanEnabled, payload.ScheduledScanCron, cron.ParseStandard},
		} {
			if !sched.enabled || strings.TrimSpace(sched.spec) == "" {
				continue
			}
			if _, err := sched.parse(sched.spec); err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid " + sched.label + " expression: " + err.Error()})
			}
		}

		var s db.Setting
		db.GormDB.FirstOrCreate(&s, db.Setting{ID: 1})
		if payload.MetricsRetentionDays == 0 {
			// Clients that do not send a retention window keep the current one.
			payload.MetricsRetentionDays = s.MetricsRetentionDays
		}
		updates := map[string]interface{}{
			"metrics_retention_days": payload.MetricsRetentionDays,
			"smtp_host":              payload.SmtpHost,
			"smtp_port":              payload.SmtpPort,
			"smtp_user":              payload.SmtpUser,
			"google_client_id":       payload.GoogleClientID,
			"alerts_email_address":   payload.AlertsEmailAddress,
			"backup_enabled":         payload.BackupEnabled,
			"backup_provider":        payload.BackupProvider,
			"backup_cron":            payload.BackupCron,
			"backup_bucket":          payload.BackupBucket,
			"backup_region":          payload.BackupRegion,
			"backup_endpoint":        payload.BackupEndpoint,
			"archival_enabled":       payload.ArchivalEnabled,
			"archive_metrics":        payload.ArchiveMetrics,
			"archive_logs":           payload.ArchiveLogs,
			"archival_provider":      payload.ArchivalProvider,
			"archival_cron":          payload.ArchivalCron,
			"archival_bucket":        payload.ArchivalBucket,
			"archival_region":        payload.ArchivalRegion,
			"archival_endpoint":      payload.ArchivalEndpoint,
			"auto_scan_enabled":      payload.AutoScanEnabled,
			"scheduled_scan_enabled": payload.ScheduledScanEnabled,
			"scheduled_scan_cron":    payload.ScheduledScanCron,
		}
		secretUpdates := vaultSecretUpdates(map[string]vaultSecretInput{
			"smtp_pass":            {payload.SmtpPass, payload.ClearSmtpPass},
			"google_client_secret": {payload.GoogleClientSecret, payload.ClearGoogleClientSecret},
			"slack_webhook_url":    {payload.SlackWebhookUrl, payload.ClearSlackWebhookUrl},
			"ms_teams_webhook_url": {payload.MSTeamsWebhookUrl, payload.ClearMSTeamsWebhookUrl},
			"g_chat_webhook_url":   {payload.GChatWebhookUrl, payload.ClearGChatWebhookUrl},
			"generic_webhook_url":  {payload.GenericWebhookUrl, payload.ClearGenericWebhookUrl},
			"backup_auth1":         {payload.BackupAuth1, payload.ClearBackupAuth1},
			"backup_auth2":         {payload.BackupAuth2, payload.ClearBackupAuth2},
			"archival_auth1":       {payload.ArchivalAuth1, payload.ClearArchivalAuth1},
			"archival_auth2":       {payload.ArchivalAuth2, payload.ClearArchivalAuth2},
		})
		for column, value := range secretUpdates {
			updates[column] = value
		}

		err := db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(updates).Error

		if err != nil {
			log.Println("Failed to update global settings:", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to update settings"})
		}

		uid, uname := auditActorFromContext(c)
		diffSummary, diffDetails := auditSettingsDiff(s, updates, secretUpdates)
		logAuditDetailsCtx(c, uid, uname, auditActionUpdateSettings, "GlobalSettings", "Success", diffSummary, diffDetails)

		// Reload schedulers
		backup.ReloadSchedule()
		archival.ReloadSchedule()
		scanner.ReloadSchedule(cli)

		// Trigger retroactive sweep if AutoScanEnabled just transitioned to true
		if payload.AutoScanEnabled && !s.AutoScanEnabled {
			go triggerRetroactiveScans(cli)
		}

		return c.NoContent(http.StatusOK)
	}
}

// handlePOSTSettingsBackupTest runs an immediate, on-demand backup using the
// currently saved settings, so an admin can verify credentials before relying
// on the cron schedule.
func handlePOSTSettingsBackupTest() echo.HandlerFunc {
	return func(c echo.Context) error {
		var s db.Setting
		db.GormDB.First(&s, 1)

		if err := backup.RunBackup(s); err != nil {
			log.Printf("Test backup failed: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Backup failed. Check server logs for details."})
		}
		return c.JSON(http.StatusOK, map[string]string{"message": "Backup successful"})
	}
}

// handlePOSTSettingsArchivalTest runs an immediate, on-demand archival pass
// to validate the configured cloud storage credentials.
func handlePOSTSettingsArchivalTest() echo.HandlerFunc {
	return func(c echo.Context) error {
		var s db.Setting
		db.GormDB.First(&s, 1)

		if err := archival.RunArchival(s); err != nil {
			log.Printf("Test archival failed: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Archival failed. Check server logs for details."})
		}
		return c.JSON(http.StatusOK, map[string]string{"message": "Archival successful"})
	}
}

// handleGETAlertsRulesId returns a single alert rule by ID.
func handleGETAlertsRulesId() echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		if !isValidContainerID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container ID format"})
		}
		ruleID, ok := parseUintParam(id)
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Rule not found"})
		}
		var r alerts.AlertRule
		if err := db.GormDB.First(&r, ruleID).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Rule not found"})
		}
		return c.JSON(http.StatusOK, r)
	}
}

// handlePOSTAlertsRules creates a new alert rule, validating that both the
// container-name and log-pattern regexes actually compile before saving, then
// tells the running AlertManager to reload its in-memory rule set.
func handlePOSTAlertsRules(alertMgr *alerts.AlertManager) echo.HandlerFunc {
	return func(c echo.Context) error {
		name := strings.TrimSpace(c.FormValue("name"))
		if name == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "name is required"})
		}
		containerPattern := c.FormValue("container_pattern")
		if containerPattern == "" {
			containerPattern = ".*"
		}
		if _, err := regexp.Compile(containerPattern); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "invalid container_pattern regex: " + err.Error()})
		}
		logPattern := c.FormValue("log_pattern")
		if logPattern != "" {
			if _, err := regexp.Compile(logPattern); err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "invalid log_pattern regex: " + err.Error()})
			}
		}
		eventTypes := c.FormValue("event_types")
		enabled := c.FormValue("enabled") == "true"
		cooldown := 300
		if v, err := strconv.Atoi(c.FormValue("cooldown_seconds")); err == nil && v > 0 {
			cooldown = v
		}

		enableSlack := c.FormValue("enable_slack") == "true"
		enableMSTeams := c.FormValue("enable_msteams") == "true"
		enableGChat := c.FormValue("enable_gchat") == "true"
		enableGenericWebhook := c.FormValue("enable_generic_webhook") == "true"
		enableEmail := c.FormValue("enable_email") == "true"
		emailAddress := strings.TrimSpace(c.FormValue("email_address"))
		metricCPUThreshold, _ := strconv.ParseFloat(c.FormValue("metric_cpu_threshold"), 64)
		metricMemThreshold, _ := strconv.ParseFloat(c.FormValue("metric_mem_threshold"), 64)
		extras, errMsg := parseAlertRuleExtras(c, containerPattern, int64(metricMemThreshold))
		if errMsg != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": errMsg})
		}

		var sameName int64
		db.GormDB.Model(&alerts.AlertRule{}).Where("name = ?", name).Count(&sameName)
		if sameName > 0 {
			return c.JSON(http.StatusConflict, map[string]string{"error": "an alert rule with this name already exists"})
		}

		r := alerts.AlertRule{
			Name: name, ContainerPattern: containerPattern, EventTypes: eventTypes, LogPattern: logPattern,
			Enabled: enabled, CooldownSeconds: cooldown,
			EnableSlack: enableSlack, EnableMSTeams: enableMSTeams, EnableGChat: enableGChat,
			EnableGenericWebhook: enableGenericWebhook, EnableEmail: enableEmail, EmailAddress: emailAddress,
			MetricCPUThreshold: metricCPUThreshold, MetricMemThreshold: int64(metricMemThreshold),
		}
		applyAlertRuleExtras(&r, extras)

		if err := db.GormDB.Create(&r).Error; err != nil {
			log.Printf("[API] Failed to create alert rule %q: %v", name, err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to create rule"})
		}

		token := c.Get("user").(*jwt.Token)
		userClaims := token.Claims.(*UserClaims)
		logAudit(userClaims.ID, userClaims.Username, "CREATE_ALERT_RULE", "Rule:"+name, "Success", "Created alert rule: "+name)

		alertMgr.ReloadRules()
		return c.JSON(http.StatusCreated, map[string]interface{}{"id": r.ID})
	}
}

// handleGETGitopsProjects lists configured GitOps projects, filtered to the
// ones matching the caller's container-visibility patterns unless they're an admin.
func handleGETGitopsProjects() echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims, ok := gitopsCaller(c)
		if !ok {
			return nil
		}

		var projects []db.GitProject
		if err := db.GormDB.Find(&projects).Error; err != nil {
			log.Printf("Failed to fetch GitOps projects: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch projects"})
		}

		if !userClaims.IsAdmin {
			patterns := getAuthorizedPatterns(userClaims.ID)
			var filtered []db.GitProject
			for _, p := range projects {
				if isExcludedContainer(p.Name, "") {
					continue
				}
				authorized := false
				for _, pat := range patterns {
					if pat.MatchString(p.Name) {
						authorized = true
						break
					}
				}
				if authorized {
					filtered = append(filtered, p)
				}
			}
			projects = filtered
		}

		return c.JSON(http.StatusOK, toGitProjectViews(projects))
	}
}

// handlePOSTGitopsProjects registers a new GitOps project (either a Git repo
// or inline compose content), validating the repo URL/branch/compose paths
// against injection and path-traversal before the background poller ever
// touches them.
func handlePOSTGitopsProjects() echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims, ok := gitopsCaller(c)
		if !ok {
			return nil
		}
		if !userClaims.IsAdmin && !userClaims.CanCreateDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Access Denied"})
		}

		var req struct {
			Name             string   `json:"name"`
			SourceType       string   `json:"source_type"`
			ComposeContent   string   `json:"compose_content"`
			RepoURL          string   `json:"repo_url"`
			Branch           string   `json:"branch"`
			ComposePath      string   `json:"compose_path"`
			ComposePaths     []string `json:"compose_paths"`
			Profiles         []string `json:"profiles"`
			AuthType         string   `json:"auth_type"`
			AuthToken        string   `json:"auth_token"`
			PullPolicy       string   `json:"pull_policy"`
			AutoSync         *bool    `json:"auto_sync"`
			AutoHeal         bool     `json:"auto_heal"`
			AutoHealDelayMin int      `json:"auto_heal_delay_min"`
			RequireApproval  bool     `json:"require_approval"`
			TargetNode       string   `json:"target_node"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
		}

		req.Name = strings.TrimSpace(req.Name)
		if req.Name == "" || len(req.Name) > 100 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Project name is required (up to 100 characters)"})
		}
		if !userClaims.IsAdmin && (isExcludedContainer(req.Name, "") || !matchesAuthorizedContainer(userClaims.ID, req.Name)) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Security Restriction: You are not authorized to create a project with this name."})
		}
		if req.AutoHealDelayMin < 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "auto_heal_delay_min must not be negative"})
		}

		authType := strings.ToLower(strings.TrimSpace(req.AuthType))
		if authType == "" {
			if req.AuthToken != "" {
				authType = "token"
			} else {
				authType = "none"
			}
		}
		if authType != "none" && authType != "token" && authType != "ssh" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid auth_type (must be none, token, or ssh)"})
		}

		pullPolicy := strings.ToLower(strings.TrimSpace(req.PullPolicy))
		if pullPolicy != "" && pullPolicy != "missing" && pullPolicy != "always" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid pull_policy (must be empty, missing, or always)"})
		}

		if strings.HasPrefix(req.Branch, "-") || strings.ContainsAny(req.Branch, " \t\r\n") || strings.HasPrefix(req.RepoURL, "-") {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid branch or repo URL"})
		}
		if req.SourceType != "inline" {
			if err := gitops.ValidateRepoURLForAuth(req.RepoURL, authType); err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
			}
		}

		composePaths, err := gitops.ValidateComposePaths(req.ComposePaths)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		if len(composePaths) == 0 && strings.TrimSpace(req.ComposePath) != "" {
			cleanSingle, err := gitops.ValidateComposePath(req.ComposePath)
			if err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
			}
			composePaths = []string{cleanSingle}
		}
		composePathsJSON := ""
		primaryComposePath := req.ComposePath
		if len(composePaths) > 0 {
			b, _ := json.Marshal(composePaths)
			composePathsJSON = string(b)
			primaryComposePath = composePaths[0]
		} else if strings.Contains(req.ComposePath, "..") || strings.HasPrefix(req.ComposePath, "/") {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid Compose path"})
		}

		profiles, err := gitops.ValidateProfiles(req.Profiles)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		profilesJSON := ""
		if len(profiles) > 0 {
			b, _ := json.Marshal(profiles)
			profilesJSON = string(b)
		}

		autoSync := true
		if req.AutoSync != nil {
			autoSync = *req.AutoSync
		}

		project := db.GitProject{
			Name:             req.Name,
			SourceType:       req.SourceType,
			ComposeContent:   req.ComposeContent,
			RepoURL:          req.RepoURL,
			Branch:           req.Branch,
			ComposePath:      primaryComposePath,
			ComposePaths:     composePathsJSON,
			Profiles:         profilesJSON,
			AuthType:         authType,
			AuthToken:        req.AuthToken,
			PullPolicy:       pullPolicy,
			AutoSync:         autoSync,
			AutoHeal:         req.AutoHeal,
			AutoHealDelayMin: req.AutoHealDelayMin,
			RequireApproval:  req.RequireApproval,
			OwnerID:          uint(userClaims.ID),
			LastEditorID:     uint(userClaims.ID),
			TargetNode:       req.TargetNode,
			Status:           "pending",
		}
		if authType != "token" {
			project.AuthToken = ""
		}

		if err := db.GormDB.Create(&project).Error; err != nil {
			log.Printf("Failed to create GitOps project: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to create project"})
		}

		webhookSecret, err := generateGitOps2WebhookSecret()
		if err == nil {
			_ = SetFeatureSecret(fmt.Sprintf("gitops.webhook_secret.%d", project.ID), webhookSecret)
		}

		if authType == "ssh" {
			if pub, privPEM, keyErr := gitops.GenerateDeployKeyPair(); keyErr == nil {
				if secErr := SetFeatureSecret(fmt.Sprintf("gitops.ssh_priv.%d", project.ID), privPEM); secErr == nil {
					project.SSHPublicKey = pub
					db.GormDB.Model(&project).Update("ssh_public_key", pub)
				}
			}
		}

		logAuditCtx(c, userClaims.ID, userClaims.Username, auditActionGitOpsCreate, "GitOps:"+project.Name, "Success", fmt.Sprintf("Created GitOps project %s (%s)", project.Name, project.SourceType))
		view := toGitProjectView(project)
		view.WebhookSecret = webhookSecret
		return c.JSON(http.StatusOK, view)
	}
}

// handlePUTGitopsProjectsId updates a GitOps project's source/deploy config
// and flips its status to "pending" so the next poller tick redeploys it.
func handlePUTGitopsProjectsId() echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims, projectPtr, ok := loadAuthorizedGitOps2Project(c, true)
		if !ok {
			return nil
		}
		project := *projectPtr

		var updateData struct {
			ComposeContent   string   `json:"compose_content"`
			Branch           string   `json:"branch"`
			ComposePath      string   `json:"compose_path"`
			ComposePaths     []string `json:"compose_paths"`
			Profiles         []string `json:"profiles"`
			Name             string   `json:"name"`
			RepoURL          string   `json:"repo_url"`
			AuthType         string   `json:"auth_type"`
			AuthToken        string   `json:"auth_token"`
			ClearAuthToken   bool     `json:"clear_auth_token"`
			PullPolicy       *string  `json:"pull_policy"`
			AutoSync         *bool    `json:"auto_sync"`
			AutoHeal         *bool    `json:"auto_heal"`
			AutoHealDelayMin *int     `json:"auto_heal_delay_min"`
			RequireApproval  *bool    `json:"require_approval"`
			TargetNode       string   `json:"target_node"`
		}
		if err := c.Bind(&updateData); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
		}

		if strings.HasPrefix(updateData.Branch, "-") || strings.ContainsAny(updateData.Branch, " \t\r\n") {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid branch"})
		}

		effectiveAuth := project.AuthType
		if updateData.AuthType != "" {
			effectiveAuth = strings.ToLower(strings.TrimSpace(updateData.AuthType))
			if effectiveAuth != "none" && effectiveAuth != "token" && effectiveAuth != "ssh" {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid auth_type"})
			}
		}

		if updateData.RepoURL != "" {
			if err := gitops.ValidateRepoURLForAuth(updateData.RepoURL, effectiveAuth); err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
			}
		}

		composePaths, err := gitops.ValidateComposePaths(updateData.ComposePaths)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		cleanSingle := ""
		if len(composePaths) == 0 && strings.TrimSpace(updateData.ComposePath) != "" {
			cleaned, err := gitops.ValidateComposePath(updateData.ComposePath)
			if err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
			}
			cleanSingle = cleaned
		}

		profiles, err := gitops.ValidateProfiles(updateData.Profiles)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}

		newName := strings.TrimSpace(updateData.Name)
		if newName == "" {
			newName = project.Name
		} else if !userClaims.IsAdmin && (isExcludedContainer(newName, "") || !matchesAuthorizedContainer(userClaims.ID, newName)) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Security Restriction: You are not authorized to rename this project to the target name."})
		}

		updates := map[string]interface{}{
			"status":         "pending",
			"next_retry_at":  nil,
			"name":           newName,
			"last_editor_id": uint(userClaims.ID),
		}

		if updateData.RepoURL != "" {
			updates["repo_url"] = updateData.RepoURL
		}
		if updateData.AuthType != "" {
			updates["auth_type"] = effectiveAuth
			if effectiveAuth == "ssh" && project.SSHPublicKey == "" {
				if pub, privPEM, keyErr := gitops.GenerateDeployKeyPair(); keyErr == nil {
					if secErr := SetFeatureSecret(fmt.Sprintf("gitops.ssh_priv.%d", project.ID), privPEM); secErr == nil {
						updates["ssh_public_key"] = pub
					}
				}
			}
		}
		switch {
		case project.SourceType == "inline" || updateData.ClearAuthToken || effectiveAuth == "none" || effectiveAuth == "ssh":
			updates["auth_token"] = ""
		case updateData.AuthToken != "":
			updates["auth_token"] = updateData.AuthToken
		}
		if updateData.PullPolicy != nil {
			pp := strings.ToLower(strings.TrimSpace(*updateData.PullPolicy))
			if pp != "" && pp != "missing" && pp != "always" {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid pull_policy"})
			}
			updates["pull_policy"] = pp
		}
		if updateData.AutoSync != nil {
			updates["auto_sync"] = *updateData.AutoSync
		}
		if updateData.AutoHeal != nil {
			updates["auto_heal"] = *updateData.AutoHeal
		}
		if updateData.AutoHealDelayMin != nil {
			if *updateData.AutoHealDelayMin < 0 {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "auto_heal_delay_min must not be negative"})
			}
			updates["auto_heal_delay_min"] = *updateData.AutoHealDelayMin
		}
		if updateData.RequireApproval != nil {
			updates["require_approval"] = *updateData.RequireApproval
		}

		// Always update target_node, even if empty — allows clearing it.
		updates["target_node"] = updateData.TargetNode
		if project.SourceType == "inline" {
			updates["compose_content"] = updateData.ComposeContent
		} else {
			updates["branch"] = updateData.Branch
			if len(composePaths) > 0 {
				b, _ := json.Marshal(composePaths)
				updates["compose_paths"] = string(b)
				updates["compose_path"] = composePaths[0]
			} else if cleanSingle != "" {
				updates["compose_path"] = cleanSingle
				b, _ := json.Marshal([]string{cleanSingle})
				updates["compose_paths"] = string(b)
			}
		}
		if updateData.Profiles != nil {
			b, _ := json.Marshal(profiles)
			updates["profiles"] = string(b)
		}

		if err := db.GormDB.Model(&project).Updates(updates).Error; err != nil {
			log.Printf("Failed to update GitOps project: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to update project"})
		}
		_ = db.GormDB.First(&project, project.ID).Error
		logAuditCtx(c, userClaims.ID, userClaims.Username, auditActionGitOpsUpdate, "GitOps:"+newName, "Success", fmt.Sprintf("Updated GitOps project %d (%s)", project.ID, newName))
		return c.JSON(http.StatusOK, toGitProjectView(project))
	}
}

// handlePOSTGitopsProjectsIdSync manually forces an immediate redeploy by
// marking the project "pending" and triggering a coalesced sync.
func handlePOSTGitopsProjectsIdSync() echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims, projectPtr, ok := loadAuthorizedGitOps2Project(c, true)
		if !ok {
			return nil
		}
		project := *projectPtr

		if err := db.GormDB.Model(&project).Updates(map[string]interface{}{
			"status":        "pending",
			"next_retry_at": nil,
		}).Error; err != nil {
			log.Printf("Failed to trigger sync: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to trigger sync"})
		}
		gitops.TriggerProjectSync(project.ID)
		logAuditCtx(c, userClaims.ID, userClaims.Username, auditActionGitOpsSync, "GitOps:"+project.Name, "Success", fmt.Sprintf("Triggered manual sync for GitOps project %s", project.Name))
		return c.JSON(http.StatusOK, map[string]string{"message": "Sync triggered"})
	}
}

// handleDELETEGitopsProjectsId removes a GitOps project's configuration (its
// deployed containers are left running; only the sync tracking is removed).
func handleDELETEGitopsProjectsId() echo.HandlerFunc {
	return func(c echo.Context) error {
		rawID := c.Param("id")
		if strings.Contains(rawID, "/") || strings.Contains(rawID, "..") {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid project ID"})
		}
		projectID, ok := parseUintParam(rawID)
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Project not found"})
		}
		userClaims, ok := gitopsCaller(c)
		if !ok {
			return nil
		}
		if !userClaims.IsAdmin && !userClaims.CanDeleteDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Access Denied"})
		}
		var project db.GitProject
		if err := db.GormDB.First(&project, projectID).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Project not found"})
		}

		if !userClaims.IsAdmin {
			if isExcludedContainer(project.Name, "") {
				return c.JSON(http.StatusNotFound, map[string]string{"error": "Project not found"})
			}
			if !matchesAuthorizedContainer(userClaims.ID, project.Name) {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Security Restriction: You are not authorized to interact with this project resource."})
			}
		}

		if err := db.GormDB.Delete(&db.GitProject{}, projectID).Error; err != nil {
			log.Printf("Failed to delete GitOps project: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to delete project"})
		}
		_ = DeleteFeatureSetting(fmt.Sprintf("gitops.webhook_secret.%d", projectID))
		_ = DeleteFeatureSetting(fmt.Sprintf("gitops.ssh_priv.%d", projectID))
		_ = DeleteFeatureSetting(fmt.Sprintf("gitops.ssh_known_hosts.%d", projectID))
		_ = db.GormDB.Where("project_id = ?", projectID).Delete(&GitOps2DriftReport{}).Error

		logAuditCtx(c, userClaims.ID, userClaims.Username, auditActionGitOpsDelete, "GitOps:"+project.Name, "Success", fmt.Sprintf("Deleted GitOps project %d (%s)", project.ID, project.Name))
		return c.JSON(http.StatusOK, map[string]string{"status": "deleted"})
	}
}

// handleGETGitopsProjectsIdDeployments returns the deployment history
// (status + logs per sync attempt) for one GitOps project.
func handleGETGitopsProjectsIdDeployments() echo.HandlerFunc {
	return func(c echo.Context) error {
		_, projectPtr, ok := loadAuthorizedGitOps2Project(c, false)
		if !ok {
			return nil
		}

		var deployments []db.GitDeployment
		if err := db.GormDB.Where("project_id = ?", projectPtr.ID).Order("created_at desc").Find(&deployments).Error; err != nil {
			log.Printf("Failed to fetch deployments: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch deployments"})
		}
		return c.JSON(http.StatusOK, deployments)
	}
}

// handlePUTAlertsRulesId updates an existing alert rule's matching criteria,
// thresholds, and notification channels, then reloads the AlertManager.
func handlePUTAlertsRulesId(alertMgr *alerts.AlertManager) echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		if !isValidContainerID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container ID format"})
		}
		ruleID, ok := parseUintParam(id)
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Rule not found"})
		}

		var r alerts.AlertRule
		if err := db.GormDB.First(&r, ruleID).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Rule not found"})
		}

		name := strings.TrimSpace(c.FormValue("name"))
		if name == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "name is required"})
		}

		containerPattern := c.FormValue("container_pattern")
		if containerPattern == "" {
			containerPattern = ".*"
		}
		if _, err := regexp.Compile(containerPattern); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "invalid container_pattern regex: " + err.Error()})
		}

		logPattern := c.FormValue("log_pattern")
		if logPattern != "" {
			if _, err := regexp.Compile(logPattern); err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "invalid log_pattern regex: " + err.Error()})
			}
		}

		eventTypes := c.FormValue("event_types")
		enabled := c.FormValue("enabled") == "true"
		cooldown := 300
		if v, err := strconv.Atoi(c.FormValue("cooldown_seconds")); err == nil && v > 0 {
			cooldown = v
		}

		enableSlack := c.FormValue("enable_slack") == "true"
		enableMSTeams := c.FormValue("enable_msteams") == "true"
		enableGChat := c.FormValue("enable_gchat") == "true"
		enableGenericWebhook := c.FormValue("enable_generic_webhook") == "true"
		enableEmail := c.FormValue("enable_email") == "true"
		emailAddress := strings.TrimSpace(c.FormValue("email_address"))
		metricCPUThreshold, _ := strconv.ParseFloat(c.FormValue("metric_cpu_threshold"), 64)
		metricMemThreshold, _ := strconv.ParseFloat(c.FormValue("metric_mem_threshold"), 64)
		extras, errMsg := parseAlertRuleExtras(c, containerPattern, int64(metricMemThreshold))
		if errMsg != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": errMsg})
		}

		var sameName int64
		db.GormDB.Model(&alerts.AlertRule{}).Where("name = ? AND id <> ?", name, ruleID).Count(&sameName)
		if sameName > 0 {
			return c.JSON(http.StatusConflict, map[string]string{"error": "an alert rule with this name already exists"})
		}

		updates := map[string]interface{}{
			"name":                   name,
			"container_pattern":      containerPattern,
			"event_types":            eventTypes,
			"log_pattern":            logPattern,
			"enabled":                enabled,
			"cooldown_seconds":       cooldown,
			"enable_slack":           enableSlack,
			"enable_ms_teams":        enableMSTeams,
			"enable_g_chat":          enableGChat,
			"enable_generic_webhook": enableGenericWebhook,
			"enable_email":           enableEmail,
			"email_address":          emailAddress,
			"metric_cpu_threshold":   metricCPUThreshold,
			"metric_mem_threshold":   metricMemThreshold,
		}
		for column, value := range extras {
			updates[column] = value
		}
		if err := db.GormDB.Model(&r).Updates(updates).Error; err != nil {
			log.Printf("[API] Failed to update alert rule %s: %v", id, err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to update rule"})
		}

		token := c.Get("user").(*jwt.Token)
		userClaims := token.Claims.(*UserClaims)
		logAudit(userClaims.ID, userClaims.Username, "UPDATE_ALERT_RULE", "Rule:"+name, "Success", "Updated alert rule: "+name)

		alertMgr.ReloadRules()
		return c.NoContent(http.StatusOK)
	}
}

// handleDELETEAlertsRulesId deletes an alert rule.
func handleDELETEAlertsRulesId(alertMgr *alerts.AlertManager) echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		if !isValidContainerID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container ID format"})
		}
		ruleID, ok := parseUintParam(id)
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Rule not found"})
		}
		db.GormDB.Delete(&alerts.AlertRule{}, ruleID)

		token := c.Get("user").(*jwt.Token)
		userClaims := token.Claims.(*UserClaims)
		logAudit(userClaims.ID, userClaims.Username, "DELETE_ALERT_RULE", "Rule:"+id, "Success", "Deleted alert rule ID: "+id)

		alertMgr.ReloadRules()
		return c.NoContent(http.StatusOK)
	}
}

// handlePUTAlertsRulesIdToggle flips an alert rule's enabled/disabled state
// without touching any of its other configuration.
func handlePUTAlertsRulesIdToggle(alertMgr *alerts.AlertManager) echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		if !isValidContainerID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container ID format"})
		}
		enabled := c.FormValue("enabled") != "false"
		var existingRule alerts.AlertRule
		_ = db.GormDB.Select("name").Where("id = ?", id).First(&existingRule).Error
		db.GormDB.Model(&alerts.AlertRule{}).Where("id = ?", id).Update("enabled", enabled)
		uid, uname := auditActorFromContext(c)
		ruleLabel := id
		if existingRule.Name != "" {
			ruleLabel = existingRule.Name
		}
		logAuditCtx(c, uid, uname, auditActionToggleAlertRule, "Rule:"+ruleLabel, "Success", fmt.Sprintf("Toggled alert rule %s (enabled=%t)", ruleLabel, enabled))
		alertMgr.ReloadRules()
		return c.NoContent(http.StatusOK)
	}
}

// handlePOSTAlertsRulesBulkChannels enables/disables notification channels
// (Slack, Teams, GChat, webhook, email) across many alert rules in one call,
// so an admin doesn't have to edit each rule individually.
func handlePOSTAlertsRulesBulkChannels(alertMgr *alerts.AlertManager) echo.HandlerFunc {
	return func(c echo.Context) error {
		var payload struct {
			RuleIDs              []int `json:"rule_ids"`
			EnableSlack          bool  `json:"enable_slack"`
			EnableMSTeams        bool  `json:"enable_msteams"`
			EnableGChat          bool  `json:"enable_gchat"`
			EnableGenericWebhook bool  `json:"enable_generic_webhook"`
			EnableEmail          bool  `json:"enable_email"`
			// The native channels are optional so a client that predates them
			// leaves them as they are instead of switching them off.
			EnableNtfy     *bool `json:"enable_ntfy"`
			EnableTelegram *bool `json:"enable_telegram"`
			EnableDiscord  *bool `json:"enable_discord"`
			EnablePushover *bool `json:"enable_pushover"`
		}
		if err := c.Bind(&payload); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid JSON payload"})
		}
		if len(payload.RuleIDs) == 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "No rules selected"})
		}

		updates := map[string]interface{}{
			"enable_slack":           payload.EnableSlack,
			"enable_ms_teams":        payload.EnableMSTeams,
			"enable_g_chat":          payload.EnableGChat,
			"enable_generic_webhook": payload.EnableGenericWebhook,
			"enable_email":           payload.EnableEmail,
		}
		for column, flag := range map[string]*bool{
			"enable_ntfy": payload.EnableNtfy, "enable_telegram": payload.EnableTelegram,
			"enable_discord": payload.EnableDiscord, "enable_pushover": payload.EnablePushover,
		} {
			if flag != nil {
				updates[column] = *flag
			}
		}
		err := db.GormDB.Model(&alerts.AlertRule{}).
			Where("id IN ?", payload.RuleIDs).
			Updates(updates).Error

		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Database update failed"})
		}

		token := c.Get("user").(*jwt.Token)
		userClaims := token.Claims.(*UserClaims)
		logAudit(userClaims.ID, userClaims.Username, "BULK_UPDATE_CHANNELS", "Rules Updated: "+strconv.Itoa(len(payload.RuleIDs)), "Success", "Bulk updated channels for alerts")

		alertMgr.ReloadRules()
		return c.NoContent(http.StatusOK)
	}
}

// handleDELETEAlertsHistory permanently clears the entire alert history log.
func handleDELETEAlertsHistory() echo.HandlerFunc {
	return func(c echo.Context) error {
		if err := db.GormDB.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&db.AlertHistory{}).Error; err != nil {
			log.Printf("[API] Failed to clear alert history: %v", err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to clear history"})
		}
		// Per-target delivery rows belong to the history rows just removed.
		if err := db.GormDB.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&alerts.AlertDelivery{}).Error; err != nil {
			log.Printf("[API] Failed to clear alert deliveries: %v", err)
		}
		uid, uname := auditActorFromContext(c)
		logAuditCtx(c, uid, uname, auditActionWipeAlertHistory, "AlertHistory", "Success", "Cleared all alert history")
		return c.NoContent(http.StatusOK)
	}
}

// handleGETAlertsHistory returns recent fired-alert records (default 100,
// capped at 500), optionally filtered to a single rule.
func handleGETAlertsHistory() echo.HandlerFunc {
	return func(c echo.Context) error {
		limitStr := c.QueryParam("limit")
		limit := 100
		if v, err := strconv.Atoi(limitStr); err == nil && v > 0 && v <= 500 {
			limit = v
		}
		ruleID := c.QueryParam("rule_id")

		query := db.GormDB.Model(&db.AlertHistory{})
		if ruleID != "" {
			query = query.Where("rule_id = ?", ruleID)
		}

		var history []db.AlertHistory
		query.Order("timestamp DESC").Limit(limit).Find(&history)
		return c.JSON(http.StatusOK, history)
	}
}

// handleGETWsSystemStats streams the host metrics snapshot to the browser
// every 2 seconds over a WebSocket, for the live dashboard charts.
func handleGETWsSystemStats() echo.HandlerFunc {
	return func(c echo.Context) error {
		_, err := authenticateWS(c)
		if err != nil {
			return wsAuthError(c, err)
		}

		ws, err := upgradeLimitedWS(c)
		if err != nil {
			log.Printf("WebSocket upgrade failed: %v", err)
			return nil
		}
		atomic.AddInt64(&activeWSConnections, 1)
		defer func() {
			atomic.AddInt64(&activeWSConnections, -1)
			ws.Close()
		}()

		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				sysStatsMu.RLock()
				data := latestSystemStats
				sysStatsMu.RUnlock()

				if data != nil {
					if err := ws.WriteJSON(data); err != nil {
						return nil
					}
				}
			case <-c.Request().Context().Done():
				return nil
			}
		}
	}
}

// handleGETWsEvents streams live Docker daemon events (container
// start/stop/die/etc.) to the browser, filtering out events for containers
// the caller isn't authorized to see.
func handleGETWsEvents(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims, err := authenticateWS(c)
		if err != nil {
			return wsAuthError(c, err)
		}

		ws, err := upgradeLimitedWS(c)
		if err != nil {
			log.Printf("WebSocket upgrade failed: %v", err)
			return nil
		}
		atomic.AddInt64(&activeWSConnections, 1)
		defer func() {
			atomic.AddInt64(&activeWSConnections, -1)
			ws.Close()
		}()

		ctx, cancel := context.WithCancel(c.Request().Context())
		defer cancel()

		// Nothing is expected from the browser, but reading is what notices a
		// closed connection; without it an idle event stream would never end.
		go func() {
			defer cancel()
			for {
				if _, _, err := ws.ReadMessage(); err != nil {
					return
				}
			}
		}()

		eventsRes := cli.Events(ctx, client.EventsListOptions{})
		messages, errs := eventsRes.Messages, eventsRes.Err

		for {
			select {
			case msg, ok := <-messages:
				if !ok {
					return nil
				}
				// Filter container events or pass all events based on permissions
				if !userClaims.IsAdmin {
					containerName := msg.Actor.Attributes["name"]
					if containerName == "" {
						continue // If name is empty, skip for restricted users
					}
					if isExcludedContainer(containerName, msg.Actor.Attributes["image"]) {
						continue
					}
					patterns := getAuthorizedPatterns(userClaims.ID)
					authorized := false
					for _, p := range patterns {
						if p.MatchString(containerName) {
							authorized = true
							break
						}
					}
					if !authorized {
						continue
					}
				}

				if err := ws.WriteJSON(msg); err != nil {
					return nil
				}
			case <-errs:
				return nil
			case <-ctx.Done():
				return nil
			}
		}
	}
}

// handleGETWsLogsId streams a container's stdout/stderr in real time (Docker
// `follow` mode) over a WebSocket, demultiplexing Docker's 8-byte stream
// framing before forwarding each chunk as a text frame.
func handleGETWsLogsId(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		if !isValidContainerID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container ID format"})
		}

		userClaims, err := authenticateWS(c)
		if err != nil {
			return wsAuthError(c, err)
		}

		if LighthouseMode == "hub" {
			nodeID, containerName, imageName, remote := cluster.FindSpokeContainer(id)
			if remote {
				if inspectContainerExcluded(userClaims.IsAdmin, containerName, imageName) {
					return c.NoContent(http.StatusNotFound)
				}
				if !userClaims.IsAdmin {
					authorized := false
					for _, pattern := range getAuthorizedPatterns(userClaims.ID) {
						if pattern.MatchString(containerName) {
							authorized = true
							break
						}
					}
					if !authorized {
						return c.JSON(http.StatusForbidden, map[string]string{"error": "Access Denied: You do not have permission to view logs for this resource."})
					}
				}

				ws, err := upgradeLimitedWS(c)
				if err != nil {
					log.Printf("WebSocket upgrade failed: %v", err)
					return nil
				}
				defer ws.Close()

				streamID := generateSecureCode()
				cluster.RegisterLogStream(streamID, ws)
				defer cluster.UnregisterLogStream(streamID)
				defer cluster.SendLogStop(nodeID, streamID)

				if err := cluster.SendLogStart(nodeID, streamID, id); err != nil {
					_ = ws.WriteMessage(websocket.TextMessage, []byte("\r\n[LightHouse] Remote spoke is not connected\r\n"))
					return nil
				}

				for {
					if _, _, err := ws.ReadMessage(); err != nil {
						return nil
					}
				}
			}
		}

		container, err := cli.ContainerInspect(c.Request().Context(), id, client.ContainerInspectOptions{})
		if err != nil {
			return c.NoContent(http.StatusNotFound)
		}
		wsLogsImage := ""
		if container.Container.Config != nil {
			wsLogsImage = container.Container.Config.Image
		}
		if inspectContainerExcluded(userClaims.IsAdmin, container.Container.Name, wsLogsImage) {
			return c.NoContent(http.StatusNotFound)
		}
		containerName := strings.TrimPrefix(container.Container.Name, "/")

		if !userClaims.IsAdmin {
			patterns := getAuthorizedPatterns(userClaims.ID)
			authorized := false
			for _, p := range patterns {
				if p.MatchString(containerName) {
					authorized = true
					break
				}
			}
			if !authorized {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Access Denied: You do not have permission to view logs for this resource."})
			}
		}

		ws, err := upgradeLimitedWS(c)
		if err != nil {
			log.Printf("WebSocket upgrade failed: %v", err)
			return nil
		}
		atomic.AddInt64(&activeWSConnections, 1)
		defer func() {
			atomic.AddInt64(&activeWSConnections, -1)
			ws.Close()
		}()

		ctx, cancel := context.WithCancel(c.Request().Context())
		defer cancel()

		go func() {
			defer cancel()
			for {
				if _, _, err := ws.ReadMessage(); err != nil {
					return
				}
			}
		}()

		out, err := cli.ContainerLogs(ctx, id, client.ContainerLogsOptions{
			ShowStdout: true,
			ShowStderr: true,
			Follow:     true,
			Tail:       "100",
			Timestamps: true,
		})
		if err != nil {
			log.Printf("Failed to fetch container logs for WS: %v", err)
			ws.WriteMessage(websocket.TextMessage, []byte("\r\n[LightHouse] Failed to fetch logs\r\n"))
			return nil
		}
		defer out.Close()
		stopClose := context.AfterFunc(ctx, func() { _ = out.Close() })
		defer stopClose()

		writer := &logWebSocketWriter{conn: ws}
		if container.Container.Config != nil && container.Container.Config.Tty {
			_, err = io.Copy(writer, out)
		} else {
			_, err = stdcopy.StdCopy(writer, writer, out)
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("Container log stream error for %s: %v", id, err)
		}
		return nil
	}
}

type logWebSocketWriter struct {
	conn *websocket.Conn
}

// wsMaxInboundBytes caps one message read from a browser; terminal input and
// resize controls are tiny, so anything larger is abuse, not usage.
const wsMaxInboundBytes = 1 << 20

// upgradeLimitedWS upgrades an authenticated request and bounds the size of
// the messages the client may send.
func upgradeLimitedWS(c echo.Context) (*websocket.Conn, error) {
	ws, err := upgradeAuthenticatedWS(c)
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(wsMaxInboundBytes)
	return ws, nil
}

func (writer *logWebSocketWriter) Write(data []byte) (int, error) {
	if err := writer.conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return 0, err
	}
	if err := writer.conn.WriteMessage(websocket.TextMessage, data); err != nil {
		return 0, err
	}
	return len(data), nil
}

// handleGETWsShellId opens an interactive TTY shell session inside a
// container and bridges it to the browser over a WebSocket. Access requires
// shell to be globally enabled (AllowShell), the specific user's can_shell
// flag, and their container-visibility pattern; only a small allow-listed set
// of shell binaries can be requested.
func handleGETWsShellId(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id := c.Param("id")
		if !isValidContainerID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container ID format"})
		}

		userClaims, err := authenticateWS(c)
		if err != nil {
			return wsAuthError(c, err)
		}

		if !AllowShell {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Shell access is disabled on this server."})
		}

		var shellUser db.User
		err = db.GormDB.Preload("Team").Where("id = ? AND is_active = ?", userClaims.ID, true).First(&shellUser).Error
		if err != nil || !(shellUser.CanShell || (shellUser.Team != nil && shellUser.Team.CanShell)) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Shell access is not permitted for this account."})
		}

		shellUsername := userClaims.Username
		if shellUsername == "" {
			shellUsername = shellUser.Username
		}

		if LighthouseMode == "hub" {
			nodeID, containerName, containerImage, remote := cluster.FindSpokeContainer(id)
			if remote {
				if inspectContainerExcluded(userClaims.IsAdmin, containerName, containerImage) {
					return c.NoContent(http.StatusNotFound)
				}
				// A shell inside LightHouse itself is a shell next to the Docker
				// socket, so only admins may open one.
				if !userClaims.IsAdmin && isLightHouseSelfContainer(containerName, containerImage) {
					return c.NoContent(http.StatusNotFound)
				}
				if !userClaims.IsAdmin && !matchesAuthorizedContainer(userClaims.ID, containerName) {
					return c.JSON(http.StatusForbidden, map[string]string{"error": "Access Denied: You do not have permission to view this resource."})
				}
				if !cluster.SpokeSupports(nodeID, "shell") {
					return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Spoke upgrade required for remote shell access"})
				}

				shellCmd := c.QueryParam("shell")
				if shellCmd == "" {
					shellCmd = "/bin/sh"
				}
				allowedShells := map[string]bool{"/bin/sh": true, "/bin/bash": true, "/bin/ash": true}
				if !allowedShells[shellCmd] {
					return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid shell"})
				}

				ws, err := upgradeLimitedWS(c)
				if err != nil {
					log.Printf("WebSocket upgrade failed: %v", err)
					return nil
				}
				defer ws.Close()
				_, cancel := context.WithCancel(context.Background())
				defer cancel()
				execID := generateSecureCode()
				sess := beginShellSession(c, userClaims.ID, shellUsername, id, containerName, nodeID, shellCmd, execID, cancel, func() {
					_ = ws.Close()
				})
				defer sess.Close(c)
				recWS := &shellRecordingWSConn{ws: ws, rec: sess}
				cluster.RegisterExecStream(execID, recWS)
				defer cluster.UnregisterExecStream(execID)
				defer cluster.SendExecStop(nodeID, execID)
				if err := cluster.SendExecStart(nodeID, execID, id, shellCmd); err != nil {
					_ = ws.WriteMessage(websocket.TextMessage, []byte("\r\n[LightHouse] Remote spoke is not connected\r\n"))
					return nil
				}

				for {
					_, input, err := ws.ReadMessage()
					if err != nil {
						return nil
					}
					if cols, rows, isResize := parseShellResizeControl(input); isResize {
						sess.recorder.RecordResize(cols, rows)
						_ = cluster.SendExecResize(nodeID, execID, cols, rows)
						continue
					}
					sess.recorder.RecordInput(input)
					if err := cluster.SendExecInput(nodeID, execID, input); err != nil {
						return nil
					}
				}
			}
		}

		// Verify container exists and get its name
		container, err := cli.ContainerInspect(c.Request().Context(), id, client.ContainerInspectOptions{})
		if err != nil {
			return c.NoContent(http.StatusNotFound)
		}
		shellImage := ""
		if container.Container.Config != nil {
			shellImage = container.Container.Config.Image
		}
		if inspectContainerExcluded(userClaims.IsAdmin, container.Container.Name, shellImage) {
			return c.NoContent(http.StatusNotFound)
		}
		containerName := strings.TrimPrefix(container.Container.Name, "/")
		if !userClaims.IsAdmin && isLightHouseSelfContainer(containerName, shellImage) {
			return c.NoContent(http.StatusNotFound)
		}

		// Regex Access Check
		if !userClaims.IsAdmin {
			patterns := getAuthorizedPatterns(userClaims.ID)
			authorized := false
			for _, p := range patterns {
				if p.MatchString(containerName) {
					authorized = true
					break
				}
			}
			if !authorized {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Access Denied: You do not have permission to view this resource."})
			}
		}

		shellCmd := c.QueryParam("shell")
		if shellCmd == "" {
			shellCmd = "/bin/sh"
		}
		allowedShells := map[string]bool{"/bin/sh": true, "/bin/bash": true, "/bin/ash": true}
		if !allowedShells[shellCmd] {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid shell"})
		}

		ws, err := upgradeLimitedWS(c)
		if err != nil {
			log.Printf("WebSocket upgrade failed: %v", err)
			return nil
		}
		atomic.AddInt64(&activeWSConnections, 1)
		defer func() {
			atomic.AddInt64(&activeWSConnections, -1)
			ws.Close()
		}()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		execConfig := client.ExecCreateOptions{
			AttachStdin:  true,
			AttachStdout: true,
			AttachStderr: true,
			TTY:          true,
			Cmd:          []string{shellCmd},
		}

		// Interactive shells are audited (SHELL) and recorded as asciicast v2;
		// the out-of-band exec detection relies on the SHELL entry to tell them
		// from a docker exec made outside LightHouse.
		sess := beginShellSession(c, userClaims.ID, shellUsername, id, containerName, NodeID, shellCmd, "", cancel, func() {
			_ = ws.Close()
		})
		defer sess.Close(c)

		execResult, err := cli.ExecCreate(ctx, id, execConfig)
		if err != nil {
			log.Printf("Failed to create exec session for container %s: %v", id, err)
			ws.WriteMessage(websocket.TextMessage, []byte("\r\n[LightHouse] Failed to create terminal session. The container may not support this shell.\r\n"))
			return nil
		}

		// Attach exec
		attachResult, err := cli.ExecAttach(ctx, execResult.ID, client.ExecAttachOptions{
			TTY: true,
		})
		if err != nil {
			log.Printf("Failed to attach exec session for container %s: %v", id, err)
			ws.WriteMessage(websocket.TextMessage, []byte("\r\n[LightHouse] Failed to attach to terminal session. Please try again.\r\n"))
			return nil
		}
		defer attachResult.Close()

		errChan := make(chan error, 2)
		go func() {
			for {
				_, msg, err := ws.ReadMessage()
				if err != nil {
					errChan <- err
					return
				}
				if cols, rows, isResize := parseShellResizeControl(msg); isResize {
					sess.recorder.RecordResize(cols, rows)
					resizeCtx, resizeCancel := context.WithTimeout(ctx, 5*time.Second)
					_, _ = cli.ExecResize(resizeCtx, execResult.ID, client.ExecResizeOptions{
						Height: uint(rows),
						Width:  uint(cols),
					})
					resizeCancel()
					continue
				}
				sess.recorder.RecordInput(msg)

				_, err = attachResult.Conn.Write(msg)
				if err != nil {
					errChan <- err
					return
				}
			}
		}()

		go func() {
			buf := make([]byte, 4096)
			var utf8Pending []byte
			for {
				n, err := attachResult.Reader.Read(buf)
				if n > 0 {
					sess.recorder.RecordOutput(buf[:n])
					valid, rest := auditSplitCompleteUTF8(utf8Pending, buf[:n])
					utf8Pending = rest
					if valid != "" {
						err = ws.WriteMessage(websocket.TextMessage, []byte(valid))
						if err != nil {
							errChan <- err
							return
						}
					}
				}
				if err != nil {
					if len(utf8Pending) > 0 {
						_ = ws.WriteMessage(websocket.TextMessage, []byte(strings.ToValidUTF8(string(utf8Pending), "\uFFFD")))
					}
					errChan <- err
					return
				}
			}
		}()

		<-errChan
		return nil
	}
}
