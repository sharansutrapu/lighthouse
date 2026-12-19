package cluster

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"lighthouse/db"
)

// newFleetDB opens an isolated in-memory database with every table the fleet
// code writes to and installs it as db.GormDB for the test. SQLite gets a
// single connection, as in production, so concurrent goroutines see one DB.
func newFleetDB(t testing.TB) *gorm.DB {
	t.Helper()
	name := strings.NewReplacer("/", "_", " ", "_", ":", "_").Replace(t.Name())
	handle, err := gorm.Open(sqlite.Open("file:fleet_"+name+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	sqlDB, err := handle.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, handle.AutoMigrate(&NodeToken{}, &db.Node{}, &db.AuditLog{}, &db.Stat{}, &db.SystemStat{}, &db.ImageScanResult{}))
	previous := db.GormDB
	db.GormDB = handle
	t.Cleanup(func() {
		waitForHubHandlers()
		db.GormDB = previous
		_ = sqlDB.Close()
	})
	return handle
}

// freshHub swaps in an empty Hub (and with it an empty node registry) for the
// test, and clears the process-wide hub state keyed by node id.
func freshHub(t testing.TB) *Hub {
	t.Helper()
	original := GlobalHub
	hub := &Hub{
		Spokes:              make(map[string]WSConn),
		SpokeWriteLocks:     make(map[string]*sync.Mutex),
		SpokeContainers:     make(map[string][]map[string]interface{}),
		SpokeLastSeen:       make(map[string]time.Time),
		SpokeCapabilities:   make(map[string]map[string]bool),
		ExecStreams:         make(map[string]WSConn),
		LogStreams:          make(map[string]WSConn),
		ExecStreamNodes:     make(map[string]string),
		LogStreamNodes:      make(map[string]string),
		PendingRequests:     make(map[string]chan RPCResponse),
		PendingRequestNodes: make(map[string]string),
		CommandResults:      make(map[string]CommandResult),
	}
	GlobalHub = hub
	resetFleetProcessState()
	t.Cleanup(func() {
		waitForHubHandlers()
		GlobalHub = original
		resetFleetProcessState()
	})
	return hub
}

// waitForHubHandlers lets spoke connection handlers finish their disconnect
// bookkeeping before a test restores the global hub and database.
func waitForHubHandlers() {
	done := make(chan struct{})
	go func() {
		hubConnHandlers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

func resetFleetProcessState() {
	defaultAuthLimiter.reset()
	resetLiveStats()
	resetAuditIntake()
	inventory.Lock()
	inventory.hash = map[string]string{}
	inventory.resyncAt = map[string]time.Time{}
	inventory.Unlock()
}

// useUpgrader makes the hub endpoint "upgrade" to ws instead of a real socket.
func useUpgrader(t *testing.T, ws WSConn) {
	t.Helper()
	original := upgraderFunc
	upgraderFunc = func(http.ResponseWriter, *http.Request) (WSConn, error) { return ws, nil }
	t.Cleanup(func() { upgraderFunc = original })
}

// handshake performs one request against the hub endpoint.
func handshake(e *echo.Echo, query, bearer, remoteAddr string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/spoke/connect"+query, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func newHubEcho(shared string) *echo.Echo {
	e := echo.New()
	RegisterHubRoutes(e, shared)
	return e
}

// auditRows returns the audit rows written so far.
func auditRows(t *testing.T) []db.AuditLog {
	t.Helper()
	var rows []db.AuditLog
	require.NoError(t, db.GormDB.Order("id asc").Find(&rows).Error)
	return rows
}
