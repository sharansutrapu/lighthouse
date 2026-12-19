package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

func TestCov2Core_ContainerReadersRequireAuthentication(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	for name, h := range map[string]echo.HandlerFunc{
		"image scans":   handleGETImagesScans(nil),
		"logs download": handleGETContainersIdLogsDownload(nil),
		"logs":          handleGETContainersIdLogs(nil),
		"logs count":    handleGETContainersIdLogsCount(nil),
	} {
		rec := cov2CoreIDCall(h, http.MethodGet, "/?image=x", "", nil, "id", "abc123")
		assert.Equal(t, http.StatusUnauthorized, rec.Code, name)
		assert.Contains(t, rec.Body.String(), "Authentication required", name)
	}
}

func TestCov2Core_ImageScanLookupFailureIsOpaque(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	cov2CoreFailDB(t, "query", &db.ImageScanResult{})
	rec := cov2CoreIDCall(handleGETImagesScans(nil), http.MethodGet, "/images/scans?image=nginx:1", "", cov2CoreAdminClaims())
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "Failed to query scan results")
	assert.NotContains(t, rec.Body.String(), "injected")
}

func TestCov2Core_ScanRefusesAnInvalidImageReference(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	id := strings.Repeat("e5", 32)
	docker := &covPlatDocker{routes: []covPlatRoute{
		{http.MethodGet, "/containers/" + id + "/json", 200, `{"Id":"` + id + `","Name":"/odd","Config":{"Image":"-evil --flag"}}`},
	}}
	rec := cov2CoreIDCall(handlePOSTContainersIdScan(docker.client(t)), http.MethodPost, "/", "", cov2CoreAdminClaims(), "id", id)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "Invalid image reference")
	assert.Zero(t, covPlatAuditCount(t, "SCAN"), "nothing was started or audited")
}

func TestCov2Core_StatsHistoryRespectExclusionsAndPatterns(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	prevExcluded := excludedContainerNames
	t.Cleanup(func() { excludedContainerNames = prevExcluded; patternGeneration.Add(1) })
	excludedContainerNames = []string{"secret-db"}
	require.NoError(t, db.GormDB.Create(&db.User{ID: 81, Username: "webonly", Email: "w@x.test", IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^web$"}).Error)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", 81).Updates(map[string]interface{}{"is_restricted_access": true, "allowed_containers": "^web$"}).Error)
	patternGeneration.Add(1)
	user := &UserClaims{ID: 81, Username: "webonly"}

	webID, hiddenID := strings.Repeat("f6", 32), strings.Repeat("a7", 32)
	docker := &covPlatDocker{routes: []covPlatRoute{
		{http.MethodGet, "/containers/" + webID + "/json", 200, `{"Name":"/web","Config":{"Image":"nginx"}}`},
		{http.MethodGet, "/containers/" + hiddenID + "/json", 200, `{"Id":"` + hiddenID + `","Name":"/secret-db","Config":{"Image":"postgres"}}`},
		{http.MethodGet, "/containers/" + webID + "/stats", 200, "{\"read\":\"t1\"}\n{\"read\":\"t2\"}\n"},
	}}
	cli := docker.client(t)

	for name, h := range map[string]echo.HandlerFunc{
		"stats":     handleGETContainersIdStats(cli),
		"stats-now": handleGETContainersIdStatsNow(cli),
		"history":   handleGETContainersIdHistory(cli),
	} {
		rec := cov2CoreIDCall(h, http.MethodGet, "/", "", user, "id", hiddenID)
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s: an operator-excluded container looks absent", name)
		assert.NotContains(t, rec.Body.String(), "secret-db", name)

		rec = cov2CoreIDCall(h, http.MethodGet, "/", "", user, "id", webID)
		assert.Equal(t, http.StatusOK, rec.Code, "%s: an authorised container is served: %s", name, rec.Body.String())
	}

	rec := cov2CoreIDCall(handleGETContainersIdStats(cli), http.MethodGet, "/", "", user, "id", webID)
	assert.Contains(t, rec.Body.String(), `"t1"`)
	assert.Contains(t, rec.Body.String(), `"t2"`, "every sample of the stream is forwarded")
	assert.Equal(t, echo.MIMEApplicationJSON, strings.Split(rec.Header().Get(echo.HeaderContentType), ";")[0])
}

// ---- /ws/events ----

func TestCov2Core_WsEventsFiltersForRestrictedUsersAndEndsWithTheStream(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	require.NoError(t, db.GormDB.Create(&db.User{ID: 82, Username: "evuser", Email: "ev@x.test", IsActive: true, IsRestrictedAccess: true, AllowedContainers: "^web.*$", PasswordVersion: 1, PasswordChanged: true}).Error)
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", 82).Updates(map[string]interface{}{"is_restricted_access": true, "allowed_containers": "^web.*$", "password_changed": true, "password_version": 1}).Error)
	patternGeneration.Add(1)
	token := issueTestAccessToken(t, &UserClaims{ID: 82, PasswordVersion: 1, PasswordChanged: true})

	prevExcluded := excludedContainerNames
	prevCheck := upgrader.CheckOrigin
	t.Cleanup(func() {
		excludedContainerNames = prevExcluded
		upgrader.CheckOrigin = prevCheck
		patternGeneration.Add(1)
	})
	excludedContainerNames = []string{"web-hidden"}
	upgrader.CheckOrigin = func(*http.Request) bool { return true }

	// nameless, operator-excluded and unauthorised events are dropped; only the
	// last one is delivered, after which the daemon closes the stream.
	mockT := eventsStreamRoundTripper(
		`{"Type":"container","Action":"start","Actor":{"ID":"c0","Attributes":{}}}`,
		dockerEventJSON("web-hidden"),
		dockerEventJSON("db-main"),
		dockerEventJSON("web-ok"),
	)
	cli, err := client.NewClientWithOpts(client.WithHTTPClient(&http.Client{Transport: mockT}), client.WithVersion("1.41"))
	require.NoError(t, err)

	e := echo.New()
	e.GET("/ws/events", handleGETWsEvents(cli))
	srv := httptest.NewServer(e)
	defer srv.Close()
	conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/ws/events", wsBearerHeader(token))
	if resp != nil {
		defer resp.Body.Close()
	}
	require.NoError(t, err)
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var first map[string]interface{}
	require.NoError(t, conn.ReadJSON(&first))
	attrs := first["Actor"].(map[string]interface{})["Attributes"].(map[string]interface{})
	assert.Equal(t, "web-ok", attrs["name"], "nothing the user may not see was delivered before it")

	// The stream ended on the daemon side, so the server closes the socket.
	var next map[string]interface{}
	assert.Error(t, conn.ReadJSON(&next))
}
