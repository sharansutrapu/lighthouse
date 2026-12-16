package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/require"
)

// tv describes one vulnerability of a synthetic Trivy report.
type tv struct{ ID, Pkg, Ver, Fixed, Sev string }

func trivyJSON(vs ...tv) string {
	var items []string
	for _, v := range vs {
		items = append(items, fmt.Sprintf(`{"VulnerabilityID":%q,"PkgName":%q,"InstalledVersion":%q,"FixedVersion":%q,"Severity":%q,"Title":"t-%s"}`,
			v.ID, v.Pkg, v.Ver, v.Fixed, v.Sev, v.ID))
	}
	return `{"Results":[{"Target":"t","Vulnerabilities":[` + strings.Join(items, ",") + `]}]}`
}

// supplyTestSetup prepares the users and the mocked Docker daemon (containers
// web=nginx:alpine and db=postgres:16, plus the platform container) and resets
// the feature's package-level state.
func supplyTestSetup(t *testing.T) *client.Client {
	t.Helper()
	setupMCPAuthzDB(t)
	_, cli := newMCPDocker(t)
	origMode := LighthouseMode
	LighthouseMode = "standalone"
	origEmit := supplyEmitAlert
	supplyCLI.Store(nil)
	t.Cleanup(func() {
		LighthouseMode = origMode
		supplyEmitAlert = origEmit
		supplyCLI.Store(nil)
	})
	return cli
}

// seedScan stores a scan result of image created age ago.
func supplySeedScan(t *testing.T, image, digest string, age time.Duration, result string) db.ImageScanResult {
	t.Helper()
	row := db.ImageScanResult{Image: image, ImageDigest: digest, Result: result, CreatedAt: time.Now().Add(-age)}
	require.NoError(t, db.GormDB.Create(&row).Error)
	return row
}

// grantScans lets a user run scans.
func grantScans(t *testing.T, userID int) {
	t.Helper()
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", userID).Update("can_run_scans", true).Error)
	patternGeneration.Add(1)
}

// callHandler runs a handler as the given user. The claims are deliberately
// over-privileged: the handlers must trust the database, not the token.
func callHandler(t *testing.T, h echo.HandlerFunc, method, target, body string, userID int, params ...string) *httptest.ResponseRecorder {
	t.Helper()
	e := echo.New()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, target, nil)
	} else {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	}
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	if userID != 0 {
		mockClaimsContext(c, &UserClaims{ID: userID, Username: "u", IsAdmin: true, CanRunScans: true, CanStart: true})
	}
	if len(params) > 0 {
		var names, values []string
		for i := 0; i+1 < len(params); i += 2 {
			names, values = append(names, params[i]), append(values, params[i+1])
		}
		c.SetParamNames(names...)
		c.SetParamValues(values...)
	}
	require.NoError(t, h(c))
	return rec
}

// liveClaims builds the claims a real request would carry: the user's current
// permissions as the session middleware resolves them.
func liveClaims(t *testing.T, userID int) *UserClaims {
	t.Helper()
	claims := &UserClaims{ID: userID, Username: "u"}
	require.NoError(t, refreshClaimsFromDBOpts(claims, false))
	return claims
}

// callHandlerAs runs a handler that trusts the claims it is given (the session
// middleware refreshes them in production), with the user's real permissions.
func callHandlerAs(t *testing.T, h echo.HandlerFunc, method, target string, userID int) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	if userID != 0 {
		mockClaimsContext(c, liveClaims(t, userID))
	}
	require.NoError(t, h(c))
	return rec
}

func decodeBody(t *testing.T, rec *httptest.ResponseRecorder, v interface{}) {
	t.Helper()
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), v), rec.Body.String())
}

// stubAlerts captures the alerts the feature would send.
type stubAlerts struct{ calls []string }

func captureAlerts(t *testing.T) *stubAlerts {
	t.Helper()
	s := &stubAlerts{}
	supplyEmitAlert = func(container, details string) {
		s.calls = append(s.calls, container+"|"+details)
	}
	return s
}

// restrictedTeam creates a team that only sees containers matching pattern. A
// team created without an explicit pattern sees everything (".*"), which would
// silently widen its members' visibility.
func restrictedTeam(t *testing.T, id uint, pattern string) {
	t.Helper()
	require.NoError(t, db.GormDB.Create(&db.Team{ID: id, Name: fmt.Sprintf("team-%d", id), AllowedContainers: pattern}).Error)
}

func suppress(t *testing.T, vulnID, scope, image string, expires time.Duration) scanner.VulnSuppression {
	t.Helper()
	s := scanner.VulnSuppression{VulnID: vulnID, Scope: scope, Image: image, Reason: "because", Owner: "o", ExpiresAt: time.Now().Add(expires), CreatedBy: "t"}
	require.NoError(t, db.GormDB.Create(&s).Error)
	return s
}
