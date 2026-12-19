package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm/schema"
	"lighthouse/db"
)

// The recording column must not pin a SQLite-only type: "blob" does not exist
// on PostgreSQL and crashed the migration there.
func TestShellRecordingDataColumnIsPortable(t *testing.T) {
	setupAuditTestDB(t)
	require.True(t, db.GormDB.Migrator().HasTable(&ShellRecording{}))
	want := []byte{0x00, 0x01, 0xfe, 0xff}
	require.NoError(t, db.GormDB.Create(&ShellRecording{SessionID: "bin", Encoding: "gzip", Data: want}).Error)
	var got ShellRecording
	require.NoError(t, db.GormDB.First(&got, "session_id = ?", "bin").Error)
	assert.Equal(t, want, got.Data)

	parsed, err := schema.Parse(&ShellRecording{}, &sync.Map{}, schema.NamingStrategy{})
	require.NoError(t, err)
	assert.Equal(t, "bytea", postgres.Dialector{}.DataTypeOf(parsed.LookUpField("Data")))
}

func TestAuditShellRecording_AsciicastInputCapAndUTF8(t *testing.T) {
	t.Run("input is off by default and recorded only when enabled", func(t *testing.T) {
		recOff := newAuditAsciicastRecorder("web", "/bin/sh", 80, 24, false)
		recOff.RecordInput([]byte("SuperSecretPassword!\n"))
		recOff.RecordOutput([]byte("hello "))
		recOff.RecordResize(120, 40)

		gzBytes, totalBytes, truncated, err := recOff.FlushAndCompress()
		require.NoError(t, err)
		assert.Equal(t, int64(6), totalBytes)
		assert.False(t, truncated)

		r, err := gzip.NewReader(bytes.NewReader(gzBytes))
		require.NoError(t, err)
		raw, err := io.ReadAll(r)
		require.NoError(t, err)
		cast := string(raw)
		assert.Contains(t, cast, `"version":2`)
		assert.Contains(t, cast, `,"o","hello "]`)
		assert.Contains(t, cast, `,"r","120x40"]`)
		assert.NotContains(t, cast, "SuperSecretPassword")

		recOn := newAuditAsciicastRecorder("web", "/bin/sh", 80, 24, true)
		recOn.RecordInput([]byte("ls -la\n"))
		gzOn, _, _, err := recOn.FlushAndCompress()
		require.NoError(t, err)
		rOn, err := gzip.NewReader(bytes.NewReader(gzOn))
		require.NoError(t, err)
		rawOn, err := io.ReadAll(rOn)
		require.NoError(t, err)
		assert.Contains(t, string(rawOn), `,"i","ls -la\n"]`)
	})

	t.Run("UTF-8 multi-byte rune split across chunks stays intact", func(t *testing.T) {
		// "🚀" is 4 bytes (F0 9F 9A 80), "€" is 3 bytes (E2 82 AC).
		full := []byte("prefix-🚀-€-suffix")
		rec := newAuditAsciicastRecorder("utf8", "/bin/sh", 80, 24, false)
		// Split right inside the 4-byte emoji and 3-byte euro sign!
		rec.RecordOutput(full[:9])
		rec.RecordOutput(full[9:13])
		rec.RecordOutput(full[13:])

		gzBytes, _, _, err := rec.FlushAndCompress()
		require.NoError(t, err)
		r, err := gzip.NewReader(bytes.NewReader(gzBytes))
		require.NoError(t, err)
		raw, err := io.ReadAll(r)
		require.NoError(t, err)
		cast := string(raw)
		assert.NotContains(t, cast, "\uFFFD")
		assert.Contains(t, cast, "🚀")
		assert.Contains(t, cast, "€")
	})

	t.Run("5 MiB cap marks truncated without exceeding limit", func(t *testing.T) {
		rec := newAuditAsciicastRecorder("big", "/bin/sh", 80, 24, false)
		rec.maxBytes = 1024 // keep unit test fast while exercising exact truncation logic
		chunk := bytes.Repeat([]byte("A"), 300)
		for i := 0; i < 10; i++ {
			rec.RecordOutput(chunk)
		}
		gzBytes, totalBytes, truncated, err := rec.FlushAndCompress()
		require.NoError(t, err)
		assert.True(t, truncated)
		assert.Equal(t, int64(3000), totalBytes)

		r, err := gzip.NewReader(bytes.NewReader(gzBytes))
		require.NoError(t, err)
		raw, err := io.ReadAll(r)
		require.NoError(t, err)
		assert.LessOrEqual(t, len(raw), 1024)
	})
}

func TestAuditShell_ResizeControlFrameAndTerminateFakeWS(t *testing.T) {
	setupAuditTestDB(t)
	admin, staff := seedAuditUsers(t)

	// parseShellResizeControl validation
	cols, rows, ok := parseShellResizeControl([]byte(`{"type":"resize","cols":132,"rows":42}`))
	assert.True(t, ok)
	assert.Equal(t, 132, cols)
	assert.Equal(t, 42, rows)

	_, _, ok = parseShellResizeControl([]byte(`{"type":"resize","cols":0,"rows":24}`))
	assert.False(t, ok)
	_, _, ok = parseShellResizeControl([]byte(`{"type":"resize","cols":80,"rows":24,"extra":1}`))
	assert.False(t, ok)
	_, _, ok = parseShellResizeControl([]byte("ls -la\n"))
	assert.False(t, ok)

	// Fake WebSocket connection backed by httptest + gorilla/websocket
	upgraderTest := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	closedCh := make(chan struct{})
	sessReady := make(chan *shellRecorderSession, 1)

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgraderTest.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		e := echo.New()
		c := e.NewContext(r, httptest.NewRecorder())
		s := beginShellSession(c, int(staff.ID), staff.Username, "cid-1", "web-1", "local", "/bin/sh", "", cancel, func() {
			_ = conn.Close()
		})
		sessReady <- s
		defer func() {
			s.Close(c)
			close(closedCh)
		}()

		s.recorder.RecordOutput([]byte("root@web-1:/# "))
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if cCols, cRows, isResize := parseShellResizeControl(msg); isResize {
				s.recorder.RecordResize(cCols, cRows)
				continue
			}
			s.recorder.RecordInput(msg)
			_ = ctx
		}
	}))
	defer wsSrv.Close()

	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	clientConn, resp, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("loopback dial not permitted: %v", err)
		}
		require.NoError(t, err)
	}
	defer clientConn.Close()

	var sess *shellRecorderSession
	select {
	case sess = <-sessReady:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for shell recorder session")
	}

	// Send resize frame over real WS
	require.NoError(t, clientConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"resize","cols":110,"rows":36}`)))

	e := echo.New()
	callShellAdmin := func(u *db.User, method, target, sid string, h echo.HandlerFunc) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		if sid != "" {
			c.SetParamNames("id")
			c.SetParamValues(sid)
		}
		if u != nil {
			mockUserContext(c, u.ID, u.IsAdmin)
			claimsFromContext(c).Username = u.Username
		}
		require.NoError(t, h(c))
		return rec
	}

	// Non-admin cannot list, terminate, or read cast
	assert.Equal(t, http.StatusForbidden, callShellAdmin(staff, http.MethodGet, "/api/admin/shell-sessions", "", handleGETShellSessions()).Code)
	assert.Equal(t, http.StatusForbidden, callShellAdmin(staff, http.MethodPost, "/api/admin/shell-sessions/"+sess.id+"/terminate", sess.id, handlePOSTShellSessionTerminate()).Code)
	assert.Equal(t, http.StatusForbidden, callShellAdmin(staff, http.MethodGet, "/api/admin/shell-sessions/"+sess.id+"/cast", sess.id, handleGETShellSessionCast()).Code)

	// Admin lists active session
	recList := callShellAdmin(admin, http.MethodGet, "/api/admin/shell-sessions?status=active", "", handleGETShellSessions())
	assert.Equal(t, http.StatusOK, recList.Code)
	assert.Contains(t, recList.Body.String(), sess.id)

	// Admin terminates active session -> closes fake WS
	recTerm := callShellAdmin(admin, http.MethodPost, "/api/admin/shell-sessions/"+sess.id+"/terminate", sess.id, handlePOSTShellSessionTerminate())
	assert.Equal(t, http.StatusOK, recTerm.Code)

	select {
	case <-closedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("expected fake WebSocket shell handler to exit on terminate")
	}

	var stored ShellSession
	require.NoError(t, db.GormDB.Where("id = ?", sess.id).First(&stored).Error)
	assert.Equal(t, shellStatusTerminated, stored.Status)

	// Admin views cast (audited as SHELL_RECORDING_VIEW)
	recCast := callShellAdmin(admin, http.MethodGet, "/api/admin/shell-sessions/"+sess.id+"/cast", sess.id, handleGETShellSessionCast())
	assert.Equal(t, http.StatusOK, recCast.Code)
	assert.Contains(t, recCast.Body.String(), `"version":2`)
	assert.Contains(t, recCast.Body.String(), "root@web-1:/# ")

	for _, act := range []string{auditActionShellOpen, auditActionShellClose, auditActionShellTerminate, auditActionShellRecordingView} {
		var row db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", act).First(&row).Error, act)
		assert.Equal(t, auditCatShell, row.Category)
	}

	// Shell retention prunes old ended sessions but keeps recent/active ones.
	oldSess := ShellSession{
		ID: "old-ended", UserID: staff.ID, Username: staff.Username, ContainerID: "c1",
		ContainerName: "web-1", NodeID: "local", Shell: "/bin/sh",
		StartedAt: time.Now().UTC().AddDate(0, 0, -45), Status: shellStatusEnded,
	}
	require.NoError(t, db.GormDB.Create(&oldSess).Error)
	require.NoError(t, db.GormDB.Create(&ShellRecording{SessionID: "old-ended", Encoding: "gzip", Data: []byte("x")}).Error)

	pruned, err := pruneShellSessionsBefore(time.Now().UTC().AddDate(0, 0, -30))
	require.NoError(t, err)
	assert.Equal(t, int64(1), pruned)
	var rem int64
	db.GormDB.Model(&ShellSession{}).Where("id = ?", "old-ended").Count(&rem)
	assert.Equal(t, int64(0), rem)

	// An old "active" row that no live shell owns (left by a restart) is pruned;
	// one backed by a live shell is not.
	for _, id := range []string{"old-orphan", "old-live"} {
		require.NoError(t, db.GormDB.Create(&ShellSession{
			ID: id, UserID: staff.ID, Username: staff.Username, ContainerName: "web-1", NodeID: "local",
			StartedAt: time.Now().UTC().AddDate(0, 0, -45), Status: shellStatusActive,
		}).Error)
	}
	registerActiveShellSession(&activeShellHandle{id: "old-live"})
	t.Cleanup(func() { unregisterActiveShellSession("old-live") })
	pruned, err = pruneShellSessionsBefore(time.Now().UTC().AddDate(0, 0, -30))
	require.NoError(t, err)
	assert.Equal(t, int64(1), pruned)
	db.GormDB.Model(&ShellSession{}).Where("id = ?", "old-orphan").Count(&rem)
	assert.Equal(t, int64(0), rem)
	db.GormDB.Model(&ShellSession{}).Where("id = ?", "old-live").Count(&rem)
	assert.Equal(t, int64(1), rem)
}

func TestAuditAccessReview_MatrixDiffAndExport(t *testing.T) {
	setupAuditTestDB(t)
	origMode, origNode := LighthouseMode, NodeID
	origStart, origStop, origShell := CanStart, CanStop, AllowShell
	origExcluded := excludedContainerNames
	LighthouseMode, NodeID = "standalone", "local"
	CanStart, CanStop, AllowShell = true, false, true
	excludedContainerNames = []string{"secret-internal"}
	t.Cleanup(func() {
		LighthouseMode, NodeID = origMode, origNode
		CanStart, CanStop, AllowShell = origStart, origStop, origShell
		excludedContainerNames = origExcluded
	})

	// Seed team + users across roles
	team := db.Team{Name: "web-ops", AllowedContainers: "^web-.*", CanStart: true, CanShell: true}
	require.NoError(t, db.GormDB.Create(&team).Error)

	admin := db.User{Username: "rev-admin", Email: "ra@test", IsAdmin: true, IsActive: true, PasswordChanged: true, CanShell: true, AllowedContainers: ".*"}
	require.NoError(t, db.GormDB.Create(&admin).Error)

	teamID := team.ID
	dev := db.User{Username: "rev-dev", Email: "rd@test", IsAdmin: false, IsActive: true, PasswordChanged: true, IsRestrictedAccess: true, AllowedContainers: ".*", TeamID: &teamID, CanStop: true}
	require.NoError(t, db.GormDB.Create(&dev).Error)

	inactive := db.User{Username: "rev-inactive", Email: "ri@test", IsAdmin: false, IsActive: false, PasswordChanged: true, CanStart: true, AllowedContainers: ".*"}
	require.NoError(t, db.GormDB.Create(&inactive).Error)
	// GORM default:true on IsActive requires explicit false update.
	require.NoError(t, db.GormDB.Model(&inactive).Update("is_active", false).Error)

	// PAT tokens (one active, one expired)
	future := time.Now().UTC().Add(24 * time.Hour)
	past := time.Now().UTC().Add(-24 * time.Hour)
	require.NoError(t, db.GormDB.Create(&db.ApiToken{UserID: dev.ID, Name: "ci", Token: "h1", Prefix: "lh_pat_1111", Scopes: "read,write", ExpiresAt: &future}).Error)
	require.NoError(t, db.GormDB.Create(&db.ApiToken{UserID: dev.ID, Name: "old", Token: "h2", Prefix: "lh_pat_2222", Scopes: "read,exec", ExpiresAt: &past}).Error)

	// Login audit entry for last_login_at
	logAudit(int(dev.ID), dev.Username, auditActionLogin, "Auth", "Success", "signed in")

	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Path, "/containers/json") {
			return makeResponse(http.StatusOK, `[
				{"Id":"c1","Names":["/web-api"],"Image":"nginx","State":"running"},
				{"Id":"c2","Names":["/db-main"],"Image":"postgres","State":"running"},
				{"Id":"c3","Names":["/secret-internal"],"Image":"alpine","State":"running"},
				{"Id":"c4","Names":["/lighthouse"],"Image":"lighthouse:latest","State":"running"}
			]`), nil
		}
		return makeResponse(http.StatusOK, `{}`), nil
	})

	e := echo.New()
	callAR := func(u *db.User, method, target string, h echo.HandlerFunc) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		if u != nil {
			mockUserContext(c, u.ID, u.IsAdmin)
			claimsFromContext(c).Username = u.Username
		}
		require.NoError(t, h(c))
		return rec
	}

	// Non-admin denied
	assert.Equal(t, http.StatusUnauthorized, callAR(nil, http.MethodGet, "/api/admin/access-review", handleGETAccessReview(cli)).Code)
	assert.Equal(t, http.StatusForbidden, callAR(&dev, http.MethodGet, "/api/admin/access-review", handleGETAccessReview(cli)).Code)
	assert.Equal(t, http.StatusForbidden, callAR(&dev, http.MethodGet, "/api/admin/access-review/diff", handleGETAccessReviewDiff(cli)).Code)
	assert.Equal(t, http.StatusForbidden, callAR(&dev, http.MethodGet, "/api/admin/access-review/export", handleGETAccessReviewExport(cli)).Code)

	// Admin gets report
	rec := callAR(&admin, http.MethodGet, "/api/admin/access-review", handleGETAccessReview(cli))
	assert.Equal(t, http.StatusOK, rec.Code)
	var rep accessReviewReport
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rep))
	require.Len(t, rep.Users, 3)

	byUser := map[string]accessReviewUserEntry{}
	for _, u := range rep.Users {
		byUser[u.Username] = u
	}

	// Admin sees web-api, db-main, and lighthouse (platform), NOT excluded secret-internal
	assert.True(t, byUser["rev-admin"].IsAdmin)
	assert.True(t, byUser["rev-admin"].ShellPermission)
	assert.Equal(t, 3, byUser["rev-admin"].ResolvedContainerCount)

	// Dev gets CanStart from team + CanShell from team, but CanStop is false because server CanStop=false!
	devEntry := byUser["rev-dev"]
	assert.True(t, devEntry.EffectiveActions["start"])
	assert.False(t, devEntry.EffectiveActions["stop"], "server ALLOW_STOP=false clamps user CanStop")
	assert.True(t, devEntry.ShellPermission)
	assert.Equal(t, "web-ops", devEntry.TeamName)
	require.Len(t, devEntry.ResolvedContainers, 1)
	assert.Equal(t, "web-api", devEntry.ResolvedContainers[0].Name)
	assert.Equal(t, 1, devEntry.PATCount, "expired PATs are excluded")
	assert.Equal(t, []string{"read", "write"}, devEntry.PATScopes)
	assert.NotNil(t, devEntry.LastLoginAt)

	// Inactive user has no effective actions or resolved containers
	assert.False(t, byUser["rev-inactive"].IsActive)
	assert.False(t, byUser["rev-inactive"].EffectiveActions["start"])
	assert.Empty(t, byUser["rev-inactive"].ResolvedContainers)

	// Capture baseline snapshot, mutate permissions + add user, check diff
	recSnap := callAR(&admin, http.MethodPost, "/api/admin/access-review/snapshots", handlePOSTAccessReviewSnapshot(cli))
	assert.Equal(t, http.StatusCreated, recSnap.Code)
	var snapResp struct {
		ID uint `json:"id"`
	}
	require.NoError(t, json.Unmarshal(recSnap.Body.Bytes(), &snapResp))

	// Mutate: give dev CanRestart + widen team pattern to include db-.*, and add new user
	CanRestart = true
	t.Cleanup(func() { CanRestart = false })
	require.NoError(t, db.GormDB.Model(&dev).Update("can_restart", true).Error)
	require.NoError(t, db.GormDB.Model(&team).Update("allowed_containers", "^(web|db)-.*").Error)
	newU := db.User{Username: "rev-new", Email: "rn@test", IsActive: true, PasswordChanged: true}
	require.NoError(t, db.GormDB.Create(&newU).Error)

	recDiff := callAR(&admin, http.MethodGet, "/api/admin/access-review/diff?since=not-a-timestamp", handleGETAccessReviewDiff(cli))
	assert.Equal(t, http.StatusBadRequest, recDiff.Code) // sanity check invalid since

	recDiff = callAR(&admin, http.MethodGet, "/api/admin/access-review/diff", handleGETAccessReviewDiff(cli))
	assert.Equal(t, http.StatusOK, recDiff.Code)
	var diffRes accessReviewDiffResult
	require.NoError(t, json.Unmarshal(recDiff.Body.Bytes(), &diffRes))
	assert.Equal(t, []string{"rev-new"}, diffRes.AddedUsers)
	require.NotEmpty(t, diffRes.ChangedUsers)
	var devDiff *accessReviewUserDiff
	for i := range diffRes.ChangedUsers {
		if diffRes.ChangedUsers[i].Username == "rev-dev" {
			devDiff = &diffRes.ChangedUsers[i]
		}
	}
	require.NotNil(t, devDiff)
	assert.Contains(t, devDiff.GainedPermissions, "restart")
	assert.Contains(t, devDiff.GainedContainers, "db-main")

	// CSV export
	recCSV := callAR(&admin, http.MethodGet, "/api/admin/access-review/export", handleGETAccessReviewExport(cli))
	assert.Equal(t, http.StatusOK, recCSV.Code)
	csvRows, err := csv.NewReader(bytes.NewReader(recCSV.Body.Bytes())).ReadAll()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(csvRows), 4)
	var expAudit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", auditActionAccessReviewExport).First(&expAudit).Error)
}
