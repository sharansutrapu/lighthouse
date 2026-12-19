package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

// ------------------------------------------------------------------ forwarding

// cov2OpsAuditHooks lets the forwarder reach loopback servers and restores the
// SSRF switches afterwards.
func cov2OpsAuditHooks(t *testing.T, skipSSRF bool) {
	t.Helper()
	prevSkip, prevLookup := auditSkipSSRFCheck, auditLookupHost
	auditSkipSSRFCheck = skipSSRF
	t.Cleanup(func() { auditSkipSSRFCheck, auditLookupHost = prevSkip, prevLookup })
}

func cov2OpsAuditLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

func TestCov2OpsAuditSafeIPAndHosts(t *testing.T) {
	cov2OpsAuditHooks(t, false)
	assert.False(t, isAuditSafeIP(nil))
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.1", "100.64.0.1", "198.18.0.1", "192.0.0.5", "240.0.0.1", "::1", "fe80::1", "fc00::1"} {
		assert.False(t, isAuditSafeIP(net.ParseIP(ip)), ip)
	}
	for _, ip := range []string{"8.8.8.8", "93.184.216.34", "2606:4700::1111"} {
		assert.True(t, isAuditSafeIP(net.ParseIP(ip)), ip)
	}

	assert.False(t, isAuditAllowedHost(""))
	assert.False(t, isAuditAllowedHost("169.254.169.254"))
	assert.False(t, isAuditAllowedHost("Metadata.Google.Internal"))
	assert.False(t, isAuditAllowedHost("127.0.0.1"))
	assert.True(t, isAuditAllowedHost("8.8.8.8"))

	lookup := func(addrs []string, err error) {
		auditLookupHost = func(string) ([]string, error) { return addrs, err }
	}
	lookup([]string{"8.8.8.8", "93.184.216.34"}, nil)
	assert.True(t, isAuditAllowedHost("logs.example.com"))
	lookup([]string{"8.8.8.8", "10.0.0.5"}, nil)
	assert.False(t, isAuditAllowedHost("rebind.example.com"), "one private address is enough to refuse the host")
	lookup([]string{"not-an-ip"}, nil)
	assert.False(t, isAuditAllowedHost("odd.example.com"))
	lookup(nil, nil)
	assert.False(t, isAuditAllowedHost("empty.example.com"))
	lookup(nil, errors.New("no such host"))
	assert.False(t, isAuditAllowedHost("gone.example.com"))

	// Webhook URLs: scheme and host are both checked.
	lookup([]string{"8.8.8.8"}, nil)
	assert.True(t, isAuditAllowedWebhookURL(" https://logs.example.com/hook "))
	assert.True(t, isAuditAllowedWebhookURL("http://logs.example.com:8080/hook"))
	for _, bad := range []string{"ftp://logs.example.com/x", "file:///etc/passwd", "http://127.0.0.1/x", "http://[::1]/x", "http://%zz", "http://a b", "logs.example.com", "https://"} {
		assert.False(t, isAuditAllowedWebhookURL(bad), bad)
	}

	cov2OpsAuditHooks(t, true)
	assert.True(t, isAuditAllowedHost("127.0.0.1"), "tests may switch the policy off")
}

func TestCov2OpsAuditSyslogAddrValidation(t *testing.T) {
	cov2OpsAuditHooks(t, false)
	auditLookupHost = func(string) ([]string, error) { return []string{"8.8.8.8"}, nil }

	for _, tc := range []struct {
		in, network, target string
	}{
		{"logs.example.com:514", "udp", "logs.example.com:514"},
		{"UDP://logs.example.com:514", "udp", "logs.example.com:514"},
		{" tcp://logs.example.com:6514 ", "tcp", "logs.example.com:6514"},
		{"8.8.8.8:1514", "udp", "8.8.8.8:1514"},
	} {
		network, target, err := validateAuditSyslogAddr(tc.in)
		require.NoError(t, err, tc.in)
		assert.Equal(t, tc.network, network)
		assert.Equal(t, tc.target, target)
	}
	for _, bad := range []string{"", "logs.example.com", "logs.example.com:", ":514", "tcp://", "127.0.0.1:514", "tcp://10.0.0.1:514"} {
		_, _, err := validateAuditSyslogAddr(bad)
		assert.Error(t, err, bad)
	}
}

func TestCov2OpsAuditDialPolicy(t *testing.T) {
	cov2OpsAuditHooks(t, false)

	_, err := auditSafeDialContext(context.Background(), "tcp", "no-port-here")
	assert.Error(t, err)
	_, err = auditSafeDialContext(context.Background(), "tcp", "127.0.0.1:80")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blocked SSRF target 127.0.0.1")
	_, err = auditSafeDialContext(context.Background(), "tcp", "[::1]:80")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blocked SSRF target")
	_, err = auditSafeDialContext(context.Background(), "tcp", "bad host:80")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dns lookup failed for bad host")
	_, err = auditSafeDialContext(context.Background(), "tcp", "localhost:1")
	require.Error(t, err, "a name that resolves to loopback is blocked after resolution")
	assert.Contains(t, err.Error(), "blocked SSRF target")

	// With the policy off a local listener can be dialled.
	auditSkipSSRFCheck = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	conn, err := auditSafeDialContext(context.Background(), "tcp", ln.Addr().String())
	require.NoError(t, err)
	require.NoError(t, conn.Close())
}

func TestCov2OpsAuditWebhook(t *testing.T) {
	cov2OpsAuditHooks(t, false)
	entry := db.AuditLog{Username: "alice", Action: "LOGIN", Resource: "auth", Status: "Success", Message: "ok", Timestamp: time.Now()}

	err := sendAuditWebhook("http://127.0.0.1:9/hook", entry)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blocked by SSRF policy")

	cov2OpsAuditHooks(t, true)
	var mu sync.Mutex
	var gotBody []byte
	var gotHeaders http.Header
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBody, gotHeaders = body, r.Header.Clone()
		code := status
		mu.Unlock()
		w.WriteHeader(code)
	}))
	defer srv.Close()

	require.NoError(t, sendAuditWebhook(srv.URL, entry))
	mu.Lock()
	var payload map[string]interface{}
	require.NoError(t, json.Unmarshal(gotBody, &payload))
	assert.Equal(t, "LOGIN", payload["action"])
	assert.Equal(t, "alice", payload["username"])
	assert.Equal(t, "application/json", gotHeaders.Get("Content-Type"))
	assert.Equal(t, "LightHouse-Audit/2.0", gotHeaders.Get("User-Agent"))
	status = http.StatusInternalServerError
	mu.Unlock()

	err = sendAuditWebhook(srv.URL, entry)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 500")

	srv.Close()
	assert.Error(t, sendAuditWebhook(srv.URL, entry), "an unreachable receiver is an error, not a hang")
}

func TestCov2OpsAuditSyslogFormatting(t *testing.T) {
	ts := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	msg := formatRFC5424Syslog(db.AuditLog{
		Username: "alice", ActorType: "user", Category: "auth", Action: "LOGIN", Resource: "auth", Status: "Success",
		RequestID: "r1", Message: "line one\nline\rtwo", Timestamp: ts,
	})
	assert.True(t, strings.HasPrefix(msg, "<134>1 2026-03-04T05:06:07Z "), msg)
	assert.Contains(t, msg, " lighthouse - LOGIN - actor=alice(user) category=auth resource=auth status=Success req=r1 msg=line one line two")
	assert.NotContains(t, msg, "\n")
	assert.NotContains(t, msg, "\r")

	for _, status := range []string{"Failed", "ERROR", "forbidden", "Denied"} {
		assert.True(t, strings.HasPrefix(formatRFC5424Syslog(db.AuditLog{Status: status, Timestamp: ts}), "<132>1 "), status)
	}

	// The message id is a printable-ASCII token; an empty action is "-".
	msg = formatRFC5424Syslog(db.AuditLog{Action: "café login", Timestamp: ts})
	assert.Contains(t, msg, " lighthouse - caf__login - ")
	msg = formatRFC5424Syslog(db.AuditLog{Timestamp: ts})
	assert.Contains(t, msg, " lighthouse - - - ")

	// A zero timestamp is replaced by the current time.
	msg = formatRFC5424Syslog(db.AuditLog{Action: "X"})
	assert.NotContains(t, msg, "0001-01-01")
}

func TestCov2OpsAuditSyslogDelivery(t *testing.T) {
	cov2OpsAuditHooks(t, true)
	entry := db.AuditLog{Username: "bob", ActorType: "user", Category: "stack", Action: "STACK_UP", Resource: "Stack:shop", Status: "Failed", Message: "boom", Timestamp: time.Now()}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()
	require.NoError(t, sendAuditSyslog("udp://"+pc.LocalAddr().String(), entry))
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(3*time.Second)))
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	line := string(buf[:n])
	assert.True(t, strings.HasPrefix(line, "<132>1 "), line)
	assert.Contains(t, line, "actor=bob(user)")
	assert.True(t, strings.HasSuffix(line, "\n"))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	received := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		data, _ := io.ReadAll(c)
		received <- string(data)
	}()
	require.NoError(t, sendAuditSyslog("tcp://"+ln.Addr().String(), entry))
	select {
	case got := <-received:
		assert.Contains(t, got, "STACK_UP")
	case <-time.After(3 * time.Second):
		t.Fatal("no syslog line over TCP")
	}

	assert.Error(t, sendAuditSyslog("not an address", entry))
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := closed.Addr().String()
	require.NoError(t, closed.Close())
	assert.Error(t, sendAuditSyslog("tcp://"+addr, entry), "a refused connection is an error")
}

func TestCov2OpsAuditForwardEntryEndToEnd(t *testing.T) {
	setupMCPAuthzDB(t)
	cov2OpsAuditHooks(t, true)
	logs := cov2OpsAuditLog(t)

	hits := make(chan map[string]interface{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&m)
		hits <- m
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()

	require.NoError(t, SetFeatureSecret(settingAuditWebhookURL, srv.URL))
	require.NoError(t, SetFeatureSetting(settingAuditSyslogAddr, "  "+pc.LocalAddr().String()+"  "))
	forwardAuditEntry(db.AuditLog{Username: "carol", Action: "SETTINGS_CHANGE", Status: "Success", Timestamp: time.Now()})
	select {
	case m := <-hits:
		assert.Equal(t, "SETTINGS_CHANGE", m["action"])
	case <-time.After(3 * time.Second):
		t.Fatal("webhook was not called")
	}
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(3*time.Second)))
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	assert.Contains(t, string(buf[:n]), "SETTINGS_CHANGE")
	assert.NotContains(t, logs.String(), "forward failed")

	// Failures are logged, never propagated.
	require.NoError(t, SetFeatureSecret(settingAuditWebhookURL, "ftp://nope"))
	require.NoError(t, SetFeatureSetting(settingAuditSyslogAddr, "nonsense"))
	forwardAuditEntry(db.AuditLog{Action: "X"})
	assert.Contains(t, logs.String(), "webhook forward failed")
	assert.Contains(t, logs.String(), "syslog forward failed")

	// Nothing configured: nothing is sent.
	require.NoError(t, SetFeatureSecret(settingAuditWebhookURL, ""))
	require.NoError(t, SetFeatureSetting(settingAuditSyslogAddr, ""))
	before := logs.Len()
	forwardAuditEntry(db.AuditLog{Action: "Y"})
	assert.Equal(t, before, logs.Len())

	// Without a database the entry is dropped before any lookup.
	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })
	forwardAuditEntry(db.AuditLog{Action: "Z"})
	enqueueAuditForward(db.AuditLog{Action: "Z"})
	assert.Empty(t, auditForwardCh, "nothing is queued without a database")
}

func TestCov2OpsAuditForwardWorkerStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { runAuditForwardWorker(ctx, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the worker ignored cancellation")
	}
	loopDone := make(chan struct{})
	go func() { runAuditForwardLoop(ctx); close(loopDone) }()
	select {
	case <-loopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("the loop ignored cancellation")
	}
}

// ------------------------------------------------------------------ retention

func TestCov2OpsAuditRetentionSettings(t *testing.T) {
	setupMCPAuthzDB(t)
	assert.Equal(t, defaultAuditRetentionDays, getAuditRetentionDays())
	assert.Equal(t, defaultShellRetentionDays, getShellRetentionDays())
	require.NoError(t, SetFeatureSetting(settingAuditRetentionDays, "-5"))
	require.NoError(t, SetFeatureSetting(settingShellRetentionDays, "-1"))
	assert.Equal(t, defaultAuditRetentionDays, getAuditRetentionDays(), "a negative value falls back to the default")
	assert.Equal(t, defaultShellRetentionDays, getShellRetentionDays())
	require.NoError(t, SetFeatureSetting(settingAuditRetentionDays, "0"))
	assert.Equal(t, 0, getAuditRetentionDays(), "zero keeps everything")
	require.NoError(t, SetFeatureSetting(settingAuditRetentionDays, "30"))
	assert.Equal(t, 30, getAuditRetentionDays())
}

func TestCov2OpsAuditPruneNowAndWorker(t *testing.T) {
	setupMCPAuthzDB(t)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	mk := func(age time.Duration) {
		require.NoError(t, db.GormDB.Create(&db.AuditLog{Action: "A", Status: "Success", Timestamp: now.Add(-age)}).Error)
	}
	mk(60 * 24 * time.Hour)
	mk(24 * time.Hour)
	require.NoError(t, db.GormDB.Create(&ShellSession{ID: "old", StartedAt: now.AddDate(0, 0, -40)}).Error)
	require.NoError(t, db.GormDB.Create(&ShellSession{ID: "new", StartedAt: now.AddDate(0, 0, -1)}).Error)
	require.NoError(t, db.GormDB.Create(&ShellRecording{SessionID: "old", Encoding: "gzip", Data: []byte("x")}).Error)

	// Retention of zero days disables pruning for that table.
	require.NoError(t, SetFeatureSetting(settingAuditRetentionDays, "0"))
	require.NoError(t, SetFeatureSetting(settingShellRetentionDays, "0"))
	pruneAuditAndShellNow(now)
	var n int64
	db.GormDB.Model(&db.AuditLog{}).Count(&n)
	assert.EqualValues(t, 2, n)
	db.GormDB.Model(&ShellSession{}).Count(&n)
	assert.EqualValues(t, 2, n)

	require.NoError(t, SetFeatureSetting(settingAuditRetentionDays, "30"))
	require.NoError(t, SetFeatureSetting(settingShellRetentionDays, "30"))
	pruneAuditAndShellNow(now)
	var actions []db.AuditLog
	require.NoError(t, db.GormDB.Find(&actions).Error)
	require.Len(t, actions, 1)
	assert.True(t, actions[0].Timestamp.After(now.Add(-48*time.Hour)))
	var ids []string
	require.NoError(t, db.GormDB.Model(&ShellSession{}).Pluck("id", &ids).Error)
	assert.Equal(t, []string{"new"}, ids)
	db.GormDB.Model(&ShellRecording{}).Count(&n)
	assert.Zero(t, n, "recordings go with their sessions")

	// The worker runs one prune after its start delay, then stops on cancel.
	prevDelay := auditRetentionStartDelay
	auditRetentionStartDelay = time.Millisecond
	t.Cleanup(func() { auditRetentionStartDelay = prevDelay })
	mk(500 * 24 * time.Hour)
	require.NoError(t, SetFeatureSetting(settingAuditRetentionDays, "400"))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { runAuditRetentionWorker(ctx, nil); close(done) }()
	require.Eventually(t, func() bool {
		var c int64
		db.GormDB.Model(&db.AuditLog{}).Where("timestamp < ?", now.AddDate(0, 0, -400)).Count(&c)
		return c == 0
	}, 5*time.Second, 5*time.Millisecond, "the worker pruned the expired rows")
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the retention worker did not stop")
	}

	// Cancelled before the start delay: returns without pruning.
	auditRetentionStartDelay = time.Hour
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	runAuditRetentionWorker(cancelled, nil)
}

func TestCov2OpsAuditPruneEdgesAndFailures(t *testing.T) {
	setupMCPAuthzDB(t)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	// Nothing older than the cutoff: nothing deleted, no checkpoint written.
	require.NoError(t, db.GormDB.Create(&db.AuditLog{Action: "A", Status: "Success", Timestamp: now}).Error)
	deleted, err := pruneAuditLogsBefore(now.Add(-time.Hour))
	require.NoError(t, err)
	assert.Zero(t, deleted)

	// Shell sessions that are still live are never pruned, however old.
	require.NoError(t, db.GormDB.Create(&ShellSession{ID: "live-1", StartedAt: now.AddDate(0, 0, -90)}).Error)
	activeShellRegistry.Lock()
	activeShellRegistry.sessions["live-1"] = &activeShellHandle{id: "live-1"}
	activeShellRegistry.Unlock()
	t.Cleanup(func() {
		activeShellRegistry.Lock()
		delete(activeShellRegistry.sessions, "live-1")
		activeShellRegistry.Unlock()
	})
	removed, err := pruneShellSessionsBefore(now)
	require.NoError(t, err)
	assert.Zero(t, removed)
	var n int64
	db.GormDB.Model(&ShellSession{}).Count(&n)
	assert.EqualValues(t, 1, n)

	// Many dead sessions are removed in chunks.
	for i := 0; i < 450; i++ {
		require.NoError(t, db.GormDB.Create(&ShellSession{ID: "dead-" + strconv.Itoa(i), StartedAt: now.AddDate(0, 0, -90)}).Error)
	}
	removed, err = pruneShellSessionsBefore(now)
	require.NoError(t, err)
	assert.EqualValues(t, 450, removed)

	// Database failures are reported and never panic.
	require.NoError(t, db.GormDB.Migrator().DropTable(&ShellSession{}))
	_, err = pruneShellSessionsBefore(now)
	assert.Error(t, err)
	require.NoError(t, db.GormDB.Migrator().DropTable(&db.AuditLog{}))
	_, err = pruneAuditLogsBefore(now)
	assert.Error(t, err)
	logs := cov2OpsAuditLog(t)
	require.NoError(t, SetFeatureSetting(settingAuditRetentionDays, "30"))
	require.NoError(t, SetFeatureSetting(settingShellRetentionDays, "30"))
	pruneAuditAndShellNow(now)
	assert.Contains(t, logs.String(), "retention prune failed")
	assert.Contains(t, logs.String(), "shell retention prune failed")

	// No database: no-ops.
	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })
	pruneAuditAndShellNow(now)
	deleted, err = pruneAuditLogsBefore(now)
	assert.NoError(t, err)
	assert.Zero(t, deleted)
	removed, err = pruneShellSessionsBefore(now)
	assert.NoError(t, err)
	assert.Zero(t, removed)
}

// --------------------------------------------------------------- access review

func TestCov2OpsAuditAccessReviewSnapshots(t *testing.T) {
	setupMCPAuthzDB(t)
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	snapshots := func() []AccessReviewSnapshot {
		var rows []AccessReviewSnapshot
		require.NoError(t, db.GormDB.Order("id").Find(&rows).Error)
		return rows
	}

	// First run: no snapshot yet, so a weekly one is taken.
	maybeCaptureWeeklyAccessReviewSnapshot(ctx, nil, now)
	rows := snapshots()
	require.Len(t, rows, 1)
	assert.Equal(t, "weekly", rows[0].Trigger)
	assert.True(t, rows[0].CreatedAt.Equal(now))
	var users []accessReviewUserEntry
	require.NoError(t, json.Unmarshal([]byte(rows[0].Summary), &users))
	assert.Len(t, users, 10, "every account is in the review")

	// Inside the weekly period nothing new is taken; after it, one is.
	maybeCaptureWeeklyAccessReviewSnapshot(ctx, nil, now.Add(accessReviewWeeklyPeriod-time.Minute))
	assert.Len(t, snapshots(), 1)
	maybeCaptureWeeklyAccessReviewSnapshot(ctx, nil, now.Add(accessReviewWeeklyPeriod))
	assert.Len(t, snapshots(), 2)

	// Only the newest snapshots are kept.
	pruneAccessReviewSnapshots(0)
	assert.Len(t, snapshots(), 2, "a keep below one is ignored")
	pruneAccessReviewSnapshots(1)
	rows = snapshots()
	require.Len(t, rows, 1)
	assert.True(t, rows[0].CreatedAt.Equal(now.Add(accessReviewWeeklyPeriod)), "the newest survives")
	pruneAccessReviewSnapshots(5)
	assert.Len(t, snapshots(), 1)

	// A failing store is logged and leaves things as they were.
	logs := cov2OpsAuditLog(t)
	require.NoError(t, db.GormDB.Migrator().DropTable(&AccessReviewSnapshot{}))
	pruneAccessReviewSnapshots(1)
	_, err := captureAccessReviewSnapshot(ctx, nil, "manual", now)
	assert.Error(t, err)
	maybeCaptureWeeklyAccessReviewSnapshot(ctx, nil, now)
	assert.Contains(t, logs.String(), "weekly access review snapshot failed")

	// No database.
	prev := db.GormDB
	db.GormDB = nil
	t.Cleanup(func() { db.GormDB = prev })
	maybeCaptureWeeklyAccessReviewSnapshot(ctx, nil, now)
	pruneAccessReviewSnapshots(1)
	_, err = buildAccessReviewReport(ctx, nil)
	assert.EqualError(t, err, "database not initialized")
}

func TestCov2OpsAuditAccessReviewWorker(t *testing.T) {
	setupMCPAuthzDB(t)
	prevDelay := accessReviewStartDelay
	accessReviewStartDelay = time.Millisecond
	t.Cleanup(func() { accessReviewStartDelay = prevDelay })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { runAccessReviewWorker(ctx, nil); close(done) }()
	require.Eventually(t, func() bool {
		var n int64
		db.GormDB.Model(&AccessReviewSnapshot{}).Count(&n)
		return n == 1
	}, 5*time.Second, 5*time.Millisecond, "the worker takes the first weekly snapshot")
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the access review worker did not stop")
	}

	accessReviewStartDelay = time.Hour
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	runAccessReviewWorker(cancelled, nil)
}

func TestCov2OpsAuditAccessReviewReport(t *testing.T) {
	setupMCPAuthzDB(t)
	fleetTestHub(t)
	prevMode := LighthouseMode
	LighthouseMode = "hub"
	t.Cleanup(func() { LighthouseMode = prevMode })
	prevNode := NodeID
	NodeID = "hub-1"
	t.Cleanup(func() { NodeID = prevNode })

	// Extra accounts: unrestricted, restricted with no patterns at all, and
	// restricted with only separators.
	extra := []db.User{
		{ID: 21, Username: "open", Email: "open@t", IsActive: true},
		{ID: 22, Username: "nothing", Email: "nothing@t", IsActive: true, IsRestrictedAccess: true},
		{ID: 23, Username: "commas", Email: "commas@t", IsActive: true, IsRestrictedAccess: true, AllowedContainers: " , "},
	}
	for i := range extra {
		require.NoError(t, db.GormDB.Create(&extra[i]).Error)
	}
	// The column defaults to ".*" on insert; clear it to model an account with no patterns.
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", 22).Update("allowed_containers", "").Error)
	patternGeneration.Add(1)

	// The same container name on two nodes (ordered by node), plus a platform container.
	cli := mockDockerClientWithRoundTripper(t, func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/containers/json") {
			return makeResponse(http.StatusOK, `[{"Id":"l1","Names":["/web"],"Image":"nginx","State":"running"},{"Id":"l2","Names":["/lighthouse"],"Image":"lighthouse:1","State":"running"}]`), nil
		}
		return makeResponse(http.StatusNotFound, `{}`), nil
	})
	fleetSeedNode("edge-b", fleetAllCapabilities(), fleetInventoryItem(fleetContainerID('b'), "web", "nginx", "running", nil))
	fleetSeedNode("edge-a", fleetAllCapabilities(), fleetInventoryItem(fleetContainerID('a'), "web", "nginx", "running", nil))

	rep, err := buildAccessReviewReport(context.Background(), cli)
	require.NoError(t, err)
	byName := map[string]accessReviewUserEntry{}
	for _, u := range rep.Users {
		byName[u.Username] = u
	}
	open := byName["open"]
	assert.Equal(t, []string{".*"}, open.EffectivePatterns)
	var openNodes []string
	for _, c := range open.ResolvedContainers {
		assert.NotEqual(t, "lighthouse", c.Name, "the platform container is never in a non-admin's list")
		openNodes = append(openNodes, c.NodeID)
	}
	assert.Equal(t, []string{"edge-a", "edge-b", "hub-1"}, openNodes, "same-named containers are ordered by node")

	assert.Equal(t, []string{"^$"}, byName["nothing"].EffectivePatterns, "a restricted account with no patterns sees nothing")
	assert.Empty(t, byName["nothing"].ResolvedContainers)
	assert.NotNil(t, byName["commas"].EffectivePatterns)
	assert.Empty(t, byName["commas"].EffectivePatterns)
	assert.Equal(t, []string{"* (admin: all non-excluded)"}, byName["admin"].EffectivePatterns)
	assert.Len(t, byName["admin"].ResolvedContainers, 4, "the admin list holds every non-excluded container, platform one included")
	assert.Empty(t, byName["gone"].ResolvedContainers, "a deactivated account resolves nothing")

	// A broken accounts table fails the report.
	require.NoError(t, db.GormDB.Migrator().DropTable(&db.User{}))
	_, err = buildAccessReviewReport(context.Background(), cli)
	assert.Error(t, err)
}
