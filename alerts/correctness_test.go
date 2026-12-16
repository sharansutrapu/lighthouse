package alerts

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/api/types/events"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hookRecorder is a webhook receiver that remembers what it was sent.
type hookRecorder struct {
	mu      sync.Mutex
	bodies  [][]byte
	headers []http.Header
	paths   []string
	status  []int // answers handed out in order; the last one repeats
	calls   int
	srv     *httptest.Server
}

func newHookRecorder(t *testing.T, status ...int) *hookRecorder {
	t.Helper()
	h := &hookRecorder{status: status}
	if len(h.status) == 0 {
		h.status = []int{http.StatusOK}
	}
	h.srv = fakeHook(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h.mu.Lock()
		h.bodies = append(h.bodies, body)
		h.headers = append(h.headers, r.Header.Clone())
		h.paths = append(h.paths, r.URL.RequestURI())
		code := h.status[min(h.calls, len(h.status)-1)]
		h.calls++
		h.mu.Unlock()
		w.WriteHeader(code)
	})
	return h
}

func (h *hookRecorder) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.calls
}

func (h *hookRecorder) payloads(t *testing.T) []NotificationPayload {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []NotificationPayload
	for _, b := range h.bodies {
		var p NotificationPayload
		require.NoError(t, json.Unmarshal(b, &p), string(b))
		out = append(out, p)
	}
	return out
}

// hostReadings replaces the host's disk and memory with fixed values.
func hostReadings(t *testing.T, diskPercent, memPercent float64) {
	t.Helper()
	origDisk, origMem := diskUsage, memVirtualMemory
	diskUsage = func(string) (*disk.UsageStat, error) { return &disk.UsageStat{UsedPercent: diskPercent}, nil }
	memVirtualMemory = func() (*mem.VirtualMemoryStat, error) {
		return &mem.VirtualMemoryStat{Total: 8 << 30, Used: uint64(float64(8<<30) * memPercent / 100), UsedPercent: memPercent}, nil
	}
	t.Cleanup(func() { diskUsage, memVirtualMemory = origDisk, origMem })
}

// setHostCPU stores the one system sample the collector would have written.
func setHostCPU(t *testing.T, cpu float64) {
	t.Helper()
	db.GormDB.Where("1 = 1").Delete(&db.SystemStat{})
	require.NoError(t, db.GormDB.Create(&db.SystemStat{CPU: cpu, Timestamp: time.Now()}).Error)
}

func dieEvent(name string, exitCode string) events.Message {
	attrs := map[string]string{"name": name}
	if exitCode != "" {
		attrs["exitCode"] = exitCode
	}
	return events.Message{Action: "die", Actor: events.Actor{ID: "abc", Attributes: attrs}}
}

func actionEvent(name, action string, attrs map[string]string) events.Message {
	a := map[string]string{"name": name}
	for k, v := range attrs {
		a[k] = v
	}
	return events.Message{Action: events.Action(action), Actor: events.Actor{ID: "abc", Attributes: a}}
}

// ─── B-04 #1: storage-only and host rules ────────────────────────────────────

func TestEvaluateMetrics_StorageOnlyRuleFires(t *testing.T) {
	env := newEngine(t)
	hostReadings(t, 96, 10)
	env.addRule(t, db.AlertRule{Name: "Disk over 90", ContainerPattern: "system", MetricStorageThreshold: 90, Enabled: true})

	env.am.evaluateMetrics()

	eventually(t, 3*time.Second, "the storage alert", func() bool { return len(historyOf("System")) == 1 })
	h := historyOf("System")[0]
	assert.Equal(t, "metric_storage", h.AlertType)
	assert.Contains(t, h.Details, "Low Disk Space: 96.0% used (Threshold: 90%)")
}

func TestEvaluateMetrics_SystemRulesWatchHostCPUMemoryAndStorage(t *testing.T) {
	env := newEngine(t)
	hostReadings(t, 97, 93)
	setHostCPU(t, 95)
	env.addRule(t, db.AlertRule{Name: "System High CPU", ContainerPattern: "system", MetricCpuThreshold: 90, Enabled: true})
	env.addRule(t, db.AlertRule{Name: "System High Memory", ContainerPattern: "system", MetricMemThreshold: 90, MetricMemUnit: db.MemUnitPercent, Enabled: true})
	env.addRule(t, db.AlertRule{Name: "System Low Storage", ContainerPattern: "system", MetricStorageThreshold: 95, Enabled: true})

	env.am.evaluateMetrics()

	eventually(t, 3*time.Second, "three host alerts", func() bool { return len(historyOf("System")) == 3 })
	byRule := map[string]string{}
	for _, h := range historyOf("System") {
		byRule[h.RuleName] = h.Details
	}
	assert.Contains(t, byRule["System High CPU"], "High System CPU: 95.0%")
	assert.Contains(t, byRule["System High Memory"], "High System Memory: 93.0% used (Threshold: 90%)")
	assert.Contains(t, byRule["System Low Storage"], "Low Disk Space: 97.0%")
}

func TestEvaluateMetrics_AContainerRuleDoesNotAlertOnTheHost(t *testing.T) {
	env := newEngine(t)
	hostReadings(t, 10, 99)
	setHostCPU(t, 99)
	env.addRule(t, db.AlertRule{Name: "Container High CPU", ContainerPattern: ".*", MetricCpuThreshold: 85, MetricMemThreshold: 50, Enabled: true})

	env.am.evaluateMetrics()
	settle()

	assert.Empty(t, historyOf("System"), "a rule for containers must not fire on the host")
}

// ─── Hysteresis ──────────────────────────────────────────────────────────────

func TestClearLevel(t *testing.T) {
	assert.InDelta(t, 85, clearLevel(90, true), 1e-9, "5 points below a percentage threshold")
	assert.InDelta(t, 4, clearLevel(8, true), 1e-9, "never below half of a small threshold")
	assert.InDelta(t, 950, clearLevel(1000, false), 1e-9, "5% below an absolute threshold")
}

func TestHostMetrics_FireAboveThresholdAndRecoverOnceBelowTheClearLevel(t *testing.T) {
	env := newEngine(t)
	hostReadings(t, 10, 10)
	env.addRule(t, db.AlertRule{Name: "System High CPU", ContainerPattern: "system", MetricCpuThreshold: 90, CooldownSeconds: 1, Enabled: true})
	rows := func() []db.AlertHistory { return historyOf("System") }

	setHostCPU(t, 95)
	env.am.evaluateMetrics()
	eventually(t, 3*time.Second, "the alert", func() bool { return len(rows()) == 1 })

	// 88% is below the threshold but not below the clear level (85%): still firing, nothing new.
	setHostCPU(t, 88)
	env.am.evaluateMetrics()
	settle()
	require.Len(t, rows(), 1, "inside the hysteresis band nothing is sent")

	setHostCPU(t, 80)
	env.am.evaluateMetrics()
	eventually(t, 3*time.Second, "the recovery", func() bool { return len(rows()) == 2 })
	assert.Equal(t, "recovery", rows()[1].AlertType)
	assert.Contains(t, rows()[1].Details, "System CPU back to normal: 80.0%")

	env.am.evaluateMetrics()
	settle()
	assert.Len(t, rows(), 2, "a recovery is sent once")
}

// ─── B-04 #2: memory units ───────────────────────────────────────────────────

func TestMemUnit(t *testing.T) {
	for _, tc := range []struct {
		rule AlertRule
		want string
	}{
		{AlertRule{MetricMemUnit: "mb", MetricMemThreshold: 50}, db.MemUnitMB},
		{AlertRule{MetricMemUnit: "percent", MetricMemThreshold: 500}, db.MemUnitPercent},
		{AlertRule{MetricMemUnit: "MB", MetricMemThreshold: 50}, db.MemUnitMB},
		{AlertRule{ContainerPattern: ".*", MetricMemThreshold: 512}, db.MemUnitMB},
		{AlertRule{ContainerPattern: ".*", MetricMemThreshold: 80}, db.MemUnitPercent},
		{AlertRule{ContainerPattern: "system", MetricMemThreshold: 512}, db.MemUnitPercent},
	} {
		assert.Equal(t, tc.want, memUnit(&tc.rule), fmt.Sprintf("%+v", tc.rule))
	}
}

func TestContainerMemory_TheUnitDecidesWhatTheThresholdMeans(t *testing.T) {
	// 60 MiB used by a container limited to 1 GiB. A threshold of 50 is exceeded
	// when read as megabytes and far from exceeded when read as a percentage; the
	// old engine fired on either reading.
	setup := func(t *testing.T, unit string) (*engineEnv, string) {
		env := newEngine(t)
		hostReadings(t, 10, 10)
		container := "mem-" + unit
		env.am.cli = metricsDocker(t, map[string]dockerBox{"aaaaaaaaaaaa1111": {name: container, memLimit: 1 << 30}})
		require.NoError(t, db.GormDB.Create(&db.Stat{ContainerID: "aaaaaaaaaaaa1111", Memory: 60 << 20, Timestamp: time.Now()}).Error)
		env.addRule(t, db.AlertRule{Name: "mem " + unit, ContainerPattern: "^" + container + "$", MetricMemThreshold: 50, MetricMemUnit: unit, Enabled: true})
		return env, container
	}

	t.Run("mb fires", func(t *testing.T) {
		env, container := setup(t, db.MemUnitMB)
		env.am.evaluateMetrics()
		eventually(t, 3*time.Second, "the alert", func() bool { return len(historyOf(container)) == 1 })
		assert.Contains(t, historyOf(container)[0].Details, "High Memory Detected: 60 MB (Threshold: 50 MB)")
	})
	t.Run("percent does not", func(t *testing.T) {
		env, container := setup(t, db.MemUnitPercent)
		env.am.evaluateMetrics()
		settle()
		assert.Empty(t, historyOf(container))
	})
	t.Run("percent fires when the limit is nearly used", func(t *testing.T) {
		env, container := setup(t, db.MemUnitPercent)
		db.GormDB.Where("1 = 1").Delete(&db.Stat{})
		require.NoError(t, db.GormDB.Create(&db.Stat{ContainerID: "aaaaaaaaaaaa1111", Memory: 700 << 20, Timestamp: time.Now()}).Error)
		env.am.evaluateMetrics()
		eventually(t, 3*time.Second, "the alert", func() bool { return len(historyOf(container)) == 1 })
		assert.Contains(t, historyOf(container)[0].Details, "High Memory Detected: 68.4% used (Threshold: 50%)")
	})
}

// ─── B-04 #3: recovery ───────────────────────────────────────────────────────

func TestRecovery_OnlyRulesThatFiredRecoverAndOnlyOnce(t *testing.T) {
	env := newEngine(t)
	env.addRule(t, db.AlertRule{Name: "rec crash", ContainerPattern: "^rec-web$", EventTypes: "die", CooldownSeconds: 3600, Enabled: true})
	env.addRule(t, db.AlertRule{Name: "rec oom", ContainerPattern: "^rec-web$", EventTypes: "oom", CooldownSeconds: 3600, Enabled: true})
	env.addRule(t, db.AlertRule{Name: "rec other container", ContainerPattern: "^rec-db$", EventTypes: "die", CooldownSeconds: 3600, Enabled: true})

	env.am.processContainerEvent(dieEvent("rec-web", "1"))
	eventually(t, 3*time.Second, "the crash alert", func() bool { return len(historyOf("rec-web")) == 1 })

	// The container is back. Only the rule that fired recovers; the fire shares no
	// cooldown with the recovery (the 1 h cooldown would otherwise swallow it).
	env.am.processContainerEvent(actionEvent("rec-web", "start", nil))
	eventually(t, 3*time.Second, "the recovery", func() bool { return len(historyOf("rec-web")) == 2 })
	rows := historyOf("rec-web")
	assert.Equal(t, []string{"event", "recovery"}, []string{rows[0].AlertType, rows[1].AlertType})
	assert.Equal(t, "rec crash", rows[1].RuleName)

	// Starting again, or a start of a container nothing fired for, recovers nothing.
	env.am.processContainerEvent(actionEvent("rec-web", "start", nil))
	env.am.processContainerEvent(actionEvent("rec-db", "start", nil))
	settle()
	assert.Len(t, historyOf("rec-web"), 2)
	assert.Empty(t, historyOf("rec-db"))
}

func TestRecovery_ACooldownSuppressedFireIsNotFollowedByARecovery(t *testing.T) {
	env := newEngine(t)
	env.addRule(t, db.AlertRule{Name: "rec cooldown", ContainerPattern: "^rec-cool$", EventTypes: "die", CooldownSeconds: 3600, Enabled: true})

	env.am.processContainerEvent(dieEvent("rec-cool", "1"))
	eventually(t, 3*time.Second, "the first alert", func() bool { return len(historyOf("rec-cool")) == 1 })
	env.am.processContainerEvent(actionEvent("rec-cool", "start", nil))
	eventually(t, 3*time.Second, "its recovery", func() bool { return len(historyOf("rec-cool")) == 2 })

	// A second crash inside the cooldown sends nothing, so its recovery would be a recovery from nothing.
	env.am.processContainerEvent(dieEvent("rec-cool", "1"))
	settle()
	env.am.processContainerEvent(actionEvent("rec-cool", "start", nil))
	settle()
	assert.Len(t, historyOf("rec-cool"), 2)
}

func TestRecovery_AFireAndItsRecoveryInOneWindowStaySeparate(t *testing.T) {
	env := newEngine(t)
	groupingWindow = 200 * time.Millisecond
	env.addRule(t, db.AlertRule{Name: "rec fast", ContainerPattern: "^rec-fast$", EventTypes: "die", Enabled: true})

	env.am.processContainerEvent(dieEvent("rec-fast", "1"))
	env.am.processContainerEvent(actionEvent("rec-fast", "start", nil))

	eventually(t, 3*time.Second, "both rows", func() bool { return len(historyOf("rec-fast")) == 2 })
	rows := historyOf("rec-fast")
	assert.Equal(t, []string{"event", "recovery"}, []string{rows[0].AlertType, rows[1].AlertType})
}

func TestRecovery_UnhealthyRecoversWhenHealthyAgainAndCountsOnce(t *testing.T) {
	env := newEngine(t)
	env.addRule(t, db.AlertRule{Name: "rec health", ContainerPattern: "^rec-health$", EventTypes: "health_status: unhealthy,unhealthy", Enabled: true})

	env.am.processContainerEvent(actionEvent("rec-health", "health_status: unhealthy", nil))
	eventually(t, 3*time.Second, "the alert", func() bool { return len(historyOf("rec-health")) == 1 })
	assert.NotContains(t, historyOf("rec-health")[0].Details, "occurrences",
		"two event tokens matching one event are one alert, not two")

	env.am.processContainerEvent(actionEvent("rec-health", "health_status: healthy", nil))
	eventually(t, 3*time.Second, "the recovery", func() bool { return len(historyOf("rec-health")) == 2 })
	assert.Equal(t, "recovery", historyOf("rec-health")[1].AlertType)
}

// ─── B-04 #4: exit codes and bursts ──────────────────────────────────────────

func TestExitCodeFilter(t *testing.T) {
	env := newEngine(t)
	hook := newHookRecorder(t)
	setGenericWebhook(t, hook.srv.URL)
	env.addRule(t, db.AlertRule{Name: "crash nonzero", ContainerPattern: "^exit-nz.*$", EventTypes: "die", ExitCodeFilter: db.ExitCodeNonzero, EnableGenericWebhook: true, Enabled: true})
	env.addRule(t, db.AlertRule{Name: "crash any", ContainerPattern: "^exit-any$", EventTypes: "die", ExitCodeFilter: db.ExitCodeAny, EnableGenericWebhook: true, Enabled: true})

	t.Run("a clean exit is not a crash", func(t *testing.T) {
		env.am.processContainerEvent(dieEvent("exit-nz", "0"))
		settle()
		assert.Empty(t, historyOf("exit-nz"))
	})
	t.Run("a failing exit alerts and carries its code", func(t *testing.T) {
		env.am.processContainerEvent(dieEvent("exit-nz", "137"))
		eventually(t, 3*time.Second, "the alert", func() bool { return len(historyOf("exit-nz")) == 1 })
		assert.Equal(t, "Docker event: die (exit code 137)", historyOf("exit-nz")[0].Details)
		eventually(t, 3*time.Second, "the webhook call", func() bool { return hook.count() == 1 })
		p := hook.payloads(t)[0]
		require.NotNil(t, p.ExitCode)
		assert.Equal(t, 137, *p.ExitCode)
	})
	t.Run("without the filter every exit alerts", func(t *testing.T) {
		env.am.processContainerEvent(dieEvent("exit-any", "0"))
		eventually(t, 3*time.Second, "the alert", func() bool { return len(historyOf("exit-any")) == 1 })
	})
	t.Run("an unknown exit code is not assumed to be clean", func(t *testing.T) {
		env.am.processContainerEvent(dieEvent("exit-nz-unknown", ""))
		eventually(t, 3*time.Second, "the alert", func() bool { return len(historyOf("exit-nz-unknown")) == 1 })
	})
}

func TestExitCodeFilter_ADeliberateStopIsNotACrash(t *testing.T) {
	env := newEngine(t)
	DeliberateStopWindow = 300 * time.Millisecond
	t.Cleanup(func() { DeliberateStopWindow = 10 * time.Second })
	env.addRule(t, db.AlertRule{Name: "crash stop", ContainerPattern: "^exit-stop$", EventTypes: "die", ExitCodeFilter: db.ExitCodeNonzero, Enabled: true, CooldownSeconds: 1})

	// docker stop: kill (SIGTERM), then die with 143.
	env.am.processContainerEvent(actionEvent("exit-stop", "kill", map[string]string{"signal": "15"}))
	env.am.processContainerEvent(dieEvent("exit-stop", "143"))
	settle()
	assert.Empty(t, historyOf("exit-stop"), "the exit followed a stop request")

	// Later, the same exit code with nobody having asked is a crash.
	time.Sleep(400 * time.Millisecond)
	env.am.processContainerEvent(dieEvent("exit-stop", "143"))
	eventually(t, 3*time.Second, "the crash alert", func() bool { return len(historyOf("exit-stop")) == 1 })
}

func TestBurstGrouping_OneCrashLoopIsOneAlertWithACount(t *testing.T) {
	env := newEngine(t)
	groupingWindow = 150 * time.Millisecond
	env.addRule(t, db.AlertRule{Name: "burst", ContainerPattern: "^burst$", EventTypes: "die", Enabled: true})

	for i := 0; i < 5; i++ {
		env.am.processContainerEvent(dieEvent("burst", "1"))
	}

	eventually(t, 3*time.Second, "the grouped alert", func() bool { return len(historyOf("burst")) == 1 })
	settle()
	rows := historyOf("burst")
	require.Len(t, rows, 1, "five identical events inside the window are one alert")
	assert.Equal(t, "Docker event: die (exit code 1) (x5 occurrences)", rows[0].Details)
}

// ─── B-04 #7 and #8: maintenance and panics ─────────────────────────────────

func TestMaintenanceWindowSuppressesDeliveryButNotTheRecord(t *testing.T) {
	env := newEngine(t)
	hook := newHookRecorder(t)
	setGenericWebhook(t, hook.srv.URL)
	env.addRule(t, db.AlertRule{Name: "maint", ContainerPattern: ".*", EventTypes: "die", EnableGenericWebhook: true, Enabled: true})
	MaintenanceCheck = func(name string) bool { return name == "maint-web" }

	env.am.processContainerEvent(dieEvent("maint-web", "1"))
	env.am.processContainerEvent(dieEvent("maint-db", "1"))

	eventually(t, 3*time.Second, "both records", func() bool {
		rows := historyOf("maint-db")
		return len(historyOf("maint-web")) == 1 && len(rows) == 1 && rows[0].DeliveryStatus != "" && hook.count() == 1
	})
	muted := historyOf("maint-web")[0]
	assert.Equal(t, "suppressed (maintenance window)", muted.DeliveryStatus)
	assert.Equal(t, "None", muted.DeliveryChannel)
	assert.Empty(t, deliveriesOf(muted.ID), "nothing was delivered, so there are no delivery rows")
	assert.Contains(t, historyOf("maint-db")[0].DeliveryStatus, "generic_webhook Success")
	assert.Equal(t, "maint-db", hook.payloads(t)[0].ContainerName, "only the other container reached the webhook")
}

func TestMaintenanceCheckThatPanicsMutesNothing(t *testing.T) {
	MaintenanceCheck = func(string) bool { panic("scheduler bug") }
	t.Cleanup(func() { MaintenanceCheck = nil })
	assert.False(t, maintenanceActive("anything"))
}

func TestPanicsInBackgroundWorkAreRecovered(t *testing.T) {
	env := newEngine(t)
	var mu sync.Mutex
	var seen []string
	panicHook = func(name string, _ interface{}) {
		mu.Lock()
		seen = append(seen, name)
		mu.Unlock()
	}
	t.Cleanup(func() { panicHook = nil })
	rule := &AlertRule{ID: 7, Name: "panic", CooldownSeconds: 1}

	// A delivery that blows up (no database) inside the grouping timer.
	good := db.GormDB
	db.GormDB = nil
	env.am.triggerAlert(rule, "panic-box", "event", "boom")
	eventually(t, 3*time.Second, "the recovered panic", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(seen) > 0
	})
	db.GormDB = good
	assert.Equal(t, "grouping-window", seen[0])

	// safely reports whether the function finished normally.
	assert.True(t, env.am.safely("fine", func() {}))
	assert.False(t, env.am.safely("bad", func() { panic("x") }))
}

func TestSuperviseRestartsALoopThatPanics(t *testing.T) {
	env := newEngine(t)
	superviseBackoff = 10 * time.Millisecond
	t.Cleanup(func() { superviseBackoff = 5 * time.Second })
	panicHook = func(string, interface{}) {}
	t.Cleanup(func() { panicHook = nil })

	var mu sync.Mutex
	runs := 0
	env.am.supervise("flaky", func() {
		mu.Lock()
		runs++
		n := runs
		mu.Unlock()
		if n < 3 {
			panic("crash")
		}
	})
	eventually(t, 3*time.Second, "three runs", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return runs == 3
	})
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, 3, runs, "it stops once the loop returns normally")
}

func TestRedactSecrets(t *testing.T) {
	for in, want := range map[string]string{
		"clone failed for https://user:hunter2@git.example.com/r.git": "clone failed for https://user:[REDACTED]@git.example.com/r.git",
		"Authorization: Bearer abcdef1234567890":                      "Authorization: [REDACTED] [REDACTED]",
		"login ok password=s3cr3t&user=bob":                           "login ok password=[REDACTED]&user=bob",
		`{"api_key": "abc123"}`:                                       `{"api_key": [REDACTED]}`,
		"POST /bot123456:AAAAAAAAAAAAAAAAAAAAAAAAAAAA/sendMessage":    "POST /bot[REDACTED]/sendMessage",
		"nothing to hide here":                                        "nothing to hide here",
	} {
		assert.Equal(t, want, RedactSecrets(in))
	}
	assert.NotContains(t, RedactSecrets("token=abc DB_PASSWORD: hunter2"), "hunter2")
	assert.Equal(t, "", strings.TrimSpace(RedactSecrets("")))
}
