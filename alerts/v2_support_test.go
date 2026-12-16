package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/client"
)

// engineEnv is a manager wired to a fresh database, a short grouping window and
// a retry policy that does not really wait.
type engineEnv struct {
	am     *AlertManager
	sleeps []time.Duration
	mu     sync.Mutex
}

// newEngine returns a manager (without a Docker client) over a fresh, fully
// migrated in-memory database. The grouping window is shortened so alerts reach
// the history within milliseconds, and retry waits are recorded instead of slept.
func newEngine(t *testing.T) *engineEnv {
	t.Helper()
	if err := db.InitDB(":memory:"); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	// Seeded rules would also fire on the events these tests send.
	db.GormDB.Where("1 = 1").Delete(&db.AlertRule{})

	env := &engineEnv{}
	origWindow, origSleep, origMaint := groupingWindow, sleepFn, MaintenanceCheck
	groupingWindow = 15 * time.Millisecond
	sleepFn = func(_ context.Context, d time.Duration) bool {
		env.mu.Lock()
		env.sleeps = append(env.sleeps, d)
		env.mu.Unlock()
		return true
	}
	MaintenanceCheck = nil
	t.Cleanup(func() {
		groupingWindow, sleepFn, MaintenanceCheck = origWindow, origSleep, origMaint
	})

	env.am = NewAlertManager(nil)
	t.Cleanup(env.am.Stop)
	return env
}

func (e *engineEnv) recordedSleeps() []time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]time.Duration(nil), e.sleeps...)
}

// addRule stores a rule exactly as given (GORM would replace a false flag with
// the column default), reloads the engine and returns the loaded rule.
func (e *engineEnv) addRule(t *testing.T, r db.AlertRule) *AlertRule {
	t.Helper()
	enabled, generic := r.Enabled, r.EnableGenericWebhook
	if err := db.GormDB.Create(&r).Error; err != nil {
		t.Fatalf("create rule %q: %v", r.Name, err)
	}
	if err := db.GormDB.Model(&db.AlertRule{}).Where("id = ?", r.ID).
		Updates(map[string]interface{}{"enabled": enabled, "enable_generic_webhook": generic}).Error; err != nil {
		t.Fatalf("update rule %q: %v", r.Name, err)
	}
	e.am.ReloadRules()
	e.am.rulesMu.RLock()
	defer e.am.rulesMu.RUnlock()
	return e.am.rules[int64(r.ID)]
}

// eventually polls until cond holds or the deadline passes.
func eventually(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func historyOf(container string) []db.AlertHistory {
	var rows []db.AlertHistory
	db.GormDB.Where("container_name = ?", container).Order("id ASC").Find(&rows)
	return rows
}

func deliveriesOf(historyID uint) []AlertDelivery {
	var rows []AlertDelivery
	db.GormDB.Where("history_id = ?", historyID).Order("id ASC").Find(&rows)
	return rows
}

// settle waits long enough for any alert already triggered to have been
// delivered (or, for a negative assertion, to have had its chance).
func settle() { time.Sleep(150 * time.Millisecond) }

// fakeHook starts a webhook receiver, allows loopback targets for the test and
// returns its URL. handler may be nil for a receiver that always answers 200.
func fakeHook(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	if handler == nil {
		handler = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }
	}
	srv := httptest.NewServer(handler)
	prev := SkipSSRFCheck
	SkipSSRFCheck = true
	t.Cleanup(func() {
		SkipSSRFCheck = prev
		srv.Close()
	})
	return srv
}

// setGenericWebhook points the global generic-webhook setting at url.
func setGenericWebhook(t *testing.T, url string) {
	t.Helper()
	if err := db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Update("generic_webhook_url", url).Error; err != nil {
		t.Fatalf("set webhook: %v", err)
	}
}

func intPtr(n int) *int { return &n }

// dockerBox describes a container the mock Docker daemon knows.
type dockerBox struct {
	name     string
	memLimit int64
	labels   map[string]string
	tty      bool
}

// metricsDocker is a daemon that lists boxes (by full ID) and inspects them.
func metricsDocker(t *testing.T, boxes map[string]dockerBox) *client.Client {
	t.Helper()
	reply := func(code int, v interface{}) (*http.Response, error) {
		b, _ := json.Marshal(v)
		return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(b))}, nil
	}
	transport := &dockerMockTransport{roundTripFunc: func(req *http.Request) (*http.Response, error) {
		path := req.URL.Path
		switch {
		case strings.HasSuffix(path, "/containers/json"):
			list := []map[string]interface{}{}
			for id, b := range boxes {
				list = append(list, map[string]interface{}{"Id": id, "Names": []string{"/" + b.name}})
			}
			return reply(200, list)
		case strings.HasSuffix(path, "/json") && strings.Contains(path, "/containers/"):
			parts := strings.Split(strings.Trim(path, "/"), "/")
			id := parts[len(parts)-2]
			if b, ok := boxes[id]; ok {
				return reply(200, map[string]interface{}{
					"Id": id, "Name": "/" + b.name,
					"Config":     map[string]interface{}{"Tty": b.tty, "Labels": b.labels},
					"HostConfig": map[string]interface{}{"Memory": b.memLimit},
				})
			}
		}
		return reply(404, map[string]string{"message": "no such container"})
	}}
	cli, err := client.NewClientWithOpts(client.WithHTTPClient(&http.Client{Transport: transport}))
	if err != nil {
		t.Fatalf("docker client: %v", err)
	}
	return cli
}
