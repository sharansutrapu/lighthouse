package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// riskyDaemon has one container with several problems and one clean one.
func riskyDaemon() *postureDaemon {
	d := newPostureDaemon()
	d.add("web", "nginx:1.27", func(m map[string]interface{}) {
		setPath(m, "HostConfig.Privileged", true)
		setPath(m, "HostConfig.Memory", 0)
		setBind(m, "/var/run/docker.sock", "/var/run/docker.sock", true)
		setPath(m, "Config.Labels", map[string]string{composeProjectLabel: "shop"})
	})
	d.add("db", "postgres:16", func(m map[string]interface{}) {
		setPath(m, "Config.User", "")
		setPath(m, "Config.Labels", map[string]string{composeProjectLabel: "shop"})
	})
	d.add("clean", "redis:7.2")
	return d
}

func openIDs(t *testing.T, subject string) []string {
	return ruleIDs(findingsBy(t, "subject = ? AND status = ?", subject, postureStatusOpen))
}

func TestEvaluateAll_StoresFindingsForHostContainersAndImages(t *testing.T) {
	setupPostureDB(t)
	d := riskyDaemon()
	d.info["LiveRestoreEnabled"] = false
	eng := testEngine(t, d)

	ev, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)

	assert.Equal(t, []string{"PH-001", "PH-002", "PH-008"}, openIDs(t, "web"))
	assert.Equal(t, []string{"PH-004"}, openIDs(t, "db"))
	assert.Empty(t, openIDs(t, "clean"))
	assert.Equal(t, []string{"PH-021"}, openIDs(t, postureHostSubject), "host findings come from docker info")
	assert.Equal(t, []string{"PH-027"}, openIDs(t, "nginx:1.27"), "an image nobody scanned")

	assert.Equal(t, 3, ev.Containers)
	assert.Equal(t, 3, ev.Images)
	assert.Equal(t, 0, ev.UnreadableCount)
	assert.Equal(t, ev.Opened, len(findingsBy(t, "status = ?", postureStatusOpen)))

	web := oneFinding(t, "PH-002", "web")
	assert.Equal(t, postureKindContainer, web.SubjectKind)
	assert.Equal(t, "shop", web.Project)
	assert.Equal(t, "nginx:1.27", web.Image)
	assert.Contains(t, web.Detail, "/var/run/docker.sock")
	assert.Equal(t, postureLocalNode, web.NodeID)
	assert.Contains(t, web.FixURL, "/containers/"+fakeContainerID("web")[:12]+"/edit")

	mem := oneFinding(t, "PH-008", "web")
	assert.Equal(t, "container.set_limits", mem.FixOp)
	var params map[string]string
	require.NoError(t, json.Unmarshal([]byte(mem.FixParamsJSON), &params))
	assert.Equal(t, fakeContainerID("web"), params["container"], "fixes address the container by id, which is always a valid operation parameter")
	assert.Equal(t, "512", params["memory_mb"])

	open, err := postureOpenFindings(postureLocalNode)
	require.NoError(t, err)
	assert.Equal(t, postureScore(postureScoreItems(open)), ev.Score)
	assert.Less(t, ev.Score, 50)
	assert.Equal(t, 2, ev.Counts[postureCritical])
}

func TestEvaluateAll_ScanResultsDriveImageFindings(t *testing.T) {
	setupPostureDB(t)
	d := newPostureDaemon()
	d.add("api", "nginx") // untagged reference: scans are stored under the normalised name
	d.images["nginx"] = postureNow.Add(-400 * 24 * time.Hour).Format(time.RFC3339Nano)
	require.NoError(t, db.GormDB.Create(&db.ImageScanResult{Image: "docker.io/library/nginx:latest", Result: `{"Results":[{"Vulnerabilities":[]}]}`, CreatedAt: postureNow.Add(-48 * time.Hour)}).Error)
	require.NoError(t, db.GormDB.Create(&db.ImageScanResult{Image: "docker.io/library/nginx:latest", Result: `{"Results":[{"Vulnerabilities":[{"Severity":"CRITICAL"},{"Severity":"HIGH"},{"Severity":"HIGH"}]}]}`, CreatedAt: postureNow.Add(-1 * time.Hour)}).Error)
	eng := testEngine(t, d)

	_, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)

	assert.Equal(t, []string{"PH-025", "PH-026", "PH-028"}, openIDs(t, "nginx"), "the newest scan wins, and the image is old")
	crit := oneFinding(t, "PH-025", "nginx")
	assert.Contains(t, crit.Detail, "1 critical and 2 high")
	assert.Equal(t, postureKindImage, crit.SubjectKind)
	assert.Equal(t, `["api"]`, crit.RelatedJSON)
	assert.Contains(t, openIDs(t, "api"), "PH-012", "the container itself is on a floating tag")

	// A failed scan is not a clean scan, and does not hide the earlier result's absence.
	require.NoError(t, db.GormDB.Create(&db.ImageScanResult{Image: "nginx", Result: `{"Error":"trivy scan failed"}`, CreatedAt: postureNow}).Error)
	_, err = eng.EvaluateAll(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"PH-027", "PH-028"}, openIDs(t, "nginx"))
	assert.Equal(t, postureStatusFixed, oneFinding(t, "PH-025", "nginx").Status)
}

func TestEvaluateAll_ContainersSharingAnImageGetOneImageFinding(t *testing.T) {
	setupPostureDB(t)
	d := newPostureDaemon()
	d.add("a", "app:1")
	d.add("b", "app:1")
	_, err := testEngine(t, d).EvaluateAll(context.Background())
	require.NoError(t, err)

	fs := findingsBy(t, "subject_kind = ?", postureKindImage)
	require.Len(t, fs, 1)
	assert.JSONEq(t, `["a","b"]`, fs[0].RelatedJSON)
}

func TestEvaluateAll_FindingsAreFixedWhenTheCauseGoes(t *testing.T) {
	setupPostureDB(t)
	d := riskyDaemon()
	eng := testEngine(t, d)
	first, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)

	// Fix the privileged flag and the memory limit; remove the db container entirely.
	setPath(d.containers["web"], "HostConfig.Privileged", false)
	setPath(d.containers["web"], "HostConfig.Memory", 268435456)
	d.remove("db")
	eng.now = func() time.Time { return postureNow.Add(15 * time.Minute) }
	second, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)

	assert.Equal(t, []string{"PH-002"}, openIDs(t, "web"))
	assert.Equal(t, postureStatusFixed, oneFinding(t, "PH-001", "web").Status)
	assert.Equal(t, postureStatusFixed, oneFinding(t, "PH-004", "db").Status, "a removed container's findings are closed")
	assert.Equal(t, postureStatusFixed, oneFinding(t, "PH-027", "postgres:16").Status, "and so is the finding about an image nothing runs any more")
	assert.Equal(t, 4, second.Fixed)
	assert.Greater(t, second.Score, first.Score)
	assert.Equal(t, 0, second.Opened)

	// Putting the privileged flag back reopens the finding rather than adding a duplicate.
	setPath(d.containers["web"], "HostConfig.Privileged", true)
	eng.now = func() time.Time { return postureNow.Add(30 * time.Minute) }
	third, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, third.Opened)
	assert.Len(t, findingsBy(t, "rule_id = ? AND subject = ?", "PH-001", "web"), 1)
}

func TestEvaluateAll_AUnreadableContainerKeepsItsFindingsAndHidesItsName(t *testing.T) {
	setupPostureDB(t)
	d := riskyDaemon()
	eng := testEngine(t, d)
	_, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)

	d.inspectFails["web"] = true
	eng.now = func() time.Time { return postureNow.Add(time.Hour) }
	ev, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)

	assert.Equal(t, []string{"PH-001", "PH-002", "PH-008"}, openIDs(t, "web"), "no verdict is better than a wrong one")
	assert.Equal(t, []string{"PH-027"}, openIDs(t, "nginx:1.27"), "the unreadable container still runs its image, which stays evaluated")
	assert.Equal(t, 1, ev.UnreadableCount)
	assert.Equal(t, 2, ev.Containers)
	assert.Equal(t, 3, ev.Images)
	raw, _ := json.Marshal(ev)
	assert.NotContains(t, string(raw), "web", "the scan response never names containers the caller may not see")
}

func TestEvaluateAll_ContainersAndImagesBeyondTheCapAreNotClosedForWantOfALook(t *testing.T) {
	setupPostureDB(t)
	d := newPostureDaemon()
	for _, name := range []string{"a", "b", "c"} {
		d.add(name, "app-"+name+":1", func(m map[string]interface{}) { setPath(m, "HostConfig.Privileged", true) })
	}
	eng := testEngine(t, d)
	_, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)
	require.Equal(t, []string{"PH-001"}, openIDs(t, "c"))
	require.Equal(t, []string{"PH-027"}, openIDs(t, "app-c:1"))

	prevContainers, prevImages := postureMaxContainers, postureMaxImages
	t.Cleanup(func() { postureMaxContainers, postureMaxImages = prevContainers, prevImages })
	postureMaxContainers, postureMaxImages = 2, 2
	setPath(d.containers["c"], "HostConfig.Privileged", false)
	require.NoError(t, db.GormDB.Create(&db.ImageScanResult{Image: "app-c:1", Result: `{"Results":[]}`, CreatedAt: postureNow}).Error)
	eng.now = func() time.Time { return postureNow.Add(time.Hour) }
	ev, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)

	assert.Equal(t, 2, ev.Containers)
	assert.Equal(t, 1, ev.UnreadableCount, "the container past the cap is reported as not evaluated")
	assert.Equal(t, []string{"PH-001"}, openIDs(t, "c"), "its findings stay as they were")
	assert.Equal(t, []string{"PH-027"}, openIDs(t, "app-c:1"), "and so do those of an image past the cap")

	postureMaxContainers, postureMaxImages = prevContainers, prevImages
	eng.now = func() time.Time { return postureNow.Add(2 * time.Hour) }
	ev, err = eng.EvaluateAll(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 0, ev.UnreadableCount)
	assert.Empty(t, openIDs(t, "c"), "evaluated again, the container is clean")
	assert.Empty(t, openIDs(t, "app-c:1"))
}

func TestEvaluateAll_DockerProblemsLeaveStateAlone(t *testing.T) {
	setupPostureDB(t)
	d := riskyDaemon()
	eng := testEngine(t, d)
	_, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)
	before := len(findingsBy(t, "status = ?", postureStatusOpen))

	d.infoFails = true
	_, err = eng.EvaluateAll(context.Background())
	assert.Error(t, err)
	d.infoFails = false
	d.listFails = true
	_, err = eng.EvaluateAll(context.Background())
	assert.Error(t, err)
	assert.Equal(t, before, len(findingsBy(t, "status = ?", postureStatusOpen)), "a daemon that cannot answer must not close findings")

	_, err = newPostureEngine(nil).EvaluateAll(context.Background())
	assert.ErrorIs(t, err, errPostureDocker)
	assert.ErrorIs(t, newPostureEngine(nil).EvaluateContainer(context.Background(), "web"), errPostureDocker)
}

func attentionItems(t *testing.T, where string, args ...interface{}) []AttentionItem {
	t.Helper()
	var items []AttentionItem
	require.NoError(t, db.GormDB.Where(where, args...).Order("item_key asc").Find(&items).Error)
	return items
}

func TestEvaluateAll_RaisesAttentionForCriticalAndHighOnlyAndResolvesItWhenFixed(t *testing.T) {
	setupPostureDB(t)
	d := riskyDaemon()
	eng := testEngine(t, d)
	_, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)

	items := attentionItems(t, "kind = ? AND status = ?", "posture", AttentionOpen)
	var keys []string
	for _, it := range items {
		keys = append(keys, it.Key)
		assert.Equal(t, "posture", it.Source)
		assert.Contains(t, []string{AttentionCritical, AttentionHigh}, it.Severity)
	}
	assert.Equal(t, []string{"posture:PH-001:web", "posture:PH-002:web"}, keys, "medium and low findings stay out of the inbox")

	priv := items[0]
	assert.Equal(t, AttentionCritical, priv.Severity)
	assert.Equal(t, "Privileged container: web", priv.Title)
	assert.Equal(t, "container", priv.SubjectKind)
	assert.Equal(t, "web", priv.Subject)
	assert.Equal(t, "shop", priv.Project)
	actions := DecodeAttentionActions(priv)
	require.Len(t, actions, 2)
	assert.Equal(t, "/containers/"+fakeContainerID("web")[:12]+"/edit", actions[0].URL)
	assert.Equal(t, "/posture", actions[1].URL)

	// Running again does not duplicate.
	_, err = eng.EvaluateAll(context.Background())
	require.NoError(t, err)
	assert.Len(t, attentionItems(t, "kind = ? AND status = ?", "posture", AttentionOpen), 2)

	// Fix one cause: its item resolves, the other stays.
	setPath(d.containers["web"], "HostConfig.Privileged", false)
	_, err = eng.EvaluateAll(context.Background())
	require.NoError(t, err)
	open := attentionItems(t, "kind = ? AND status = ?", "posture", AttentionOpen)
	require.Len(t, open, 1)
	assert.Equal(t, "posture:PH-002:web", open[0].Key)
	resolved := attentionItems(t, "item_key = ?", "posture:PH-001:web")
	require.Len(t, resolved, 1)
	assert.Equal(t, AttentionResolved, resolved[0].Status)
}

func TestEvaluateAll_AlertsOnceForEachNewCriticalFinding(t *testing.T) {
	setupPostureDB(t)
	var mu sync.Mutex
	var alerts []string
	postureAlert = func(eventType, subject, details string) {
		mu.Lock()
		defer mu.Unlock()
		alerts = append(alerts, eventType+"|"+subject+"|"+details)
	}
	d := riskyDaemon()
	eng := testEngine(t, d)

	_, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)
	require.Len(t, alerts, 2, "PH-001 and PH-002 are critical")
	assert.Contains(t, alerts[0], "posture_critical|web|")

	_, err = eng.EvaluateAll(context.Background())
	require.NoError(t, err)
	assert.Len(t, alerts, 2, "a finding that is already open does not alert again")

	setPath(d.containers["web"], "HostConfig.Privileged", false)
	_, _ = eng.EvaluateAll(context.Background())
	setPath(d.containers["web"], "HostConfig.Privileged", true)
	_, _ = eng.EvaluateAll(context.Background())
	assert.Len(t, alerts, 3, "but a recurrence does")
}

func TestEvaluateAll_NeverStoresOrReturnsSecretValues(t *testing.T) {
	setupPostureDB(t)
	d := newPostureDaemon()
	d.add("app", "app:1.0", func(m map[string]interface{}) {
		setPath(m, "Config.Env", []string{
			"DB_PASSWORD=hunter2-supersecret", "API_TOKEN=tok-0123456789abcdefXYZ",
			"DATABASE_URL=postgres://svc:p4ssw0rd-in-url@db:5432/app", "BLOB=Zk3pQ9xW2vB7nM4tR8yL5cH1jD6sF0aG",
		})
	})
	eng := testEngine(t, d)
	_, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)

	f := oneFinding(t, "PH-013", "app")
	for _, key := range []string{"DB_PASSWORD", "API_TOKEN", "DATABASE_URL", "BLOB"} {
		assert.Contains(t, f.Detail, key, "the finding names the variables")
	}

	var dump strings.Builder
	var findings []PostureFinding
	db.GormDB.Find(&findings)
	var attention []AttentionItem
	db.GormDB.Find(&attention)
	var settings []FeatureSetting
	db.GormDB.Find(&settings)
	var audit []db.AuditLog
	db.GormDB.Find(&audit)
	for _, rows := range []interface{}{findings, attention, settings, audit} {
		b, _ := json.Marshal(rows)
		dump.Write(b)
	}
	for _, secret := range []string{"hunter2", "supersecret", "0123456789abcdefXYZ", "p4ssw0rd", "Zk3pQ9xW2vB7nM4t"} {
		assert.NotContains(t, dump.String(), secret, "no stored row may contain an environment value")
	}
}

func TestEvaluateAll_SnapshotsTrendAndPreviousEvaluation(t *testing.T) {
	setupPostureDB(t)
	d := riskyDaemon()
	eng := testEngine(t, d)
	first, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)

	eng.now = func() time.Time { return postureNow.Add(15 * time.Minute) }
	_, err = eng.EvaluateAll(context.Background())
	require.NoError(t, err)
	assert.Len(t, postureTrend(postureLocalNode, 10), 1, "an unchanged evaluation adds no snapshot")

	setPath(d.containers["web"], "HostConfig.Privileged", false)
	eng.now = func() time.Time { return postureNow.Add(30 * time.Minute) }
	third, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)
	trend := postureTrend(postureLocalNode, 10)
	require.Len(t, trend, 2)
	assert.Equal(t, first.Score, trend[0].Score)
	assert.Equal(t, third.Score, trend[1].Score)

	last, prev := postureEvalTimes()
	assert.True(t, last.Equal(postureNow.Add(30*time.Minute)))
	assert.True(t, prev.Equal(postureNow.Add(15*time.Minute)))
}

func TestEvaluateContainer_UpdatesOnlyThatContainer(t *testing.T) {
	setupPostureDB(t)
	d := riskyDaemon()
	eng := testEngine(t, d)
	_, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)

	// "web" is fixed and "db" gets worse, but only "web" is re-evaluated.
	setPath(d.containers["web"], "HostConfig.Privileged", false)
	setPath(d.containers["db"], "HostConfig.Privileged", true)
	require.NoError(t, eng.EvaluateContainer(context.Background(), fakeContainerID("web")))
	assert.Equal(t, []string{"PH-002", "PH-008"}, openIDs(t, "web"))
	assert.Equal(t, []string{"PH-004"}, openIDs(t, "db"), "db was not looked at")

	// A brand-new container is evaluated on its own, by name.
	d.add("fresh", "busybox:1.36", func(m map[string]interface{}) { setPath(m, "HostConfig.Privileged", true) })
	require.NoError(t, eng.EvaluateContainer(context.Background(), "fresh"))
	assert.Equal(t, []string{"PH-001"}, openIDs(t, "fresh"))
	assert.Len(t, attentionItems(t, "item_key = ?", "posture:PH-001:fresh"), 1, "and its critical finding reaches the inbox immediately")

	// An inspect failure changes nothing and is reported.
	d.inspectFails["fresh"] = true
	assert.Error(t, eng.EvaluateContainer(context.Background(), "fresh"))
	assert.Equal(t, []string{"PH-001"}, openIDs(t, "fresh"))
	assert.Error(t, eng.EvaluateContainer(context.Background(), "does-not-exist"))
}

func TestForgetContainer_ClosesFindingsAndAttention(t *testing.T) {
	setupPostureDB(t)
	d := riskyDaemon()
	eng := testEngine(t, d)
	_, err := eng.EvaluateAll(context.Background())
	require.NoError(t, err)

	require.NoError(t, eng.ForgetContainer("web"))
	assert.Empty(t, openIDs(t, "web"))
	assert.Equal(t, []string{"PH-004"}, openIDs(t, "db"))
	assert.Empty(t, attentionItems(t, "item_key LIKE ? AND status = ?", "posture:%:web", AttentionOpen))
}

func TestEvaluateAll_ManualScansAreDebouncedAndExclusive(t *testing.T) {
	setupPostureDB(t)
	d := riskyDaemon()
	eng := testEngine(t, d)
	assert.Zero(t, eng.scanWait(), "nothing has run yet")

	_, err := eng.TryEvaluateAll(context.Background())
	require.NoError(t, err)
	assert.Greater(t, eng.scanWait(), time.Duration(0))
	assert.LessOrEqual(t, eng.scanWait(), postureScanDebounce)
	eng.now = func() time.Time { return postureNow.Add(postureScanDebounce + time.Second) }
	assert.Zero(t, eng.scanWait())

	eng.run.Lock()
	_, err = eng.TryEvaluateAll(context.Background())
	eng.run.Unlock()
	assert.True(t, errors.Is(err, errPostureBusy), "a second scan while one runs is refused, not queued")

	assert.Same(t, sharedPostureEngine(eng.cli), sharedPostureEngine(eng.cli))
}
