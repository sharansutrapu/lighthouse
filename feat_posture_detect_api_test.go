package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"lighthouse/db"
	"lighthouse/eventbus"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testDetection(ruleID, subject string, mutate ...func(d *Detection)) Detection {
	rule := detectionRuleByID(ruleID)
	d := Detection{
		Time: time.Now().Add(-time.Minute), LastSeen: time.Now().Add(-time.Minute), RuleID: ruleID, Mitre: rule.Mitre, Severity: rule.Severity,
		SubjectKind: postureKindContainer, Subject: subject, Summary: "summary of " + ruleID + " on " + subject, Status: detectionNew, Occurrences: 1,
	}
	for _, m := range mutate {
		m(&d)
	}
	return d
}

func TestRecordDetection_OneIdenticalDetectionPerTenMinutes(t *testing.T) {
	setupPostureDB(t)
	t0 := postureNow
	first, created, err := recordDetection(testDetection("DR-004", "web", func(d *Detection) { d.Time = t0 }))
	require.NoError(t, err)
	assert.True(t, created)
	assert.Equal(t, detectionNew, first.Status)
	assert.Equal(t, 1, first.Occurrences)

	_, created, err = recordDetection(testDetection("DR-004", "web", func(d *Detection) { d.Time = t0.Add(9*time.Minute + 59*time.Second) }))
	require.NoError(t, err)
	assert.False(t, created, "the same rule on the same subject within ten minutes is one detection")
	var stored Detection
	require.NoError(t, db.GormDB.First(&stored).Error)
	assert.Equal(t, 2, stored.Occurrences, "but the repeat is counted")
	assert.True(t, stored.LastSeen.Equal(t0.Add(9*time.Minute+59*time.Second)))

	_, created, _ = recordDetection(testDetection("DR-004", "web", func(d *Detection) { d.Time = t0.Add(10 * time.Minute) }))
	assert.True(t, created, "after ten minutes it is news again")
	_, created, _ = recordDetection(testDetection("DR-004", "db", func(d *Detection) { d.Time = t0.Add(time.Minute) }))
	assert.True(t, created, "another subject is a different detection")
	_, created, _ = recordDetection(testDetection("DR-001", "web", func(d *Detection) { d.Time = t0.Add(time.Minute) }))
	assert.True(t, created, "and so is another rule")

	var total int64
	db.GormDB.Model(&Detection{}).Count(&total)
	assert.EqualValues(t, 4, total)
}

func TestPublishDetection_AuditsAlertsAndRaisesAttentionOnceForSeriousFindings(t *testing.T) {
	setupPostureDB(t)
	var mu sync.Mutex
	var alerts []string
	detectionAlert = func(eventType, subject, details string) {
		mu.Lock()
		defer mu.Unlock()
		alerts = append(alerts, eventType+"|"+subject+"|"+details)
	}
	at := time.Now()
	priv := detectionCandidate{Rule: detectionRuleByID("DR-001"), SubjectKind: postureKindContainer, Subject: "web", Image: "app:1", Summary: "The container runs in privileged mode.", Evidence: map[string]string{"image": "app:1"}, At: at}

	publishDetection(priv, true, &AuditEntry{Username: "alice", Action: "CREATE"})

	var d Detection
	require.NoError(t, db.GormDB.Where("rule_id = ?", "DR-001").First(&d).Error)
	assert.Equal(t, "T1611", d.Mitre)
	assert.Equal(t, postureCritical, d.Severity)
	assert.True(t, d.Attributed)
	assert.Equal(t, detectionNew, d.Status)
	assert.Equal(t, "app:1", d.Image)
	var evidence map[string]string
	require.NoError(t, json.Unmarshal([]byte(d.EvidenceJSON), &evidence))
	assert.Equal(t, "alice", evidence["lighthouse_user"])
	assert.Equal(t, "CREATE", evidence["lighthouse_action"])

	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "DETECTION").First(&audit).Error)
	assert.Equal(t, uint(0), audit.UserID, "the system is the actor")
	assert.Equal(t, "system", audit.Username)
	assert.Equal(t, "Container:web", audit.Resource)
	assert.Equal(t, "Detected", audit.Status)
	assert.Contains(t, audit.Message, "DR-001")
	assert.Contains(t, audit.Message, "T1611")
	assert.Contains(t, audit.Message, "privileged mode")

	require.Len(t, alerts, 1)
	assert.True(t, strings.HasPrefix(alerts[0], "detection|web|"))

	items := attentionItems(t, "item_key = ?", "detection:DR-001:web")
	require.Len(t, items, 1)
	assert.Equal(t, "detection", items[0].Kind)
	assert.Equal(t, "posture", items[0].Source)
	assert.Equal(t, AttentionCritical, items[0].Severity)
	assert.Equal(t, "Privileged container created: web", items[0].Title)
	assert.Equal(t, "web", items[0].Subject)
	assert.Equal(t, "/detections", DecodeAttentionActions(items[0])[0].URL)

	// The same detection within ten minutes only counts.
	publishDetection(priv, false, nil)
	assert.Len(t, alerts, 1, "no second alert")
	var audits int64
	db.GormDB.Model(&db.AuditLog{}).Where("action = ?", "DETECTION").Count(&audits)
	assert.EqualValues(t, 1, audits, "no second audit entry")
	require.NoError(t, db.GormDB.Where("rule_id = ?", "DR-001").First(&d).Error)
	assert.Equal(t, 2, d.Occurrences)

	// A medium detection is audited and alerted, but is not worth the inbox.
	outside := detectionCandidate{Rule: detectionRuleByID("DR-003"), SubjectKind: postureKindContainer, Subject: "rogue", Summary: "created without LightHouse", At: at}
	publishDetection(outside, false, nil)
	assert.Len(t, alerts, 2)
	assert.Empty(t, attentionItems(t, "item_key = ?", "detection:DR-003:rogue"))

	// An image subject is audited as an image.
	pull := detectionCandidate{Rule: detectionRuleByID("DR-005"), SubjectKind: postureKindImage, Subject: "quay.io/x/y:1", Summary: "pulled", At: at}
	publishDetection(pull, false, nil)
	var pullAudit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ? AND resource = ?", "DETECTION", "Image:quay.io/x/y:1").First(&pullAudit).Error)
}

func TestDetectionsMaintain_RetentionAndAttentionHygiene(t *testing.T) {
	setupPostureDB(t)
	now := time.Now()
	old := testDetection("DR-003", "ancient", func(d *Detection) { d.Time = now.Add(-31 * 24 * time.Hour) })
	recent := testDetection("DR-003", "recent", func(d *Detection) { d.Time = now.Add(-29 * 24 * time.Hour) })
	require.NoError(t, db.GormDB.Create(&[]Detection{old, recent}).Error)
	savePortBaseline("stale-container", []string{"80/tcp"})
	savePortBaseline("fresh-container", []string{"80/tcp"})
	require.NoError(t, db.GormDB.Model(&DetectionBaseline{}).Where("container = ?", "stale-container").Update("updated_at", now.Add(-31*24*time.Hour)).Error)

	detectionsMaintain(now)
	var subjects []string
	db.GormDB.Model(&Detection{}).Order("subject").Pluck("subject", &subjects)
	assert.Equal(t, []string{"recent"}, subjects, "detections are kept for 30 days")
	var baselines []string
	db.GormDB.Model(&DetectionBaseline{}).Pluck("container", &baselines)
	assert.Equal(t, []string{"fresh-container"}, baselines, "port baselines too")

	// More than 5000 rows: the oldest go.
	bulk := make([]Detection, 0, detectionMaxRows+25)
	for i := 0; i < detectionMaxRows+25; i++ {
		i := i
		bulk = append(bulk, testDetection("DR-010", fmt.Sprintf("c-%05d", i), func(d *Detection) { d.Time = now.Add(-time.Duration(i+1) * time.Minute) }))
	}
	require.NoError(t, db.GormDB.CreateInBatches(&bulk, 200).Error)
	detectionsMaintain(now)
	var total int64
	db.GormDB.Model(&Detection{}).Count(&total)
	assert.EqualValues(t, detectionMaxRows, total)
	var newest Detection
	require.NoError(t, db.GormDB.Where("subject = ?", "c-00000").First(&newest).Error)
	assert.Error(t, db.GormDB.Where("subject = ?", fmt.Sprintf("c-%05d", detectionMaxRows+24)).First(&Detection{}).Error)
}

func TestDetectionsMaintain_RetiresAttentionForAckedAndQuietDetections(t *testing.T) {
	setupPostureDB(t)
	now := time.Now()
	for _, tc := range []struct {
		subject string
		mutate  func(d *Detection)
		stays   bool
	}{
		{"live", func(d *Detection) {}, true},
		{"acked", func(d *Detection) { d.Status = detectionAcked }, false},
		{"quiet", func(d *Detection) { d.LastSeen = now.Add(-25 * time.Hour) }, false},
	} {
		d := testDetection("DR-004", tc.subject, tc.mutate)
		require.NoError(t, db.GormDB.Create(&d).Error)
		_, err := RaiseAttention(AttentionInput{Key: detectionAttentionKey(d), Kind: "detection", Source: "posture", Severity: AttentionHigh, Title: "t " + tc.subject})
		require.NoError(t, err)
	}
	// Someone else's items are not touched.
	_, err := RaiseAttention(AttentionInput{Key: "crash:web", Kind: "crash", Source: "crashreports", Severity: AttentionHigh, Title: "crash"})
	require.NoError(t, err)

	detectionsMaintain(now)
	open := attentionItems(t, "status = ?", AttentionOpen)
	var keys []string
	for _, it := range open {
		keys = append(keys, it.Key)
	}
	assert.Equal(t, []string{"crash:web", "detection:DR-004:live"}, keys)
}

// ── REST ─────────────────────────────────────────────────────────────────────

type detectionsBody struct {
	Detections []DetectionView `json:"detections"`
	Total      int             `json:"total"`
	Truncated  bool            `json:"truncated"`
}

func detectionScenario(t *testing.T) map[string]Detection {
	t.Helper()
	setupPostureDB(t)
	now := time.Now()
	rows := map[string]Detection{
		"web-exec": testDetection("DR-004", "web", func(d *Detection) {
			d.Image = "nginx:1.27"
			d.Time = now.Add(-10 * time.Minute)
			d.EvidenceJSON = `{"program":"sh","arguments":"1"}`
		}),
		"db-exec":    testDetection("DR-004", "db", func(d *Detection) { d.Image = "postgres:16"; d.Time = now.Add(-20 * time.Minute) }),
		"platform":   testDetection("DR-009", "lighthouse", func(d *Detection) { d.Image = "lighthouse:latest"; d.Time = now.Add(-30 * time.Minute) }),
		"image-pull": testDetection("DR-005", "quay.io/x/y:1", func(d *Detection) { d.SubjectKind = postureKindImage; d.Time = now.Add(-40 * time.Minute) }),
		"web-storm": testDetection("DR-010", "web", func(d *Detection) {
			d.Image = "nginx:1.27"
			d.Time = now.Add(-5 * time.Hour)
			d.Status = detectionAcked
			d.AckedBy = "admin"
		}),
	}
	for name, d := range rows {
		require.NoError(t, db.GormDB.Create(&d).Error)
		rows[name] = d
	}
	return rows
}

func listDetectionsREST(t *testing.T, target string, claims *UserClaims) (int, detectionsBody) {
	t.Helper()
	rec := postureREST(t, handleGETDetections(), http.MethodGet, target, "", claims, "")
	var body detectionsBody
	if rec.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	}
	return rec.Code, body
}

func detectionSubjects(b detectionsBody) []string {
	var out []string
	for _, d := range b.Detections {
		out = append(out, d.RuleID+"@"+d.Subject)
	}
	return out
}

func TestDetectionsAPI_FollowContainerVisibility(t *testing.T) {
	detectionScenario(t)

	code, admin := listDetectionsREST(t, "/detections", adminClaims)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, []string{"DR-004@web", "DR-004@db", "DR-009@lighthouse", "DR-005@quay.io/x/y:1", "DR-010@web"}, detectionSubjects(admin), "newest first; an administrator sees everything")

	_, observer := listDetectionsREST(t, "/detections", observerClaims)
	assert.Equal(t, []string{"DR-004@web", "DR-010@web"}, detectionSubjects(observer), "out-of-band activity on hidden containers never reaches a restricted user")
	assert.Equal(t, 2, observer.Total, "the total does not reveal what was left out")

	for name, claims := range map[string]*UserClaims{"starter": starterClaims, "health": healthClaims, "stale admin token": staleAdmin} {
		_, got := listDetectionsREST(t, "/detections", claims)
		assert.Equal(t, []string{"DR-004@web", "DR-010@web"}, detectionSubjects(got), name)
	}

	excludedContainerNames = []string{"web"}
	_, none := listDetectionsREST(t, "/detections", observerClaims)
	assert.Empty(t, none.Detections, "EXCLUDE_CONTAINERS applies to detections too")
}

func TestDetectionsAPI_FiltersAndValidation(t *testing.T) {
	detectionScenario(t)
	_, high := listDetectionsREST(t, "/detections?severity=high", adminClaims)
	assert.Equal(t, []string{"DR-004@web", "DR-004@db", "DR-009@lighthouse", "DR-005@quay.io/x/y:1"}, detectionSubjects(high))
	_, acked := listDetectionsREST(t, "/detections?status=acked", adminClaims)
	assert.Equal(t, []string{"DR-010@web"}, detectionSubjects(acked))
	_, fresh := listDetectionsREST(t, "/detections?status=new&since=25m", adminClaims)
	assert.Equal(t, []string{"DR-004@web", "DR-004@db"}, detectionSubjects(fresh), "a relative since")
	_, abs := listDetectionsREST(t, "/detections?since="+time.Now().Add(-15*time.Minute).UTC().Format(time.RFC3339), adminClaims)
	assert.Equal(t, []string{"DR-004@web"}, detectionSubjects(abs), "an RFC 3339 since")
	_, days := listDetectionsREST(t, "/detections?since=7d", adminClaims)
	assert.Len(t, days.Detections, 5)
	_, limited := listDetectionsREST(t, "/detections?limit=2", adminClaims)
	assert.Len(t, limited.Detections, 2)
	assert.True(t, limited.Truncated)
	assert.Equal(t, 5, limited.Total)

	for _, bad := range []string{"severity=urgent", "status=maybe", "since=yesterday", "since=-5h", "since=5x", "since=99999d"} {
		code, _ := listDetectionsREST(t, "/detections?"+bad, adminClaims)
		assert.Equal(t, http.StatusBadRequest, code, bad)
	}
	_, injection := listDetectionsREST(t, "/detections?severity=high%27%20OR%201%3D1", adminClaims)
	assert.Empty(t, injection.Detections)

	rec := postureREST(t, handleGETDetections(), http.MethodGet, "/detections", "", nil, "")
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	rec = postureREST(t, handleGETDetections(), http.MethodGet, "/detections", "", &UserClaims{ID: mcpDeactivated, IsAdmin: true}, "")
	assert.Equal(t, http.StatusForbidden, rec.Code)
}

func TestDetectionsAPI_ViewCarriesMitreAndNoCommandLines(t *testing.T) {
	detectionScenario(t)
	_, admin := listDetectionsREST(t, "/detections?severity=high", adminClaims)
	var web DetectionView
	for _, d := range admin.Detections {
		if d.Subject == "web" {
			web = d
		}
	}
	assert.Equal(t, "Out-of-band docker exec", web.Title)
	assert.Equal(t, "T1609", web.Mitre)
	assert.Equal(t, "Container Administration Command", web.MitreName)
	assert.Equal(t, "https://attack.mitre.org/techniques/T1609/", web.MitreURL)
	assert.Equal(t, map[string]string{"program": "sh", "arguments": "1"}, web.Evidence)
}

func TestDetectionsAPI_Acknowledge(t *testing.T) {
	rows := detectionScenario(t)
	ack := handlePOSTDetectionAck()
	idOf := func(name string) string { return jsonNumber(rows[name].ID) }
	_, err := RaiseAttention(AttentionInput{Key: "detection:DR-004:web", Kind: "detection", Source: "posture", Severity: AttentionHigh, Title: "exec"})
	require.NoError(t, err)

	// A read-only account may see the detection but not dismiss it.
	rec := postureREST(t, ack, http.MethodPost, "/x", "", observerClaims, idOf("web-exec"))
	assert.Equal(t, http.StatusForbidden, rec.Code)
	var denied db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "DETECTION_ACK", "Forbidden").First(&denied).Error)
	assert.Equal(t, "observer", denied.Username)
	assert.Equal(t, "new", oneDetection(t, rows["web-exec"].ID).Status)

	// A hidden detection looks exactly like a missing one.
	hidden := postureREST(t, ack, http.MethodPost, "/x", "", starterClaims, idOf("db-exec"))
	missing := postureREST(t, ack, http.MethodPost, "/x", "", starterClaims, "424242")
	assert.Equal(t, http.StatusNotFound, hidden.Code)
	assert.Equal(t, missing.Code, hidden.Code)
	assert.JSONEq(t, missing.Body.String(), hidden.Body.String())
	assert.Equal(t, http.StatusNotFound, postureREST(t, ack, http.MethodPost, "/x", "", starterClaims, idOf("platform")).Code, "the platform container's detections are invisible to a starter")
	assert.Equal(t, http.StatusNotFound, postureREST(t, ack, http.MethodPost, "/x", "", starterClaims, idOf("image-pull")).Code, "image-level detections are for administrators")
	assert.Equal(t, "new", oneDetection(t, rows["db-exec"].ID).Status)

	// Hostile ids.
	for _, id := range []string{"abc", "0", "-3", "1 OR 1=1", "99999999999999999999", ""} {
		assert.Equal(t, http.StatusBadRequest, postureREST(t, ack, http.MethodPost, "/x", "", adminClaims, id).Code, "id %q", id)
	}
	assert.Equal(t, http.StatusUnauthorized, postureREST(t, ack, http.MethodPost, "/x", "", nil, idOf("web-exec")).Code)
	assert.Equal(t, http.StatusForbidden, postureREST(t, ack, http.MethodPost, "/x", "", &UserClaims{ID: mcpDeactivated, IsAdmin: true}, idOf("web-exec")).Code)
	assert.Equal(t, http.StatusNotFound, postureREST(t, ack, http.MethodPost, "/x", "", staleAdmin, idOf("db-exec")).Code, "a stale admin token does not reveal or touch hidden detections")

	// An operator acknowledges one on a container they can see.
	rec = postureREST(t, ack, http.MethodPost, "/x", "", starterClaims, idOf("web-exec"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var view DetectionView
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &view))
	assert.Equal(t, detectionAcked, view.Status)
	assert.Equal(t, "starter", view.AckedBy)
	require.NotNil(t, view.AckedAt)
	stored := oneDetection(t, rows["web-exec"].ID)
	assert.Equal(t, detectionAcked, stored.Status)
	assert.Equal(t, "starter", stored.AckedBy)
	var okAudit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "DETECTION_ACK", "Success").First(&okAudit).Error)
	assert.Equal(t, "Container:web", okAudit.Resource)
	assert.Empty(t, attentionItems(t, "item_key = ? AND status = ?", "detection:DR-004:web", AttentionOpen), "acknowledging closes the inbox item")

	// Replaying the request is refused and does not overwrite who acknowledged it.
	rec = postureREST(t, ack, http.MethodPost, "/x", "", adminClaims, idOf("web-exec"))
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Equal(t, "starter", oneDetection(t, rows["web-exec"].ID).AckedBy)

	// Administrators acknowledge anything, hidden or not.
	assert.Equal(t, http.StatusOK, postureREST(t, ack, http.MethodPost, "/x", "", adminClaims, idOf("db-exec")).Code)
	assert.Equal(t, http.StatusOK, postureREST(t, ack, http.MethodPost, "/x", "", adminClaims, idOf("image-pull")).Code)
}

func oneDetection(t *testing.T, id uint) Detection {
	t.Helper()
	var d Detection
	require.NoError(t, db.GormDB.Where("id = ?", id).First(&d).Error)
	return d
}

func TestCanAcknowledge(t *testing.T) {
	assert.True(t, canAcknowledge(&UserClaims{IsAdmin: true}))
	for _, c := range []*UserClaims{{CanStart: true}, {CanStop: true}, {CanRestart: true}, {CanDelete: true}, {CanShell: true}} {
		assert.True(t, canAcknowledge(c))
	}
	assert.False(t, canAcknowledge(&UserClaims{CanViewSystemHealth: true, CanRunScans: true, CanCreateDeployments: true}))
	assert.False(t, canAcknowledge(&UserClaims{}))
}

func TestDetectionsAPI_RulesAndSettings(t *testing.T) {
	setupPostureDB(t)
	rec := postureREST(t, handleGETDetectionRules(), http.MethodGet, "/detections/rules", "", observerClaims, "")
	require.Equal(t, http.StatusOK, rec.Code)
	var rules []DetectionRuleView
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rules))
	assert.Len(t, rules, 10)
	assert.Equal(t, "DR-001", rules[0].ID)
	assert.NotEmpty(t, rules[0].MitreURL)
	assert.Equal(t, http.StatusUnauthorized, postureREST(t, handleGETDetectionRules(), http.MethodGet, "/x", "", nil, "").Code)

	get, put := handleGETDetectionSettings(), handlePUTDetectionSettings()
	for name, claims := range map[string]*UserClaims{"observer": observerClaims, "starter": starterClaims, "health": healthClaims, "stale admin": staleAdmin} {
		assert.Equal(t, http.StatusForbidden, postureREST(t, get, http.MethodGet, "/x", "", claims, "").Code, name)
		assert.Equal(t, http.StatusForbidden, postureREST(t, put, http.MethodPut, "/x", `{"registry_allowlist":["ghcr.io"]}`, claims, "").Code, name)
	}
	assert.Equal(t, "", GetFeatureSetting(registryAllowlistKey, ""), "refused requests change nothing")
	assert.Equal(t, http.StatusUnauthorized, postureREST(t, put, http.MethodPut, "/x", `{}`, nil, "").Code)

	rec = postureREST(t, get, http.MethodGet, "/x", "", adminClaims, "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"registry_allowlist":[]}`, rec.Body.String(), "an empty list is an empty array, and means the rule is off")

	rec = postureREST(t, put, http.MethodPut, "/x", `{"registry_allowlist":[" GHCR.io ","*.corp.example","ghcr.io"]}`, adminClaims, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"registry_allowlist":["ghcr.io","*.corp.example"]}`, rec.Body.String())
	assert.Equal(t, "ghcr.io,*.corp.example", GetFeatureSetting(registryAllowlistKey, ""))
	assert.Equal(t, []string{"ghcr.io", "*.corp.example"}, newDetector().allowlist(), "the detector reads what the API stored")
	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ? AND status = ?", "DETECTION_SETTINGS", "Success").First(&audit).Error)

	for name, body := range map[string]string{
		"not json":       `ghcr.io`,
		"invalid host":   `{"registry_allowlist":["bad host"]}`,
		"path injection": `{"registry_allowlist":["ghcr.io/../etc"]}`,
		"too many":       `{"registry_allowlist":[` + strings.TrimSuffix(strings.Repeat(`"r.example",`, 1), ",") + strings.Repeat(`,"`+"x"+`.example"`, 0) + `]}` + strings.Repeat(" ", 0),
		"wrong type":     `{"registry_allowlist":"ghcr.io"}`,
	} {
		code := postureREST(t, put, http.MethodPut, "/x", body, adminClaims, "").Code
		if name == "too many" {
			assert.Equal(t, http.StatusOK, code, name+": one entry is fine")
			continue
		}
		assert.Equal(t, http.StatusBadRequest, code, name)
	}
	var many []string
	for i := 0; i < 51; i++ {
		many = append(many, fmt.Sprintf("r%d.example", i))
	}
	raw, _ := json.Marshal(detectionSettings{RegistryAllowlist: many})
	assert.Equal(t, http.StatusBadRequest, postureREST(t, put, http.MethodPut, "/x", string(raw), adminClaims, "").Code, "the list is bounded")
	huge := `{"registry_allowlist":["ghcr.io"],"padding":"` + strings.Repeat("x", 40000) + `"}`
	assert.Equal(t, http.StatusRequestEntityTooLarge, postureREST(t, put, http.MethodPut, "/x", huge, adminClaims, "").Code, "the body is capped")

	assert.Equal(t, http.StatusOK, postureREST(t, put, http.MethodPut, "/x", `{"registry_allowlist":[]}`, adminClaims, "").Code)
	assert.Equal(t, "", GetFeatureSetting(registryAllowlistKey, "x"), "an empty list switches the rule off")
}

// ── MCP ──────────────────────────────────────────────────────────────────────

func TestPostureMCPTools_FollowTheSameVisibilityAsTheUI(t *testing.T) {
	postureScenario(t)
	now := time.Now()
	for _, d := range []Detection{
		testDetection("DR-004", "web", func(d *Detection) { d.Image = "nginx:1.27"; d.Time = now }),
		testDetection("DR-004", "db", func(d *Detection) { d.Image = "postgres:16"; d.Time = now }),
		testDetection("DR-009", "lighthouse", func(d *Detection) { d.Image = "lighthouse:latest"; d.Time = now }),
	} {
		d := d
		require.NoError(t, db.GormDB.Create(&d).Error)
	}

	call := func(h func(context.Context, map[string]interface{}) (string, bool), user int, args map[string]interface{}) (string, bool) {
		return h(mcpCtx(user), args)
	}
	findings := func(ctx context.Context, args map[string]interface{}) (string, bool) {
		res, err := mcpPostureFindingsHandler()(ctx, mockMCPRequestWithMap("list_posture_findings", args))
		require.NoError(t, err)
		return resultText(res), res.IsError
	}
	summary := func(ctx context.Context, args map[string]interface{}) (string, bool) {
		res, err := mcpPostureSummaryHandler()(ctx, mockMCPRequestWithMap("get_posture_summary", args))
		require.NoError(t, err)
		return resultText(res), res.IsError
	}
	dets := func(ctx context.Context, args map[string]interface{}) (string, bool) {
		res, err := mcpDetectionsHandler()(ctx, mockMCPRequestWithMap("list_detections", args))
		require.NoError(t, err)
		return resultText(res), res.IsError
	}

	text, isErr := call(findings, mcpObserver, nil)
	require.False(t, isErr)
	var fb findingsBody
	require.NoError(t, json.Unmarshal([]byte(text), &fb))
	assert.Equal(t, []string{"nginx:1.27", "web"}, subjectsOf(fb), "a restricted account sees its own container and the image it runs")

	text, _ = call(findings, mcpAdmin, nil)
	require.NoError(t, json.Unmarshal([]byte(text), &fb))
	assert.NotContains(t, subjectsOf(fb), "lighthouse", "no MCP tool ever reveals the LightHouse container, not even to an administrator")
	assert.NotContains(t, subjectsOf(fb), "lighthouse:latest")
	assert.Contains(t, subjectsOf(fb), "db")
	assert.Contains(t, subjectsOf(fb), "docker-host")

	text, _ = call(findings, mcpHealth, nil)
	require.NoError(t, json.Unmarshal([]byte(text), &fb))
	assert.Equal(t, []string{"docker-host", "nginx:1.27", "web"}, subjectsOf(fb))

	_, isErr = call(findings, mcpAdmin, map[string]interface{}{"severity": "urgent"})
	assert.True(t, isErr, "bad filters are errors, not empty results")
	text, _ = call(findings, mcpAdmin, map[string]interface{}{"limit": 1})
	require.NoError(t, json.Unmarshal([]byte(text), &fb))
	assert.Len(t, fb.Findings, 1)
	assert.True(t, fb.Truncated)
	text, _ = call(findings, mcpAdmin, map[string]interface{}{"limit": 100000})
	require.NoError(t, json.Unmarshal([]byte(text), &fb))
	assert.LessOrEqual(t, len(fb.Findings), mcpPostureListMax)
	assert.NotContains(t, text, "hunter2", "no environment values")

	text, isErr = call(summary, mcpObserver, nil)
	require.False(t, isErr)
	var sv postureSummaryView
	require.NoError(t, json.Unmarshal([]byte(text), &sv))
	assert.Nil(t, sv.Score)
	text, _ = call(summary, mcpHealth, nil)
	require.NoError(t, json.Unmarshal([]byte(text), &sv))
	require.NotNil(t, sv.Score)

	text, _ = call(dets, mcpObserver, nil)
	var db1 detectionsBody
	require.NoError(t, json.Unmarshal([]byte(text), &db1))
	assert.Equal(t, []string{"DR-004@web"}, detectionSubjects(db1))
	text, _ = call(dets, mcpAdmin, nil)
	require.NoError(t, json.Unmarshal([]byte(text), &db1))
	assert.ElementsMatch(t, []string{"DR-004@web", "DR-004@db"}, detectionSubjects(db1), "the platform container's detection stays out of MCP")
	_, isErr = call(dets, mcpAdmin, map[string]interface{}{"since": "someday"})
	assert.True(t, isErr)

	for _, h := range []func(context.Context, map[string]interface{}) (string, bool){findings, summary, dets} {
		text, isErr := h(context.Background(), nil)
		assert.True(t, isErr)
		assert.Contains(t, text, "Unauthorized")
		_, isErr = h(mcpCtx(mcpDeactivated), nil)
		assert.True(t, isErr, "a deactivated account is refused whatever its session says")
	}
}

// ── worker ───────────────────────────────────────────────────────────────────

func TestDetectionsWorker_FeedsEventsMaturesQueuedCandidatesAndStops(t *testing.T) {
	h := newDetectHarness(t)
	var mu sync.Mutex
	var got []string
	published := make(chan struct{}, 16)
	panicOnce := true
	h.d.publish = func(c detectionCandidate, attributed bool, by *AuditEntry) {
		mu.Lock()
		defer mu.Unlock()
		if panicOnce && c.Rule.ID == "DR-010" {
			panicOnce = false
			panic("publisher blew up")
		}
		got = append(got, c.Rule.ID+"@"+c.Subject)
		published <- struct{}{}
	}
	h.d.now = time.Now // the real clock: queued candidates mature on the worker's tick
	bus := eventbus.NewBus()
	seeded := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runDetectionsWorker(ctx, h.d, bus, func(context.Context) { close(seeded) })
		close(done)
	}()
	select {
	case <-seeded:
	case <-time.After(3 * time.Second):
		t.Fatal("the worker did not seed before reading events")
	}
	require.Eventually(t, func() bool { _, ok := bus.Stats()["detections"]; return ok }, 2*time.Second, 5*time.Millisecond)

	storm := func() {
		for i := 0; i < restartStormThreshold; i++ {
			bus.Publish(eventbus.Event{Time: time.Now(), Scope: "container", Action: "start", ActorID: "c1", Name: "crashy", Image: "app:1"})
		}
	}
	storm() // the publisher panics on this one; the worker survives
	time.Sleep(100 * time.Millisecond)
	storm()
	select {
	case <-published:
	case <-time.After(3 * time.Second):
		t.Fatal("no detection was published after the panic")
	}

	// A create event is held for the audit window, which is measured from the event's own time:
	// one stamped an hour ago is due on the next tick.
	h.daemon.add("outside", "app:1.0")
	bus.Publish(eventbus.Event{Time: time.Now().Add(-time.Hour), Scope: "container", Action: "create", ActorID: fakeContainerID("outside"), Name: "outside", Image: "app:1.0", Attributes: map[string]string{"name": "outside", "image": "app:1.0"}})
	select {
	case <-published:
	case <-time.After(5 * time.Second):
		t.Fatal("the queued detection never matured")
	}
	mu.Lock()
	assert.Contains(t, got, "DR-010@crashy")
	assert.Contains(t, got, "DR-003@outside")
	mu.Unlock()

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the worker did not stop with its context")
	}
	assert.NotPanics(t, func() { detectionsWorker(context.Background(), nil) })
}

// ── shell sessions are audited so they can be told from out-of-band execs ────

func TestShellSessionsAreAuditedForTheExecCorrelation(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	db.GormDB.Save(&db.User{ID: 1, Username: "wsAdmin1", IsAdmin: true, IsActive: true, PasswordVersion: 1, PasswordChanged: true, CanShell: true})
	origAllowShell := AllowShell
	AllowShell = true
	t.Cleanup(func() { AllowShell = origAllowShell })
	origCheckOrigin := upgrader.CheckOrigin
	upgrader.CheckOrigin = func(r *http.Request) bool { return true }
	t.Cleanup(func() { upgrader.CheckOrigin = origCheckOrigin })

	token := issueTestAccessToken(t, &UserClaims{ID: 1, IsAdmin: true, PasswordVersion: 1, PasswordChanged: true})
	cli, err := client.NewClientWithOpts(client.WithHTTPClient(&http.Client{Transport: &mockDockerRoundTripper{handler: shellExecRoundTripper("target", "alpine", true)}}), client.WithVersion("1.41"))
	require.NoError(t, err)

	e := echo.New()
	e.GET("/ws/shell/:id", handleGETWsShellId(cli))
	var wg sync.WaitGroup
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wg.Add(1)
		defer wg.Done()
		e.ServeHTTP(w, r)
	}))
	defer func() {
		srv.Close()
		wg.Wait()
	}()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/shell/c1"
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, wsBearerHeader(token))
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("loopback dial not permitted: %v", err)
		}
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, msg, err := conn.ReadMessage()
	require.NoError(t, err)
	assert.Contains(t, string(msg), "Failed to create terminal session")

	var audit db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "SHELL").First(&audit).Error, "opening a shell is audited")
	assert.Equal(t, "Container:target", audit.Resource)
	assert.Equal(t, "wsAdmin1", audit.Username)
	assert.Equal(t, "Success", audit.Status)

	// ... and that entry is exactly what accounts for the exec the daemon reports for it.
	entry := AuditEntry{Time: audit.Timestamp, Username: audit.Username, Action: audit.Action, Resource: audit.Resource, Status: audit.Status}
	assert.NotNil(t, findAttribution(detectionCandidate{Corr: corrExec, Subject: "target", ContainerID: "longid123"}, []AuditEntry{entry}))
	assert.Nil(t, findAttribution(detectionCandidate{Corr: corrExec, Subject: "target-2", ContainerID: "other"}, []AuditEntry{entry}))
}

func TestMCPExecIsAuditedBeforeTheCommandRuns(t *testing.T) {
	setupMCPTestDB()
	cli := mockDockerClientWithRoundTripper(t, mockHandlerForMCP)
	origAllowShell := AllowShell
	AllowShell = true
	t.Cleanup(func() { AllowShell = origAllowShell })

	var auditedWhileRunning []db.AuditLog
	origRunner := mcpExecCommandRunner
	mcpExecCommandRunner = func(ctx context.Context, cli *client.Client, containerID, command string) (int, string, string, error) {
		db.GormDB.Where("action = ?", "EXEC").Find(&auditedWhileRunning)
		return 0, "ok", "", nil
	}
	t.Cleanup(func() { mcpExecCommandRunner = origRunner })

	ctx := context.WithValue(context.Background(), "userClaims", &UserClaims{ID: 1, IsAdmin: true, CanShell: true})
	res, _ := mcpExecuteContainerCommandHandler(cli)(ctx, mockMCPRequestWithMap("execute_container_command", map[string]interface{}{"container_id": "c1", "command": "sleep 90 # secret-token-123"}))
	require.False(t, res.IsError)

	require.Len(t, auditedWhileRunning, 1, "the exec is on record before it starts, so a slow command still matches its audit entry")
	assert.Equal(t, "Started", auditedWhileRunning[0].Status)
	assert.NotContains(t, auditedWhileRunning[0].Message, "secret-token-123", "the command line is not copied into the early entry")

	var all []db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", "EXEC").Order("id asc").Find(&all).Error)
	require.Len(t, all, 2)
	assert.Equal(t, "Success", all[1].Status)
	entry := AuditEntry{Time: auditedWhileRunning[0].Timestamp, Action: "EXEC", Resource: auditedWhileRunning[0].Resource, Status: "Started"}
	assert.NotNil(t, findAttribution(detectionCandidate{Corr: corrExec, Subject: "c1", ContainerID: "c1"}, []AuditEntry{entry}), "and the detection counts it as LightHouse's own activity")
}
