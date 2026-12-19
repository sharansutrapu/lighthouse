package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

const (
	// postureLocalNode is the NodeID of the daemon LightHouse itself talks to;
	// the event bus uses the same convention. Remote (spoke) nodes are not
	// evaluated: the hub only holds an inventory of their containers, not the
	// inspect data the rules need.
	postureLocalNode = ""

	postureInspectJobs  = 4
	postureScanDebounce = 30 * time.Second
)

// Caps on what one evaluation looks at; variables so tests can lower them.
var (
	postureMaxContainers = 2000
	postureMaxImages     = 500
)

var (
	errPostureDocker = errors.New("docker is unavailable")
	errPostureBusy   = errors.New("an evaluation is already running")
)

// postureAlert delivers an alert event; a variable so tests can observe it.
var postureAlert = func(eventType, subject, details string) {
	if alerts.Global != nil {
		alerts.Global.TriggerContainerEvent(eventType, subject, details)
	}
}

func init() {
	db.RegisterAlertRuleSeeds(db.AlertRule{
		Name: "Posture: New Critical Finding", ContainerPattern: ".*", EventTypes: "posture_critical",
		CooldownSeconds: 300, EnableGenericWebhook: true, Enabled: false,
	})
}

// PostureEvaluation summarises one full evaluation. Names of containers that
// could not be read are kept out of its JSON: the scan endpoint is open to
// accounts that may not see every container.
type PostureEvaluation struct {
	StartedAt       time.Time      `json:"started_at"`
	FinishedAt      time.Time      `json:"finished_at"`
	Containers      int            `json:"containers"`
	Images          int            `json:"images"`
	Score           int            `json:"score"`
	Counts          map[string]int `json:"counts"`
	Opened          int            `json:"opened"`
	Fixed           int            `json:"fixed"`
	UnreadableCount int            `json:"unreadable"`
	Unreadable      []string       `json:"-"`
}

// postureEngine collects facts from Docker, runs the rules and stores the
// findings. Only one full evaluation runs at a time.
type postureEngine struct {
	cli     *client.Client
	now     func() time.Time
	run     sync.Mutex
	lastRun atomic.Int64 // unix nanoseconds the last full evaluation started
}

func newPostureEngine(cli *client.Client) *postureEngine {
	return &postureEngine{cli: cli, now: time.Now}
}

var postureEngines sync.Map // *client.Client -> *postureEngine

// sharedPostureEngine returns the engine for a Docker client, so the worker
// and the REST handlers share one lock and one debounce.
func sharedPostureEngine(cli *client.Client) *postureEngine {
	if e, ok := postureEngines.Load(cli); ok {
		return e.(*postureEngine)
	}
	e, _ := postureEngines.LoadOrStore(cli, newPostureEngine(cli))
	return e.(*postureEngine)
}

// scanWait returns how long a manual scan must still wait to respect the debounce.
func (e *postureEngine) scanWait() time.Duration {
	last := e.lastRun.Load()
	if last == 0 {
		return 0
	}
	if wait := postureScanDebounce - e.now().Sub(time.Unix(0, last)); wait > 0 {
		return wait
	}
	return 0
}

// EvaluateAll runs a full evaluation, waiting for one in progress to finish.
func (e *postureEngine) EvaluateAll(ctx context.Context) (*PostureEvaluation, error) {
	e.run.Lock()
	defer e.run.Unlock()
	return e.evaluateAllLocked(ctx)
}

// TryEvaluateAll runs a full evaluation unless one is already running.
func (e *postureEngine) TryEvaluateAll(ctx context.Context) (*PostureEvaluation, error) {
	if !e.run.TryLock() {
		return nil, errPostureBusy
	}
	defer e.run.Unlock()
	return e.evaluateAllLocked(ctx)
}

func summaryName(c container.Summary) string {
	if len(c.Names) > 0 {
		return strings.TrimPrefix(c.Names[0], "/")
	}
	if len(c.ID) > 12 {
		return c.ID[:12]
	}
	return c.ID
}

func (e *postureEngine) evaluateAllLocked(ctx context.Context) (*PostureEvaluation, error) {
	if e.cli == nil {
		return nil, errPostureDocker
	}
	started := e.now()
	e.lastRun.Store(started.UnixNano())
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	info, err := e.cli.Info(ctx, client.InfoOptions{})
	if err != nil {
		return nil, fmt.Errorf("docker info: %w", err)
	}
	list, err := e.cli.ContainerList(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	items := list.Items
	var beyondCap []container.Summary
	if len(items) > postureMaxContainers {
		items, beyondCap = items[:postureMaxContainers], items[postureMaxContainers:]
	}

	facts, unreadable := e.inspectAll(ctx, items, started)
	// Containers past the cap are treated like unreadable ones: reported as not
	// evaluated and their findings left alone, never closed for want of a look.
	unreadable = append(unreadable, beyondCap...)
	host := buildHostFacts(info.Info, facts)
	// A container that could not be read still runs its image, so the image
	// keeps being evaluated instead of its findings flapping closed and open.
	uses := make([]imageUse, 0, len(list.Items))
	for _, f := range facts {
		uses = append(uses, imageUse{ref: f.Image, container: f.Name})
	}
	unreadableNames := make([]string, 0, len(unreadable))
	for _, s := range unreadable {
		unreadableNames = append(unreadableNames, summaryName(s))
		uses = append(uses, imageUse{ref: s.Image, container: summaryName(s)})
	}
	images, imagesBeyondCap := e.collectImages(ctx, uses, started)

	hits := evaluateHostRules(&host, started)
	for i := range facts {
		hits = append(hits, evaluateContainerRules(&facts[i], started)...)
	}
	for i := range images {
		hits = append(hits, evaluateImageRules(&images[i], started)...)
	}

	skip := make(map[string]bool, len(unreadableNames)+len(imagesBeyondCap))
	for _, name := range unreadableNames {
		skip[postureKindContainer+"\x00"+name] = true
	}
	for _, ref := range imagesBeyondCap {
		skip[postureKindImage+"\x00"+ref] = true
	}
	scope := postureScope{NodeID: postureLocalNode, Kinds: []string{postureKindContainer, postureKindImage, postureKindHost}, Skip: skip}
	transitions, err := posturePersist(scope, hits, started)
	if err != nil {
		return nil, fmt.Errorf("store findings: %w", err)
	}

	open, err := postureOpenFindings(postureLocalNode)
	if err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	score := postureScore(postureScoreItems(open))
	counts := postureCountsOf(open)
	finished := e.now()

	postureMarkEvaluation(started)
	if _, err := postureRecordSnapshot(postureLocalNode, score, counts, finished); err != nil {
		return nil, fmt.Errorf("record snapshot: %w", err)
	}
	posturePrune(finished)
	syncPostureAttention(transitions, open, true)

	ev := &PostureEvaluation{
		StartedAt: started, FinishedAt: finished, Containers: len(facts), Images: len(images),
		Score: score, Counts: counts, Unreadable: unreadableNames, UnreadableCount: len(unreadableNames),
	}
	for _, t := range transitions {
		switch t.To {
		case postureStatusOpen:
			ev.Opened++
		case postureStatusFixed:
			ev.Fixed++
		}
	}
	return ev, nil
}

// inspectAll reads every container's configuration with bounded concurrency.
// Containers that cannot be inspected (for example removed in the meantime)
// are returned as they were listed so their findings are left alone this round.
func (e *postureEngine) inspectAll(ctx context.Context, items []container.Summary, now time.Time) ([]ContainerFacts, []container.Summary) {
	results := make([]*ContainerFacts, len(items))
	var wg sync.WaitGroup
	sem := make(chan struct{}, postureInspectJobs)
	for i := range items {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			insp, err := e.cli.ContainerInspect(ictx, items[i].ID, client.ContainerInspectOptions{})
			if err != nil {
				return
			}
			f := buildContainerFacts(insp.Container, now)
			f.MemUsageBytes = postureLiveMemory(f.ID)
			results[i] = &f
		}(i)
	}
	wg.Wait()

	var facts []ContainerFacts
	var unreadable []container.Summary
	for i, r := range results {
		if r == nil {
			unreadable = append(unreadable, items[i])
			continue
		}
		facts = append(facts, *r)
	}
	return facts, unreadable
}

// postureLiveMemory returns the live working set the stats poller holds for a
// container, or 0.
func postureLiveMemory(id string) int64 {
	liveStatsMu.RLock()
	defer liveStatsMu.RUnlock()
	if s, ok := liveStatsCache[id]; ok {
		return s.Memory
	}
	if len(id) > 12 {
		if s, ok := liveStatsCache[id[:12]]; ok {
			return s.Memory
		}
	}
	return 0
}

// imageUse says that a container runs an image reference.
type imageUse struct {
	ref       string
	container string
}

// collectImages builds the facts of every image a container runs: age from the
// image itself, vulnerability counts from the latest stored scan. References
// past the cap are returned instead of evaluated, so the caller can leave their
// findings alone.
func (e *postureEngine) collectImages(ctx context.Context, uses []imageUse, now time.Time) (images []ImageFacts, beyondCap []string) {
	users := map[string][]string{}
	var order []string
	for _, u := range uses {
		ref := strings.TrimSpace(u.ref)
		if ref == "" {
			continue
		}
		if _, ok := users[ref]; !ok {
			order = append(order, ref)
		}
		users[ref] = append(users[ref], u.container)
	}
	if len(order) > postureMaxImages {
		order, beyondCap = order[:postureMaxImages], order[postureMaxImages:]
	}

	images = make([]ImageFacts, len(order))
	suppressions, _ := scanner.LoadSuppressions(now)
	var wg sync.WaitGroup
	sem := make(chan struct{}, postureInspectJobs)
	for i, ref := range order {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, ref string) {
			defer wg.Done()
			defer func() { <-sem }()
			var created time.Time
			ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if img, err := e.cli.ImageInspect(ictx, ref); err == nil {
				created, _ = time.Parse(time.RFC3339Nano, img.Created)
			}
			scan, at := postureLatestScan(ref, suppressions)
			images[i] = buildImageFacts(ref, created, scan, at, users[ref], now)
		}(i, ref)
	}
	wg.Wait()
	return images, beyondCap
}

// scanCacheKey identifies one stored scan row; rows never change, so what was
// parsed from them can be reused (the size and time guard against a database
// that was replaced while the process kept running).
type scanCacheKey struct {
	id   int
	at   int64
	size int
}

var (
	postureScanCache     sync.Map // scanCacheKey -> postureScanDoc
	postureScanCacheSize atomic.Int32
)

// postureLatestScan returns the counts of the newest stored scan of an image
// reference (matching "nginx", "nginx:latest" and "docker.io/library/nginx:latest"
// alike), or nil when the image was never scanned. Findings hidden by an active
// suppression in set do not count.
func postureLatestScan(ref string, set *scanner.SuppressionSet) (*postureScanCounts, time.Time) {
	canonical := canonicalImageRef(ref)
	candidates := []string{ref, canonical, strings.TrimPrefix(canonical, "docker.io/library/"), strings.TrimPrefix(canonical, "docker.io/")}
	var row db.ImageScanResult
	if err := db.GormDB.Where("image IN ?", candidates).Order("created_at desc").Order("id desc").Limit(1).Find(&row).Error; err != nil || row.ID == 0 {
		return nil, time.Time{}
	}
	key := scanCacheKey{id: row.ID, at: row.CreatedAt.UnixNano(), size: len(row.Result)}
	if cached, ok := postureScanCache.Load(key); ok {
		counts := cached.(postureScanDoc).counts(set, row.Image)
		return &counts, row.CreatedAt
	}
	doc := parseScanDoc(row.Result)
	if postureScanCacheSize.Add(1) > 1000 {
		postureScanCache.Range(func(k, _ interface{}) bool { postureScanCache.Delete(k); return true })
		postureScanCacheSize.Store(1)
	}
	postureScanCache.Store(key, doc)
	counts := doc.counts(set, row.Image)
	return &counts, row.CreatedAt
}

// EvaluateContainer re-evaluates one container after a create, start or update
// event. Image findings are left for the next full evaluation.
func (e *postureEngine) EvaluateContainer(ctx context.Context, idOrName string) error {
	if e.cli == nil {
		return errPostureDocker
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	insp, err := e.cli.ContainerInspect(ctx, idOrName, client.ContainerInspectOptions{})
	if err != nil {
		return err
	}
	now := e.now()
	f := buildContainerFacts(insp.Container, now)
	f.MemUsageBytes = postureLiveMemory(f.ID)
	return e.persistContainer(f.Name, evaluateContainerRules(&f, now), now)
}

// ForgetContainer closes the findings of a container that no longer exists.
func (e *postureEngine) ForgetContainer(name string) error {
	return e.persistContainer(name, nil, e.now())
}

func (e *postureEngine) persistContainer(name string, hits []postureHit, now time.Time) error {
	scope := postureScope{NodeID: postureLocalNode, Kinds: []string{postureKindContainer}, Subjects: []string{name}}
	transitions, err := posturePersist(scope, hits, now)
	if err != nil {
		return err
	}
	var open []PostureFinding
	if err := db.GormDB.Where("node_id = ? AND status = ? AND subject_kind = ? AND subject = ?", postureLocalNode, postureStatusOpen, postureKindContainer, name).Find(&open).Error; err != nil {
		return err
	}
	syncPostureAttention(transitions, open, false)
	return nil
}

func postureAttentionKey(f PostureFinding) string {
	return "posture:" + f.RuleID + ":" + f.Subject
}

func postureAttentionWorthy(f PostureFinding) bool {
	return f.Status == postureStatusOpen && (f.Severity == postureCritical || f.Severity == postureHigh)
}

// syncPostureAttention keeps the attention inbox and the alerts in step with
// the findings: critical and high findings that are open are raised (the call
// is idempotent), findings that were fixed or accepted are resolved, and a
// full evaluation retires every posture item whose finding is gone. It runs
// after the database transaction: the database has a single connection.
func syncPostureAttention(transitions []postureTransition, open []PostureFinding, full bool) {
	for _, t := range transitions {
		if t.To == postureStatusOpen && t.Finding.Severity == postureCritical {
			title := t.Finding.RuleID
			if r := postureRuleByID(t.Finding.RuleID); r != nil {
				title = r.Title
			}
			postureAlert("posture_critical", t.Finding.Subject, fmt.Sprintf("%s: %s. %s", title, t.Finding.Subject, t.Finding.Detail))
		}
		if t.To != postureStatusOpen {
			_, _ = ResolveAttention(postureAttentionKey(t.Finding), "finding "+t.To)
		}
	}
	keep := make([]string, 0, len(open))
	for _, f := range open {
		if !postureAttentionWorthy(f) {
			continue
		}
		keep = append(keep, postureAttentionKey(f))
		postureRaiseAttention(f)
	}
	if full {
		_, _ = ResolveAttentionExcept("posture", "posture", keep, "no longer detected")
	}
}

func postureRaiseAttention(f PostureFinding) {
	severity := AttentionHigh
	if f.Severity == postureCritical {
		severity = AttentionCritical
	}
	title := f.RuleID
	if r := postureRuleByID(f.RuleID); r != nil {
		title = r.Title
	}
	subjectKind := f.SubjectKind
	if subjectKind == postureKindHost {
		subjectKind = "system"
	}

	evidence := map[string]interface{}{"rule": f.RuleID, "finding_id": f.ID}
	if f.EvidenceJSON != "" {
		var ev map[string]string
		if json.Unmarshal([]byte(f.EvidenceJSON), &ev) == nil {
			for k, v := range ev {
				evidence[k] = v
			}
		}
	}
	actions := []AttentionAction{}
	if f.FixOp != "" {
		var params map[string]string
		_ = json.Unmarshal([]byte(f.FixParamsJSON), &params)
		actions = append(actions, AttentionAction{Label: f.FixLabel, OpID: f.FixOp, Params: params})
	}
	if f.FixURL != "" {
		actions = append(actions, AttentionAction{Label: f.FixLabel, URL: f.FixURL})
	}
	actions = append(actions, AttentionAction{Label: "Open posture", URL: "/posture"})

	_, _ = RaiseAttention(AttentionInput{
		Key: postureAttentionKey(f), Kind: "posture", Source: "posture", Severity: severity,
		Title: title + ": " + f.Subject, Detail: f.Detail + " " + f.Remediation, Evidence: evidence, Actions: actions,
		SubjectKind: subjectKind, Subject: f.Subject, NodeID: f.NodeID, Project: f.Project,
	})
}
