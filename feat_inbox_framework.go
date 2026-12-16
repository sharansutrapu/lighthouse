package main

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/client"

	"lighthouse/db"
)

// The Attention Inbox detector framework.
//
// A Detector looks at one aspect of the system and returns every situation that
// needs a human right now. The inbox worker runs each detector on its own
// interval and turns the result into attention items through RaiseAttention.
// When a run succeeds, items the detector did not report again are closed, so
// an item disappears by itself once its cause is gone. A run that fails (Docker
// is down, the database is busy, the detector panics) never closes anything: it
// only shows up in the detector status list.

const (
	inboxSource             = "inbox"
	defaultDetectorInterval = time.Minute
	defaultDetectorTimeout  = 45 * time.Second
	maxDetectorItems        = 1000

	attentionRetention = 30 * 24 * time.Hour
	snoozeWakeInterval = 30 * time.Second
	pruneInterval      = 10 * time.Minute

	// inboxStartDelay and inboxStagger spread the first run of the detectors so
	// they do not all hit Docker and the database in the same second at boot.
	inboxStartDelay = 5 * time.Second
	inboxStagger    = 2 * time.Second
)

// attentionRowCap bounds the attention_items table.
var attentionRowCap = 5000

// Detector is one source of attention items.
type Detector struct {
	// Name identifies the detector in the status list. It must be unique.
	Name string
	// Interval is how often Run is called (default one minute).
	Interval time.Duration
	// Timeout bounds one run (default 45 seconds).
	Timeout time.Duration
	// Source and Kind are stamped on every item the detector returns and scope
	// the automatic closing of items that stopped being reported. They default
	// to "inbox" and Name; a Source/Kind pair belongs to exactly one detector.
	Source string
	Kind   string
	// Run returns the complete set of current situations. It must tolerate a nil
	// or unreachable Docker client. Returning an error together with some items
	// raises those items but closes none, which is the right answer when the
	// data was only partly available.
	Run func(ctx context.Context, env DetectorEnv) ([]AttentionInput, error)
}

var (
	detectorsMu  sync.RWMutex
	detectorList []Detector
)

func withDetectorDefaults(d Detector) Detector {
	if d.Interval <= 0 {
		d.Interval = defaultDetectorInterval
	}
	if d.Timeout <= 0 {
		d.Timeout = defaultDetectorTimeout
	}
	if d.Source == "" {
		d.Source = inboxSource
	}
	if d.Kind == "" {
		d.Kind = d.Name
	}
	return d
}

// RegisterDetector adds a detector. Call it from init(). It panics on a
// duplicate or incomplete definition so mistakes surface at start-up.
func RegisterDetector(d Detector) {
	d = withDetectorDefaults(d)
	if strings.TrimSpace(d.Name) == "" || d.Run == nil {
		panic("RegisterDetector: Name and Run are required")
	}
	detectorsMu.Lock()
	defer detectorsMu.Unlock()
	for _, existing := range detectorList {
		if existing.Name == d.Name {
			panic("RegisterDetector: duplicate detector " + d.Name)
		}
		if existing.Source == d.Source && existing.Kind == d.Kind {
			panic("RegisterDetector: " + d.Name + " and " + existing.Name + " would close each other's items (same source and kind)")
		}
	}
	detectorList = append(detectorList, d)
}

func registeredDetectors() []Detector {
	detectorsMu.RLock()
	defer detectorsMu.RUnlock()
	return append([]Detector(nil), detectorList...)
}

// ─── status ──────────────────────────────────────────────────────────────────

// DetectorStatus is what the inbox reports about one detector.
type DetectorStatus struct {
	Name      string     `json:"name"`
	LastRun   *time.Time `json:"last_run"`
	LastError string     `json:"last_error"`
}

type detectorState struct {
	lastRun   time.Time
	lastError string
}

var (
	detectorStateMu sync.Mutex
	detectorStates  = map[string]detectorState{}
)

func recordDetectorRun(name string, at time.Time, err error) {
	msg := ""
	if err != nil {
		msg = safeText(err.Error(), 300)
	}
	detectorStateMu.Lock()
	prev := detectorStates[name]
	detectorStates[name] = detectorState{lastRun: at, lastError: msg}
	detectorStateMu.Unlock()
	if msg != "" && msg != prev.lastError {
		log.Printf("[Inbox] detector %q failed: %s", name, msg)
	}
}

// detectorStatuses lists every registered detector, including those that have
// not run yet, ordered by name.
func detectorStatuses() []DetectorStatus {
	list := registeredDetectors()
	detectorStateMu.Lock()
	defer detectorStateMu.Unlock()
	out := make([]DetectorStatus, 0, len(list))
	for _, d := range list {
		st := DetectorStatus{Name: d.Name}
		if s, ok := detectorStates[d.Name]; ok {
			last := s.lastRun
			st.LastRun, st.LastError = &last, s.lastError
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ─── running ─────────────────────────────────────────────────────────────────

// runDetectorGuarded calls Run with a deadline and a recover, and gives up on
// it when the deadline passes even if Run ignores its context, so one hung
// detector cannot stall its own schedule.
func runDetectorGuarded(ctx context.Context, d Detector, env DetectorEnv) ([]AttentionInput, error) {
	runCtx, cancel := context.WithTimeout(ctx, d.Timeout)
	defer cancel()

	type outcome struct {
		items []AttentionInput
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[Inbox] detector %q panicked: %v", d.Name, r)
				done <- outcome{err: fmt.Errorf("detector panicked: %v", r)}
			}
		}()
		items, err := d.Run(runCtx, env)
		done <- outcome{items, err}
	}()

	select {
	case res := <-done:
		return res.items, res.err
	case <-runCtx.Done():
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("timed out after %s", d.Timeout)
	}
}

// sanitizeAttentionInput stamps the detector's identity on an item and keeps
// its text and size within bounds.
func sanitizeAttentionInput(in AttentionInput, d Detector) AttentionInput {
	in.Source, in.Kind = d.Source, d.Kind
	in.Key = truncateRunes(strings.TrimSpace(in.Key), 250)
	in.Title = truncateRunes(strings.TrimSpace(in.Title), 200)
	in.Detail = truncateRunes(strings.TrimSpace(in.Detail), 2000)
	if !validAttentionSeverity(in.Severity) {
		in.Severity = AttentionMedium
	}
	if len(in.Actions) > 6 {
		in.Actions = in.Actions[:6]
	}
	return in
}

// executeDetector performs one run of d: it raises what the detector found and
// closes the detector's items that were not found again. It returns the run's
// error, which is also recorded in the status list.
func executeDetector(ctx context.Context, d Detector, env DetectorEnv) error {
	items, runErr := runDetectorGuarded(ctx, d, env)
	if ctx.Err() != nil {
		return ctx.Err() // shutting down: a half-finished run says nothing
	}
	if len(items) > maxDetectorItems {
		items, runErr = nil, fmt.Errorf("returned %d items, over the limit of %d", len(items), maxDetectorItems)
	}

	keep := make([]string, 0, len(items))
	var raiseErr error
	for _, in := range items {
		in = sanitizeAttentionInput(in, d)
		if _, err := RaiseAttention(in); err != nil {
			raiseErr = err
			continue
		}
		keep = append(keep, in.Key)
	}

	err := runErr
	if err == nil {
		err = raiseErr
	}
	if err == nil {
		if _, rerr := ResolveAttentionExcept(d.Source, d.Kind, keep, "Resolved automatically: no longer detected."); rerr != nil {
			err = rerr
		}
	}
	recordDetectorRun(d.Name, env.Now, err)
	return err
}

func runDetectorLoop(ctx context.Context, d Detector, firstDelay time.Duration, cli *client.Client) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[Inbox] detector loop %q crashed: %v", d.Name, r)
		}
	}()
	timer := time.NewTimer(firstDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		_ = executeDetector(ctx, d, newDetectorEnv(cli))
		timer.Reset(d.Interval)
	}
}

// detectorStartDelay spreads the first runs: detector i starts i staggers after
// the initial delay.
func detectorStartDelay(index int) time.Duration {
	return inboxStartDelay + time.Duration(index)*inboxStagger
}

// inboxWorker runs every registered detector on its own schedule and keeps the
// table tidy. It returns when ctx is cancelled.
func inboxWorker(ctx context.Context, cli *client.Client) {
	var wg sync.WaitGroup
	for i, d := range registeredDetectors() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runDetectorLoop(ctx, d, detectorStartDelay(i), cli)
		}()
	}
	inboxMaintenance(ctx)
	wg.Wait()
}

func inboxMaintenance(ctx context.Context) {
	tidy := func() {
		wakeExpiredSnoozes(time.Now())
	}
	prune := func() {
		if _, err := pruneAttentionItems(time.Now()); err != nil {
			log.Printf("[Inbox] retention failed: %v", err)
		}
	}
	tidy()
	prune()

	wake := time.NewTicker(snoozeWakeInterval)
	defer wake.Stop()
	retention := time.NewTicker(pruneInterval)
	defer retention.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake.C:
			tidy()
		case <-retention.C:
			prune()
		}
	}
}

// ─── housekeeping ────────────────────────────────────────────────────────────

// wakeExpiredSnoozes reopens snoozed items whose snooze has ended. Detectors
// that keep reporting an item reopen it themselves; this covers items nobody is
// reporting right now.
func wakeExpiredSnoozes(now time.Time) int64 {
	var snoozed []AttentionItem
	if err := db.GormDB.Select("id", "snoozed_until").Where("status = ?", AttentionSnoozed).Find(&snoozed).Error; err != nil {
		return 0
	}
	var woken int64
	for _, it := range snoozed {
		if it.SnoozedUntil != nil && it.SnoozedUntil.After(now) {
			continue
		}
		res := db.GormDB.Model(&AttentionItem{}).Where("id = ? AND status = ?", it.ID, AttentionSnoozed).
			Updates(map[string]interface{}{"status": AttentionOpen, "snoozed_until": nil})
		woken += res.RowsAffected
	}
	return woken
}

// pruneAttentionItems deletes resolved items older than the retention period
// and, if the table is still over its row cap, the least valuable rows: resolved
// items first (oldest first), then the stalest low-severity items.
func pruneAttentionItems(now time.Time) (int64, error) {
	res := db.GormDB.Where("status = ? AND resolved_at < ?", AttentionResolved, now.Add(-attentionRetention)).Delete(&AttentionItem{})
	if res.Error != nil {
		return 0, res.Error
	}
	deleted := res.RowsAffected

	var total int64
	if err := db.GormDB.Model(&AttentionItem{}).Count(&total).Error; err != nil {
		return deleted, err
	}
	excess := int(total) - attentionRowCap
	if excess <= 0 {
		return deleted, nil
	}

	var ids []uint
	if err := db.GormDB.Model(&AttentionItem{}).Where("status = ?", AttentionResolved).
		Order("resolved_at ASC, id ASC").Limit(excess).Pluck("id", &ids).Error; err != nil {
		return deleted, err
	}
	if len(ids) > 0 {
		r := db.GormDB.Where("id IN ?", ids).Delete(&AttentionItem{})
		if r.Error != nil {
			return deleted, r.Error
		}
		deleted += r.RowsAffected
		excess -= len(ids)
	}
	if excess <= 0 {
		return deleted, nil
	}

	ids = nil
	if err := db.GormDB.Model(&AttentionItem{}).Order(attentionRankSQL+" ASC, last_seen ASC, id ASC").
		Limit(excess).Pluck("id", &ids).Error; err != nil {
		return deleted, err
	}
	if len(ids) > 0 {
		r := db.GormDB.Where("id IN ?", ids).Delete(&AttentionItem{})
		if r.Error != nil {
			return deleted, r.Error
		}
		deleted += r.RowsAffected
	}
	return deleted, nil
}

func init() {
	RegisterFeatureWorker("inbox", inboxWorker)
}
