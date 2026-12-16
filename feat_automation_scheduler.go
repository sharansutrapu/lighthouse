package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/moby/moby/client"
)

// The scheduler runs operations from the persisted `schedules` table. Each
// tick looks at the stored NextRunAt of every enabled schedule, so a restart
// loses nothing: whatever came due while LightHouse was down is handled by the
// schedule's missed-run policy. The next run is stored before the operation
// starts, which makes a crash during a run cost at most that one run and never
// repeats it.

const (
	schedulerTick        = 15 * time.Second
	schedulerMissedGrace = 90 * time.Second
	schedulerRunTimeout  = 10 * time.Minute
	schedulerBatch       = 100
	autoPruneEvery       = time.Hour
)

func init() {
	RegisterFeatureWorker("scheduler", schedulerWorker)
}

// autoOpRunner is the seam through which scheduled work reaches the operation
// pipeline; production uses RunOperation, tests substitute a fake.
type autoOpRunner func(ctx context.Context, cli *client.Client, actor Actor, opID string, params map[string]string, opts RunOptions) (*RunReport, error)

type autoScheduler struct {
	cli     *client.Client
	now     func() time.Time
	run     autoOpRunner
	health  func(ctx context.Context, cli *client.Client, container string) (string, error)
	notify  func(message string)
	timeout time.Duration

	mu      sync.Mutex
	ctx     context.Context
	running map[uint]bool
	wg      sync.WaitGroup
}

var errScheduleBusy = errors.New("the schedule is already running")

func newAutoScheduler(cli *client.Client) *autoScheduler {
	return &autoScheduler{
		cli:     cli,
		now:     time.Now,
		run:     RunOperation,
		health:  autoContainerHealth,
		notify:  func(message string) { alerts.Global.TriggerSystemAlert("schedule_failed", message) },
		timeout: schedulerRunTimeout,
		ctx:     context.Background(),
		running: map[uint]bool{},
	}
}

var (
	autoSharedSchedMu sync.Mutex
	autoSharedSched   *autoScheduler
)

// autoSharedScheduler is the one scheduler the worker and the REST "run now"
// endpoint share, so that they never run the same schedule at the same time.
func autoSharedScheduler(cli *client.Client) *autoScheduler {
	autoSharedSchedMu.Lock()
	defer autoSharedSchedMu.Unlock()
	if autoSharedSched == nil {
		autoSharedSched = newAutoScheduler(cli)
	}
	return autoSharedSched
}

func schedulerWorker(ctx context.Context, cli *client.Client) {
	s := autoSharedScheduler(cli)
	s.mu.Lock()
	s.ctx = ctx
	s.mu.Unlock()
	s.recoverInterrupted()

	ticker := time.NewTicker(schedulerTick)
	defer ticker.Stop()
	prune := time.NewTicker(autoPruneEvery)
	defer prune.Stop()
	s.tick(ctx)
	for {
		select {
		case <-ctx.Done():
			s.wg.Wait()
			return
		case <-ticker.C:
			s.tick(ctx)
		case <-prune.C:
			pruneAutomationData(s.now())
		}
	}
}

// recoverInterrupted marks runs that were in progress when the process stopped.
func (s *autoScheduler) recoverInterrupted() {
	err := db.GormDB.Model(&Schedule{}).Where("last_status = ?", schedStatusRunning).
		Updates(map[string]interface{}{"last_status": schedStatusInterrupted, "last_message": "LightHouse stopped while this run was in progress"}).Error
	if err != nil {
		log.Printf("[Scheduler] could not reset interrupted runs: %v", err)
	}
}

// tick starts every schedule that is due. Runs go on in the background so one
// slow operation never delays the others.
func (s *autoScheduler) tick(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[Scheduler] tick crashed: %v", r)
		}
	}()
	now := s.now()
	var due []Schedule
	err := db.GormDB.Where("enabled = ? AND (next_run_at IS NULL OR next_run_at <= ?)", true, now.UTC()).
		Order("next_run_at").Limit(schedulerBatch).Find(&due).Error
	if err != nil {
		log.Printf("[Scheduler] could not load due schedules: %v", err)
		return
	}
	for _, sch := range due {
		s.dispatch(ctx, sch, now)
	}
}

// autoScheduleTiming parses a schedule's expression and zone.
func autoScheduleTiming(expr, tz string) (*cronSchedule, *time.Location, error) {
	cs, err := parseCronExpr(expr)
	if err != nil {
		return nil, nil, err
	}
	loc, err := cronLoadZone(tz)
	if err != nil {
		return nil, nil, err
	}
	return cs, loc, nil
}

func (s *autoScheduler) dispatch(ctx context.Context, sch Schedule, now time.Time) {
	cs, loc, err := autoScheduleTiming(sch.CronExpr, sch.Timezone)
	if err != nil {
		s.disable(sch.ID, RunFailed, "invalid schedule: "+err.Error())
		return
	}
	next := cs.next(now, loc)
	if next.IsZero() {
		s.disable(sch.ID, RunFailed, "the schedule has no further runs")
		return
	}
	if sch.NextRunAt == nil {
		s.update(sch.ID, map[string]interface{}{"next_run_at": next.UTC()})
		return
	}
	missed := now.Sub(*sch.NextRunAt) > schedulerMissedGrace
	switch {
	case s.isRunning(sch.ID):
		s.skip(sch.ID, next, "skipped: the previous run is still in progress")
	case missed && sch.MissedRunPolicy != schedMissedRunOnce:
		s.skip(sch.ID, next, fmt.Sprintf("skipped the run due at %s: LightHouse was not running", sch.NextRunAt.UTC().Format(time.RFC3339)))
	default:
		s.start(ctx, sch, now, next)
	}
}

func (s *autoScheduler) start(ctx context.Context, sch Schedule, now, next time.Time) {
	if !s.tryLock(sch.ID) {
		s.skip(sch.ID, next, "skipped: the previous run is still in progress")
		return
	}
	s.update(sch.ID, map[string]interface{}{
		"next_run_at": next.UTC(), "last_run_at": now.UTC(), "last_status": schedStatusRunning, "last_message": "",
	})
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.unlock(sch.ID)
		out := s.execute(ctx, sch, RunOptions{}, true)
		s.finish(sch, out)
	}()
}

// autoSchedOutcome is the result of one execution of a schedule.
type autoSchedOutcome struct {
	Status  string
	Message string
	RunID   uint
	Report  *RunReport
}

// execute runs the schedule's operation as the schedule, with its owner's live
// permissions. honorHealth applies SkipIfUnhealthy (a person pressing "run
// now" overrides it).
func (s *autoScheduler) execute(ctx context.Context, sch Schedule, opts RunOptions, honorHealth bool) autoSchedOutcome {
	runCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	params := autoDecodeParams(sch.ParamsJSON)
	if honorHealth && sch.SkipIfUnhealthy && params["container"] != "" {
		if status, err := s.health(runCtx, s.cli, params["container"]); err == nil && status == "unhealthy" {
			return autoSchedOutcome{Status: schedStatusSkipped, Message: fmt.Sprintf("skipped: container %s is unhealthy", params["container"])}
		}
	}

	actor := Actor{Kind: ActorSchedule, UserID: int(sch.OwnerUserID), Via: fmt.Sprintf("schedule #%d %s", sch.ID, sch.Name)}
	report, err := s.safeRun(runCtx, actor, sch.OpID, params, opts)
	switch {
	case ctx.Err() != nil:
		return autoSchedOutcome{Status: schedStatusInterrupted, Message: "LightHouse stopped while this run was in progress"}
	case report == nil:
		return autoSchedOutcome{Status: RunFailed, Message: autoErrText(err)}
	}
	out := autoSchedOutcome{Status: report.Run.Status, Message: report.Run.Message, RunID: report.Run.ID, Report: report}
	if out.Message == "" {
		out.Message = autoErrText(err)
	}
	return out
}

func autoErrText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *autoScheduler) safeRun(ctx context.Context, actor Actor, opID string, params map[string]string, opts RunOptions) (report *RunReport, err error) {
	defer func() {
		if r := recover(); r != nil {
			report, err = nil, fmt.Errorf("the scheduled run crashed: %v", r)
		}
	}()
	return s.run(ctx, s.cli, actor, opID, params, opts)
}

// finish records the outcome of a run and escalates failures.
func (s *autoScheduler) finish(sch Schedule, out autoSchedOutcome) {
	updates := map[string]interface{}{"last_status": out.Status, "last_message": autoTrunc(out.Message, 400)}
	if out.RunID != 0 {
		updates["last_run_id"] = out.RunID
	}
	s.update(sch.ID, updates)

	if out.Status == RunDenied {
		if _, err := autoLoadClaims(sch.OwnerUserID); autoOwnerGone(err) {
			s.disable(sch.ID, "", "the owner's account is no longer active")
		}
	}
	if sch.NotifyOnFailure && scheduleFailureWorthAlert(out) {
		s.notify(fmt.Sprintf("Schedule %q (#%d) %s: %s", sch.Name, sch.ID, out.Status, out.Message))
	}
}

// scheduleFailureWorthAlert: failures and refusals are, a run held back by a
// maintenance window is expected and is not.
func scheduleFailureWorthAlert(out autoSchedOutcome) bool {
	switch out.Status {
	case RunFailed, RunDenied:
		return true
	case RunBlocked:
		return out.Report == nil || !autoHasFinding(out.Report.Findings, "maintenance_window")
	}
	return false
}

func autoHasFinding(findings []Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

// runNow executes a schedule immediately for the "run now" endpoint. It does
// not move NextRunAt and refuses to overlap a run already in progress.
func (s *autoScheduler) runNow(sch Schedule, dryRun bool) (autoSchedOutcome, error) {
	if !s.tryLock(sch.ID) {
		return autoSchedOutcome{}, errScheduleBusy
	}
	defer s.unlock(sch.ID)
	s.mu.Lock()
	base := s.ctx
	s.mu.Unlock()

	if !dryRun {
		s.update(sch.ID, map[string]interface{}{"last_run_at": s.now().UTC(), "last_status": schedStatusRunning, "last_message": ""})
	}
	out := s.execute(base, sch, RunOptions{DryRun: dryRun}, false)
	if !dryRun {
		s.finish(sch, out)
	}
	return out, nil
}

func (s *autoScheduler) isRunning(id uint) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running[id]
}

func (s *autoScheduler) tryLock(id uint) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running[id] {
		return false
	}
	s.running[id] = true
	return true
}

func (s *autoScheduler) unlock(id uint) {
	s.mu.Lock()
	delete(s.running, id)
	s.mu.Unlock()
}

func (s *autoScheduler) update(id uint, values map[string]interface{}) {
	if err := db.GormDB.Model(&Schedule{}).Where("id = ?", id).Updates(values).Error; err != nil {
		log.Printf("[Scheduler] could not update schedule %d: %v", id, err)
	}
}

func (s *autoScheduler) skip(id uint, next time.Time, message string) {
	s.update(id, map[string]interface{}{"next_run_at": next.UTC(), "last_status": schedStatusSkipped, "last_message": autoTrunc(message, 400)})
}

// disable switches a schedule off; it needs a person to look at it again. An
// empty status keeps the one the last run recorded.
func (s *autoScheduler) disable(id uint, status, reason string) {
	values := map[string]interface{}{"enabled": false, "next_run_at": nil, "last_message": autoTrunc("disabled: "+reason, 400)}
	if status != "" {
		values["last_status"] = status
	}
	s.update(id, values)
	log.Printf("[Scheduler] schedule %d disabled: %s", id, reason)
}

// autoContainerHealth reads a container's health ("healthy", "unhealthy",
// "starting", or "none" without a health check).
func autoContainerHealth(ctx context.Context, cli *client.Client, id string) (string, error) {
	if cli == nil {
		return "", errors.New("docker is unavailable")
	}
	if !isValidContainerID(id) {
		return "", errors.New("invalid container")
	}
	insp, err := cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil {
		return "", err
	}
	if insp.Container.State == nil || insp.Container.State.Health == nil {
		return "none", nil
	}
	return string(insp.Container.State.Health.Status), nil
}

// pruneAutomationData applies the retention rules of the data this feature
// creates: one-off maintenance windows that ended long ago, and the operation
// runs that schedules and automation rules produced (the audit log keeps the
// permanent record).
func pruneAutomationData(now time.Time) {
	if db.GormDB == nil {
		return
	}
	if err := db.GormDB.Where("recurring = ? AND ends_at IS NOT NULL AND ends_at < ?", false, now.Add(-30*24*time.Hour).UTC()).Delete(&MaintenanceWindow{}).Error; err != nil {
		log.Printf("[Scheduler] could not prune maintenance windows: %v", err)
	}
	err := db.GormDB.Where("actor_kind IN ? AND started_at < ?", []string{string(ActorSchedule), string(ActorAutomation)}, now.Add(-automationRunRetention)).Delete(&OperationRun{}).Error
	if err != nil {
		log.Printf("[Scheduler] could not prune operation runs: %v", err)
	}
}
