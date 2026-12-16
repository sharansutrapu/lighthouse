package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"gorm.io/gorm"

	"lighthouse/db"
)

// Capturing a crash report: what Docker still knows about the dead container
// (inspect, logs), what LightHouse remembers (resource samples, audit trail,
// operation runs, updates, GitOps deployments) and an explanation, assembled
// into one CrashReport. Everything is bounded: logs by lines and bytes, samples
// and changes by count, and the Docker calls by a short shared deadline.

const (
	crashLogTail       = "200"
	crashMaxLogBytes   = 64 << 10
	crashMaxRawLogRead = 4 << 20
	crashSampleWindow  = 5 * time.Minute
	crashChangeWindow  = 30 * time.Minute
	crashLoopWindow    = 10 * time.Minute
	crashMaxSamples    = 120
	crashMaxChanges    = 25
	crashMaxHealthLog  = 5
	// crashMaxLoopHistory bounds the death times remembered per container.
	crashMaxLoopHistory = 10000
)

// crashDockerTimeout bounds all Docker calls of one capture together.
var crashDockerTimeout = 3 * time.Second

var errCrashNoDocker = errors.New("docker is unavailable")

// crashCaptured is a stored report plus facts the worker needs afterwards.
type crashCaptured struct {
	Report *CrashReport
	Gone   bool // Docker no longer knows the container (for example docker run --rm)
}

// crashKeepLogs decides whether the nth unexpected death of a container within
// the loop window keeps its logs: the first and then every tenth, so a crash
// loop does not fill the table with near-identical logs.
func crashKeepLogs(n int) bool {
	return n <= 1 || n%10 == 0
}

// capture builds and stores the report for a death that was judged unexpected.
func (w *crashWorker) capture(ctx context.Context, d *crashDeath, v crashVerdict) (*crashCaptured, error) {
	when := d.when()
	r := &CrashReport{
		CreatedAt:     w.now(),
		NodeID:        w.nodeID(),
		ContainerID:   d.ID,
		ContainerName: d.Name,
		Image:         d.Image,
		Reason:        v.Reason,
		ExitCode:      -1,
		OOMKilled:     d.OOM,
	}
	if r.ContainerName == "" {
		r.ContainerName = d.ID
		if len(r.ContainerName) > 12 {
			r.ContainerName = r.ContainerName[:12]
		}
	}
	crashApplyEvent(r, d)

	r.LoopCount = w.loopCount(r.NodeID, r.ContainerName, when)
	keepLogs := crashKeepLogs(r.LoopCount)

	dctx, cancel := context.WithTimeout(ctx, crashDockerTimeout)
	defer cancel()

	out := &crashCaptured{Report: r}
	var env []string
	insp, err := w.inspect(dctx, d.ID)
	switch {
	case err == nil:
		env = crashApplyInspect(r, d, insp)
		if keepLogs {
			w.readLogs(dctx, r, d, insp, env)
		} else {
			r.LogsOmitted = true
			r.LogsNote = fmt.Sprintf("This container has crashed %d times in the last %d minutes; logs are kept for the first report and then every tenth.", r.LoopCount, int(crashLoopWindow/time.Minute))
		}
	case isNoSuchContainer(err):
		out.Gone = true
		r.LogsUnavailable = true
		r.LogsNote = "The container was already removed (for example it ran with --rm), so only the details carried by the Docker event were kept."
	default:
		r.LogsUnavailable = true
		r.LogsNote = "Docker could not be queried for this container: " + crashErrText(err)
	}
	if r.LogsUnavailable && keepLogs {
		crashUseRing(r, d.Ring)
	}

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	crashFinishReport(r, d, when)
	if err := db.GormDB.Create(r).Error; err != nil {
		return nil, fmt.Errorf("storing crash report: %w", err)
	}
	return out, nil
}

// inspect reads the dead container by id (not by name: a recreated container
// of the same name is a different container).
func (w *crashWorker) inspect(ctx context.Context, id string) (container.InspectResponse, error) {
	if w.cli == nil {
		return container.InspectResponse{}, errCrashNoDocker
	}
	res, err := w.cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	return res.Container, err
}

// crashApplyEvent fills in what the Docker events themselves carried, which is
// all there is for a container that is already gone.
func crashApplyEvent(r *CrashReport, d *crashDeath) {
	if d.HasExit {
		r.ExitCode = d.ExitCode
	}
	if d.HasDie {
		at := d.DieAt
		r.FinishedAt = &at
	}
	if !d.StartedAt.IsZero() && !d.StartedAt.After(d.when()) {
		at := d.StartedAt
		r.StartedAt = &at
	}

	labels := make(map[string]string, len(d.Attrs))
	for k, v := range d.Attrs {
		switch k {
		case "name", "image", "exitCode", "signal", "execDuration", "oomKilled":
			continue
		}
		labels[k] = v
	}
	crashApplyLabels(r, labels)

	if d.Live != nil {
		r.LastCPU, r.LastMemory = d.Live.CPU, d.Live.Memory
	}
	containerLimitsMu.RLock()
	if lim, ok := containerLimitsCache[d.ID]; ok {
		r.MemoryLimit = lim.MemLimit
	}
	containerLimitsMu.RUnlock()
}

// crashApplyLabels records the safe subset of labels and the compose identity.
func crashApplyLabels(r *CrashReport, labels map[string]string) {
	if len(labels) == 0 {
		return
	}
	r.Project = labels["com.docker.compose.project"]
	r.Service = labels["com.docker.compose.service"]
	r.ConfigHash = labels["com.docker.compose.config-hash"]
	r.LabelsJSON = encodeCrashJSON(crashSafeLabels(labels))
}

// crashApplyInspect adds what inspect knows and returns the environment (used
// only to mask its values out of the logs, never stored).
func crashApplyInspect(r *CrashReport, d *crashDeath, c container.InspectResponse) []string {
	var env []string
	if cfg := c.Config; cfg != nil {
		env = cfg.Env
		r.EnvKeysJSON = encodeCrashJSON(crashEnvKeys(env))
		crashApplyLabels(r, cfg.Labels)
		if r.Image == "" {
			r.Image = cfg.Image
		}
	}
	r.ImageID = c.Image
	r.RestartCount = c.RestartCount
	if c.HostConfig != nil && c.HostConfig.Memory > 0 {
		r.MemoryLimit = c.HostConfig.Memory
	}

	st := c.State
	if st == nil {
		return env
	}
	running := st.Running || st.Restarting
	if !running {
		if !d.HasExit {
			r.ExitCode = st.ExitCode
		}
		if st.OOMKilled {
			r.OOMKilled = true
		}
		if started := parseDockerTime(st.StartedAt); r.StartedAt == nil && !started.IsZero() {
			r.StartedAt = &started
		}
		if finished := parseDockerTime(st.FinishedAt); r.FinishedAt == nil && !finished.IsZero() {
			r.FinishedAt = &finished
		}
	}
	if st.Error != "" {
		msg := redactKnownValues(redactLogSecrets(sanitizeLogText(st.Error)), env)
		r.DockerError = crashClip(msg, 500)
	}
	if st.Health != nil {
		r.HealthJSON = encodeCrashJSON(crashHealthFrom(st.Health, env))
	}
	return env
}

// crashHealthFrom keeps the last few health-check runs, redacted and clipped.
func crashHealthFrom(h *container.Health, env []string) crashHealth {
	out := crashHealth{Status: string(h.Status), FailingStreak: h.FailingStreak, Log: []crashHealthEntry{}}
	entries := h.Log
	if len(entries) > crashMaxHealthLog {
		entries = entries[len(entries)-crashMaxHealthLog:]
	}
	for _, e := range entries {
		if e == nil {
			continue
		}
		output := redactKnownValues(redactLogSecrets(sanitizeLogText(e.Output)), env)
		out.Log = append(out.Log, crashHealthEntry{Start: e.Start, End: e.End, ExitCode: e.ExitCode, Output: crashClip(strings.TrimSpace(output), 500)})
	}
	return out
}

// readLogs stores the last 200 log lines (at most 64 KiB), demultiplexed
// unless the container has a TTY, and redacted.
func (w *crashWorker) readLogs(ctx context.Context, r *CrashReport, d *crashDeath, c container.InspectResponse, env []string) {
	if w.cli == nil {
		r.LogsUnavailable = true
		r.LogsNote = "Docker is unavailable."
		return
	}
	opts := client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true, Timestamps: true, Tail: crashLogTail}
	if c.State != nil && (c.State.Running || c.State.Restarting) && d.HasDie {
		// The container already started again: keep the new run's output out of
		// the report of the run that died.
		opts.Until = d.DieAt.Add(time.Second).UTC().Format(time.RFC3339Nano)
	}
	stream, err := w.cli.ContainerLogs(ctx, d.ID, opts)
	if err != nil {
		r.LogsUnavailable = true
		r.LogsNote = "The logs could not be read: " + crashErrText(err)
		return
	}
	defer stream.Close()

	tail := &tailBuffer{max: 2 * crashMaxLogBytes}
	limited := &io.LimitedReader{R: stream, N: crashMaxRawLogRead}
	var copyErr error
	if c.Config != nil && c.Config.Tty {
		_, copyErr = io.Copy(tail, limited)
	} else {
		_, copyErr = stdcopy.StdCopy(tail, tail, limited)
	}

	raw := tail.String()
	text, cut := crashFinalizeLogs(raw, tail.truncated || limited.N <= 0, env)
	r.Logs = text
	r.LogsTruncated = cut
	if copyErr != nil && !errors.Is(copyErr, io.EOF) {
		if text == "" {
			r.LogsUnavailable = true
		}
		r.LogsNote = "The log stream ended early: " + crashErrText(copyErr)
	}
}

// crashFinalizeLogs turns the raw log tail into the text that is stored:
// sanitised, cut at a line boundary, capped at 64 KiB (keeping the newest
// lines) and redacted. cut reports whether any older output was dropped.
func crashFinalizeLogs(raw string, rawTruncated bool, env []string) (text string, cut bool) {
	text = sanitizeLogText(raw)
	if rawTruncated {
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			text = text[i+1:]
		}
		cut = true
	}
	text, capped := crashTailText(text, crashMaxLogBytes)
	text = redactLogSecrets(redactKnownValues(text, env))
	text, cappedAgain := crashTailText(text, crashMaxLogBytes)
	return text, cut || capped || cappedAgain
}

// crashFinishReport computes everything derived from the collected facts:
// uptime, signal, reason upgrade, samples, history comparison, recent changes
// and the explanation.
func crashFinishReport(r *CrashReport, d *crashDeath, when time.Time) {
	if r.OOMKilled && r.Reason == crashReasonExit {
		r.Reason = crashReasonOOM
	}
	if sig := crashSignalFromExit(r.ExitCode); sig != 0 {
		r.Signal = crashSignalName(sig)
	}
	if r.StartedAt != nil && r.FinishedAt != nil && !r.FinishedAt.Before(*r.StartedAt) {
		up := int64(r.FinishedAt.Sub(*r.StartedAt) / time.Second)
		r.UptimeSeconds = &up
	}

	samples := crashCollectSamples(r.ContainerID, when, d.Live)
	if len(samples) > 0 {
		r.SamplesJSON = encodeCrashJSON(samples)
		if d.Live == nil {
			last := samples[len(samples)-1]
			r.LastCPU, r.LastMemory = last.CPU, last.Memory
		}
	}

	if prev, ok := crashPreviousReport(r.NodeID, r.ContainerName); ok {
		r.PrevConfigHash = prev.ConfigHash
		hashChanged := r.ConfigHash != "" && prev.ConfigHash != "" && r.ConfigHash != prev.ConfigHash
		imageChanged := r.ImageID != "" && prev.ImageID != "" && r.ImageID != prev.ImageID
		r.ChangedSinceLastRun = hashChanged || imageChanged
	}

	changes := crashRecentChanges(r, when)
	r.RecentChangesJSON = encodeCrashJSON(changes)

	var health *crashHealth
	if r.HealthJSON != "" {
		health = &crashHealth{}
		decodeCrashJSON(r.HealthJSON, health)
	}
	expl := crashExplain(r, changes, health, when)
	r.Title = expl.Title
	r.ExplanationJSON = encodeCrashJSON(expl)
}

// crashLoopCount counts the container's earlier unexpected deaths within the
// loop window, according to the stored reports.
func crashLoopCount(nodeID, name string, when time.Time) int {
	var n int64
	db.GormDB.Model(&CrashReport{}).
		Where("container_name = ? AND node_id = ? AND created_at >= ?", name, nodeID, when.Add(-crashLoopWindow)).
		Count(&n)
	return int(n)
}

// loopCount registers a death of the container and returns how many unexpected
// deaths it has had within the loop window, this one included. The worker's own
// record of recent deaths is authoritative while it runs, because retention
// trims old reports and a long crash loop would otherwise stop counting at the
// per-container cap; the stored reports are the floor after a restart.
func (w *crashWorker) loopCount(nodeID, name string, when time.Time) int {
	stored := crashLoopCount(nodeID, name, when) + 1

	w.loopMu.Lock()
	defer w.loopMu.Unlock()
	key := nodeID + "/" + name
	cutoff := when.Add(-crashLoopWindow)
	recent := w.loops[key][:0]
	for _, t := range w.loops[key] {
		if !t.Before(cutoff) {
			recent = append(recent, t)
		}
	}
	recent = append(recent, when)
	if len(recent) > crashMaxLoopHistory {
		recent = recent[len(recent)-crashMaxLoopHistory:]
	}
	w.loops[key] = recent
	return max(len(recent), stored)
}

// pruneLoops forgets containers that have not died within the loop window.
func (w *crashWorker) pruneLoops(now time.Time) {
	cutoff := now.Add(-crashLoopWindow)
	w.loopMu.Lock()
	defer w.loopMu.Unlock()
	for key, times := range w.loops {
		if len(times) == 0 || times[len(times)-1].Before(cutoff) {
			delete(w.loops, key)
		}
	}
}

// crashPreviousReport returns the newest earlier report of the container.
func crashPreviousReport(nodeID, name string) (CrashReport, bool) {
	var prev CrashReport
	err := db.GormDB.Select("id", "config_hash", "image_id").
		Where("container_name = ? AND node_id = ?", name, nodeID).
		Order("id desc").Take(&prev).Error
	return prev, err == nil
}

// crashCollectSamples returns the container's CPU/memory readings from the five
// minutes before it died, ending with the stats poller's last live reading.
func crashCollectSamples(id string, when time.Time, live *crashLive) []crashSample {
	var rows []db.Stat
	err := db.GormDB.
		Where("container_id = ? AND timestamp >= ? AND timestamp <= ?", id, when.Add(-crashSampleWindow), when.Add(2*time.Second)).
		Order("timestamp asc").Limit(crashMaxSamples).Find(&rows).Error
	if err != nil {
		rows = nil
	}
	samples := make([]crashSample, 0, len(rows)+1)
	for _, s := range rows {
		samples = append(samples, crashSample{T: s.Timestamp, CPU: s.CPU, Memory: s.Memory})
	}
	if live != nil {
		samples = append(samples, crashSample{T: live.At, CPU: live.CPU, Memory: live.Memory})
	}
	return samples
}

// parseDockerTime parses the timestamps in container state; Docker's "never"
// value (year 1) and anything unparseable yield the zero time.
func parseDockerTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() <= 1 {
		return time.Time{}
	}
	return t
}

// isNoSuchContainer reports whether err is Docker's "no such container".
func isNoSuchContainer(err error) bool {
	if err == nil {
		return false
	}
	var nf interface{ NotFound() }
	if errors.As(err, &nf) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "no such container")
}

// crashErrText renders an error for a note: one clipped line without control
// characters.
func crashErrText(err error) string {
	msg := redactLogSecrets(sanitizeLogText(err.Error()))
	return crashClip(strings.Join(strings.Fields(msg), " "), 200)
}

// ─── what changed shortly before the death ────────────────────────────────────

// crashReadOnlyActions are audit actions that look at a container without
// changing it.
var crashReadOnlyActions = map[string]bool{
	"FILE_LIST": true, "FILE_READ": true, "FILE_DOWNLOAD": true, "DOWNLOAD_LOGS": true, "SCAN": true,
	crashAuditAction: true,
}

// crashMentions matches text that names a container, its short id or its
// compose project, whole-word so that "db" does not match "dbus".
type crashMentions struct {
	terms []string
	words *regexp.Regexp
	ids   *regexp.Regexp
}

func newCrashMentions(r *CrashReport) crashMentions {
	m := crashMentions{}
	var words []string
	add := func(t string) {
		if t == "" {
			return
		}
		m.terms = append(m.terms, t)
	}
	if r.ContainerName != "" {
		words = append(words, regexp.QuoteMeta(r.ContainerName))
		add(r.ContainerName)
	}
	if r.Project != "" {
		words = append(words, regexp.QuoteMeta(r.Project))
		add(r.Project)
	}
	if len(words) > 0 {
		// A name ends at whitespace, quote or punctuation, but not at '-', '_' or
		// a dot inside a longer name ("db-backup", "db.internal"); a dot that
		// ends a sentence still counts.
		m.words = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.\-])(?:` + strings.Join(words, "|") + `)(?:$|[^A-Za-z0-9_.\-]|\.(?:$|\s))`)
	}
	if len(r.ContainerID) >= 12 {
		id := r.ContainerID[:12]
		m.ids = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9])` + regexp.QuoteMeta(id))
		add(id)
	}
	return m
}

func (m crashMentions) match(text string) bool {
	return (m.words != nil && m.words.MatchString(text)) || (m.ids != nil && m.ids.MatchString(text))
}

// crashLikeAny narrows a query to rows where any of the columns contains any of
// the terms. It is only a cheap prefilter; matches are re-checked in Go.
func crashLikeAny(tx *gorm.DB, columns, terms []string) *gorm.DB {
	if len(terms) == 0 {
		return tx.Where("1 = 0")
	}
	var clauses []string
	var args []interface{}
	for _, col := range columns {
		for _, term := range terms {
			clauses = append(clauses, col+` LIKE ? ESCAPE '\'`)
			args = append(args, "%"+escapeLike(term)+"%")
		}
	}
	return tx.Where("("+strings.Join(clauses, " OR ")+")", args...)
}

// crashRecentChanges lists what LightHouse recorded about the container or its
// stack in the 30 minutes before it died: audit entries, operation runs, image
// updates and GitOps deployments, newest first.
func crashRecentChanges(r *CrashReport, when time.Time) []crashChange {
	since := when.Add(-crashChangeWindow)
	until := when.Add(crashActionSkew)
	m := newCrashMentions(r)
	changes := []crashChange{}

	var audits []db.AuditLog
	tx := db.GormDB.Where("timestamp >= ? AND timestamp <= ? AND action <> ?", since, until, crashAuditAction)
	if err := crashLikeAny(tx, []string{"resource", "message", "details"}, m.terms).Order("timestamp desc").Limit(200).Find(&audits).Error; err == nil {
		for _, a := range audits {
			status := strings.ToLower(a.Status)
			if crashReadOnlyActions[strings.ToUpper(a.Action)] || status == "forbidden" || status == "denied" {
				continue
			}
			if !m.match(a.Resource + " " + a.Message + " " + a.Details) {
				continue
			}
			changes = append(changes, crashChange{
				Time: a.Timestamp, Kind: "audit", Action: a.Action, Actor: a.Username, Status: a.Status,
				Summary: crashChangeText(a.Resource + " " + a.Message),
			})
		}
	}

	var runs []OperationRun
	tx = db.GormDB.Where("started_at <= ? AND finished_at >= ? AND dry_run = ? AND status IN ?", until, since, false, []string{RunSucceeded, RunFailed})
	if err := crashLikeAny(tx, []string{"resource", "params_json"}, m.terms).Order("started_at desc").Limit(100).Find(&runs).Error; err == nil {
		for _, run := range runs {
			if !m.match(run.Resource + " " + run.ParamsJSON) {
				continue
			}
			actor := run.ActorName
			if run.ActorKind != "" && run.ActorKind != string(ActorUser) {
				actor += " (" + run.ActorKind + ")"
			}
			changes = append(changes, crashChange{
				Time: run.StartedAt, Kind: "operation", Action: run.OpID, Actor: actor, Status: run.Status,
				Summary: crashChangeText(run.Resource + " " + run.Message),
			})
		}
	}

	var updates []db.UpdateRollbackLog
	if err := db.GormDB.Where("container_name = ? AND timestamp >= ? AND timestamp <= ?", r.ContainerName, since, until).
		Order("timestamp desc").Limit(20).Find(&updates).Error; err == nil {
		for _, u := range updates {
			changes = append(changes, crashChange{
				Time: u.Timestamp, Kind: "update", Action: "image update", Status: u.Status,
				Summary: crashChangeText(fmt.Sprintf("%s -> %s %s", u.OldImageID, u.NewImageID, u.Message)),
			})
		}
	}

	changes = append(changes, crashGitOpsChanges(r, since, until)...)

	sort.SliceStable(changes, func(i, j int) bool { return changes[i].Time.After(changes[j].Time) })
	if len(changes) > crashMaxChanges {
		changes = changes[:crashMaxChanges]
	}
	return changes
}

// crashChangeText prepares the text of a change for the report: one line,
// redacted and clipped. Audit messages can quote command output.
func crashChangeText(s string) string {
	s = redactLogSecrets(sanitizeLogText(s))
	return crashClip(strings.Join(strings.Fields(s), " "), 200)
}

// crashGitOpsChanges finds GitOps deployments of the project the container
// belongs to. A GitOps project deploys with `docker compose up` from a
// workspace directory named proj_<id>, so that (or the project's own name) is
// the compose project label of its containers.
func crashGitOpsChanges(r *CrashReport, since, until time.Time) []crashChange {
	if r.Project == "" {
		return nil
	}
	var projects []db.GitProject
	tx := db.GormDB.Select("id", "name").Where("lower(name) = ?", strings.ToLower(r.Project))
	if rest, ok := strings.CutPrefix(r.Project, "proj_"); ok {
		if id, err := strconv.Atoi(rest); err == nil {
			tx = tx.Or("id = ?", id)
		}
	}
	if err := tx.Limit(10).Find(&projects).Error; err != nil || len(projects) == 0 {
		return nil
	}
	ids := make([]int, 0, len(projects))
	names := make(map[int]string, len(projects))
	for _, p := range projects {
		ids = append(ids, p.ID)
		names[p.ID] = p.Name
	}
	var deployments []db.GitDeployment
	if err := db.GormDB.Select("id", "project_id", "commit_sha", "status", "created_at").
		Where("project_id IN ? AND created_at >= ? AND created_at <= ?", ids, since, until).
		Order("created_at desc").Limit(10).Find(&deployments).Error; err != nil {
		return nil
	}
	out := make([]crashChange, 0, len(deployments))
	for _, dep := range deployments {
		sha := dep.CommitSHA
		if len(sha) > 12 {
			sha = sha[:12]
		}
		out = append(out, crashChange{
			Time: dep.CreatedAt, Kind: "gitops", Action: "deployment", Status: dep.Status,
			Summary: fmt.Sprintf("GitOps project %s deployed %s", names[dep.ProjectID], sha),
		})
	}
	return out
}

// ─── explanation ──────────────────────────────────────────────────────────────

// crashExplain explains a report: the exit-code explainer plus what is specific
// to this death (memory against the limit, uptime, crash loop, health checks,
// configuration change and the most recent change).
func crashExplain(r *CrashReport, changes []crashChange, health *crashHealth, when time.Time) Explanation {
	e := ExplainExit(r.ExitCode, r.OOMKilled, r.Signal, r.DockerError)

	if r.Reason == crashReasonUnhealthy {
		e = crashExplainUnhealthy(e, r, health)
	}

	var facts []string
	if r.OOMKilled && r.MemoryLimit > 0 && r.LastMemory > 0 {
		facts = append(facts, fmt.Sprintf("The memory limit was %s and the last reading showed %s in use (%d%%).",
			crashFormatBytes(r.MemoryLimit), crashFormatBytes(r.LastMemory), int(100*r.LastMemory/r.MemoryLimit)))
	} else if r.OOMKilled && r.MemoryLimit <= 0 && r.ImageID != "" {
		facts = append(facts, "The container had no memory limit, so the host itself was short of memory.")
	}
	if r.UptimeSeconds != nil {
		facts = append(facts, fmt.Sprintf("It had been running for %s.", crashHumanDuration(time.Duration(*r.UptimeSeconds)*time.Second)))
	}
	if r.LoopCount >= 3 {
		facts = append(facts, fmt.Sprintf("This is crash number %d in the last %d minutes: the container is in a crash loop.", r.LoopCount, int(crashLoopWindow/time.Minute)))
		e.Steps = append(e.Steps, "A crash loop repeats the same failure: fix the cause before restarting again, and consider stopping the container so it does not keep consuming resources.")
	}
	if r.ChangedSinceLastRun {
		facts = append(facts, "Its configuration or image changed since the previous crash report.")
		e.Steps = append(e.Steps, "Compare with the previous version: roll back the configuration or image change to see whether the crashes stop.")
	}
	if len(changes) > 0 {
		c := changes[0]
		ago := when.Sub(c.Time)
		if ago < 0 {
			ago = 0
		}
		facts = append(facts, fmt.Sprintf("The most recent change before the crash was %q, %s earlier.", crashClip(c.Summary, 80), crashHumanDuration(ago)))
	}
	if len(facts) > 0 {
		e.Summary = strings.TrimSpace(e.Summary + " " + strings.Join(facts, " "))
	}
	return e
}

// crashExplainUnhealthy reframes an explanation for a container that failed its
// health check before stopping.
func crashExplainUnhealthy(base Explanation, r *CrashReport, health *crashHealth) Explanation {
	e := Explanation{
		Title: "Stopped while failing its health check",
		Summary: fmt.Sprintf("The container reported unhealthy and then stopped within two minutes. A watchdog such as autoheal, an orchestrator or a restart policy usually restarts containers that stay unhealthy. How it ended: %s.",
			base.Title),
		Steps: []string{
			"Read the health check output in this report: it shows what the probe saw failing.",
			"Check the health check itself (command, interval, timeout and start period): a probe that is too strict or starts too early causes needless restarts.",
		},
	}
	if health != nil && health.FailingStreak > 0 {
		e.Summary += fmt.Sprintf(" The check had failed %d times in a row.", health.FailingStreak)
	}
	if len(base.Steps) > 0 {
		e.Steps = append(e.Steps, base.Steps[0])
	}
	return e
}

// crashSummaryLine is the one-line description used in alerts and the audit log.
func crashSummaryLine(r *CrashReport) string {
	var b strings.Builder
	b.WriteString(r.ContainerName)
	switch r.Reason {
	case crashReasonOOM:
		b.WriteString(" was killed by the kernel (out of memory)")
	case crashReasonUnhealthy:
		b.WriteString(" stopped while unhealthy")
	default:
		b.WriteString(" exited unexpectedly")
	}
	if r.ExitCode >= 0 {
		fmt.Fprintf(&b, " with exit code %d", r.ExitCode)
		if r.Signal != "" {
			fmt.Fprintf(&b, " (%s)", r.Signal)
		}
	}
	if r.UptimeSeconds != nil {
		fmt.Fprintf(&b, " after %s", crashHumanDuration(time.Duration(*r.UptimeSeconds)*time.Second))
	}
	if r.LoopCount >= 2 {
		fmt.Fprintf(&b, "; crash %d in the last %d minutes", r.LoopCount, int(crashLoopWindow/time.Minute))
	}
	return b.String()
}

// crashHumanDuration renders a duration as "45s", "12m 3s", "3h 5m" or "2d 4h".
func crashHumanDuration(d time.Duration) string {
	secs := int64(d / time.Second)
	switch {
	case secs < 60:
		return fmt.Sprintf("%ds", secs)
	case secs < 3600:
		return fmt.Sprintf("%dm %ds", secs/60, secs%60)
	case secs < 86400:
		return fmt.Sprintf("%dh %dm", secs/3600, secs%3600/60)
	}
	return fmt.Sprintf("%dd %dh", secs/86400, secs%86400/3600)
}

// crashFormatBytes renders a byte count as KiB/MiB/GiB.
func crashFormatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}
