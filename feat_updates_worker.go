package main

import (
	"context"
	"fmt"
	"log"
	"math/rand"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/client"
	"gorm.io/gorm/clause"
)

const (
	updatesDefaultCheckHours   = 6
	updatesMaxConcurrentChecks = 4
	updatesMaxContainersTick   = 100
	updatesPruneEvery          = time.Hour
	updatesAlertKeyPrefix      = "update:"
)

func init() {
	RegisterFeatureWorker("updates", updatesWorker)
}

func updatesWorkerInterval() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("UPDATES_CHECK_HOURS")); raw != "" {
		if h, err := strconv.Atoi(raw); err == nil {
			if h <= 0 {
				return 0
			}
			if h <= 24*30 {
				return time.Duration(h) * time.Hour
			}
		}
	}
	if db.GormDB != nil {
		if h := GetFeatureSettingInt("updates.check_interval_hours", updatesDefaultCheckHours); h == 0 {
			return 0
		} else if h > 0 && h <= 24*30 {
			return time.Duration(h) * time.Hour
		}
	}
	return updatesDefaultCheckHours * time.Hour
}

type updatesRegistryChecker interface {
	CheckDigest(ctx context.Context, imageRef string) (updatesRegistryResult, error)
}

type updatesEngine struct {
	cli      *client.Client
	now      func() time.Time
	registry updatesRegistryChecker
	runOp    autoOpRunner
	evalGate func(ctx context.Context, newImage, currentImage, newDigest string, requireScan, scanIfMissing bool) updatesGateSummary
	emit     func(eventType, subject, details string)

	mu       sync.Mutex
	alerted  map[string]string // subject -> last alerted digest
}

func newUpdatesEngine(cli *client.Client) *updatesEngine {
	return &updatesEngine{
		cli:      cli,
		now:      time.Now,
		registry: defaultUpdatesRegistry,
		runOp:    RunOperation,
		evalGate: updatesEvaluateGate,
		emit:     updatesEmitAlert,
		alerted:  map[string]string{},
	}
}

var (
	sharedUpdatesEngineMu sync.Mutex
	sharedUpdatesEngine   *updatesEngine
)

func getSharedUpdatesEngine(cli *client.Client) *updatesEngine {
	sharedUpdatesEngineMu.Lock()
	defer sharedUpdatesEngineMu.Unlock()
	if sharedUpdatesEngine == nil || (cli != nil && sharedUpdatesEngine.cli == nil) {
		sharedUpdatesEngine = newUpdatesEngine(cli)
	}
	return sharedUpdatesEngine
}

func updatesWorker(ctx context.Context, cli *client.Client) {
	interval := updatesWorkerInterval()
	if interval <= 0 {
		return
	}
	eng := getSharedUpdatesEngine(cli)

	// Small startup jitter so boot doesn't stampede registries; it is not a
	// security token, so a weak generator is fine.
	jitter := time.Duration(10+rand.Intn(50)) * time.Second // #nosec G404
	select {
	case <-ctx.Done():
		return
	case <-time.After(jitter):
	}

	runUpdatesCycle(ctx, eng)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	prune := time.NewTicker(updatesPruneEvery)
	defer prune.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Jittered check per cycle.
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(rand.Intn(30)) * time.Second): // #nosec G404
			}
			runUpdatesCycle(ctx, eng)
		case <-prune.C:
			pruneUpdateTables(eng.now())
		}
	}
}

func runUpdatesCycle(ctx context.Context, eng *updatesEngine) {
	if _, err := eng.RunCycle(ctx, true); err != nil && ctx.Err() == nil {
		log.Printf("[Updates] check cycle failed: %v", err)
	}
}

type updatesContainerProbe struct {
	ID          string
	Name        string
	Image       string
	ImageID     string
	StackName   string
	Labels      map[string]string
	ImageLabels map[string]string
	RepoDigests []string
}

func collectUpdatesProbes(ctx context.Context, cli *client.Client, onlySubject string) ([]updatesContainerProbe, error) {
	if cli == nil {
		return nil, errDockerUnavailable
	}
	listCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	res, err := cli.ContainerList(listCtx, client.ContainerListOptions{All: false})
	cancel()
	if err != nil {
		return nil, err
	}

	var probes []updatesContainerProbe
	for _, ctr := range res.Items {
		name := containerSummaryName(ctr)
		if name == "" {
			name = shortUpdateID(ctr.ID)
		}
		if onlySubject != "" && !strings.EqualFold(name, onlySubject) && ctr.ID != onlySubject && !strings.HasPrefix(ctr.ID, onlySubject) {
			continue
		}
		if isLightHouseSelfContainer(name, ctr.Image) || isExcludedContainer(name, ctr.Image) {
			continue
		}
		if ctr.Image == "" {
			continue
		}
		if _, parseErr := updatesParseImageRef(ctr.Image); parseErr != nil {
			continue
		}
		probes = append(probes, updatesContainerProbe{
			ID:        ctr.ID,
			Name:      name,
			Image:     ctr.Image,
			ImageID:   ctr.ImageID,
			StackName: ctr.Labels["com.docker.compose.project"],
			Labels:    ctr.Labels,
		})
	}
	sort.Slice(probes, func(i, j int) bool { return probes[i].Name < probes[j].Name })
	if len(probes) > updatesMaxContainersTick {
		probes = probes[:updatesMaxContainersTick]
	}

	// Fill inspect details (full labels and local image RepoDigests/OCI labels).
	var wg sync.WaitGroup
	sem := make(chan struct{}, updatesMaxConcurrentChecks)
	for i := range probes {
		wg.Add(1)
		sem <- struct{}{}
		go func(p *updatesContainerProbe) {
			defer wg.Done()
			defer func() { <-sem }()
			ictx, icancel := context.WithTimeout(ctx, 10*time.Second)
			defer icancel()
			if insp, err := cli.ContainerInspect(ictx, p.ID, client.ContainerInspectOptions{}); err == nil && insp.Container.Config != nil {
				if len(insp.Container.Config.Labels) > 0 {
					p.Labels = insp.Container.Config.Labels
				}
				if p.StackName == "" {
					p.StackName = composeProject(insp.Container.Config)
				}
			}
			if img, err := cli.ImageInspect(ictx, p.Image); err == nil {
				p.RepoDigests = img.RepoDigests
				if img.Config != nil {
					p.ImageLabels = img.Config.Labels
				}
				if p.ImageID == "" {
					p.ImageID = img.ID
				}
			}
		}(&probes[i])
	}
	wg.Wait()
	return probes, nil
}

// RunCycle inspects running containers, checks remote digests with bounded
// concurrency, updates UpdateCandidate rows, and applies policies when
// applyPolicies is true.
func (e *updatesEngine) RunCycle(ctx context.Context, applyPolicies bool) ([]UpdateCandidate, error) {
	return e.CheckSubject(ctx, "", applyPolicies)
}

func (e *updatesEngine) CheckSubject(ctx context.Context, onlySubject string, applyPolicies bool) ([]UpdateCandidate, error) {
	probes, err := collectUpdatesProbes(ctx, e.cli, onlySubject)
	if err != nil {
		return nil, err
	}

	policies := loadAllUpdatePolicies()
	results := make([]UpdateCandidate, len(probes))

	var wg sync.WaitGroup
	sem := make(chan struct{}, updatesMaxConcurrentChecks)
	for i := range probes {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, p updatesContainerProbe) {
			defer wg.Done()
			defer func() { <-sem }()
			results[idx] = e.evaluateProbe(ctx, p, policies, applyPolicies)
		}(i, probes[i])
	}
	wg.Wait()

	var out []UpdateCandidate
	for _, c := range results {
		if c.Subject != "" {
			out = append(out, c)
		}
	}
	return out, nil
}

func (e *updatesEngine) evaluateProbe(ctx context.Context, p updatesContainerProbe, policies []UpdatePolicy, applyPolicies bool) UpdateCandidate {
	now := e.now()
	pol := resolveUpdatePolicy(p.Name, p.StackName, p.Labels, policies)

	parsed, parseErr := updatesParseImageRef(p.Image)
	if parseErr != nil {
		return UpdateCandidate{}
	}

	existing := e.loadCandidate(p.Name, NodeID)
	cand := UpdateCandidate{
		ID:             existing.ID,
		Subject:        p.Name,
		NodeID:         NodeID,
		ContainerID:    shortUpdateID(p.ID),
		StackName:      p.StackName,
		Image:          p.Image,
		CurrentImageID: p.ImageID,
		NewTag:         parsed.Tag,
		LastCheckedAt:  now,
		PolicyMode:     pol.Mode,
		PolicySource:   pol.Source,
	}

	if parsed.Pinned || pol.Mode == updatesModeOff {
		cand.Status = updatesCandDismissed
		if pol.Mode == updatesModeOff {
			_, _ = ResolveAttention(updatesAlertKeyPrefix+p.Name, "Update policy set to off")
		}
		e.saveCandidate(&cand)
		return cand
	}

	regRes, regErr := e.registry.CheckDigest(ctx, p.Image)
	if regErr != nil {
		cand.CurrentDigest = existing.CurrentDigest
		if len(p.RepoDigests) > 0 {
			_, cand.CurrentDigest, _ = strings.Cut(p.RepoDigests[0], "@")
		}
		cand.NewDigest = existing.NewDigest
		cand.FirstSeenAt = existing.FirstSeenAt
		cand.SemverJump = existing.SemverJump
		cand.ReleaseNotesURL = existing.ReleaseNotesURL
		cand.Status = updatesCandError
		cand.LastError = truncate(regErr.Error(), 450)
		e.saveCandidate(&cand)
		return cand
	}

	curDigest, upToDate := updatesDigestMatches(p.RepoDigests, regRes)
	cand.CurrentDigest = curDigest
	cand.NewDigest = regRes.Digest

	mergedLabels := mergeLabelMaps(p.ImageLabels, p.Labels)
	cand.CurrentVersion = mergedLabels["org.opencontainers.image.version"]
	if cand.CurrentVersion == "" {
		cand.CurrentVersion = parsed.Tag
	}
	cand.NewVersion = parsed.Tag
	cand.ReleaseNotesURL = updatesReleaseNotesURL(mergedLabels, parsed.Tag)

	if upToDate {
		cand.Status = updatesCandUpToDate
		cand.SemverJump = ""
		cand.FirstSeenAt = time.Time{}
		e.saveCandidate(&cand)
		e.supersedePendingApprovals(p.Name, regRes.Digest)
		_, _ = ResolveAttention(updatesAlertKeyPrefix+p.Name, "Container is up to date")
		return cand
	}

	// Update detected! Keep FirstSeenAt if we already saw this exact NewDigest.
	if existing.NewDigest == regRes.Digest && !existing.FirstSeenAt.IsZero() {
		cand.FirstSeenAt = existing.FirstSeenAt
	} else {
		cand.FirstSeenAt = now
	}
	cand.SemverJump = updatesClassifyJump(cand.CurrentVersion, cand.NewVersion)

	var gateSummary *updatesGateSummary
	if e.evalGate != nil {
		gs := e.evalGate(ctx, p.Image, p.Image, regRes.Digest, pol.RequireScan, false)
		gateSummary = &gs
		allowed := gs.Allowed
		cand.GateAllowed = &allowed
		cand.GateDecisionJSON = marshalGateSummary(gs)
	}

	// Determine status from pin, hold, cooldown, gate, window, and mode.
	switch {
	case !updatesPinAllows(pol.Pin, cand.SemverJump):
		cand.Status = updatesCandPinned
		e.saveCandidate(&cand)
		return cand

	case func() bool { _, held := updatesIsHeldAt(p.Name, p.Labels[automationEnvLabel], now); return held }():
		cand.Status = updatesCandHeld
		e.saveCandidate(&cand)
		return cand

	case pol.CooldownHours > 0 && now.Sub(cand.FirstSeenAt) < time.Duration(pol.CooldownHours)*time.Hour:
		cand.Status = updatesCandCooldown
		e.saveCandidate(&cand)
		return cand

	case pol.RequireScan && gateSummary != nil && !gateSummary.Allowed:
		cand.Status = updatesCandBlockedGate
		e.saveCandidate(&cand)
		return cand
	}

	if !applyPolicies {
		cand.Status = updatesCandAvailable
		e.saveCandidate(&cand)
		return cand
	}

	switch pol.Mode {
	case updatesModeNotify:
		cand.Status = updatesCandAvailable
		e.saveCandidate(&cand)
		e.notifyUpdateAvailable(cand)

	case updatesModeApproval:
		cand.Status = updatesCandPendingApproval
		e.saveCandidate(&cand)
		e.ensureApprovalQueued(cand)

	case updatesModeAuto:
		if !updatesInPolicyWindow(pol.Window, now) {
			cand.Status = updatesCandAvailable
			e.saveCandidate(&cand)
			return cand
		}
		cand.Status = updatesCandAvailable
		e.saveCandidate(&cand)
		e.triggerAutoUpdate(ctx, p, pol, cand)

	default:
		cand.Status = updatesCandAvailable
		e.saveCandidate(&cand)
	}

	return cand
}

func (e *updatesEngine) notifyUpdateAvailable(cand UpdateCandidate) {
	detail := fmt.Sprintf("A newer digest (%s) is available for %s (%s).", shortUpdateID(cand.NewDigest), cand.Image, cand.SemverJump)
	if cand.ReleaseNotesURL != "" {
		detail += " Release notes: " + cand.ReleaseNotesURL
	}
	_, _ = RaiseAttention(AttentionInput{
		Key:         updatesAlertKeyPrefix + cand.Subject,
		Kind:        "update",
		Source:      "updates",
		Severity:    AttentionLow,
		Title:       "Image update available for " + cand.Subject,
		Detail:      detail,
		SubjectKind: "container",
		Subject:     cand.Subject,
		NodeID:      cand.NodeID,
		Evidence: map[string]interface{}{
			"image":             cand.Image,
			"current_digest":    cand.CurrentDigest,
			"new_digest":        cand.NewDigest,
			"semver_jump":       cand.SemverJump,
			"release_notes_url": cand.ReleaseNotesURL,
		},
		Actions: []AttentionAction{
			{
				Label:  "Update container",
				OpID:   updatesOpContainerUpdate,
				Params: map[string]string{"container": cand.Subject, "digest": cand.NewDigest},
			},
			{Label: "Review updates", URL: "/updates"},
		},
	})

	e.mu.Lock()
	alreadyAlerted := e.alerted[cand.Subject] == cand.NewDigest
	if !alreadyAlerted {
		e.alerted[cand.Subject] = cand.NewDigest
	}
	e.mu.Unlock()

	if !alreadyAlerted && e.emit != nil {
		e.emit("update_available", cand.Subject, detail)
	}
}

func (e *updatesEngine) ensureApprovalQueued(cand UpdateCandidate) {
	if db.GormDB == nil {
		return
	}
	var existing []UpdateApproval
	if err := db.GormDB.Where("subject = ? AND new_digest = ? AND status IN ?", cand.Subject, cand.NewDigest, []string{updatesApprovalPending, updatesApprovalDenied}).
		Limit(1).Find(&existing).Error; err == nil && len(existing) > 0 {
		return
	}

	app := UpdateApproval{
		CandidateID:      cand.ID,
		Subject:          cand.Subject,
		NodeID:           cand.NodeID,
		StackName:        cand.StackName,
		Image:            cand.Image,
		CurrentDigest:    cand.CurrentDigest,
		NewDigest:        cand.NewDigest,
		SemverJump:       cand.SemverJump,
		ReleaseNotesURL:  cand.ReleaseNotesURL,
		GateAllowed:      cand.GateAllowed,
		GateDecisionJSON: cand.GateDecisionJSON,
		Status:           updatesApprovalPending,
		RequestedByID:    0,
		RequestedBy:      "updates-scheduler",
		CreatedAt:        e.now(),
	}
	if err := db.GormDB.Create(&app).Error; err != nil {
		log.Printf("[Updates] failed creating approval request for %s: %v", cand.Subject, err)
		return
	}

	_, _ = RaiseAttention(AttentionInput{
		Key:         updatesAlertKeyPrefix + cand.Subject,
		Kind:        "update",
		Source:      "updates",
		Severity:    AttentionMedium,
		Title:       "Update approval needed for " + cand.Subject,
		Detail:      fmt.Sprintf("%s has an update (%s -> %s) awaiting administrator approval.", cand.Subject, shortUpdateID(cand.CurrentDigest), shortUpdateID(cand.NewDigest)),
		SubjectKind: "container",
		Subject:     cand.Subject,
		NodeID:      cand.NodeID,
		Actions:     []AttentionAction{{Label: "Open approval queue", URL: "/updates?tab=approvals"}},
	})
}

func (e *updatesEngine) triggerAutoUpdate(ctx context.Context, p updatesContainerProbe, pol updatesEffectivePolicy, cand UpdateCandidate) {
	actor := Actor{Kind: ActorSystem, UserID: 0, Username: "updates-scheduler", Via: pol.Source}
	if pol.OwnerUserID > 0 {
		actor = Actor{Kind: ActorSchedule, UserID: int(pol.OwnerUserID), Via: pol.Source}
	}
	params := map[string]string{
		"container":      p.Name,
		"digest":         cand.NewDigest,
		"health_timeout": strconv.Itoa(pol.HealthTimeoutSeconds),
		"trigger":        "schedule",
	}
	_, err := e.runOp(ctx, e.cli, actor, updatesOpContainerUpdate, params, RunOptions{})
	if err != nil {
		log.Printf("[Updates] auto-update failed for %s: %v", p.Name, err)
	}
}

func (e *updatesEngine) loadCandidate(subject, nodeID string) UpdateCandidate {
	if db.GormDB == nil {
		return UpdateCandidate{}
	}
	var rows []UpdateCandidate
	if err := db.GormDB.Where("subject = ? AND node_id = ?", subject, nodeID).Limit(1).Find(&rows).Error; err == nil && len(rows) > 0 {
		return rows[0]
	}
	return UpdateCandidate{}
}

func (e *updatesEngine) saveCandidate(c *UpdateCandidate) {
	if db.GormDB == nil {
		return
	}
	c.UpdatedAt = e.now()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = c.UpdatedAt
	}
	_ = db.GormDB.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "subject"}, {Name: "node_id"}},
		DoUpdates: clause.AssignmentColumns([]string{
			"container_id", "stack_name", "image", "current_image_id", "current_digest",
			"new_digest", "new_tag", "current_version", "new_version", "first_seen_at",
			"last_checked_at", "semver_jump", "release_notes_url", "status", "policy_mode",
			"policy_source", "gate_allowed", "gate_decision_json", "last_error", "updated_at",
		}),
	}).Create(c).Error
}

func (e *updatesEngine) supersedePendingApprovals(subject, newDigest string) {
	if db.GormDB == nil {
		return
	}
	_ = db.GormDB.Model(&UpdateApproval{}).
		Where("subject = ? AND status = ? AND new_digest <> ?", subject, updatesApprovalPending, newDigest).
		Updates(map[string]interface{}{"status": updatesApprovalSuperseded, "updated_at": e.now()}).Error
}

func mergeLabelMaps(base, overlay map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range overlay {
		out[k] = v
	}
	return out
}

func pruneUpdateTables(now time.Time) {
	if db.GormDB == nil {
		return
	}
	pruneUpdateRuns(now)
	_ = db.GormDB.Where("created_at < ? AND status <> ?", now.Add(-updatesApprovalRetention), updatesApprovalPending).Delete(&UpdateApproval{}).Error
	_ = db.GormDB.Where("last_checked_at < ?", now.Add(-updatesCandidateRetention)).Delete(&UpdateCandidate{}).Error
}

func pruneUpdateRuns(now time.Time) {
	if db.GormDB == nil {
		return
	}
	_ = db.GormDB.Where("started_at < ?", now.Add(-updatesRunRetention)).Delete(&UpdateRun{}).Error
	var stale []uint
	if err := db.GormDB.Model(&UpdateRun{}).Order("started_at desc, id desc").Offset(updatesMaxRuns).Limit(updatesMaxRuns).Pluck("id", &stale).Error; err == nil && len(stale) > 0 {
		_ = db.GormDB.Where("id IN ?", stale).Delete(&UpdateRun{}).Error
	}
}
