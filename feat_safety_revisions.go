package main

import (
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
	"gorm.io/gorm"
)

// Stack revisions: every create, content change and deploy of a Stack Studio
// definition is kept as a numbered revision so that a bad edit can be compared
// with what came before and rolled back in one step. Revisions hold the .env
// content sealed like every other stored secret and are pruned to the newest
// maxStackRevisions per stack (the revision that is deployed is always kept).

// Where a revision came from.
const (
	RevisionSourceCreate   = "create"
	RevisionSourceSave     = "save"
	RevisionSourceDeploy   = "deploy"
	RevisionSourceRollback = "rollback"
)

const (
	maxStackRevisions       = 50
	maxRevisionContentBytes = 1 << 20
	maxRevisionNoteLen      = 200
)

// StackRevision is one saved version of a stack definition.
type StackRevision struct {
	ID             uint       `gorm:"primaryKey" json:"id"`
	StackID        uint       `gorm:"not null;uniqueIndex:idx_stack_revision" json:"stack_id"`
	Revision       int        `gorm:"not null;uniqueIndex:idx_stack_revision" json:"revision"`
	ComposeContent string     `gorm:"type:text" json:"-"`
	EnvContent     string     `gorm:"type:text" json:"-"` // sealed with sealSecret
	Note           string     `json:"note"`
	ActorID        int        `json:"actor_id"`
	ActorName      string     `json:"actor_name"`
	Source         string     `json:"source"`
	Deployed       bool       `json:"deployed"`
	DeployedAt     *time.Time `json:"deployed_at,omitempty"`
	CreatedAt      time.Time  `gorm:"autoCreateTime" json:"created_at"`
}

func init() {
	db.RegisterModels(&StackRevision{})
	RegisterFeatureRoutes(registerStackRevisionRoutes)
}

func registerStackRevisionRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/stacks/:id/revisions", handleGETStackRevisions())
	r.GET("/stacks/:id/revisions/:rev", handleGETStackRevision())
	r.POST("/stacks/:id/revisions/:rev/rollback", handlePOSTStackRollback(cli))
}

// ─── recording ────────────────────────────────────────────────────────────────

type revisionInput struct {
	Stack     db.Stack
	Source    string
	Note      string
	ActorID   int
	ActorName string
	Deployed  bool
}

func clampRevisionNote(note string) string {
	note = strings.TrimSpace(note)
	if len([]rune(note)) > maxRevisionNoteLen {
		note = string([]rune(note)[:maxRevisionNoteLen])
	}
	return note
}

// recordStackRevision stores stack's current content as a new revision. It is
// called from the stack handlers after a successful change and never fails the
// request: a problem is logged and the change itself stands.
func recordStackRevision(stack db.Stack, source, note string, actorID int, actorName string) {
	if db.GormDB == nil {
		return
	}
	_, _, err := appendStackRevision(revisionInput{Stack: stack, Source: source, Note: note, ActorID: actorID, ActorName: actorName})
	if err != nil {
		log.Printf("[Safety] could not record %s revision of stack %q: %v", source, stack.Name, err)
	}
}

// recordStackDeploy marks stack's current content as the running revision,
// creating the revision first when the content was never saved through the
// handlers. Like recordStackRevision it never fails the caller.
func recordStackDeploy(stack db.Stack, actorID int, actorName string) {
	if db.GormDB == nil {
		return
	}
	_, _, err := appendStackRevision(revisionInput{
		Stack: stack, Source: RevisionSourceDeploy, Note: "Deployed", ActorID: actorID, ActorName: actorName, Deployed: true,
	})
	if err != nil {
		log.Printf("[Safety] could not record deploy of stack %q: %v", stack.Name, err)
	}
}

func latestStackRevision(tx *gorm.DB, stackID uint) (*StackRevision, error) {
	var rows []StackRevision
	if err := tx.Where("stack_id = ?", stackID).Order("revision desc").Limit(1).Find(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &rows[0], nil
}

// envContent returns the revision's .env text in the clear.
func (r StackRevision) envContent() (string, error) {
	if r.EnvContent == "" {
		return "", nil
	}
	return openSecret(r.EnvContent)
}

func sealRevisionEnv(env string) (string, error) {
	if env == "" {
		return "", nil
	}
	return sealSecret(env)
}

// appendStackRevision adds a revision unless the newest one already holds the
// exact content, in which case it is reused (and flagged deployed when asked).
// It reports whether a new revision row was created.
func appendStackRevision(in revisionInput) (*StackRevision, bool, error) {
	if in.Stack.ID == 0 {
		return nil, false, errors.New("stack has not been saved")
	}
	if len(in.Stack.ComposeContent) > maxRevisionContentBytes || len(in.Stack.EnvContent) > maxRevisionContentBytes {
		return nil, false, errors.New("stack content is too large to keep revisions of")
	}

	head, err := latestStackRevision(db.GormDB, in.Stack.ID)
	if err != nil {
		return nil, false, err
	}
	if head != nil && head.ComposeContent == in.Stack.ComposeContent {
		if headEnv, envErr := head.envContent(); envErr == nil && headEnv == in.Stack.EnvContent {
			if in.Deployed {
				if err := markRevisionDeployed(db.GormDB, head); err != nil {
					return nil, false, err
				}
			}
			return head, false, nil
		}
	}

	sealed, err := sealRevisionEnv(in.Stack.EnvContent)
	if err != nil {
		return nil, false, fmt.Errorf("sealing .env content: %w", err)
	}

	var rev *StackRevision
	for attempt := 0; attempt < 3; attempt++ {
		err = db.GormDB.Transaction(func(tx *gorm.DB) error {
			var txErr error
			rev, txErr = insertStackRevision(tx, in, sealed)
			return txErr
		})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "unique") {
			break
		}
	}
	if err != nil {
		return nil, false, err
	}
	return rev, true, nil
}

func markRevisionDeployed(tx *gorm.DB, rev *StackRevision) error {
	now := time.Now()
	rev.Deployed, rev.DeployedAt = true, &now
	return tx.Model(&StackRevision{}).Where("id = ?", rev.ID).Updates(map[string]interface{}{"deployed": true, "deployed_at": now}).Error
}

// insertStackRevision appends the next revision number inside tx and prunes the
// oldest revisions beyond the retention limit.
func insertStackRevision(tx *gorm.DB, in revisionInput, sealedEnv string) (*StackRevision, error) {
	var maxRev int
	if err := tx.Model(&StackRevision{}).Where("stack_id = ?", in.Stack.ID).Select("COALESCE(MAX(revision), 0)").Scan(&maxRev).Error; err != nil {
		return nil, err
	}
	rev := StackRevision{
		StackID:        in.Stack.ID,
		Revision:       maxRev + 1,
		ComposeContent: in.Stack.ComposeContent,
		EnvContent:     sealedEnv,
		Note:           clampRevisionNote(in.Note),
		ActorID:        in.ActorID,
		ActorName:      in.ActorName,
		Source:         in.Source,
		Deployed:       in.Deployed,
	}
	if in.Deployed {
		now := time.Now()
		rev.DeployedAt = &now
	}
	if err := tx.Create(&rev).Error; err != nil {
		return nil, err
	}

	prune := tx.Where("stack_id = ? AND revision <= ?", in.Stack.ID, rev.Revision-maxStackRevisions)
	if running := runningRevision(tx, in.Stack.ID); running != nil {
		prune = prune.Where("id <> ?", running.ID)
	}
	if err := prune.Delete(&StackRevision{}).Error; err != nil {
		return nil, err
	}
	return &rev, nil
}

// runningRevision returns the revision most recently deployed, or nil.
func runningRevision(tx *gorm.DB, stackID uint) *StackRevision {
	var rows []StackRevision
	if err := tx.Select("id", "stack_id", "revision", "deployed", "deployed_at").
		Where("stack_id = ? AND deployed = ?", stackID, true).
		Order("deployed_at desc, revision desc").Limit(1).Find(&rows).Error; err != nil || len(rows) == 0 {
		return nil
	}
	return &rows[0]
}

// deleteStackRevisions drops a stack's history; used when the stack is deleted.
func deleteStackRevisions(stackID uint) {
	if db.GormDB == nil {
		return
	}
	if err := db.GormDB.Where("stack_id = ?", stackID).Delete(&StackRevision{}).Error; err != nil {
		log.Printf("[Safety] could not delete revisions of stack %d: %v", stackID, err)
	}
}

// ─── REST ─────────────────────────────────────────────────────────────────────

// safetyCaller returns the caller's claims with permissions re-read from the
// database. On failure it has already written the response.
func safetyCaller(c echo.Context) (*UserClaims, bool) {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		return nil, false
	}
	fresh := *claims
	if err := refreshClaimsFromDBOpts(&fresh, false); err != nil {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Account is not active"})
		return nil, false
	}
	return &fresh, true
}

func safetyDenied(c echo.Context) error {
	return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
}

func stackFromParam(c echo.Context) (db.Stack, bool) {
	var stack db.Stack
	id, ok := parseUintParam(c.Param("id"))
	if ok {
		var rows []db.Stack
		if err := db.GormDB.Where("id = ?", id).Limit(1).Find(&rows).Error; err == nil && len(rows) == 1 {
			return rows[0], true
		}
	}
	_ = c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
	return stack, false
}

func revisionFromParam(c echo.Context, stackID uint) (StackRevision, bool) {
	var rev StackRevision
	n, ok := parseUintParam(c.Param("rev"))
	if ok && n <= math.MaxInt {
		var rows []StackRevision
		if err := db.GormDB.Where("stack_id = ? AND revision = ?", stackID, int(n)).Limit(1).Find(&rows).Error; err == nil && len(rows) == 1 {
			return rows[0], true
		}
	}
	_ = c.JSON(http.StatusNotFound, map[string]string{"error": "Revision not found"})
	return rev, false
}

type stackRevisionView struct {
	Revision   int        `json:"revision"`
	Source     string     `json:"source"`
	Note       string     `json:"note"`
	ActorID    int        `json:"actor_id"`
	ActorName  string     `json:"actor_name"`
	Deployed   bool       `json:"deployed"`
	DeployedAt *time.Time `json:"deployed_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	Running    bool       `json:"running"`
	Current    bool       `json:"current"`
}

func toRevisionView(r StackRevision, running *StackRevision, currentRev int) stackRevisionView {
	return stackRevisionView{
		Revision: r.Revision, Source: r.Source, Note: r.Note, ActorID: r.ActorID, ActorName: r.ActorName,
		Deployed: r.Deployed, DeployedAt: r.DeployedAt, CreatedAt: r.CreatedAt,
		Running: running != nil && running.ID == r.ID, Current: r.Revision == currentRev,
	}
}

// handleGETStackRevisions lists a stack's kept revisions, newest first.
func handleGETStackRevisions() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := safetyCaller(c)
		if !ok {
			return nil
		}
		if !canViewStacks(claims) {
			return safetyDenied(c)
		}
		stack, ok := stackFromParam(c)
		if !ok {
			return nil
		}

		var revs []StackRevision
		if err := db.GormDB.Select("id", "stack_id", "revision", "note", "actor_id", "actor_name", "source", "deployed", "deployed_at", "created_at").
			Where("stack_id = ?", stack.ID).Order("revision desc").Limit(maxStackRevisions + 1).Find(&revs).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load revisions"})
		}

		var running *StackRevision
		for i := range revs {
			if !revs[i].Deployed || revs[i].DeployedAt == nil {
				continue
			}
			if running == nil || revs[i].DeployedAt.After(*running.DeployedAt) {
				running = &revs[i]
			}
		}
		current := 0
		if len(revs) > 0 {
			current = revs[0].Revision
		}

		views := make([]stackRevisionView, 0, len(revs))
		for _, r := range revs {
			views = append(views, toRevisionView(r, running, current))
		}
		resp := map[string]interface{}{"stack_id": stack.ID, "stack": stack.Name, "revisions": views}
		if running != nil {
			resp["running_revision"] = running.Revision
		}
		if current > 0 {
			resp["current_revision"] = current
		}
		return c.JSON(http.StatusOK, resp)
	}
}

type stackRevisionDetail struct {
	stackRevisionView
	ComposeContent  string    `json:"compose_content"`
	EnvContent      *string   `json:"env_content,omitempty"`
	EnvHidden       bool      `json:"env_hidden,omitempty"`
	Against         string    `json:"against"` // "previous", "current" or "none"
	AgainstRevision *int      `json:"against_revision,omitempty"`
	ComposeDiff     TextDiff  `json:"compose_diff"`
	EnvDiff         *TextDiff `json:"env_diff,omitempty"`
}

// handleGETStackRevision returns one revision with a line diff. By default the
// diff shows what that revision changed relative to the one before it;
// ?against=current shows what rolling back to it would change right now.
func handleGETStackRevision() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := safetyCaller(c)
		if !ok {
			return nil
		}
		if !canViewStacks(claims) {
			return safetyDenied(c)
		}
		stack, ok := stackFromParam(c)
		if !ok {
			return nil
		}
		rev, ok := revisionFromParam(c, stack.ID)
		if !ok {
			return nil
		}
		against := c.QueryParam("against")
		if against != "" && against != "previous" && against != "current" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "against must be \"previous\" or \"current\""})
		}

		showEnv := canReadStackSecrets(claims)
		env := ""
		if showEnv {
			var err error
			if env, err = rev.envContent(); err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to read the stored revision"})
			}
		}

		detail := stackRevisionDetail{ComposeContent: rev.ComposeContent, EnvHidden: !showEnv}
		if showEnv {
			detail.EnvContent = &env
		}

		baseCompose, baseEnv := "", ""
		detail.Against = "none"
		if against == "current" {
			detail.Against = "current"
			baseCompose, baseEnv = stack.ComposeContent, stack.EnvContent
		} else {
			var prev []StackRevision
			if err := db.GormDB.Where("stack_id = ? AND revision < ?", stack.ID, rev.Revision).Order("revision desc").Limit(1).Find(&prev).Error; err == nil && len(prev) == 1 {
				detail.Against = "previous"
				n := prev[0].Revision
				detail.AgainstRevision = &n
				baseCompose = prev[0].ComposeContent
				if showEnv {
					baseEnv, _ = prev[0].envContent()
				}
			}
		}
		detail.ComposeDiff = DiffText(baseCompose, rev.ComposeContent)
		if showEnv {
			envDiff := DiffText(baseEnv, env)
			detail.EnvDiff = &envDiff
		}

		var running *StackRevision
		if rev.Deployed {
			running = runningRevision(db.GormDB, stack.ID)
		}
		latest, _ := latestStackRevision(db.GormDB, stack.ID)
		current := 0
		if latest != nil {
			current = latest.Revision
		}
		detail.stackRevisionView = toRevisionView(rev, running, current)
		return c.JSON(http.StatusOK, detail)
	}
}

type stackRollbackRequest struct {
	Deploy bool   `json:"deploy"`
	Note   string `json:"note"`
}

// handlePOSTStackRollback restores an earlier revision as a NEW revision and,
// when asked, deploys it through the audited stack.deploy operation.
func handlePOSTStackRollback(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := safetyCaller(c)
		if !ok {
			return nil
		}
		if !claims.IsAdmin && !claims.CanEditDeployments {
			return safetyDenied(c)
		}
		var req stackRollbackRequest
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
		}
		if req.Deploy && !claims.IsAdmin && !claims.CanCreateDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied: deploying needs the deploy permission"})
		}
		stack, ok := stackFromParam(c)
		if !ok {
			return nil
		}
		target, ok := revisionFromParam(c, stack.ID)
		if !ok {
			return nil
		}
		targetEnv, err := target.envContent()
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to read the stored revision"})
		}

		note := fmt.Sprintf("Rolled back to revision %d", target.Revision)
		if extra := clampRevisionNote(req.Note); extra != "" {
			note += ": " + extra
		}
		newRev, changed, err := rollbackStackToRevision(stack, target, targetEnv, claims, note)
		if err != nil {
			log.Printf("[Safety] rollback of stack %q failed: %v", stack.Name, err)
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to roll back the stack"})
		}

		resp := map[string]interface{}{"unchanged": !changed}
		if changed {
			stack.ComposeContent, stack.EnvContent, stack.UpdatedAt = target.ComposeContent, targetEnv, time.Now()
			logAudit(claims.ID, claims.Username, "STACK_ROLLBACK", "Stack:"+stack.Name, "Success",
				fmt.Sprintf("Rolled back to revision %d (new revision %d)", target.Revision, newRev.Revision))
			resp["revision"] = toRevisionView(*newRev, nil, newRev.Revision)
		}
		resp["stack"] = stack

		status := http.StatusOK
		if req.Deploy {
			report, runErr := RunOperation(c.Request().Context(), cli, ActorFromClaims(claims), "stack.deploy",
				map[string]string{"stack": strconv.FormatUint(uint64(stack.ID), 10)}, RunOptions{})
			if report == nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to start the deploy"})
			}
			resp["deploy"] = report
			status = statusForReport(report, runErr)
		}
		return c.JSON(status, resp)
	}
}

// rollbackStackToRevision makes target's content the stack's content and
// records that as a new revision. changed is false when the stack already holds
// that content.
func rollbackStackToRevision(stack db.Stack, target StackRevision, targetEnv string, claims *UserClaims, note string) (*StackRevision, bool, error) {
	if stack.ComposeContent == target.ComposeContent && stack.EnvContent == targetEnv {
		return nil, false, nil
	}
	if len(target.ComposeContent) > maxRevisionContentBytes || len(targetEnv) > maxRevisionContentBytes {
		return nil, false, errors.New("revision is too large to restore")
	}
	sealed, err := sealRevisionEnv(targetEnv)
	if err != nil {
		return nil, false, fmt.Errorf("sealing .env content: %w", err)
	}

	stack.ComposeContent, stack.EnvContent = target.ComposeContent, targetEnv
	var rev *StackRevision
	err = db.GormDB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&db.Stack{}).Where("id = ?", stack.ID).Updates(map[string]interface{}{
			"compose_content": stack.ComposeContent, "env_content": stack.EnvContent, "updated_at": time.Now(),
		}).Error; err != nil {
			return err
		}
		var txErr error
		rev, txErr = insertStackRevision(tx, revisionInput{
			Stack: stack, Source: RevisionSourceRollback, Note: note, ActorID: claims.ID, ActorName: claims.Username,
		}, sealed)
		return txErr
	})
	if err != nil {
		return nil, false, err
	}
	return rev, true, nil
}
