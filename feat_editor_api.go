package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureRoutes(registerEditorRoutes)
}

func registerEditorRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/containers/:id/spec", handleGETContainerSpec(cli))
	r.POST("/containers/:id/spec/plan", handlePOSTContainerSpecPlan(cli))
	r.POST("/containers/:id/spec/apply", handlePOSTContainerSpecApply(cli))
	r.GET("/containers/:id/spec/history", handleGETContainerSpecHistory(cli))
	r.POST("/containers/:id/spec/revert", handlePOSTContainerSpecRevert(cli))
	r.POST("/containers/:id/duplicate", handlePOSTContainerDuplicate(cli))
	r.POST("/containers/:id/rename", handlePOSTContainerRename(cli))
	r.GET("/containers/:id/compose", handleGETContainerCompose(cli))
	r.POST("/containers/parse-run", handlePOSTContainerParseRun())
}

// editorClaims authenticates the caller and re-reads their permissions from the
// database: a token's snapshot may be stale. On failure the response has been
// written.
func editorClaims(c echo.Context) (*UserClaims, bool) {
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

// decodeEditorBody reads a JSON body of at most limit bytes. Unknown fields are
// an error: a client that sends a setting the server does not know must hear
// about it instead of having it silently dropped.
func decodeEditorBody(c echo.Context, limit int64, v interface{}) (int, string) {
	c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, limit)
	dec := json.NewDecoder(c.Request().Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return http.StatusRequestEntityTooLarge, "Request body too large"
		}
		return http.StatusBadRequest, "Invalid request: " + err.Error()
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return http.StatusBadRequest, "Invalid request: unexpected data after the JSON document"
	}
	return 0, ""
}

func editorAccessFailure(c echo.Context, claims *UserClaims, action, id string, aerr *accessError) error {
	if aerr.Audit {
		logAudit(claims.ID, claims.Username, action, "Container:"+id, "Forbidden", aerr.Message)
	}
	return c.JSON(aerr.Status, map[string]string{"error": aerr.Message})
}

// editorReadTarget resolves the container a read-only editor endpoint is about.
func editorReadTarget(c echo.Context, cli *client.Client, claims *UserClaims, action string) (*editorTarget, bool) {
	id := c.Param("id")
	if !editorMayRead(claims) {
		_ = editorAccessFailure(c, claims, action, id, &accessError{Status: http.StatusForbidden, Message: "This action is not permitted for this account.", Audit: true})
		return nil, false
	}
	ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
	defer cancel()
	t, aerr := resolveEditorTarget(ctx, cli, claims, id)
	if aerr == nil && t.NodeID != "" {
		aerr = remoteEditingError()
	}
	if aerr != nil {
		_ = editorAccessFailure(c, claims, action, id, aerr)
		return nil, false
	}
	return t, true
}

// ─── GET /containers/:id/spec ────────────────────────────────────────────────

type anonymousVolumeView struct {
	Name   string `json:"name"`
	Target string `json:"target"`
}

type specResponse struct {
	ID               string                `json:"id"`
	Name             string                `json:"name"`
	Image            string                `json:"image"`
	State            string                `json:"state"`
	Spec             ContainerSpec         `json:"spec"`
	Editable         bool                  `json:"editable"`
	Platform         bool                  `json:"platform"`
	Findings         []Finding             `json:"findings"`
	AnonymousVolumes []anonymousVolumeView `json:"anonymous_volumes"`
	ComposeProject   string                `json:"compose_project,omitempty"`
	CanEditDangerous bool                  `json:"can_edit_dangerous"`
	CanForce         bool                  `json:"can_force"`
}

// handleGETContainerSpec returns the editable spec of a visible container. The
// values of secret variables are replaced by a placeholder; the platform
// container is readable by administrators but never editable.
func handleGETContainerSpec(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := editorClaims(c)
		if !ok {
			return nil
		}
		target, ok := editorReadTarget(c, cli, claims, "CONTAINER_SPEC")
		if !ok {
			return nil
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()
		insp, err := cli.ContainerInspect(ctx, target.ID, client.ContainerInspectOptions{})
		if err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Container not found"})
		}
		spec, unsupported := specFromInspectFull(insp.Container)

		resp := specResponse{
			ID: insp.Container.ID, Name: target.Name, Image: target.Image,
			Spec: maskSecretEnv(spec), Editable: !target.Platform, Platform: target.Platform,
			Findings:         structuralFindings(insp.Container, unsupported, planOptions{}),
			AnonymousVolumes: []anonymousVolumeView{},
			ComposeProject:   composeProject(insp.Container.Config),
			CanEditDangerous: claims.IsAdmin, CanForce: claims.IsAdmin,
		}
		if insp.Container.State != nil {
			resp.State = string(insp.Container.State.Status)
		}
		for _, a := range anonymousVolumes(insp.Container) {
			resp.AnonymousVolumes = append(resp.AnonymousVolumes, anonymousVolumeView{Name: a.Name, Target: a.Destination})
		}
		if target.Platform {
			resp.Findings = append(resp.Findings, Finding{Severity: SeverityBlock, Code: "platform", Message: "The LightHouse platform container cannot be edited, duplicated or renamed."})
		}
		return c.JSON(http.StatusOK, resp)
	}
}

// ─── plan ────────────────────────────────────────────────────────────────────

// ApplyOptions are the settings shared by plan, apply and revert requests.
type ApplyOptions struct {
	Note                      string `json:"note"`
	KeepOld                   bool   `json:"keep_old"`
	Mode                      string `json:"mode"`
	AcceptAnonymousVolumeLoss bool   `json:"accept_anonymous_volume_loss"`
	HealthTimeout             *int   `json:"health_timeout"`
	StopTimeout               *int   `json:"stop_timeout"`
	Force                     bool   `json:"force"`
	ApprovalID                uint   `json:"approval_id,omitempty"`
}

func (o ApplyOptions) validate() string {
	if o.Mode != "" && o.Mode != "auto" && o.Mode != "recreate" {
		return "mode must be auto or recreate"
	}
	if o.HealthTimeout != nil && (*o.HealthTimeout < 1 || *o.HealthTimeout > 600) {
		return "health_timeout must be between 1 and 600 seconds"
	}
	if o.StopTimeout != nil && (*o.StopTimeout < 0 || *o.StopTimeout > 600) {
		return "stop_timeout must be between 0 and 600 seconds"
	}
	return ""
}

func (o ApplyOptions) params(id, specRef string) map[string]string {
	p := map[string]string{"container": id}
	if specRef != "" {
		p["spec_ref"] = specRef
	}
	if o.Mode != "" {
		p["mode"] = o.Mode
	}
	if o.KeepOld {
		p["keep_old"] = "true"
	}
	if o.AcceptAnonymousVolumeLoss {
		p["accept_anonymous_volume_loss"] = "true"
	}
	if o.HealthTimeout != nil {
		p["health_timeout"] = strconv.Itoa(*o.HealthTimeout)
	}
	if o.StopTimeout != nil {
		p["stop_timeout"] = strconv.Itoa(*o.StopTimeout)
	}
	return p
}

func (o ApplyOptions) planOptions() planOptions {
	opts := planOptions{AcceptAnonymousLoss: o.AcceptAnonymousVolumeLoss, ForceRecreate: o.Mode == "recreate", HealthTimeout: defaultHealthTimeout}
	if o.HealthTimeout != nil {
		opts.HealthTimeout = time.Duration(*o.HealthTimeout) * time.Second
	}
	return opts
}

// editorFailure is a refusal to plan or apply a spec.
type editorFailure struct {
	Status    int
	Message   string
	Audit     bool
	Dangerous []dangerousSetting
}

func failureOf(aerr *accessError) *editorFailure {
	return &editorFailure{Status: aerr.Status, Message: aerr.Message, Audit: aerr.Audit}
}

// prepareEdit loads the container, resolves the kept secrets of spec and
// applies the rules about what a spec may contain, without changing anything.
func prepareEdit(ctx context.Context, cli *client.Client, claims *UserClaims, id string, spec ContainerSpec) (*editContext, *editorFailure) {
	if !editorMayRead(claims) {
		return nil, failureOf(&accessError{Status: http.StatusForbidden, Message: "This action is not permitted for this account.", Audit: true})
	}
	target, aerr := resolveEditorTarget(ctx, cli, claims, id)
	if aerr != nil {
		return nil, failureOf(aerr)
	}
	if target.NodeID != "" {
		return nil, failureOf(remoteEditingError())
	}
	if target.Platform {
		return nil, failureOf(&accessError{Status: http.StatusForbidden, Message: "The LightHouse platform container cannot be edited, duplicated or renamed.", Audit: true})
	}
	insp, err := cli.ContainerInspect(ctx, target.ID, client.ContainerInspectOptions{})
	if err != nil {
		return nil, &editorFailure{Status: http.StatusNotFound, Message: "Container not found"}
	}
	old, unsupported := specFromInspectFull(insp.Container)
	resolved, err := resolveKeepEnv(spec, old)
	if err != nil {
		return nil, &editorFailure{Status: http.StatusBadRequest, Message: err.Error()}
	}
	if resolved.Name == "" {
		resolved.Name = old.Name
	}
	ec := &editContext{Target: target, Insp: insp.Container, Old: old, Unsupported: unsupported, New: resolved}
	if !claims.IsAdmin {
		if d := introducedDangers(old, resolved); len(d) > 0 {
			return nil, &editorFailure{Status: http.StatusForbidden, Message: dangerousChangeError(d).Message, Audit: true, Dangerous: d}
		}
	}
	if resolved.Name != old.Name {
		if aerr := checkNewName(claims, resolved.Name); aerr != nil {
			return nil, failureOf(aerr)
		}
	}
	return ec, nil
}

func respondFailure(c echo.Context, claims *UserClaims, action, id string, f *editorFailure) error {
	if f.Audit {
		logAudit(claims.ID, claims.Username, action, "Container:"+id, "Forbidden", f.Message)
	}
	body := map[string]interface{}{"error": f.Message}
	if len(f.Dangerous) > 0 {
		list := make([]map[string]string, len(f.Dangerous))
		for i, d := range f.Dangerous {
			list[i] = map[string]string{"path": d.Path, "reason": d.Reason}
		}
		body["dangerous"] = list
	}
	return c.JSON(f.Status, body)
}

func clientSpecError(c echo.Context, err error) error {
	body := map[string]string{"error": err.Error()}
	var se *specError
	if errors.As(err, &se) {
		body["error"] = se.Error()
		body["field"] = se.Field
	}
	return c.JSON(http.StatusBadRequest, body)
}

type planRequest struct {
	Spec ContainerSpec `json:"spec"`
	ApplyOptions
}

// handlePOSTContainerSpecPlan reports what applying a spec would change and
// what would stand in the way. Nothing is modified.
func handlePOSTContainerSpecPlan(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := editorClaims(c)
		if !ok {
			return nil
		}
		var req planRequest
		if status, msg := decodeEditorBody(c, maxSpecBytes, &req); status != 0 {
			return c.JSON(status, map[string]string{"error": msg})
		}
		if msg := req.validate(); msg != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": msg})
		}
		spec, err := prepareClientSpec(req.Spec)
		if err != nil {
			return clientSpecError(c, err)
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 45*time.Second)
		defer cancel()
		ec, fail := prepareEdit(ctx, cli, claims, c.Param("id"), spec)
		if fail != nil {
			return respondFailure(c, claims, "CONTAINER_SPEC_PLAN", c.Param("id"), fail)
		}
		return c.JSON(http.StatusOK, buildEditPlan(ctx, cli, claims, ec, req.planOptions()))
	}
}

// ─── apply, revert, duplicate, rename ────────────────────────────────────────

type editorRunResponse struct {
	*RunReport
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// editorRunStatus maps the outcome of an operation to an HTTP status and a
// status word the UI can switch on.
func editorRunStatus(report *RunReport, err error) (int, string) {
	switch report.Run.Status {
	case RunSucceeded:
		if s, _ := report.Result.Data["status"].(string); s != "" {
			return http.StatusOK, s
		}
		return http.StatusOK, "applied"
	case RunDryRun:
		return http.StatusOK, "dry_run"
	case RunDenied:
		return statusForReport(report, err), "denied"
	case RunBlocked:
		return http.StatusConflict, "blocked"
	}
	switch s, _ := report.Result.Data["status"].(string); {
	case s == outcomeRolledBack:
		return http.StatusUnprocessableEntity, outcomeRolledBack
	case s == outcomeRollbackFailed:
		return http.StatusInternalServerError, outcomeRollbackFailed
	case errors.Is(err, errEditInProgress):
		return http.StatusConflict, "failed"
	case s == outcomeFailed:
		return http.StatusUnprocessableEntity, "failed"
	}
	return statusForReport(report, err), "failed"
}

func respondRun(c echo.Context, report *RunReport, err error) error {
	if report == nil {
		msg := "The operation could not be started"
		if err != nil {
			msg = err.Error()
		}
		return c.JSON(http.StatusBadRequest, map[string]string{"error": msg})
	}
	status, word := editorRunStatus(report, err)
	body := editorRunResponse{RunReport: report, Status: word}
	if status >= 400 {
		body.Error = report.Run.Message
		if report.Denial != nil {
			body.Error = report.Denial.Message
		}
	}
	return c.JSON(status, body)
}

// runSpecOperation parks a validated spec, runs container.recreate on it as the
// caller and removes the spec again.
func runSpecOperation(c echo.Context, cli *client.Client, claims *UserClaims, id string, spec ContainerSpec, kind string, opts ApplyOptions) error {
	ref := putPendingSpec(pendingSpec{UserID: claims.ID, Container: id, Spec: spec, Note: cleanNote(opts.Note), Kind: kind})
	defer dropPendingSpec(ref)
	report, err := RunOperation(c.Request().Context(), cli, ActorFromClaims(claims), opRecreate, opts.params(id, ref), RunOptions{Force: opts.Force, ApprovalID: opts.ApprovalID})
	return respondRun(c, report, err)
}

type applyRequest struct {
	Spec ContainerSpec `json:"spec"`
	ApplyOptions
}

// handlePOSTContainerSpecApply applies a spec through the container.recreate
// operation: audited, policy-checked, health-gated and rolled back on failure.
func handlePOSTContainerSpecApply(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := editorClaims(c)
		if !ok {
			return nil
		}
		var req applyRequest
		if status, msg := decodeEditorBody(c, maxSpecBytes, &req); status != 0 {
			return c.JSON(status, map[string]string{"error": msg})
		}
		if msg := req.validate(); msg != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": msg})
		}
		spec, err := prepareClientSpec(req.Spec)
		if err != nil {
			return clientSpecError(c, err)
		}
		return runSpecOperation(c, cli, claims, c.Param("id"), spec, revisionApply, req.ApplyOptions)
	}
}

// handleGETContainerSpecHistory lists the saved states of a container's spec.
func handleGETContainerSpecHistory(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := editorClaims(c)
		if !ok {
			return nil
		}
		target, ok := editorReadTarget(c, cli, claims, "CONTAINER_SPEC_HISTORY")
		if !ok {
			return nil
		}
		revisions, err := listSpecRevisions(target.Name)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load the history"})
		}
		return c.JSON(http.StatusOK, revisions)
	}
}

type revertRequest struct {
	RevisionID uint64 `json:"revision_id"`
	DryRun     bool   `json:"dry_run"`
	ApplyOptions
}

// handlePOSTContainerSpecRevert applies a saved revision of the container's own
// history. The name stays the container's current one; a revision of another
// container is reported as not found.
func handlePOSTContainerSpecRevert(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := editorClaims(c)
		if !ok {
			return nil
		}
		var req revertRequest
		if status, msg := decodeEditorBody(c, 64<<10, &req); status != 0 {
			return c.JSON(status, map[string]string{"error": msg})
		}
		if msg := req.validate(); msg != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": msg})
		}
		revisionID, valid := parseUintParam(strconv.FormatUint(req.RevisionID, 10))
		if !valid || req.RevisionID > math.MaxUint32 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "revision_id must be a positive number"})
		}
		id := c.Param("id")
		target, ok := editorReadTarget(c, cli, claims, "CONTAINER_SPEC_REVERT")
		if !ok {
			return nil
		}
		spec, rev, err := loadSpecRevision(revisionID, target.Name)
		if err != nil {
			if errors.Is(err, errRevisionNotFound) {
				return c.JSON(http.StatusNotFound, map[string]string{"error": "Revision not found"})
			}
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "The saved revision could not be read"})
		}
		spec.Name = target.Name
		spec, err = prepareClientSpec(spec)
		if err != nil {
			return clientSpecError(c, err)
		}

		if req.DryRun {
			ctx, cancel := context.WithTimeout(c.Request().Context(), 45*time.Second)
			defer cancel()
			ec, fail := prepareEdit(ctx, cli, claims, id, spec)
			if fail != nil {
				return respondFailure(c, claims, "CONTAINER_SPEC_REVERT", id, fail)
			}
			return c.JSON(http.StatusOK, buildEditPlan(ctx, cli, claims, ec, req.planOptions()))
		}

		opts := req.ApplyOptions
		opts.Note = cleanNote("Revert to revision #" + strconv.FormatUint(uint64(rev.ID), 10) + ". " + opts.Note)
		return runSpecOperation(c, cli, claims, id, spec, revisionRevert, opts)
	}
}

type duplicateRequest struct {
	Name       string         `json:"name"`
	Spec       *ContainerSpec `json:"spec"`
	Start      bool           `json:"start"`
	ApprovalID uint           `json:"approval_id,omitempty"`
}

// handlePOSTContainerDuplicate creates a copy of a container, optionally with
// an edited spec, through the container.duplicate operation.
func handlePOSTContainerDuplicate(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := editorClaims(c)
		if !ok {
			return nil
		}
		var req duplicateRequest
		if status, msg := decodeEditorBody(c, maxSpecBytes, &req); status != 0 {
			return c.JSON(status, map[string]string{"error": msg})
		}
		req.Name = strings.TrimSpace(req.Name)
		if len(req.Name) > 128 || !containerNameRE.MatchString(req.Name) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "name must match [a-zA-Z0-9][a-zA-Z0-9_.-]+ and be at most 128 characters"})
		}
		id := c.Param("id")
		params := map[string]string{"container": id, "name": req.Name}
		if req.Start {
			params["start"] = "true"
		}
		if req.Spec != nil {
			spec, err := prepareClientSpec(*req.Spec)
			if err != nil {
				return clientSpecError(c, err)
			}
			ref := putPendingSpec(pendingSpec{UserID: claims.ID, Container: id, Spec: spec, Kind: "duplicate"})
			defer dropPendingSpec(ref)
			params["spec_ref"] = ref
		}
		report, err := RunOperation(c.Request().Context(), cli, ActorFromClaims(claims), opDuplicate, params, RunOptions{ApprovalID: req.ApprovalID})
		return respondRun(c, report, err)
	}
}

type renameRequest struct {
	Name string `json:"name"`
}

// handlePOSTContainerRename renames a container (no recreate) through the
// container.rename operation.
func handlePOSTContainerRename(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := editorClaims(c)
		if !ok {
			return nil
		}
		var req renameRequest
		if status, msg := decodeEditorBody(c, 16<<10, &req); status != 0 {
			return c.JSON(status, map[string]string{"error": msg})
		}
		req.Name = strings.TrimSpace(req.Name)
		if len(req.Name) > 128 || !containerNameRE.MatchString(req.Name) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "name must match [a-zA-Z0-9][a-zA-Z0-9_.-]+ and be at most 128 characters"})
		}
		report, err := RunOperation(c.Request().Context(), cli, ActorFromClaims(claims), opRename,
			map[string]string{"container": c.Param("id"), "name": req.Name}, RunOptions{})
		return respondRun(c, report, err)
	}
}

// ─── compose export and docker run import ────────────────────────────────────

// handleGETContainerCompose renders a container as a Compose service. Secret
// values become ${NAME} placeholders. ?format=yaml returns the bare file.
func handleGETContainerCompose(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := editorClaims(c)
		if !ok {
			return nil
		}
		target, ok := editorReadTarget(c, cli, claims, "CONTAINER_COMPOSE_EXPORT")
		if !ok {
			return nil
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()
		insp, err := cli.ContainerInspect(ctx, target.ID, client.ContainerInspectOptions{})
		if err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Container not found"})
		}
		doc, warnings := composeServiceYAML(specFromInspect(insp.Container))
		if c.QueryParam("format") == "yaml" {
			return c.Blob(http.StatusOK, "text/yaml; charset=utf-8", []byte(doc))
		}
		if warnings == nil {
			warnings = []string{}
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"service": composeServiceName(target.Name), "yaml": doc, "warnings": warnings})
	}
}

// handlePOSTContainerParseRun turns the text of a `docker run` command into a
// spec. The text is only parsed, never executed.
func handlePOSTContainerParseRun() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := editorClaims(c)
		if !ok {
			return nil
		}
		if !claims.IsAdmin && !claims.CanStart && !claims.CanCreateDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "This action is not permitted for this account."})
		}
		var req struct {
			Command string `json:"command"`
		}
		if status, msg := decodeEditorBody(c, 2*maxRunCommandBytes, &req); status != 0 {
			return c.JSON(status, map[string]string{"error": msg})
		}
		spec, warnings, err := parseDockerRun(req.Command)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		if warnings == nil {
			warnings = []string{}
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"spec": spec, "warnings": warnings})
	}
}
