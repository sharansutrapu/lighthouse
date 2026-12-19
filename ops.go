package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/client"
)

// Operations are the one audited, policy-checked way to change things.
//
// Every change a person, an AI agent, an automation rule or a schedule can ask
// for is an Operation with a stable ID ("container.restart"). Running it goes
// through RunOperation, which re-reads the actor's permissions, authorises the
// request, runs preflight checks and policy guards, executes (or dry-runs),
// records an OperationRun and writes the audit log. Features build on this
// instead of calling Docker directly: the catalog UI lists operations, the
// scheduler and automation engine run them, the inbox offers them as one-click
// fixes, and policy can veto them in one place.

// OpRisk grades how much damage an operation can do if it goes wrong.
type OpRisk string

const (
	OpRiskLow    OpRisk = "low"
	OpRiskMedium OpRisk = "medium"
	OpRiskHigh   OpRisk = "high"
)

// ActorKind says what is asking for an operation.
type ActorKind string

const (
	ActorUser       ActorKind = "user"
	ActorMCP        ActorKind = "mcp"
	ActorAutomation ActorKind = "automation"
	ActorSchedule   ActorKind = "schedule"
	ActorSystem     ActorKind = "system"
)

// Actor identifies who is asking. Non-human actors (automation, schedule) act
// with the permissions of the account that created them, re-read at run time,
// so removing a user's access also disables everything they set up.
type Actor struct {
	Kind     ActorKind
	UserID   int    // account whose permissions apply; 0 only for ActorSystem
	Username string // filled in from the database when empty
	Via      string // free text for audit, e.g. "automation #12 restart-on-oom"
}

// OpParam describes one input an operation accepts.
type OpParam struct {
	Name     string
	Label    string
	Type     string // "string", "int", "bool", "enum", "container", "stack"
	Required bool
	Enum     []string
	Help     string
}

// Finding is one result of a preflight check or policy guard.
type Finding struct {
	Severity    string `json:"severity"` // "info", "warn", "block"
	Code        string `json:"code"`
	Message     string `json:"message"`
	Overridable bool   `json:"overridable,omitempty"` // a "block" an admin may override with Force
}

const (
	SeverityInfo  = "info"
	SeverityWarn  = "warn"
	SeverityBlock = "block"
)

// OpContext is everything an operation needs while it runs.
type OpContext struct {
	Ctx        context.Context
	Cli        *client.Client
	Actor      Actor
	Claims     *UserClaims // freshly read; never trust a caller-supplied snapshot
	Params     map[string]string
	DryRun     bool
	ApprovalID uint
}

// OpResult is what a successful operation reports.
type OpResult struct {
	Message string                 `json:"message"`
	Data    map[string]interface{} `json:"data,omitempty"`
}

// Operation is one registered action.
type Operation struct {
	ID          string // "container.restart"
	Title       string
	Description string
	Category    string // "container", "stack", "image", "system", ...
	Risk        OpRisk
	Params      []OpParam

	// Allowed is a coarse, parameter-free permission check used to decide what
	// to show a user in the catalog. It is not a substitute for Authorize.
	Allowed func(c *UserClaims) bool

	// Authorize decides whether this actor may run the operation with these
	// params (permissions, server toggles, container visibility). Required.
	Authorize func(oc OpContext) *accessError

	// Preflight returns operation-specific findings. Optional.
	Preflight func(oc OpContext) []Finding

	// Plan describes what a dry run would do. Optional; a default is used.
	Plan func(oc OpContext) (string, error)

	// Resource names the thing acted on, for the audit log. Optional.
	Resource func(params map[string]string) string

	// Run performs the operation. Required.
	Run func(oc OpContext) (OpResult, error)
}

// OpGuard inspects a pending operation and may veto it or add warnings. Guards
// implement cross-cutting rules: maintenance windows, policy, quotas.
type OpGuard func(oc OpContext, op Operation) []Finding

// RunOptions tune one execution.
type RunOptions struct {
	DryRun bool
	// Force lets an admin proceed past findings marked Overridable.
	Force bool
	// ApprovalID supplies a single-use approved ApprovalRequest bound to this operation.
	ApprovalID uint
}

// Run statuses recorded in OperationRun.Status.
const (
	RunSucceeded = "succeeded"
	RunFailed    = "failed"
	RunDenied    = "denied"
	RunBlocked   = "blocked"
	RunDryRun    = "dry_run"
)

// OperationRun is the durable record of one execution attempt.
type OperationRun struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	OpID        string    `gorm:"index;not null" json:"op_id"`
	ActorKind   string    `gorm:"index" json:"actor_kind"`
	ActorUserID int       `gorm:"index" json:"actor_user_id"`
	ActorName   string    `json:"actor_name"`
	Via         string    `json:"via"`
	Resource    string    `json:"resource"`
	ParamsJSON  string    `gorm:"type:text" json:"params_json"`
	Status      string    `gorm:"index" json:"status"`
	Message     string    `gorm:"type:text" json:"message"`
	Findings    string    `gorm:"type:text" json:"findings_json"`
	DryRun      bool      `json:"dry_run"`
	StartedAt   time.Time `gorm:"index" json:"started_at"`
	FinishedAt  time.Time `json:"finished_at"`
	DurationMs  int64     `json:"duration_ms"`
}

// RunReport is what RunOperation returns to its caller.
type RunReport struct {
	Run      OperationRun `json:"run"`
	Findings []Finding    `json:"findings"`
	Result   OpResult     `json:"result"`
	Plan     string       `json:"plan,omitempty"`
	// Denial is set when the request was refused; Status is then RunDenied.
	Denial *accessError `json:"-"`
	// Explanation reads a failed run's error in plain language when it is a known one.
	Explanation *safetyExplanation `json:"explanation,omitempty"`
}

func init() {
	db.RegisterModels(&OperationRun{})
}

var (
	opsMu    sync.RWMutex
	opsByID  = map[string]Operation{}
	opGuards []OpGuard
)

// RegisterOperation adds an operation. It panics on a duplicate or incomplete
// definition so mistakes surface at start-up rather than at 3 a.m.
func RegisterOperation(op Operation) {
	if op.ID == "" || op.Authorize == nil || op.Run == nil {
		panic("RegisterOperation: ID, Authorize and Run are required")
	}
	if op.Risk == "" {
		op.Risk = OpRiskMedium
	}
	opsMu.Lock()
	defer opsMu.Unlock()
	if _, dup := opsByID[op.ID]; dup {
		panic("RegisterOperation: duplicate operation " + op.ID)
	}
	opsByID[op.ID] = op
}

// RegisterOpGuard adds a cross-cutting guard evaluated for every operation.
func RegisterOpGuard(g OpGuard) {
	opsMu.Lock()
	defer opsMu.Unlock()
	opGuards = append(opGuards, g)
}

// GetOperation looks an operation up by ID.
func GetOperation(id string) (Operation, bool) {
	opsMu.RLock()
	defer opsMu.RUnlock()
	op, ok := opsByID[id]
	return op, ok
}

// ListOperations returns every registered operation sorted by category, ID.
func ListOperations() []Operation {
	opsMu.RLock()
	defer opsMu.RUnlock()
	ops := make([]Operation, 0, len(opsByID))
	for _, op := range opsByID {
		ops = append(ops, op)
	}
	sort.Slice(ops, func(i, j int) bool {
		if ops[i].Category != ops[j].Category {
			return ops[i].Category < ops[j].Category
		}
		return ops[i].ID < ops[j].ID
	})
	return ops
}

func currentGuards() []OpGuard {
	opsMu.RLock()
	defer opsMu.RUnlock()
	return append([]OpGuard(nil), opGuards...)
}

// ActorFromClaims builds a user Actor from request claims.
func ActorFromClaims(c *UserClaims) Actor {
	return Actor{Kind: ActorUser, UserID: c.ID, Username: c.Username}
}

// resolveActorClaims reads the actor's live permissions. System actors get an
// admin identity (they are only ever created by trusted server-side code).
func resolveActorClaims(a Actor) (*UserClaims, error) {
	if a.Kind == ActorSystem && a.UserID == 0 {
		return &UserClaims{ID: 0, Username: "system", IsAdmin: true, IsActive: true}, nil
	}
	fresh := &UserClaims{ID: a.UserID, Username: a.Username}
	if err := refreshClaimsFromDBOpts(fresh, false); err != nil {
		return nil, err
	}
	return fresh, nil
}

// validateParams checks required parameters and applies enum/int/bool types.
func validateParams(op Operation, params map[string]string) (map[string]string, error) {
	clean := make(map[string]string, len(op.Params))
	known := make(map[string]OpParam, len(op.Params))
	for _, p := range op.Params {
		known[p.Name] = p
	}
	for name := range params {
		if _, ok := known[name]; !ok {
			return nil, fmt.Errorf("unknown parameter %q", name)
		}
	}
	for _, p := range op.Params {
		v := strings.TrimSpace(params[p.Name])
		if v == "" {
			if p.Required {
				return nil, fmt.Errorf("parameter %q is required", p.Name)
			}
			continue
		}
		if len(v) > 4096 {
			return nil, fmt.Errorf("parameter %q is too long", p.Name)
		}
		switch p.Type {
		case "bool":
			if v != "true" && v != "false" {
				return nil, fmt.Errorf("parameter %q must be true or false", p.Name)
			}
		case "int":
			var n int
			if _, err := fmt.Sscanf(v, "%d", &n); err != nil || fmt.Sprint(n) != v {
				return nil, fmt.Errorf("parameter %q must be an integer", p.Name)
			}
		case "enum":
			ok := false
			for _, e := range p.Enum {
				if e == v {
					ok = true
				}
			}
			if !ok {
				return nil, fmt.Errorf("parameter %q must be one of %s", p.Name, strings.Join(p.Enum, ", "))
			}
		}
		clean[p.Name] = v
	}
	return clean, nil
}

func opResource(op Operation, params map[string]string) string {
	if op.Resource != nil {
		return op.Resource(params)
	}
	for _, k := range []string{"container", "stack", "image", "volume", "network"} {
		if v := params[k]; v != "" {
			return k + ":" + v
		}
	}
	return op.ID
}

func hasBlocker(findings []Finding, force, isAdmin bool) bool {
	for _, f := range findings {
		if f.Severity != SeverityBlock {
			continue
		}
		if f.Overridable && force && isAdmin {
			continue
		}
		return true
	}
	return false
}

// RunOperation is the single entry point for executing an operation.
func RunOperation(ctx context.Context, cli *client.Client, actor Actor, opID string, params map[string]string, opts RunOptions) (*RunReport, error) {
	op, ok := GetOperation(opID)
	if !ok {
		return nil, fmt.Errorf("unknown operation %q", opID)
	}

	started := time.Now()
	report := &RunReport{Run: OperationRun{
		OpID: op.ID, ActorKind: string(actor.Kind), ActorUserID: actor.UserID,
		ActorName: actor.Username, Via: actor.Via, DryRun: opts.DryRun, StartedAt: started,
	}}
	finish := func(status, message string) *RunReport {
		report.Run.Status = status
		report.Run.Message = message
		report.Run.FinishedAt = time.Now()
		report.Run.DurationMs = report.Run.FinishedAt.Sub(started).Milliseconds()
		if b, err := json.Marshal(report.Findings); err == nil {
			report.Run.Findings = string(b)
		}
		if db.GormDB != nil {
			if err := db.GormDB.Create(&report.Run).Error; err != nil {
				log.Printf("[ops] could not record run of %s: %v", op.ID, err)
			}
		}
		return report
	}
	audit := func(status, detail string) {
		if opts.DryRun {
			return
		}
		logAudit(report.Run.ActorUserID, report.Run.ActorName, "OP:"+op.ID, report.Run.Resource, status, auditDetail(actor, detail))
	}

	clean, err := validateParams(op, params)
	if err != nil {
		return finish(RunFailed, err.Error()), fmt.Errorf("%w: %v", ErrInvalidParams, err)
	}
	report.Run.Resource = opResource(op, clean)
	if b, mErr := json.Marshal(redactParams(op, clean)); mErr == nil {
		report.Run.ParamsJSON = string(b)
	}

	claims, err := resolveActorClaims(actor)
	if err != nil {
		report.Denial = &accessError{Status: 403, Message: "Account is not active", Audit: true}
		audit("Forbidden", "actor is not an active account")
		return finish(RunDenied, "account is not active"), nil
	}
	if report.Run.ActorName == "" {
		report.Run.ActorName = claims.Username
	}
	actor.Username = report.Run.ActorName

	oc := OpContext{Ctx: ctx, Cli: cli, Actor: actor, Claims: claims, Params: clean, DryRun: opts.DryRun, ApprovalID: opts.ApprovalID}

	if aerr := op.Authorize(oc); aerr != nil {
		report.Denial = aerr
		audit("Forbidden", aerr.Message)
		return finish(RunDenied, aerr.Message), nil
	}

	if op.Preflight != nil {
		report.Findings = append(report.Findings, op.Preflight(oc)...)
	}
	for _, g := range currentGuards() {
		report.Findings = append(report.Findings, g(oc, op)...)
	}
	if hasBlocker(report.Findings, opts.Force, claims.IsAdmin) {
		msg := firstBlockMessage(report.Findings)
		audit("Blocked", msg)
		return finish(RunBlocked, msg), nil
	}

	if opts.DryRun {
		plan := "Would run " + op.Title
		if op.Plan != nil {
			p, pErr := op.Plan(oc)
			if pErr != nil {
				return finish(RunFailed, pErr.Error()), pErr
			}
			plan = p
		}
		report.Plan = plan
		return finish(RunDryRun, plan), nil
	}

	result, runErr := safeRun(op, oc)
	report.Result = result
	if runErr != nil {
		report.Explanation = ExplainDockerError(runErr.Error())
		audit("Failed", runErr.Error())
		return finish(RunFailed, runErr.Error()), runErr
	}
	audit("Success", result.Message)
	return finish(RunSucceeded, result.Message), nil
}

func safeRun(op Operation, oc OpContext) (res OpResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("operation %s crashed: %v", op.ID, r)
		}
	}()
	return op.Run(oc)
}

func firstBlockMessage(findings []Finding) string {
	for _, f := range findings {
		if f.Severity == SeverityBlock {
			return f.Message
		}
	}
	return "blocked"
}

func auditDetail(a Actor, detail string) string {
	prefix := ""
	switch a.Kind {
	case ActorMCP:
		prefix = "via MCP: "
	case ActorAutomation:
		prefix = "via automation: "
	case ActorSchedule:
		prefix = "via schedule: "
	}
	if a.Via != "" && a.Kind != ActorUser {
		prefix += "[" + a.Via + "] "
	}
	return prefix + detail
}

// redactParams hides values of parameters whose name looks like a secret.
func redactParams(op Operation, params map[string]string) map[string]string {
	out := make(map[string]string, len(params))
	for k, v := range params {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "pass") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "key") {
			out[k] = "********"
			continue
		}
		out[k] = v
	}
	return out
}

// ErrInvalidParams wraps parameter validation failures (HTTP 400 at the edge).
var ErrInvalidParams = errors.New("invalid parameters")
