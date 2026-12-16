package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"lighthouse/cluster"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// Helpers shared by the scheduler, maintenance windows and automation rules.

const (
	automationBodyLimit = 64 << 10
	automationEnvLabel  = "lighthouse.env"
	// automationMaxPerUser caps the schedules and the rules one account may own.
	automationMaxPerUser = 50
)

func autoJSONError(c echo.Context, status int, msg string) error {
	return c.JSON(status, map[string]string{"error": msg})
}

// autoCaller authenticates the request and re-reads the caller's permissions
// from the database (the JWT snapshot can be stale). On failure it has already
// written the response and the handler just returns nil.
func autoCaller(c echo.Context) (*UserClaims, bool) {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = autoJSONError(c, http.StatusUnauthorized, "Authentication required")
		return nil, false
	}
	fresh := *claims
	if err := refreshClaimsFromDBOpts(&fresh, false); err != nil {
		_ = autoJSONError(c, http.StatusForbidden, "Account is not active")
		return nil, false
	}
	return &fresh, true
}

// autoLoadClaims reads an account's live permissions, as run time does for the
// owner of a schedule or rule.
func autoLoadClaims(userID uint) (*UserClaims, error) {
	claims := &UserClaims{ID: int(userID)}
	if err := refreshClaimsFromDBOpts(claims, false); err != nil {
		return nil, err
	}
	return claims, nil
}

// autoBindJSON decodes a size-limited JSON body. With optional set, an empty
// body is accepted and leaves dst untouched. On failure it has already written
// the response.
func autoBindJSON(c echo.Context, dst interface{}, optional bool) bool {
	body := http.MaxBytesReader(c.Response(), c.Request().Body, automationBodyLimit)
	err := json.NewDecoder(body).Decode(dst)
	if err == nil || (optional && errors.Is(err, io.EOF)) {
		return true
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		_ = autoJSONError(c, http.StatusRequestEntityTooLarge, "Request body is too large")
	} else {
		_ = autoJSONError(c, http.StatusBadRequest, "Invalid request body")
	}
	return false
}

// autoParamID parses the :id path parameter; a malformed id is answered with 400.
func autoParamID(c echo.Context) (uint, bool) {
	id, ok := parseUintParam(c.Param("id"))
	if !ok {
		_ = autoJSONError(c, http.StatusBadRequest, "Invalid id")
	}
	return id, ok
}

// autoCleanText trims s and rejects control characters and over-long values.
func autoCleanText(s string, max int) (string, bool) {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > max {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return s, true
}

// autoTrunc shortens s to at most max runes, for status lines kept in the database.
func autoTrunc(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max-1]) + "…"
}

// autoVisibleTo reports whether the caller may know the container exists.
// Admins see everything; everyone else never sees the platform or an excluded
// container and only containers matching their visibility patterns.
func autoVisibleTo(claims *UserClaims, name, image string) bool {
	if claims.IsAdmin {
		return true
	}
	return !isExcludedContainer(name, image) && matchesAuthorizedContainer(claims.ID, name)
}

func autoUsername(userID uint) string {
	if userID == 0 {
		return ""
	}
	if c, err := autoLoadClaims(userID); err == nil {
		return c.Username
	}
	return ""
}

// autoOwnerGone reports whether an error from autoLoadClaims means the account
// is deactivated or deleted (as opposed to a transient database problem).
func autoOwnerGone(err error) bool {
	return err != nil && (err.Error() == "user not found" || err.Error() == "account deactivated")
}

// ─── operation parameters ────────────────────────────────────────────────────

var (
	autoParamNameRe    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	autoPlaceholderRe  = regexp.MustCompile(`\{\{([^{}]*)\}\}`)
	autoPlaceholderSet = map[string]bool{"container": true, "node": true, "reason": true}
)

// autoCheckParamMap bounds a parameter map taken from a request. Secrets are
// refused: schedules and rules are stored and listed like any other setting.
func autoCheckParamMap(params map[string]string) error {
	if len(params) > 20 {
		return errors.New("too many parameters")
	}
	for k, v := range params {
		if !autoParamNameRe.MatchString(k) {
			return errors.New("invalid parameter name")
		}
		lk := strings.ToLower(k)
		if strings.Contains(lk, "pass") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "key") {
			return fmt.Errorf("parameter %q looks like a secret; schedules and rules cannot store secrets", k)
		}
		if _, ok := autoCleanText(v, 512); !ok {
			return fmt.Errorf("parameter %q is too long or has control characters", k)
		}
	}
	return nil
}

func autoEncodeParams(params map[string]string) string {
	if len(params) == 0 {
		return "{}"
	}
	b, err := json.Marshal(params)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// autoUnmarshal decodes a stored JSON column; an empty one decodes to nothing.
func autoUnmarshal(raw string, dst interface{}) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return json.Unmarshal([]byte(raw), dst)
}

func autoDecodeParams(raw string) map[string]string {
	params := map[string]string{}
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &params)
	}
	if params == nil {
		params = map[string]string{}
	}
	return params
}

// autoTemplateVars returns the placeholders a template value uses, and an error
// for anything that looks like one but is not on the short allow-list. There is
// no expression language: only these three names are substituted.
func autoTemplateVars(value string) ([]string, error) {
	matches := autoPlaceholderRe.FindAllStringSubmatch(value, -1)
	if strings.Count(value, "{{") != len(matches) || strings.Count(value, "}}") != len(matches) {
		return nil, errors.New("malformed {{placeholder}}")
	}
	var names []string
	for _, m := range matches {
		name := strings.TrimSpace(m[1])
		if !autoPlaceholderSet[name] {
			return nil, fmt.Errorf("unknown placeholder {{%s}}; use {{container}}, {{node}} or {{reason}}", name)
		}
		names = append(names, name)
	}
	return names, nil
}

// autoRenderTemplate substitutes the allowed placeholders. Substituted values
// are never re-scanned, so a hostile container name cannot inject another one.
func autoRenderTemplate(tmpl map[string]string, vars map[string]string) map[string]string {
	out := make(map[string]string, len(tmpl))
	for k, v := range tmpl {
		out[k] = autoPlaceholderRe.ReplaceAllStringFunc(v, func(m string) string {
			return vars[strings.TrimSpace(autoPlaceholderRe.FindStringSubmatch(m)[1])]
		})
	}
	return out
}

// autoCheckRunnable decides, with the owner's live permissions, whether the
// owner could run op with params: the coarse Allowed check, parameter
// validation and a dry-run Authorize (which also applies container
// visibility). It returns nil when the owner may. When targetKnown is false the
// target is a {{container}} placeholder that only exists at run time, so the
// run-time pipeline remains the authority for which container is touched.
func autoCheckRunnable(ctx context.Context, cli *client.Client, owner *UserClaims, kind ActorKind, op Operation, params map[string]string, targetKnown bool) *accessError {
	if op.Allowed != nil && !op.Allowed(owner) {
		return &accessError{Status: http.StatusForbidden, Message: "This account is not permitted to run " + op.Title + ".", Audit: true}
	}
	clean, err := validateParams(op, params)
	if err != nil {
		return &accessError{Status: http.StatusBadRequest, Message: err.Error()}
	}
	if !targetKnown {
		return nil
	}
	oc := OpContext{
		Ctx: ctx, Cli: cli, Claims: owner, Params: clean, DryRun: true,
		Actor: Actor{Kind: kind, UserID: owner.ID, Username: owner.Username},
	}
	return op.Authorize(oc)
}

// ─── container inventory ─────────────────────────────────────────────────────

// autoContainer is the little the automation features need to know about a
// container, local or (in hub mode) remote.
type autoContainer struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Image  string `json:"image"`
	NodeID string `json:"node_id"`
	State  string `json:"state"`
	// Health and Env are only known for containers on the local daemon.
	Health string `json:"health"`
	Env    string `json:"env"`
}

// autoListContainers lists the local containers and, on a hub, the containers
// spokes last reported. The slice is usable even when err is set (a spoke
// inventory without the local daemon).
func autoListContainers(ctx context.Context, cli *client.Client) ([]autoContainer, error) {
	var out []autoContainer
	var listErr error
	if cli != nil {
		res, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true})
		if err != nil {
			listErr = err
		}
		for _, c := range res.Items {
			if len(c.Names) == 0 {
				continue
			}
			ac := autoContainer{
				ID: c.ID, Name: strings.TrimPrefix(c.Names[0], "/"), Image: c.Image,
				State: string(c.State), Env: c.Labels[automationEnvLabel], Health: autoHealthOf(c.Health, c.Status),
			}
			out = append(out, ac)
		}
	} else {
		listErr = errors.New("docker is unavailable")
	}
	if LighthouseMode == "hub" {
		for _, r := range cluster.ListSpokeContainers() {
			out = append(out, autoContainer{ID: r.ID, Name: r.Name, Image: r.Image, NodeID: r.NodeID, State: r.State})
		}
	}
	return out, listErr
}

// autoHealthOf reads a container's health from the list entry. Newer daemons
// report it as a field; older ones only in the status text ("Up 3 minutes
// (unhealthy)").
func autoHealthOf(summary *container.HealthSummary, status string) string {
	if summary != nil {
		return string(summary.Status)
	}
	switch {
	case strings.Contains(status, "(unhealthy)"):
		return "unhealthy"
	case strings.Contains(status, "(healthy)"):
		return "healthy"
	case strings.Contains(status, "(health: starting)"):
		return "starting"
	}
	return ""
}

// The environment label of each local container, as of the last inventory
// refresh. Maintenance windows scoped by environment use it, because an alert
// only carries the container's name.
var autoEnvCache = struct {
	sync.RWMutex
	byName map[string]string
}{byName: map[string]string{}}

func autoRememberEnvs(containers []autoContainer) {
	next := make(map[string]string, len(containers))
	for _, c := range containers {
		if c.NodeID == "" && c.Env != "" {
			next[c.Name] = c.Env
		}
	}
	autoEnvCache.Lock()
	autoEnvCache.byName = next
	autoEnvCache.Unlock()
}

func autoEnvOf(name string) string {
	autoEnvCache.RLock()
	defer autoEnvCache.RUnlock()
	return autoEnvCache.byName[name]
}

// autoIsProdEnv reports whether an environment label marks production.
func autoIsProdEnv(env string) bool {
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "prod", "production":
		return true
	}
	return false
}
