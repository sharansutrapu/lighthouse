package main

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lighthouse/alerts"
	"lighthouse/cluster"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

// Alerting v2: silences, incidents, per-target delivery results and the
// settings of the native notification channels. The engine itself lives in
// package alerts; this file connects it to the REST API, the feature settings
// store and (on a hub) the cluster.

func init() {
	alerts.LocalNodeID = func() string { return NodeID }
	alerts.SettingGetter = GetFeatureSetting
	alerts.SecretGetter = GetFeatureSecret
	alerts.RemoteInventory = alertingRemoteInventory
	alerts.NodeStatuses = alertingNodeStatuses
	RegisterFeatureRoutes(registerAlertingRoutes)
	RegisterFeatureMCP(registerAlertingMCP)
}

// alertingRemoteInventory exposes what connected spokes reported to the alert
// engine. It is empty unless this node is a hub.
func alertingRemoteInventory() []alerts.RemoteContainer {
	if LighthouseMode != "hub" {
		return nil
	}
	cluster.GlobalHub.RLock()
	defer cluster.GlobalHub.RUnlock()
	var out []alerts.RemoteContainer
	for nodeID, containers := range cluster.GlobalHub.SpokeContainers {
		for _, c := range containers {
			rc := alerts.RemoteContainer{NodeID: nodeID}
			rc.ID, _ = c["Id"].(string)
			if rc.ID == "" {
				rc.ID, _ = c["ID"].(string)
			}
			if names, ok := c["Names"].([]interface{}); ok && len(names) > 0 {
				rc.Name, _ = names[0].(string)
			}
			rc.Name = strings.TrimPrefix(rc.Name, "/")
			rc.Image, _ = c["Image"].(string)
			rc.State, _ = c["State"].(string)
			rc.Status, _ = c["Status"].(string)
			if labels, ok := c["Labels"].(map[string]interface{}); ok {
				rc.Labels = make(map[string]string, len(labels))
				for k, v := range labels {
					if s, ok := v.(string); ok {
						rc.Labels[k] = s
					}
				}
			}
			out = append(out, rc)
		}
	}
	return out
}

// alertingNodeStatuses reports every spoke the hub has seen since it started.
func alertingNodeStatuses() []alerts.NodeStatus {
	if LighthouseMode != "hub" {
		return nil
	}
	var out []alerts.NodeStatus
	for _, n := range cluster.SnapshotSpokes() {
		out = append(out, alerts.NodeStatus{ID: n.ID, Connected: n.Connected, LastSeen: n.LastSeen})
	}
	return out
}

func registerAlertingRoutes(r *echo.Group, _ *client.Client) {
	r.GET("/admin/alerts/silences", handleGETAlertSilences())
	r.POST("/admin/alerts/silences", handlePOSTAlertSilences())
	r.DELETE("/admin/alerts/silences/:id", handleDELETEAlertSilence())
	r.POST("/admin/alerts/history/:id/silence", handlePOSTAlertHistorySilence())
	r.GET("/admin/alerts/history/:id/deliveries", handleGETAlertHistoryDeliveries())

	r.GET("/admin/alerts/channels", handleGETAlertChannels())
	r.PUT("/admin/alerts/channels/:channel", handlePUTAlertChannel())
	r.DELETE("/admin/alerts/channels/:channel", handleDELETEAlertChannel())
	r.POST("/admin/alerts/channels/:channel/test", handlePOSTAlertChannelTest())

	r.GET("/alerts/incidents", handleGETAlertIncidents())
	r.GET("/alerts/incidents/:id", handleGETAlertIncident())
	r.POST("/alerts/incidents/:id/ack", handlePOSTAlertIncidentAck())
	r.POST("/alerts/incidents/:id/resolve", handlePOSTAlertIncidentResolve())
}

// ─── Authentication ──────────────────────────────────────────────────────────

// alertingUser authenticates the caller and re-reads their permissions from the
// database (a JWT can be stale). On failure it has already written the response.
func alertingUser(c echo.Context) (*UserClaims, bool) {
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

func requireAlertAdmin(c echo.Context) (*UserClaims, bool) {
	claims, ok := alertingUser(c)
	if !ok {
		return nil, false
	}
	if !claims.IsAdmin {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		return nil, false
	}
	return claims, true
}

// requireAlertViewer admits administrators and anyone allowed to view system
// health; what they may see of an incident is then limited by visibility.
func requireAlertViewer(c echo.Context) (*UserClaims, bool) {
	claims, ok := alertingUser(c)
	if !ok {
		return nil, false
	}
	if !claims.IsAdmin && !claims.CanViewSystemHealth {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "System health access required"})
		return nil, false
	}
	return claims, true
}

// incidentVisibility returns the filter that limits incidents to containers the
// caller may see; nil (everything) for administrators. The platform container
// and excluded containers are never visible to anyone else.
func incidentVisibility(claims *UserClaims) func(string) bool {
	if claims.IsAdmin {
		return nil
	}
	return func(container string) bool {
		if isExcludedContainer(container, "") {
			return false
		}
		return matchesAuthorizedContainer(claims.ID, container)
	}
}

func alertingBody(c echo.Context) {
	c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, 64<<10)
}

func notFoundJSON(c echo.Context, what string) error {
	return c.JSON(http.StatusNotFound, map[string]string{"error": what + " not found"})
}

// ─── Silences ────────────────────────────────────────────────────────────────

func handleGETAlertSilences() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := requireAlertAdmin(c); !ok {
			return nil
		}
		state := c.QueryParam("state")
		switch state {
		case "", "all", "active", "pending", "expired":
		default:
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "state must be active, pending, expired or all"})
		}
		if state == "all" {
			state = ""
		}
		limit, _ := strconv.Atoi(c.QueryParam("limit"))
		silences, err := alerts.ListSilences(state, limit, time.Now())
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load silences"})
		}
		if silences == nil {
			silences = []alerts.AlertSilence{}
		}
		return c.JSON(http.StatusOK, silences)
	}
}

type silenceRequest struct {
	Name            string                `json:"name"`
	Matcher         alerts.SilenceMatcher `json:"matcher"`
	StartsAt        *time.Time            `json:"starts_at"`
	EndsAt          *time.Time            `json:"ends_at"`
	DurationMinutes int                   `json:"duration_minutes"`
	Reason          string                `json:"reason"`
}

func handlePOSTAlertSilences() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := requireAlertAdmin(c)
		if !ok {
			return nil
		}
		alertingBody(c)
		var req silenceRequest
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		now := time.Now()
		var endsAt time.Time
		switch {
		case req.EndsAt != nil:
			endsAt = *req.EndsAt
		case req.DurationMinutes > 0 && time.Duration(req.DurationMinutes)*time.Minute <= alerts.MaxSilenceDuration:
			endsAt = now.Add(time.Duration(req.DurationMinutes) * time.Minute)
		default:
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "ends_at or a duration_minutes within the 30-day limit is required"})
		}
		var startsAt time.Time
		if req.StartsAt != nil {
			startsAt = *req.StartsAt
		}

		s, err := alerts.CreateSilence(req.Name, req.Matcher, startsAt, endsAt, req.Reason, claims.Username, uint(claims.ID), now)
		if errors.Is(err, alerts.ErrInvalidSilence) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to create silence"})
		}
		logAudit(claims.ID, claims.Username, "CREATE_ALERT_SILENCE", fmt.Sprintf("Silence:%d", s.ID), "Success",
			fmt.Sprintf("Silenced alerts matching %q until %s", s.Name, s.EndsAt.Format(time.RFC3339)))
		return c.JSON(http.StatusCreated, s)
	}
}

func handleDELETEAlertSilence() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := requireAlertAdmin(c)
		if !ok {
			return nil
		}
		id, valid := parseUintParam(c.Param("id"))
		if !valid {
			return notFoundJSON(c, "Silence")
		}
		deleted, err := alerts.DeleteSilence(id)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to delete silence"})
		}
		if !deleted {
			return notFoundJSON(c, "Silence")
		}
		logAudit(claims.ID, claims.Username, "DELETE_ALERT_SILENCE", fmt.Sprintf("Silence:%d", id), "Success", "Removed an alert silence")
		return c.NoContent(http.StatusNoContent)
	}
}

// handlePOSTAlertHistorySilence is the "silence this" shortcut: it silences the
// rule and container of one history row for a number of minutes.
func handlePOSTAlertHistorySilence() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := requireAlertAdmin(c)
		if !ok {
			return nil
		}
		id, valid := parseUintParam(c.Param("id"))
		if !valid {
			return notFoundJSON(c, "Alert")
		}
		alertingBody(c)
		var req struct {
			Minutes int `json:"minutes"`
		}
		if c.Request().ContentLength != 0 {
			if err := c.Bind(&req); err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
			}
		}
		if req.Minutes == 0 {
			req.Minutes = 60
		}
		s, err := alerts.SilenceForHistory(id, req.Minutes, claims.Username, uint(claims.ID), time.Now())
		switch {
		case errors.Is(err, alerts.ErrNotFound):
			return notFoundJSON(c, "Alert")
		case errors.Is(err, alerts.ErrInvalidSilence):
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		case err != nil:
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to create silence"})
		}
		logAudit(claims.ID, claims.Username, "CREATE_ALERT_SILENCE", fmt.Sprintf("Silence:%d", s.ID), "Success",
			fmt.Sprintf("Silenced alert #%d for %d minutes", id, req.Minutes))
		return c.JSON(http.StatusCreated, s)
	}
}

// handleGETAlertHistoryDeliveries returns where one alert was sent and how
// each delivery went.
func handleGETAlertHistoryDeliveries() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := requireAlertAdmin(c); !ok {
			return nil
		}
		id, valid := parseUintParam(c.Param("id"))
		if !valid {
			return notFoundJSON(c, "Alert")
		}
		var known int64
		if err := db.GormDB.Model(&db.AlertHistory{}).Where("id = ?", id).Count(&known).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load deliveries"})
		}
		if known == 0 {
			return notFoundJSON(c, "Alert")
		}
		deliveries := []alerts.AlertDelivery{}
		if err := db.GormDB.Where("history_id = ?", id).Order("id ASC").Limit(100).Find(&deliveries).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load deliveries"})
		}
		return c.JSON(http.StatusOK, deliveries)
	}
}

// ─── Incidents ───────────────────────────────────────────────────────────────

func handleGETAlertIncidents() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := requireAlertViewer(c)
		if !ok {
			return nil
		}
		status := c.QueryParam("status")
		switch status {
		case "", "all", "active", alerts.IncidentOpen, alerts.IncidentAcknowledged, alerts.IncidentResolved:
		default:
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "status must be active, open, acknowledged, resolved or all"})
		}
		if status == "all" {
			status = ""
		}
		limit, _ := strconv.Atoi(c.QueryParam("limit"))
		incidents, err := alerts.ListIncidents(alerts.IncidentQuery{Status: status, Limit: limit, Visible: incidentVisibility(claims)})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load incidents"})
		}
		return c.JSON(http.StatusOK, incidents)
	}
}

// visibleIncident loads an incident and hides it (as "not found") from callers
// who may not see its container.
func visibleIncident(c echo.Context, claims *UserClaims) (*alerts.AlertIncident, []alerts.AlertIncidentEvent, bool) {
	id, valid := parseUintParam(c.Param("id"))
	if !valid {
		_ = notFoundJSON(c, "Incident")
		return nil, nil, false
	}
	inc, events, err := alerts.GetIncident(id)
	if errors.Is(err, alerts.ErrNotFound) {
		_ = notFoundJSON(c, "Incident")
		return nil, nil, false
	}
	if err != nil {
		_ = c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load incident"})
		return nil, nil, false
	}
	if visible := incidentVisibility(claims); visible != nil && !visible(inc.ContainerName) {
		_ = notFoundJSON(c, "Incident")
		return nil, nil, false
	}
	return inc, events, true
}

func handleGETAlertIncident() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := requireAlertViewer(c)
		if !ok {
			return nil
		}
		inc, events, ok := visibleIncident(c, claims)
		if !ok {
			return nil
		}
		if events == nil {
			events = []alerts.AlertIncidentEvent{}
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"incident": inc, "timeline": events})
	}
}

func handlePOSTAlertIncidentAck() echo.HandlerFunc {
	return incidentAction("ACK_ALERT_INCIDENT", "Acknowledged", alerts.AckIncident)
}

func handlePOSTAlertIncidentResolve() echo.HandlerFunc {
	return incidentAction("RESOLVE_ALERT_INCIDENT", "Resolved", alerts.ResolveIncident)
}

func incidentAction(auditAction, verb string, act func(uint, string, time.Time) (*alerts.AlertIncident, error)) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := requireAlertViewer(c)
		if !ok {
			return nil
		}
		inc, _, ok := visibleIncident(c, claims)
		if !ok {
			return nil
		}
		updated, err := act(inc.ID, claims.Username, time.Now())
		switch {
		case errors.Is(err, alerts.ErrNotFound):
			return notFoundJSON(c, "Incident")
		case errors.Is(err, alerts.ErrIncidentClosed):
			return c.JSON(http.StatusConflict, map[string]string{"error": "Incident is already resolved"})
		case err != nil:
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to update incident"})
		}
		if updated.Status != inc.Status {
			logAudit(claims.ID, claims.Username, auditAction, fmt.Sprintf("Incident:%d", inc.ID), "Success",
				fmt.Sprintf("%s incident #%d (%s)", verb, inc.ID, inc.Title))
		}
		return c.JSON(http.StatusOK, updated)
	}
}

// ─── Channels ────────────────────────────────────────────────────────────────

type channelFieldView struct {
	alerts.ChannelField
	Value    string `json:"value,omitempty"` // never set for a secret field
	HasValue bool   `json:"has_value"`
}

type channelView struct {
	ID         string             `json:"id"`
	Label      string             `json:"label"`
	Kind       string             `json:"kind"` // webhook | email | native
	Configured bool               `json:"configured"`
	Note       string             `json:"note,omitempty"`
	Fields     []channelFieldView `json:"fields,omitempty"`
}

const settingsNote = "Set under Control Center → Settings → Alert Destinations."

func nativeChannelView(spec alerts.ChannelSpec) channelView {
	v := channelView{ID: spec.ID, Label: spec.Label, Kind: "native", Configured: alerts.ChannelConfigured(spec.ID)}
	for _, f := range spec.Fields {
		fv := channelFieldView{ChannelField: f}
		key := alerts.ChannelSettingKey(spec.ID, f.Name)
		if f.Secret {
			fv.HasValue = HasFeatureSecret(key)
		} else if val := GetFeatureSetting(key, ""); val != "" {
			fv.Value, fv.HasValue = val, true
		}
		v.Fields = append(v.Fields, fv)
	}
	return v
}

func handleGETAlertChannels() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := requireAlertAdmin(c); !ok {
			return nil
		}
		var s db.Setting
		db.GormDB.Limit(1).Find(&s)
		views := []channelView{
			{ID: alerts.ChannelSlack, Label: "Slack / Discord webhook", Kind: "webhook", Configured: s.SlackWebhookUrl != "", Note: settingsNote},
			{ID: alerts.ChannelMSTeams, Label: "Microsoft Teams", Kind: "webhook", Configured: s.MSTeamsWebhookUrl != "", Note: settingsNote},
			{ID: alerts.ChannelGChat, Label: "Google Chat", Kind: "webhook", Configured: s.GChatWebhookUrl != "", Note: settingsNote},
			{ID: alerts.ChannelGeneric, Label: "Generic webhook", Kind: "webhook", Configured: s.GenericWebhookUrl != "", Note: settingsNote},
			{ID: alerts.ChannelEmail, Label: "Email", Kind: "email", Configured: s.SmtpHost != "", Note: settingsNote},
		}
		for _, spec := range alerts.NativeChannels() {
			views = append(views, nativeChannelView(spec))
		}
		return c.JSON(http.StatusOK, views)
	}
}

func handlePUTAlertChannel() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := requireAlertAdmin(c)
		if !ok {
			return nil
		}
		spec, found := alerts.NativeChannel(c.Param("channel"))
		if !found {
			return notFoundJSON(c, "Channel")
		}
		alertingBody(c)
		var req struct {
			Values map[string]string `json:"values"`
		}
		if err := c.Bind(&req); err != nil || len(req.Values) == 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}

		fields := map[string]alerts.ChannelField{}
		for _, f := range spec.Fields {
			fields[f.Name] = f
		}
		type change struct {
			field alerts.ChannelField
			value string
		}
		var changes []change
		for name, raw := range req.Values {
			field, known := fields[name]
			if !known {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Unknown field " + name})
			}
			value := strings.TrimSpace(raw)
			if field.Secret && (value == "" || value == "********") {
				continue // left as it is; clearing a channel is DELETE
			}
			if value != "" {
				if err := alerts.ValidateChannelValue(spec.ID, name, value); err != nil {
					return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
				}
			}
			changes = append(changes, change{field, value})
		}

		var changed []string
		for _, ch := range changes {
			key := alerts.ChannelSettingKey(spec.ID, ch.field.Name)
			var err error
			switch {
			case ch.field.Secret:
				err = SetFeatureSecret(key, ch.value)
			case ch.value == "":
				err = DeleteFeatureSetting(key)
			default:
				err = SetFeatureSetting(key, ch.value)
			}
			if err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to save channel settings"})
			}
			changed = append(changed, ch.field.Name)
		}
		sort.Strings(changed)
		logAudit(claims.ID, claims.Username, "UPDATE_ALERT_CHANNEL", "Channel:"+spec.ID, "Success",
			"Updated settings: "+strings.Join(changed, ", "))
		return c.JSON(http.StatusOK, nativeChannelView(spec))
	}
}

func handleDELETEAlertChannel() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := requireAlertAdmin(c)
		if !ok {
			return nil
		}
		spec, found := alerts.NativeChannel(c.Param("channel"))
		if !found {
			return notFoundJSON(c, "Channel")
		}
		for _, f := range spec.Fields {
			if err := DeleteFeatureSetting(alerts.ChannelSettingKey(spec.ID, f.Name)); err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to clear channel settings"})
			}
		}
		logAudit(claims.ID, claims.Username, "CLEAR_ALERT_CHANNEL", "Channel:"+spec.ID, "Success", "Removed the channel's settings")
		return c.JSON(http.StatusOK, nativeChannelView(spec))
	}
}

// alertChannelTestInterval spaces test notifications per channel so the button
// cannot be used to hammer a destination.
var (
	alertChannelTestInterval = 3 * time.Second
	alertChannelTestMu       sync.Mutex
	alertChannelTestLast     = map[string]time.Time{}
)

func allowAlertChannelTest(channel string, now time.Time) bool {
	alertChannelTestMu.Lock()
	defer alertChannelTestMu.Unlock()
	if last, ok := alertChannelTestLast[channel]; ok && now.Sub(last) < alertChannelTestInterval {
		return false
	}
	alertChannelTestLast[channel] = now
	return true
}

func isAlertChannel(id string) bool {
	switch id {
	case alerts.ChannelSlack, alerts.ChannelMSTeams, alerts.ChannelGChat, alerts.ChannelGeneric, alerts.ChannelEmail:
		return true
	}
	_, native := alerts.NativeChannel(id)
	return native
}

// handlePOSTAlertChannelTest sends one test message through a channel using its
// saved settings and reports how it went; the error text is already redacted.
func handlePOSTAlertChannelTest() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := requireAlertAdmin(c)
		if !ok {
			return nil
		}
		channel := c.Param("channel")
		if !isAlertChannel(channel) {
			return notFoundJSON(c, "Channel")
		}
		if !allowAlertChannelTest(channel, time.Now()) {
			return c.JSON(http.StatusTooManyRequests, map[string]string{"error": "Wait a few seconds before testing this channel again"})
		}
		target, err := alerts.SendTestNotification(channel)
		if errors.Is(err, alerts.ErrNotConfigured) {
			return c.JSON(http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
		}
		if err != nil {
			logAudit(claims.ID, claims.Username, "TEST_ALERT_CHANNEL", "Channel:"+channel, "Failed", err.Error())
			return c.JSON(http.StatusBadGateway, map[string]interface{}{"ok": false, "target": target, "error": err.Error()})
		}
		logAudit(claims.ID, claims.Username, "TEST_ALERT_CHANNEL", "Channel:"+channel, "Success", "Sent a test notification")
		return c.JSON(http.StatusOK, map[string]interface{}{"ok": true, "target": target})
	}
}

// deploymentFailureDetails describes a failed stack deployment for an alert: the
// error and the tail of the tool's output, where compose says why. The alert
// engine masks credentials before the text is stored or sent.
func deploymentFailureDetails(kind, name string, err error, output []byte) string {
	text := fmt.Sprintf("%s %s failed to deploy: %v", kind, name, err)
	tail := strings.TrimSpace(string(output))
	if len(tail) > 400 {
		tail = strings.ToValidUTF8(tail[len(tail)-400:], "")
	}
	if tail != "" {
		text += "\n" + tail
	}
	return text
}

// ─── Rule form fields added by alerting v2 ──────────────────────────────────

// parseAlertRuleExtras reads the rule fields alerting v2 added from a create or
// update form and returns them as column updates. A field the form does not
// send is left out, so an older client keeps what it does not know about; the
// memory unit is the exception, because a client that does not send one is
// speaking the old language and its number is classified the way the migration
// does. The second result is a validation message, empty when all is well.
func parseAlertRuleExtras(c echo.Context, containerPattern string, memThreshold int64) (map[string]interface{}, string) {
	params, _ := c.FormParams()
	has := func(key string) bool { _, ok := params[key]; return ok }
	get := func(key string) string { return strings.TrimSpace(c.FormValue(key)) }
	updates := map[string]interface{}{}

	if has("metric_storage_threshold") {
		raw := get("metric_storage_threshold")
		n := 0
		if raw != "" {
			var err error
			if n, err = strconv.Atoi(raw); err != nil || n < 0 || n > 100 {
				return nil, "metric_storage_threshold must be a percentage from 0 to 100"
			}
		}
		updates["metric_storage_threshold"] = int64(n)
	}

	if memThreshold < 0 {
		return nil, "metric_mem_threshold must not be negative"
	}
	unit := strings.ToLower(get("metric_mem_unit"))
	switch unit {
	case "":
		unit = db.ClassifyMemUnit(containerPattern, memThreshold)
	case db.MemUnitPercent, db.MemUnitMB:
	default:
		return nil, "metric_mem_unit must be percent or mb"
	}
	if unit == db.MemUnitPercent && memThreshold > 100 {
		return nil, "a percentage memory threshold cannot be above 100"
	}
	updates["metric_mem_unit"] = unit

	if has("exit_code_filter") {
		switch filter := strings.ToLower(get("exit_code_filter")); filter {
		case "", db.ExitCodeAny:
			updates["exit_code_filter"] = db.ExitCodeAny
		case db.ExitCodeNonzero:
			updates["exit_code_filter"] = db.ExitCodeNonzero
		default:
			return nil, "exit_code_filter must be any or nonzero"
		}
	}

	for _, flag := range []string{"enable_ntfy", "enable_telegram", "enable_discord", "enable_pushover"} {
		if has(flag) {
			updates[flag] = get(flag) == "true"
		}
	}
	return updates, ""
}

// applyAlertRuleExtras copies parsed extras onto a rule that is about to be created.
func applyAlertRuleExtras(r *alerts.AlertRule, updates map[string]interface{}) {
	r.ExitCodeFilter = db.ExitCodeAny
	for key, v := range updates {
		switch key {
		case "metric_storage_threshold":
			r.MetricStorageThreshold = v.(int64)
		case "metric_mem_unit":
			r.MetricMemUnit = v.(string)
		case "exit_code_filter":
			r.ExitCodeFilter = v.(string)
		case "enable_ntfy":
			r.EnableNtfy = v.(bool)
		case "enable_telegram":
			r.EnableTelegram = v.(bool)
		case "enable_discord":
			r.EnableDiscord = v.(bool)
		case "enable_pushover":
			r.EnablePushover = v.(bool)
		}
	}
}
