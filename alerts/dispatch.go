package alerts

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"lighthouse/db"
)

// target is one destination an alert group is sent to: a webhook URL, the
// email recipients, or a native channel. A target that cannot deliver (no
// destination configured) carries a skip reason and is recorded, not attempted.
type target struct {
	Channel  string
	Label    string // host only; never a path or token
	cfg      map[string]string
	email    *emailTarget
	skip     string
	triggers []int // indexes of the triggers this target carries
}

type emailTarget struct {
	host      string
	port      int
	user, pwd string
	to        string
	cc        []string
}

func (t *target) send(p NotificationPayload) error {
	if t.email != nil {
		e := t.email
		return DeliverEmail(e.host, e.port, e.user, e.pwd, e.to, e.cc, p)
	}
	cfg, err := json.Marshal(t.cfg)
	if err != nil {
		return err
	}
	return DeliverNotification(t.Channel, string(cfg), p)
}

func webhookTarget(channel, rawURL string) *target {
	if rawURL == "" {
		return &target{Channel: channel, skip: "no webhook URL configured"}
	}
	return &target{Channel: channel, Label: hostLabel(rawURL), cfg: map[string]string{"url": rawURL}}
}

func nativeTarget(channel string) *target {
	cfg, ok := loadChannelConfig(channel)
	if !ok {
		return &target{Channel: channel, skip: "channel is not configured"}
	}
	label := ""
	switch channel {
	case ChannelNtfy:
		label = hostLabel(cfg["server"])
		if label == "" {
			label = hostLabel(defaultNtfyServer)
		}
	case ChannelTelegram:
		label = hostLabel(telegramAPIBase)
	case ChannelDiscord:
		label = hostLabel(cfg["webhook_url"])
	case ChannelPushover:
		label = hostLabel(pushoverAPIURL)
	}
	return &target{Channel: channel, Label: label, cfg: cfg}
}

// emailTargetFor builds the email target for the recipients: the default
// address (if set) is "To", the others are "Cc", as before.
func emailTargetFor(s db.Setting, recipients []string) *target {
	if s.SmtpHost == "" {
		return &target{Channel: ChannelEmail, skip: "SMTP host not configured"}
	}
	seen := map[string]bool{}
	var to string
	var cc []string
	if s.AlertsEmailAddress != "" {
		to = s.AlertsEmailAddress
		seen[to] = true
	}
	for _, r := range recipients {
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		if to == "" {
			to = r
		} else {
			cc = append(cc, r)
		}
	}
	if to == "" {
		return &target{Channel: ChannelEmail, Label: s.SmtpHost, skip: "no recipients"}
	}
	return &target{Channel: ChannelEmail, Label: s.SmtpHost, email: &emailTarget{
		host: s.SmtpHost, port: s.SmtpPort, user: s.SmtpUser, pwd: s.SmtpPass, to: to, cc: cc,
	}}
}

// settingTarget is the target a channel has in the global settings, without
// team routing; the test-notification button uses it.
func settingTarget(channel string, s db.Setting) *target {
	switch channel {
	case ChannelSlack:
		return webhookTarget(channel, s.SlackWebhookUrl)
	case ChannelMSTeams:
		return webhookTarget(channel, s.MSTeamsWebhookUrl)
	case ChannelGChat:
		return webhookTarget(channel, s.GChatWebhookUrl)
	case ChannelGeneric:
		return webhookTarget(channel, s.GenericWebhookUrl)
	case ChannelEmail:
		return emailTargetFor(s, nil)
	case ChannelNtfy, ChannelTelegram, ChannelDiscord, ChannelPushover:
		return nativeTarget(channel)
	}
	return nil
}

// webhookChannels are the channels with a URL in the global settings and,
// optionally, one per team.
var webhookChannels = []struct {
	id      string
	enabled func(*AlertRule) bool
	setURL  func(db.Setting) string
	teamURL func(db.Team) string
}{
	{ChannelSlack, func(r *AlertRule) bool { return r.EnableSlack }, func(s db.Setting) string { return s.SlackWebhookUrl }, func(t db.Team) string { return t.SlackWebhookUrl }},
	{ChannelMSTeams, func(r *AlertRule) bool { return r.EnableMSTeams }, func(s db.Setting) string { return s.MSTeamsWebhookUrl }, func(t db.Team) string { return t.MSTeamsWebhookUrl }},
	{ChannelGChat, func(r *AlertRule) bool { return r.EnableGChat }, func(s db.Setting) string { return s.GChatWebhookUrl }, func(t db.Team) string { return t.GChatWebhookUrl }},
	{ChannelGeneric, func(r *AlertRule) bool { return r.EnableGenericWebhook }, func(s db.Setting) string { return s.GenericWebhookUrl }, func(t db.Team) string { return t.GenericWebhookUrl }},
}

var nativeFlags = []struct {
	id      string
	enabled func(*AlertRule) bool
}{
	{ChannelNtfy, func(r *AlertRule) bool { return r.EnableNtfy }},
	{ChannelTelegram, func(r *AlertRule) bool { return r.EnableTelegram }},
	{ChannelDiscord, func(r *AlertRule) bool { return r.EnableDiscord }},
	{ChannelPushover, func(r *AlertRule) bool { return r.EnablePushover }},
}

// buildTargets works out where each deliverable trigger goes. A trigger only
// reaches the channels its own rule enabled: one rule having Slack switched on
// does not send another rule's alert to Slack.
func buildTargets(containerName string, triggers []TriggeredRule, deliverable []int, s db.Setting, teams []db.Team) []*target {
	var matched []db.Team
	for _, team := range teams {
		if team.AllowedContainers == "" {
			continue
		}
		if ok, err := regexp.MatchString(team.AllowedContainers, containerName); err == nil && ok {
			matched = append(matched, team)
		}
	}
	pick := func(enabled func(*AlertRule) bool) []int {
		var idx []int
		for _, i := range deliverable {
			if enabled(triggers[i].Rule) {
				idx = append(idx, i)
			}
		}
		return idx
	}

	var targets []*target
	for _, ch := range webhookChannels {
		idx := pick(ch.enabled)
		if len(idx) == 0 {
			continue
		}
		var urls []string
		seen := map[string]bool{}
		add := func(u string) {
			if u != "" && !seen[u] {
				seen[u] = true
				urls = append(urls, u)
			}
		}
		add(ch.setURL(s))
		for _, team := range matched {
			add(ch.teamURL(team))
		}
		if len(urls) == 0 {
			t := webhookTarget(ch.id, "")
			t.triggers = idx
			targets = append(targets, t)
			continue
		}
		for _, u := range urls {
			t := webhookTarget(ch.id, u)
			t.triggers = idx
			targets = append(targets, t)
		}
	}

	if idx := pick(func(r *AlertRule) bool { return r.EnableEmail }); len(idx) > 0 {
		var recipients []string
		for _, i := range idx {
			recipients = append(recipients, triggers[i].Rule.EmailAddress)
		}
		for _, team := range matched {
			recipients = append(recipients, team.AlertsEmailAddress)
		}
		t := emailTargetFor(s, recipients)
		t.triggers = idx
		targets = append(targets, t)
	}

	for _, ch := range nativeFlags {
		if idx := pick(ch.enabled); len(idx) > 0 {
			t := nativeTarget(ch.id)
			t.triggers = idx
			targets = append(targets, t)
		}
	}
	return targets
}

// occurrenceText appends the burst count to an alert's details.
func occurrenceText(tr TriggeredRule) string {
	if tr.Count > 1 {
		return fmt.Sprintf("%s (x%d occurrences)", tr.Details, tr.Count)
	}
	return tr.Details
}

// buildPayload is the single message one target receives for its triggers.
func buildPayload(containerName, nodeID string, triggers []TriggeredRule, idx []int) NotificationPayload {
	var names []string
	var details strings.Builder
	allRecovery := true
	var exit *int
	withExit := 0
	for _, i := range idx {
		tr := triggers[i]
		names = append(names, tr.Rule.Name)
		fmt.Fprintf(&details, "[%s] %s\n", tr.Rule.Name, occurrenceText(tr))
		if tr.AlertType != "recovery" {
			allRecovery = false
		}
		if tr.Meta.ExitCode != nil {
			exit = tr.Meta.ExitCode
			withExit++
		}
	}
	p := NotificationPayload{
		RuleName:      strings.Join(names, ", "),
		ContainerName: containerName,
		Type:          "digest",
		Details:       details.String(),
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
		NodeID:        nodeID,
	}
	if allRecovery {
		p.Type = "recovery"
	}
	if withExit == 1 {
		p.ExitCode = exit
	}
	return p
}

// maintenanceActive asks the scheduler hook whether alerts for the target are
// muted by a maintenance window. A panicking hook counts as "not muted".
func maintenanceActive(containerName string) (active bool) {
	check := MaintenanceCheck
	if check == nil {
		return false
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[Alerts] MaintenanceCheck panicked: %v", r)
			active = false
		}
	}()
	return check(containerName)
}

// verdict is what happens to one trigger of a group.
type verdict struct {
	suppressed string // delivery status text when the alert is recorded but not delivered
	silenceID  *uint
	drop       bool // a recovery with nothing to recover: neither recorded nor delivered
}

// deliverGroup persists the alerts of one target to the history and dispatches
// a notification per destination. Each trigger is recorded; one that is muted by
// a maintenance window or a silence is recorded as suppressed and delivered
// nowhere; the others go to the channels their own rule enabled, with one
// delivery row per destination and a short retry for transient failures.
func (am *AlertManager) deliverGroup(containerName string, triggers []TriggeredRule) {
	if len(triggers) == 0 {
		return
	}
	now := time.Now()
	metaNode := triggers[0].Meta.NodeID
	node := metaNode
	if node == "" {
		node = localNodeID()
	}
	fireKey := groupKey(metaNode, containerName)

	verdicts := am.judge(containerName, node, triggers, now)

	// Fires are recorded before recoveries so a recovery can find the fire
	// that happened in the same window.
	order := make([]int, 0, len(triggers))
	for i, tr := range triggers {
		if tr.AlertType != "recovery" {
			order = append(order, i)
		}
	}
	for i, tr := range triggers {
		if tr.AlertType == "recovery" {
			order = append(order, i)
		}
	}

	histories := make([]*db.AlertHistory, len(triggers))
	var deliverable []int
	for _, i := range order {
		tr := triggers[i]
		v := &verdicts[i]
		if tr.AlertType == "recovery" {
			if tr.Meta.Cause != "" && !am.takeFired(fireKey, tr.Rule.ID, tr.Meta.Cause) {
				v.drop = true
			}
		} else if tr.Meta.Cause != "" && v.suppressed == "" {
			am.markNotified(fireKey, tr.Rule.ID, tr.Meta.Cause)
		}
		if v.drop {
			continue
		}

		ruleID := uint(tr.Rule.ID)
		h := &db.AlertHistory{
			NodeID: node, RuleID: &ruleID, RuleName: tr.Rule.Name, ContainerName: containerName,
			AlertType: tr.AlertType, Details: occurrenceText(tr),
		}
		if v.suppressed != "" {
			h.DeliveryStatus, h.DeliveryChannel, h.SilenceID = v.suppressed, "None", v.silenceID
		}
		if err := db.GormDB.Create(h).Error; err != nil {
			log.Printf("[Alerts] Failed to record alert_history for rule %d: %v", tr.Rule.ID, err)
		} else {
			histories[i] = h
		}
		if v.suppressed == "" {
			deliverable = append(deliverable, i)
		}
	}
	if len(deliverable) == 0 {
		return
	}

	var setting db.Setting
	if err := db.GormDB.First(&setting, 1).Error; err != nil {
		log.Printf("[Alerts] Failed to fetch setting: %v", err)
	}
	var teams []db.Team
	if err := db.GormDB.Find(&teams).Error; err != nil {
		log.Printf("[Alerts] Failed to fetch teams: %v", err)
	}

	targets := buildTargets(containerName, triggers, deliverable, setting, teams)
	outcomes := am.sendAll(containerName, node, triggers, targets)

	for _, i := range deliverable {
		h := histories[i]
		if h == nil {
			continue
		}
		am.recordDeliveries(h, i, targets, outcomes)
		if triggers[i].AlertType == "recovery" {
			am.resolveIncidents(containerName, metaNode, triggers[i].Rule.Name, h.ID, h.Details, now)
		} else {
			am.recordIncident(h, triggers[i].Rule, containerName, metaNode, node, now)
		}
	}
}

// judge decides, per trigger, whether a maintenance window or a silence mutes it.
func (am *AlertManager) judge(containerName, node string, triggers []TriggeredRule, now time.Time) []verdict {
	verdicts := make([]verdict, len(triggers))
	if maintenanceActive(containerName) {
		for i := range verdicts {
			verdicts[i].suppressed = "suppressed (maintenance window)"
		}
		return verdicts
	}
	silences := activeSilences(now)
	if len(silences) == 0 {
		return verdicts
	}
	var labels map[string]string
	var loaded bool
	labelsFn := func() map[string]string {
		if !loaded {
			labels, loaded = am.labelsFor(am.context(), triggers[0].Meta.NodeID, containerName), true
		}
		return labels
	}
	for i, tr := range triggers {
		if s := findSilence(silences, tr.Rule, containerName, node, labelsFn); s != nil {
			id := s.ID
			verdicts[i].suppressed = fmt.Sprintf("suppressed (silence #%d: %s)", s.ID, clipText(s.Name, 60))
			verdicts[i].silenceID = &id
		}
	}
	return verdicts
}

// sendAll delivers to every target concurrently and returns one outcome per
// target (skipped targets have none).
func (am *AlertManager) sendAll(containerName, node string, triggers []TriggeredRule, targets []*target) []sendOutcome {
	outcomes := make([]sendOutcome, len(targets))
	var wg sync.WaitGroup
	for ti, t := range targets {
		if t.skip != "" {
			continue
		}
		outcomes[ti] = sendOutcome{Err: errors.New("delivery aborted unexpectedly")}
		payload := buildPayload(containerName, node, triggers, t.triggers)
		wg.Add(1)
		go func(ti int, t *target) {
			defer wg.Done()
			am.safely("delivery "+t.Channel, func() {
				transient := isTransient
				if t.email != nil {
					transient = isTransientSMTP
				}
				outcomes[ti] = sendWithRetry(am.context(), func() error { return t.send(payload) }, transient)
			})
		}(ti, t)
	}
	wg.Wait()
	return outcomes
}

// recordDeliveries stores one delivery row per destination the alert went to
// and fills the history row's compatibility strings from them.
func (am *AlertManager) recordDeliveries(h *db.AlertHistory, trigger int, targets []*target, outcomes []sendOutcome) {
	var statuses, channels []string
	for ti, t := range targets {
		if !containsInt(t.triggers, trigger) {
			continue
		}
		d := AlertDelivery{HistoryID: h.ID, Channel: t.Channel, TargetLabel: t.Label, CreatedAt: nowFn().UTC()}
		switch {
		case t.skip != "":
			d.Status, d.Error = DeliverySkipped, t.skip
			statuses = append(statuses, fmt.Sprintf("%s Skipped: %s", t.Channel, t.skip))
		case outcomes[ti].Err != nil:
			d.Status, d.Error, d.Attempts = DeliveryFailed, sanitizeError(outcomes[ti].Err), outcomes[ti].Attempts
			log.Printf("[Alerts] Delivery failed for %s (%s): %s", h.RuleName, t.Channel, d.Error)
			statuses = append(statuses, fmt.Sprintf("%s Failed: %s", t.Channel, d.Error))
		default:
			at := outcomes[ti].DeliveredAt.UTC()
			d.Status, d.Attempts, d.DeliveredAt = DeliveryDelivered, outcomes[ti].Attempts, &at
			statuses = append(statuses, t.Channel+" Success")
		}
		channels = append(channels, t.Channel)
		if err := db.GormDB.Create(&d).Error; err != nil {
			log.Printf("[Alerts] Failed to record delivery for alert %d: %v", h.ID, err)
		}
	}

	update := map[string]interface{}{"delivery_status": "Not Delivered (No Channels Enabled)", "delivery_channel": "None"}
	if len(statuses) > 0 {
		update["delivery_status"] = strings.Join(statuses, " | ")
		update["delivery_channel"] = strings.Join(channels, " | ")
	}
	if err := db.GormDB.Model(&db.AlertHistory{}).Where("id = ?", h.ID).Updates(update).Error; err != nil {
		log.Printf("[Alerts] Failed to update delivery status of alert %d: %v", h.ID, err)
	}
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
