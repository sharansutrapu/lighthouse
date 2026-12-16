package alerts

import (
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"
)

// Channel identifiers, as used in per-rule flags, delivery rows and the API.
const (
	ChannelSlack    = "slack"
	ChannelMSTeams  = "msteams"
	ChannelGChat    = "gchat"
	ChannelGeneric  = "generic_webhook"
	ChannelEmail    = "email"
	ChannelNtfy     = "ntfy"
	ChannelTelegram = "telegram"
	ChannelDiscord  = "discord"
	ChannelPushover = "pushover"
)

// Endpoints of the hosted services. They are variables so tests can aim them at
// a fake server; ntfy's server is a setting because it can be self-hosted.
var (
	telegramAPIBase = "https://api.telegram.org"
	pushoverAPIURL  = "https://api.pushover.net/1/messages.json"
)

const defaultNtfyServer = "https://ntfy.sh"

// ChannelField is one stored setting of a native channel.
type ChannelField struct {
	Name     string `json:"name"`
	Label    string `json:"label"`
	Secret   bool   `json:"secret"`
	Required bool   `json:"required"`
	Help     string `json:"help,omitempty"`
}

// ChannelSpec describes a channel whose settings live in the feature settings
// store (the webhook and email channels keep using the global Settings).
type ChannelSpec struct {
	ID     string         `json:"id"`
	Label  string         `json:"label"`
	Fields []ChannelField `json:"fields"`
}

var nativeChannels = []ChannelSpec{
	{ID: ChannelNtfy, Label: "ntfy", Fields: []ChannelField{
		{Name: "server", Label: "Server", Help: "Defaults to " + defaultNtfyServer},
		{Name: "topic", Label: "Topic", Secret: true, Required: true, Help: "Treat it like a password: anyone who knows it can read the alerts"},
		{Name: "token", Label: "Access token", Secret: true, Help: "Optional, for protected topics"},
		{Name: "priority", Label: "Priority", Help: "1 (min) to 5 (max); default 4, recoveries 3"},
	}},
	{ID: ChannelTelegram, Label: "Telegram", Fields: []ChannelField{
		{Name: "token", Label: "Bot token", Secret: true, Required: true, Help: "From @BotFather"},
		{Name: "chat_id", Label: "Chat ID", Required: true, Help: "A numeric id or @channelname"},
	}},
	{ID: ChannelDiscord, Label: "Discord", Fields: []ChannelField{
		{Name: "webhook_url", Label: "Webhook URL", Secret: true, Required: true, Help: "https://discord.com/api/webhooks/..."},
	}},
	{ID: ChannelPushover, Label: "Pushover", Fields: []ChannelField{
		{Name: "app_token", Label: "Application token", Secret: true, Required: true},
		{Name: "user_key", Label: "User or group key", Secret: true, Required: true},
		{Name: "priority", Label: "Priority", Help: "-2 to 1; default 0"},
	}},
}

// NativeChannels lists the channels configured through the feature settings.
func NativeChannels() []ChannelSpec {
	out := make([]ChannelSpec, len(nativeChannels))
	for i, c := range nativeChannels {
		out[i] = ChannelSpec{ID: c.ID, Label: c.Label, Fields: append([]ChannelField(nil), c.Fields...)}
	}
	return out
}

// NativeChannel returns one channel's spec.
func NativeChannel(id string) (ChannelSpec, bool) {
	for _, c := range NativeChannels() {
		if c.ID == id {
			return c, true
		}
	}
	return ChannelSpec{}, false
}

// ChannelSettingKey is the feature-settings key of one channel field.
func ChannelSettingKey(channel, field string) string {
	return "alerting." + channel + "." + field
}

// loadChannelConfig reads a native channel's settings and reports whether every
// required field is present.
func loadChannelConfig(channel string) (map[string]string, bool) {
	spec, ok := NativeChannel(channel)
	if !ok {
		return nil, false
	}
	cfg := map[string]string{}
	complete := true
	for _, f := range spec.Fields {
		var v string
		if f.Secret {
			v = SecretGetter(ChannelSettingKey(channel, f.Name))
		} else {
			v = SettingGetter(ChannelSettingKey(channel, f.Name), "")
		}
		v = strings.TrimSpace(v)
		cfg[f.Name] = v
		if f.Required && v == "" {
			complete = false
		}
	}
	return cfg, complete
}

// ChannelConfigured reports whether a native channel has every required field.
func ChannelConfigured(channel string) bool {
	_, ok := loadChannelConfig(channel)
	return ok
}

var (
	ntfyTopicRe     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	telegramTokenRe = regexp.MustCompile(`^\d{3,15}:[A-Za-z0-9_-]{20,80}$`)
	telegramChatRe  = regexp.MustCompile(`^(-?\d{1,20}|@[A-Za-z0-9_]{4,64})$`)
	pushoverKeyRe   = regexp.MustCompile(`^[A-Za-z0-9]{20,40}$`)
	discordHosts    = map[string]bool{"discord.com": true, "discordapp.com": true, "ptb.discord.com": true, "canary.discord.com": true}
)

// ValidateChannelValue checks one field before it is stored (and again before
// it is used). The error never repeats the value, which may be a credential.
func ValidateChannelValue(channel, field, value string) error {
	value = strings.TrimSpace(value)
	bad := func(what string) error { return fmt.Errorf("%s %s is invalid: %s", channel, field, what) }
	switch channel + "." + field {
	case "ntfy.server":
		u, err := url.Parse(value)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" {
			return bad("expected an http(s) URL without credentials")
		}
	case "ntfy.topic":
		if !ntfyTopicRe.MatchString(value) {
			return bad("use 1-64 letters, digits, '-' or '_'")
		}
	case "ntfy.token":
		if len(value) > 256 || strings.ContainsAny(value, " \t\r\n") {
			return bad("expected a token of at most 256 characters")
		}
	case "ntfy.priority":
		return validateIntRange(channel, field, value, 1, 5)
	case "telegram.token":
		if !telegramTokenRe.MatchString(value) {
			return bad("expected the token BotFather gave you")
		}
	case "telegram.chat_id":
		if !telegramChatRe.MatchString(value) {
			return bad("expected a numeric chat id or @channelname")
		}
	case "discord.webhook_url":
		u, err := url.Parse(value)
		if err != nil {
			return bad("expected a https://discord.com/api/webhooks/... URL")
		}
		// Tests point webhooks at a local server over plain http (SkipSSRFCheck).
		hostOK := discordHosts[strings.ToLower(u.Hostname())] || SkipSSRFCheck
		schemeOK := u.Scheme == "https" || (SkipSSRFCheck && u.Scheme == "http")
		if !schemeOK || !hostOK || !strings.HasPrefix(u.Path, "/api/webhooks/") {
			return bad("expected a https://discord.com/api/webhooks/... URL")
		}
	case "pushover.app_token", "pushover.user_key":
		if !pushoverKeyRe.MatchString(value) {
			return bad("expected a 20-40 character key")
		}
	case "pushover.priority":
		return validateIntRange(channel, field, value, -2, 1)
	default:
		return fmt.Errorf("unknown setting %s.%s", channel, field)
	}
	return nil
}

func validateIntRange(channel, field, value string, lo, hi int) error {
	n, err := strconv.Atoi(value)
	if err != nil || n < lo || n > hi {
		return fmt.Errorf("%s %s is invalid: expected a number from %d to %d", channel, field, lo, hi)
	}
	return nil
}

// ─── Message appearance ───────────────────────────────────────────────────────

// look is how a payload type is presented by the native adapters.
type look struct {
	Emoji string
	Title string
	Color int // Discord embed colour
}

func lookFor(p NotificationPayload) look {
	switch p.Type {
	case "recovery":
		return look{"🟢", "Recovered: " + p.RuleName, 0x36a64f}
	case "digest":
		return look{"🟣", "Grouped alerts: " + p.ContainerName, 0x8b5cf6}
	case "event":
		return look{"🔴", "Alert: " + p.RuleName, 0xf23d4f}
	case "audit":
		return look{"🔵", "Audit: " + p.RuleName, 0x0891b2}
	case "test":
		return look{"🧪", "LightHouse test notification", 0x8b5cf6}
	default:
		return look{"🟡", p.RuleName, 0xf0a30a}
	}
}

// context lines shared by the plain-text adapters.
func contextLines(p NotificationPayload) []string {
	lines := []string{"Container: " + p.ContainerName}
	if p.NodeID != "" {
		lines = append(lines, "Node: "+p.NodeID)
	}
	if p.RuleName != "" && p.Type != "digest" {
		lines = append(lines, "Rule: "+p.RuleName)
	}
	if p.ExitCode != nil {
		lines = append(lines, "Exit code: "+strconv.Itoa(*p.ExitCode))
	}
	return lines
}

// ─── ntfy ─────────────────────────────────────────────────────────────────────

func sendNtfy(cfg map[string]string, p NotificationPayload) error {
	server := strings.TrimRight(strings.TrimSpace(cfg["server"]), "/")
	if server == "" {
		server = defaultNtfyServer
	}
	if err := ValidateChannelValue(ChannelNtfy, "server", server); err != nil {
		return fmt.Errorf("alerts/delivery: %w", err)
	}
	topic := strings.TrimSpace(cfg["topic"])
	if err := ValidateChannelValue(ChannelNtfy, "topic", topic); err != nil {
		return fmt.Errorf("alerts/delivery: %w", err)
	}

	l := lookFor(p)
	priority := 4
	if p.Type == "recovery" || p.Type == "test" {
		priority = 3
	}
	if n, err := strconv.Atoi(strings.TrimSpace(cfg["priority"])); err == nil && n >= 1 && n <= 5 {
		priority = n
	}
	tag := map[string]string{"recovery": "white_check_mark", "event": "rotating_light", "digest": "bell", "test": "test_tube"}[p.Type]
	if tag == "" {
		tag = "warning"
	}
	message := strings.Join(contextLines(p), "\n") + "\n\n" + clipText(p.Details, 3200)

	body, err := jsonMarshal(map[string]interface{}{
		"topic":    topic,
		"title":    clipText(l.Title, 250),
		"message":  message,
		"priority": priority,
		"tags":     []string{tag},
	})
	if err != nil {
		return fmt.Errorf("alerts/delivery: failed to marshal ntfy payload: %w", err)
	}
	var headers map[string]string
	if token := strings.TrimSpace(cfg["token"]); token != "" {
		headers = map[string]string{"Authorization": "Bearer " + token}
	}
	return postJSONHeaders(server, body, headers)
}

// ─── Telegram ─────────────────────────────────────────────────────────────────

func telegramText(p NotificationPayload) string {
	l := lookFor(p)
	var b strings.Builder
	b.WriteString("<b>" + l.Emoji + " " + html.EscapeString(clipText(l.Title, 300)) + "</b>\n")
	b.WriteString("<b>Container:</b> <code>" + html.EscapeString(clipText(p.ContainerName, 200)) + "</code>\n")
	if p.NodeID != "" {
		b.WriteString("<b>Node:</b> <code>" + html.EscapeString(clipText(p.NodeID, 200)) + "</code>\n")
	}
	if p.ExitCode != nil {
		b.WriteString("<b>Exit code:</b> " + strconv.Itoa(*p.ExitCode) + "\n")
	}
	b.WriteString("<pre>" + html.EscapeString(clipText(p.Details, 3000)) + "</pre>")
	return b.String()
}

func sendTelegram(cfg map[string]string, p NotificationPayload) error {
	token := strings.TrimSpace(cfg["token"])
	chat := strings.TrimSpace(cfg["chat_id"])
	if err := ValidateChannelValue(ChannelTelegram, "token", token); err != nil {
		return fmt.Errorf("alerts/delivery: %w", err)
	}
	if err := ValidateChannelValue(ChannelTelegram, "chat_id", chat); err != nil {
		return fmt.Errorf("alerts/delivery: %w", err)
	}
	body, err := jsonMarshal(map[string]interface{}{
		"chat_id":                  chat,
		"text":                     telegramText(p),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	})
	if err != nil {
		return fmt.Errorf("alerts/delivery: failed to marshal Telegram payload: %w", err)
	}
	return postJSON(telegramAPIBase+"/bot"+token+"/sendMessage", body)
}

// ─── Discord ──────────────────────────────────────────────────────────────────

type discordField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"`
}

type discordEmbed struct {
	Title       string            `json:"title"`
	Description string            `json:"description,omitempty"`
	Color       int               `json:"color"`
	Fields      []discordField    `json:"fields,omitempty"`
	Timestamp   string            `json:"timestamp,omitempty"`
	Footer      map[string]string `json:"footer,omitempty"`
}

type discordPayload struct {
	Username string         `json:"username"`
	Embeds   []discordEmbed `json:"embeds"`
}

func discordMessage(p NotificationPayload) discordPayload {
	l := lookFor(p)
	fields := []discordField{{Name: "Container", Value: "`" + clipText(p.ContainerName, 200) + "`", Inline: true}}
	if p.NodeID != "" {
		fields = append(fields, discordField{Name: "Node", Value: "`" + clipText(p.NodeID, 200) + "`", Inline: true})
	}
	if p.RuleName != "" && p.Type != "digest" {
		fields = append(fields, discordField{Name: "Rule", Value: clipText(p.RuleName, 1000), Inline: true})
	}
	if p.ExitCode != nil {
		fields = append(fields, discordField{Name: "Exit code", Value: strconv.Itoa(*p.ExitCode), Inline: true})
	}
	ts := p.Timestamp
	if _, err := time.Parse(time.RFC3339, ts); err != nil {
		ts = nowFn().UTC().Format(time.RFC3339)
	}
	return discordPayload{
		Username: "LightHouse",
		Embeds: []discordEmbed{{
			Title:       clipText(l.Emoji+" "+l.Title, 250),
			Description: "```\n" + strings.ReplaceAll(clipText(p.Details, 3500), "```", "'''") + "\n```",
			Color:       l.Color,
			Fields:      fields,
			Timestamp:   ts,
			Footer:      map[string]string{"text": "LightHouse Alerting Engine"},
		}},
	}
}

func sendDiscord(cfg map[string]string, p NotificationPayload) error {
	hook := strings.TrimSpace(cfg["webhook_url"])
	if err := ValidateChannelValue(ChannelDiscord, "webhook_url", hook); err != nil {
		return fmt.Errorf("alerts/delivery: %w", err)
	}
	body, err := jsonMarshal(discordMessage(p))
	if err != nil {
		return fmt.Errorf("alerts/delivery: failed to marshal Discord payload: %w", err)
	}
	return postJSON(hook, body)
}

// ─── Pushover ─────────────────────────────────────────────────────────────────

func sendPushover(cfg map[string]string, p NotificationPayload) error {
	appToken := strings.TrimSpace(cfg["app_token"])
	userKey := strings.TrimSpace(cfg["user_key"])
	if err := ValidateChannelValue(ChannelPushover, "app_token", appToken); err != nil {
		return fmt.Errorf("alerts/delivery: %w", err)
	}
	if err := ValidateChannelValue(ChannelPushover, "user_key", userKey); err != nil {
		return fmt.Errorf("alerts/delivery: %w", err)
	}
	priority := 0
	if p.Type == "event" {
		priority = 1
	}
	if n, err := strconv.Atoi(strings.TrimSpace(cfg["priority"])); err == nil && n >= -2 && n <= 1 {
		priority = n
	}
	l := lookFor(p)
	form := url.Values{}
	form.Set("token", appToken)
	form.Set("user", userKey)
	form.Set("title", clipText(l.Emoji+" "+l.Title, 240))
	form.Set("message", clipText(strings.Join(contextLines(p), "\n")+"\n"+p.Details, 1000))
	form.Set("priority", strconv.Itoa(priority))
	form.Set("timestamp", strconv.FormatInt(nowFn().Unix(), 10))
	return postBody(pushoverAPIURL, "application/x-www-form-urlencoded", []byte(form.Encode()), nil)
}

// ─── Test notifications ───────────────────────────────────────────────────────

// ErrUnknownChannel is returned for a channel name the engine does not know.
var ErrUnknownChannel = errors.New("unknown alert channel")

// ErrNotConfigured is returned when a channel has no destination or credentials.
var ErrNotConfigured = errors.New("channel is not configured")

// sanitizeError turns a delivery error into text that is safe to store and show.
func sanitizeError(err error) string {
	if err == nil {
		return ""
	}
	return clipText(RedactSecrets(err.Error()), 300)
}

// SendTestNotification sends one test message through a channel using its saved
// settings, once and without retries. It returns the host it addressed (for
// display) and an error whose text is safe to show.
func SendTestNotification(channel string) (string, error) {
	var setting db.Setting
	if db.GormDB != nil {
		db.GormDB.First(&setting, 1)
	}
	t := settingTarget(channel, setting)
	if t == nil {
		return "", ErrUnknownChannel
	}
	if t.skip != "" {
		return t.Label, fmt.Errorf("%w: %s", ErrNotConfigured, t.skip)
	}
	err := t.send(NotificationPayload{
		RuleName:      "LightHouse test",
		ContainerName: "test",
		Type:          "test",
		Details:       "This is a test notification from LightHouse. If you can read it, this channel works.",
		Timestamp:     nowFn().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return t.Label, errors.New(sanitizeError(err))
	}
	return t.Label, nil
}
