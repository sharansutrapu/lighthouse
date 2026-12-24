package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testTelegramToken = "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testPushoverApp   = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5"
	testPushoverUser  = "u1s2e3r4k5e6y7u1s2e3r4k5e6y7u8"
)

// useChannelSettings replaces the feature-settings store behind the native channels.
func useChannelSettings(t *testing.T, plain, secrets map[string]string) {
	t.Helper()
	origSetting, origSecret := SettingGetter, SecretGetter
	SettingGetter = func(key, def string) string {
		if v, ok := plain[key]; ok {
			return v
		}
		return def
	}
	SecretGetter = func(key string) string { return secrets[key] }
	t.Cleanup(func() { SettingGetter, SecretGetter = origSetting, origSecret })
}

func cfgJSON(m map[string]string) string {
	b, _ := json.Marshal(m)
	return string(b)
}

func eventPayload() NotificationPayload {
	code := 137
	return NotificationPayload{
		RuleName: "Container Crash", ContainerName: "web", Type: "event", NodeID: "edge-1", ExitCode: &code,
		Details: "[Container Crash] Docker event: die (exit code 137)", Timestamp: "2026-11-28T10:00:00Z",
	}
}

// ─── Channel payloads ────────────────────────────────────────────────────────

func TestNtfy_PayloadShapeAuthAndPriority(t *testing.T) {
	hook := newHookRecorder(t)
	cfg := cfgJSON(map[string]string{"server": hook.srv.URL + "/", "topic": "lh-alerts_1", "token": "tk_secret"})

	require.NoError(t, DeliverNotification(ChannelNtfy, cfg, eventPayload()))
	require.Equal(t, 1, hook.count())
	assert.Equal(t, "/", hook.paths[0], "JSON publishing goes to the server root, so the topic is not in the URL")
	assert.Equal(t, "Bearer tk_secret", hook.headers[0].Get("Authorization"))
	assert.Equal(t, "application/json", hook.headers[0].Get("Content-Type"))

	var body struct {
		Topic    string   `json:"topic"`
		Title    string   `json:"title"`
		Message  string   `json:"message"`
		Priority int      `json:"priority"`
		Tags     []string `json:"tags"`
	}
	require.NoError(t, json.Unmarshal(hook.bodies[0], &body))
	assert.Equal(t, "lh-alerts_1", body.Topic)
	assert.Equal(t, "Alert: Container Crash", body.Title)
	assert.Contains(t, body.Message, "Container: web")
	assert.Contains(t, body.Message, "Node: edge-1")
	assert.Contains(t, body.Message, "Exit code: 137")
	assert.Equal(t, 4, body.Priority)
	assert.Equal(t, []string{"rotating_light"}, body.Tags)

	// A recovery is calmer, and an explicit priority wins.
	recovery := eventPayload()
	recovery.Type = "recovery"
	require.NoError(t, DeliverNotification(ChannelNtfy, cfgJSON(map[string]string{"server": hook.srv.URL, "topic": "lh-alerts_1"}), recovery))
	require.NoError(t, json.Unmarshal(hook.bodies[1], &body))
	assert.Equal(t, 3, body.Priority)
	assert.Equal(t, []string{"white_check_mark"}, body.Tags)
	assert.Empty(t, hook.headers[1].Get("Authorization"), "no token, no auth header")
	require.NoError(t, DeliverNotification(ChannelNtfy, cfgJSON(map[string]string{"server": hook.srv.URL, "topic": "t", "priority": "5"}), recovery))
	require.NoError(t, json.Unmarshal(hook.bodies[2], &body))
	assert.Equal(t, 5, body.Priority)
}

func TestTelegram_PayloadShapeAndEscaping(t *testing.T) {
	hook := newHookRecorder(t)
	orig := telegramAPIBase
	telegramAPIBase = hook.srv.URL
	t.Cleanup(func() { telegramAPIBase = orig })

	p := eventPayload()
	p.ContainerName = "web<b>"
	p.Details = "oops <script>alert(1)</script> & more"
	require.NoError(t, DeliverNotification(ChannelTelegram, cfgJSON(map[string]string{"token": testTelegramToken, "chat_id": "-100123456"}), p))

	require.Equal(t, 1, hook.count())
	assert.Equal(t, "/bot"+testTelegramToken+"/sendMessage", hook.paths[0])
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(hook.bodies[0], &body))
	assert.Equal(t, "-100123456", body["chat_id"])
	assert.Equal(t, "HTML", body["parse_mode"])
	assert.Equal(t, true, body["disable_web_page_preview"])
	text := body["text"].(string)
	assert.Contains(t, text, "<b>🔴 Alert: Container Crash</b>")
	assert.Contains(t, text, "&lt;script&gt;alert(1)&lt;/script&gt; &amp; more", "user text cannot inject markup")
	assert.Contains(t, text, "web&lt;b&gt;")
	assert.NotContains(t, text, "<script>")
	assert.Contains(t, text, "<b>Exit code:</b> 137")
}

func TestDiscord_EmbedShape(t *testing.T) {
	hook := newHookRecorder(t)
	require.NoError(t, DeliverNotification(ChannelDiscord, cfgJSON(map[string]string{"webhook_url": hook.srv.URL + "/api/webhooks/123/abcTOKEN"}), eventPayload()))

	require.Equal(t, 1, hook.count())
	assert.Equal(t, "/api/webhooks/123/abcTOKEN", hook.paths[0])
	var body discordPayload
	require.NoError(t, json.Unmarshal(hook.bodies[0], &body))
	assert.Equal(t, "LightHouse", body.Username)
	require.Len(t, body.Embeds, 1)
	e := body.Embeds[0]
	assert.Equal(t, "🔴 Alert: Container Crash", e.Title)
	assert.Equal(t, 0xf23d4f, e.Color)
	assert.Equal(t, "2026-11-28T10:00:00Z", e.Timestamp)
	assert.Contains(t, e.Description, "exit code 137")
	assert.Equal(t, "LightHouse Alerting Engine", e.Footer["text"])
	fields := map[string]string{}
	for _, f := range e.Fields {
		fields[f.Name] = f.Value
	}
	assert.Equal(t, "`web`", fields["Container"])
	assert.Equal(t, "`edge-1`", fields["Node"])
	assert.Equal(t, "137", fields["Exit code"])

	long := eventPayload()
	long.Details = strings.Repeat("x", 9000) + "```"
	m := discordMessage(long)
	assert.LessOrEqual(t, len(m.Embeds[0].Description), 4096, "within Discord's embed limit")
}

func TestPushover_FormShape(t *testing.T) {
	hook := newHookRecorder(t)
	orig := pushoverAPIURL
	pushoverAPIURL = hook.srv.URL + "/1/messages.json"
	t.Cleanup(func() { pushoverAPIURL = orig })

	require.NoError(t, DeliverNotification(ChannelPushover, cfgJSON(map[string]string{"app_token": testPushoverApp, "user_key": testPushoverUser}), eventPayload()))

	require.Equal(t, 1, hook.count())
	assert.Equal(t, "/1/messages.json", hook.paths[0])
	assert.Equal(t, "application/x-www-form-urlencoded", hook.headers[0].Get("Content-Type"))
	form, err := url.ParseQuery(string(hook.bodies[0]))
	require.NoError(t, err)
	assert.Equal(t, testPushoverApp, form.Get("token"))
	assert.Equal(t, testPushoverUser, form.Get("user"))
	assert.Equal(t, "🔴 Alert: Container Crash", form.Get("title"))
	assert.Contains(t, form.Get("message"), "Container: web")
	assert.Equal(t, "1", form.Get("priority"), "crash events are high priority")
	assert.NotEmpty(t, form.Get("timestamp"))
}

func TestNativeChannels_FailuresNeverRevealTheCredentials(t *testing.T) {
	// A receiver that is gone: the transport error would normally quote the URL,
	// which for Telegram and Discord carries the secret.
	gone := newHookRecorder(t)
	base := gone.srv.URL
	gone.srv.Close()

	origTelegram, origPushover := telegramAPIBase, pushoverAPIURL
	telegramAPIBase, pushoverAPIURL = base, base+"/1/messages.json"
	t.Cleanup(func() { telegramAPIBase, pushoverAPIURL = origTelegram, origPushover })

	for name, tc := range map[string]struct {
		channel string
		cfg     map[string]string
		secrets []string
	}{
		"ntfy":     {ChannelNtfy, map[string]string{"server": base, "topic": "supersecrettopic", "token": "tk_supersecret"}, []string{"supersecrettopic", "tk_supersecret"}},
		"telegram": {ChannelTelegram, map[string]string{"token": testTelegramToken, "chat_id": "42"}, []string{testTelegramToken, "AAAAAAAAAAAAAAAA"}},
		"discord":  {ChannelDiscord, map[string]string{"webhook_url": base + "/api/webhooks/123/discordSECRET"}, []string{"discordSECRET"}},
		"pushover": {ChannelPushover, map[string]string{"app_token": testPushoverApp, "user_key": testPushoverUser}, []string{testPushoverApp, testPushoverUser}},
	} {
		err := DeliverNotification(tc.channel, cfgJSON(tc.cfg), eventPayload())
		require.Error(t, err, name)
		for _, secret := range tc.secrets {
			assert.NotContains(t, err.Error(), secret, name)
			assert.NotContains(t, sanitizeError(err), secret, name)
		}
	}

	// A server that answers with an error status: only the code is reported.
	bad := newHookRecorder(t, http.StatusUnauthorized)
	err := DeliverNotification(ChannelNtfy, cfgJSON(map[string]string{"server": bad.srv.URL, "topic": "supersecrettopic"}), eventPayload())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "401")
	assert.NotContains(t, err.Error(), "supersecrettopic")
}

func TestNativeChannels_RejectUnsafeOrMalformedSettings(t *testing.T) {
	// SSRF: the dial guard blocks internal targets even for a self-hosted ntfy.
	prev := SkipSSRFCheck
	SkipSSRFCheck = false
	t.Cleanup(func() { SkipSSRFCheck = prev })
	err := DeliverNotification(ChannelNtfy, cfgJSON(map[string]string{"server": "http://169.254.169.254", "topic": "t"}), eventPayload())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SSRF")

	assert.Error(t, DeliverNotification(ChannelTelegram, cfgJSON(map[string]string{"token": "not-a-token", "chat_id": "1"}), eventPayload()))
	assert.Error(t, DeliverNotification(ChannelDiscord, cfgJSON(map[string]string{"webhook_url": "https://evil.example.com/api/webhooks/1/x"}), eventPayload()))
	assert.Error(t, DeliverNotification(ChannelNtfy, cfgJSON(map[string]string{"topic": "../../etc"}), eventPayload()))
	assert.Error(t, DeliverNotification(ChannelPushover, cfgJSON(map[string]string{}), eventPayload()))
}

func TestValidateChannelValue(t *testing.T) {
	ok := [][3]string{
		{"ntfy", "server", "https://ntfy.example.com"},
		{"ntfy", "topic", "lh-alerts_2"},
		{"ntfy", "priority", "3"},
		{"telegram", "token", testTelegramToken},
		{"telegram", "chat_id", "-1001234"},
		{"telegram", "chat_id", "@lighthouse_ops"},
		{"discord", "webhook_url", "https://discord.com/api/webhooks/1/abc"},
		{"discord", "webhook_url", "https://canary.discord.com/api/webhooks/1/abc"},
		{"pushover", "app_token", testPushoverApp},
		{"pushover", "priority", "-1"},
	}
	for _, c := range ok {
		assert.NoError(t, ValidateChannelValue(c[0], c[1], c[2]), c[:])
	}
	bad := [][3]string{
		{"ntfy", "server", "ftp://ntfy.example.com"},
		{"ntfy", "server", "https://user:pw@ntfy.example.com"},
		{"ntfy", "server", "https://ntfy.example.com/?x=1"},
		{"ntfy", "topic", "has space"},
		{"ntfy", "topic", strings.Repeat("a", 65)},
		{"ntfy", "token", "has space"},
		{"ntfy", "priority", "9"},
		{"telegram", "token", "123:short"},
		{"telegram", "chat_id", "not a chat"},
		{"discord", "webhook_url", "http://discord.com/api/webhooks/1/abc"},
		{"discord", "webhook_url", "https://discord.com.evil.example/api/webhooks/1/abc"},
		{"discord", "webhook_url", "https://discord.com/other/path"},
		{"pushover", "app_token", "short"},
		{"pushover", "priority", "2"},
		{"slack", "url", "x"},
	}
	for _, c := range bad {
		err := ValidateChannelValue(c[0], c[1], c[2])
		require.Error(t, err, c[:])
		if len(c[2]) > 4 { // short numbers can appear in the allowed range
			assert.NotContains(t, err.Error(), c[2], "the message must not echo a credential")
		}
	}
}

func TestChannelConfig_ReadsSettingsAndSecretsSeparately(t *testing.T) {
	useChannelSettings(t,
		map[string]string{"alerting.telegram.chat_id": "42", "alerting.telegram.token": "must-not-be-read-as-plain"},
		map[string]string{"alerting.telegram.token": testTelegramToken})

	cfg, ok := loadChannelConfig(ChannelTelegram)
	assert.True(t, ok)
	assert.Equal(t, testTelegramToken, cfg["token"], "a credential comes from the secret store only")
	assert.Equal(t, "42", cfg["chat_id"])
	assert.True(t, ChannelConfigured(ChannelTelegram))
	assert.False(t, ChannelConfigured(ChannelNtfy))
	assert.False(t, ChannelConfigured("nonsense"))

	spec, found := NativeChannel(ChannelNtfy)
	require.True(t, found)
	assert.Equal(t, "alerting.ntfy.topic", ChannelSettingKey(spec.ID, "topic"))
	for _, c := range NativeChannels() {
		for _, f := range c.Fields {
			if f.Name == "token" || f.Name == "topic" || f.Name == "webhook_url" || f.Name == "app_token" || f.Name == "user_key" {
				assert.True(t, f.Secret, "%s.%s is a credential", c.ID, f.Name)
			}
		}
	}
}

// ─── Retry with backoff ──────────────────────────────────────────────────────

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestSendWithRetry(t *testing.T) {
	var slept []time.Duration
	origSleep := sleepFn
	sleepFn = func(_ context.Context, d time.Duration) bool { slept = append(slept, d); return true }
	t.Cleanup(func() { sleepFn = origSleep })
	fail := func(errs ...error) func() error {
		n := 0
		return func() error {
			e := errs[min(n, len(errs)-1)]
			n++
			return e
		}
	}
	reset := func() { slept = nil }

	t.Run("server faults are retried with growing waits until it works", func(t *testing.T) {
		reset()
		out := sendWithRetry(context.Background(), fail(&httpStatusError{502}, &httpStatusError{503}, nil), nil)
		assert.NoError(t, out.Err)
		assert.Equal(t, 3, out.Attempts)
		assert.False(t, out.DeliveredAt.IsZero())
		assert.Equal(t, []time.Duration{2 * time.Second, 6 * time.Second}, slept)
	})
	t.Run("it gives up after three attempts and does not wait after the last", func(t *testing.T) {
		reset()
		out := sendWithRetry(context.Background(), fail(&httpStatusError{500}), nil)
		assert.Error(t, out.Err)
		assert.Equal(t, 3, out.Attempts)
		assert.Len(t, slept, 2)
	})
	t.Run("a rejected request is final", func(t *testing.T) {
		reset()
		out := sendWithRetry(context.Background(), fail(&httpStatusError{400}), nil)
		assert.Equal(t, 1, out.Attempts)
		assert.Empty(t, slept)
	})
	t.Run("rate limits and timeouts are retried", func(t *testing.T) {
		reset()
		assert.Equal(t, 2, sendWithRetry(context.Background(), fail(&httpStatusError{429}, nil), nil).Attempts)
		assert.Equal(t, 2, sendWithRetry(context.Background(), fail(timeoutErr{}, nil), nil).Attempts)
		assert.Equal(t, 2, sendWithRetry(context.Background(), fail(context.DeadlineExceeded, nil), nil).Attempts)
		refused := &net.OpError{Op: "dial", Err: errors.New("connection refused")}
		assert.Equal(t, 2, sendWithRetry(context.Background(), fail(refused, nil), nil).Attempts)
	})
	t.Run("a blocked or unknown target is final", func(t *testing.T) {
		reset()
		assert.Equal(t, 1, sendWithRetry(context.Background(), fail(errors.New("alerts/delivery: webhook URL is not allowed (SSRF protection)")), nil).Attempts)
		noHost := &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", IsNotFound: true}}
		assert.Equal(t, 1, sendWithRetry(context.Background(), fail(noHost), nil).Attempts)
	})
	t.Run("shutdown stops the retries", func(t *testing.T) {
		sleepFn = func(context.Context, time.Duration) bool { return false }
		out := sendWithRetry(context.Background(), fail(&httpStatusError{500}), nil)
		assert.Equal(t, 1, out.Attempts)
		assert.Error(t, out.Err)
		sleepFn = func(_ context.Context, d time.Duration) bool { slept = append(slept, d); return true }
	})
	t.Run("mail is retried only on temporary refusals", func(t *testing.T) {
		assert.True(t, isTransientSMTP(&textproto.Error{Code: 451}))
		assert.False(t, isTransientSMTP(&textproto.Error{Code: 550}))
		assert.False(t, isTransientSMTP(&net.OpError{Op: "dial", Err: errors.New("refused")}))
		reset()
		out := sendWithRetry(context.Background(), fail(&textproto.Error{Code: 450}, nil), isTransientSMTP)
		assert.Equal(t, 2, out.Attempts)
	})
}

// ─── Delivery rows ───────────────────────────────────────────────────────────

func TestDeliveryRows_OnePerTargetWithTheHostOnlyAndTheCompatibilityString(t *testing.T) {
	env := newEngine(t)
	hook := newHookRecorder(t)
	setGenericWebhook(t, hook.srv.URL+"/hooks/SECRETPATH?token=abc")
	env.addRule(t, db.AlertRule{Name: "rows ok", ContainerPattern: "^rows-ok$", EventTypes: "die", EnableGenericWebhook: true, Enabled: true})

	env.am.processContainerEvent(dieEvent("rows-ok", "1"))

	eventually(t, 3*time.Second, "delivery", func() bool {
		h := historyOf("rows-ok")
		return len(h) == 1 && h[0].DeliveryStatus != ""
	})
	h := historyOf("rows-ok")[0]
	assert.Equal(t, "generic_webhook Success", h.DeliveryStatus, "the old single string is still filled in")
	assert.Equal(t, "generic_webhook", h.DeliveryChannel)
	rows := deliveriesOf(h.ID)
	require.Len(t, rows, 1)
	assert.Equal(t, "generic_webhook", rows[0].Channel)
	assert.Equal(t, strings.TrimPrefix(hook.srv.URL, "http://"), rows[0].TargetLabel, "host only")
	assert.NotContains(t, rows[0].TargetLabel, "SECRETPATH")
	assert.Equal(t, DeliveryDelivered, rows[0].Status)
	assert.Equal(t, 1, rows[0].Attempts)
	assert.NotNil(t, rows[0].DeliveredAt)
	assert.Empty(t, rows[0].Error)
	assert.Equal(t, "/hooks/SECRETPATH?token=abc", hook.paths[0], "the real URL is what was called")
}

func TestDeliveryRows_ServerFaultsAreRetriedThenRecordedWithARedactedError(t *testing.T) {
	env := newEngine(t)
	hook := newHookRecorder(t, 500, 500, 200)
	setGenericWebhook(t, hook.srv.URL+"/hooks/SECRETPATH")
	env.addRule(t, db.AlertRule{Name: "rows retry", ContainerPattern: "^rows-retry$", EventTypes: "die", EnableGenericWebhook: true, Enabled: true})

	env.am.processContainerEvent(dieEvent("rows-retry", "1"))
	eventually(t, 3*time.Second, "delivery", func() bool {
		h := historyOf("rows-retry")
		return len(h) == 1 && h[0].DeliveryStatus != ""
	})
	row := deliveriesOf(historyOf("rows-retry")[0].ID)[0]
	assert.Equal(t, DeliveryDelivered, row.Status)
	assert.Equal(t, 3, row.Attempts, "two server errors, then it worked")
	assert.Equal(t, []time.Duration{2 * time.Second, 6 * time.Second}, env.recordedSleeps())
	assert.Equal(t, 3, hook.count())

	// Now a receiver that never recovers.
	bad := newHookRecorder(t, 503)
	setGenericWebhook(t, bad.srv.URL+"/hooks/SECRETPATH")
	env.addRule(t, db.AlertRule{Name: "rows fail", ContainerPattern: "^rows-fail$", EventTypes: "die", EnableGenericWebhook: true, Enabled: true})
	env.am.processContainerEvent(dieEvent("rows-fail", "1"))
	eventually(t, 3*time.Second, "failed delivery", func() bool {
		h := historyOf("rows-fail")
		return len(h) == 1 && h[0].DeliveryStatus != ""
	})
	h := historyOf("rows-fail")[0]
	assert.Equal(t, "generic_webhook Failed: alerts/delivery: webhook returned non-2xx status 503", h.DeliveryStatus)
	row = deliveriesOf(h.ID)[0]
	assert.Equal(t, DeliveryFailed, row.Status)
	assert.Equal(t, 3, row.Attempts)
	assert.Nil(t, row.DeliveredAt)
	assert.NotContains(t, row.Error, "SECRETPATH")
}

func TestDeliveryRows_ATransportErrorNeverCarriesTheWebhookSecret(t *testing.T) {
	env := newEngine(t)
	gone := newHookRecorder(t)
	base := gone.srv.URL
	gone.srv.Close()
	setGenericWebhook(t, base+"/services/T000/B000/SECRETTOKEN?key=hunter2")
	env.addRule(t, db.AlertRule{Name: "rows gone", ContainerPattern: "^rows-gone$", EventTypes: "die", EnableGenericWebhook: true, Enabled: true})

	env.am.processContainerEvent(dieEvent("rows-gone", "1"))
	eventually(t, 3*time.Second, "failed delivery", func() bool {
		h := historyOf("rows-gone")
		return len(h) == 1 && h[0].DeliveryStatus != ""
	})
	h := historyOf("rows-gone")[0]
	row := deliveriesOf(h.ID)[0]
	for _, text := range []string{h.DeliveryStatus, row.Error, row.TargetLabel} {
		assert.NotContains(t, text, "SECRETTOKEN")
		assert.NotContains(t, text, "hunter2")
	}
	assert.Equal(t, DeliveryFailed, row.Status)
	assert.Equal(t, 3, row.Attempts, "a refused connection is worth retrying")
}

func TestDelivery_EachAlertGoesOnlyToTheChannelsItsOwnRuleEnabled(t *testing.T) {
	env := newEngine(t)
	slack, generic := newHookRecorder(t), newHookRecorder(t)
	require.NoError(t, db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Updates(map[string]interface{}{
		"slack_webhook_url": slack.srv.URL + "/slack", "generic_webhook_url": generic.srv.URL + "/generic",
	}).Error)
	groupingWindow = 150 * time.Millisecond // both alerts land in one digest window
	env.addRule(t, db.AlertRule{Name: "route r1", ContainerPattern: "^route-web$", EventTypes: "die", EnableSlack: true, EnableGenericWebhook: false, Enabled: true})
	env.addRule(t, db.AlertRule{Name: "route r2", ContainerPattern: "^route-web$", EventTypes: "die", EnableSlack: false, EnableGenericWebhook: true, Enabled: true})

	env.am.processContainerEvent(dieEvent("route-web", "1"))
	eventually(t, 3*time.Second, "both deliveries", func() bool { return slack.count() == 1 && generic.count() == 1 })

	assert.Contains(t, string(slack.bodies[0]), "route r1")
	assert.NotContains(t, string(slack.bodies[0]), "route r2", "a rule with Slack off does not leak into Slack")
	assert.Equal(t, "route r2", generic.payloads(t)[0].RuleName)
}

func TestDelivery_UnconfiguredAndUnselectedChannelsAreReportedNotHidden(t *testing.T) {
	env := newEngine(t)
	env.addRule(t, db.AlertRule{Name: "chan ntfy", ContainerPattern: "^chan-ntfy$", EventTypes: "die", EnableNtfy: true, Enabled: true})
	env.addRule(t, db.AlertRule{Name: "chan none", ContainerPattern: "^chan-none$", EventTypes: "die", Enabled: true})
	env.addRule(t, db.AlertRule{Name: "chan hook", ContainerPattern: "^chan-hook$", EventTypes: "die", EnableGenericWebhook: true, Enabled: true})

	for _, c := range []string{"chan-ntfy", "chan-none", "chan-hook"} {
		env.am.processContainerEvent(dieEvent(c, "1"))
	}
	eventually(t, 3*time.Second, "all three recorded", func() bool {
		for _, c := range []string{"chan-ntfy", "chan-none", "chan-hook"} {
			if h := historyOf(c); len(h) != 1 || h[0].DeliveryStatus == "" {
				return false
			}
		}
		return true
	})

	ntfy := historyOf("chan-ntfy")[0]
	assert.Equal(t, "ntfy Skipped: channel is not configured", ntfy.DeliveryStatus)
	assert.Equal(t, DeliverySkipped, deliveriesOf(ntfy.ID)[0].Status)

	assert.Equal(t, "Not Delivered (No Channels Enabled)", historyOf("chan-none")[0].DeliveryStatus)
	assert.Equal(t, "None", historyOf("chan-none")[0].DeliveryChannel)
	assert.Empty(t, deliveriesOf(historyOf("chan-none")[0].ID))

	hook := historyOf("chan-hook")[0]
	assert.Equal(t, "generic_webhook Skipped: no webhook URL configured", hook.DeliveryStatus)
}

func TestDelivery_NativeChannelsUseTheirSavedSettings(t *testing.T) {
	env := newEngine(t)
	ntfy := newHookRecorder(t)
	useChannelSettings(t,
		map[string]string{"alerting.ntfy.server": ntfy.srv.URL},
		map[string]string{"alerting.ntfy.topic": "lh-alerts"})
	env.addRule(t, db.AlertRule{Name: "native ntfy", ContainerPattern: "^native-web$", EventTypes: "die", EnableNtfy: true, Enabled: true})

	env.am.processContainerEvent(dieEvent("native-web", "1"))
	eventually(t, 3*time.Second, "delivery", func() bool {
		h := historyOf("native-web")
		return len(h) == 1 && h[0].DeliveryStatus != ""
	})
	h := historyOf("native-web")[0]
	assert.Equal(t, "ntfy Success", h.DeliveryStatus)
	row := deliveriesOf(h.ID)[0]
	assert.Equal(t, "ntfy", row.Channel)
	assert.Equal(t, strings.TrimPrefix(ntfy.srv.URL, "http://"), row.TargetLabel)
	assert.Contains(t, string(ntfy.bodies[0]), `"topic":"lh-alerts"`)
}

func TestSendTestNotification(t *testing.T) {
	newEngine(t)
	_, err := SendTestNotification("carrier-pigeon")
	assert.ErrorIs(t, err, ErrUnknownChannel)

	_, err = SendTestNotification(ChannelSlack)
	assert.ErrorIs(t, err, ErrNotConfigured, "no URL saved yet")
	_, err = SendTestNotification(ChannelEmail)
	assert.ErrorIs(t, err, ErrNotConfigured)

	hook := newHookRecorder(t)
	setGenericWebhook(t, hook.srv.URL+"/hooks/SECRETPATH")
	target, err := SendTestNotification(ChannelGeneric)
	require.NoError(t, err)
	assert.Equal(t, strings.TrimPrefix(hook.srv.URL, "http://"), target)
	p := hook.payloads(t)[0]
	assert.Equal(t, "test", p.Type)
	assert.Contains(t, p.Details, "test notification")

	bad := newHookRecorder(t, 500)
	setGenericWebhook(t, bad.srv.URL+"/hooks/SECRETPATH")
	_, err = SendTestNotification(ChannelGeneric)
	require.Error(t, err)
	assert.Equal(t, 1, bad.count(), "a test is a single attempt, without retries")
	assert.NotContains(t, err.Error(), "SECRETPATH")
}

// ─── Nodes ───────────────────────────────────────────────────────────────────

func TestCheckNodes_ReportsAnOfflineSpokeOnceAfterTheGraceAndItsReturn(t *testing.T) {
	env := newEngine(t)
	env.addRule(t, db.AlertRule{Name: "Node Offline", ContainerPattern: "system", EventTypes: EventNodeOffline, Enabled: true})
	now := time.Now()
	status := NodeStatus{ID: "edge-1", Connected: false, LastSeen: now.Add(-10 * time.Second)}
	NodeStatuses = func() []NodeStatus { return []NodeStatus{status} }
	t.Cleanup(func() { NodeStatuses = nil })

	env.am.checkNodes(now)
	settle()
	assert.Empty(t, historyOf("System"), "a short disconnect inside the grace period is silent")

	status.LastSeen = now.Add(-5 * time.Minute)
	env.am.checkNodes(now)
	eventually(t, 3*time.Second, "the offline alert", func() bool { return len(historyOf("System")) == 1 })
	h := historyOf("System")[0]
	assert.Equal(t, "edge-1", h.NodeID)
	assert.Equal(t, "event", h.AlertType)
	assert.Contains(t, h.Details, "Node edge-1 has been offline for 5m0s")

	env.am.checkNodes(now)
	settle()
	assert.Len(t, historyOf("System"), 1, "it is reported once per outage")

	status.Connected = true
	env.am.checkNodes(now)
	eventually(t, 3*time.Second, "the recovery", func() bool { return len(historyOf("System")) == 2 })
	assert.Equal(t, "recovery", historyOf("System")[1].AlertType)
	assert.Equal(t, "edge-1", historyOf("System")[1].NodeID)
}

func TestObserveRemote_RaisesWhatTheSpokeInventoryImplies(t *testing.T) {
	env := newEngine(t)
	env.addRule(t, db.AlertRule{Name: "remote crash", ContainerPattern: "^rem-.*", EventTypes: "die", CooldownSeconds: 1, Enabled: true})
	env.addRule(t, db.AlertRule{Name: "remote health", ContainerPattern: "^rem-.*", EventTypes: "unhealthy", Enabled: true})
	inv := []RemoteContainer{
		{NodeID: "edge-1", ID: "id1", Name: "rem-api", State: "running", Status: "Up 5 minutes"},
		{NodeID: "edge-1", ID: "id2", Name: "rem-web", State: "running", Status: "Up 5 minutes"},
	}
	RemoteInventory = func() []RemoteContainer { return inv }
	t.Cleanup(func() { RemoteInventory = nil })

	env.am.observeRemote() // the first report is only a baseline
	settle()
	assert.Empty(t, historyOf("rem-api"))

	inv[0].State, inv[0].Status = "exited", "Exited (137) 3 seconds ago"
	inv[1].Status = "Up 5 minutes (unhealthy)"
	env.am.observeRemote()
	eventually(t, 3*time.Second, "crash and unhealthy alerts", func() bool {
		return len(historyOf("rem-api")) == 1 && len(historyOf("rem-web")) == 1
	})
	crash := historyOf("rem-api")[0]
	assert.Equal(t, "edge-1", crash.NodeID)
	assert.Equal(t, "Docker event: die (exit code 137)", crash.Details)
	assert.Equal(t, "remote health", historyOf("rem-web")[0].RuleName)

	inv[0].State, inv[0].Status = "running", "Up 2 seconds"
	env.am.observeRemote()
	eventually(t, 3*time.Second, "the recovery", func() bool { return len(historyOf("rem-api")) == 2 })
	assert.Equal(t, "recovery", historyOf("rem-api")[1].AlertType)

	// A spoke that connects with a container already down is a baseline too.
	inv = append(inv, RemoteContainer{NodeID: "edge-2", ID: "id3", Name: "rem-late", State: "exited", Status: "Exited (1) 1 minute ago"})
	env.am.observeRemote()
	settle()
	assert.Empty(t, historyOf("rem-late"))
}

func TestEvaluateMetrics_SpokeContainersAreEvaluatedFromTheirPushedStats(t *testing.T) {
	env := newEngine(t)
	hostReadings(t, 10, 10)
	RemoteInventory = func() []RemoteContainer {
		return []RemoteContainer{{NodeID: "edge-1", ID: "remote-id-0001", Name: "rem-metrics"}}
	}
	t.Cleanup(func() { RemoteInventory = nil })
	now := time.Now()
	require.NoError(t, db.GormDB.Create(&db.Stat{NodeID: "edge-1", ContainerID: "remote-id-0001", CPU: 95, Memory: 700 << 20, Timestamp: now}).Error)
	require.NoError(t, db.GormDB.Create(&db.Stat{NodeID: "edge-1", ContainerID: "ghost", CPU: 99, Timestamp: now}).Error)
	env.addRule(t, db.AlertRule{Name: "rem cpu", ContainerPattern: "^rem-.*", MetricCpuThreshold: 85, Enabled: true})
	env.addRule(t, db.AlertRule{Name: "rem mem mb", ContainerPattern: "^rem-.*", MetricMemThreshold: 512, MetricMemUnit: db.MemUnitMB, Enabled: true})
	env.addRule(t, db.AlertRule{Name: "rem mem pct", ContainerPattern: "^rem-.*", MetricMemThreshold: 50, MetricMemUnit: db.MemUnitPercent, Enabled: true})

	env.am.evaluateMetrics()

	eventually(t, 3*time.Second, "two alerts", func() bool { return len(historyOf("rem-metrics")) == 2 })
	settle()
	rows := historyOf("rem-metrics")
	require.Len(t, rows, 2, "the percentage rule needs a limit spokes do not report, and the unnamed container is skipped")
	for _, h := range rows {
		assert.Equal(t, "edge-1", h.NodeID)
	}
	assert.Empty(t, historyOf("ghost"))
}

func TestHistoryRecordsTheNodeTheAlertIsAbout(t *testing.T) {
	env := newEngine(t)
	LocalNodeID = func() string { return "hub-1" }
	t.Cleanup(func() { LocalNodeID = func() string { return "" } })
	env.addRule(t, db.AlertRule{Name: "node local", ContainerPattern: "^node-local$", EventTypes: "die", Enabled: true})

	env.am.processContainerEvent(dieEvent("node-local", "1"))
	eventually(t, 3*time.Second, "the alert", func() bool { return len(historyOf("node-local")) == 1 })
	assert.Equal(t, "hub-1", historyOf("node-local")[0].NodeID)
	eventually(t, 3*time.Second, "the incident", func() bool { return len(incidentsOf("node-local")) == 1 })
	inc := incidentsOf("node-local")
	require.Len(t, inc, 1)
	assert.Equal(t, "hub-1", inc[0].NodeID)
	assert.Equal(t, "node-local", inc[0].Key, "the incident key stays the container for the local node")
}

func TestReloadRulesCarriesTheNewRuleFields(t *testing.T) {
	env := newEngine(t)
	r := env.addRule(t, db.AlertRule{
		Name: "fields", ContainerPattern: ".*", EventTypes: "die", ExitCodeFilter: db.ExitCodeNonzero,
		MetricMemThreshold: 512, MetricMemUnit: db.MemUnitMB, MetricStorageThreshold: 80,
		EnableNtfy: true, EnableTelegram: true, EnableDiscord: true, EnablePushover: true, Enabled: true,
	})
	require.NotNil(t, r)
	assert.Equal(t, db.ExitCodeNonzero, r.ExitCodeFilter)
	assert.Equal(t, db.MemUnitMB, r.MetricMemUnit)
	assert.EqualValues(t, 80, r.MetricStorageThreshold)
	assert.True(t, r.EnableNtfy && r.EnableTelegram && r.EnableDiscord && r.EnablePushover)
}
