package alerts

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	jsonMarshal   = json.Marshal
	netLookupHost = net.LookupHost
	smtpNewClient = func(conn net.Conn, host string) (smtpClient, error) {
		return smtp.NewClient(conn, host)
	}
)

// smtpClient is the subset of *smtp.Client's methods DeliverEmail needs,
// extracted as an interface so tests can substitute a mock SMTP server.
type smtpClient interface {
	Auth(a smtp.Auth) error
	Mail(from string) error
	Rcpt(to string) error
	Data() (io.WriteCloser, error)
	Close() error
	Quit() error
}

// ─── Slack / Discord wire types ───────────────────────────────────────────────

// slackPayload is the outer wrapper sent to a Slack (or Discord) Incoming
// Webhook.  Both platforms accept the same "attachments" envelope.
type slackPayload struct {
	Text        string            `json:"text,omitempty"`
	Attachments []slackAttachment `json:"attachments,omitempty"`
}

// slackAttachment represents a single coloured card inside the message.
type slackAttachment struct {
	// Color is a hex colour string: "#36a64f" (green) for log matches,
	// "#f23d4f" (red) for lifecycle crash events.
	Color     string       `json:"color"`
	Title     string       `json:"title"`
	TitleLink string       `json:"title_link,omitempty"`
	Text      string       `json:"text,omitempty"`
	Fields    []slackField `json:"fields,omitempty"`
	Footer    string       `json:"footer,omitempty"`
	Ts        int64        `json:"ts,omitempty"` // Unix epoch; Slack renders as a date stamp
}

// slackField is a compact key/value pair rendered as a table inside the card.
type slackField struct {
	Title string `json:"title"`
	Value string `json:"value"`
	Short bool   `json:"short"`
}

// ─── Public API ───────────────────────────────────────────────────────────────

// stripCRLF removes carriage-return/line-feed characters to prevent SMTP header injection.
func stripCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return s
}

// DeliverNotification dispatches a NotificationPayload to the target channel
// described by channelType and the JSON blob in configJSON.
//
// Supported channelType values:
//   - "slack", "msteams", "gchat" – chat webhooks
//   - "generic_webhook"  – raw JSON POST; useful for n8n, Zapier, custom sinks
//   - "ntfy", "telegram", "discord", "pushover" – native adapters (see channels.go)
//
// The webhook channels need {"url": "https://hooks.slack.com/services/..."};
// the native ones take their own fields (server/topic/token, chat_id, ...).
func DeliverNotification(channelType, configJSON string, payload NotificationPayload) error {
	var cfg map[string]string
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return fmt.Errorf("alerts/delivery: invalid channel_config JSON: %w", err)
	}

	switch channelType {
	case ChannelNtfy:
		return sendNtfy(cfg, payload)
	case ChannelTelegram:
		return sendTelegram(cfg, payload)
	case ChannelDiscord:
		return sendDiscord(cfg, payload)
	case ChannelPushover:
		return sendPushover(cfg, payload)
	}

	webhookURL := cfg["url"]
	if webhookURL == "" {
		return fmt.Errorf("alerts/delivery: channel_config is missing required field \"url\"")
	}

	switch channelType {
	case "slack":
		return sendSlackWebhook(webhookURL, payload)
	case "msteams":
		return sendMSTeamsWebhook(webhookURL, payload)
	case "gchat":
		return sendGChatWebhook(webhookURL, payload)
	case "generic_webhook":
		return sendGenericWebhook(webhookURL, payload)
	default:
		return fmt.Errorf("alerts/delivery: unsupported channel_type %q", channelType)
	}
}

// ─── Adapters ─────────────────────────────────────────────────────────────────

// sendSlackWebhook builds a richly formatted Slack attachment and POSTs it to
// the provided Incoming Webhook URL.  The card colour encodes the alert type:
//   - Red  (#f23d4f) → Docker lifecycle event (container crash / OOM / unhealthy)
//   - Amber (#f0a30a) → log pattern match (e.g. "ERROR", "Exception", "Fatal")
//   - Green (#36a64f) → container recovery
func sendSlackWebhook(url string, p NotificationPayload) error {
	var color, title string

	switch p.Type {
	case "recovery":
		color = "#36a64f" // green
		title = fmt.Sprintf("🟢 LightHouse Recovery: %s is back online", p.ContainerName)
	case "digest":
		color = "#8b5cf6" // purple
		title = fmt.Sprintf("🟣 LightHouse Grouped Alerts: %s", p.ContainerName)
	case "event":
		color = "#f23d4f" // red
		title = fmt.Sprintf("🔴 LightHouse Alert: %s Triggered!", p.RuleName)
	case "audit":
		color = "#0891B2" // blue
		title = fmt.Sprintf("🔵 LightHouse Audit: %s", p.RuleName)
	default:
		color = "#f0a30a" // amber
		title = fmt.Sprintf("🟡 LightHouse Log Match: %s", p.RuleName)
	}

	details := clipText(p.Details, 800)

	attachment := slackAttachment{
		Color: color,
		Title: title,
		Fields: []slackField{
			{Title: "*Container*", Value: fmt.Sprintf("`%s`", p.ContainerName), Short: true},
			{Title: "*Type*", Value: fmt.Sprintf("`%s`", p.Type), Short: true},
			{Title: "*Details*", Value: fmt.Sprintf("```\n%s\n```", details), Short: false},
		},
		Footer: "LightHouse Alerting Engine",
		Ts:     time.Now().Unix(),
	}

	sp := slackPayload{Attachments: []slackAttachment{attachment}}
	body, err := jsonMarshal(sp)
	if err != nil {
		return fmt.Errorf("alerts/delivery: failed to marshal Slack payload: %w", err)
	}
	return postJSON(url, body)
}

// sendMSTeamsWebhook builds a Microsoft Teams MessageCard and POSTs it.
func sendMSTeamsWebhook(url string, p NotificationPayload) error {
	var color, title string

	switch p.Type {
	case "recovery":
		color = "36a64f"
		title = fmt.Sprintf("Recovery: %s is back online", p.ContainerName)
	case "digest":
		color = "8b5cf6"
		title = fmt.Sprintf("Grouped Alerts for %s", p.ContainerName)
	case "event":
		color = "f23d4f"
		title = fmt.Sprintf("Alert: %s Triggered!", p.RuleName)
	case "audit":
		color = "0891B2"
		title = fmt.Sprintf("Audit: %s", p.RuleName)
	default:
		color = "f0a30a"
		title = fmt.Sprintf("Log Match: %s", p.RuleName)
	}

	payload := map[string]interface{}{
		"@type":      "MessageCard",
		"@context":   "https://schema.org/extensions",
		"summary":    title,
		"themeColor": color,
		"title":      "LightHouse",
		"sections": []map[string]interface{}{{
			"activityTitle": title,
			"facts": []map[string]string{
				{"name": "Rule", "value": p.RuleName},
				{"name": "Container", "value": p.ContainerName},
				{"name": "Type", "value": p.Type},
				{"name": "Details", "value": p.Details},
			},
		}},
	}

	body, err := jsonMarshal(payload)
	if err != nil {
		return fmt.Errorf("alerts/delivery: failed to marshal MS Teams payload: %w", err)
	}
	return postJSON(url, body)
}

// sendGChatWebhook builds a Google Chat message payload and POSTs it.
func sendGChatWebhook(url string, p NotificationPayload) error {
	var title string

	switch p.Type {
	case "recovery":
		title = fmt.Sprintf("🟢 Recovery: %s is back online", p.ContainerName)
	case "digest":
		title = fmt.Sprintf("🟣 Grouped Alerts: %s", p.ContainerName)
	case "event":
		title = fmt.Sprintf("🔴 Alert: %s Triggered!", p.RuleName)
	case "audit":
		title = fmt.Sprintf("🔵 Audit: %s", p.RuleName)
	default:
		title = fmt.Sprintf("🟡 Log Match: %s", p.RuleName)
	}

	text := fmt.Sprintf("*%s*\n*Rule:* %s\n*Container:* %s\n*Type:* %s\n```\n%s\n```",
		title, p.RuleName, p.ContainerName, p.Type, p.Details)

	payload := map[string]interface{}{
		"text": text,
	}

	body, err := jsonMarshal(payload)
	if err != nil {
		return fmt.Errorf("alerts/delivery: failed to marshal GChat payload: %w", err)
	}
	return postJSON(url, body)
}

// sendGenericWebhook serialises the NotificationPayload directly as JSON and
// POSTs it to the configured URL.  This is the lowest-common-denominator
// adapter suitable for any HTTP webhook receiver.
func sendGenericWebhook(url string, p NotificationPayload) error {
	body, err := jsonMarshal(p)
	if err != nil {
		return fmt.Errorf("alerts/delivery: failed to marshal generic payload: %w", err)
	}
	return postJSON(url, body)
}

// ─── HTTP helpers ─────────────────────────────────────────────────────────────

// httpClient is shared across all deliveries so connections are reused where
// possible.  The 10-second timeout prevents a slow or unresponsive webhook from
// blocking the calling goroutine indefinitely.
//
// Transport.DialContext re-validates the destination IP at the moment the TCP
// connection is actually opened (see safeDialContext). Validating only the
// pre-resolved hostname in isAllowedWebhookURL and then handing the bare URL
// to http.Client would leave a DNS-rebinding TOCTOU window: an attacker's
// resolver can answer the pre-check lookup with a public IP and the
// connect-time lookup with 169.254.169.254 (or another private address).
// Pinning validation to the exact IP being dialed closes that gap.
var httpClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
	Transport: &http.Transport{
		DialContext: safeDialContext,
	},
}

var rawDialContext = (&net.Dialer{Timeout: 5 * time.Second}).DialContext

// lookupIPAddr resolves a hostname to IP addresses; overridable in tests so
// safeDialContext never needs a live DNS resolver.
var lookupIPAddr = net.DefaultResolver.LookupIPAddr

// isSafeIP reports whether ip is a routable, non-internal address.
func isSafeIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, n := range nonPublicIPv4Nets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// nonPublicIPv4Nets lists ranges that are not public Internet destinations but
// are not covered by the net.IP helpers: carrier-grade NAT (where cloud
// provider internal services often live), benchmarking, IETF protocol
// assignments, "this network" and the reserved class E block.
var nonPublicIPv4Nets = func() []*net.IPNet {
	var nets []*net.IPNet
	for _, cidr := range []string{"100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "0.0.0.0/8", "240.0.0.0/4"} {
		_, n, err := net.ParseCIDR(cidr)
		if err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}()

// safeDialContext resolves addr and validates the resolved IP immediately
// before dialing it, so the IP that is checked is the exact IP that is
// connected to (no separate pre-check/connect resolution steps to race).
func safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	ip := net.ParseIP(host)
	if ip == nil {
		addrs, lookupErr := lookupIPAddr(ctx, host)
		if lookupErr != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("alerts/delivery: dns resolution failed for %s", host)
		}
		ip = addrs[0].IP
	}

	if !SkipSSRFCheck && !isSafeIP(ip) {
		return nil, fmt.Errorf("alerts/delivery: blocked SSRF target %s", ip)
	}

	return rawDialContext(ctx, network, net.JoinHostPort(ip.String(), port))
}

// isAllowedWebhookURL is the SSRF guard applied to every configured webhook
// URL: it must be http(s), and must not resolve to a cloud metadata endpoint,
// loopback, private, or link-local address (unless SkipSSRFCheck is set,
// which tests use to point at a local mock server).
func isAllowedWebhookURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return false
	}
	host := parsed.Hostname()

	// Block known cloud metadata endpoints by hostname
	blockedHosts := []string{"169.254.169.254", "metadata.google.internal"}
	for _, b := range blockedHosts {
		if strings.EqualFold(host, b) {
			return false
		}
	}

	// If it's a raw IP, check directly
	if ip := net.ParseIP(host); ip != nil {
		return isSafeIP(ip)
	}

	// Resolve hostname and check all resulting IPs (prevents DNS rebinding)
	addrs, err := netLookupHost(host)
	if err != nil {
		// If we can't resolve, block it to be safe
		return false
	}
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil || !isSafeIP(ip) {
			return false
		}
	}
	return true
}

var SkipSSRFCheck bool

// httpStatusError is a non-2xx answer from a webhook. Its text is kept stable
// because it is stored in the delivery history; the code lets the retry logic
// tell a server fault from a rejected request.
type httpStatusError struct{ Code int }

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("alerts/delivery: webhook returned non-2xx status %d", e.Code)
}

// postBody POSTs body to rawURL after the SSRF check, adding the given headers,
// and returns an *httpStatusError for anything outside 2xx. Transport errors
// are stripped of the URL's path and query (see redactURLError).
func postBody(rawURL, contentType string, body []byte, headers map[string]string) error {
	if !SkipSSRFCheck && !isAllowedWebhookURL(rawURL) {
		return fmt.Errorf("alerts/delivery: webhook URL is not allowed (SSRF protection)")
	}
	req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewBuffer(body))
	if err != nil {
		return fmt.Errorf("alerts/delivery: could not create HTTP request: %w", redactURLError(err))
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "LightHouse-Alerts/1.0")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("alerts/delivery: HTTP request failed: %w", redactURLError(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // lets the connection be reused

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &httpStatusError{Code: resp.StatusCode}
	}
	return nil
}

// postJSONHeaders is postBody for JSON documents.
func postJSONHeaders(rawURL string, body []byte, headers map[string]string) error {
	return postBody(rawURL, "application/json", body, headers)
}

// postJSON sends a JSON-encoded body to url via HTTP POST and returns an error
// if the response status code is outside the 2xx range.
var postJSONFunc = func(url string, body []byte) error {
	return postJSONHeaders(url, body, nil)
}

// postJSON calls the postJSONFunc variable which can be mocked in tests
func postJSON(url string, body []byte) error {
	return postJSONFunc(url, body)
}

// redactURLError strips the path and query from a transport error. Slack,
// Teams and most generic webhooks carry their secret in the URL, and
// *url.Error embeds the full URL in its message, which would otherwise end up
// in logs, alert history and the API.
func redactURLError(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	redacted := &url.Error{Op: ue.Op, URL: "<redacted>", Err: ue.Err}
	if u, parseErr := url.Parse(ue.URL); parseErr == nil && u.Host != "" {
		redacted.URL = u.Scheme + "://" + u.Host
	}
	return redacted
}

// DeliverEmail sends an email via the provided SMTP configuration, supporting CC addresses.
func DeliverEmail(host string, port int, user, pass, to string, cc []string, p NotificationPayload) error {
	var auth smtp.Auth
	if user != "" && pass != "" {
		auth = smtp.PlainAuth("", user, pass, host)
	}

	from := stripCRLF(user)
	if from == "" {
		from = "lighthouse@localhost" // Fallback if no user is provided for local SMTP relays
	}
	to = stripCRLF(to)
	sanitizedCC := make([]string, len(cc))
	for i, addr := range cc {
		sanitizedCC[i] = stripCRLF(addr)
	}
	cc = sanitizedCC

	subject := "Subject: " + mime.QEncoding.Encode("utf-8", fmt.Sprintf("[LightHouse] %s Alert - %s", stripCRLF(p.Type), stripCRLF(p.ContainerName))) + "\r\n"

	htmlBody := fmt.Sprintf(`
	<html>
	<head>
		<style>
			body { font-family: 'Inter', -apple-system, sans-serif; background: #f4f5f7; padding: 20px; color: #333; }
			.card { background: #fff; padding: 20px; border-radius: 8px; border-top: 4px solid #00dc82; box-shadow: 0 4px 6px rgba(0,0,0,0.05); max-width: 600px; margin: 0 auto; }
			h2 { margin-top: 0; color: #111; }
			.meta { margin: 15px 0; padding: 15px; background: #f8f9fa; border-radius: 6px; }
			.meta p { margin: 5px 0; font-size: 14px; }
			.details { background: #1e1e2e; color: #cdd6f4; padding: 15px; border-radius: 6px; font-family: monospace; white-space: pre-wrap; font-size: 13px; }
			.footer { margin-top: 20px; text-align: center; font-size: 12px; color: #888; }
		</style>
	</head>
	<body>
		<div class="card">
			<h2>LightHouse Alert</h2>
			<div class="meta">
				<p><strong>Rule:</strong> %s</p>
				<p><strong>Container:</strong> %s</p>
				<p><strong>Type:</strong> %s</p>
			</div>
			<h4>Details</h4>
			<div class="details">%s</div>
			<div class="footer">Sent by LightHouse Monitoring</div>
		</div>
	</body>
	</html>
	`, html.EscapeString(p.RuleName), html.EscapeString(p.ContainerName), html.EscapeString(p.Type), html.EscapeString(p.Details))

	headers := "From: " + from + "\r\n"
	if to != "" {
		headers += "To: " + to + "\r\n"
	}
	if len(cc) > 0 {
		headers += "Cc: " + strings.Join(cc, ", ") + "\r\n"
	}
	headers += subject +
		"Date: " + nowFn().Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/html; charset=\"UTF-8\"\r\n\r\n"

	msg := []byte(headers + htmlBody)

	var allRecipients []string
	if to != "" {
		allRecipients = append(allRecipients, to)
	}
	allRecipients = append(allRecipients, cc...)

	if len(allRecipients) == 0 {
		return fmt.Errorf("alerts/delivery: no recipients for email")
	}

	return sendMail(host, port, auth, from, allRecipients, msg)
}

// smtpTimeout bounds connecting to a mail server and the whole conversation
// with it: a server that accepts the connection and then stalls must not hold
// a delivery (and with it shutdown) forever.
var smtpTimeout = 30 * time.Second

// Variables for mocking in tests
var (
	smtpSendMail = sendMailSTARTTLS
	tlsDial      = func(network, addr string, config *tls.Config) (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: smtpTimeout}, network, addr, config)
	}
)

// sendMail delivers msg: over implicit TLS on port 465, otherwise over plain
// SMTP upgraded with STARTTLS when the server offers it.
func sendMail(host string, port int, auth smtp.Auth, from string, to []string, msg []byte) error {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if port != 465 {
		return smtpSendMail(addr, auth, from, to, msg)
	}
	conn, err := tlsDial("tcp", addr, &tls.Config{ServerName: host})
	if err != nil {
		return fmt.Errorf("alerts/delivery: TLS dial failed: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(smtpTimeout))
	client, err := smtpNewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("alerts/delivery: SMTP client creation failed: %w", err)
	}
	defer client.Close()
	if auth != nil {
		if err = client.Auth(auth); err != nil {
			return fmt.Errorf("alerts/delivery: SMTP auth failed: %w", err)
		}
	}
	return deliverMessage(client, from, to, msg)
}

// sendMailSTARTTLS is smtp.SendMail with connect and conversation timeouts.
func sendMailSTARTTLS(addr string, auth smtp.Auth, from string, to []string, msg []byte) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", addr, smtpTimeout)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(smtpTimeout))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: host}); err != nil {
			return err
		}
	}
	if auth != nil {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("smtp: server doesn't support AUTH")
		}
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	return deliverMessage(c, from, to, msg)
}

// deliverMessage runs the MAIL, RCPT and DATA steps and ends the session.
func deliverMessage(c smtpClient, from string, to []string, msg []byte) error {
	if strings.ContainsAny(from, "\r\n") {
		return fmt.Errorf("alerts/delivery: invalid sender address")
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, rcpt := range to {
		if strings.ContainsAny(rcpt, "\r\n") {
			return fmt.Errorf("alerts/delivery: invalid recipient address")
		}
		if err := c.Rcpt(rcpt); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err = w.Write(msg); err != nil {
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// SendRawEmail exports the internal SMTP delivery mechanism (including port 465 implicit TLS support)
// so that other parts of the system (like admin invites) can send emails reliably.
func SendRawEmail(host string, port int, user, pass, from string, to []string, msg []byte) error {
	var auth smtp.Auth
	if user != "" && pass != "" {
		auth = smtp.PlainAuth("", user, pass, host)
	}

	if len(to) == 0 {
		return fmt.Errorf("alerts/delivery: no recipients for email")
	}
	return sendMail(host, port, auth, from, to, msg)
}
