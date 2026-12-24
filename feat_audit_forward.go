package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/client"
	"lighthouse/db"
)

const auditForwardQueueSize = 256

type auditSkipSSRFContextKey struct{}

type auditForwardItem struct {
	entry      db.AuditLog
	webhookURL string
	syslogAddr string
	skipSSRF   bool
}

var (
	auditForwardOnce sync.Once
	auditForwardCh   = make(chan auditForwardItem, auditForwardQueueSize)
	// auditSkipSSRFCheck lets unit tests point webhook/syslog forwarders at
	// local httptest/net.PacketConn servers. Always false in production.
	auditSkipSSRFCheck bool
)

var auditNonPublicIPv4Nets = func() []*net.IPNet {
	var nets []*net.IPNet
	for _, cidr := range []string{"100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "0.0.0.0/8", "240.0.0.0/4"} {
		_, n, err := net.ParseCIDR(cidr)
		if err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}()

var auditLookupHost = net.LookupHost

func init() {
	RegisterFeatureWorker("audit-forward", runAuditForwardWorker)
}

func startAuditForwarderIfNeeded() {
	auditForwardOnce.Do(func() {
		go runAuditForwardLoop(context.Background())
	})
}

func runAuditForwardWorker(ctx context.Context, _ *client.Client) {
	// Ensure worker exits cleanly on shutdown when started by RegisterFeatureWorker.
	startAuditForwarderIfNeeded()
	<-ctx.Done()
}

func runAuditForwardLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-auditForwardCh:
			forwardAuditTarget(item.entry, item.webhookURL, item.syslogAddr, item.skipSSRF)
		}
	}
}

func enqueueAuditForward(entry db.AuditLog) {
	// Avoid starting background goroutines or querying FeatureSetting during
	// unit tests unless forwarding is configured or DB is ready.
	if db.GormDB == nil {
		return
	}
	webhookURL := GetFeatureSecret(settingAuditWebhookURL)
	syslogAddr := strings.TrimSpace(GetFeatureSetting(settingAuditSyslogAddr, ""))
	if webhookURL == "" && syslogAddr == "" {
		return
	}
	startAuditForwarderIfNeeded()
	select {
	case auditForwardCh <- auditForwardItem{entry: entry, webhookURL: webhookURL, syslogAddr: syslogAddr, skipSSRF: auditSkipSSRFCheck}:
	default:
		// Bounded queue full: drop rather than stalling callers.
	}
}

func forwardAuditEntry(entry db.AuditLog) {
	if db.GormDB == nil {
		return
	}
	webhookURL := GetFeatureSecret(settingAuditWebhookURL)
	syslogAddr := strings.TrimSpace(GetFeatureSetting(settingAuditSyslogAddr, ""))
	forwardAuditTarget(entry, webhookURL, syslogAddr, auditSkipSSRFCheck)
}

func forwardAuditTarget(entry db.AuditLog, webhookURL, syslogAddr string, skipSSRF bool) {
	if webhookURL != "" {
		if err := sendAuditWebhookWithSSRF(webhookURL, entry, skipSSRF); err != nil {
			log.Printf("[Audit] webhook forward failed: %v", err)
		}
	}
	if syslogAddr != "" {
		if err := sendAuditSyslogWithSSRF(syslogAddr, entry, skipSSRF); err != nil {
			log.Printf("[Audit] syslog forward failed: %v", err)
		}
	}
}

func isAuditSafeIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		for _, n := range auditNonPublicIPv4Nets {
			if n.Contains(ip4) {
				return false
			}
		}
	}
	return true
}

func isAuditAllowedHost(host string) bool {
	return isAuditAllowedHostWithSSRF(host, auditSkipSSRFCheck)
}

func isAuditAllowedHostWithSSRF(host string, skipSSRF bool) bool {
	if skipSSRF {
		return true
	}
	if host == "" || strings.EqualFold(host, "169.254.169.254") || strings.EqualFold(host, "metadata.google.internal") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return isAuditSafeIP(ip)
	}
	addrs, err := auditLookupHost(host)
	if err != nil || len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		ip := net.ParseIP(a)
		if ip == nil || !isAuditSafeIP(ip) {
			return false
		}
	}
	return true
}

func isAuditAllowedWebhookURL(rawURL string) bool {
	return isAuditAllowedWebhookURLWithSSRF(rawURL, auditSkipSSRFCheck)
}

func isAuditAllowedWebhookURLWithSSRF(rawURL string, skipSSRF bool) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return false
	}
	return isAuditAllowedHostWithSSRF(u.Hostname(), skipSSRF)
}

func auditSafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("audit: dns lookup failed for %s", host)
		}
		ip = addrs[0].IP
	}
	skipSSRF, ok := ctx.Value(auditSkipSSRFContextKey{}).(bool)
	if !ok {
		skipSSRF = auditSkipSSRFCheck
	}
	if !skipSSRF && !isAuditSafeIP(ip) {
		return nil, fmt.Errorf("audit: blocked SSRF target %s", ip)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
}

var auditWebhookHTTPClient = &http.Client{
	Timeout: 5 * time.Second,
	Transport: &http.Transport{
		DialContext:         auditSafeDialContext,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	},
}

func sendAuditWebhook(rawURL string, entry db.AuditLog) error {
	return sendAuditWebhookWithSSRF(rawURL, entry, auditSkipSSRFCheck)
}

func sendAuditWebhookWithSSRF(rawURL string, entry db.AuditLog, skipSSRF bool) error {
	if !isAuditAllowedWebhookURLWithSSRF(rawURL, skipSSRF) {
		return errors.New("audit webhook URL blocked by SSRF policy")
	}
	body, err := json.Marshal(auditRowMap(entry))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), auditSkipSSRFContextKey{}, skipSSRF), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "LightHouse-Audit/2.0")
	resp, err := auditWebhookHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("audit webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func validateAuditSyslogAddr(raw string) (network, hostPort string, err error) {
	return validateAuditSyslogAddrWithSSRF(raw, auditSkipSSRFCheck)
}

func validateAuditSyslogAddrWithSSRF(raw string, skipSSRF bool) (network, hostPort string, err error) {
	s := strings.TrimSpace(raw)
	network = "udp"
	switch {
	case strings.HasPrefix(strings.ToLower(s), "udp://"):
		network = "udp"
		s = s[6:]
	case strings.HasPrefix(strings.ToLower(s), "tcp://"):
		network = "tcp"
		s = s[6:]
	}
	host, port, splitErr := net.SplitHostPort(s)
	if splitErr != nil || host == "" || port == "" {
		return "", "", errors.New("syslog_addr must be host:port, udp://host:port, or tcp://host:port")
	}
	if !isAuditAllowedHostWithSSRF(host, skipSSRF) {
		return "", "", errors.New("syslog_addr host is not allowed (SSRF protection)")
	}
	return network, net.JoinHostPort(host, port), nil
}

// formatRFC5424Syslog formats an AuditLog row as an RFC 5424 syslog message.
func formatRFC5424Syslog(entry db.AuditLog) string {
	// Facility local0 (16) * 8 + severity (6=info, 4=warn/denied/failed)
	pri := 134
	st := strings.ToLower(entry.Status)
	if st == "failed" || st == "error" || st == "forbidden" || st == "denied" {
		pri = 132
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "lighthouse"
	}
	host = strings.Fields(host)[0]
	ts := entry.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	msgID := entry.Action
	if msgID == "" {
		msgID = "-"
	}
	msgID = strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' {
			return '_'
		}
		return r
	}, msgID)
	body := fmt.Sprintf("actor=%s(%s) category=%s resource=%s status=%s req=%s msg=%s",
		entry.Username, entry.ActorType, entry.Category, entry.Resource, entry.Status, entry.RequestID, entry.Message)
	body = strings.ReplaceAll(strings.ReplaceAll(body, "\r", " "), "\n", " ")
	return fmt.Sprintf("<%d>1 %s %s lighthouse - %s - %s", pri, ts.Format(time.RFC3339), host, msgID, body)
}

func sendAuditSyslog(addr string, entry db.AuditLog) error {
	return sendAuditSyslogWithSSRF(addr, entry, auditSkipSSRFCheck)
}

func sendAuditSyslogWithSSRF(addr string, entry db.AuditLog, skipSSRF bool) error {
	network, target, err := validateAuditSyslogAddrWithSSRF(addr, skipSSRF)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), auditSkipSSRFContextKey{}, skipSSRF), 3*time.Second)
	defer cancel()
	conn, err := auditSafeDialContext(ctx, network, target)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	line := formatRFC5424Syslog(entry) + "\n"
	_, err = conn.Write([]byte(line))
	return err
}
