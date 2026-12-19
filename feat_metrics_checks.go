package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

const (
	metricsCheckDefaultIntervalSec = 60
	metricsCheckMinIntervalSec     = 10
	metricsCheckMaxIntervalSec     = 86400
	metricsCheckDefaultTimeoutSec  = 5
	metricsCheckMaxTimeoutSec      = 30
	metricsCheckMaxRedirects       = 3
	metricsCheckMaxBodyBytes       = 64 << 10
	metricsCheckRetentionDays      = 30
	metricsCheckCertWarnDays       = 14
)

// MetricsCheck defines an HTTP/HTTPS or TCP uptime check, either UI-defined
// (admin-only) or discovered from container labels.
type MetricsCheck struct {
	ID               uint       `gorm:"primaryKey" json:"id"`
	Name             string     `json:"name"`
	Kind             string     `json:"kind"` // "http" | "tcp"
	Target           string     `json:"target"`
	ContainerName    string     `gorm:"index" json:"container_name"`
	Source           string     `gorm:"index" json:"source"` // "ui" | "label"
	IntervalSeconds  int        `json:"interval_seconds"`
	TimeoutSeconds   int        `json:"timeout_seconds"`
	ExpectStatus     int        `json:"expect_status"`
	Enabled          bool       `json:"enabled"`
	LastCheckedAt    *time.Time `json:"last_checked_at"`
	LastStatus       string     `json:"last_status"` // "up" | "down" | "unknown"
	LastError        string     `json:"last_error"`
	LastLatencyMs    int64      `json:"last_latency_ms"`
	TLSCertExpiresAt *time.Time `json:"tls_cert_expires_at"`
	CreatedAt        time.Time  `gorm:"autoCreateTime" json:"created_at"`
	UpdatedAt        time.Time  `gorm:"autoUpdateTime" json:"updated_at"`
}

// MetricsCheckResult stores one execution outcome for a MetricsCheck.
type MetricsCheckResult struct {
	ID               uint       `gorm:"primaryKey" json:"id"`
	CheckID          uint       `gorm:"index:idx_check_results_id_time,priority:1" json:"check_id"`
	CheckedAt        time.Time  `gorm:"index:idx_check_results_id_time,priority:2" json:"checked_at"`
	Success          bool       `json:"success"`
	StatusCode       int        `json:"status_code"`
	LatencyMs        int64      `json:"latency_ms"`
	Error            string     `json:"error"`
	TLSCertExpiresAt *time.Time `json:"tls_cert_expires_at,omitempty"`
}

func init() {
	db.RegisterModels(&MetricsCheck{}, &MetricsCheckResult{})
	db.RegisterAlertRuleSeeds(
		db.AlertRule{
			Name:                 "Uptime Check Failed",
			ContainerPattern:     ".*",
			EventTypes:           "check_failed",
			CooldownSeconds:      300,
			EnableGenericWebhook: true,
			Enabled:              false,
		},
		db.AlertRule{
			Name:                 "TLS Certificate Expiring",
			ContainerPattern:     ".*",
			EventTypes:           "cert_expiring",
			CooldownSeconds:      86400,
			EnableGenericWebhook: true,
			Enabled:              false,
		},
	)
	RegisterFeatureRoutes(registerMetricsChecksRoutes)
	RegisterFeatureWorker("metrics-checks", metricsChecksWorkerMain)
	RegisterFeatureMCP(registerMetricsChecksMCP)
}

func registerMetricsChecksRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/checks", handleGETMetricsChecks())
	r.POST("/checks", handlePOSTMetricsChecks(cli))
	r.PUT("/checks/:id", handlePUTMetricsCheck(cli))
	r.DELETE("/checks/:id", handleDELETEMetricsCheck())
	r.GET("/checks/:id/results", handleGETMetricsCheckResults())
	r.POST("/checks/:id/run", handlePOSTMetricsCheckRun(cli))
}

func registerMetricsChecksMCP(s *server.MCPServer, _ *client.Client) {
	s.AddTool(mcp.NewTool("get_uptime_checks",
		mcp.WithDescription("List configured HTTP/TCP uptime checks with current status, TLS certificate expiry, and 24h/7d/30d uptime percentages."),
	), mcpGetUptimeChecksHandler())
}

// metricsLookupIP is overridden in unit tests for deterministic SSRF testing.
var metricsLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// metricsCheckNow is overridden in unit tests with a fake clock.
var metricsCheckNow = func() time.Time { return time.Now().UTC() }

func metricsIsDisallowedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.IsPrivate() {
		return true
	}
	// Cloud metadata IPv4 169.254.169.254 is covered by IsLinkLocalUnicast,
	// also block CGNAT 100.64.0.0/10 to be conservative.
	if ip4 := ip.To4(); ip4 != nil && (ip4[0] == 0 || (ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127)) {
		return true
	}
	return false
}

func metricsAllowedCheckHosts() map[string]bool {
	out := map[string]bool{}
	raw := strings.TrimSpace(os.Getenv("METRICS_CHECK_ALLOWED_HOSTS"))
	if raw == "" {
		return out
	}
	for _, part := range strings.Split(raw, ",") {
		h := strings.ToLower(strings.TrimSpace(part))
		if h != "" {
			out[h] = true
		}
	}
	return out
}

// metricsValidateCheckTarget enforces scheme, port, and SSRF protections.
// Private/internal IPs are blocked unless the host is in containerHosts (a
// known container name/network IP) or METRICS_CHECK_ALLOWED_HOSTS.
func metricsValidateCheckTarget(ctx context.Context, kind, target string, containerHosts map[string]bool) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return errors.New("target is required")
	}
	var host string
	switch kind {
	case "http":
		u, err := url.Parse(target)
		if err != nil {
			return fmt.Errorf("invalid URL: %w", err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return errors.New("http check scheme must be http or https")
		}
		host = u.Hostname()
		if host == "" {
			return errors.New("URL host is required")
		}
	case "tcp":
		h, p, err := net.SplitHostPort(target)
		if err != nil || h == "" || p == "" {
			return errors.New("tcp target must be host:port")
		}
		port, perr := strconv.Atoi(p)
		if perr != nil || port < 1 || port > 65535 {
			return errors.New("tcp port must be between 1 and 65535")
		}
		host = h
	default:
		return errors.New("kind must be http or tcp")
	}

	lowerHost := strings.ToLower(host)
	allowed := metricsAllowedCheckHosts()
	if allowed[lowerHost] || (containerHosts != nil && containerHosts[lowerHost]) {
		return nil
	}

	if ip := net.ParseIP(host); ip != nil {
		if metricsIsDisallowedIP(ip) {
			return fmt.Errorf("target IP %s is blocked by SSRF policy", ip.String())
		}
		return nil
	}

	ips, err := metricsLookupIP(ctx, host)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("could not resolve target host %q", host)
	}
	for _, ip := range ips {
		if metricsIsDisallowedIP(ip) {
			return fmt.Errorf("target host %q resolves to blocked IP %s", host, ip.String())
		}
	}
	return nil
}

func metricsContainerNetworkHosts(ctx context.Context, cli *client.Client) map[string]bool {
	hosts := map[string]bool{}
	if cli == nil {
		return hosts
	}
	res, err := cli.ContainerList(ctx, client.ContainerListOptions{All: false})
	if err != nil {
		return hosts
	}
	for _, ctr := range res.Items {
		for _, n := range ctr.Names {
			clean := strings.ToLower(strings.TrimPrefix(n, "/"))
			if clean != "" {
				hosts[clean] = true
			}
		}
		if ctr.NetworkSettings != nil {
			for _, ep := range ctr.NetworkSettings.Networks {
				if ep != nil && ep.IPAddress.IsValid() {
					hosts[ep.IPAddress.String()] = true
				}
			}
		}
	}
	return hosts
}

// metricsGuardedDial resolves the host once, rejects blocked addresses, and
// dials the validated IP directly so DNS rebinding cannot swap in a different
// address between the policy check and the connection.
func metricsGuardedDial(ctx context.Context, dialer *net.Dialer, network, addr string, containerHosts map[string]bool) (net.Conn, error) {
	h, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	lh := strings.ToLower(h)
	if metricsAllowedCheckHosts()[lh] || containerHosts[lh] {
		return dialer.DialContext(ctx, network, addr)
	}
	var ips []net.IP
	if ip := net.ParseIP(h); ip != nil {
		ips = []net.IP{ip}
	} else {
		var lerr error
		ips, lerr = metricsLookupIP(ctx, h)
		if lerr != nil || len(ips) == 0 {
			return nil, fmt.Errorf("dns lookup failed for %s", h)
		}
	}
	for _, ip := range ips {
		if metricsIsDisallowedIP(ip) {
			return nil, fmt.Errorf("blocked IP %s", ip.String())
		}
	}
	var lastErr error
	for _, ip := range ips {
		conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	return nil, lastErr
}

// metricsExecuteCheck runs one HTTP/HTTPS or TCP check with SSRF-guarded dialing,
// redirect/body caps, and TLS certificate expiry inspection.
func metricsExecuteCheck(ctx context.Context, chk MetricsCheck, containerHosts map[string]bool) MetricsCheckResult {
	now := metricsCheckNow()
	res := MetricsCheckResult{
		CheckID:   chk.ID,
		CheckedAt: now,
	}

	timeout := time.Duration(chk.TimeoutSeconds) * time.Second
	if timeout <= 0 || timeout > metricsCheckMaxTimeoutSec*time.Second {
		timeout = metricsCheckDefaultTimeoutSec * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := metricsValidateCheckTarget(runCtx, chk.Kind, chk.Target, containerHosts); err != nil {
		res.Error = err.Error()
		return res
	}

	start := time.Now()
	switch chk.Kind {
	case "tcp":
		dialer := &net.Dialer{Timeout: timeout}
		conn, err := metricsGuardedDial(runCtx, dialer, "tcp", chk.Target, containerHosts)
		res.LatencyMs = time.Since(start).Milliseconds()
		if err != nil {
			res.Error = err.Error()
			return res
		}
		_ = conn.Close()
		res.Success = true
		return res

	case "http":
		dialer := &net.Dialer{Timeout: timeout}
		tr := &http.Transport{
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				return metricsGuardedDial(dctx, dialer, network, addr, containerHosts)
			},
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		}
		hc := &http.Client{
			Timeout:   timeout,
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= metricsCheckMaxRedirects {
					return errors.New("too many redirects")
				}
				return metricsValidateCheckTarget(req.Context(), "http", req.URL.String(), containerHosts)
			},
		}

		req, err := http.NewRequestWithContext(runCtx, http.MethodGet, chk.Target, nil)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		resp, err := hc.Do(req)
		res.LatencyMs = time.Since(start).Milliseconds()
		if err != nil {
			res.Error = err.Error()
			return res
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, metricsCheckMaxBodyBytes))

		res.StatusCode = resp.StatusCode
		if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			exp := resp.TLS.PeerCertificates[0].NotAfter.UTC()
			res.TLSCertExpiresAt = &exp
		}
		expect := chk.ExpectStatus
		if expect == 0 {
			expect = http.StatusOK
		}
		if resp.StatusCode == expect {
			res.Success = true
		} else {
			res.Error = fmt.Sprintf("expected status %d, got %d", expect, resp.StatusCode)
		}
		return res

	default:
		res.Error = "unsupported check kind"
		return res
	}
}

// metricsSyncLabelChecks discovers lighthouse.check.* labels on running
// containers and upserts corresponding label-sourced MetricsCheck rows.
func metricsSyncLabelChecks(ctx context.Context, cli *client.Client) {
	if cli == nil || db.GormDB == nil {
		return
	}
	res, err := cli.ContainerList(ctx, client.ContainerListOptions{All: false})
	if err != nil {
		return
	}
	seenTargets := map[string]bool{}
	for _, ctr := range res.Items {
		if len(ctr.Labels) == 0 {
			continue
		}
		name := ""
		if len(ctr.Names) > 0 {
			name = strings.TrimPrefix(ctr.Names[0], "/")
		}
		if isExcludedContainer(name, ctr.Image) {
			continue
		}

		interval := metricsCheckDefaultIntervalSec
		if rawInt := strings.TrimSpace(ctr.Labels["lighthouse.check.interval"]); rawInt != "" {
			if d, derr := time.ParseDuration(rawInt); derr == nil {
				sec := int(d.Seconds())
				if sec >= metricsCheckMinIntervalSec && sec <= metricsCheckMaxIntervalSec {
					interval = sec
				}
			}
		}
		expect := http.StatusOK
		if rawExp := strings.TrimSpace(ctr.Labels["lighthouse.check.expect"]); rawExp != "" {
			if n, nerr := strconv.Atoi(rawExp); nerr == nil && n >= 100 && n <= 599 {
				expect = n
			}
		}

		upsertLabel := func(kind, target string) {
			target = strings.TrimSpace(target)
			if target == "" {
				return
			}
			key := name + "|" + kind + "|" + target
			seenTargets[key] = true
			var existing MetricsCheck
			db.GormDB.Where("source = ? AND container_name = ? AND kind = ? AND target = ?", "label", name, kind, target).
				Limit(1).Find(&existing)
			if existing.ID == 0 {
				chk := MetricsCheck{
					Name:            fmt.Sprintf("%s (%s)", name, kind),
					Kind:            kind,
					Target:          target,
					ContainerName:   name,
					Source:          "label",
					IntervalSeconds: interval,
					TimeoutSeconds:  metricsCheckDefaultTimeoutSec,
					ExpectStatus:    expect,
					Enabled:         true,
					LastStatus:      "unknown",
				}
				db.GormDB.Create(&chk)
			} else {
				db.GormDB.Model(&MetricsCheck{}).Where("id = ?", existing.ID).Updates(map[string]interface{}{
					"interval_seconds": interval,
					"expect_status":    expect,
					"enabled":          true,
				})
			}
		}

		if httpTarget := ctr.Labels["lighthouse.check.http"]; httpTarget != "" {
			upsertLabel("http", httpTarget)
		}
		if tcpTarget := ctr.Labels["lighthouse.check.tcp"]; tcpTarget != "" {
			upsertLabel("tcp", tcpTarget)
		}
	}

	// Disable stale label checks whose containers disappeared.
	var labelChecks []MetricsCheck
	if err := db.GormDB.Where("source = ? AND enabled = ?", "label", true).Find(&labelChecks).Error; err == nil {
		for _, chk := range labelChecks {
			key := chk.ContainerName + "|" + chk.Kind + "|" + chk.Target
			if !seenTargets[key] {
				db.GormDB.Model(&MetricsCheck{}).Where("id = ?", chk.ID).Update("enabled", false)
			}
		}
	}
}

func metricsRecordCheckOutcome(chk MetricsCheck, res MetricsCheckResult) {
	if db.GormDB == nil {
		return
	}
	db.GormDB.Create(&res)

	status := "down"
	if res.Success {
		status = "up"
	}
	updates := map[string]interface{}{
		"last_checked_at": res.CheckedAt,
		"last_status":     status,
		"last_error":      res.Error,
		"last_latency_ms": res.LatencyMs,
	}
	if res.TLSCertExpiresAt != nil {
		updates["tls_cert_expires_at"] = res.TLSCertExpiresAt
	}
	db.GormDB.Model(&MetricsCheck{}).Where("id = ?", chk.ID).Updates(updates)

	attKey := fmt.Sprintf("check:%d", chk.ID)
	subject := chk.ContainerName
	if subject == "" {
		subject = "system"
	}
	if !res.Success {
		_, _ = RaiseAttention(AttentionInput{
			Key:         attKey,
			Kind:        "check",
			Source:      "metrics",
			Severity:    AttentionHigh,
			Title:       fmt.Sprintf("Uptime check %q is down", chk.Name),
			Detail:      fmt.Sprintf("Target %s failed: %s", chk.Target, res.Error),
			SubjectKind: "check",
			Subject:     subject,
			NodeID:      NodeID,
			Evidence: map[string]interface{}{
				"target":      chk.Target,
				"kind":        chk.Kind,
				"status_code": res.StatusCode,
				"error":       res.Error,
			},
		})
		if chk.ContainerName != "" {
			alerts.Global.TriggerContainerEvent("check_failed", chk.ContainerName, res.Error)
		} else {
			alerts.Global.TriggerSystemAlert("check_failed", fmt.Sprintf("%s (%s): %s", chk.Name, chk.Target, res.Error))
		}
		metricsRecordTimelineEvent(TimelineEvent{
			Time:     res.CheckedAt,
			Kind:     "check",
			Subject:  subject,
			NodeID:   NodeID,
			Title:    fmt.Sprintf("Uptime check %q failed", chk.Name),
			Severity: "error",
			DetailJSON: func() string {
				b, _ := json.Marshal(map[string]interface{}{"target": chk.Target, "error": res.Error, "status_code": res.StatusCode})
				return string(b)
			}(),
		})
	} else {
		_, _ = ResolveAttention(attKey, "Uptime check recovered")
	}

	if res.TLSCertExpiresAt != nil {
		daysLeft := res.TLSCertExpiresAt.Sub(res.CheckedAt).Hours() / 24
		certKey := fmt.Sprintf("check:%d:cert", chk.ID)
		if daysLeft < metricsCheckCertWarnDays {
			_, _ = RaiseAttention(AttentionInput{
				Key:         certKey,
				Kind:        "check",
				Source:      "metrics",
				Severity:    AttentionMedium,
				Title:       fmt.Sprintf("TLS certificate expiring in %.0f days for %q", daysLeft, chk.Name),
				Detail:      fmt.Sprintf("Certificate for %s expires on %s", chk.Target, res.TLSCertExpiresAt.Format(time.RFC3339)),
				SubjectKind: "check",
				Subject:     subject,
				NodeID:      NodeID,
			})
			alerts.Global.TriggerSystemAlert("cert_expiring", fmt.Sprintf("%s expires in %.0f days", chk.Target, daysLeft))
		} else {
			_, _ = ResolveAttention(certKey, "TLS certificate valid")
		}
	}
}

func metricsRunDueChecks(ctx context.Context, cli *client.Client) {
	if db.GormDB == nil {
		return
	}
	metricsSyncLabelChecks(ctx, cli)

	var checks []MetricsCheck
	if err := db.GormDB.Where("enabled = ?", true).Find(&checks).Error; err != nil {
		return
	}
	now := metricsCheckNow()
	containerHosts := metricsContainerNetworkHosts(ctx, cli)
	for _, chk := range checks {
		interval := time.Duration(chk.IntervalSeconds) * time.Second
		if interval < metricsCheckMinIntervalSec*time.Second {
			interval = metricsCheckDefaultIntervalSec * time.Second
		}
		if chk.LastCheckedAt != nil && now.Sub(*chk.LastCheckedAt) < interval {
			continue
		}
		res := metricsExecuteCheck(ctx, chk, containerHosts)
		metricsRecordCheckOutcome(chk, res)
	}
}

func metricsPruneCheckResults(now time.Time) {
	if db.GormDB == nil {
		return
	}
	cutoff := now.UTC().AddDate(0, 0, -metricsCheckRetentionDays)
	db.GormDB.Where("checked_at < ?", cutoff).Delete(&MetricsCheckResult{})
}

func metricsChecksWorkerMain(ctx context.Context, cli *client.Client) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	ticks := 0
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			metricsRunDueChecks(ctx, cli)
			ticks++
			if ticks%40 == 0 {
				metricsPruneCheckResults(now)
			}
		}
	}
}

// metricsUptimePct returns the success percentage, or -1 when there are no samples.
func metricsUptimePct(ok, total int64) float64 {
	if total <= 0 {
		return -1
	}
	return float64(ok) * 100.0 / float64(total)
}

// metricsCheckUptime computes 24h/7d/30d uptime for one check with SQL
// aggregates so high-frequency checks are not truncated by a row cap.
func metricsCheckUptime(checkID uint, now time.Time) (u24h, u7d, u30d float64) {
	since24h, since7d, since30d := now.Add(-24*time.Hour), now.Add(-7*24*time.Hour), now.Add(-30*24*time.Hour)
	var agg struct {
		T24, S24, T7, S7, T30, S30 int64
	}
	db.GormDB.Model(&MetricsCheckResult{}).
		Select("COALESCE(SUM(CASE WHEN checked_at >= ? THEN 1 ELSE 0 END),0) AS t24, "+
			"COALESCE(SUM(CASE WHEN checked_at >= ? AND success THEN 1 ELSE 0 END),0) AS s24, "+
			"COALESCE(SUM(CASE WHEN checked_at >= ? THEN 1 ELSE 0 END),0) AS t7, "+
			"COALESCE(SUM(CASE WHEN checked_at >= ? AND success THEN 1 ELSE 0 END),0) AS s7, "+
			"COUNT(*) AS t30, "+
			"COALESCE(SUM(CASE WHEN success THEN 1 ELSE 0 END),0) AS s30",
			since24h, since24h, since7d, since7d).
		Where("check_id = ? AND checked_at >= ?", checkID, since30d).
		Scan(&agg)
	return metricsUptimePct(agg.S24, agg.T24), metricsUptimePct(agg.S7, agg.T7), metricsUptimePct(agg.S30, agg.T30)
}

func metricsCheckVisible(claims *UserClaims, chk MetricsCheck) bool {
	if claims == nil {
		return false
	}
	if chk.ContainerName == "" {
		return claims.IsAdmin || claims.CanViewSystemHealth
	}
	if !claims.IsAdmin && isExcludedContainer(chk.ContainerName, "") {
		return false
	}
	return claims.IsAdmin || accessCanSee(claims, chk.ContainerName, "")
}

type metricsCheckView struct {
	MetricsCheck
	Uptime24h float64 `json:"uptime_24h"`
	Uptime7d  float64 `json:"uptime_7d"`
	Uptime30d float64 `json:"uptime_30d"`
}

func metricsBuildCheckViews(claims *UserClaims) ([]metricsCheckView, error) {
	var checks []MetricsCheck
	if err := db.GormDB.Order("id ASC").Find(&checks).Error; err != nil {
		return nil, err
	}
	now := metricsCheckNow()
	out := make([]metricsCheckView, 0, len(checks))
	for _, chk := range checks {
		if !metricsCheckVisible(claims, chk) {
			continue
		}
		u24, u7, u30 := metricsCheckUptime(chk.ID, now)
		out = append(out, metricsCheckView{
			MetricsCheck: chk,
			Uptime24h:    u24,
			Uptime7d:     u7,
			Uptime30d:    u30,
		})
	}
	return out, nil
}

func handleGETMetricsChecks() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		views, err := metricsBuildCheckViews(claims)
		if err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to load uptime checks")
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"checks": views})
	}
}

type metricsCheckInput struct {
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	Target          string `json:"target"`
	ContainerName   string `json:"container_name"`
	IntervalSeconds int    `json:"interval_seconds"`
	TimeoutSeconds  int    `json:"timeout_seconds"`
	ExpectStatus    int    `json:"expect_status"`
	Enabled         *bool  `json:"enabled"`
}

func metricsValidateCheckText(name, target string) error {
	if len(name) > 200 {
		return errors.New("name must be at most 200 characters")
	}
	if len(target) > 2048 {
		return errors.New("target must be at most 2048 characters")
	}
	return nil
}

func handlePOSTMetricsChecks(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var in metricsCheckInput
		if err := c.Bind(&in); err != nil {
			return jsonError(c, http.StatusBadRequest, "Invalid request body")
		}
		in.Name = strings.TrimSpace(in.Name)
		in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
		in.Target = strings.TrimSpace(in.Target)
		in.ContainerName = strings.TrimPrefix(strings.TrimSpace(in.ContainerName), "/")
		if in.Name == "" {
			return jsonError(c, http.StatusBadRequest, "name is required")
		}
		if err := metricsValidateCheckText(in.Name, in.Target); err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		if in.IntervalSeconds < metricsCheckMinIntervalSec || in.IntervalSeconds > metricsCheckMaxIntervalSec {
			in.IntervalSeconds = metricsCheckDefaultIntervalSec
		}
		if in.TimeoutSeconds < 1 || in.TimeoutSeconds > metricsCheckMaxTimeoutSec {
			in.TimeoutSeconds = metricsCheckDefaultTimeoutSec
		}
		if in.ExpectStatus < 100 || in.ExpectStatus > 599 {
			in.ExpectStatus = http.StatusOK
		}
		containerHosts := metricsContainerNetworkHosts(c.Request().Context(), cli)
		if err := metricsValidateCheckTarget(c.Request().Context(), in.Kind, in.Target, containerHosts); err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}

		enabled := true
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		chk := MetricsCheck{
			Name:            in.Name,
			Kind:            in.Kind,
			Target:          in.Target,
			ContainerName:   in.ContainerName,
			Source:          "ui",
			IntervalSeconds: in.IntervalSeconds,
			TimeoutSeconds:  in.TimeoutSeconds,
			ExpectStatus:    in.ExpectStatus,
			Enabled:         enabled,
			LastStatus:      "unknown",
		}
		if err := db.GormDB.Create(&chk).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to create check")
		}
		logAuditCtx(c, claims.ID, claims.Username, "METRICS_CHECK_CREATE", "Check:"+chk.Name, "Success", chk.Target)
		return c.JSON(http.StatusCreated, chk)
	}
}

func handlePUTMetricsCheck(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return jsonError(c, http.StatusBadRequest, "Invalid check ID")
		}
		var chk MetricsCheck
		if err := db.GormDB.First(&chk, id).Error; err != nil {
			return jsonError(c, http.StatusNotFound, "Check not found")
		}
		var in metricsCheckInput
		if err := c.Bind(&in); err != nil {
			return jsonError(c, http.StatusBadRequest, "Invalid request body")
		}
		if in.Name != "" {
			chk.Name = strings.TrimSpace(in.Name)
		}
		if in.Kind != "" {
			chk.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
		}
		if in.Target != "" {
			chk.Target = strings.TrimSpace(in.Target)
		}
		if in.IntervalSeconds >= metricsCheckMinIntervalSec && in.IntervalSeconds <= metricsCheckMaxIntervalSec {
			chk.IntervalSeconds = in.IntervalSeconds
		}
		if in.TimeoutSeconds >= 1 && in.TimeoutSeconds <= metricsCheckMaxTimeoutSec {
			chk.TimeoutSeconds = in.TimeoutSeconds
		}
		if in.ExpectStatus >= 100 && in.ExpectStatus <= 599 {
			chk.ExpectStatus = in.ExpectStatus
		}
		if in.Enabled != nil {
			chk.Enabled = *in.Enabled
		}
		if in.ContainerName != "" {
			chk.ContainerName = strings.TrimPrefix(strings.TrimSpace(in.ContainerName), "/")
		}
		if err := metricsValidateCheckText(chk.Name, chk.Target); err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		containerHosts := metricsContainerNetworkHosts(c.Request().Context(), cli)
		if err := metricsValidateCheckTarget(c.Request().Context(), chk.Kind, chk.Target, containerHosts); err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		if err := db.GormDB.Save(&chk).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to update check")
		}
		logAuditCtx(c, claims.ID, claims.Username, "METRICS_CHECK_UPDATE", "Check:"+chk.Name, "Success", chk.Target)
		return c.JSON(http.StatusOK, chk)
	}
}

func handleDELETEMetricsCheck() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return jsonError(c, http.StatusBadRequest, "Invalid check ID")
		}
		var chk MetricsCheck
		if err := db.GormDB.First(&chk, id).Error; err != nil {
			return jsonError(c, http.StatusNotFound, "Check not found")
		}
		db.GormDB.Where("check_id = ?", id).Delete(&MetricsCheckResult{})
		db.GormDB.Delete(&MetricsCheck{}, id)
		_, _ = ResolveAttention(fmt.Sprintf("check:%d", id), "Check deleted")
		_, _ = ResolveAttention(fmt.Sprintf("check:%d:cert", id), "Check deleted")
		logAuditCtx(c, claims.ID, claims.Username, "METRICS_CHECK_DELETE", "Check:"+chk.Name, "Success", chk.Target)
		return c.JSON(http.StatusOK, map[string]string{"status": "deleted"})
	}
}

func handleGETMetricsCheckResults() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return jsonError(c, http.StatusBadRequest, "Invalid check ID")
		}
		var chk MetricsCheck
		if err := db.GormDB.First(&chk, id).Error; err != nil {
			return jsonError(c, http.StatusNotFound, "Check not found")
		}
		if !metricsCheckVisible(claims, chk) {
			return jsonError(c, http.StatusNotFound, "Check not found")
		}
		var results []MetricsCheckResult
		db.GormDB.Where("check_id = ?", id).Order("checked_at DESC").Limit(100).Find(&results)
		return c.JSON(http.StatusOK, map[string]interface{}{"results": results})
	}
}

func handlePOSTMetricsCheckRun(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return jsonError(c, http.StatusBadRequest, "Invalid check ID")
		}
		var chk MetricsCheck
		if err := db.GormDB.First(&chk, id).Error; err != nil {
			return jsonError(c, http.StatusNotFound, "Check not found")
		}
		containerHosts := metricsContainerNetworkHosts(c.Request().Context(), cli)
		res := metricsExecuteCheck(c.Request().Context(), chk, containerHosts)
		metricsRecordCheckOutcome(chk, res)
		return c.JSON(http.StatusOK, res)
	}
}

func mcpGetUptimeChecksHandler() server.ToolHandlerFunc {
	return func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		views, err := metricsBuildCheckViews(caller)
		if err != nil {
			return mcp.NewToolResultError("Failed to load uptime checks"), nil
		}
		// Never expose platform container checks via MCP.
		filtered := make([]metricsCheckView, 0, len(views))
		for _, v := range views {
			if v.ContainerName != "" && isLightHouseSelfContainer(v.ContainerName, "") {
				continue
			}
			filtered = append(filtered, v)
		}
		b, _ := json.Marshal(map[string]interface{}{"checks": filtered})
		return mcp.NewToolResultText(string(b)), nil
	}
}
