package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"fmt"
	"html"
	"sort"
	"strings"
	"sync"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/client"
)

type ReportSectionData struct {
	ID      string                 `json:"id"`
	Title   string                 `json:"title"`
	Summary string                 `json:"summary"`
	Metrics map[string]interface{} `json:"metrics"`
}

type ReportScope struct {
	Window      string // 24h, 7d, 30d
	Since       time.Time
	TenantID    uint
	TenantLabel string
}

type ReportSection struct {
	ID      string
	Title   string
	Order   int
	Collect func(ctx context.Context, cli *client.Client, scope ReportScope) ReportSectionData
}

type OpsReport struct {
	Title       string              `json:"title"`
	Window      string              `json:"window"`
	GeneratedAt string              `json:"generated_at"`
	TenantLabel string              `json:"tenant_label,omitempty"`
	Sections    []ReportSectionData `json:"sections"`
}

var (
	reportSectionsMu sync.RWMutex
	reportSections   []ReportSection
)

// RegisterReportSection adds or replaces a report section by ID.
func RegisterReportSection(s ReportSection) {
	reportSectionsMu.Lock()
	defer reportSectionsMu.Unlock()
	for i := range reportSections {
		if reportSections[i].ID == s.ID {
			reportSections[i] = s
			return
		}
	}
	reportSections = append(reportSections, s)
}

func init() {
	RegisterReportSection(ReportSection{
		ID: "availability", Title: "Container Availability", Order: 10,
		Collect: func(ctx context.Context, cli *client.Client, scope ReportScope) ReportSectionData {
			running, stopped := 0, 0
			if cli != nil {
				if list, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true}); err == nil {
					for _, c := range list.Items {
						if c.State == "running" {
							running++
						} else {
							stopped++
						}
					}
				}
			}
			return ReportSectionData{
				ID: "availability", Title: "Container Availability",
				Summary: fmt.Sprintf("%d running, %d stopped", running, stopped),
				Metrics: map[string]interface{}{"running": running, "stopped": stopped},
			}
		},
	})

	RegisterReportSection(ReportSection{
		ID: "incidents", Title: "Alerts & Incidents", Order: 20,
		Collect: func(ctx context.Context, cli *client.Client, scope ReportScope) ReportSectionData {
			var count int64
			if db.GormDB != nil {
				_ = db.GormDB.Model(&db.AlertHistory{}).Where("timestamp >= ?", scope.Since).Count(&count).Error
			}
			return ReportSectionData{
				ID: "incidents", Title: "Alerts & Incidents",
				Summary: fmt.Sprintf("%d alert events since %s", count, scope.Since.UTC().Format("2006-01-02 15:04 UTC")),
				Metrics: map[string]interface{}{"alert_events": count},
			}
		},
	})

	RegisterReportSection(ReportSection{
		ID: "changes", Title: "Audit Changes", Order: 30,
		Collect: func(ctx context.Context, cli *client.Client, scope ReportScope) ReportSectionData {
			var count int64
			if db.GormDB != nil {
				_ = db.GormDB.Model(&db.AuditLog{}).Where("timestamp >= ?", scope.Since).Count(&count).Error
			}
			return ReportSectionData{
				ID: "changes", Title: "Audit Changes",
				Summary: fmt.Sprintf("%d recorded audit actions", count),
				Metrics: map[string]interface{}{"audit_events": count},
			}
		},
	})

	RegisterReportSection(ReportSection{
		ID: "security", Title: "Image Vulnerability Scans", Order: 40,
		Collect: func(ctx context.Context, cli *client.Client, scope ReportScope) ReportSectionData {
			var scans int64
			if db.GormDB != nil {
				_ = db.GormDB.Model(&db.ImageScanResult{}).Select("COUNT(DISTINCT image)").Scan(&scans).Error
			}
			return ReportSectionData{
				ID: "security", Title: "Image Vulnerability Scans",
				Summary: fmt.Sprintf("%d scanned images tracked", scans),
				Metrics: map[string]interface{}{"scanned_images": scans},
			}
		},
	})

	RegisterReportSection(ReportSection{
		ID: "backups", Title: "Backup Posture", Order: 50,
		Collect: func(ctx context.Context, cli *client.Client, scope ReportScope) ReportSectionData {
			dest := "unconfigured"
			if db.GormDB != nil {
				var s db.Setting
				if err := db.GormDB.First(&s).Error; err == nil {
					if s.BackupEnabled || strings.TrimSpace(s.BackupBucket) != "" || strings.TrimSpace(s.BackupEndpoint) != "" || strings.TrimSpace(s.BackupProvider) != "" {
						dest = "configured"
					}
				}
			}
			return ReportSectionData{
				ID: "backups", Title: "Backup Posture",
				Summary: "Backup destination: " + dest,
				Metrics: map[string]interface{}{"status": dest},
			}
		},
	})

	RegisterReportSection(ReportSection{
		ID: "capacity", Title: "Host Capacity", Order: 60,
		Collect: func(ctx context.Context, cli *client.Client, scope ReportScope) ReportSectionData {
			var agg struct {
				Samples int64
				AvgCPU  sql.NullFloat64
				MaxCPU  sql.NullFloat64
				MaxMem  sql.NullInt64
			}
			if db.GormDB != nil {
				_ = db.GormDB.Model(&db.SystemStat{}).
					Select("COUNT(*) AS samples, AVG(cpu) AS avg_cpu, MAX(cpu) AS max_cpu, MAX(memory) AS max_mem").
					Where("node_id = ? AND timestamp >= ?", NodeID, scope.Since).
					Scan(&agg).Error
			}
			summary := "No host samples recorded in this window"
			if agg.Samples > 0 {
				summary = fmt.Sprintf("CPU avg %.1f%% / peak %.1f%%, peak memory %d MiB", agg.AvgCPU.Float64, agg.MaxCPU.Float64, agg.MaxMem.Int64/(1024*1024))
			}
			return ReportSectionData{
				ID: "capacity", Title: "Host Capacity",
				Summary: summary,
				Metrics: map[string]interface{}{
					"samples":           agg.Samples,
					"cpu_avg_percent":   agg.AvgCPU.Float64,
					"cpu_peak_percent":  agg.MaxCPU.Float64,
					"memory_peak_bytes": agg.MaxMem.Int64,
				},
			}
		},
	})

	RegisterReportSection(ReportSection{
		ID: "access", Title: "Users & Access", Order: 70,
		Collect: func(ctx context.Context, cli *client.Client, scope ReportScope) ReportSectionData {
			var users, pats int64
			if db.GormDB != nil {
				_ = db.GormDB.Model(&db.User{}).Where("is_active = ?", true).Count(&users).Error
				_ = db.GormDB.Model(&db.ApiToken{}).Count(&pats).Error
			}
			return ReportSectionData{
				ID: "access", Title: "Users & Access",
				Summary: fmt.Sprintf("%d active users, %d API tokens", users, pats),
				Metrics: map[string]interface{}{"active_users": users, "api_tokens": pats},
			}
		},
	})

	RegisterReportSection(ReportSection{
		ID: "noisy_alerts", Title: "Noisy Alert Rules", Order: 80,
		Collect: func(ctx context.Context, cli *client.Client, scope ReportScope) ReportSectionData {
			type row struct {
				RuleName string
				Cnt      int64
			}
			var top []row
			if db.GormDB != nil {
				_ = db.GormDB.Model(&db.AlertHistory{}).
					Select("rule_name, count(*) as cnt").
					Where("timestamp >= ?", scope.Since).
					Group("rule_name").
					Order("cnt DESC, rule_name ASC").
					Limit(5).
					Scan(&top).Error
			}
			summary := "No alerts fired in this window"
			rules := make([]map[string]interface{}, 0, len(top))
			if len(top) > 0 {
				parts := make([]string, 0, len(top))
				for _, r := range top {
					name := defaultString(r.RuleName, "(unnamed)")
					parts = append(parts, fmt.Sprintf("%s (%d)", name, r.Cnt))
					rules = append(rules, map[string]interface{}{"rule": name, "alerts": r.Cnt})
				}
				summary = "Top rules: " + strings.Join(parts, ", ")
			}
			return ReportSectionData{
				ID: "noisy_alerts", Title: "Noisy Alert Rules",
				Summary: summary,
				Metrics: map[string]interface{}{"top_rules": rules},
			}
		},
	})
}

func parseReportWindow(w string) (string, time.Duration) {
	switch strings.ToLower(strings.TrimSpace(w)) {
	case "7d":
		return "7d", 7 * 24 * time.Hour
	case "30d":
		return "30d", 30 * 24 * time.Hour
	default:
		return "24h", 24 * time.Hour
	}
}

func buildOpsReport(ctx context.Context, cli *client.Client, window string, tenantLabel string) OpsReport {
	win, dur := parseReportWindow(window)
	// Rows are stored with local timestamps, so the cutoff stays local too.
	scope := ReportScope{
		Window:      win,
		Since:       time.Now().Add(-dur),
		TenantLabel: tenantLabel,
	}

	reportSectionsMu.RLock()
	secs := append([]ReportSection(nil), reportSections...)
	reportSectionsMu.RUnlock()

	sort.Slice(secs, func(i, j int) bool {
		if secs[i].Order != secs[j].Order {
			return secs[i].Order < secs[j].Order
		}
		return secs[i].ID < secs[j].ID
	})

	data := make([]ReportSectionData, 0, len(secs))
	for _, s := range secs {
		data = append(data, s.Collect(ctx, cli, scope))
	}

	title := fmt.Sprintf("LightHouse Operations Report (%s)", win)
	if tenantLabel != "" {
		title = fmt.Sprintf("LightHouse Operations Report — %s (%s)", tenantLabel, win)
	}
	return OpsReport{
		Title:       title,
		Window:      win,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		TenantLabel: tenantLabel,
		Sections:    data,
	}
}

// renderOpsReportHTML renders an escaped standalone HTML report (safe against XSS).
func renderOpsReportHTML(r OpsReport) string {
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><meta charset=\"utf-8\"><title>")
	b.WriteString(html.EscapeString(r.Title))
	b.WriteString("</title><style>body{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;color:#0f172a}section{border:1px solid #e2e8f0;border-radius:8px;padding:1rem;margin-bottom:1rem}</style></head><body>")
	b.WriteString("<h1>" + html.EscapeString(r.Title) + "</h1>")
	b.WriteString("<p>Generated: " + html.EscapeString(r.GeneratedAt) + "</p>")
	for _, s := range r.Sections {
		b.WriteString("<section><h2>" + html.EscapeString(s.Title) + "</h2>")
		b.WriteString("<p>" + html.EscapeString(s.Summary) + "</p></section>")
	}
	b.WriteString("</body></html>")
	return b.String()
}

func renderOpsReportCSV(r OpsReport) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"section_id", "title", "summary"})
	for _, s := range r.Sections {
		_ = w.Write([]string{s.ID, s.Title, s.Summary})
	}
	w.Flush()
	return buf.String()
}
