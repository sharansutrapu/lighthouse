package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
	"lighthouse/db"
)

const (
	auditDefaultPageSize = 50
	auditMaxPageSize     = 500
	auditDefaultExport   = 10000
	auditMaxExportRows   = 50000
)

const (
	settingAuditRetentionDays = "audit.retention_days"
	settingAuditWebhookURL    = "audit.webhook_url"
	settingAuditSyslogAddr    = "audit.syslog_addr"
	settingShellRecordInput   = "shell.record_input"
	settingShellRetentionDays = "shell.retention_days"
)

// requireAuditAdmin verifies that the caller is an active administrator
// against the database on every request (never trusting JWT claims alone).
func requireAuditAdmin(c echo.Context) (*UserClaims, bool) {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		return nil, false
	}
	var user db.User
	if err := db.GormDB.Select("id", "username", "is_admin", "is_active").Where("id = ? AND is_active = ?", claims.ID, true).First(&user).Error; err != nil || !user.IsAdmin {
		_ = c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		return nil, false
	}
	admin := *claims
	admin.IsAdmin = true
	admin.Username = user.Username
	return &admin, true
}

type auditQueryFilters struct {
	User      string
	Action    string
	Category  string
	Resource  string
	Status    string
	ActorType string
	NodeID    string
	Search    string
	From      *time.Time
	To        *time.Time
	Cursor    uint
	Limit     int
	Paginated bool
}

func parseAuditQueryFilters(c echo.Context) (auditQueryFilters, error) {
	var f auditQueryFilters

	f.User = strings.TrimSpace(c.QueryParam("user"))
	if f.User == "" {
		f.User = strings.TrimSpace(c.QueryParam("username"))
	}
	f.Action = strings.TrimSpace(c.QueryParam("action"))
	f.Category = strings.TrimSpace(c.QueryParam("category"))
	f.Resource = strings.TrimSpace(c.QueryParam("resource"))
	f.Status = strings.TrimSpace(c.QueryParam("status"))
	f.ActorType = strings.TrimSpace(c.QueryParam("actor_type"))
	f.NodeID = strings.TrimSpace(c.QueryParam("node_id"))
	f.Search = strings.TrimSpace(c.QueryParam("q"))

	if fromRaw := strings.TrimSpace(c.QueryParam("from")); fromRaw != "" {
		t, _, err := parseAuditTimestampParam(fromRaw, false)
		if err != nil {
			return f, fmt.Errorf("invalid from timestamp")
		}
		f.From = &t
	}
	if toRaw := strings.TrimSpace(c.QueryParam("to")); toRaw != "" {
		t, _, err := parseAuditTimestampParam(toRaw, true)
		if err != nil {
			return f, fmt.Errorf("invalid to timestamp")
		}
		f.To = &t
	}

	cursorRaw := strings.TrimSpace(c.QueryParam("cursor"))
	if cursorRaw != "" {
		cid, ok := parseUintParam(cursorRaw)
		if !ok {
			return f, fmt.Errorf("invalid cursor")
		}
		f.Cursor = cid
		f.Paginated = true
	}

	limitRaw := strings.TrimSpace(c.QueryParam("limit"))
	if limitRaw == "" {
		limitRaw = strings.TrimSpace(c.QueryParam("page_size"))
	}
	if limitRaw != "" {
		n, err := strconv.Atoi(limitRaw)
		if err != nil || n < 1 {
			return f, fmt.Errorf("invalid limit")
		}
		if n > auditMaxPageSize {
			n = auditMaxPageSize
		}
		f.Limit = n
		f.Paginated = true
	}

	if c.QueryParam("paginated") == "true" ||
		f.User != "" || f.Action != "" || f.Category != "" ||
		f.Resource != "" || f.Status != "" || f.ActorType != "" ||
		f.NodeID != "" || f.Search != "" {
		f.Paginated = true
	}

	if f.Limit == 0 {
		f.Limit = auditDefaultPageSize
	}
	return f, nil
}

func parseAuditTimestampParam(raw string, endOfDay bool) (time.Time, bool, error) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04",
		"2006-01-02T15:04",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), false, nil
		}
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		if endOfDay {
			t = t.Add(24*time.Hour - time.Nanosecond)
		}
		return t.UTC(), true, nil
	}
	return time.Time{}, false, errors.New("unrecognized timestamp")
}

func escapeAuditLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func applyAuditFilters(q *gorm.DB, f auditQueryFilters) *gorm.DB {
	if f.User != "" {
		q = q.Where("LOWER(username) = LOWER(?)", f.User)
	}
	if f.Action != "" {
		q = q.Where("LOWER(action) = LOWER(?)", f.Action)
	}
	if f.Category != "" {
		q = q.Where("LOWER(category) = LOWER(?)", f.Category)
	}
	if f.Status != "" {
		q = q.Where("LOWER(status) = LOWER(?)", f.Status)
	}
	if f.ActorType != "" {
		q = q.Where("LOWER(actor_type) = LOWER(?)", f.ActorType)
	}
	if f.NodeID != "" {
		q = q.Where("node_id = ?", f.NodeID)
	}
	if f.Resource != "" {
		like := "%" + escapeAuditLike(strings.ToLower(f.Resource)) + "%"
		q = q.Where(`LOWER(resource) LIKE ? ESCAPE '\'`, like)
	}
	if f.Search != "" {
		like := "%" + escapeAuditLike(strings.ToLower(f.Search)) + "%"
		q = q.Where(
			`(LOWER(username) LIKE ? ESCAPE '\' OR LOWER(action) LIKE ? ESCAPE '\' OR LOWER(resource) LIKE ? ESCAPE '\' OR LOWER(message) LIKE ? ESCAPE '\')`,
			like, like, like, like,
		)
	}
	if f.From != nil {
		q = q.Where("timestamp >= ?", *f.From)
	}
	if f.To != nil {
		q = q.Where("timestamp <= ?", *f.To)
	}
	return q
}

func auditRowMap(l db.AuditLog) map[string]interface{} {
	cat := l.Category
	if cat == "" {
		cat = auditCategoryForAction(l.Action, l.Resource)
	}
	actor := l.ActorType
	if actor == "" {
		actor = inferAuditActorType(int(l.UserID), l.Action, l.Message)
	}
	return map[string]interface{}{
		"id":         l.ID,
		"node_id":    l.NodeID,
		"user_id":    l.UserID,
		"username":   l.Username,
		"actor_type": actor,
		"ip":         l.IP,
		"request_id": l.RequestID,
		"category":   cat,
		"action":     l.Action,
		"resource":   l.Resource,
		"status":     l.Status,
		"message":    l.Message,
		"details":    l.Details,
		"prev_hash":  l.PrevHash,
		"hash":       l.Hash,
		"timestamp":  l.Timestamp,
	}
}

// handleGETAuditV2 serves GET /api/admin/audit. When called without any v2
// filter or cursor/limit parameters, it preserves the legacy array response so
// existing callers and tests remain compatible; otherwise it returns a cursor
// page {items, next_cursor, has_more}.
func handleGETAuditV2(c echo.Context) error {
	f, err := parseAuditQueryFilters(c)
	if err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}

	if !f.Paginated {
		query := db.GormDB.Model(&db.AuditLog{})
		from := c.QueryParam("from")
		to := c.QueryParam("to")
		if from != "" && to != "" {
			query = query.Where("timestamp BETWEEN ? AND ?", from, to)
		}
		var logs []db.AuditLog
		if err := query.Order("timestamp DESC, id DESC").Limit(1000).Find(&logs).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch audit logs"})
		}
		out := make([]map[string]interface{}, 0, len(logs))
		for _, l := range logs {
			out = append(out, auditRowMap(l))
		}
		return c.JSON(http.StatusOK, out)
	}

	query := applyAuditFilters(db.GormDB.Model(&db.AuditLog{}), f)
	if f.Cursor > 0 {
		query = query.Where("id < ?", f.Cursor)
	}

	var rows []db.AuditLog
	if err := query.Order("id DESC").Limit(f.Limit + 1).Find(&rows).Error; err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch audit logs"})
	}

	hasMore := len(rows) > f.Limit
	if hasMore {
		rows = rows[:f.Limit]
	}

	items := make([]map[string]interface{}, 0, len(rows))
	var nextCursor uint
	for _, r := range rows {
		items = append(items, auditRowMap(r))
		nextCursor = r.ID
	}
	if !hasMore {
		nextCursor = 0
	}

	return c.JSON(http.StatusOK, map[string]interface{}{
		"items":       items,
		"next_cursor": nextCursor,
		"has_more":    hasMore,
	})
}

// handleGETAuditVerify handles GET /api/admin/audit/verify (admin only).
func handleGETAuditVerify() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := requireAuditAdmin(c); !ok {
			return nil
		}
		res, err := verifyAuditChain()
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to verify audit chain"})
		}
		return c.JSON(http.StatusOK, res)
	}
}

// auditCSVSafeCell neutralizes spreadsheet formula injection by prefixing cells
// that begin with =, +, -, @, tab, or carriage return with a single quote.
func auditCSVSafeCell(s string) string {
	if s == "" {
		return ""
	}
	trimmed := strings.TrimLeft(s, " ")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@', '\t', '\r':
			return "'" + s
		}
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// handleGETAuditExport streams filtered audit records as CSV or JSON, bounded
// to at most auditMaxExportRows and audited as AUDIT_EXPORT.
func handleGETAuditExport() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := requireAuditAdmin(c)
		if !ok {
			return nil
		}

		format := strings.ToLower(strings.TrimSpace(c.QueryParam("format")))
		if format == "" {
			format = "csv"
		}
		if format != "csv" && format != "json" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "format must be csv or json"})
		}

		f, err := parseAuditQueryFilters(c)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}

		maxRows := auditDefaultExport
		if rawLimit := strings.TrimSpace(c.QueryParam("limit")); rawLimit != "" {
			n, convErr := strconv.Atoi(rawLimit)
			if convErr != nil || n < 1 {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "invalid limit"})
			}
			if n > auditMaxExportRows {
				n = auditMaxExportRows
			}
			maxRows = n
		}

		res := c.Response()
		if format == "csv" {
			res.Header().Set(echo.HeaderContentType, "text/csv; charset=utf-8")
			res.Header().Set(echo.HeaderContentDisposition, `attachment; filename="lighthouse-audit.csv"`)
		} else {
			res.Header().Set(echo.HeaderContentType, "application/json; charset=utf-8")
			res.Header().Set(echo.HeaderContentDisposition, `attachment; filename="lighthouse-audit.json"`)
		}
		res.Header().Set("Cache-Control", "no-store")
		res.WriteHeader(http.StatusOK)

		var csvWriter *csv.Writer
		if format == "csv" {
			csvWriter = csv.NewWriter(res)
			_ = csvWriter.Write([]string{
				"id", "timestamp", "node_id", "user_id", "username", "actor_type",
				"ip", "request_id", "category", "action", "resource", "status",
				"message", "details", "prev_hash", "hash",
			})
		} else {
			_, _ = res.Write([]byte("[\n"))
		}

		const batchSize = 500
		var cursorID uint
		exported := 0

		for exported < maxRows {
			take := batchSize
			if maxRows-exported < take {
				take = maxRows - exported
			}
			q := applyAuditFilters(db.GormDB.Model(&db.AuditLog{}), f)
			if cursorID > 0 {
				q = q.Where("id < ?", cursorID)
			}
			var batch []db.AuditLog
			if err := q.Order("id DESC").Limit(take).Find(&batch).Error; err != nil {
				break
			}
			if len(batch) == 0 {
				break
			}
			for _, row := range batch {
				cursorID = row.ID
				m := auditRowMap(row)
				if format == "csv" {
					_ = csvWriter.Write([]string{
						strconv.FormatUint(uint64(row.ID), 10),
						row.Timestamp.UTC().Format(time.RFC3339),
						auditCSVSafeCell(row.NodeID),
						strconv.FormatUint(uint64(row.UserID), 10),
						auditCSVSafeCell(row.Username),
						auditCSVSafeCell(fmt.Sprint(m["actor_type"])),
						auditCSVSafeCell(row.IP),
						auditCSVSafeCell(row.RequestID),
						auditCSVSafeCell(fmt.Sprint(m["category"])),
						auditCSVSafeCell(row.Action),
						auditCSVSafeCell(row.Resource),
						auditCSVSafeCell(row.Status),
						auditCSVSafeCell(row.Message),
						auditCSVSafeCell(row.Details),
						row.PrevHash,
						row.Hash,
					})
				} else {
					if exported > 0 {
						_, _ = res.Write([]byte(",\n"))
					}
					b, _ := json.Marshal(m)
					_, _ = res.Write(b)
				}
				exported++
			}
			if format == "csv" {
				csvWriter.Flush()
			}
			res.Flush()
			if len(batch) < take {
				break
			}
		}

		if format == "csv" {
			csvWriter.Flush()
		} else {
			_, _ = res.Write([]byte("\n]\n"))
		}
		res.Flush()

		logAuditCtx(c, admin.ID, admin.Username, auditActionAuditExport, "AuditLog", "Success",
			fmt.Sprintf("Exported %d audit record(s) as %s", exported, format))
		return nil
	}
}

// handleGETAuditSettings returns audit & shell recording settings without exposing
// secret forwarding credentials.
func handleGETAuditSettings() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := requireAuditAdmin(c); !ok {
			return nil
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"retention_days":       getAuditRetentionDays(),
			"shell_retention_days": getShellRetentionDays(),
			"shell_record_input":   GetFeatureSettingBool(settingShellRecordInput, false),
			"syslog_addr":          GetFeatureSetting(settingAuditSyslogAddr, ""),
			"webhook_url":          "",
			"has_webhook_url":      HasFeatureSecret(settingAuditWebhookURL),
			"categories":           auditAllCategories,
		})
	}
}

// handlePUTAuditSettings updates audit retention, forwarding, and shell recording settings.
func handlePUTAuditSettings() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := requireAuditAdmin(c)
		if !ok {
			return nil
		}
		var req struct {
			RetentionDays      *int    `json:"retention_days"`
			ShellRetentionDays *int    `json:"shell_retention_days"`
			ShellRecordInput   *bool   `json:"shell_record_input"`
			SyslogAddr         *string `json:"syslog_addr"`
			WebhookURL         string  `json:"webhook_url"`
			ClearWebhookURL    bool    `json:"clear_webhook_url"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid JSON payload"})
		}

		// Validate everything before persisting anything, so a rejected request
		// never leaves a partially applied configuration behind.
		if req.RetentionDays != nil && (*req.RetentionDays < 0 || *req.RetentionDays > 36500) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "retention_days must be between 0 and 36500"})
		}
		if req.ShellRetentionDays != nil && (*req.ShellRetentionDays < 0 || *req.ShellRetentionDays > 36500) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "shell_retention_days must be between 0 and 36500"})
		}
		if req.SyslogAddr != nil {
			if addr := strings.TrimSpace(*req.SyslogAddr); addr != "" {
				if _, _, err := validateAuditSyslogAddr(addr); err != nil {
					return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
				}
			}
		}
		webhookURL := strings.TrimSpace(req.WebhookURL)
		if !req.ClearWebhookURL && webhookURL != "" && webhookURL != legacyMask {
			if !auditSkipSSRFCheck && !isAuditAllowedWebhookURL(webhookURL) {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "webhook_url is not allowed (must be a public http/https URL)"})
			}
		}

		var changes []string
		if req.RetentionDays != nil {
			oldVal := getAuditRetentionDays()
			if err := SetFeatureSetting(settingAuditRetentionDays, strconv.Itoa(*req.RetentionDays)); err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to save audit retention"})
			}
			if oldVal != *req.RetentionDays {
				changes = append(changes, fmt.Sprintf("retention_days (%d -> %d)", oldVal, *req.RetentionDays))
			}
		}

		if req.ShellRetentionDays != nil {
			oldVal := getShellRetentionDays()
			if err := SetFeatureSetting(settingShellRetentionDays, strconv.Itoa(*req.ShellRetentionDays)); err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to save shell retention"})
			}
			if oldVal != *req.ShellRetentionDays {
				changes = append(changes, fmt.Sprintf("shell_retention_days (%d -> %d)", oldVal, *req.ShellRetentionDays))
			}
		}

		if req.ShellRecordInput != nil {
			oldVal := GetFeatureSettingBool(settingShellRecordInput, false)
			if err := SetFeatureSetting(settingShellRecordInput, strconv.FormatBool(*req.ShellRecordInput)); err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to save shell input recording setting"})
			}
			if oldVal != *req.ShellRecordInput {
				changes = append(changes, fmt.Sprintf("shell_record_input (%t -> %t)", oldVal, *req.ShellRecordInput))
			}
		}

		if req.SyslogAddr != nil {
			addr := strings.TrimSpace(*req.SyslogAddr)
			oldVal := GetFeatureSetting(settingAuditSyslogAddr, "")
			if addr == "" {
				_ = DeleteFeatureSetting(settingAuditSyslogAddr)
			} else if err := SetFeatureSetting(settingAuditSyslogAddr, addr); err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to save syslog address"})
			}
			if oldVal != addr {
				changes = append(changes, fmt.Sprintf("syslog_addr (%q -> %q)", oldVal, addr))
			}
		}

		if req.ClearWebhookURL {
			_ = DeleteFeatureSetting(settingAuditWebhookURL)
			changes = append(changes, "webhook_url (changed)")
		} else if webhookURL != "" && webhookURL != legacyMask {
			if err := SetFeatureSecret(settingAuditWebhookURL, webhookURL); err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to save webhook URL"})
			}
			changes = append(changes, "webhook_url (changed)")
		}

		msg := "Updated audit settings"
		if len(changes) > 0 {
			msg += ": " + strings.Join(changes, ", ")
		}
		logAuditCtx(c, admin.ID, admin.Username, auditActionAuditSettingsUpdate, "AuditSettings", "Success", msg)
		return c.JSON(http.StatusOK, map[string]interface{}{
			"retention_days":       getAuditRetentionDays(),
			"shell_retention_days": getShellRetentionDays(),
			"shell_record_input":   GetFeatureSettingBool(settingShellRecordInput, false),
			"syslog_addr":          GetFeatureSetting(settingAuditSyslogAddr, ""),
			"has_webhook_url":      HasFeatureSecret(settingAuditWebhookURL),
		})
	}
}
