package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

const (
	logsMaxViewNameLen    = 120
	logsMaxViewContainers = 25
)

// LogView stores a saved log filter/search configuration that can be loaded or
// shared via URL (/logs?view=<id>).
type LogView struct {
	ID             uint      `gorm:"primaryKey" json:"id"`
	OwnerUserID    uint      `gorm:"index;not null" json:"owner_user_id"`
	Name           string    `gorm:"size:120;not null" json:"name"`
	ContainersJSON string    `gorm:"type:text;not null" json:"containers_json"`
	Query          string    `gorm:"size:512" json:"query"`
	Regex          bool      `json:"regex"`
	CaseSensitive  bool      `json:"case_sensitive"`
	WholeWord      bool      `json:"whole_word"`
	Level          string    `gorm:"size:16" json:"level"`
	Shared         bool      `gorm:"index" json:"shared"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type logsViewDTO struct {
	ID            uint      `json:"id"`
	OwnerUserID   uint      `json:"owner_user_id"`
	Name          string    `json:"name"`
	Containers    []string  `json:"containers"`
	Query         string    `json:"query"`
	Regex         bool      `json:"regex"`
	CaseSensitive bool      `json:"case_sensitive"`
	WholeWord     bool      `json:"whole_word"`
	Level         string    `json:"level"`
	Shared        bool      `json:"shared"`
	URL           string    `json:"url"`
	InlineURL     string    `json:"inline_url"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type logsViewRequest struct {
	Name          string   `json:"name"`
	Containers    []string `json:"containers"`
	Query         string   `json:"query"`
	Regex         bool     `json:"regex"`
	CaseSensitive bool     `json:"case_sensitive"`
	WholeWord     bool     `json:"whole_word"`
	Level         string   `json:"level"`
	Shared        bool     `json:"shared"`
}

func logsViewToDTO(v LogView) logsViewDTO {
	var containers []string
	_ = json.Unmarshal([]byte(v.ContainersJSON), &containers)
	if containers == nil {
		containers = []string{}
	}
	return logsViewDTO{
		ID:            v.ID,
		OwnerUserID:   v.OwnerUserID,
		Name:          v.Name,
		Containers:    containers,
		Query:         v.Query,
		Regex:         v.Regex,
		CaseSensitive: v.CaseSensitive,
		WholeWord:     v.WholeWord,
		Level:         v.Level,
		Shared:        v.Shared,
		URL:           fmt.Sprintf("/logs?view=%d", v.ID),
		InlineURL:     logsBuildInlineViewURL(containers, v.Query, v.Regex, v.CaseSensitive, v.WholeWord, v.Level),
		CreatedAt:     v.CreatedAt,
		UpdatedAt:     v.UpdatedAt,
	}
}

func logsBuildInlineViewURL(containers []string, query string, regex, caseSens, wholeWord bool, level string) string {
	q := url.Values{}
	if len(containers) > 0 {
		q.Set("c", strings.Join(containers, ","))
	}
	if query != "" {
		q.Set("q", query)
	}
	if regex {
		q.Set("regex", "1")
	}
	if caseSens {
		q.Set("case", "1")
	}
	if wholeWord {
		q.Set("word", "1")
	}
	if level != "" {
		q.Set("level", level)
	}
	encoded := q.Encode()
	if encoded == "" {
		return "/logs"
	}
	return "/logs?" + encoded
}

func logsSanitizeContainers(in []string) ([]string, error) {
	if len(in) > logsMaxViewContainers {
		return nil, fmt.Errorf("at most %d containers allowed per view", logsMaxViewContainers)
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if len(c) > 128 {
			return nil, fmt.Errorf("container identifier too long")
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	return out, nil
}

// logsVisibleSet lazily collects the container identifiers visible to claims once
// per request so listing many saved views costs a single Docker query.
func logsVisibleSet(ctx context.Context, cli *client.Client, claims *UserClaims) func() (map[string]struct{}, bool) {
	var (
		done   bool
		visMap map[string]struct{}
		ok     bool
	)
	return func() (map[string]struct{}, bool) {
		if done {
			return visMap, ok
		}
		done = true
		all, _, err := collectContainers(ctx, cli)
		if err != nil {
			return nil, false
		}
		vis := visibleContainers(claims, all)
		visMap = make(map[string]struct{}, len(vis)*3)
		for _, c := range vis {
			visMap[c.ID] = struct{}{}
			visMap[c.Name] = struct{}{}
			if len(c.ID) >= 12 {
				visMap[c.ID[:12]] = struct{}{}
			}
		}
		ok = true
		return visMap, ok
	}
}

func logsUserCanSeeAllViewContainers(claims *UserClaims, v LogView, visible func() (map[string]struct{}, bool)) bool {
	if claims == nil {
		return false
	}
	if v.OwnerUserID == uint(claims.ID) {
		return true
	}
	if !v.Shared {
		return false
	}
	var containers []string
	if err := json.Unmarshal([]byte(v.ContainersJSON), &containers); err != nil {
		return false
	}
	if len(containers) == 0 {
		return true
	}
	visMap, ok := visible()
	if !ok {
		return false
	}
	for _, want := range containers {
		if _, ok := visMap[want]; !ok {
			return false
		}
	}
	return true
}

func handleGETLogsViews(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		var views []LogView
		if err := db.GormDB.Where("owner_user_id = ? OR shared = ?", claims.ID, true).Order("updated_at desc").Limit(200).Find(&views).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to load saved views")
		}
		out := make([]logsViewDTO, 0, len(views))
		visible := logsVisibleSet(c.Request().Context(), cli, claims)
		for _, v := range views {
			if logsUserCanSeeAllViewContainers(claims, v, visible) {
				out = append(out, logsViewToDTO(v))
			}
		}
		return c.JSON(http.StatusOK, out)
	}
}

func handleGETLogsViewByID(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return jsonError(c, http.StatusBadRequest, "Invalid view ID")
		}
		var v LogView
		if err := db.GormDB.First(&v, id).Error; err != nil {
			return jsonError(c, http.StatusNotFound, "Log view not found")
		}
		if !logsUserCanSeeAllViewContainers(claims, v, logsVisibleSet(c.Request().Context(), cli, claims)) {
			return jsonError(c, http.StatusNotFound, "Log view not found")
		}
		return c.JSON(http.StatusOK, logsViewToDTO(v))
	}
}

func handlePOSTLogsViews() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		var req logsViewRequest
		if !decodeStrictJSON(c, &req, 32<<10) {
			return nil
		}
		name := strings.TrimSpace(req.Name)
		if name == "" || len(name) > logsMaxViewNameLen {
			return jsonError(c, http.StatusBadRequest, "View name must be 1-120 characters")
		}
		if len(req.Query) > logsMaxSearchQueryLen {
			return jsonError(c, http.StatusBadRequest, "Query exceeds maximum length")
		}
		if req.Regex && req.Query != "" {
			if _, err := logsCompileMatcher(req.Query, true, req.CaseSensitive, req.WholeWord); err != nil {
				return jsonError(c, http.StatusBadRequest, err.Error())
			}
		}
		containers, err := logsSanitizeContainers(req.Containers)
		if err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		cJSON, _ := json.Marshal(containers)
		v := LogView{
			OwnerUserID:    uint(claims.ID),
			Name:           name,
			ContainersJSON: string(cJSON),
			Query:          req.Query,
			Regex:          req.Regex,
			CaseSensitive:  req.CaseSensitive,
			WholeWord:      req.WholeWord,
			Level:          logsNormalizeLevel(req.Level),
			Shared:         req.Shared,
		}
		if err := db.GormDB.Create(&v).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to save log view")
		}
		logAudit(claims.ID, claims.Username, "LOG_VIEW_CREATE", strconv.FormatUint(uint64(v.ID), 10), "Success", "Created log view "+v.Name)
		return c.JSON(http.StatusCreated, logsViewToDTO(v))
	}
}

func handlePUTLogsViewByID() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return jsonError(c, http.StatusBadRequest, "Invalid view ID")
		}
		var v LogView
		if err := db.GormDB.First(&v, id).Error; err != nil {
			return jsonError(c, http.StatusNotFound, "Log view not found")
		}
		if v.OwnerUserID != uint(claims.ID) && !claims.IsAdmin {
			return jsonError(c, http.StatusForbidden, "Only the view owner or an admin can update this view")
		}
		var req logsViewRequest
		if !decodeStrictJSON(c, &req, 32<<10) {
			return nil
		}
		name := strings.TrimSpace(req.Name)
		if name == "" || len(name) > logsMaxViewNameLen {
			return jsonError(c, http.StatusBadRequest, "View name must be 1-120 characters")
		}
		if len(req.Query) > logsMaxSearchQueryLen {
			return jsonError(c, http.StatusBadRequest, "Query exceeds maximum length")
		}
		if req.Regex && req.Query != "" {
			if _, err := logsCompileMatcher(req.Query, true, req.CaseSensitive, req.WholeWord); err != nil {
				return jsonError(c, http.StatusBadRequest, err.Error())
			}
		}
		containers, err := logsSanitizeContainers(req.Containers)
		if err != nil {
			return jsonError(c, http.StatusBadRequest, err.Error())
		}
		cJSON, _ := json.Marshal(containers)

		v.Name = name
		v.ContainersJSON = string(cJSON)
		v.Query = req.Query
		v.Regex = req.Regex
		v.CaseSensitive = req.CaseSensitive
		v.WholeWord = req.WholeWord
		v.Level = logsNormalizeLevel(req.Level)
		v.Shared = req.Shared

		if err := db.GormDB.Save(&v).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to update log view")
		}
		logAudit(claims.ID, claims.Username, "LOG_VIEW_UPDATE", strconv.FormatUint(uint64(v.ID), 10), "Success", "Updated log view "+v.Name)
		return c.JSON(http.StatusOK, logsViewToDTO(v))
	}
}

func handleDELETELogsViewByID() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return jsonError(c, http.StatusBadRequest, "Invalid view ID")
		}
		var v LogView
		if err := db.GormDB.First(&v, id).Error; err != nil {
			return jsonError(c, http.StatusNotFound, "Log view not found")
		}
		if v.OwnerUserID != uint(claims.ID) && !claims.IsAdmin {
			return jsonError(c, http.StatusForbidden, "Only the view owner or an admin can delete this view")
		}
		if err := db.GormDB.Delete(&v).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to delete log view")
		}
		logAudit(claims.ID, claims.Username, "LOG_VIEW_DELETE", strconv.FormatUint(uint64(id), 10), "Success", "Deleted log view "+v.Name)
		return c.JSON(http.StatusOK, map[string]string{"status": "deleted"})
	}
}
