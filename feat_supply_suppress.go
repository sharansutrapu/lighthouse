package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

const (
	supplyMaxSuppressionBody = 16 << 10
	supplyMaxVEXBody         = 1 << 20
	supplyMaxListed          = 500
	supplyDefaultVEXDays     = 90
	supplyIntelRefreshGap    = 5 * time.Minute
)

var supplyVulnIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$`)

type supplySuppressionRequest struct {
	VulnID        string     `json:"vuln_id"`
	Scope         string     `json:"scope"`
	Image         string     `json:"image"`
	TeamID        *uint      `json:"team_id"`
	Reason        string     `json:"reason"`
	Owner         string     `json:"owner"`
	ExpiresAt     *time.Time `json:"expires_at"`
	ExpiresInDays *int       `json:"expires_in_days"`
}

// supplyResolveExpiry turns the request's expiry into a time. An expiry is
// required and may be at most MaxSuppressionDays away: accepted risk is
// revisited, never forgotten.
func supplyResolveExpiry(req supplySuppressionRequest, now time.Time) (time.Time, string) {
	var expires time.Time
	switch {
	case req.ExpiresAt != nil:
		expires = req.ExpiresAt.UTC()
	case req.ExpiresInDays != nil:
		if *req.ExpiresInDays < 1 || *req.ExpiresInDays > scanner.MaxSuppressionDays {
			return time.Time{}, fmt.Sprintf("expires_in_days must be between 1 and %d", scanner.MaxSuppressionDays)
		}
		expires = now.Add(time.Duration(*req.ExpiresInDays) * 24 * time.Hour)
	default:
		return time.Time{}, "an expiry is required (expires_at or expires_in_days)"
	}
	if !expires.After(now) {
		return time.Time{}, "the expiry must be in the future"
	}
	if expires.After(now.Add(time.Duration(scanner.MaxSuppressionDays)*24*time.Hour + time.Minute)) {
		return time.Time{}, fmt.Sprintf("a suppression may last at most %d days", scanner.MaxSuppressionDays)
	}
	return expires, ""
}

func supplyValidReason(reason string) (string, string) {
	reason = supplyTidy(reason)
	switch {
	case len(reason) < 3:
		return "", "a reason is required"
	case len(reason) > 500:
		return "", "the reason may be at most 500 characters"
	}
	return reason, ""
}

type supplySuppressionView struct {
	scanner.VulnSuppression
	Expired bool `json:"expired"`
	CanEdit bool `json:"can_edit"`
}

// supplySuppressionAccess reports whether the caller may see a suppression
// (visible) and whether they may change it (allowed). Something the caller
// cannot see is treated as nonexistent.
func supplySuppressionAccess(c echo.Context, cli *client.Client, claims *UserClaims, s scanner.VulnSuppression) (visible, allowed bool) {
	if claims.IsAdmin {
		return true, true
	}
	if s.Scope != scanner.ScopeImage {
		return false, false
	}
	if !imageVisibleToUser(c.Request().Context(), cli, claims, s.Image) {
		return false, false
	}
	return true, claims.CanRunScans
}

// handleSupplyListSuppressions lists suppressions: administrators see all of
// them; everyone else sees the global ones, their team's, and those for images
// they can see.
func handleSupplyListSuppressions(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := supplyClaims(c)
		if !ok {
			return nil
		}
		includeExpired := supplyQueryFlag(c, "include_expired")
		q := db.GormDB.Model(&scanner.VulnSuppression{}).Order("expires_at desc, id desc").Limit(supplyMaxListed)
		if v := strings.TrimSpace(c.QueryParam("vuln_id")); v != "" {
			q = q.Where("vuln_id = ?", strings.ToUpper(v))
		}
		var rows []scanner.VulnSuppression
		if err := q.Find(&rows).Error; err != nil {
			return supplyError(c, http.StatusInternalServerError, "Failed to load suppressions")
		}

		now := time.Now()
		team := supplyTeamID(claims.ID)
		refs, all := supplyVisibleImages(c.Request().Context(), cli, claims)
		views := make([]supplySuppressionView, 0, len(rows))
		for _, r := range rows {
			if !all {
				switch r.Scope {
				case scanner.ScopeImage:
					if !refs[r.Image] {
						continue
					}
				case scanner.ScopeTeam:
					if team == 0 || r.TeamID == nil || *r.TeamID != team {
						continue
					}
				}
			}
			expired := !r.ExpiresAt.After(now)
			if expired && !includeExpired {
				continue
			}
			canEdit := all || (claims.CanRunScans && r.Scope == scanner.ScopeImage)
			views = append(views, supplySuppressionView{VulnSuppression: r, Expired: expired, CanEdit: canEdit})
		}
		return c.JSON(http.StatusOK, map[string]interface{}{
			"suppressions": views,
			"max_days":     scanner.MaxSuppressionDays,
			"can_create":   claims.IsAdmin || claims.CanRunScans,
			"can_global":   claims.IsAdmin,
		})
	}
}

func supplyDecodeBody(c echo.Context, limit int64, v interface{}) error {
	c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, limit)
	return c.Bind(v)
}

// supplyActiveDuplicate reports whether an unexpired suppression already exists
// for the same vulnerability and target.
func supplyActiveDuplicate(vulnID, scope, image string, teamID *uint, now time.Time) bool {
	var rows []scanner.VulnSuppression
	if err := db.GormDB.Where("vuln_id = ? AND scope = ?", vulnID, scope).Find(&rows).Error; err != nil {
		return false
	}
	for _, r := range rows {
		if !r.ExpiresAt.After(now) || r.Image != image {
			continue
		}
		if scope == scanner.ScopeTeam && (r.TeamID == nil || teamID == nil || *r.TeamID != *teamID) {
			continue
		}
		return true
	}
	return false
}

// handleSupplyCreateSuppression creates a suppression. Administrators may create
// any scope; a user who may run scans only image-scoped ones, for images their
// visible containers use. A reason and an expiry (at most a year) are required.
func handleSupplyCreateSuppression(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := supplyClaims(c)
		if !ok {
			return nil
		}
		if !claims.IsAdmin && !claims.CanRunScans {
			return supplyError(c, http.StatusForbidden, "Access Denied")
		}
		var req supplySuppressionRequest
		if err := supplyDecodeBody(c, supplyMaxSuppressionBody, &req); err != nil {
			return supplyError(c, http.StatusBadRequest, "Invalid request")
		}

		vulnID := strings.ToUpper(strings.TrimSpace(req.VulnID))
		if !supplyVulnIDRe.MatchString(vulnID) {
			return supplyError(c, http.StatusBadRequest, "vuln_id must be a vulnerability identifier such as CVE-2024-1234")
		}
		scope := strings.ToLower(strings.TrimSpace(req.Scope))
		if scope == "" {
			scope = scanner.ScopeImage
		}
		if scope != scanner.ScopeGlobal && scope != scanner.ScopeImage && scope != scanner.ScopeTeam {
			return supplyError(c, http.StatusBadRequest, "scope must be global, image or team")
		}
		if scope != scanner.ScopeImage && !claims.IsAdmin {
			return supplyError(c, http.StatusForbidden, "Only an administrator can create a "+scope+" suppression")
		}

		sup := scanner.VulnSuppression{VulnID: vulnID, Scope: scope, CreatedBy: claims.Username, CreatedByID: uint(claims.ID)}
		switch scope {
		case scanner.ScopeImage:
			image := strings.TrimSpace(req.Image)
			if image == "" || len(image) > 512 || scanner.ValidateImageName(image) != nil {
				return supplyError(c, http.StatusBadRequest, "image must be a valid image reference")
			}
			if !supplyCanManage(c.Request().Context(), cli, claims, scope, image) {
				return supplyError(c, http.StatusNotFound, "Image not found")
			}
			sup.Image = scanner.CanonicalRef(image)
		case scanner.ScopeTeam:
			if req.TeamID == nil {
				return supplyError(c, http.StatusBadRequest, "team_id is required for a team suppression")
			}
			var n int64
			if err := db.GormDB.Model(&db.Team{}).Where("id = ?", *req.TeamID).Count(&n).Error; err != nil || n == 0 {
				return supplyError(c, http.StatusBadRequest, "Unknown team")
			}
			sup.TeamID = req.TeamID
		}

		reason, msg := supplyValidReason(req.Reason)
		if msg != "" {
			return supplyError(c, http.StatusBadRequest, msg)
		}
		now := time.Now()
		expires, msg := supplyResolveExpiry(req, now)
		if msg != "" {
			return supplyError(c, http.StatusBadRequest, msg)
		}
		owner := supplyTidy(req.Owner)
		if owner == "" {
			owner = claims.Username
		}
		if len(owner) > 100 {
			return supplyError(c, http.StatusBadRequest, "the owner may be at most 100 characters")
		}
		sup.Reason, sup.Owner, sup.ExpiresAt = reason, owner, expires.UTC()

		if supplyActiveDuplicate(vulnID, scope, sup.Image, sup.TeamID, now) {
			return supplyError(c, http.StatusConflict, "An active suppression for this vulnerability and target already exists")
		}
		if err := db.GormDB.Create(&sup).Error; err != nil {
			return supplyError(c, http.StatusInternalServerError, "Failed to save the suppression")
		}
		logAudit(claims.ID, claims.Username, "SUPPRESS_VULN", "Vuln:"+vulnID, "Success",
			fmt.Sprintf("scope=%s image=%q expires=%s reason=%q", scope, sup.Image, sup.ExpiresAt.Format(time.RFC3339), reason))
		supplyReevaluate(c.Request().Context(), cli)
		return c.JSON(http.StatusCreated, supplySuppressionView{VulnSuppression: sup, CanEdit: true})
	}
}

func supplyLoadSuppression(c echo.Context) (*scanner.VulnSuppression, bool) {
	id, ok := parseUintParam(c.Param("id"))
	if !ok {
		_ = supplyError(c, http.StatusBadRequest, "Invalid suppression id")
		return nil, false
	}
	var s scanner.VulnSuppression
	if err := db.GormDB.Where("id = ?", id).First(&s).Error; err != nil {
		_ = supplyError(c, http.StatusNotFound, "Suppression not found")
		return nil, false
	}
	return &s, true
}

// handleSupplyUpdateSuppression changes a suppression's reason, owner or expiry.
// What it applies to (vulnerability, scope, image) cannot change: remove it and
// create another instead.
func handleSupplyUpdateSuppression(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := supplyClaims(c)
		if !ok {
			return nil
		}
		s, ok := supplyLoadSuppression(c)
		if !ok {
			return nil
		}
		visible, allowed := supplySuppressionAccess(c, cli, claims, *s)
		if !visible {
			return supplyError(c, http.StatusNotFound, "Suppression not found")
		}
		if !allowed {
			return supplyError(c, http.StatusForbidden, "Access Denied")
		}
		var req supplySuppressionRequest
		if err := supplyDecodeBody(c, supplyMaxSuppressionBody, &req); err != nil {
			return supplyError(c, http.StatusBadRequest, "Invalid request")
		}
		now := time.Now()
		if strings.TrimSpace(req.Reason) != "" {
			reason, msg := supplyValidReason(req.Reason)
			if msg != "" {
				return supplyError(c, http.StatusBadRequest, msg)
			}
			s.Reason = reason
		}
		if owner := supplyTidy(req.Owner); owner != "" {
			if len(owner) > 100 {
				return supplyError(c, http.StatusBadRequest, "the owner may be at most 100 characters")
			}
			s.Owner = owner
		}
		if req.ExpiresAt != nil || req.ExpiresInDays != nil {
			expires, msg := supplyResolveExpiry(req, now)
			if msg != "" {
				return supplyError(c, http.StatusBadRequest, msg)
			}
			s.ExpiresAt = expires.UTC()
		}
		if err := db.GormDB.Save(s).Error; err != nil {
			return supplyError(c, http.StatusInternalServerError, "Failed to save the suppression")
		}
		logAudit(claims.ID, claims.Username, "UPDATE_SUPPRESSION", "Vuln:"+s.VulnID, "Success",
			fmt.Sprintf("id=%d scope=%s expires=%s", s.ID, s.Scope, s.ExpiresAt.Format(time.RFC3339)))
		supplyReevaluate(c.Request().Context(), cli)
		return c.JSON(http.StatusOK, supplySuppressionView{VulnSuppression: *s, Expired: !s.ExpiresAt.After(now), CanEdit: true})
	}
}

// handleSupplyDeleteSuppression removes a suppression, so the finding shows again.
func handleSupplyDeleteSuppression(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := supplyClaims(c)
		if !ok {
			return nil
		}
		s, ok := supplyLoadSuppression(c)
		if !ok {
			return nil
		}
		visible, allowed := supplySuppressionAccess(c, cli, claims, *s)
		if !visible {
			return supplyError(c, http.StatusNotFound, "Suppression not found")
		}
		if !allowed {
			return supplyError(c, http.StatusForbidden, "Access Denied")
		}
		if err := db.GormDB.Where("id = ?", s.ID).Delete(&scanner.VulnSuppression{}).Error; err != nil {
			return supplyError(c, http.StatusInternalServerError, "Failed to remove the suppression")
		}
		logAudit(claims.ID, claims.Username, "REMOVE_SUPPRESSION", "Vuln:"+s.VulnID, "Success",
			fmt.Sprintf("id=%d scope=%s image=%q", s.ID, s.Scope, s.Image))
		supplyReevaluate(c.Request().Context(), cli)
		return c.NoContent(http.StatusNoContent)
	}
}

// handleSupplyExportVEX exports the active suppressions as an OpenVEX document.
func handleSupplyExportVEX() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := supplyRequireAdmin(c); !ok {
			return nil
		}
		var rows []scanner.VulnSuppression
		if err := db.GormDB.Order("id").Limit(5000).Find(&rows).Error; err != nil {
			return supplyError(c, http.StatusInternalServerError, "Failed to load suppressions")
		}
		now := time.Now()
		active := rows[:0]
		for _, r := range rows {
			if r.ExpiresAt.After(now) {
				active = append(active, r)
			}
		}
		doc := scanner.BuildOpenVEX(active, "LightHouse", now)
		c.Response().Header().Set(echo.HeaderContentDisposition, `attachment; filename="lighthouse.openvex.json"`)
		return c.JSON(http.StatusOK, doc)
	}
}

type supplyVEXSkip struct {
	Vuln   string `json:"vuln"`
	Reason string `json:"reason"`
}

// supplyVEXVulnID extracts a vulnerability identifier from a statement,
// accepting a bare ID or an advisory URL that ends in one.
func supplyVEXVulnID(s scanner.VEXStatement) string {
	id := s.VEXVulnID()
	if u, err := url.Parse(id); err == nil && u.Scheme != "" {
		id = path.Base(u.Path)
	}
	id = strings.ToUpper(id)
	if supplyVulnIDRe.MatchString(id) {
		return id
	}
	return ""
}

// handleSupplyImportVEX imports an OpenVEX document: every not_affected or fixed
// statement becomes an image-scoped suppression for each image product that
// resolves, expiring after ?expires_in_days (default 90, at most 365).
func handleSupplyImportVEX(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := supplyRequireAdmin(c)
		if !ok {
			return nil
		}
		days := supplyBoundedInt(c.QueryParam("expires_in_days"), 1, scanner.MaxSuppressionDays, supplyDefaultVEXDays)
		body, err := io.ReadAll(http.MaxBytesReader(c.Response(), c.Request().Body, supplyMaxVEXBody))
		if err != nil {
			return supplyError(c, http.StatusRequestEntityTooLarge, "The document is too large")
		}
		doc, err := scanner.ParseOpenVEX(body)
		if err != nil {
			return supplyError(c, http.StatusBadRequest, err.Error())
		}

		now := time.Now()
		expires := now.Add(time.Duration(days) * 24 * time.Hour)
		owner := supplyTruncate(supplyTidy(doc.Author), 100)
		created := 0
		skipped := []supplyVEXSkip{}
		skip := func(vuln, reason string) {
			if len(skipped) < 100 {
				skipped = append(skipped, supplyVEXSkip{Vuln: supplyTruncate(vuln, 80), Reason: reason})
			}
		}
		for _, st := range doc.Statements {
			id := supplyVEXVulnID(st)
			if id == "" {
				skip(st.VEXVulnID(), "not a vulnerability identifier")
				continue
			}
			if !st.SuppressesVulnerability() {
				skip(id, "status "+st.Status+" does not suppress")
				continue
			}
			reason := supplyTidy(st.ImpactStatement)
			if reason == "" {
				reason = supplyTidy(strings.ReplaceAll(st.Justification, "_", " "))
			}
			if reason == "" {
				reason = "Imported from an OpenVEX document"
			}
			reason = supplyTruncate(reason, 500)
			matched := false
			for _, p := range st.Products {
				ref, ok := scanner.ImageRefFromProduct(p.ID)
				if !ok {
					continue
				}
				matched = true
				if supplyActiveDuplicate(id, scanner.ScopeImage, ref, nil, now) {
					skip(id, "already suppressed for "+ref)
					continue
				}
				sup := scanner.VulnSuppression{
					VulnID: id, Scope: scanner.ScopeImage, Image: ref, Reason: reason, Owner: owner,
					ExpiresAt: expires.UTC(), CreatedBy: claims.Username, CreatedByID: uint(claims.ID),
				}
				if err := db.GormDB.Create(&sup).Error; err != nil {
					skip(id, "could not be saved")
					continue
				}
				created++
			}
			if !matched {
				skip(id, "no product is a container image")
			}
		}
		logAudit(claims.ID, claims.Username, "VEX_IMPORT", "VEX", "Success",
			fmt.Sprintf("created=%d skipped=%d expires_in_days=%d", created, len(skipped), days))
		supplyReevaluate(c.Request().Context(), cli)
		return c.JSON(http.StatusOK, map[string]interface{}{"created": created, "skipped": skipped, "expires_at": expires.UTC()})
	}
}

// handleSupplyIntel reports what exploit intelligence is cached and how fresh it is.
func handleSupplyIntel() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := supplyClaims(c)
		if !ok {
			return nil
		}
		st, err := scanner.CurrentIntelState()
		if err != nil {
			return supplyError(c, http.StatusInternalServerError, "Failed to read the intel state")
		}
		if !claims.IsAdmin {
			st.LastError = "" // the error text can name an internal mirror
		}
		return c.JSON(http.StatusOK, st)
	}
}

var (
	supplyIntelRefreshMu       sync.Mutex
	supplyLastManualIntel      time.Time
	errSupplyRefreshedRecently = errors.New("refreshed recently")
)

// supplyClaimIntelRefresh enforces the minimum gap between manual refreshes.
func supplyClaimIntelRefresh(now time.Time) error {
	supplyIntelRefreshMu.Lock()
	defer supplyIntelRefreshMu.Unlock()
	if now.Sub(supplyLastManualIntel) < supplyIntelRefreshGap {
		return errSupplyRefreshedRecently
	}
	supplyLastManualIntel = now
	return nil
}

// handleSupplyRefreshIntel downloads the EPSS and KEV feeds now. Administrators
// only, and at most once every few minutes.
func handleSupplyRefreshIntel(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := supplyRequireAdmin(c)
		if !ok {
			return nil
		}
		if err := supplyClaimIntelRefresh(time.Now()); err != nil {
			c.Response().Header().Set("Retry-After", fmt.Sprint(int(supplyIntelRefreshGap.Seconds())))
			return supplyError(c, http.StatusTooManyRequests, "The feeds were refreshed moments ago")
		}
		ctx, cancel := context.WithTimeout(c.Request().Context(), 3*time.Minute)
		defer cancel()
		res := scanner.RefreshIntelFunc(ctx)
		logAudit(claims.ID, claims.Username, "REFRESH_INTEL", "EPSS/KEV", "Success",
			fmt.Sprintf("epss_ok=%t kev_ok=%t", res.EPSS.OK, res.KEV.OK))
		supplyReevaluate(c.Request().Context(), cli)
		return c.JSON(http.StatusOK, res)
	}
}
