package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureRoutes(registerSupplyRoutes)
}

func registerSupplyRoutes(r *echo.Group, cli *client.Client) {
	setSupplyCLI(cli)
	r.GET("/scans/history", handleSupplyHistory(cli))
	r.GET("/scans/diff", handleSupplyDiff(cli))
	r.GET("/scans/report", handleSupplyReport(cli))
	r.GET("/scans/suppressions", handleSupplyListSuppressions(cli))
	r.POST("/scans/suppressions", handleSupplyCreateSuppression(cli))
	r.PUT("/scans/suppressions/:id", handleSupplyUpdateSuppression(cli))
	r.DELETE("/scans/suppressions/:id", handleSupplyDeleteSuppression(cli))
	r.GET("/scans/vex", handleSupplyExportVEX())
	r.POST("/scans/vex", handleSupplyImportVEX(cli))
	r.GET("/scans/intel", handleSupplyIntel())
	r.POST("/scans/intel/refresh", handleSupplyRefreshIntel(cli))
	r.GET("/sbom/search", handleSupplySBOMSearch(cli))
	r.GET("/sbom/image", handleSupplySBOMImage(cli))
}

// supplyFinding is a finding with the data used to prioritise it.
type supplyFinding struct {
	scanner.Finding
	FixAvailable bool     `json:"fix_available"`
	EPSS         *float64 `json:"epss"`
	Percentile   *float64 `json:"epss_percentile"`
	KEV          bool     `json:"kev"`
	Priority     int      `json:"priority"`
	PriorityBand string   `json:"priority_band"`
}

func supplyEnrich(f scanner.Finding, intel map[string]scanner.Intel) supplyFinding {
	sf := supplyFinding{Finding: f, FixAvailable: f.FixAvailable()}
	in, known := intel[strings.ToUpper(f.VulnerabilityID)]
	if known {
		epss, pct := in.EPSS, in.Percentile
		sf.EPSS, sf.Percentile, sf.KEV = &epss, &pct, in.KEV
	}
	sf.Priority = scanner.Priority(f.Severity, sf.KEV, in.EPSS, sf.FixAvailable)
	sf.PriorityBand = scanner.PriorityBand(sf.Priority)
	return sf
}

func supplyEnrichAll(fs []scanner.Finding, intel map[string]scanner.Intel) []supplyFinding {
	out := make([]supplyFinding, 0, len(fs))
	for _, f := range fs {
		out = append(out, supplyEnrich(f, intel))
	}
	return out
}

// supplyIntelFor loads the cached EPSS/KEV data for every CVE in the findings.
// Missing intel is not an error: scoring then just lacks that input.
func supplyIntelFor(lists ...[]scanner.Finding) map[string]scanner.Intel {
	var all []scanner.Finding
	for _, l := range lists {
		all = append(all, l...)
	}
	intel, err := scanner.LoadIntel(scanner.CVEsOf(all))
	if err != nil {
		return nil
	}
	return intel
}

// ─── GET /api/images/scans (decoration) ─────────────────────────────────────

// supplyScanRowView is a stored scan in the shape GET /api/images/scans has
// always returned, with what the supply-chain features add.
type supplyScanRowView struct {
	db.ImageScanResult
	SuppressedCount int                         `json:"suppressed_count"`
	Suppressed      []scanner.SuppressedFinding `json:"suppressed,omitempty"`
	Counts          *scanner.Counts             `json:"counts,omitempty"`
}

// supplyScanView presents the stored result to the caller: findings hidden by
// an active suppression are removed (and listed under "suppressed" with their
// reasons), unless ?include_suppressed=1 asks for them to be kept and flagged;
// ?fixable=1 keeps only findings with a fix; ?enrich=1 adds epss, kev,
// fix_available and priority to every finding. An unreadable stored result is
// returned as it is.
func supplyScanView(c echo.Context, claims *UserClaims, row db.ImageScanResult) interface{} {
	opts := scanner.ViewOptions{
		Image:             row.Image,
		TeamID:            supplyTeamID(claims.ID),
		IncludeSuppressed: supplyQueryFlag(c, "include_suppressed"),
		FixableOnly:       supplyQueryFlag(c, "fixable"),
		Enrich:            supplyQueryFlag(c, "enrich"),
	}
	if set, err := scanner.LoadSuppressions(time.Now()); err == nil {
		opts.Suppressions = set
	}
	if opts.Enrich {
		if rep, err := scanner.ParseReport(row.Result); err == nil {
			opts.Intel = supplyIntelFor(rep.Findings)
		}
	}
	view, err := scanner.BuildView(row.Result, opts)
	if err != nil {
		return row
	}
	row.Result = view.Result
	out := supplyScanRowView{ImageScanResult: row, SuppressedCount: len(view.Suppressed)}
	if !opts.IncludeSuppressed {
		out.Suppressed = view.Suppressed
	}
	if view.Counted {
		counts := view.Counts
		out.Counts = &counts
	}
	return out
}

// ─── GET /api/scans/history ─────────────────────────────────────────────────

type supplyHistoryItem struct {
	ID              int            `json:"id"`
	Image           string         `json:"image"`
	ImageDigest     string         `json:"image_digest,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	DBUpdatedAt     *time.Time     `json:"db_updated_at,omitempty"`
	Status          string         `json:"status"`
	Error           string         `json:"error,omitempty"`
	Counts          scanner.Counts `json:"counts"`
	SuppressedCount int            `json:"suppressed_count"`
}

// handleSupplyHistory lists the stored scans of an image, newest first, with
// the findings counted after the caller's suppressions. An image the caller
// cannot see looks exactly like one that was never scanned.
func handleSupplyHistory(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := supplyClaims(c)
		if !ok {
			return nil
		}
		image, ok := supplyImageParam(c)
		if !ok {
			return nil
		}
		limit := supplyBoundedInt(c.QueryParam("limit"), 1, 30, 10)

		resp := map[string]interface{}{"image": image, "scans": []supplyHistoryItem{}}
		if !imageVisibleToUser(c.Request().Context(), cli, claims, image) {
			return c.JSON(http.StatusOK, resp)
		}
		rows, err := scanner.ScanHistory(image, limit)
		if err != nil {
			return supplyError(c, http.StatusInternalServerError, "Failed to load scan history")
		}
		opts := scanner.ViewOptions{TeamID: supplyTeamID(claims.ID), Count: true}
		if set, err := scanner.LoadSuppressions(time.Now()); err == nil {
			opts.Suppressions = set
		}

		items := make([]supplyHistoryItem, 0, len(rows))
		for _, r := range rows {
			full, err := scanner.ScanByID(uint(r.ID))
			if err != nil {
				continue
			}
			item := supplyHistoryItem{ID: r.ID, Image: r.Image, ImageDigest: r.ImageDigest, CreatedAt: r.CreatedAt, DBUpdatedAt: r.DBUpdatedAt, Status: "ok"}
			opts.Image = full.Image
			view, err := scanner.BuildView(full.Result, opts)
			switch {
			case err != nil:
				item.Status, item.Error = "error", "The stored result is unreadable"
			case view.Error != "":
				item.Status, item.Error = "error", view.Error
			default:
				item.Counts, item.SuppressedCount = view.Counts, len(view.Suppressed)
			}
			items = append(items, item)
		}
		resp["scans"] = items
		return c.JSON(http.StatusOK, resp)
	}
}

// ─── GET /api/scans/diff ────────────────────────────────────────────────────

const (
	supplyMaxDiffEntries = 2000
	supplyMaxUnchanged   = 500
)

type supplyDiffSide struct {
	ID          int        `json:"id"`
	CreatedAt   time.Time  `json:"created_at"`
	ImageDigest string     `json:"image_digest,omitempty"`
	DBUpdatedAt *time.Time `json:"db_updated_at,omitempty"`
}

func supplyDiffSideOf(r *db.ImageScanResult) supplyDiffSide {
	return supplyDiffSide{ID: r.ID, CreatedAt: r.CreatedAt, ImageDigest: r.ImageDigest, DBUpdatedAt: r.DBUpdatedAt}
}

// supplyEffectiveFindings parses a stored scan and drops what the caller's
// suppressions hide, so a diff shows what the caller would actually see.
func supplyEffectiveFindings(row *db.ImageScanResult, set *scanner.SuppressionSet, team uint) ([]scanner.Finding, error) {
	rep, err := scanner.ParseReport(row.Result)
	if err != nil {
		return nil, err
	}
	if rep.Error != "" {
		return nil, errors.New("the scan failed: " + rep.Error)
	}
	out := make([]scanner.Finding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		if set.Match(f.VulnerabilityID, row.Image, team) == nil {
			out = append(out, f)
		}
	}
	return out, nil
}

// supplyBuildDiff compares two stored scans of an image by vulnerability ID,
// package and version. Zero ids select defaults: the two most recent
// successful scans. It returns the response body, or an HTTP status and message
// when the comparison cannot be made; an image the caller cannot see looks like
// one without scans.
func supplyBuildDiff(ctx context.Context, cli *client.Client, claims *UserClaims, image string, fromID, toID uint, includeSuppressed bool) (map[string]interface{}, int, string) {
	const notFound = "Scan not found"
	if !imageVisibleToUser(ctx, cli, claims, image) {
		return nil, http.StatusNotFound, notFound
	}
	load := func(id uint) (*db.ImageScanResult, bool) {
		if id == 0 {
			return nil, true
		}
		row, err := scanner.ScanByID(id)
		if err != nil || !scanner.SameImage(row.Image, image) {
			return nil, false
		}
		return row, true
	}
	from, okFrom := load(fromID)
	to, okTo := load(toID)
	if !okFrom || !okTo {
		return nil, http.StatusNotFound, notFound
	}
	switch {
	case from == nil && to == nil:
		if recent := supplyRecentScans(image, 2); len(recent) == 2 {
			to, from = recent[0], recent[1]
		}
	case to == nil:
		if recent := supplyRecentScans(image, 1); len(recent) == 1 {
			to = recent[0]
		}
	case from == nil:
		from = supplyPreviousScan(image, to)
	}
	if from == nil || to == nil {
		return nil, http.StatusNotFound, "At least two successful scans are needed to compare"
	}

	set, _ := scanner.LoadSuppressions(time.Now())
	if includeSuppressed {
		set = nil
	}
	team := supplyTeamID(claims.ID)
	fromFindings, err := supplyEffectiveFindings(from, set, team)
	if err != nil {
		return nil, http.StatusUnprocessableEntity, "The earlier scan cannot be compared: " + err.Error()
	}
	toFindings, err := supplyEffectiveFindings(to, set, team)
	if err != nil {
		return nil, http.StatusUnprocessableEntity, "The later scan cannot be compared: " + err.Error()
	}

	d := scanner.DiffFindings(fromFindings, toFindings)
	intel := supplyIntelFor(d.New, d.Fixed, d.Unchanged)
	listed := func(fs []scanner.Finding, limit int) ([]supplyFinding, bool) {
		if len(fs) > limit {
			return supplyEnrichAll(fs[:limit], intel), true
		}
		return supplyEnrichAll(fs, intel), false
	}
	resp := map[string]interface{}{
		"image":          image,
		"from":           supplyDiffSideOf(from),
		"to":             supplyDiffSideOf(to),
		"digest_changed": from.ImageDigest != "" && to.ImageDigest != "" && from.ImageDigest != to.ImageDigest,
		"counts":         map[string]int{"new": len(d.New), "fixed": len(d.Fixed), "unchanged": len(d.Unchanged)},
	}
	resp["new"], resp["new_truncated"] = listed(d.New, supplyMaxDiffEntries)
	resp["fixed"], resp["fixed_truncated"] = listed(d.Fixed, supplyMaxDiffEntries)
	resp["unchanged"], resp["unchanged_truncated"] = listed(d.Unchanged, supplyMaxUnchanged)
	return resp, http.StatusOK, ""
}

// handleSupplyDiff serves GET /api/scans/diff?image=&from=&to= (scan ids; both
// optional): what is new, what was fixed and what is unchanged between two scans.
func handleSupplyDiff(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := supplyClaims(c)
		if !ok {
			return nil
		}
		image, ok := supplyImageParam(c)
		if !ok {
			return nil
		}
		var ids [2]uint
		for i, name := range []string{"from", "to"} {
			raw := strings.TrimSpace(c.QueryParam(name))
			if raw == "" {
				continue
			}
			id, ok := parseUintParam(raw)
			if !ok {
				return supplyError(c, http.StatusBadRequest, "Invalid scan id")
			}
			ids[i] = id
		}
		resp, status, msg := supplyBuildDiff(c.Request().Context(), cli, claims, image, ids[0], ids[1], supplyQueryFlag(c, "include_suppressed"))
		if msg != "" {
			return supplyError(c, status, msg)
		}
		return c.JSON(http.StatusOK, resp)
	}
}

// supplyRecentScans returns up to n of the newest stored scans of the image that
// are real reports rather than failure markers, newest first.
func supplyRecentScans(image string, n int) []*db.ImageScanResult {
	rows, err := scanner.ScanHistory(image, 50)
	if err != nil {
		return nil
	}
	var out []*db.ImageScanResult
	for _, r := range rows {
		full, err := scanner.ScanByID(uint(r.ID))
		if err != nil {
			continue
		}
		if rep, err := scanner.ParseReport(full.Result); err != nil || rep.Error != "" {
			continue
		}
		out = append(out, full)
		if len(out) == n {
			break
		}
	}
	return out
}

// supplyPreviousScan returns the successful scan of the image before the given one.
func supplyPreviousScan(image string, to *db.ImageScanResult) *db.ImageScanResult {
	rows, err := scanner.ScanHistory(image, 50)
	if err != nil {
		return nil
	}
	passed := false
	for _, r := range rows {
		if r.ID == to.ID {
			passed = true
			continue
		}
		if !passed {
			continue
		}
		full, err := scanner.ScanByID(uint(r.ID))
		if err != nil {
			continue
		}
		if rep, err := scanner.ParseReport(full.Result); err == nil && rep.Error == "" {
			return full
		}
	}
	return nil
}

// ─── GET /api/scans/report ──────────────────────────────────────────────────

const supplyMaxReportRows = 50000

type supplyReportRow struct {
	Image             string
	ImageDigest       string
	ScannedAt         time.Time
	Finding           supplyFinding
	Suppressed        bool
	SuppressionReason string
	SuppressionScope  string
}

var supplyCSVHeader = []string{
	"image", "image_digest", "scanned_at", "target", "vulnerability_id", "severity", "package",
	"installed_version", "fixed_version", "fix_available", "epss", "kev", "priority", "priority_band",
	"suppressed", "suppression_scope", "suppression_reason", "title", "url",
}

// supplyCSVSafe neutralises spreadsheet formula injection: a cell that starts
// with a character a spreadsheet treats as a formula gets a leading apostrophe.
func supplyCSVSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r', '\n':
		return "'" + s
	}
	return s
}

func (r supplyReportRow) csv() []string {
	epss := ""
	if r.Finding.EPSS != nil {
		epss = strconv.FormatFloat(*r.Finding.EPSS, 'f', 5, 64)
	}
	f := r.Finding
	return []string{
		supplyCSVSafe(r.Image), supplyCSVSafe(r.ImageDigest), r.ScannedAt.UTC().Format(time.RFC3339), supplyCSVSafe(f.Target),
		supplyCSVSafe(f.VulnerabilityID), f.Severity, supplyCSVSafe(f.PkgName), supplyCSVSafe(f.InstalledVersion), supplyCSVSafe(f.FixedVersion),
		strconv.FormatBool(f.FixAvailable), epss, strconv.FormatBool(f.KEV), strconv.Itoa(f.Priority), f.PriorityBand,
		strconv.FormatBool(r.Suppressed), r.SuppressionScope, supplyCSVSafe(r.SuppressionReason), supplyCSVSafe(f.Title), supplyCSVSafe(f.PrimaryURL),
	}
}

// supplyReportRows builds the report rows for the latest scan of every image
// the caller may see. truncated is set when the row cap was hit.
func supplyReportRows(ctx context.Context, cli *client.Client, claims *UserClaims, image string, fixable, includeSuppressed bool) (rows []supplyReportRow, truncated bool, err error) {
	refs, all := supplyVisibleImages(ctx, cli, claims)
	var images []string
	switch {
	case image != "":
		if !all && !refs[scanner.CanonicalRef(image)] {
			return nil, false, nil
		}
		images = []string{image}
	case all:
		if err := db.GormDB.Model(&db.ImageScanResult{}).Distinct().Order("image").Pluck("image", &images).Error; err != nil {
			return nil, false, err
		}
	default:
		for ref := range refs {
			images = append(images, ref)
		}
		sort.Strings(images)
	}

	set, _ := scanner.LoadSuppressions(time.Now())
	team := supplyTeamID(claims.ID)
	seen := map[string]bool{}
collect:
	for _, img := range images {
		key := scanner.CanonicalRef(img)
		if seen[key] {
			continue
		}
		seen[key] = true
		row, err := scanner.LatestScan(img)
		if err != nil {
			continue
		}
		rep, err := scanner.ParseReport(row.Result)
		if err != nil || rep.Error != "" {
			continue
		}
		intel := supplyIntelFor(rep.Findings)
		for _, f := range rep.Findings {
			if fixable && !f.FixAvailable() {
				continue
			}
			rr := supplyReportRow{Image: row.Image, ImageDigest: row.ImageDigest, ScannedAt: row.CreatedAt, Finding: supplyEnrich(f, intel)}
			if hit := set.Match(f.VulnerabilityID, row.Image, team); hit != nil {
				if !includeSuppressed {
					continue
				}
				rr.Suppressed, rr.SuppressionReason, rr.SuppressionScope = true, hit.Reason, hit.Scope
			}
			if len(rows) >= supplyMaxReportRows {
				truncated = true
				break collect
			}
			rows = append(rows, rr)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Finding.Priority != rows[j].Finding.Priority {
			return rows[i].Finding.Priority > rows[j].Finding.Priority
		}
		return rows[i].Image < rows[j].Image
	})
	return rows, truncated, nil
}

// handleSupplyReport exports the latest findings of every image the caller may
// see, as CSV or JSON, ordered by priority. Cells are neutralised against
// spreadsheet formula injection.
func handleSupplyReport(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := supplyClaims(c)
		if !ok {
			return nil
		}
		format := strings.ToLower(strings.TrimSpace(c.QueryParam("format")))
		if format == "" {
			format = "json"
		}
		if format != "csv" && format != "json" {
			return supplyError(c, http.StatusBadRequest, "format must be csv or json")
		}
		image := strings.TrimSpace(c.QueryParam("image"))
		if image != "" && (len(image) > 512 || scanner.ValidateImageName(image) != nil) {
			return supplyError(c, http.StatusBadRequest, "Invalid image reference")
		}

		rows, truncated, err := supplyReportRows(c.Request().Context(), cli, claims, image, supplyQueryFlag(c, "fixable"), supplyQueryFlag(c, "include_suppressed"))
		if err != nil {
			return supplyError(c, http.StatusInternalServerError, "Failed to build the report")
		}
		if truncated {
			c.Response().Header().Set("X-Truncated", "true")
		}
		stamp := time.Now().UTC().Format("2006-01-02")

		if format == "csv" {
			var buf bytes.Buffer
			w := csv.NewWriter(&buf)
			_ = w.Write(supplyCSVHeader)
			for _, r := range rows {
				_ = w.Write(r.csv())
			}
			w.Flush()
			c.Response().Header().Set(echo.HeaderContentDisposition, fmt.Sprintf(`attachment; filename="lighthouse-vulnerabilities-%s.csv"`, stamp))
			return c.Blob(http.StatusOK, "text/csv; charset=utf-8", buf.Bytes())
		}

		type jsonRow struct {
			Image       string    `json:"image"`
			ImageDigest string    `json:"image_digest,omitempty"`
			ScannedAt   time.Time `json:"scanned_at"`
			supplyFinding
			Suppressed        bool   `json:"suppressed"`
			SuppressionScope  string `json:"suppression_scope,omitempty"`
			SuppressionReason string `json:"suppression_reason,omitempty"`
		}
		out := make([]jsonRow, 0, len(rows))
		for _, r := range rows {
			out = append(out, jsonRow{Image: r.Image, ImageDigest: r.ImageDigest, ScannedAt: r.ScannedAt, supplyFinding: r.Finding,
				Suppressed: r.Suppressed, SuppressionScope: r.SuppressionScope, SuppressionReason: r.SuppressionReason})
		}
		c.Response().Header().Set(echo.HeaderContentDisposition, fmt.Sprintf(`attachment; filename="lighthouse-vulnerabilities-%s.json"`, stamp))
		return c.JSON(http.StatusOK, map[string]interface{}{"generated_at": time.Now().UTC(), "truncated": truncated, "findings": out})
	}
}
