package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/image"
	"github.com/moby/moby/api/types/volume"
	"github.com/moby/moby/client"
)

// Prune preview: "what you previewed is what is deleted". The preview lists
// every candidate of a clean-up (stopped containers, unused images and
// volumes, build cache) with its size and age and says which ones are
// protected and why. It ends in a signed, short-lived token over the exact
// candidate set. The system.prune operation needs that token to delete volumes
// (which hold data nobody can recover) and refuses when the set has changed
// since the preview. The older POST /system/prune keeps working unchanged.

const (
	pruneTokenTTL   = 10 * time.Minute
	pruneProtectAge = 24 * time.Hour
	pruneTimeout    = 90 * time.Second
	pruneKeepLabel  = "lighthouse.keep"
	pruneTokenScope = "lighthouse/safety/prune-preview/v1"

	maxPruneCandidatesListed = 300
	maxPruneProtectedListed  = 100
	maxPruneAuditedRemovals  = 200
	maxPruneNameLen          = 120
)

// pruneClock is the time source of the preview and its token (tests move it).
var pruneClock = time.Now

// pruneSlots bounds the clean-ups that scan Docker at the same time: a disk
// usage report is expensive on a busy host.
var pruneSlots = make(chan struct{}, 2)

func init() {
	RegisterFeatureRoutes(registerPruneRoutes)
	RegisterOperation(systemPruneOperation())
}

func registerPruneRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/system/prune/preview", handleGETPrunePreview(cli))
}

// ─── what is selected ───────────────────────────────────────────────────────

type pruneSelection struct {
	Containers bool
	Images     bool
	AllImages  bool // unused tagged images too, not only untagged ones
	Volumes    bool
	BuildCache bool
}

func (s pruneSelection) any() bool { return s.Containers || s.Images || s.Volumes || s.BuildCache }

// Names of the categories, as they appear in responses and tokens.
const (
	pruneContainers = "containers"
	pruneImages     = "images"
	pruneVolumes    = "volumes"
	pruneBuildCache = "build_cache"
)

func (s pruneSelection) categories() []string {
	var out []string
	for _, c := range []struct {
		on   bool
		name string
	}{{s.Containers, pruneContainers}, {s.Images, pruneImages}, {s.Volumes, pruneVolumes}, {s.BuildCache, pruneBuildCache}} {
		if c.on {
			out = append(out, c.name)
		}
	}
	return out
}

func pruneFlag(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// ─── candidates ──────────────────────────────────────────────────────────────

// Why something is listed but will not be deleted.
const (
	protectInUse       = "in_use"
	protectKeepLabel   = "keep_label"
	protectYoung       = "younger_than_24h"
	protectAgeUnknown  = "age_unknown"
	protectStackVolume = "stack_volume"
	protectParentImage = "parent_image"
	protectPlatform    = "platform"
)

type pruneItem struct {
	Kind       string     `json:"kind"`
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	SizeBytes  int64      `json:"size_bytes"`
	CreatedAt  *time.Time `json:"created_at,omitempty"`
	AgeSeconds int64      `json:"age_seconds,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Project    string     `json:"project,omitempty"`
	Owner      string     `json:"owner,omitempty"`
	Detail     string     `json:"detail,omitempty"`
	Protected  bool       `json:"protected"`
	Reasons    []string   `json:"protected_reasons,omitempty"`
}

type pruneCategory struct {
	Selected bool `json:"selected"`
	// Exact is true when the delete is precisely the candidate list; otherwise
	// Docker's own prune decides (within the same protections) and the list is
	// a close estimate.
	Exact          bool        `json:"exact"`
	Count          int         `json:"count"`
	SizeBytes      int64       `json:"size_bytes"`
	ProtectedCount int         `json:"protected_count"`
	ProtectedBytes int64       `json:"protected_bytes"`
	Truncated      bool        `json:"truncated,omitempty"`
	Items          []pruneItem `json:"items"`

	candidates []pruneItem // the whole candidate set, not just what is listed
}

type prunePlan struct {
	Containers pruneCategory
	Images     pruneCategory
	Volumes    pruneCategory
	BuildCache pruneCategory
}

func (p *prunePlan) category(name string) *pruneCategory {
	switch name {
	case pruneContainers:
		return &p.Containers
	case pruneImages:
		return &p.Images
	case pruneVolumes:
		return &p.Volumes
	case pruneBuildCache:
		return &p.BuildCache
	}
	return nil
}

func pruneCandidateIDs(items []pruneItem) []string {
	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	return ids
}

// pruneDigest fingerprints a set of IDs, whatever their order.
func pruneDigest(ids []string) string {
	sorted := append([]string(nil), ids...)
	sort.Strings(sorted)
	h := sha256.New()
	for _, id := range sorted {
		h.Write([]byte(id))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func pruneName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	if len([]rune(s)) > maxPruneNameLen {
		s = string([]rune(s)[:maxPruneNameLen]) + "…"
	}
	return s
}

func pruneOwner(labels map[string]string) string {
	for _, key := range []string{"lighthouse.owner", "owner", "org.opencontainers.image.authors", "maintainer"} {
		if v := strings.TrimSpace(labels[key]); v != "" {
			return pruneName(v)
		}
	}
	return ""
}

func pruneProject(labels map[string]string) string {
	return pruneName(labels["com.docker.compose.project"])
}

// finishCategory sorts the candidates (largest first), totals them and bounds
// what is listed.
func finishCategory(cat *pruneCategory, items []pruneItem, exact bool) {
	var candidates, protected []pruneItem
	for _, it := range items {
		if it.Protected {
			protected = append(protected, it)
		} else {
			candidates = append(candidates, it)
		}
	}
	bySize := func(list []pruneItem) {
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].SizeBytes != list[j].SizeBytes {
				return list[i].SizeBytes > list[j].SizeBytes
			}
			return list[i].Name < list[j].Name
		})
	}
	bySize(candidates)
	bySize(protected)

	cat.Selected, cat.Exact = true, exact
	cat.candidates = candidates
	cat.Count, cat.ProtectedCount = len(candidates), len(protected)
	for _, it := range candidates {
		cat.SizeBytes += it.SizeBytes
	}
	for _, it := range protected {
		cat.ProtectedBytes += it.SizeBytes
	}

	listed, shownProtected := candidates, protected
	if len(listed) > maxPruneCandidatesListed {
		listed, cat.Truncated = listed[:maxPruneCandidatesListed], true
	}
	if len(shownProtected) > maxPruneProtectedListed {
		shownProtected, cat.Truncated = shownProtected[:maxPruneProtectedListed], true
	}
	cat.Items = append(append([]pruneItem{}, listed...), shownProtected...)
}

func unixTime(sec int64) *time.Time {
	if sec <= 0 {
		return nil
	}
	t := time.Unix(sec, 0).UTC()
	return &t
}

// ageProtection returns why something is too new (or of unknown age) to
// delete, or "".
func ageProtection(created *time.Time, now time.Time) string {
	switch {
	case created == nil:
		return protectAgeUnknown
	case now.Sub(*created) < pruneProtectAge:
		return protectYoung
	}
	return ""
}

func ageSeconds(created *time.Time, now time.Time) int64 {
	if created == nil || now.Before(*created) {
		return 0
	}
	return int64(now.Sub(*created).Seconds())
}

// collectPruneCandidates asks Docker for everything the selected categories
// cover and applies the protection rules. The viewer decides which containers
// may be mentioned (and so deleted): a restricted account only ever sees its
// own.
func collectPruneCandidates(ctx context.Context, cli *client.Client, viewer preflightViewer, sel pruneSelection) (*prunePlan, error) {
	if cli == nil {
		return nil, errors.New("docker is unavailable")
	}
	usage, err := cli.DiskUsage(ctx, client.DiskUsageOptions{Containers: true, Images: sel.Images, Volumes: sel.Volumes, BuildCache: sel.BuildCache, Verbose: true})
	if err != nil {
		return nil, err
	}
	now := pruneClock()

	usedImages, mountedVolumes := map[string]bool{}, map[string]bool{}
	for _, c := range usage.Containers.Items {
		usedImages[c.ImageID] = true
		for _, m := range c.Mounts {
			if m.Name != "" {
				mountedVolumes[m.Name] = true
			}
		}
	}

	plan := &prunePlan{}
	if sel.Containers {
		finishCategory(&plan.Containers, pruneContainerItems(usage.Containers.Items, viewer, now), true)
	}
	if sel.Images {
		finishCategory(&plan.Images, pruneImageItems(usage.Images.Items, usedImages, sel.AllImages, now), false)
	}
	if sel.Volumes {
		finishCategory(&plan.Volumes, pruneVolumeItems(usage.Volumes.Items, mountedVolumes, managedStackNames(), now), true)
	}
	if sel.BuildCache {
		items := make([]pruneItem, 0, len(usage.BuildCache.Items))
		for _, rec := range usage.BuildCache.Items {
			name := pruneName(rec.Description)
			if name == "" {
				name = rec.Type
			}
			created := rec.CreatedAt
			it := pruneItem{Kind: "build_cache", ID: rec.ID, Name: name, SizeBytes: max(rec.Size, 0), CreatedAt: &created, AgeSeconds: ageSeconds(&created, now), LastUsedAt: rec.LastUsedAt, Detail: fmt.Sprintf("used %d times", rec.UsageCount)}
			if rec.InUse {
				it.Protected, it.Reasons = true, []string{protectInUse}
			}
			items = append(items, it)
		}
		finishCategory(&plan.BuildCache, items, false)
	}
	return plan, nil
}

// managedStackNames are the stacks LightHouse holds a definition for; the
// volumes of a stack that is merely stopped must survive a clean-up.
func managedStackNames() map[string]bool {
	names := map[string]bool{}
	if db.GormDB == nil {
		return names
	}
	var list []string
	if err := db.GormDB.Model(&db.Stack{}).Pluck("name", &list).Error; err != nil {
		return names
	}
	for _, n := range list {
		names[n] = true
	}
	return names
}

func pruneContainerItems(containers []container.Summary, viewer preflightViewer, now time.Time) []pruneItem {
	var items []pruneItem
	for _, c := range containers {
		switch c.State {
		case container.StateCreated, container.StateExited, container.StateDead:
		default:
			continue
		}
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		if !viewer.canSee(name, c.Image) {
			continue
		}
		created := unixTime(c.Created)
		it := pruneItem{
			Kind: "container", ID: c.ID, Name: pruneName(name), SizeBytes: max(c.SizeRw, 0), CreatedAt: created, AgeSeconds: ageSeconds(created, now),
			Project: pruneProject(c.Labels), Owner: pruneOwner(c.Labels), Detail: pruneName(c.Status + " · image " + c.Image),
		}
		switch {
		case isLightHouseSelfContainer(name, c.Image):
			it.Protected, it.Reasons = true, []string{protectPlatform}
		case c.Labels[pruneKeepLabel] == "true":
			it.Protected, it.Reasons = true, []string{protectKeepLabel}
		}
		items = append(items, it)
	}
	return items
}

func realTags(tags []string) []string {
	var out []string
	for _, t := range tags {
		if t != "" && t != "<none>:<none>" {
			out = append(out, t)
		}
	}
	return out
}

func pruneImageItems(images []image.Summary, used map[string]bool, all bool, now time.Time) []pruneItem {
	parents := map[string]bool{}
	for _, img := range images {
		if img.ParentID != "" {
			parents[img.ParentID] = true
		}
	}
	var items []pruneItem
	for _, img := range images {
		tags := realTags(img.RepoTags)
		if len(tags) > 0 && !all {
			continue
		}
		name := ""
		switch {
		case len(tags) > 0:
			name = tags[0]
		case len(img.RepoDigests) > 0:
			name = img.RepoDigests[0]
		default:
			name = strings.TrimPrefix(img.ID, "sha256:")
			if len(name) > 12 {
				name = name[:12]
			}
			name = "<untagged> " + name
		}
		size := img.Size
		if img.SharedSize >= 0 && img.SharedSize <= img.Size {
			size = img.Size - img.SharedSize
		}
		created := unixTime(img.Created)
		it := pruneItem{Kind: "image", ID: img.ID, Name: pruneName(name), SizeBytes: max(size, 0), CreatedAt: created, AgeSeconds: ageSeconds(created, now), Owner: pruneOwner(img.Labels)}
		if len(tags) > 1 {
			it.Detail = fmt.Sprintf("%d tags", len(tags))
		}
		var reasons []string
		if used[img.ID] || img.Containers > 0 {
			reasons = append(reasons, protectInUse)
		}
		if img.Labels[pruneKeepLabel] == "true" {
			reasons = append(reasons, protectKeepLabel)
		}
		if reason := ageProtection(created, now); reason != "" {
			reasons = append(reasons, reason)
		}
		if len(tags) == 0 && parents[img.ID] {
			reasons = append(reasons, protectParentImage)
		}
		if len(reasons) > 0 {
			it.Protected, it.Reasons = true, reasons
		}
		items = append(items, it)
	}
	return items
}

func pruneVolumeItems(volumes []volume.Volume, mounted map[string]bool, stacks map[string]bool, now time.Time) []pruneItem {
	var items []pruneItem
	for _, v := range volumes {
		var created *time.Time
		if t, err := time.Parse(time.RFC3339Nano, v.CreatedAt); err == nil {
			created = &t
		}
		size := int64(0)
		if v.UsageData != nil && v.UsageData.Size > 0 {
			size = v.UsageData.Size
		}
		project := pruneProject(v.Labels)
		it := pruneItem{Kind: "volume", ID: v.Name, Name: pruneName(v.Name), SizeBytes: size, CreatedAt: created, AgeSeconds: ageSeconds(created, now), Project: project, Owner: pruneOwner(v.Labels)}
		if v.Driver != "" && v.Driver != "local" {
			it.Detail = "driver " + pruneName(v.Driver)
		}
		var reasons []string
		if mounted[v.Name] || (v.UsageData != nil && v.UsageData.RefCount > 0) {
			reasons = append(reasons, protectInUse)
		}
		if v.Labels[pruneKeepLabel] == "true" {
			reasons = append(reasons, protectKeepLabel)
		}
		if reason := ageProtection(created, now); reason != "" {
			reasons = append(reasons, reason)
		}
		if project != "" && stacks[v.Labels["com.docker.compose.project"]] {
			reasons = append(reasons, protectStackVolume)
		}
		if len(reasons) > 0 {
			it.Protected, it.Reasons = true, reasons
		}
		items = append(items, it)
	}
	return items
}

// ─── the signed token ────────────────────────────────────────────────────────

type pruneTokenClaims struct {
	Version   int               `json:"v"`
	UserID    int               `json:"u"`
	Expires   int64             `json:"e"`
	AllImages bool              `json:"a,omitempty"`
	Sets      map[string]string `json:"s"` // category -> digest of its candidate IDs
}

var (
	errPruneTokenInvalid = errors.New("the preview token is not valid")
	errPruneTokenExpired = errors.New("the preview token has expired")
)

// pruneTokenKey derives the signing key from the server's secret, so a token
// cannot be used for anything else the secret signs.
func pruneTokenKey() ([]byte, error) {
	if len(SECRET_KEY) < 16 {
		return nil, errors.New("no signing key is configured")
	}
	mac := hmac.New(sha256.New, SECRET_KEY)
	mac.Write([]byte(pruneTokenScope))
	return mac.Sum(nil), nil
}

func signPruneToken(claims pruneTokenClaims) (string, error) {
	key, err := pruneTokenKey()
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// verifyPruneToken accepts a token only when its signature holds, it was
// issued to userID and it has not expired.
func verifyPruneToken(token string, userID int) (*pruneTokenClaims, error) {
	key, err := pruneTokenKey()
	if err != nil {
		return nil, errPruneTokenInvalid
	}
	body, sig, found := strings.Cut(strings.TrimSpace(token), ".")
	if !found || body == "" || len(token) > 4096 {
		return nil, errPruneTokenInvalid
	}
	want, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return nil, errPruneTokenInvalid
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(body))
	if !hmac.Equal(want, mac.Sum(nil)) {
		return nil, errPruneTokenInvalid
	}
	payload, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return nil, errPruneTokenInvalid
	}
	var claims pruneTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Version != 1 || claims.UserID != userID {
		return nil, errPruneTokenInvalid
	}
	if pruneClock().Unix() >= claims.Expires {
		return nil, errPruneTokenExpired
	}
	return &claims, nil
}

// issuePruneToken binds the candidates of every selected category.
func issuePruneToken(userID int, sel pruneSelection, plan *prunePlan) (string, time.Time, error) {
	expires := pruneClock().Add(pruneTokenTTL)
	claims := pruneTokenClaims{Version: 1, UserID: userID, Expires: expires.Unix(), AllImages: sel.AllImages && sel.Images, Sets: map[string]string{}}
	for _, name := range sel.categories() {
		claims.Sets[name] = pruneDigest(pruneCandidateIDs(plan.category(name).candidates))
	}
	token, err := signPruneToken(claims)
	return token, expires, err
}

// pruneTokenProblem compares a token with the live candidates. It returns a
// finding code and message, or "" when the token covers exactly what is about
// to be deleted.
func pruneTokenProblem(tok *pruneTokenClaims, sel pruneSelection, plan *prunePlan) (string, string) {
	for _, name := range sel.categories() {
		digest, covered := tok.Sets[name]
		if !covered {
			return "prune_token_scope", fmt.Sprintf("The preview did not include %s. Preview again with everything you want to clean up.", strings.ReplaceAll(name, "_", " "))
		}
		if sel.Images && name == pruneImages && tok.AllImages != sel.AllImages {
			return "prune_token_scope", "The preview was made for a different choice of images. Preview again."
		}
		if digest != pruneDigest(pruneCandidateIDs(plan.category(name).candidates)) {
			return "prune_candidates_changed", fmt.Sprintf("What would be deleted from %s is no longer what you previewed (something was created, removed, started or stopped since). Preview again.", strings.ReplaceAll(name, "_", " "))
		}
	}
	return "", ""
}

// ─── REST ────────────────────────────────────────────────────────────────────

type prunePreview struct {
	GeneratedAt time.Time      `json:"generated_at"`
	ExpiresAt   time.Time      `json:"expires_at"`
	Token       string         `json:"token"`
	AllImages   bool           `json:"all_images"`
	Containers  *pruneCategory `json:"containers,omitempty"`
	Images      *pruneCategory `json:"images,omitempty"`
	Volumes     *pruneCategory `json:"volumes,omitempty"`
	BuildCache  *pruneCategory `json:"build_cache,omitempty"`
	TotalCount  int            `json:"total_count"`
	TotalBytes  int64          `json:"total_bytes"`
	Notes       []string       `json:"notes,omitempty"`
}

func acquirePruneSlot() (release func(), ok bool) {
	select {
	case pruneSlots <- struct{}{}:
		return func() { <-pruneSlots }, true
	default:
		return nil, false
	}
}

func pruneActorMayPreview(c *UserClaims) bool { return c.IsAdmin || c.CanDelete }

// handleGETPrunePreview lists what a clean-up would delete. Whoever may prune
// may preview; non-administrators see only the containers they may see.
func handleGETPrunePreview(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := safetyCaller(c)
		if !ok {
			return nil
		}
		if !pruneActorMayPreview(claims) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin or delete permission required to prune system resources"})
		}
		sel := pruneSelection{
			Containers: pruneFlag(c.QueryParam("containers")),
			Images:     pruneFlag(c.QueryParam("images")),
			AllImages:  pruneFlag(c.QueryParam("all")),
			Volumes:    pruneFlag(c.QueryParam("volumes")),
			BuildCache: pruneFlag(c.QueryParam("build_cache")),
		}
		if !sel.any() {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Choose at least one of containers, images, volumes or build_cache"})
		}
		if cli == nil {
			return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Docker is unavailable"})
		}
		release, ok := acquirePruneSlot()
		if !ok {
			return c.JSON(http.StatusTooManyRequests, map[string]string{"error": "Another clean-up scan is running; try again in a moment"})
		}
		defer release()

		ctx, cancel := context.WithTimeout(c.Request().Context(), pruneTimeout)
		defer cancel()
		plan, err := collectPruneCandidates(ctx, cli, viewerFromClaims(claims), sel)
		if err != nil {
			log.Printf("[Safety] prune preview failed: %v", err)
			return c.JSON(http.StatusBadGateway, map[string]string{"error": "Docker could not report what a clean-up would remove"})
		}
		token, expires, err := issuePruneToken(claims.ID, sel, plan)
		if err != nil {
			return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "The preview could not be signed"})
		}

		preview := prunePreview{GeneratedAt: pruneClock().UTC(), ExpiresAt: expires.UTC(), Token: token, AllImages: sel.AllImages && sel.Images}
		for _, name := range sel.categories() {
			cat := plan.category(name)
			preview.TotalCount += cat.Count
			preview.TotalBytes += cat.SizeBytes
			switch name {
			case pruneContainers:
				preview.Containers = cat
			case pruneImages:
				preview.Images = cat
			case pruneVolumes:
				preview.Volumes = cat
			case pruneBuildCache:
				preview.BuildCache = cat
			}
		}
		if sel.Images || sel.BuildCache {
			preview.Notes = append(preview.Notes, "Images and build cache are removed by Docker's own prune within the same protections, so the exact set can differ slightly from this list. Containers and volumes are deleted exactly as listed.")
		}
		if LighthouseMode == "hub" {
			preview.Notes = append(preview.Notes, "This covers the Docker host LightHouse runs on. Connected nodes are not included.")
		}
		return c.JSON(http.StatusOK, preview)
	}
}

// ─── the operation ───────────────────────────────────────────────────────────

func pruneSelectionFromParams(p map[string]string) pruneSelection {
	return pruneSelection{
		Containers: pruneFlag(p["containers"]),
		Images:     pruneFlag(p["images"]),
		AllImages:  pruneFlag(p["all_images"]),
		Volumes:    pruneFlag(p["volumes"]),
		BuildCache: pruneFlag(p["build_cache"]),
	}
}

func systemPruneOperation() Operation {
	return Operation{
		ID:          "system.prune",
		Title:       "Prune unused Docker resources",
		Description: "Delete stopped containers, unused images, unused volumes and build cache. Volumes can only be pruned with the token of a preview, and only exactly what that preview listed.",
		Category:    "system",
		Risk:        OpRiskHigh,
		Params: []OpParam{
			{Name: "containers", Label: "Stopped containers", Type: "bool"},
			{Name: "images", Label: "Unused images", Type: "bool", Help: "Untagged images unless all_images is set; images younger than 24 hours or in use are kept."},
			{Name: "all_images", Label: "All unused images", Type: "bool", Help: "Include tagged images that no container uses."},
			{Name: "volumes", Label: "Unused volumes", Type: "bool", Help: "Needs the token of a preview."},
			{Name: "build_cache", Label: "Build cache", Type: "bool"},
			{Name: "token", Label: "Preview token", Type: "string", Help: "From GET /api/system/prune/preview. Required for volumes."},
		},
		Allowed: func(c *UserClaims) bool { return pruneActorMayPreview(c) && (c.IsAdmin || CanDelete) },
		Authorize: func(oc OpContext) *accessError {
			if !pruneActorMayPreview(oc.Claims) {
				return &accessError{Status: http.StatusForbidden, Message: "Admin or delete permission required to prune system resources", Audit: true}
			}
			if !oc.Claims.IsAdmin && !CanDelete {
				return &accessError{Status: http.StatusForbidden, Message: "This action is disabled on this server.", Audit: true}
			}
			if oc.Cli == nil {
				return &accessError{Status: http.StatusServiceUnavailable, Message: "Docker is unavailable"}
			}
			return nil
		},
		Preflight: pruneOperationPreflight,
		Plan:      pruneOperationPlan,
		Resource:  func(map[string]string) string { return "System:prune" },
		Run:       pruneOperationRun,
	}
}

func blockFinding(code, message string) Finding {
	return Finding{Severity: SeverityBlock, Code: code, Message: message}
}

func pruneOperationPreflight(oc OpContext) []Finding {
	sel := pruneSelectionFromParams(oc.Params)
	if !sel.any() {
		return []Finding{blockFinding("prune_nothing_selected", "Choose at least one of containers, images, volumes or build_cache.")}
	}
	token := oc.Params["token"]
	if token == "" {
		if sel.Volumes {
			return []Finding{blockFinding("prune_token_required", "Volumes can hold data that cannot be recovered, so they are only pruned after a preview: ask for GET /api/system/prune/preview, check the list, and pass its token.")}
		}
		return pruneNotes(sel)
	}
	tok, err := verifyPruneToken(token, oc.Claims.ID)
	if err != nil {
		code := "prune_token_invalid"
		if errors.Is(err, errPruneTokenExpired) {
			code = "prune_token_expired"
		}
		return []Finding{blockFinding(code, err.Error()+". Preview again.")}
	}
	plan, err := scanForPrune(oc, sel)
	if err != nil {
		return []Finding{blockFinding("prune_scan_failed", upperFirst(pruneScanFailure(err).Error())+", so the preview cannot be checked.")}
	}
	if code, message := pruneTokenProblem(tok, sel, plan); code != "" {
		return []Finding{blockFinding(code, message)}
	}
	return pruneNotes(sel)
}

func pruneNotes(sel pruneSelection) []Finding {
	var out []Finding
	if sel.Images || sel.BuildCache {
		out = append(out, Finding{Severity: SeverityInfo, Code: "prune_docker_decides", Message: "Images and build cache are removed by Docker's own prune; images younger than 24 hours and images in use are kept."})
	}
	if LighthouseMode == "hub" {
		out = append(out, Finding{Severity: SeverityInfo, Code: "hub_local_only", Message: "This covers the Docker host LightHouse runs on. Connected nodes are not included."})
	}
	return out
}

var errPruneBusy = errors.New("another clean-up scan is running; try again in a moment")

func scanForPrune(oc OpContext, sel pruneSelection) (*prunePlan, error) {
	release, ok := acquirePruneSlot()
	if !ok {
		return nil, errPruneBusy
	}
	defer release()
	ctx, cancel := context.WithTimeout(oc.Ctx, pruneTimeout)
	defer cancel()
	return collectPruneCandidates(ctx, oc.Cli, viewerFromClaims(oc.Claims), sel)
}

// pruneScanFailure explains a failed scan without echoing Docker's error.
func pruneScanFailure(err error) error {
	if errors.Is(err, errPruneBusy) {
		return err
	}
	return errors.New("docker could not report what a clean-up would remove")
}

func pruneOperationPlan(oc OpContext) (string, error) {
	sel := pruneSelectionFromParams(oc.Params)
	plan, err := scanForPrune(oc, sel)
	if err != nil {
		return "", pruneScanFailure(err)
	}
	var parts []string
	for _, name := range sel.categories() {
		cat := plan.category(name)
		parts = append(parts, fmt.Sprintf("%d %s (%s)", cat.Count, strings.ReplaceAll(name, "_", " "), formatGiB(cat.SizeBytes)))
	}
	return "Would delete " + strings.Join(parts, ", ") + ". Items in use, younger than 24 hours or labelled lighthouse.keep=true are kept.", nil
}

func pruneOperationRun(oc OpContext) (OpResult, error) {
	sel := pruneSelectionFromParams(oc.Params)
	if !sel.any() {
		return OpResult{}, errors.New("choose at least one of containers, images, volumes or build_cache")
	}
	var tok *pruneTokenClaims
	if token := oc.Params["token"]; token != "" {
		var err error
		if tok, err = verifyPruneToken(token, oc.Claims.ID); err != nil {
			return OpResult{}, err
		}
	} else if sel.Volumes {
		return OpResult{}, errors.New("volumes are only pruned with the token of a preview")
	}

	plan, err := scanForPrune(oc, sel)
	if err != nil {
		return OpResult{}, pruneScanFailure(err)
	}
	if tok != nil {
		if code, message := pruneTokenProblem(tok, sel, plan); code != "" {
			return OpResult{}, errors.New(message)
		}
	}

	out := &pruneOutcome{}
	if sel.Containers {
		out.removeContainers(oc, plan.Containers.candidates)
	}
	if sel.Volumes {
		out.removeVolumes(oc, plan.Volumes.candidates)
	}
	if sel.Images {
		out.pruneImages(oc, sel.AllImages)
	}
	if sel.BuildCache {
		out.pruneBuildCache(oc)
	}
	return out.result()
}

// pruneOutcome gathers what a clean-up did, category by category.
type pruneOutcome struct {
	counts    map[string]int
	failed    []string
	removed   []string
	reclaimed uint64
	ran       int
}

func (o *pruneOutcome) count(category string, n int) {
	if o.counts == nil {
		o.counts = map[string]int{}
	}
	o.counts[category] += n
}

func (o *pruneOutcome) note(name string) {
	if len(o.removed) < 100 {
		o.removed = append(o.removed, name)
	}
}

func (o *pruneOutcome) removeContainers(oc OpContext, items []pruneItem) {
	for _, it := range items {
		o.ran++
		if _, err := oc.Cli.ContainerRemove(oc.Ctx, it.ID, client.ContainerRemoveOptions{}); err != nil {
			o.failed = append(o.failed, "container "+it.Name)
			continue
		}
		o.count(pruneContainers, 1)
		o.note("container " + it.Name)
		o.reclaimed += uint64(it.SizeBytes)
	}
}

func (o *pruneOutcome) removeVolumes(oc OpContext, items []pruneItem) {
	audited := 0
	for _, it := range items {
		o.ran++
		// Never forced: Docker itself refuses a volume that has become in use.
		if _, err := oc.Cli.VolumeRemove(oc.Ctx, it.ID, client.VolumeRemoveOptions{}); err != nil {
			o.failed = append(o.failed, "volume "+it.Name)
			continue
		}
		o.count(pruneVolumes, 1)
		o.note("volume " + it.Name)
		o.reclaimed += uint64(it.SizeBytes)
		if audited < maxPruneAuditedRemovals {
			audited++
			logAudit(oc.Claims.ID, oc.Actor.Username, "PRUNE_VOLUME", "Volume:"+it.Name, "Success", auditDetail(oc.Actor, "Deleted by system.prune after a preview"))
		}
	}
}

func (o *pruneOutcome) pruneImages(oc OpContext, all bool) {
	o.ran++
	filters := make(client.Filters)
	if all {
		filters.Add("dangling", "false")
	} else {
		filters.Add("dangling", "true")
	}
	filters.Add("until", pruneProtectAge.String())
	report, err := oc.Cli.ImagePrune(oc.Ctx, client.ImagePruneOptions{Filters: filters})
	if err != nil {
		o.failed = append(o.failed, "images")
		return
	}
	for _, img := range report.Report.ImagesDeleted {
		if img.Deleted != "" {
			o.count(pruneImages, 1)
			o.note("image " + pruneName(img.Deleted))
		}
	}
	o.reclaimed += report.Report.SpaceReclaimed
}

func (o *pruneOutcome) pruneBuildCache(oc OpContext) {
	o.ran++
	report, err := oc.Cli.BuildCachePrune(oc.Ctx, client.BuildCachePruneOptions{})
	if err != nil {
		o.failed = append(o.failed, "build cache")
		return
	}
	o.count(pruneBuildCache, len(report.Report.CachesDeleted))
	o.reclaimed += report.Report.SpaceReclaimed
}

func (o *pruneOutcome) result() (OpResult, error) {
	labels := map[string][2]string{
		pruneContainers: {"container", "containers"},
		pruneVolumes:    {"volume", "volumes"},
		pruneImages:     {"image", "images"},
		pruneBuildCache: {"build cache record", "build cache records"},
	}
	var parts []string
	for _, name := range []string{pruneContainers, pruneVolumes, pruneImages, pruneBuildCache} {
		if n := o.counts[name]; n > 0 {
			parts = append(parts, plural1(n, labels[name][0], labels[name][1]))
		}
	}
	message := "Nothing needed to be deleted"
	if len(parts) > 0 {
		message = "Deleted " + strings.Join(parts, ", ")
	}
	message += fmt.Sprintf("; reclaimed %s", formatGiB(int64(o.reclaimed)))
	if len(o.failed) > 0 {
		message += fmt.Sprintf("; %d could not be removed (%s)", len(o.failed), limited(o.failed, 5))
	}
	counts := o.counts
	if counts == nil {
		counts = map[string]int{}
	}
	data := map[string]interface{}{
		"deleted":               counts,
		"space_reclaimed_bytes": o.reclaimed,
		"removed":               o.removed,
		"failed":                o.failed,
	}
	res := OpResult{Message: message, Data: data}
	if len(o.failed) > 0 && len(o.counts) == 0 && o.ran == len(o.failed) {
		return res, errors.New(message)
	}
	return res, nil
}
