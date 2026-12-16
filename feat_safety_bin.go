package main

import (
	"context"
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
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

// Recycle bin: a deleted container, stack, network or volume leaves its
// definition behind for 30 days, so that "I deleted the wrong one" is a
// restore and not a rebuild from memory. Only the definition is kept: files
// inside a deleted container and the contents of a deleted volume are gone, and
// the bin says so wherever it offers a restore. Definitions can hold
// credentials (environment variables, .env files), so they are sealed with
// sealSecret and never sent to the browser.
//
// Capture is best effort. It runs after a delete has succeeded and never makes
// the delete fail. Only the Docker host LightHouse runs on is covered:
// containers, networks and volumes of connected nodes are not captured.

// What kind of thing an entry holds.
const (
	BinKindContainer = "container"
	BinKindStack     = "stack"
	BinKindNetwork   = "network"
	BinKindVolume    = "volume"
)

const (
	binRetention       = 30 * 24 * time.Hour
	maxBinEntries      = 500
	maxBinPayloadBytes = 4 << 20
	binDockerTimeout   = 10 * time.Second
	binSweepInterval   = time.Hour
	defaultBinList     = 100
	maxBinList         = 200
)

// RecycleBinEntry is one deleted thing.
type RecycleBinEntry struct {
	ID          uint       `gorm:"primaryKey" json:"id"`
	Kind        string     `gorm:"index;not null" json:"kind"`
	Name        string     `gorm:"index;not null" json:"name"`
	NodeID      string     `gorm:"index" json:"node_id"`
	Image       string     `json:"image,omitempty"`   // containers: needed for the visibility rules
	Summary     string     `json:"summary,omitempty"` // one line about what is kept; never a secret
	PayloadJSON string     `gorm:"type:text" json:"-"` // sealed with sealSecret
	SizeBytes   int64      `json:"size_bytes"`
	NeedsAdmin  bool       `json:"needs_admin"` // only an administrator may restore it
	ActorID     int        `json:"actor_id"`
	ActorName   string     `json:"actor_name"`
	CreatedAt   time.Time  `gorm:"autoCreateTime;index" json:"created_at"`
	ExpiresAt   time.Time  `gorm:"index" json:"expires_at"`
	RestoredAt  *time.Time `json:"restored_at,omitempty"`
}

func init() {
	db.RegisterModels(&RecycleBinEntry{})
	RegisterFeatureRoutes(registerBinRoutes)
	RegisterFeatureWorker("recycle-bin", binWorker)
}

// ─── capture ─────────────────────────────────────────────────────────────────

// pendingBin is an entry that is ready to be stored once the delete it belongs
// to has succeeded. Its methods are safe on nil, which is what a capture that
// was skipped or failed returns.
type pendingBin struct {
	kind, name, image, summary string
	size                       int64
	needsAdmin                 bool
	payload                    interface{}
}

// Save stores the entry. It never fails the caller: a problem is only logged.
func (p *pendingBin) Save(actorID int, actorName string) {
	if p == nil || db.GormDB == nil {
		return
	}
	raw, err := json.Marshal(p.payload)
	if err != nil || len(raw) > maxBinPayloadBytes {
		log.Printf("[Safety] recycle bin: %s %q is too large or unreadable to keep", p.kind, p.name)
		return
	}
	sealed, err := sealSecret(string(raw))
	if err != nil {
		log.Printf("[Safety] recycle bin: could not seal %s %q: %v", p.kind, p.name, err)
		return
	}
	entry := RecycleBinEntry{
		Kind: p.kind, Name: p.name, NodeID: NodeID, Image: p.image, Summary: p.summary, PayloadJSON: sealed, SizeBytes: p.size,
		NeedsAdmin: p.needsAdmin, ActorID: actorID, ActorName: actorName, ExpiresAt: time.Now().Add(binRetention),
	}
	if err := db.GormDB.Create(&entry).Error; err != nil {
		log.Printf("[Safety] recycle bin: could not keep %s %q: %v", p.kind, p.name, err)
		return
	}
	trimRecycleBin()
}

type binContainerPayload struct {
	Name       string                `json:"name"`
	Config     *container.Config     `json:"config"`
	HostConfig *container.HostConfig `json:"host_config"`
	Networks   map[string][]string   `json:"networks,omitempty"` // network name -> aliases
	WasRunning bool                  `json:"was_running"`
}

// newBinContainer prepares the entry for a container about to go (or just
// gone) from its inspect result. The LightHouse container itself is never kept.
func newBinContainer(insp container.InspectResponse) *pendingBin {
	name := strings.TrimPrefix(insp.Name, "/")
	if name == "" || insp.Config == nil {
		return nil
	}
	if isLightHouseSelfContainer(name, insp.Config.Image) {
		return nil
	}
	cfg := *insp.Config
	if len(cfg.Hostname) == 12 && strings.HasPrefix(insp.ID, cfg.Hostname) {
		cfg.Hostname = "" // the default hostname is the old container's ID
	}
	var hc container.HostConfig
	if insp.HostConfig != nil {
		hc = *insp.HostConfig
	}
	payload := binContainerPayload{Name: name, Config: &cfg, HostConfig: &hc, WasRunning: insp.State != nil && insp.State.Running}
	if insp.NetworkSettings != nil {
		payload.Networks = map[string][]string{}
		for netName, ep := range insp.NetworkSettings.Networks {
			var aliases []string
			if ep != nil {
				for _, a := range ep.Aliases {
					isID := a == insp.ID || (len(a) == 12 && strings.HasPrefix(insp.ID, a)) // Docker adds the ID as an alias
					if a != "" && !isID {
						aliases = append(aliases, a)
					}
				}
			}
			payload.Networks[netName] = aliases
		}
	}
	state := "stopped"
	if payload.WasRunning {
		state = "running"
	}
	size := int64(0)
	if insp.SizeRw != nil {
		size = *insp.SizeRw
	}
	return &pendingBin{
		kind: BinKindContainer, name: name, image: cfg.Image, summary: cfg.Image + " · was " + state, size: size,
		needsAdmin: containerAdminRestoreReason(&hc) != "", payload: payload,
	}
}

// prepareBinContainer inspects a container that is about to be removed. It
// returns nil when capture is not wanted or the container cannot be read.
func prepareBinContainer(ctx context.Context, cli *client.Client, id string, want bool) *pendingBin {
	if !want || cli == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, binDockerTimeout)
	defer cancel()
	res, err := cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil {
		return nil
	}
	return newBinContainer(res.Container)
}

type binStackPayload struct {
	Compose string `json:"compose"`
	Env     string `json:"env"`
}

// captureStackToBin keeps a deleted stack's definition.
func captureStackToBin(stack db.Stack, actorID int, actorName string) {
	(&pendingBin{
		kind: BinKindStack, name: stack.Name, summary: "docker-compose.yml and .env", size: int64(len(stack.ComposeContent) + len(stack.EnvContent)),
		payload: binStackPayload{Compose: stack.ComposeContent, Env: stack.EnvContent},
	}).Save(actorID, actorName)
}

type binNetworkPayload struct {
	Driver     string            `json:"driver"`
	EnableIPv4 bool              `json:"enable_ipv4"`
	EnableIPv6 bool              `json:"enable_ipv6"`
	Internal   bool              `json:"internal"`
	Attachable bool              `json:"attachable"`
	IPAM       network.IPAM      `json:"ipam"`
	Options    map[string]string `json:"options,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// prepareBinNetwork reads the settings of a network about to be removed.
// Docker's built-in networks and swarm networks are left out.
func prepareBinNetwork(ctx context.Context, cli *client.Client, idOrName string) *pendingBin {
	if cli == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, binDockerTimeout)
	defer cancel()
	res, err := cli.NetworkInspect(ctx, idOrName, client.NetworkInspectOptions{})
	if err != nil {
		return nil
	}
	n := res.Network
	switch n.Name {
	case "bridge", "host", "none", "":
		return nil
	}
	if n.Scope == "swarm" || n.Ingress || n.ConfigOnly {
		return nil
	}
	summary := n.Driver + " network"
	if len(n.IPAM.Config) > 0 && n.IPAM.Config[0].Subnet.IsValid() {
		summary += " · " + n.IPAM.Config[0].Subnet.String()
	}
	return &pendingBin{
		kind: BinKindNetwork, name: n.Name, summary: summary,
		payload: binNetworkPayload{Driver: n.Driver, EnableIPv4: n.EnableIPv4, EnableIPv6: n.EnableIPv6, Internal: n.Internal, Attachable: n.Attachable, IPAM: n.IPAM, Options: n.Options, Labels: n.Labels},
	}
}

type binVolumePayload struct {
	Driver     string            `json:"driver"`
	DriverOpts map[string]string `json:"driver_opts,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// prepareBinVolume reads the settings of a volume about to be removed. The
// data in it cannot be kept: only the volume's definition is.
func prepareBinVolume(ctx context.Context, cli *client.Client, name string) *pendingBin {
	if cli == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, binDockerTimeout)
	defer cancel()
	res, err := cli.VolumeInspect(ctx, name, client.VolumeInspectOptions{})
	if err != nil || res.Volume.Name == "" {
		return nil
	}
	v := res.Volume
	return &pendingBin{
		kind: BinKindVolume, name: v.Name, summary: "empty volume with the same name, driver and labels",
		payload: binVolumePayload{Driver: v.Driver, DriverOpts: v.Options, Labels: v.Labels},
	}
}

// ─── keeping the bin small ───────────────────────────────────────────────────

// pruneRecycleBin removes expired entries and the oldest beyond the cap.
func pruneRecycleBin(now time.Time) {
	if db.GormDB == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[Safety] recycle bin sweep crashed: %v", r)
		}
	}()
	if err := db.GormDB.Where("expires_at < ?", now).Delete(&RecycleBinEntry{}).Error; err != nil {
		log.Printf("[Safety] recycle bin: could not remove expired entries: %v", err)
	}
	trimRecycleBin()
}

func trimRecycleBin() {
	var stale []uint
	if err := db.GormDB.Model(&RecycleBinEntry{}).Order("created_at desc, id desc").Offset(maxBinEntries).Limit(maxBinEntries).Pluck("id", &stale).Error; err != nil || len(stale) == 0 {
		return
	}
	if err := db.GormDB.Where("id IN ?", stale).Delete(&RecycleBinEntry{}).Error; err != nil {
		log.Printf("[Safety] recycle bin: could not trim: %v", err)
	}
}

func binWorker(ctx context.Context, _ *client.Client) {
	ticker := time.NewTicker(binSweepInterval)
	defer ticker.Stop()
	for {
		pruneRecycleBin(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ─── who sees and restores what ──────────────────────────────────────────────

// binVisibleTo applies the visibility model: an administrator sees everything;
// anybody else sees only what matches their patterns, and for containers not
// what is excluded.
func binVisibleTo(claims *UserClaims, e RecycleBinEntry) bool {
	if claims.IsAdmin {
		return true
	}
	if !matchesAuthorizedContainer(claims.ID, e.Name) {
		return false
	}
	switch e.Kind {
	case BinKindContainer:
		return !isExcludedContainer(e.Name, e.Image)
	case BinKindStack:
		return canViewStacks(claims)
	case BinKindNetwork, BinKindVolume:
		return claims.CanDelete
	}
	return false
}

// binMayRestore says whether the caller may restore a visible entry. Anybody
// may undo their own delete of a network or volume; creating one is otherwise
// an administrator's job.
func binMayRestore(claims *UserClaims, e RecycleBinEntry) bool {
	if claims.IsAdmin {
		return true
	}
	if e.NeedsAdmin {
		return false
	}
	switch e.Kind {
	case BinKindContainer:
		return (claims.CanCreateDeployments || claims.CanStart) && CanStart
	case BinKindStack:
		return claims.CanCreateDeployments
	case BinKindNetwork, BinKindVolume:
		return claims.CanDelete && e.ActorID == claims.ID
	}
	return false
}

// containerAdminRestoreReason says why a container's saved settings go beyond
// what the create wizard offers non-administrators ("" when they do not):
// running privileged, sharing the host's namespaces, extra capabilities or
// devices, or mounting the host's sensitive paths.
func containerAdminRestoreReason(hc *container.HostConfig) string {
	switch {
	case hc == nil:
		return ""
	case hc.Privileged:
		return "it ran privileged"
	case string(hc.PidMode) == "host" || string(hc.IpcMode) == "host" || string(hc.UTSMode) == "host" || string(hc.UsernsMode) == "host":
		return "it shared the host's namespaces"
	case len(hc.CapAdd) > 0:
		return "it had extra Linux capabilities"
	case len(hc.Devices) > 0:
		return "it had host devices attached"
	case len(hc.SecurityOpt) > 0:
		return "it had custom security options"
	}
	for _, bind := range hc.Binds {
		if source, _, found := strings.Cut(bind, ":"); found && unsafeBindReason(source) != "" {
			return "it mounted " + source
		}
	}
	for _, m := range hc.Mounts {
		if m.Type == mount.TypeBind && unsafeBindReason(m.Source) != "" {
			return "it mounted " + m.Source
		}
	}
	return ""
}

// ─── REST ────────────────────────────────────────────────────────────────────

func registerBinRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/recycle-bin", handleGETRecycleBin())
	r.POST("/recycle-bin/:id/restore", handlePOSTRecycleBinRestore(cli))
	r.DELETE("/recycle-bin/:id", handleDELETERecycleBin())
}

type binEntryView struct {
	RecycleBinEntry
	CanRestore bool   `json:"can_restore"`
	Restorable bool   `json:"restorable"` // not already restored
	Note       string `json:"note"`
}

// binNote says plainly what a restore brings back and what it does not.
func binNote(kind string) string {
	switch kind {
	case BinKindContainer:
		return "Recreated from its saved settings. Files that only lived inside the container and the contents of anonymous volumes are not restored; named volumes and bind mounts are attached again if they still exist."
	case BinKindStack:
		return "The stack definition (compose file and .env) comes back. It is not deployed, and volumes removed with it are not restored."
	case BinKindNetwork:
		return "The network is recreated with its saved settings. Containers are not reattached."
	case BinKindVolume:
		return "An empty volume with the same name, driver and labels is created. The data that was in it is gone and is not restored."
	}
	return ""
}

func toBinView(claims *UserClaims, e RecycleBinEntry) binEntryView {
	return binEntryView{RecycleBinEntry: e, CanRestore: binMayRestore(claims, e), Restorable: e.RestoredAt == nil, Note: binNote(e.Kind)}
}

// handleGETRecycleBin lists what can still be restored. Nothing here carries a
// stored definition, only what a person needs to recognise the entry.
func handleGETRecycleBin() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := safetyCaller(c)
		if !ok {
			return nil
		}
		limit := defaultBinList
		if n, ok := parseUintParam(c.QueryParam("limit")); ok && n >= 1 && n <= maxBinList {
			limit = int(n)
		}
		q := db.GormDB.Model(&RecycleBinEntry{}).
			Select("id", "kind", "name", "node_id", "image", "summary", "size_bytes", "needs_admin", "actor_id", "actor_name", "created_at", "expires_at", "restored_at").
			Where("expires_at > ?", time.Now())
		if !pruneFlag(c.QueryParam("restored")) {
			q = q.Where("restored_at IS NULL")
		}
		if kind := c.QueryParam("kind"); kind != "" {
			switch kind {
			case BinKindContainer, BinKindStack, BinKindNetwork, BinKindVolume:
				q = q.Where("kind = ?", kind)
			default:
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "kind must be container, stack, network or volume"})
			}
		}
		var rows []RecycleBinEntry
		if err := q.Order("created_at desc, id desc").Limit(maxBinEntries).Find(&rows).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to load the recycle bin"})
		}
		views := make([]binEntryView, 0, limit)
		for _, e := range rows {
			if len(views) == limit {
				break
			}
			if binVisibleTo(claims, e) {
				views = append(views, toBinView(claims, e))
			}
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"entries": views, "retention_days": int(binRetention / (24 * time.Hour)), "can_purge": claims.IsAdmin})
	}
}

// binEntryFromParam loads an entry the caller may know about. An entry that is
// missing, expired or hidden from the caller is "not found" alike.
func binEntryFromParam(c echo.Context, claims *UserClaims) (RecycleBinEntry, bool) {
	if id, ok := parseUintParam(c.Param("id")); ok {
		var rows []RecycleBinEntry
		if err := db.GormDB.Where("id = ? AND expires_at > ?", id, time.Now()).Limit(1).Find(&rows).Error; err == nil && len(rows) == 1 && binVisibleTo(claims, rows[0]) {
			return rows[0], true
		}
	}
	_ = c.JSON(http.StatusNotFound, map[string]string{"error": "Entry not found"})
	return RecycleBinEntry{}, false
}

type binRestoreRequest struct {
	Start bool `json:"start"`
}

type binRestoreResult struct {
	Kind         string   `json:"kind"`
	Name         string   `json:"name"`
	ID           string   `json:"id,omitempty"`
	StackID      uint     `json:"stack_id,omitempty"`
	Message      string   `json:"message"`
	DataRestored bool     `json:"data_restored"`
	Started      bool     `json:"started,omitempty"`
	Warnings     []string `json:"warnings,omitempty"`
}

// binFailure is a restore that did not happen, with the HTTP status to report.
type binFailure struct {
	Status  int
	Message string
	Detail  string // raw text for the error explainer; never sent as is
}

func (f *binFailure) Error() string { return f.Message }

// handlePOSTRecycleBinRestore brings an entry back. It refuses to overwrite
// anything: a name that is taken again is a conflict.
func handlePOSTRecycleBinRestore(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := safetyCaller(c)
		if !ok {
			return nil
		}
		entry, ok := binEntryFromParam(c, claims)
		if !ok {
			return nil
		}
		if !binMayRestore(claims, entry) {
			msg := "Permission denied: you may not restore this entry"
			if entry.NeedsAdmin {
				msg = "Only an administrator may restore this container: its saved settings go beyond what other accounts may create"
			}
			return c.JSON(http.StatusForbidden, map[string]string{"error": msg})
		}
		if entry.RestoredAt != nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "This entry was already restored"})
		}
		if entry.NodeID != "" && entry.NodeID != NodeID {
			return c.JSON(http.StatusConflict, map[string]string{"error": "This entry belongs to node " + entry.NodeID + " and can only be restored there"})
		}
		var req binRestoreRequest
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
		}
		if req.Start && !claims.IsAdmin && !(claims.CanStart && CanStart) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied: starting a container needs the start permission"})
		}
		payload, err := openSecret(entry.PayloadJSON)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "The saved definition could not be read"})
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 90*time.Second)
		defer cancel()
		result, failure := restoreBinEntry(ctx, cli, claims, entry, payload, req)
		if failure != nil {
			logAudit(claims.ID, claims.Username, "RESTORE", binResource(entry), "Failed", failure.Message)
			body := map[string]interface{}{"error": failure.Message}
			if failure.Detail != "" {
				if explanation := ExplainDockerError(failure.Detail); explanation != nil {
					body["explanation"] = explanation
				}
			}
			return c.JSON(failure.Status, body)
		}

		now := time.Now()
		if err := db.GormDB.Model(&RecycleBinEntry{}).Where("id = ? AND restored_at IS NULL", entry.ID).Update("restored_at", now).Error; err != nil {
			log.Printf("[Safety] recycle bin: restored %s but could not mark it: %v", binResource(entry), err)
		}
		logAudit(claims.ID, claims.Username, "RESTORE", binResource(entry), "Success", "Restored from the recycle bin; "+binNote(entry.Kind))
		return c.JSON(http.StatusOK, result)
	}
}

func binResource(e RecycleBinEntry) string {
	if e.Kind == "" {
		return e.Name
	}
	return strings.ToUpper(e.Kind[:1]) + e.Kind[1:] + ":" + e.Name
}

// handleDELETERecycleBin removes an entry for good. Administrators only.
func handleDELETERecycleBin() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := safetyCaller(c)
		if !ok {
			return nil
		}
		if !claims.IsAdmin {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied: only an administrator may empty the recycle bin"})
		}
		entry, ok := binEntryFromParam(c, claims)
		if !ok {
			return nil
		}
		if err := db.GormDB.Where("id = ?", entry.ID).Delete(&RecycleBinEntry{}).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to remove the entry"})
		}
		logAudit(claims.ID, claims.Username, "PURGE", binResource(entry), "Success", "Removed from the recycle bin")
		return c.JSON(http.StatusOK, map[string]string{"message": "Entry removed"})
	}
}

// ─── restoring ───────────────────────────────────────────────────────────────

func restoreBinEntry(ctx context.Context, cli *client.Client, claims *UserClaims, entry RecycleBinEntry, payload string, req binRestoreRequest) (*binRestoreResult, *binFailure) {
	switch entry.Kind {
	case BinKindContainer:
		return restoreBinContainer(ctx, cli, claims, entry, payload, req)
	case BinKindStack:
		return restoreBinStack(claims, entry, payload)
	case BinKindNetwork:
		return restoreBinNetwork(ctx, cli, entry, payload)
	case BinKindVolume:
		return restoreBinVolume(ctx, cli, entry, payload)
	}
	return nil, &binFailure{Status: http.StatusBadRequest, Message: "This kind of entry cannot be restored"}
}

func unreadable(err error) *binFailure {
	return &binFailure{Status: http.StatusInternalServerError, Message: "The saved definition could not be read", Detail: err.Error()}
}

func dockerFailure(what string, err error) *binFailure {
	return &binFailure{Status: http.StatusBadGateway, Message: what + " failed: " + cleanMessage(err.Error()), Detail: err.Error()}
}

func restoreBinContainer(ctx context.Context, cli *client.Client, claims *UserClaims, entry RecycleBinEntry, payload string, req binRestoreRequest) (*binRestoreResult, *binFailure) {
	if cli == nil {
		return nil, &binFailure{Status: http.StatusServiceUnavailable, Message: "Docker is unavailable"}
	}
	var p binContainerPayload
	if err := json.Unmarshal([]byte(payload), &p); err != nil || p.Config == nil {
		return nil, unreadable(errors.New("invalid container definition"))
	}
	// The saved settings are checked again, not trusted: the entry says whether
	// an administrator is needed, and the settings must agree.
	if reason := containerAdminRestoreReason(p.HostConfig); reason != "" && !claims.IsAdmin {
		return nil, &binFailure{Status: http.StatusForbidden, Message: "Only an administrator may restore this container: " + reason}
	}
	if isLightHouseSelfContainer(p.Name, p.Config.Image) {
		return nil, &binFailure{Status: http.StatusForbidden, Message: "The LightHouse container cannot be restored from the bin"}
	}

	if _, err := cli.ContainerInspect(ctx, p.Name, client.ContainerInspectOptions{}); err == nil {
		return nil, &binFailure{Status: http.StatusConflict, Message: fmt.Sprintf("A container named %q already exists. Rename or remove it first.", p.Name)}
	}

	networks := make([]string, 0, len(p.Networks))
	for name := range p.Networks {
		switch name {
		case "bridge", "host", "none":
		default:
			networks = append(networks, name)
		}
	}
	sort.Strings(networks)
	mode := ""
	if p.HostConfig != nil {
		mode = string(p.HostConfig.NetworkMode)
	}
	primary := ""
	for _, n := range networks {
		if n == mode {
			primary = n
		}
	}
	if primary == "" && (mode == "" || mode == "default") && len(networks) > 0 {
		primary = networks[0]
		if p.HostConfig == nil {
			p.HostConfig = &container.HostConfig{}
		}
		p.HostConfig.NetworkMode = container.NetworkMode(primary)
	}

	opts := client.ContainerCreateOptions{Config: p.Config, HostConfig: p.HostConfig, Name: p.Name}
	if primary != "" {
		opts.NetworkingConfig = &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{primary: {Aliases: p.Networks[primary]}}}
	}
	created, err := cli.ContainerCreate(ctx, opts)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "conflict") {
			return nil, &binFailure{Status: http.StatusConflict, Message: fmt.Sprintf("A container named %q already exists. Rename or remove it first.", p.Name), Detail: err.Error()}
		}
		return nil, dockerFailure("Recreating the container", err)
	}

	result := &binRestoreResult{Kind: BinKindContainer, Name: p.Name, ID: created.ID, Warnings: created.Warnings}
	for _, n := range networks {
		if n == primary {
			continue
		}
		if _, err := cli.NetworkConnect(ctx, n, client.NetworkConnectOptions{Container: created.ID, EndpointConfig: &network.EndpointSettings{Aliases: p.Networks[n]}}); err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("It could not be attached to network %q again: it may no longer exist.", n))
		}
	}
	result.Message = fmt.Sprintf("Container %s was recreated from its saved settings. Files that lived only inside it and the contents of anonymous volumes are not restored.", p.Name)
	if req.Start {
		if _, err := cli.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
			result.Warnings = append(result.Warnings, "It was recreated but could not be started: "+cleanMessage(err.Error()))
		} else {
			result.Started = true
		}
	}
	return result, nil
}

func restoreBinStack(claims *UserClaims, entry RecycleBinEntry, payload string) (*binRestoreResult, *binFailure) {
	var p binStackPayload
	if err := json.Unmarshal([]byte(payload), &p); err != nil {
		return nil, unreadable(err)
	}
	var taken int64
	if err := db.GormDB.Model(&db.Stack{}).Where("name = ?", entry.Name).Count(&taken).Error; err != nil {
		return nil, &binFailure{Status: http.StatusInternalServerError, Message: "Failed to check for an existing stack"}
	}
	if taken > 0 {
		return nil, &binFailure{Status: http.StatusConflict, Message: fmt.Sprintf("A stack named %q already exists. Rename or delete it first.", entry.Name)}
	}
	stack := db.Stack{Name: entry.Name, ComposeContent: p.Compose, EnvContent: p.Env, Status: "stopped"}
	if err := db.GormDB.Create(&stack).Error; err != nil {
		return nil, &binFailure{Status: http.StatusConflict, Message: fmt.Sprintf("A stack named %q already exists. Rename or delete it first.", entry.Name)}
	}
	recordStackRevision(stack, RevisionSourceCreate, "Restored from the recycle bin", claims.ID, claims.Username)
	return &binRestoreResult{
		Kind: BinKindStack, Name: stack.Name, StackID: stack.ID,
		Message: fmt.Sprintf("Stack %s was restored as a definition. It is stopped: deploy it when you are ready. Volumes removed with it are not restored.", stack.Name),
	}, nil
}

func restoreBinNetwork(ctx context.Context, cli *client.Client, entry RecycleBinEntry, payload string) (*binRestoreResult, *binFailure) {
	if cli == nil {
		return nil, &binFailure{Status: http.StatusServiceUnavailable, Message: "Docker is unavailable"}
	}
	var p binNetworkPayload
	if err := json.Unmarshal([]byte(payload), &p); err != nil {
		return nil, unreadable(err)
	}
	if _, err := cli.NetworkInspect(ctx, entry.Name, client.NetworkInspectOptions{}); err == nil {
		return nil, &binFailure{Status: http.StatusConflict, Message: fmt.Sprintf("A network named %q already exists.", entry.Name)}
	}
	ipam := p.IPAM
	created, err := cli.NetworkCreate(ctx, entry.Name, client.NetworkCreateOptions{
		Driver: p.Driver, EnableIPv4: &p.EnableIPv4, EnableIPv6: &p.EnableIPv6, IPAM: &ipam, Internal: p.Internal, Attachable: p.Attachable, Options: p.Options, Labels: p.Labels,
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "already exists") {
			return nil, &binFailure{Status: http.StatusConflict, Message: fmt.Sprintf("A network named %q already exists.", entry.Name), Detail: err.Error()}
		}
		return nil, dockerFailure("Recreating the network", err)
	}
	return &binRestoreResult{
		Kind: BinKindNetwork, Name: entry.Name, ID: created.ID, Warnings: created.Warning,
		Message: fmt.Sprintf("Network %s was recreated. Containers that used it are not attached to it again.", entry.Name),
	}, nil
}

func restoreBinVolume(ctx context.Context, cli *client.Client, entry RecycleBinEntry, payload string) (*binRestoreResult, *binFailure) {
	if cli == nil {
		return nil, &binFailure{Status: http.StatusServiceUnavailable, Message: "Docker is unavailable"}
	}
	var p binVolumePayload
	if err := json.Unmarshal([]byte(payload), &p); err != nil {
		return nil, unreadable(err)
	}
	// Docker answers a create for an existing volume with that volume, so look first.
	if _, err := cli.VolumeInspect(ctx, entry.Name, client.VolumeInspectOptions{}); err == nil {
		return nil, &binFailure{Status: http.StatusConflict, Message: fmt.Sprintf("A volume named %q already exists.", entry.Name)}
	}
	if _, err := cli.VolumeCreate(ctx, client.VolumeCreateOptions{Name: entry.Name, Driver: p.Driver, DriverOpts: p.DriverOpts, Labels: p.Labels}); err != nil {
		return nil, dockerFailure("Recreating the volume", err)
	}
	return &binRestoreResult{
		Kind: BinKindVolume, Name: entry.Name,
		Message: fmt.Sprintf("Volume %s was recreated empty. The data that was in it was deleted with it and is not restored.", entry.Name),
	}, nil
}
