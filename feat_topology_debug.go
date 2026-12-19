package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
)

// DebugSidecarSession tracks ephemeral debug containers so they are reaped on TTL expiry.
type DebugSidecarSession struct {
	ID              uint      `gorm:"primaryKey" json:"id"`
	SidecarID       string    `gorm:"uniqueIndex;size:128;not null" json:"sidecar_id"`
	TargetContainer string    `gorm:"size:128;not null" json:"target_container"`
	CreatedBy       string    `gorm:"size:128;not null" json:"created_by"`
	ExpiresAt       time.Time `gorm:"index;not null" json:"expires_at"`
	CreatedAt       time.Time `gorm:"autoCreateTime" json:"created_at"`
}

func init() {
	db.RegisterModels(&DebugSidecarSession{})

	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.POST("/diagnostics/network", handlePOSTNetworkDiagnostic())
		r.GET("/admin/volumes/browse", handleGETAdminVolumeBrowse(cli))
		r.POST("/admin/containers/:id/debug-sidecar", handlePOSTDebugSidecar(cli))
		r.DELETE("/admin/containers/:id/debug-sidecar", handleDELETEDebugSidecar(cli))
	})

	RegisterFeatureWorker("topology-sidecar-reaper", func(ctx context.Context, cli *client.Client) {
		t := time.NewTicker(1 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				reapExpiredDebugSidecars(ctx, cli)
			}
		}
	})
}

var (
	diagHostRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$`)
	volNameRe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
)

const debugHelperImage = "alpine:latest"

// ensureHelperImage makes sure ref is present locally, pulling it when it is not.
func ensureHelperImage(ctx context.Context, cli *client.Client, ref string) error {
	if _, err := cli.ImageInspect(ctx, ref); err == nil {
		return nil
	}
	reader, err := cli.ImagePull(ctx, ref, client.ImagePullOptions{})
	if err != nil {
		return err
	}
	defer reader.Close()
	_, err = io.Copy(io.Discard, reader)
	return err
}

// handlePOSTNetworkDiagnostic probes a host from the LightHouse server. It can
// reach anything the server can, so it is limited to administrators.
func handlePOSTNetworkDiagnostic() echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var req struct {
			TargetHost string `json:"target_host"`
			Port       int    `json:"port"`
			Mode       string `json:"mode"` // dns, tcp
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		req.TargetHost = strings.TrimSpace(req.TargetHost)
		if !diagHostRe.MatchString(req.TargetHost) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid target_host"})
		}
		mode := strings.ToLower(strings.TrimSpace(req.Mode))
		if mode == "" {
			mode = "dns"
		}
		if mode != "dns" && mode != "tcp" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "mode must be dns or tcp"})
		}
		if mode == "tcp" && (req.Port < 1 || req.Port > 65535) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "port must be 1..65535"})
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 3*time.Second)
		defer cancel()
		start := time.Now()
		res := map[string]interface{}{
			"mode":        mode,
			"target_host": req.TargetHost,
		}

		if mode == "dns" {
			addrs, err := net.DefaultResolver.LookupHost(ctx, req.TargetHost)
			res["latency_ms"] = time.Since(start).Milliseconds()
			if err != nil {
				res["ok"] = false
				res["error"] = err.Error()
			} else {
				res["ok"] = true
				res["addresses"] = addrs
			}
		} else {
			res["port"] = req.Port
			addr := net.JoinHostPort(req.TargetHost, fmt.Sprintf("%d", req.Port))
			conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", addr)
			res["latency_ms"] = time.Since(start).Milliseconds()
			if err != nil {
				res["ok"] = false
				res["error"] = err.Error()
			} else {
				_ = conn.Close()
				res["ok"] = true
			}
		}

		logAuditCtx(c, user.ID, user.Username, "DIAGNOSTICS_NETWORK", req.TargetHost, "Success", fmt.Sprintf("Ran %s diagnostic against %s", mode, req.TargetHost))
		return c.JSON(http.StatusOK, res)
	}
}

func sanitizeVolumeSubpath(raw string) (string, error) {
	cleaned := path.Clean("/" + strings.TrimSpace(raw))
	if len(cleaned) > 256 || strings.ContainsRune(cleaned, '\x00') {
		return "", fmt.Errorf("invalid path")
	}
	return cleaned, nil
}

func handleGETAdminVolumeBrowse(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		vol := strings.TrimSpace(c.QueryParam("volume"))
		if !volNameRe.MatchString(vol) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid volume name"})
		}
		sub, err := sanitizeVolumeSubpath(c.QueryParam("path"))
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid path"})
		}
		if cli == nil {
			return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Docker unavailable"})
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 30*time.Second)
		defer cancel()

		// Mounting a volume that does not exist would create it.
		if _, err := cli.VolumeInspect(ctx, vol, client.VolumeInspectOptions{}); err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Volume not found"})
		}
		if err := ensureHelperImage(ctx, cli, debugHelperImage); err != nil {
			return c.JSON(http.StatusBadGateway, map[string]string{"error": "Helper image unavailable"})
		}

		pids := int64(32)
		created, err := cli.ContainerCreate(ctx, client.ContainerCreateOptions{
			Config: &container.Config{
				Image: debugHelperImage,
				Cmd:   []string{"ls", "-la", path.Join("/vol", sub)},
			},
			HostConfig: &container.HostConfig{
				NetworkMode:    "none",
				ReadonlyRootfs: true,
				CapDrop:        []string{"ALL"},
				SecurityOpt:    []string{"no-new-privileges"},
				Resources:      container.Resources{Memory: 64 << 20, PidsLimit: &pids},
				Mounts: []mount.Mount{{
					Type:     mount.TypeVolume,
					Source:   vol,
					Target:   "/vol",
					ReadOnly: true,
				}},
			},
		})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to browse volume"})
		}
		defer func() {
			rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer rcancel()
			_, _ = cli.ContainerRemove(rctx, created.ID, client.ContainerRemoveOptions{Force: true})
		}()
		if _, err := cli.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to browse volume"})
		}
		var out bytes.Buffer
		rc, err := cli.ContainerLogs(ctx, created.ID, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true, Follow: true})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to read directory listing"})
		}
		// The stream is stdcopy-framed; a read cut short by the size cap is not an error.
		_, _ = stdcopy.StdCopy(&out, &out, io.LimitReader(rc, 256*1024))
		_ = rc.Close()

		logAuditCtx(c, admin.ID, admin.Username, "VOLUME_BROWSE", vol, "Success", "Browsed volume "+vol+":"+sub)
		return c.JSON(http.StatusOK, map[string]interface{}{
			"volume": vol,
			"path":   sub,
			"output": clipRunes(out.String(), 64*1024),
		})
	}
}

func handlePOSTDebugSidecar(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		cid := strings.TrimSpace(c.Param("id"))
		if !isValidContainerID(cid) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container id"})
		}
		var req struct {
			Image      string `json:"image"`
			TTLMinutes int    `json:"ttl_minutes"`
			NetAdmin   bool   `json:"net_admin"`
			SysPtrace  bool   `json:"sys_ptrace"`
		}
		_ = c.Bind(&req)
		if req.TTLMinutes <= 0 || req.TTLMinutes > 60 {
			req.TTLMinutes = 15
		}
		img := strings.TrimSpace(req.Image)
		if img == "" {
			img = debugHelperImage
		}
		if !catalogImageRefRe.MatchString(img) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid image reference"})
		}
		if cli == nil {
			return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Docker unavailable"})
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 60*time.Second)
		defer cancel()
		target, aerr := resolveVisibleContainer(ctx, cli, admin.ID, true, true, cid)
		if aerr != nil {
			return c.JSON(aerr.Status, map[string]string{"error": aerr.Message})
		}
		var active int64
		if err := db.GormDB.Model(&DebugSidecarSession{}).Where("target_container = ? AND expires_at >= ?", target.ID, time.Now().UTC()).Count(&active).Error; err == nil && active > 0 {
			return c.JSON(http.StatusConflict, map[string]string{"error": "A debug sidecar is already running for this container"})
		}
		if err := ensureHelperImage(ctx, cli, img); err != nil {
			return c.JSON(http.StatusBadGateway, map[string]string{"error": "Sidecar image unavailable"})
		}

		var capAdd []string
		if req.NetAdmin {
			capAdd = append(capAdd, "NET_ADMIN")
		}
		if req.SysPtrace {
			capAdd = append(capAdd, "SYS_PTRACE")
		}

		pids := int64(128)
		created, err := cli.ContainerCreate(ctx, client.ContainerCreateOptions{
			Config: &container.Config{
				Image:  img,
				Cmd:    []string{"sleep", fmt.Sprintf("%d", req.TTLMinutes*60)},
				Labels: map[string]string{"lighthouse.debug-sidecar": target.ID},
			},
			HostConfig: &container.HostConfig{
				NetworkMode:    container.NetworkMode("container:" + target.ID),
				ReadonlyRootfs: true,
				CapDrop:        []string{"ALL"},
				CapAdd:         capAdd,
				SecurityOpt:    []string{"no-new-privileges"},
				Resources:      container.Resources{Memory: 256 << 20, PidsLimit: &pids},
				AutoRemove:     true,
			},
		})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to launch debug sidecar"})
		}
		if _, err := cli.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
			rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer rcancel()
			_, _ = cli.ContainerRemove(rctx, created.ID, client.ContainerRemoveOptions{Force: true})
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to start debug sidecar"})
		}

		sess := DebugSidecarSession{
			SidecarID:       created.ID,
			TargetContainer: target.ID,
			CreatedBy:       admin.Username,
			ExpiresAt:       time.Now().UTC().Add(time.Duration(req.TTLMinutes) * time.Minute),
		}
		if err := db.GormDB.Create(&sess).Error; err != nil {
			// Without a session row nothing would ever reap it.
			_, _ = cli.ContainerStop(ctx, created.ID, client.ContainerStopOptions{})
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to record debug sidecar"})
		}
		logAuditCtx(c, admin.ID, admin.Username, "DEBUG_SIDECAR_START", target.Name, "Success", fmt.Sprintf("Started debug sidecar %s (TTL %dm)", created.ID, req.TTLMinutes))
		return c.JSON(http.StatusCreated, sess)
	}
}

func handleDELETEDebugSidecar(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		cid := strings.TrimSpace(c.Param("id"))
		if !isValidContainerID(cid) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container id"})
		}
		targetID := cid
		if cli != nil {
			if target, aerr := resolveVisibleContainer(c.Request().Context(), cli, admin.ID, true, true, cid); aerr == nil {
				targetID = target.ID
			}
		}
		var sessions []DebugSidecarSession
		if err := db.GormDB.Where("target_container = ?", targetID).Find(&sessions).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to look up debug sidecars")
		}
		for _, s := range sessions {
			if cli != nil {
				_, _ = cli.ContainerStop(c.Request().Context(), s.SidecarID, client.ContainerStopOptions{})
			}
			_ = db.GormDB.Delete(&s).Error
		}
		logAuditCtx(c, admin.ID, admin.Username, "DEBUG_SIDECAR_STOP", cid, "Success", "Stopped debug sidecar(s)")
		return c.JSON(http.StatusOK, map[string]int{"stopped": len(sessions)})
	}
}

func reapExpiredDebugSidecars(ctx context.Context, cli *client.Client) {
	if db.GormDB == nil {
		return
	}
	var expired []DebugSidecarSession
	if err := db.GormDB.Where("expires_at < ?", time.Now().UTC()).Find(&expired).Error; err != nil {
		return
	}
	for _, s := range expired {
		if cli != nil {
			_, _ = cli.ContainerStop(ctx, s.SidecarID, client.ContainerStopOptions{})
		}
		_ = db.GormDB.Delete(&s).Error
	}
}
