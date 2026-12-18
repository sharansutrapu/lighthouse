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

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
	"github.com/labstack/echo/v4"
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
		r.POST("/diagnostics/network", handlePOSTNetworkDiagnostic(cli))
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
	diagHostRe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$`)
	volNameRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
)

func handlePOSTNetworkDiagnostic(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		user, ok := liveCaller(c)
		if !ok {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		var req struct {
			ContainerID string `json:"container_id"`
			TargetHost  string `json:"target_host"`
			Port        int    `json:"port"`
			Mode        string `json:"mode"` // dns, tcp
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		req.TargetHost = strings.TrimSpace(req.TargetHost)
		if !diagHostRe.MatchString(req.TargetHost) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid target_host"})
		}
		if req.ContainerID != "" {
			if !isValidContainerID(req.ContainerID) {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container_id"})
			}
			if cli != nil {
				if _, aerr := resolveVisibleContainer(c.Request().Context(), cli, user.ID, user.IsAdmin, true, req.ContainerID); aerr != nil {
					return c.JSON(aerr.Status, map[string]string{"error": aerr.Message})
				}
			}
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
			"port":        req.Port,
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

		logAuditCtx(c, user.ID, user.Username, "DIAGNOSTICS_NETWORK", req.TargetHost, "success", fmt.Sprintf("Ran %s diagnostic against %s", mode, req.TargetHost))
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
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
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

		ctx, cancel := context.WithTimeout(c.Request().Context(), 8*time.Second)
		defer cancel()

		targetPath := path.Join("/vol", sub)
		created, err := cli.ContainerCreate(ctx, client.ContainerCreateOptions{
			Config: &container.Config{
				Image: "alpine:latest",
				Cmd:   []string{"ls", "-la", targetPath},
			},
			HostConfig: &container.HostConfig{
				NetworkMode:    "none",
				ReadonlyRootfs: true,
				CapDrop:        []string{"ALL"},
				AutoRemove:     true,
				Mounts: []mount.Mount{{
					Type:     mount.TypeVolume,
					Source:   vol,
					Target:   "/vol",
					ReadOnly: true,
				}},
			},
		})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("Failed to browse volume: %v", err)})
		}
		_, _ = cli.ContainerStart(ctx, created.ID, client.ContainerStartOptions{})
		rc, err := cli.ContainerLogs(ctx, created.ID, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true, Follow: true})
		var out bytes.Buffer
		if err == nil && rc != nil {
			_, _ = io.Copy(&out, io.LimitReader(rc, 64*1024))
			_ = rc.Close()
		}

		logAuditCtx(c, admin.ID, admin.Username, "VOLUME_BROWSE", vol, "success", "Browsed volume "+vol+":"+sub)
		return c.JSON(http.StatusOK, map[string]interface{}{
			"volume": vol,
			"path":   sub,
			"output": out.String(),
		})
	}
}

func handlePOSTDebugSidecar(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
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
			img = "alpine:latest"
		}
		if cli == nil {
			return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Docker unavailable"})
		}

		var capAdd []string
		if req.NetAdmin {
			capAdd = append(capAdd, "NET_ADMIN")
		}
		if req.SysPtrace {
			capAdd = append(capAdd, "SYS_PTRACE")
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 10*time.Second)
		defer cancel()
		created, err := cli.ContainerCreate(ctx, client.ContainerCreateOptions{
			Config: &container.Config{
				Image: img,
				Cmd:   []string{"sleep", fmt.Sprintf("%d", req.TTLMinutes*60)},
			},
			HostConfig: &container.HostConfig{
				NetworkMode:    container.NetworkMode("container:" + cid),
				ReadonlyRootfs: true,
				CapDrop:        []string{"ALL"},
				CapAdd:         capAdd,
				AutoRemove:     true,
			},
		})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("Failed to launch debug sidecar: %v", err)})
		}
		_, _ = cli.ContainerStart(ctx, created.ID, client.ContainerStartOptions{})

		sess := DebugSidecarSession{
			SidecarID:       created.ID,
			TargetContainer: cid,
			CreatedBy:       admin.Username,
			ExpiresAt:       time.Now().UTC().Add(time.Duration(req.TTLMinutes) * time.Minute),
		}
		_ = db.GormDB.Create(&sess).Error
		logAuditCtx(c, admin.ID, admin.Username, "DEBUG_SIDECAR_START", cid, "success", fmt.Sprintf("Started debug sidecar %s (TTL %dm)", created.ID, req.TTLMinutes))
		return c.JSON(http.StatusCreated, sess)
	}
}

func handleDELETEDebugSidecar(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		cid := strings.TrimSpace(c.Param("id"))
		if !isValidContainerID(cid) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container id"})
		}
		var sessions []DebugSidecarSession
		_ = db.GormDB.Where("target_container = ?", cid).Find(&sessions).Error
		for _, s := range sessions {
			if cli != nil {
				_, _ = cli.ContainerStop(c.Request().Context(), s.SidecarID, client.ContainerStopOptions{})
			}
			_ = db.GormDB.Delete(&s).Error
		}
		logAuditCtx(c, admin.ID, admin.Username, "DEBUG_SIDECAR_STOP", cid, "success", "Stopped debug sidecar(s)")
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
