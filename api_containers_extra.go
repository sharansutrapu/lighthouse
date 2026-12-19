package main

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
	"lighthouse/alerts"
)

// RegisterContainerExtraRoutes registers Container Creation Wizard,
// Dynamic Resource Tuning, and In-Browser File Explorer endpoints.
func RegisterContainerExtraRoutes(r *echo.Group, cli *client.Client) {
	// 1. Container Creation Wizard
	r.POST("/containers/create", handlePOSTContainersCreate(cli))

	// 2. Dynamic Resource Tuning (docker update)
	r.POST("/containers/:id/update", handlePOSTContainersUpdate(cli))

	// 3. In-Browser File Explorer for Containers
	r.GET("/containers/:id/files", handleGETContainerFiles(cli))
	r.GET("/containers/:id/files/content", handleGETContainerFileContent(cli))
	r.PUT("/containers/:id/files/content", handlePUTContainerFileContent(cli))
	r.GET("/containers/:id/files/download", handleGETContainerFileDownload(cli))
	r.POST("/containers/:id/files/upload", handlePOSTContainerFileUpload(cli))
}

// ─── 1. Container Creation Wizard ─────────────────────────────────────────────

type ContainerCreateRequest struct {
	Name          string            `json:"name"`
	Image         string            `json:"image"`
	Command       string            `json:"command"`
	Ports         []string          `json:"ports"`          // e.g. ["8080:80", "3000:3000/tcp"]
	Env           []string          `json:"env"`            // e.g. ["PORT=3000", "ENV=prod"]
	Volumes       []string          `json:"volumes"`        // e.g. ["my-data:/data", "/host/path:/container/path:rw"]
	RestartPolicy string            `json:"restart_policy"` // "no", "always", "unless-stopped", "on-failure"
	Network       string            `json:"network"`
	MemoryMB      int64             `json:"memory_mb"`
	CPUShares     int64             `json:"cpu_shares"`
	Labels        map[string]string `json:"labels,omitempty"`
	Start         bool              `json:"start"`
	ApprovalID    uint              `json:"approval_id,omitempty"`
}

var validRestartPolicies = map[string]bool{"": true, "no": true, "always": true, "unless-stopped": true, "on-failure": true}

// maxContainerMemoryMB keeps MB-to-bytes conversions far from int64 overflow.
const maxContainerMemoryMB = 1 << 30

var hostPortPattern = regexp.MustCompile(`^[0-9]{1,5}(-[0-9]{1,5})?$`)

// portSpecError is shown to the user as written, hence the capitalised message.
type portSpecError string

func (e portSpecError) Error() string { return string(e) }

func badPortSpec(format string, args ...any) error {
	return portSpecError(fmt.Sprintf(format, args...))
}

// validHostPortRange checks a host port or "low-high" range that already has
// the right shape: every number must be a valid port and a range must ascend.
func validHostPortRange(s string) bool {
	prev := -1
	for _, part := range strings.Split(s, "-") {
		n, err := strconv.Atoi(part)
		if err != nil || n > 65535 || n < prev {
			return false
		}
		prev = n
	}
	return true
}

// parseContainerPorts reads "[ip:]hostPort:containerPort[/proto]" and
// "containerPort[/proto]" specs. A spec it cannot read is an error instead of
// being dropped, so a port is never silently left unpublished.
func parseContainerPorts(specs []string) (network.PortSet, network.PortMap, error) {
	exposed := make(network.PortSet)
	bindings := make(network.PortMap)
	for _, raw := range specs {
		spec := strings.TrimSpace(raw)
		if spec == "" {
			continue
		}
		proto := "tcp"
		if i := strings.LastIndex(spec, "/"); i >= 0 {
			proto = strings.ToLower(spec[i+1:])
			spec = spec[:i]
		}
		if proto != "tcp" && proto != "udp" && proto != "sctp" {
			return nil, nil, badPortSpec("Invalid port mapping %q: protocol must be tcp, udp or sctp", raw)
		}

		var hostIP, hostPort, ctrPort string
		if strings.HasPrefix(spec, "[") {
			end := strings.Index(spec, "]")
			if end < 0 {
				return nil, nil, badPortSpec("Invalid port mapping %q", raw)
			}
			hostIP = spec[1:end]
			parts := strings.Split(strings.TrimPrefix(spec[end+1:], ":"), ":")
			if len(parts) != 2 {
				return nil, nil, badPortSpec("Invalid port mapping %q", raw)
			}
			hostPort, ctrPort = parts[0], parts[1]
		} else {
			parts := strings.Split(spec, ":")
			switch len(parts) {
			case 1:
				ctrPort = parts[0]
			case 2:
				hostPort, ctrPort = parts[0], parts[1]
			case 3:
				hostIP, hostPort, ctrPort = parts[0], parts[1], parts[2]
			default:
				return nil, nil, badPortSpec("Invalid port mapping %q", raw)
			}
		}

		key, err := network.ParsePort(ctrPort + "/" + proto)
		if err != nil || key.Num() == 0 {
			return nil, nil, badPortSpec("Invalid container port in %q", raw)
		}
		exposed[key] = struct{}{}
		if hostPort == "" && hostIP == "" {
			continue
		}
		if !hostPortPattern.MatchString(hostPort) || !validHostPortRange(hostPort) {
			return nil, nil, badPortSpec("Invalid host port in %q", raw)
		}
		binding := network.PortBinding{HostPort: hostPort}
		if hostIP != "" {
			addr, err := netip.ParseAddr(hostIP)
			if err != nil {
				return nil, nil, badPortSpec("Invalid host IP in %q", raw)
			}
			binding.HostIP = addr
		}
		bindings[key] = append(bindings[key], binding)
	}
	return exposed, bindings, nil
}

func handlePOSTContainersCreate(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !userClaims.IsAdmin && !userClaims.CanCreateDeployments && !userClaims.CanStart {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}

		if !CanStart {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Host server disabled ALLOW_START flag"})
		}

		var req ContainerCreateRequest
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container payload"})
		}

		req.Name = strings.TrimSpace(req.Name)
		req.Image = strings.TrimSpace(req.Image)
		req.Network = strings.TrimSpace(req.Network)
		if req.Image == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Container image is required"})
		}
		if !validRestartPolicies[req.RestartPolicy] {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid restart policy"})
		}
		if req.MemoryMB < 0 || req.MemoryMB > maxContainerMemoryMB || req.CPUShares < 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Memory and CPU shares must be positive values within range"})
		}
		exposedPorts, portBindings, err := parseContainerPorts(req.Ports)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		var cmd []string
		if strings.TrimSpace(req.Command) != "" {
			if cmd, err = shellSplit(req.Command); err != nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid command: " + err.Error()})
			}
		}
		if req.Name != "" {
			if !isValidContainerID(req.Name) {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container name"})
			}
			if !userClaims.IsAdmin && isExcludedContainer(req.Name, req.Image) {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Cannot create a container with an excluded or platform name"})
			}
		}
		if !userClaims.IsAdmin && strings.HasPrefix(strings.ToLower(strings.TrimSpace(req.Network)), "container:") {
			targetCtr := strings.TrimSpace(req.Network[len("container:"):])
			if isExcludedContainer(targetCtr, "") {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Cannot attach to an excluded or platform container network"})
			}
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 60*time.Second)
		defer cancel()

		policyQuotaMu.Lock()
		policyRes, approvalID, policyStatus, policyErr := policyEnforceContainerCreate(ctx, cli, userClaims, req)
		if policyStatus != http.StatusOK {
			policyQuotaMu.Unlock()
			return c.JSON(policyStatus, map[string]interface{}{
				"error":       policyErr,
				"policy":      policyRes,
				"approval_id": approvalID,
			})
		}

		// Prepare container config
		cfg := &container.Config{
			Image:        req.Image,
			Env:          req.Env,
			Labels:       req.Labels,
			Cmd:          cmd,
			ExposedPorts: exposedPorts,
		}

		// Configure HostConfig
		hostConfig := &container.HostConfig{
			PortBindings: portBindings,
			Binds:        req.Volumes,
		}

		if req.RestartPolicy != "" {
			hostConfig.RestartPolicy = container.RestartPolicy{
				Name: container.RestartPolicyMode(req.RestartPolicy),
			}
		} else {
			hostConfig.RestartPolicy = container.RestartPolicy{Name: container.RestartPolicyUnlessStopped}
		}

		if req.MemoryMB > 0 {
			hostConfig.Memory = req.MemoryMB * 1024 * 1024
		}
		if req.CPUShares > 0 {
			hostConfig.CPUShares = req.CPUShares
		}

		networkingConfig := &network.NetworkingConfig{}
		if req.Network != "" && req.Network != "default" {
			hostConfig.NetworkMode = container.NetworkMode(req.Network)
		}

		createOpts := client.ContainerCreateOptions{
			Config:           cfg,
			HostConfig:       hostConfig,
			NetworkingConfig: networkingConfig,
			Name:             req.Name,
		}

		createResp, err := cli.ContainerCreate(ctx, createOpts)
		if err != nil && strings.Contains(err.Error(), "No such image") {
			// The image is not local: pull it (with stored credentials for its registry) and retry.
			pullOpts := client.ImagePullOptions{}
			if reg := findRegistryForImage(req.Image); reg != nil {
				pullOpts.RegistryAuth = encodeRegistryAuth(reg)
			}
			reader, pullErr := cli.ImagePull(ctx, req.Image, pullOpts)
			if pullErr == nil {
				_, _ = io.Copy(io.Discard, reader)
				_ = reader.Close()
				createResp, err = cli.ContainerCreate(ctx, createOpts)
			} else {
				subject := req.Name
				if subject == "" {
					subject = req.Image
				}
				alerts.Global.TriggerContainerEvent("image_pull_error", subject, fmt.Sprintf("Failed to pull image %s: %v", req.Image, pullErr))
			}
		}

		if err != nil {
			policyQuotaMu.Unlock()
			logAudit(userClaims.ID, userClaims.Username, "CREATE_FAILED", "Container:"+req.Name, "Failed", err.Error())
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("Failed to create container: %v", err)})
		}
		policyQuotaMu.Unlock()

		// Optionally auto-start
		if req.Start {
			if _, startErr := cli.ContainerStart(ctx, createResp.ID, client.ContainerStartOptions{}); startErr != nil {
				logAudit(userClaims.ID, userClaims.Username, "START_FAILED", "Container:"+shortContainerID(createResp.ID), "Failed", startErr.Error())
				return c.JSON(http.StatusCreated, map[string]interface{}{
					"id":       createResp.ID,
					"warnings": createResp.Warnings,
					"started":  false,
					"error":    fmt.Sprintf("Created, but failed to start: %v", startErr),
				})
			}
		}

		logAudit(userClaims.ID, userClaims.Username, "CREATE", "Container:"+shortContainerID(createResp.ID), "Success", fmt.Sprintf("Created container %s with image %s", req.Name, req.Image))
		respBody := map[string]interface{}{
			"id":       createResp.ID,
			"warnings": createResp.Warnings,
			"started":  req.Start,
		}
		if len(policyRes.Warnings) > 0 {
			respBody["policy_warnings"] = policyRes.Warnings
		}
		return c.JSON(http.StatusCreated, respBody)
	}
}

// ─── 2. Dynamic Resource Tuning (docker update) ────────────────────────────────

type ContainerUpdateRequest struct {
	MemoryMB      int64  `json:"memory_mb"`
	MemorySwapMB  int64  `json:"memory_swap_mb"`
	CPUShares     int64  `json:"cpu_shares"`
	NanoCPUs      int64  `json:"nano_cpus"`
	RestartPolicy string `json:"restart_policy"`
}

func handlePOSTContainersUpdate(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !userClaims.IsAdmin && !userClaims.CanStart {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}

		id := c.Param("id")
		if !isValidContainerID(id) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid container ID"})
		}
		var req ContainerUpdateRequest
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid update payload"})
		}
		if req.MemoryMB < 0 || req.MemorySwapMB < 0 || req.CPUShares < 0 || req.NanoCPUs < 0 ||
			req.MemoryMB > maxContainerMemoryMB || req.MemorySwapMB > maxContainerMemoryMB {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Resource limits must be positive values within range"})
		}
		if !validRestartPolicies[req.RestartPolicy] {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid restart policy"})
		}
		if req.MemoryMB == 0 && req.MemorySwapMB == 0 && req.CPUShares == 0 && req.NanoCPUs == 0 && req.RestartPolicy == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "No resource changes requested"})
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 10*time.Second)
		defer cancel()

		// Same visibility rules as every other container action: a user with
		// can_start must not be able to retune containers outside their scope.
		target, accessErr := resolveVisibleContainer(ctx, cli, userClaims.ID, userClaims.IsAdmin, true, id)
		if accessErr != nil {
			if accessErr.Audit {
				logAudit(userClaims.ID, userClaims.Username, "RESOURCE_TUNING", "Container:"+id, "Denied", accessErr.Message)
			}
			return c.JSON(accessErr.Status, map[string]string{"error": accessErr.Message})
		}
		id = target.ID

		resConfig := container.Resources{}
		if req.MemoryMB > 0 {
			resConfig.Memory = req.MemoryMB * 1024 * 1024
		}
		if req.MemorySwapMB > 0 {
			resConfig.MemorySwap = req.MemorySwapMB * 1024 * 1024
		}
		if req.CPUShares > 0 {
			resConfig.CPUShares = req.CPUShares
		}
		if req.NanoCPUs > 0 {
			resConfig.NanoCPUs = req.NanoCPUs
		}

		updateOpts := client.ContainerUpdateOptions{
			Resources: &resConfig,
		}
		if req.RestartPolicy != "" {
			updateOpts.RestartPolicy = &container.RestartPolicy{
				Name: container.RestartPolicyMode(req.RestartPolicy),
			}
		}

		resp, err := cli.ContainerUpdate(ctx, id, updateOpts)
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("Failed to update container: %v", err)})
		}

		logAudit(userClaims.ID, userClaims.Username, "RESOURCE_TUNING", "Container:"+id, "Success", fmt.Sprintf("Updated limits: mem=%dMB, swap=%dMB, cpu_shares=%d, nano_cpus=%d, restart=%q", req.MemoryMB, req.MemorySwapMB, req.CPUShares, req.NanoCPUs, req.RestartPolicy))
		return c.JSON(http.StatusOK, map[string]interface{}{
			"message":  "Container resources updated successfully",
			"warnings": resp.Warnings,
		})
	}
}

// ─── 3. In-Browser Container File Explorer ────────────────────────────────────

type FileEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	IsDir   bool   `json:"is_dir"`
	ModTime string `json:"mod_time"`
}

func handleGETContainerFiles(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		target, claims, ok := authorizeContainerFileRequest(c, cli, "FILE_LIST")
		if !ok {
			return nil
		}
		reqPath, err := normalizeContainerPath(c.QueryParam("path"))
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		if !target.Running {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Container must be running to list directories"})
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()

		// The path is a separate argv element after "--": no shell is involved,
		// so metacharacters in it are inert. Busybox builds without the -p flag
		// fall back to plain -la.
		output, code, err := execCapture(ctx, cli, target.ID, []string{"ls", "-lap", "--", reqPath}, maxFileListBytes)
		if err != nil || code != 0 {
			output, code, err = execCapture(ctx, cli, target.ID, []string{"ls", "-la", "--", reqPath}, maxFileListBytes)
		}
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to read path entries"})
		}
		if code != 0 {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Path not found or not a readable directory"})
		}

		logAudit(claims.ID, claims.Username, "FILE_LIST", "Container:"+target.Name+" Path:"+reqPath, "Success", "Listed directory")
		return c.JSON(http.StatusOK, map[string]interface{}{
			"current_path": reqPath,
			"entries":      parseLsOutput(reqPath, output),
		})
	}
}

func handleGETContainerFileContent(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		target, claims, ok := authorizeContainerFileRequest(c, cli, "FILE_READ")
		if !ok {
			return nil
		}
		if c.QueryParam("path") == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "File path parameter required"})
		}
		filePath, err := normalizeContainerPath(c.QueryParam("path"))
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()

		result, err := cli.CopyFromContainer(ctx, target.ID, client.CopyFromContainerOptions{
			SourcePath: filePath,
		})
		if err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "File not found or unreadable"})
		}
		defer result.Content.Close()

		if result.Stat.Mode.IsDir() {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Target path is a directory, not a file"})
		}

		// Read from tar archive
		tarReader := tar.NewReader(result.Content)
		for {
			header, err := tarReader.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to read tar stream"})
			}

			if !header.FileInfo().IsDir() {
				// Read up to 2MB text content
				const maxTextBytes = 2 * 1024 * 1024
				data, readErr := io.ReadAll(io.LimitReader(tarReader, maxTextBytes))
				if readErr != nil {
					return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed reading file data"})
				}
				logAudit(claims.ID, claims.Username, "FILE_READ", "Container:"+target.Name+" File:"+filePath, "Success", fmt.Sprintf("Read %d bytes", len(data)))
				return c.JSON(http.StatusOK, map[string]interface{}{
					"path":      filePath,
					"size":      header.Size,
					"content":   string(data),
					"truncated": header.Size > int64(len(data)),
				})
			}
		}

		return c.JSON(http.StatusNotFound, map[string]string{"error": "File not found in archive"})
	}
}

func handlePUTContainerFileContent(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		target, claims, ok := authorizeContainerFileRequest(c, cli, "FILE_WRITE")
		if !ok {
			return nil
		}

		id := target.ID
		var req struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		if err := c.Bind(&req); err != nil || req.Path == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Valid file path and content required"})
		}
		if len(req.Content) > maxFileEditBytes {
			return c.JSON(http.StatusRequestEntityTooLarge, map[string]string{"error": "File content is too large to edit in the browser"})
		}
		filePath, err := normalizeContainerPath(req.Path)
		if err != nil || filePath == "/" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Valid file path and content required"})
		}
		req.Path = filePath

		ctx, cancel := context.WithTimeout(c.Request().Context(), 15*time.Second)
		defer cancel()

		dir := path.Dir(req.Path)
		base := path.Base(req.Path)

		// An edit must keep the file's mode and owner (an executable script stays
		// executable); a new file is created as root:root 0644.
		hdr := &tar.Header{
			Name: base,
			Mode: 0644,
			Size: int64(len(req.Content)),
		}
		existing, isDir := existingFileHeader(ctx, cli, id, req.Path)
		if isDir {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Target path is a directory, not a file"})
		}
		if existing != nil {
			hdr.Mode, hdr.Uid, hdr.Gid = existing.Mode, existing.Uid, existing.Gid
		}

		// Create in-memory tar archive containing the file
		var tarBuf bytes.Buffer
		tw := tar.NewWriter(&tarBuf)

		if err := tw.WriteHeader(hdr); err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to create tar header"})
		}
		if _, err := tw.Write([]byte(req.Content)); err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to write file bytes to tar"})
		}
		if err := tw.Close(); err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed finalizing tar"})
		}

		_, err = cli.CopyToContainer(ctx, id, client.CopyToContainerOptions{
			DestinationPath: dir,
			Content:         &tarBuf,
			CopyUIDGID:      existing != nil,
		})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed copying file to container"})
		}

		logAudit(claims.ID, claims.Username, "FILE_WRITE", "Container:"+target.Name+" File:"+req.Path, "Success", fmt.Sprintf("Updated file content (%d bytes)", len(req.Content)))
		return c.JSON(http.StatusOK, map[string]string{"message": "File saved successfully"})
	}
}

// existingFileHeader returns the tar header of the regular file at filePath,
// or reports that the path is a directory. A missing file yields nil, false.
func existingFileHeader(ctx context.Context, cli *client.Client, id, filePath string) (*tar.Header, bool) {
	res, err := cli.CopyFromContainer(ctx, id, client.CopyFromContainerOptions{SourcePath: filePath})
	if err != nil {
		return nil, false
	}
	defer res.Content.Close()
	if res.Stat.Mode.IsDir() {
		return nil, true
	}
	hdr, err := tar.NewReader(res.Content).Next()
	if err != nil || hdr.Typeflag != tar.TypeReg {
		return nil, false
	}
	return hdr, false
}

func handleGETContainerFileDownload(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		target, claims, ok := authorizeContainerFileRequest(c, cli, "FILE_DOWNLOAD")
		if !ok {
			return nil
		}
		if c.QueryParam("path") == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "File path parameter required"})
		}
		filePath, err := normalizeContainerPath(c.QueryParam("path"))
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 60*time.Second)
		defer cancel()

		result, err := cli.CopyFromContainer(ctx, target.ID, client.CopyFromContainerOptions{
			SourcePath: filePath,
		})
		if err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "File not found or unreadable"})
		}
		defer result.Content.Close()

		logAudit(claims.ID, claims.Username, "FILE_DOWNLOAD", "Container:"+target.Name+" File:"+filePath, "Success", fmt.Sprintf("Downloaded %d bytes", result.Stat.Size))

		baseName := path.Base(filePath)
		c.Response().Header().Set(echo.HeaderContentDisposition, mime.FormatMediaType("attachment", map[string]string{"filename": baseName + ".tar"}))
		c.Response().Header().Set(echo.HeaderContentType, "application/x-tar")
		c.Response().Header().Set("X-File-Size", fmt.Sprintf("%d", result.Stat.Size))
		return c.Stream(http.StatusOK, "application/x-tar", result.Content)
	}
}

func handlePOSTContainerFileUpload(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		target, claims, ok := authorizeContainerFileRequest(c, cli, "FILE_UPLOAD")
		if !ok {
			return nil
		}

		id := target.ID
		destDir, err := normalizeContainerPath(c.FormValue("dir"))
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}

		c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, maxFileUploadBytes+1<<20)
		file, err := c.FormFile("file")
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Uploaded file is required"})
		}
		if file.Size > maxFileUploadBytes {
			return c.JSON(http.StatusRequestEntityTooLarge, map[string]string{"error": "Uploaded file is too large"})
		}
		fileName, err := sanitizeUploadName(file.Filename)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}

		src, err := file.Open()
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed opening uploaded file"})
		}
		defer src.Close()

		var tarBuf bytes.Buffer
		tw := tar.NewWriter(&tarBuf)

		hdr := &tar.Header{
			Name: fileName,
			Mode: 0644,
			Size: file.Size,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed generating tar"})
		}
		if _, err := io.Copy(tw, src); err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed writing file data"})
		}
		if err := tw.Close(); err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed closing tar"})
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 30*time.Second)
		defer cancel()

		_, err = cli.CopyToContainer(ctx, id, client.CopyToContainerOptions{
			DestinationPath: destDir,
			Content:         &tarBuf,
		})
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed uploading to container"})
		}

		logAudit(claims.ID, claims.Username, "FILE_UPLOAD", "Container:"+target.Name+" File:"+fileName, "Success", "Uploaded file to "+destDir)
		return c.JSON(http.StatusOK, map[string]string{"message": "File uploaded successfully"})
	}
}
