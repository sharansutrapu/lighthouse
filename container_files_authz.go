package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"lighthouse/db"
)

const (
	maxContainerPathLen = 4096
	maxFileListBytes    = 4 << 20
	maxFileEditBytes    = 2 << 20
	maxFileUploadBytes  = 100 << 20
)

// accessError is an authorisation or lookup failure for a container-scoped
// operation (file explorer, MCP tools). Status is the HTTP status to report;
// Audit marks denials that belong in the audit log.
type accessError struct {
	Status  int
	Message string
	Audit   bool
}

// fileAccessError is the name the file-explorer code uses for accessError.
type fileAccessError = accessError

func (e *accessError) Error() string { return e.Message }

// containerRef is a container the caller is allowed to operate on.
type containerRef struct {
	ID      string
	Name    string
	Image   string
	Running bool
}

// containerFileTarget is a container the caller has been authorised to read
// from or write to.
type containerFileTarget = containerRef

// resolveVisibleContainer looks a container up and applies the visibility
// rules every container-scoped operation shares: EXCLUDE_CONTAINERS, the
// LightHouse platform container (which holds the database and every stored
// secret) and the caller's visibility patterns. A container the caller may not
// see is reported as not found rather than described.
func resolveVisibleContainer(ctx context.Context, cli *client.Client, userID int, isAdmin, adminMayUsePlatform bool, id string) (*containerRef, *accessError) {
	if !isValidContainerID(id) {
		return nil, &accessError{Status: http.StatusBadRequest, Message: "Invalid container ID format"}
	}
	if cli == nil {
		return nil, &accessError{Status: http.StatusServiceUnavailable, Message: "Docker unavailable"}
	}
	insp, err := cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil {
		return nil, &accessError{Status: http.StatusNotFound, Message: "Container not found"}
	}
	name := strings.TrimPrefix(insp.Container.Name, "/")
	image := ""
	if insp.Container.Config != nil {
		image = insp.Container.Config.Image
	}
	if inspectContainerExcluded(isAdmin, name, image) {
		return nil, &accessError{Status: http.StatusNotFound, Message: "Container not found"}
	}
	if isLightHouseSelfContainer(name, image) && !(isAdmin && adminMayUsePlatform) {
		return nil, &accessError{Status: http.StatusNotFound, Message: "Container not found"}
	}
	if !isAdmin && !matchesAuthorizedContainer(userID, name) {
		return nil, &accessError{
			Status:  http.StatusForbidden,
			Message: "Security Restriction: You are not authorized to interact with this container resource.",
			Audit:   true,
		}
	}
	return &containerRef{
		ID:      insp.Container.ID,
		Name:    name,
		Image:   image,
		Running: insp.Container.State != nil && insp.Container.State.Running,
	}, nil
}

// authorizeContainerFiles applies to file access the same rules the shell
// uses: the server-wide ALLOW_SHELL switch, the account's (or its team's) shell
// permission, the LightHouse-container and EXCLUDE_CONTAINERS exclusions, and
// the caller's container-visibility patterns. File access can read and replace
// anything inside a container, so it is treated as shell-equivalent.
func authorizeContainerFiles(ctx context.Context, cli *client.Client, claims *UserClaims, id string) (*containerFileTarget, *fileAccessError) {
	return authorizeContainerFilesFor(ctx, cli, claims, id, true)
}

// authorizeContainerFilesFor is authorizeContainerFiles with explicit control
// over whether admins may reach the LightHouse platform container (the REST
// file explorer allows it, the MCP tools never do).
func authorizeContainerFilesFor(ctx context.Context, cli *client.Client, claims *UserClaims, id string, adminMayUsePlatform bool) (*containerFileTarget, *fileAccessError) {
	if claims == nil {
		return nil, &fileAccessError{Status: http.StatusUnauthorized, Message: "Authentication required"}
	}
	if !isValidContainerID(id) {
		return nil, &fileAccessError{Status: http.StatusBadRequest, Message: "Invalid container ID format"}
	}
	if !AllowShell {
		return nil, &fileAccessError{Status: http.StatusForbidden, Message: "File access is disabled on this server."}
	}

	var user db.User
	if err := db.GormDB.Preload("Team").Where("id = ? AND is_active = ?", claims.ID, true).First(&user).Error; err != nil {
		return nil, &fileAccessError{Status: http.StatusForbidden, Message: "File access is not permitted for this account.", Audit: true}
	}
	if !user.IsAdmin && !user.CanShell && (user.Team == nil || !user.Team.CanShell) {
		return nil, &fileAccessError{Status: http.StatusForbidden, Message: "File access is not permitted for this account.", Audit: true}
	}

	return resolveVisibleContainer(ctx, cli, claims.ID, user.IsAdmin, adminMayUsePlatform, id)
}

// authorizeContainerFileRequest authorises the current request for the
// container named by the :id path parameter. On failure it writes the HTTP
// response (and an audit record for denials) and returns ok=false, so callers
// simply return nil.
func authorizeContainerFileRequest(c echo.Context, cli *client.Client, action string) (target *containerFileTarget, claims *UserClaims, ok bool) {
	if token, isToken := c.Get("user").(*jwt.Token); isToken && token != nil {
		claims, _ = token.Claims.(*UserClaims)
	}

	ctx, cancel := context.WithTimeout(c.Request().Context(), 10*time.Second)
	defer cancel()

	target, aerr := authorizeContainerFiles(ctx, cli, claims, c.Param("id"))
	if aerr != nil {
		if aerr.Audit && claims != nil {
			logAudit(claims.ID, claims.Username, action, "Container:"+c.Param("id"), "Forbidden", aerr.Message)
		}
		_ = c.JSON(aerr.Status, map[string]string{"error": aerr.Message})
		return nil, nil, false
	}
	return target, claims, true
}

// normalizeContainerPath turns a user-supplied path into a clean absolute path
// inside the container. Container paths are always POSIX, whatever OS
// LightHouse runs on, so the path package is used rather than filepath.
func normalizeContainerPath(raw string) (string, error) {
	if raw == "" {
		return "/", nil
	}
	if len(raw) > maxContainerPathLen {
		return "", errors.New("path is too long")
	}
	if strings.ContainsAny(raw, "\x00\r\n") {
		return "", errors.New("path contains invalid characters")
	}
	return path.Clean("/" + raw), nil
}

// sanitizeUploadName reduces a client-supplied filename to a bare file name so
// it cannot place the upload outside the chosen directory.
func sanitizeUploadName(raw string) (string, error) {
	name := path.Base(strings.ReplaceAll(raw, "\\", "/"))
	if name == "" || name == "." || name == ".." || name == "/" || strings.ContainsAny(name, "\x00\r\n") {
		return "", errors.New("invalid file name")
	}
	return name, nil
}

// limitedBuffer collects up to limit bytes and silently discards the rest, so
// a huge command output cannot exhaust memory.
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	room := l.limit - l.buf.Len()
	switch {
	case room <= 0:
		if len(p) > 0 {
			l.truncated = true
		}
	case len(p) > room:
		l.buf.Write(p[:room])
		l.truncated = true
	default:
		l.buf.Write(p)
	}
	return len(p), nil
}

// execCapture runs cmd (an argv slice, never a shell string) inside the
// container and returns its demultiplexed stdout and exit code. Output beyond
// limit bytes is discarded.
func execCapture(ctx context.Context, cli *client.Client, containerID string, cmd []string, limit int) (string, int, error) {
	created, err := cli.ExecCreate(ctx, containerID, client.ExecCreateOptions{
		Cmd:          cmd,
		AttachStdout: true,
		AttachStderr: true,
	})
	if err != nil {
		return "", -1, err
	}

	attach, err := cli.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		return "", -1, err
	}
	defer attach.Close()

	out := &limitedBuffer{limit: limit}
	errOut := &limitedBuffer{limit: 64 << 10}
	if _, err := stdcopy.StdCopy(out, errOut, attach.Reader); err != nil && !errors.Is(err, io.EOF) {
		return "", -1, err
	}

	for i := 0; i < 20; i++ {
		insp, ierr := cli.ExecInspect(ctx, created.ID, client.ExecInspectOptions{})
		if ierr != nil {
			return out.buf.String(), -1, ierr
		}
		if !insp.Running {
			return out.buf.String(), insp.ExitCode, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return out.buf.String(), -1, fmt.Errorf("command did not finish")
}

// parseLsOutput converts `ls -lap` / `ls -la` output (GNU or BusyBox) for dir
// into file entries, skipping the total line and the "." / ".." entries.
func parseLsOutput(dir, output string) []FileEntry {
	entries := []FileEntry{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "total") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 9 {
			continue
		}
		name := strings.Join(parts[8:], " ")
		if strings.HasPrefix(parts[0], "l") {
			if i := strings.Index(name, " -> "); i >= 0 {
				name = name[:i]
			}
		}
		if name == "." || name == ".." || name == "./" || name == "../" {
			continue
		}
		isDir := strings.HasPrefix(parts[0], "d") || strings.HasSuffix(name, "/")
		name = strings.TrimSuffix(name, "/")

		var size int64
		fmt.Sscanf(parts[4], "%d", &size)

		entries = append(entries, FileEntry{
			Name:    name,
			Path:    path.Join(dir, name),
			Size:    size,
			Mode:    parts[0],
			IsDir:   isDir,
			ModTime: fmt.Sprintf("%s %s %s", parts[5], parts[6], parts[7]),
		})
	}
	return entries
}
