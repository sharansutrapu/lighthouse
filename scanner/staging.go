package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/client"
)

const (
	stagingPrefix   = "lh-scan-"
	stagingFileName = "image.tar"
	// A scan directory older than this belongs to a process that died
	// mid-scan; it is removed the next time a scan starts.
	staleStagingAge     = time.Hour
	staleStagingSweepIv = 10 * time.Minute
)

var digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ImageDigestFunc returns the content digest (the image ID, "sha256:...") of a
// local image, or "" when it cannot be determined. Results are keyed by this
// value so two tags of the same image share one scan. It is a variable so
// tests can replace it.
var ImageDigestFunc = func(ctx context.Context, cli *client.Client, imageName string) string {
	if cli == nil {
		return ""
	}
	inspectCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := cli.ImageInspect(inspectCtx, imageName)
	if err != nil {
		return ""
	}
	return NormalizeDigest(res.ID)
}

// NormalizeDigest returns id when it is a well-formed sha256 image ID.
func NormalizeDigest(id string) string {
	id = strings.TrimSpace(id)
	if digestRe.MatchString(id) {
		return id
	}
	return ""
}

// imageSaveFunc streams the image as a tar archive (docker save). It is a
// variable so tests can replace it.
var imageSaveFunc = func(ctx context.Context, cli *client.Client, imageName string) (io.ReadCloser, error) {
	if cli == nil {
		return nil, errors.New("docker client unavailable")
	}
	return cli.ImageSave(ctx, []string{imageName})
}

// stagedImage is an exported image tar in a private directory.
type stagedImage struct {
	dir string
	// hostFile is the tar's path as the Docker daemon sees it.
	hostFile string
}

func (s *stagedImage) cleanup() {
	if err := os.RemoveAll(s.dir); err != nil {
		log.Printf("[Scanner] Could not remove scan directory %s: %v", s.dir, err)
	}
}

// scanBaseDir is where private scan directories are created. In a containerised
// deployment point TRIVY_SCAN_DIR at a directory that is bind-mounted into the
// LightHouse container at the same path as on the host (or set
// TRIVY_SCAN_DIR_HOST to the host-side path), because the Docker daemon
// resolves the scanner's bind mount on the host, not inside LightHouse.
func scanBaseDir() string {
	if v := strings.TrimSpace(os.Getenv("TRIVY_SCAN_DIR")); v != "" {
		return v
	}
	return os.TempDir()
}

// hostFileFor returns the tar's path as the Docker daemon sees it. A mapped
// host directory (TRIVY_SCAN_DIR_HOST) is a path on the daemon's host, so it
// always uses forward slashes.
func hostFileFor(dir string) string {
	hostBase := strings.TrimSpace(os.Getenv("TRIVY_SCAN_DIR_HOST"))
	if hostBase == "" {
		return filepath.Join(dir, stagingFileName)
	}
	return path.Join(hostBase, filepath.Base(dir), stagingFileName)
}

// validMountSource rejects a path that could not be passed safely inside the
// comma-separated --mount option.
func validMountSource(p string) error {
	if p == "" || !filepath.IsAbs(p) && !strings.HasPrefix(p, "/") {
		return fmt.Errorf("scan directory %q must be an absolute path", p)
	}
	if strings.ContainsAny(p, ",\"\n\r\x00") {
		return fmt.Errorf("scan directory %q contains unsupported characters", p)
	}
	return nil
}

var (
	staleSweepMu   sync.Mutex
	lastStaleSweep time.Time
)

// removeStaleStaging deletes scan directories left behind by a crashed process.
func removeStaleStaging(base string) {
	staleSweepMu.Lock()
	if time.Since(lastStaleSweep) < staleStagingSweepIv {
		staleSweepMu.Unlock()
		return
	}
	lastStaleSweep = time.Now()
	staleSweepMu.Unlock()

	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-staleStagingAge)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), stagingPrefix) {
			continue
		}
		if info, err := e.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.RemoveAll(filepath.Join(base, e.Name()))
		}
	}
}

// stageImage exports the image into a fresh private directory. On any error
// the directory is already gone when it returns.
func stageImage(ctx context.Context, cli *client.Client, imageName string) (*stagedImage, error) {
	base := scanBaseDir()
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, fmt.Errorf("could not prepare the scan directory: %w", err)
	}
	removeStaleStaging(base)

	dir, err := os.MkdirTemp(base, stagingPrefix)
	if err != nil {
		return nil, fmt.Errorf("could not create a scan directory: %w", err)
	}
	st := &stagedImage{dir: dir, hostFile: hostFileFor(dir)}
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory needs the execute bit
		st.cleanup()
		return nil, fmt.Errorf("could not secure the scan directory: %w", err)
	}
	if err := validMountSource(st.hostFile); err != nil {
		st.cleanup()
		return nil, err
	}
	if err := exportImage(ctx, cli, imageName, filepath.Join(dir, stagingFileName)); err != nil {
		st.cleanup()
		return nil, err
	}
	return st, nil
}

// exportImage writes the image tar to dest, refusing anything above the size
// cap. The file is 0644 inside the 0700 directory: other users on the host
// cannot reach it, while the scanner container (root without capabilities)
// can still read the single file that is mounted into it.
func exportImage(ctx context.Context, cli *client.Client, imageName, dest string) error {
	exportCtx, cancel := context.WithTimeout(ctx, exportTimeout)
	defer cancel()

	rc, err := imageSaveFunc(exportCtx, cli, imageName)
	if err != nil {
		return fmt.Errorf("could not export image %q (is it present on this Docker host?): %w", imageName, err)
	}
	defer rc.Close()

	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G302 G304 -- dest is inside the private 0700 scan directory
	if err != nil {
		return fmt.Errorf("could not create the image export: %w", err)
	}
	limit := maxImageBytes()
	n, copyErr := io.Copy(f, io.LimitReader(rc, limit+1))
	closeErr := f.Close()
	switch {
	case copyErr != nil:
		return fmt.Errorf("could not export image %q: %w", imageName, copyErr)
	case n > limit:
		return fmt.Errorf("image %q is larger than the %d byte scan limit (raise TRIVY_MAX_IMAGE_BYTES)", imageName, limit)
	case n == 0:
		return fmt.Errorf("could not export image %q: the Docker host returned no data", imageName)
	case closeErr != nil:
		return fmt.Errorf("could not write the image export: %w", closeErr)
	}
	return nil
}

// withStagedImage exports the image, calls fn with the tar's host path and
// removes the private directory afterwards, whatever fn returns.
func withStagedImage(ctx context.Context, cli *client.Client, imageName string, fn func(hostTar string) error) error {
	st, err := stageImage(ctx, cli, imageName)
	if err != nil {
		return err
	}
	defer st.cleanup()
	return fn(st.hostFile)
}
