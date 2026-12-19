package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/distribution/reference"
	"github.com/moby/moby/client"
)

// execCommandContext is the seam tests use to avoid running a real docker CLI.
var execCommandContext = exec.CommandContext

var scanSem = make(chan struct{}, 2) // Limit to 2 concurrent trivy runs

// defaultTrivyImage is pinned by digest so that a moved or compromised mutable
// tag is never pulled into the scanner's position. Trivy still refreshes its
// vulnerability database at runtime, so pinning the binary does not make
// results stale. Operators can roll the scanner forward with TRIVY_IMAGE.
const defaultTrivyImage = "aquasec/trivy@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c"

const (
	// trivyCacheVolume persists Trivy's vulnerability database across runs;
	// without it every run would download it again from scratch.
	trivyCacheVolume = "trivy-vuln-db"
	trivyCachePath   = "/root/.cache/trivy"
	// trivyInputPath is where the exported image tar appears inside the scanner.
	trivyInputPath = "/input/image.tar"

	defaultMaxImageBytes = int64(4) << 30
	maxImageBytesCeiling = int64(64) << 30
	maxTrivyOutputBytes  = int64(256) << 20
	maxStderrBytes       = 16 << 10

	exportTimeout = 5 * time.Minute
	scanTimeout   = 5 * time.Minute

	// metaKey is a reserved top-level key ScanImageFunc adds to the report so
	// the caller learns which image content and database version produced it.
	// ExecuteAndSaveScan removes it again before the report is stored.
	metaKey = "LightHouseMeta"
)

var (
	memoryLimitRe = regexp.MustCompile(`^[1-9][0-9]{0,5}[mMgG]$`)
	cpuLimitRe    = regexp.MustCompile(`^[0-9]{1,2}(\.[0-9]{1,2})?$`)
)

// trivyImage returns the scanner image reference: TRIVY_IMAGE when it is set
// to a well-formed reference, otherwise the pinned default.
func trivyImage() string {
	v := strings.TrimSpace(os.Getenv("TRIVY_IMAGE"))
	if v == "" {
		return defaultTrivyImage
	}
	if err := ValidateImageName(v); err != nil {
		log.Printf("Ignoring invalid TRIVY_IMAGE: %v", err)
		return defaultTrivyImage
	}
	return v
}

// trivyMemoryLimit is the scanner container's memory (and swap) cap.
func trivyMemoryLimit() string {
	if v := strings.TrimSpace(os.Getenv("TRIVY_MEMORY_LIMIT")); memoryLimitRe.MatchString(v) {
		return v
	}
	return "2g"
}

// trivyCPULimit is the scanner container's CPU cap.
func trivyCPULimit() string {
	if v := strings.TrimSpace(os.Getenv("TRIVY_CPU_LIMIT")); cpuLimitRe.MatchString(v) {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			return v
		}
	}
	return "2"
}

// maxImageBytes caps the size of an exported image tar.
func maxImageBytes() int64 {
	if v := strings.TrimSpace(os.Getenv("TRIVY_MAX_IMAGE_BYTES")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return min(n, maxImageBytesCeiling)
		}
	}
	return defaultMaxImageBytes
}

// ValidateImageName rejects image references that could be interpreted as
// extra command-line flags by trivy or docker when passed as a bare argv
// element (e.g. "--server=http://internal" or "-v"), or that otherwise don't
// match Docker's own reference grammar (registry[:port]/path[:tag][@digest]).
// Delegating to distribution/reference — the same parser Docker itself uses —
// is stricter and more correct than a hand-rolled regex (it correctly accepts
// things like "registry.local:5000/team/app:latest" while still rejecting
// anything with a leading "-", whitespace, or shell metacharacters, none of
// which are valid in any reference component).
func ValidateImageName(name string) error {
	if name == "" || strings.HasPrefix(name, "-") {
		return fmt.Errorf("invalid image reference: %q", name)
	}
	if _, err := reference.Parse(name); err != nil {
		return fmt.Errorf("invalid image reference %q: %w", name, err)
	}
	return nil
}

// trivyRun describes one `docker run` of the scanner image. The Docker socket
// is never mounted: the scanner only ever sees what is listed here.
type trivyRun struct {
	// network is "none" for runs that process an image, and empty (default
	// bridge) only for the database refresh, the one step that needs the
	// internet and never touches image content.
	network string
	// inputHost is the image tar as the Docker daemon sees the path; it is
	// mounted read-only at trivyInputPath.
	inputHost string
	// args are the arguments passed to the trivy binary.
	args []string
}

func (r trivyRun) dockerArgs() []string {
	mem := trivyMemoryLimit()
	args := []string{
		"run", "--rm",
		"--security-opt", "no-new-privileges",
		"--cap-drop", "ALL",
		"--memory", mem, "--memory-swap", mem,
		"--cpus", trivyCPULimit(),
	}
	if r.network != "" {
		args = append(args, "--network", r.network)
	}
	args = append(args, "-v", trivyCacheVolume+":"+trivyCachePath)
	if r.inputHost != "" {
		args = append(args, "--mount", "type=bind,source="+r.inputHost+",target="+trivyInputPath+",readonly")
	}
	args = append(args, trivyImage())
	return append(args, r.args...)
}

// The Trivy command lines below are the only place its flags are spelled out,
// checked against the Trivy CLI reference (trivy.dev/docs/latest/references/
// configuration/cli): `image --input`, `-f json|cyclonedx`, `--quiet`,
// `--timeout`, `--skip-db-update`, `--skip-java-db-update`, `--offline-scan`,
// `--download-db-only`, `--download-java-db-only` and `version -f json`.

// scanArgs scans the mounted tar using only the local database: the run has no
// network, so it neither refreshes the database nor looks up dependencies.
func scanArgs(format string) []string {
	return []string{
		"image", "--input", trivyInputPath, "-f", format, "--quiet", "--timeout", "5m",
		"--skip-db-update", "--skip-java-db-update", "--offline-scan",
	}
}

func refreshDBArgs() []string {
	return []string{"image", "--download-db-only", "--quiet", "--timeout", "5m"}
}

func refreshJavaDBArgs() []string {
	return []string{"image", "--download-java-db-only", "--quiet", "--timeout", "5m"}
}

func versionArgs() []string {
	return []string{"version", "-f", "json"}
}

// cappedBuffer keeps at most max bytes and remembers when it had to drop some,
// so a runaway scanner cannot exhaust memory through its output.
type cappedBuffer struct {
	buf       bytes.Buffer
	max       int64
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	remaining := b.max - int64(b.buf.Len())
	switch {
	case remaining <= 0:
		b.truncated = b.truncated || len(p) > 0
	case int64(len(p)) > remaining:
		b.buf.Write(p[:remaining])
		b.truncated = true
	default:
		b.buf.Write(p)
	}
	return len(p), nil
}

var errTrivyOutputTooLarge = errors.New("trivy output exceeds the size limit")

// runTrivy executes one scanner container and returns its stdout.
func runTrivy(ctx context.Context, run trivyRun) (stdout []byte, stderr string, err error) {
	cmd := execCommandContext(ctx, "docker", run.dockerArgs()...)
	interruptOnCancel(cmd)
	out := &cappedBuffer{max: maxTrivyOutputBytes}
	errBuf := &cappedBuffer{max: maxStderrBytes}
	cmd.Stdout = out
	cmd.Stderr = errBuf
	if err := cmd.Run(); err != nil {
		return nil, strings.TrimSpace(errBuf.buf.String()), err
	}
	if out.truncated {
		return nil, "", errTrivyOutputTooLarge
	}
	return out.buf.Bytes(), strings.TrimSpace(errBuf.buf.String()), nil
}

// interruptOnCancel makes a cancelled context stop the docker CLI with an
// interrupt first, which the CLI forwards to the scanner container so that it
// exits (and is removed by --rm) instead of being orphaned by a hard kill.
func interruptOnCancel(cmd *exec.Cmd) {
	if cmd.Cancel == nil {
		return
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 15 * time.Second
}

// acquireScanSlot waits for one of the concurrent scanner slots or for ctx.
func acquireScanSlot(ctx context.Context) (func(), error) {
	select {
	case scanSem <- struct{}{}:
		return func() { <-scanSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// failure turns a scanner error into the message callers see.
func failure(what string, err error, stderr string) error {
	if stderr != "" {
		return fmt.Errorf("%s failed: %v, stderr: %s", what, err, truncateText(stderr, 2000))
	}
	return fmt.Errorf("%s failed: %v", what, err)
}

func truncateText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return clip(s, n) + "…"
}

// ScanImageFunc scans the image and returns Trivy's JSON report. The image is
// exported through the Docker API into a private temporary directory and
// scanned from that read-only tar by a locked-down, network-less scanner
// container, so the scanner never gets access to the Docker socket. It is a
// variable so tests (and other packages) can replace it.
var ScanImageFunc = func(ctx context.Context, cli *client.Client, imageName string) (map[string]interface{}, error) {
	if err := ValidateImageName(imageName); err != nil {
		return nil, err
	}

	log.Printf("Queuing trivy scan for image: %s", imageName)
	release, err := acquireScanSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	log.Printf("Starting trivy scan for image: %s", imageName)

	dbInfo, dbErr := EnsureTrivyDBFunc(ctx)
	if dbErr != nil {
		log.Printf("[Scanner] Vulnerability database refresh: %v", dbErr)
	}
	digest := ImageDigestFunc(ctx, cli, imageName)

	var out []byte
	err = withStagedImage(ctx, cli, imageName, func(hostTar string) error {
		var runErr error
		out, runErr = scanStaged(ctx, hostTar, "json")
		return runErr
	})
	if err != nil {
		return nil, err
	}

	var result map[string]interface{}
	if err := json.Unmarshal(out, &result); err != nil {
		return nil, fmt.Errorf("failed to parse trivy json output: %v", err)
	}
	if result == nil {
		result = map[string]interface{}{}
	}
	result[metaKey] = scanMeta{ImageDigest: digest, DBUpdatedAt: dbUpdatedAt(dbInfo)}
	return result, nil
}

// scanStaged runs the scanner on a staged tar. A missing database (the volume
// was removed after the last refresh) triggers one forced refresh and a retry.
func scanStaged(ctx context.Context, hostTar, format string) ([]byte, error) {
	run := trivyRun{network: "none", inputHost: hostTar, args: scanArgs(format)}
	for attempt := 0; ; attempt++ {
		execCtx, cancel := context.WithTimeout(ctx, scanTimeout)
		out, stderr, err := runTrivy(execCtx, run)
		cancel()
		if err == nil {
			return out, nil
		}
		if attempt == 0 && isMissingDBError(stderr) {
			if _, refreshErr := forceTrivyDBRefresh(ctx); refreshErr != nil {
				return nil, failure("trivy scan", err, stderr+"; database refresh: "+refreshErr.Error())
			}
			continue
		}
		if errors.Is(err, errTrivyOutputTooLarge) {
			return nil, fmt.Errorf("trivy scan failed: %v", err)
		}
		return nil, failure("trivy scan", err, stderr)
	}
}

func isMissingDBError(stderr string) bool {
	return strings.Contains(stderr, "cannot be specified on the first run")
}

// scanMeta describes which image content and database version a report is for.
type scanMeta struct {
	ImageDigest string     `json:"ImageDigest,omitempty"`
	DBUpdatedAt *time.Time `json:"DBUpdatedAt,omitempty"`
}

func dbUpdatedAt(info *TrivyDBInfo) *time.Time {
	if info == nil || info.UpdatedAt.IsZero() {
		return nil
	}
	t := info.UpdatedAt.UTC()
	return &t
}

// popMeta removes and returns the reserved metadata ScanImageFunc attached.
func popMeta(result map[string]interface{}) scanMeta {
	raw, ok := result[metaKey]
	if !ok {
		return scanMeta{}
	}
	delete(result, metaKey)
	if m, ok := raw.(scanMeta); ok {
		return m
	}
	var m scanMeta
	if b, err := json.Marshal(raw); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}
