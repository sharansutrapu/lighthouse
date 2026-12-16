package scanner

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mock helper
func helperProcessContext(args ...string) {
	if len(os.Args) > 2 && os.Args[1] == "-test.run=TestHelperProcessContext" {
		joined := strings.Join(os.Args[2:], " ")
		if os.Getenv("SLEEP_RUN") == "1" {
			time.Sleep(time.Minute)
		}
		if os.Getenv("FAIL_RUN") == "1" {
			fmt.Fprint(os.Stderr, "failed run"+os.Getenv("FAIL_STDERR"))
			os.Exit(1)
		}
		if os.Getenv("BAD_JSON") == "1" {
			fmt.Print("{ bad json")
			os.Exit(0)
		}
		if strings.Contains(joined, " version ") || strings.HasSuffix(joined, " version -f json") {
			fmt.Print(os.Getenv("VERSION_JSON"))
			os.Exit(0)
		}
		if strings.Contains(joined, "--download-") {
			os.Exit(0)
		}

		fmt.Print(`{
			"Results": [
				{
					"Target": "alpine",
					"Vulnerabilities": [
						{
							"VulnerabilityID": "GO-2026-5932",
							"Severity": "CRITICAL"
						},
						{
							"VulnerabilityID": "CVE-2024-1234",
							"Severity": "HIGH"
						}
					]
				}
			]
		}`)
		os.Exit(0)
	}
}

func TestHelperProcessContext(t *testing.T) {
	helperProcessContext()
}

func mockExecCommandContext(ctx context.Context, command string, args ...string) *exec.Cmd {
	cs := []string{"-test.run=TestHelperProcessContext", "--", command}
	cs = append(cs, args...)
	cmd := exec.CommandContext(ctx, os.Args[0], cs...)
	return cmd
}

// execLog records the docker argument vectors the scanner would have run.
type execLog struct {
	mu    sync.Mutex
	calls [][]string
}

func (l *execLog) add(args []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, append([]string{}, args...))
}

func (l *execLog) all() [][]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([][]string{}, l.calls...)
}

// captureExec routes the scanner's docker invocations to the helper process and
// records their arguments.
func captureExec(t *testing.T) *execLog {
	t.Helper()
	orig := execCommandContext
	t.Cleanup(func() { execCommandContext = orig })
	l := &execLog{}
	execCommandContext = func(ctx context.Context, command string, args ...string) *exec.Cmd {
		l.add(args)
		return mockExecCommandContext(ctx, command, args...)
	}
	return l
}

// withScanDir points the scanner's private directories at a fresh base.
func withScanDir(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	t.Setenv("TRIVY_SCAN_DIR", base)
	return base
}

func stagingLeftovers(t *testing.T, base string) []string {
	t.Helper()
	entries, err := os.ReadDir(base)
	require.NoError(t, err)
	var left []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stagingPrefix) {
			left = append(left, e.Name())
		}
	}
	return left
}

func setImageSave(t *testing.T, fn func(ctx context.Context, imageName string) (io.ReadCloser, error)) {
	t.Helper()
	orig := imageSaveFunc
	t.Cleanup(func() { imageSaveFunc = orig })
	imageSaveFunc = func(ctx context.Context, _ *client.Client, imageName string) (io.ReadCloser, error) {
		return fn(ctx, imageName)
	}
}

func TestScanImageFunc_Success(t *testing.T) {
	origExec := execCommandContext
	defer func() { execCommandContext = origExec }()
	execCommandContext = mockExecCommandContext

	ctx := context.Background()
	res, err := ScanImageFunc(ctx, nil, "alpine:latest")
	assert.NoError(t, err)

	results := res["Results"].([]interface{})
	target := results[0].(map[string]interface{})
	vulns := target["Vulnerabilities"].([]interface{})

	// Nothing is hidden at scan time any more: GO-2026-5932 is handled by an
	// explicit, expiring suppression instead of a hard-coded filter.
	assert.Equal(t, 2, len(vulns))
	assert.Equal(t, "GO-2026-5932", vulns[0].(map[string]interface{})["VulnerabilityID"])
	assert.Equal(t, "CVE-2024-1234", vulns[1].(map[string]interface{})["VulnerabilityID"])
}

func TestScanImageFunc_RunFail(t *testing.T) {
	origExec := execCommandContext
	defer func() { execCommandContext = origExec }()
	execCommandContext = mockExecCommandContext

	t.Setenv("FAIL_RUN", "1")

	ctx := context.Background()
	_, err := ScanImageFunc(ctx, nil, "alpine:latest")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "trivy scan failed")
	assert.Contains(t, err.Error(), "failed run", "the scanner's stderr is part of the error")
}

func TestScanImageFunc_BadJSON(t *testing.T) {
	origExec := execCommandContext
	defer func() { execCommandContext = origExec }()
	execCommandContext = mockExecCommandContext

	t.Setenv("BAD_JSON", "1")

	ctx := context.Background()
	_, err := ScanImageFunc(ctx, nil, "alpine:latest")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse trivy json output")
}

func TestScanImageFunc_EmptyResult(t *testing.T) {
	origExec := execCommandContext
	defer func() { execCommandContext = origExec }()
	// return empty json
	execCommandContext = func(ctx context.Context, command string, args ...string) *exec.Cmd {
		cs := []string{"-test.run=TestHelperProcessContextEmpty", "--", command}
		cs = append(cs, args...)
		return exec.CommandContext(ctx, os.Args[0], cs...)
	}

	ctx := context.Background()
	res, err := ScanImageFunc(ctx, nil, "alpine:latest")
	assert.NoError(t, err)
	assert.NotNil(t, res)
}

func TestHelperProcessContextEmpty(t *testing.T) {
	if len(os.Args) > 2 && os.Args[1] == "-test.run=TestHelperProcessContextEmpty" {
		fmt.Print(`{}`)
		os.Exit(0)
	}
}

func optionValue(args []string, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func TestScanImageFunc_SocketLessArgv(t *testing.T) {
	log := captureExec(t)
	base := withScanDir(t)

	_, err := ScanImageFunc(context.Background(), nil, "registry.local:5000/team/app:1.2")
	require.NoError(t, err)

	calls := log.all()
	require.Len(t, calls, 1)
	args := calls[0]
	joined := strings.Join(args, " ")

	assert.NotContains(t, joined, "docker.sock", "the scanner must never get the Docker socket")
	assert.NotContains(t, joined, "/var/run", "no host runtime paths")
	assert.NotContains(t, joined, "registry.local:5000/team/app", "no image name ever reaches the command line")
	assert.Equal(t, "ALL", optionValue(args, "--cap-drop"))
	assert.Equal(t, "no-new-privileges", optionValue(args, "--security-opt"))
	assert.Equal(t, "none", optionValue(args, "--network"), "image processing runs without network")
	assert.Equal(t, "2g", optionValue(args, "--memory"))
	assert.Equal(t, "2g", optionValue(args, "--memory-swap"))
	assert.Equal(t, "2", optionValue(args, "--cpus"))
	assert.Contains(t, args, "trivy-vuln-db:/root/.cache/trivy")

	mount := optionValue(args, "--mount")
	require.NotEmpty(t, mount)
	assert.True(t, strings.HasPrefix(mount, "type=bind,source="+base), "the tar comes from the private scan directory: %s", mount)
	assert.True(t, strings.HasSuffix(mount, ",target=/input/image.tar,readonly"), "the tar is mounted read-only: %s", mount)

	// Everything after the pinned image is the trivy command.
	idx := -1
	for i, a := range args {
		if a == defaultTrivyImage {
			idx = i
		}
	}
	require.GreaterOrEqual(t, idx, 0)
	trivyArgs := args[idx+1:]
	assert.Equal(t, []string{"image", "--input", "/input/image.tar", "-f", "json", "--quiet", "--timeout", "5m",
		"--skip-db-update", "--skip-java-db-update", "--offline-scan"}, trivyArgs)
}

func TestScanImageFunc_StagesTheImageAndCleansUp(t *testing.T) {
	base := withScanDir(t)
	setImageSave(t, func(ctx context.Context, name string) (io.ReadCloser, error) {
		assert.Equal(t, "alpine:3.19", name)
		return io.NopCloser(strings.NewReader("IMAGE-TAR-BYTES")), nil
	})

	var staged string
	orig := execCommandContext
	t.Cleanup(func() { execCommandContext = orig })
	execCommandContext = func(ctx context.Context, command string, args ...string) *exec.Cmd {
		mount := optionValue(args, "--mount")
		staged = strings.TrimSuffix(strings.TrimPrefix(mount, "type=bind,source="), ",target=/input/image.tar,readonly")
		b, err := os.ReadFile(staged)
		assert.NoError(t, err, "the tar exists while the scanner runs")
		assert.Equal(t, "IMAGE-TAR-BYTES", string(b))
		if runtime.GOOS != "windows" {
			info, err := os.Stat(filepath.Dir(staged))
			assert.NoError(t, err)
			assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "the scan directory is private")
		}
		return mockExecCommandContext(ctx, command, args...)
	}

	_, err := ScanImageFunc(context.Background(), nil, "alpine:3.19")
	require.NoError(t, err)
	require.NotEmpty(t, staged)
	assert.Empty(t, stagingLeftovers(t, base), "the scan directory is removed afterwards")
}

func TestScanImageFunc_CleanupOnEveryFailure(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T)
		save    func(ctx context.Context, name string) (io.ReadCloser, error)
		wantErr string
	}{
		{
			name:    "scanner exits non-zero",
			setup:   func(t *testing.T) { t.Setenv("FAIL_RUN", "1") },
			wantErr: "trivy scan failed",
		},
		{
			name: "export fails before any data",
			save: func(context.Context, string) (io.ReadCloser, error) {
				return nil, fmt.Errorf("No such image")
			},
			wantErr: "could not export image",
		},
		{
			name: "export breaks halfway",
			save: func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(io.MultiReader(strings.NewReader("partial"), failingReader{})), nil
			},
			wantErr: "could not export image",
		},
		{
			name: "export returns nothing",
			save: func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader("")), nil
			},
			wantErr: "returned no data",
		},
		{
			name:  "image above the size limit",
			setup: func(t *testing.T) { t.Setenv("TRIVY_MAX_IMAGE_BYTES", "8") },
			save: func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader("way more than eight bytes")), nil
			},
			wantErr: "scan limit",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			base := withScanDir(t)
			captureExec(t)
			if tc.setup != nil {
				tc.setup(t)
			}
			if tc.save != nil {
				setImageSave(t, tc.save)
			}
			_, err := ScanImageFunc(context.Background(), nil, "alpine:3.19")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.Empty(t, stagingLeftovers(t, base), "no scan directory may survive a failure")
		})
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, fmt.Errorf("connection reset") }

func TestScanImageFunc_TimeoutCleansUp(t *testing.T) {
	t.Run("hung export", func(t *testing.T) {
		base := withScanDir(t)
		setImageSave(t, func(ctx context.Context, name string) (io.ReadCloser, error) {
			return io.NopCloser(blockingReader{ctx: ctx}), nil
		})
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err := ScanImageFunc(ctx, nil, "alpine:3.19")
		require.Error(t, err)
		assert.Less(t, time.Since(start), 20*time.Second)
		assert.Empty(t, stagingLeftovers(t, base))
	})

	t.Run("hung scanner", func(t *testing.T) {
		base := withScanDir(t)
		captureExec(t)
		t.Setenv("SLEEP_RUN", "1")
		ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err := ScanImageFunc(ctx, nil, "alpine:3.19")
		require.Error(t, err)
		assert.Less(t, time.Since(start), 30*time.Second)
		assert.Empty(t, stagingLeftovers(t, base))
	})
}

// blockingReader stalls until the export's context ends, like a stuck daemon.
type blockingReader struct{ ctx context.Context }

func (b blockingReader) Read([]byte) (int, error) {
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func TestScanImageFunc_QueuedScanHonoursContext(t *testing.T) {
	for i := 0; i < cap(scanSem); i++ {
		scanSem <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(scanSem); i++ {
			<-scanSem
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := ScanImageFunc(ctx, nil, "alpine:3.19")
	assert.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestStageImage_HostPathMapping(t *testing.T) {
	base := withScanDir(t)

	t.Run("host directory differs from the one inside LightHouse", func(t *testing.T) {
		t.Setenv("TRIVY_SCAN_DIR_HOST", "/srv/lighthouse/scan")
		st, err := stageImage(context.Background(), nil, "alpine:3.19")
		require.NoError(t, err)
		defer st.cleanup()
		assert.Equal(t, path.Join("/srv/lighthouse/scan", filepath.Base(st.dir), "image.tar"), st.hostFile)
		assert.Equal(t, base, filepath.Dir(st.dir))
	})

	t.Run("mount-option injection through the directory is refused", func(t *testing.T) {
		t.Setenv("TRIVY_SCAN_DIR_HOST", "/srv/x,readonly=false,source=/")
		_, err := stageImage(context.Background(), nil, "alpine:3.19")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported characters")
		assert.Empty(t, stagingLeftovers(t, base))
	})

	t.Run("relative host directory is refused", func(t *testing.T) {
		t.Setenv("TRIVY_SCAN_DIR_HOST", "relative/dir")
		_, err := stageImage(context.Background(), nil, "alpine:3.19")
		require.Error(t, err)
		assert.Empty(t, stagingLeftovers(t, base))
	})
}

func TestRemoveStaleStaging(t *testing.T) {
	base := t.TempDir()
	mk := func(name string, age time.Duration) {
		dir := filepath.Join(base, name)
		require.NoError(t, os.Mkdir(dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "image.tar"), []byte("x"), 0o600))
		old := time.Now().Add(-age)
		require.NoError(t, os.Chtimes(dir, old, old))
	}
	mk(stagingPrefix+"old", 3*time.Hour)
	mk(stagingPrefix+"fresh", time.Minute)
	mk("unrelated-old", 3*time.Hour)

	staleSweepMu.Lock()
	lastStaleSweep = time.Time{}
	staleSweepMu.Unlock()
	removeStaleStaging(base)

	_, err := os.Stat(filepath.Join(base, stagingPrefix+"old"))
	assert.True(t, os.IsNotExist(err), "a scan directory from a dead process is removed")
	_, err = os.Stat(filepath.Join(base, stagingPrefix+"fresh"))
	assert.NoError(t, err, "a scan in progress is left alone")
	_, err = os.Stat(filepath.Join(base, "unrelated-old"))
	assert.NoError(t, err, "only our own directories are ever touched")
}

func TestScannerLimitsFromEnvironment(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		for in, want := range map[string]string{
			"":                "2g",
			"512m":            "512m",
			"4G":              "4G",
			"0m":              "2g",
			"2g --privileged": "2g",
			"-1g":             "2g",
			"1.5g":            "2g",
			"9999999g":        "2g",
		} {
			t.Setenv("TRIVY_MEMORY_LIMIT", in)
			assert.Equal(t, want, trivyMemoryLimit(), "input %q", in)
		}
	})
	t.Run("cpu", func(t *testing.T) {
		for in, want := range map[string]string{
			"":     "2",
			"0.5":  "0.5",
			"4":    "4",
			"0":    "2",
			"0.00": "2",
			"abc":  "2",
			"2;ls": "2",
			"-1":   "2",
			"1e3":  "2",
		} {
			t.Setenv("TRIVY_CPU_LIMIT", in)
			assert.Equal(t, want, trivyCPULimit(), "input %q", in)
		}
	})
	t.Run("image size", func(t *testing.T) {
		t.Setenv("TRIVY_MAX_IMAGE_BYTES", "")
		assert.Equal(t, defaultMaxImageBytes, maxImageBytes())
		t.Setenv("TRIVY_MAX_IMAGE_BYTES", "1048576")
		assert.Equal(t, int64(1048576), maxImageBytes())
		t.Setenv("TRIVY_MAX_IMAGE_BYTES", "999999999999999")
		assert.Equal(t, maxImageBytesCeiling, maxImageBytes())
		t.Setenv("TRIVY_MAX_IMAGE_BYTES", "-5")
		assert.Equal(t, defaultMaxImageBytes, maxImageBytes())
		t.Setenv("TRIVY_MAX_IMAGE_BYTES", "lots")
		assert.Equal(t, defaultMaxImageBytes, maxImageBytes())
	})
}

func TestCappedBuffer(t *testing.T) {
	b := &cappedBuffer{max: 5}
	n, err := b.Write([]byte("abc"))
	assert.NoError(t, err)
	assert.Equal(t, 3, n)
	assert.False(t, b.truncated)
	n, err = b.Write([]byte("defgh"))
	assert.NoError(t, err)
	assert.Equal(t, 5, n, "the writer is never told to stop, so the scanner cannot be wedged")
	assert.True(t, b.truncated)
	assert.Equal(t, "abcde", b.buf.String())
	_, _ = b.Write([]byte("more"))
	assert.Equal(t, "abcde", b.buf.String())
}

func TestDockerArgs_DatabaseRefreshIsTheOnlyRunWithNetwork(t *testing.T) {
	scan := trivyRun{network: "none", inputHost: "/x/image.tar", args: scanArgs("json")}.dockerArgs()
	refresh := trivyRun{args: refreshDBArgs()}.dockerArgs()
	info := trivyRun{network: "none", args: versionArgs()}.dockerArgs()

	assert.Equal(t, "none", optionValue(scan, "--network"))
	assert.Equal(t, "none", optionValue(info, "--network"))
	assert.Empty(t, optionValue(refresh, "--network"), "the refresh uses the default network: it has to reach the registry")
	assert.NotContains(t, refresh, "--mount", "the refresh never sees an image")

	for _, args := range [][]string{scan, refresh, info} {
		assert.Equal(t, "ALL", optionValue(args, "--cap-drop"))
		assert.Equal(t, "no-new-privileges", optionValue(args, "--security-opt"))
		assert.NotContains(t, strings.Join(args, " "), "docker.sock")
		assert.NotEmpty(t, optionValue(args, "--memory"))
		assert.NotEmpty(t, optionValue(args, "--cpus"))
	}
	assert.Contains(t, refresh, "--download-db-only")
	assert.Equal(t, []string{"version", "-f", "json"}, info[len(info)-3:])
}

func TestScanArgs_FormatAndMissingDBRetry(t *testing.T) {
	assert.Equal(t, "cyclonedx", optionValue(scanArgs("cyclonedx"), "-f"))

	base := withScanDir(t)
	log := captureExec(t)
	forced := 0
	orig := EnsureTrivyDBFunc
	t.Cleanup(func() { EnsureTrivyDBFunc = orig })
	EnsureTrivyDBFunc = func(context.Context) (*TrivyDBInfo, error) { forced++; return nil, nil }

	t.Setenv("FAIL_RUN", "1")
	t.Setenv("FAIL_STDERR", ": --skip-db-update cannot be specified on the first run")
	_, err := ScanImageFunc(context.Background(), nil, "alpine:3.19")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trivy scan failed")
	assert.Equal(t, 2, len(log.all()), "one failed scan and one retry after the forced refresh")
	assert.Equal(t, 2, forced, "once before the scan, once as the forced refresh")
	assert.Empty(t, stagingLeftovers(t, base))
}
