// Package archival periodically compresses and uploads aging metrics/log data
// to cold cloud storage (S3, GCS, Azure Blob), keeping the local SQLite/Postgres
// database small while preserving history for long-term retention.
package archival

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"lighthouse/backup"
	"lighthouse/db"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"
	"github.com/robfig/cron/v3"
	"gorm.io/gorm"
)

const (
	// metricBatchSize bounds how many stat rows are held in memory at once.
	metricBatchSize = 1000
	// maxContainerLogBytes bounds the raw log stream archived per container.
	maxContainerLogBytes = 256 << 20
)

var scheduler *cron.Cron
var currentEntryID cron.EntryID
var lastArchivalTime time.Time
var archivalMu sync.Mutex
var schedMu sync.Mutex

// cronParser accepts the standard 5-field syntax (what the UI documents and
// stores by default), an optional leading seconds field, and descriptors such
// as "@hourly".
var cronParser = cron.NewParser(cron.SecondOptional | cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)

// ensureScheduler lazily creates and starts the cron runner. Callers must hold
// schedMu.
func ensureScheduler() {
	if scheduler == nil {
		scheduler = cron.New(cron.WithParser(cronParser))
		scheduler.Start()
	}
}

// loadLastArchivalTime resumes from the persisted end of the last archived
// window, defaulting to the past hour on a first run.
func loadLastArchivalTime() time.Time {
	if db.GormDB != nil {
		var s db.Setting
		if err := db.GormDB.First(&s, 1).Error; err == nil && s.ArchivalLastRun != nil && !s.ArchivalLastRun.IsZero() {
			return *s.ArchivalLastRun
		}
	}
	return time.Now().Add(-1 * time.Hour)
}

// InitScheduler starts the archival background process
func InitScheduler() {
	schedMu.Lock()
	ensureScheduler()
	schedMu.Unlock()
	archivalMu.Lock()
	lastArchivalTime = loadLastArchivalTime()
	archivalMu.Unlock()
	ReloadSchedule()
}

// ReloadSchedule fetches the current archival config and schedules the cron job
func ReloadSchedule() {
	var settings db.Setting
	if err := db.GormDB.First(&settings, 1).Error; err != nil {
		log.Printf("[Archival] Could not load the archival settings, schedule unchanged: %v", err)
		return
	}

	schedMu.Lock()
	defer schedMu.Unlock()
	ensureScheduler()

	if currentEntryID != 0 {
		scheduler.Remove(currentEntryID)
		currentEntryID = 0
	}

	if settings.ArchivalEnabled && settings.ArchivalCron != "" {
		id, err := scheduler.AddFunc(settings.ArchivalCron, func() {
			log.Println("[Archival] Starting scheduled archival...")
			current := settings
			// Settings may have changed since the job was scheduled.
			if err := db.GormDB.First(&current, 1).Error; err != nil {
				current = settings
			}
			err := RunArchival(current)
			if err != nil {
				log.Printf("[Archival] Failed: %v", err)
			} else {
				log.Println("[Archival] Successfully completed scheduled archival")
			}
		})
		if err == nil {
			currentEntryID = id
			log.Printf("[Archival] Scheduled cron job: %s", settings.ArchivalCron)
		} else {
			log.Printf("[Archival] Invalid cron expression: %v", err)
		}
	}
}

// newProvider builds the storage provider the archival settings point at.
func newProvider(ctx context.Context, s db.Setting) (backup.StorageProvider, error) {
	switch s.ArchivalProvider {
	case "s3":
		p, err := backup.NewS3Provider(s.ArchivalEndpoint, s.ArchivalAuth1, s.ArchivalAuth2, s.ArchivalRegion)
		if err != nil {
			return nil, err
		}
		return p, nil
	case "gcs":
		p, err := backup.NewGCSProvider(ctx, s.ArchivalAuth1)
		if err != nil {
			return nil, err
		}
		return p, nil
	case "azure":
		p, err := backup.NewAzureProvider(s.ArchivalAuth1, s.ArchivalAuth2)
		if err != nil {
			return nil, err
		}
		return p, nil
	}
	return nil, fmt.Errorf("unknown archival provider: %s", s.ArchivalProvider)
}

// RunArchival archives logs and metrics to the configured cloud provider. The
// window starts where the previous successful run ended; it only advances when
// everything asked for was uploaded.
func RunArchival(s db.Setting) error {
	archivalMu.Lock()
	defer archivalMu.Unlock()
	if lastArchivalTime.IsZero() {
		lastArchivalTime = loadLastArchivalTime()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	provider, err := newProvider(ctx, s)
	if err != nil {
		return fmt.Errorf("failed to initialize provider %s: %v", s.ArchivalProvider, err)
	}
	if s.ArchivalBucket == "" && (s.ArchiveMetrics || s.ArchiveLogs) {
		return errors.New("no archival bucket is configured")
	}

	// The window is compared with stored timestamps, which carry the server's
	// zone; only the object names use UTC.
	windowEnd := time.Now()
	timestamp := windowEnd.UTC().Format("2006-01-02_15-04-05")
	datePrefix := windowEnd.UTC().Format("2006-01-02")

	if s.ArchiveMetrics {
		log.Println("[Archival] Archiving metrics...")
		if err := archiveMetrics(ctx, provider, s.ArchivalBucket, datePrefix, timestamp, lastArchivalTime, windowEnd); err != nil {
			return fmt.Errorf("metrics archival failed: %w", err)
		}
	}

	if s.ArchiveLogs {
		log.Println("[Archival] Archiving logs...")
		if err := archiveLogs(ctx, provider, s.ArchivalBucket, datePrefix, timestamp, lastArchivalTime, windowEnd); err != nil {
			return fmt.Errorf("logs archival failed: %w", err)
		}
	}

	lastArchivalTime = windowEnd
	if err := db.GormDB.Model(&db.Setting{}).Where("id = ?", 1).Update("archival_last_run", windowEnd).Error; err != nil {
		log.Printf("[Archival] Could not persist the end of the archived window: %v", err)
	}
	return nil
}

// archiveMetrics compresses container and system stat rows from (start, end]
// into a gzipped JSONL file and uploads it to the configured cloud bucket
// under metrics/<datePrefix>/. Rows are not deleted from the local DB here —
// pruning is handled separately by the regular retention job. Nothing is
// uploaded when the window holds no rows.
func archiveMetrics(ctx context.Context, provider backup.StorageProvider, bucket, datePrefix, timestamp string, start, end time.Time) error {
	archiveName := fmt.Sprintf("metrics_%s.jsonl.gz", timestamp)
	out, err := os.CreateTemp("", "lighthouse-metrics-*.jsonl.gz")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	defer out.Close()

	gw := gzip.NewWriter(out)
	enc := json.NewEncoder(gw)
	rows := 0
	write := func(kind string, data interface{}) error {
		rows++
		return enc.Encode(map[string]interface{}{"type": kind, "data": data})
	}
	inWindow := func() *gorm.DB {
		return db.GormDB.WithContext(ctx).Where("timestamp > ? AND timestamp <= ?", start, end)
	}

	var containerStats []db.Stat
	if err := inWindow().FindInBatches(&containerStats, metricBatchSize, func(_ *gorm.DB, _ int) error {
		for _, stat := range containerStats {
			if err := write("container", stat); err != nil {
				return err
			}
		}
		return nil
	}).Error; err != nil {
		return fmt.Errorf("reading container stats: %w", err)
	}

	var systemStats []db.SystemStat
	if err := inWindow().FindInBatches(&systemStats, metricBatchSize, func(_ *gorm.DB, _ int) error {
		for _, stat := range systemStats {
			if err := write("system", stat); err != nil {
				return err
			}
		}
		return nil
	}).Error; err != nil {
		return fmt.Errorf("reading system stats: %w", err)
	}

	if err := gw.Close(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if rows == 0 {
		log.Println("[Archival] No metrics in the window, nothing to upload")
		return nil
	}
	return provider.Upload(ctx, bucket, fmt.Sprintf("metrics/%s/%s", datePrefix, archiveName), out.Name())
}

// dockerHTTPClient lets tests substitute a fake Docker daemon HTTP client;
// nil in production, in which case the daemon named by the environment (the
// local Docker socket by default) is used.
var dockerHTTPClient *http.Client

// archiveLogs fetches the stdout/stderr history of every container in the
// window via the Docker daemon, tars and gzips it, and uploads the archive to
// logs/<datePrefix>/ in the configured cloud bucket. Nothing is uploaded when no
// container had logs in the window.
func archiveLogs(ctx context.Context, provider backup.StorageProvider, bucket, datePrefix, timestamp string, start, end time.Time) error {
	opts := []client.Opt{client.FromEnv}
	if dockerHTTPClient != nil {
		opts = append(opts, client.WithHTTPClient(dockerHTTPClient))
	}
	cli, err := client.New(opts...)
	if err != nil {
		return err
	}
	defer cli.Close()

	res, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return err
	}

	archiveName := fmt.Sprintf("logs_%s.tar.gz", timestamp)
	out, err := os.CreateTemp("", "lighthouse-logs-*.tar.gz")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	defer out.Close()

	gw := gzip.NewWriter(out)
	tw := tar.NewWriter(gw)
	archived := 0
	used := map[string]bool{}
	for _, c := range res.Items {
		name := entryName(c.ID, c.Names, used)
		ok, err := addContainerLogs(ctx, cli, tw, c.ID, name, start, end)
		if err != nil {
			return fmt.Errorf("archiving the logs of %s: %w", name, err)
		}
		if ok {
			archived++
		}
	}

	if err := tw.Close(); err != nil {
		return err
	}
	if err := gw.Close(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if archived == 0 {
		log.Println("[Archival] No container logs in the window, nothing to upload")
		return nil
	}
	return provider.Upload(ctx, bucket, fmt.Sprintf("logs/%s/%s", datePrefix, archiveName), out.Name())
}

// entryName picks the archive entry name for a container: its name, made safe
// as a single path element, and unique within the archive.
func entryName(id string, names []string, used map[string]bool) string {
	short := id
	if len(short) > 12 {
		short = short[:12]
	}
	name := short
	if len(names) > 0 {
		if n := strings.TrimPrefix(names[0], "/"); n != "" {
			name = strings.NewReplacer("/", "_", `\`, "_", "\x00", "_").Replace(n)
		}
	}
	if used[name] {
		name += "-" + short
	}
	used[name] = true
	return name + ".log"
}

// isMultiplexed reports whether head looks like the first frame header of a
// Docker multiplexed log stream (a container without a TTY); a TTY container's
// stream is plain text.
func isMultiplexed(head []byte) bool {
	return len(head) >= 8 && head[0] <= 3 && head[1] == 0 && head[2] == 0 && head[3] == 0
}

// addContainerLogs copies one container's logs in the window into the archive
// and reports whether it added anything. A container whose logs the daemon
// cannot serve (removed meanwhile, a logging driver without read support) is
// skipped; a failure while reading or writing fails the whole archive, so the
// window is retried instead of silently losing data.
func addContainerLogs(ctx context.Context, cli *client.Client, tw *tar.Writer, id, name string, start, end time.Time) (bool, error) {
	logs, err := cli.ContainerLogs(ctx, id, client.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Since:      fmt.Sprintf("%d", start.Unix()),
		Until:      fmt.Sprintf("%d", end.Unix()),
		Timestamps: true,
	})
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		log.Printf("[Archival] Could not fetch logs for container %s: %v", name, err)
		return false, nil
	}
	defer logs.Close()

	// The tar header needs the size up front, so the demultiplexed text goes
	// to a file first instead of growing in memory.
	tmp, err := os.CreateTemp("", "lighthouse-containerlog-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	capped := &io.LimitedReader{R: logs, N: maxContainerLogBytes}
	br := bufio.NewReaderSize(capped, 32<<10)
	head, _ := br.Peek(8)
	if isMultiplexed(head) {
		_, err = stdcopy.StdCopy(tmp, tmp, br)
	} else {
		_, err = io.Copy(tmp, br)
	}
	if capped.N <= 0 {
		log.Printf("[Archival] Logs of container %s exceed %d bytes; the archive holds the first part", name, int64(maxContainerLogBytes))
		err = nil
	}
	if err != nil {
		return false, err
	}

	size, err := tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		return false, err
	}
	if size == 0 {
		return false, nil
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Size: size, Mode: 0o600, ModTime: end}); err != nil {
		return false, err
	}
	if _, err := io.CopyN(tw, tmp, size); err != nil {
		return false, err
	}
	return true, nil
}
