package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"
)

// TrivyDBInfo is the vulnerability database metadata reported by
// `trivy version -f json`. UpdatedAt identifies the database build: a scan made
// with a database whose UpdatedAt is older than the current one can miss
// advisories published since.
type TrivyDBInfo struct {
	Version      int       `json:"version"`
	UpdatedAt    time.Time `json:"updated_at"`
	NextUpdate   time.Time `json:"next_update"`
	DownloadedAt time.Time `json:"downloaded_at"`
}

const (
	// dbRefreshInterval is how often the vulnerability database is refreshed
	// at most; Trivy itself skips the download when the cached one is current.
	dbRefreshInterval = 6 * time.Hour
	// dbRetryInterval spaces out attempts after a failed refresh (offline host).
	dbRetryInterval  = 30 * time.Minute
	dbInfoTTL        = 5 * time.Minute
	dbCommandTimeout = 6 * time.Minute
)

var (
	dbGate        = make(chan struct{}, 1) // serialises refreshes, unlike a mutex it honours ctx
	dbMu          sync.Mutex
	dbCached      *TrivyDBInfo
	dbCachedAt    time.Time
	dbLastRefresh time.Time
	dbLastAttempt time.Time
)

// EnsureTrivyDBFunc refreshes the vulnerability database when it is due and
// returns its metadata. This refresh is the only scanner run with network
// access and it never sees image content; the runs that process images have
// none. A refresh failure is returned together with whatever database
// information is available, because scanning with the existing database is
// still useful. It is a variable so tests can replace it.
var EnsureTrivyDBFunc = ensureTrivyDB

var trivyDBInfoFunc = fetchTrivyDBInfo

func ensureTrivyDB(ctx context.Context) (*TrivyDBInfo, error) {
	select {
	case dbGate <- struct{}{}:
		defer func() { <-dbGate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	dbMu.Lock()
	due := time.Since(dbLastRefresh) >= dbRefreshInterval && time.Since(dbLastAttempt) >= dbRetryInterval
	dbMu.Unlock()

	var refreshErr error
	if due {
		refreshErr = refreshTrivyDB(ctx)
		dbMu.Lock()
		dbLastAttempt = time.Now()
		if refreshErr == nil {
			dbLastRefresh = dbLastAttempt
		}
		dbCached = nil
		dbMu.Unlock()
	}

	info, err := CurrentTrivyDB(ctx)
	if err != nil && refreshErr == nil {
		refreshErr = err
	}
	return info, refreshErr
}

// forceTrivyDBRefresh refreshes now, ignoring the interval.
func forceTrivyDBRefresh(ctx context.Context) (*TrivyDBInfo, error) {
	dbMu.Lock()
	dbLastRefresh = time.Time{}
	dbLastAttempt = time.Time{}
	dbMu.Unlock()
	return EnsureTrivyDBFunc(ctx)
}

// CurrentTrivyDB returns the metadata of the local vulnerability database,
// cached for a few minutes, without refreshing it.
func CurrentTrivyDB(ctx context.Context) (*TrivyDBInfo, error) {
	dbMu.Lock()
	if dbCached != nil && time.Since(dbCachedAt) < dbInfoTTL {
		info := *dbCached
		dbMu.Unlock()
		return &info, nil
	}
	dbMu.Unlock()

	info, err := trivyDBInfoFunc(ctx)
	if err != nil {
		return nil, err
	}
	dbMu.Lock()
	dbCached, dbCachedAt = info, time.Now()
	copied := *info
	dbMu.Unlock()
	return &copied, nil
}

func refreshTrivyDB(ctx context.Context) error {
	dbCtx, cancel := context.WithTimeout(ctx, dbCommandTimeout)
	_, stderr, err := runTrivy(dbCtx, trivyRun{args: refreshDBArgs()})
	cancel()
	if err != nil {
		return failure("trivy database update", err, stderr)
	}

	javaCtx, cancelJava := context.WithTimeout(ctx, dbCommandTimeout)
	defer cancelJava()
	if _, stderr, err := runTrivy(javaCtx, trivyRun{args: refreshJavaDBArgs()}); err != nil {
		log.Printf("[Scanner] %v (scans of Java packages may be limited)", failure("trivy Java database update", err, stderr))
	}
	return nil
}

var errNoTrivyDB = errors.New("the local vulnerability database has not been downloaded yet")

func fetchTrivyDBInfo(ctx context.Context) (*TrivyDBInfo, error) {
	runCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, stderr, err := runTrivy(runCtx, trivyRun{network: "none", args: versionArgs()})
	if err != nil {
		return nil, failure("trivy version", err, stderr)
	}
	return parseTrivyVersion(out)
}

func parseTrivyVersion(raw []byte) (*TrivyDBInfo, error) {
	var v struct {
		VulnerabilityDB *struct {
			Version      int
			NextUpdate   time.Time
			UpdatedAt    time.Time
			DownloadedAt time.Time
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("unreadable trivy version output: %w", err)
	}
	if v.VulnerabilityDB == nil || v.VulnerabilityDB.UpdatedAt.IsZero() {
		return nil, errNoTrivyDB
	}
	return &TrivyDBInfo{
		Version:      v.VulnerabilityDB.Version,
		UpdatedAt:    v.VulnerabilityDB.UpdatedAt.UTC(),
		NextUpdate:   v.VulnerabilityDB.NextUpdate.UTC(),
		DownloadedAt: v.VulnerabilityDB.DownloadedAt.UTC(),
	}, nil
}
