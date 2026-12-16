package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"lighthouse/backup"
	"lighthouse/db"
)

const (
	// beforeChangeBusyWait bounds how long a safety backup waits for a running
	// backup or restore to finish before it gives up.
	beforeChangeBusyWait = 90 * time.Second
	beforeChangePoll     = 2 * time.Second
)

// BackupBeforeChange takes a safety backup of the database before something
// risky happens: an image update, a GitOps deploy, a policy change. Features
// that change state call it first and decide for themselves whether to go on
// when it returns an error.
//
// It is debounced: a request that arrives within the configured window of a
// successful one (10 minutes by default) is answered immediately, and requests
// that arrive while a backup is being taken wait for it instead of starting
// another. The backup goes to the configured remote provider when backups are
// enabled there, and falls back to the local directory if that provider fails
// or none is configured. These backups are kept apart from scheduled ones and
// pruned on their own (backup.prechange_keep).
func BackupBeforeChange(ctx context.Context, reason string) error {
	return beforeChange.run(ctx, reason)
}

var beforeChange = &beforeChangeGate{
	now:     time.Now,
	enabled: func() bool { return GetFeatureSettingBool(backupSettingBeforeChange, true) },
	window: func() time.Duration {
		return time.Duration(GetFeatureSettingInt(backupSettingBeforeChangeWindow, defaultBeforeChangeWindowMinutes)) * time.Minute
	},
	take: takeBeforeChangeBackup,
}

type beforeChangeGate struct {
	mu      sync.Mutex
	last    time.Time
	running chan struct{}

	now     func() time.Time
	enabled func() bool
	window  func() time.Duration
	take    func(ctx context.Context, reason string) (string, error)
}

func (g *beforeChangeGate) run(ctx context.Context, reason string) error {
	if !g.enabled() {
		return nil
	}
	for {
		g.mu.Lock()
		if !g.last.IsZero() && g.now().Sub(g.last) < g.window() {
			g.mu.Unlock()
			return nil
		}
		if wait := g.running; wait != nil {
			g.mu.Unlock()
			select {
			case <-wait:
				continue // the leader finished: re-check the debounce window
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		done := make(chan struct{})
		g.running = done
		g.mu.Unlock()

		key, err := g.take(ctx, reason)

		g.mu.Lock()
		if err == nil {
			g.last = g.now()
		}
		g.running = nil
		close(done)
		g.mu.Unlock()

		if err != nil {
			logAudit(0, "system", "BACKUP_BEFORE_CHANGE", "Backup", "Failed", backupSafeError(err))
			return fmt.Errorf("the safety backup before the change failed: %w", err)
		}
		logAudit(0, "system", "BACKUP_BEFORE_CHANGE", "Backup:"+key, "Success", cleanBackupReason(reason))
		return nil
	}
}

// cleanBackupReason bounds a caller-supplied reason and strips control
// characters, since it ends up in the manifest and the audit log.
func cleanBackupReason(reason string) string {
	reason = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(reason))
	if len(reason) > 200 {
		reason = reason[:200]
	}
	if reason == "" {
		reason = "before a change"
	}
	return reason
}

// beforeChangeTarget is one place a safety backup may go.
type beforeChangeTarget struct {
	label  string
	store  backup.ObjectStore
	bucket string
}

// beforeChangeTargets lists where a safety backup is tried, in order: the
// remote provider when backups are enabled there, then the local directory.
// A target that cannot even be set up is reported in problems instead.
var beforeChangeTargets = func(ctx context.Context, cfg backup.Config) (targets []beforeChangeTarget, problems []string) {
	var s db.Setting
	if err := db.GormDB.First(&s, 1).Error; err == nil && s.BackupEnabled && s.BackupProvider != "" && s.BackupProvider != "local" {
		if store, bucket, err := backup.StoreFromSettings(ctx, s, cfg.LocalDir); err != nil {
			problems = append(problems, s.BackupProvider+": "+backupSafeError(err))
		} else {
			targets = append(targets, beforeChangeTarget{label: s.BackupProvider, store: store, bucket: bucket})
		}
	}
	if local, err := backup.NewLocalProvider(cfg.LocalDir); err != nil {
		problems = append(problems, "local directory: "+backupSafeError(err))
	} else {
		targets = append(targets, beforeChangeTarget{label: "local directory", store: local})
	}
	return targets, problems
}

func takeBeforeChangeBackup(ctx context.Context, reason string) (string, error) {
	cfg := backupV2Config()
	opts := backup.RunOptions{
		Kind: backup.KindPreChange, Reason: cleanBackupReason(reason), Encrypt: cfg.Encrypt,
		Retention: backup.Policy{KeepLast: cfg.PreChangeKeep},
	}
	targets, failures := beforeChangeTargets(ctx, cfg)
	for i, t := range targets {
		opts.Store, opts.Bucket = t.store, t.bucket
		res, err := runBackupWaitingForTurn(ctx, opts)
		if err == nil {
			return res.Key, nil
		}
		failures = append(failures, t.label+": "+backupSafeError(err))
		if i+1 < len(targets) {
			log.Printf("[Backup] The safety backup to %s failed (%s); trying %s", t.label, backupSafeError(err), targets[i+1].label)
		}
	}
	if len(failures) == 0 {
		return "", errors.New("no backup location is available")
	}
	return "", errors.New(strings.Join(failures, "; "))
}

// runBackupWaitingForTurn runs a backup, waiting a little while another backup
// or restore holds the lock.
func runBackupWaitingForTurn(ctx context.Context, opts backup.RunOptions) (*backup.Result, error) {
	deadline := time.Now().Add(beforeChangeBusyWait)
	for {
		res, err := backup.Run(ctx, opts)
		if !errors.Is(err, backup.ErrBusy) || time.Now().After(deadline) {
			return res, err
		}
		select {
		case <-time.After(beforeChangePoll):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
