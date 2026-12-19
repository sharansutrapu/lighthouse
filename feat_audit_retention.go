package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/moby/moby/client"
	"gorm.io/gorm"
	"lighthouse/db"
)

const (
	defaultAuditRetentionDays = 400
	defaultShellRetentionDays = 30
)

func init() {
	RegisterFeatureWorker("audit-retention", runAuditRetentionWorker)
}

func getAuditRetentionDays() int {
	days := GetFeatureSettingInt(settingAuditRetentionDays, defaultAuditRetentionDays)
	if days < 0 {
		return defaultAuditRetentionDays
	}
	return days
}

func getShellRetentionDays() int {
	days := GetFeatureSettingInt(settingShellRetentionDays, defaultShellRetentionDays)
	if days < 0 {
		return defaultShellRetentionDays
	}
	return days
}

// auditRetentionStartDelay is the pause before the first prune; tests shorten it.
var auditRetentionStartDelay = 15 * time.Second

func runAuditRetentionWorker(ctx context.Context, _ *client.Client) {
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()

	// Run once shortly after startup.
	select {
	case <-ctx.Done():
		return
	case <-time.After(auditRetentionStartDelay):
		pruneAuditAndShellNow(time.Now().UTC())
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pruneAuditAndShellNow(time.Now().UTC())
		}
	}
}

func pruneAuditAndShellNow(now time.Time) {
	if db.GormDB == nil {
		return
	}
	if days := getAuditRetentionDays(); days > 0 {
		cutoff := now.AddDate(0, 0, -days)
		if _, err := pruneAuditLogsBefore(cutoff); err != nil {
			log.Printf("[Audit] retention prune failed: %v", err)
		}
	}
	if days := getShellRetentionDays(); days > 0 {
		cutoff := now.AddDate(0, 0, -days)
		if _, err := pruneShellSessionsBefore(cutoff); err != nil {
			log.Printf("[Audit] shell retention prune failed: %v", err)
		}
	}
}

// pruneAuditLogsBefore deletes audit rows strictly older than cutoff while
// preserving hash-chain verifiability by writing a signed AUDIT_PRUNE_CHECKPOINT
// row when any hashed row is pruned.
func pruneAuditLogsBefore(cutoff time.Time) (int64, error) {
	if db.GormDB == nil {
		return 0, nil
	}

	auditChainMu.Lock()
	defer auditChainMu.Unlock()

	var count int64
	if err := db.GormDB.Model(&db.AuditLog{}).Where("timestamp < ?", cutoff).Count(&count).Error; err != nil {
		return 0, err
	}
	if count == 0 {
		return 0, nil
	}

	// Only the newest pruned row and the newest pruned hashed row are needed,
	// so the rows themselves are never loaded.
	var newestPruned db.AuditLog
	if err := db.GormDB.Select("id").Where("timestamp < ?", cutoff).Order("id DESC").Take(&newestPruned).Error; err != nil {
		return 0, err
	}
	maxPrunedID := newestPruned.ID
	var lastHashed *db.AuditLog
	var hashedRow db.AuditLog
	switch err := db.GormDB.Select("id", "hash").Where("timestamp < ? AND hash <> ''", cutoff).Order("id DESC").Take(&hashedRow).Error; {
	case err == nil:
		lastHashed = &hashedRow
	case !errors.Is(err, gorm.ErrRecordNotFound):
		return 0, err
	}

	// If hashed rows are being pruned, record a signed checkpoint row first so
	// verifyAuditChain() can continue seamlessly from lastHashed.Hash.
	if lastHashed != nil {
		var prev db.AuditLog
		prevHash := auditGenesisHash
		if err := db.GormDB.Select("id", "hash").Order("id DESC").Limit(1).Take(&prev).Error; err == nil && prev.Hash != "" {
			prevHash = prev.Hash
		}

		cp := auditCheckpointPayload{
			PrunedUpToID:   lastHashed.ID,
			PrunedUpToHash: lastHashed.Hash,
			PrunedCount:    count,
		}
		cp.Signature = signAuditCheckpoint(&cp)
		detailsBytes, _ := json.Marshal(cp)

		checkpointRow := db.AuditLog{
			UserID:    0,
			Username:  "system",
			ActorType: auditActorSystem,
			Category:  auditCatSystem,
			Action:    auditActionAuditPruneCheckpoint,
			Resource:  "AuditLog",
			Status:    "Success",
			Message:   fmt.Sprintf("Pruned %d audit records up to hash %s", count, lastHashed.Hash),
			Details:   string(detailsBytes),
			Timestamp: time.Now().UTC().Truncate(time.Microsecond),
		}
		checkpointRow.PrevHash = prevHash
		checkpointRow.Hash = computeAuditHash(prevHash, &checkpointRow)

		if err := db.GormDB.Create(&checkpointRow).Error; err != nil {
			return 0, err
		}
	}

	res := db.GormDB.Where("id <= ? AND timestamp < ?", maxPrunedID, cutoff).Delete(&db.AuditLog{})
	return res.RowsAffected, res.Error
}

func pruneShellSessionsBefore(cutoff time.Time) (int64, error) {
	if db.GormDB == nil {
		return 0, nil
	}
	// Sessions still marked active that no live shell owns (the server restarted
	// mid-session) are pruned like finished ones, or they would stay forever.
	var ids []string
	if err := db.GormDB.Model(&ShellSession{}).
		Where("started_at < ?", cutoff).
		Pluck("id", &ids).Error; err != nil {
		return 0, err
	}
	activeShellRegistry.Lock()
	prunable := ids[:0]
	for _, id := range ids {
		if _, live := activeShellRegistry.sessions[id]; !live {
			prunable = append(prunable, id)
		}
	}
	activeShellRegistry.Unlock()
	ids = prunable
	if len(ids) == 0 {
		return 0, nil
	}
	// Delete recordings in chunks to stay safe under SQLite parameter limits.
	const chunkSize = 200
	var total int64
	for i := 0; i < len(ids); i += chunkSize {
		end := i + chunkSize
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[i:end]
		_ = db.GormDB.Where("session_id IN ?", chunk).Delete(&ShellRecording{}).Error
		r := db.GormDB.Where("id IN ?", chunk).Delete(&ShellSession{})
		total += r.RowsAffected
	}
	return total, nil
}
