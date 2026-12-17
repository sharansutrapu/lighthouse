package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/moby/moby/client"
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

func runAuditRetentionWorker(ctx context.Context, _ *client.Client) {
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()

	// Run once shortly after startup.
	select {
	case <-ctx.Done():
		return
	case <-time.After(15 * time.Second):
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

	var candidates []db.AuditLog
	if err := db.GormDB.Where("timestamp < ?", cutoff).Order("id ASC").Find(&candidates).Error; err != nil {
		return 0, err
	}
	if len(candidates) == 0 {
		return 0, nil
	}

	// Find the last hashed row among the candidates being pruned.
	var lastHashed *db.AuditLog
	for i := range candidates {
		if candidates[i].Hash != "" {
			lastHashed = &candidates[i]
		}
	}
	maxPrunedID := candidates[len(candidates)-1].ID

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
			PrunedCount:    int64(len(candidates)),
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
			Message:   fmt.Sprintf("Pruned %d audit records up to hash %s", len(candidates), lastHashed.Hash),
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
	var ids []string
	if err := db.GormDB.Model(&ShellSession{}).
		Where("status <> ? AND started_at < ?", "active", cutoff).
		Pluck("id", &ids).Error; err != nil {
		return 0, err
	}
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
