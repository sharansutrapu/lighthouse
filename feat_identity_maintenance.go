package main

import (
	"context"
	"log"
	"time"

	"github.com/moby/moby/client"
	"gorm.io/gorm"
	"lighthouse/db"
)

// Retention for the identity tables. Nothing here is a long-term record: the
// audit log keeps the history of who signed in and what was revoked.
const (
	expiredSessionRetention = 7 * 24 * time.Hour
	revokedSessionRetention = 7 * 24 * time.Hour
	expiredPATRetention     = 30 * 24 * time.Hour
	identityPruneInterval   = 15 * time.Minute
)

// pruneIdentityData deletes expired and revoked sessions, stale lockout
// counters, spent single-use markers, long-expired personal access tokens and
// the identity rows of users that no longer exist, and forgets rate-limiter
// entries that have gone quiet.
func pruneIdentityData(now time.Time) {
	loginRateLimit.sweep(now, time.Hour)
	db.GormDB.Where("expires_at < ?", now.Add(-expiredSessionRetention)).Delete(&UserSession{})
	db.GormDB.Where("revoked_at IS NOT NULL AND revoked_at < ?", now.Add(-revokedSessionRetention)).Delete(&UserSession{})
	db.GormDB.Where("last_failure_at < ?", now.Add(-lockoutDecay)).Delete(&LoginAttempt{})
	db.GormDB.Where("expires_at < ?", now).Delete(&UsedAuthToken{})
	db.GormDB.Where("expires_at IS NOT NULL AND expires_at < ?", now.Add(-expiredPATRetention)).Delete(&db.ApiToken{})

	existing := db.GormDB.Model(&db.User{}).Select("id")
	for _, model := range []interface{}{&UserSession{}, &UserMFA{}, &UserRecoveryCode{}, &UserIdentity{}, &db.ApiToken{}} {
		db.GormDB.Where("user_id NOT IN (?)", existing).Delete(model)
	}
}

// sweep drops every key whose attempts are all older than window. The limiter
// keeps one entry per key it has ever seen (an address, an account), so without
// this its map would only ever grow.
func (rl *loginRateLimiter) sweep(now time.Time, window time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	cutoff := now.Add(-window)
	for key, attempts := range rl.attempts {
		recent := false
		for _, at := range attempts {
			if at.After(cutoff) {
				recent = true
				break
			}
		}
		if !recent {
			delete(rl.attempts, key)
		}
	}
}

// purgeUserIdentity removes everything the identity feature holds for a user
// who has just been deleted.
func purgeUserIdentity(userID uint) {
	var ids []string
	db.GormDB.Model(&UserSession{}).Where("user_id = ?", userID).Pluck("id", &ids)
	invalidateSessionCache(ids...)
	_ = db.GormDB.Transaction(func(tx *gorm.DB) error {
		for _, model := range []interface{}{&UserSession{}, &UserMFA{}, &UserRecoveryCode{}, &UserIdentity{}, &db.ApiToken{}} {
			if err := tx.Where("user_id = ?", userID).Delete(model).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func init() {
	RegisterFeatureWorker("identity-maintenance", identityMaintenanceWorker)
}

// identityMaintenanceWorker prunes identity data until ctx is cancelled.
func identityMaintenanceWorker(ctx context.Context, _ *client.Client) {
	ticker := time.NewTicker(identityPruneInterval)
	defer ticker.Stop()
	for {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[identity] maintenance pass failed: %v", r)
				}
			}()
			pruneIdentityData(time.Now())
		}()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
