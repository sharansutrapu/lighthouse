package main

import (
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
	"lighthouse/db"
)

// Per-account progressive lockout. Failed sign-ins are counted per username in
// the database (not in memory) so the lock survives restarts and applies on
// every replica. The IP-based limiter in auth_helpers.go still caps one
// address; this one stops a distributed guesser from hammering one account.
const (
	lockoutThreshold = 5                // consecutive failures before the first lock
	lockoutBase      = 30 * time.Second // length of the first lock; doubles per extra failure
	lockoutMax       = 15 * time.Minute
	lockoutDecay     = 24 * time.Hour // an idle counter starts over
	maxLoginNameLen  = 128
)

// lockoutKeyFor derives the counter key from a submitted username. It exists
// for unknown usernames too, so a locked response never reveals whether the
// account is real.
func lockoutKeyFor(username string) string {
	name := strings.ToLower(strings.TrimSpace(username))
	if len(name) > maxLoginNameLen {
		name = name[:maxLoginNameLen]
	}
	return "login:" + name
}

// lockoutDuration is how long an account stays locked after failures
// consecutive failed attempts: 30s at the fifth, doubling up to 15 minutes.
func lockoutDuration(failures int) time.Duration {
	if failures < lockoutThreshold {
		return 0
	}
	d := lockoutBase
	for i := lockoutThreshold; i < failures && d < lockoutMax; i++ {
		d *= 2
	}
	if d > lockoutMax {
		d = lockoutMax
	}
	return d
}

// accountLockRemaining reports how much longer key is locked, or 0.
func accountLockRemaining(key string, now time.Time) time.Duration {
	var a LoginAttempt
	if err := db.GormDB.Where("account_key = ?", key).First(&a).Error; err != nil {
		return 0
	}
	if remaining := a.LockedUntil.Sub(now); remaining > 0 {
		return remaining
	}
	return 0
}

// recordAccountFailure counts one failed attempt for key and applies the lock
// the new total calls for. It returns the total and the lock just applied
// (0 when the account is not locked).
func recordAccountFailure(key string, now time.Time) (int, time.Duration) {
	var failures int
	var lock time.Duration
	err := db.GormDB.Transaction(func(tx *gorm.DB) error {
		var a LoginAttempt
		if err := tx.Where("account_key = ?", key).First(&a).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		a.AccountKey = key
		if now.Sub(a.LastFailureAt) > lockoutDecay {
			a.Failures = 0
		}
		a.Failures++
		a.LastFailureAt = now
		lock = lockoutDuration(a.Failures)
		if lock > 0 {
			a.LockedUntil = now.Add(lock)
		}
		failures = a.Failures
		return tx.Save(&a).Error
	})
	if err != nil {
		return 0, 0
	}
	return failures, lock
}

// clearAccountFailures forgets key's failures after a completed sign-in.
func clearAccountFailures(key string) {
	db.GormDB.Where("account_key = ?", key).Delete(&LoginAttempt{})
}
