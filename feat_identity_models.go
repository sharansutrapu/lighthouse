package main

import (
	"time"

	"lighthouse/db"
)

// Tables owned by the identity feature (MFA, sessions, login hardening, SSO).
// Retention for every one of them is handled by pruneIdentityData.

// UserMFA holds a user's TOTP enrolment. A row with Enabled=false is a pending
// enrolment: the secret was issued by /mfa/setup but no valid code has been
// presented yet, so it plays no part in login.
type UserMFA struct {
	UserID uint `gorm:"primaryKey" json:"user_id"`
	// Secret is the base32 TOTP secret sealed with sealSecret.
	Secret    string     `gorm:"type:text" json:"-"`
	Enabled   bool       `json:"enabled"`
	EnabledAt *time.Time `json:"enabled_at"`
	// LastUsedStep is the newest TOTP time step already consumed; a code for the
	// same or an older step is a replay.
	LastUsedStep int64     `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// UserRecoveryCode is one single-use recovery code. Only the SHA-256 of the
// code is stored.
type UserRecoveryCode struct {
	ID        uint       `gorm:"primaryKey"`
	UserID    uint       `gorm:"index"`
	CodeHash  string     `gorm:"size:64"`
	UsedAt    *time.Time `json:"used_at"`
	CreatedAt time.Time
}

// UserSession is one signed-in browser or client. Access and refresh tokens
// carry its id (the "sid" claim); revoking the row ends the session.
type UserSession struct {
	ID     string `gorm:"primaryKey;size:36" json:"id"`
	UserID uint   `gorm:"index" json:"user_id"`
	// RefreshTokenHash is the SHA-256 of the refresh token currently valid for
	// the session. Presenting any other refresh token for the session is reuse.
	RefreshTokenHash string     `gorm:"size:64" json:"-"`
	UserAgent        string     `gorm:"size:256" json:"user_agent"`
	IP               string     `gorm:"size:64" json:"ip"`
	AuthMethod       string     `gorm:"size:16" json:"auth_method"`
	CreatedAt        time.Time  `json:"created_at"`
	LastUsedAt       time.Time  `json:"last_used_at"`
	ExpiresAt        time.Time  `gorm:"index" json:"expires_at"`
	RevokedAt        *time.Time `json:"revoked_at"`
	RevokedReason    string     `gorm:"size:32" json:"-"`
}

// LoginAttempt persists per-account failed sign-in counters so a lockout
// survives restarts and holds across replicas. AccountKey is derived from the
// submitted username whether or not such an account exists, so responses do not
// reveal which usernames are real.
type LoginAttempt struct {
	AccountKey    string    `gorm:"primaryKey;size:160"`
	Failures      int       `json:"failures"`
	LastFailureAt time.Time `gorm:"index" json:"last_failure_at"`
	LockedUntil   time.Time `json:"locked_until"`
}

// UsedAuthToken records single-use identifiers (MFA challenge ids, OIDC
// states) that have already been spent, so a replay is refused even across a
// restart. Rows are only needed until the token itself would have expired.
type UsedAuthToken struct {
	JTI       string    `gorm:"primaryKey;size:80"`
	ExpiresAt time.Time `gorm:"index"`
}

// UserIdentity links a local account to an external (OIDC) identity.
type UserIdentity struct {
	ID          uint   `gorm:"primaryKey"`
	UserID      uint   `gorm:"index"`
	Issuer      string `gorm:"size:255;uniqueIndex:idx_user_identity_subject"`
	Subject     string `gorm:"size:255;uniqueIndex:idx_user_identity_subject"`
	Email       string `gorm:"size:255"`
	CreatedAt   time.Time
	LastLoginAt time.Time
}

func init() {
	db.RegisterModels(&UserMFA{}, &UserRecoveryCode{}, &UserSession{}, &LoginAttempt{}, &UsedAuthToken{}, &UserIdentity{})
}
