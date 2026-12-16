package main

import (
	"fmt"
	"os"
	"strings"

	"lighthouse/db"
)

// runResetMFACLI implements `lighthouse reset-mfa <username>`: the way back in
// for an account whose authenticator and recovery codes are both lost, when no
// other administrator is left to reset it from the UI. Like reset-password it
// works on the on-disk database directly.
func runResetMFACLI(args []string) error {
	if len(args) < 1 || strings.TrimSpace(args[0]) == "" {
		return fmt.Errorf("usage: lighthouse reset-mfa <username>")
	}
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "lighthouse.db"
	}
	if dbPath == ":memory:" {
		return fmt.Errorf("cannot reset MFA on an in-memory database")
	}
	if err := db.InitDB(dbPath); err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	return resetUserMFA(strings.TrimSpace(args[0]))
}

// resetUserMFA removes a user's MFA enrolment and recovery codes, signs them
// out everywhere and clears any sign-in lockout, then audits it.
func resetUserMFA(username string) error {
	var user db.User
	if err := db.GormDB.Select("id", "username").Where("username = ?", username).First(&user).Error; err != nil {
		return fmt.Errorf("user %q not found", username)
	}
	if err := removeUserMFA(user.ID); err != nil {
		return fmt.Errorf("remove MFA: %w", err)
	}
	identityRevokeUserSessions(user.ID, "", "mfa_reset")
	clearAccountFailures(lockoutKeyFor(user.Username))
	logAudit(int(user.ID), user.Username, "MFA_DISABLED", "User:"+user.Username, "Success", "MFA removed from the command line by an operator")
	fmt.Printf("MFA removed for %q. Their sessions were ended; they can sign in with the password and enrol again.\n", user.Username)
	return nil
}
