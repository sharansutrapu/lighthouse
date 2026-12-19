package main

import (
	"fmt"
	"strings"

	"lighthouse/db"

	"golang.org/x/crypto/bcrypt"
)

// runResetPasswordCLI implements `lighthouse reset-password <username>
// <new-password>`: an emergency, out-of-band way to recover a locked-out
// account without going through the web UI. It opens the on-disk database
// directly (refusing :memory:), hashes the new password, and bumps
// password_version so any existing JWT sessions for that user are invalidated.
func runResetPasswordCLI(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: lighthouse reset-password <username> <new-password>")
	}

	username := strings.TrimSpace(args[0])
	password := args[1]
	if username == "" {
		return fmt.Errorf("username is required")
	}
	if !isPasswordStrongEnough(password) {
		return fmt.Errorf("password must be at least %d characters", minPasswordLength)
	}

	if len(password) > maxPasswordLength {
		return fmt.Errorf("password must not exceed %d bytes", maxPasswordLength)
	}
	if cliDatabasePath() == ":memory:" {
		return fmt.Errorf("cannot reset password on an in-memory database")
	}

	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	_, closeDB, err := openCLIDatabase()
	if err != nil {
		return err
	}
	defer closeDB()

	res, err := db.DB.Exec(
		`UPDATE users SET password = ?, password_changed = 0, password_version = COALESCE(password_version, 1) + 1 WHERE username = ?`,
		string(h), username,
	)
	if err != nil {
		return fmt.Errorf("update user: %w", err)
	}

	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if rows == 0 {
		return fmt.Errorf("user %q not found", username)
	}

	fmt.Printf("Password reset for %q. Existing sessions are invalidated.\n", username)
	return nil
}
