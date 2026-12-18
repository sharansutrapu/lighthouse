// This file implements the `lighthouse` binary's command-line interface:
// subcommands for running the server, resetting a password, and printing
// version/config/help information.
package main

import (
	"fmt"
	"log"
	"os"
	"strings"
)

const Version = "1.0.0"

var (
	serveFrontend = true
	runMode       = "server"
)

// dispatchCLI inspects os.Args and handles any recognized subcommand
// (reset-password, version, config, help) without starting the server. If no
// subcommand matches (or none was given), it configures standalone "server"
// mode and returns exit=false so main() proceeds to boot normally.
func dispatchCLI(args []string) (exit bool, exitCode int) {
	if len(args) < 2 {
		applyRunMode("server")
		return false, 0
	}

	cmd := args[1]
	switch cmd {
	case "server":
		applyRunMode("server")
		return false, 0
	case "reset-password":
		if err := runResetPasswordCLI(args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "lighthouse reset-password: %v\n", err)
			return true, 1
		}
		return true, 0
	case "secrets":
		if err := runSecretsCLI(args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "lighthouse secrets: %v\n", err)
			return true, 1
		}
		return true, 0
	case "restore":
		if err := runRestoreCLI(args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "lighthouse restore: %v\n", err)
			return true, 1
		}
		return true, 0
	case "reset-mfa":
		if err := runResetMFACLI(args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "lighthouse reset-mfa: %v\n", err)
			return true, 1
		}
		return true, 0
	case "doctor":
		if err := runDoctorCLI(args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "lighthouse doctor: %v\n", err)
			return true, 1
		}
		return true, 0
	case "snapshot":
		if err := runSnapshotCLI(args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "lighthouse snapshot: %v\n", err)
			return true, 1
		}
		return true, 0
	case "rollback-db":
		if err := runRollbackDBCLI(args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "lighthouse rollback-db: %v\n", err)
			return true, 1
		}
		return true, 0
	case "version", "-v", "--version":
		printVersion()
		return true, 0
	case "config":
		printConfig()
		return true, 0
	case "help", "-h", "--help":
		printCLIHelp(args[2:])
		return true, 0
	default:
		if strings.HasPrefix(cmd, "-") {
			applyRunMode("server")
			return false, 0
		}
		fmt.Fprintf(os.Stderr, "lighthouse: unknown command %q\n\n", cmd)
		printCLIHelp(nil)
		return true, 1
	}
}

// applyRunMode records the active run mode and ensures LIGHTHOUSE_MODE
// defaults to "standalone" if the operator didn't set it explicitly.
func applyRunMode(mode string) {
	runMode = mode
	serveFrontend = true
	setEnvIfEmpty("LIGHTHOUSE_MODE", "standalone")
}

// setEnvIfEmpty sets the environment variable key to value only if it isn't
// already set, letting operator-provided env vars always take precedence.
func setEnvIfEmpty(key, value string) {
	if strings.TrimSpace(os.Getenv(key)) == "" {
		_ = os.Setenv(key, value)
	}
}

// printVersion prints the `lighthouse version` output.
func printVersion() {
	fmt.Printf("lighthouse %s\n", Version)
}

// printConfig prints the `lighthouse config` output: the effective
// non-secret configuration, so an operator can sanity-check env vars without
// ever printing SECRET_KEY or other credentials.
func printConfig() {
	boolEnv := func(key string, defaultVal bool) string {
		val := strings.TrimSpace(os.Getenv(key))
		if val == "" {
			if defaultVal {
				return "true"
			}
			return "false"
		}
		return val
	}

	fmt.Println("LightHouse configuration (non-secret):")
	fmt.Printf("  version              %s\n", Version)
	fmt.Printf("  mode                 %s\n", runModeLabel())
	fmt.Printf("  port                 %s\n", envOrDefault("PORT", "8000"))
	fmt.Printf("  db_path              %s\n", envOrDefault("DB_PATH", "lighthouse.db"))
	fmt.Printf("  docker_host          %s\n", envOrDefault("DOCKER_HOST", "unix:///var/run/docker.sock"))
	fmt.Printf("  client_access        %s\n", envOrDefault("CLIENT_ACCESS", "strict"))
	if excluded := strings.TrimSpace(os.Getenv("EXCLUDE_CONTAINERS")); excluded != "" {
		fmt.Printf("  exclude_containers     %s\n", excluded)
	} else {
		fmt.Println("  exclude_containers     (empty — lighthouse self still hidden)")
	}
	fmt.Printf("  allow_start          %s\n", boolEnv("ALLOW_START", false))
	fmt.Printf("  allow_stop           %s\n", boolEnv("ALLOW_STOP", false))
	fmt.Printf("  allow_restart        %s\n", boolEnv("ALLOW_RESTART", false))
	fmt.Printf("  allow_delete         %s\n", boolEnv("ALLOW_DELETE", false))
	allowShell := boolEnv("ALLOW_SHELL", false) == "true" || boolEnv("ALLOW_BASH", false) == "true"
	fmt.Printf("  allow_shell          %t\n", allowShell)
	if secret := strings.TrimSpace(os.Getenv("SECRET_KEY")); secret != "" {
		fmt.Println("  secret_key           (set)")
	} else {
		fmt.Println("  secret_key           (default — change in production)")
	}
}

// runModeLabel returns the effective run mode for display, preferring the
// LIGHTHOUSE_MODE env var over the in-process default.
func runModeLabel() string {
	if v := strings.TrimSpace(os.Getenv("LIGHTHOUSE_MODE")); v != "" {
		return v
	}
	return runMode
}

// envOrDefault returns the environment variable key's value, or fallback if unset.
func envOrDefault(key, fallback string) string {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		return val
	}
	return fallback
}

// printCLIHelp prints general `lighthouse help` usage, or (if topic names a
// subcommand) that subcommand's detailed help text.
func printCLIHelp(topic []string) {
	if len(topic) > 0 {
		switch topic[0] {
		case "server":
			fmt.Println(`lighthouse server — run the full LightHouse dashboard (API, WebSockets, embedded Vue UI).

Environment variables configure auth, permissions, and ports. See README.md.`)
			return
		case "reset-password":
			fmt.Println(`lighthouse reset-password <username> <new-password>

Reset a user password in the SQLite database. Invalidates existing sessions.
Requires DB_PATH to point at the on-disk database (not :memory:).`)
			return
		case "secrets":
			fmt.Println(secretsUsage + `

The master key comes from LIGHTHOUSE_MASTER_KEY (64 hex characters or base64 of 32 bytes),
else the key file MASTER_KEY_FILE, else master.key beside the database (created on first start).
LIGHTHOUSE_MASTER_KEY_PREVIOUS lists older keys that must stay readable.`)
			return
		case "restore":
			fmt.Println(restoreUsage)
			return
		case "reset-mfa":
			fmt.Println(`lighthouse reset-mfa <username>

Remove a user's two-factor authentication (authenticator and recovery codes),
sign them out everywhere and clear any sign-in lockout. Use it when the
authenticator and the recovery codes are lost and no administrator can reset it.
Requires DB_PATH to point at the on-disk database (not :memory:).`)
			return
		}
	}

	fmt.Print(`LightHouse — self-hosted Docker logs, RBAC, and monitoring.

Usage:
  lighthouse [command]

Commands:
  server          Run full dashboard with embedded web UI (default)
  reset-password  Reset a user password in SQLite
  secrets         Inspect, migrate, rotate or export the key that encrypts stored secrets
  restore         Verify a backup and stage it to replace the database at the next start
  reset-mfa       Remove a user's two-factor authentication
  doctor          Run runtime, security, storage, and configuration self-checks
  snapshot        Create a pre-upgrade SQLite database snapshot
  rollback-db     Restore a SQLite database snapshot
  config          Print effective non-secret configuration
  version         Print version
  help            Show this help

Examples:
  lighthouse
  lighthouse server
  lighthouse reset-password admin 'NewSecurePass1'
  lighthouse secrets status
  lighthouse restore latest --dry-run
  lighthouse reset-mfa admin
  lighthouse config

Install globally:
  make install
  # or: go install .

Docker:
  docker exec lighthouse lighthouse reset-password admin 'NewSecurePass1'
  docker exec lighthouse lighthouse reset-mfa admin
`)
}

// logRunMode logs which LIGHTHOUSE_MODE the server is starting in.
func logRunMode() {
	if v := os.Getenv("LIGHTHOUSE_MODE"); v != "" {
		log.Printf("Starting LightHouse in %s mode", v)
	} else {
		log.Println("Starting LightHouse in standalone mode")
	}
}
