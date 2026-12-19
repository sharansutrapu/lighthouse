package gitops

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// SSHSecretProvider is wired by the host application (package main) so the
// gitops package can read/write sealed private keys and per-project known_hosts
// without importing the root package.
type SSHSecretProvider interface {
	GetSSHPrivateKey(projectID int) string
	SetSSHPrivateKey(projectID int, privPEM string) error
	GetKnownHosts(projectID int) string
	SetKnownHosts(projectID int, knownHosts string) error
}

var sshProvider SSHSecretProvider

// SetSSHSecretProvider registers the sealed storage provider for SSH keys.
func SetSSHSecretProvider(p SSHSecretProvider) {
	sshProvider = p
}

// GenerateDeployKeyPair creates a fresh Ed25519 SSH keypair in OpenSSH format.
// The private key is PEM-encoded for sealed storage; the public key is in
// authorized_keys format suitable for GitHub/GitLab/Gitea deploy keys.
func GenerateDeployKeyPair() (publicKey string, privateKeyPEM string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate ed25519 key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", fmt.Errorf("marshal ssh public key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "lighthouse-gitops")
	if err != nil {
		return "", "", fmt.Errorf("marshal ssh private key: %w", err)
	}
	privBytes := pem.EncodeToMemory(block)
	pubStr := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	return pubStr, string(privBytes), nil
}

// WriteSSHWorkspace writes the project's private key (0600) and known_hosts
// (0600) into a private temporary directory outside the git checkout.
func WriteSSHWorkspace(privateKeyPEM, knownHosts string) (keyPath, knownHostsPath string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "lighthouse-ssh-*")
	if err != nil {
		return "", "", func() {}, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory needs the execute bit
		cleanup()
		return "", "", func() {}, err
	}

	keyPath = filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, []byte(privateKeyPEM), 0o600); err != nil {
		cleanup()
		return "", "", func() {}, err
	}
	// Ensure 0600 even on platforms/umasks where WriteFile may differ.
	_ = os.Chmod(keyPath, 0o600)

	knownHostsPath = filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(knownHostsPath, []byte(knownHosts), 0o600); err != nil {
		cleanup()
		return "", "", func() {}, err
	}
	_ = os.Chmod(knownHostsPath, 0o600)

	return keyPath, knownHostsPath, cleanup, nil
}

// BuildSSHCommand constructs a safe GIT_SSH_COMMAND using IdentitiesOnly,
// BatchMode, StrictHostKeyChecking=accept-new, and a per-project known_hosts.
func BuildSSHCommand(keyPath, knownHostsPath string) string {
	quote := func(s string) string {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return fmt.Sprintf(
		"ssh -i %s -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=%s",
		quote(keyPath),
		quote(knownHostsPath),
	)
}

// IsHostKeyChangedError detects SSH host key mismatch errors so we can fail
// loudly with an actionable message instead of silently or ambiguously failing.
func IsHostKeyChangedError(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "remote host identification has changed") ||
		strings.Contains(lower, "host key verification failed") ||
		strings.Contains(lower, "offending") && strings.Contains(lower, "known_hosts")
}
