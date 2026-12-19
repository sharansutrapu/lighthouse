package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// minSecretKeyLen is the shortest SECRET_KEY accepted without a warning.
const minSecretKeyLen = 32

// placeholderSecretKeys are values that ship in documentation, example compose
// files and earlier releases. Anyone can read them, so they never count as a
// secret: a JWT signed with one of them can be forged by anybody.
var placeholderSecretKeys = map[string]bool{
	defaultSecretKey:                  true,
	"generate-a-secure-random-string": true,
	"change-me":                       true,
	"changeme":                        true,
	"secret":                          true,
	"your-secret-key":                 true,
}

func isPlaceholderSecretKey(key string) bool {
	return placeholderSecretKeys[strings.ToLower(strings.TrimSpace(key))]
}

var (
	ephemeralKeyMu sync.Mutex
	ephemeralKey   []byte
)

// ephemeralSecretKey returns a random signing key that lives only in memory.
// It is generated once per process so repeated initialisation stays stable.
func ephemeralSecretKey() []byte {
	ephemeralKeyMu.Lock()
	defer ephemeralKeyMu.Unlock()
	if ephemeralKey == nil {
		k, err := randomHex(32)
		if err != nil {
			log.Fatalf("Failed to generate a signing key: %v", err)
		}
		ephemeralKey = []byte(k)
	}
	return ephemeralKey
}

// secretKeyFilePath returns where a generated signing key is persisted, or ""
// when persistence is not possible or appropriate (in-memory database, or the
// default container data directory does not exist).
func secretKeyFilePath() string {
	if p := strings.TrimSpace(os.Getenv("SECRET_KEY_FILE")); p != "" {
		return p
	}
	dbPath := strings.TrimSpace(os.Getenv("DB_PATH"))
	switch dbPath {
	case ":memory:":
		return ""
	case "":
		// Only the container's data volume is assumed to exist; never create
		// directories at the filesystem root on a developer machine.
		if st, err := os.Stat("/app/data"); err != nil || !st.IsDir() {
			return ""
		}
		return "/app/data/secret.key"
	}
	return filepath.Join(filepath.Dir(dbPath), "secret.key")
}

// loadOrCreateSecretKey returns the signing key persisted at path, creating a
// new random one (mode 0600) on first use. An existing file is never
// overwritten, so a corrupt key is reported instead of silently replaced.
func loadOrCreateSecretKey(path string) ([]byte, error) {
	read := func() ([]byte, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		key := strings.TrimSpace(string(data))
		if len(key) < minSecretKeyLen {
			return nil, errors.New("existing key file is too short")
		}
		return []byte(key), nil
	}

	if key, err := read(); err == nil {
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	generated, err := randomHex(32)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return read() // another process created it first
		}
		return nil, err
	}
	if _, err := f.WriteString(generated + "\n"); err != nil {
		f.Close()
		_ = os.Remove(path) // never leave a truncated key that would block the next start
		return nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	return []byte(generated), nil
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// passwordAlphabet omits look-alike characters (0/O, 1/l/I) so a one-time
// password can be typed from a log line without mistakes.
const passwordAlphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func generatePassword(n int) (string, error) {
	out := make([]byte, n)
	limit := big.NewInt(int64(len(passwordAlphabet)))
	for i := range out {
		idx, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		out[i] = passwordAlphabet[idx.Int64()]
	}
	return string(out), nil
}
