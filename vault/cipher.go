// Package vault encrypts secrets at rest. Values are sealed with AES-256-GCM
// into a versioned envelope ("enc:v1:<keyid>:<base64(nonce|ciphertext)>") whose
// associated data names the table column that holds them, so a ciphertext cannot
// be moved to another field. A key ring (one current key plus any number of
// previous ones, identified by key id) lets keys rotate without breaking reads.
//
// The package also finds or creates the master key, encrypts backup streams in
// chunks, and migrates, rotates and reports on the sealed columns of the
// database.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lighthouse/db"
)

const (
	// KeySize is the length in bytes of a master key (AES-256).
	KeySize        = 32
	envelopePrefix = db.SealedPrefix
	keyIDLen       = 8 // hex characters
)

var (
	// ErrUnknownKey means a value is sealed with a key that is not in the ring.
	ErrUnknownKey = errors.New("value is sealed with a key that is not in the key ring")
	// ErrMalformed means a value looks sealed but is not a valid envelope.
	ErrMalformed = errors.New("malformed encrypted value")
	// ErrAuth means authentication failed: the wrong key, a tampered value, or
	// a value that was moved to a different field.
	ErrAuth = errors.New("authentication failed (wrong key, altered value, or value moved to another field)")
)

// KeyID derives the public identifier of a key. It is a truncated one-way hash,
// so it can be stored in every envelope and printed in logs without revealing
// anything about the key.
func KeyID(key []byte) string {
	h := sha256.New()
	h.Write([]byte("lighthouse-vault/key-id/v1\x00"))
	h.Write(key)
	return hex.EncodeToString(h.Sum(nil))[:keyIDLen]
}

// GenerateKey returns a new random master key.
func GenerateKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// EncodeKey renders a key the way operators store it: standard base64.
func EncodeKey(key []byte) string { return base64.StdEncoding.EncodeToString(key) }

// ParseKey decodes a master key written as 64 hex characters or as base64.
func ParseKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) == 2*KeySize {
		if key, err := hex.DecodeString(s); err == nil {
			return key, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if key, err := enc.DecodeString(s); err == nil && len(key) == KeySize {
			return key, nil
		}
	}
	return nil, fmt.Errorf("a master key must be %d bytes written as %d hex characters or as base64", KeySize, 2*KeySize)
}

type keyEntry struct {
	id   string
	key  []byte
	aead cipher.AEAD
}

func newKeyEntry(key []byte) (*keyEntry, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("a master key must be %d bytes, got %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &keyEntry{id: KeyID(key), key: append([]byte(nil), key...), aead: aead}, nil
}

// Vault seals and opens values with a key ring. It is safe for concurrent use.
type Vault struct {
	mu         sync.RWMutex
	current    *keyEntry
	ring       map[string]*keyEntry
	order      []string
	source     string
	reloader   func() ([][]byte, error)
	lastReload time.Time
}

// New builds a vault from a key ring: the first key seals new values, the rest
// only open older ones.
func New(keys ...[]byte) (*Vault, error) {
	v := &Vault{}
	if err := v.setKeys(keys); err != nil {
		return nil, err
	}
	return v, nil
}

func (v *Vault) setKeys(keys [][]byte) error {
	if len(keys) == 0 {
		return errors.New("a key ring needs at least one key")
	}
	ring := make(map[string]*keyEntry, len(keys))
	var order []string
	var current *keyEntry
	for _, k := range keys {
		entry, err := newKeyEntry(k)
		if err != nil {
			return err
		}
		if _, dup := ring[entry.id]; dup {
			continue
		}
		ring[entry.id] = entry
		order = append(order, entry.id)
		if current == nil {
			current = entry
		}
	}
	v.mu.Lock()
	v.current, v.ring, v.order = current, ring, order
	v.mu.Unlock()
	return nil
}

// SetSource records where the key came from ("env", "file"...) for status output.
func (v *Vault) SetSource(source string) {
	v.mu.Lock()
	v.source = source
	v.mu.Unlock()
}

// Source reports where the current key came from.
func (v *Vault) Source() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.source
}

// SetReloader lets the vault re-read its keys when it meets a value sealed with
// a key it does not hold, for example after another process rotated the key
// file. It is consulted at most every few seconds.
func (v *Vault) SetReloader(fn func() ([][]byte, error)) {
	v.mu.Lock()
	v.reloader = fn
	v.mu.Unlock()
}

// KeyID is the id of the key that seals new values.
func (v *Vault) KeyID() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.current.id
}

// KeyIDs lists the ids in the ring, current key first.
func (v *Vault) KeyIDs() []string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return append([]string(nil), v.order...)
}

// HasKey reports whether the ring holds the key with this id.
func (v *Vault) HasKey(id string) bool { return v.lookup(id) != nil }

// Keys returns copies of the ring's keys, current first. Only key-export and
// key-file tooling should call it.
func (v *Vault) Keys() [][]byte {
	v.mu.RLock()
	defer v.mu.RUnlock()
	out := make([][]byte, 0, len(v.order))
	for _, id := range v.order {
		out = append(out, append([]byte(nil), v.ring[id].key...))
	}
	return out
}

func (v *Vault) lookup(id string) *keyEntry {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.ring[id]
}

func (v *Vault) currentEntry() *keyEntry {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.current
}

// reloadFor re-reads the keys and returns the entry for id, if it exists now.
func (v *Vault) reloadFor(id string) *keyEntry {
	v.mu.Lock()
	fn := v.reloader
	if fn == nil || time.Since(v.lastReload) < 5*time.Second {
		v.mu.Unlock()
		return nil
	}
	v.lastReload = time.Now()
	v.mu.Unlock()

	keys, err := fn()
	if err != nil || len(keys) == 0 {
		return nil
	}
	if err := v.setKeys(keys); err != nil {
		return nil
	}
	return v.lookup(id)
}

// IsSealed reports whether s is a vault envelope.
func IsSealed(s string) bool { return strings.HasPrefix(s, envelopePrefix) }

// SealedKeyID returns the key id of an envelope.
func SealedKeyID(s string) (string, bool) {
	id, _, err := parseEnvelope(s)
	return id, err == nil
}

func parseEnvelope(s string) (id string, payload []byte, err error) {
	rest := strings.TrimPrefix(s, envelopePrefix)
	if len(rest) <= keyIDLen+1 || rest[keyIDLen] != ':' {
		return "", nil, ErrMalformed
	}
	id = rest[:keyIDLen]
	if _, hexErr := hex.DecodeString(id); hexErr != nil {
		return "", nil, ErrMalformed
	}
	payload, err = base64.StdEncoding.DecodeString(rest[keyIDLen+1:])
	if err != nil {
		return "", nil, ErrMalformed
	}
	return id, payload, nil
}

// Seal encrypts plaintext for the column named by aad ("table.column"). An
// empty value stays empty: "no secret" is represented by nothing at all.
func (v *Vault) Seal(plaintext, aad string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	entry := v.currentEntry()
	nonce := make([]byte, entry.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := entry.aead.Seal(nonce, nonce, []byte(plaintext), []byte(aad))
	return envelopePrefix + entry.id + ":" + base64.StdEncoding.EncodeToString(sealed), nil
}

// Open decrypts a sealed value for the column named by aad. A value without the
// envelope prefix is legacy plaintext and is returned unchanged.
func (v *Vault) Open(stored, aad string) (string, error) {
	if !IsSealed(stored) {
		return stored, nil
	}
	id, payload, err := parseEnvelope(stored)
	if err != nil {
		return "", err
	}
	entry := v.lookup(id)
	if entry == nil {
		entry = v.reloadFor(id)
	}
	if entry == nil {
		return "", fmt.Errorf("%w (key id %s)", ErrUnknownKey, id)
	}
	ns := entry.aead.NonceSize()
	if len(payload) < ns+entry.aead.Overhead() {
		return "", ErrMalformed
	}
	plain, err := entry.aead.Open(nil, payload[:ns], payload[ns:], []byte(aad))
	if err != nil {
		return "", ErrAuth
	}
	return string(plain), nil
}

var active atomic.Pointer[Vault]

// Activate makes v the process-wide vault: database columns, feature secrets
// and backups all use it from now on. nil switches the vault off.
func Activate(v *Vault) {
	active.Store(v)
	if v == nil {
		db.SetCipher(nil)
		return
	}
	db.SetCipher(v)
}

// Active returns the process-wide vault, or nil when none is active.
func Active() *Vault { return active.Load() }
