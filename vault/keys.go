package vault

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// ErrNoKey means no master key is configured and none is stored on disk.
var ErrNoKey = errors.New("no master key is configured")

const keyFileHeader = "# LightHouse master key ring: the first key seals new values, any others only open older ones.\n" +
	"# Back this file up somewhere other than the data volume. Without it, encrypted secrets and backups cannot be read.\n"

// Sources says where the master key may come from.
type Sources struct {
	EnvKey      string // LIGHTHOUSE_MASTER_KEY: the current key
	EnvPrevious string // LIGHTHOUSE_MASTER_KEY_PREVIOUS: older keys, comma separated
	File        string // MASTER_KEY_FILE: a key ring file with the current key first
	Default     string // the key file kept beside the database; "" when there is nowhere to keep one
}

// SourcesFromEnv reads the key settings from the environment.
func SourcesFromEnv(defaultFile string) Sources {
	return Sources{
		EnvKey:      strings.TrimSpace(os.Getenv("LIGHTHOUSE_MASTER_KEY")),
		EnvPrevious: os.Getenv("LIGHTHOUSE_MASTER_KEY_PREVIOUS"),
		File:        strings.TrimSpace(os.Getenv("MASTER_KEY_FILE")),
		Default:     defaultFile,
	}
}

// KeyFile is the file keys are read from and, when none exists yet, created in.
func (s Sources) KeyFile() string {
	if s.File != "" {
		return s.File
	}
	return s.Default
}

// Ring is the set of keys found for this installation, current key first.
type Ring struct {
	Keys   [][]byte
	Source string // where the current key came from
	File   string // the key file in use; "" when the keys came only from the environment
}

// Load resolves the key ring without creating anything. It returns ErrNoKey
// when there is no key anywhere; any other error (unreadable or corrupt file,
// malformed environment value) must stop the caller, never fall through to
// generating a replacement key.
func (s Sources) Load() (*Ring, error) {
	file := s.KeyFile()
	var fileKeys [][]byte
	if file != "" {
		keys, err := ReadKeyFile(file)
		switch {
		case err == nil:
			fileKeys = keys
			warnLooseKeyFile(file)
		case errors.Is(err, fs.ErrNotExist):
		case s.EnvKey != "" && s.File == "":
			// The environment key is authoritative; a damaged file that LightHouse
			// generated itself must not keep it from starting.
		default:
			return nil, err
		}
	}

	var previous [][]byte
	for i, part := range strings.FieldsFunc(s.EnvPrevious, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == ' ' }) {
		key, err := ParseKey(part)
		if err != nil {
			return nil, fmt.Errorf("LIGHTHOUSE_MASTER_KEY_PREVIOUS entry %d: %w", i+1, err)
		}
		previous = append(previous, key)
	}

	switch {
	case s.EnvKey != "":
		current, err := ParseKey(s.EnvKey)
		if err != nil {
			return nil, fmt.Errorf("LIGHTHOUSE_MASTER_KEY: %w", err)
		}
		ring := &Ring{Keys: dedupeKeys(append(append([][]byte{current}, previous...), fileKeys...)), Source: "environment"}
		if len(fileKeys) > 0 {
			ring.File = file
		}
		return ring, nil
	case len(fileKeys) > 0:
		source := "generated key file"
		if s.File != "" {
			source = "MASTER_KEY_FILE"
		}
		return &Ring{Keys: dedupeKeys(append(fileKeys, previous...)), Source: source, File: file}, nil
	}
	return nil, ErrNoKey
}

var warnedKeyFiles sync.Map

// warnLooseKeyFile logs, once per file, a key file that other users can read.
// Windows has no POSIX modes, so nothing is checked there.
func warnLooseKeyFile(path string) {
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0o077 == 0 {
		return
	}
	if _, seen := warnedKeyFiles.LoadOrStore(path, true); seen {
		return
	}
	log.Printf("[Vault] WARNING: master key file %s is accessible to other users (mode %04o); run: chmod 600 %s", path, info.Mode().Perm(), path)
}

func dedupeKeys(keys [][]byte) [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	for _, k := range keys {
		id := KeyID(k)
		if !seen[id] {
			seen[id] = true
			out = append(out, k)
		}
	}
	return out
}

// ReadKeyFile parses a key ring file: one key per line, current key first,
// blank lines and #-comments ignored. A missing file satisfies fs.ErrNotExist.
func ReadKeyFile(path string) ([][]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the key file location is operator configuration
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var keys [][]byte
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		key, err := ParseKey(text)
		if err != nil {
			return nil, fmt.Errorf("key file %s line %d is not a valid key: %w", path, line, err)
		}
		keys = append(keys, key)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading key file %s: %w", path, err)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("key file %s contains no key", path)
	}
	return keys, nil
}

// CreateKeyFile generates a key and stores it at path with mode 0600. An
// existing file is never overwritten: if another process created it first, its
// key is returned.
func CreateKeyFile(path string) ([]byte, error) {
	key, err := GenerateKey()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the key file location is operator configuration
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			keys, readErr := ReadKeyFile(path)
			if readErr != nil {
				return nil, readErr
			}
			return keys[0], nil
		}
		return nil, err
	}
	_, werr := f.WriteString(keyFileHeader + EncodeKey(key) + "\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
		return nil, werr
	}
	return key, nil
}

// WriteKeyFile atomically replaces the key ring file at path.
func WriteKeyFile(path string, keys [][]byte) error {
	if len(keys) == 0 {
		return errors.New("refusing to write an empty key file")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".master-key-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	var b strings.Builder
	b.WriteString(keyFileHeader)
	for _, k := range keys {
		b.WriteString(EncodeKey(k))
		b.WriteByte('\n')
	}
	_, werr := tmp.WriteString(b.String())
	if serr := tmp.Sync(); werr == nil {
		werr = serr
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmpName, path)
	}
	if werr != nil {
		_ = os.Remove(tmpName)
	}
	return werr
}
