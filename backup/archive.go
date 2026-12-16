package backup

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// ManifestName is the archive entry that describes the backup.
	ManifestName = "manifest.json"
	// DatabaseEntry is the SQLite snapshot inside the archive.
	DatabaseEntry = "lighthouse.db"
	// PostgresEntry is the pg_dump custom-format dump inside the archive.
	PostgresEntry = "lighthouse.pgdump"

	manifestFormat   = 1
	maxManifestBytes = 1 << 20
)

var (
	// ErrChecksum means the database in an archive does not match its manifest.
	ErrChecksum = errors.New("the database in the archive does not match the checksum in its manifest")
	// ErrNoDatabase means an archive holds no database.
	ErrNoDatabase = errors.New("the archive contains no database")
)

// Manifest describes one backup. It is the first entry of the archive, so it is
// covered by encryption like everything else.
type Manifest struct {
	Format     int       `json:"format"`
	App        string    `json:"app"`
	AppVersion string    `json:"app_version"`
	CreatedAt  time.Time `json:"created_at"`
	Reason     string    `json:"reason,omitempty"`
	Node       string    `json:"node,omitempty"`
	// DBType is "sqlite" or "postgres"; DBFile names the archive entry.
	DBType   string `json:"db_type"`
	DBFile   string `json:"db_file"`
	DBSHA256 string `json:"db_sha256"`
	DBBytes  int64  `json:"db_bytes"`
	// Consistent is true when the database came from VACUUM INTO or pg_dump, and
	// false for a plain copy of the file.
	Consistent bool `json:"consistent"`
	// SchemaMarker is a hash of the table definitions (SQLite only), so a
	// restore can tell whether the schema changed since the backup.
	SchemaMarker string `json:"schema_marker,omitempty"`
	// Tables holds row counts of the key tables, which a restore test compares.
	Tables map[string]int64 `json:"tables,omitempty"`
	// Encrypted says the archive file is encrypted; KeyID names the master key
	// the vault used (it also seals the secret columns inside the database).
	Encrypted bool   `json:"encrypted"`
	KeyID     string `json:"key_id,omitempty"`
}

// archiveEntry is one member of a backup archive: a file on disk, or bytes.
type archiveEntry struct {
	name string
	src  string
	data []byte
}

// writeArchive writes a gzipped tar of entries to dst. Every writer is closed
// and checked: an archive whose footer or flush failed (a full disk) must be
// an error, never a truncated file reported as a good backup.
func writeArchive(dst string, entries []archiveEntry) (err error) {
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := out.Close(); err == nil {
			err = cerr
		}
	}()
	return writeArchiveTo(out, entries)
}

func writeArchiveTo(w io.Writer, entries []archiveEntry) error {
	gw := gzip.NewWriter(w)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		var err error
		if e.src != "" {
			err = addFileEntry(tw, e.name, e.src)
		} else {
			err = addBytesEntry(tw, e.name, e.data)
		}
		if err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gw.Close()
}

func addBytesEntry(tw *tar.Writer, name string, data []byte) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: time.Now()}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func addFileEntry(tw *tar.Writer, name, src string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()

	// Stat the open handle, not the path: the size in the header must be the
	// size of the file that is copied.
	info, err := f.Stat()
	if os.Getenv("TEST_STAT_ERR") == "1" {
		err = fmt.Errorf("mock stat error")
	}
	if err != nil {
		return err
	}

	header, err := tar.FileInfoHeader(info, info.Name())
	if os.Getenv("TEST_HEADER_ERR") == "1" {
		err = fmt.Errorf("mock header error")
	}
	if err != nil {
		return err
	}
	header.Name = name
	header.Uid, header.Gid, header.Uname, header.Gname = 0, 0, "", ""
	if os.Getenv("TEST_WRITEHEADER_ERR") == "1" {
		header.Size = -1 // Invalid size to trigger error
	}
	if err := tw.WriteHeader(header); err != nil {
		return err
	}

	_, err = io.CopyN(tw, f, header.Size)
	if os.Getenv("TEST_COPY_ERR") == "1" {
		err = fmt.Errorf("mock copy error")
	}
	return err
}

// compressFile wraps src (the SQLite database file) into a gzipped tar archive
// at dst, ready for upload to cloud storage.
func compressFile(src, dst string) error {
	return compressFileAs(src, dst, filepath.Base(src))
}

// compressFileAs is compressFile with an explicit entry name, so a temporary
// snapshot is always stored as lighthouse.db and restores need no renaming.
func compressFileAs(src, dst, entryName string) error {
	return writeArchive(dst, []archiveEntry{{name: entryName, src: src}})
}

// hashingWriter computes the SHA-256 and length of everything written through it.
type hashingWriter struct {
	w io.Writer
	h hash.Hash
	n int64
}

func newHashingWriter(w io.Writer) *hashingWriter {
	return &hashingWriter{w: w, h: sha256.New()}
}

func (h *hashingWriter) Write(p []byte) (int, error) {
	n, err := h.w.Write(p)
	h.h.Write(p[:n])
	h.n += int64(n)
	return n, err
}

func (h *hashingWriter) Sum() string { return hex.EncodeToString(h.h.Sum(nil)) }

// extracted is what readArchive finds in a backup.
type extracted struct {
	Manifest *Manifest
	DBPath   string
	DBType   string
	SHA256   string
	Bytes    int64
}

// readArchive unpacks a backup archive into destDir. Entry names are never
// used as paths: the manifest is parsed, and the database is written to a
// fixed file name, so a hostile archive cannot write anywhere else. The
// database is checked against the checksum in the manifest when there is one;
// archives from before manifests existed are accepted without that check.
func readArchive(r io.Reader, destDir string) (*extracted, error) {
	gr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("not a LightHouse backup archive: %w", err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)

	var ex extracted
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := hdr.Name
		if strings.ContainsAny(name, `/\`) || name == "" || name == "." || name == ".." {
			continue
		}
		switch {
		case name == ManifestName:
			raw, err := io.ReadAll(io.LimitReader(tr, maxManifestBytes+1))
			if err != nil {
				return nil, fmt.Errorf("reading manifest: %w", err)
			}
			if len(raw) > maxManifestBytes {
				return nil, errors.New("the manifest is unreasonably large")
			}
			var m Manifest
			if err := json.Unmarshal(raw, &m); err != nil {
				return nil, fmt.Errorf("the manifest is not valid: %w", err)
			}
			ex.Manifest = &m
		case name == DatabaseEntry || name == PostgresEntry || (ex.DBPath == "" && strings.HasSuffix(name, ".db")):
			if ex.DBPath != "" {
				return nil, errors.New("the archive contains more than one database")
			}
			if hdr.Size < 0 || hdr.Size > maxDownloadBytes {
				return nil, errors.New("the database in the archive is too large")
			}
			target, dbType := DatabaseEntry, "sqlite"
			if name == PostgresEntry {
				target, dbType = PostgresEntry, "postgres"
			}
			path := filepath.Join(destDir, target)
			sum, n, err := copyToFile(path, tr, hdr.Size)
			if err != nil {
				return nil, fmt.Errorf("extracting the database: %w", err)
			}
			ex.DBPath, ex.DBType, ex.SHA256, ex.Bytes = path, dbType, sum, n
		}
	}
	// Reading to the end of the stream makes gzip verify its checksum, so a
	// damaged archive cannot pass just because its useful part was intact.
	if _, err := io.Copy(io.Discard, gr); err != nil {
		return nil, fmt.Errorf("reading archive: %w", err)
	}
	if ex.DBPath == "" {
		return nil, ErrNoDatabase
	}
	if m := ex.Manifest; m != nil && (m.DBSHA256 != "" && m.DBSHA256 != ex.SHA256 || m.DBBytes != 0 && m.DBBytes != ex.Bytes) {
		return nil, ErrChecksum
	}
	return &ex, nil
}

// copyToFile writes exactly size bytes of r to path (mode 0600) and returns
// their SHA-256.
func copyToFile(path string, r io.Reader, size int64) (sum string, n int64, err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	h := sha256.New()
	n, err = io.CopyN(io.MultiWriter(f, h), r, size)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
