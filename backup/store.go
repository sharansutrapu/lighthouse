package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// maxDownloadBytes bounds a single download: a corrupt listing or a hostile
	// object must not be able to fill the disk.
	maxDownloadBytes = 32 << 30
	// maxListObjects bounds a listing for the same reason.
	maxListObjects = 10000
)

// ObjectInfo describes one stored object.
type ObjectInfo struct {
	Key     string    `json:"key"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

// ObjectStore is a StorageProvider that can also list, fetch and delete what
// it holds: what retention, restore and the restore tests need. Every provider
// (S3, GCS, Azure, local directory, the in-memory fake) implements it.
type ObjectStore interface {
	StorageProvider
	List(ctx context.Context, bucket, prefix string) ([]ObjectInfo, error)
	Delete(ctx context.Context, bucket, key string) error
	Download(ctx context.Context, bucket, key, dst string) error
}

// writeDownload stores r at dst (mode 0600), refusing anything above
// maxDownloadBytes. A failed or oversized download leaves no file behind.
func writeDownload(dst string, r io.Reader) error {
	return writeDownloadLimit(dst, r, maxDownloadBytes)
}

func writeDownloadLimit(dst string, r io.Reader, limit int64) (err error) {
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(dst)
		}
	}()
	n, err := io.Copy(f, io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return fmt.Errorf("object exceeds the download limit of %d bytes", limit)
	}
	return nil
}

// LocalProvider keeps backups in a directory on the server, so backups work
// with no cloud account at all. The bucket argument of the interface is
// ignored: the directory is the bucket.
type LocalProvider struct {
	Dir string
}

// NewLocalProvider returns a provider rooted at dir. The directory is created
// (mode 0700) on first upload.
func NewLocalProvider(dir string) (*LocalProvider, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("no directory for local backups: set LIGHTHOUSE_BACKUP_DIR")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	return &LocalProvider{Dir: abs}, nil
}

// resolve maps an object key to a path inside Dir. Keys are slash-separated
// relative names; anything that could leave the directory is rejected.
func (l *LocalProvider) resolve(key string) (string, error) {
	if key == "" || len(key) > 512 || strings.ContainsAny(key, "\x00\\:") || strings.HasPrefix(key, "/") {
		return "", fmt.Errorf("invalid object key %q", key)
	}
	for _, part := range strings.Split(key, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("invalid object key %q", key)
		}
	}
	return filepath.Join(l.Dir, filepath.FromSlash(key)), nil
}

// Upload copies filePath into the directory under key, atomically.
func (l *LocalProvider) Upload(ctx context.Context, _ string, key, filePath string) error {
	dst, err := l.resolve(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	src, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer src.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".upload-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_, err = io.Copy(tmp, &ctxReader{ctx: ctx, r: src})
	if serr := tmp.Sync(); err == nil {
		err = serr
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmpName, dst)
	}
	if err != nil {
		_ = os.Remove(tmpName)
	}
	return err
}

// List returns the regular files whose key starts with prefix.
func (l *LocalProvider) List(ctx context.Context, _ string, prefix string) ([]ObjectInfo, error) {
	var out []ObjectInfo
	err := filepath.WalkDir(l.Dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if d.IsDir() || !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".upload-") {
			return nil
		}
		rel, err := filepath.Rel(l.Dir, path)
		if err != nil {
			return nil
		}
		key := filepath.ToSlash(rel)
		if !strings.HasPrefix(key, prefix) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		out = append(out, ObjectInfo{Key: key, Size: info.Size(), ModTime: info.ModTime()})
		if len(out) >= maxListObjects {
			return fs.SkipAll
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// Delete removes an object; deleting one that is already gone is not an error.
func (l *LocalProvider) Delete(_ context.Context, _ string, key string) error {
	path, err := l.resolve(key)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Download copies an object to dst.
func (l *LocalProvider) Download(ctx context.Context, _ string, key, dst string) error {
	path, err := l.resolve(key)
	if err != nil {
		return err
	}
	// A symlink planted in the backup directory must not lead out of it.
	if st, err := os.Lstat(path); err != nil {
		return err
	} else if !st.Mode().IsRegular() {
		return fmt.Errorf("object %q is not a regular file", key)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return writeDownload(dst, &ctxReader{ctx: ctx, r: f})
}

// ctxReader stops a long copy when its context ends.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// MemoryProvider is an in-memory ObjectStore for tests. It records what is
// uploaded, lets a test inject failures and control the clock, and never
// touches the network or the disk beyond reading the file it is given.
type MemoryProvider struct {
	mu      sync.Mutex
	objects map[string]memObject
	// Now stamps uploads; nil means time.Now.
	Now func() time.Time
	// Error hooks: a non-nil value makes the matching call fail.
	UploadErr, ListErr, DeleteErr, DownloadErr error
	// OnUpload runs after a successful upload (tests use it to observe order).
	OnUpload func(key string)
}

type memObject struct {
	data    []byte
	modTime time.Time
}

// NewMemoryProvider returns an empty fake store.
func NewMemoryProvider() *MemoryProvider {
	return &MemoryProvider{objects: map[string]memObject{}}
}

func (m *MemoryProvider) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Put stores an object directly, with the given modification time.
func (m *MemoryProvider) Put(key string, data []byte, modTime time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[key] = memObject{data: append([]byte(nil), data...), modTime: modTime}
}

// Get returns a copy of a stored object.
func (m *MemoryProvider) Get(key string) ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.objects[key]
	return append([]byte(nil), o.data...), ok
}

// Keys lists the stored keys in order.
func (m *MemoryProvider) Keys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.objects))
	for k := range m.objects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Upload stores the contents of filePath.
func (m *MemoryProvider) Upload(_ context.Context, _ string, key, filePath string) error {
	if m.UploadErr != nil {
		return m.UploadErr
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	m.Put(key, data, m.now())
	if m.OnUpload != nil {
		m.OnUpload(key)
	}
	return nil
}

// List returns the objects whose key starts with prefix.
func (m *MemoryProvider) List(_ context.Context, _ string, prefix string) ([]ObjectInfo, error) {
	if m.ListErr != nil {
		return nil, m.ListErr
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ObjectInfo
	for k, o := range m.objects {
		if strings.HasPrefix(k, prefix) {
			out = append(out, ObjectInfo{Key: k, Size: int64(len(o.data)), ModTime: o.modTime})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// Delete removes an object.
func (m *MemoryProvider) Delete(_ context.Context, _ string, key string) error {
	if m.DeleteErr != nil {
		return m.DeleteErr
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.objects, key)
	return nil
}

// Download writes an object to dst.
func (m *MemoryProvider) Download(_ context.Context, _ string, key, dst string) error {
	if m.DownloadErr != nil {
		return m.DownloadErr
	}
	data, ok := m.Get(key)
	if !ok {
		return fmt.Errorf("object %q not found", key)
	}
	return os.WriteFile(dst, data, 0o600)
}
