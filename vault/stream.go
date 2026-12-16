package vault

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// Backups are encrypted as a stream of independently authenticated chunks so a
// large database never has to fit in memory. Layout:
//
//	"LHBKENC1" | key id (8 ASCII hex) | salt (32) | chunk size (uint32, big endian)
//	chunk 0 | chunk 1 | ... | final chunk
//
// Every chunk is AES-256-GCM sealed under a key derived (HKDF-SHA-256) from the
// master key and the random salt, with the header as associated data and a
// nonce made of a "final chunk" flag and the chunk counter. Reordering,
// dropping or truncating chunks, or appending data, therefore fails
// authentication.
const (
	streamMagic     = "LHBKENC1"
	streamChunkSize = 1 << 20
	streamSaltLen   = 32
	streamHeaderLen = len(streamMagic) + keyIDLen + streamSaltLen + 4
	streamTagLen    = 16
	minChunkSize    = 4 << 10
	maxChunkSize    = 16 << 20
	streamKDFInfo   = "lighthouse-backup-stream/v1"
)

var (
	// ErrNotEncrypted means the data does not start with the backup encryption header.
	ErrNotEncrypted = errors.New("not an encrypted LightHouse backup")
	// ErrStreamCorrupt means a chunk failed authentication: the data is
	// corrupt, truncated, or was encrypted with a different key.
	ErrStreamCorrupt = errors.New("encrypted backup is corrupt, truncated or was encrypted with a different key")
)

// HasStreamMagic reports whether b starts like an encrypted backup stream.
func HasStreamMagic(b []byte) bool {
	return len(b) >= len(streamMagic) && string(b[:len(streamMagic)]) == streamMagic
}

func streamAEAD(master, salt []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, master, salt, streamKDFInfo, KeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func chunkNonce(counter uint64, last bool) []byte {
	nonce := make([]byte, 12)
	if last {
		nonce[0] = 1
	}
	binary.BigEndian.PutUint64(nonce[4:], counter)
	return nonce
}

type encryptWriter struct {
	w       io.Writer
	aead    cipher.AEAD
	header  []byte
	buf     []byte
	n       int
	out     []byte
	counter uint64
	closed  bool
	err     error
}

// NewEncryptWriter returns a writer that encrypts everything written to it
// with the current key and passes the result to w. Close must be called to
// write the final chunk; it does not close w.
func (v *Vault) NewEncryptWriter(w io.Writer) (io.WriteCloser, error) {
	entry := v.currentEntry()
	salt := make([]byte, streamSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	aead, err := streamAEAD(entry.key, salt)
	if err != nil {
		return nil, err
	}
	header := make([]byte, 0, streamHeaderLen)
	header = append(header, streamMagic...)
	header = append(header, entry.id...)
	header = append(header, salt...)
	header = binary.BigEndian.AppendUint32(header, streamChunkSize)
	if _, err := w.Write(header); err != nil {
		return nil, err
	}
	return &encryptWriter{w: w, aead: aead, header: header, buf: make([]byte, streamChunkSize)}, nil
}

func (e *encryptWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	if e.closed {
		return 0, errors.New("write to closed encrypted stream")
	}
	written := 0
	for len(p) > 0 {
		// A full buffer plus more data means the buffered chunk is not the last.
		if e.n == len(e.buf) {
			if err := e.flush(false); err != nil {
				return written, err
			}
		}
		c := copy(e.buf[e.n:], p)
		e.n += c
		p = p[c:]
		written += c
	}
	return written, nil
}

func (e *encryptWriter) flush(last bool) error {
	e.out = e.aead.Seal(e.out[:0], chunkNonce(e.counter, last), e.buf[:e.n], e.header)
	e.counter++
	e.n = 0
	if _, err := e.w.Write(e.out); err != nil {
		e.err = err
		return err
	}
	return nil
}

func (e *encryptWriter) Close() error {
	if e.closed {
		return e.err
	}
	e.closed = true
	if e.err != nil {
		return e.err
	}
	return e.flush(true)
}

type decryptReader struct {
	r       *bufio.Reader
	aead    cipher.AEAD
	header  []byte
	in      []byte
	plain   []byte
	pending []byte
	counter uint64
	done    bool
	err     error
}

// NewDecryptReader reads the stream header, finds the key it names in the ring
// and returns a reader of the decrypted data together with that key's id. The
// data is authenticated chunk by chunk: a corrupt, truncated or foreign stream
// ends with ErrStreamCorrupt, never with silently short output.
func (v *Vault) NewDecryptReader(r io.Reader) (io.Reader, string, error) {
	br := bufio.NewReaderSize(r, 32<<10)
	header := make([]byte, streamHeaderLen)
	if _, err := io.ReadFull(br, header); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, "", ErrNotEncrypted
		}
		return nil, "", err
	}
	if !HasStreamMagic(header) {
		return nil, "", ErrNotEncrypted
	}
	idStart := len(streamMagic)
	id := string(header[idStart : idStart+keyIDLen])
	if _, err := hex.DecodeString(id); err != nil {
		return nil, "", ErrNotEncrypted
	}
	salt := header[idStart+keyIDLen : idStart+keyIDLen+streamSaltLen]
	chunk := int(binary.BigEndian.Uint32(header[streamHeaderLen-4:]))
	if chunk < minChunkSize || chunk > maxChunkSize {
		return nil, "", ErrNotEncrypted
	}

	entry := v.lookup(id)
	if entry == nil {
		entry = v.reloadFor(id)
	}
	if entry == nil {
		return nil, id, fmt.Errorf("%w (key id %s)", ErrUnknownKey, id)
	}
	aead, err := streamAEAD(entry.key, salt)
	if err != nil {
		return nil, id, err
	}
	return &decryptReader{r: br, aead: aead, header: header, in: make([]byte, chunk+streamTagLen)}, id, nil
}

func (d *decryptReader) Read(p []byte) (int, error) {
	for len(d.pending) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		if d.done {
			return 0, io.EOF
		}
		if err := d.next(); err != nil {
			d.err = err
			return 0, err
		}
	}
	n := copy(p, d.pending)
	d.pending = d.pending[n:]
	return n, nil
}

func (d *decryptReader) next() error {
	n, err := io.ReadFull(d.r, d.in)
	last := false
	switch {
	case err == nil:
		// A full chunk is the last one only if nothing follows it.
		if _, peekErr := d.r.Peek(1); errors.Is(peekErr, io.EOF) {
			last = true
		} else if peekErr != nil {
			return peekErr
		}
	case errors.Is(err, io.ErrUnexpectedEOF):
		last = true
	case errors.Is(err, io.EOF):
		return ErrStreamCorrupt
	default:
		return err
	}
	if n < streamTagLen {
		return ErrStreamCorrupt
	}
	plain, err := d.aead.Open(d.plain[:0], chunkNonce(d.counter, last), d.in[:n], d.header)
	if err != nil {
		return ErrStreamCorrupt
	}
	d.plain, d.pending = plain, plain
	d.counter++
	d.done = last
	return nil
}
