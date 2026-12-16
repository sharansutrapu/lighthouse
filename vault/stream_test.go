package vault

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func encryptBytes(t *testing.T, v *Vault, data []byte, writeSize int) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := v.NewEncryptWriter(&out)
	require.NoError(t, err)
	for off := 0; off < len(data); off += writeSize {
		end := off + writeSize
		if end > len(data) {
			end = len(data)
		}
		_, err := w.Write(data[off:end])
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return out.Bytes()
}

func decryptBytes(v *Vault, enc []byte) ([]byte, string, error) {
	r, id, err := v.NewDecryptReader(bytes.NewReader(enc))
	if err != nil {
		return nil, id, err
	}
	out, err := io.ReadAll(r)
	return out, id, err
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return b
}

func TestStream_RoundTripAcrossChunkBoundaries(t *testing.T) {
	v := testVault(t)
	for _, size := range []int{0, 1, 100, streamChunkSize - 1, streamChunkSize, streamChunkSize + 1, 3*streamChunkSize + 17, 2 * streamChunkSize} {
		data := randomBytes(t, size)
		for _, writeSize := range []int{1 << 20, 4099} {
			enc := encryptBytes(t, v, data, writeSize)
			got, id, err := decryptBytes(v, enc)
			require.NoError(t, err, "size %d", size)
			assert.Equal(t, v.KeyID(), id)
			assert.True(t, bytes.Equal(data, got), "size %d write %d", size, writeSize)
			if size >= 100 {
				assert.False(t, bytes.Contains(enc, data[:64]), "plaintext must not appear in the stream")
			}
		}
	}
}

func TestStream_HeaderNamesTheKey(t *testing.T) {
	v := testVault(t)
	enc := encryptBytes(t, v, []byte("hello"), 10)
	assert.True(t, HasStreamMagic(enc))
	assert.Equal(t, v.KeyID(), string(enc[len(streamMagic):len(streamMagic)+keyIDLen]))
	assert.False(t, HasStreamMagic([]byte("\x1f\x8b gzip")))
}

func TestStream_TruncationIsDetectedAtEveryPoint(t *testing.T) {
	v := testVault(t)
	data := randomBytes(t, 2*streamChunkSize+500)
	enc := encryptBytes(t, v, data, 1<<20)

	cuts := []int{
		len(enc) - 1,
		len(enc) - streamTagLen,
		len(enc) - 500 - streamTagLen,                      // exactly the final chunk removed
		streamHeaderLen + streamChunkSize + streamTagLen,   // exactly one chunk boundary
		streamHeaderLen + 2*(streamChunkSize+streamTagLen), // two full chunks
		streamHeaderLen + 1,
		streamHeaderLen,
	}
	for _, cut := range cuts {
		got, _, err := decryptBytes(v, enc[:cut])
		require.Error(t, err, "cut at %d of %d", cut, len(enc))
		assert.True(t, errors.Is(err, ErrStreamCorrupt), "cut at %d: %v", cut, err)
		assert.Less(t, len(got), len(data))
	}
	_, _, err := decryptBytes(v, enc[:streamHeaderLen-3])
	assert.ErrorIs(t, err, ErrNotEncrypted)
}

func TestStream_TamperingReorderingAndAppendingAreDetected(t *testing.T) {
	v := testVault(t)
	data := randomBytes(t, 3*streamChunkSize)
	enc := encryptBytes(t, v, data, 1<<20)

	flipped := append([]byte(nil), enc...)
	flipped[streamHeaderLen+1000] ^= 0x80
	_, _, err := decryptBytes(v, flipped)
	assert.ErrorIs(t, err, ErrStreamCorrupt)

	badHeader := append([]byte(nil), enc...)
	badHeader[len(streamMagic)+keyIDLen+3] ^= 0x01 // salt byte: derives a different key
	_, _, err = decryptBytes(v, badHeader)
	assert.ErrorIs(t, err, ErrStreamCorrupt)

	chunk := streamChunkSize + streamTagLen
	swapped := append([]byte(nil), enc...)
	first := append([]byte(nil), swapped[streamHeaderLen:streamHeaderLen+chunk]...)
	copy(swapped[streamHeaderLen:], swapped[streamHeaderLen+chunk:streamHeaderLen+2*chunk])
	copy(swapped[streamHeaderLen+chunk:], first)
	_, _, err = decryptBytes(v, swapped)
	assert.ErrorIs(t, err, ErrStreamCorrupt, "reordered chunks")

	_, _, err = decryptBytes(v, append(append([]byte(nil), enc...), 'x'))
	assert.ErrorIs(t, err, ErrStreamCorrupt, "trailing byte")
	_, _, err = decryptBytes(v, append(append([]byte(nil), enc...), enc[streamHeaderLen:streamHeaderLen+chunk]...))
	assert.ErrorIs(t, err, ErrStreamCorrupt, "a replayed chunk")
}

func TestStream_WrongKeyAndNotEncrypted(t *testing.T) {
	a, b := testVault(t), testVault(t)
	enc := encryptBytes(t, a, []byte("secret backup"), 4)

	_, id, err := decryptBytes(b, enc)
	require.ErrorIs(t, err, ErrUnknownKey)
	assert.Equal(t, a.KeyID(), id)

	_, _, err = decryptBytes(a, []byte("\x1f\x8b\x08\x00 plain gzip"))
	assert.ErrorIs(t, err, ErrNotEncrypted)
	_, _, err = decryptBytes(a, nil)
	assert.ErrorIs(t, err, ErrNotEncrypted)
}

func TestStream_DecryptsWithAPreviousKeyAfterRotation(t *testing.T) {
	k1, k2 := testKey(t), testKey(t)
	enc := encryptBytes(t, testVault(t, k1), []byte("made before rotation"), 8)
	got, id, err := decryptBytes(testVault(t, k2, k1), enc)
	require.NoError(t, err)
	assert.Equal(t, "made before rotation", string(got))
	assert.Equal(t, KeyID(k1), id)
}

type failingWriter struct{ after int }

func (f *failingWriter) Write(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errors.New("disk full")
	}
	f.after--
	return len(p), nil
}

func TestStream_WriteErrorsSurfaceFromWriteAndClose(t *testing.T) {
	v := testVault(t)
	w, err := v.NewEncryptWriter(&failingWriter{after: 1})
	require.NoError(t, err)
	_, err = w.Write(randomBytes(t, 2*streamChunkSize+1))
	assert.Error(t, err)
	assert.Error(t, w.Close(), "the failure is sticky")

	_, err = v.NewEncryptWriter(&failingWriter{after: 0})
	assert.Error(t, err, "a header that cannot be written is an error")

	w, err = v.NewEncryptWriter(&failingWriter{after: 1})
	require.NoError(t, err)
	_, err = w.Write([]byte("small"))
	require.NoError(t, err)
	assert.Error(t, w.Close(), "the final chunk fails to write")
}
