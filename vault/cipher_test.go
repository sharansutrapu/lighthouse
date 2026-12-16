package vault

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	k, err := GenerateKey()
	require.NoError(t, err)
	return k
}

func testVault(t *testing.T, keys ...[]byte) *Vault {
	t.Helper()
	if len(keys) == 0 {
		keys = [][]byte{testKey(t)}
	}
	v, err := New(keys...)
	require.NoError(t, err)
	return v
}

func TestSealOpen_RoundTripAndEnvelopeFormat(t *testing.T) {
	v := testVault(t)
	for _, plain := range []string{
		"hunter2",
		"https://hooks.slack.com/services/T000/B000/XXXXXXXX",
		"{\n  \"type\": \"service_account\",\n  \"private_key\": \"-----BEGIN PRIVATE KEY-----\\nabc\\n\"\n}",
		"päss wörd ✓ 🔑",
		strings.Repeat("long-secret-", 5000),
	} {
		sealed, err := v.Seal(plain, "settings.smtp_pass")
		require.NoError(t, err)
		assert.Regexp(t, regexp.MustCompile(`^enc:v1:[0-9a-f]{8}:[A-Za-z0-9+/]+=*$`), sealed)
		assert.True(t, strings.HasPrefix(sealed, "enc:v1:"+v.KeyID()+":"))
		assert.NotContains(t, sealed, plain)

		got, err := v.Open(sealed, "settings.smtp_pass")
		require.NoError(t, err)
		assert.Equal(t, plain, got)
	}
}

func TestSeal_UsesAFreshNonceEveryTime(t *testing.T) {
	v := testVault(t)
	seen := map[string]bool{}
	for i := 0; i < 500; i++ {
		sealed, err := v.Seal("same value", "teams.slack_webhook_url")
		require.NoError(t, err)
		require.False(t, seen[sealed], "two seals of the same value must differ")
		seen[sealed] = true
	}
}

func TestSeal_EmptyStaysEmptyAndLegacyPlaintextIsReadable(t *testing.T) {
	v := testVault(t)
	sealed, err := v.Seal("", "settings.smtp_pass")
	require.NoError(t, err)
	assert.Equal(t, "", sealed)

	got, err := v.Open("legacy plaintext", "settings.smtp_pass")
	require.NoError(t, err)
	assert.Equal(t, "legacy plaintext", got)
	got, err = v.Open("", "settings.smtp_pass")
	require.NoError(t, err)
	assert.Equal(t, "", got)
}

func TestOpen_DetectsTampering(t *testing.T) {
	v := testVault(t)
	sealed, err := v.Seal("do not change me", "registries.password")
	require.NoError(t, err)
	id, payload, err := parseEnvelope(sealed)
	require.NoError(t, err)

	for _, pos := range []int{0, 11, 12, len(payload) / 2, len(payload) - 1} {
		altered := append([]byte(nil), payload...)
		altered[pos] ^= 0x01
		_, err := v.Open(envelopePrefix+id+":"+base64.StdEncoding.EncodeToString(altered), "registries.password")
		assert.ErrorIs(t, err, ErrAuth, "flipping byte %d must be detected", pos)
	}

	_, err = v.Open(envelopePrefix+id+":"+base64.StdEncoding.EncodeToString(payload[:20]), "registries.password")
	assert.ErrorIs(t, err, ErrMalformed, "a truncated envelope is malformed")
	_, err = v.Open(envelopePrefix+id+":!!!not-base64!!!", "registries.password")
	assert.ErrorIs(t, err, ErrMalformed)
	_, err = v.Open(envelopePrefix+"zz:abcd", "registries.password")
	assert.ErrorIs(t, err, ErrMalformed)
	_, err = v.Open(envelopePrefix, "registries.password")
	assert.ErrorIs(t, err, ErrMalformed)
}

func TestOpen_WrongKey(t *testing.T) {
	a, b := testVault(t), testVault(t)
	sealed, err := a.Seal("secret", "settings.backup_auth2")
	require.NoError(t, err)

	_, err = b.Open(sealed, "settings.backup_auth2")
	require.ErrorIs(t, err, ErrUnknownKey)
	assert.Contains(t, err.Error(), a.KeyID(), "the error names the missing key id so an operator can find it")

	// Same key id but different key material can only be forged by hand.
	_, payload, _ := parseEnvelope(sealed)
	forged := envelopePrefix + b.KeyID() + ":" + base64.StdEncoding.EncodeToString(payload)
	_, err = b.Open(forged, "settings.backup_auth2")
	assert.ErrorIs(t, err, ErrAuth)
}

func TestOpen_AssociatedDataBindsAValueToItsColumn(t *testing.T) {
	v := testVault(t)
	sealed, err := v.Seal("secret", "registries.password")
	require.NoError(t, err)

	_, err = v.Open(sealed, "teams.slack_webhook_url")
	assert.ErrorIs(t, err, ErrAuth, "a value copied into another field must not open")
	_, err = v.Open(sealed, "registries.passwor")
	assert.ErrorIs(t, err, ErrAuth)
	got, err := v.Open(sealed, "registries.password")
	require.NoError(t, err)
	assert.Equal(t, "secret", got)
}

func TestKeyRing_RotationNeverBreaksReads(t *testing.T) {
	k1, k2, k3 := testKey(t), testKey(t), testKey(t)
	old := testVault(t, k1)
	sealedOld, err := old.Seal("sealed long ago", "stacks.env_content")
	require.NoError(t, err)

	rotated := testVault(t, k2, k1)
	assert.Equal(t, KeyID(k2), rotated.KeyID())
	assert.Equal(t, []string{KeyID(k2), KeyID(k1)}, rotated.KeyIDs())
	got, err := rotated.Open(sealedOld, "stacks.env_content")
	require.NoError(t, err)
	assert.Equal(t, "sealed long ago", got)

	sealedNew, err := rotated.Seal("sealed now", "stacks.env_content")
	require.NoError(t, err)
	id, ok := SealedKeyID(sealedNew)
	require.True(t, ok)
	assert.Equal(t, KeyID(k2), id, "new values use the current key")

	later := testVault(t, k3, k2, k1)
	for _, sealed := range []string{sealedOld, sealedNew} {
		_, err := later.Open(sealed, "stacks.env_content")
		assert.NoError(t, err)
	}
	assert.True(t, later.HasKey(KeyID(k1)))
	assert.False(t, testVault(t, k3).HasKey(KeyID(k1)))
}

func TestNew_IgnoresDuplicateKeysAndRejectsBadOnes(t *testing.T) {
	k := testKey(t)
	v := testVault(t, k, k)
	assert.Len(t, v.KeyIDs(), 1)

	_, err := New()
	assert.Error(t, err)
	_, err = New([]byte("too short"))
	assert.Error(t, err)
}

func TestKeyID_IsStableAndDoesNotRevealTheKey(t *testing.T) {
	k := testKey(t)
	assert.Equal(t, KeyID(k), KeyID(k))
	assert.Len(t, KeyID(k), 8)
	assert.NotEqual(t, KeyID(k), KeyID(testKey(t)))
}

func TestParseKey(t *testing.T) {
	k := testKey(t)
	for name, text := range map[string]string{
		"hex":          strings.ToUpper(hex.EncodeToString(k)),
		"std base64":   base64.StdEncoding.EncodeToString(k),
		"raw base64":   base64.RawStdEncoding.EncodeToString(k),
		"url base64":   base64.URLEncoding.EncodeToString(k),
		"surrounded":   "  " + base64.StdEncoding.EncodeToString(k) + "\n",
		"lower hex":    hex.EncodeToString(k),
		"raw url b64":  base64.RawURLEncoding.EncodeToString(k),
		"padded + nl":  base64.StdEncoding.EncodeToString(k) + "\r\n",
		"hex with sps": " " + hex.EncodeToString(k) + " ",
	} {
		got, err := ParseKey(text)
		require.NoError(t, err, name)
		assert.Equal(t, k, got, name)
	}

	for _, bad := range []string{"", "short", strings.Repeat("a", 63), base64.StdEncoding.EncodeToString(k[:16]), strings.Repeat("zz", 32)} {
		_, err := ParseKey(bad)
		require.Error(t, err, bad)
		if bad != "" {
			assert.NotContains(t, err.Error(), bad, "an error must not echo what it rejected")
		}
	}
}

func TestReloader_PicksUpAKeyAddedByAnotherProcess(t *testing.T) {
	k1, k2 := testKey(t), testKey(t)
	other := testVault(t, k2, k1)
	sealedByOther, err := other.Seal("rotated elsewhere", "settings.smtp_pass")
	require.NoError(t, err)

	v := testVault(t, k1)
	_, err = v.Open(sealedByOther, "settings.smtp_pass")
	require.ErrorIs(t, err, ErrUnknownKey, "without a reloader the unknown key is an error")

	var calls atomic.Int32
	v.SetReloader(func() ([][]byte, error) {
		calls.Add(1)
		return [][]byte{k2, k1}, nil
	})
	got, err := v.Open(sealedByOther, "settings.smtp_pass")
	require.NoError(t, err)
	assert.Equal(t, "rotated elsewhere", got)
	assert.Equal(t, KeyID(k2), v.KeyID(), "the key file's order is authoritative")

	_, err = v.Open(envelopePrefix+"deadbeef:"+base64.StdEncoding.EncodeToString(make([]byte, 40)), "x.y")
	assert.ErrorIs(t, err, ErrUnknownKey)
	_, _ = v.Open(envelopePrefix+"deadbeef:"+base64.StdEncoding.EncodeToString(make([]byte, 40)), "x.y")
	assert.LessOrEqual(t, calls.Load(), int32(2), "reloads are rate limited")
}
