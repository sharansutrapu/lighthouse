package main

import (
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"lighthouse/db"
)

// RFC 4226 appendix D: HOTP values for the ASCII secret "12345678901234567890".
func TestHOTPMatchesRFC4226Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for counter, code := range want {
		assert.Equal(t, code, hotp(secret, uint64(counter), 6), "counter %d", counter)
	}
}

// RFC 6238 appendix B (SHA-1 rows), eight digits, and the six digit tails.
func TestTOTPMatchesRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	vectors := []struct {
		unix  int64
		eight string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	}
	for _, v := range vectors {
		at := time.Unix(v.unix, 0)
		assert.Equal(t, v.eight, hotp(secret, uint64(totpStep(at)), 8), "8 digits at %d", v.unix)
		assert.Equal(t, v.eight[2:], totpCodeAt(secret, at), "6 digits at %d", v.unix)
	}
}

func TestTOTPAcceptsOnlyTheClockSkewWindow(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111111, 0)
	step := totpStep(now)

	for delta, accepted := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		code := hotp(secret, uint64(step+delta), totpDigits)
		got, ok := totpMatchStep(secret, code, now)
		assert.Equal(t, accepted, ok, "step offset %d", delta)
		if ok {
			assert.Equal(t, step+delta, got)
		}
	}
	_, ok := totpMatchStep(secret, "000000", now)
	assert.False(t, ok, "an unrelated code")
}

func TestNormalizeTOTPCode(t *testing.T) {
	for in, want := range map[string]string{"123456": "123456", "123 456": "123456", "123-456": "123456", " 123456 ": "123456"} {
		got, ok := normalizeTOTPCode(in)
		assert.True(t, ok, in)
		assert.Equal(t, want, got)
	}
	for _, bad := range []string{"", "12345", "1234567", "12345a", "abcdef", "123456\n7", "１２３４５６"} {
		_, ok := normalizeTOTPCode(bad)
		assert.False(t, ok, "%q", bad)
	}
}

func TestNewTOTPSecretIsRandomBase32(t *testing.T) {
	a, err := newTOTPSecret()
	require.NoError(t, err)
	b, err := newTOTPSecret()
	require.NoError(t, err)
	assert.NotEqual(t, a, b)
	raw, err := totpEncoding.DecodeString(a)
	require.NoError(t, err)
	assert.Len(t, raw, totpSecretBytes)
}

func TestTOTPProvisioningURI(t *testing.T) {
	u, err := url.Parse(totpProvisioningURI("alice smith", "JBSWY3DPEHPK3PXP"))
	require.NoError(t, err)
	assert.Equal(t, "otpauth", u.Scheme)
	assert.Equal(t, "totp", u.Host)
	assert.Equal(t, "/LightHouse:alice smith", u.Path)
	q := u.Query()
	assert.Equal(t, "JBSWY3DPEHPK3PXP", q.Get("secret"))
	assert.Equal(t, "LightHouse", q.Get("issuer"))
	assert.Equal(t, "SHA1", q.Get("algorithm"))
	assert.Equal(t, "6", q.Get("digits"))
	assert.Equal(t, "30", q.Get("period"))
}

// A code can be used once: the same code, and any older step, is a replay.
func TestTOTPReplayProtection(t *testing.T) {
	setupIdentityDB(t)
	user := createIdentityUser(t, "replay", false)
	raw, _ := identityEnableMFA(t, user.ID)
	now := time.Now()

	var m UserMFA
	require.NoError(t, db.GormDB.First(&m, "user_id = ?", user.ID).Error)
	code := totpCodeAt(raw, now)
	assert.True(t, verifyTOTPForRecord(&m, code, now), "first use")

	require.NoError(t, db.GormDB.First(&m, "user_id = ?", user.ID).Error)
	assert.False(t, verifyTOTPForRecord(&m, code, now), "same code again")

	// A code from the previous step is older than the burnt one.
	previous := hotp(raw, uint64(totpStep(now)-1), totpDigits)
	assert.False(t, verifyTOTPForRecord(&m, previous, now), "older step after a newer one")

	// A later step is fine.
	next := now.Add(totpPeriodSeconds * time.Second)
	assert.True(t, verifyTOTPForRecord(&m, totpCodeAt(raw, next), next), "a newer step")
}

// Two requests racing with the same code: exactly one wins.
func TestTOTPReplayProtectionIsAtomic(t *testing.T) {
	setupIdentityDB(t)
	user := createIdentityUser(t, "race", false)
	raw, _ := identityEnableMFA(t, user.ID)
	now := time.Now()
	code := totpCodeAt(raw, now)

	var a, b UserMFA
	require.NoError(t, db.GormDB.First(&a, "user_id = ?", user.ID).Error)
	b = a // both requests read the record before either wrote
	assert.True(t, verifyTOTPForRecord(&a, code, now))
	assert.False(t, verifyTOTPForRecord(&b, code, now), "a stale read must not win a second time")
}
