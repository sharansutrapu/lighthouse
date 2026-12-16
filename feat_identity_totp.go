package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP (RFC 6238) on top of HOTP (RFC 4226), standard library only. The
// parameters are the ones every authenticator app assumes: HMAC-SHA1, 30 second
// steps, six digits.
const (
	totpPeriodSeconds = 30
	totpDigits        = 6
	totpSkewSteps     = 1 // a code is accepted one step before or after the current one
	totpSecretBytes   = 20
	totpIssuer        = "LightHouse"
)

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// newTOTPSecret returns a fresh random shared secret, base32 encoded without
// padding (the form authenticator apps expect).
func newTOTPSecret() (string, error) {
	b := make([]byte, totpSecretBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return totpEncoding.EncodeToString(b), nil
}

// hotp computes the RFC 4226 value for counter with dynamic truncation.
func hotp(secret []byte, counter uint64, digits int) string {
	mac := hmac.New(sha1.New, secret)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod)
}

// totpStep is the time-step counter for t.
func totpStep(t time.Time) int64 {
	return t.Unix() / totpPeriodSeconds
}

// totpCodeAt returns the code an authenticator shows at time t.
func totpCodeAt(secret []byte, t time.Time) string {
	return hotp(secret, uint64(totpStep(t)), totpDigits)
}

// normalizeTOTPCode strips the spaces and dashes people type between digit
// groups and rejects anything that is not exactly totpDigits digits.
func normalizeTOTPCode(raw string) (string, bool) {
	var b strings.Builder
	for _, r := range raw {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-':
		default:
			return "", false
		}
	}
	code := b.String()
	return code, len(code) == totpDigits
}

// totpMatchStep reports the time step at which code is valid, allowing
// totpSkewSteps of clock drift either way. Every candidate step is compared in
// constant time and the loop never exits early. It does not know which steps
// were already used: callers enforce replay protection with the returned step.
func totpMatchStep(secret []byte, code string, now time.Time) (int64, bool) {
	code, ok := normalizeTOTPCode(code)
	if !ok {
		return 0, false
	}
	current := totpStep(now)
	var matched int64
	found := false
	for delta := -totpSkewSteps; delta <= totpSkewSteps; delta++ {
		step := current + int64(delta)
		if step < 0 {
			continue
		}
		expected := hotp(secret, uint64(step), totpDigits)
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 && !found {
			matched, found = step, true
		}
	}
	return matched, found
}

// totpProvisioningURI builds the otpauth:// URI that authenticator apps (and
// QR codes) consume for account.
func totpProvisioningURI(account, secret string) string {
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", totpIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriodSeconds))
	return "otpauth://totp/" + url.PathEscape(totpIssuer+":"+account) + "?" + q.Encode()
}
