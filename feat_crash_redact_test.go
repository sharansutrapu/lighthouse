package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedactLogSecrets_Table(t *testing.T) {
	const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7\nabcdef\n-----END RSA PRIVATE KEY-----"
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"bearer token", "request failed: Bearer abcdef0123456789xyz rejected", "request failed: Bearer [REDACTED] rejected"},
		{"bearer keeps the prose around it", "missing bearer token in request", "missing bearer token in request"},
		{"authorization header", "Authorization: Bearer abc.def.ghi", "Authorization: Bearer [REDACTED]"},
		{"basic authorization header", "authorization=Basic dXNlcjpwYXNzd29yZA==", "authorization=Basic [REDACTED]"},
		{"password pair", "login with password=hunter2 for bob", "login with password=[REDACTED] for bob"},
		{"secret pair", "secret=abc123", "secret=[REDACTED]"},
		{"token pair", "refreshing token=abc.def-123", "refreshing token=[REDACTED]"},
		{"api_key pair", "api_key=k-123456", "api_key=[REDACTED]"},
		{"api-key header", "X-Api-Key: 9f8e7d6c", "X-Api-Key: [REDACTED]"},
		{"camelCase key", `{"apiKey":"abc123","user":"bob"}`, `{"apiKey":"[REDACTED]","user":"bob"}`},
		{"env style key", "DB_PASSWORD=s3cr3t!", "DB_PASSWORD=[REDACTED]"},
		{"run-together key", "DBPASSWORD=s3cr3t", "DBPASSWORD=[REDACTED]"},
		{"json password", `{"password":"hunter2","user":"bob"}`, `{"password":"[REDACTED]","user":"bob"}`},
		{"json with spaces and escapes", `{"token" : "a\"b c"}`, `{"token" : "[REDACTED]"}`},
		{"single quoted", "password='my pass phrase'", "password='[REDACTED]'"},
		{"yaml style", "password: hunter2", "password: [REDACTED]"},
		{"trailing punctuation stays outside", "password=hunter2.", "password=[REDACTED]."},
		{"query string keeps the other parameters", "GET /cb?token=abc123&user=bob&x=1", "GET /cb?token=[REDACTED]&user=bob&x=1"},
		{"harmless key does not hide a later secret", "see https://host/path?token=abc123", "see https://host/path?token=[REDACTED]"},
		{"cli flag", "args: --port 8080 --db-password hunter2 --verbose", "args: --port 8080 --db-password [REDACTED] --verbose"},
		{"url credentials", "connecting to postgres://app:s3cr3t@db:5432/app", "connecting to postgres://app:[REDACTED]@db:5432/app"},
		{"url password with an at sign", "https://bob:p@ss:w0rd@example.com/x", "https://bob:[REDACTED]@example.com/x"},
		{"url without credentials", "dial tcp redis://cache:6379/0", "dial tcp redis://cache:6379/0"},
		{"user without password", "clone ssh://git@github.com/org/repo", "clone ssh://git@github.com/org/repo"},
		{"aws key id", "using AKIAIOSFODNN7EXAMPLE for s3", "using [REDACTED] for s3"},
		{"aws secret pair", "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "aws_secret_access_key=[REDACTED]"},
		{"private key block", "key:\n" + pem + "\nafter", "key:\n[REDACTED PRIVATE KEY]\nafter"},
		{"private key block cut off by the tail", "x\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\nkqhkiG9w0BAQEF", "x\n[REDACTED PRIVATE KEY]"},
		{"jwt", "session eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpM ok", "session [REDACTED] ok"},
		{"github token", "pushed with ghp_abcdefghijklmnopqrstuvwxyz0123456789", "pushed with [REDACTED]"},
		{"slack token", "slack xoxb-123456789012-abcdefghij", "slack [REDACTED]"},
		{"empty", "", ""},
		{"nothing to hide", "listening on :8080, 12 workers ready", "listening on :8080, 12 workers ready"},
		{"words that only contain a secret word", "tests passing: 10, bypass=1, tokenizer=bert, keyboard=us, cache key=abc", "tests passing: 10, bypass=1, tokenizer=bert, keyboard=us, cache key=abc"},
		{"empty value does not swallow the next line", "password=\nuser=bob", "password=\nuser=bob"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := redactLogSecrets(tc.in)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, got, redactLogSecrets(got), "redaction must be idempotent")
		})
	}
}

func TestRedactLogSecrets_NeverLeavesTheSecretBehind(t *testing.T) {
	secrets := []string{"hunter2hunter2", "s3cr3tvalue!", "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"}
	log := strings.Join([]string{
		"2026-01-01T00:00:00Z starting",
		"2026-01-01T00:00:01Z password=hunter2hunter2 user=bob",
		"2026-01-01T00:00:02Z dsn postgres://app:s3cr3tvalue!@db/app",
		"2026-01-01T00:00:03Z key AKIAIOSFODNN7EXAMPLE",
		"2026-01-01T00:00:04Z aws_secret_access_key=wJalrXUtnFEMI/K7MDENG",
		"2026-01-01T00:00:05Z gh ghp_abcdefghijklmnopqrstuvwxyz0123456789",
	}, "\n")
	got := redactLogSecrets(log)
	for _, s := range secrets {
		assert.NotContains(t, got, s)
	}
	assert.Contains(t, got, "starting")
	assert.Contains(t, got, "user=bob")
}

func TestRedactKnownValues(t *testing.T) {
	env := []string{"DB_PASSWORD=correct-horse-battery", "API_TOKEN=abc", "LOG_LEVEL=debug", "SESSION_SECRET=xyzzy-123456", "MALFORMED"}
	text := "dsn user:correct-horse-battery@host, token abc, level debug, secret xyzzy-123456 end"
	got := redactKnownValues(text, env)
	assert.NotContains(t, got, "correct-horse-battery")
	assert.NotContains(t, got, "xyzzy-123456")
	assert.Contains(t, got, "token abc", "values shorter than six characters are left alone")
	assert.Contains(t, got, "level debug", "values of ordinary variables are not touched")

	assert.Equal(t, "plain", redactKnownValues("plain", nil))
}

func TestSanitizeLogText(t *testing.T) {
	assert.Equal(t, "green text\n", sanitizeLogText("\x1b[32mgreen\x1b[0m text\r\n"))
	assert.Equal(t, "ab", sanitizeLogText("a\x00b"), "NUL bytes break PostgreSQL text columns")
	assert.Equal(t, "ok", sanitizeLogText("o\xffk"), "invalid UTF-8 is dropped")
	assert.Equal(t, "safe", sanitizeLogText("sa\u202efe"), "bidirectional overrides are removed")
	assert.Equal(t, "a\tb\nc", sanitizeLogText("a\tb\nc"))
	assert.Equal(t, "line1\nline2", sanitizeLogText("line1\rline2"), "bare carriage returns become line breaks")
	assert.Equal(t, "title", sanitizeLogText("\x1b]0;window\x07title"), "OSC sequences are removed")
	assert.Equal(t, "bell", sanitizeLogText("be\x07ll"))
}

func TestCrashTailText(t *testing.T) {
	got, cut := crashTailText("short", 100)
	assert.Equal(t, "short", got)
	assert.False(t, cut)

	got, cut = crashTailText("line one\nline two\nline three", 15)
	assert.True(t, cut)
	assert.Equal(t, "line three", got, "the oldest output goes and the cut lands on a line boundary")

	got, cut = crashTailText(strings.Repeat("x", 50), 10)
	assert.True(t, cut)
	assert.Equal(t, strings.Repeat("x", 10), got, "a single huge line is simply cut")

	got, _ = crashTailText("é\né\né", 5)
	assert.Equal(t, "é", got)

	got, _ = crashTailText("éé", 3)
	assert.Equal(t, "é", got, "a cut through a multi-byte character leaves no broken bytes")
}

func TestCrashEnvKeys_KeysOnly(t *testing.T) {
	keys := crashEnvKeys([]string{"ZED=1", "PASSWORD=hunter2", "ALPHA=a=b", "ALPHA=again", " SPACED =x", "NOVALUE", "=orphan", ""})
	assert.Equal(t, []string{"ALPHA", "NOVALUE", "PASSWORD", "SPACED", "ZED"}, keys)
	assert.NotContains(t, strings.Join(keys, " "), "hunter2")

	many := make([]string, 0, 500)
	for i := 0; i < 500; i++ {
		many = append(many, fmt.Sprintf("KEY_%03d=value", i))
	}
	assert.Len(t, crashEnvKeys(many), crashMaxEnvKeys)
}

func TestCrashSafeLabels(t *testing.T) {
	long := strings.Repeat("v", 500)
	got := crashSafeLabels(map[string]string{
		"com.docker.compose.project":                    "shop",
		"traefik.http.middlewares.auth.basicauth.users": "admin:$apr1$hash",
		"db.password":                    "hunter2",
		"note":                           long,
		"url":                            "postgres://u:pw@h/db",
		"com.docker.compose.config-hash": "abc123",
	})
	assert.Equal(t, "shop", got["com.docker.compose.project"])
	assert.Equal(t, crashRedacted, got["traefik.http.middlewares.auth.basicauth.users"])
	assert.Equal(t, crashRedacted, got["db.password"])
	assert.Equal(t, "postgres://u:[REDACTED]@h/db", got["url"])
	assert.LessOrEqual(t, len(got["note"]), crashMaxLabelValue+len("…"))

	many := map[string]string{}
	for i := 0; i < 100; i++ {
		many[strings.Repeat("k", i+1)] = "v"
	}
	assert.Len(t, crashSafeLabels(many), crashMaxLabelCount)
}

func TestCrashSecretKey(t *testing.T) {
	for _, key := range []string{"password", "DB_PASSWORD", "dbPassword", "SecretKey", "api_key", "API-KEY", "apiKey", "X-Api-Key", "access_token", "AWS_SECRET_ACCESS_KEY", "authtoken", "--db-password", "clientSecret", "private_key"} {
		assert.True(t, crashSecretKey(key), key)
	}
	for _, key := range []string{"passing", "bypass", "tokenizer", "keyboard", "key", "user", "host", "port", "compass", "monkey", "cache_key_prefix_x"} {
		assert.False(t, crashSecretKey(key), key)
	}
}

func TestCrashFinalizeLogs(t *testing.T) {
	env := []string{"API_KEY=abcdef123456"}

	t.Run("redacts patterns and known values", func(t *testing.T) {
		text, cut := crashFinalizeLogs("boot\nkey is abcdef123456\npassword=hunter2\n", false, env)
		assert.False(t, cut)
		assert.NotContains(t, text, "abcdef123456")
		assert.NotContains(t, text, "hunter2")
		assert.Contains(t, text, "boot")
	})

	t.Run("a raw tail that was cut drops its half line", func(t *testing.T) {
		text, cut := crashFinalizeLogs("rd=hunter2 and more\nsecond line\nthird line", true, nil)
		assert.True(t, cut)
		assert.Equal(t, "second line\nthird line", text, "no fragment of a possible secret survives the cut")
	})

	t.Run("caps at 64 KiB keeping the newest lines", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < 5000; i++ {
			b.WriteString("2026-01-01T00:00:00Z line number ")
			b.WriteString(strings.Repeat("9", 20))
			b.WriteString("\n")
		}
		b.WriteString("the very last line\n")
		text, cut := crashFinalizeLogs(b.String(), false, nil)
		assert.True(t, cut)
		assert.LessOrEqual(t, len(text), crashMaxLogBytes)
		assert.True(t, strings.HasSuffix(text, "the very last line\n"))
		assert.True(t, strings.HasPrefix(text, "2026-01-01T00:00:00Z"), "starts on a line boundary")
	})

	t.Run("control characters and escapes are stripped", func(t *testing.T) {
		text, _ := crashFinalizeLogs("\x1b[31mred\x1b[0m\x00 ok\n", false, nil)
		assert.Equal(t, "red ok\n", text)
	})
}

func TestTailBuffer_KeepsOnlyTheNewestBytes(t *testing.T) {
	tb := &tailBuffer{max: 10}
	for i := 0; i < 100; i++ {
		_, err := tb.Write([]byte("0123456789"))
		require.NoError(t, err)
		assert.LessOrEqual(t, len(tb.buf), 2*tb.max, "memory stays bounded")
	}
	_, _ = tb.Write([]byte("END"))
	got := tb.String()
	assert.Len(t, got, 10)
	assert.True(t, strings.HasSuffix(got, "END"))
	assert.True(t, tb.truncated)

	small := &tailBuffer{max: 100}
	_, _ = small.Write([]byte("abc"))
	assert.Equal(t, "abc", small.String())
	assert.False(t, small.truncated)
}

func TestCrashClipAndFormatting(t *testing.T) {
	assert.Equal(t, "short", crashClip("short", 10))
	assert.Equal(t, "abcde…", crashClip("abcdefghij", 5))
	assert.Equal(t, "45s", crashHumanDuration(45*1e9))
	assert.Equal(t, "12m 3s", crashHumanDuration(723*1e9))
	assert.Equal(t, "3h 5m", crashHumanDuration((3*3600+5*60)*1e9))
	assert.Equal(t, "2d 4h", crashHumanDuration((2*86400+4*3600)*1e9))
	assert.Equal(t, "512 B", crashFormatBytes(512))
	assert.Equal(t, "256.0 MiB", crashFormatBytes(256<<20))
	assert.Equal(t, "1.5 GiB", crashFormatBytes(3<<29))
}
