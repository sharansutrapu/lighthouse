package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func secretKeys(env ...string) []string {
	var keys []string
	for _, h := range detectSecretEnv(env) {
		keys = append(keys, h.Key)
	}
	return keys
}

func TestDetectSecretEnv_FlagsCredentialsByName(t *testing.T) {
	for _, entry := range []string{
		"DB_PASSWORD=hunter2", "POSTGRES_PASSWORD=x", "MYSQL_ROOT_PASSWORD=x", "password=x", "ADMIN_PASSWD=x", "SSH_PASSPHRASE=x",
		"API_TOKEN=abc", "GITHUB_TOKEN=abc", "AUTH_TOKEN=abc", "JWT_SECRET=abc", "CLIENT_SECRET=abc", "SECRET_KEY_BASE=abc",
		"AWS_SECRET_ACCESS_KEY=abc", "STRIPE_API_KEY=abc", "APIKEY=abc", "PRIVATE_KEY=abc", "ENCRYPTION_KEY=abc",
		"DB_PWD=abc", "DB_PASS=abc", "SERVICE_CREDENTIALS=abc", "my-api-key=abc",
	} {
		key, _, _ := strings.Cut(entry, "=")
		assert.Equal(t, []string{key}, secretKeys(entry), entry)
	}
}

func TestDetectSecretEnv_IgnoresLookAlikes(t *testing.T) {
	for _, entry := range []string{
		"PATH=/usr/local/bin:/usr/bin", "LANG=C.UTF-8", "HOME=/root", "NODE_VERSION=20.11.0",
		"DB_PASSWORD_FILE=/run/secrets/db_password", "TOKEN_FILE=/var/run/secrets/token",
		"PASSWORD_MIN_LENGTH=12", "TOKEN_TTL=3600", "SECRET_NAME=db-credentials", "PASSWORD_POLICY=strict",
		"AUTH_ENABLED=true", "ALLOW_EMPTY_PASSWORD=yes",
		"DB_PASSWORD=", "API_TOKEN=", "DB_PASSWORD=/run/secrets/db_password",
		"GPG_KEY=A035C8C19219BA821ECEA86B64E628F8D684696D", "PYTHON_GET_PIP_SHA256=" + strings.Repeat("ab12", 16),
		"BUILD_ID=3fa85f64-5717-4562-b3fc-2c963f66afa6", "KEYBOARD_LAYOUT=us", "SSH_KEY_PATH=/home/app/.ssh/id_rsa",
		"JAVA_OPTS=-Xmx512m -XX:+UseG1GC -Dfile.encoding=UTF-8 -Djava.security.egd=file:/dev/urandom",
		"DATABASE_URL=postgres://db.internal:5432/app", "REDIS_URL=redis://cache:6379/0", "PLAIN_NOEQUALS",
	} {
		assert.Empty(t, secretKeys(entry), entry)
	}
}

func TestDetectSecretEnv_CredentialsInsideURLs(t *testing.T) {
	assert.Equal(t, []string{"DATABASE_URL"}, secretKeys("DATABASE_URL=postgres://app:s3cret@db.internal:5432/app"))
	assert.Equal(t, []string{"BROKER"}, secretKeys("BROKER=amqp://guest:guest@mq:5672/"))
	assert.Equal(t, []string{"REMOTE"}, secretKeys("REMOTE=https://ghp_abcdefghijklmnop1234@github.com/org/repo.git"), "a token as the user name")
	assert.Empty(t, secretKeys("REMOTE=https://alice@github.com/org/repo.git"), "a short user name alone is not a credential")
	assert.Empty(t, secretKeys("REMOTE=https://github.com/org/repo.git"))

	hits := detectSecretEnv([]string{"DATABASE_URL=postgres://app:s3cret@db/app"})
	assert.Equal(t, "url-credentials", hits[0].Reason)
}

func TestDetectSecretEnv_HighEntropyValues(t *testing.T) {
	random := "Zk3pQ9xW2vB7nM4tR8yL5cH1jD6sF0aG"
	assert.Equal(t, []string{"SESSION_BLOB"}, secretKeys("SESSION_BLOB="+random))
	assert.Equal(t, "entropy", detectSecretEnv([]string{"SESSION_BLOB=" + random})[0].Reason)

	for name, value := range map[string]string{
		"too short":             "Zk3pQ9xW2vB7",
		"a long word":           "internationalizationtoolkit",
		"only letters":          "abcdefghijklmnopqrstuvwxyzabcdefghij",
		"a sentence":            "this is a long sentence with spaces 12345",
		"a path":                "/var/lib/application/data/cache/1234567890",
		"a uuid":                "3fa85f64-5717-4562-b3fc-2c963f66afa6",
		"a sha256 digest":       strings.Repeat("0123456789abcdef", 4),
		"repeated pattern":      strings.Repeat("ab1", 12),
		"a url without secrets": "https://example.org/some/long/path/with/segments/1234",
	} {
		assert.Empty(t, secretKeys("SOME_SETTING="+value), name)
	}
}

func TestDetectSecretEnv_OutputCarriesNoValuesAndIsBounded(t *testing.T) {
	hits := detectSecretEnv([]string{"DB_PASSWORD=hunter2-very-secret", "TOKEN_A=tok-1"})
	assert.NotContains(t, fmt.Sprintf("%+v", hits), "hunter2")
	assert.NotContains(t, fmt.Sprintf("%+v", hits), "tok-1")

	var env []string
	for i := 0; i < 200; i++ {
		env = append(env, fmt.Sprintf("SECRET_%03d=value", i))
	}
	got := detectSecretEnv(env)
	assert.Len(t, got, maxEnvSecretHits)
	assert.Equal(t, "SECRET_000", got[0].Key, "sorted by name")
}

func TestShannonEntropy(t *testing.T) {
	assert.Equal(t, 0.0, shannonEntropy(""))
	assert.Equal(t, 0.0, shannonEntropy("aaaaaaaa"))
	assert.InDelta(t, 1.0, shannonEntropy("abababab"), 1e-9)
	assert.InDelta(t, 3.0, shannonEntropy("abcdefgh"), 1e-9)
}
