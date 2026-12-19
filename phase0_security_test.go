package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"lighthouse/gitops"

	"github.com/stretchr/testify/assert"
)

func TestPhase0Security_ContainerExclusionAndEnvRedaction(t *testing.T) {
	origExcluded := excludedContainerNames
	excludedContainerNames = []string{"secret-internal"}
	t.Cleanup(func() { excludedContainerNames = origExcluded })

	assert.True(t, inspectContainerExcluded(false, "/lighthouse", "nginx:latest"), "non-admins never reach the platform container")
	assert.True(t, inspectContainerExcluded(false, "/secret-internal", "alpine:latest"))
	assert.False(t, inspectContainerExcluded(false, "/web-1", "nginx:latest"))
	assert.False(t, inspectContainerExcluded(true, "/lighthouse", "nginx:latest"))
	assert.False(t, inspectContainerExcluded(true, "/secret-internal", "alpine:latest"))

	sanitized := sanitizeContainerEnv([]string{
		"PORT=8080",
		"DATABASE_URL=postgres://user:pass@db:5432/app",
		"REDIS_URL=redis://localhost:6379",
		"CUSTOM_DSN=postgres://host/db",
		"CONN=amqp://alice:s3cr3t@broker:5672/",
		"RAW_PEM=-----BEGIN RSA PRIVATE KEY-----abc",
	})
	assert.Equal(t, "PORT=8080", sanitized[0])
	for i := 1; i < len(sanitized); i++ {
		assert.Contains(t, sanitized[i], "=••••••••••••")
	}
}

func TestPhase0Security_OriginAndStackValidation(t *testing.T) {
	assert.True(t, allowedOriginEntryMatches("https://app.example.com", "https://app.example.com"))
	assert.True(t, allowedOriginEntryMatches("https://app.example.com:443", "https://app.example.com"))

	origOrigins := allowedOrigins
	allowedOrigins = nil
	t.Cleanup(func() { allowedOrigins = origOrigins })

	reqSameSite := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/login", nil)
	reqSameSite.Header.Set("Sec-Fetch-Site", "same-site")
	assert.False(t, isWebOriginAllowed(reqSameSite))

	reqSameOrigin := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/login", nil)
	reqSameOrigin.Header.Set("Sec-Fetch-Site", "same-origin")
	assert.True(t, isWebOriginAllowed(reqSameOrigin))

	assert.True(t, isValidStackName("my-stack_1"))
	assert.False(t, isValidStackName(""))
	assert.False(t, isValidStackName("../escape"))
	assert.False(t, isValidStackName("-flag"))
	assert.False(t, isValidStackName("foo/bar"))

	assert.True(t, isValidSHA256Digest("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"))
	assert.False(t, isValidSHA256Digest("sha256:short"))
	assert.False(t, isValidSHA256Digest("md5:0123456789abcdef0123456789abcdef"))
}

func TestPhase0Security_GitOpsRepoURLSSRF(t *testing.T) {
	assert.NoError(t, gitops.ValidateRepoURL("https://github.com/org/repo.git"))
	assert.Error(t, gitops.ValidateRepoURL("ext::sh -c id"))
	assert.Error(t, gitops.ValidateRepoURL("http://127.0.0.1:8080/repo.git"))
	assert.Error(t, gitops.ValidateRepoURL("http://169.254.169.254/latest/meta-data"))
	assert.Error(t, gitops.ValidateRepoURL("https://localhost/repo.git"))
	assert.Error(t, gitops.ValidateRepoURL("https://metadata.google.internal/repo.git"))
}
