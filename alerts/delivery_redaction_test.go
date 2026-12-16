package alerts

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// S-11: a failed webhook delivery used to put the full URL, including the
// secret path token, into the error that is logged, stored and shown.
func TestPostJSON_ErrorsNeverContainTheWebhookSecret(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	base := srv.URL
	srv.Close() // connection refused

	prev := SkipSSRFCheck
	SkipSSRFCheck = true
	t.Cleanup(func() { SkipSSRFCheck = prev })

	const secret = "T0123/B0456/s3cr3tt0ken"
	err := postJSON(base+"/services/"+secret+"?key=hunter2", []byte(`{}`))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secret)
	assert.NotContains(t, err.Error(), "hunter2")
	assert.Contains(t, err.Error(), strings.TrimPrefix(base, "http://"), "the host is still useful for diagnosis")
}

func TestPostJSON_MalformedURLErrorIsRedacted(t *testing.T) {
	prev := SkipSSRFCheck
	SkipSSRFCheck = true
	t.Cleanup(func() { SkipSSRFCheck = prev })

	err := postJSON("http://exa mple.com/hooks/s3cr3tt0ken", []byte(`{}`))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "s3cr3tt0ken")
}

func TestIsSafeIP_BlocksNonPublicRanges(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		safe bool
	}{
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"100.64.0.1", false}, // carrier-grade NAT
		{"100.127.255.254", false},
		{"198.18.5.5", false}, // benchmarking
		{"198.19.255.255", false},
		{"0.1.2.3", false},
		{"240.0.0.1", false},
		{"169.254.169.254", false},
		{"10.0.0.5", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"2606:4700:4700::1111", true},
	} {
		assert.Equal(t, tc.safe, isSafeIP(net.ParseIP(tc.ip)), tc.ip)
	}
}

func TestIsAllowedWebhookURL_AppliesTheSameRanges(t *testing.T) {
	assert.False(t, isAllowedWebhookURL("https://100.64.0.10/hook"))
	assert.False(t, isAllowedWebhookURL("http://198.18.0.1/hook"))
	assert.True(t, isAllowedWebhookURL("https://8.8.8.8/hook"))
}
