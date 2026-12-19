package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

// maxResponseBytes caps what is read from the AI provider.
const maxResponseBytes = 256 * 1024

type Config struct {
	Enabled bool          `json:"enabled"`
	BaseURL string        `json:"base_url"`
	APIKey  string        `json:"-"`
	Model   string        `json:"model"`
	Timeout time.Duration `json:"-"`
}

type Client struct {
	cfg  Config
	http *http.Client
}

// ValidateBaseURL enforces SSRF protections on the configured AI endpoint.
// Cloud metadata IPs (169.254.169.254) are always blocked; loopback is only
// permitted when ALLOW_LOCAL_AI=true (e.g. local Ollama). The same rules are
// enforced again on every connection (see guardDial), so a hostname that
// resolves to a blocked address is refused as well.
func ValidateBaseURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("credentials in the base URL are not allowed; use the API key setting")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return fmt.Errorf("empty host")
	}
	if host == "metadata.google.internal" {
		return fmt.Errorf("cloud metadata host blocked")
	}
	allowLocal := allowLocalAI()
	if ip := net.ParseIP(host); ip != nil {
		return checkIP(ip, allowLocal)
	} else if (host == "localhost" || strings.HasSuffix(host, ".localhost")) && !allowLocal {
		return fmt.Errorf("localhost blocked (set ALLOW_LOCAL_AI=true for local models)")
	}
	return nil
}

func allowLocalAI() bool { return strings.EqualFold(os.Getenv("ALLOW_LOCAL_AI"), "true") }

// metadataIPs are the instance-metadata endpoints of the major clouds.
var metadataIPs = []net.IP{
	net.ParseIP("169.254.169.254"),
	net.ParseIP("fd00:ec2::254"),
	net.ParseIP("100.100.100.200"),
}

func checkIP(ip net.IP, allowLocal bool) error {
	for _, blocked := range metadataIPs {
		if ip.Equal(blocked) {
			return fmt.Errorf("cloud metadata host blocked")
		}
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("link-local/multicast/unspecified IP blocked")
	}
	if ip.IsLoopback() && !allowLocal {
		return fmt.Errorf("loopback IP blocked (set ALLOW_LOCAL_AI=true for local models)")
	}
	return nil
}

// guardDial runs on the resolved address just before each connection.
func guardDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("unexpected dial address %q", address)
	}
	return checkIP(ip, allowLocalAI())
}

func newTransport() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: guardDial}).DialContext
	return transport
}

func NewClient(cfg Config) (*Client, error) {
	if !cfg.Enabled {
		return &Client{cfg: cfg}, nil
	}
	if err := ValidateBaseURL(cfg.BaseURL); err != nil {
		return nil, err
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.Model == "" {
		cfg.Model = "gpt-4o-mini"
	}
	return &Client{
		cfg: cfg,
		http: &http.Client{
			Timeout:   cfg.Timeout,
			Transport: newTransport(),
			// A redirect could carry the request (and the API key) to an
			// address the checks above never saw.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return fmt.Errorf("AI provider redirects are not followed")
			},
		},
	}, nil
}

func (c *Client) Enabled() bool {
	return c != nil && c.cfg.Enabled
}

func (c *Client) Complete(ctx context.Context, systemPrompt, userPrompt string) (string, error) {
	if !c.Enabled() {
		return "", fmt.Errorf("AI provider is disabled")
	}
	payload := map[string]interface{}{
		"model": c.cfg.Model,
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": userPrompt},
		},
		"temperature": 0.1,
		"max_tokens":  600,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	endpoint := strings.TrimRight(c.cfg.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("AI provider HTTP %d", resp.StatusCode)
	}
	if len(raw) > maxResponseBytes {
		return "", fmt.Errorf("AI provider response too large")
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", err
	}
	if len(parsed.Choices) == 0 {
		return "", fmt.Errorf("empty AI response")
	}
	return parsed.Choices[0].Message.Content, nil
}
