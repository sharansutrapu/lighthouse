package main

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- only for the legacy HMAC-SHA1 webhook signature
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"lighthouse/db"
	"lighthouse/gitops"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

const (
	gitops2MaxWebhookBodyBytes = 1 << 20 // 1 MiB
	gitops2ReplayTTL           = 15 * time.Minute
	gitops2MaxReplayEntries    = 10000
)

type gitops2ReplayCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

var gitops2WebhookReplay = &gitops2ReplayCache{
	entries: make(map[string]time.Time),
}

// seenOrRecord returns true if key was already seen and not expired; otherwise
// records it and returns false.
func (rc *gitops2ReplayCache) seenOrRecord(key string, now time.Time) bool {
	if key == "" {
		return false
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if exp, ok := rc.entries[key]; ok && now.Before(exp) {
		return true
	}
	if len(rc.entries) >= gitops2MaxReplayEntries {
		for k, exp := range rc.entries {
			if !now.Before(exp) {
				delete(rc.entries, k)
			}
		}
		if len(rc.entries) >= gitops2MaxReplayEntries {
			// Evict oldest/arbitrary entry to stay bounded.
			for k := range rc.entries {
				delete(rc.entries, k)
				break
			}
		}
	}
	rc.entries[key] = now.Add(gitops2ReplayTTL)
	return false
}

func registerGitOps2PublicRoutes(e *echo.Echo, _ *client.Client) {
	e.POST("/hooks/gitops/:id", handlePOSTGitops2Webhook())
}

// handlePOSTGitops2Webhook receives Git push webhooks from GitHub, GitLab,
// Gitea/Forgejo, and Bitbucket. It always responds 202 Accepted with no
// details on failure paths so callers cannot probe project IDs, secrets, or
// branch names.
func handlePOSTGitops2Webhook() echo.HandlerFunc {
	accepted := func(c echo.Context) error {
		return c.JSON(http.StatusAccepted, map[string]string{"status": "accepted"})
	}

	return func(c echo.Context) error {
		projectID, ok := parseUintParam(c.Param("id"))
		if !ok {
			return accepted(c)
		}

		// Cap body at 1 MiB (+1 byte to detect oversize).
		limited := io.LimitReader(c.Request().Body, gitops2MaxWebhookBodyBytes+1)
		body, err := io.ReadAll(limited)
		if err != nil || len(body) > gitops2MaxWebhookBodyBytes {
			return accepted(c)
		}

		secret := GetFeatureSecret(fmt.Sprintf("gitops.webhook_secret.%d", projectID))
		if secret == "" {
			return accepted(c)
		}

		provider, deliveryID, verified := verifyGitOps2WebhookRequest(c.Request().Header, body, secret)
		if !verified {
			return accepted(c)
		}

		if deliveryID != "" {
			replayKey := fmt.Sprintf("%d:%s:%s", projectID, provider, deliveryID)
			if gitops2WebhookReplay.seenOrRecord(replayKey, time.Now()) {
				return accepted(c)
			}
		}

		var project db.GitProject
		if err := db.GormDB.First(&project, projectID).Error; err != nil {
			return accepted(c)
		}

		if project.SourceType == "inline" || project.Pinned || !project.AutoSync {
			return accepted(c)
		}

		pushedBranch := extractGitOps2WebhookBranch(body)
		if pushedBranch != "" && project.Branch != "" && pushedBranch != project.Branch {
			return accepted(c)
		}

		gitops.TriggerProjectSync(project.ID)
		return accepted(c)
	}
}

func verifyGitOps2WebhookRequest(h http.Header, body []byte, secret string) (provider, deliveryID string, ok bool) {
	// GitHub: X-Hub-Signature-256: sha256=<hex>
	if sig256 := strings.TrimSpace(h.Get("X-Hub-Signature-256")); sig256 != "" {
		provider = "github"
		if h.Get("X-Gitea-Event") != "" || h.Get("X-Gitea-Signature") != "" {
			provider = "gitea"
		}
		deliveryID = strings.TrimSpace(h.Get("X-GitHub-Delivery"))
		if deliveryID == "" {
			deliveryID = strings.TrimSpace(h.Get("X-Gitea-Delivery"))
		}
		return provider, deliveryID, verifyGitOps2HMAC256(sig256, body, secret, true)
	}

	// Gitea / Forgejo: X-Gitea-Signature: <hex> (raw SHA-256 hex without sha256= prefix)
	if giteaSig := strings.TrimSpace(h.Get("X-Gitea-Signature")); giteaSig != "" {
		deliveryID = strings.TrimSpace(h.Get("X-Gitea-Delivery"))
		return "gitea", deliveryID, verifyGitOps2HMAC256(giteaSig, body, secret, false)
	}

	// GitLab: X-Gitlab-Token: <secret>
	if gitlabTok := h.Get("X-Gitlab-Token"); gitlabTok != "" {
		deliveryID = strings.TrimSpace(h.Get("X-Gitlab-Event-UUID"))
		match := len(gitlabTok) == len(secret) && subtle.ConstantTimeCompare([]byte(gitlabTok), []byte(secret)) == 1
		return "gitlab", deliveryID, match
	}

	// Bitbucket: X-Hub-Signature: sha256=<hex> or sha1=<hex>
	if bbSig := strings.TrimSpace(h.Get("X-Hub-Signature")); bbSig != "" {
		deliveryID = strings.TrimSpace(h.Get("X-Request-UUID"))
		if strings.HasPrefix(bbSig, "sha256=") {
			return "bitbucket", deliveryID, verifyGitOps2HMAC256(bbSig, body, secret, true)
		}
		if strings.HasPrefix(bbSig, "sha1=") {
			return "bitbucket", deliveryID, verifyGitOps2HMAC1(bbSig, body, secret)
		}
	}

	return "", "", false
}

func verifyGitOps2HMAC256(headerVal string, body []byte, secret string, expectPrefix bool) bool {
	hexSig := headerVal
	if strings.HasPrefix(hexSig, "sha256=") {
		hexSig = strings.TrimPrefix(hexSig, "sha256=")
	} else if expectPrefix {
		return false
	}
	got, err := hex.DecodeString(hexSig)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	expected := mac.Sum(nil)
	return hmac.Equal(got, expected)
}

// verifyGitOps2HMAC1 supports the legacy HMAC-SHA1 X-Hub-Signature that older
// Bitbucket/GitHub-compatible senders emit; SHA-256 headers are always
// preferred and the comparison is constant-time. HMAC-SHA1 is not affected by
// SHA-1 collision attacks.
func verifyGitOps2HMAC1(headerVal string, body []byte, secret string) bool {
	if !strings.HasPrefix(headerVal, "sha1=") {
		return false
	}
	got, err := hex.DecodeString(strings.TrimPrefix(headerVal, "sha1="))
	if err != nil || len(got) != sha1.Size { // #nosec G505 -- HMAC-SHA1 legacy webhook signature
		return false
	}
	mac := hmac.New(sha1.New, []byte(secret)) // #nosec G505 -- HMAC-SHA1 legacy webhook signature
	_, _ = mac.Write(body)
	expected := mac.Sum(nil)
	return hmac.Equal(got, expected)
}

func extractGitOps2WebhookBranch(body []byte) string {
	var payload struct {
		Ref  string `json:"ref"`
		Push struct {
			Changes []struct {
				New struct {
					Name string `json:"name"`
				} `json:"new"`
			} `json:"changes"`
		} `json:"push"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return ""
	}
	if payload.Ref != "" {
		return strings.TrimPrefix(payload.Ref, "refs/heads/")
	}
	if len(payload.Push.Changes) > 0 && payload.Push.Changes[0].New.Name != "" {
		return payload.Push.Changes[0].New.Name
	}
	return ""
}
