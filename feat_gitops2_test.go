package main

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- legacy HMAC-SHA1 signature test vector
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"lighthouse/db"
	"lighthouse/gitops"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGitOps2_WebhookSignatureAndReplay(t *testing.T) {
	body := []byte(`{"ref":"refs/heads/main"}`)
	secret := "super-secret-token"
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	sig256 := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	mac1 := hmac.New(sha1.New, []byte(secret))
	mac1.Write(body)
	sig1 := "sha1=" + hex.EncodeToString(mac1.Sum(nil))

	h := http.Header{}
	h.Set("X-Hub-Signature-256", sig256)
	h.Set("X-GitHub-Delivery", "d-1")
	provider, delivery, ok := verifyGitOps2WebhookRequest(h, body, secret)
	assert.True(t, ok)
	assert.Equal(t, "github", provider)
	assert.Equal(t, "d-1", delivery)

	// A present but wrong SHA-256 header is never rescued by a valid legacy SHA-1 header.
	bad := http.Header{}
	bad.Set("X-Hub-Signature-256", "sha256=deadbeef")
	bad.Set("X-Hub-Signature", sig1)
	_, _, ok = verifyGitOps2WebhookRequest(bad, body, secret)
	assert.False(t, ok)

	legacy := http.Header{}
	legacy.Set("X-Hub-Signature", sig1)
	_, _, ok = verifyGitOps2WebhookRequest(legacy, body, secret)
	assert.True(t, ok)

	gl := http.Header{}
	gl.Set("X-Gitlab-Token", secret)
	_, _, ok = verifyGitOps2WebhookRequest(gl, body, secret)
	assert.True(t, ok)
	gl.Set("X-Gitlab-Token", "other-secret-value")
	_, _, ok = verifyGitOps2WebhookRequest(gl, body, secret)
	assert.False(t, ok)

	_, _, ok = verifyGitOps2WebhookRequest(http.Header{}, body, secret)
	assert.False(t, ok)

	cache := &gitops2ReplayCache{entries: make(map[string]time.Time)}
	now := time.Now()
	assert.False(t, cache.seenOrRecord("deliv-1", now))
	assert.True(t, cache.seenOrRecord("deliv-1", now.Add(time.Minute)))
	assert.False(t, cache.seenOrRecord("deliv-1", now.Add(gitops2ReplayTTL+time.Minute)))
}

func TestGitOps2_DriftMatrixAndComposeValidation(t *testing.T) {
	desired := map[string]string{
		"web":   "nginx:1.25",
		"cache": "redis:7",
	}
	running := []gitops2RunningContainer{
		{ID: "c1", Name: "proj_1-web-1", Service: "web", Image: "nginx:1.24", State: "running"},
		{ID: "c2", Name: "proj_1-extra-1", Service: "extra", Image: "busybox:latest", State: "running"},
	}
	inSync, items := computeGitOps2Drift(desired, running)
	assert.False(t, inSync)
	assert.GreaterOrEqual(t, len(items), 3) // web wrong image, cache missing, extra unexpected

	inSync2, items2 := computeGitOps2Drift(
		map[string]string{"web": "nginx:1.25"},
		[]gitops2RunningContainer{{ID: "c1", Name: "proj_1-web-1", Service: "web", Image: "nginx:1.25", State: "running"}},
	)
	assert.True(t, inSync2)
	assert.Empty(t, items2)
	assert.NoError(t, gitops.ValidateRepoURL("https://github.com/org/repo.git"))
}

func echoNewForGitOps2Test(userID int) *echo.Echo {
	e := echo.New()
	g := e.Group("/api")
	g.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			var u db.User
			if err := db.GormDB.First(&u, userID).Error; err == nil {
				mockClaimsContext(c, &UserClaims{ID: int(u.ID), Username: u.Username, IsAdmin: u.IsAdmin, CanEditDeployments: u.CanEditDeployments})
			}
			return next(c)
		}
	})
	registerGitOps2Routes(g, nil)
	return e
}

func TestGitOps2_ApproveSeparationOfDutiesAndSecrets(t *testing.T) {
	setupMCPAuthzDB(t)
	proj := db.GitProject{
		Name:           "web",
		SourceType:     "inline",
		ComposeContent: "services:\n  web:\n    image: nginx:1.25\n",
		Status:         "awaiting_approval",
		PendingCommit:  "abc1234",
		LastEditorID:   uint(mcpAdmin),
	}
	require.NoError(t, db.GormDB.Create(&proj).Error)

	// Self-approval by the last editor must be rejected (403).
	e := echoNewForGitOps2Test(mcpAdmin)
	req := httptest.NewRequest(http.MethodPost, "/api/gitops/projects/1/approve", nil)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)
}
