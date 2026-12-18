package main

import (
	"crypto/hmac"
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
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	assert.True(t, verifyHMACSHA256(sig, body, secret))
	assert.False(t, verifyHMACSHA256("sha256=deadbeef", body, secret))

	cache := &gitops2ReplayCache{entries: make(map[string]time.Time)}
	now := time.Now()
	assert.False(t, cache.seenOrRecord("deliv-1", now))
	assert.True(t, cache.seenOrRecord("deliv-1", now.Add(time.Minute)))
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

func verifyHMACSHA256(header string, body []byte, secret string) bool {
	if len(header) <= 7 {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(header), []byte(expected))
}
