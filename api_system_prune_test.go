package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func systemPruneCall(t *testing.T, claims *UserClaims, handler func(*http.Request) (*http.Response, error), body string) *httptest.ResponseRecorder {
	t.Helper()
	cli := mockDockerClientWithRoundTripper(t, handler)
	e, g, _, _ := setupEchoWithClaimsHelper(claims)
	RegisterSystemPruneRoutes(g, cli)
	req := httptest.NewRequest(http.MethodPost, "/api/system/prune", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func TestSystemPrune_RequestValidationAndPermissions(t *testing.T) {
	prevDelete := CanDelete
	CanDelete = true
	t.Cleanup(func() { CanDelete = prevDelete })
	unreachable := func(req *http.Request) (*http.Response, error) {
		t.Errorf("docker must not be reached: %s %s", req.Method, req.URL.Path)
		return makeResponse(http.StatusInternalServerError, `{}`), nil
	}
	admin := &UserClaims{ID: 1, Username: "admin", IsAdmin: true}
	restricted := &UserClaims{ID: 2, Username: "user", CanDelete: true}

	assert.Equal(t, http.StatusBadRequest, systemPruneCall(t, admin, unreachable, `{}`).Code, "pruning nothing is a mistake, not a success")
	for _, body := range []string{`{"prune_containers":true}`, `{"prune_volumes":true}`, `{"prune_images":true,"all":true}`, `{"prune_networks":true}`, `{"prune_build_cache":true}`} {
		assert.Equal(t, http.StatusForbidden, systemPruneCall(t, restricted, unreachable, body).Code, "pruning is host-wide, so administrator-only: %s", body)
	}
}

func TestSystemPrune_AllImagesAskDockerForUnusedNotJustDangling(t *testing.T) {
	var filters []string
	handler := func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/images/prune") {
			filters = append(filters, req.URL.Query().Get("filters"))
			return makeResponse(http.StatusOK, `{"ImagesDeleted":[{"Deleted":"sha256:abc"}],"SpaceReclaimed":300}`), nil
		}
		return makeResponse(http.StatusNotFound, `{"message":"not mocked"}`), nil
	}
	admin := &UserClaims{ID: 1, Username: "admin", IsAdmin: true}

	rec := systemPruneCall(t, admin, handler, `{"prune_images":true,"all":true}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = systemPruneCall(t, admin, handler, `{"prune_images":true}`)
	require.Equal(t, http.StatusOK, rec.Code)

	require.Len(t, filters, 2)
	decoded, _ := url.QueryUnescape(filters[0])
	assert.JSONEq(t, `{"dangling":{"false":true}}`, decoded, "Docker prunes only dangling images unless dangling=false is explicit")
	decoded, _ = url.QueryUnescape(filters[1])
	assert.JSONEq(t, `{"dangling":{"true":true}}`, decoded)
}

func TestSystemPrune_ReportsFailedSteps(t *testing.T) {
	handler := func(req *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(req.URL.Path, "/images/prune"):
			return makeResponse(http.StatusOK, `{"ImagesDeleted":[],"SpaceReclaimed":700}`), nil
		case strings.HasSuffix(req.URL.Path, "/networks/prune"):
			return makeResponse(http.StatusInternalServerError, `{"message":"network prune broke"}`), nil
		}
		return makeResponse(http.StatusNotFound, `{"message":"not mocked"}`), nil
	}
	admin := &UserClaims{ID: 1, Username: "admin", IsAdmin: true}

	rec := systemPruneCall(t, admin, handler, `{"prune_images":true,"prune_networks":true}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var partial SystemPruneResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &partial))
	assert.Equal(t, uint64(700), partial.SpaceReclaimedBytes)
	require.Len(t, partial.Errors, 1, "a step that failed must not be reported as done")
	assert.Contains(t, partial.Errors[0], "network prune broke")

	rec = systemPruneCall(t, admin, handler, `{"prune_networks":true}`)
	assert.Equal(t, http.StatusInternalServerError, rec.Code, "when every selected step failed the request failed")
}
