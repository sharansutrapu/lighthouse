package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// S-06: stack definitions (including .env secrets) were readable by any
// signed-in user.
func TestRESTStacksRead_RequiresPermissionAndRedactsEnv(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "s1", ComposeContent: "services: {}", EnvContent: "DB_PASSWORD=hunter2"}).Error)
	_, cli := newMCPDocker(t)

	tests := []struct {
		name       string
		claims     *UserClaims
		wantStatus int
		wantEnv    bool
	}{
		{"no claims", nil, http.StatusUnauthorized, false},
		{"observer without any permission", &UserClaims{ID: 2}, http.StatusForbidden, false},
		{"health-only user", &UserClaims{ID: 6, CanViewSystemHealth: true}, http.StatusForbidden, false},
		{"operator can see stacks but not secrets", &UserClaims{ID: 5, CanStop: true}, http.StatusOK, false},
		{"deployer can see stacks but not secrets", &UserClaims{ID: 3, CanCreateDeployments: true}, http.StatusOK, false},
		{"editor can read secrets", &UserClaims{ID: 4, CanEditDeployments: true}, http.StatusOK, true},
		{"admin can read secrets", &UserClaims{ID: 1, IsAdmin: true}, http.StatusOK, true},
	}

	for _, tc := range tests {
		tc := tc
		t.Run("list/"+tc.name, func(t *testing.T) {
			_, c, rec := newFormRequest(http.MethodGet, "/stacks", nil)
			if tc.claims != nil {
				mockClaimsContext(c, tc.claims)
			}
			require.NoError(t, handleGETStacks(cli)(c))
			require.Equal(t, tc.wantStatus, rec.Code)
			if tc.wantStatus == http.StatusOK {
				assert.Equal(t, tc.wantEnv, strings.Contains(rec.Body.String(), "hunter2"))
			} else {
				assert.NotContains(t, rec.Body.String(), "hunter2")
			}
		})
		t.Run("get/"+tc.name, func(t *testing.T) {
			_, c, rec := newFormRequest(http.MethodGet, "/stacks/1", nil)
			c.SetParamNames("id")
			c.SetParamValues("1")
			if tc.claims != nil {
				mockClaimsContext(c, tc.claims)
			}
			require.NoError(t, handleGETStackByID(cli)(c))
			require.Equal(t, tc.wantStatus, rec.Code)
			if tc.wantStatus == http.StatusOK {
				assert.Equal(t, tc.wantEnv, strings.Contains(rec.Body.String(), "hunter2"))
			} else {
				assert.NotContains(t, rec.Body.String(), "hunter2")
			}
		})
	}
}

func TestRESTRegistriesRead_RequiresPullAudience(t *testing.T) {
	require.NoError(t, db.InitDB(":memory:"))
	require.NoError(t, db.GormDB.Create(&db.Registry{Name: "ghcr", URL: "ghcr.io", Username: "bot", Password: "enc"}).Error)

	tests := []struct {
		name       string
		claims     *UserClaims
		wantStatus int
	}{
		{"no claims", nil, http.StatusUnauthorized},
		{"observer", &UserClaims{ID: 2}, http.StatusForbidden},
		{"editor only", &UserClaims{ID: 4, CanEditDeployments: true}, http.StatusForbidden},
		{"starter", &UserClaims{ID: 5, CanStart: true}, http.StatusOK},
		{"deployer", &UserClaims{ID: 3, CanCreateDeployments: true}, http.StatusOK},
		{"admin", &UserClaims{ID: 1, IsAdmin: true}, http.StatusOK},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			_, c, rec := newFormRequest(http.MethodGet, "/registries", nil)
			if tc.claims != nil {
				mockClaimsContext(c, tc.claims)
			}
			require.NoError(t, handleGETRegistries()(c))
			assert.Equal(t, tc.wantStatus, rec.Code)
			assert.NotContains(t, rec.Body.String(), `"password"`)
		})
	}
}

// S-17 sibling: a user with can_start could retune any container, including
// ones outside their visibility patterns.
func TestRESTContainerUpdate_HonoursVisibility(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)

	tests := []struct {
		name        string
		claims      *UserClaims
		container   string
		wantStatus  int
		wantUpdated bool
	}{
		{"starter updates a visible container", &UserClaims{ID: mcpStarter, CanStart: true}, "web", http.StatusOK, true},
		{"starter cannot touch another container", &UserClaims{ID: mcpStarter, CanStart: true}, "db", http.StatusForbidden, false},
		{"starter cannot touch the platform container", &UserClaims{ID: mcpStarter, CanStart: true}, "lighthouse", http.StatusNotFound, false},
		{"unknown container", &UserClaims{ID: mcpStarter, CanStart: true}, "nope", http.StatusNotFound, false},
		{"hostile id is rejected", &UserClaims{ID: mcpStarter, CanStart: true}, "../etc", http.StatusBadRequest, false},
		{"admin updates any container", &UserClaims{ID: mcpAdmin, IsAdmin: true}, "db", http.StatusOK, true},
		{"observer lacks the permission", &UserClaims{ID: mcpObserver}, "web", http.StatusForbidden, false},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			md, cli := newMCPDocker(t)
			_, c, rec := newJSONRequestG(http.MethodPost, "/containers/"+tc.container+"/update", `{"memory_mb":256}`)
			c.SetParamNames("id")
			c.SetParamValues(tc.container)
			mockClaimsContext(c, tc.claims)
			require.NoError(t, handlePOSTContainersUpdate(cli)(c))
			assert.Equal(t, tc.wantStatus, rec.Code)
			assert.Equal(t, tc.wantUpdated, len(md.updatedIDs) == 1, "update reached Docker: %v", md.updatedIDs)
		})
	}
}

func TestRESTEfficiency_OnlyListsVisibleContainers(t *testing.T) {
	setMCPGlobals(t, true, true, true, true)
	setupMCPAuthzDB(t)
	_, cli := newMCPDocker(t)

	analysed := func(claims *UserClaims) (names []string, status int) {
		_, c, rec := newFormRequest(http.MethodGet, "/containers/efficiency", nil)
		if claims != nil {
			mockClaimsContext(c, claims)
		}
		require.NoError(t, handleGETContainersEfficiency(cli)(c))
		if rec.Code != http.StatusOK {
			return nil, rec.Code
		}
		var body struct {
			Containers []struct {
				Name string `json:"name"`
			} `json:"containers"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		for _, ctr := range body.Containers {
			names = append(names, ctr.Name)
		}
		return names, rec.Code
	}

	_, status := analysed(nil)
	assert.Equal(t, http.StatusUnauthorized, status)

	names, status := analysed(&UserClaims{ID: mcpHealth, CanViewSystemHealth: true})
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, []string{"web"}, names, "a restricted user must only see containers matching their patterns")

	names, _ = analysed(&UserClaims{ID: mcpAdmin, IsAdmin: true})
	assert.ElementsMatch(t, []string{"web", "db"}, names)
}
