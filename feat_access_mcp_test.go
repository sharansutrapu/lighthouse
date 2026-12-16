package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"lighthouse/db"
)

// setupProjectsMCP seeds the projects fixture and returns a Docker client that
// reports its containers.
func setupProjectsMCP(t *testing.T) *client.Client {
	t.Helper()
	setupProjectsAPI(t)
	d, cli := newAccessDocker(t)
	d.containersJSON = projectsContainersJSON
	return cli
}

// The agent's token claims are deliberately over-privileged (mcpCtx): the live
// account decides what the tools show.
func TestMCPListProjects_ShowsOnlyWhatTheOwnerCanSee(t *testing.T) {
	handler := mcpListProjectsHandler(setupProjectsMCP(t))

	list := func(ctx context.Context) projectListing {
		res, err := handler(ctx, mockMCPRequestWithMap("list_projects", nil))
		require.NoError(t, err)
		require.False(t, res.IsError, resultText(res))
		var listing projectListing
		require.NoError(t, json.Unmarshal([]byte(resultText(res)), &listing))
		return listing
	}
	names := func(l projectListing) []string {
		out := []string{}
		for _, p := range l.Projects {
			out = append(out, p.Name)
		}
		return out
	}

	assert.ElementsMatch(t, []string{"shop", "payments", "vaultproj", "empty-one", "lighthouse"}, names(list(mcpCtx(accAdmin))))

	shopper := list(mcpCtx(accShopper))
	assert.Equal(t, []string{"shop"}, names(shopper), "an agent with forged admin claims still only sees its owner's projects")
	assert.Equal(t, 2, shopper.VisibleContainers)
	assert.Equal(t, 2, shopper.Projects[0].Counts.Total)

	assert.Empty(t, names(list(mcpCtx(accNoPatterns))))

	for label, ctx := range map[string]context.Context{"no claims": context.Background(), "unknown user": mcpCtx(mcpUnknown), "deactivated": mcpCtx(accInactive)} {
		res, err := handler(ctx, mockMCPRequestWithMap("list_projects", nil))
		require.NoError(t, err, label)
		assert.True(t, res.IsError, label)
		assert.Contains(t, resultText(res), "Unauthorized", label)
	}
}

func TestMCPGetOwnership_AnswersOnlyForVisibleResources(t *testing.T) {
	handler := mcpGetOwnershipHandler(setupProjectsMCP(t))

	ask := func(userID int, args map[string]interface{}) (*ownershipAnswer, string) {
		res, err := handler(mcpCtx(userID), mockMCPRequestWithMap("get_ownership", args))
		require.NoError(t, err)
		if res.IsError {
			return nil, resultText(res)
		}
		var answer ownershipAnswer
		require.NoError(t, json.Unmarshal([]byte(resultText(res)), &answer))
		return &answer, ""
	}

	answer, problem := ask(accShopper, map[string]interface{}{"name": "shop-web"})
	require.Empty(t, problem)
	assert.Equal(t, "shop", answer.Ownership.Project)
	assert.Equal(t, "prod", answer.Ownership.Environment)
	assert.Equal(t, "Payments", answer.Ownership.OwnerTeam)
	require.NotNil(t, answer.Project)
	assert.Equal(t, "high", answer.Project.Tier)

	_, hidden := ask(accShopper, map[string]interface{}{"name": "pay-api"})
	_, missing := ask(accShopper, map[string]interface{}{"name": "no-such-thing"})
	assert.Equal(t, "Resource not found", hidden, "someone else's container looks like a missing one")
	assert.Equal(t, missing, hidden)
	_, platform := ask(accMatchAll, map[string]interface{}{"name": "lighthouse"})
	assert.Equal(t, "Resource not found", platform, "the platform container is for administrators")
	_, excluded := ask(accMatchAll, map[string]interface{}{"name": "secret-internal"})
	assert.Equal(t, "Resource not found", excluded)
	answer, problem = ask(accAdmin, map[string]interface{}{"name": "lighthouse"})
	require.Empty(t, problem)
	assert.Equal(t, "lighthouse", answer.Name)

	answer, problem = ask(accShopper, map[string]interface{}{"name": "shop", "kind": "stack"})
	require.Empty(t, problem)
	assert.Equal(t, "shop", answer.Ownership.Project)

	for label, args := range map[string]map[string]interface{}{
		"no name":      {},
		"bad kind":     {"name": "web", "kind": "pod"},
		"traversal":    {"name": "../../etc/passwd"},
		"newline":      {"name": "a\nb"},
		"long name":    {"name": strings.Repeat("a", 300)},
		"bad node":     {"name": "web", "node_id": "bad node"},
		"sql-ish name": {"name": "x' OR '1'='1"},
	} {
		_, problem := ask(accAdmin, args)
		assert.NotEmpty(t, problem, label)
		assert.NotEqual(t, "Resource not found", problem, "%s is rejected before any lookup", label)
	}

	res, err := handler(context.Background(), mockMCPRequestWithMap("get_ownership", map[string]interface{}{"name": "shop-web"}))
	require.NoError(t, err)
	assert.True(t, res.IsError)
	assert.Contains(t, resultText(res), "Unauthorized")
}

func TestAccessMCPTools_AreRegisteredAndReadOnly(t *testing.T) {
	cli := setupProjectsMCP(t)
	s := server.NewMCPServer("t", "1")
	registerAccessMCP(s, cli)
	for _, name := range []string{"list_projects", "get_ownership"} {
		assert.NotNil(t, s.GetTool(name), name)
	}
	var projects, assignments int64
	require.NoError(t, db.GormDB.Model(&Project{}).Count(&projects).Error)
	require.NoError(t, db.GormDB.Model(&ResourceAssignment{}).Count(&assignments).Error)
	assert.EqualValues(t, 5, projects)
	assert.Zero(t, assignments)
}
