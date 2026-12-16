package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"lighthouse/scanner"

	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSupplyMCPToolsAreRegistered(t *testing.T) {
	cli := supplyTestSetup(t)
	s := server.NewMCPServer("test", "1.0")
	registerSupplyMCP(s, cli)
	tools := s.ListTools()
	assert.Contains(t, tools, "search_sbom_packages")
	assert.Contains(t, tools, "get_scan_diff")
}

func TestMCPSBOMSearch(t *testing.T) {
	supplyTestSetup(t)
	cli := sbomDocker(t, []map[string]interface{}{
		ctr("c1", "web", "nginx:alpine", digA),
		ctr("c3", "db", "postgres:16", digB),
	}, nil)
	storeSBOMFor(t, "nginx:alpine", digA, scanner.PackageInfo{Name: "openssl", Version: "3.0.11"})
	storeSBOMFor(t, "postgres:16", digB, scanner.PackageInfo{Name: "openssl", Version: "3.1.0"}, scanner.PackageInfo{Name: "secret-lib", Version: "1"})
	h := mcpSupplySBOMSearchHandler(cli)
	call := func(ctx context.Context, args map[string]interface{}) (string, bool) {
		res, err := h(ctx, mockMCPRequestWithMap("search_sbom_packages", args))
		require.NoError(t, err)
		return resultText(res), res.IsError
	}

	t.Run("an administrator's agent sees every container", func(t *testing.T) {
		text, isErr := call(mcpCtx(mcpAdmin), map[string]interface{}{"package": "openssl"})
		require.False(t, isErr, text)
		var out searchOut
		require.NoError(t, json.Unmarshal([]byte(text), &out))
		assert.Equal(t, []string{"db", "web"}, containerNames(out))
	})
	t.Run("an agent sees what its owner sees, whatever the token claims", func(t *testing.T) {
		text, isErr := call(mcpCtx(mcpObserver), map[string]interface{}{"package": "openssl"})
		require.False(t, isErr, text)
		var out searchOut
		require.NoError(t, json.Unmarshal([]byte(text), &out))
		assert.Equal(t, []string{"web"}, containerNames(out))
		for _, leak := range []string{"postgres", "secret-lib", "3.1.0", `"db"`} {
			assert.NotContains(t, text, leak)
		}
		hidden, _ := call(mcpCtx(mcpObserver), map[string]interface{}{"package": "secret-lib"})
		require.NoError(t, json.Unmarshal([]byte(hidden), &out))
		assert.Empty(t, out.Results)
	})
	t.Run("version and exact", func(t *testing.T) {
		text, isErr := call(mcpCtx(mcpAdmin), map[string]interface{}{"package": "openssl", "version": "3.1.*", "exact": true})
		require.False(t, isErr, text)
		var out searchOut
		require.NoError(t, json.Unmarshal([]byte(text), &out))
		assert.Equal(t, []string{"db"}, containerNames(out))
	})
	t.Run("bad input and unknown callers", func(t *testing.T) {
		for _, args := range []map[string]interface{}{
			{}, {"package": ""}, {"package": "x'; DROP TABLE sbom_packages;--"}, {"package": "openssl", "version": "%"}, {"package": strings.Repeat("a", 200)},
		} {
			_, isErr := call(mcpCtx(mcpAdmin), args)
			assert.True(t, isErr, "%v", args)
		}
		text, isErr := call(context.Background(), map[string]interface{}{"package": "openssl"})
		assert.True(t, isErr)
		assert.Contains(t, text, "Unauthorized")
		_, isErr = call(mcpCtx(mcpDeactivated), map[string]interface{}{"package": "openssl"})
		assert.True(t, isErr, "a deactivated account's token is useless")
		_, isErr = call(mcpCtx(mcpUnknown), map[string]interface{}{"package": "openssl"})
		assert.True(t, isErr)
	})
}

func TestMCPScanDiff(t *testing.T) {
	supplyTestSetup(t)
	cli := sbomDocker(t, []map[string]interface{}{ctr("c1", "web", "nginx:alpine", digA), ctr("c3", "db", "postgres:16", digB)}, nil)
	before := supplySeedScan(t, "nginx:alpine", digA, 2*time.Hour, trivyJSON(tv{"CVE-2024-0001", "openssl", "1", "2", "CRITICAL"}))
	after := supplySeedScan(t, "nginx:alpine", digB, time.Hour, trivyJSON(tv{"CVE-2024-0002", "zlib", "1", "", "HIGH"}))
	supplySeedScan(t, "postgres:16", digB, 2*time.Hour, trivyJSON(tv{"CVE-2024-0003", "p", "1", "", "LOW"}))
	supplySeedScan(t, "postgres:16", digB, time.Hour, trivyJSON(tv{"CVE-2024-0004", "p", "1", "", "LOW"}))
	h := mcpSupplyScanDiffHandler(cli)
	call := func(ctx context.Context, args map[string]interface{}) (string, bool) {
		res, err := h(ctx, mockMCPRequestWithMap("get_scan_diff", args))
		require.NoError(t, err)
		return resultText(res), res.IsError
	}

	text, isErr := call(mcpCtx(mcpAdmin), map[string]interface{}{"image_name": "nginx:alpine"})
	require.False(t, isErr, text)
	var out struct {
		From struct{ ID int } `json:"from"`
		To   struct{ ID int } `json:"to"`
		New  []struct {
			ID string `json:"vulnerability_id"`
		} `json:"new"`
		Fixed []struct {
			ID string `json:"vulnerability_id"`
		} `json:"fixed"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	assert.Equal(t, before.ID, out.From.ID)
	assert.Equal(t, after.ID, out.To.ID)
	require.Len(t, out.New, 1)
	assert.Equal(t, "CVE-2024-0002", out.New[0].ID)
	require.Len(t, out.Fixed, 1)
	assert.Equal(t, "CVE-2024-0001", out.Fixed[0].ID)

	t.Run("explicit scan ids", func(t *testing.T) {
		text, isErr := call(mcpCtx(mcpAdmin), map[string]interface{}{"image_name": "nginx:alpine", "from_scan_id": float64(after.ID), "to_scan_id": float64(before.ID)})
		require.False(t, isErr, text)
		require.NoError(t, json.Unmarshal([]byte(text), &out))
		assert.Equal(t, "CVE-2024-0001", out.New[0].ID)
	})
	t.Run("an agent cannot see a hidden image's history", func(t *testing.T) {
		text, isErr := call(mcpCtx(mcpObserver), map[string]interface{}{"image_name": "postgres:16"})
		assert.True(t, isErr)
		assert.Equal(t, "Scan not found", text)
		assert.NotContains(t, text, "CVE-2024-0003")
		_, isErr = call(mcpCtx(mcpObserver), map[string]interface{}{"image_name": "nginx:alpine"})
		assert.False(t, isErr, "its own container's image is fine")
	})
	t.Run("input and callers", func(t *testing.T) {
		for _, args := range []map[string]interface{}{{}, {"image_name": "--server=http://evil"}, {"image_name": "a b"}, {"image_name": strings.Repeat("a", 600)}} {
			_, isErr := call(mcpCtx(mcpAdmin), args)
			assert.True(t, isErr, "%v", args)
		}
		_, isErr := call(context.Background(), map[string]interface{}{"image_name": "nginx:alpine"})
		assert.True(t, isErr)
		_, isErr = call(mcpCtx(mcpDeactivated), map[string]interface{}{"image_name": "nginx:alpine"})
		assert.True(t, isErr)
		text, isErr := call(mcpCtx(mcpAdmin), map[string]interface{}{"image_name": "never-scanned:1"})
		assert.True(t, isErr)
		assert.Contains(t, text, "At least two")
	})
}
