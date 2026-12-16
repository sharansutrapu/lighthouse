package main

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Features plug themselves in from init() functions, so two of them can claim
// the same name without a compile error. RegisterOperation panics on a
// duplicate (every test then fails at start-up); the other registries replace
// or ignore duplicates silently, which these tests turn into failures.

// sourceFiles returns the non-test Go files of the root package.
func sourceFiles(t *testing.T) map[string]string {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	require.NoError(t, err)
	out := map[string]string{}
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		b, err := os.ReadFile(p)
		require.NoError(t, err)
		out[p] = string(b)
	}
	require.NotEmpty(t, out)
	return out
}

func TestIntegration_OperationReferencesResolve(t *testing.T) {
	require.NotEmpty(t, ListOperations())
	ref := regexp.MustCompile(`OpID:\s*"([a-z0-9_.]+)"`)
	for file, src := range sourceFiles(t) {
		for _, m := range ref.FindAllStringSubmatch(src, -1) {
			_, ok := GetOperation(m[1])
			assert.True(t, ok, "%s refers to operation %q, which no feature registers", file, m[1])
		}
	}
}

func TestIntegration_MCPToolNamesAreUnique(t *testing.T) {
	featureMu.Lock()
	fns := append([]FeatureMCPFunc(nil), featureMCP...)
	featureMu.Unlock()
	require.NotEmpty(t, fns)

	owner := map[string]int{}
	for i, fn := range fns {
		s := server.NewMCPServer("integration", "0")
		fn(s, nil)
		for name := range s.ListTools() {
			if prev, dup := owner[name]; dup {
				t.Errorf("MCP tool %q is registered by feature MCP function #%d and #%d", name, prev, i)
			}
			owner[name] = i
		}
	}

	// The core tools are registered inline in api_mcp.go and a map hides a name
	// registered twice by one function, so count the declarations in the source.
	declared := regexp.MustCompile(`mcp\.NewTool\(\s*"([a-z0-9_]+)"`)
	count := map[string]int{}
	for _, src := range sourceFiles(t) {
		for _, m := range declared.FindAllStringSubmatch(src, -1) {
			count[m[1]]++
		}
	}
	var names []string
	for name, n := range count {
		if n > 1 {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	assert.Empty(t, names, "MCP tool names declared more than once")
}

func TestIntegration_RoutesAreRegisteredOnce(t *testing.T) {
	// r is the authenticated /api group and e the root router in every file.
	route := regexp.MustCompile(`\b(r|e)\.(GET|POST|PUT|DELETE|PATCH)\("(/[^"]*)"`)
	param := regexp.MustCompile(`:[A-Za-z0-9_]+`)
	seen := map[string][]string{}
	for file, src := range sourceFiles(t) {
		for _, m := range route.FindAllStringSubmatch(src, -1) {
			path := m[3]
			if m[1] == "r" {
				path = "/api" + path
			}
			key := m[2] + " " + param.ReplaceAllString(path, ":p")
			seen[key] = append(seen[key], file)
		}
	}
	require.NotEmpty(t, seen)
	for key, files := range seen {
		assert.Len(t, files, 1, "route %s is registered in %v", key, files)
	}
}
