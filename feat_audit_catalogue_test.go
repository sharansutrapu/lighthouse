package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuditCatalogue_AllCategoriesValid(t *testing.T) {
	validCats := map[string]bool{}
	for _, cat := range auditAllCategories {
		validCats[cat] = true
	}
	require.NotEmpty(t, auditEventCatalogue)
	for action, cat := range auditEventCatalogue {
		assert.True(t, validCats[cat], "action %q maps to unknown category %q", action, cat)
		assert.True(t, auditIsCatalogued(action), "action %q should report catalogued", action)
	}
	assert.True(t, auditIsCatalogued("OP:container.restart"))
	assert.True(t, auditIsCatalogued("SPOKE_EXEC"))
	assert.Equal(t, auditCatContainer, auditCategoryForAction("OP:container.restart", "Container:web"))
	assert.Equal(t, auditCatGitOps, auditCategoryForAction("DEPLOY", "GitOps:1 (app)"))
	assert.Equal(t, auditCatStack, auditCategoryForAction("DEPLOY", "Stack:web"))
	assert.Equal(t, auditCatShell, auditCategoryForAction("SPOKE_EXEC", "Container:web"))
}

// TestAuditCatalogue_CoversEveryCallSite parses every non-test Go source file
// in package main and verifies that every constant/literal action passed to
// logAudit, logAuditCtx, logAuditDetailsCtx, and known wrapper helpers is
// registered in auditEventCatalogue.
func TestAuditCatalogue_CoversEveryCallSite(t *testing.T) {
	paths, err := filepath.Glob("*.go")
	require.NoError(t, err)
	require.NotEmpty(t, paths)

	fset := token.NewFileSet()
	consts := map[string]string{}
	parsedFiles := make(map[string]*ast.File)

	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, parseErr := parser.ParseFile(fset, p, nil, 0)
		require.NoError(t, parseErr, "parse %s", p)
		parsedFiles[p] = f

		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok || len(vs.Names) != len(vs.Values) {
					continue
				}
				for i, name := range vs.Names {
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if unquoted, err := strconv.Unquote(lit.Value); err == nil {
							consts[name.Name] = unquoted
						}
					}
				}
			}
		}
	}

	// Verify every auditAction* constant itself is catalogued.
	for name, val := range consts {
		if strings.HasPrefix(name, "auditAction") {
			assert.True(t, auditIsCatalogued(val), "constant %s (%q) is missing from auditEventCatalogue", name, val)
		}
	}

	// Map function name -> 0-based index of the action argument.
	actionArgIndex := map[string]int{
		"logAudit":                      2,
		"logAuditCtx":                   3,
		"logAuditDetailsCtx":            3,
		"backupAudit":                   1,
		"authorizeContainerFileRequest": 2,
		"incidentAction":                0,
		"transitionAttention":           5,
		"editorReadTarget":              3,
		"editorAccessFailure":           2,
		"respondFailure":                2,
		"postureAdminOnly":              1,
		"autoRespondAccess":             2,
	}

	checkedCalls := 0
	for file, f := range parsedFiles {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			ident, ok := call.Fun.(*ast.Ident)
			if !ok {
				return true
			}
			idx, tracked := actionArgIndex[ident.Name]
			if !tracked || idx >= len(call.Args) {
				return true
			}
			arg := call.Args[idx]
			switch v := arg.(type) {
			case *ast.BasicLit:
				if v.Kind == token.STRING {
					action, err := strconv.Unquote(v.Value)
					require.NoError(t, err)
					checkedCalls++
					assert.True(t, auditIsCatalogued(action), "%s: %s literal action %q is not in auditEventCatalogue", file, ident.Name, action)
				}
			case *ast.Ident:
				if val, exists := consts[v.Name]; exists {
					checkedCalls++
					assert.True(t, auditIsCatalogued(val), "%s: %s constant %s (%q) is not in auditEventCatalogue", file, ident.Name, v.Name, val)
				}
			}
			return true
		})
	}
	assert.GreaterOrEqual(t, checkedCalls, 40, "expected to verify at least 40 audit call sites")
}
