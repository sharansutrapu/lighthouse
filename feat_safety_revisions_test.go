package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func revisionTestEnv(t *testing.T) {
	t.Helper()
	setMCPGlobals(t, true, true, true, true)
	prevMode := LighthouseMode
	LighthouseMode = "standalone"
	t.Cleanup(func() { LighthouseMode = prevMode })
	setupMCPAuthzDB(t)
}

// jwtClaimsFor builds the claims the auth middleware would hand a handler: the
// account's live permissions.
func jwtClaimsFor(t *testing.T, id int) *UserClaims {
	t.Helper()
	c := &UserClaims{ID: id}
	require.NoError(t, refreshClaimsFromDBOpts(c, false))
	return c
}

func safetyMustJSON(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

func createStackAs(t *testing.T, userID int, name, compose, env string) db.Stack {
	t.Helper()
	code, body := safetyREST(t, handlePOSTCreateStack(), http.MethodPost, "/stacks",
		safetyMustJSON(t, map[string]string{"name": name, "compose_content": compose, "env_content": env}), jwtClaimsFor(t, userID), nil)
	require.Equal(t, http.StatusCreated, code, string(body))
	var s db.Stack
	require.NoError(t, json.Unmarshal(body, &s))
	return s
}

func saveStackAs(t *testing.T, userID int, stackID uint, compose, env, note string) int {
	t.Helper()
	code, _ := safetyREST(t, handlePUTUpdateStack(), http.MethodPut, "/stacks/x",
		safetyMustJSON(t, map[string]string{"compose_content": compose, "env_content": env, "note": note}), jwtClaimsFor(t, userID),
		map[string]string{"id": fmt.Sprint(stackID)})
	return code
}

func deployStackREST(t *testing.T, userID int, stackID uint) (int, []byte) {
	t.Helper()
	return safetyREST(t, handlePOSTDeployStack(nil), http.MethodPost, "/stacks/x/deploy", "", jwtClaimsFor(t, userID),
		map[string]string{"id": fmt.Sprint(stackID)})
}

type revisionList struct {
	StackID         uint                `json:"stack_id"`
	Revisions       []stackRevisionView `json:"revisions"`
	RunningRevision int                 `json:"running_revision"`
	CurrentRevision int                 `json:"current_revision"`
}

func listRevisionsAs(t *testing.T, userID int, stackID uint) revisionList {
	t.Helper()
	code, body := safetyREST(t, handleGETStackRevisions(), http.MethodGet, "/stacks/x/revisions", "", &UserClaims{ID: userID},
		map[string]string{"id": fmt.Sprint(stackID)})
	require.Equal(t, http.StatusOK, code, string(body))
	var l revisionList
	require.NoError(t, json.Unmarshal(body, &l))
	return l
}

func revisionNumbers(l revisionList) []int {
	nums := make([]int, 0, len(l.Revisions))
	for _, r := range l.Revisions {
		nums = append(nums, r.Revision)
	}
	return nums
}

func TestStackRevisions_RecordedOnCreateSaveAndDeploy(t *testing.T) {
	revisionTestEnv(t)
	fakeDockerOnPath(t, 0, "Container web-1  Started\n")

	v1 := "services:\n  web:\n    image: nginx:1.24\n"
	v2 := "services:\n  web:\n    image: nginx:1.25\n"
	stack := createStackAs(t, mcpAdmin, "web", v1, "PORT=80\n")

	l := listRevisionsAs(t, mcpAdmin, stack.ID)
	require.Len(t, l.Revisions, 1)
	first := l.Revisions[0]
	assert.Equal(t, 1, first.Revision)
	assert.Equal(t, RevisionSourceCreate, first.Source)
	assert.Equal(t, "Created", first.Note)
	assert.Equal(t, "admin", first.ActorName)
	assert.Equal(t, mcpAdmin, first.ActorID)
	assert.False(t, first.Deployed)
	assert.Equal(t, 1, l.CurrentRevision)
	assert.Zero(t, l.RunningRevision, "nothing has been deployed yet")

	require.Equal(t, http.StatusOK, saveStackAs(t, mcpEditor, stack.ID, v2, "PORT=80\n", "bump nginx"))
	l = listRevisionsAs(t, mcpAdmin, stack.ID)
	require.Equal(t, []int{2, 1}, revisionNumbers(l), "newest first")
	assert.Equal(t, RevisionSourceSave, l.Revisions[0].Source)
	assert.Equal(t, "bump nginx", l.Revisions[0].Note)
	assert.Equal(t, "editor", l.Revisions[0].ActorName)

	require.Equal(t, http.StatusOK, saveStackAs(t, mcpEditor, stack.ID, v2, "PORT=80\n", "again"))
	assert.Equal(t, []int{2, 1}, revisionNumbers(listRevisionsAs(t, mcpAdmin, stack.ID)), "saving unchanged content must not add a revision")

	require.Equal(t, http.StatusOK, saveStackAs(t, mcpEditor, stack.ID, v2, "PORT=8080\n", ""))
	l = listRevisionsAs(t, mcpAdmin, stack.ID)
	assert.Equal(t, []int{3, 2, 1}, revisionNumbers(l), "an env-only change is a change")

	code, body := deployStackREST(t, mcpAdmin, stack.ID)
	require.Equal(t, http.StatusOK, code, string(body))
	l = listRevisionsAs(t, mcpAdmin, stack.ID)
	assert.Equal(t, []int{3, 2, 1}, revisionNumbers(l), "deploying saved content marks it instead of adding a revision")
	assert.Equal(t, 3, l.RunningRevision)
	assert.True(t, l.Revisions[0].Deployed)
	assert.True(t, l.Revisions[0].Running)
	assert.NotNil(t, l.Revisions[0].DeployedAt)
	assert.False(t, l.Revisions[1].Running)

	require.Equal(t, http.StatusOK, saveStackAs(t, mcpEditor, stack.ID, v1, "PORT=8080\n", "revert image"))
	l = listRevisionsAs(t, mcpAdmin, stack.ID)
	assert.Equal(t, 3, l.RunningRevision, "saving does not move the running marker")
	assert.Equal(t, 4, l.CurrentRevision)

	report, err := RunOperation(context.Background(), nil, userActor(mcpAdmin), "stack.deploy", map[string]string{"stack": "web"}, RunOptions{})
	require.NoError(t, err)
	require.Equal(t, RunSucceeded, report.Run.Status)
	l = listRevisionsAs(t, mcpAdmin, stack.ID)
	assert.Equal(t, 4, l.RunningRevision, "the stack.deploy operation marks the running revision too")
	assert.Equal(t, []int{4, 3, 2, 1}, revisionNumbers(l))

	fakeDockerOnPath(t, 1, "Error response from daemon: boom\n")
	require.Equal(t, http.StatusOK, saveStackAs(t, mcpEditor, stack.ID, v2, "PORT=9090\n", ""))
	code, _ = deployStackREST(t, mcpAdmin, stack.ID)
	require.Equal(t, http.StatusInternalServerError, code)
	l = listRevisionsAs(t, mcpAdmin, stack.ID)
	assert.Equal(t, 4, l.RunningRevision, "a failed deploy leaves the running marker where it was")
	assert.Equal(t, 5, l.CurrentRevision)
}

func TestStackRevisions_DeployOfUnrecordedContentCreatesADeployRevision(t *testing.T) {
	revisionTestEnv(t)
	stack := createStackAs(t, mcpAdmin, "app", "services: {}\n", "")
	// Content changed behind the handlers' back (restore from backup, GitOps...).
	require.NoError(t, db.GormDB.Model(&db.Stack{}).Where("id = ?", stack.ID).Update("compose_content", "services:\n  a:\n    image: x\n").Error)
	stack.ComposeContent = "services:\n  a:\n    image: x\n"

	recordStackDeploy(stack, mcpAdmin, "admin")
	l := listRevisionsAs(t, mcpAdmin, stack.ID)
	require.Equal(t, []int{2, 1}, revisionNumbers(l))
	assert.Equal(t, RevisionSourceDeploy, l.Revisions[0].Source)
	assert.True(t, l.Revisions[0].Running)
}

func TestStackRevisions_KeepTheNewestFiftyAndTheRunningRevision(t *testing.T) {
	revisionTestEnv(t)
	stack := createStackAs(t, mcpAdmin, "busy", "v1\n", "")
	recordStackDeploy(stack, mcpAdmin, "admin") // revision 1 is what runs

	save := func(i int) db.Stack {
		stack.ComposeContent = fmt.Sprintf("v%d\n", i)
		require.NoError(t, db.GormDB.Model(&db.Stack{}).Where("id = ?", stack.ID).Update("compose_content", stack.ComposeContent).Error)
		recordStackRevision(stack, RevisionSourceSave, "", mcpAdmin, "admin")
		return stack
	}
	for i := 2; i <= 60; i++ {
		save(i)
	}

	l := listRevisionsAs(t, mcpAdmin, stack.ID)
	nums := revisionNumbers(l)
	require.Len(t, nums, 51, "the newest 50 plus the revision that is running")
	assert.Equal(t, 60, nums[0])
	assert.Equal(t, 11, nums[49])
	assert.Equal(t, 1, nums[50], "the running revision survives pruning")
	assert.Equal(t, 1, l.RunningRevision)

	// Once a newer revision runs, the old one is released at the next prune.
	recordStackDeploy(stack, mcpAdmin, "admin") // revision 60
	save(61)
	nums = revisionNumbers(listRevisionsAs(t, mcpAdmin, stack.ID))
	require.Len(t, nums, 50)
	assert.Equal(t, 61, nums[0])
	assert.Equal(t, 12, nums[49])
}

func TestStackRevisions_NumberingIsPerStack(t *testing.T) {
	revisionTestEnv(t)
	a := createStackAs(t, mcpAdmin, "a", "a1\n", "")
	b := createStackAs(t, mcpAdmin, "b", "b1\n", "")
	require.Equal(t, http.StatusOK, saveStackAs(t, mcpAdmin, a.ID, "a2\n", "", ""))
	assert.Equal(t, []int{2, 1}, revisionNumbers(listRevisionsAs(t, mcpAdmin, a.ID)))
	assert.Equal(t, []int{1}, revisionNumbers(listRevisionsAs(t, mcpAdmin, b.ID)))
}

func sealForTest(t *testing.T) {
	t.Helper()
	prevSeal, prevOpen := sealSecret, openSecret
	sealSecret = func(plain string) (string, error) {
		return "sealed:" + base64.StdEncoding.EncodeToString([]byte(plain)), nil
	}
	openSecret = func(stored string) (string, error) {
		raw, ok := strings.CutPrefix(stored, "sealed:")
		if !ok {
			return "", fmt.Errorf("not sealed")
		}
		b, err := base64.StdEncoding.DecodeString(raw)
		return string(b), err
	}
	t.Cleanup(func() { sealSecret, openSecret = prevSeal, prevOpen })
}

func TestStackRevisions_EnvIsSealedAtRestAndHiddenFromNonReaders(t *testing.T) {
	revisionTestEnv(t)
	sealForTest(t)
	const secret = "DB_PASSWORD=hunter2-topsecret"
	stack := createStackAs(t, mcpAdmin, "vault", "services: {}\n", secret+"\n")
	require.Equal(t, http.StatusOK, saveStackAs(t, mcpAdmin, stack.ID, "services: {}\n", secret+"\nEXTRA=1\n", ""))

	var rows []StackRevision
	require.NoError(t, db.GormDB.Where("stack_id = ?", stack.ID).Find(&rows).Error)
	require.Len(t, rows, 2)
	for _, r := range rows {
		assert.True(t, strings.HasPrefix(r.EnvContent, "sealed:"), "env must be stored through sealSecret")
		assert.NotContains(t, r.EnvContent, "hunter2")
	}

	detail := func(userID int, rev string, query string) (int, string) {
		code, body := safetyREST(t, handleGETStackRevision(), http.MethodGet, "/stacks/x/revisions/"+rev+query, "", &UserClaims{ID: userID},
			map[string]string{"id": fmt.Sprint(stack.ID), "rev": rev})
		return code, string(body)
	}

	code, body := detail(mcpEditor, "2", "")
	require.Equal(t, http.StatusOK, code)
	assert.Contains(t, body, "hunter2-topsecret", "editors may read env content")
	assert.Contains(t, body, "EXTRA=1")
	assert.Contains(t, body, `"env_diff"`)

	for name, userID := range map[string]int{"deployer": mcpDeployer, "starter": mcpStarter, "team deployer": mcpTeamDeploy} {
		for _, q := range []string{"", "?against=current"} {
			code, body = detail(userID, "2", q)
			require.Equal(t, http.StatusOK, code, name)
			assert.NotContains(t, body, "hunter2", "%s must never see env content (%s)", name, q)
			assert.NotContains(t, body, "EXTRA=1", name)
			assert.NotContains(t, body, "sealed:", name)
			assert.NotContains(t, body, `"env_diff"`, name)
			assert.NotContains(t, body, `"env_content"`, name)
			assert.Contains(t, body, `"env_hidden":true`, name)
		}
	}

	// A rollback re-applies the sealed env from the revision.
	code, raw := safetyREST(t, handlePOSTStackRollback(nil), http.MethodPost, "/x", `{}`, &UserClaims{ID: mcpEditor},
		map[string]string{"id": fmt.Sprint(stack.ID), "rev": "1"})
	require.Equal(t, http.StatusOK, code, string(raw))
	var current db.Stack
	require.NoError(t, db.GormDB.First(&current, stack.ID).Error)
	assert.Equal(t, secret+"\n", current.EnvContent)
}

func TestStackRevisions_ReadPermissions(t *testing.T) {
	revisionTestEnv(t)
	stack := createStackAs(t, mcpAdmin, "s1", "services: {}\n", "API_KEY=abc123\n")

	tests := []struct {
		name       string
		claims     *UserClaims
		wantStatus int
		wantEnv    bool
	}{
		{"anonymous", nil, http.StatusUnauthorized, false},
		{"observer without any stack permission", &UserClaims{ID: mcpObserver}, http.StatusForbidden, false},
		{"health-only user", &UserClaims{ID: mcpHealth}, http.StatusForbidden, false},
		{"delete-only user", &UserClaims{ID: mcpDeleter}, http.StatusForbidden, false},
		{"deactivated account", &UserClaims{ID: mcpDeactivated, IsAdmin: true}, http.StatusForbidden, false},
		{"unknown account", &UserClaims{ID: mcpUnknown, IsAdmin: true}, http.StatusForbidden, false},
		{"starter may view but not read secrets", &UserClaims{ID: mcpStarter}, http.StatusOK, false},
		{"deployer may view but not read secrets", &UserClaims{ID: mcpDeployer}, http.StatusOK, false},
		{"team deployer", &UserClaims{ID: mcpTeamDeploy}, http.StatusOK, false},
		{"editor reads secrets", &UserClaims{ID: mcpEditor}, http.StatusOK, true},
		{"admin reads secrets", &UserClaims{ID: mcpAdmin}, http.StatusOK, true},
		{"a forged admin snapshot does not help", &UserClaims{ID: mcpObserver, IsAdmin: true, CanEditDeployments: true}, http.StatusForbidden, false},
	}
	for _, tc := range tests {
		tc := tc
		params := map[string]string{"id": fmt.Sprint(stack.ID), "rev": "1"}
		t.Run("list/"+tc.name, func(t *testing.T) {
			code, body := safetyREST(t, handleGETStackRevisions(), http.MethodGet, "/x", "", tc.claims, params)
			assert.Equal(t, tc.wantStatus, code)
			assert.NotContains(t, string(body), "abc123")
		})
		t.Run("detail/"+tc.name, func(t *testing.T) {
			code, body := safetyREST(t, handleGETStackRevision(), http.MethodGet, "/x", "", tc.claims, params)
			assert.Equal(t, tc.wantStatus, code)
			if tc.wantStatus == http.StatusOK {
				assert.Equal(t, tc.wantEnv, strings.Contains(string(body), "abc123"))
			} else {
				assert.NotContains(t, string(body), "abc123")
			}
		})
	}
}

func TestStackRevisions_HostileIdentifiers(t *testing.T) {
	revisionTestEnv(t)
	a := createStackAs(t, mcpAdmin, "a", "a1\n", "")
	require.Equal(t, http.StatusOK, saveStackAs(t, mcpAdmin, a.ID, "a2\n", "", ""))
	require.Equal(t, http.StatusOK, saveStackAs(t, mcpAdmin, a.ID, "a3\n", "", ""))
	b := createStackAs(t, mcpAdmin, "b", "b1\n", "")
	admin := &UserClaims{ID: mcpAdmin}

	hostile := []string{"abc", "0", "-1", "1 OR 1=1", "1;DROP TABLE stacks", "99999999999999999999", "../etc/passwd", "1.5", " 1", "%00", "٣"}
	for _, id := range hostile {
		id := id
		t.Run("stack id "+id, func(t *testing.T) {
			for _, h := range []struct {
				name string
				fn   func() (int, []byte)
			}{
				{"list", func() (int, []byte) {
					return safetyREST(t, handleGETStackRevisions(), http.MethodGet, "/x", "", admin, map[string]string{"id": id})
				}},
				{"detail", func() (int, []byte) {
					return safetyREST(t, handleGETStackRevision(), http.MethodGet, "/x", "", admin, map[string]string{"id": id, "rev": "1"})
				}},
				{"rollback", func() (int, []byte) {
					return safetyREST(t, handlePOSTStackRollback(nil), http.MethodPost, "/x", `{}`, admin, map[string]string{"id": id, "rev": "1"})
				}},
			} {
				code, _ := h.fn()
				assert.Equal(t, http.StatusNotFound, code, h.name)
			}
		})
		t.Run("revision "+id, func(t *testing.T) {
			code, _ := safetyREST(t, handleGETStackRevision(), http.MethodGet, "/x", "", admin, map[string]string{"id": fmt.Sprint(a.ID), "rev": id})
			assert.Equal(t, http.StatusNotFound, code)
			code, _ = safetyREST(t, handlePOSTStackRollback(nil), http.MethodPost, "/x", `{}`, admin, map[string]string{"id": fmt.Sprint(a.ID), "rev": id})
			assert.Equal(t, http.StatusNotFound, code)
		})
	}

	// Revision 3 exists for stack a only: it must not be reachable through stack b.
	code, _ := safetyREST(t, handleGETStackRevision(), http.MethodGet, "/x", "", admin, map[string]string{"id": fmt.Sprint(b.ID), "rev": "3"})
	assert.Equal(t, http.StatusNotFound, code)
	code, _ = safetyREST(t, handlePOSTStackRollback(nil), http.MethodPost, "/x", `{}`, admin, map[string]string{"id": fmt.Sprint(b.ID), "rev": "3"})
	assert.Equal(t, http.StatusNotFound, code)
	var stackB db.Stack
	require.NoError(t, db.GormDB.First(&stackB, b.ID).Error)
	assert.Equal(t, "b1\n", stackB.ComposeContent, "a cross-stack rollback must not touch the stack")

	code, _ = safetyREST(t, handleGETStackRevision(), http.MethodGet, "/x?against=garbage", "", admin, map[string]string{"id": fmt.Sprint(a.ID), "rev": "2"})
	assert.Equal(t, http.StatusBadRequest, code)
}

func TestStackRevisions_DetailCarriesDiffs(t *testing.T) {
	revisionTestEnv(t)
	stack := createStackAs(t, mcpAdmin, "web", "services:\n  web:\n    image: nginx:1.24\n    ports:\n      - 80:80\n", "A=1\n")
	require.Equal(t, http.StatusOK, saveStackAs(t, mcpAdmin, stack.ID, "services:\n  web:\n    image: nginx:1.25\n    ports:\n      - 80:80\n", "A=1\nB=2\n", ""))
	require.Equal(t, http.StatusOK, saveStackAs(t, mcpAdmin, stack.ID, "services:\n  web:\n    image: nginx:1.26\n    ports:\n      - 80:80\n", "A=1\nB=2\n", ""))

	get := func(rev, query string) stackRevisionDetail {
		code, body := safetyREST(t, handleGETStackRevision(), http.MethodGet, "/x"+query, "", &UserClaims{ID: mcpAdmin},
			map[string]string{"id": fmt.Sprint(stack.ID), "rev": rev})
		require.Equal(t, http.StatusOK, code, string(body))
		var d stackRevisionDetail
		require.NoError(t, json.Unmarshal(body, &d))
		return d
	}

	d := get("2", "")
	assert.Equal(t, "previous", d.Against)
	require.NotNil(t, d.AgainstRevision)
	assert.Equal(t, 1, *d.AgainstRevision)
	assert.Equal(t, 1, d.ComposeDiff.Added)
	assert.Equal(t, 1, d.ComposeDiff.Removed)
	require.NotNil(t, d.EnvDiff)
	assert.Equal(t, 1, d.EnvDiff.Added)
	assert.Contains(t, d.ComposeContent, "nginx:1.25")

	d = get("1", "")
	assert.Equal(t, "none", d.Against, "the first revision has nothing before it")
	assert.Nil(t, d.AgainstRevision)
	assert.Equal(t, 5, d.ComposeDiff.Added)

	d = get("1", "?against=current")
	assert.Equal(t, "current", d.Against)
	assert.Equal(t, 1, d.ComposeDiff.Added, "rolling back to 1 would bring nginx:1.24 back ...")
	assert.Equal(t, 1, d.ComposeDiff.Removed, "... and drop nginx:1.26")
	assert.Equal(t, 0, d.EnvDiff.Added)
	assert.Equal(t, 1, d.EnvDiff.Removed, "... and remove B=2")
	assert.True(t, get("3", "").Current)
	assert.False(t, get("2", "").Current)
}

func TestStackRollback(t *testing.T) {
	revisionTestEnv(t)
	fakeDockerOnPath(t, 0, "Container web-1  Started\n")
	v1 := "services:\n  web:\n    image: nginx:1.24\n"
	stack := createStackAs(t, mcpAdmin, "web", v1, "PORT=80\n")
	require.Equal(t, http.StatusOK, saveStackAs(t, mcpEditor, stack.ID, "services:\n  web:\n    image: nginx:1.25\n", "PORT=80\n", ""))
	require.Equal(t, http.StatusOK, saveStackAs(t, mcpEditor, stack.ID, "services:\n  web:\n    image: nginx:broken\n", "PORT=8080\n", ""))

	rollback := func(claims *UserClaims, rev, body string) (int, []byte) {
		return safetyREST(t, handlePOSTStackRollback(nil), http.MethodPost, "/x", body, claims,
			map[string]string{"id": fmt.Sprint(stack.ID), "rev": rev})
	}
	currentStack := func() db.Stack {
		var s db.Stack
		require.NoError(t, db.GormDB.First(&s, stack.ID).Error)
		return s
	}

	t.Run("who may roll back", func(t *testing.T) {
		for name, claims := range map[string]*UserClaims{
			"anonymous": nil, "observer": {ID: mcpObserver}, "starter": {ID: mcpStarter}, "deployer without edit": {ID: mcpDeployer},
			"deactivated": {ID: mcpDeactivated}, "unknown": {ID: mcpUnknown}, "forged admin": {ID: mcpObserver, IsAdmin: true},
		} {
			code, _ := rollback(claims, "1", `{}`)
			want := http.StatusForbidden
			if claims == nil {
				want = http.StatusUnauthorized
			}
			assert.Equal(t, want, code, name)
		}
		assert.Equal(t, 3, listRevisionsAs(t, mcpAdmin, stack.ID).CurrentRevision, "denied requests change nothing")
		assert.Contains(t, currentStack().ComposeContent, "nginx:broken")
	})

	t.Run("rollback creates a new revision with the old content", func(t *testing.T) {
		code, body := rollback(&UserClaims{ID: mcpEditor}, "1", `{"note":"the 1.25 upgrade broke login"}`)
		require.Equal(t, http.StatusOK, code, string(body))
		var resp struct {
			Unchanged bool              `json:"unchanged"`
			Revision  stackRevisionView `json:"revision"`
			Stack     db.Stack          `json:"stack"`
		}
		require.NoError(t, json.Unmarshal(body, &resp))
		assert.False(t, resp.Unchanged)
		assert.Equal(t, 4, resp.Revision.Revision, "history is never rewritten")
		assert.Equal(t, RevisionSourceRollback, resp.Revision.Source)
		assert.Equal(t, "Rolled back to revision 1: the 1.25 upgrade broke login", resp.Revision.Note)
		assert.Equal(t, "editor", resp.Revision.ActorName)
		assert.Equal(t, v1, resp.Stack.ComposeContent)

		s := currentStack()
		assert.Equal(t, v1, s.ComposeContent)
		assert.Equal(t, "PORT=80\n", s.EnvContent)
		assert.Equal(t, []int{4, 3, 2, 1}, revisionNumbers(listRevisionsAs(t, mcpAdmin, stack.ID)))

		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ?", "STACK_ROLLBACK").Order("id desc").First(&audit).Error)
		assert.Equal(t, "editor", audit.Username)
		assert.Equal(t, "Stack:web", audit.Resource)
		assert.Contains(t, audit.Message, "revision 1")
	})

	t.Run("a replayed rollback is a no-op", func(t *testing.T) {
		code, body := rollback(&UserClaims{ID: mcpEditor}, "1", `{}`)
		require.Equal(t, http.StatusOK, code)
		assert.Contains(t, string(body), `"unchanged":true`)
		assert.Equal(t, 4, listRevisionsAs(t, mcpAdmin, stack.ID).CurrentRevision)
	})

	t.Run("deploying needs the deploy permission before anything changes", func(t *testing.T) {
		code, _ := rollback(&UserClaims{ID: mcpEditor}, "2", `{"deploy":true}`)
		assert.Equal(t, http.StatusForbidden, code)
		assert.Equal(t, 4, listRevisionsAs(t, mcpAdmin, stack.ID).CurrentRevision)
		assert.Equal(t, v1, currentStack().ComposeContent)
	})

	t.Run("rollback with deploy runs the audited stack.deploy operation", func(t *testing.T) {
		code, body := rollback(&UserClaims{ID: mcpAdmin}, "2", `{"deploy":true}`)
		require.Equal(t, http.StatusOK, code, string(body))
		var resp struct {
			Revision stackRevisionView `json:"revision"`
			Deploy   *RunReport        `json:"deploy"`
		}
		require.NoError(t, json.Unmarshal(body, &resp))
		assert.Equal(t, 5, resp.Revision.Revision)
		require.NotNil(t, resp.Deploy)
		assert.Equal(t, RunSucceeded, resp.Deploy.Run.Status)
		assert.Equal(t, "stack.deploy", resp.Deploy.Run.OpID)
		assert.Equal(t, "admin", resp.Deploy.Run.ActorName)

		l := listRevisionsAs(t, mcpAdmin, stack.ID)
		assert.Equal(t, 5, l.RunningRevision, "the rolled-back revision is now the running one")
		assert.Equal(t, []int{5, 4, 3, 2, 1}, revisionNumbers(l))
	})

	t.Run("a failed deploy still leaves the rollback in place and says so", func(t *testing.T) {
		fakeDockerOnPath(t, 1, "Error response from daemon: boom\n")
		code, body := rollback(&UserClaims{ID: mcpAdmin}, "3", `{"deploy":true}`)
		assert.Equal(t, http.StatusInternalServerError, code)
		var resp struct {
			Revision stackRevisionView `json:"revision"`
			Deploy   *RunReport        `json:"deploy"`
		}
		require.NoError(t, json.Unmarshal(body, &resp))
		assert.Equal(t, 6, resp.Revision.Revision)
		require.NotNil(t, resp.Deploy)
		assert.Equal(t, RunFailed, resp.Deploy.Run.Status)
		assert.Equal(t, 5, listRevisionsAs(t, mcpAdmin, stack.ID).RunningRevision)
		assert.Contains(t, currentStack().ComposeContent, "nginx:broken")
	})

	t.Run("malformed bodies are rejected", func(t *testing.T) {
		code, _ := rollback(&UserClaims{ID: mcpAdmin}, "1", `{"deploy": "yes please"`)
		assert.Equal(t, http.StatusBadRequest, code)
	})

	t.Run("notes are clamped", func(t *testing.T) {
		code, body := rollback(&UserClaims{ID: mcpAdmin}, "2", safetyMustJSON(t, map[string]string{"note": strings.Repeat("n", 5000)}))
		require.Equal(t, http.StatusOK, code, string(body))
		var rev StackRevision
		require.NoError(t, db.GormDB.Where("stack_id = ?", stack.ID).Order("revision desc").First(&rev).Error)
		assert.LessOrEqual(t, len([]rune(rev.Note)), len("Rolled back to revision 2: ")+maxRevisionNoteLen)
	})
}

func TestStackRevisions_RecordingFailuresNeverFailTheRequest(t *testing.T) {
	revisionTestEnv(t)
	fakeDockerOnPath(t, 0, "ok\n")
	stack := createStackAs(t, mcpAdmin, "web", "services: {}\n", "")
	require.NoError(t, db.GormDB.Migrator().DropTable(&StackRevision{}))

	assert.Equal(t, http.StatusOK, saveStackAs(t, mcpEditor, stack.ID, "services:\n  a:\n    image: x\n", "", ""), "saving must still work")
	code, _ := deployStackREST(t, mcpAdmin, stack.ID)
	assert.Equal(t, http.StatusOK, code, "deploying must still work")
	created := createStackAs(t, mcpAdmin, "second", "services: {}\n", "")
	assert.NotZero(t, created.ID, "creating must still work")
}

func TestStackRevisions_OversizedContentIsNotRecorded(t *testing.T) {
	revisionTestEnv(t)
	stack := createStackAs(t, mcpAdmin, "big", "services: {}\n", "")
	huge := "# " + strings.Repeat("x", maxRevisionContentBytes) + "\n"
	require.Equal(t, http.StatusOK, saveStackAs(t, mcpAdmin, stack.ID, huge, "", ""), "the save itself is not refused")
	assert.Equal(t, []int{1}, revisionNumbers(listRevisionsAs(t, mcpAdmin, stack.ID)))
}

func TestStackRevisions_DeletedWithTheirStack(t *testing.T) {
	revisionTestEnv(t)
	a := createStackAs(t, mcpAdmin, "a", "a1\n", "")
	b := createStackAs(t, mcpAdmin, "b", "b1\n", "")
	require.Equal(t, http.StatusOK, saveStackAs(t, mcpAdmin, a.ID, "a2\n", "", ""))

	code, body := safetyREST(t, handleDELETEStack(nil), http.MethodDelete, "/x", "", jwtClaimsFor(t, mcpAdmin), map[string]string{"id": fmt.Sprint(a.ID)})
	require.Equal(t, http.StatusOK, code, string(body))

	var n int64
	db.GormDB.Model(&StackRevision{}).Where("stack_id = ?", a.ID).Count(&n)
	assert.Zero(t, n)
	db.GormDB.Model(&StackRevision{}).Where("stack_id = ?", b.ID).Count(&n)
	assert.Equal(t, int64(1), n, "other stacks keep their history")
}

func TestStackRevisions_MCPDeployMarksTheRunningRevision(t *testing.T) {
	revisionTestEnv(t)
	fakeDockerOnPath(t, 0, "ok\n")
	stack := createStackAs(t, mcpAdmin, "web", "services: {}\n", "")

	res, err := mcpDeployStackHandler(nil)(mcpCtx(mcpAdmin), mockMCPRequestWithMap("deploy_stack", map[string]interface{}{"stack_name": "web"}))
	require.NoError(t, err)
	require.False(t, res.IsError, resultText(res))

	l := listRevisionsAs(t, mcpAdmin, stack.ID)
	assert.Equal(t, 1, l.RunningRevision)
	assert.Len(t, l.Revisions, 1)
}
