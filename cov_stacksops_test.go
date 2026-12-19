package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func covStacksCreate(t *testing.T, env *covPlatEnv, who, name string) db.Stack {
	t.Helper()
	rec := env.do(who, "POST", "/api/stacks", fmt.Sprintf(`{"name":%q,"compose_content":"services: {}\n","env_content":"K=v"}`, name))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var s db.Stack
	require.NoError(t, db.GormDB.Where("name = ?", strings.ToLower(name)).First(&s).Error)
	return s
}

func covStacksStatus(t *testing.T, id uint) string {
	t.Helper()
	var s db.Stack
	require.NoError(t, db.GormDB.First(&s, id).Error)
	return s.Status
}

func TestCovStacks_CreateUpdateAndData(t *testing.T) {
	env := covStacksEnv(t, covStacksDocker())

	t.Run("create: normalised name, default compose, revision recorded, audited, then listed", func(t *testing.T) {
		rec := env.do("deployer", "POST", "/api/stacks", `{"name":"  My_Stack-1 "}`)
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, "my_stack-1", body["name"])
		assert.Equal(t, "stopped", body["status"])
		assert.Equal(t, "version: '3.8'\nservices:\n", body["compose_content"])
		id := uint(body["id"].(float64))

		var revs []StackRevision
		require.NoError(t, db.GormDB.Where("stack_id = ?", id).Find(&revs).Error)
		require.Len(t, revs, 1)
		assert.Equal(t, RevisionSourceCreate, revs[0].Source)
		assert.Equal(t, env.users["deployer"].Username, revs[0].ActorName)

		var audit db.AuditLog
		require.NoError(t, db.GormDB.Where("action = ? AND resource = ?", "CREATE", "Stack:my_stack-1").First(&audit).Error)
		assert.Equal(t, env.users["deployer"].Username, audit.Username)

		listed := identityList(t, env.do("admin", "GET", "/api/stacks", "").Body.String())
		require.Len(t, listed, 1)
		assert.Equal(t, "my_stack-1", listed[0]["name"])
	})

	t.Run("create: names are unique case-insensitively", func(t *testing.T) {
		rec := env.do("admin", "POST", "/api/stacks", `{"name":"MY_STACK-1"}`)
		assert.Equal(t, http.StatusConflict, rec.Code)
		assert.Contains(t, rec.Body.String(), "already exists")
		var n int64
		db.GormDB.Model(&db.Stack{}).Count(&n)
		assert.EqualValues(t, 1, n)
	})

	for _, name := range []string{"a", "0day", "web-1", "x_y", strings.Repeat("a", 64)} {
		t.Run("create: valid name "+name, func(t *testing.T) {
			assert.Equal(t, http.StatusCreated, env.do("admin", "POST", "/api/stacks", fmt.Sprintf(`{"name":%q}`, name)).Code)
		})
	}
	for _, tc := range []struct {
		name, who, body string
		want            int
		contains        string
	}{
		{"unauthenticated", "", `{"name":"x"}`, http.StatusUnauthorized, ""},
		{"deactivated", "ghost", `{"name":"x"}`, http.StatusForbidden, "deactivated"},
		{"viewer without create permission", "starter", `{"name":"x"}`, http.StatusForbidden, "Permission denied"},
		{"editor may not create", "editor", `{"name":"x"}`, http.StatusForbidden, "Permission denied"},
		{"malformed JSON", "admin", `{"name":`, http.StatusBadRequest, "Invalid payload"},
		{"missing name", "admin", `{}`, http.StatusBadRequest, "Stack name must be"},
		{"blank name", "admin", `{"name":"   "}`, http.StatusBadRequest, "Stack name must be"},
		{"leading dash", "admin", `{"name":"-x"}`, http.StatusBadRequest, "Stack name must be"},
		{"leading underscore", "admin", `{"name":"_x"}`, http.StatusBadRequest, "Stack name must be"},
		{"space inside", "admin", `{"name":"a b"}`, http.StatusBadRequest, "Stack name must be"},
		{"dot inside", "admin", `{"name":"a.b"}`, http.StatusBadRequest, "Stack name must be"},
		{"path traversal", "admin", `{"name":"../etc"}`, http.StatusBadRequest, "Stack name must be"},
		{"too long", "admin", `{"name":"` + strings.Repeat("a", 65) + `"}`, http.StatusBadRequest, "Stack name must be"},
		{"non-ascii", "admin", `{"name":"café"}`, http.StatusBadRequest, "Stack name must be"},
		{"body over the size limit", "admin", `{"name":"big","compose_content":"` + strings.Repeat("a", 5<<20) + `"}`, http.StatusRequestEntityTooLarge, "too large"},
	} {
		t.Run("create negative: "+tc.name, func(t *testing.T) {
			var before int64
			db.GormDB.Model(&db.Stack{}).Count(&before)
			rec := env.do(tc.who, "POST", "/api/stacks", tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.contains)
			var after int64
			db.GormDB.Model(&db.Stack{}).Count(&after)
			assert.Equal(t, before, after, "a refused request creates nothing")
		})
	}

	t.Run("update: replaces content, records a revision, visible on the next GET", func(t *testing.T) {
		stack := covStacksCreate(t, env, "admin", "editme")
		url := fmt.Sprintf("/api/stacks/%d", stack.ID)
		rec := env.do("editor", "PUT", url, `{"compose_content":"services:\n  web:\n    image: nginx\n","env_content":"A=1","note":"first edit"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, covPlatJSON(t, rec)["compose_content"], "image: nginx")

		got := covPlatJSON(t, env.do("admin", "GET", url, ""))
		assert.Contains(t, got["compose_content"], "image: nginx")
		assert.Equal(t, "A=1", got["env_content"])

		var rev StackRevision
		require.NoError(t, db.GormDB.Where("stack_id = ? AND source = ?", stack.ID, RevisionSourceSave).First(&rev).Error)
		assert.Equal(t, "first edit", rev.Note)
		assert.Equal(t, env.users["editor"].Username, rev.ActorName)
		assert.Equal(t, int64(1), covPlatAuditCount(t, "UPDATE"))

		// An omitted env_content is a replace with empty: the stack's .env is cleared.
		require.Equal(t, http.StatusOK, env.do("admin", "PUT", url, `{"compose_content":"services: {}\n"}`).Code)
		assert.Empty(t, covPlatJSON(t, env.do("admin", "GET", url, ""))["env_content"])
	})

	t.Run("update: negative", func(t *testing.T) {
		stack := covStacksCreate(t, env, "admin", "guarded")
		url := fmt.Sprintf("/api/stacks/%d", stack.ID)
		for _, tc := range []struct {
			name, who, url, body string
			want                 int
			contains             string
		}{
			{"unauthenticated", "", url, `{"compose_content":"x"}`, http.StatusUnauthorized, ""},
			{"deactivated", "ghost", url, `{"compose_content":"x"}`, http.StatusForbidden, "deactivated"},
			{"deployer may not edit", "deployer", url, `{"compose_content":"x"}`, http.StatusForbidden, "Permission denied"},
			{"starter may not edit", "starter", url, `{"compose_content":"x"}`, http.StatusForbidden, "Permission denied"},
			{"bad id", "admin", "/api/stacks/abc", `{"compose_content":"x"}`, http.StatusNotFound, "Stack not found"},
			{"zero id", "admin", "/api/stacks/0", `{"compose_content":"x"}`, http.StatusNotFound, "Stack not found"},
			{"unknown id", "admin", "/api/stacks/987654", `{"compose_content":"x"}`, http.StatusNotFound, "Stack not found"},
			{"malformed JSON", "admin", url, `{"compose_content":`, http.StatusBadRequest, "Invalid payload"},
			{"missing compose", "admin", url, `{"env_content":"A=1"}`, http.StatusBadRequest, "compose_content is required"},
			{"blank compose", "admin", url, `{"compose_content":"  \n "}`, http.StatusBadRequest, "compose_content is required"},
			{"over the body limit", "admin", url, `{"compose_content":"` + strings.Repeat("a", 5<<20) + `"}`, http.StatusRequestEntityTooLarge, "too large"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := env.do(tc.who, "PUT", tc.url, tc.body)
				assert.Equal(t, tc.want, rec.Code, rec.Body.String())
				assert.Contains(t, rec.Body.String(), tc.contains)
				var s db.Stack
				require.NoError(t, db.GormDB.First(&s, stack.ID).Error)
				assert.Equal(t, "services: {}\n", s.ComposeContent, "a refused edit changes nothing")
				assert.Equal(t, "K=v", s.EnvContent)
			})
		}
	})

	t.Run("docker unavailable: the list falls back to the stored status", func(t *testing.T) {
		down := &covPlatDocker{routes: []covPlatRoute{{http.MethodGet, "/containers/json", 500, `{"message":"down"}`}}}
		downEnv := covStacksEnv(t, down)
		s := covStacksSeed(t, "kept", 0)
		require.NoError(t, db.GormDB.Model(&s).Update("status", "running").Error)
		list := identityList(t, downEnv.do("admin", "GET", "/api/stacks", "").Body.String())
		require.Len(t, list, 1)
		assert.Equal(t, "running", list[0]["status"], "unknown live state must not be reported as stopped")
		assert.Equal(t, "running", covPlatJSON(t, downEnv.do("admin", "GET", fmt.Sprintf("/api/stacks/%d", s.ID), ""))["status"])
	})
}

func TestCovStacks_Lifecycle(t *testing.T) {
	env := covStacksEnv(t, covStacksDocker())
	covStacksFlags(t, true, true, true, true)
	runner := covStacksInstall(t)
	web := covStacksCreate(t, env, "admin", "web-app")
	other := covStacksCreate(t, env, "admin", "other")
	post := func(who string, s db.Stack, op, query string) *httptest.ResponseRecorder {
		return env.do(who, "POST", fmt.Sprintf("/api/stacks/%d/%s%s", s.ID, op, query), "")
	}
	last := func() covStacksRun { return runner.calls[len(runner.calls)-1] }

	t.Run("deploy: runs up, marks the stack running, audits, records the deploy", func(t *testing.T) {
		runner.out = "Container web-app Started\n"
		rec := post("deployer", web, "deploy", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, "Stack deployed successfully", body["message"])
		assert.Equal(t, "Container web-app Started\n", body["output"])
		assert.Equal(t, "web-app", last().Project)
		assert.Equal(t, []string{"up", "-d", "--remove-orphans"}, last().Args)
		assert.Equal(t, "K=v", last().Env)
		assert.Equal(t, "running", covStacksStatus(t, web.ID))
		assert.Equal(t, int64(1), covPlatAuditCount(t, "DEPLOY"))
		var deployed int64
		db.GormDB.Model(&StackRevision{}).Where("stack_id = ? AND deployed = ?", web.ID, true).Count(&deployed)
		assert.EqualValues(t, 1, deployed)
	})

	t.Run("deploy: approval ids from the query or the body never break the request", func(t *testing.T) {
		assert.Equal(t, http.StatusOK, post("admin", web, "deploy", "?approval_id=7").Code)
		assert.Equal(t, http.StatusOK, post("admin", web, "deploy", "?approval_id=abc").Code)
		rec := env.do("admin", "POST", fmt.Sprintf("/api/stacks/%d/deploy", web.ID), `{"approval_id":9}`)
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		rec = env.do("admin", "POST", fmt.Sprintf("/api/stacks/%d/deploy", web.ID), `{"approval_id":`)
		assert.Equal(t, http.StatusOK, rec.Code, "an unreadable body is ignored")
	})

	t.Run("deploy: compose failure marks the stack failed and returns the output", func(t *testing.T) {
		runner.out, runner.err = "Error response from daemon: port is already allocated\n", fmt.Errorf("exit status 1")
		defer func() { runner.out, runner.err = "ok\n", nil }()
		rec := post("admin", other, "deploy", "")
		require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, "Failed to deploy stack", body["error"])
		assert.Contains(t, body["output"], "port is already allocated")
		assert.Equal(t, "failed", covStacksStatus(t, other.ID))
		assert.Equal(t, int64(1), covPlatAuditCount(t, "DEPLOY_FAILED"))
	})

	t.Run("stop and restart and down", func(t *testing.T) {
		rec := post("stopper", web, "stop", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, []string{"stop"}, last().Args)
		assert.Equal(t, "stopped", covStacksStatus(t, web.ID))
		assert.Contains(t, covPlatJSON(t, rec)["message"], "Stack stopped")

		rec = post("restarter", web, "restart", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, []string{"restart"}, last().Args)
		assert.Equal(t, "running", covStacksStatus(t, web.ID))

		rec = post("stackdel", web, "down", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, []string{"down"}, last().Args)
		assert.Equal(t, "stopped", covStacksStatus(t, web.ID))
		for _, a := range []string{"STOP", "RESTART", "DOWN"} {
			assert.Equal(t, int64(1), covPlatAuditCount(t, a), a)
		}
	})

	t.Run("down: approval ids from the query or the body are accepted and ignored when unneeded", func(t *testing.T) {
		assert.Equal(t, http.StatusOK, post("stackdel", web, "down", "?approval_id=3").Code)
		assert.Equal(t, http.StatusOK, post("stackdel", web, "down", "?approval_id=nope").Code)
		rec := env.do("stackdel", "POST", fmt.Sprintf("/api/stacks/%d/down", web.ID), `{"approval_id":4}`)
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})

	t.Run("stop, restart and down report compose failures without changing the status", func(t *testing.T) {
		require.NoError(t, db.GormDB.Model(&db.Stack{}).Where("id = ?", web.ID).Update("status", "running").Error)
		runner.out, runner.err = "boom\n", fmt.Errorf("exit status 1")
		defer func() { runner.out, runner.err = "ok\n", nil }()
		for op, msg := range map[string]string{"stop": "Failed to stop stack", "restart": "Failed to restart stack", "down": "Failed to take down stack"} {
			rec := post("admin", web, op, "")
			assert.Equal(t, http.StatusInternalServerError, rec.Code, op)
			body := covPlatJSON(t, rec)
			assert.Equal(t, msg, body["error"])
			assert.Equal(t, "boom\n", body["output"])
		}
		assert.Equal(t, "running", covStacksStatus(t, web.ID))
	})

	t.Run("permissions per operation", func(t *testing.T) {
		before := len(runner.calls)
		for _, tc := range []struct {
			who, op string
			want    int
		}{
			{"", "deploy", 401}, {"", "stop", 401}, {"", "restart", 401}, {"", "down", 401},
			{"ghost", "deploy", 403}, {"ghost", "stop", 403},
			{"plain", "deploy", 403}, {"plain", "stop", 403}, {"plain", "restart", 403}, {"plain", "down", 403},
			{"starter", "deploy", 403}, {"starter", "stop", 403},
			{"stopper", "deploy", 403}, {"stopper", "restart", 403}, {"stopper", "down", 403},
			{"restarter", "stop", 403}, {"restarter", "down", 403},
			{"deployer", "stop", 403}, {"deployer", "down", 403},
			{"editor", "deploy", 403}, {"editor", "down", 403},
			{"stackdel", "deploy", 403}, {"stackdel", "stop", 403},
		} {
			rec := post(tc.who, web, tc.op, "")
			assert.Equal(t, tc.want, rec.Code, tc.who+" "+tc.op+": "+rec.Body.String())
		}
		assert.Len(t, runner.calls, before, "no refused request reaches compose")
	})

	t.Run("host switches: ALLOW_* gate non-admins, deploy gates everyone", func(t *testing.T) {
		covStacksFlags(t, false, false, false, false)
		before := len(runner.calls)
		for op, user := range map[string]string{"stop": "stopper", "restart": "restarter", "down": "stackdel"} {
			rec := post(user, web, op, "")
			assert.Equal(t, http.StatusForbidden, rec.Code, op)
			assert.Contains(t, rec.Body.String(), "Host server disabled ALLOW_", op)
			assert.Equal(t, http.StatusOK, post("admin", web, op, "").Code, "administrators bypass the host switch for "+op)
		}
		runner.calls = runner.calls[:before+3]
		rec := post("deployer", web, "deploy", "")
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, rec.Body.String(), "ALLOW_START")
		rec = post("admin", web, "deploy", "")
		assert.Equal(t, http.StatusForbidden, rec.Code, "deploying obeys ALLOW_START even for administrators")
	})

	t.Run("pattern-restricted users act only on stacks they may see", func(t *testing.T) {
		for _, op := range []string{"stop", "restart", "down"} {
			rec := post("webdel", other, op, "")
			assert.Equal(t, http.StatusForbidden, rec.Code, op)
			assert.Contains(t, rec.Body.String(), "Access denied to this stack")
			assert.Equal(t, http.StatusOK, post("webdel", web, op, "").Code, op)
		}
		rec := env.do("webdel", "DELETE", fmt.Sprintf("/api/stacks/%d", other.ID), "")
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, rec.Body.String(), "Access denied to this stack")
	})

	t.Run("unknown or malformed ids", func(t *testing.T) {
		before := len(runner.calls)
		for _, op := range []string{"deploy", "stop", "restart", "down"} {
			for _, id := range []string{"abc", "0", "-1", "424242"} {
				rec := env.do("admin", "POST", "/api/stacks/"+id+"/"+op, "")
				assert.Equal(t, http.StatusNotFound, rec.Code, op+" "+id)
				assert.Contains(t, rec.Body.String(), "Stack not found")
			}
		}
		assert.Len(t, runner.calls, before)
	})
}

func TestCovStacks_Delete(t *testing.T) {
	env := covStacksEnv(t, covStacksDocker())
	covStacksFlags(t, true, true, true, false)
	runner := covStacksInstall(t)
	del := func(who string, s db.Stack, query string) *httptest.ResponseRecorder {
		return env.do(who, "DELETE", fmt.Sprintf("/api/stacks/%d%s", s.ID, query), "")
	}

	t.Run("delete removes the stack, its revisions, and files it in the recycle bin", func(t *testing.T) {
		s := covStacksCreate(t, env, "admin", "doomed")
		rec := del("stackdel", s, "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "Stack deleted successfully")
		var n int64
		db.GormDB.Model(&db.Stack{}).Where("id = ?", s.ID).Count(&n)
		assert.EqualValues(t, 0, n)
		db.GormDB.Model(&StackRevision{}).Where("stack_id = ?", s.ID).Count(&n)
		assert.EqualValues(t, 0, n, "revisions go with the stack")
		db.GormDB.Model(&RecycleBinEntry{}).Where("name = ? AND kind = ?", "doomed", BinKindStack).Count(&n)
		assert.EqualValues(t, 1, n, "the definition can be restored from the bin")
		assert.Empty(t, runner.calls, "no compose call without down=true")
		assert.Equal(t, int64(1), covPlatAuditCount(t, "DELETE"))

		assert.Equal(t, http.StatusNotFound, del("admin", s, "").Code, "already gone")
		assert.Equal(t, http.StatusNotFound, env.do("admin", "GET", fmt.Sprintf("/api/stacks/%d", s.ID), "").Code)
		assert.NotContains(t, env.do("admin", "GET", "/api/stacks", "").Body.String(), "doomed")
	})

	t.Run("down=true brings the stack down first; non-admins need the host ALLOW_DELETE switch", func(t *testing.T) {
		s := covStacksCreate(t, env, "admin", "downfirst")
		rec := del("stackdel", s, "?down=true")
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, rec.Body.String(), "ALLOW_DELETE")
		assert.Empty(t, runner.calls)
		var n int64
		db.GormDB.Model(&db.Stack{}).Where("id = ?", s.ID).Count(&n)
		assert.EqualValues(t, 1, n)

		rec = del("admin", s, "?down=true")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Len(t, runner.calls, 1)
		assert.Equal(t, []string{"down", "--volumes"}, runner.calls[0].Args)

		CanDelete = true
		s2 := covStacksCreate(t, env, "admin", "downagain")
		require.Equal(t, http.StatusOK, del("stackdel", s2, "?down=true").Code)
		CanDelete = false
	})

	t.Run("a failing down keeps the stack and returns the compose output", func(t *testing.T) {
		s := covStacksCreate(t, env, "admin", "stuck")
		runner.out, runner.err = "volume in use\n", fmt.Errorf("exit status 1")
		defer func() { runner.out, runner.err = "ok\n", nil }()
		rec := del("admin", s, "?down=true")
		require.Equal(t, http.StatusInternalServerError, rec.Code)
		body := covPlatJSON(t, rec)
		assert.Equal(t, "volume in use\n", body["output"])
		assert.Equal(t, int64(1), covPlatAuditCount(t, "DELETE_FAILED"))
		var n int64
		db.GormDB.Model(&db.Stack{}).Where("id = ?", s.ID).Count(&n)
		assert.EqualValues(t, 1, n)
	})

	t.Run("negative", func(t *testing.T) {
		s := covStacksCreate(t, env, "admin", "protected")
		for _, tc := range []struct {
			who  string
			want int
		}{{"", 401}, {"ghost", 403}, {"plain", 403}, {"starter", 403}, {"deployer", 403}, {"editor", 403}, {"stopper", 403}} {
			assert.Equal(t, tc.want, del(tc.who, s, "").Code, tc.who)
		}
		for _, id := range []string{"abc", "0", "424242"} {
			assert.Equal(t, http.StatusNotFound, env.do("admin", "DELETE", "/api/stacks/"+id, "").Code, id)
		}
		var n int64
		db.GormDB.Model(&db.Stack{}).Where("id = ?", s.ID).Count(&n)
		assert.EqualValues(t, 1, n)
	})
}

func TestCovStacks_ValidateCompose(t *testing.T) {
	env := covStacksEnv(t, nil)
	validate := func(who, body string) *httptest.ResponseRecorder {
		return env.do(who, "POST", "/api/stacks/validate", body)
	}

	t.Run("valid", func(t *testing.T) {
		fakeDockerOnPath(t, 0, "")
		rec := validate("starter", `{"compose_content":"services:\n  web:\n    image: nginx\n"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, true, body["valid"])
		assert.Equal(t, "Docker Compose YAML is valid", body["message"])
	})

	t.Run("invalid: the compose error is returned", func(t *testing.T) {
		fakeDockerOnPath(t, 1, "services.web.image must be a string\n")
		rec := validate("admin", `{"compose_content":"services: nope"}`)
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		body := covPlatJSON(t, rec)
		assert.Equal(t, false, body["valid"])
		assert.Contains(t, body["error"], "services.web.image must be a string")
	})

	t.Run("invalid without any output falls back to the process error", func(t *testing.T) {
		fakeDockerOnPath(t, 3, "")
		rec := validate("admin", `{"compose_content":"x"}`)
		require.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, covPlatJSON(t, rec)["error"], "exit status 3")
	})

	t.Run("compose missing on the host is a 503, not a validation failure", func(t *testing.T) {
		empty := t.TempDir()
		t.Setenv("PATH", empty)
		if os.PathSeparator == '\\' {
			t.Setenv("PATHEXT", ".COM;.EXE;.BAT;.CMD")
		}
		rec := validate("admin", `{"compose_content":"services: {}\n"}`)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "Docker Compose is not available")
	})

	t.Run("negative", func(t *testing.T) {
		fakeDockerOnPath(t, 0, "")
		for _, tc := range []struct {
			name, who, body string
			want            int
			contains        string
		}{
			{"unauthenticated", "", `{"compose_content":"x"}`, http.StatusUnauthorized, ""},
			{"deactivated", "ghost", `{"compose_content":"x"}`, http.StatusForbidden, "deactivated"},
			{"no stack permissions", "plain", `{"compose_content":"x"}`, http.StatusForbidden, "Permission denied"},
			{"health user is not a stack user", "health", `{"compose_content":"x"}`, http.StatusForbidden, "Permission denied"},
			{"malformed JSON", "admin", `{"compose_content":`, http.StatusBadRequest, "Invalid payload"},
			{"over 512 KiB", "admin", `{"compose_content":"` + strings.Repeat("a", 512*1024+1) + `"}`, http.StatusBadRequest, "512 KiB"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := validate(tc.who, tc.body)
				assert.Equal(t, tc.want, rec.Code, rec.Body.String())
				assert.Contains(t, rec.Body.String(), tc.contains)
			})
		}
		assert.Equal(t, http.StatusOK, validate("admin", `{"compose_content":"`+strings.Repeat("a", 512*1024)+`"}`).Code, "exactly 512 KiB is accepted")
	})
}

func TestCovStacks_WorkspaceHelpers(t *testing.T) {
	dir := t.TempDir()
	assert.NoError(t, ensurePrivateDir(dir+"/a/b"))
	file := dir + "/plain-file"
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
	assert.Error(t, ensurePrivateDir(file), "a regular file is refused")

	target := dir + "/f.txt"
	require.NoError(t, writeFreshFile(target, []byte("one")))
	require.NoError(t, writeFreshFile(target, []byte("two")), "an existing file is replaced, not written through")
	data, _ := os.ReadFile(target)
	assert.Equal(t, "two", string(data))
	assert.Error(t, writeFreshFile(dir+"/missing-dir/f.txt", []byte("x")))
}
