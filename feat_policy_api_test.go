package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func policyCallREST(t *testing.T, handler echo.HandlerFunc, method, target, body string, userID int, params map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	_, c, rec := newJSONRequestG(method, target, body)
	if len(params) > 0 {
		names := make([]string, 0, len(params))
		vals := make([]string, 0, len(params))
		for k, v := range params {
			names = append(names, k)
			vals = append(vals, v)
		}
		c.SetParamNames(names...)
		c.SetParamValues(vals...)
	}
	if userID > 0 {
		// Deliberately pass over-privileged claims so tests prove handlers re-read live DB permissions.
		mockClaimsContext(c, &UserClaims{
			ID:                   userID,
			Username:             "caller",
			IsAdmin:              true,
			CanStart:             true,
			CanStop:              true,
			CanRestart:           true,
			CanDelete:            true,
			CanCreateDeployments: true,
			CanEditDeployments:   true,
			CanDeleteDeployments: true,
		})
	}
	require.NoError(t, handler(c))
	return rec
}

func policyAuditRows(t *testing.T, action string) []db.AuditLog {
	t.Helper()
	var rows []db.AuditLog
	require.NoError(t, db.GormDB.Where("action = ?", action).Order("id desc").Find(&rows).Error)
	return rows
}

func policyDecodeBody(t *testing.T, rec *httptest.ResponseRecorder, dst interface{}) {
	t.Helper()
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), dst), "body=%s", rec.Body.String())
}

func TestPolicyBypassAttemptsAcrossAllEntrypoints(t *testing.T) {
	t.Run("REST container create blocks policy violations and emits POLICY_DENY audit", func(t *testing.T) {
		policyTestEnv(t)
		md, cli := newMCPDocker(t)

		rec := policyCallREST(t, handlePOSTContainersCreate(cli), http.MethodPost, "/api/containers/create",
			`{"name":"web-bad","image":"nginx:1.25","network":"host","volumes":["/var/run/docker.sock:/sock"]}`,
			mcpDeployer, nil)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, rec.Body.String(), "Policy blocked")
		assert.Zero(t, md.created, "Docker ContainerCreate must never be called on policy deny")
		assert.NotEmpty(t, policyAuditRows(t, "POLICY_DENY"))

		// Compliant container with missing memory warns (POLICY_WARN) and succeeds.
		okRec := policyCallREST(t, handlePOSTContainersCreate(cli), http.MethodPost, "/api/containers/create",
			`{"name":"web-ok","image":"nginx:1.25","network":"bridge"}`,
			mcpDeployer, nil)
		assert.Equal(t, http.StatusCreated, okRec.Code, okRec.Body.String())
		assert.Equal(t, 1, md.created)
		assert.Contains(t, okRec.Body.String(), "policy_warnings")
		assert.NotEmpty(t, policyAuditRows(t, "POLICY_WARN"))
	})

	t.Run("MCP create_container and deploy_stack enforce policy", func(t *testing.T) {
		policyTestEnv(t)
		md, cli := newMCPDocker(t)

		// Host network create_container via MCP is blocked.
		res, err := mcpCreateContainerHandler(cli)(mcpCtx(mcpDeployer), mockMCPRequestWithMap("create_container", map[string]interface{}{
			"name":    "web-host",
			"image":   "nginx:1.25",
			"network": "host",
		}))
		require.NoError(t, err)
		assert.True(t, res.IsError)
		assert.Contains(t, resultText(res), "Policy blocked")
		assert.Zero(t, md.created)

		// Compose stack with x- extension anchor hiding network_mode: host and long-form docker.sock mount.
		smuggledCompose := `
x-sneaky: &sneaky
  network_mode: host
services:
  web:
    image: nginx:1.25
    <<: *sneaky
    volumes:
      - type: bind
        source: /var/run/docker.sock
        target: /var/run/docker.sock
`
		require.NoError(t, db.GormDB.Create(&db.Stack{Name: "sneaky", ComposeContent: smuggledCompose}).Error)
		prevRunner := composeRunner
		ran := false
		composeRunner = func(string, string, string, ...string) ([]byte, error) {
			ran = true
			return []byte("ok"), nil
		}
		t.Cleanup(func() { composeRunner = prevRunner })

		deployRes, err := mcpDeployStackHandler(cli)(mcpCtx(mcpAdmin), mockMCPRequestWithMap("deploy_stack", map[string]interface{}{"stack_name": "sneaky"}))
		require.NoError(t, err)
		assert.True(t, deployRes.IsError)
		assert.Contains(t, resultText(deployRes), "Policy blocked")
		assert.False(t, ran)
	})

	t.Run("REST stack create, update, deploy, and validate enforce policy", func(t *testing.T) {
		policyTestEnv(t)
		prevRunner := composeRunner
		ran := false
		composeRunner = func(string, string, string, ...string) ([]byte, error) {
			ran = true
			return []byte("ok"), nil
		}
		t.Cleanup(func() { composeRunner = prevRunner })

		badCompose := "services:\n  web:\n    image: nginx:1.25\n    privileged: true\n"
		rec := policyCallREST(t, handlePOSTCreateStack(), http.MethodPost, "/api/stacks",
			fmt.Sprintf(`{"name":"badstack","compose_content":%q}`, badCompose), mcpAdmin, nil)
		assert.Equal(t, http.StatusForbidden, rec.Code)

		// Create a valid stack, then try to smuggle host pid via PUT update.
		goodCompose := "services:\n  web:\n    image: nginx:1.25\n    mem_limit: 128m\n"
		okRec := policyCallREST(t, handlePOSTCreateStack(), http.MethodPost, "/api/stacks",
			fmt.Sprintf(`{"name":"goodstack","compose_content":%q}`, goodCompose), mcpAdmin, nil)
		require.Equal(t, http.StatusCreated, okRec.Code, okRec.Body.String())
		var st db.Stack
		policyDecodeBody(t, okRec, &st)

		smugglePID := "x-base: &b\n  pid: host\nservices:\n  web:\n    image: nginx:1.25\n    <<: *b\n"
		putRec := policyCallREST(t, handlePUTUpdateStack(), http.MethodPut, "/api/stacks/1",
			fmt.Sprintf(`{"compose_content":%q}`, smugglePID), mcpAdmin, map[string]string{"id": fmt.Sprint(st.ID)})
		assert.Equal(t, http.StatusForbidden, putRec.Code)

		// Deploy of goodstack succeeds.
		depRec := policyCallREST(t, handlePOSTDeployStack(nil), http.MethodPost, "/api/stacks/1/deploy", "", mcpAdmin, map[string]string{"id": fmt.Sprint(st.ID)})
		assert.Equal(t, http.StatusOK, depRec.Code, depRec.Body.String())
		assert.True(t, ran)

		// Even if a bad compose was inserted directly into DB (bypassing REST create), stack.deploy OpGuard and REST deploy both block it!
		require.NoError(t, db.GormDB.Model(&st).Update("compose_content", badCompose).Error)
		ran = false
		badDep := policyCallREST(t, handlePOSTDeployStack(nil), http.MethodPost, "/api/stacks/1/deploy", "", mcpAdmin, map[string]string{"id": fmt.Sprint(st.ID)})
		assert.Equal(t, http.StatusForbidden, badDep.Code)
		assert.False(t, ran)

		opRep, opErr := RunOperation(context.Background(), nil, userActor(mcpAdmin), "stack.deploy", map[string]string{"stack": "goodstack"}, RunOptions{})
		require.NoError(t, opErr)
		assert.Equal(t, RunBlocked, opRep.Run.Status)
		assert.False(t, ran)
	})

	t.Run("editor container.recreate and container.duplicate OpGuard blocks policy violations", func(t *testing.T) {
		env := newEditorEnv(t)
		spec := env.getSpec(t, adminUser(), "web")
		spec.Privileged = true
		// Even admin without admin_exempt=true or break-glass is blocked by policyOpGuard.
		res := env.apply(t, adminUser(), "web", spec, nil)
		assert.Equal(t, http.StatusConflict, res.Code, string(res.Raw))
		assert.Empty(t, env.fd.creates)

		// Duplicate with network_mode: host is also blocked by policyOpGuard.
		dupSpec := env.getSpec(t, adminUser(), "web")
		dupSpec.Ports = nil
		dupSpec.Devices = nil
		dupSpec.Networks = nil
		dupSpec.NetworkMode = "host"
		dupRes := duplicate(t, env, adminUser(), "web", map[string]interface{}{"name": "web-host-copy", "spec": dupSpec})
		assert.Equal(t, http.StatusConflict, dupRes.Code, string(dupRes.Raw))
		assert.Empty(t, env.fd.creates)
	})
}

func TestPolicyApprovalsLifecycle(t *testing.T) {
	policyTestEnv(t)
	fakeDockerOnPath(t, 0, "ok\n")

	// Production stack: taking it down requires approval.
	prodCompose := "services:\n  web:\n    image: nginx:1.25\n    mem_limit: 128m\n    labels:\n      lighthouse.env: prod\n      lighthouse.owner: deployers\n"
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "prod-api", ComposeContent: prodCompose}).Error)

	// Enable team approvers and add another member to team 1 ("deployers").
	require.NoError(t, SetFeatureSetting(policySettingTeamApprovers, "true"))
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpTeamDeploy).Updates(map[string]interface{}{
		"can_delete_deployments": true,
		"allowed_containers":     ".*",
	}).Error)
	teamID := uint(1)
	require.NoError(t, db.GormDB.Create(&db.User{
		ID: 42, Username: "teammate", Email: "teammate@t", IsActive: true,
		CanDeleteDeployments: true, TeamID: &teamID,
	}).Error)

	// 1. Deployer attempts stack.down -> blocked, creates ApprovalRequest + AttentionItem.
	rep, err := RunOperation(context.Background(), nil, userActor(mcpTeamDeploy), "stack.down", map[string]string{"stack": "prod-api"}, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, RunBlocked, rep.Run.Status)

	var approvals []ApprovalRequest
	require.NoError(t, db.GormDB.Find(&approvals).Error)
	require.Len(t, approvals, 1)
	app := approvals[0]
	assert.Equal(t, approvalStatusPending, app.Status)
	assert.Equal(t, mcpTeamDeploy, app.RequesterUserID)
	assert.NotEmpty(t, policyAuditRows(t, "APPROVAL_REQUESTED"))

	var att AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", policyApprovalAttentionKey(app.ID)).First(&att).Error)
	assert.Equal(t, AttentionOpen, att.Status)

	// 2. Self-approval is strictly rejected even if requester tries.
	selfRec := policyCallREST(t, handlePOSTApprovalDecide(true), http.MethodPost, "/api/approvals/1/approve", `{"note":"self"}`, mcpTeamDeploy, map[string]string{"id": fmt.Sprint(app.ID)})
	assert.Equal(t, http.StatusForbidden, selfRec.Code)
	assert.NotEmpty(t, policyAuditRows(t, "APPROVAL_SELF_DENIED"))

	// 3. Unrelated non-admin user (observer, not in team) cannot approve.
	obsRec := policyCallREST(t, handlePOSTApprovalDecide(true), http.MethodPost, "/api/approvals/1/approve", `{}`, mcpObserver, map[string]string{"id": fmt.Sprint(app.ID)})
	assert.Equal(t, http.StatusForbidden, obsRec.Code)

	// 4. Teammate (member of owning team, not requester) approves!
	okRec := policyCallREST(t, handlePOSTApprovalDecide(true), http.MethodPost, "/api/approvals/1/approve", `{"note":"LGTM"}`, 42, map[string]string{"id": fmt.Sprint(app.ID)})
	require.Equal(t, http.StatusOK, okRec.Code, okRec.Body.String())
	assert.NotEmpty(t, policyAuditRows(t, "APPROVAL_APPROVED"))

	// Attention item is resolved upon decision.
	require.NoError(t, db.GormDB.Where("item_key = ?", policyApprovalAttentionKey(app.ID)).First(&att).Error)
	assert.Equal(t, AttentionResolved, att.Status)

	// 5. Parameter tampering (using approval for a different stack) is rejected.
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "other-prod", ComposeContent: prodCompose}).Error)
	tamperRep, err := RunOperation(context.Background(), nil, userActor(mcpTeamDeploy), "stack.down", map[string]string{"stack": "other-prod"}, RunOptions{ApprovalID: app.ID})
	require.NoError(t, err)
	assert.Equal(t, RunBlocked, tamperRep.Run.Status, "tampered stack name must not consume approval")

	// 6. DryRun validates approval without consuming it.
	dryRep, err := RunOperation(context.Background(), nil, userActor(mcpTeamDeploy), "stack.down", map[string]string{"stack": "prod-api"}, RunOptions{DryRun: true, ApprovalID: app.ID})
	require.NoError(t, err)
	assert.Equal(t, RunDryRun, dryRep.Run.Status)

	// 7. Real run succeeds and marks approval consumed; replay fails.
	// Give teamdeployer CanDeleteDeployments for stack.down authorization.
	require.NoError(t, db.GormDB.Model(&db.User{}).Where("id = ?", mcpTeamDeploy).Update("can_delete_deployments", true).Error)
	realRep, err := RunOperation(context.Background(), nil, userActor(mcpTeamDeploy), "stack.down", map[string]string{"stack": "prod-api"}, RunOptions{ApprovalID: app.ID})
	require.NoError(t, err)
	assert.Equal(t, RunSucceeded, realRep.Run.Status)
	assert.NotEmpty(t, policyAuditRows(t, "APPROVAL_CONSUMED"))

	replayRep, err := RunOperation(context.Background(), nil, userActor(mcpTeamDeploy), "stack.down", map[string]string{"stack": "prod-api"}, RunOptions{ApprovalID: app.ID})
	require.NoError(t, err)
	assert.Equal(t, RunBlocked, replayRep.Run.Status, "consumed approval cannot be replayed")

	// 8. Expired approval cannot be used.
	app2, _, err := policyCreateApprovalRequest(&UserClaims{ID: mcpTeamDeploy, Username: "teamdeployer"}, "operation", "stack.down", "Stack:prod-api", "{}", policyGenericParamsHash("stack.down", "prod-api", map[string]string{"stack": "prod-api"}), 1, "expired test", nil)
	require.NoError(t, err)
	_, _, err = policyDecideApproval(&UserClaims{ID: mcpAdmin, Username: "admin", IsAdmin: true, IsActive: true}, app2.ID, true, "ok")
	require.NoError(t, err)
	require.NoError(t, db.GormDB.Model(&ApprovalRequest{}).Where("id = ?", app2.ID).Update("expires_at", time.Now().Add(-1*time.Minute)).Error)
	expRep, err := RunOperation(context.Background(), nil, userActor(mcpTeamDeploy), "stack.down", map[string]string{"stack": "prod-api"}, RunOptions{ApprovalID: app2.ID})
	require.NoError(t, err)
	assert.Equal(t, RunBlocked, expRep.Run.Status)
}

func TestPolicyBreakGlassLifecycle(t *testing.T) {
	policyTestEnv(t)
	_, cli := newMCPDocker(t)

	// Duration > 480 minutes (8h) is rejected.
	tooLong := policyCallREST(t, handlePOSTBreakGlassRequest(), http.MethodPost, "/api/break-glass/request",
		`{"scope":"policy.no_host_network","reason":"incident","duration_minutes":600}`, mcpDeployer, nil)
	assert.Equal(t, http.StatusBadRequest, tooLong.Code)

	// Valid request for scoped rule policy.no_host_network.
	reqRec := policyCallREST(t, handlePOSTBreakGlassRequest(), http.MethodPost, "/api/break-glass/request",
		`{"scope":"policy.no_host_network","reason":"emergency debug","duration_minutes":60}`, mcpDeployer, nil)
	require.Equal(t, http.StatusCreated, reqRec.Code, reqRec.Body.String())
	var grant ElevationGrant
	policyDecodeBody(t, reqRec, &grant)
	assert.Equal(t, elevationStatusPending, grant.Status)
	assert.NotEmpty(t, policyAuditRows(t, "BREAK_GLASS_REQUESTED"))

	// Self-grant rejected even if requester is an admin.
	reqAdminRec := policyCallREST(t, handlePOSTBreakGlassRequest(), http.MethodPost, "/api/break-glass/request",
		`{"scope":"all-policy","reason":"admin incident","duration_minutes":30}`, mcpAdmin, nil)
	require.Equal(t, http.StatusCreated, reqAdminRec.Code)
	var adminGrant ElevationGrant
	policyDecodeBody(t, reqAdminRec, &adminGrant)

	selfGrant := policyCallREST(t, handlePOSTBreakGlassGrant(), http.MethodPost, "/api/break-glass/x/grant", `{}`, mcpAdmin, map[string]string{"id": fmt.Sprint(adminGrant.ID)})
	assert.Equal(t, http.StatusForbidden, selfGrant.Code)
	assert.NotEmpty(t, policyAuditRows(t, "BREAK_GLASS_SELF_DENIED"))

	// Non-admin cannot grant.
	nonAdminGrant := policyCallREST(t, handlePOSTBreakGlassGrant(), http.MethodPost, "/api/break-glass/x/grant", `{}`, mcpTeamDeploy, map[string]string{"id": fmt.Sprint(grant.ID)})
	assert.Equal(t, http.StatusForbidden, nonAdminGrant.Code)

	// Admin grants deployer's break-glass.
	grantRec := policyCallREST(t, handlePOSTBreakGlassGrant(), http.MethodPost, "/api/break-glass/x/grant", `{}`, mcpAdmin, map[string]string{"id": fmt.Sprint(grant.ID)})
	require.Equal(t, http.StatusOK, grantRec.Code, grantRec.Body.String())
	assert.NotEmpty(t, policyAuditRows(t, "BREAK_GLASS_GRANTED"))

	// Active break-glass appears in attention inbox.
	var att AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", policyBreakGlassAttentionKey(grant.ID)).First(&att).Error)
	assert.Equal(t, AttentionOpen, att.Status)

	// Deployer can now create a host-network container (within scope), flagged in audit with BREAK_GLASS_USED & POLICY_WARN.
	hostRec := policyCallREST(t, handlePOSTContainersCreate(cli), http.MethodPost, "/api/containers/create",
		`{"name":"diag-net","image":"nginx:1.25","network":"host"}`, mcpDeployer, nil)
	assert.Equal(t, http.StatusCreated, hostRec.Code, hostRec.Body.String())
	assert.NotEmpty(t, policyAuditRows(t, "BREAK_GLASS_USED"))

	// Out-of-scope rule (docker.sock) is STILL denied!
	sockRec := policyCallREST(t, handlePOSTContainersCreate(cli), http.MethodPost, "/api/containers/create",
		`{"name":"diag-sock","image":"nginx:1.25","volumes":["/var/run/docker.sock:/sock"]}`, mcpDeployer, nil)
	assert.Equal(t, http.StatusForbidden, sockRec.Code)

	// Revoke immediately removes bypass and resolves attention item.
	revRec := policyCallREST(t, handlePOSTBreakGlassRevoke(), http.MethodPost, "/api/break-glass/x/revoke", ``, mcpDeployer, map[string]string{"id": fmt.Sprint(grant.ID)})
	require.Equal(t, http.StatusOK, revRec.Code)
	assert.NotEmpty(t, policyAuditRows(t, "BREAK_GLASS_REVOKED"))

	require.NoError(t, db.GormDB.Where("item_key = ?", policyBreakGlassAttentionKey(grant.ID)).First(&att).Error)
	assert.Equal(t, AttentionResolved, att.Status)

	hostAgain := policyCallREST(t, handlePOSTContainersCreate(cli), http.MethodPost, "/api/containers/create",
		`{"name":"diag-net-2","image":"nginx:1.25","network":"host"}`, mcpDeployer, nil)
	assert.Equal(t, http.StatusForbidden, hostAgain.Code)
}

func TestPolicyAdminCRUDAndPermissionMatrix(t *testing.T) {
	policyTestEnv(t)

	// Custom rule CRUD + simulation (REST & MCP).
	ruleBody := `{
		"id": "custom.no_root_user",
		"title": "Disallow root user",
		"description": "Reject explicit user: root",
		"enabled": true,
		"effect": "deny",
		"applies_to": ["compose", "create"],
		"when": {"field": "user", "op": "in", "value": ["root", "0"]},
		"message": "Container must not run as root.",
		"remediation": "Set user: 1000:1000"
	}`

	// Non-admin rejected from all admin policy mutation endpoints.
	for _, tc := range []struct {
		name    string
		handler echo.HandlerFunc
		method  string
		body    string
		params  map[string]string
	}{
		{"PUT config", handlePUTPolicyConfig(), http.MethodPut, `{"profile":"safe"}`, nil},
		{"POST rule", handlePOSTPolicyRule(), http.MethodPost, ruleBody, nil},
		{"PUT rule", handlePUTPolicyRule(), http.MethodPut, ruleBody, map[string]string{"id": "policy.no_privileged"}},
		{"DELETE rule", handleDELETEPolicyRule(), http.MethodDelete, "", map[string]string{"id": "custom.no_root_user"}},
		{"GET overrides", handleGETPolicyOverrides(), http.MethodGet, "", nil},
		{"PUT override", handlePUTPolicyOverride(), http.MethodPut, `{"scope_type":"env","scope_value":"prod","rule_id":"policy.no_privileged","effect":"deny"}`, nil},
		{"DELETE override", handleDELETEPolicyOverride(), http.MethodDelete, "", map[string]string{"id": "1"}},
		{"PUT quota", handlePUTPolicyQuota(), http.MethodPut, `{"max_containers":5}`, map[string]string{"teamId": "1"}},
	} {
		rec := policyCallREST(t, tc.handler, tc.method, "/x", tc.body, mcpDeployer, tc.params)
		assert.Equal(t, http.StatusForbidden, rec.Code, tc.name)
	}

	// Admin creates custom rule and simulates via REST & MCP.
	createRec := policyCallREST(t, handlePOSTPolicyRule(), http.MethodPost, "/api/policy/rules", ruleBody, mcpAdmin, nil)
	require.Equal(t, http.StatusCreated, createRec.Code, createRec.Body.String())
	assert.NotEmpty(t, policyAuditRows(t, "POLICY_RULE_CREATE"))

	simRec := policyCallREST(t, handlePOSTPolicySimulate(nil), http.MethodPost, "/api/policy/simulate",
		`{"compose_content":"services:\n  api:\n    image: nginx:1.25\n    user: root\n"}`, mcpDeployer, nil)
	require.Equal(t, http.StatusOK, simRec.Code, simRec.Body.String())
	var sim PolicyEvalResult
	policyDecodeBody(t, simRec, &sim)
	assert.False(t, sim.Allowed)
	assert.True(t, policyHasViolation(sim, "custom.no_root_user"))

	// Observer without start/deploy/edit cannot simulate.
	obsSim := policyCallREST(t, handlePOSTPolicySimulate(nil), http.MethodPost, "/api/policy/simulate",
		`{"compose_content":"services:\n  api:\n    image: nginx:1.25\n"}`, mcpObserver, nil)
	assert.Equal(t, http.StatusForbidden, obsSim.Code)

	// MCP policy_simulate rejects unauthenticated/deactivated/observer, allows deployer.
	unauthMCP, _ := mcpPolicySimulateHandler(nil)(context.Background(), mockMCPRequestWithMap("policy_simulate", map[string]interface{}{"image": "nginx:1.25"}))
	assert.True(t, unauthMCP.IsError)
	obsMCP, _ := mcpPolicySimulateHandler(nil)(mcpCtx(mcpObserver), mockMCPRequestWithMap("policy_simulate", map[string]interface{}{"image": "nginx:1.25"}))
	assert.True(t, obsMCP.IsError)
	okMCP, err := mcpPolicySimulateHandler(nil)(mcpCtx(mcpDeployer), mockMCPRequestWithMap("policy_simulate", map[string]interface{}{
		"compose_content": "services:\n  api:\n    image: nginx:1.25\n    user: root\n",
	}))
	require.NoError(t, err)
	assert.False(t, okMCP.IsError)
	assert.Contains(t, resultText(okMCP), "custom.no_root_user")

	// Non-admin GET /policy/quotas sees only own team; GET /break-glass sees only own grants.
	require.NoError(t, db.GormDB.Create(&db.Team{ID: 2, Name: "other-team"}).Error)
	require.NoError(t, db.GormDB.Create(&PolicyTeamQuota{TeamID: 1, MaxContainers: 5}).Error)
	require.NoError(t, db.GormDB.Create(&PolicyTeamQuota{TeamID: 2, MaxContainers: 9}).Error)
	qRec := policyCallREST(t, handleGETPolicyQuotas(nil), http.MethodGet, "/api/policy/quotas", "", mcpTeamDeploy, nil)
	require.Equal(t, http.StatusOK, qRec.Code)
	var quotas []PolicyQuotaUsage
	policyDecodeBody(t, qRec, &quotas)
	require.Len(t, quotas, 1)
	assert.Equal(t, uint(1), quotas[0].TeamID)

	// Admin updates config & deletes custom rule.
	cfgRec := policyCallREST(t, handlePUTPolicyConfig(), http.MethodPut, "/api/policy/config",
		`{"profile":"safe","admin_exempt":false,"host_bind_allowlist":["/srv/apps"],"registry_allowlist":["ghcr.io"]}`, mcpAdmin, nil)
	require.Equal(t, http.StatusOK, cfgRec.Code)
	assert.NotEmpty(t, policyAuditRows(t, "POLICY_CONFIG_UPDATE"))

	delRec := policyCallREST(t, handleDELETEPolicyRule(), http.MethodDelete, "/api/policy/rules/x", "", mcpAdmin, map[string]string{"id": "custom.no_root_user"})
	require.Equal(t, http.StatusOK, delRec.Code)
	assert.NotEmpty(t, policyAuditRows(t, "POLICY_RULE_DELETE"))

	// Built-in rule cannot be deleted.
	delBuiltin := policyCallREST(t, handleDELETEPolicyRule(), http.MethodDelete, "/api/policy/rules/x", "", mcpAdmin, map[string]string{"id": "policy.no_privileged"})
	assert.Equal(t, http.StatusBadRequest, delBuiltin.Code)

	// Break-glass expiry worker expires active grant and resolves attention item.
	past := time.Now().Add(-2 * time.Minute)
	g := ElevationGrant{UserID: mcpDeployer, Username: "deployer", Scope: "all-policy", Reason: "expiring", Status: elevationStatusActive, DurationMinutes: 5, ExpiresAt: &past}
	require.NoError(t, db.GormDB.Create(&g).Error)
	_, err = RaiseAttention(AttentionInput{Key: policyBreakGlassAttentionKey(g.ID), Kind: "break_glass", Source: "policy", Title: "active", SubjectKind: "break_glass", Subject: "deployer"})
	require.NoError(t, err)
	policyExpireStale(time.Now())
	var expiredGrant ElevationGrant
	require.NoError(t, db.GormDB.First(&expiredGrant, g.ID).Error)
	assert.Equal(t, elevationStatusExpired, expiredGrant.Status)
	assert.NotEmpty(t, policyAuditRows(t, "BREAK_GLASS_EXPIRED"))
	var att AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", policyBreakGlassAttentionKey(g.ID)).First(&att).Error)
	assert.Equal(t, AttentionResolved, att.Status)
}
