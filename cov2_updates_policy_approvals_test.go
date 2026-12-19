package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const cov2UpdatesAdmin2ID = 11

func cov2UpdatesApprovalsEnv(t *testing.T) (admin, admin2, requester, teamMember *UserClaims) {
	t.Helper()
	cov2UpdatesPolicyEnv(t)
	require.NoError(t, db.GormDB.Create(&db.User{ID: cov2UpdatesAdmin2ID, Username: "admin2", Email: "a2@t", IsAdmin: true, IsActive: true}).Error)
	prevHook := policyAlertHook
	t.Cleanup(func() { policyAlertHook = prevHook })
	named := func(id int, name string) *UserClaims {
		c := liveClaims(t, id)
		c.Username = name
		return c
	}
	return named(mcpAdmin, "admin"), named(cov2UpdatesAdmin2ID, "admin2"), named(mcpDeployer, "deployer"), named(mcpTeamDeploy, "teamdeployer")
}

func cov2UpdatesCaptureAlerts(t *testing.T) *[]string {
	t.Helper()
	var calls []string
	policyAlertHook = func(ev, subj, _ string) { calls = append(calls, ev+":"+subj) }
	return &calls
}

func cov2UpdatesNewApproval(t *testing.T, requester *UserClaims, hash string) *ApprovalRequest {
	t.Helper()
	req, reused, err := policyCreateApprovalRequest(requester, "operation", "stack.deploy", "Stack:shop", `{"stack":"shop"}`, hash, 0, "please", nil)
	require.NoError(t, err)
	require.False(t, reused)
	return req
}

func TestCov2UpdatesPolicyAttentionVisibilityAndApprovers(t *testing.T) {
	admin, _, requester, member := cov2UpdatesApprovalsEnv(t)

	assert.False(t, policyApprovalAttentionVisible(nil, AttentionItem{}))
	assert.True(t, policyApprovalAttentionVisible(admin, AttentionItem{}))
	assert.True(t, policyApprovalAttentionVisible(requester, AttentionItem{Owner: "deployer"}), "the requester sees their own item")
	assert.False(t, policyApprovalAttentionVisible(requester, AttentionItem{Owner: "someone-else"}))
	assert.False(t, policyApprovalAttentionVisible(requester, AttentionItem{}), "an unowned item is not visible to arbitrary users")

	teamItem := AttentionItem{Owner: "x", EvidenceJSON: `{"owner_team_id": 1}`}
	assert.False(t, policyApprovalAttentionVisible(member, teamItem), "team approvers are off by default")
	assert.False(t, policyTeamApproversEnabled())
	require.NoError(t, SetFeatureSetting(policySettingTeamApprovers, "true"))
	assert.True(t, policyTeamApproversEnabled())
	assert.True(t, policyApprovalAttentionVisible(member, teamItem), "a member of the owning team sees the item")
	assert.False(t, policyApprovalAttentionVisible(requester, teamItem), "a user outside the team does not")
	assert.False(t, policyApprovalAttentionVisible(member, AttentionItem{Owner: "x", EvidenceJSON: `{"owner_team_id": 2}`}))
	assert.False(t, policyApprovalAttentionVisible(member, AttentionItem{Owner: "x", EvidenceJSON: `{"owner_team_id": 0}`}))
	assert.False(t, policyApprovalAttentionVisible(member, AttentionItem{Owner: "x", EvidenceJSON: `{not json`}))
	assert.False(t, policyApprovalAttentionVisible(member, AttentionItem{Owner: "x", EvidenceJSON: `{"owner_team_id": "1"}`}))

	assert.False(t, policyBreakGlassAttentionVisible(nil, AttentionItem{}))
	assert.True(t, policyBreakGlassAttentionVisible(admin, AttentionItem{}))
	assert.True(t, policyBreakGlassAttentionVisible(requester, AttentionItem{Owner: "deployer"}))
	assert.False(t, policyBreakGlassAttentionVisible(requester, AttentionItem{Owner: "other"}))
	assert.False(t, policyBreakGlassAttentionVisible(requester, AttentionItem{}))
	assert.False(t, policyBreakGlassAttentionVisible(member, teamItem), "break-glass items are never visible to team approvers")
}

func TestCov2UpdatesPolicyParamsHashing(t *testing.T) {
	a := policyGenericParamsHash("stack.down", "Stack:x", map[string]string{"stack": "x", "b": "2", "approval_id": "7"})
	b := policyGenericParamsHash("stack.down", "Stack:x", map[string]string{"b": "2", "stack": "x"})
	assert.Equal(t, a, b, "the hash ignores the approval id and map order")
	assert.NotEqual(t, a, policyGenericParamsHash("stack.down", "Stack:x", map[string]string{"stack": "x", "b": "3"}))
	assert.NotEqual(t, a, policyGenericParamsHash("stack.down", "Stack:y", map[string]string{"stack": "x", "b": "2"}))
	assert.NotEqual(t, a, policyGenericParamsHash("container.remove", "Stack:x", map[string]string{"stack": "x", "b": "2"}))
	assert.Len(t, a, 64)
	assert.NotEqual(t, policyStackParamsHash("stack.deploy", "s", "a: 1", "E=1"), policyStackParamsHash("stack.deploy", "s", "a: 1", "E=2"), "the hash covers the env content")
	assert.NotEqual(t, policyStackParamsHash("stack.deploy", "s", "a: 1", ""), policyStackParamsHash("stack.deploy", "s", "a: 2", ""))
	req := ContainerCreateRequest{Name: "n", Image: "i", ApprovalID: 9}
	req2 := req
	req2.ApprovalID = 0
	assert.Equal(t, policyCreateRequestHash(req), policyCreateRequestHash(req2), "the approval id is not part of the approved payload")
	req2.Image = "other"
	assert.NotEqual(t, policyCreateRequestHash(req), policyCreateRequestHash(req2))
	assert.NotEqual(t, policySpecParamsHash("op", "t", "n1", ContainerSpec{Image: "a"}), policySpecParamsHash("op", "t", "n2", ContainerSpec{Image: "a"}))
}

func TestCov2UpdatesPolicyApprovalLifecycle(t *testing.T) {
	admin, admin2, requester, member := cov2UpdatesApprovalsEnv(t)
	_ = admin

	// Creation preconditions.
	_, _, err := policyCreateApprovalRequest(nil, "operation", "op", "R", "{}", "h", 0, "", nil)
	assert.EqualError(t, err, "authenticated requester is required")
	_, _, err = policyCreateApprovalRequest(&UserClaims{}, "operation", "op", "R", "{}", "h", 0, "", nil)
	assert.EqualError(t, err, "authenticated requester is required")

	// A fresh request, with defaults for a missing reason and a raised attention item.
	req, reused, err := policyCreateApprovalRequest(requester, "operation", "stack.deploy", "Stack:shop", "{}", "hash-1", 1, "  ", []PolicyViolation{{RuleID: "r1"}})
	require.NoError(t, err)
	assert.False(t, reused)
	assert.Equal(t, approvalStatusPending, req.Status)
	assert.Equal(t, "Policy approval required for Stack:shop", req.Reason)
	assert.Equal(t, mcpDeployer, req.RequesterUserID)
	assert.Equal(t, "deployer", req.RequesterName)
	assert.Equal(t, uint(1), req.OwnerTeamID)
	assert.Contains(t, req.FindingsJSON, "r1")
	assert.WithinDuration(t, time.Now().Add(policyApprovalTTL), req.ExpiresAt, time.Minute)
	var att AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", policyApprovalAttentionKey(req.ID)).First(&att).Error)
	assert.Equal(t, AttentionOpen, att.Status)
	assert.Equal(t, "deployer", att.Owner)
	assert.Len(t, policyAuditRows(t, "APPROVAL_REQUESTED"), 1)

	// The same caller asking for the same payload gets the same pending request back.
	again, reused, err := policyCreateApprovalRequest(requester, "operation", "stack.deploy", "Stack:shop", "{}", "hash-1", 1, "x", nil)
	require.NoError(t, err)
	assert.True(t, reused)
	assert.Equal(t, req.ID, again.ID)
	other, reused, err := policyCreateApprovalRequest(requester, "operation", "stack.deploy", "Stack:shop", "{}", "hash-2", 1, strings.Repeat("r", 600), nil)
	require.NoError(t, err)
	assert.False(t, reused, "a different payload is a different request")
	assert.Len(t, other.Reason, 500, "the reason is bounded")
	// ...but another user does not share it, and an expired one is not reused.
	_, reused, err = policyCreateApprovalRequest(member, "operation", "stack.deploy", "Stack:shop", "{}", "hash-1", 1, "x", nil)
	require.NoError(t, err)
	assert.False(t, reused)
	require.NoError(t, db.GormDB.Model(&ApprovalRequest{}).Where("id = ?", req.ID).Update("expires_at", time.Now().Add(-time.Minute)).Error)
	fresh, reused, err := policyCreateApprovalRequest(requester, "operation", "stack.deploy", "Stack:shop", "{}", "hash-1", 1, "x", nil)
	require.NoError(t, err)
	assert.False(t, reused)
	assert.NotEqual(t, req.ID, fresh.ID)

	// Decision rules.
	_, status, err := policyDecideApproval(admin2, 9999, true, "")
	assert.Equal(t, 404, status)
	assert.EqualError(t, err, "approval request not found")

	pending := cov2UpdatesNewApproval(t, requester, "hash-3")
	_, status, err = policyDecideApproval(requester, pending.ID, true, "self")
	assert.Equal(t, 403, status)
	assert.Contains(t, err.Error(), "own approval request")
	assert.Len(t, policyAuditRows(t, "APPROVAL_SELF_DENIED"), 1)
	_, status, err = policyDecideApproval(liveClaims(t, mcpEditor), pending.ID, true, "")
	assert.Equal(t, 403, status, "a user with no approver role cannot decide")
	assert.Contains(t, err.Error(), "administrator or authorised team approver")

	// Team approvers: allowed only when enabled, same team, and not the requester.
	teamReq, _, err := policyCreateApprovalRequest(requester, "operation", "stack.deploy", "Stack:team", "{}", "hash-t", 1, "x", nil)
	require.NoError(t, err)
	assert.False(t, policyCanApprove(member, *teamReq), "team approvers are disabled by default")
	require.NoError(t, SetFeatureSetting(policySettingTeamApprovers, "true"))
	assert.True(t, policyCanApprove(member, *teamReq))
	assert.False(t, policyCanApprove(member, ApprovalRequest{OwnerTeamID: 2}), "another team's request")
	assert.False(t, policyCanApprove(member, ApprovalRequest{OwnerTeamID: 0}), "a request without an owner team has no team approvers")
	assert.False(t, policyCanApprove(requester, *teamReq), "the requester never approves their own request")
	assert.False(t, policyCanApprove(nil, *teamReq))
	assert.False(t, policyCanApprove(&UserClaims{ID: 99, IsAdmin: true, IsActive: false}, *teamReq), "inactive accounts cannot approve")
	assert.True(t, policyCanApprove(admin2, *teamReq))
	assert.False(t, policyCanApprove(admin2, ApprovalRequest{RequesterUserID: admin2.ID}))
	decided, status, err := policyDecideApproval(member, teamReq.ID, true, strings.Repeat("n", 600))
	require.NoError(t, err)
	assert.Equal(t, 200, status)
	assert.Equal(t, approvalStatusApproved, decided.Status)
	assert.Len(t, decided.DecisionNote, 500)
	assert.Equal(t, member.ID, decided.DecidedBy)
	assert.Len(t, policyAuditRows(t, "APPROVAL_APPROVED"), 1)
	var resolved AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", policyApprovalAttentionKey(teamReq.ID)).First(&resolved).Error)
	assert.Equal(t, AttentionResolved, resolved.Status)

	_, status, err = policyDecideApproval(admin2, teamReq.ID, false, "")
	assert.Equal(t, 409, status, "an approval cannot be decided twice")
	assert.Contains(t, err.Error(), "already approved")

	denied, status, err := policyDecideApproval(admin2, pending.ID, false, " too risky ")
	require.NoError(t, err)
	assert.Equal(t, 200, status)
	assert.Equal(t, approvalStatusDenied, denied.Status)
	assert.Equal(t, "too risky", denied.DecisionNote)
	assert.Len(t, policyAuditRows(t, "APPROVAL_DENIED"), 1)

	// An expired pending request cannot be decided and is marked expired.
	stale := cov2UpdatesNewApproval(t, requester, "hash-4")
	require.NoError(t, db.GormDB.Model(&ApprovalRequest{}).Where("id = ?", stale.ID).Update("expires_at", time.Now().Add(-time.Second)).Error)
	_, status, err = policyDecideApproval(admin2, stale.ID, true, "")
	assert.Equal(t, 409, status)
	assert.EqualError(t, err, "approval request has expired")
	var got ApprovalRequest
	require.NoError(t, db.GormDB.First(&got, stale.ID).Error)
	assert.Equal(t, approvalStatusExpired, got.Status)

	// Database unavailable.
	prev := db.GormDB
	db.GormDB = nil
	_, status, err = policyDecideApproval(admin2, 1, true, "")
	assert.Equal(t, 500, status)
	assert.Error(t, err)
	_, _, err = policyCreateApprovalRequest(requester, "operation", "op", "R", "{}", "h", 0, "", nil)
	assert.EqualError(t, err, "database is unavailable")
	_, err = policyCheckApprovalValid(1, 1, "h")
	assert.Error(t, err)
	_, err = policyRequestBreakGlass(requester, "all-policy", "r", 5)
	assert.Error(t, err)
	_, status, _ = policyGrantBreakGlass(admin2, 1, 0)
	assert.Equal(t, 500, status)
	_, status, _ = policyDenyBreakGlass(admin2, 1)
	assert.Equal(t, 500, status)
	_, status, _ = policyRevokeBreakGlass(admin2, 1)
	assert.Equal(t, 500, status)
	policyExpireStale(time.Now())
	policyPruneCap(&ApprovalRequest{}, 1)
	db.GormDB = prev
}

func TestCov2UpdatesPolicyApprovalValidationAndConsumption(t *testing.T) {
	_, admin2, requester, _ := cov2UpdatesApprovalsEnv(t)
	hash := policyGenericParamsHash("op", "R", map[string]string{"a": "1"})
	approved := func(h string) *ApprovalRequest {
		r := cov2UpdatesNewApproval(t, requester, h)
		d, _, err := policyDecideApproval(admin2, r.ID, true, "ok")
		require.NoError(t, err)
		return d
	}
	setStatus := func(id uint, status string) {
		require.NoError(t, db.GormDB.Model(&ApprovalRequest{}).Where("id = ?", id).Update("status", status).Error)
	}

	r := approved(hash)
	_, err := policyCheckApprovalValid(9999, requester.ID, hash)
	assert.EqualError(t, err, "approval request not found")
	_, err = policyCheckApprovalValid(r.ID, mcpEditor, hash)
	assert.EqualError(t, err, "approval belongs to a different user")
	_, err = policyCheckApprovalValid(r.ID, requester.ID, "other-hash")
	assert.EqualError(t, err, "approval parameters do not match this request")
	got, err := policyCheckApprovalValid(r.ID, requester.ID, hash)
	require.NoError(t, err)
	assert.Equal(t, approvalStatusApproved, got.Status, "validation alone does not consume")

	for status, msg := range map[string]string{
		approvalStatusPending:  "still pending",
		approvalStatusDenied:   "was denied",
		approvalStatusConsumed: "already been consumed",
		approvalStatusExpired:  "has expired",
		"corrupted":            `invalid approval status "corrupted"`,
	} {
		x := approved(hash + status)
		setStatus(x.ID, status)
		_, err = policyCheckApprovalValid(x.ID, requester.ID, hash+status)
		require.Error(t, err, status)
		assert.Contains(t, err.Error(), msg, status)
	}

	// An approved request that ran out of time becomes expired on first use.
	late := approved(hash + "late")
	require.NoError(t, db.GormDB.Model(&ApprovalRequest{}).Where("id = ?", late.ID).Update("expires_at", time.Now().Add(-time.Second)).Error)
	_, err = policyCheckApprovalValid(late.ID, requester.ID, hash+"late")
	assert.EqualError(t, err, "approval request has expired")
	var l ApprovalRequest
	require.NoError(t, db.GormDB.First(&l, late.ID).Error)
	assert.Equal(t, approvalStatusExpired, l.Status)

	// Consumption is single use and bound to the exact payload and requester.
	_, err = policyVerifyAndConsumeApproval(r.ID, requester.ID, "deployer", "wrong")
	assert.Error(t, err)
	_, err = policyVerifyAndConsumeApproval(r.ID, mcpEditor, "editor", hash)
	assert.Error(t, err)
	consumed, err := policyVerifyAndConsumeApproval(r.ID, requester.ID, "deployer", hash)
	require.NoError(t, err)
	assert.Equal(t, approvalStatusConsumed, consumed.Status)
	assert.NotNil(t, consumed.ConsumedAt)
	assert.Len(t, policyAuditRows(t, "APPROVAL_CONSUMED"), 1)
	_, err = policyVerifyAndConsumeApproval(r.ID, requester.ID, "deployer", hash)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already been consumed")
}

func TestCov2UpdatesPolicyBreakGlassLifecycle(t *testing.T) {
	admin, admin2, requester, _ := cov2UpdatesApprovalsEnv(t)
	alerts := cov2UpdatesCaptureAlerts(t)

	// Scope normalisation.
	for in, want := range map[string]string{"all-policy": "all-policy", " * ": "all-policy", "a, b ,a,,": "a,b", "x": "x"} {
		got, err := policyNormalizeBreakGlassScope(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, bad := range []string{"", "   ", " , ,", strings.Repeat("r", 81)} {
		_, err := policyNormalizeBreakGlassScope(bad)
		assert.Error(t, err, bad)
	}

	// Requests are validated.
	_, err := policyRequestBreakGlass(nil, "all-policy", "r", 10)
	assert.EqualError(t, err, "authentication required")
	_, err = policyRequestBreakGlass(requester, "", "r", 10)
	assert.Error(t, err)
	_, err = policyRequestBreakGlass(requester, "all-policy", "   ", 10)
	assert.EqualError(t, err, "reason is required for break-glass elevation")
	_, err = policyRequestBreakGlass(requester, "all-policy", "r", int(policyMaxBreakGlass/time.Minute)+1)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot exceed 480 minutes")
	max, err := policyRequestBreakGlass(requester, "r1, r2", strings.Repeat("x", 600), int(policyMaxBreakGlass/time.Minute))
	require.NoError(t, err)
	assert.Equal(t, 480, max.DurationMinutes, "the maximum duration is allowed")
	assert.Len(t, max.Reason, 500)
	assert.Equal(t, "r1,r2", max.Scope)
	dflt, err := policyRequestBreakGlass(requester, "*", "needed", 0)
	require.NoError(t, err)
	assert.Equal(t, 60, dflt.DurationMinutes)
	assert.Equal(t, "all-policy", dflt.Scope)
	assert.Equal(t, elevationStatusPending, dflt.Status)
	assert.Empty(t, *alerts, "requesting does not alert")
	var att AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", policyBreakGlassAttentionKey(dflt.ID)).First(&att).Error)
	assert.Equal(t, AttentionOpen, att.Status)

	// Granting: admins only, never one's own request, only pending requests, bounded duration.
	_, status, err := policyGrantBreakGlass(requester, dflt.ID, 0)
	assert.Equal(t, 403, status)
	assert.Contains(t, err.Error(), "admin access required")
	_, status, err = policyGrantBreakGlass(nil, dflt.ID, 0)
	assert.Equal(t, 403, status)
	assert.Error(t, err)
	_, status, err = policyGrantBreakGlass(admin, 9999, 0)
	assert.Equal(t, 404, status)
	assert.Error(t, err)
	own, err := policyRequestBreakGlass(admin, "all-policy", "self", 5)
	require.NoError(t, err)
	_, status, err = policyGrantBreakGlass(admin, own.ID, 0)
	assert.Equal(t, 403, status)
	assert.Contains(t, err.Error(), "cannot grant their own")
	assert.Len(t, policyAuditRows(t, "BREAK_GLASS_SELF_DENIED"), 1)
	_, status, err = policyGrantBreakGlass(admin2, dflt.ID, int(policyMaxBreakGlass/time.Minute)+1)
	assert.Equal(t, 400, status)
	assert.Contains(t, err.Error(), "cannot exceed")
	assert.Empty(t, *alerts, "refused grants raise no alert")

	granted, status, err := policyGrantBreakGlass(admin2, dflt.ID, 15)
	require.NoError(t, err)
	assert.Equal(t, 200, status)
	assert.Equal(t, elevationStatusActive, granted.Status)
	assert.Equal(t, 15, granted.DurationMinutes, "the grantor may shorten or change the duration")
	assert.Equal(t, admin2.ID, granted.GrantedBy)
	require.NotNil(t, granted.ExpiresAt)
	assert.WithinDuration(t, time.Now().Add(15*time.Minute), *granted.ExpiresAt, time.Minute)
	assert.Equal(t, []string{"break_glass_granted:deployer"}, *alerts)
	assert.Len(t, policyAuditRows(t, "BREAK_GLASS_GRANTED"), 1)
	require.NoError(t, db.GormDB.Where("item_key = ?", policyBreakGlassAttentionKey(granted.ID)).First(&att).Error)
	assert.Equal(t, AttentionCritical, att.Severity)
	_, status, err = policyGrantBreakGlass(admin2, dflt.ID, 0)
	assert.Equal(t, 409, status, "a grant cannot be granted twice")
	assert.Contains(t, err.Error(), "already active")

	// A request stored without a duration falls back to an hour.
	zero := ElevationGrant{UserID: mcpEditor, Username: "editor", Scope: "all-policy", Reason: "r", Status: elevationStatusPending}
	require.NoError(t, db.GormDB.Create(&zero).Error)
	g0, status, err := policyGrantBreakGlass(admin2, zero.ID, 0)
	require.NoError(t, err)
	assert.Equal(t, 200, status)
	assert.Equal(t, 60, g0.DurationMinutes)

	// Denial.
	_, status, err = policyDenyBreakGlass(requester, max.ID)
	assert.Equal(t, 403, status)
	assert.Error(t, err)
	_, status, err = policyDenyBreakGlass(nil, max.ID)
	assert.Equal(t, 403, status)
	assert.Error(t, err)
	_, status, err = policyDenyBreakGlass(admin2, 9999)
	assert.Equal(t, 404, status)
	assert.Error(t, err)
	_, status, err = policyDenyBreakGlass(admin2, granted.ID)
	assert.Equal(t, 409, status)
	assert.Error(t, err)
	denied, status, err := policyDenyBreakGlass(admin2, max.ID)
	require.NoError(t, err)
	assert.Equal(t, 200, status)
	assert.Equal(t, elevationStatusDenied, denied.Status)
	assert.Len(t, policyAuditRows(t, "BREAK_GLASS_DENIED"), 1)
	_, status, err = policyGrantBreakGlass(admin2, max.ID, 0)
	assert.Equal(t, 409, status, "a denied request cannot be granted afterwards")
	assert.Error(t, err)

	// Revocation: the grantee or an admin, only while pending/active.
	_, status, err = policyRevokeBreakGlass(admin2, 9999)
	assert.Equal(t, 404, status)
	assert.Error(t, err)
	_, status, err = policyRevokeBreakGlass(liveClaims(t, mcpEditor), granted.ID)
	assert.Equal(t, 403, status, "a third party cannot revoke someone else's elevation")
	assert.Contains(t, err.Error(), "administrator or the grantee")
	revoked, status, err := policyRevokeBreakGlass(requester, granted.ID)
	require.NoError(t, err)
	assert.Equal(t, 200, status)
	assert.Equal(t, elevationStatusRevoked, revoked.Status)
	assert.Equal(t, requester.ID, revoked.RevokedBy)
	assert.Len(t, policyAuditRows(t, "BREAK_GLASS_REVOKED"), 1)
	_, status, err = policyRevokeBreakGlass(admin2, granted.ID)
	assert.Equal(t, 409, status)
	assert.Contains(t, err.Error(), "already revoked")
	pend, err := policyRequestBreakGlass(requester, "all-policy", "again", 5)
	require.NoError(t, err)
	r2, _, err := policyRevokeBreakGlass(admin2, pend.ID)
	require.NoError(t, err)
	assert.Equal(t, elevationStatusRevoked, r2.Status, "a pending request can be withdrawn by an admin")
	require.NoError(t, db.GormDB.Where("item_key = ?", policyBreakGlassAttentionKey(granted.ID)).First(&att).Error)
	assert.Equal(t, AttentionResolved, att.Status)
}

func TestCov2UpdatesPolicyExpiryAndRetention(t *testing.T) {
	_, _, requester, _ := cov2UpdatesApprovalsEnv(t)
	now := time.Now()
	past, future := now.Add(-time.Minute), now.Add(time.Hour)
	old := now.Add(-policyRetentionAge - time.Hour)

	mkApp := func(hash, status string, exp time.Time, created time.Time) uint {
		a := ApprovalRequest{Kind: "operation", Resource: "R", ParamsHash: hash, RequesterUserID: requester.ID, RequesterName: "deployer", Status: status, ExpiresAt: exp, CreatedAt: created}
		require.NoError(t, db.GormDB.Create(&a).Error)
		return a.ID
	}
	pendingOverdue := mkApp("p1", approvalStatusPending, past, now)
	approvedOverdue := mkApp("p2", approvalStatusApproved, past, now)
	pendingLive := mkApp("p3", approvalStatusPending, future, now)
	consumedOld := mkApp("p4", approvalStatusConsumed, future, old)
	consumedNew := mkApp("p5", approvalStatusConsumed, future, now)
	pendingOld := mkApp("p6", approvalStatusPending, future, old)

	mkGrant := func(status string, exp *time.Time, created time.Time) uint {
		g := ElevationGrant{UserID: requester.ID, Username: "deployer", Scope: "all-policy", Reason: "r", Status: status, ExpiresAt: exp, CreatedAt: created}
		require.NoError(t, db.GormDB.Create(&g).Error)
		return g.ID
	}
	gOverdue := mkGrant(elevationStatusActive, &past, now)
	gLive := mkGrant(elevationStatusActive, &future, now)
	gNoExpiry := mkGrant(elevationStatusActive, nil, now)
	gDeniedOld := mkGrant(elevationStatusDenied, &future, old)
	for _, id := range []uint{pendingOverdue, approvedOverdue} {
		_, err := RaiseAttention(AttentionInput{Key: policyApprovalAttentionKey(id), Kind: "approval", Source: "policy", Severity: AttentionHigh, Title: "x"})
		require.NoError(t, err)
	}
	_, err := RaiseAttention(AttentionInput{Key: policyBreakGlassAttentionKey(gOverdue), Kind: "break_glass", Source: "policy", Severity: AttentionHigh, Title: "x"})
	require.NoError(t, err)

	policyExpireStale(now)

	status := func(id uint) string {
		var a ApprovalRequest
		if err := db.GormDB.First(&a, id).Error; err != nil {
			return "gone"
		}
		return a.Status
	}
	gstatus := func(id uint) string {
		var g ElevationGrant
		if err := db.GormDB.First(&g, id).Error; err != nil {
			return "gone"
		}
		return g.Status
	}
	assert.Equal(t, approvalStatusExpired, status(pendingOverdue))
	assert.Equal(t, approvalStatusExpired, status(approvedOverdue), "approved but unused requests expire too")
	assert.Equal(t, approvalStatusPending, status(pendingLive))
	assert.Equal(t, "gone", status(consumedOld), "old finished requests are purged")
	assert.Equal(t, approvalStatusConsumed, status(consumedNew))
	assert.Equal(t, approvalStatusPending, status(pendingOld), "pending requests are never purged by age")
	assert.Equal(t, elevationStatusExpired, gstatus(gOverdue))
	assert.Equal(t, elevationStatusActive, gstatus(gLive))
	assert.Equal(t, elevationStatusActive, gstatus(gNoExpiry), "a grant without an expiry is left alone")
	assert.Equal(t, "gone", gstatus(gDeniedOld))
	var att AttentionItem
	require.NoError(t, db.GormDB.Where("item_key = ?", policyApprovalAttentionKey(pendingOverdue)).First(&att).Error)
	assert.Equal(t, AttentionResolved, att.Status)
	att = AttentionItem{}
	require.NoError(t, db.GormDB.Where("item_key = ?", policyBreakGlassAttentionKey(gOverdue)).First(&att).Error)
	assert.Equal(t, AttentionResolved, att.Status)
	assert.Len(t, policyAuditRows(t, "APPROVAL_EXPIRED"), 2)
	assert.Len(t, policyAuditRows(t, "BREAK_GLASS_EXPIRED"), 1)

	// The row cap trims the oldest rows, at most 500 per pass, and is a no-op under the cap.
	rows := make([]ElevationGrant, 0, 620)
	for i := 0; i < 620; i++ {
		rows = append(rows, ElevationGrant{UserID: 1, Username: fmt.Sprintf("u%d", i), Scope: "all-policy", Reason: "r", Status: elevationStatusRevoked, CreatedAt: now})
	}
	require.NoError(t, db.GormDB.CreateInBatches(&rows, 100).Error)
	var before int64
	require.NoError(t, db.GormDB.Model(&ElevationGrant{}).Count(&before).Error)
	policyPruneCap(&ElevationGrant{}, int(before)+10)
	var after int64
	require.NoError(t, db.GormDB.Model(&ElevationGrant{}).Count(&after).Error)
	assert.Equal(t, before, after, "under the cap nothing is removed")
	policyPruneCap(&ElevationGrant{}, 0)
	require.NoError(t, db.GormDB.Model(&ElevationGrant{}).Count(&after).Error)
	assert.Equal(t, before-500, after, "a single pass removes at most 500 rows")
	var oldest ElevationGrant
	require.NoError(t, db.GormDB.Order("id asc").First(&oldest).Error)
	assert.Greater(t, oldest.ID, uint(500), "the oldest rows go first")

	// The worker expires once at start and stops with its context.
	require.NoError(t, db.GormDB.Model(&ApprovalRequest{}).Where("id = ?", pendingLive).Update("expires_at", past).Error)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	policyExpiryWorker(ctx, nil)
	assert.Equal(t, approvalStatusExpired, status(pendingLive))
}

func TestCov2UpdatesPolicyAuditOutcome(t *testing.T) {
	_, _, requester, _ := cov2UpdatesApprovalsEnv(t)
	alerts := cov2UpdatesCaptureAlerts(t)

	policyAuditOutcome(nil, "R", PolicyEvalResult{Violations: []PolicyViolation{{RuleID: "x"}}})
	assert.Empty(t, *alerts)
	assert.Empty(t, policyAuditRows(t, "POLICY_DENY"))

	policyAuditOutcome(requester, "Container:a", PolicyEvalResult{})
	assert.Empty(t, *alerts)
	assert.Empty(t, policyAuditRows(t, "POLICY_WARN"))

	policyAuditOutcome(requester, "Container:a", PolicyEvalResult{Warnings: []PolicyViolation{{RuleID: "w1"}, {RuleID: "w2"}}})
	rows := policyAuditRows(t, "POLICY_WARN")
	require.Len(t, rows, 1)
	assert.Contains(t, rows[0].Details+rows[0].Message, "w1, w2")
	assert.Empty(t, *alerts, "warnings do not alert")

	policyAuditOutcome(requester, "Container:b", PolicyEvalResult{
		BreakGlassUsed: true, BreakGlassIDs: []uint{3, 4},
		Violations: []PolicyViolation{{RuleID: "v1"}, {RuleID: "v2"}},
		Warnings:   []PolicyViolation{{RuleID: "ignored"}},
	})
	require.Len(t, policyAuditRows(t, "BREAK_GLASS_USED"), 1)
	deny := policyAuditRows(t, "POLICY_DENY")
	require.Len(t, deny, 1)
	assert.Contains(t, deny[0].Details+deny[0].Message, "v1, v2")
	assert.Equal(t, []string{"policy_deny:Container:b"}, *alerts)
	assert.Len(t, policyAuditRows(t, "POLICY_WARN"), 1, "a denial does not also log the warnings")
}

func TestCov2UpdatesPolicyOpGuardEdgeCases(t *testing.T) {
	_, _, requester, _ := cov2UpdatesApprovalsEnv(t)
	ctx := context.Background()
	oc := func(claims *UserClaims, params map[string]string) OpContext {
		return OpContext{Ctx: ctx, Claims: claims, Params: params}
	}

	// Nothing to evaluate: no claims, unknown operation, targets that do not exist.
	assert.Nil(t, policyOpGuard(oc(nil, nil), Operation{ID: "stack.deploy"}))
	assert.Nil(t, policyOpGuard(oc(requester, nil), Operation{ID: "volume.remove"}))
	assert.Nil(t, policyOpGuard(oc(requester, map[string]string{"container": "ghost"}), Operation{ID: opRecreate}))
	assert.Nil(t, policyOpGuard(oc(requester, map[string]string{"container": "ghost"}), Operation{ID: opDuplicate}))
	assert.Nil(t, policyOpGuard(oc(requester, map[string]string{"stack": "ghost"}), Operation{ID: "stack.deploy"}))
	assert.Nil(t, policyOpGuard(oc(requester, map[string]string{"stack": "ghost"}), Operation{ID: "stack.down"}))
	assert.Nil(t, policyOpGuard(oc(requester, map[string]string{"container": "ghost"}), Operation{ID: "container.remove"}))

	// A stack whose compose file cannot be evaluated is blocked, never waved through.
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "broken", ComposeContent: "services: [unclosed"}).Error)
	fs := policyOpGuard(oc(requester, map[string]string{"stack": "broken"}), Operation{ID: "stack.deploy"})
	require.Len(t, fs, 1)
	assert.Equal(t, "policy_unevaluable", fs[0].Code)
	assert.Equal(t, SeverityBlock, fs[0].Severity)

	var chain strings.Builder
	chain.WriteString("services:\n")
	for i := 0; i < policyMaxExtendsDepth+2; i++ {
		fmt.Fprintf(&chain, "  s%d:\n    extends: s%d\n", i, i+1)
	}
	fmt.Fprintf(&chain, "  s%d:\n    image: x\n    privileged: true\n", policyMaxExtendsDepth+2)
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "chained", ComposeContent: chain.String()}).Error)
	fs = policyOpGuard(oc(requester, map[string]string{"stack": "chained"}), Operation{ID: "stack.deploy"})
	require.Len(t, fs, 1)
	assert.Equal(t, "policy_unevaluable", fs[0].Code, "an extends chain that hides a privileged base is refused")
	assert.Contains(t, fs[0].Message, "extends chain")

	// A privileged service behind a short extends chain is denied.
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "extended", ComposeContent: "services:\n  base:\n    image: x\n    privileged: true\n  app:\n    extends: base\n"}).Error)
	fs = policyOpGuard(oc(requester, map[string]string{"stack": "extended"}), Operation{ID: "stack.deploy"})
	var denied bool
	for _, f := range fs {
		if f.Code == "policy.no_privileged" && f.Severity == SeverityBlock {
			denied = true
		}
	}
	assert.True(t, denied, "findings: %+v", fs)

	// An approval rule on a team-owned stack records the owning team on the request.
	cov2UpdatesPolicyRule(t, "cov2.approve_shop", policyEffectRequireApproval, `{"field":"name","op":"equals","value":"shop-app"}`)
	compose := "services:\n  app:\n    image: ghcr.io/acme/app:1\n    labels:\n      lighthouse.owner: deployers\n"
	require.NoError(t, db.GormDB.Create(&db.Stack{Name: "shop", ComposeContent: compose}).Error)
	fs = policyOpGuard(oc(requester, map[string]string{"stack": "shop"}), Operation{ID: "stack.deploy"})
	var created bool
	for _, f := range fs {
		if f.Code == "approval_request_created" {
			created = true
		}
	}
	assert.True(t, created, "findings: %+v", fs)
	var req ApprovalRequest
	require.NoError(t, db.GormDB.Where("resource = ?", "Stack:shop").First(&req).Error)
	assert.Equal(t, uint(1), req.OwnerTeamID, "the team that owns the workload is recorded for team approvers")
	assert.Equal(t, requester.ID, req.RequesterUserID)
	var triggers []PolicyViolation
	require.NoError(t, json.Unmarshal([]byte(req.FindingsJSON), &triggers))
	require.Len(t, triggers, 1)
	assert.Equal(t, "cov2.approve_shop", triggers[0].RuleID)

	// A dry run reports the requirement without creating a request.
	before := cov2UpdatesCount(t, &ApprovalRequest{}, "1 = 1")
	dry := oc(requester, map[string]string{"stack": "shop"})
	dry.DryRun = true
	fs = policyOpGuard(dry, Operation{ID: "stack.deploy"})
	assert.NotEmpty(t, fs)
	assert.Equal(t, before, cov2UpdatesCount(t, &ApprovalRequest{}, "1 = 1"))

	// stack.down evaluates a delete action for the stack.
	cov2UpdatesPolicyRule(t, "cov2.no_down", policyEffectDeny, `{"field":"name","op":"equals","value":"shop"}`, policyActionDelete)
	fs = policyOpGuard(oc(requester, map[string]string{"stack": "shop"}), Operation{ID: "stack.down"})
	var blockedDown bool
	for _, f := range fs {
		if f.Code == "cov2.no_down" && f.Severity == SeverityBlock {
			blockedDown = true
		}
	}
	assert.True(t, blockedDown, "findings: %+v", fs)
}
