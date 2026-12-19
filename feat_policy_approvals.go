package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/moby/moby/client"
	"gorm.io/gorm"
)

func init() {
	RegisterOpGuard(policyOpGuard)
	RegisterAttentionSubjectRule("approval", policyApprovalAttentionVisible)
	RegisterAttentionSubjectRule("break_glass", policyBreakGlassAttentionVisible)
	RegisterFeatureWorker("policy-expiry", policyExpiryWorker)
}

var policyAlertHook = func(eventType, subject, details string) {
	if alerts.Global != nil {
		alerts.Global.TriggerContainerEvent(eventType, subject, details)
	}
}

func policyTeamApproversEnabled() bool {
	if db.GormDB == nil {
		return false
	}
	return GetFeatureSettingBool(policySettingTeamApprovers, false)
}

func policyApprovalAttentionVisible(c *UserClaims, item AttentionItem) bool {
	if c == nil {
		return false
	}
	if c.IsAdmin {
		return true
	}
	if item.Owner != "" && item.Owner == c.Username {
		return true
	}
	if policyTeamApproversEnabled() && item.EvidenceJSON != "" {
		var ev map[string]interface{}
		if json.Unmarshal([]byte(item.EvidenceJSON), &ev) == nil {
			if tidF, ok := ev["owner_team_id"].(float64); ok && tidF > 0 {
				callerTeamID, _ := policyCallerTeam(c)
				if callerTeamID != 0 && callerTeamID == uint(tidF) {
					return true
				}
			}
		}
	}
	return false
}

func policyBreakGlassAttentionVisible(c *UserClaims, item AttentionItem) bool {
	if c == nil {
		return false
	}
	if c.IsAdmin {
		return true
	}
	return item.Owner != "" && item.Owner == c.Username
}

// ─── deterministic parameter hashing ─────────────────────────────────────────

func policySHA256Hex(v interface{}) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func policyCreateRequestHash(req ContainerCreateRequest) string {
	clean := req
	clean.ApprovalID = 0
	return policySHA256Hex(struct {
		Kind string                 `json:"kind"`
		Req  ContainerCreateRequest `json:"req"`
	}{Kind: "container.create", Req: clean})
}

func policyStackParamsHash(op, stackName, composeYAML, envContent string) string {
	return policySHA256Hex(struct {
		Kind    string `json:"kind"`
		Stack   string `json:"stack"`
		Compose string `json:"compose"`
		Env     string `json:"env"`
	}{Kind: op, Stack: stackName, Compose: composeYAML, Env: envContent})
}

func policySpecParamsHash(op, target, newName string, spec ContainerSpec) string {
	return policySHA256Hex(struct {
		Kind    string        `json:"kind"`
		Target  string        `json:"target"`
		NewName string        `json:"new_name,omitempty"`
		Spec    ContainerSpec `json:"spec"`
	}{Kind: op, Target: target, NewName: newName, Spec: spec})
}

func policyGenericParamsHash(op, resource string, params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		if k == "approval_id" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([][2]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, [2]string{k, params[k]})
	}
	return policySHA256Hex(struct {
		Kind     string      `json:"kind"`
		Resource string      `json:"resource"`
		Params   [][2]string `json:"params"`
	}{Kind: op, Resource: resource, Params: pairs})
}

// ─── approval lifecycle ──────────────────────────────────────────────────────

func policyApprovalAttentionKey(id uint) string {
	return "approval:" + strconv.FormatUint(uint64(id), 10)
}

func policyBreakGlassAttentionKey(id uint) string {
	return "break_glass:" + strconv.FormatUint(uint64(id), 10)
}

func policyCreateApprovalRequest(
	claims *UserClaims,
	kind, opID, resource, paramsJSON, paramsHash string,
	ownerTeamID uint,
	reason string,
	findings []PolicyViolation,
) (*ApprovalRequest, bool, error) {
	if db.GormDB == nil {
		return nil, false, errors.New("database is unavailable")
	}
	if claims == nil || claims.ID == 0 {
		return nil, false, errors.New("authenticated requester is required")
	}
	now := time.Now()

	// Reuse an existing non-expired pending approval for the same caller & exact payload.
	var existing ApprovalRequest
	err := db.GormDB.Where(
		"requester_user_id = ? AND kind = ? AND op_id = ? AND params_hash = ? AND status = ? AND expires_at > ?",
		claims.ID, kind, opID, paramsHash, approvalStatusPending, now,
	).Order("id desc").First(&existing).Error
	if err == nil {
		return &existing, true, nil
	}

	findingsBytes, _ := json.Marshal(findings)
	if len(findingsBytes) == 0 {
		findingsBytes = []byte("[]")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "Policy approval required for " + resource
	}
	if len(reason) > 500 {
		reason = reason[:500]
	}

	req := ApprovalRequest{
		Kind:            kind,
		OpID:            opID,
		Resource:        resource,
		ParamsJSON:      paramsJSON,
		ParamsHash:      paramsHash,
		RequesterUserID: claims.ID,
		RequesterName:   claims.Username,
		OwnerTeamID:     ownerTeamID,
		Reason:          reason,
		FindingsJSON:    string(findingsBytes),
		Status:          approvalStatusPending,
		ExpiresAt:       now.Add(policyApprovalTTL),
	}
	if err := db.GormDB.Create(&req).Error; err != nil {
		return nil, false, err
	}

	_, _ = RaiseAttention(AttentionInput{
		Key:      policyApprovalAttentionKey(req.ID),
		Kind:     "approval",
		Source:   "policy",
		Severity: AttentionHigh,
		Title:    fmt.Sprintf("Approval requested by %s: %s", claims.Username, resource),
		Detail:   reason,
		Evidence: map[string]interface{}{
			"approval_id":   req.ID,
			"kind":          kind,
			"op_id":         opID,
			"requester_id":  claims.ID,
			"owner_team_id": ownerTeamID,
		},
		Actions: []AttentionAction{
			{Label: "Review approvals", URL: "/approvals"},
		},
		SubjectKind: "approval",
		Subject:     resource,
		Owner:       claims.Username,
	})

	logAudit(claims.ID, claims.Username, "APPROVAL_REQUESTED", fmt.Sprintf("Approval:%d (%s)", req.ID, resource), "Pending", reason)
	return &req, false, nil
}

func policyCanApprove(caller *UserClaims, req ApprovalRequest) bool {
	if caller == nil || !caller.IsActive {
		return false
	}
	if caller.ID == req.RequesterUserID {
		return false
	}
	if caller.IsAdmin {
		return true
	}
	if policyTeamApproversEnabled() && req.OwnerTeamID != 0 {
		callerTeamID, _ := policyCallerTeam(caller)
		if callerTeamID != 0 && callerTeamID == req.OwnerTeamID {
			return true
		}
	}
	return false
}

func policyDecideApproval(caller *UserClaims, approvalID uint, approve bool, note string) (*ApprovalRequest, int, error) {
	if db.GormDB == nil {
		return nil, 500, errors.New("database is unavailable")
	}
	var req ApprovalRequest
	if err := db.GormDB.First(&req, approvalID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, 404, errors.New("approval request not found")
		}
		return nil, 500, err
	}
	if caller.ID == req.RequesterUserID {
		logAudit(caller.ID, caller.Username, "APPROVAL_SELF_DENIED", fmt.Sprintf("Approval:%d", req.ID), "Forbidden", "Requester attempted self-approval")
		return nil, 403, errors.New("requester cannot approve or decide their own approval request")
	}
	if !policyCanApprove(caller, req) {
		return nil, 403, errors.New("only an administrator or authorised team approver may decide this request")
	}
	if req.Status != approvalStatusPending {
		return nil, 409, fmt.Errorf("approval request is already %s", req.Status)
	}
	now := time.Now()
	if !req.ExpiresAt.After(now) {
		_ = db.GormDB.Model(&ApprovalRequest{}).Where("id = ? AND status = ?", req.ID, approvalStatusPending).Update("status", approvalStatusExpired).Error
		_, _ = ResolveAttention(policyApprovalAttentionKey(req.ID), "approval expired")
		return nil, 409, errors.New("approval request has expired")
	}

	newStatus := approvalStatusDenied
	auditAction := "APPROVAL_DENIED"
	if approve {
		newStatus = approvalStatusApproved
		auditAction = "APPROVAL_APPROVED"
	}
	note = strings.TrimSpace(note)
	if len(note) > 500 {
		note = note[:500]
	}

	res := db.GormDB.Model(&ApprovalRequest{}).
		Where("id = ? AND status = ?", req.ID, approvalStatusPending).
		Updates(map[string]interface{}{
			"status":          newStatus,
			"decided_by":      caller.ID,
			"decided_by_name": caller.Username,
			"decision_note":   note,
			"decided_at":      &now,
		})
	if res.Error != nil {
		return nil, 500, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, 409, errors.New("approval request was decided concurrently")
	}
	_ = db.GormDB.First(&req, req.ID).Error
	_, _ = ResolveAttention(policyApprovalAttentionKey(req.ID), "decided: "+newStatus)
	logAudit(caller.ID, caller.Username, auditAction, fmt.Sprintf("Approval:%d (%s)", req.ID, req.Resource), "Success", note)
	return &req, 200, nil
}

func policyCheckApprovalValid(approvalID uint, callerID int, expectedHash string) (*ApprovalRequest, error) {
	if db.GormDB == nil {
		return nil, errors.New("database is unavailable")
	}
	var req ApprovalRequest
	if err := db.GormDB.First(&req, approvalID).Error; err != nil {
		return nil, errors.New("approval request not found")
	}
	if req.RequesterUserID != callerID {
		return nil, errors.New("approval belongs to a different user")
	}
	switch req.Status {
	case approvalStatusPending:
		return nil, errors.New("approval request is still pending")
	case approvalStatusDenied:
		return nil, errors.New("approval request was denied")
	case approvalStatusConsumed:
		return nil, errors.New("approval request has already been consumed")
	case approvalStatusExpired:
		return nil, errors.New("approval request has expired")
	case approvalStatusApproved:
	default:
		return nil, fmt.Errorf("invalid approval status %q", req.Status)
	}
	now := time.Now()
	if !req.ExpiresAt.After(now) {
		_ = db.GormDB.Model(&ApprovalRequest{}).Where("id = ? AND status = ?", req.ID, approvalStatusApproved).Update("status", approvalStatusExpired).Error
		return nil, errors.New("approval request has expired")
	}
	if req.ParamsHash != expectedHash {
		return nil, errors.New("approval parameters do not match this request")
	}
	return &req, nil
}

func policyVerifyAndConsumeApproval(approvalID uint, callerID int, callerName, expectedHash string) (*ApprovalRequest, error) {
	req, err := policyCheckApprovalValid(approvalID, callerID, expectedHash)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	res := db.GormDB.Model(&ApprovalRequest{}).
		Where("id = ? AND status = ? AND requester_user_id = ? AND params_hash = ? AND expires_at > ?",
			approvalID, approvalStatusApproved, callerID, expectedHash, now).
		Updates(map[string]interface{}{
			"status":      approvalStatusConsumed,
			"consumed_at": &now,
		})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, errors.New("approval could not be consumed (expired, mismatched, or already used)")
	}
	_ = db.GormDB.First(req, approvalID).Error
	logAudit(callerID, callerName, "APPROVAL_CONSUMED", fmt.Sprintf("Approval:%d (%s)", req.ID, req.Resource), "Success", "Single-use approval consumed")
	return req, nil
}

// ─── break-glass lifecycle ───────────────────────────────────────────────────

func policyNormalizeBreakGlassScope(scope string) (string, error) {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		return "", errors.New("scope is required (use \"all-policy\" or comma-separated rule IDs)")
	}
	if scope == "all-policy" || scope == "*" {
		return "all-policy", nil
	}
	parts := strings.Split(scope, ",")
	var clean []string
	seen := map[string]bool{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if len(p) > 80 {
			return "", errors.New("scope rule ID is too long")
		}
		if !seen[p] {
			seen[p] = true
			clean = append(clean, p)
		}
	}
	if len(clean) == 0 {
		return "", errors.New("scope must name at least one rule ID or \"all-policy\"")
	}
	return strings.Join(clean, ","), nil
}

func policyRequestBreakGlass(claims *UserClaims, scope, reason string, durationMinutes int) (*ElevationGrant, error) {
	if db.GormDB == nil {
		return nil, errors.New("database is unavailable")
	}
	if claims == nil || claims.ID == 0 {
		return nil, errors.New("authentication required")
	}
	cleanScope, err := policyNormalizeBreakGlassScope(scope)
	if err != nil {
		return nil, err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, errors.New("reason is required for break-glass elevation")
	}
	if len(reason) > 500 {
		reason = reason[:500]
	}
	if durationMinutes <= 0 {
		durationMinutes = 60
	}
	if durationMinutes > int(policyMaxBreakGlass/time.Minute) {
		return nil, fmt.Errorf("break-glass duration cannot exceed %d minutes (8 hours)", int(policyMaxBreakGlass/time.Minute))
	}

	grant := ElevationGrant{
		UserID:          claims.ID,
		Username:        claims.Username,
		Scope:           cleanScope,
		Reason:          reason,
		Status:          elevationStatusPending,
		DurationMinutes: durationMinutes,
	}
	if err := db.GormDB.Create(&grant).Error; err != nil {
		return nil, err
	}

	_, _ = RaiseAttention(AttentionInput{
		Key:         policyBreakGlassAttentionKey(grant.ID),
		Kind:        "break_glass",
		Source:      "policy",
		Severity:    AttentionHigh,
		Title:       fmt.Sprintf("Break-glass requested by %s (%d min)", claims.Username, durationMinutes),
		Detail:      fmt.Sprintf("Scope: %s — %s", cleanScope, reason),
		Evidence:    map[string]interface{}{"grant_id": grant.ID, "user_id": claims.ID, "scope": cleanScope},
		Actions:     []AttentionAction{{Label: "Review break-glass", URL: "/approvals"}},
		SubjectKind: "break_glass",
		Subject:     claims.Username,
		Owner:       claims.Username,
	})
	logAudit(claims.ID, claims.Username, "BREAK_GLASS_REQUESTED", fmt.Sprintf("Elevation:%d", grant.ID), "Pending", fmt.Sprintf("scope=%s duration=%dm reason=%s", cleanScope, durationMinutes, reason))
	return &grant, nil
}

func policyGrantBreakGlass(admin *UserClaims, grantID uint, durationMinutes int) (*ElevationGrant, int, error) {
	if db.GormDB == nil {
		return nil, 500, errors.New("database is unavailable")
	}
	if admin == nil || !admin.IsAdmin {
		return nil, 403, errors.New("admin access required to grant break-glass elevation")
	}
	var grant ElevationGrant
	if err := db.GormDB.First(&grant, grantID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, 404, errors.New("elevation request not found")
		}
		return nil, 500, err
	}
	if grant.UserID == admin.ID {
		logAudit(admin.ID, admin.Username, "BREAK_GLASS_SELF_DENIED", fmt.Sprintf("Elevation:%d", grant.ID), "Forbidden", "Requester attempted self-grant")
		return nil, 403, errors.New("requester cannot grant their own break-glass elevation")
	}
	if grant.Status != elevationStatusPending {
		return nil, 409, fmt.Errorf("elevation request is already %s", grant.Status)
	}

	durMin := grant.DurationMinutes
	if durationMinutes > 0 {
		durMin = durationMinutes
	}
	if durMin <= 0 {
		durMin = 60
	}
	if durMin > int(policyMaxBreakGlass/time.Minute) {
		return nil, 400, fmt.Errorf("break-glass duration cannot exceed %d minutes (8 hours)", int(policyMaxBreakGlass/time.Minute))
	}

	now := time.Now()
	exp := now.Add(time.Duration(durMin) * time.Minute)
	res := db.GormDB.Model(&ElevationGrant{}).
		Where("id = ? AND status = ?", grant.ID, elevationStatusPending).
		Updates(map[string]interface{}{
			"status":           elevationStatusActive,
			"duration_minutes": durMin,
			"granted_by":       admin.ID,
			"granted_by_name":  admin.Username,
			"starts_at":        &now,
			"expires_at":       &exp,
		})
	if res.Error != nil {
		return nil, 500, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, 409, errors.New("elevation request was updated concurrently")
	}
	_ = db.GormDB.First(&grant, grant.ID).Error

	// Keep active break-glass visible in the attention inbox until expiry or revocation.
	_, _ = RaiseAttention(AttentionInput{
		Key:         policyBreakGlassAttentionKey(grant.ID),
		Kind:        "break_glass",
		Source:      "policy",
		Severity:    AttentionCritical,
		Title:       fmt.Sprintf("Active break-glass elevation for %s (until %s)", grant.Username, exp.UTC().Format("15:04 MST")),
		Detail:      fmt.Sprintf("Granted by %s. Scope: %s. Reason: %s", admin.Username, grant.Scope, grant.Reason),
		Evidence:    map[string]interface{}{"grant_id": grant.ID, "user_id": grant.UserID, "scope": grant.Scope, "expires_at": exp.Format(time.RFC3339)},
		Actions:     []AttentionAction{{Label: "Manage elevation", URL: "/approvals"}},
		SubjectKind: "break_glass",
		Subject:     grant.Username,
		Owner:       grant.Username,
	})
	policyAlertHook("break_glass_granted", grant.Username, fmt.Sprintf("Break-glass granted to %s by %s (scope=%s, %dm): %s", grant.Username, admin.Username, grant.Scope, durMin, grant.Reason))
	logAudit(admin.ID, admin.Username, "BREAK_GLASS_GRANTED", fmt.Sprintf("Elevation:%d (%s)", grant.ID, grant.Username), "Success", fmt.Sprintf("scope=%s duration=%dm", grant.Scope, durMin))
	return &grant, 200, nil
}

func policyDenyBreakGlass(admin *UserClaims, grantID uint) (*ElevationGrant, int, error) {
	if db.GormDB == nil {
		return nil, 500, errors.New("database is unavailable")
	}
	if admin == nil || !admin.IsAdmin {
		return nil, 403, errors.New("admin access required")
	}
	var grant ElevationGrant
	if err := db.GormDB.First(&grant, grantID).Error; err != nil {
		return nil, 404, errors.New("elevation request not found")
	}
	if grant.Status != elevationStatusPending {
		return nil, 409, fmt.Errorf("elevation request is already %s", grant.Status)
	}
	now := time.Now()
	_ = db.GormDB.Model(&ElevationGrant{}).Where("id = ? AND status = ?", grant.ID, elevationStatusPending).Updates(map[string]interface{}{
		"status":          elevationStatusDenied,
		"granted_by":      admin.ID,
		"granted_by_name": admin.Username,
		"revoked_at":      &now,
		"revoked_by":      admin.ID,
	}).Error
	_ = db.GormDB.First(&grant, grant.ID).Error
	_, _ = ResolveAttention(policyBreakGlassAttentionKey(grant.ID), "denied by "+admin.Username)
	logAudit(admin.ID, admin.Username, "BREAK_GLASS_DENIED", fmt.Sprintf("Elevation:%d (%s)", grant.ID, grant.Username), "Success", "Break-glass request denied")
	return &grant, 200, nil
}

func policyRevokeBreakGlass(caller *UserClaims, grantID uint) (*ElevationGrant, int, error) {
	if db.GormDB == nil {
		return nil, 500, errors.New("database is unavailable")
	}
	var grant ElevationGrant
	if err := db.GormDB.First(&grant, grantID).Error; err != nil {
		return nil, 404, errors.New("elevation grant not found")
	}
	if !caller.IsAdmin && grant.UserID != caller.ID {
		return nil, 403, errors.New("only an administrator or the grantee may revoke this elevation")
	}
	if grant.Status != elevationStatusActive && grant.Status != elevationStatusPending {
		return nil, 409, fmt.Errorf("elevation is already %s", grant.Status)
	}
	now := time.Now()
	_ = db.GormDB.Model(&ElevationGrant{}).Where("id = ?", grant.ID).Updates(map[string]interface{}{
		"status":     elevationStatusRevoked,
		"revoked_at": &now,
		"revoked_by": caller.ID,
	}).Error
	_ = db.GormDB.First(&grant, grant.ID).Error
	_, _ = ResolveAttention(policyBreakGlassAttentionKey(grant.ID), "revoked by "+caller.Username)
	logAudit(caller.ID, caller.Username, "BREAK_GLASS_REVOKED", fmt.Sprintf("Elevation:%d (%s)", grant.ID, grant.Username), "Success", "Break-glass elevation revoked")
	return &grant, 200, nil
}

// policyExpireStale expires overdue approvals and break-glass grants and
// enforces retention caps.
func policyExpireStale(now time.Time) {
	if db.GormDB == nil {
		return
	}
	var expiredApprovals []ApprovalRequest
	_ = db.GormDB.Where("status IN ? AND expires_at <= ?", []string{approvalStatusPending, approvalStatusApproved}, now).Limit(200).Find(&expiredApprovals).Error
	for _, a := range expiredApprovals {
		_ = db.GormDB.Model(&ApprovalRequest{}).Where("id = ? AND status = ?", a.ID, a.Status).Update("status", approvalStatusExpired).Error
		_, _ = ResolveAttention(policyApprovalAttentionKey(a.ID), "approval expired")
		logAudit(a.RequesterUserID, a.RequesterName, "APPROVAL_EXPIRED", fmt.Sprintf("Approval:%d (%s)", a.ID, a.Resource), "Expired", "Approval expired without being consumed")
	}

	var expiredGrants []ElevationGrant
	_ = db.GormDB.Where("status = ? AND expires_at IS NOT NULL AND expires_at <= ?", elevationStatusActive, now).Limit(200).Find(&expiredGrants).Error
	for _, g := range expiredGrants {
		_ = db.GormDB.Model(&ElevationGrant{}).Where("id = ? AND status = ?", g.ID, elevationStatusActive).Update("status", elevationStatusExpired).Error
		_, _ = ResolveAttention(policyBreakGlassAttentionKey(g.ID), "break-glass expired")
		logAudit(g.UserID, g.Username, "BREAK_GLASS_EXPIRED", fmt.Sprintf("Elevation:%d (%s)", g.ID, g.Username), "Expired", "Break-glass elevation expired")
	}

	cutoff := now.Add(-policyRetentionAge)
	_ = db.GormDB.Where("status IN ? AND created_at < ?", []string{approvalStatusDenied, approvalStatusExpired, approvalStatusConsumed}, cutoff).Delete(&ApprovalRequest{}).Error
	_ = db.GormDB.Where("status IN ? AND created_at < ?", []string{elevationStatusDenied, elevationStatusExpired, elevationStatusRevoked}, cutoff).Delete(&ElevationGrant{}).Error
	policyPruneCap(&ApprovalRequest{}, policyMaxRetentionRows)
	policyPruneCap(&ElevationGrant{}, policyMaxRetentionRows)
}

func policyPruneCap(model interface{}, keep int) {
	if db.GormDB == nil {
		return
	}
	var count int64
	if err := db.GormDB.Model(model).Count(&count).Error; err != nil || count <= int64(keep) {
		return
	}
	excess := int(count) - keep
	if excess > 500 {
		excess = 500
	}
	var ids []uint
	_ = db.GormDB.Model(model).Order("id asc").Limit(excess).Pluck("id", &ids).Error
	if len(ids) > 0 {
		_ = db.GormDB.Delete(model, ids).Error
	}
}

func policyExpiryWorker(ctx context.Context, _ *client.Client) {
	policyExpireStale(time.Now())
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			policyExpireStale(now)
		}
	}
}

// ─── audit & OpGuard enforcement ─────────────────────────────────────────────

func policyAuditOutcome(claims *UserClaims, resource string, res PolicyEvalResult) {
	if claims == nil {
		return
	}
	if res.BreakGlassUsed {
		logAudit(claims.ID, claims.Username, "BREAK_GLASS_USED", resource, "Bypass",
			fmt.Sprintf("Break-glass elevation %v bypassed policy deny rules", res.BreakGlassIDs))
	}
	if len(res.Violations) > 0 {
		codes := make([]string, 0, len(res.Violations))
		for _, v := range res.Violations {
			codes = append(codes, v.RuleID)
		}
		detail := strings.Join(codes, ", ")
		logAudit(claims.ID, claims.Username, "POLICY_DENY", resource, "Denied", detail)
		policyAlertHook("policy_deny", resource, detail)
	} else if len(res.Warnings) > 0 {
		codes := make([]string, 0, len(res.Warnings))
		for _, w := range res.Warnings {
			codes = append(codes, w.RuleID)
		}
		logAudit(claims.ID, claims.Username, "POLICY_WARN", resource, "Warn", strings.Join(codes, ", "))
	}
}

func policyMergeQuota(res *PolicyEvalResult, q *PolicyQuotaCheck) {
	if q == nil {
		return
	}
	res.Quota = q
	if !q.Allowed {
		qvs := policyQuotaViolations(q)
		res.Violations = append(res.Violations, qvs...)
		res.Allowed = false
		res.Decision = policyEffectDeny
	}
}

func policyEnforceOpResult(
	oc OpContext,
	opID, resource, paramsHash string,
	ownerTeamID uint,
	res PolicyEvalResult,
	q *PolicyQuotaCheck,
) []Finding {
	if ownerTeamID == 0 && oc.Claims != nil {
		ownerTeamID, _ = policyCallerTeam(oc.Claims)
	}
	policyMergeQuota(&res, q)

	if len(res.Violations) == 0 && res.ApprovalRequired {
		if oc.ApprovalID > 0 {
			var err error
			if oc.DryRun {
				_, err = policyCheckApprovalValid(oc.ApprovalID, oc.Claims.ID, paramsHash)
			} else {
				_, err = policyVerifyAndConsumeApproval(oc.ApprovalID, oc.Claims.ID, oc.Claims.Username, paramsHash)
			}
			if err == nil {
				res.ApprovalRequired = false
				res.ApprovalTriggers = nil
				res.Allowed = true
				if len(res.Warnings) > 0 {
					res.Decision = policyEffectWarn
				} else {
					res.Decision = "allow"
				}
			} else {
				return []Finding{{
					Severity: SeverityBlock,
					Code:     "approval_invalid",
					Message:  err.Error(),
				}}
			}
		} else if !oc.DryRun {
			pJSON, _ := json.Marshal(redactParams(Operation{ID: opID}, oc.Params))
			req, _, err := policyCreateApprovalRequest(
				oc.Claims, "operation", opID, resource, string(pJSON), paramsHash,
				ownerTeamID, "Policy requires approval for "+opID+" on "+resource, res.ApprovalTriggers,
			)
			if err == nil {
				findings := policyToOpFindings(res)
				findings = append(findings, Finding{
					Severity: SeverityInfo,
					Code:     "approval_request_created",
					Message:  fmt.Sprintf("Approval request #%d created; re-run with approval_id=%d once approved.", req.ID, req.ID),
				})
				return findings
			}
		}
	}

	if !oc.DryRun {
		policyAuditOutcome(oc.Claims, resource, res)
	}
	return policyToOpFindings(res)
}

func policyOpGuard(oc OpContext, op Operation) []Finding {
	if oc.Claims == nil {
		return nil
	}
	switch op.ID {
	case opRecreate:
		ec, err := loadEditContext(oc)
		if err != nil {
			return nil
		}
		oldW := policyWorkloadFromContainerSpec(ec.Old, policyActionUpdate)
		newW := policyWorkloadFromContainerSpec(ec.New, policyActionUpdate)
		res := policyEvaluateUpdate(oc.Claims, oldW, newW)
		q := policyCheckUpdateQuota(oc.Ctx, oc.Cli, oc.Claims, oldW, newW)
		hash := policySpecParamsHash(op.ID, ec.Target.Name, "", ec.New)
		return policyEnforceOpResult(oc, op.ID, "Container:"+ec.Target.Name, hash, newW.OwnerTeamID, res, q)

	case opDuplicate:
		ec, err := duplicateContext(oc)
		if err != nil {
			return nil
		}
		newW := policyWorkloadFromContainerSpec(ec.New, policyActionCreate)
		res := policyEvaluateWorkloads(oc.Claims, []PolicyWorkload{newW})
		q := policyCheckQuota(oc.Ctx, oc.Cli, oc.Claims, []PolicyWorkload{newW}, "")
		hash := policySpecParamsHash(op.ID, ec.Target.Name, oc.Params["name"], ec.New)
		return policyEnforceOpResult(oc, op.ID, "Container:"+ec.New.Name, hash, newW.OwnerTeamID, res, q)

	case "stack.deploy":
		stack, err := findStackParam(oc.Params["stack"])
		if err != nil {
			return nil
		}
		workloads, parseErr := policyWorkloadsFromCompose(stack.Name, stack.ComposeContent, stack.EnvContent)
		if errors.Is(parseErr, errEmptyCompose) {
			return nil
		}
		if parseErr != nil {
			return []Finding{{
				Severity: SeverityBlock,
				Code:     "policy_unevaluable",
				Message:  "Policy could not evaluate the compose file: " + parseErr.Error(),
			}}
		}
		res := policyEvaluateWorkloads(oc.Claims, workloads)
		q := policyCheckQuota(oc.Ctx, oc.Cli, oc.Claims, workloads, stack.Name)
		var teamID uint
		for _, w := range workloads {
			if w.OwnerTeamID > 0 {
				teamID = w.OwnerTeamID
				break
			}
		}
		hash := policyStackParamsHash(op.ID, stack.Name, stack.ComposeContent, stack.EnvContent)
		return policyEnforceOpResult(oc, op.ID, "Stack:"+stack.Name, hash, teamID, res, q)

	case "stack.down":
		stack, err := findStackParam(oc.Params["stack"])
		if err != nil {
			return nil
		}
		own := ResolveOwnership(kindStack, stack.Name, "", nil)
		w := PolicyWorkload{
			Kind:        "compose_service",
			Action:      policyActionDelete,
			Name:        stack.Name,
			StackName:   stack.Name,
			Environment: own.Environment,
			OwnerTeam:   own.OwnerTeam,
			OwnerTeamID: own.OwnerTeamID,
		}
		if w.Environment == "" && strings.TrimSpace(stack.ComposeContent) != "" {
			if workloads, pErr := policyWorkloadsFromCompose(stack.Name, stack.ComposeContent, stack.EnvContent); pErr == nil {
				for _, cw := range workloads {
					if cw.Environment == "prod" {
						w.Environment = "prod"
						break
					}
				}
			}
		}
		res := policyEvaluateWorkloads(oc.Claims, []PolicyWorkload{w})
		hash := policyGenericParamsHash(op.ID, stack.Name, oc.Params)
		return policyEnforceOpResult(oc, op.ID, "Stack:"+stack.Name, hash, w.OwnerTeamID, res, nil)

	case "container.remove":
		target, aerr := resolveOpContainer(oc, "remove")
		if aerr != nil || target == nil {
			return nil
		}
		labels := map[string]string{}
		if oc.Cli != nil && target.NodeID == "" {
			ctx, cancel := context.WithTimeout(oc.Ctx, 5*time.Second)
			insp, err := oc.Cli.ContainerInspect(ctx, target.ID, client.ContainerInspectOptions{})
			cancel()
			if err == nil && insp.Container.Config != nil && insp.Container.Config.Labels != nil {
				labels = insp.Container.Config.Labels
			}
		}
		w := PolicyWorkload{
			Kind:   "container",
			Action: policyActionDelete,
			Name:   target.Name,
			Image:  target.Image,
			Labels: labels,
		}
		policyFinalizeWorkload(&w)
		res := policyEvaluateWorkloads(oc.Claims, []PolicyWorkload{w})
		hash := policyGenericParamsHash(op.ID, target.Name, oc.Params)
		return policyEnforceOpResult(oc, op.ID, "Container:"+target.Name, hash, w.OwnerTeamID, res, nil)
	}
	return nil
}
