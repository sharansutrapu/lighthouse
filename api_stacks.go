package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// RegisterStackRoutes registers all In-Browser Stack Studio (Docker Compose) routes.
func RegisterStackRoutes(r *echo.Group, cli *client.Client) {
	// GET /stacks - list all stacks and their active status
	r.GET("/stacks", handleGETStacks(cli))

	// GET /stacks/:id - get single stack definition, env, and services
	r.GET("/stacks/:id", handleGETStackByID(cli))

	// POST /stacks - create a new stack definition
	r.POST("/stacks", handlePOSTCreateStack())

	// PUT /stacks/:id - update stack compose/env content
	r.PUT("/stacks/:id", handlePUTUpdateStack())

	// DELETE /stacks/:id - delete stack definition (optional down=true)
	r.DELETE("/stacks/:id", handleDELETEStack(cli))

	// POST /stacks/:id/deploy - deploy stack using `docker compose up -d`
	r.POST("/stacks/:id/deploy", handlePOSTDeployStack(cli))

	// POST /stacks/:id/stop - stop stack containers using `docker compose stop`
	r.POST("/stacks/:id/stop", handlePOSTStopStack(cli))

	// POST /stacks/:id/down - take down stack using `docker compose down`
	r.POST("/stacks/:id/down", handlePOSTDownStack(cli))

	// POST /stacks/:id/restart - restart stack containers
	r.POST("/stacks/:id/restart", handlePOSTRestartStack(cli))

	// POST /stacks/validate - validate compose YAML syntax
	r.POST("/stacks/validate", handlePOSTValidateCompose())
}

// StackResponse enriches db.Stack with live container metrics and counts.
type StackResponse struct {
	db.Stack
	ServiceCount int                      `json:"service_count"`
	RunningCount int                      `json:"running_count"`
	Containers   []map[string]interface{} `json:"containers,omitempty"`
}

func handleGETStacks(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		if !canViewStacks(claims) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}

		var stacks []db.Stack
		if err := db.GormDB.Order("updated_at desc").Find(&stacks).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch stacks"})
		}
		if !canReadStackSecrets(claims) {
			for i := range stacks {
				stacks[i].EnvContent = ""
			}
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 10*time.Second)
		defer cancel()

		// Fetch all containers to match compose project labels
		containersRes, listErr := cli.ContainerList(ctx, client.ContainerListOptions{All: true})
		if listErr != nil {
			log.Printf("[Stack Studio] could not list containers: %v", listErr)
		}
		containersByProject := make(map[string][]container.Summary)
		for _, ctr := range containersRes.Items {
			if proj, ok := ctr.Labels["com.docker.compose.project"]; ok {
				containersByProject[proj] = append(containersByProject[proj], ctr)
			}
		}

		var responses []StackResponse
		for _, s := range stacks {
			resp := StackResponse{Stack: s}
			if listErr != nil {
				// Live state is unknown: keep the last recorded status rather than claim "stopped".
				responses = append(responses, resp)
				continue
			}
			if ctrs, ok := containersByProject[s.Name]; ok {
				resp.ServiceCount = len(ctrs)
				running := 0
				for _, ctr := range ctrs {
					if ctr.State == "running" {
						running++
					}
				}
				resp.RunningCount = running
				if running == len(ctrs) && len(ctrs) > 0 {
					resp.Status = "running"
				} else if running > 0 {
					resp.Status = "partial"
				} else {
					resp.Status = "stopped"
				}
			} else {
				resp.Status = "stopped"
			}
			responses = append(responses, resp)
		}

		if responses == nil {
			responses = []StackResponse{}
		}
		return c.JSON(http.StatusOK, responses)
	}
}

func handleGETStackByID(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims := claimsFromContext(c)
		if claims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		if !canViewStacks(claims) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		var stack db.Stack
		if err := db.GormDB.First(&stack, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		if !canReadStackSecrets(claims) {
			stack.EnvContent = ""
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 10*time.Second)
		defer cancel()

		containersRes, _ := cli.ContainerList(ctx, client.ContainerListOptions{All: true})
		var stackContainers []map[string]interface{}
		running := 0
		for _, ctr := range containersRes.Items {
			if ctr.Labels["com.docker.compose.project"] == stack.Name {
				name := ""
				if len(ctr.Names) > 0 {
					name = strings.TrimPrefix(ctr.Names[0], "/")
				}
				if !claims.IsAdmin && isExcludedContainer(name, ctr.Image) {
					continue
				}
				stackContainers = append(stackContainers, map[string]interface{}{
					"id":      shortContainerID(ctr.ID),
					"name":    name,
					"service": ctr.Labels["com.docker.compose.service"],
					"state":   ctr.State,
					"status":  ctr.Status,
					"image":   ctr.Image,
				})
				if ctr.State == "running" {
					running++
				}
			}
		}

		resp := StackResponse{
			Stack:        stack,
			ServiceCount: len(stackContainers),
			RunningCount: running,
			Containers:   stackContainers,
		}
		return c.JSON(http.StatusOK, resp)
	}
}

func handlePOSTCreateStack() echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !userClaims.IsAdmin && !userClaims.CanCreateDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}

		var req struct {
			Name           string `json:"name"`
			ComposeContent string `json:"compose_content"`
			EnvContent     string `json:"env_content"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
		}

		req.Name = strings.TrimSpace(strings.ToLower(req.Name))
		if !isValidStackName(req.Name) {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Stack name must be 1-64 lowercase letters, digits, '-' or '_' starting with a letter or digit"})
		}
		if req.ComposeContent == "" {
			req.ComposeContent = "version: '3.8'\nservices:\n"
		}
		if stackContentTooLarge(req.ComposeContent, req.EnvContent) {
			return c.JSON(http.StatusRequestEntityTooLarge, map[string]string{"error": "Compose or env content is too large"})
		}

		if policyRes, _, policyStatus, policyErr := policyEnforceStackCompose(c.Request().Context(), nil, userClaims, req.Name, req.ComposeContent, req.EnvContent, policyActionCompose, false, 0); policyStatus != http.StatusOK {
			return c.JSON(policyStatus, map[string]interface{}{
				"error":  policyErr,
				"policy": policyRes,
			})
		}

		stack := db.Stack{
			Name:           req.Name,
			ComposeContent: req.ComposeContent,
			EnvContent:     req.EnvContent,
			Status:         "stopped",
		}
		if err := db.GormDB.Create(&stack).Error; err != nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Stack with this name already exists"})
		}
		recordStackRevision(stack, RevisionSourceCreate, "Created", userClaims.ID, userClaims.Username)

		logAudit(userClaims.ID, userClaims.Username, "CREATE", "Stack:"+req.Name, "Success", "Created stack definition")
		return c.JSON(http.StatusCreated, stack)
	}
}

func handlePUTUpdateStack() echo.HandlerFunc {
	return func(c echo.Context) error {
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		userClaims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !userClaims.IsAdmin && !userClaims.CanEditDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}

		var stack db.Stack
		if err := db.GormDB.First(&stack, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}

		var req struct {
			ComposeContent string `json:"compose_content"`
			EnvContent     string `json:"env_content"`
			Note           string `json:"note"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
		}
		if stackContentTooLarge(req.ComposeContent, req.EnvContent) {
			return c.JSON(http.StatusRequestEntityTooLarge, map[string]string{"error": "Compose or env content is too large"})
		}
		if strings.TrimSpace(req.ComposeContent) == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "compose_content is required"})
		}

		if policyRes, _, policyStatus, policyErr := policyEnforceStackCompose(c.Request().Context(), nil, userClaims, stack.Name, req.ComposeContent, req.EnvContent, policyActionCompose, false, 0); policyStatus != http.StatusOK {
			return c.JSON(policyStatus, map[string]interface{}{
				"error":  policyErr,
				"policy": policyRes,
			})
		}

		stack.ComposeContent = req.ComposeContent
		stack.EnvContent = req.EnvContent
		stack.UpdatedAt = time.Now()
		if err := db.GormDB.Save(&stack).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to update stack"})
		}
		recordStackRevision(stack, RevisionSourceSave, req.Note, userClaims.ID, userClaims.Username)

		logAudit(userClaims.ID, userClaims.Username, "UPDATE", "Stack:"+stack.Name, "Success", "Updated stack compose/env content")
		return c.JSON(http.StatusOK, stack)
	}
}

func handleDELETEStack(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		userClaims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !userClaims.IsAdmin && !userClaims.CanDeleteDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}

		var stack db.Stack
		if err := db.GormDB.First(&stack, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		if !userClaims.IsAdmin && !matchesAuthorizedContainer(userClaims.ID, stack.Name) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Access denied to this stack"})
		}

		if c.QueryParam("down") == "true" {
			if !userClaims.IsAdmin && !CanDelete {
				return c.JSON(http.StatusForbidden, map[string]string{"error": "Host server disabled ALLOW_DELETE flag"})
			}
			out, err := composeRunner(stack.Name, stack.ComposeContent, stack.EnvContent, "down", "--volumes")
			if err != nil {
				logAudit(userClaims.ID, userClaims.Username, "DELETE_FAILED", "Stack:"+stack.Name, "Failed", truncateUTF8(string(out), 2000))
				return c.JSON(http.StatusInternalServerError, withExplanation(map[string]interface{}{
					"error":  "Failed to take down stack before deleting it",
					"output": string(out),
				}, string(out)+"\n"+err.Error()))
			}
		}

		if err := db.GormDB.Delete(&stack).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to delete stack"})
		}
		deleteStackRevisions(stack.ID)
		captureStackToBin(stack, userClaims.ID, userClaims.Username)

		logAudit(userClaims.ID, userClaims.Username, "DELETE", "Stack:"+stack.Name, "Success", "Deleted stack")
		return c.JSON(http.StatusOK, map[string]string{"message": "Stack deleted successfully"})
	}
}

// composeRunner runs docker compose for a stack; tests replace it so no
// container tooling is needed.
var composeRunner = runComposeCommand

// deployStackLocked enforces policy and quota and runs "up" while holding the
// quota lock, so concurrent deployments cannot both pass the same quota check.
func deployStackLocked(ctx context.Context, cli *client.Client, claims *UserClaims, stack db.Stack, approvalID uint) (policyRes PolicyEvalResult, createdApprovalID uint, policyStatus int, policyErr string, out []byte, runErr error) {
	policyQuotaMu.Lock()
	defer policyQuotaMu.Unlock()
	policyRes, createdApprovalID, policyStatus, policyErr = policyEnforceStackCompose(ctx, cli, claims, stack.Name, stack.ComposeContent, stack.EnvContent, policyActionCompose, true, approvalID)
	if policyStatus != http.StatusOK {
		return policyRes, createdApprovalID, policyStatus, policyErr, nil, nil
	}
	out, runErr = composeRunner(stack.Name, stack.ComposeContent, stack.EnvContent, "up", "-d", "--remove-orphans")
	return policyRes, createdApprovalID, policyStatus, policyErr, out, runErr
}

func handlePOSTDeployStack(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		userClaims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !userClaims.IsAdmin && !userClaims.CanCreateDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}

		if !CanStart {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Host server disabled ALLOW_START flag"})
		}

		var approvalID uint
		if rawApp := strings.TrimSpace(c.QueryParam("approval_id")); rawApp != "" {
			if parsed, ok := parseUintParam(rawApp); ok {
				approvalID = parsed
			}
		} else if c.Request().ContentLength != 0 {
			var body struct {
				ApprovalID uint `json:"approval_id"`
			}
			if err := c.Bind(&body); err == nil && body.ApprovalID > 0 {
				approvalID = body.ApprovalID
			}
		}

		var stack db.Stack
		if err := db.GormDB.First(&stack, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}

		policyRes, createdApprovalID, policyStatus, policyErr, out, err := deployStackLocked(c.Request().Context(), cli, userClaims, stack, approvalID)
		if policyStatus != http.StatusOK {
			return c.JSON(policyStatus, map[string]interface{}{
				"error":       policyErr,
				"policy":      policyRes,
				"approval_id": createdApprovalID,
			})
		}
		if err != nil {
			db.GormDB.Model(&stack).Update("status", "failed")
			logAudit(userClaims.ID, userClaims.Username, "DEPLOY_FAILED", "Stack:"+stack.Name, "Failed", truncateUTF8(string(out), 2000))
			alerts.Global.TriggerContainerEvent("deployment_failed", stack.Name, deploymentFailureDetails("Stack", stack.Name, err, out))
			return c.JSON(http.StatusInternalServerError, withExplanation(map[string]interface{}{
				"error":  "Failed to deploy stack",
				"output": string(out),
			}, string(out)+"\n"+err.Error()))
		}

		db.GormDB.Model(&stack).Update("status", "running")
		recordStackDeploy(stack, userClaims.ID, userClaims.Username)
		logAudit(userClaims.ID, userClaims.Username, "DEPLOY", "Stack:"+stack.Name, "Success", "Stack deployed successfully")
		respBody := map[string]interface{}{
			"message": "Stack deployed successfully",
			"output":  string(out),
		}
		if len(policyRes.Warnings) > 0 {
			respBody["policy_warnings"] = policyRes.Warnings
		}
		return c.JSON(http.StatusOK, respBody)
	}
}

func handlePOSTStopStack(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		userClaims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !userClaims.IsAdmin && !userClaims.CanStop {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}
		if !userClaims.IsAdmin && !CanStop {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Host server disabled ALLOW_STOP flag"})
		}

		var stack db.Stack
		if err := db.GormDB.First(&stack, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		if !userClaims.IsAdmin && !matchesAuthorizedContainer(userClaims.ID, stack.Name) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Access denied to this stack"})
		}

		out, err := composeRunner(stack.Name, stack.ComposeContent, stack.EnvContent, "stop")
		if err != nil {
			return c.JSON(http.StatusInternalServerError, withExplanation(map[string]interface{}{
				"error":  "Failed to stop stack",
				"output": string(out),
			}, string(out)+"\n"+err.Error()))
		}

		db.GormDB.Model(&stack).Update("status", "stopped")
		logAudit(userClaims.ID, userClaims.Username, "STOP", "Stack:"+stack.Name, "Success", "Stack stopped")
		return c.JSON(http.StatusOK, map[string]interface{}{
			"message": "Stack stopped",
			"output":  string(out),
		})
	}
}

func handlePOSTDownStack(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		userClaims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !userClaims.IsAdmin && !userClaims.CanDeleteDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}
		if !userClaims.IsAdmin && !CanDelete {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Host server disabled ALLOW_DELETE flag"})
		}

		var approvalID uint
		if rawApp := strings.TrimSpace(c.QueryParam("approval_id")); rawApp != "" {
			if parsed, ok := parseUintParam(rawApp); ok {
				approvalID = parsed
			}
		} else if c.Request().ContentLength != 0 {
			var body struct {
				ApprovalID uint `json:"approval_id"`
			}
			if err := c.Bind(&body); err == nil && body.ApprovalID > 0 {
				approvalID = body.ApprovalID
			}
		}

		var stack db.Stack
		if err := db.GormDB.First(&stack, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		if !userClaims.IsAdmin && !matchesAuthorizedContainer(userClaims.ID, stack.Name) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Access denied to this stack"})
		}

		if policyRes, createdAppID, policyStatus, policyErr := policyEnforceStackDelete(userClaims, stack, approvalID); policyStatus != http.StatusOK {
			return c.JSON(policyStatus, map[string]interface{}{
				"error":       policyErr,
				"policy":      policyRes,
				"approval_id": createdAppID,
			})
		}

		out, err := composeRunner(stack.Name, stack.ComposeContent, stack.EnvContent, "down")
		if err != nil {
			return c.JSON(http.StatusInternalServerError, withExplanation(map[string]interface{}{
				"error":  "Failed to take down stack",
				"output": string(out),
			}, string(out)+"\n"+err.Error()))
		}

		db.GormDB.Model(&stack).Update("status", "stopped")
		logAudit(userClaims.ID, userClaims.Username, "DOWN", "Stack:"+stack.Name, "Success", "Stack taken down")
		return c.JSON(http.StatusOK, map[string]interface{}{
			"message": "Stack taken down",
			"output":  string(out),
		})
	}
}

func handlePOSTRestartStack(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		userClaims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !userClaims.IsAdmin && !userClaims.CanRestart {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}
		if !userClaims.IsAdmin && !CanRestart {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Host server disabled ALLOW_RESTART flag"})
		}

		var stack db.Stack
		if err := db.GormDB.First(&stack, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Stack not found"})
		}
		if !userClaims.IsAdmin && !matchesAuthorizedContainer(userClaims.ID, stack.Name) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Access denied to this stack"})
		}

		out, err := composeRunner(stack.Name, stack.ComposeContent, stack.EnvContent, "restart")
		if err != nil {
			return c.JSON(http.StatusInternalServerError, withExplanation(map[string]interface{}{
				"error":  "Failed to restart stack",
				"output": string(out),
			}, string(out)+"\n"+err.Error()))
		}

		db.GormDB.Model(&stack).Update("status", "running")
		logAudit(userClaims.ID, userClaims.Username, "RESTART", "Stack:"+stack.Name, "Success", "Stack restarted")
		return c.JSON(http.StatusOK, map[string]interface{}{
			"message": "Stack restarted",
			"output":  string(out),
		})
	}
}

func handlePOSTValidateCompose() echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !userClaims.IsAdmin && !canViewStacks(userClaims) {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}
		var req struct {
			ComposeContent string `json:"compose_content"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
		}
		if len(req.ComposeContent) > maxValidateComposeSize {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Compose content exceeds 512 KiB limit"})
		}

		tmpDir, err := os.MkdirTemp("", "lh-validate-*")
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to create temp validation dir"})
		}
		defer os.RemoveAll(tmpDir)

		composePath := filepath.Join(tmpDir, "docker-compose.yml")
		if err := writeFreshFile(composePath, []byte(req.ComposeContent)); err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to write temp compose file"})
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 30*time.Second)
		defer cancel()
		out, err := runComposeCLI(ctx, tmpDir, "-f", composePath, "config", "-q")
		if err != nil {
			if composeBinaryMissing(err) {
				return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "Docker Compose is not available on this host"})
			}
			msg := strings.TrimSpace(strings.ReplaceAll(string(out), composePath, "docker-compose.yml"))
			if msg == "" {
				msg = err.Error()
			}
			return c.JSON(http.StatusBadRequest, map[string]interface{}{
				"valid": false,
				"error": msg,
			})
		}

		respBody := map[string]interface{}{
			"valid":   true,
			"message": "Docker Compose YAML is valid",
		}
		if claims := claimsFromContext(c); claims != nil {
			fresh := *claims
			if db.GormDB != nil && refreshClaimsFromDBOpts(&fresh, false) == nil {
				claims = &fresh
			}
			if sim, simErr := policyRunSimulation(c.Request().Context(), nil, claims, policySimulateInput{ComposeContent: req.ComposeContent}); simErr == nil {
				respBody["policy"] = sim
			}
		}
		return c.JSON(http.StatusOK, respBody)
	}
}

const (
	// maxStackContentBytes bounds what one save may store. Larger than the
	// revision history keeps (maxRevisionContentBytes), which skips such saves.
	maxStackContentBytes   = 4 << 20
	maxValidateComposeSize = 512 * 1024
)

func stackContentTooLarge(compose, env string) bool {
	return len(compose) > maxStackContentBytes || len(env) > maxStackContentBytes
}

func isValidStackName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
		if i == 0 && !isAlphaNum {
			return false
		}
		if !isAlphaNum && ch != '-' && ch != '_' {
			return false
		}
	}
	return true
}

const composeCommandTimeout = 30 * time.Minute

var composeProjectLocks sync.Map // project name -> *sync.Mutex

// composeEnvPrefixes and composeEnvNames are the only variables a compose child
// process inherits. Compose interpolates ${VAR} from its environment, so passing
// LightHouse's own secrets (signing keys, hub tokens) would let anyone who can
// edit a stack copy them into a container.
var (
	composeEnvPrefixes = []string{"DOCKER_", "COMPOSE_", "BUILDKIT_", "XDG_", "LC_"}
	composeEnvNames    = map[string]bool{
		"PATH": true, "HOME": true, "USER": true, "LANG": true, "TZ": true, "TMPDIR": true,
		"TEMP": true, "TMP": true, "SYSTEMROOT": true, "WINDIR": true, "COMSPEC": true,
		"PATHEXT": true, "USERPROFILE": true, "APPDATA": true, "LOCALAPPDATA": true,
		"PROGRAMDATA": true, "PROGRAMFILES": true, "PROGRAMFILES(X86)": true,
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true,
	}
)

func composeEnvironment() []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(name)
		allowed := composeEnvNames[upper]
		for _, prefix := range composeEnvPrefixes {
			if strings.HasPrefix(upper, prefix) {
				allowed = true
			}
		}
		if allowed {
			env = append(env, kv)
		}
	}
	return env
}

func lockComposeProject(name string) func() {
	v, _ := composeProjectLocks.LoadOrStore(name, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// writeFreshFile writes a 0600 file after removing any existing one, so a file
// or symlink planted in a shared temp directory is never written through.
func writeFreshFile(path string, data []byte) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ensurePrivateDir creates dir (0700) and refuses a symlink or anything that
// is not a directory.
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return os.Chmod(dir, 0o700)
}

// composeBinaryMissing reports that neither the compose plugin nor the legacy
// binary could be started (as opposed to compose running and failing).
func composeBinaryMissing(err error) bool {
	return errors.Is(err, exec.ErrNotFound)
}

// composePluginMissing reports that the "docker compose" subcommand itself is
// unavailable, the only case in which the legacy docker-compose binary is tried.
func composePluginMissing(err error, out []byte) bool {
	if composeBinaryMissing(err) {
		return true
	}
	lower := strings.ToLower(string(out))
	return strings.Contains(lower, "is not a docker command") || strings.Contains(lower, "unknown command: docker compose")
}

func execComposeBinary(ctx context.Context, dir, name string, args []string) ([]byte, error) {
	// name is one of two fixed binaries; args are fixed verbs plus a validated
	// project name and a file path generated above, and no shell is involved.
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204
	cmd.Dir = dir
	cmd.Env = composeEnvironment()
	cmd.WaitDelay = 10 * time.Second
	return cmd.CombinedOutput()
}

// runComposeCLI runs "docker compose <args>" in dir, falling back to the legacy
// docker-compose binary only when the compose plugin is not installed. A
// compose run that fails is never repeated with another binary.
func runComposeCLI(ctx context.Context, dir string, args ...string) ([]byte, error) {
	out, err := execComposeBinary(ctx, dir, "docker", append([]string{"compose"}, args...))
	if err == nil || !composePluginMissing(err, out) {
		return out, err
	}
	legacyOut, legacyErr := execComposeBinary(ctx, dir, "docker-compose", args)
	if legacyErr != nil && composeBinaryMissing(legacyErr) {
		return out, err
	}
	return legacyOut, legacyErr
}

// runComposeCommand stages compose & env content into an isolated stack directory and executes docker compose.
func runComposeCommand(projectName, composeYAML, envContent string, args ...string) ([]byte, error) {
	if !isValidStackName(projectName) {
		return nil, fmt.Errorf("invalid stack project name %q", projectName)
	}
	baseDir := filepath.Join(os.TempDir(), "lighthouse-stacks")
	stackDir := filepath.Join(baseDir, projectName)
	rel, err := filepath.Rel(baseDir, stackDir)
	if err != nil || strings.HasPrefix(rel, "..") || rel == "." {
		return nil, fmt.Errorf("invalid stack workspace path")
	}

	defer lockComposeProject(projectName)()

	if err := ensurePrivateDir(baseDir); err != nil {
		return nil, fmt.Errorf("failed to create stack workspace: %w", err)
	}
	if err := ensurePrivateDir(stackDir); err != nil {
		return nil, fmt.Errorf("failed to create stack workspace: %w", err)
	}

	composeFile := filepath.Join(stackDir, "docker-compose.yml")
	if err := writeFreshFile(composeFile, []byte(composeYAML)); err != nil {
		return nil, fmt.Errorf("failed to write compose file: %w", err)
	}

	// The env file is removed after every run so credentials do not stay on disk,
	// and a previous revision's secrets can never leak into the next run.
	envFile := filepath.Join(stackDir, ".env")
	if err := os.Remove(envFile); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("failed to reset env file: %w", err)
	}
	if envContent != "" {
		if err := writeFreshFile(envFile, []byte(envContent)); err != nil {
			return nil, fmt.Errorf("failed to write env file: %w", err)
		}
		defer os.Remove(envFile)
	}

	ctx, cancel := context.WithTimeout(context.Background(), composeCommandTimeout)
	defer cancel()
	out, err := runComposeCLI(ctx, stackDir, append([]string{"-p", projectName, "-f", composeFile}, args...)...)
	if err != nil {
		log.Printf("[Stack Studio] Command error for project %s: %s", projectName, truncateUTF8(string(out), 2000))
		return out, err
	}
	return out, nil
}
