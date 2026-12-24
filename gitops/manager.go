// Package gitops implements a lightweight GitOps poller: it periodically syncs
// configured Git repositories (or inline compose content), detects new commits,
// and runs `docker compose up` in an isolated per-project workspace to deploy
// changes automatically.
package gitops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"
)

var (
	execCommand    = exec.Command
	syncInterval   = 30 * time.Second
	gitTimeout     = 5 * time.Minute
	composeTimeout = 15 * time.Minute
)

var errNoComposeRunner = errors.New("remote deployment unavailable: no compose runner is configured for the target node")

var allowedRepoScheme = regexp.MustCompile(`^(https|http|git|ssh)://`)
var safeCommitPattern = regexp.MustCompile(`^[a-fA-F0-9]{4,64}$`)

// ValidateRepoURL rejects git "transport helper" syntax (ext::, fd::, etc.) and
// any scheme outside an explicit allow-list. Without this, a RepoURL like
// "ext::sh -c ..." makes `git clone` execute an arbitrary shell command on the
// host running this poller.
func ValidateRepoURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("repo_url is required")
	}
	if strings.Contains(raw, "::") {
		return fmt.Errorf("unsupported git transport syntax in repo_url")
	}
	if !allowedRepoScheme.MatchString(raw) {
		return fmt.Errorf("repo_url must use http://, https://, git://, or ssh://")
	}
	parsed, err := parseRepoURL(raw)
	if err != nil {
		return err
	}
	return ValidateHost(parsed)
}

func parseRepoURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("invalid repo_url")
	}
	return u.Hostname(), nil
}

// per-project mutexes so concurrent poller/webhook/manual syncs never overlap.
var (
	projectLocksMu sync.Mutex
	projectLocks   = map[int]*sync.Mutex{}
)

func getProjectLock(projectID int) *sync.Mutex {
	projectLocksMu.Lock()
	defer projectLocksMu.Unlock()
	mu, ok := projectLocks[projectID]
	if !ok {
		mu = &sync.Mutex{}
		projectLocks[projectID] = mu
	}
	return mu
}

// coalescing sync queue per project.
type syncQueueEntry struct {
	running bool
	pending bool
}

var (
	syncQueueMu sync.Mutex
	syncQueue   = map[int]*syncQueueEntry{}
)

// TriggerProjectSync schedules an immediate coalesced sync for projectID.
// Multiple rapid triggers while a sync is in flight coalesce into a single
// follow-up run, never parallel runs.
func TriggerProjectSync(projectID int) {
	if projectID <= 0 {
		return
	}
	syncQueueMu.Lock()
	entry, ok := syncQueue[projectID]
	if !ok {
		entry = &syncQueueEntry{}
		syncQueue[projectID] = entry
	}
	if entry.running {
		entry.pending = true
		syncQueueMu.Unlock()
		return
	}
	entry.running = true
	entry.pending = false
	syncQueueMu.Unlock()

	go func() {
		for {
			_ = SyncProjectByID(projectID)

			syncQueueMu.Lock()
			if entry.pending {
				entry.pending = false
				syncQueueMu.Unlock()
				continue
			}
			entry.running = false
			syncQueueMu.Unlock()
			return
		}
	}()
}

// SyncProjectByID loads the project from DB and runs processProjectWithAlerting.
func SyncProjectByID(projectID int) error {
	var p db.GitProject
	if err := db.GormDB.First(&p, projectID).Error; err != nil {
		return err
	}
	return syncAndAlertProject(p)
}

// StartManager starts the GitOps background worker.
func StartManager() {
	go runManager(context.Background(), syncInterval)
}

func runManager(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			processProjects()
		}
	}
}

func shouldAutoProcess(p db.GitProject, now time.Time) bool {
	if p.Status == "pending" || p.Status == "" {
		return true
	}
	if p.Pinned || !p.AutoSync {
		return false
	}
	if p.Status == "awaiting_approval" || p.Status == "spoke_upgrade_required" {
		return false
	}
	if p.NextRetryAt != nil && now.Before(*p.NextRetryAt) {
		return false
	}
	return true
}

// processProjects loads every configured GitProject and syncs eligible ones in
// turn, raising a system alert once on failure and on recovery.
func processProjects() {
	var projects []db.GitProject
	if err := db.GormDB.Find(&projects).Error; err != nil {
		log.Printf("[GitOps] Failed to fetch projects: %v", err)
		return
	}

	now := time.Now()
	for _, p := range projects {
		if !shouldAutoProcess(p, now) {
			continue
		}
		_ = syncAndAlertProject(p)
	}
}

func syncAndAlertProject(p db.GitProject) error {
	err := processProject(p)
	if err != nil {
		scrubbed := ScrubCredentials(err.Error(), p.AuthToken)
		log.Printf("[GitOps] Project %s sync failed: %s", p.Name, scrubbed)

		// Alert once per failure streak; subsequent retries stay quiet until recovery.
		var latest db.GitProject
		if dbErr := db.GormDB.First(&latest, p.ID).Error; dbErr == nil {
			if !latest.AlertedFailure {
				alerts.Global.TriggerSystemAlert("gitops_failed", fmt.Sprintf("GitOps Project %s sync failed: %s", p.Name, scrubbed))
				alerts.Global.TriggerContainerEvent("deployment_failed", p.Name, fmt.Sprintf("GitOps project %s failed to deploy: %s", p.Name, scrubbed))
				db.GormDB.Model(&latest).Update("alerted_failure", true)
			}
		} else {
			alerts.Global.TriggerSystemAlert("gitops_failed", fmt.Sprintf("GitOps Project %s sync failed: %s", p.Name, scrubbed))
			alerts.Global.TriggerContainerEvent("deployment_failed", p.Name, fmt.Sprintf("GitOps project %s failed to deploy: %s", p.Name, scrubbed))
		}
		return err
	}

	// Reload to check if we just recovered from an alerted failure.
	if p.ID > 0 {
		var latest db.GitProject
		if dbErr := db.GormDB.First(&latest, p.ID).Error; dbErr == nil && latest.AlertedFailure && latest.Status == "synced" {
			alerts.Global.TriggerSystemAlert("gitops_recovered", fmt.Sprintf("GitOps Project %s recovered and synced commit %s", p.Name, latest.LastCommit))
			db.GormDB.Model(&latest).Update("alerted_failure", false)
		}
	}
	return nil
}

// ProcessProject is the exported entry point for syncing a single project.
func ProcessProject(p db.GitProject) error {
	return processProject(p)
}

func runCmdWithTimeout(timeout time.Duration, dir string, env []string, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := execCommand(name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	if len(env) > 0 {
		cmd.Env = env
	}

	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- cmd.Wait()
	}()

	select {
	case err := <-errCh:
		return out.Bytes(), err
	case <-ctx.Done():
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-errCh
		return nil, fmt.Errorf("%s timed out after %s", name, timeout)
	}
}

// scrubbedOutput returns the command output with credentials removed, falling
// back to the error text (e.g. a timeout) when the command produced no output.
func scrubbedOutput(out []byte, err error, secrets ...string) string {
	msg := strings.TrimSpace(string(out))
	if msg == "" && err != nil {
		msg = err.Error()
	}
	return ScrubCredentials(msg, secrets...)
}

func gitOpError(op, repoURL string, out []byte, err error, token string) error {
	msg := scrubbedOutput(out, err, token)
	if IsHostKeyChangedError(msg) {
		return fmt.Errorf("SSH host key changed for %s; verify the host fingerprint and reset known_hosts if intentional", repoURL)
	}
	return fmt.Errorf("%s failed for %s: %s", op, repoURL, msg)
}

func recordFailure(p db.GitProject, err error, commitSHA string, deployLogs string) {
	if p.ID <= 0 || db.GormDB == nil {
		return
	}
	now := time.Now()
	failures := p.ConsecutiveFailures + 1
	backoff := BackoffDuration(failures)
	nextRetry := now.Add(backoff)
	scrubbedErr := CapOutput(ScrubCredentials(err.Error(), p.AuthToken), 4096)

	updates := map[string]interface{}{
		"status":               "failed",
		"last_error":           scrubbedErr,
		"last_attempt_at":      &now,
		"consecutive_failures": failures,
		"next_retry_at":        &nextRetry,
	}
	if commitSHA != "" {
		updates["last_commit"] = commitSHA
	}
	db.GormDB.Model(&p).Updates(updates)

	if deployLogs != "" {
		db.GormDB.Create(&db.GitDeployment{
			ProjectID: p.ID,
			CommitSHA: commitSHA,
			Status:    "failed",
			Logs:      CapOutput(ScrubCredentials(deployLogs, p.AuthToken), MaxDeploymentLogBytes),
		})
	}
}

// processProject syncs one GitOps project under its per-project mutex.
func processProject(p db.GitProject) error {
	mu := getProjectLock(p.ID)
	mu.Lock()
	defer mu.Unlock()

	if p.TargetNode != "" && getComposeRunner() == nil {
		recordFailure(p, errNoComposeRunner, "", "")
		return errNoComposeRunner
	}

	workDir := filepath.Join(os.TempDir(), "lighthouse-gitops", fmt.Sprintf("proj_%d", p.ID))
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		recordFailure(p, err, "", "")
		return err
	}

	commitSHA := ""
	authType := effectiveAuthType(p)

	if p.SourceType == "inline" {
		composeFile := "docker-compose.yml"
		composePath := filepath.Join(workDir, composeFile)
		if err := os.WriteFile(composePath, []byte(p.ComposeContent), 0o600); err != nil {
			err = fmt.Errorf("failed to write inline compose file: %v", err)
			recordFailure(p, err, "", "")
			return err
		}
		hash := sha256.Sum256([]byte(p.ComposeContent))
		commitSHA = hex.EncodeToString(hash[:])[:12]
	} else {
		if err := ValidateRepoURLForAuth(p.RepoURL, authType); err != nil {
			recordFailure(p, err, "", "")
			return err
		}
		if err := ValidateBranch(p.Branch); err != nil {
			recordFailure(p, err, "", "")
			return err
		}
		sanitizedURL := SanitizeRepoURL(p.RepoURL)

		env := append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=http:https:git:ssh")
		if p.AuthToken != "" && authType != "ssh" {
			askPass, cleanupAskPass, err := writeAskPassHelper()
			if err != nil {
				err = fmt.Errorf("failed to prepare git credentials: %v", err)
				recordFailure(p, err, "", "")
				return err
			}
			defer cleanupAskPass()
			env = append(env,
				"GIT_ASKPASS="+askPass,
				"GIT_AUTH_TOKEN="+p.AuthToken,
				"GIT_USERNAME=oauth2",
			)
		}

		var knownHostsPath string
		var prevKnownHosts string
		if authType == "ssh" && sshProvider != nil {
			privPEM := sshProvider.GetSSHPrivateKey(p.ID)
			if privPEM == "" {
				err := fmt.Errorf("SSH auth configured but no deploy key is stored for project %s", p.Name)
				recordFailure(p, err, "", "")
				return err
			}
			prevKnownHosts = sshProvider.GetKnownHosts(p.ID)
			keyPath, khPath, cleanupSSH, err := WriteSSHWorkspace(privPEM, prevKnownHosts)
			if err != nil {
				recordFailure(p, err, "", "")
				return err
			}
			defer cleanupSSH()
			knownHostsPath = khPath
			env = append(env, "GIT_SSH_COMMAND="+BuildSSHCommand(keyPath, knownHostsPath))
		}

		if _, err := os.Stat(filepath.Join(workDir, ".git")); os.IsNotExist(err) {
			// A previous inline deployment leaves files behind; git refuses to clone into a non-empty directory.
			if err := os.RemoveAll(workDir); err != nil {
				recordFailure(p, err, "", "")
				return err
			}
			if err := os.MkdirAll(workDir, 0o700); err != nil {
				recordFailure(p, err, "", "")
				return err
			}
			out, err := runCmdWithTimeout(gitTimeout, workDir, env, "git", "clone", "-b", p.Branch, "--", p.RepoURL, ".")
			if err != nil {
				// Drop any partial checkout so the next attempt re-clones instead of fetching into a broken repo.
				_ = os.RemoveAll(workDir)
				err = gitOpError("clone", sanitizedURL, out, err, p.AuthToken)
				recordFailure(p, err, "", "")
				return err
			}
		} else {
			out, err := runCmdWithTimeout(gitTimeout, workDir, env, "git", "fetch", "origin", p.Branch)
			if err != nil {
				err = gitOpError("fetch", sanitizedURL, out, err, p.AuthToken)
				recordFailure(p, err, "", "")
				return err
			}
			if !p.Pinned {
				out, err = runCmdWithTimeout(gitTimeout, workDir, env, "git", "reset", "--hard", "origin/"+p.Branch)
				if err != nil {
					err = fmt.Errorf("reset failed: %s", scrubbedOutput(out, err, p.AuthToken))
					recordFailure(p, err, "", "")
					return err
				}
			}
		}

		// Pin newly accepted SSH host key after first successful contact.
		if knownHostsPath != "" && sshProvider != nil {
			if khBytes, readErr := os.ReadFile(knownHostsPath); readErr == nil { // #nosec G304 -- path of our own temp file
				newKH := strings.TrimSpace(string(khBytes))
				if newKH != "" && newKH != strings.TrimSpace(prevKnownHosts) {
					_ = sshProvider.SetKnownHosts(p.ID, newKH)
				}
			}
		}

		out, err := runCmdWithTimeout(gitTimeout, workDir, env, "git", "rev-parse", "HEAD")
		if err != nil {
			err = fmt.Errorf("rev-parse failed for %s: %s", sanitizedURL, scrubbedOutput(out, err, p.AuthToken))
			recordFailure(p, err, "", "")
			return err
		}
		commitSHA = strings.TrimSpace(string(out))
	}

	if commitSHA == p.LastCommit && p.Status == "synced" {
		return nil
	}

	// Approval gate: pause before deploying if require_approval is enabled and
	// this commit has not been approved yet.
	if p.RequireApproval && commitSHA != p.ApprovedCommit && p.Status != "pending_approved" {
		now := time.Now()
		db.GormDB.Model(&p).Updates(map[string]interface{}{
			"status":          "awaiting_approval",
			"pending_commit":  commitSHA,
			"last_attempt_at": &now,
			"last_error":      "",
		})
		return nil
	}

	return deployWorkspace(p, workDir, commitSHA)
}

func effectiveAuthType(p db.GitProject) string {
	if p.AuthType != "" {
		return p.AuthType
	}
	if p.AuthToken != "" {
		return "token"
	}
	if p.SSHPublicKey != "" {
		return "ssh"
	}
	return "none"
}

func resolveComposeFiles(p db.GitProject, workDir string) ([]string, error) {
	var paths []string
	if p.ComposePaths != "" {
		_ = json.Unmarshal([]byte(p.ComposePaths), &paths)
	}
	if len(paths) == 0 {
		paths = []string{p.ComposePath}
	}
	validated, err := ValidateComposePaths(paths)
	if err != nil {
		return nil, err
	}
	if len(validated) == 0 {
		validated = []string{"docker-compose.yml"}
	}

	evalBase, baseErr := filepath.EvalSymlinks(workDir)
	for _, rel := range validated {
		full := filepath.Join(workDir, rel)
		if baseErr == nil {
			if evalDir, err := filepath.EvalSymlinks(filepath.Dir(full)); err != nil || (evalDir != evalBase && !strings.HasPrefix(evalDir, evalBase+string(filepath.Separator))) {
				return nil, fmt.Errorf("compose directory escapes repository workspace")
			}
			if evalFile, err := filepath.EvalSymlinks(full); err == nil {
				if evalFile != evalBase && !strings.HasPrefix(evalFile, evalBase+string(filepath.Separator)) {
					return nil, fmt.Errorf("compose file escapes repository workspace")
				}
			}
		}
	}
	return validated, nil
}

func deployWorkspace(p db.GitProject, workDir, commitSHA string) error {
	log.Printf("[GitOps] Project %s deploying commit %s...", p.Name, commitSHA)
	db.GormDB.Model(&p).Updates(map[string]interface{}{
		"status": "pending",
	})

	composeFiles, err := resolveComposeFiles(p, workDir)
	if err != nil {
		recordFailure(p, err, commitSHA, "")
		return err
	}

	var profiles []string
	if p.Profiles != "" {
		_ = json.Unmarshal([]byte(p.Profiles), &profiles)
	}
	profiles, err = ValidateProfiles(profiles)
	if err != nil {
		recordFailure(p, err, commitSHA, "")
		return err
	}

	// Read primary compose content for PreApply hooks and spoke deploys.
	var primaryCompose string
	if p.SourceType == "inline" {
		primaryCompose = p.ComposeContent
	} else {
		if b, readErr := os.ReadFile(filepath.Join(workDir, composeFiles[0])); readErr == nil { // #nosec G304 -- validated by resolveComposeFiles (no traversal, symlink-checked)
			primaryCompose = string(b)
		}
	}

	if findings := EvaluatePreApplyHooks(p, primaryCompose); len(findings) > 0 {
		var blockers []string
		for _, f := range findings {
			if f.Blocking {
				blockers = append(blockers, fmt.Sprintf("[%s] %s", f.Rule, f.Message))
			}
		}
		if len(blockers) > 0 {
			err := fmt.Errorf("blocked by pre-apply gate: %s", strings.Join(blockers, "; "))
			recordFailure(p, err, commitSHA, err.Error())
			return err
		}
	}

	var deployOut string
	var deployErr error
	projName := ComposeProjectName(p.ID)

	if p.TargetNode != "" {
		runner := getComposeRunner()
		if runner == nil {
			deployErr = errNoComposeRunner
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), composeTimeout)
			deployOut, deployErr = runner.ComposeUp(ctx, p.TargetNode, projName, primaryCompose, "")
			cancel()
			if errors.Is(deployErr, ErrSpokeUpgradeRequired) {
				now := time.Now()
				scrubbedOut := CapOutput(ScrubCredentials(deployErr.Error(), p.AuthToken), MaxDeploymentLogBytes)
				db.GormDB.Create(&db.GitDeployment{
					ProjectID:       p.ID,
					CommitSHA:       commitSHA,
					Status:          "failed",
					Logs:            scrubbedOut,
					ComposeSnapshot: primaryCompose,
				})
				db.GormDB.Model(&p).Updates(map[string]interface{}{
					"status":          "spoke_upgrade_required",
					"last_error":      scrubbedOut,
					"last_attempt_at": &now,
				})
				return deployErr
			}
		}
	} else {
		args := []string{"compose", "-p", projName}
		for _, f := range composeFiles {
			args = append(args, "-f", f)
		}
		for _, prof := range profiles {
			args = append(args, "--profile", prof)
		}
		args = append(args, "up", "-d", "--remove-orphans")
		if p.PullPolicy == "missing" || p.PullPolicy == "always" {
			args = append(args, "--pull", p.PullPolicy)
		}
		outBytes, err := runCmdWithTimeout(composeTimeout, workDir, nil, "docker", args...)
		deployOut = string(outBytes)
		deployErr = err
	}

	scrubbedLogs := CapOutput(ScrubCredentials(deployOut, p.AuthToken), MaxDeploymentLogBytes)
	now := time.Now()

	if deployErr != nil {
		scrubbedErr := ScrubCredentials(deployErr.Error(), p.AuthToken)
		failures := p.ConsecutiveFailures + 1
		nextRetry := now.Add(BackoffDuration(failures))
		db.GormDB.Create(&db.GitDeployment{
			ProjectID:       p.ID,
			CommitSHA:       commitSHA,
			Status:          "failed",
			Logs:            scrubbedLogs,
			ComposeSnapshot: primaryCompose,
		})
		db.GormDB.Model(&p).Updates(map[string]interface{}{
			"status":               "failed",
			"last_commit":          commitSHA,
			"last_error":           CapOutput(fmt.Sprintf("docker compose up failed: %s (%s)", scrubbedErr, scrubbedLogs), 4096),
			"last_attempt_at":      &now,
			"consecutive_failures": failures,
			"next_retry_at":        &nextRetry,
		})
		detail := scrubbedLogs
		if strings.TrimSpace(detail) == "" {
			// A timeout or runner error produces no output; keep the cause.
			detail = scrubbedErr
		}
		return fmt.Errorf("docker compose up failed: %s", detail)
	}

	db.GormDB.Create(&db.GitDeployment{
		ProjectID:       p.ID,
		CommitSHA:       commitSHA,
		Status:          "success",
		Logs:            scrubbedLogs,
		ComposeSnapshot: primaryCompose,
	})
	db.GormDB.Model(&p).Updates(map[string]interface{}{
		"status":               "synced",
		"last_commit":          commitSHA,
		"pending_commit":       "",
		"last_error":           "",
		"last_attempt_at":      &now,
		"consecutive_failures": 0,
		"next_retry_at":        nil,
	})
	log.Printf("[GitOps] Project %s deployed successfully", p.Name)
	alerts.Global.TriggerSystemAlert("gitops_success", fmt.Sprintf("GitOps Project %s successfully deployed commit %s", p.Name, commitSHA))
	return nil
}

// RollbackProject redeploys a previous commit (or the latest successful
// deployment if targetCommit is empty) and pins the project so auto-sync does
// not immediately advance back to HEAD.
func RollbackProject(p db.GitProject, targetCommit string) error {
	mu := getProjectLock(p.ID)
	mu.Lock()
	defer mu.Unlock()

	var dep db.GitDeployment
	q := db.GormDB.Where("project_id = ? AND status = ?", p.ID, "success")
	if targetCommit != "" {
		if !safeCommitPattern.MatchString(targetCommit) {
			return fmt.Errorf("invalid commit SHA %q", targetCommit)
		}
		q = q.Where("commit_sha = ?", targetCommit)
	} else if p.LastCommit != "" {
		q = q.Where("commit_sha <> ?", p.LastCommit)
	}
	if err := q.Order("created_at desc, id desc").First(&dep).Error; err != nil {
		// Fallback: allow rolling back to any successful deployment if no other commit exists.
		if targetCommit == "" {
			if err2 := db.GormDB.Where("project_id = ? AND status = ?", p.ID, "success").Order("created_at desc, id desc").First(&dep).Error; err2 != nil {
				return fmt.Errorf("no successful deployment found to roll back to")
			}
		} else {
			return fmt.Errorf("commit %s not found in successful deployment history", targetCommit)
		}
	}

	workDir := filepath.Join(os.TempDir(), "lighthouse-gitops", fmt.Sprintf("proj_%d", p.ID))
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return err
	}

	if p.SourceType == "inline" {
		if dep.ComposeSnapshot == "" {
			return fmt.Errorf("no compose snapshot stored for inline deployment %s", dep.CommitSHA)
		}
		p.ComposeContent = dep.ComposeSnapshot
		if err := os.WriteFile(filepath.Join(workDir, "docker-compose.yml"), []byte(dep.ComposeSnapshot), 0o600); err != nil {
			return err
		}
		db.GormDB.Model(&p).Updates(map[string]interface{}{
			"compose_content": dep.ComposeSnapshot,
			"pinned":          true,
		})
	} else {
		if !safeCommitPattern.MatchString(dep.CommitSHA) {
			return fmt.Errorf("invalid stored commit SHA %q", dep.CommitSHA)
		}
		out, err := runCmdWithTimeout(gitTimeout, workDir, append(os.Environ(), "GIT_TERMINAL_PROMPT=0"), "git", "checkout", "--force", dep.CommitSHA)
		if err != nil {
			return fmt.Errorf("git checkout %s failed: %s", dep.CommitSHA, ScrubCredentials(string(out), p.AuthToken))
		}
		db.GormDB.Model(&p).Update("pinned", true)
	}

	p.Pinned = true
	return deployWorkspace(p, workDir, dep.CommitSHA)
}

// ReadPrimaryComposeContent reads the primary compose file from the project's
// local workspace (or returns ComposeContent for inline projects).
func ReadPrimaryComposeContent(p db.GitProject) (string, error) {
	if p.SourceType == "inline" {
		return p.ComposeContent, nil
	}
	workDir := filepath.Join(os.TempDir(), "lighthouse-gitops", fmt.Sprintf("proj_%d", p.ID))
	files, err := resolveComposeFiles(p, workDir)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(filepath.Join(workDir, files[0])) // #nosec G304 -- validated by resolveComposeFiles
	if err != nil {
		return "", err
	}
	return string(b), nil
}
