package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"
	"lighthouse/gitops"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"gorm.io/gorm"
)

const (
	gitops2DriftInterval        = 60 * time.Second
	gitops2DefaultHealDelayMin  = 5
	gitops2AutoHealCooldown     = 10 * time.Minute
	gitops2AutoHealMaxAttempts  = 3
)

// GitOps2DriftReport stores the latest drift evaluation for a GitOps project.
type GitOps2DriftReport struct {
	ID             uint       `gorm:"primaryKey" json:"id"`
	ProjectID      int        `gorm:"uniqueIndex;not null" json:"project_id"`
	InSync         bool       `json:"in_sync"`
	DriftedCount   int        `json:"drifted_count"`
	ItemsJSON      string     `gorm:"type:text" json:"items_json"`
	CheckedAt      time.Time  `json:"checked_at"`
	FirstDriftedAt *time.Time `json:"first_drifted_at,omitempty"`
	LastHealedAt   *time.Time `json:"last_healed_at,omitempty"`
	HealAttempts   int        `json:"heal_attempts"`
}

// GitOps2DriftItem describes one service/container discrepancy.
type GitOps2DriftItem struct {
	Service       string `json:"service"`
	Kind          string `json:"kind"` // "missing", "stopped", "wrong_image", "extra"
	DesiredImage  string `json:"desired_image,omitempty"`
	ActualImage   string `json:"actual_image,omitempty"`
	ContainerID   string `json:"container_id,omitempty"`
	ContainerName string `json:"container_name,omitempty"`
	State         string `json:"state,omitempty"`
}

type gitops2RunningContainer struct {
	ID      string
	Name    string
	Service string
	Image   string
	State   string
}

func normalizeDockerImageRef(img string) string {
	s := strings.TrimSpace(img)
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(s, "docker.io/library/")
	s = strings.TrimPrefix(s, "docker.io/")
	if !strings.Contains(s, ":") && !strings.Contains(s, "@") {
		s += ":latest"
	}
	return s
}

// computeGitOps2Drift compares desired compose services against running
// containers carrying the compose project label.
func computeGitOps2Drift(desired map[string]string, running []gitops2RunningContainer) (bool, []GitOps2DriftItem) {
	byService := make(map[string][]gitops2RunningContainer)
	for _, rc := range running {
		byService[rc.Service] = append(byService[rc.Service], rc)
	}

	var items []GitOps2DriftItem
	for svc, desiredImg := range desired {
		matches := byService[svc]
		if len(matches) == 0 {
			items = append(items, GitOps2DriftItem{
				Service:      svc,
				Kind:         "missing",
				DesiredImage: desiredImg,
			})
			continue
		}
		for _, c := range matches {
			if strings.ToLower(c.State) != "running" {
				items = append(items, GitOps2DriftItem{
					Service:       svc,
					Kind:          "stopped",
					DesiredImage:  desiredImg,
					ActualImage:   c.Image,
					ContainerID:   c.ID,
					ContainerName: c.Name,
					State:         c.State,
				})
				continue
			}
			if desiredImg != "" && normalizeDockerImageRef(desiredImg) != normalizeDockerImageRef(c.Image) {
				items = append(items, GitOps2DriftItem{
					Service:       svc,
					Kind:          "wrong_image",
					DesiredImage:  desiredImg,
					ActualImage:   c.Image,
					ContainerID:   c.ID,
					ContainerName: c.Name,
					State:         c.State,
				})
			}
		}
	}

	for _, rc := range running {
		if _, ok := desired[rc.Service]; !ok {
			items = append(items, GitOps2DriftItem{
				Service:       rc.Service,
				Kind:          "extra",
				ActualImage:   rc.Image,
				ContainerID:   rc.ID,
				ContainerName: rc.Name,
				State:         rc.State,
			})
		}
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].Service != items[j].Service {
			return items[i].Service < items[j].Service
		}
		return items[i].Kind < items[j].Kind
	})
	return len(items) == 0, items
}

func runGitOps2DriftWorker(ctx context.Context, cli *client.Client) {
	ticker := time.NewTicker(gitops2DriftInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if cli == nil {
				continue
			}
			checkAllGitOps2Drift(ctx, cli)
		}
	}
}

func checkAllGitOps2Drift(ctx context.Context, cli *client.Client) {
	var projects []db.GitProject
	if err := db.GormDB.Where("target_node = '' AND status = ?", "synced").Find(&projects).Error; err != nil {
		return
	}
	if len(projects) == 0 {
		return
	}
	listRes, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return
	}
	for _, p := range projects {
		checkProjectDriftFromContainers(p, listRes.Items, time.Now())
	}
}

func checkProjectDriftFromContainers(p db.GitProject, allContainers []container.Summary, now time.Time) {
	composeStr, err := gitops.ReadPrimaryComposeContent(p)
	if err != nil || strings.TrimSpace(composeStr) == "" {
		return
	}
	desired, err := gitops.ParseComposeServices([]byte(composeStr))
	if err != nil {
		return
	}

	projLabel := gitops.ComposeProjectName(p.ID)
	var running []gitops2RunningContainer
	for _, ctr := range allContainers {
		name := ""
		if len(ctr.Names) > 0 {
			name = strings.TrimPrefix(ctr.Names[0], "/")
		}
		if isExcludedContainer(name, ctr.Image) {
			continue
		}
		if ctr.Labels["com.docker.compose.project"] != projLabel {
			continue
		}
		svc := ctr.Labels["com.docker.compose.service"]
		if svc == "" {
			svc = name
		}
		running = append(running, gitops2RunningContainer{
			ID:      ctr.ID,
			Name:    name,
			Service: svc,
			Image:   ctr.Image,
			State:   string(ctr.State),
		})
	}

	inSync, items := computeGitOps2Drift(desired, running)
	recordAndActOnDrift(p, inSync, items, now)
}

func recordAndActOnDrift(p db.GitProject, inSync bool, items []GitOps2DriftItem, now time.Time) {
	itemsBytes, _ := json.Marshal(items)
	if len(items) == 0 {
		itemsBytes = []byte("[]")
	}

	var report GitOps2DriftReport
	err := db.GormDB.Where("project_id = ?", p.ID).First(&report).Error
	isNew := errors.Is(err, gorm.ErrRecordNotFound)
	if isNew {
		report = GitOps2DriftReport{ProjectID: p.ID}
	}

	report.InSync = inSync
	report.DriftedCount = len(items)
	report.ItemsJSON = string(itemsBytes)
	report.CheckedAt = now

	attnKey := fmt.Sprintf("gitops:drift:%d", p.ID)
	if inSync {
		report.FirstDriftedAt = nil
		report.HealAttempts = 0
		if isNew {
			db.GormDB.Create(&report)
		} else {
			db.GormDB.Save(&report)
		}
		_, _ = ResolveAttention(attnKey, "GitOps stack is back in sync")
		return
	}

	if report.FirstDriftedAt == nil {
		report.FirstDriftedAt = &now
	}
	if isNew {
		db.GormDB.Create(&report)
	} else {
		db.GormDB.Save(&report)
	}

	_, _ = RaiseAttention(AttentionInput{
		Key:         attnKey,
		Kind:        "gitops_drift",
		Source:      "gitops2",
		Severity:    AttentionMedium,
		Title:       fmt.Sprintf("GitOps drift detected on %s", p.Name),
		Detail:      fmt.Sprintf("%d service(s) differ from the declared compose state.", len(items)),
		SubjectKind: "stack",
		Subject:     p.Name,
		Project:     p.Name,
		Actions: []AttentionAction{
			{Label: "View GitOps", URL: "/gitops"},
		},
	})
	alerts.Global.TriggerContainerEvent("gitops_drift", p.Name, fmt.Sprintf("GitOps drift detected on %s (%d discrepancies)", p.Name, len(items)))

	// Optional auto-heal when drift persists for >= AutoHealDelayMin.
	if p.AutoHeal && !p.Pinned && report.FirstDriftedAt != nil && report.HealAttempts < gitops2AutoHealMaxAttempts {
		delayMin := p.AutoHealDelayMin
		if delayMin <= 0 {
			delayMin = gitops2DefaultHealDelayMin
		}
		if now.Sub(*report.FirstDriftedAt) >= time.Duration(delayMin)*time.Minute {
			if report.LastHealedAt == nil || now.Sub(*report.LastHealedAt) >= gitops2AutoHealCooldown {
				report.HealAttempts++
				report.LastHealedAt = &now
				db.GormDB.Save(&report)
				log.Printf("[GitOps2] Auto-healing drifted project %s (attempt %d)", p.Name, report.HealAttempts)
				logAudit(0, "system", auditActionGitOpsAutoHeal, "GitOps:"+p.Name, "Success", fmt.Sprintf("Auto-heal triggered after %d minutes of drift (attempt %d)", delayMin, report.HealAttempts))
				db.GormDB.Model(&p).Update("status", "pending")
				gitops.TriggerProjectSync(p.ID)
			}
		}
	}
}
