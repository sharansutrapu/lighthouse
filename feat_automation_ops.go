package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/moby/moby/api/types/image"
	"github.com/moby/moby/client"
)

// image.prune_dangling: the operation behind the "clean disk at 85 %" rule. It
// removes untagged images that no container uses, and it removes exactly the
// list it shows beforehand (preflight and dry run) rather than asking the
// daemon to prune on its own terms. Images used by any container, running or
// stopped, are never candidates, and nothing is forced. It acts on the local
// Docker daemon only; spokes are not reached.

const (
	pruneListTimeout = 20 * time.Second
	pruneMaxPerRun   = 500
	pruneShownIDs    = 10
)

func init() {
	RegisterOperation(Operation{
		ID:    "image.prune_dangling",
		Title: "Remove dangling images",
		Description: "Removes untagged (dangling) images that no container uses and tells you exactly which ones first. " +
			"Images used by any container are never removed. Acts on the local Docker daemon only.",
		Category: "image",
		Risk:     OpRiskMedium,
		Allowed:  imagePruneAllowed,
		Authorize: func(oc OpContext) *accessError {
			if imagePruneAllowed(oc.Claims) {
				return nil
			}
			msg := "This account is not permitted to remove images."
			if oc.Claims.CanDelete && !oc.Claims.IsAdmin {
				msg = "This action is disabled on this server."
			}
			return &accessError{Status: http.StatusForbidden, Message: msg, Audit: true}
		},
		Preflight: imagePrunePreflight,
		Plan: func(oc OpContext) (string, error) {
			plan, err := imagePrunePlanOf(oc)
			if err != nil {
				return "", err
			}
			return plan.summary("Would remove"), nil
		},
		Resource: func(map[string]string) string { return "Images:dangling" },
		Run:      imagePruneRun,
	})
}

// imagePruneAllowed mirrors the image prune endpoint: administrators, and
// accounts with the delete permission while the server allows deleting.
func imagePruneAllowed(c *UserClaims) bool {
	return c.IsAdmin || (c.CanDelete && containerActionEnvAllowed("remove"))
}

// imagePrunePlan is what a prune would remove right now.
type imagePrunePlan struct {
	Remove    []image.Summary
	Protected int
}

// pruneCandidates picks the images to remove from the daemon's dangling list:
// never an image that carries a real tag, nor one a container uses.
func pruneCandidates(images []image.Summary, usedByContainers map[string]bool) imagePrunePlan {
	var plan imagePrunePlan
	for _, img := range images {
		if !imageIsUntagged(img.RepoTags) {
			continue
		}
		if usedByContainers[img.ID] || img.Containers > 0 {
			plan.Protected++
			continue
		}
		plan.Remove = append(plan.Remove, img)
	}
	sort.Slice(plan.Remove, func(i, j int) bool {
		if plan.Remove[i].Size != plan.Remove[j].Size {
			return plan.Remove[i].Size > plan.Remove[j].Size
		}
		return plan.Remove[i].ID < plan.Remove[j].ID
	})
	return plan
}

func imageIsUntagged(tags []string) bool {
	for _, t := range tags {
		if t != "" && t != "<none>:<none>" {
			return false
		}
	}
	return true
}

func (p imagePrunePlan) totalSize() int64 {
	var total int64
	for _, img := range p.Remove {
		total += img.Size
	}
	return total
}

func automationShortImageID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// summary describes the plan, naming the first few images.
func (p imagePrunePlan) summary(verb string) string {
	if len(p.Remove) == 0 {
		return fmt.Sprintf("Nothing to remove: no unused dangling images (%d protected because containers use them).", p.Protected)
	}
	shown := make([]string, 0, pruneShownIDs)
	for i, img := range p.Remove {
		if i == pruneShownIDs {
			break
		}
		shown = append(shown, automationShortImageID(img.ID))
	}
	more := ""
	if len(p.Remove) > pruneShownIDs {
		more = fmt.Sprintf(" and %d more", len(p.Remove)-pruneShownIDs)
	}
	return fmt.Sprintf("%s %d dangling image(s), about %s: %s%s. %d image(s) stay because containers use them.",
		verb, len(p.Remove), autoBytes(p.totalSize()), strings.Join(shown, ", "), more, p.Protected)
}

func imagePrunePlanFor(ctx context.Context, cli *client.Client) (imagePrunePlan, error) {
	if cli == nil {
		return imagePrunePlan{}, errors.New("docker is unavailable")
	}
	listCtx, cancel := context.WithTimeout(ctx, pruneListTimeout)
	defer cancel()
	images, err := cli.ImageList(listCtx, client.ImageListOptions{Filters: make(client.Filters).Add("dangling", "true")})
	if err != nil {
		return imagePrunePlan{}, fmt.Errorf("could not list images: %w", err)
	}
	containers, err := cli.ContainerList(listCtx, client.ContainerListOptions{All: true})
	if err != nil {
		return imagePrunePlan{}, fmt.Errorf("could not list containers: %w", err)
	}
	used := make(map[string]bool, len(containers.Items))
	for _, c := range containers.Items {
		used[c.ImageID] = true
	}
	return pruneCandidates(images.Items, used), nil
}

func imagePrunePlanOf(oc OpContext) (imagePrunePlan, error) {
	return imagePrunePlanFor(oc.Ctx, oc.Cli)
}

func imagePrunePreflight(oc OpContext) []Finding {
	plan, err := imagePrunePlanOf(oc)
	if err != nil {
		return []Finding{{Severity: SeverityBlock, Code: "docker_unavailable", Message: err.Error()}}
	}
	return []Finding{{Severity: SeverityInfo, Code: "prune_candidates", Message: plan.summary("Will remove")}}
}

func imagePruneRun(oc OpContext) (OpResult, error) {
	plan, err := imagePrunePlanOf(oc)
	if err != nil {
		return OpResult{}, err
	}
	var removed []string
	var failures []string
	var reclaimed int64
	for i, img := range plan.Remove {
		if i >= pruneMaxPerRun || oc.Ctx.Err() != nil {
			break
		}
		if _, err := oc.Cli.ImageRemove(oc.Ctx, img.ID, client.ImageRemoveOptions{}); err != nil {
			failures = append(failures, automationShortImageID(img.ID)+": "+firstLine(err.Error()))
			continue
		}
		removed = append(removed, automationShortImageID(img.ID))
		reclaimed += img.Size
	}
	if len(removed) == 0 && len(failures) > 0 {
		return OpResult{Data: map[string]interface{}{"failed": failures}}, fmt.Errorf("could not remove any dangling image: %s", failures[0])
	}
	message := fmt.Sprintf("Removed %d dangling image(s), about %s.", len(removed), autoBytes(reclaimed))
	if len(plan.Remove) == 0 {
		message = plan.summary("")
	}
	if len(failures) > 0 {
		message += fmt.Sprintf(" %d could not be removed.", len(failures))
	}
	return OpResult{Message: message, Data: map[string]interface{}{
		"removed": removed, "failed": failures, "reclaimed_bytes": reclaimed, "protected": plan.Protected,
	}}, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return autoTrunc(strings.TrimSpace(s), 200)
}

// autoBytes renders a size such as "1.3 GB".
func autoBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}
