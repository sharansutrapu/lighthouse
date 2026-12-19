package main

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"lighthouse/cluster"
	"lighthouse/db"
	"lighthouse/scanner"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

// The supply-chain feature: scan history and diff, suppressions, exploit
// intelligence (EPSS/KEV), SBOM inventory, gates and notifications. The engine
// lives in package scanner; these files hold the HTTP/MCP surface, the
// visibility rules and the workers.

// supplyCLI is the Docker client the feature uses outside a request (gates,
// scan notifications, workers). It is nil until routes or workers are mounted.
var supplyCLI atomic.Pointer[client.Client]

func setSupplyCLI(cli *client.Client) { supplyCLI.Store(cli) }

func supplyClient() *client.Client { return supplyCLI.Load() }

func supplyError(c echo.Context, status int, msg string) error {
	return c.JSON(status, map[string]string{"error": msg})
}

// supplyClaims authenticates the request and re-reads the caller's permissions
// from the database, because the JWT snapshot can be stale. When it returns
// false the response has already been written.
func supplyClaims(c echo.Context) (*UserClaims, bool) {
	claims := claimsFromContext(c)
	if claims == nil {
		_ = supplyError(c, http.StatusUnauthorized, "Authentication required")
		return nil, false
	}
	fresh := *claims
	if err := refreshClaimsFromDBOpts(&fresh, false); err != nil {
		_ = supplyError(c, http.StatusForbidden, "Account is not active")
		return nil, false
	}
	return &fresh, true
}

// supplyRequireAdmin is supplyClaims plus a live administrator check.
func supplyRequireAdmin(c echo.Context) (*UserClaims, bool) {
	claims, ok := supplyClaims(c)
	if !ok {
		return nil, false
	}
	if !claims.IsAdmin {
		_ = supplyError(c, http.StatusForbidden, "Admin access required")
		return nil, false
	}
	return claims, true
}

// supplyTeamID returns the user's team, or 0.
func supplyTeamID(userID int) uint {
	var u db.User
	if err := db.GormDB.Select("id", "team_id").Where("id = ?", userID).First(&u).Error; err != nil || u.TeamID == nil {
		return 0
	}
	return *u.TeamID
}

// supplyImageParam validates the ?image= query parameter.
func supplyImageParam(c echo.Context) (string, bool) {
	image := strings.TrimSpace(c.QueryParam("image"))
	if image == "" || len(image) > 512 || scanner.ValidateImageName(image) != nil {
		_ = supplyError(c, http.StatusBadRequest, "A valid image reference is required")
		return "", false
	}
	return image, true
}

func supplyBoundedInt(raw string, lo, hi, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < lo {
		return def
	}
	return min(n, hi)
}

func supplyQueryFlag(c echo.Context, name string) bool {
	switch strings.ToLower(strings.TrimSpace(c.QueryParam(name))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// supplyTidy collapses all whitespace (including line breaks) to single
// spaces, so stored text can never break a log line, a CSV row or a document.
func supplyTidy(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func supplyTruncate(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// supplyContainer is one container as the supply-chain views see it.
type supplyContainer struct {
	Name    string
	Image   string
	ImageID string
	NodeID  string // empty for the local host
	State   string
}

// supplyContainers lists the containers the caller may see: on this host and,
// in hub mode, on connected spokes. Administrators see everything; everyone
// else only containers matching their patterns, never the platform container or
// an excluded one. complete is false when the local Docker daemon could not be
// asked, so callers never present a partial answer as the whole truth.
func supplyContainers(ctx context.Context, cli *client.Client, claims *UserClaims, runningOnly bool) (list []supplyContainer, complete bool) {
	complete = true
	visible := func(name, image string) bool {
		if claims.IsAdmin {
			return true
		}
		return !isExcludedContainer(name, image) && matchesAuthorizedContainer(claims.ID, name)
	}

	if cli != nil {
		listCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		res, err := cli.ContainerList(listCtx, client.ContainerListOptions{All: !runningOnly})
		cancel()
		if err != nil {
			complete = false
		} else {
			for _, ctr := range res.Items {
				name := ""
				if len(ctr.Names) > 0 {
					name = strings.TrimPrefix(ctr.Names[0], "/")
				}
				if visible(name, ctr.Image) {
					list = append(list, supplyContainer{Name: name, Image: ctr.Image, ImageID: scanner.NormalizeDigest(ctr.ImageID), State: string(ctr.State)})
				}
			}
		}
	} else {
		complete = false
	}

	if LighthouseMode == "hub" {
		for _, ctr := range cluster.ListSpokeContainers() {
			if runningOnly && ctr.State != "running" {
				continue
			}
			if visible(ctr.Name, ctr.Image) {
				list = append(list, supplyContainer{Name: ctr.Name, Image: ctr.Image, NodeID: ctr.NodeID, State: ctr.State})
			}
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].NodeID != list[j].NodeID {
			return list[i].NodeID < list[j].NodeID
		}
		return list[i].Name < list[j].Name
	})
	return list, complete
}

// supplyVisibleImages returns the canonical references of the images the
// caller may read scan data for; all is true for administrators, who may read
// every stored scan.
func supplyVisibleImages(ctx context.Context, cli *client.Client, claims *UserClaims) (refs map[string]bool, all bool) {
	if claims.IsAdmin {
		return nil, true
	}
	refs = map[string]bool{}
	containers, _ := supplyContainers(ctx, cli, claims, false)
	for _, ctr := range containers {
		if ctr.Image != "" {
			refs[scanner.CanonicalRef(ctr.Image)] = true
		}
	}
	return refs, false
}

// supplyCanManage decides whether the caller may create, change or remove a
// suppression of the given scope: administrators any; a user who may run scans
// only image suppressions for images their visible containers use.
func supplyCanManage(ctx context.Context, cli *client.Client, claims *UserClaims, scope, image string) bool {
	if claims.IsAdmin {
		return true
	}
	return claims.CanRunScans && scope == scanner.ScopeImage && imageVisibleToUser(ctx, cli, claims, image)
}
