package main

import (
	"context"
	"strings"
	"time"

	"lighthouse/cluster"

	"github.com/distribution/reference"
	"github.com/moby/moby/client"
)

// canonicalImageRef normalises an image reference so that "alpine",
// "alpine:latest" and "docker.io/library/alpine:latest" compare equal. Values
// that are not valid references (image IDs, junk) are returned trimmed.
func canonicalImageRef(ref string) string {
	ref = strings.TrimSpace(ref)
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return ref
	}
	return reference.TagNameOnly(named).String()
}

// imageRefsMatch reports whether two references name the same image.
func imageRefsMatch(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return a == b || canonicalImageRef(a) == canonicalImageRef(b)
}

// imageVisibleToUser reports whether image is used by at least one container
// the caller may see (their visibility patterns, minus the platform and
// excluded containers), on this host or on any connected spoke. Scan results
// are only readable for such images, so a restricted user cannot probe which
// images, and which vulnerabilities, exist elsewhere on the host.
func imageVisibleToUser(ctx context.Context, cli *client.Client, claims *UserClaims, image string) bool {
	if claims == nil {
		return false
	}
	if claims.IsAdmin {
		return true
	}
	visible := func(name, img string) bool {
		return !isExcludedContainer(name, img) && matchesAuthorizedContainer(claims.ID, name) && imageRefsMatch(img, image)
	}

	if cli != nil {
		listCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if res, err := cli.ContainerList(listCtx, client.ContainerListOptions{All: true}); err == nil {
			for _, ctr := range res.Items {
				name := ""
				if len(ctr.Names) > 0 {
					name = strings.TrimPrefix(ctr.Names[0], "/")
				}
				if visible(name, ctr.Image) {
					return true
				}
			}
		}
	}
	if LighthouseMode == "hub" {
		for _, ctr := range cluster.ListSpokeContainers() {
			if visible(ctr.Name, ctr.Image) {
				return true
			}
		}
	}
	return false
}
