package main

import (
	"context"
	"log"
	"sync"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"

	"lighthouse/eventbus"
)

// Feature extension points.
//
// A product feature lives in its own files and plugs itself into the server
// from an init() function, so adding one never means editing main(). The
// pieces a feature can contribute:
//
//   - authenticated REST routes      RegisterFeatureRoutes
//   - public (self-authenticating)   RegisterFeaturePublicRoutes
//     routes such as webhooks
//   - background workers             RegisterFeatureWorker
//   - MCP (AI agent) tools           RegisterFeatureMCP
//   - database tables                db.RegisterModels
//   - operations (audited actions)   RegisterOperation   (see ops.go)
//   - Docker events                  eventbus.Default.Subscribe
//
// Routes are mounted on the already-authenticated /api group, after the
// password-change gate, so a handler can rely on claimsFromContext(c) and must
// still check the caller's permissions itself.

// FeatureRoutesFunc mounts a feature's routes on the authenticated /api group.
type FeatureRoutesFunc func(r *echo.Group, cli *client.Client)

// FeatureWorkerFunc is a long-running background loop. It must return when ctx
// is cancelled and must tolerate a nil or unreachable Docker client.
type FeatureWorkerFunc func(ctx context.Context, cli *client.Client)

// FeatureMCPFunc adds a feature's tools to the MCP server.
type FeatureMCPFunc func(s *server.MCPServer, cli *client.Client)

type namedWorker struct {
	name string
	run  FeatureWorkerFunc
}

// FeaturePublicRoutesFunc mounts routes that are reachable WITHOUT a session
// (webhook receivers, signed one-click links, OAuth callbacks). Such a route
// must authenticate itself (HMAC signature, signed token, state parameter),
// must validate and bound everything it reads, and gets the global rate
// limiter and body limit. Never use it for anything a logged-in user could do.
type FeaturePublicRoutesFunc func(e *echo.Echo, cli *client.Client)

var (
	featureMu           sync.Mutex
	featureRoutes       []FeatureRoutesFunc
	featurePublicRoutes []FeaturePublicRoutesFunc
	featureWorkers      []namedWorker
	featureMCP          []FeatureMCPFunc
)

// RegisterFeaturePublicRoutes registers an unauthenticated route mounter. Call
// it from init().
func RegisterFeaturePublicRoutes(fn FeaturePublicRoutesFunc) {
	featureMu.Lock()
	defer featureMu.Unlock()
	featurePublicRoutes = append(featurePublicRoutes, fn)
}

// mountFeaturePublicRoutes is called once from main() on the root router.
func mountFeaturePublicRoutes(e *echo.Echo, cli *client.Client) {
	featureMu.Lock()
	fns := append([]FeaturePublicRoutesFunc(nil), featurePublicRoutes...)
	featureMu.Unlock()
	for _, fn := range fns {
		fn(e, cli)
	}
}

// RegisterFeatureRoutes registers a route mounter. Call it from init().
func RegisterFeatureRoutes(fn FeatureRoutesFunc) {
	featureMu.Lock()
	defer featureMu.Unlock()
	featureRoutes = append(featureRoutes, fn)
}

// RegisterFeatureWorker registers a background worker. Call it from init().
func RegisterFeatureWorker(name string, fn FeatureWorkerFunc) {
	featureMu.Lock()
	defer featureMu.Unlock()
	featureWorkers = append(featureWorkers, namedWorker{name: name, run: fn})
}

// RegisterFeatureMCP registers MCP tools. Call it from init().
func RegisterFeatureMCP(fn FeatureMCPFunc) {
	featureMu.Lock()
	defer featureMu.Unlock()
	featureMCP = append(featureMCP, fn)
}

// mountFeatureRoutes is called once from main() on the authenticated group.
func mountFeatureRoutes(r *echo.Group, cli *client.Client) {
	featureMu.Lock()
	fns := append([]FeatureRoutesFunc(nil), featureRoutes...)
	featureMu.Unlock()
	for _, fn := range fns {
		fn(r, cli)
	}
}

// mountFeatureMCP is called once while the MCP server is built.
func mountFeatureMCP(s *server.MCPServer, cli *client.Client) {
	featureMu.Lock()
	fns := append([]FeatureMCPFunc(nil), featureMCP...)
	featureMu.Unlock()
	for _, fn := range fns {
		fn(s, cli)
	}
}

// startFeatureWorkers launches every registered worker, plus the shared Docker
// event reader that feeds eventbus.Default. A panicking worker is logged and
// stops; it never takes the server down.
func startFeatureWorkers(ctx context.Context, cli *client.Client) {
	if cli != nil {
		go eventbus.Run(ctx, cli, eventbus.Default)
	}

	featureMu.Lock()
	workers := append([]namedWorker(nil), featureWorkers...)
	featureMu.Unlock()
	for _, w := range workers {
		w := w
		go func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[Features] worker %q crashed: %v", w.name, r)
				}
			}()
			w.run(ctx, cli)
		}()
	}
}
