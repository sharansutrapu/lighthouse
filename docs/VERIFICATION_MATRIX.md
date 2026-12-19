# Verification Matrix

This matrix describes what the automated test suites and the isolated
integration fleet verify. It is not a guarantee that every possible input,
deployment, or vulnerability has been eliminated.

## Test environments

- Go unit and regression tests run in Linux containers with Go 1.26.
- The real integration fleet has three independent Docker-in-Docker daemons,
  a PostgreSQL-backed hub, two spokes using a TLS reverse proxy, and a
  standalone instance using SQLite. The standalone instance shares only the
  dedicated hub test daemon, not the developer's Docker socket.
- Chromium browser checks use the real test APIs at 1440x900 and 390x844.
  External Google Fonts requests are stubbed; application images are checked
  for successful loading.
- Integration resources use the `lighthouse-verification` Compose project.
  Host ports bind only to loopback. Credentials in the Compose file are test
  fixtures and must never be used for deployment.

## Coverage by area

| Area | Verification |
| --- | --- |
| CPU calculations | Exact first-sample, one/multiple-core, fractional, idle, zero-delta and counter-reset assertions |
| Memory/network/disk metrics | Working-set subtraction and exact interface/device accumulation; persisted per-node values compared to API history |
| System history | SQLite and PostgreSQL paths; node isolation; exact numeric fields; date ranges; invalid duration fallback; empty results |
| Container history | Container/node isolation, UTC date filtering, bounded results and explicit database errors |
| Hub/spoke transport | Real TLS-connected spokes; capability negotiation; correlated RPC; wrong-node response rejection; cancellation and stream cleanup |
| Failure recovery | Stop one spoke while other nodes remain usable; reject offline actions; restart hub/spoke; retain PostgreSQL history |
| Container lifecycle | Real local/remote start, stop and restart; SDK error cases; permission denial; owner-specific dispatch |
| Logs | Real TTY and multiplexed streams, multiline/partial-line parsing, browser disconnect cleanup and reconnection state |
| Shell | Real local/remote terminal commands; browser commands in both modes/viewports; delayed-profile initialization regression |
| Images, volumes, networks | Real inventory across engines; identical-name resources on separate nodes; targeted deletion/pruning; Docker error cases |
| Vulnerability scans | Real Trivy scans in standalone and spoke modes, second scans/cache reuse, database/API persistence and visible failure records |
| Scan authorization | Permission and container visibility enforced independently; malformed references and remote dispatch regressions |
| Inspect confidentiality | Secrets redacted in parsed Docker data, duplicate raw JSON and MCP output; non-secret values preserved |
| Authentication/tokens | Required password change, unauthenticated denial, JWT/PAT tests, hashed storage and revocation; TOTP (RFC 4226/6238 vectors, window, replay), MFA login and recovery codes, per-account lockout, session rotation/reuse detection/revocation, PAT scopes (REST and MCP matrix), expiry and IP allow-list, OIDC against a fake provider (happy path and forged/expired/wrong-audience/`none`/HS256 tokens) |
| Authorization | Restricted-user cross-node denial, forbidden WebSocket access, live permission changes and current user/team health permissions |
| Users/teams/settings/audit | Existing handler CRUD/error tests plus browser data-loading checks; masked settings round trips |
| MCP | Tool authorization, token/context injection, inspect redaction and SSE fixture synchronization |
| Alerts | Rule matching, thresholds, cooldown/grouping, routing, delivery errors, timer cancellation and race checks |
| Email/webhooks | Mock SMTP and implicit-TLS success/failure stages, header handling, webhook SSRF/address checks and delivery parsing |
| Backup/archival | Existing S3/GCS/Azure provider tests; local S3-compatible upload; serialization failures; archival window preservation and concurrency |
| GitOps | Repository validation, clone/fetch/compose failure paths, polling and cancellation lifecycle; browser view loading |
| CLI/database | Existing CLI/reset-password/migration tests plus real PostgreSQL integration and SQLite standalone startup |
| Frontend | Transport/config unit tests and Chromium cases across hub/standalone and desktop/mobile; JS/Vue errors, overflow, navigation, filtering and theme controls |
| Build/security | Frozen-lockfile builds, Go vet, race checks, dependency audits, image high/critical scan and workflow validation |

## Repeatable commands

Prerequisites: Docker with Linux containers, Node 22.12+, pnpm 10.34.9, and
approval to run privileged Docker-in-Docker test daemons. Install browser
dependencies first:

```text
pnpm --dir frontend install --frozen-lockfile
pnpm --dir frontend exec playwright install chromium
pnpm --dir frontend test
node tests/integration/run.mjs --phase=unit
node tests/integration/run.mjs --phase=race
node tests/integration/run.mjs --allow-privileged
```

On Linux CI, use `playwright install --with-deps chromium`. Set
`DOCKER_BINARY` if Docker is not on PATH. The full integration command builds
the image, runs all fleet/recovery/scan/browser phases, and cleans up its own
containers, network and volumes in `finally`. `--keep` retains the test fleet
for debugging. Never substitute production endpoints or mount a host Docker
socket into these test services.

Logs, coverage and phase results are written under
`tests/integration/artifacts/`; browser results, screenshots and failure
traces are under `frontend/test-results/` and `frontend/playwright-report/`.
These generated artifacts are ignored by Git. Go gates fail if any test is
skipped; Playwright forbids focused-only tests and does not retry failures.

CI runs the fleet before publishing and uploads the verification artifacts.

The `fleet` and `all` phases build the image and start the fleet. The
`recovery` and `scans` phases reuse the workloads that the `fleet` phase
creates, so run them against a fleet kept with `--keep`
(`--phase=fleet --keep`, then `--phase=scans --keep`). Image scans bind-mount
the exported image from each test Docker daemon, which is why every test app
container shares a `/scan` volume with its daemon (`TRIVY_SCAN_DIR`).

## Operational limits

- The real fleet is isolated within Docker Desktop, not deployed on separate
  physical machines. Large-fleet load, long-duration soak, arbitrary proxies,
  and production network conditions are not certified by these tests.
- Live Google OAuth, customer SMTP inbox delivery, and AWS/GCS/Azure account
  behavior require appropriate credentials and environments. Their local
  handler/provider tests are executed, but live external-service success is
  not claimed.
- Remote per-container live charts and full remote historical log download
  are capability-limited. GitOps deployment to a spoke sends the compose file
  only, so relative bind mounts and build contexts are not available there.
  Tests do not turn unsupported features into implemented ones.
- Dependency scans detect known advisories, not every security defect.
  `GO-2026-5932` is a module-level advisory for the unused, unmaintained
  `golang.org/x/crypto/openpgp` packages; no LightHouse code imports them. It
  is acknowledged in `.trivyignore` with an expiry date.