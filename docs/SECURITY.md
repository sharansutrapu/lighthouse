# Security & RBAC

LightHouse is built with security as a first-class citizen. It implements a multi-layer security model to ensure that container management is both accessible and restricted.

## 🔑 Authentication

LightHouse signs users in with a username and password (optionally a second factor), or through a single sign-on provider (OpenID Connect). Every sign-in opens a **server-side session**.
- **Token issue**: access and refresh tokens (JWTs) are issued at `/api/token` (password), `/api/token/mfa` (password + second factor) or `/auth/oidc/callback` (single sign-on, handed to the browser through a one-time `?code=` exchange).
- **Encryption**: Tokens are signed using the `SECRET_KEY` environment variable. If it is unset or a well-known placeholder, LightHouse generates a random key on first boot and persists it (mode 0600) beside the database, so no deployment ever signs sessions with a guessable key.
- **Expiry**: access tokens last 1 hour and the web UI refreshes them automatically. A session lasts at most 30 days and is ended after 7 days without a refresh. Tokens issued by earlier releases keep working until their own 24-hour expiry and are upgraded to a session the first time they are refreshed.

### Sessions

Each sign-in is a row in `user_sessions` (browser, address, sign-in method, last use). The session id travels in the tokens (the `sid` claim) and every request is checked against it, so a revoked session stops working immediately on this node (a short in-memory cache bounds the delay on other replicas to a few seconds).
- **Refresh-token rotation**: every refresh returns a new refresh token and only its hash is stored. Presenting an old refresh token means it was copied, so the **whole session is revoked** and the event is audited (`SESSION_REVOKED`) and raised as an `auth_failed` alert.
- **Listing and revoking**: users see and revoke their own sessions under *Account → Sessions* (`GET /api/user/sessions`, `DELETE /api/user/sessions/:id`, `DELETE /api/user/sessions` for all others). Administrators can sign a user out everywhere, and optionally revoke their access tokens too (`DELETE /api/admin/users/:id/sessions?include_tokens=true`).
- **Automatic revocation**: changing or resetting a password and deactivating or deleting an account end every session of that user. Signing out ends the session on the server too.
- A user keeps at most 20 live sessions; the least recently used are revoked beyond that.
- Not covered: a WebSocket that is already open when its session is revoked stays open until it closes.

### Multi-factor authentication (TOTP)

Users enrol under *Account → Two-factor authentication* with any authenticator app (RFC 6238: HMAC-SHA1, 30-second steps, six digits, ±1 step of clock drift).
- The secret is shown once during enrolment and stored sealed (`sealSecret`, so it is encrypted at rest once the secrets vault is enabled). Enabling needs a valid code; the user then receives **10 one-time recovery codes** (80 bits each, stored only as SHA-256 hashes).
- A code cannot be used twice: the newest accepted time step is recorded per user, so a replayed or older code is refused even under concurrency. A recovery code works exactly once and every use is audited (`RECOVERY_CODE_USED`).
- With MFA on, `POST /api/token` answers with `{"mfa_required": true, "mfa_token": …}` instead of tokens. The `mfa_token` is a signed, five-minute, single-purpose, single-use challenge (it cannot be used as a session token) and `POST /api/token/mfa` exchanges it plus a code or recovery code for the real token pair.
- Disabling MFA, and creating a personal access token on an account with MFA, require the current password (disabling also needs a code).
- **Policy**: with `identity.require_mfa_for_admins` on (*Admin → Identity*), administrators without MFA can only reach the enrolment, profile and password endpoints until they enrol, the same way a pending password change blocks everything else. Sessions created by single sign-on are exempt (the identity provider owns MFA there), and so are personal access tokens.
- Accounts without a local password (single sign-on) are not offered local MFA.

### Sign-in hardening

- **Per account**: five consecutive failed attempts lock the account for 30 seconds, doubling with every further failure up to 15 minutes. The counter is stored in the database (it survives restarts and applies on every replica), is keyed by the submitted username whether or not the account exists, and is not reset by a correct password until the second factor is also given. An administrator can clear a lock (`POST /api/admin/users/:id/unlock`).
- **Per address**: five failed sign-ins per 15 minutes per IP address (a system alert fires on the way), and separate limits for the MFA step (10), token refresh (30) and single sign-on starts (30 per five minutes).
- Password checks take the same time for unknown and known usernames, and the responses are identical; failures, lockouts and successes are all audited (`LOGIN`, `LOGIN_FAILED`, `MFA_FAILED`, …).
- Audited identity events: `LOGIN`, `LOGIN_FAILED`, `MFA_ENABLED`, `MFA_DISABLED`, `MFA_FAILED`, `RECOVERY_CODE_USED`, `SESSION_REVOKED`, `PASSWORD_CHANGED`, `PAT_CREATED`, `PAT_REVOKED`, `PAT_USED_FIRST`, `PAT_DENIED`, `ACCOUNT_UNLOCKED`, `OIDC_TEAM_SYNC`, `IDENTITY_SETTINGS_UPDATED`.

### Single sign-on (OpenID Connect)

*Admin → Identity* configures any standards-compliant provider (Authentik, Keycloak, Entra ID, Okta, …): issuer, client id and secret, scopes, the groups claim, allowed email domains, whether unknown users are created automatically, their default role template, and a group → team mapping. Register `https://<your host>/auth/oidc/callback` as the redirect URI (set the public URL if LightHouse sits behind a proxy that does not forward the host).
- Authorization-code flow with **PKCE (S256), `state` and `nonce`**. The state, nonce and verifier live in a signed, `HttpOnly`, `SameSite=Lax`, ten-minute cookie that is single use, so the callback is bound to the browser that started the login.
- The ID token is verified against the provider's discovery document and JWKS (cached, re-fetched at most every 30 seconds for an unknown key id): **RS256 or ES256 only** (`none` and HMAC algorithms are refused), issuer, audience (and `azp` for several audiences), expiry, issued-at and the nonce. Issuer and endpoints must be `https` (plain `http` only for `localhost`), responses are size-limited and redirects are not followed.
- Accounts are linked by **verified email**: an existing local account whose email matches is linked on first sign-in (case-insensitive); an identity that is already linked is followed by subject. Provisioned accounts are never administrators; without a role template they can see no containers until a team or an administrator grants access. If you restrict email domains, the restriction is checked on every sign-in. Only use an issuer whose verified-email claim you trust (a single-tenant or self-hosted one): on a shared public provider, anyone who controls a verified address could be linked to the account with that address.
- Group membership is mapped to teams **on every sign-in**: the first mapping that matches wins, and leaving every mapped group removes a team that came from the mapping (teams the mapping does not manage are left alone).
- `identity.local_login_disabled` turns password sign-in off once single sign-on works. If the provider breaks, start LightHouse with `LIGHTHOUSE_FORCE_LOCAL_LOGIN=true` to bring password sign-in back.

### Generating a Secure Secret Key
You can supply your own key (recommended when running more than one replica):
```bash
openssl rand -base64 32
```
Pass this value to the `SECRET_KEY` environment variable.

### API Tokens (Personal Access Tokens)
Users and AI agents (via MCP) can authenticate with `lh_pat_...` tokens instead of a JWT session.
- **Shown once**: the plaintext token is only ever returned in the response to its creation call. It is never logged and cannot be retrieved again afterward; lists show only a short prefix.
- **Hashed at rest**: only a SHA-256 hash of the token is stored in the database. A leaked database backup does not expose usable credentials — lookups hash the incoming `Authorization: Bearer` value and compare against the stored hash.
- **Scopes**: `read` (the default; GET requests and read-only MCP tools), `write` (changes: start/stop/delete, deploy, settings, …) and `exec` (running commands in containers and writing files into them, including the MCP `execute_container_command` and `write_container_file` tools). Scopes are enforced on every REST route and every MCP tool call; a tool or route nobody classified needs `write`, so a read-only token never reaches it. A token never exceeds its owner's own permissions.
- **Expiry**: new tokens expire after 90 days by default and at most after 365. Expired tokens are refused and audited.
- **IP allow-list**: a token can be limited to CIDR ranges or single addresses (`10.0.0.0/8`, `203.0.113.7`); a request from anywhere else is refused and audited.
- **Usage tracking**: the list shows when and from which address a token was last used, and the first use of a token is audited (`PAT_USED_FIRST`).
- **Sessions only**: a token can never create or revoke tokens, and cannot change passwords, MFA or sessions — those need an interactive login. Creating a token on an account with MFA asks for the password again. At most 25 tokens per user.
- **Revocation**: deleting a token from the UI immediately invalidates it for all future requests. Tokens survive a password change (they are not tied to the password); an administrator can revoke a user's tokens together with their sessions.
- **Legacy tokens** created before scopes existed keep working as `read`+`write` without an expiry and are marked *legacy* in the UI; replace them with scoped tokens.

## 🔐 Role-Based Access Control (RBAC)

Permissions are divided into two categories: **Visibility** and **Actions**.

### 1. Visibility (Regex Filtering)
Administrators can restrict which containers a user can see using **Allowed Containers** patterns.
- **Full Access**: `.*` (Regex for "everything")
- **Specific Match**: `redis` (Only matches the exact name)
- **Wildcard**: `backend*` (Matches `backend-api`, `backend-db`, etc.)
- **Multiple**: `api-*, db-*` (Comma-separated patterns)
- **Regular expression**: a pattern that starts with `^`, ends with `$` or contains `( ) [ ] { } |` is used as written, so anchor it yourself (`^web$`; `(web|api)` also matches `webhook-db`).

The backend translates glob wildcards into anchored regex patterns to prevent accidental exposure. Members of a team are always limited by patterns: the team's patterns replace a personal list that is empty or `.*` and are added to any other list. A pattern that cannot be compiled, is longer than 256 characters or expands to a very large program is skipped, so one bad entry never changes what the others allow.

Administrators can check the result before saving with the **Access** page (Admin menu): the explainer shows, for any account and container, which check allows or denies each action (account state, team, matching pattern, `EXCLUDE_CONTAINERS`, platform container, `ALLOW_*` server switch, `can_*` flag), using the same code the request handlers use; the pattern simulator lists which current containers a pattern list would match and warns about patterns that are probably wrong (unanchored, match-everything, glob characters inside a regular expression, matching the LightHouse container).

### 2. Action Rights
Container actions use the same two-layer model as shell access:

1. **Server env** — the action must be enabled (`ALLOW_START`, `ALLOW_STOP`, `ALLOW_RESTART`, `ALLOW_DELETE`, `ALLOW_SHELL`).
2. **User DB flags** — every account (including administrators) also needs the matching `can_*` permission.

Action flags:
- `can_start`: Start stopped containers (requires `ALLOW_START=true`).
- `can_stop`: Stop running containers (requires `ALLOW_STOP=true`).
- `can_restart`: Restart containers (requires `ALLOW_RESTART=true`).
- `can_delete`: Remove containers (requires `ALLOW_DELETE=true`).
- `can_shell`: Interactive shell (requires `ALLOW_SHELL=true` or `ALLOW_BASH=true`).

## 🕵️ Audit Logging

LightHouse maintains a permanent record of all sensitive actions in the `audit_logs` table.
Each entry includes:
- **Timestamp**
- **User ID & Username**
- **Action Performed** (e.g., `START`, `STOP`, `RESET_PASSWORD`)
- **Target Resource** (Container ID or Name)
- **Status** (Success/Failure/Forbidden)

Administrators can view these logs directly in the **Admin Panel**.

## 🛡️ Attack Surface Mitigations

LightHouse includes several protections against common attack vectors:

### 1. Brute Force Protection (Rate Limiting)
The `/api/token` login endpoint is limited per IP address (five failed attempts per 15 minutes, which also raises a system alert) **and** per account (a progressive lockout stored in the database), and the MFA, refresh and single sign-on endpoints have their own limits. See [Sign-in hardening](#sign-in-hardening).

### 2. Broken Object Level Authorization (BOLA) Defenses
LightHouse enforces strict ownership and visibility boundaries:
- **Containers**: Users can only interact with or stream logs for containers that match their assigned `AllowedContainers` regex patterns. Only administrators can operate the LightHouse container itself.
- **Images, volumes, networks and updates**: the lists a user gets are scoped to the containers they can see. An image, volume or network is listed only while a visible container uses it (Docker's built-in `bridge`, `host` and `none` networks stay listed), reference counts and daemon warnings are recomputed or dropped so they cannot reveal hidden workloads, update status and update history cover visible containers only, and `GET /api/system/df` needs the system-health permission. Administrators see everything, and in hub mode the same filter applies to every node.
- **Projects and ownership**: project lists, container counts and ownership lookups (REST and MCP) are computed from the caller's visible containers. A project with no visible container does not exist for that user, and a resource they cannot see is reported as not found. Creating, editing or deleting projects and assignments is admin-only and audited.
- **GitOps Projects**: Users are strictly limited to deploying and viewing GitOps projects associated with their assigned Teams. 
- **Teams & Users**: Standard users cannot modify or view other users or teams.

### 3. GitOps Workspace Isolation and Repository Hardening
Each GitOps project is synced into its own workspace under `lighthouse-gitops/proj_<id>` in the system temporary directory (mode `0700`, files `0600`).
- **Compose paths** must be relative, may not contain `..`, a drive prefix or a leading `-`, and are checked again after resolving symlinks so a repository cannot point `docker compose` at files outside its checkout.
- **Repository URLs** must use `https://`, `http://`, `git://` or `ssh://` (SCP-style `git@host:org/repo.git` only for SSH deploy keys). Git transport helpers (`ext::`, `fd::`), a leading `-`, whitespace and non-canonical IPv4 spellings are rejected, as are loopback, link-local, unspecified and multicast addresses, `localhost` and `.internal` hosts; the `git` subprocess additionally runs with `GIT_ALLOW_PROTOCOL=http:https:git:ssh`.
- **Credentials**: access tokens reach `git` only through a private `GIT_ASKPASS` helper (never in the URL, arguments or logs), and every log line, stored error and alert is scrubbed of the token and of `user:password@` URL credentials.
- **SSH deploy keys** are generated per project (Ed25519), stored sealed, and written to a `0700` temporary directory only for the duration of a sync. Host keys are trusted on first use and then pinned per project in `known_hosts`; a changed host key fails the sync with an explicit error.

### 4. Command Injection Prevention
All `exec.Command` calls involving user inputs (such as Git branch names or repository URLs) use `--` command terminators (`git clone -b <branch> -- <repo_url> .`), pass arguments without a shell, reject values that start with `-`, and validate API payloads strictly, preventing injection of malicious flags or commands.

### 5. Alerting Engine Cooldowns
To prevent malicious or runaway processes from flooding external webhooks (Slack/Discord/Email) and exhausting rate limits, the Alerting Engine applies a cooldown per alert rule per container (configurable per rule).

### 6. MCP Server Security
The Model Context Protocol (MCP) server integration requires explicit API tokens that map to a specific user. The backend strictly binds the AI agent to the **exact same RBAC policies** and container visibility filters (`AllowedContainers`) as the user who generated the token, and the token's **scope** (`read` by default, `write`, `exec`) limits it further: every MCP tool is classified, a read-only token can only call read-only tools, and `execute_container_command` / `write_container_file` need `exec`. This guarantees that an AI assistant cannot access, view, or inspect containers that its human operator is unauthorized to see. Furthermore, vulnerability scanning tools (`trigger_vulnerability_scan`, `list_vulnerability_scans`, `get_vulnerability_scan`) enforce the caller's `CanRunScans` permission and container visibility boundaries before allowing scans to be triggered or CVE details to be accessed.

### 7. Vulnerability Scanner Isolation
Image scans never give the scanner access to the Docker socket. LightHouse exports the image through the Docker API into a private (`0700`) directory and runs the pinned Trivy image (`TRIVY_IMAGE` overrides it) against that read-only tar in a container with no network, all capabilities dropped, `no-new-privileges`, and memory and CPU limits (`TRIVY_MEMORY_LIMIT`, `TRIVY_CPU_LIMIT`). Only the vulnerability-database refresh has network access and it never sees image content. Image names are validated against Docker's reference grammar, exports are capped (`TRIVY_MAX_IMAGE_BYTES`, 4 GiB by default) and the EPSS/KEV exploit-intelligence feeds are fetched over HTTPS from public addresses only, within size limits.

### 8. Automated Security Validation
The security constraints are verified by the Go test suites (authorization matrices, BOLA, token scopes, redaction, SSRF and injection regressions) and by the isolated integration fleet in `tests/integration`, which exercises authentication, restricted users and live permission changes against real Docker daemons. See [VERIFICATION_MATRIX.md](VERIFICATION_MATRIX.md).

### 9. Secret Masking in API Responses
`GET /api/settings` and `GET /api/teams` never return SMTP passwords, the Google OAuth client secret, cloud backup/archival credentials (including full GCS service-account JSON keys), or Slack/MS Teams/Google Chat/generic webhook URLs (which embed a bearer-equivalent secret in their path) in plaintext. Previously-saved values are represented as `********`; the corresponding `PUT` handlers detect and preserve that placeholder instead of overwriting the real secret, so the settings/team-edit forms round-trip safely without ever re-displaying a stored credential.

### 10. SMTP Header Injection Prevention
Email alert delivery strips CR/LF characters from every value interpolated into SMTP headers (`From`, `To`, `Cc`, `Subject`) before sending, preventing an attacker-influenced container name or alert payload from injecting additional headers or forging recipients.

### 11. Constant-Time Shared-Secret Comparison
The Hub validates the Spoke's `HUB_TOKEN` using `crypto/subtle.ConstantTimeCompare` rather than a plain string comparison, removing a timing side-channel on this network-facing credential check.

### 12. Fleet Posture and Runtime Detections
The posture checks (`/api/posture/*`, the **Posture** page, and the `get_posture_summary` / `list_posture_findings` MCP tools) and the runtime detections (`/api/detections*`, the **Detections** page, `list_detections`) follow the same visibility model as every other container listing:
- **Visibility**: container findings and detections are filtered by the caller's `AllowedContainers` patterns, exclusions and the LightHouse container; an image finding is shown only when a visible container runs that image. Host findings and the host-wide score need administrator or `can_view_system_health`. MCP tools never reveal the LightHouse container, not even to administrators.
- **Accepting risk** (`POST /api/posture/findings/:id/accept`, at most 90 days, with a reason) and changing the detection registry allow-list are administrator-only and audited (`POSTURE_ACCEPT`, `POSTURE_UNACCEPT`, `DETECTION_SETTINGS`). Starting a scan (`POSTURE_SCAN`) needs administrator or system health access and is debounced; acknowledging a detection (`DETECTION_ACK`) needs an action permission.
- **No secret values**: environment variables are judged by name and entropy in memory only. A finding names the variable (`DB_PASSWORD`), never its value; detections keep the program name of an `exec`, never its arguments.
- **One-click fixes** run through the operations pipeline (`container.set_limits`, `container.set_restart_policy`): the same permissions, `ALLOW_START` switch, container visibility, dry run and audit entry (`OP:<id>`) as any other change.
- **Out-of-band activity**: a `docker exec` or a container created outside LightHouse is a detection when the audit log has no matching LightHouse entry within a window around the event. For this reason interactive shell sessions are audited (`SHELL`). Each new detection is itself audited as `DETECTION` (system actor), can raise an alert (disabled seed rule "Runtime Detection") and, from severity high, an Attention Inbox item.
- **Hub mode**: only the Docker host LightHouse runs on is evaluated and watched (events from spokes are ignored); the posture summary reports how many remote containers were not covered.

### 13. Alert Delivery Hardening
Every outbound alert URL (webhooks, ntfy, Telegram, Discord, Pushover) passes the SSRF guard (public addresses only, checked again when the connection is opened, so a self-hosted ntfy on a private address is refused like any other webhook). Transport errors are stripped of the URL's path and query before they are stored or shown, and credentials that appear in alert text (tokens, passwords, bearer values, Telegram bot tokens) are masked. The credentials of ntfy, Telegram, Discord and Pushover live in the sealed feature-secret store and are never returned by the API, which only says whether a value is set. Silences, channel settings and delivery details are admin-only; incidents need the View System Health permission and are limited to the containers the caller may see. All of it is checked against the live account, not the token's snapshot.

## 🛡️ Best Practices

1.  **Reverse Proxy**: Always run LightHouse behind a reverse proxy (Nginx, Traefik, Caddy) to handle SSL/TLS termination.
2.  **Docker Socket**: Mounting the Docker socket gives the container root-equivalent control of the host, which is why the official image runs as root. Only expose LightHouse to trusted networks or use a VPN, and keep the container's `ALLOW_*` switches off for actions nobody needs.
3.  **Password Policy**: Minimum 8 characters. First login requires a mandatory password change. For maximum security, the backend strictly requires the user to provide their temporary `current_password` when executing this forced password change, preventing unauthenticated session hijacking. Default credentials no longer exist: the seeded `admin` account gets `ADMIN_PASSWORD` if set, otherwise a random one-time password printed once in the startup log.

### Emergency password reset (CLI)

If an administrator is locked out, reset the password from the host (do not use `sqlite3` on the live DB — the server holds a write lock):

```bash
docker exec lighthouse lighthouse reset-password admin 'YourNewPassword123'
```

If the database is locked, stop the service and run a one-off container with the same `DB_PATH` volume, then start again.

### Emergency MFA reset (CLI)

If an administrator lost both their authenticator and their recovery codes and no other administrator can reset it (*Admin → Identity → Reset MFA*), remove the second factor from the host:

```bash
docker exec lighthouse lighthouse reset-mfa admin
```

It also signs the account out everywhere and clears any sign-in lockout.

## 🌐 Client Access Control

LightHouse rejects direct `/api` and `/ws` calls from arbitrary browser origins.

| Client | Requirements |
| --- | --- |
| Vue web UI (browser) | `X-LightHouse-Client: web` + `Origin` or `Referer` matching the server or `ALLOWED_ORIGINS` |
| WebSocket (Vue UI in browser) | Valid Origin (browsers cannot set custom WS headers) |

Environment variables:

- `CLIENT_ACCESS=strict` — default; set `off` only for local debugging
- `ALLOWED_ORIGINS` — comma-separated extra web origins
- `TRUST_PROXY=true` — honor `X-Forwarded-Host` / `X-Forwarded-Proto` (only when behind a trusted reverse proxy)
- `ENV=production` — disables localhost origin bypass

LightHouse also sends standard security headers (CSP, `X-Frame-Options`, etc.) on all responses.
