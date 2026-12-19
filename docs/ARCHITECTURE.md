# Architecture Overview

LightHouse is designed as a lightweight, secure bridge between teams and the Docker daemon.

## 🏗 High-Level Architecture

LightHouse supports two distinct deployment models to fit your infrastructure:

### Standalone Mode
Ideal for single-server setups. Everything runs in one lightweight process.

```mermaid
graph TD
    User((User)) -->|HTTPS/WS| FE[Vue 3 Frontend]
    FE -->|API/WebSockets| BE[Go Backend]
    BE -->|SQLite| DB[(SQLite DB)]
    BE -->|Unix Socket| DS[Docker Socket]
    DS -->|Logs/Stats| BE
```

### Hub & Spoke Mode
Designed for distributed environments. A central Hub manages multiple remote Nodes (Spokes).

```mermaid
graph TD
    User((User)) -->|HTTPS/WS| HubFE[Hub Frontend]
    HubFE -->|API/WebSockets| HubBE[Hub Backend]
    HubBE -->|PostgreSQL| HubDB[(PostgreSQL)]
    
    Spoke1[Spoke Node 1] <-->|Persistent multiplexed WSS| HubBE
    Spoke2[Spoke Node 2] <-->|Persistent multiplexed WSS| HubBE
    
    Spoke1 -->|Unix Socket| DS1[Docker Socket]
    Spoke2 -->|Unix Socket| DS2[Docker Socket]
```

#### Topology-aware API and UI

In hub mode, `GET /api/config` identifies the runtime `mode` and local
`node_id`. Each `GET /api/containers` item includes its `node_id`, whether it
is remote, and explicit capabilities for inspect, logs, shell, statistics,
actions, and scanning. The frontend uses these fields to group and filter the
fleet by node and to avoid presenting unsupported operations as working.

Administrators can inspect current node connection state through
`GET /api/admin/nodes` and the hub-only **Nodes** view. The view reports the
hub, connected spokes, recently disconnected spokes, last-seen timestamps,
and workload counts.

Remote spoke workloads provide inventory, inspection, live logs, interactive
shells, lifecycle actions, and vulnerability scans through the hub. Image,
volume, and network lists are aggregated across connected nodes; each resource
retains its owning `node_id`, and destructive operations are sent only to the
selected node. Per-container live-stat charts remain local-only, while metric
samples pushed by spokes are available to hub-level history and health views.
GitOps projects clone and validate their repository on the hub. A project with
a target node sends its rendered compose file to that spoke (the `compose_up`
capability, which needs the docker CLI with the compose plugin on the spoke),
so such projects should use images, named volumes and absolute paths rather
than relative bind mounts or build contexts. A spoke without the capability
leaves the project in the `spoke_upgrade_required` state. Projects without a
target node deploy on the hub. Standalone mode retains the existing
single-host interface.

#### Control protocol

Each spoke opens one outbound authenticated WebSocket to the hub. The
connection multiplexes inventory and metric events, correlated request/response
RPC, log streams, and terminal streams:

- RPC messages carry a generated `request_id`; the HTTP request succeeds only
    after the spoke reports Docker's result or fails on timeout/disconnect.
- Log and terminal messages carry independent `stream_id` or `exec_id` values,
    allowing concurrent browser sessions over the same spoke connection.
- Terminal input received while Docker creates the exec attachment is buffered,
    and disconnecting either side cancels the Docker stream.
- Upgraded spokes announce protocol capabilities on connect. During a hub-first
    rollout, legacy spokes remain available for inventory, metrics, and logs;
    RPC, shell, and remote resource controls appear only after that spoke is
    upgraded.
- Spokes authenticate with `Authorization: Bearer <HUB_TOKEN>`. Query-token
    authentication is retained only for compatibility during rolling upgrades.

Upgrade the hub first, then upgrade each spoke. The newer hub accepts the
previous spoke handshake while spokes are replaced; spoke-first upgrades are
not guaranteed to be understood by an older hub.

#### Failure handling

`HUB_URL` accepts HTTP(S) and WS(S) addresses, with an optional reverse-proxy
path prefix. Credentials belong in `HUB_TOKEN`, not in the URL (URLs with
embedded credentials or fragments are rejected). A spoke refuses to send its
token over plain `http://`/`ws://` to a non-loopback host unless
`HUB_ALLOW_INSECURE_WS=true`, so use
`https://` or `wss://` outside a trusted network. Each node must have a stable,
unique `NODE_NAME`. A hub started with `HUB_REQUIRE_NODE_TOKENS=true` refuses
the shared `HUB_TOKEN` and accepts only per-node tokens enrolled by an
administrator.

The hub serializes writes separately for each spoke and bounds them with a
10-second write deadline. A failed write closes the transport so the spoke
can reconnect. Inventory is sent immediately after connection, and the
polling worker is cancelled and joined before the next connection starts.
Browser log and shell streams are owned by one node and are closed when that
node disconnects or is replaced; unrelated nodes keep their streams.

Hub inventories remain available when the hub's local Docker daemon or a
resource RPC fails. Partial container, image, volume, and network responses
retain their original JSON shapes and expose unavailable nodes through the
`X-LightHouse-Unavailable-Nodes` JSON-array response header. The UI displays
an incomplete-inventory warning. Standalone Docker failures remain errors.

Remote scan failures are persisted and forwarded as `{"Error":"..."}` scan
results, matching standalone behavior. Log viewers split Docker output into
lines, retain a bounded buffer, and use capped reconnect backoff. Local log
streaming handles both TTY output and Docker's multiplexed format, and closes
quiet Docker streams when their browser disconnects.

### 1. The Backend (Go)
The backend is the core of the application. It handles:
- **Authentication**: JWT-based auth with `SECRET_KEY` signing, server-side sessions, optional TOTP multi-factor authentication, personal access tokens, and single sign-on through Google OAuth or any OpenID Connect provider (see [SECURITY.md](SECURITY.md)).
- **RBAC Enforcement**: Middleware that validates every request against user permissions stored in the database.
- **Docker Interaction**: Communicates with the local Docker daemon via the standard Moby SDK.
- **Real-time Streaming**: Efficiently tails Docker logs and streams them to the client via WebSockets.
- **GitOps Management**: Clones remote Git repositories (or takes inline compose content) and orchestrates deployments using `docker compose` in isolated per-project workspaces, on the hub or on a target spoke.
- **Security Scanning**: Exports each image through the Docker API and scans the tar with a pinned Trivy container that has no network and no Docker socket access; results, SBOMs, VEX suppressions and EPSS/KEV prioritisation are stored by the `scanner` package.
- **Alerting Engine** (`alerts/`): Evaluates customizable rules against Docker events, container log lines and CPU/memory/disk metrics (on a hub also against the containers and nodes that spokes report), groups bursts, applies cooldowns, maintenance windows and silences, files alerts into incidents, and delivers what is left to Slack, Teams, Google Chat, webhooks, email, ntfy, Telegram, Discord and Pushover with one delivery record per destination.
- **Cloud Backups**: Natively pushes scheduled `lighthouse.db` backups to AWS S3 (or S3-compatible storage such as MinIO), Google Cloud Storage, or Azure Blob Storage.
- **Log Archival**: Compresses and archives container log streams to cold cloud storage.
- **MCP Server (AI Integration)**: Serves a Model Context Protocol server over HTTP Server-Sent Events (SSE) to allow AI agents secure, RBAC-filtered access to Docker operations.
- **Fleet Posture**: A worker re-evaluates the Docker host, every container and every image in use every 15 minutes, and a single container whenever it is created, started or updated. About 28 rules (`PH-001`…) read plain *facts* distilled from `docker inspect`/`docker info` and stored scan results; findings are persisted (`posture_findings`, open → fixed, or accepted for up to 90 days), scored 0-100 (`round(100·e^(−points/60))`) with a daily/on-change trend (`posture_snapshots`, 180 days), and critical/high ones feed the Attention Inbox. Safe fixes are operations (`container.set_limits`, `container.set_restart_policy`).
- **Runtime Detections**: A second subscriber of the shared Docker event stream matches ten rules (`DR-001`…, each with a MITRE ATT&CK for Containers technique): privileged/socket-mounting creates, containers created or entered outside LightHouse (correlated against the audit log), registries outside an allow-list, new public ports, host namespaces and mounts, changes to the LightHouse container, restart storms. Detections (`detections`, 30 days / 5000 rows, one per rule and subject per 10 minutes) feed audit, alerts and the Attention Inbox.
- **Projects & Ownership**: Services are discovered from Compose labels and can be edited. `ResolveOwnership(kind, name, nodeID, labels)` answers "which project, environment and owner team does this belong to?" for any container, stack, volume, network or image, in this order: a manual assignment, the `lighthouse.project` / `lighthouse.env` / `lighthouse.owner` labels, the Compose project label, and (if enabled) an environment suffix on the name. Other features should call it instead of reading labels themselves.
### 2. The Frontend (Vue 3)
A modern Single Page Application (SPA) that provides:
- **Dashboard**: Real-time log viewer and container management.
- **Admin Panel**: Interface for managing users, permissions, and viewing audit logs.
- **Security**: Enforces password changes and hides unauthorized actions.

### 3. Data Storage (SQLite & PostgreSQL)
Depending on your deployment mode, LightHouse uses either a local `lighthouse.db` (SQLite) or a centralized PostgreSQL database to store:
- **User Accounts**: Credentials (hashed) and permission profiles.
- **Audit Logs**: Every administrative and container action is recorded for traceability.
- **Container Stats**: Historical performance data (CPU/Memory).
- **GitOps Projects**: Repository configuration and sync history.
- **Alerting Rules**: Definitions for when to trigger notifications.
- **Projects & Assignments**: Project metadata (owner team, runbook links) and manual ownership overrides. Both tables are bounded (500 projects, 5,000 assignments); assignments of containers and stacks expire 90 days after the resource disappears from every node.
- **Alert History, Incidents, Silences and Deliveries**: What fired and where it went (one row per destination), alerts grouped per container or node with a timeline, and the temporary mutes admins set. Deliveries and resolved incidents are pruned together with the alert history, ended silences a week after they end.
- **API Keys (MCP)**: Dedicated credentials used by AI agents to establish secure MCP sessions. Only a SHA-256 hash of each token is persisted; the plaintext is shown once at creation and never stored.

## 🔐 Security Model

LightHouse uses a "Defense in Depth" approach:
1.  **Transport Security**: Should be deployed behind a reverse proxy (like Nginx or Traefik) for TLS.
2.  **Authentication**: Every request requires a valid JWT.
3.  **Authorization**: Even with a valid token, the backend re-validates permissions for the specific resource (container) on every request.
4.  **Audit Trail**: Every action is logged, creating a permanent record of who did what and when.
