# LightHouse 🐳

<p align="center">
  <img src="frontend/public/lighthouse-logo.svg" alt="LightHouse Logo" width="220">
</p>

<p align="center">
  <strong>High-performance, real-time Docker log viewer built for teams.</strong>
</p>

<p align="center">
  <a href="https://lighthouses.digital">Official Website</a> | <a href="https://lighthouses.digital/guide">Online Documentation</a>
</p>

<p align="center">
  Lightweight. Secure. Modern. Built for real-world Docker environments.
</p>

<p align="center">
  LightHouse provides real-time log streaming, RBAC, audit logging, system monitoring, and Docker container management in a clean modern interface.
</p>

<p align="center">
  <a href="https://hub.docker.com/r/sharankumar619/lighthouse"><img src="https://img.shields.io/docker/pulls/sharankumar619/lighthouse" alt="Docker Pulls"></a>
  <a href="https://github.com/sharansutrapu/lighthouse/blob/main/LICENSE"><img src="https://img.shields.io/github/license/sharansutrapu/lighthouse" alt="License"></a>
  <img src="https://img.shields.io/github/v/release/sharansutrapu/lighthouse" alt="Version">
  <img src="https://img.shields.io/badge/Backend-Go-00add8" alt="Backend">
  <img src="https://img.shields.io/badge/Frontend-Vue--3-42b883" alt="Frontend">
  <a href="https://github.com/sharansutrapu/lighthouse"><img src="https://img.shields.io/github/stars/sharansutrapu/lighthouse?style=social" alt="GitHub stars"></a>
</p>

---

> ⚡ **Average setup time: under 2 minutes.**
> 
> LightHouse focuses on fast deployment, low resource usage, and team-safe Docker visibility without requiring heavyweight observability tooling.

---

# ✨ Core Features

### 🏢 Architecture Options (Standalone vs. Hub & Spoke)
LightHouse is built to scale with your infrastructure, offering two distinct deployment models:
- **Standalone Mode:** Perfect for a single server. Operates with a lightweight, embedded **SQLite** database and requires zero external dependencies.
- **Hub & Spoke Mode:** Designed for distributed environments. Deploy a central **Hub** backed by **PostgreSQL** to manage multiple remote nodes. Lightweight **Spoke** agents run on your worker nodes and establish secure, persistent WebSocket connections back to the Hub, streaming logs and metrics in real-time.

### 🔄 GitOps Auto-Deployments
Manage your Docker infrastructure using modern GitOps practices:
- **Continuous Sync:** Connect GitHub, GitLab, or Bitbucket repositories directly to LightHouse.
- **Automated Deployments:** LightHouse automatically polls for changes and executes `docker compose up -d` whenever your `docker-compose.yml` updates.
- **Private Repositories:** Supports access tokens and per-project SSH deploy keys (with pinned host keys) to securely pull private stacks.
- **Deployment History:** Maintains a complete, easily accessible history of all deployment attempts, sync statuses, and execution logs.

### 🛡️ Vulnerability Scanning (Trivy)
Keep your infrastructure secure with native image scanning:
- **Trivy Integration:** Built-in wrapper for `aquasec/trivy`, the industry standard for container security.
- **Instant Scans:** Scan any running container's image directly from the Container Details dashboard with a single click, or **Scan All** containers at once.
- **Detailed Reporting:** View comprehensive CVE reports, severity badges (Critical, High, Medium, Low), and identify exactly which packages are vulnerable without leaving the UI.

### 🧭 Security Posture & Runtime Detections
Know what is risky on your Docker host before and while it is exploited:
- **Posture score:** 28 benchmark-style checks of every container (privileged mode, mounted Docker socket, root user, missing limits, floating tags, secret-looking environment variables, ports on `0.0.0.0` ...), every image in use (critical/high CVEs from your Trivy scans, age) and the Docker host (end-of-life engine, log rotation, live-restore, insecure registries, API exposed without TLS). Re-evaluated every 15 minutes and whenever a container is created, started or updated; each finding explains how to fix it, and memory/CPU/PIDs limits and restart policy are one-click fixes with a dry run. Accept a risk (admins, up to 90 days) or watch the score trend.
- **Runtime detections:** Rules over the live Docker event stream, tagged with MITRE ATT&CK for Containers: `docker exec` and containers created **outside LightHouse**, privileged or socket-mounting containers, images from registries outside your allow-list, new public ports, changes to LightHouse's own container, restart storms. New detections reach the audit log, alerts and the Attention Inbox.
- **Respects RBAC:** Restricted users only see findings and detections about containers they may see; the host score is for admins and system-health users. Environment values are never stored or shown.

### 🤖 MCP Support (Model Context Protocol)
Supercharge your AI agents with direct access to your Docker infrastructure:
- **Seamless Integration:** Native support for the Model Context Protocol (MCP) using SSE (Server-Sent Events) and stateless message exchanges.
- **Secure Access:** Generate, manage, and revoke dedicated API tokens for your AI assistants directly from the UI. Tokens are shown once at creation and stored hashed (never in plaintext).
- **RBAC Enforced:** AI Agents are bound by the exact same Role-Based Access Control (RBAC) and visibility filters as the user who generated their token. An AI cannot see or interact with a container its owner doesn't have access to.
- **Vulnerability Scanning Tools:** AI agents can trigger on-demand Trivy security scans (`trigger_vulnerability_scan`), list historical scan records (`list_vulnerability_scans`), and inspect detailed CVE vulnerability breakdowns filtered by severity (`get_vulnerability_scan`).
- **Posture & Detection Tools:** Read-only tools return the fleet posture (`get_posture_summary`, `list_posture_findings`) and runtime detections (`list_detections`), filtered like the UI.
- **Easy Configuration:** Get instant, copy-paste ready `npx` connection commands from the dedicated MCP Configuration panel.
- **AI-Driven DevOps:** Allow your LLMs and agents to query container health, read logs, audit vulnerabilities, and trigger deployments safely.

### 🚨 Alerting & Webhooks
Never miss a critical event with the highly customizable Alerting Engine:
- **Comes with default alert rules** covering CPU/Memory spikes, container crashes, OOM kills, low storage, failed health checks, failed GitOps syncs and backups, new vulnerabilities, and more. Most are disabled until you enable them.
- **Resource Thresholds:** Set specific CPU and Memory limits (e.g., alert if CPU > 80% for 5 minutes).
- **Log Pattern Matching:** Trigger alerts when specific Regex patterns or error strings appear in a container's log stream.
- **System & Feature Events:** Trigger notifications on critical platform events like container crashes, OOM kills, Vulnerability Scan results, GitOps deployment status, and database Backup results.
- **Targeted Monitoring:** Apply rules globally, or restrict them to specific containers using Regex names (e.g., `^prod-.*$`).
- **Team-Based Routing:** Configure unique Webhooks and Email addresses per Team. Alerts are intelligently grouped and routed only to the Teams that have visibility of the affected container, drastically reducing noise.
- **SMTP Optimized:** Intelligently groups email recipients into a single CC batch to preserve your SMTP provider limits.
- **Flexible Dispatch:** Instantly route notifications to Slack, Discord, MS Teams, Email, or any custom Webhook endpoint.
- **Spam Prevention:** Built-in cooldown mechanisms ensure your channels aren't flooded during persistent issues.
- **Correct Thresholds:** Memory thresholds carry an explicit unit (MB or % of the limit), host rules (container pattern `system`) watch CPU, memory and disk with hysteresis, and a recovery is sent once, only for an alert that was really sent. Crash rules can ignore clean exits and deliberate stops (exit-code filter).
- **Silences & Maintenance:** Mute alerts that match a rule, container pattern, node or container label for up to 30 days. Muted alerts (and alerts inside a maintenance window) are still recorded in the history, marked as suppressed.
- **Incidents:** Alerts for one container (or node) are grouped into an incident with a timeline. It resolves itself on recovery or after a quiet period, and can be acknowledged or resolved from the Control Center, the Incidents page or an MCP agent.
- **More Channels:** ntfy, Telegram, Discord (embeds) and Pushover, each with a "Send test" button. Credentials are stored sealed and are never shown again.
- **Delivery Records:** One record per destination (host only, secrets redacted) with up to three attempts and backoff for server errors and timeouts.
- **Hub Awareness:** On a hub, rules also cover the containers of connected nodes, the history shows which node an alert is about, and a seeded (disabled) *Node Offline* rule fires when a node stays disconnected.

### ⏱️ Automation: Schedules, Maintenance Windows & Rules
Run changes on a timetable and let guarded rules fix common problems, all through the audited operations pipeline:
- **Scheduler:** Run any operation (restart a container, redeploy a stack, remove dangling images) on a cron timetable in an IANA time zone. Daylight-saving changes are handled, runs never overlap, a run missed while LightHouse was down is skipped or run once, and every run acts with its owner's permissions as they are at that moment.
- **Maintenance Windows:** One-off or recurring windows (created by admins) that cover everything, containers matching a pattern, or an environment. They mute alerts (kept in the alert history as *suppressed*), hold automation and updates, and show a notice on the dashboard.
- **Automation Rules:** "When X happens, do Y safely": unhealthy for N minutes, restart loops, OOM kills, non-zero exits, high disk usage, offline nodes. Rules start in dry-run, have cooldowns, an hourly attempt limit and a circuit breaker that stops the rule and raises an attention item, skip containers labelled `lighthouse.env=prod` unless opted in, and can be **backtested** against the stored history before they are switched on. Templates cover autoheal, restart after OOM, cleaning up at 85 % disk and escalating restart loops.
- **MCP:** `list_schedules`, `list_maintenance_windows` and `list_automation_rules` give AI agents a read-only view.

### 💾 Automated Cloud Backups
Protect your infrastructure configuration and historical metrics with native cloud backups:
- **Multi-Cloud Support:** Seamlessly backup your `lighthouse.db` to AWS S3, MinIO, Google Cloud Storage, or Azure Blob Storage.
- **Cron Scheduling:** Configure precise, automated backup schedules using standard Cron expressions.
- **Compression:** Databases are automatically wrapped into `.tar.gz` archives to save bandwidth and storage space.
- **Zero-Dependency:** Utilizes native provider SDKs so you don't need any external backup daemon or script running on the host.

### 🗄️ Long-Term Storage Archival
Preserve your container lifecycle footprints to remote storage indefinitely, optimizing your local SQLite disk utilization:
- **Metrics & Logs Archival:** Compress and archive container JSONL metrics and `.tar.gz` multiplexed logs.
- **Cloud Providers:** Supports Amazon S3, Google Cloud Storage, and Azure Blob Storage integrations.
- **Independent Schedulers:** Driven by `robfig/cron/v3`, running independently of system backups. 

### 📜 Real-Time Logs & 💻 Interactive Shell
Unparalleled visibility and control over your running containers:
- **Live Log Streaming:** Lightning-fast WebSocket log streaming with infinite scroll, manual history loading, and smart auto-scroll.
- **Search & Highlighting:** Powerful regex-based search with real-time text highlighting and safe HTML rendering.
- **Interactive Terminal:** Open a secure, fully interactive bash/sh shell inside any container directly from your browser—no SSH required.
- **Subprotocol Auth:** Both logs and shell sessions are secured via WebSocket JWT subprotocol authentication, preventing token leakage.

### 🔐 Advanced RBAC & Audit Logs
Enterprise-grade security controls to keep your team and infrastructure safe:
- **Multi-Team Management:** Organize users into logical Teams and map multiple Teams to environments, users, or projects seamlessly.
- **Granular Permissions:** Assign specific operational rights to users, including `Start`, `Stop`, `Restart`, `Delete`, and `Shell` access.
- **Regex-Based Visibility:** Restrict which containers a user can see or manage using wildcards (`backend-*`) or full regular expressions (`^prod-.*$`).
- **Access Explainer & Pattern Simulator:** Ask "what can this user do with this container, and why?" and preview a pattern change, with warnings about patterns that match more than intended, before you save it.
- **Projects, Environments & Owners:** Services are grouped automatically from Compose labels (or `lighthouse.project`), with an environment (`lighthouse.env`: `prod`, `staging`, `dev`, …), an owner team (`lighthouse.owner`) and a runbook, shown on the Projects page and on every container's page. Administrators can edit all of it and override individual containers.
- **BOLA Protection:** Robust Broken Object Level Authorization (BOLA) defenses ensure that users can only access endpoints and actions authorized for their assigned containers and GitOps projects.
- **Complete Audit Trails:** Every administrative action, shell session, and container operation is permanently recorded in the Audit Logs, tracking exactly *who* did *what* and *when*.
- **Single Sign-On (SSO):** Authenticate with Google OAuth or any OpenID Connect provider, with optional TOTP multi-factor authentication for local accounts.
- **Automated Validation:** The Go test suites and an isolated Docker-in-Docker integration fleet (`tests/integration`) guard security policies and critical-path APIs against regressions. See [docs/VERIFICATION_MATRIX.md](docs/VERIFICATION_MATRIX.md).

---

# 📸 Preview

## 📊 Dashboard
Real-time Docker monitoring with lightweight system metrics and container controls across your entire cluster.

## 🐳 Container Management & GitOps
Monitor, control, and deploy containers with fast operational actions. Connect Git repositories to track deployment history and sync states.

## 📜 Real-Time Logs & Shell
Stream container logs live with search, highlighting, and auto-scroll. Access secure, fully interactive bash shells inside containers.

## 🛡️ Security & Audits
Run deep vulnerability scans on running images, manage granular RBAC policies, and view complete audit trails of all actions.

---

# 🛠 Tech Stack

| Layer            | Technology                |
| ---------------- | ------------------------- |
| Backend          | Go + Echo                 |
| Frontend         | Vue 3 + Vite              |
| ORM / Database   | GORM (PostgreSQL & SQLite)|
| Streaming        | WebSockets                |
| Container Engine | Docker SDK (Moby)         |

---

# ⚙️ Configuration & Environment Variables

LightHouse reads several environment variables to configure its runtime behavior:

| Environment Variable | Default Value | Available Options | Description |
| :--- | :--- | :--- | :--- |
| **`LIGHTHOUSE_MODE`** | `standalone` | `standalone`, `hub`, `spoke` | The node operational mode. |
| **`NODE_NAME`** | *Hostname* | Any unique string | Unique identifier for the node (used in metrics partitioning). |
| **`DB_TYPE`** | `sqlite` | `sqlite`, `postgres` | The database engine type. |
| **`DB_DSN`** | *None* | Connection string | The PostgreSQL DSN (required when `DB_TYPE=postgres`). For SQLite it overrides `DB_PATH`. |
| **`DB_PATH`** | `/app/data/lighthouse.db` | File path or `:memory:` | The path to the SQLite file (`:memory:` keeps nothing on disk). |
| **`PORT`** | `8000` | Any port number | The network serving port. Spokes open no listener. |
| **`SECRET_KEY`** | *Generated on first boot* | Any secure string (32+ characters) | The signing key for JWT tokens. If unset (or set to a well-known placeholder), LightHouse generates a random key and persists it next to the database (`SECRET_KEY_FILE` overrides the location) so sessions survive restarts. Set it explicitly when running several replicas. |
| **`ADMIN_PASSWORD`** | *Random, printed once* | 8+ characters | Initial password for the seeded `admin` account. Leave it unset to get a random one-time password in the startup log. It must be changed at first login either way. |
| **`LIGHTHOUSE_FORCE_LOCAL_LOGIN`** | *Unset* | `true` | Recovery switch: re-enables password sign-in even when it was turned off in *Admin → Identity* (for example after a single sign-on provider broke). |
| **`CLIENT_ACCESS`** | `strict` | `strict`, `off` | Enforces CORS Origin header validation for clients. |
| **`ALLOWED_ORIGINS`**| *None* | Comma-separated domains | Allowed Origin domains for CORS checks. |
| **`TRUST_PROXY`** | `false` | `true`, `false` | Trust incoming `X-Forwarded-Host`/`Proto` headers. |
| **`ALLOW_START`** | `false` | `true`, `false` | Global setting to allow starting containers. |
| **`ALLOW_STOP`** | `false` | `true`, `false` | Global setting to allow stopping containers. |
| **`ALLOW_RESTART`** | `false` | `true`, `false` | Global setting to allow restarting containers. |
| **`ALLOW_DELETE`** | `false` | `true`, `false` | Global setting to allow removing containers. |
| **`ALLOW_SHELL`** / **`ALLOW_BASH`**| `false` | `true`, `false` | Global setting to allow terminal shell access. |
| **`EXCLUDE_CONTAINERS`** | *None* | Comma-separated list | List of container names to hide from the dashboard. |
| **`INBOX_UPDATE_CHECK_HOURS`** | `6` | Integer hours (`0` disables) | Interval for Attention Inbox image update checks. |
| **`HUB_URL`** | *None* | `https://`, `http://`, `wss://`, or `ws://` endpoint | Hub address, required for spokes. HTTPS is converted to WSS; reverse-proxy path prefixes are preserved. A spoke refuses plain `http://`/`ws://` to a non-loopback host unless `HUB_ALLOW_INSECURE_WS=true`. |
| **`HUB_TOKEN`** | *None* | Secure token string | Shared authorization token, required by spokes and by the hub (unless the hub sets `HUB_REQUIRE_NODE_TOKENS=true`). |
| **`HUB_REQUIRE_NODE_TOKENS`** | `false` | `true`, `false` | Hub only: refuse the shared `HUB_TOKEN` and accept only per-node tokens enrolled by an administrator. |
| **`HUB_ALLOW_INSECURE_WS`** | `false` | `true`, `false` | Spoke only: allow an unencrypted connection to a non-loopback hub on a network you trust. |
| **`METRICS_TOKEN`** | *None* | Secure token string | When set, `/metrics` requires `Authorization: Bearer <token>`. Without it the endpoint is open. |
| **`UPDATES_CHECK_HOURS`** | `6` | Integer hours (`0` disables) | Interval of the image update checker. |
| **`ENV`** | *None* | `production` | Disables the localhost origin bypass. |
| **`TRIVY_SCAN_DIR`** | *System temp dir* | Absolute path | Where exported images are staged for scanning. In a container, bind-mount a directory at the same path inside the container and on the Docker host and set this to it (see [Vulnerability scanning in containers](#vulnerability-scanning-in-containers)). |
| **`TRIVY_SCAN_DIR_HOST`** | *None* | Absolute path | Host-side path of `TRIVY_SCAN_DIR` when the two differ. |
| **`TRIVY_IMAGE`** | *Pinned `aquasec/trivy` digest* | Image reference | Scanner image. |
| **`TRIVY_MEMORY_LIMIT`** / **`TRIVY_CPU_LIMIT`** | `2g` / `2` | e.g. `4g` / `1.5` | Resource limits of the scanner container. |
| **`TRIVY_MAX_IMAGE_BYTES`** | `4294967296` (4 GiB) | Bytes, up to 64 GiB | Largest image that will be exported for scanning. |
| **`SUPPLY_EPSS_URL`** / **`SUPPLY_KEV_URL`** | FIRST EPSS / CISA KEV feeds | `https://` URL | Mirrors for the exploit-likelihood feeds. |

*(Note: The LightHouse container itself is hidden from non-administrators.)*

---

# 🚀 Deployment

## Standalone (SQLite)
The quickest way to get started on a single node:

```yaml
services:
  lighthouse:
    image: sharankumar619/lighthouse:latest
    container_name: lighthouse
    restart: unless-stopped
    ports:
      - "8000:8000"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /var/lib/lighthouse/scan:/var/lib/lighthouse/scan
      - lighthouse-data:/app/data
    environment:
      # SECRET_KEY is generated and persisted in the data volume automatically.
      - DB_TYPE=sqlite
      - DB_PATH=/app/data/lighthouse.db
      - TRIVY_SCAN_DIR=/var/lib/lighthouse/scan

volumes:
  lighthouse-data:
```

> **Security:** mounting the Docker socket gives LightHouse root-equivalent
> control of the host. Put it behind TLS (a reverse proxy) and only expose it to
> people you would trust with that access.

### Vulnerability scanning in containers
Scans export the image to a directory and mount it into a short-lived Trivy
container **through the Docker daemon**, so the daemon must see that directory
at the same path as LightHouse does. That is what the
`/var/lib/lighthouse/scan` bind mount and `TRIVY_SCAN_DIR` above provide; if the
host path differs, also set `TRIVY_SCAN_DIR_HOST`. Without them scans fail with
"bind source path does not exist". Spokes and hubs that scan their own images
need the same mount.

## Hub & Spoke (PostgreSQL)

Use one strong `HUB_TOKEN` shared by the hub and its spokes, and a stable,
unique `NODE_NAME` for every node. A reachable PostgreSQL server and a TLS
reverse proxy are prerequisites for the examples below. Keep database TLS
enabled (`sslmode=require` or stricter) for production connections outside a
trusted local network.

**1. Deploy the Hub**
```yaml
services:
  lighthouse-hub:
    image: sharankumar619/lighthouse:latest
    restart: unless-stopped
    ports:
      - "8000:8000"
    environment:
      - LIGHTHOUSE_MODE=hub
      - NODE_NAME=hub-primary
      - HUB_TOKEN=${HUB_TOKEN:?Set the shared hub token}
      - DB_TYPE=postgres
      - DB_DSN=host=db user=lighthouse password=${DB_PASSWORD:?Set the database password} dbname=lighthouse port=5432 sslmode=require
      - SECRET_KEY=${SECRET_KEY:?Set a random signing secret, e.g. openssl rand -base64 32}
      - TRIVY_SCAN_DIR=/var/lib/lighthouse/scan
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /var/lib/lighthouse/scan:/var/lib/lighthouse/scan
```

**2. Deploy a Spoke on a target node**
```yaml
services:
  lighthouse-spoke:
    image: sharankumar619/lighthouse:latest
    restart: unless-stopped
    environment:
      - LIGHTHOUSE_MODE=spoke
      - NODE_NAME=edge-east-01
      - HUB_URL=https://hub.example.com
      - HUB_TOKEN=${HUB_TOKEN:?Set the same token as the hub}
      - TRIVY_SCAN_DIR=/var/lib/lighthouse/scan
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /var/lib/lighthouse/scan:/var/lib/lighthouse/scan
```

Upgrade the hub first, then each spoke. Nodes sharing a `NODE_NAME` replace
each other's connections and cause repeated disconnects. See
[architecture and protocol details](docs/ARCHITECTURE.md) for compatibility
notes.

## Command line
The same binary offers administration commands, for example
`docker exec lighthouse lighthouse reset-password admin '<new password>'`.
Run `lighthouse help` for the full list (`config`, `doctor`, `reset-mfa`,
`secrets`, `snapshot`, `restore`, `rollback-db`, `version`).

---

# 🔐 First Login
On first boot LightHouse creates an administrator account named `admin`:
- If `ADMIN_PASSWORD` is set, that is the initial password.
- Otherwise a random one-time password is generated and **printed once in the startup log** (`docker logs lighthouse`).

*You will be forced to change this password immediately upon logging in.*

---

## Architecture & Lifecycle Deep Dive

### 🏗️ Micro-Architecture
```mermaid
graph TD
    subgraph Frontend [Frontend Vue 3 Client]
        UI[Glassmorphic UI]
        Term[Terminal xterm.js]
    end

    subgraph Backend [Backend Engine Go / Echo]
        Router[Echo Routing Engine]
        AM[Alert Manager]
        GitMgr[GitOps Manager]
        Sch[Backup & Archival Schedulers]
        DockerSDK[Docker Socket Client]
    end

    subgraph ClusteringLayer [Clustering Layer]
        Hub[Hub Multiplexer]
        Spoke[Spoke Node Agent]
    end

    subgraph Database [Database]
        GORM[SQLite / Postgres]
    end

    UI -->|HTTP / WebSocket| Router
    Term -->|WS Subprotocol| Router
    Router --> GORM
    Router --> DockerSDK
    
    AM -->|Subscribe| DockerSDK
    AM -->|Record| GORM
    
    GitMgr -->|Shell exec| CMD[Docker Compose CLI]
    Sch -->|Cloud SDKs| Cloud[S3 / MinIO / GCS / Azure]
    
    Hub <-->|WebSocket RPC| Spoke
    Spoke -->|Docker API| LocalSocket["/var/run/docker.sock"]
```

### 📡 Spoke Node connecting to the Hub
This sequence diagram illustrates the spoke registration handshake, heartbeat loop, and multiplexed data synchronization channels.

```mermaid
sequenceDiagram
    autonumber
    participant Spoke as Spoke Node (Agent)
    participant Hub as Hub (Control Plane)
    participant DB as Central Database (GORM)

    Note over Spoke, Hub: Spoke starts connection loop
    Spoke->>Hub: GET /api/spoke/connect?node_id=NODE_ID with Bearer authorization
    Note over Hub: Hub validates the bearer token (HUB_TOKEN or an enrolled per-node token)
    alt Invalid Token
        Hub-->>Spoke: HTTP 401 Unauthorized
    else Valid Token
        Hub->>Spoke: WebSocket Handshake Upgraded
        Hub->>Hub: Register connection in GlobalHub.Spokes[NODE_ID]
        Spoke->>Spoke: Connected successfully
        par Background Sync (Every 5s)
            Spoke->>Spoke: Poll Docker daemon ContainerList()
            Spoke->>Hub: Push WS Text Frame: {type: "containers", data: [...] }
            Hub->>Hub: Update GlobalHub.SpokeContainers[NODE_ID]
        and Stats Push (periodic)
            Spoke->>Spoke: Collect stats CPU / Mem / Network / IO
            Spoke->>Hub: Push WS Text Frame: {type: "stat" / "system_stat", data: [...] }
            Hub->>DB: Save stat row to Central DB
        end
    end
```

### 🔄 GitOps Commit Hook & Polling Lifecycle
This sequence diagram shows the step-by-step process of project synchronization, code compilation, and Docker Compose deployment.

```mermaid
sequenceDiagram
    autonumber
    participant Mgr as GitOps Manager Loop (Goroutine)
    participant DB as Central Database (GORM)
    participant Git as Git Repository (Remote)
    participant Docker as Docker daemon (compose up)

    Note over Mgr: Runs every 30s (processProjects)
    Mgr->>DB: Fetch all GitProject records
    DB-->>Mgr: List of projects
    loop For each GitProject
        alt SourceType == "inline"
            Mgr->>Mgr: Write ComposeContent string to /tmp/.../docker-compose.yml
            Mgr->>Mgr: Compute SHA-256 hash as Pseudo-Commit SHA
        else SourceType == "git"
            Mgr->>Mgr: Check if .git exists in workDir
            alt Not cloned
                Mgr->>Git: Clone repository (branch, URL, token)
            else Already cloned
                Mgr->>Git: git fetch && git reset --hard origin/branch
            end
            Mgr->>Mgr: Read commit SHA via "git rev-parse HEAD"
        end
        
        Mgr->>DB: Read last_commit and status
        alt Commit SHA is different OR Status != "synced"
            Mgr->>DB: Update project status to "pending"
            Mgr->>Docker: Execute "docker compose -p proj_ID -f docker-compose.yml up -d --remove-orphans"
            alt Success
                Mgr->>DB: Insert GitDeployment (status: "success", logs: stdout)
                Mgr->>DB: Update GitProject (status: "synced", last_commit: SHA)
            else Failure
                Mgr->>DB: Insert GitDeployment (status: "failed", logs: stderr)
                Mgr->>DB: Update GitProject (status: "failed", retry after exponential back-off)
            end
        else No Changes
            Note over Mgr: Skip deployment
        end
    end
```

### 💻 Live Log & Shell Request Lifecycle
This sequence diagram illustrates the lifecycle of a real-time terminal shell session running inside a target container.

```mermaid
sequenceDiagram
    autonumber
    participant UI as Browser Web App (Vue 3)
    participant Gateway as API Gateway (Echo / WebSocket upgrade)
    participant Docker as Docker SDK / Socket

    Note over UI, Gateway: Custom WebSocket subprotocol auth
    UI->>Gateway: Connect ws://host/ws/shell/:id with subprotocol ["lighthouse-auth", "JWT_TOKEN"]
    Gateway->>Gateway: Extract token from Sec-WebSocket-Protocol headers
    Gateway->>Gateway: Verify JWT validity, role template, and allowed_containers regex
    alt Invalid Auth
        Gateway-->>UI: HTTP 401 Unauthorized / Connection Close
    else Authorized
        Gateway->>Gateway: Set upgrade header: Sec-WebSocket-Protocol = "lighthouse-auth"
        Gateway->>UI: Upgrade HTTP to WebSocket Connection
        Gateway->>Docker: Execute exec command (/bin/sh) & Attach stdin/stdout TTY
        Docker-->>Gateway: Connection socket (attachResult.Conn & Reader)
        par Thread 1: Read WS, Write Shell Input
            loop UI text input
                UI->>Gateway: Send WebSocket Message (binary/text)
                Gateway->>Docker: Write bytes to attachResult.Conn
            end
        and Thread 2: Read Shell Output, Write WS
            loop Shell output streaming
                Docker->>Gateway: Read buffer from attachResult.Reader
                Gateway->>UI: Send WebSocket text frame
            end
        end
    end
```

