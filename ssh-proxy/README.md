# GNS3 SSH Proxy Service

Authenticated SSH proxy built with FastAPI and Netmiko. The main Compose deployment runs FastAPI and Nginx as separate services; GNS3-managed proxy nodes use the same image in API-only mode.

## Features

- **Traffic Widgets** (v0.4.0+):
  - Real-time traffic monitoring widgets embedded in GNS3 topology
  - Mini bar charts showing RX/TX rates via GNS3 Drawing API
  - ubridge TCP hypervisor integration for traffic statistics (v0.4.1)
  - Disabled by default; auto-discovery scans `/proc` and widget lifecycle mutates GNS3 drawings
- **TFTP Server** (v0.3.0+):
  - Authenticated HTTP file management with raw streaming and safe single-component filenames
  - Per-file, total-storage, and inventory-entry caps; overwrite must be explicitly requested
  - Dedicated root directory: `/opt/gns3-ssh-proxy/tftp`; the HTTP API is its only writer
  - UDP TFTP is a separate opt-in Compose profile, chrooted as `tftp`, bound to one IPv4 (loopback by default), and mounted read-only
  - TFTP has no client authentication; restrict enabled UDP access with the host firewall
- **HTTP/HTTPS Reverse Proxy** (v0.3.0+):
  - Access device web UIs through the authenticated HTTP listener (8022)
  - URL format: `http://proxy:8022/http-proxy/<device_ip>:<port>/`
  - HTTPS upstream certificates are verified; devices need a certificate trusted by the proxy
  - No SSH tunnel needed for external web UI access
  - Dynamic device registration via REST API
- **HTTP Client Tool** (v0.3.0+):
  - Make HTTP/HTTPS GET requests to device APIs
  - Check device web interface reachability
  - Custom headers support for authentication
- **Dual Storage System**:
  - Continuous buffer (real-time stream of all output)
  - Command history (per-command audit trail with searchable jobs)
- **Proxy Discovery** (v0.2.0+):
  - Recommended static registry via `PROXY_STATIC_REGISTRY`, usable without Docker Engine access
  - Automatic discovery is optional and runs in a fixed-function helper with no network listener
  - Only the helper mounts Docker's socket; the public API reads its bounded snapshot through a read-only volume
  - The helper's controller client uses HTTPS and certificate verification by default; HTTP requires an explicit allow flag
- **Diagnostic Tools** (v0.2.1+):
  - Network diagnostics: ping, traceroute, ip, ss, netstat
  - DNS tools: dig, nslookup
  - HTTP client: curl
  - Automation: ansible-core, python3, bash
- **Adaptive Async Execution**: Commands return immediately or poll based on execution time
- **Netmiko Integration**: Full support for 200+ network device types
- **Interactive Prompts**: Handle Y/N confirmations, password prompts, etc.
- **Long-Running Commands**: Support for 15+ minute installations with proper timeout handling
- **Error Detection**: Intelligent SSH connection error classification with helpful suggestions

## Architecture

```
Main Compose deployment:
  MCP -> Nginx service (configured host IPv4:8022, www-data, no TFTP mount)
       -> FastAPI service (127.0.0.1:8080, gns3proxy, authenticated)
       -> Netmiko / bounded HTTP relay -> lab devices
       -> TFTP storage (HTTP API writer; optional UDP reader service)

GNS3-managed proxy node:
  GNS3 port mapping -> same image in API-only mode (0.0.0.0:8022)
                    -> authenticated FastAPI routes -> lab devices
  No supervisor or Nginx sidecar is used inside the node.

Storage:
  - Buffer: Continuous stream (10MB max)
  - History: Job records with full output + metadata
  - TFTP: dedicated host directory `/opt/gns3-ssh-proxy/tftp` (not world-writable)

Ports:
  - 8022/tcp: Nginx listener on `SSH_PROXY_BIND_ADDRESS` in main Compose; direct FastAPI listener inside GNS3-managed node networks
  - 8080/tcp: private loopback API upstream in main Compose
  - 69/udp: separate TFTP service only with the `tftp-udp` Compose profile
```

There is no configurable `API_PORT` setting. The entrypoint uses the internal
`API_BIND_PORT` variable to select fixed ports by `PROXY_RUN_MODE`: `main` binds
FastAPI to loopback port 8080 behind Nginx, while `lab` binds it to port 8022
inside the GNS3-managed proxy node.

## Quick Start

### 1. Build Docker Image

```bash
cd ssh-proxy
docker build -t chistokhinsv/gns3-ssh-proxy:latest .
```

### 2. Deploy with Docker Compose (Recommended)

#### Main Proxy on GNS3 Host:
```bash
# Create .env file with GNS3 credentials
cp .env.example .env
# Set PROXY_API_KEY. If enabling discovery or widgets, choose exactly one of
# CONTROLLER_PASSWORD or CONTROLLER_API_KEY. Optional controller clients default
# to verified HTTPS; see the HTTP opt-in settings below for trusted local HTTP.

# Set SSH_PROXY_BIND_ADDRESS to a local host IPv4 reachable by MCP, then start
# the main API and Nginx ingress (discovery is disabled by default).
docker compose up -d --build gns3-ssh-proxy-api gns3-ssh-proxy-nginx
```

Every HTTP route except GET /health requires HTTP Basic authentication with
username proxy and the key in PROXY_API_KEY. The MCP sends the matching
SSH_PROXY_API_KEY automatically. Browser access prompts for the same credentials.
HTTP Basic does not encrypt traffic; use a trusted network or terminate verified
TLS before exposing the proxy outside the host.

The Nginx container uses host networking but binds port 8022 only on
`SSH_PROXY_BIND_ADDRESS`; it rejects wildcards and non-IPv4 values. In the
standalone `.env.example`, this is `127.0.0.1`, suitable for a local MCP client.
For remote/container MCP clients, set it to a specific IPv4 assigned to this
host and reachable by the client. Host firewall rules must still restrict TCP
8022 to trusted MCP clients; Compose host mode cannot install those rules. The
FastAPI API binds only `127.0.0.1:8080` in main mode.

The optional discovery helper and traffic widgets call the GNS3 controller over
verified HTTPS by default. This transport is configured independently from the
MCP server's `GNS3_USE_HTTPS` setting. If the controller is available only over
HTTP on a trusted, isolated network, set `CONTROLLER_SCHEME=http`,
`CONTROLLER_PORT=80`, and `CONTROLLER_ALLOW_HTTP=true`. This produces a startup
warning because credentials and tokens travel without transport encryption.
Setting `CONTROLLER_VERIFY_SSL=false` allows an untrusted controller certificate
and also emits a warning; prefer installing a trusted controller certificate.

When discovery or widgets are enabled, authenticate their GNS3 controller client
with exactly one of `CONTROLLER_PASSWORD` or `CONTROLLER_API_KEY`. The API key
format is `gns3_<lowercase UUID>_<64 lowercase hex characters>`; username is not
needed in key mode. The client sends it directly as Bearer, does not call the
password login endpoint, and does not retry or fall back to password after HTTP
401. Password mode keeps the existing JWT login and discovery 401 refresh path.
The API key inherits all privileges of its GNS3 owner and has no separate scopes.
Use a non-superadmin service account with only the audit/drawing privileges the
enabled client needs, where the controller permission model allows that. The
proxy's project allowlist limits widget operations but does not reduce the
controller account's privileges.

For the standalone `ssh-proxy` Compose deployment, set the selected controller
credential in this directory's `.env`; that file is used by proxy services only.
For the bundled root Compose deployment, use the separate root
`.env.proxy.example` / `.env.proxy` and pass both files with `--env-file` for
Compose interpolation. Never add `.env.proxy` as an MCP service `env_file` or put
`CONTROLLER_API_KEY` in the root MCP `.env`.

For GNS3-managed proxy nodes, set the same `PROXY_API_KEY` in the node's
server-side container environment before starting it. Existing nodes must be
recreated or updated with this environment value; without it the proxy exits
closed. Protect the GNS3 project/template configuration because administrators
with access to that environment can read the key.

Do not use a single `docker run` container for the main deployment: its API,
Nginx ingress, shared auth hash, and writable state are separate Compose
services/volumes. GNS3-managed Docker nodes use the image's default `lab` mode;
it exposes the authenticated FastAPI API directly on port 8022 so GNS3 can map
that port to the node endpoint.

### 3. Verify

```bash
# Compose reads its .env file but does not export it to this shell.
# Set this to the same value as PROXY_API_KEY before running the curl examples.
export PROXY_API_KEY='replace-with-the-shared-random-key'

# Check health
curl http://localhost:8022/health

# Test proxy discovery (main proxy only)
curl --user "proxy:${PROXY_API_KEY}" http://localhost:8022/proxy/registry

# Test TFTP server (v0.3.0+)
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/tftp -H "Content-Type: application/json" -d '{"action":"status"}'

# Test HTTP reverse proxy (v0.3.0+)
curl --user "proxy:${PROXY_API_KEY}" http://localhost:8022/http-proxy/10.1.1.1:80/
```

## API Endpoints

### SSH Session Management
- **POST /ssh/configure** - Create/recreate SSH session
- **GET /ssh/sessions** - List active session status without refreshing idle TTL
- **GET /ssh/status/{node_name}** - Check session status
- **DELETE /ssh/session/{node_name}** - Disconnect one exact session; returns an idempotent 200 status when it is already absent and 409 SSH_SESSION_BUSY while a job is active
- **POST /ssh/cleanup** - Clean orphaned/all sessions

### SSH Command Execution
- **POST /ssh/send_command** - Execute show command (adaptive async)
- **POST /ssh/send_config_set** - Send configuration commands

### SSH Data Retrieval
- **POST /ssh/read_buffer** - Read continuous buffer (diff/last_page/num_pages/all)
- **GET /ssh/history/{node_name}** - List command history
- **GET /ssh/history/{node_name}/{job_id}** - Get node-scoped job status; output/error require `?include_output=true`
- **GET /ssh/job/{node_name}/{job_id}** - Poll status only within the owning node session; output/error require `?include_output=true`

Job lookups require the exact owner node and job ID. Both job-detail routes omit command/output/error by default; setting `include_output=true` returns only the retained output and error for that node's job. The legacy global `GET /ssh/job/{job_id}` route is removed.

The MCP switches a node from one proxy to another only after the old proxy confirms this exact-node DELETE. The old mapping remains in place if teardown fails; if the new configure then fails, the old session is already removed and the result says the rebind is incomplete so a retry can reconcile it. Node deletion uses only that node's mapped proxy; the global cleanup endpoint is reserved for explicit cleanup operations.

### SSH input and output limits

All `/ssh/*` request bodies are limited to 1 MiB, including chunked requests. Node names are limited to 128 characters; host to 253; device type to 64; username to 128; password/secret to 4096 UTF-8 bytes; and port to 1-65535. Commands are limited to 16 KiB UTF-8; configuration batches to 128 lines, 4096 bytes per line, and 64 KiB total. `session_timeout` is 60-86400 seconds; `read_timeout` 0.1-900; `wait_timeout` 0-120. Buffer reads allow 1-100 pages and at most 100 context lines; history allows 1-100 entries and 256 characters of search; cleanup accepts at most 128 node names. Job and buffer responses are capped at 256 KiB UTF-8 and report `output_truncated`; the cap applies after Netmiko has materialized command output, so it does not bound that transient library allocation. Per-session retained job text is capped at 16 MiB by default and buffer text at 10 MiB; both are measured as UTF-8 bytes, configurable from 256 KiB to 64 MiB. `TRIM_BUFFER_SIZE` defaults to 5 MiB and cannot exceed `MAX_BUFFER_SIZE`; after trimming, reads set `buffer_retention_truncated`. When the aggregate job-output cap is reached, older completed job output is evicted before new output is retained. Job metadata stays available with `output_evicted=true` and `output_truncated=true`. History retains at most 1000 records by default (configurable from 1 to 1000) and never removes a running job to satisfy the count. Buffer filters use the `regex` matcher with a 50 ms matching budget and at most 1 MiB input. `expect_string` is restricted to 256 characters, no groups/alternation/braces/backreferences/lookarounds, and at most one quantifier. Netmiko's internal matcher has no per-match timeout; `read_timeout` cannot interrupt one match over accumulated output.

For `/ssh/read_buffer` with `mode="diff"`, an unfiltered truncated response advances the cursor only through the delivered prefix; the next diff continues with the unread suffix. A truncated filtered diff preserves the cursor and returns `diff_cursor_advanced=false`, since added line numbers/context cannot be mapped safely to source offsets. Retry with a narrower filter or use a paged mode. Other read modes return `diff_cursor_advanced=null`.

### SSH session serialization

Netmiko health checks, connection lifecycle operations, command execution, and configuration execution are serialized per node. A session accepts at most one active command/configuration job: overlapping command/configuration requests and reconfiguration during a job return HTTP 409 with `error_code="SSH_SESSION_BUSY"`; they are rejected rather than queued. Cleanup preserves a busy session and lists it in the `busy` response field. If an active job task is interrupted, its status is marked failed with an explicit uncertain device-side outcome; inspect it before retrying. Independent nodes remain concurrent.

An existing node session is reused only when the complete typed `SSHDeviceConfig` and `session_timeout` match. The proxy retains a process-keyed HMAC-SHA-256 digest for this comparison, not a serialized credential/configuration copy. A mismatch returns HTTP 409 with `error_code="SSH_SESSION_CONFIG_MISMATCH"`; pass `force_recreate=true` only when intentionally replacing the existing target/account/settings. The conflict response does not expose which fields differ. A force request is still rejected while a command/configuration job is active.

Each proxy allows 4 live SSH sessions and 4 active command/configuration jobs by default. `MAX_SSH_SESSIONS` and `MAX_ACTIVE_SSH_JOBS` are configurable from 1 to 16; requests beyond a quota are rejected with HTTP 429 and a stable error code. One active job per session remains enforced. Idle sessions use their configured `session_timeout` (4 hours by default); a background sweep runs every 60 seconds by default and can be configured with `SSH_SESSION_SWEEP_INTERVAL_SECONDS` (5-3600). Configure, command/config, buffer/status/history/job reads, and job completion refresh activity; sessions with active jobs are skipped. `persist` is a deprecated compatibility input and does not save sessions or credentials. The product of session count and per-session buffer/job-output caps must not exceed 128 MiB UTF-8.

On graceful shutdown, the proxy closes admission for new sessions/jobs, signals the TTL sweeper to exit, and waits up to `SSH_SHUTDOWN_DRAIN_TIMEOUT_SECONDS` (30 seconds by default, configurable from 1 to 900) for active jobs, in-flight session creation, and the sweeper. It then closes idle sessions. If the deadline expires, cleanup skips targets whose lifecycle lock or Netmiko worker is still active; it does not cancel those workers or remove their connection/session state.

### TFTP Management (v0.3.0+)
- **POST /tftp** - List, delete, or inspect UDP service status. Request bodies are capped at 8 KiB.
- **PUT /tftp/file?filename=...&overwrite=false** - Upload a raw `application/octet-stream` body. Safe ASCII basename only; default maximum 16 MiB. Existing files return 409 unless `overwrite=true` is explicit.
- **GET /tftp/file?filename=...** - Stream a regular file; same per-file cap and basename checks.
- Directory limits default to 256 MiB total and 512 entries (`TFTP_MAX_TOTAL_BYTES`, `TFTP_MAX_FILES`). Symlinks and non-files are not exposed by the HTTP inventory.
- UDP TFTP is disabled unless the `tftp-udp` Compose profile is enabled: `docker compose --profile tftp-udp up -d`. It binds loopback by default; set `TFTP_UDP_BIND_ADDRESS` to a specific GNS3-facing host IPv4 for device access. The daemon is chrooted, runs as `tftp`, uses `--read-only`, and mounts the storage read-only. TFTP has no client authentication; restrict UDP/69 with a host firewall to trusted lab sources. Device-to-proxy TFTP writes are disabled.

### HTTP Client (v0.3.0+)
- **POST /http-client** - Make HTTP/HTTPS requests to devices
  - `action: "get"` - HTTP GET request (returns status, content, headers)
  - `action: "status"` - Check device reachability (HEAD request)
  - Supports custom headers and SSL verification options

### HTTP Device Reverse Proxy

The unused `POST /http-proxy` register/list/unregister handler and its in-memory device registry have been removed. The device relay path `/http-proxy/{ip}:{port}/...` remains available through Nginx and FastAPI validates every target against the HTTP egress policy; it does not require device registration.

- **Access device web UIs**: `http://proxy:8022/http-proxy/<device_ip>:<port>/`

### Proxy Discovery (v0.2.0+)
- **GET /proxy/registry** - Get registry of configured/discovered lab proxies
  - Static `PROXY_STATIC_REGISTRY` entries work without Docker socket access
  - Each URL must be an HTTP(S) origin with explicit port; no credentials or URL path are accepted
  - The MCP client separately requires the URL hostname to match `SSH_PROXY_URL` or `SSH_PROXY_ALLOWED_HOSTS` before attaching Basic credentials
  - `available` means the configured inventory can be used; `inventory_complete` is true only when every expected source is present and fresh
  - With no registered lab proxies and no required helper, `discovery_mode` is `host_only`; the host proxy remains a complete target
  - Automatic discovery is off by default; use the optional `proxy-discovery` Compose profile to start the isolated helper
  - Reports TFTP/Nginx process status as unknown because they are separate services

Traffic widgets are disabled by default. They scan the host `/proc` namespace for `ubridge` processes and create/update/delete GNS3 drawings. To opt in with Compose, first configure `WIDGET_ALLOWED_PROJECT_IDS` as a non-empty comma-separated allowlist of canonical project UUIDs and `WIDGET_OWNERSHIP_KEY` as a stable random secret of at least 32 UTF-8 bytes. Keep the ownership key unchanged across restarts; rotating it makes existing drawings unverifiable and they will be left untouched for manual cleanup. Startup fails closed without valid values. Then use the separate `docker-compose.widgets.yml` override, which grants host PID visibility and enables the manager:

```bash
docker compose -f docker-compose.yml -f docker-compose.widgets.yml up -d
```

The widget API filters project lists, topology, and bridge statistics to the configured project UUIDs. Drawing updates/deletes require a matching authenticated marker tied to proxy, widget, project, and link. Startup never adopts or removes unverified/legacy drawings, and shutdown preserves drawings and state. Create writes a local pending intent before its controller POST and reconciles an uncertain response by the signed marker; an unresolved intent blocks another create on that link, including after restart, until the project is inspected. Corrupt or unreadable state prevents widget startup. State write failures are surfaced in widget responses. API failure/timeout is treated as unknown, not as proof that an object is missing. Use a dedicated GNS3 account limited to the allowed projects with `Project.Audit`, `Node.Audit`, `Link.Audit`, `Drawing.Audit`, `Drawing.Allocate` for create/delete, and `Drawing.Modify` for update where GNS3 permissions support that scope. The proxy allowlist does not reduce the controller account's own privileges.

Enable this only on a trusted deployment. Setting `WIDGET_MANAGER_ENABLED=true` without the override does not grant host process visibility.

With Docker Compose, automatic proxy discovery is disabled by default. Enable the isolated helper with `docker compose --profile proxy-discovery up -d`; it shares a bounded registry snapshot with the API and has no HTTP listener. Set `PROXY_DISCOVERY_HELPER_REQUIRED=true` in the environment used by Compose when that helper is an expected source. `/proxy/registry.inventory_complete` then stays false if its snapshot is absent, invalid, or stale, even if a static registry also exists. Without this flag, helper discovery is opportunistic; an empty optional registry is a complete `host_only` inventory, and a static-only registry is considered complete. The helper still has full Docker Engine authority through its socket if compromised, so prefer `PROXY_STATIC_REGISTRY` and enable the helper only when that tradeoff is acceptable.

## Usage Example

### Via MCP Tools (Recommended)

The `ssh` MCP tool can configure a session with `password_secret_ref` and optional
`enable_secret_ref`, backed by read-only files mounted into the MCP process by an external
secret manager/orchestrator. Raw credential fields are rejected. The MCP requires verified
HTTPS for non-loopback proxy URLs and permits HTTP only on loopback. When a proxy ID is
resolved, the registry endpoint `SSH_PROXY_URL` must also use verified HTTPS or loopback
because the lookup uses Basic authentication. GNS3-managed proxy discovery returns HTTP,
so put a verified TLS gateway in front of a remote lab proxy before sending credentials.
See the root deployment guide and
`docker-compose.guest-secrets.example.yml` for the mount contract. The proxy API itself
still accepts raw credentials in `/ssh/configure`; direct API callers must protect that
request with TLS or loopback and must not place credentials in docs or logs.

### Via Direct API

```bash
# Send a command on a session configured through an approved secret-handling process
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/ssh/send_command \
  -H "Content-Type: application/json" \
  -d '{
    "node_name": "R1",
    "command": "show ip interface brief",
    "wait_timeout": 30
  }'

# Get history
curl --user "proxy:${PROXY_API_KEY}" http://localhost:8022/ssh/history/R1?limit=10
```

### TFTP Server Usage (v0.3.0+)

```bash
# List TFTP files
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/tftp \
  -H "Content-Type: application/json" \
  -d '{"action": "list"}'

# Upload configuration file (raw stream; fails if the name already exists)
curl --user "proxy:${PROXY_API_KEY}" --fail -X PUT \
  'http://localhost:8022/tftp/file?filename=router-config.txt' \
  -H "Content-Type: application/octet-stream" --data-binary @router-config.txt

# Replace an existing file only when intended
curl --user "proxy:${PROXY_API_KEY}" --fail -X PUT \
  'http://localhost:8022/tftp/file?filename=router-config.txt&overwrite=true' \
  -H "Content-Type: application/octet-stream" --data-binary @router-config.txt

# Stream a file to local disk
curl --user "proxy:${PROXY_API_KEY}" --fail \
  'http://localhost:8022/tftp/file?filename=router-config.txt' \
  --output router-config.downloaded.txt

# Delete file
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/tftp \
  -H "Content-Type: application/json" \
  -d '{"action": "delete", "filename": "old-config.txt"}'

# Check TFTP server status
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/tftp \
  -H "Content-Type: application/json" \
  -d '{"action": "status"}'

# From a device, fetch a file (UDP server must be explicitly enabled and firewall-scoped)
Router# copy tftp://10.1.1.254/new-config.txt running-config
```

The TFTP protocol has no client authentication. UDP is opt-in through the `tftp-udp` Compose profile; the daemon is jailed to the TFTP root, runs as the `tftp` user, and cannot write or create files. Device-to-proxy uploads such as `copy running-config tftp://...` are intentionally unavailable. Upload files through the authenticated HTTP/MCP API instead.

### HTTP Client Usage (v0.3.0+)

HTTP egress is denied until `HTTP_EGRESS_ALLOWED_CIDRS` explicitly includes the lab network. Supply a literal IP address (DNS names are rejected) and a port in `HTTP_EGRESS_HTTP_PORTS` or `HTTP_EGRESS_HTTPS_PORTS`. Loopback, link-local, multicast, unspecified, and reserved IPs are always denied. TLS verification is enabled by default; set `verify_ssl` to `false` only for a known device with a self-signed certificate. Redirects and environment-configured outbound proxies are not followed by `http_client`. The decoded GET response body defaults to a 256 KiB cap; timeout and custom headers are bounded.

```bash
# Get device web interface
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/http-client \
  -H "Content-Type: application/json" \
  -d '{
    "action": "get",
    "url": "http://10.1.1.1",
    "timeout": 10
  }'

# Check device HTTPS API reachability
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/http-client \
  -H "Content-Type: application/json" \
  -d '{
    "action": "status",
    "url": "https://10.1.1.2:443"
  }'

# Get JSON API with custom headers
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/http-client \
  -H "Content-Type: application/json" \
  -d '{
    "action": "get",
    "url": "http://10.1.1.3/api/v1/status",
    "headers": {
      "Authorization": "Bearer token123",
      "Accept": "application/json"
    }
  }'
```

### HTTP Reverse Proxy Usage (v0.3.0+)

```bash
# Access device web UI through reverse proxy (the URL port selects HTTPS here)
curl --user "proxy:${PROXY_API_KEY}" http://localhost:8022/http-proxy/10.1.1.1:443/

# Or open in browser (replace localhost with GNS3 host IP if accessing remotely)
# http://192.168.1.20:8022/http-proxy/10.1.1.1:443/

```

Device reverse-proxy requests pass through a bounded FastAPI relay. Destinations must be literal IPs in `HTTP_EGRESS_ALLOWED_CIDRS` and use a scheme-specific allowed port. Request and total raw response bodies, response headers, and execution time have hard caps (defaults: 1 MiB request and 16 MiB response; hard caps: 16 MiB and 64 MiB). Each proxy process admits at most 4 active HTTP relays (range 1-128 subject to a 160 MiB aggregate payload budget) and 16 WebSockets (range 1-64 subject to a 128 MiB aggregate queue budget) by default. HTTP overload returns 429 with code `HTTP_RELAY_LIMIT`; WebSocket overload is accepted and closed with 1013. The HTTP reservation spans downstream response delivery and releases on completion, disconnect, or error. Same-device redirects are rebased through the proxy path, external redirects are suppressed, and cookies are scoped per device. WebSockets are supported with TLS verification for `wss`, a 1 MiB hard message limit and a configured duration cap; proxy Basic credentials are not forwarded to the device. Device relay access uses the `/http-proxy/` prefix; the removed registry-management endpoint was unused by this route.

## Session Management (v0.1.6)

### Configurable Session TTL

Sessions use a 4-hour idle timeout by default (`session_timeout` accepts 60-86400 seconds). A background sweep runs every 60 seconds by default and is configurable with `SSH_SESSION_SWEEP_INTERVAL_SECONDS` (5-3600):

- **Activity Tracking**: `last_activity` is refreshed on configure, command/config execution, buffer reads, status/history/job reads, and job completion.

- **Expiry Check**: Sessions exceeding their configured idle TTL are disconnected by the periodic sweep; an expired session is also recreated if the next `configure_ssh()` arrives first. Sessions with active jobs are skipped until a later sweep.

- **Graceful Shutdown**: New sessions/jobs are rejected while the service shuts down. The configured drain timeout bounds the wait for active work; after it expires, cleanup preserves state for targets still in use and leaves worker cancellation to process teardown.

- **Manual Override**: Use `force_recreate: true` to force new session creation or replace a different target/configuration
  ```json
  {
    "node_name": "R1",
    "device": {...},
    "force_recreate": true  // Explicitly replaces the existing session
  }
  ```

### Session Health Checks

Before reusing existing sessions, health checks detect stale/closed connections:

1. **TTL Check**: Verify session not expired (4 hours by default; configurable per session)
2. **Connection Check**: Test if SSH socket still alive
   - Uses Netmiko `is_alive()` if available (Netmiko 4.0+)
   - Falls back to lightweight empty command test
3. **Auto-Recreation**: Stale sessions automatically replaced with fresh connections

### Stale Session Recovery

If commands fail with "Socket is closed" errors:

1. **Auto-Cleanup**: Stale session immediately removed from manager
2. **Error Response**: Clear error message with suggested action
   ```json
   {
     "completed": false,
     "error": "SSH session closed...",
     "error_code": "SSH_DISCONNECTED",
     "suggested_action": "Session was stale. Reconnect with a server-mounted guest secret reference."
   }
   ```
3. **Reconnect**: Use the MCP server-mounted secret reference. Do not re-enter guest passwords through chat, console arguments, or project documentation.

## Error Handling

SSH connection failures provide a classified, redacted error; raw exception text and command contents are omitted:

- **authentication_failed**: Guest authentication failed. Re-provision credentials out of band; do not pass passwords through MCP console or SSH tools.
- **connection_refused**: SSH is not enabled; enable it through a credential-safe process.
- **timeout**: Connection timeout → Suggests checking IP/connectivity
- **host_unreachable**: Network issue → Recommends verifying GNS3 project/node status

Example error response:
```json
{
  "error": "SSH authentication failed",
  "ssh_connection_error": {
    "error_type": "authentication_failed",
    "error": "SSH authentication failed",
    "details": "The connection was rejected by the SSH endpoint.",
    "suggestion": "Use console tools to configure SSH access first:\n1. send_console..."
  }
}
```

## Environment Variables

See `.env.example` for configuration options. In main Compose mode FastAPI listens on private loopback port 8080 and Nginx exposes port 8022; the image's default GNS3-managed `lab` mode serves FastAPI directly on port 8022.

- `PROXY_RUN_MODE`: deployment entrypoint mode (`main` in Compose; image default `lab` for GNS3-managed nodes)
- `SSH_PROXY_BIND_ADDRESS`: local IPv4 used by Nginx host networking for port 8022; standalone default `127.0.0.1`, root Compose requires an explicit value
- `TFTP_UDP_BIND_ADDRESS`: local IPv4 for optional UDP TFTP; default `127.0.0.1`, change only when the profile is enabled and scope UDP/69 with the host firewall
- `LOG_LEVEL`: Logging level (default: INFO)
- `MAX_BUFFER_SIZE`: UTF-8 byte cap for each session buffer (default: 10 MiB; range 256 KiB-64 MiB)
- `TRIM_BUFFER_SIZE`: UTF-8 byte target after buffer overflow (default: 5 MiB; range 256 KiB-64 MiB and no greater than `MAX_BUFFER_SIZE`)
- `MAX_SESSION_JOB_OUTPUT_BYTES`: Aggregate retained job-output cap per session (default: 16 MiB; range 256 KiB-64 MiB)
- `MAX_HISTORY_JOBS`: Maximum history records per session (default: 1000; range 1-1000; running jobs are preserved)
- `CONTROLLER_HOST` / `CONTROLLER_PORT`: GNS3 controller address for optional discovery/widgets; defaults are `localhost:443` for HTTPS and `localhost:80` for HTTP
- `CONTROLLER_USERNAME` / `CONTROLLER_PASSWORD`: password-mode login; username defaults to `admin`; `CONTROLLER_USERNAME` is ignored in API-key mode
- `CONTROLLER_API_KEY`: alternative to `CONTROLLER_PASSWORD`, in `gns3_<lowercase UUID>_<64 lowercase hex>` format; used only by the discovery helper and widget manager
- `CONTROLLER_SCHEME`: `https` by default; `http` is rejected unless `CONTROLLER_ALLOW_HTTP=true`
- `CONTROLLER_VERIFY_SSL`: Verify controller TLS certificates (default: `true`)
- `CONTROLLER_ALLOW_HTTP`: Explicit insecure HTTP opt-in (default: `false`); only use on a trusted isolated network

Invalid retention values prevent proxy startup with an error naming only the setting and its allowed range.
- `HTTP_EGRESS_ALLOWED_CIDRS`: Allowed lab networks for HTTP client and device proxy (empty denies all)
- `HTTP_EGRESS_HTTP_PORTS` / `HTTP_EGRESS_HTTPS_PORTS`: Allowed destination ports by scheme (defaults: 80 / 443)
- `HTTP_EGRESS_MAX_PROXY_REQUEST_BYTES` / `HTTP_EGRESS_MAX_PROXY_RESPONSE_BYTES`: Reverse-proxy body caps (defaults: 1 MiB / 16 MiB; hard caps: 16 MiB / 64 MiB)
- `HTTP_EGRESS_MAX_WEBSOCKET_MESSAGE_BYTES` / `HTTP_EGRESS_MAX_WEBSOCKET_SECONDS`: WebSocket message/session bounds (defaults: 256 KiB / 1 hour)
- `HTTP_PROXY_MAX_ACTIVE_REQUESTS`: concurrent HTTP relay limit (default 4; range 1-128 subject to the 160 MiB aggregate payload budget; overload returns 429 `HTTP_RELAY_LIMIT`)
- `HTTP_PROXY_MAX_ACTIVE_WEBSOCKETS`: concurrent WebSocket relay limit (default 16; range 1-64 subject to the 128 MiB aggregate queue budget; overload closes with code 1013)

Proxy startup fails when configured HTTP concurrency/body caps or WebSocket concurrency/message caps exceed their aggregate payload budgets.

## Diagnostic Tools (v0.2.1+)

The image includes diagnostic tools for troubleshooting. The authenticated `proxy_ping` API is disabled in both Compose deployments because they grant no `CAP_NET_RAW`; package presence does not enable the route.

### Network Diagnostics
- `ping` - Installed in the image; the HTTP/MCP ping endpoint is disabled in Compose
- `traceroute` - Trace network path to destination
- `ip` - Advanced IP routing and interface management
- `ss` - Socket statistics
- `netstat` - Network statistics

### DNS Tools
- `dig` - DNS lookup utility
- `nslookup` - Query DNS servers

### HTTP Client
- `curl` - Transfer data with URLs (also used for healthchecks)

### Automation
- `ansible-core` - Network automation engine
- `python3` (3.13) - Python interpreter
- `bash` - Shell scripting

### Compose service access

In the main Compose deployment, inspect the API service separately from Nginx:

```bash
docker logs gns3-ssh-proxy-api
docker logs gns3-ssh-proxy-nginx
```

The main API container has a read-only root filesystem and only dedicated TFTP,
auth/state volumes plus a temporary `/tmp`. Only the TFTP subtree is
bind-mounted from the host; the former general `/opt/gns3-ssh-proxy` shared
directory is not.

## Development

### Local Testing

```bash
# Install dependencies
pip install -r requirements.txt

# Run server
cd server
python main.py
```

### Testing with MCP

1. Ensure SSH proxy is running
2. Configure MCP server to use `SSH_PROXY_URL=http://localhost:8022`
3. Use MCP tools via Claude Desktop/Code

## Deployment

See [DEPLOYMENT.md](../DEPLOYMENT.md) for complete deployment instructions for GNS3 hosts.

## Version

Current version: **0.2.2** (Rebuild - SSH Dependencies Verified)

**v0.2.2 Changes:**
- **NEW**: OpenSSH client (`ssh` command) for direct SSH access from aux console
- **NEW**: Can now SSH directly to devices from GNS3 auxiliary console
- **VERIFIED**: Netmiko 4.6.0+ included (Python SSH automation)
- **VERIFIED**: Paramiko 4.0.0 included (Python SSH library)
- **USE CASE**: Connect via GNS3 aux console, use `ssh`, `ping`, `traceroute` commands
- **NO BREAKING CHANGES**: Same API as v0.2.1

**v0.2.1 Changes:**
- **NEW**: Network diagnostic tools (ping, traceroute, ip, ss, netstat)
- **NEW**: DNS tools (dig, nslookup)
- **NEW**: HTTP client (curl) - fixes healthcheck functionality
- **NEW**: ansible-core for network automation playbooks
- **NEW (historical)**: Shared directory `/opt/gns3-ssh-proxy/` for exchanging scripts/configs with host; current deployment uses the dedicated TFTP storage path and no general-purpose shared workspace
- **ENHANCED**: Docker image now suitable for interactive troubleshooting and automation
- **SIZE**: Image increased by ~100-150MB to ~500-550MB total

**v0.2.0 Changes:**
- **NEW**: Proxy Discovery - Automatic discovery of lab proxies via Docker API
- **NEW**: Main proxy can discover all lab proxies in GNS3 projects
- **REQUIRES (historical)**: `/var/run/docker.sock` mount on main proxy for discovery; current Compose uses the optional isolated helper

**v0.1.6 Changes:**
- **NEW**: 30-minute session TTL with automatic expiry detection
- **NEW**: Session health checks detect stale/closed connections before reuse
- **NEW**: Auto-cleanup on "Socket is closed" errors
- **NEW**: Structured error responses with `error_code` and `suggested_action` fields

The v0.2.0 socket requirement above is historical. Current Compose keeps Docker socket access out of the public API service; automatic discovery uses the optional isolated helper described earlier.

See [CLAUDE.md](../CLAUDE.md) for full version history and changelog.
