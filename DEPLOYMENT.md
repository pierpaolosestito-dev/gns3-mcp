# SSH Proxy Deployment

The image supports two deployment roles. The main proxy uses separate FastAPI and Nginx Compose services. A GNS3-managed proxy node uses the same image in API-only mode because GNS3 cannot attach a Compose sidecar to an individual Docker node.

## Main proxy with the repository Compose file

1. Copy `.env.example` to `.env` in the repository root.
2. Set `GNS3_HOST`, exactly one of `GNS3_PASSWORD` or `GNS3_API_KEY`, `MCP_API_KEY`, `SSH_PROXY_API_KEY`, and `SSH_PROXY_BIND_ADDRESS`. Set `GNS3_USER` only for password authentication. The GNS3 API key is a controller credential; `MCP_API_KEY` protects MCP HTTP/SSE and `SSH_PROXY_API_KEY` protects the proxy. The bind address must be a local IPv4 reachable from the MCP container. Use a random proxy key of at least 32 characters; Compose passes the same value to the API as `PROXY_API_KEY`.
3. Start the stack:

```bash
docker compose up -d --build
```

The main proxy consists of:

- `gns3-ssh-proxy-api`: FastAPI as the non-root `gns3proxy` user on `127.0.0.1:8080`.
- `gns3-ssh-proxy-nginx`: Nginx as `www-data` on the configured host IPv4 `SSH_PROXY_BIND_ADDRESS:8022`. It has no TFTP mount or Linux capabilities.
- `gns3-mcp`: the MCP server.

The API and Nginx have separate containers and one process each. The API root filesystem is read-only; only the dedicated TFTP, auth, and widget-state volumes are writable, with `/tmp` on a bounded tmpfs. The TFTP host bind mount is `/opt/gns3-ssh-proxy/tftp`. Set `SSH_PROXY_BIND_ADDRESS` to an IPv4 address assigned to this host and reachable from the MCP container; Nginx validates it and does not listen on a wildcard. The API listens only on loopback port 8080.

Every proxy route except `GET`/`HEAD /health` requires HTTP Basic authentication (username `proxy`, password `SSH_PROXY_API_KEY`). Basic authentication does not encrypt traffic. Keep the listener on a trusted network or terminate verified TLS before remote access. Host networking is used by the API to reach isolated GNS3 lab networks; Docker Compose host mode does not install firewall rules. Restrict TCP/8022 at the host firewall to the MCP client addresses on the selected interface. Do not treat Nginx's interface bind as a client allowlist.

Guest credentials for MCP SSH are read from externally managed secret files. Add only the references needed by the MCP service with `docker-compose.guest-secrets.example.yml`; the files are mounted read-only under `/run/secrets/<reference>`. For native MCP processes, set `GNS3_MCP_GUEST_SECRET_DIR` to a protected directory. References are safe basenames; each file must contain one UTF-8 secret of at most 4096 bytes, without a trailing newline. Do not put the values in `.env`, prompts, project docs, or Compose environment variables. The file provider does not store or rotate secrets; the external provider/orchestrator owns provisioning and rotation.

`ssh(configure)` accepts `password_secret_ref` and optional `enable_secret_ref`, never raw `password`/`secret` values. Before sending credentials, it requires verified HTTPS for non-loopback proxy hosts; HTTP is allowed only when the configured proxy URL uses `localhost` or a loopback IP. When resolving a proxy ID, `SSH_PROXY_URL` is also used for the registry request and must itself be verified HTTPS or loopback because that request uses Basic authentication. Configure a TLS gateway with a trusted certificate for GNS3-managed proxies, whose automatic discovery URLs use HTTP. The MCP client verifies HTTPS certificates by default; mount a private CA bundle and set `SSH_PROXY_CA_BUNDLE` when needed. Redirects and ambient HTTP proxies remain disabled. Missing provider files or insecure transport stop the whole SSH batch before it performs any SSH operation.

The optional proxy discovery helper and traffic widgets use verified HTTPS for requests to the GNS3 controller by default (`CONTROLLER_SCHEME=https`, `CONTROLLER_VERIFY_SSL=true`). This is separate from the MCP controller connection. Use `CONTROLLER_SCHEME=http`, `CONTROLLER_PORT=80`, and `CONTROLLER_ALLOW_HTTP=true` only when HTTP is necessary on a trusted, isolated network; the proxy logs a warning because controller credentials and tokens are unencrypted in transit.

The MCP container accepts `GNS3_API_KEY` as a Bearer credential; that key is never forwarded to the proxy. The optional discovery worker and traffic widgets have separate controller clients. When either client starts, set exactly one of `CONTROLLER_PASSWORD` or `CONTROLLER_API_KEY`; the username is used only in password mode. The controller API key is sent directly as Bearer, without a login request or a password fallback after HTTP 401. It inherits the privileges of its GNS3 owner and has no separate per-key scopes, so use a non-superadmin account limited to the required audit/drawing privileges where GNS3 supports them.

For root Compose API-key mode, copy `.env.proxy.example` to `.env.proxy`, set `CONTROLLER_API_KEY`, and leave `CONTROLLER_PASSWORD=` explicitly empty. Use `--env-file .env --env-file .env.proxy` to supply Compose interpolation values. The `gns3-mcp` service still declares only `.env` as its `env_file`; `.env.proxy` must never be added there, and `CONTROLLER_API_KEY` must stay out of the root `.env`. Compose passes the key only to the `proxy-discovery-helper` service and, with the widgets override, `ssh-proxy-api`; Nginx and GNS3 lab proxy nodes do not receive it. An explicit empty `CONTROLLER_PASSWORD` suppresses the compatibility fallback from `GNS3_PASSWORD`; if it is unset, the existing password fallback remains.

Check service status and logs:

```bash
docker compose ps
docker logs gns3-ssh-proxy-api
docker logs gns3-ssh-proxy-nginx
curl "http://${SSH_PROXY_BIND_ADDRESS}:8022/health"
```

The repository root Compose file starts both API and Nginx by default. Do not replace them with one `docker run` container: they share auth/state volumes and have different users and mount permissions.

### Standalone proxy-only Compose

To run only the proxy services, copy `ssh-proxy/.env.example` to `ssh-proxy/.env`, set `PROXY_API_KEY` and the controller settings, then:

```bash
cd ssh-proxy
docker compose up -d --build
```

This Compose file starts the same API and Nginx services without the MCP server.

### Optional services

UDP TFTP is unauthenticated and read-only. It binds to loopback by default. Set `TFTP_UDP_BIND_ADDRESS` to a specific host IPv4 on the GNS3 lab path before enabling it, then restrict UDP/69 at the host firewall to trusted lab sources:

```bash
docker compose --profile tftp-udp up -d
```

The daemon runs as `tftp`, is chrooted, has a read-only TFTP mount, and uses `--read-only`. The authenticated FastAPI TFTP API remains the only writer. `TFTP_UDP_ENABLED` is no longer a Compose switch; older `true` values passed directly to the API entrypoint fail with migration guidance.

Automatic Docker proxy discovery is off by default. To enable the isolated helper:

```bash
docker compose --profile proxy-discovery up -d
```

When using `CONTROLLER_API_KEY`, include the interpolation file:

```bash
docker compose --env-file .env --env-file .env.proxy --profile proxy-discovery up -d
```

The helper has no network listener, but its Docker socket still grants broad Docker Engine authority if compromised. Prefer the static `PROXY_STATIC_REGISTRY` when possible.

If dynamic proxies are expected, set `PROXY_DISCOVERY_HELPER_REQUIRED=true` in the Compose environment. The registry then reports `inventory_complete=false` while the helper snapshot is absent, invalid, or stale, so MCP session recovery and project cleanup fail closed. Without that setting, an empty optional registry is treated as a complete `host_only` inventory.

Traffic widgets are disabled by default. The optional `docker-compose.widgets.yml` override grants host PID visibility and enables drawing mutations. Before enabling them, set `WIDGET_ALLOWED_PROJECT_IDS` to a comma-separated list of exact project UUIDs and `WIDGET_OWNERSHIP_KEY` to a stable random secret of at least 32 UTF-8 bytes; keep that key unchanged across restarts. Startup fails closed if either setting is missing or invalid. The widget API filters project/topology/bridge data to this list. GNS3-managed drawings carry an authenticated ownership marker; legacy or edited drawings without a valid marker are left untouched. Create intents are persisted before drawing POSTs so timeouts can be reconciled and unresolved creates cannot be blindly repeated. Corrupt state fails startup closed, state write failures are reported, and shutdown preserves drawings and state.

Use a dedicated GNS3 account with only the required audit/drawing privileges on the permitted projects where the controller's access model allows it: `Project.Audit`, `Node.Audit`, `Link.Audit`, `Drawing.Audit`, `Drawing.Allocate` (create/delete), and `Drawing.Modify` (update). The proxy allowlist limits its own routes but does not narrow the controller account's privileges if that account is broader.

```bash
docker compose -f docker-compose.yml -f docker-compose.widgets.yml up -d
```

For controller API-key mode, add `--env-file .env --env-file .env.proxy` before the `-f` options. The override is the only root Compose path that passes `CONTROLLER_API_KEY` to `ssh-proxy-api`.

## GNS3-managed proxy nodes

Use `chistokhinsv/gns3-ssh-proxy` as a Docker node image and set `PROXY_API_KEY` in the node's server-side environment. The image defaults to `PROXY_RUN_MODE=lab`: it starts only the authenticated FastAPI application on `0.0.0.0:8022`, drops Linux capabilities before Uvicorn, and serves the static viewer from FastAPI. Configure GNS3 to expose the node's port 8022 so the MCP can reach its console-port mapping. Do not set `PROXY_RUN_MODE=main` on an individual node; that mode binds to loopback for the Compose Nginx sidecar.

The proxy exits during startup if `PROXY_API_KEY` is missing, shorter than 32 characters, or contains a line break. Existing nodes need the key added to their environment and a restart/recreation. Protect project/template configuration because users with access to it may be able to read the key.

## TFTP storage and permissions

The API entrypoint initializes the dedicated TFTP directory and applies ACLs so the authenticated API identity can write while UID `tftp` can only read/search. Startup fails if the mounted filesystem cannot apply and verify the ACL policy. Uploads use safe basenames, stream through the API, and are bounded by `TFTP_MAX_FILE_BYTES`, `TFTP_MAX_TOTAL_BYTES`, and `TFTP_MAX_FILES`.

## Image build

Build the shared image from `ssh-proxy/` when publishing or importing it into GNS3:

```bash
docker build -t chistokhinsv/gns3-ssh-proxy:latest .
```

The default image role is `lab`; the repository Compose service explicitly selects `main`. The Dockerfile no longer starts supervisord or combines API, Nginx, and UDP TFTP in one process container.
