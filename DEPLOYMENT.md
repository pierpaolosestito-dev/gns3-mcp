# SSH Proxy Deployment

The image supports two deployment roles. The main proxy uses separate FastAPI and Nginx Compose services. A GNS3-managed proxy node uses the same image in API-only mode because GNS3 cannot attach a Compose sidecar to an individual Docker node.

## Main proxy with the repository Compose file

1. Copy `.env.example` to `.env` in the repository root.
2. Set `GNS3_HOST`, `GNS3_USER`, `GNS3_PASSWORD`, `MCP_API_KEY`, and `SSH_PROXY_API_KEY`. Use a random proxy key of at least 32 characters; Compose passes the same value to the API as `PROXY_API_KEY`.
3. Start the stack:

```bash
docker compose up -d --build
```

The main proxy consists of:

- `gns3-ssh-proxy-api`: FastAPI as the non-root `gns3proxy` user on `127.0.0.1:8080`.
- `gns3-ssh-proxy-nginx`: Nginx as `www-data` on host port 8022. It has no TFTP mount or Linux capabilities.
- `gns3-mcp`: the MCP server.

The API and Nginx have separate containers and one process each. The API root filesystem is read-only; only the dedicated TFTP, auth, and widget-state volumes are writable, with `/tmp` on a bounded tmpfs. The TFTP host bind mount is `/opt/gns3-ssh-proxy/tftp`.

Every proxy route except `GET`/`HEAD /health` requires HTTP Basic authentication (username `proxy`, password `SSH_PROXY_API_KEY`). Basic authentication does not encrypt traffic. Keep the listener on a trusted network or terminate verified TLS before remote access. Host networking is used to reach isolated GNS3 lab networks; restrict access with host firewall rules.

Check service status and logs:

```bash
docker compose ps
docker logs gns3-ssh-proxy-api
docker logs gns3-ssh-proxy-nginx
curl http://localhost:8022/health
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

UDP TFTP is unauthenticated and read-only. Enable it only on trusted lab networks and restrict UDP/69 with a host firewall:

```bash
docker compose --profile tftp-udp up -d
```

The daemon runs as `tftp`, is chrooted, has a read-only TFTP mount, and uses `--read-only`. The authenticated FastAPI TFTP API remains the only writer. `TFTP_UDP_ENABLED` is no longer a Compose switch; older `true` values passed directly to the API entrypoint fail with migration guidance.

Automatic Docker proxy discovery is off by default. To enable the isolated helper:

```bash
docker compose --profile proxy-discovery up -d
```

The helper has no network listener, but its Docker socket still grants broad Docker Engine authority if compromised. Prefer the static `PROXY_STATIC_REGISTRY` when possible.

Traffic widgets are disabled by default. The optional `docker-compose.widgets.yml` override grants host PID visibility and enables drawing mutations:

```bash
docker compose -f docker-compose.yml -f docker-compose.widgets.yml up -d
```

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
