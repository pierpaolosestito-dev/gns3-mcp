# GNS3 MCP Server

[![Docker Image Version](https://img.shields.io/docker/v/chistokhinsv/gns3-mcp)](https://hub.docker.com/r/chistokhinsv/gns3-mcp)
[![Docker Image Size](https://img.shields.io/docker/image-size/chistokhinsv/gns3-mcp)](https://hub.docker.com/r/chistokhinsv/gns3-mcp)
[![Docker Pulls](https://img.shields.io/docker/pulls/chistokhinsv/gns3-mcp)](https://hub.docker.com/r/chistokhinsv/gns3-mcp)

MCP (Model Context Protocol) server providing programmatic access to GNS3 network simulation labs. Enables AI assistants like Claude to interact with GNS3 projects, manage nodes, configure devices via console/SSH, and automate network topology operations.

## Features

- **12 CRUD-style MCP tools** for GNS3 lab management
- **41 resources** for image, appliance, compute, pool, GNS3 VM, project, node, link, snapshot, session, proxy, and dependency inventory data
- **Console access** - Telnet to device consoles for configuration
- **SSH access** - Execute commands on network devices (via companion ssh-proxy)
- **Topology management** - Create, modify, and visualize network diagrams
- **Project documentation** - Integrated README notes for non-secret IP schemes and architecture
- **Multi-proxy support** - Isolated network access for complex topologies

## Quick Start

### Using Docker Compose (Recommended)

```bash
# 1. Clone or download docker-compose.yml
curl -O https://raw.githubusercontent.com/chistokhinsv/gns3-mcp/master/docker-compose.yml

# 2. Create .env file with your GNS3 credentials
cat > .env <<EOF
GNS3_HOST=192.168.1.20
GNS3_PORT=80
GNS3_USER=admin
GNS3_PASSWORD=your-password
# Alternatively, set GNS3_PASSWORD empty and use a key from access_api_key:
# GNS3_API_KEY=gns3_<UUID>_<64-lowercase-hex-secret>
MCP_API_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
HTTP_PORT=8000
LOG_LEVEL=INFO
EOF

# 3. Start both MCP server and SSH proxy
docker-compose up -d

# 4. Verify services are running (/health needs no key)
curl http://localhost:8000/health
curl http://localhost:8022/health

# 5. View logs
docker-compose logs -f
```

For `docker run`, put the selected GNS3 credential in `.env` and pass `--env-file .env`; do not include the secret in command arguments. Set exactly one GNS3 credential. `MCP_API_KEY` is a separate key for MCP HTTP/SSE clients; `SSH_PROXY_API_KEY` authenticates to the companion proxy.

### Using Docker Run

```bash
docker run -d \
  --name gns3-mcp-server \
  -p 8000:8000 \
  --env-file .env \
  -e HTTP_HOST=0.0.0.0 \
  -e HTTP_PORT=8000 \
  -e LOG_LEVEL=INFO \
  --restart unless-stopped \
  chistokhinsv/gns3-mcp:latest
```

Put GNS3 credentials and `MCP_API_KEY` in `.env`; do not put the GNS3 API key in the `docker run` command. Choose exactly one of `GNS3_PASSWORD` and `GNS3_API_KEY` in that file.

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `GNS3_HOST` | Yes | - | GNS3 server IP address or hostname |
| `GNS3_PORT` | No | `80` | GNS3 API port (use 443 for HTTPS) |
| `GNS3_USER` | Password mode | - | GNS3 username; ignored in API-key mode |
| `GNS3_PASSWORD` | One of these two | - | GNS3 controller password |
| `GNS3_API_KEY` | One of these two | - | GNS3 bearer key (`gns3_<UUID>_<64 lowercase hex>`) |
| `GNS3_USE_HTTPS` | No | `false` | Use HTTPS for GNS3 API |
| `GNS3_VERIFY_SSL` | No | `true` | Verify SSL certificates |
| `HTTP_HOST` | No | `0.0.0.0` | MCP server listen address |
| `HTTP_PORT` | No | `8000` | MCP server port |
| `LOG_LEVEL` | No | `INFO` | Logging level (DEBUG/INFO/WARNING/ERROR) |
| `MCP_API_KEY` | **Yes** | - | API key clients send in the `MCP_API_KEY` header; the container exits without it |

`GNS3_API_KEY` is consumed only by the MCP container and is never forwarded to the proxy. Optional controller clients inside the SSH proxy (dynamic discovery and traffic widgets) use exactly one of their separate `CONTROLLER_PASSWORD` or `CONTROLLER_API_KEY` settings. In the bundled root Compose deployment, keep `CONTROLLER_API_KEY` in `.env.proxy`, load it with `--env-file .env --env-file .env.proxy` for interpolation, and do not add that file to the MCP service's `env_file`. The key reaches the isolated discovery helper and, only with the widgets override, the proxy API; it is not sent to Nginx or GNS3 lab proxy nodes. The discovery profile and widgets are disabled unless configured.

## Architecture

The GNS3 MCP ecosystem consists of two containers:

1. **gns3-mcp** (this image) - Main MCP server providing GNS3 API access
   - Port: 8000, endpoint `/mcp` (Streamable HTTP), `GET /health` for probes
   - Network: Bridge mode
   - Protocols: MCP over HTTP

2. **gns3-ssh-proxy** (companion image) - SSH gateway for lab devices
   - Port: 8022 (FastAPI)
   - Network: Host mode (required for isolated lab networks)
   - Protocols: Netmiko SSH automation

## Usage with Claude Code

```bash
claude mcp add --transport http gns3-mcp http://localhost:8000/mcp --scope user \
  --header "MCP_API_KEY: your-random-token-here"
```

For Claude Desktop use the `.mcpb` package from [GitHub Releases](https://github.com/ChistokhinSV/gns3-mcp/releases) (STDIO).

## Available Tools

### Project Management
- `project()` - List, open, create, close projects
- `project_docs()` - Get/update project README notes

### Node Operations
- `node()` - List, create, delete, configure nodes (CRUD + wildcards)
- `node_file()` - Read/write files in Docker nodes

### Network Connections
- `link()` - List, connect, disconnect links (batch operations)

### Device Access
- `console()` - Send commands, read output via telnet console
- `ssh()` - Execute commands via SSH (requires ssh-proxy)

### Topology & Visualization
- `drawing()` - Create/update/delete topology drawings
- `export_topology_diagram()` - Export topology to SVG/PNG

### Utilities
- `gns3_connection()` - Check/retry/reconnect GNS3 server connection
- `notification()` - Live GNS3 event stream
- `tftp()`, `http_client()` - Lab services via the SSH proxy
- `search_tools()` - Discover tools by category/capability
- `query_resource()` - Universal resource access

## Resources

Access GNS3 data via MCP resources:
- `images://` - Bounded controller image catalog
- `appliances://` - Bounded local appliance summaries; never refreshes the registry
- `appliances://{appliance_id}` - Exact bounded appliance definition with download URLs removed
- `computes://` - Bounded controller-known compute summaries
- `computes://{compute_id}` - Exact compute detail with safe capabilities and endpoint/credential fields omitted
- `projects://` - All projects
- `projects://{project_id}/stats` - Native counts for an open project
- `projects://{project_id}/manifest` - Bounded dependency inventory and source coverage
- `projects://{project_id}/snapshots/` - Project snapshot list
- `nodes://{project_id}/` - Nodes in project
- `links://{project_id}/` - Network links
- `sessions://console/` - Active console sessions
- `sessions://ssh/` - Active SSH sessions
- `projects://{project_id}/topology_report` - Unified topology report
- `diagrams://{project_id}/topology` - Topology diagram

## Health Checks

The container includes built-in health checks:

```bash
# Check MCP server health
curl http://localhost:8000/health

# Check container status
docker ps --filter name=gns3-mcp-server
```

## Logging

View logs for troubleshooting:

```bash
# Follow logs in real-time
docker logs -f gns3-mcp-server

# Last 100 lines
docker logs --tail 100 gns3-mcp-server

# With timestamps
docker logs -t gns3-mcp-server
```

## Networking Notes

### MCP Server (Bridge Mode)
- Uses standard Docker bridge networking
- Accessible on host via port mapping (8000:8000)
- Can communicate with GNS3 server on LAN

### SSH Proxy (Host Mode Required)
- **MUST** use `network_mode: host` to access lab devices
- Lab devices use isolated network addresses (10.x.x.x/24)
- Only accessible from GNS3 host's network stack
- Bridge/NAT modes will NOT work

## Security Considerations

- Every MCP request needs the `MCP_API_KEY` header (since v0.55.0; earlier images had **no** authentication)
- Only `GET /health` is open, for the healthcheck
- GNS3 credentials stored as environment variables
- Recommended for internal/lab networks only
- Do not expose port 8000 to public internet

## Troubleshooting

### Container Won't Start
```bash
# Check logs for errors
docker logs gns3-mcp-server

# Verify environment variables
docker inspect gns3-mcp-server | grep -A 20 Env
```

### Cannot Connect to GNS3
```bash
# Test GNS3 API from container
docker exec gns3-mcp-server curl -v http://${GNS3_HOST}:${GNS3_PORT}/v3/version

# Check network connectivity
docker exec gns3-mcp-server ping -c 3 ${GNS3_HOST}
```

### Health Check Failing
```bash
# Manual health check
curl -v http://localhost:8000/health

# 401 here means the server is up and wants the API key
docker exec gns3-mcp-server curl -s -o /dev/null -w '%{http_code}' -X POST http://localhost:8000/mcp
```

## Version History

- **v0.55.0** - `MCP_API_KEY` required and enforced, `/health` endpoint, node properties/disks/options, batch fixes
- **v0.54.0** - GNS3 notification stream
- **v0.49.0** - Docker support, multi-platform builds
- **v0.48.0** - List action integration in CRUD tools
- **v0.47.0** - Aggressive tool consolidation (32→15 tools)
- **v0.46.0** - Resource query tools for Claude Desktop
- **v0.40.0** - Wildcard bulk operations, topology report

## Links

- **GitHub**: https://github.com/chistokhinsv/gns3-mcp
- **Documentation**: https://github.com/chistokhinsv/gns3-mcp/blob/master/README.md
- **Issues**: https://github.com/chistokhinsv/gns3-mcp/issues
- **GNS3 Docs**: https://docs.gns3.com/

## License

MIT License - see repository for full details

## Support

For issues, questions, or contributions:
- GitHub Issues: https://github.com/chistokhinsv/gns3-mcp/issues
- GNS3 Community: https://gns3.com/community
