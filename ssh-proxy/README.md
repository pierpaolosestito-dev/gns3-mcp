# GNS3 SSH Proxy Service

FastAPI service for SSH automation using Netmiko with TFTP server, HTTP reverse proxy, and multi-proxy architecture.

## Features

- **Traffic Widgets** (v0.4.0+):
  - Real-time traffic monitoring widgets embedded in GNS3 topology
  - Mini bar charts showing RX/TX rates via GNS3 Drawing API
  - ubridge TCP hypervisor integration for traffic statistics (v0.4.1)
  - Auto-discovery of ubridge ports via `/proc` scanning (requires `pid: host`)
- **TFTP Server** (v0.3.0+):
  - Read-write TFTP server on port 69/udp
  - Root directory: `/opt/gns3-ssh-proxy/tftp`
  - Device firmware uploads/downloads, config file serving
  - RESTful API for file management (list, upload, download, delete)
- **HTTP/HTTPS Reverse Proxy** (v0.3.0+):
  - Access device web UIs through single port (8023)
  - URL format: `http://proxy:8023/http-proxy/<device_ip>:<port>/`
  - Self-signed SSL certificates for HTTPS devices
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
  - Automatic discovery of lab proxies via Docker API
  - Main proxy can discover all lab proxies in GNS3 projects
  - Requires `/var/run/docker.sock` mount on main proxy
- **Diagnostic Tools** (v0.2.1+):
  - Network diagnostics: ping, traceroute, ip, ss, netstat
  - DNS tools: dig, nslookup
  - HTTP client: curl
  - Automation: ansible-core, python3, bash
  - Shared directory: `/opt/gns3-ssh-proxy/` for scripts/playbooks exchange
- **Adaptive Async Execution**: Commands return immediately or poll based on execution time
- **Netmiko Integration**: Full support for 200+ network device types
- **Interactive Prompts**: Handle Y/N confirmations, password prompts, etc.
- **Long-Running Commands**: Support for 15+ minute installations with proper timeout handling
- **Error Detection**: Intelligent SSH connection error classification with helpful suggestions

## Architecture

```
MCP Server (main.py)          SSH Proxy (Multi-Service)    Network Devices
    |                              |                             |
    | HTTP API (port 8022)         | FastAPI + Supervisor        |
    |----------------------------->| - SSH automation (8022)     |
    |                              | - TFTP server (69/udp)      |
    |                              | - HTTP proxy (8023)         |
    |                              |                             |
    |                              | SSH connections (Netmiko)   |
    |                              |---------------------------->|
    |                              | TFTP transfers              |
    |                              |<===========================>|
    |                              | HTTP/HTTPS reverse proxy    |
    |<-----------------------------|<===========================>|
    | JSON responses               |                             |

Storage:
  - Buffer: Continuous stream (10MB max)
  - History: Job records with full output + metadata
  - TFTP: /opt/gns3-ssh-proxy/tftp (shared with devices)

Ports:
  - 8022/tcp: FastAPI REST API
  - 69/udp: TFTP server
  - 8023/tcp: HTTP/HTTPS reverse proxy (nginx)
```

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
# Edit .env and set CONTROLLER_PASSWORD plus PROXY_API_KEY

# Start main proxy with discovery enabled
docker-compose up -d --build gns3-ssh-proxy-main
```

Every HTTP route except GET /health requires HTTP Basic authentication with
username proxy and the key in PROXY_API_KEY. The MCP sends the matching
SSH_PROXY_API_KEY automatically. Browser access prompts for the same credentials.
HTTP Basic does not encrypt traffic; use a trusted network or terminate verified
TLS before exposing the proxy outside the host.

For GNS3-managed proxy nodes, set the same `PROXY_API_KEY` in the node's
server-side container environment before starting it. Existing nodes must be
recreated or updated with this environment value; without it the proxy exits
closed. Protect the GNS3 project/template configuration because administrators
with access to that environment can read the key.

#### Or Use Docker Run:

**Lab Proxy (Inside GNS3):**
```bash
docker run -d \
  --name gns3-ssh-proxy \
  --network host \
  --restart unless-stopped \
  -v /opt/gns3-ssh-proxy:/opt/gns3-ssh-proxy \
  -e PROXY_API_KEY \
  chistokhinsv/gns3-ssh-proxy:latest
```

**Main Proxy (On GNS3 Host, with Discovery + TFTP + HTTP Proxy):**
```bash
docker run -d \
  --name gns3-ssh-proxy-main \
  --network host \
  --restart unless-stopped \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v /opt/gns3-ssh-proxy:/opt/gns3-ssh-proxy \
  -e PROXY_API_KEY \
  -e CONTROLLER_HOST=localhost \
  -e CONTROLLER_PORT=80 \
  -e CONTROLLER_USERNAME=admin \
  -e CONTROLLER_PASSWORD \
  chistokhinsv/gns3-ssh-proxy:latest

# Exposed ports:
#   8022/tcp - FastAPI REST API
#   69/udp   - TFTP server
#   8023/tcp - HTTP/HTTPS reverse proxy (nginx)
```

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
curl --user "proxy:${PROXY_API_KEY}" http://localhost:8023/http-proxy/10.1.1.1:80/
```

## API Endpoints

### SSH Session Management
- **POST /ssh/configure** - Create/recreate SSH session
- **GET /ssh/status/{node_name}** - Check session status
- **POST /ssh/cleanup** - Clean orphaned/all sessions

### SSH Command Execution
- **POST /ssh/send_command** - Execute show command (adaptive async)
- **POST /ssh/send_config_set** - Send configuration commands

### SSH Data Retrieval
- **POST /ssh/read_buffer** - Read continuous buffer (diff/last_page/num_pages/all)
- **GET /ssh/history/{node_name}** - List command history
- **GET /ssh/history/{node_name}/{job_id}** - Get specific command output
- **GET /ssh/job/{job_id}** - Poll job status (async commands)

### TFTP Management (v0.3.0+)
- **POST /tftp** - CRUD-style TFTP operations
  - `action: "list"` - List all files in TFTP root
  - `action: "upload"` - Upload file (requires filename, content in base64)
  - `action: "download"` - Download file (requires filename, returns base64)
  - `action: "delete"` - Delete file (requires filename)
  - `action: "status"` - Check TFTP server status

### HTTP Client (v0.3.0+)
- **POST /http-client** - Make HTTP/HTTPS requests to devices
  - `action: "get"` - HTTP GET request (returns status, content, headers)
  - `action: "status"` - Check device reachability (HEAD request)
  - Supports custom headers and SSL verification options

### HTTP Reverse Proxy Management (v0.3.0+)
- **POST /http-proxy** - Manage HTTP/HTTPS reverse proxy
  - `action: "register"` - Register device for reverse proxy access
  - `action: "unregister"` - Remove device from proxy
  - `action: "list"` - List all registered devices
  - `action: "reload"` - Reload nginx configuration
- **Access device web UIs**: `http://proxy:8023/http-proxy/<device_ip>:<port>/`

### Proxy Discovery (v0.2.0+)
- **GET /proxy/registry** - Get registry of all discovered lab proxies
  - Only works on main proxy (with Docker socket mounted)
  - Returns empty list on lab proxies
  - Includes TFTP and HTTP proxy status (v0.3.0+)

## Usage Example

### Via MCP Tools (Recommended)

The `ssh` MCP tool can execute commands on an already configured session. Its `configure`
operation accepts guest credentials as ordinary MCP arguments, and the proxy currently has
no protected secret input. Do not put credentials in prompts, project docs, source files,
or command examples. Wait for the protected secret provider and proxy hardening (H1/H4d)
before configuring a session through MCP.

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

# Upload configuration file
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/tftp \
  -H "Content-Type: application/json" \
  -d '{
    "action": "upload",
    "filename": "router-config.txt",
    "content": "aG9zdG5hbWUgUm91dGVyMQo="
  }'

# Download file
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/tftp \
  -H "Content-Type: application/json" \
  -d '{"action": "download", "filename": "router-config.txt"}'

# Delete file
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/tftp \
  -H "Content-Type: application/json" \
  -d '{"action": "delete", "filename": "old-config.txt"}'

# Check TFTP server status
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/tftp \
  -H "Content-Type: application/json" \
  -d '{"action": "status"}'

# From device (Cisco IOS example)
Router# copy running-config tftp://10.1.1.254/backup-config.txt
Router# copy tftp://10.1.1.254/new-config.txt running-config
```

### HTTP Client Usage (v0.3.0+)

```bash
# Get device web interface
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/http-client \
  -H "Content-Type: application/json" \
  -d '{
    "action": "get",
    "url": "http://10.1.1.1",
    "timeout": 10,
    "verify_ssl": false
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
# Register device for reverse proxy access
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/http-proxy \
  -H "Content-Type: application/json" \
  -d '{
    "action": "register",
    "device_name": "R1-WebUI",
    "device_ip": "10.1.1.1",
    "device_port": 443
  }'

# List registered devices
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/http-proxy \
  -H "Content-Type: application/json" \
  -d '{"action": "list"}'

# Access device web UI through reverse proxy
curl --user "proxy:${PROXY_API_KEY}" http://localhost:8023/http-proxy/10.1.1.1:443/

# Or open in browser (replace localhost with GNS3 host IP if accessing remotely)
# http://192.168.1.20:8023/http-proxy/10.1.1.1:443/

# Unregister device
curl --user "proxy:${PROXY_API_KEY}" -X POST http://localhost:8022/http-proxy \
  -H "Content-Type: application/json" \
  -d '{"action": "unregister", "device_name": "R1-WebUI"}'
```

## Session Management (v0.1.6)

### 30-Minute Session TTL

Sessions automatically expire after 30 minutes of inactivity to prevent stale connections:

- **Activity Tracking**: `last_activity` timestamp updated on every operation
  - SSH command execution (`send_command`, `send_config_set`)
  - Buffer reads (`read_buffer`)
  - Session configuration (`configure_ssh` with reuse)

- **Automatic Expiry**: Sessions exceeding 30-minute TTL are detected and removed
  - Happens during next `configure_ssh()` call
  - New connection automatically created
  - No manual intervention required

- **Manual Override**: Use `force_recreate: true` to force new session creation
  ```json
  {
    "node_name": "R1",
    "device": {...},
    "force_recreate": true  // Forces new session even if one exists
  }
  ```

### Session Health Checks

Before reusing existing sessions, health checks detect stale/closed connections:

1. **TTL Check**: Verify session not expired (30min)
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
     "suggested_action": "Session was stale. Reconnect only through an approved credential-safe process; this proxy has no protected guest-secret input."
   }
   ```
3. **Reconnect**: Use an approved credential-safe process. This proxy has no protected guest-secret input; do not re-enter guest passwords through MCP.

## Error Handling

SSH connection failures provide detailed error classification:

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
    "details": "Permission denied (publickey,password)",
    "suggestion": "Use console tools to configure SSH access first:\n1. send_console..."
  }
}
```

## Environment Variables

See `.env.example` for configuration options:

- `API_PORT`: API port (default: 8022)
- `LOG_LEVEL`: Logging level (default: INFO)
- `MAX_BUFFER_SIZE`: Buffer size limit (default: 10MB)
- `TRIM_BUFFER_SIZE`: Buffer trim size (default: 5MB)
- `MAX_HISTORY_JOBS`: Max jobs per session (default: 1000)

## Diagnostic Tools (v0.2.1+)

The SSH proxy container includes diagnostic tools for network troubleshooting and automation:

### Network Diagnostics
- `ping` - Test network connectivity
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

### Shared Directory

The `/opt/gns3-ssh-proxy/` directory is mounted from the host, allowing you to:
- Share ansible playbooks between host and container
- Exchange scripts and configuration files
- Store troubleshooting data persistently

**Example - Run ansible playbook from container:**
```bash
# On GNS3 host: place playbook in /opt/gns3-ssh-proxy/
sudo cp my-playbook.yml /opt/gns3-ssh-proxy/

# Inside container: run playbook
docker exec -it gns3-ssh-proxy-main bash
cd /opt/gns3-ssh-proxy
ansible-playbook my-playbook.yml -i inventory.ini
```

**Example - Network diagnostics:**
```bash
# Ping from container
docker exec gns3-ssh-proxy-main ping -c 3 10.10.10.1

# DNS lookup
docker exec gns3-ssh-proxy-main dig example.com

# Check interface configuration
docker exec gns3-ssh-proxy-main ip addr show
```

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
- **NEW**: Shared directory `/opt/gns3-ssh-proxy/` for exchanging scripts/configs with host
- **ENHANCED**: Docker image now suitable for interactive troubleshooting and automation
- **SIZE**: Image increased by ~100-150MB to ~500-550MB total

**v0.2.0 Changes:**
- **NEW**: Proxy Discovery - Automatic discovery of lab proxies via Docker API
- **NEW**: Main proxy can discover all lab proxies in GNS3 projects
- **REQUIRES**: `/var/run/docker.sock` mount on main proxy for discovery

**v0.1.6 Changes:**
- **NEW**: 30-minute session TTL with automatic expiry detection
- **NEW**: Session health checks detect stale/closed connections before reuse
- **NEW**: Auto-cleanup on "Socket is closed" errors
- **NEW**: Structured error responses with `error_code` and `suggested_action` fields

See [CLAUDE.md](../CLAUDE.md) for full version history and changelog.
