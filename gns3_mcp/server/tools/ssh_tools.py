"""
SSH Proxy Tools for MCP Server

MCP tools that call the SSH proxy service API.
SSH proxy runs on port 8022 (separate container).

Workflow:
1. Use console tools to configure SSH access on device
2. Call configure_ssh() to establish SSH session
3. Use ssh_send_command() / ssh_send_config_set() for automation
4. Review history with ssh_get_history() and ssh_get_command_output()
"""

import ipaddress
import json
import math
import os
from typing import TYPE_CHECKING, Any, Dict, List
from uuid import UUID

import httpx
from error_utils import create_error_response, validation_error
from fastmcp import Context
from models import ErrorCode
from mutation_policy import ensure_mutations_allowed, get_mutation_policy
from ssh_proxy_client import SSH_PROXY_AUTH

if TYPE_CHECKING:
    from interfaces import IAppContext


# SSH Proxy API URL (defaults to GNS3 host IP)
_gns3_host = os.getenv("GNS3_HOST", "localhost")
SSH_PROXY_URL = os.getenv("SSH_PROXY_URL", f"http://{_gns3_host}:8022")


# ============================================================================
# Proxy URL Resolution
# ============================================================================


def _get_proxy_url_for_node(app: "IAppContext", node_name: str) -> str:
    """
    Get proxy URL for a node from stored mapping

    Args:
        app: Application context
        node_name: Node identifier

    Returns:
        Proxy URL for this node (defaults to SSH_PROXY_URL if not mapped)
    """
    return app.ssh_proxy_mapping.get(node_name, SSH_PROXY_URL)


async def _resolve_proxy_url(proxy: str) -> str:
    """
    Resolve proxy parameter to proxy URL

    Args:
        proxy: Either "host" or a proxy_id from registry

    Returns:
        Proxy URL (e.g., "http://192.168.1.20:8022" or "http://localhost:5004")

    Raises:
        ValueError: If proxy_id not found in registry
    """
    # Host proxy is default
    if proxy == "host":
        return SSH_PROXY_URL

    # Look up lab proxy from registry
    async with httpx.AsyncClient(timeout=10.0, auth=SSH_PROXY_AUTH) as client:
        try:
            response = await client.get(f"{SSH_PROXY_URL}/proxy/registry")

            if response.status_code == 200:
                data = response.json()
                proxies = data.get("proxies", [])

                # Find proxy by proxy_id
                for p in proxies:
                    if p.get("proxy_id") == proxy:
                        proxy_url = p.get("url")

                        # Fix localhost URLs - replace with GNS3 host IP
                        # Registry returns "http://localhost:5004" but from MCP server perspective
                        # we need "http://192.168.1.20:5004" (GNS3 host IP)
                        if proxy_url.startswith("http://localhost:"):
                            port = proxy_url.split(":")[-1]
                            proxy_url = f"http://{_gns3_host}:{port}"

                        return proxy_url

                # Proxy not found
                available_ids = [p.get("proxy_id") for p in proxies]
                raise ValueError(
                    f"Proxy '{proxy}' not found in registry. "
                    f"Available proxies: {available_ids}. "
                    f'Use query_resource("proxies://") to list all proxies.'
                )
            else:
                raise ValueError(f"Failed to fetch proxy registry: HTTP {response.status_code}")

        except httpx.RequestError as e:
            raise ValueError(f"Failed to connect to proxy registry: {e}")


# ============================================================================
# Typed proxy diagnostics
# ============================================================================


async def proxy_ping_impl(
    target: str, count: int = 2, timeout_seconds: int = 1, proxy: str = "host"
) -> str:
    """Run a bounded ping from an authenticated SSH proxy to a literal IP."""
    if not isinstance(target, str):
        return json.dumps(
            {"error": "Invalid target", "details": "target must be a literal IP address"}
        )
    try:
        target = str(ipaddress.ip_address(target))
    except ValueError:
        return json.dumps(
            {"error": "Invalid target", "details": "target must be a literal IPv4 or IPv6 address"}
        )
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 5:
        return json.dumps(
            {"error": "Invalid count", "details": "count must be an integer from 1 to 5"}
        )
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int)
        or not 1 <= timeout_seconds <= 5
    ):
        return json.dumps(
            {"error": "Invalid timeout", "details": "timeout_seconds must be an integer from 1 to 5"}
        )
    if not isinstance(proxy, str) or not proxy:
        return json.dumps(
            {"error": "Invalid proxy", "details": "proxy must be a non-empty proxy ID or 'host'"}
        )

    try:
        proxy_url = await _resolve_proxy_url(proxy)
    except ValueError as e:
        return json.dumps({"error": "Proxy resolution failed", "details": str(e)}, indent=2)

    request_timeout = count * (timeout_seconds + 1) + 10
    async with httpx.AsyncClient(timeout=request_timeout, auth=SSH_PROXY_AUTH) as client:
        try:
            response = await client.post(
                f"{proxy_url}/local/ping",
                json={"target": target, "count": count, "timeout_seconds": timeout_seconds},
            )
            if response.status_code == 200:
                return json.dumps(response.json(), indent=2)
            try:
                details = response.json().get("detail", "Proxy ping failed")
            except ValueError:
                details = "Proxy returned an unexpected response"
            return json.dumps(
                {"error": "Proxy ping failed", "http_status": response.status_code, "details": details},
                indent=2,
            )
        except httpx.RequestError:
            return json.dumps(
                {"error": "Proxy ping failed", "details": "Unable to connect to the selected SSH proxy"},
                indent=2,
            )


# ============================================================================
# Session Management
# ============================================================================


async def configure_ssh_impl(
    app: "IAppContext",
    node_name: str,
    device_dict: Dict,
    persist: bool = True,
    force: bool = False,
    proxy: str = "host",
    session_timeout: int = 14400,
) -> str:
    """
    Configure SSH session for network device

    Multi-Proxy Support (v0.26.0):
    - Proxy routing: Use 'proxy' parameter to route through specific proxy
    - Default: proxy="host" routes through main proxy on GNS3 host:8022
    - Lab proxy: proxy="<proxy_id>" routes through discovered lab proxy
    - Discovery: query_resource("proxies://") lists available proxies

    Session Timeout (v0.27.0):
    - Default: 4 hours (14400 seconds)
    - Sessions auto-expire after timeout period of inactivity
    - Can be customized per session

    IMPORTANT: Enable SSH only through a credential-safe process. This helper accepts guest credentials
    as ordinary device_dict values and provides no protected secret input. Never
    pass passwords through MCP prompts, console commands, project documentation, or tool arguments.

    For isolated networks, pass a proxy_id obtained from query_resource("proxies://").

    Args:
        node_name: Node identifier
        device_dict: Netmiko device configuration dict
        persist: Deprecated compatibility flag; accepted but ignored by the proxy
        force: Force recreation even if session exists (v0.1.6)
        proxy: Proxy to route through - "host" (default) or proxy_id from registry (v0.26.0)
        session_timeout: Session timeout in seconds (default: 4 hours = 14400) (v0.27.0)

    Returns:
        JSON with session_id, connected, device_type, proxy_url
    """
    # Resolve proxy URL from proxy parameter
    try:
        proxy_url = await _resolve_proxy_url(proxy)
    except ValueError as e:
        return json.dumps(
            {
                "error": "Proxy resolution failed",
                "details": str(e),
                "suggestion": 'Check query_resource("proxies://") for available proxies',
            },
            indent=2,
        )

    async with httpx.AsyncClient(timeout=30.0, auth=SSH_PROXY_AUTH) as client:
        try:
            response = await client.post(
                f"{proxy_url}/ssh/configure",
                json={
                    "node_name": node_name,
                    "device": device_dict,
                    "persist": persist,
                    "force_recreate": force,  # v0.1.6: Allow forced recreation
                    "session_timeout": session_timeout,  # v0.27.0: Per-session timeout
                },
            )

            # Success - SSH connection established
            if response.status_code == 200:
                # Store proxy URL mapping for ssh_command routing (v0.26.0)
                try:
                    response_data = response.json()
                except Exception:
                    return json.dumps(
                        {
                            "error": "Invalid SSH proxy response",
                            "details": "The proxy returned an unreadable configuration response.",
                        },
                        indent=2,
                    )
                session_id = response_data.get("session_id") if isinstance(response_data, dict) else None
                try:
                    if not isinstance(session_id, str) or str(UUID(session_id)) != session_id:
                        raise ValueError("Invalid session identifier")
                except (ValueError, AttributeError):
                    return json.dumps(
                        {
                            "error": "Invalid SSH proxy response",
                            "details": "The proxy did not return a valid session identifier.",
                        },
                        indent=2,
                    )
                app.ssh_proxy_mapping[node_name] = proxy_url
                return json.dumps(
                    {
                        "session_id": session_id,
                        "node_name": node_name,
                        "connected": True,
                        "device_type": device_dict.get("device_type"),
                        "host": device_dict.get("host"),
                        "version": response_data.get("version")
                        if isinstance(response_data.get("version"), str)
                        else None,
                        "proxy_url": proxy_url,
                        "proxy": proxy,
                    },
                    indent=2,
                )

            # SSH connection error (400) or server error (500)
            try:
                error_data = response.json()
            except Exception:
                return json.dumps(
                    {
                        "error": "SSH connection failed",
                        "details": "The proxy returned an unreadable configuration error.",
                    },
                    indent=2,
                )

            detail = error_data.get("detail", {}) if isinstance(error_data, dict) else {}
            connection_error = detail.get("ssh_connection_error") if isinstance(detail, dict) else None
            error_type = (
                connection_error.get("error_type")
                if isinstance(connection_error, dict)
                else None
            )
            allowed_error_types = {
                "authentication_failed", "connection_refused", "timeout", "host_unreachable", "unknown"
            }
            return json.dumps(
                {
                    "error": "SSH connection failed",
                    "error_type": error_type if error_type in allowed_error_types else "unknown",
                    "details": "The proxy could not establish the requested guest session; raw diagnostics are omitted.",
                    "suggestion": "Check the device address, SSH service, and authorized credential source.",
                },
                indent=2,
            )

        except httpx.RequestError as e:
            # Network/connection errors
            return json.dumps(
                {
                    "error": "Failed to connect to SSH proxy service",
                    "details": "The proxy request failed; raw transport diagnostics are omitted.",
                    "suggestion": "Ensure SSH proxy service is running: docker ps | grep gns3-ssh-proxy",
                },
                indent=2,
            )

        except Exception as e:
            # Unexpected errors
            return json.dumps(
                {
                    "error": "Unexpected error",
                    "details": f"SSH configuration failed ({type(e).__name__}); raw diagnostics are omitted.",
                    "suggestion": "Check SSH proxy logs for details",
                },
                indent=2,
            )


# ============================================================================
# Command Execution
# ============================================================================


async def ssh_send_command_impl(
    app: "IAppContext",
    node_name: str,
    command: str,
    expect_string: str | None = None,
    read_timeout: float = 30.0,
    wait_timeout: int = 30,
    ctx: Context | None = None,
) -> str:
    """
    Execute show command via SSH with adaptive async

    Creates Job immediately, polls for wait_timeout seconds.
    Returns output if completes, else returns job_id for polling.

    Multi-Proxy Support (v0.26.0):
    - Routes command to the proxy used during ssh_configure()
    - Automatically uses correct proxy for isolated networks

    For long-running commands (e.g., 15-minute installations):
    - Set read_timeout=900 (or higher)
    - Set wait_timeout=0 to return job_id immediately
    - Poll with: ssh_get_job_status(job_id)

    For interactive prompts:
    - Use expect_string parameter
    - Example: expect_string=r"Delete filename.*?"

    Args:
        node_name: GNS3 node identifier
        command: Command to execute
        expect_string: Regex pattern to wait for (overrides prompt detection)
        read_timeout: Max time to wait for output (seconds)
        wait_timeout: Time to poll before returning job_id (seconds)

    Returns:
        JSON with completed, job_id, output, execution_time
    """
    ensure_mutations_allowed("SSH command sent to guest")

    if node_name == "@":
        return json.dumps(
            {
                "error": "Unsupported node target",
                "details": "Use proxy_ping for bounded proxy diagnostics.",
            }
        )

    # Get proxy URL for this node (v0.26.0)
    proxy_url = _get_proxy_url_for_node(app, node_name)

    # Progress notification for long commands (v0.39.0)
    if ctx and wait_timeout > 10:
        await ctx.report_progress(
            progress=0,
            total=wait_timeout,
            message=f"Executing SSH command (timeout: {wait_timeout}s)...",
        )

    async with httpx.AsyncClient(timeout=read_timeout + wait_timeout + 10, auth=SSH_PROXY_AUTH) as client:
        try:
            response = await client.post(
                f"{proxy_url}/ssh/send_command",
                json={
                    "node_name": node_name,
                    "command": command,
                    "expect_string": expect_string,
                    "read_timeout": read_timeout,
                    "wait_timeout": wait_timeout,
                    "strip_prompt": True,
                    "strip_command": True,
                },
            )

            if response.status_code == 200:
                result = response.json()
                # Progress notification for completion (v0.39.0)
                if ctx and wait_timeout > 10:
                    await ctx.report_progress(
                        progress=wait_timeout, total=wait_timeout, message="SSH command completed"
                    )
                return json.dumps(result, indent=2)
            else:
                error_data = response.json()
                # Progress notification for error (v0.39.0)
                if ctx and wait_timeout > 10:
                    await ctx.report_progress(
                        progress=wait_timeout, total=wait_timeout, message="SSH command failed"
                    )
                return json.dumps(
                    {
                        "error": "Command execution failed",
                        "details": "The proxy could not complete the SSH command; raw diagnostics are omitted.",
                    },
                    indent=2,
                )

        except Exception as e:
            # Progress notification for exception (v0.39.0)
            if ctx and wait_timeout > 10:
                await ctx.report_progress(
                    progress=wait_timeout,
                    total=wait_timeout,
                    message="SSH command failed (exception)",
                )
            return json.dumps(
                {
                    "error": "SSH command failed",
                    "details": f"Proxy request failed ({type(e).__name__}); raw diagnostics are omitted.",
                },
                indent=2,
            )


async def ssh_send_config_set_impl(
    app: "IAppContext",
    node_name: str,
    config_commands: List[str],
    wait_timeout: int = 30,
    ctx: Context | None = None,
) -> str:
    """
    Send configuration commands via SSH

    Creates Job immediately, uses adaptive async pattern.

    Multi-Proxy Support (v0.26.0):
    - Routes command to the proxy used during ssh_configure()
    - Automatically uses correct proxy for isolated networks

    Args:
        node_name: GNS3 node identifier
        config_commands: List of configuration commands
        wait_timeout: Time to poll before returning job_id (seconds)

    Returns:
        JSON with completed, job_id, output, execution_time

    Example:
        ssh_send_config_set('R1', [
            'interface GigabitEthernet0/0',
            'ip address 192.168.1.1 255.255.255.0',
            'no shutdown'
        ])

    """
    ensure_mutations_allowed("SSH configuration commands sent to guest")

    if node_name == "@":
        return json.dumps(
            {"error": "Unsupported node target", "details": "The proxy does not accept shell commands."}
        )

    # Get proxy URL for this node (v0.26.0)
    proxy_url = _get_proxy_url_for_node(app, node_name)

    # Progress notification for long operations (v0.39.0)
    if ctx and wait_timeout > 10:
        await ctx.report_progress(
            progress=0,
            total=wait_timeout,
            message=f"Executing SSH config commands (timeout: {wait_timeout}s)...",
        )

    async with httpx.AsyncClient(timeout=wait_timeout + 60, auth=SSH_PROXY_AUTH) as client:
        try:
            response = await client.post(
                f"{proxy_url}/ssh/send_config_set",
                json={
                    "node_name": node_name,
                    "config_commands": config_commands,
                    "wait_timeout": wait_timeout,
                    "exit_config_mode": True,
                },
            )

            if response.status_code == 200:
                result = response.json()
                # Progress notification for completion (v0.39.0)
                if ctx and wait_timeout > 10:
                    await ctx.report_progress(
                        progress=wait_timeout,
                        total=wait_timeout,
                        message="SSH config commands completed",
                    )
                return json.dumps(result, indent=2)
            else:
                error_data = response.json()
                # Progress notification for error (v0.39.0)
                if ctx and wait_timeout > 10:
                    await ctx.report_progress(
                        progress=wait_timeout,
                        total=wait_timeout,
                        message="SSH config commands failed",
                    )
                return json.dumps(
                    {
                        "error": "SSH configuration failed",
                        "details": "The proxy could not complete the configuration operation; raw diagnostics are omitted.",
                    },
                    indent=2,
                )

        except Exception as e:
            # Progress notification for exception (v0.39.0)
            if ctx and wait_timeout > 10:
                await ctx.report_progress(
                    progress=wait_timeout,
                    total=wait_timeout,
                    message="SSH config commands failed (exception)",
                )
            return json.dumps(
                {
                    "error": "SSH configuration failed",
                    "details": f"Proxy request failed ({type(e).__name__}); raw diagnostics are omitted.",
                },
                indent=2,
            )


# ============================================================================
# Buffer Reading (Storage System 1)
# ============================================================================


async def ssh_read_buffer_impl(
    app: "IAppContext",
    node_name: str,
    mode: str = "diff",
    pages: int = 1,
    pattern: str | None = None,
    case_insensitive: bool = False,
    invert: bool = False,
    before: int = 0,
    after: int = 0,
    context: int = 0,
    proxy: str | None = None,
) -> str:
    """
    Read continuous buffer (all commands combined)

    Modes:
    - diff: New output since last read (default)
    - last_page: Last ~25 lines
    - num_pages: Last N pages (~25 lines per page)
    - all: Entire buffer (WARNING: May be very large!)
    - Optional grep-style pattern, case, inversion, and context filters are supported.

    Args:
        node_name: Node identifier
        mode: Output mode
        pages: Number of pages (only valid with mode='num_pages')
        pattern: Optional regular expression applied to the selected buffer output
        case_insensitive: Ignore case when matching pattern
        invert: Return non-matching lines
        before: Lines of context before each match
        after: Lines of context after each match
        context: Lines of context before and after each match; overrides before/after
        proxy: Optional proxy ID or "host" override; omitted uses the node's configured proxy

    Returns:
        JSON with output and buffer_size
    """
    try:
        proxy_url = (
            _get_proxy_url_for_node(app, node_name)
            if proxy is None
            else await _resolve_proxy_url(proxy)
        )
    except ValueError as e:
        return json.dumps(
            {"error": "Proxy resolution failed", "details": str(e)}, indent=2
        )

    async with httpx.AsyncClient(timeout=30.0, auth=SSH_PROXY_AUTH) as client:
        try:
            response = await client.post(
                f"{proxy_url}/ssh/read_buffer",
                json={
                    "node_name": node_name,
                    "mode": mode,
                    "pages": pages,
                    "pattern": pattern,
                    "case_insensitive": case_insensitive,
                    "invert": invert,
                    "before": before,
                    "after": after,
                    "context": context,
                },
            )

            if response.status_code == 200:
                result = response.json()
                output = result.get("output") if isinstance(result, dict) else None
                if isinstance(output, str) and output.startswith("Error: Invalid regex pattern"):
                    return json.dumps(
                        {"error": "Invalid regex pattern", "details": output}, indent=2
                    )
                if not isinstance(result, dict) or not isinstance(output, str):
                    return json.dumps(
                        {"error": "Invalid buffer response", "details": "Expected output text from SSH proxy."},
                        indent=2,
                    )
                return json.dumps(result, indent=2)

            try:
                error_data = response.json()
            except Exception:
                error_data = {}
            detail = error_data.get("detail") if isinstance(error_data, dict) else None
            if isinstance(detail, dict):
                error = "Buffer read failed"
                details = "The proxy could not read the requested buffer; raw diagnostics are omitted."
            else:
                error = "Buffer read failed"
                details = "The proxy returned an unreadable buffer error; raw diagnostics are omitted."
            return json.dumps({"error": error, "details": details}, indent=2)

        except Exception as e:
            return json.dumps(
                {
                    "error": "Buffer read failed",
                    "details": f"Proxy request failed ({type(e).__name__}); raw diagnostics are omitted.",
                },
                indent=2,
            )


# ============================================================================
# Command History (Storage System 2)
# ============================================================================


async def ssh_get_history_impl(
    app: "IAppContext", node_name: str, limit: int = 50, search: str | None = None
) -> str:
    """
    List command history in execution order

    Returns job summaries with abbreviated info.

    Args:
        node_name: Node identifier
        limit: Max number of jobs to return (default: 50, max: 1000)
        search: Filter by command text (case-insensitive)

    Returns:
        JSON with total_commands and jobs list

    Example:
        # Get last 10 commands
        ssh_get_history('R1', limit=10)

        # Search for interface commands
        ssh_get_history('R1', search='interface')
    """
    # Get proxy URL for this node (v0.26.0)
    proxy_url = _get_proxy_url_for_node(app, node_name)

    async with httpx.AsyncClient(timeout=30.0, auth=SSH_PROXY_AUTH) as client:
        try:
            params = {"limit": limit}
            if search:
                params["search"] = search

            response = await client.get(f"{proxy_url}/ssh/history/{node_name}", params=params)

            if response.status_code == 200:
                return json.dumps(response.json(), indent=2)
            else:
                error_data = response.json()
                return json.dumps(
                    {
                        "error": "History retrieval failed",
                        "details": "The proxy could not read the requested session history; raw diagnostics are omitted.",
                    },
                    indent=2,
                )

        except Exception as e:
            return json.dumps(
                {
                    "error": "History retrieval failed",
                    "details": f"Proxy request failed ({type(e).__name__}); raw diagnostics are omitted.",
                },
                indent=2,
            )


async def ssh_get_command_output_impl(app: "IAppContext", node_name: str, job_id: str) -> str:
    """
    Get specific command's full output

    Use ssh_get_history() to find job_id, then get full output.

    Args:
        node_name: Node identifier
        job_id: Job ID from history

    Returns:
        JSON with full Job details (command, output, timestamps, etc.)

    Example:
        # 1. Get history
        history = ssh_get_history('R1', limit=10)

        # 2. Find job_id of interest

        # 3. Get full output
        ssh_get_command_output('R1', 'abc123-def456...')
    """
    # Get proxy URL for this node (v0.26.0)
    proxy_url = _get_proxy_url_for_node(app, node_name)

    async with httpx.AsyncClient(timeout=30.0, auth=SSH_PROXY_AUTH) as client:
        try:
            response = await client.get(f"{proxy_url}/ssh/history/{node_name}/{job_id}")

            if response.status_code == 200:
                return json.dumps(response.json(), indent=2)
            else:
                error_data = response.json()
                return json.dumps(
                    {
                        "error": "Job output unavailable",
                        "details": "The proxy could not return the requested job; raw diagnostics are omitted.",
                    },
                    indent=2,
                )

        except Exception as e:
            return json.dumps(
                {
                    "error": "Job retrieval failed",
                    "details": f"Proxy request failed ({type(e).__name__}); raw diagnostics are omitted.",
                },
                indent=2,
            )


# ============================================================================
# Session Status
# ============================================================================


async def ssh_get_status_impl(app: "IAppContext", node_name: str) -> str:
    """
    Check SSH session status

    Returns:
        JSON with connected, session_id, device_type, buffer_size, total_commands
    """
    # Get proxy URL for this node (v0.26.0)
    proxy_url = _get_proxy_url_for_node(app, node_name)

    async with httpx.AsyncClient(timeout=30.0, auth=SSH_PROXY_AUTH) as client:
        try:
            response = await client.get(f"{proxy_url}/ssh/status/{node_name}")

            if response.status_code == 200:
                return json.dumps(response.json(), indent=2)
            else:
                # Should not happen, but handle gracefully
                return json.dumps(
                    {"connected": False, "node_name": node_name, "error": "Status check failed"},
                    indent=2,
                )

        except Exception as e:
            return json.dumps(
                {
                    "error": "Status check failed",
                    "details": f"Proxy request failed ({type(e).__name__}); raw diagnostics are omitted.",
                },
                indent=2,
            )


# ============================================================================
# Session Cleanup
# ============================================================================


async def ssh_disconnect_impl(app: "IAppContext", node_name: str) -> str:
    """
    Disconnect SSH session for specific node

    Args:
        node_name: Node identifier to disconnect

    Returns:
        JSON with status

    Example:
        ssh_disconnect('R1')
    """
    # Get proxy URL for this node (v0.26.0)
    proxy_url = _get_proxy_url_for_node(app, node_name)

    async with httpx.AsyncClient(timeout=30.0, auth=SSH_PROXY_AUTH) as client:
        try:
            # Use cleanup endpoint to disconnect specific node
            # Keep all nodes EXCEPT the one we want to disconnect
            response = await client.delete(f"{proxy_url}/ssh/session/{node_name}")

            if response.status_code == 200:
                # Clean up proxy mapping (v0.26.0)
                app.ssh_proxy_mapping.pop(node_name, None)

                return json.dumps(
                    {"status": "success", "message": f"Disconnected SSH session for {node_name}"},
                    indent=2,
                )
            elif response.status_code == 404:
                # Clean up proxy mapping even if session not found (v0.26.0)
                app.ssh_proxy_mapping.pop(node_name, None)

                return json.dumps(
                    {"status": "success", "message": f"No active SSH session for {node_name}"},
                    indent=2,
                )
            else:
                error_data = response.json()
                return json.dumps(
                    {
                        "error": "SSH disconnect failed",
                        "details": "The proxy could not disconnect the requested session; raw diagnostics are omitted.",
                    },
                    indent=2,
                )

        except Exception as e:
            return json.dumps(
                {
                    "error": "Disconnect failed",
                    "details": f"Proxy request failed ({type(e).__name__}); raw diagnostics are omitted.",
                },
                indent=2,
            )


async def ssh_cleanup_sessions_impl(
    app: "IAppContext", keep_nodes: List[str] = None, clean_all: bool = False
) -> str:
    """
    Clean orphaned/all SSH sessions

    Useful when project changes (different IP addresses on same node names).

    Args:
        keep_nodes: Node names to preserve (default: [])
        clean_all: Clean all sessions, ignoring keep_nodes (default: False)

    Returns:
        JSON with cleaned and kept node lists

    Example:
        # Clean all except R1 and R2
        ssh_cleanup_sessions(keep_nodes=['R1', 'R2'])

        # Clean all sessions
        ssh_cleanup_sessions(clean_all=True)
    """
    if keep_nodes is None:
        keep_nodes = []

    async with httpx.AsyncClient(timeout=30.0, auth=SSH_PROXY_AUTH) as client:
        try:
            response = await client.post(
                f"{SSH_PROXY_URL}/ssh/cleanup",
                json={"keep_nodes": keep_nodes, "clean_all": clean_all},
            )

            if response.status_code == 200:
                return json.dumps(response.json(), indent=2)
            else:
                error_data = response.json()
                return json.dumps(
                    {
                        "error": "SSH cleanup failed",
                        "details": "The proxy could not complete session cleanup; raw diagnostics are omitted.",
                    },
                    indent=2,
                )

        except Exception as e:
            return json.dumps(
                {
                    "error": "Cleanup failed",
                    "details": f"Proxy request failed ({type(e).__name__}); raw diagnostics are omitted.",
                },
                indent=2,
            )


# ============================================================================
# Job Status (for async polling)
# ============================================================================


async def ssh_get_job_status_impl(
    app: "IAppContext", node_name: str, job_id: str, include_output: bool = False
) -> str:
    """
    Check job status by job_id through the proxy associated with a node.

    Use this to poll long-running commands that returned job_id.

    Args:
        node_name: Node whose configured SSH proxy owns the job
        job_id: Job ID from a pending SSH command/config operation
        include_output: Include command output and error text only when explicitly requested

    Returns:
        JSON with status, timestamps, and output byte count; output is opt-in

    Example:
        # 1. Start long-running command
        result = ssh_send_command('R1', 'copy running startup', wait_timeout=0)
        job_id = result['job_id']

        # 2. Poll for completion
        status = ssh(operations=[{"type": "job_status", "node_name": "R1", "job_id": "..."}])
    """
    if not isinstance(node_name, str) or not node_name:
        return json.dumps({"error": "Job status requires a non-empty node_name"}, indent=2)
    if not isinstance(job_id, str) or not job_id:
        return json.dumps({"error": "Job status requires a non-empty job_id"}, indent=2)
    try:
        if str(UUID(job_id)) != job_id:
            raise ValueError("job_id must use canonical lowercase UUID format")
    except (ValueError, AttributeError):
        return json.dumps({"error": "Job status requires a canonical UUID job_id"}, indent=2)
    if not isinstance(include_output, bool):
        return json.dumps({"error": "include_output must be a boolean"}, indent=2)

    proxy_url = _get_proxy_url_for_node(app, node_name)
    async with httpx.AsyncClient(timeout=30.0, auth=SSH_PROXY_AUTH) as client:
        try:
            response = await client.get(f"{proxy_url}/ssh/job/{job_id}")

            if response.status_code == 200:
                job = response.json()
                if not isinstance(job, dict) or job.get("job_id") != job_id:
                    return json.dumps({"error": "Invalid job status response"}, indent=2)
                if job.get("node_name") != node_name:
                    return json.dumps(
                        {
                            "error": "Job not found for the requested node",
                            "error_code": "job_not_found",
                            "status": "not_found",
                            "job_id": job_id,
                            "node_name": node_name,
                        },
                        indent=2,
                    )
                output = job.get("output")
                result = {
                    "job_id": job_id,
                    "node_name": node_name,
                    "status": job.get("status"),
                    "started_at": job.get("started_at"),
                    "completed_at": job.get("completed_at"),
                    "execution_time": job.get("execution_time"),
                    "output_size_bytes": (
                        len(output.encode("utf-8", errors="replace"))
                        if isinstance(output, str)
                        else 0
                    ),
                }
                if include_output:
                    if isinstance(output, str):
                        result["output"] = output
                    if isinstance(job.get("error"), str) and job["error"]:
                        result["error"] = job["error"]
                return json.dumps(result, indent=2)

            try:
                error_data = response.json()
            except Exception:
                error_data = {}
            detail = error_data.get("detail") if isinstance(error_data, dict) else None
            if isinstance(detail, dict):
                error = "Job status unavailable"
                details = "The proxy could not read the requested job; raw diagnostics are omitted."
            else:
                error = "Job status unavailable"
                details = "The proxy returned an unreadable job error; raw diagnostics are omitted."
            return json.dumps(
                {
                    "error": error,
                    "error_code": "job_not_found" if response.status_code == 404 else "proxy_error",
                    "status": "not_found" if response.status_code == 404 else "unknown",
                    "job_id": job_id,
                    "node_name": node_name,
                    "details": details,
                },
                indent=2,
            )

        except Exception as e:
            return json.dumps(
                {
                    "error": "Job status check failed",
                    "error_code": "proxy_error",
                    "status": "unknown",
                    "job_id": job_id,
                    "node_name": node_name,
                    "details": f"Proxy request failed ({type(e).__name__}); raw diagnostics are omitted.",
                },
                indent=2,
            )


# ============================================================================
# Batch SSH Operations
# ============================================================================


async def ssh_batch_impl(app: "IAppContext", operations: list[dict]) -> str:
    """Validate and execute an ordered SSH batch with per-operation outcomes.

    Two-phase execution:
    1. VALIDATE ALL operations (check required params, valid types)
    2. EXECUTE sequentially, stopping after the first failed, pending, or uncertain result

    This batch is not transactional. Earlier guest/session effects are not rolled back.

    Args:
        app: Application context
        operations: List of operation dicts, each containing:
            {
                "type": "configure" | "command" | "read" | "job_status" | "disconnect",
                "node_name": "NodeName",
                ...other parameters specific to operation type
            }

            Operation types and parameters:

            - "configure": node_name, device_dict; optional deprecated persist, force, proxy,
              and session_timeout (default 14400 seconds).
            - "command": node_name and command (string for one command, list of
              strings for configuration mode); optional expect_string, read_timeout,
              and wait_timeout. Commands may change guest state.
            - "read": node_name plus optional mode/pages/pattern/case_insensitive/
              invert/before/after/context. Proxy defaults to the node mapping; an
              explicit proxy value overrides it.
            - "job_status": node_name and job_id; include_output is false by default.
              Running jobs are reported as pending and stop the batch.
            - "disconnect": node_name.

    Returns:
        JSON with completed, failed, pending, uncertain, and not-attempted indices;
        each result includes its operation index and node target. Command job IDs are
        preserved so pending work can be inspected without submitting another command.

    Examples:
        # Multiple commands on one node:
        ssh_batch([
            {"type": "command", "node_name": "R1", "command": "show version"},
            {"type": "command", "node_name": "R1", "command": "show ip route"}
        ])

        # Same command on multiple nodes:
        ssh_batch([
            {"type": "command", "node_name": "R1", "command": "show ip int brief"},
            {"type": "command", "node_name": "R2", "command": "show ip int brief"},
            {"type": "command", "node_name": "R3", "command": "show ip int brief"}
        ])

        # Configuration commands:
        ssh_batch([
            {
                "type": "command",
                "node_name": "R1",
                "command": [
                    "interface GigabitEthernet0/0",
                    "ip address 10.1.1.1 255.255.255.0",
                    "no shutdown"
                ]
            }
        ])
    """
    import time

    start_time = time.time()
    operations_is_list = isinstance(operations, list)
    valid_types = {"configure", "command", "read", "job_status", "disconnect"}
    operations = operations if operations_is_list else []

    def _target(op: Any) -> dict[str, Any]:
        node_name = op.get("node_name") if isinstance(op, dict) else None
        return {"node_name": node_name} if isinstance(node_name, str) else {}

    def _invalid_batch(index: int | None, message: str) -> str:
        results = [
            {
                "operation_index": item_index,
                "operation_type": op.get("type") if isinstance(op, dict) else None,
                "node_name": op.get("node_name") if isinstance(op, dict) else None,
                "target": _target(op),
                "success": False,
                "status": "not_attempted",
                "skipped": True,
                "reason": "The batch failed validation before any SSH request was sent.",
            }
            for item_index, op in enumerate(operations)
        ]
        skipped = list(range(len(operations)))
        return json.dumps(
            {
                "status": "invalid_request",
                "validation_error": {"operation_index": index, "message": message},
                "completed": [],
                "failed": [],
                "pending": [],
                "uncertain": [],
                "not_attempted": skipped,
                "skipped": skipped,
                "results": results,
                "total_operations": len(operations),
                "execution_time": round(time.time() - start_time, 2),
                "warnings": ["No operation was attempted because the batch was invalid."],
            },
            indent=2,
        )

    def _is_int(value: Any, minimum: int = 0) -> bool:
        return isinstance(value, int) and not isinstance(value, bool) and value >= minimum

    def _is_timeout(value: Any, *, allow_zero: bool) -> bool:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        number = float(value)
        return math.isfinite(number) and (number >= 0 if allow_zero else number > 0)

    def _optional_field_is(value: Any, expected_type: type) -> bool:
        return value is None or isinstance(value, expected_type)

    if not operations_is_list:
        return _invalid_batch(None, "operations must be a list.")

    for idx, op in enumerate(operations):
        if not isinstance(op, dict):
            return _invalid_batch(idx, f"Operation {idx} must be an object.")
        op_type = op.get("type")
        if not isinstance(op_type, str) or op_type not in valid_types:
            return _invalid_batch(idx, f"Operation {idx} has unsupported type {op_type!r}.")
        node_name = op.get("node_name")
        if not isinstance(node_name, str) or not node_name:
            return _invalid_batch(idx, f"Operation {idx} must specify a non-empty node_name.")
        if node_name == "@":
            return _invalid_batch(
                idx,
                "The '@' proxy command target is retired. "
                "Use proxy_ping for bounded ICMP diagnostics.",
            )
        if op_type == "configure":
            if not isinstance(op.get("device_dict"), dict):
                return _invalid_batch(idx, f"Configure operation {idx} requires device_dict as an object.")
            if not isinstance(op.get("persist", True), bool) or not isinstance(op.get("force", False), bool):
                return _invalid_batch(idx, f"Configure operation {idx} persist and force must be booleans.")
            if not isinstance(op.get("proxy", "host"), str) or not op.get("proxy", "host"):
                return _invalid_batch(idx, f"Configure operation {idx} proxy must be a non-empty string.")
            if not _is_int(op.get("session_timeout", 14400), minimum=1):
                return _invalid_batch(idx, f"Configure operation {idx} session_timeout must be a positive integer.")
        if op_type == "command":
            command = op.get("command")
            if not isinstance(command, str) and not (
                isinstance(command, list) and all(isinstance(item, str) for item in command)
            ):
                return _invalid_batch(idx, f"Command operation {idx} requires a command string or list of strings.")
            if isinstance(command, list) and not command:
                return _invalid_batch(idx, f"Command operation {idx} command list must not be empty.")
            if not _optional_field_is(op.get("expect_string"), str):
                return _invalid_batch(idx, f"Command operation {idx} expect_string must be a string when supplied.")
            if not _is_timeout(op.get("read_timeout", 30.0), allow_zero=False):
                return _invalid_batch(idx, f"Command operation {idx} read_timeout must be a finite positive number.")
            if not _is_int(op.get("wait_timeout", 30)):
                return _invalid_batch(idx, f"Command operation {idx} wait_timeout must be a non-negative integer.")
        if op_type == "read":
            mode = op.get("mode", "diff")
            if not isinstance(mode, str) or mode not in {"diff", "last_page", "num_pages", "all"}:
                return _invalid_batch(idx, f"Read operation {idx} mode must be diff, last_page, num_pages, or all.")
            if not _is_int(op.get("pages", 1), minimum=1):
                return _invalid_batch(idx, f"Read operation {idx} pages must be a positive integer.")
            if not _optional_field_is(op.get("pattern"), str):
                return _invalid_batch(idx, f"Read operation {idx} pattern must be a string when supplied.")
            if any(not isinstance(op.get(key, False), bool) for key in ("case_insensitive", "invert")):
                return _invalid_batch(idx, f"Read operation {idx} case_insensitive and invert must be booleans.")
            if any(not _is_int(op.get(key, 0)) for key in ("before", "after", "context")):
                return _invalid_batch(idx, f"Read operation {idx} context line counts must be non-negative integers.")
            if op.get("proxy") is not None and (not isinstance(op["proxy"], str) or not op["proxy"]):
                return _invalid_batch(idx, f"Read operation {idx} proxy must be a non-empty string when supplied.")
        if op_type == "job_status":
            if not isinstance(op.get("job_id"), str) or not op["job_id"]:
                return _invalid_batch(idx, f"Job status operation {idx} requires a non-empty job_id.")
            try:
                if str(UUID(op["job_id"])) != op["job_id"]:
                    raise ValueError("job_id must use canonical lowercase UUID format")
            except (ValueError, AttributeError):
                return _invalid_batch(idx, f"Job status operation {idx} job_id must be a canonical UUID.")
            if not isinstance(op.get("include_output", False), bool):
                return _invalid_batch(idx, f"Job status operation {idx} include_output must be a boolean.")

    if get_mutation_policy() == "read_only":
        blocked_operations = [
            idx for idx, op in enumerate(operations) if op["type"] == "command"
        ]
        if blocked_operations:
            blocked_set = set(blocked_operations)
            results = [
                {
                    "operation_index": idx,
                    "operation_type": op["type"],
                    "node_name": op["node_name"],
                    "target": _target(op),
                    "success": False,
                    "status": "not_attempted",
                    "skipped": True,
                    "reason": (
                        "Blocked by read-only policy because arbitrary commands cannot be classified safely."
                        if idx in blocked_set
                        else "The entire batch was stopped before execution because another operation was blocked."
                    ),
                }
                for idx, op in enumerate(operations)
            ]
            skipped = list(range(len(operations)))
            return json.dumps(
                {
                    "status": "blocked_by_policy",
                    "mutation_policy": "read_only",
                    "message": "No SSH operation was attempted because the batch contains an arbitrary command.",
                    "blocked_operations": blocked_operations,
                    "completed": [],
                    "failed": [],
                    "pending": [],
                    "uncertain": [],
                    "not_attempted": skipped,
                    "skipped": skipped,
                    "results": results,
                    "total_operations": len(operations),
                    "execution_time": round(time.time() - start_time, 2),
                },
                indent=2,
            )

    outcomes: list[dict[str, Any]] = []

    def _decode_result(result: Any) -> Any:
        if isinstance(result, str):
            try:
                return json.loads(result)
            except (json.JSONDecodeError, TypeError):
                return None
        return result

    def _classify(op_type: str, result_data: Any) -> str:
        if not isinstance(result_data, dict):
            return "uncertain"
        if op_type == "job_status":
            if result_data.get("status") == "not_found" or result_data.get("error_code") == "job_not_found":
                return "failed"
            if result_data.get("error"):
                return "uncertain"
            if result_data.get("status") == "completed":
                return "completed"
            if result_data.get("status") == "failed":
                return "failed"
            if result_data.get("status") == "running":
                return "pending"
            return "uncertain"
        if result_data.get("error"):
            return "failed"
        if op_type == "configure":
            return "completed" if result_data.get("connected") is True else "uncertain"
        if op_type == "command":
            if result_data.get("completed") is True:
                return "completed"
            if result_data.get("completed") is False and result_data.get("job_id"):
                return "pending"
            return "uncertain"
        if op_type == "read":
            return (
                "completed"
                if isinstance(result_data.get("output"), str)
                and isinstance(result_data.get("buffer_size"), int)
                else "uncertain"
            )
        if op_type == "disconnect":
            return "completed" if result_data.get("status") == "success" else "uncertain"
        return "uncertain"

    for idx, op in enumerate(operations):
        op_type = op["type"]
        node_name = op["node_name"]
        try:
            if op_type == "configure":
                result = await configure_ssh_impl(
                    app,
                    node_name,
                    op["device_dict"],
                    op.get("persist", True),
                    op.get("force", False),
                    op.get("proxy", "host"),
                    op.get("session_timeout", 14400),
                )
            elif op_type == "command":
                command = op["command"]
                if isinstance(command, list):
                    result = await ssh_send_config_set_impl(
                        app,
                        node_name,
                        command,
                        op.get("wait_timeout", 30),
                    )
                else:
                    result = await ssh_send_command_impl(
                        app,
                        node_name,
                        command,
                        op.get("expect_string"),
                        op.get("read_timeout", 30.0),
                        op.get("wait_timeout", 30),
                    )
            elif op_type == "read":
                result = await ssh_read_buffer_impl(
                    app,
                    node_name,
                    mode=op.get("mode", "diff"),
                    pages=op.get("pages", 1),
                    pattern=op.get("pattern"),
                    case_insensitive=op.get("case_insensitive", False),
                    invert=op.get("invert", False),
                    before=op.get("before", 0),
                    after=op.get("after", 0),
                    context=op.get("context", 0),
                    proxy=op.get("proxy"),
                )
            elif op_type == "job_status":
                result = await ssh_get_job_status_impl(
                    app,
                    node_name,
                    op["job_id"],
                    include_output=op.get("include_output", False),
                )
            else:
                result = await ssh_disconnect_impl(app, node_name)

            result_data = _decode_result(result)
            status = _classify(op_type, result_data)
            outcome: dict[str, Any] = {
                "operation_index": idx,
                "operation_type": op_type,
                "node_name": node_name,
                "target": _target(op),
                "success": status == "completed",
                "status": status,
            }
            if isinstance(result_data, dict) and result_data.get("job_id"):
                outcome["job_id"] = result_data["job_id"]
            if op_type == "job_status" and isinstance(result_data, dict):
                outcome["job_status"] = result_data.get("status")
                if result_data.get("error_code"):
                    outcome["error_code"] = result_data["error_code"]
            if status == "failed":
                outcome["error"] = result_data.get("error") or (
                    "SSH job reached terminal failed status."
                    if op_type == "job_status" and result_data.get("status") == "failed"
                    else None
                )
                if result_data.get("details") is not None:
                    outcome["details"] = result_data["details"]
                outcome["result"] = result_data
            elif status in {"completed", "pending"}:
                outcome["result"] = result_data
            else:
                outcome["error"] = "SSH helper returned a response that could not be classified."
                outcome["result"] = result_data if result_data is not None else result
            outcomes.append(outcome)
        except Exception as exc:
            outcomes.append(
                {
                    "operation_index": idx,
                    "operation_type": op_type,
                    "node_name": node_name,
                    "target": _target(op),
                    "success": False,
                    "status": "uncertain",
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                }
            )
            status = "uncertain"

        if outcomes[-1]["status"] in {"failed", "pending", "uncertain"}:
            stop_reason = (
                "A command is still running; later commands were not sent to avoid overlapping work."
                if outcomes[-1]["status"] == "pending"
                else "A preceding operation failed or has an uncertain outcome."
            )
            outcomes.extend(
                {
                    "operation_index": later_index,
                    "operation_type": later_op.get("type"),
                    "node_name": later_op.get("node_name"),
                    "target": _target(later_op),
                    "success": False,
                    "status": "not_attempted",
                    "skipped": True,
                    "reason": stop_reason,
                }
                for later_index, later_op in enumerate(operations[idx + 1 :], start=idx + 1)
            )
            break

    completed = [item["operation_index"] for item in outcomes if item["status"] == "completed"]
    failed = [item["operation_index"] for item in outcomes if item["status"] == "failed"]
    pending = [item["operation_index"] for item in outcomes if item["status"] == "pending"]
    uncertain = [item["operation_index"] for item in outcomes if item["status"] == "uncertain"]
    not_attempted = [
        item["operation_index"] for item in outcomes if item["status"] == "not_attempted"
    ]
    if len(completed) == len(operations):
        overall_status = "success"
    elif completed:
        overall_status = "partial_or_uncertain"
    elif pending:
        overall_status = "pending"
    elif uncertain:
        overall_status = "uncertain"
    else:
        overall_status = "failure"

    return json.dumps(
        {
            "status": overall_status,
            "completed": completed,
            "failed": failed,
            "pending": pending,
            "uncertain": uncertain,
            "not_attempted": not_attempted,
            "skipped": not_attempted,
            "results": outcomes,
            "total_operations": len(operations),
            "execution_time": round(time.time() - start_time, 2),
            "warnings": [
                "SSH operations are sequential and non-transactional; completed operations are not rolled back.",
                "A completed command response does not prove the desired device configuration; failed commands may still have partial effects.",
                "Pending commands include their job_id and stop later operations until the job is inspected.",
            ],
        },
        indent=2,
    )
